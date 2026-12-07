package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/settings"
)

var ErrRouteApplySuperseded = errors.New("committed routing settings changed before reload")
var ErrRouteApplyControllerUnavailable = errors.New("routing controller socket is not ready")
var ErrRouteApplyRejected = errors.New("route settings rejected before changing active traffic")

type expectedRouteRevision struct{}

// routeApplyPreviousVerified wraps a refused candidate whose activation never
// began or fully restored the previous runtime.
type routeApplyPreviousVerified struct{ err error }

func (e *routeApplyPreviousVerified) Error() string { return e.err.Error() }
func (e *routeApplyPreviousVerified) Unwrap() error { return e.err }

type routeApplyRuntimeWriteError struct{ err error }

func (e routeApplyRuntimeWriteError) Error() string { return e.err.Error() }
func (e routeApplyRuntimeWriteError) Unwrap() error { return e.err }

func definitiveRouteWriteFailure(err error) bool {
	var written routeApplyRuntimeWriteError
	return errors.As(err, &written) &&
		(errors.Is(err, syscall.EBUSY) || errors.Is(err, syscall.EROFS) ||
			errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) ||
			errors.Is(err, syscall.ENOSPC))
}

func verifyExpectedRouteApply(ctx context.Context) error {
	return verifyRouteApplyRevision(ctx, settings.ReadCommittedRouteApply)
}

func verifyRouteApplyRevision(ctx context.Context, read func(context.Context) (settings.RouteApplyRevision, error)) error {
	expected, ok := ctx.Value(expectedRouteRevision{}).(settings.RouteApplyRevision)
	if !ok {
		return nil
	}
	current, err := read(ctx)
	if err != nil {
		return err
	}
	if !expected.Same(current) {
		return ErrRouteApplySuperseded
	}
	return nil
}

// RouteApplyReceipt exposes only the requested ID and its activation state.
// An empty ID verifies the current committed settings, including rollback to
// a configuration saved before activation IDs existed.
type RouteApplyReceipt struct {
	ID     string `json:"id"`
	Status string `json:"status"`
}

func validRouteApplyID(id string) bool {
	if len(id) != 32 {
		return false
	}
	for _, r := range id {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			return false
		}
	}
	return true
}

func RequestRouteApply(ctx context.Context, paths Paths, expectedID string) error {
	if !validRouteApplyID(expectedID) {
		return errors.New("invalid routing apply ID")
	}
	return requestRouteReload(ctx, paths, expectedID, false)
}

// RequestInitReload distinguishes an unavailable endpoint from a live daemon
// asking for a structural restart. The init script owns cold start decisions.
func RequestInitReload(ctx context.Context, paths Paths, expectedID string) error {
	if expectedID != "" && !validRouteApplyID(expectedID) {
		return errors.New("invalid routing apply ID")
	}
	return requestRouteReload(ctx, paths, expectedID, true)
}

func initReloadError(reply reloadResult, err error) error {
	// exchangeControl returns the legacy restart sentinel on missing/refused
	// dial as well as a decoded restart response. Only dial has no response.
	if reply.Status == "" && errors.Is(err, ErrRestartRequired) {
		return ErrRouteApplyControllerUnavailable
	}
	return err
}

func requestRouteReload(ctx context.Context, paths Paths, expectedID string, fromInit bool) error {
	operation, timeout := "reload", reloadReplyTimeout
	if fromInit {
		operation, timeout = "init-reload", initReloadReplyTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	reply, err := exchangeControl(ctx, paths, controlMessage{Operation: operation, RouteApplyID: expectedID})
	if fromInit {
		err = initReloadError(reply, err)
	}
	if expectedID != "" && errors.Is(err, ErrRestartRequired) {
		current, readErr := settings.ReadCommittedRouteApply(ctx)
		if readErr != nil {
			return readErr
		}
		if current.ID != expectedID {
			return ErrRouteApplySuperseded
		}
	}
	return err
}

func RouteApplyStatus(ctx context.Context, paths Paths, expectedID string) (RouteApplyReceipt, error) {
	if expectedID != "" && !validRouteApplyID(expectedID) {
		return RouteApplyReceipt{}, errors.New("invalid routing apply ID")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	result, err := exchangeControl(ctx, paths, controlMessage{Operation: "route-apply-status", RouteApplyID: expectedID})
	if errors.Is(err, ErrRestartRequired) {
		current, readErr := settings.ReadCommittedRouteApply(ctx)
		if readErr != nil {
			return RouteApplyReceipt{}, readErr
		}
		receipt := pendingRouteApply(expectedID, current)
		if receipt.Status == "pending" && current.Disabled &&
			stoppedRouteCapture(ctx, paths) {
			confirmed, readErr := settings.ReadCommittedRouteApply(ctx)
			if readErr != nil {
				return RouteApplyReceipt{}, readErr
			}
			receipt = pendingRouteApply(expectedID, confirmed)
			if current.Same(confirmed) {
				receipt.Status = "disabled"
			}
		}
		return receipt, nil
	}
	if err != nil {
		return RouteApplyReceipt{}, err
	}
	if result.RouteApply == nil || result.RouteApply.ID != expectedID {
		return RouteApplyReceipt{}, errors.New("routing apply receipt unavailable")
	}
	return *result.RouteApply, nil
}

func stoppedRouteCapture(ctx context.Context, paths Paths) bool {
	file, err := os.Open(filepath.Join(paths.RunRoot, "controller.lock"))
	if err == nil {
		defer file.Close()
		if lockCatalogFile(file) != nil {
			return false
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return false
	}
	return withCaptureLifecycle(ctx, paths, func() error {
		if startupNetworkOwned(paths) {
			return errors.New("XRoute network cleanup is pending")
		}
		body, err := exec.CommandContext(ctx, "/bin/ubus", "-S", "call", "service", "list", `{"name":"resproxy"}`).Output()
		if err != nil {
			return err
		}
		var services map[string]struct {
			Instances map[string]json.RawMessage `json:"instances"`
		}
		if err := json.Unmarshal(body, &services); err != nil {
			return err
		}
		if len(services["resproxy"].Instances) != 0 {
			return errors.New("XRoute still has a supervised instance")
		}
		orphan, err := orphanedDNSMasqState(systemDNSMasqOpsWithContext(ctx))
		if err != nil {
			return err
		}
		if len(orphan.Sections) != 0 {
			return errors.New("XRoute DNS cleanup is pending")
		}
		return exec.CommandContext(ctx, "/usr/libexec/resproxy-firewall", "verify-released").Run()
	}) == nil
}

func pendingRouteApply(expectedID string, current settings.RouteApplyRevision) RouteApplyReceipt {
	receipt := RouteApplyReceipt{ID: expectedID, Status: "pending"}
	if expectedID != "" && current.Known() && expectedID != current.ID {
		receipt.Status = "superseded"
	}
	return receipt
}

func (c *subscriptionControl) routeApplyStatus(ctx context.Context, expectedID string,
	read func(context.Context) (settings.RouteApplyRevision, error),
) (RouteApplyReceipt, error) {
	if expectedID != "" && !validRouteApplyID(expectedID) {
		return RouteApplyReceipt{}, errors.New("invalid routing apply ID")
	}
	current, err := read(ctx)
	if err != nil {
		return RouteApplyReceipt{}, err
	}
	receipt := pendingRouteApply(expectedID, current)
	if receipt.Status != "pending" || !c.applyMu.TryLock() {
		return receipt, nil
	}
	defer c.applyMu.Unlock()
	if !c.recoveryMode && c.routeApplyReady != nil && c.routeApplyReady() && current.Same(c.routeApplied) {
		receipt.Status = "applied"
	} else if current.Same(c.routeRejected) {
		receipt.Status = "failed"
	}
	return receipt, nil
}

func (c *subscriptionControl) recordRouteApply(revision settings.RouteApplyRevision, runtimeVerified bool) {
	if runtimeVerified {
		c.routeApplyUncertain = false
	}
	if !c.routeApplyUncertain {
		c.routeApplied = revision
		c.routeRejected = settings.RouteApplyRevision{}
		if c.wakeRouteApply != nil && validRouteApplyID(revision.ID) {
			c.wakeRouteApply(revision.ID)
		}
	}
}
