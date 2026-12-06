package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"syscall"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/agentport"
	"github.com/Ati054/xroute-openwrt/internal/catalog"
	"github.com/Ati054/xroute-openwrt/internal/dnsproxy"
	"github.com/Ati054/xroute-openwrt/internal/health"
	"github.com/Ati054/xroute-openwrt/internal/selection"
	"github.com/Ati054/xroute-openwrt/internal/settings"
)

var ErrRestartRequired = errors.New("configuration requires service restart")
var ErrManagedDNSUnavailable = errors.New("managed DNS is unavailable")

const reloadWorkTimeout = 30 * time.Second
const reloadReplyTimeout = 65 * time.Second
const initReloadWorkTimeout = 65 * time.Second
const initReloadReplyTimeout = 105 * time.Second

type reloadRequest struct {
	operation    string
	source       string
	signature    string
	ticket       string
	domain       string
	routeApplyID string
	ctx          context.Context
	reply        chan reloadResult
}
type reloadResult struct {
	Status     string                     `json:"status"`
	Error      string                     `json:"error,omitempty"`
	DNS        []dnsproxy.DiagnosticReply `json:"dns,omitempty"`
	RouteApply *RouteApplyReceipt         `json:"route_apply,omitempty"`
}

type controlMessage struct {
	Operation    string    `json:"operation"`
	Source       string    `json:"source,omitempty"`
	Domain       string    `json:"domain,omitempty"`
	Signature    string    `json:"signature,omitempty"`
	Ticket       string    `json:"ticket,omitempty"`
	RouteApplyID string    `json:"route_apply_id,omitempty"`
	Deadline     time.Time `json:"deadline"`
}

// Source URL/schedule edits are handled directly by subscriptionControl.
// Base routing, DNS and source identity changes retain the normal restart path.
// Capture-only edits replace the private nft tables atomically while Xray
// stays running; a service restart would temporarily remove interception.
func captureOnly(previous, next settings.Config) bool {
	previous.Capture = next.Capture
	return reflect.DeepEqual(previous, next)
}

func monitoringOnly(previous, next settings.Config) bool {
	strip := func(config settings.Config) settings.Config {
		config.Policies = append([]settings.Policy(nil), config.Policies...)
		for i := range config.Policies {
			config.Policies[i].Health = health.Policy{}
		}
		return config
	}
	return reflect.DeepEqual(strip(previous), strip(next))
}

// Membership and health affect the controller pool, not the Xray startup graph.
// Policy identity, mode, traffic rules, DNS and listeners still need their own
// lifecycle; a mixed edit must never be mistaken for a pool-only publication.
func poolOnly(previous, next settings.Config) bool {
	strip := func(config settings.Config) settings.Config {
		config.Policies = append([]settings.Policy(nil), config.Policies...)
		for i := range config.Policies {
			config.Policies[i].Health = health.Policy{}
			config.Policies[i].SelectionOrder = nil
			config.Policies[i].NodeFilter = selection.Filter{}
		}
		return config
	}
	return reflect.DeepEqual(strip(previous), strip(next))
}

func applyMonitoringReload(ctx context.Context, previous, next settings.Config, nodes []catalog.Node, poolPath string) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if !poolOnly(previous, next) {
		return ErrRestartRequired
	}
	if reflect.DeepEqual(previous, next) {
		return nil
	}
	prepared, err := agentport.PreparePool(nodes, next.Policies)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return prepared.Publish(poolPath, next.Policies)
}

func RequestReload(ctx context.Context, paths Paths) error {
	ctx, cancel := context.WithTimeout(ctx, reloadReplyTimeout)
	defer cancel()
	return requestControlOperation(ctx, paths, "reload")
}

func RequestWANDNSRefresh(ctx context.Context, paths Paths) error {
	return requestControlOperation(ctx, paths, "wan-dns-refresh")
}

func RequestCaptureRestore(ctx context.Context, paths Paths) error {
	return requestControlOperation(ctx, paths, "capture-restore")
}

func requestControlOperation(ctx context.Context, paths Paths, operation string) error {
	_, err := exchangeControl(ctx, paths, controlMessage{Operation: operation})
	return err
}

func RequestDNSTest(ctx context.Context, paths Paths, domain, source string) ([]dnsproxy.DiagnosticReply, error) {
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	message := controlMessage{Operation: "dns-test", Domain: domain, Source: source}
	retry := time.NewTicker(150 * time.Millisecond)
	defer retry.Stop()
	for {
		result, err := exchangeControl(ctx, paths, message)
		if !errors.Is(err, ErrRestartRequired) && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
			return result.DNS, err
		}
		// Xray can answer the routing RPC before the controller publishes the
		// managed DNS socket after Apply. Keep one deadline for both startup
		// and the lookup, and retry only if the controller did not answer.
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-retry.C:
		}
	}
}

func exchangeControl(ctx context.Context, paths Paths, message controlMessage) (reloadResult, error) {
	var result reloadResult
	conn, err := (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "unix", filepath.Join(paths.RunRoot, "reload.sock"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ECONNREFUSED) {
			return result, ErrRestartRequired
		}
		return result, err
	}
	defer conn.Close()
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(30 * time.Second)
	}
	if err = conn.SetDeadline(deadline); err != nil {
		return result, err
	}
	message.Deadline = deadline
	if err = json.NewEncoder(conn).Encode(message); err != nil {
		return result, err
	}
	if err = json.NewDecoder(io.LimitReader(conn, 32<<10)).Decode(&result); err != nil {
		return result, err
	}
	switch result.Status {
	case "applied":
		return result, nil
	case "restart":
		return result, ErrRestartRequired
	case "unavailable":
		return result, ErrManagedDNSUnavailable
	case "superseded":
		return result, ErrRouteApplySuperseded
	case "rejected":
		return result, ErrRouteApplyRejected
	default:
		return result, errors.New(result.Error)
	}
}

func reloadDeadlines(started, caller time.Time, operation string) (work, reply time.Time) {
	workBudget, replyBudget := reloadWorkTimeout, reloadReplyTimeout
	if operation == "init-reload" {
		workBudget, replyBudget = initReloadWorkTimeout, initReloadReplyTimeout
	}
	work, reply = started.Add(workBudget), started.Add(replyBudget)
	if !caller.IsZero() {
		if caller.Before(work) {
			work = caller
		}
		if caller.Before(reply) {
			reply = caller
		}
	}
	return work, reply
}

func startReloadServer(ctx context.Context, paths Paths, immediate ...func(reloadRequest) (reloadResult, bool)) (<-chan reloadRequest, func(), error) {
	path := filepath.Join(paths.RunRoot, "reload.sock")
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, nil, err
	}
	listener, err := net.Listen("unix", path)
	if err != nil {
		return nil, nil, err
	}
	if err = os.Chmod(path, 0600); err != nil {
		listener.Close()
		return nil, nil, err
	}
	requests := make(chan reloadRequest)
	stop := func() { listener.Close(); os.Remove(path) }
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				started := time.Now()
				workDeadline := started.Add(20 * time.Second)
				if parent, ok := ctx.Deadline(); ok && parent.Before(workDeadline) {
					workDeadline = parent
				}
				if err := conn.SetDeadline(workDeadline.Add(time.Second)); err != nil {
					return
				}
				var message controlMessage
				if err := json.NewDecoder(io.LimitReader(conn, 2048)).Decode(&message); err != nil {
					return
				}
				switch message.Operation {
				case "reload", "init-reload", "refresh", "wan-dns-refresh", "capture-restore", "dns-test", "route-apply-status":
				default:
					return
				}
				var replyDeadline time.Time
				if message.Operation == "reload" || message.Operation == "init-reload" {
					workDeadline, replyDeadline = reloadDeadlines(started, message.Deadline, message.Operation)
					if err := conn.SetWriteDeadline(replyDeadline); err != nil {
						return
					}
				} else if !message.Deadline.IsZero() && message.Deadline.Before(workDeadline) {
					workDeadline = message.Deadline
				}
				requestCtx, cancel := context.WithDeadline(ctx, workDeadline)
				defer cancel()
				replyCtx := requestCtx
				if !replyDeadline.IsZero() {
					// Apply may stop while a committed publication is confirmed or
					// a failed one rolls back. Let that operation report its result.
					reply, release := context.WithDeadline(ctx, replyDeadline)
					defer release()
					replyCtx = reply
				}
				request := reloadRequest{operation: message.Operation, source: message.Source, signature: message.Signature, ticket: message.Ticket, domain: message.Domain, routeApplyID: message.RouteApplyID, ctx: requestCtx, reply: make(chan reloadResult, 1)}
				result := reloadResult{Status: "error", Error: "reload busy or cancelled; retry Apply"}
				if len(immediate) > 0 {
					if answer, handled := immediate[0](request); handled {
						json.NewEncoder(conn).Encode(answer)
						return
					}
				}
				select {
				case requests <- request:
					select {
					case result = <-request.reply:
					case <-replyCtx.Done():
					}
				case <-requestCtx.Done():
				}
				json.NewEncoder(conn).Encode(result)
			}()
		}
	}()
	return requests, stop, nil
}
