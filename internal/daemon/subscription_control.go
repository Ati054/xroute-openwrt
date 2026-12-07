package daemon

import (
	"context"
	"errors"
	"log"
	"reflect"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/agentport"
	"github.com/Ati054/xroute-openwrt/internal/catalog"
	"github.com/Ati054/xroute-openwrt/internal/dnsproxy"
	"github.com/Ati054/xroute-openwrt/internal/refresh"
	"github.com/Ati054/xroute-openwrt/internal/settings"
)

// Control acknowledgements must stay responsive while HTTPS/probes are busy.
// Monitoring/capture publications are serialized with catalog pool publication;
// fetching and network probes never hold the control lock.
type subscriptionControl struct {
	// Serialize UCI reads with their Apply commits, preventing an older slow
	// read from overwriting a newer acknowledged configuration.
	applyMu sync.Mutex
	mu      sync.RWMutex
	config  settings.Config
	// Immutable inventory of the published pool, which may precede the store's
	// durable commit. Never rebuild a live pool from a different generation.
	poolNodes       []catalog.Node
	refresh         chan sourceRefreshRequest
	refreshMu       sync.Mutex
	automaticWork   map[string]context.CancelCauseFunc
	foregroundWork  atomic.Int32
	wanChanges      chan struct{}
	vpnChanges      chan struct{}
	wanAutomatic    atomic.Bool
	readConfig      func(context.Context) (settings.Config, error)
	readApplyConfig func(context.Context) (settings.Config, settings.RouteApplyRevision, error)
	routeApplyReady func() bool
	wakeRouteApply  func(string)
	// Guarded by applyMu, including status queries and initial readiness.
	routeApplied          settings.RouteApplyRevision
	routeRejected         settings.RouteApplyRevision
	routeApplyUncertain   bool
	applyReload           func(context.Context, settings.Config, settings.Config) error
	applyDerivedGraph     func(context.Context, settings.Config, *settings.Config) (bool, error)
	restoreCapture        func(context.Context, settings.Config) error
	preparePool           func([]catalog.Node, []settings.Policy) (*agentport.PreparedPool, error)
	onApplied             func()
	beforeApply           func(context.Context) error
	checkCaptureAdmission func(context.Context) error
	persistApplied        func(settings.Config) error
	onFatal               func(error)
	recoveryMode          bool
}

var errManualRefreshPending = errors.New("automatic refresh deferred for interactive work")

func (c *subscriptionControl) beginForegroundWork() func() {
	c.foregroundWork.Add(1)
	c.refreshMu.Lock()
	c.interruptAutomaticWork()
	c.refreshMu.Unlock()
	return func() { c.foregroundWork.Add(-1) }
}

func (c *subscriptionControl) sourceWorkContext(ctx context.Context, requested bool) (context.Context, func()) {
	return c.backgroundWorkContext(ctx, requested, "subscriptions")
}

func (c *subscriptionControl) rulesetWorkContext(ctx context.Context, requested bool) (context.Context, func()) {
	return c.backgroundWorkContext(ctx, requested, "rulesets")
}

func (c *subscriptionControl) backgroundWorkContext(ctx context.Context, requested bool, lane string) (context.Context, func()) {
	if requested {
		return ctx, c.beginForegroundWork()
	}
	work, cancel := context.WithCancelCause(ctx)
	c.refreshMu.Lock()
	if len(c.refresh) > 0 || c.foregroundWork.Load() > 0 {
		cancel(errManualRefreshPending)
	}
	if c.automaticWork == nil {
		c.automaticWork = make(map[string]context.CancelCauseFunc)
	}
	c.automaticWork[lane] = cancel
	c.refreshMu.Unlock()
	return work, func() {
		c.refreshMu.Lock()
		delete(c.automaticWork, lane)
		c.refreshMu.Unlock()
		cancel(nil)
	}
}

func (c *subscriptionControl) interruptAutomaticWork() {
	for _, cancel := range c.automaticWork {
		cancel(errManualRefreshPending)
	}
}

func sourceWorkError(ctx context.Context, err error) error {
	if errors.Is(err, context.Canceled) && errors.Is(context.Cause(ctx), errManualRefreshPending) {
		return errManualRefreshPending
	}
	return err
}

func newSubscriptionControl(config settings.Config) *subscriptionControl {
	c := &subscriptionControl{refresh: make(chan sourceRefreshRequest, 16), vpnChanges: make(chan struct{}, 1),
		readConfig: settings.ReadSystemUCI, preparePool: agentport.PreparePool}
	c.setConfigLocked(config)
	if c.wanAutomatic.Load() {
		c.wanChanges = make(chan struct{}, 1)
	}
	return c
}

func (c *subscriptionControl) setConfigLocked(config settings.Config) {
	c.config = config
	c.wanAutomatic.Store(config.DNSDirectURL == dnsproxy.WANResolverURL && config.DNSMode != "system")
}

func (c *subscriptionControl) update(config settings.Config) {
	c.mu.Lock()
	c.setConfigLocked(config)
	c.mu.Unlock()
	if c.onApplied != nil {
		c.onApplied()
	}
}

func (c *subscriptionControl) lockRoutingApply() func() {
	// Core recovery takes the exclusive lock. Always share that admission
	// order with ruleset and enrollment publications before locking Apply.
	coreLifecycleMu.RLock()
	c.applyMu.Lock()
	return func() {
		c.applyMu.Unlock()
		coreLifecycleMu.RUnlock()
	}
}

func (c *subscriptionControl) handle(request reloadRequest) (reloadResult, bool) {
	if request.ctx.Err() != nil {
		return reloadResult{Status: "error", Error: "request expired"}, true
	}
	if request.operation == "wan-dns-refresh" {
		if c.wanAutomatic.Load() {
			select {
			case c.wanChanges <- struct{}{}:
			default:
			}
		}
		return reloadResult{Status: "applied"}, true
	}
	if request.operation == "capture-restore" {
		c.mu.RLock()
		hasVPN := len(c.config.SystemVPNs) > 0
		c.mu.RUnlock()
		if hasVPN {
			select {
			case c.vpnChanges <- struct{}{}:
			default:
			}
		}
		if err := c.restoreAcknowledgedCapture(request.ctx); err != nil {
			return reloadResult{Status: "error", Error: err.Error()}, true
		}
		return reloadResult{Status: "applied"}, true
	}
	c.mu.RLock()
	current := c.config
	c.mu.RUnlock()
	if request.operation == "refresh" {
		if request.ticket != "" && !ValidRefreshTicket(request.ticket) {
			return reloadResult{Status: "error", Error: "invalid subscription request ID"}, true
		}
		result := refreshAcceptance(current.Subscriptions, request.source, request.signature)
		if result.Status == "applied" {
			c.refreshMu.Lock()
			select {
			case c.refresh <- sourceRefreshRequest{request.source, request.signature, request.ticket}:
				c.interruptAutomaticWork()
			default:
				result = reloadResult{Status: "error", Error: "subscription request queue is full"}
			}
			c.refreshMu.Unlock()
		}
		return result, true
	}
	finishSettings := c.beginForegroundWork()
	defer finishSettings()
	if c.beforeApply != nil {
		if err := c.beforeApply(request.ctx); err != nil {
			return reloadResult{Status: "error", Error: err.Error()}, true
		}
	}
	start := time.Now()
	unlock := c.lockRoutingApply()
	defer unlock()
	if err := request.ctx.Err(); err != nil {
		return reloadResult{Status: "error", Error: err.Error()}, true
	}
	var candidate settings.Config
	var revision settings.RouteApplyRevision
	var err error
	locked := time.Now()
	if c.readApplyConfig != nil {
		candidate, revision, err = c.readApplyConfig(request.ctx)
	} else {
		candidate, err = c.readConfig(request.ctx)
	}
	expectedRevision := request.operation == "init-reload" || request.routeApplyID != ""
	if request.routeApplyID != "" {
		if !validRouteApplyID(request.routeApplyID) {
			return reloadResult{Status: "error", Error: "invalid routing apply ID"}, true
		}
		if revision.Known() && revision.ID != request.routeApplyID {
			return reloadResult{Status: "superseded"}, true
		}
	}
	if expectedRevision && !revision.Known() && err == nil {
		return reloadResult{Status: "error", Error: "routing apply revision unavailable"}, true
	}
	if revision.Disabled {
		// Stopping must still work when an unrelated route, VPN or DNS setting
		// is invalid. The init script rechecks the current flags before stopping.
		return reloadResult{Status: "restart"}, true
	}
	if c.checkCaptureAdmission != nil && candidate.Enabled && candidate.RouteEnabled &&
		(err == nil || errors.Is(err, ErrRestartRequired)) {
		if blocked := c.checkCaptureAdmission(request.ctx); blocked != nil {
			if validRouteApplyID(revision.ID) && !revision.Same(c.routeApplied) {
				c.routeRejected = revision
				if c.wakeRouteApply != nil {
					c.wakeRouteApply(revision.ID)
				}
			}
			log.Printf("resproxy: %v", blocked)
			return reloadResult{Status: "rejected", Error: blocked.Error()}, true
		}
	}
	if errors.Is(err, ErrRestartRequired) {
		return reloadResult{Status: "restart"}, true
	}
	if errors.Is(err, settings.ErrInvalidSystemVPNDNS) {
		return reloadResult{Status: "rejected"}, true
	}
	if err != nil {
		return reloadResult{Status: "error", Error: err.Error()}, true
	}
	// Recovery runs a pinned, resolved route graph with automatic updates
	// suspended. Only a normal startup can safely resume desired UCI settings
	// and all of their workers, even when the edit looks pool-only.
	if c.recoveryMode {
		return reloadResult{Status: "restart"}, true
	}
	if expectedRevision {
		request.ctx = context.WithValue(request.ctx, expectedRouteRevision{}, revision)
	}
	// Raw UCI revisions can differ while the effective configuration stays
	// identical. Reuse an acknowledged runtime without renewing health work
	// or writing the recovery snapshot. For untagged requests also compare
	// settings outside resproxy UCI, such as the LAN interface.
	if expectedRevision && c.routeApplied.Known() && !c.routeApplyUncertain && !revision.Same(c.routeRejected) &&
		(request.routeApplyID != "" && revision.Same(c.routeApplied) || reflect.DeepEqual(c.snapshot(), candidate)) &&
		c.routeApplyReady != nil && c.routeApplyReady() {
		if request.routeApplyID == "" || !revision.Same(c.routeApplied) {
			c.recordRouteApply(revision, false)
		}
		return reloadResult{Status: "applied"}, true
	}
	if expectedRevision && revision.Same(c.routeRejected) {
		return reloadResult{Status: "rejected"}, true
	}
	// An untagged recovery can restore exactly the settings in memory after
	// a failed publication. A no-op cannot repair an unverified live core.
	if request.operation == "init-reload" && request.routeApplyID == "" && c.routeApplyUncertain &&
		reflect.DeepEqual(c.snapshot(), candidate) {
		return reloadResult{Status: "restart"}, true
	}
	if c.applyDerivedGraph != nil {
		configured := time.Now()
		handled, err := c.applyDerivedGraph(request.ctx, c.snapshot(), &candidate)
		if handled {
			published := time.Now()
			defer func() {
				log.Printf("resproxy: route settings timing (lock %s, configuration %s, publication %s, completion %s)",
					locked.Sub(start).Round(time.Millisecond), configured.Sub(locked).Round(time.Millisecond),
					published.Sub(configured).Round(time.Millisecond), time.Since(published).Round(time.Millisecond))
			}()
			if err != nil {
				if errors.Is(err, ErrRestartRequired) {
					return reloadResult{Status: "restart"}, true
				}
				var previousVerified *routeApplyPreviousVerified
				if !errors.As(err, &previousVerified) {
					c.routeApplyUncertain = true
					c.routeApplied = settings.RouteApplyRevision{}
				} else if validRouteApplyID(revision.ID) && (definitiveRouteWriteFailure(err) ||
					errors.Is(err, ErrRouteApplyRejected) || errors.Is(err, refresh.ErrGraphActivationRejected)) {
					c.routeRejected = revision
					if c.wakeRouteApply != nil {
						c.wakeRouteApply(revision.ID)
					}
					log.Printf("resproxy: route settings rejected while replacing the runtime configuration: %v", err)
					return reloadResult{Status: "rejected"}, true
				}
				if errors.Is(err, ErrRouteApplySuperseded) {
					return reloadResult{Status: "superseded"}, true
				}
				return reloadResult{Status: "error", Error: err.Error()}, true
			}
			c.update(candidate)
			c.recordRouteApply(revision, true)
			return reloadResult{Status: "applied"}, true
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if subscriptionSettingsOnly(c.config, candidate) {
		if request.ctx.Err() != nil {
			return reloadResult{Status: "error", Error: "request expired"}, true
		}
		if err := c.persistCommit(request.ctx, c.config, candidate, false); err != nil {
			return reloadResult{Status: "error", Error: err.Error()}, true
		}
		c.setConfigLocked(candidate)
		if c.onApplied != nil {
			c.onApplied()
		}
		c.recordRouteApply(revision, false)
		log.Printf("resproxy: subscription settings applied without restarting Xray")
		return reloadResult{Status: "applied"}, true
	}
	result, handled := classifyControlReload(c.config, candidate)
	if handled || c.applyReload == nil {
		if handled && result.Status == "applied" {
			if err := c.persistCommit(request.ctx, c.config, candidate, false); err != nil {
				return reloadResult{Status: "error", Error: err.Error()}, true
			}
		}
		if handled && result.Status == "applied" && c.onApplied != nil {
			c.onApplied()
		}
		if handled && result.Status == "applied" {
			c.recordRouteApply(revision, false)
		}
		return result, handled
	}
	if err := request.ctx.Err(); err != nil {
		return reloadResult{Status: "error", Error: err.Error()}, true
	}
	if err := c.applyReload(request.ctx, c.config, candidate); err != nil {
		c.routeApplyUncertain = true
		c.routeApplied = settings.RouteApplyRevision{}
		var rollback *runtimeRollbackError
		if errors.As(err, &rollback) && c.onFatal != nil {
			c.onFatal(err)
		}
		return reloadResult{Status: "error", Error: err.Error()}, true
	}
	if err := c.persistCommit(request.ctx, c.config, candidate, true); err != nil {
		c.routeApplyUncertain = true
		c.routeApplied = settings.RouteApplyRevision{}
		return reloadResult{Status: "error", Error: err.Error()}, true
	}
	c.setConfigLocked(candidate)
	if c.onApplied != nil {
		c.onApplied()
	}
	c.recordRouteApply(revision, true)
	log.Printf("resproxy: configuration applied without restarting Xray")
	return reloadResult{Status: "applied"}, true
}

func (c *subscriptionControl) persistCommit(ctx context.Context, previous, next settings.Config, runtimeChanged bool) error {
	if c.persistApplied == nil {
		return nil
	}
	if err := c.persistApplied(next); err != nil {
		var rollback error
		if runtimeChanged && c.applyReload != nil {
			recovery, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
			rollback = c.applyReload(recovery, next, previous)
			cancel()
		}
		if rollback != nil {
			fatal := errors.Join(err, rollback)
			// The durable snapshot still describes the last acknowledged plan.
			// An unsuccessful runtime rollback must enter normal supervised
			// recovery rather than continue serving an uncertain mixture.
			if c.onFatal != nil {
				c.onFatal(fatal)
			}
			return fatal
		}
		return errors.Join(err, c.persistApplied(previous))
	}
	return nil
}

// Endpoint and scheduling edits do not change the active routing contract.
// An appended source has no live nodes until its first refresh commits them.
// Removal or reordering still needs the normal catalog lifecycle.
func subscriptionSettingsOnly(previous, next settings.Config) bool {
	if len(previous.Subscriptions) == 0 || reflect.DeepEqual(previous, next) ||
		len(previous.Subscriptions) > len(next.Subscriptions) || previous.ProviderID != next.ProviderID {
		return false
	}
	for i := range previous.Subscriptions {
		if previous.Subscriptions[i].ID != next.Subscriptions[i].ID {
			return false
		}
	}
	previous.Subscriptions = next.Subscriptions
	previous.SubscriptionURL = next.SubscriptionURL
	previous.UpdateMode, previous.UpdateSeconds, previous.MaxNodes = next.UpdateMode, next.UpdateSeconds, next.MaxNodes
	return reflect.DeepEqual(previous, next)
}

func (c *subscriptionControl) sourceCurrent(source settings.Subscription) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	for _, current := range c.config.Subscriptions {
		if current.ID == source.ID {
			return current == source
		}
	}
	return false
}

func classifyControlReload(current, candidate settings.Config) (reloadResult, bool) {
	if reflect.DeepEqual(current, candidate) {
		return reloadResult{Status: "applied"}, true
	}
	if _, allowed := liveReloadBase(current, candidate); !allowed {
		return reloadResult{Status: "restart"}, true
	}
	return reloadResult{}, false
}

func (c *subscriptionControl) snapshot() settings.Config {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.config
}
