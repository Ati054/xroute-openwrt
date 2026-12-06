package daemon

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/dnsroute"
	"github.com/Ati054/xroute-openwrt/internal/resources"
	"github.com/Ati054/xroute-openwrt/internal/xray"
)

// Ruleset publication and persistence form one transaction against recovery.
// Network downloads happen before taking the read lock.
var coreLifecycleMu sync.RWMutex
var errCoreRecovering = errors.New("Xray core is recovering")

const coreStablePeriod = 5 * time.Minute
const maxCoreRecoveryAttempts = 2

type coreRecoveryBudget struct {
	deadline    time.Time
	stableSince time.Time
	attempts    int
}

func (budget *coreRecoveryBudget) admit(now time.Time, window time.Duration) bool {
	if !budget.stableSince.IsZero() && now.Sub(budget.stableSince) >= coreStablePeriod {
		*budget = coreRecoveryBudget{}
	}
	if budget.deadline.IsZero() {
		budget.deadline = now.Add(window)
	}
	budget.stableSince = time.Time{}
	if !now.Before(budget.deadline) || budget.attempts >= maxCoreRecoveryAttempts {
		return false
	}
	budget.attempts++
	return true
}
func (budget *coreRecoveryBudget) verified(now time.Time) { budget.stableSince = now }

// API callers keep one stable runner. Withdrawing the current generation
// cancels in-flight calls before a new child is admitted. No second controller
// or telemetry cache is created, and the old child's Wait completes first.
type supervisedCore struct {
	dnsPaths        atomic.Pointer[xray.OwnedRuntime]
	routes          *dnsroute.Registry
	routeCore       dnsroute.Core
	onOOM           func()
	mu              sync.RWMutex
	current         *runningCore
	generation      context.Context
	cancel          context.CancelFunc
	ready           bool
	recoveringUntil time.Time
	closed          bool
}

func newSupervisedCore(core *runningCore) *supervisedCore {
	ctx, cancel := context.WithCancel(context.Background())
	return &supervisedCore{current: core, generation: ctx, cancel: cancel, ready: true}
}
func (supervisor *supervisedCore) Command(ctx context.Context, binary string, args ...string) ([]byte, error) {
	supervisor.mu.RLock()
	core, generation, ready := supervisor.current, supervisor.generation, supervisor.ready && !supervisor.closed
	supervisor.mu.RUnlock()
	if !ready {
		return nil, errCoreRecovering
	}
	request, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(generation, cancel)
	defer stop()
	defer cancel()
	return core.Command(request, binary, args...)
}
func (supervisor *supervisedCore) withdraw(deadline time.Time) {
	supervisor.mu.Lock()
	supervisor.ready = false
	supervisor.recoveringUntil = deadline
	supervisor.cancel()
	supervisor.dnsPaths.Store(nil)
	core := supervisor.current
	if supervisor.routes != nil {
		supervisor.routes.SetCore(dnsroute.Core{})
	}
	supervisor.mu.Unlock()
	if core != nil {
		core.stopAdmission()
	}
}

func (supervisor *supervisedCore) pathScope() (*xray.CoreScope, error) {
	supervisor.mu.RLock()
	core, generation, ready := supervisor.current, supervisor.generation, supervisor.ready && !supervisor.closed
	supervisor.mu.RUnlock()
	if !ready || core == nil {
		return nil, errCoreRecovering
	}
	return core.pathScope(generation)
}

// The registry calls this while holding its route lock. Atomic capture plus
// stamp.CoreID avoids taking supervisor.mu in the reverse lock order, and
// prevents a new core from accepting an old same-tag observation.
func (supervisor *supervisedCore) dnsPathPinner() dnsroute.PathPinner {
	return func(_ string, stamp dnsroute.Stamp) (*dnsroute.PinnedPath, error) {
		paths := supervisor.dnsPaths.Load()
		if paths == nil || stamp.CoreID == "" || paths.CoreID() != stamp.CoreID {
			return nil, errCoreRecovering
		}
		return paths.PinDNSPath(stamp.Tag)
	}
}
func (supervisor *supervisedCore) admit(core *runningCore) bool {
	supervisor.mu.Lock()
	defer supervisor.mu.Unlock()
	if supervisor.closed {
		return false
	}
	if supervisor.routes != nil {
		identity, err := dnsroute.ProcessCore(core.pid)
		if err != nil {
			return false
		}
		core.ownedMu.RLock()
		paths := core.owned
		if paths != nil {
			identity.Incarnation = paths.CoreID()
		}
		core.ownedMu.RUnlock()
		supervisor.dnsPaths.Store(paths)
		supervisor.routeCore = identity
		supervisor.routes.SetCore(identity)
		supervisor.routes.BatchPublisher(identity)(core.graphRoutes)
	}
	supervisor.current = core
	supervisor.generation, supervisor.cancel = context.WithCancel(context.Background())
	supervisor.ready = true
	supervisor.recoveringUntil = time.Time{}
	return true
}
func (supervisor *supervisedCore) Recovering(now time.Time) bool {
	supervisor.mu.RLock()
	defer supervisor.mu.RUnlock()
	return !supervisor.closed && !supervisor.ready && !supervisor.recoveringUntil.IsZero() && now.Before(supervisor.recoveringUntil)
}
func (supervisor *supervisedCore) Close() error {
	supervisor.mu.Lock()
	supervisor.closed = true
	supervisor.ready = false
	supervisor.cancel()
	supervisor.dnsPaths.Store(nil)
	if supervisor.routes != nil {
		supervisor.routes.SetCore(dnsroute.Core{})
	}
	core := supervisor.current
	supervisor.mu.Unlock()
	return core.Close()
}

func (supervisor *supervisedCore) stopped() bool {
	supervisor.mu.RLock()
	core := supervisor.current
	supervisor.mu.RUnlock()
	return core != nil && core.lifetime != nil && core.lifetime.Err() != nil
}

func (supervisor *supervisedCore) routeObserver() func(string, string) {
	supervisor.mu.RLock()
	defer supervisor.mu.RUnlock()
	if supervisor.routes == nil || !supervisor.ready || supervisor.closed {
		return nil
	}
	return supervisor.routes.Publisher(supervisor.routeCore)
}

// Two restart attempts share one bounded window. Briefly responsive crash
// loops do not reset the allowance; five minutes of stable operation do.
// A hung controller still loses the independent procd watchdog lease.
func (supervisor *supervisedCore) run(ctx context.Context, window time.Duration, ready func(context.Context) error, withdraw func() error, restart func(context.Context) (*runningCore, error)) error {
	supervisor.mu.RLock()
	core := supervisor.current
	supervisor.mu.RUnlock()
	if core.exited == nil {
		<-ctx.Done()
		return ctx.Err()
	} // embedded diagnostic build
	budget := coreRecoveryBudget{stableSince: time.Now()}
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	failedChecks := 0
	for {
		var cause error
		select {
		case <-ctx.Done():
			return ctx.Err()
		case cause = <-core.exited:
			if resources.KernelKilledForOOM(core.pid, core.startedBoot) {
				log.Printf("resproxy: Xray was killed by the kernel for out-of-memory (pid %d)", core.pid)
				supervisor.mu.RLock()
				onOOM := supervisor.onOOM
				supervisor.mu.RUnlock()
				if onOOM != nil {
					onOOM()
				}
			}
			if cause == nil {
				cause = errors.New("core exited unexpectedly")
			}
		case <-ticker.C:
			check, cancel := context.WithTimeout(ctx, 2*time.Second)
			cause = ready(check)
			cancel()
			if cause == nil {
				failedChecks = 0
				continue
			}
			failedChecks++
			if failedChecks < 3 {
				continue
			}
			// A saturated router can miss short control deadlines while Xray
			// continues forwarding. Confirm with a fresh, longer runtime probe
			// before destroying its established connections.
			confirm, confirmCancel := context.WithTimeout(ctx, 5*time.Second)
			cause = ready(confirm)
			confirmCancel()
			if cause == nil {
				failedChecks = 0
				continue
			}
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !budget.admit(time.Now(), window) {
			supervisor.withdraw(time.Time{})
			_ = withdraw()
			return fmt.Errorf("Xray recovery allowance exhausted: %w", cause)
		}
		supervisor.withdraw(budget.deadline)
		if err := withdraw(); err != nil {
			return fmt.Errorf("withdraw Xray readiness: %w", err)
		}
		log.Printf("resproxy: Xray independent recovery attempt %d: %v", budget.attempts, cause)
		if err := core.Close(); err != nil {
			return err
		}
		recovery, cancel := context.WithDeadline(ctx, budget.deadline)
		replacement, err := restart(recovery)
		cancel()
		if err != nil {
			return fmt.Errorf("Xray independent recovery failed: %w", err)
		}
		if !supervisor.admit(replacement) {
			replacement.Close()
			return context.Canceled
		}
		core = replacement
		failedChecks = 0
		budget.verified(time.Now())
	}
}

// Reused by startup and recovery. Each selector is read back while blocked;
// the health controller alone admits a restored leaf after fresh proof.
func initializeCoreSelectors(ctx context.Context, manager *xray.Manager, selectors []string) error {
	for _, selector := range selectors {
		if err := manager.Restore(ctx, selector, "block"); err != nil {
			return fmt.Errorf("initialize fail-closed selector %s: %w", selector, err)
		}
	}
	return manager.Restore(ctx, xray.RefreshProbeTag, "block")
}
