package daemon

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/resources"
	"github.com/Ati054/xroute-openwrt/internal/xray"
)

// Selected at build time for paired acceptance builds. It is deliberately not
// a user-facing UCI setting while the execution models are being compared.
var CoreExecutionMode = "process"

type runningCore struct {
	graphRoutes      map[string]string // Confirmed before admission of a replacement core.
	api              *xray.APIClient
	lifetime         context.Context
	cancelLifetime   context.CancelFunc
	ownedMu          sync.RWMutex
	ownedInit        sync.Mutex
	owned            *xray.OwnedRuntime
	admissionStopped bool
	closeOnce        sync.Once
	closeErr         error
	startedBoot      float64
	command          func(context.Context, string, ...string) ([]byte, error)
	close            func() error
	exited           <-chan error
	pid              int
	processName      string
}

func (core *runningCore) Command(ctx context.Context, binary string, args ...string) ([]byte, error) {
	return core.command(ctx, binary, args...)
}
func (core *runningCore) Close() error {
	core.stopAdmission()
	core.closeOnce.Do(func() {
		core.closeErr = core.close()
		// A failed Close is not by itself proof of actual exit. The process
		// backend independently cancels lifetime after child.Wait, even when
		// closing its API transport reported an error.
		if core.closeErr == nil && core.cancelLifetime != nil {
			core.cancelLifetime()
		}
	})
	core.ownedMu.RLock()
	owned := core.owned
	core.ownedMu.RUnlock()
	if owned != nil && core.lifetime != nil && core.lifetime.Err() != nil {
		return errors.Join(core.closeErr, owned.WaitResourceRelease(context.Background()))
	}
	return core.closeErr
}

func (core *runningCore) stopAdmission() {
	core.ownedMu.Lock()
	core.admissionStopped = true
	owned := core.owned
	core.ownedMu.Unlock()
	if owned != nil {
		owned.StopAdmission()
	}
}

func (core *runningCore) pathScope(admission context.Context) (*xray.CoreScope, error) {
	core.ownedMu.RLock()
	owned, stopped := core.owned, core.admissionStopped
	core.ownedMu.RUnlock()
	if stopped {
		return nil, xray.ErrOwnedAdmissionStopped
	}
	return xray.NewCoreScope(owned, admission, core.Command)
}

// Called only after API readiness, before publishing a replacement. The same
// instance is then shared by active selectors, independent probes and DNS.
func (core *runningCore) prepareOwned(operation context.Context) error {
	return core.prepareOwnedWithResources(operation, nil)
}

func (core *runningCore) prepareOwnedWithResources(operation context.Context, prepareResources xray.OwnedResourcePreparer) error {
	// Only initializers wait here. This lock never gates normal commands,
	// selector publication or shutdown, and is not the supervisor mutex.
	core.ownedInit.Lock()
	defer core.ownedInit.Unlock()
	core.ownedMu.RLock()
	existing := core.owned
	stopped := core.admissionStopped
	core.ownedMu.RUnlock()
	if stopped {
		return xray.ErrOwnedAdmissionStopped
	}
	if existing != nil {
		if prepareResources != nil {
			return errors.New("core ownership is already initialized; helper hooks cannot be replaced")
		}
		return nil
	}
	if core.api == nil || core.lifetime == nil {
		return errors.New("typed core control unavailable")
	}
	budget := max(int64(64<<10), min(int64(8<<20), resources.CurrentBudget().Daemon/16))
	owned, err := xray.NewOwnedRuntimeForCoreWithResources(core.lifetime, operation, core.api, budget, prepareResources)
	if err != nil {
		return err
	}
	if operation.Err() != nil {
		owned.StopAdmission()
		return operation.Err()
	}
	if core.lifetime.Err() != nil {
		owned.StopAdmission()
		return core.lifetime.Err()
	}
	core.ownedMu.Lock()
	stopped = core.admissionStopped || core.lifetime.Err() != nil
	keep := !stopped && core.owned == nil
	if keep {
		core.owned = owned
	}
	core.ownedMu.Unlock()
	if !keep {
		owned.StopAdmission()
	}
	if stopped {
		return xray.ErrOwnedAdmissionStopped
	}
	return nil
}

func startCore(mode string, config []byte, configPath, binary, server string) (*runningCore, error) {
	switch mode {
	case "embedded":
		engine, err := xray.StartEmbedded(config, server)
		if err != nil {
			return nil, err
		}
		name, err := coreProcessName(os.Getpid())
		if err != nil {
			engine.Close()
			return nil, err
		}
		life, cancel := context.WithCancel(context.Background())
		return &runningCore{api: engine.APIClient, lifetime: life, cancelLifetime: cancel, command: engine.Command, close: engine.Close, pid: os.Getpid(), processName: name}, nil
	case "process":
		child := exec.Command(binary, "run", "-c", configPath)
		child.Env = resources.CoreEnvironment(os.Environ(), resources.CurrentBudget())
		child.Stdout, child.Stderr = os.Stdout, os.Stderr
		setCoreParentDeath(child)
		startedBoot := resources.BootSeconds()
		started, done := make(chan error, 1), make(chan error, 1)
		finished := make(chan struct{})
		life, cancelLife := context.WithCancel(context.Background())
		go func() {
			// Linux Pdeathsig tracks the creating thread, not just the process.
			// Keep that thread alive for the child's whole lifetime.
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			err := child.Start()
			started <- err
			if err == nil {
				exitErr := child.Wait()
				cancelLife()
				done <- exitErr
			} else {
				cancelLife()
			}
			close(done)
			close(finished)
		}()
		if err := <-started; err != nil {
			return nil, err
		}
		stop := func() {
			select {
			case <-finished:
				return
			default:
			}
			_ = child.Process.Signal(os.Interrupt)
			select {
			case <-finished:
			case <-time.After(5 * time.Second):
				_ = child.Process.Kill()
				<-finished
			}
		}
		client, err := xray.NewAPIClient(server)
		if err != nil {
			stop()
			return nil, err
		}
		name, err := coreProcessName(child.Process.Pid)
		if err != nil {
			client.Close()
			stop()
			return nil, err
		}
		return &runningCore{api: client, lifetime: life, cancelLifetime: cancelLife, command: client.Command, close: func() error { err := client.Close(); stop(); return err }, exited: done, startedBoot: startedBoot, pid: child.Process.Pid, processName: name}, nil
	default:
		return nil, fmt.Errorf("unknown Xray execution mode %q", mode)
	}
}

func coreProcessName(pid int) (string, error) {
	body, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/comm")
	if err != nil {
		return "", err
	}
	name := strings.TrimSpace(string(body))
	if name == "" {
		return "", errors.New("empty Xray process name")
	}
	return name, nil
}
