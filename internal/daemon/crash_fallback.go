package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/capture"
	"github.com/Ati054/xroute-openwrt/internal/settings"
)

const crashFailureLimit = 3
const crashStableSeconds = 300

type crashStamp struct {
	Seconds int64
	BootID  string
}

func crashNow() (crashStamp, error) {
	body, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return crashStamp{}, err
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return crashStamp{}, err
	}
	return parseCrashStamp(string(body), string(boot))
}
func parseCrashStamp(uptime, boot string) (crashStamp, error) {
	fields := strings.Fields(uptime)
	if len(fields) != 2 {
		return crashStamp{}, errors.New("invalid boot uptime")
	}
	seconds, err := strconv.ParseFloat(fields[0], 64)
	boot = strings.TrimSpace(boot)
	if err != nil || !(seconds >= 0 && seconds < 1e12) || len(boot) != 36 {
		return crashStamp{}, errors.New("invalid boot clock")
	}
	return crashStamp{Seconds: int64(seconds), BootID: boot}, nil
}
func markCrashReadyNow(paths Paths) error {
	now, err := crashNow()
	if err != nil {
		return err
	}
	return markCrashReady(paths, now)
}

type crashAttempt struct {
	BootID    string `json:"boot_id,omitempty"`
	Attempts  int    `json:"attempts"`
	StartedAt int64  `json:"started_at"`
	ReadyAt   int64  `json:"ready_at,omitempty"`
	PID       int    `json:"pid"`
}

func crashFile(paths Paths) string { return filepath.Join(paths.RunRoot, "crash-attempt.json") }
func crashFallbackFile(paths Paths) string {
	return filepath.Join(paths.RunRoot, "crash-fallback.active")
}
func CrashFallbackActive(paths Paths) bool {
	_, err := os.Stat(crashFallbackFile(paths))
	return err == nil
}

func beginCrashAttempt(paths Paths, now crashStamp) (int, error) {
	if err := os.MkdirAll(paths.RunRoot, 0700); err != nil {
		return 0, err
	}
	var old crashAttempt
	body, err := os.ReadFile(crashFile(paths))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return 0, err
	}
	if len(body) > 4096 {
		return 0, errors.New("invalid crash attempt marker")
	}
	if len(body) > 0 && json.Unmarshal(body, &old) != nil {
		return 0, errors.New("invalid crash attempt marker")
	}
	attempts := old.Attempts
	// Use readiness, not lifetime since the last launch: a slow failing startup
	// must not continually reset its own failure allowance.
	if (old.BootID != "" && old.BootID != now.BootID) || (old.BootID == now.BootID && old.ReadyAt > 0 && now.Seconds-old.ReadyAt >= crashStableSeconds) {
		attempts = 0
	}
	attempts = min(max(attempts, 0)+1, crashFailureLimit+1)
	next := crashAttempt{Attempts: attempts, StartedAt: now.Seconds, PID: os.Getpid(), BootID: now.BootID}
	encoded, _ := json.Marshal(next)
	return attempts, writeDurableDNSMarker(crashFile(paths), encoded)
}

func markCrashReady(paths Paths, now crashStamp) error {
	body, err := os.ReadFile(crashFile(paths))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var state crashAttempt
	if len(body) > 4096 || json.Unmarshal(body, &state) != nil {
		return errors.New("invalid crash attempt marker")
	}
	if state.PID != os.Getpid() {
		return nil
	}
	if state.BootID != now.BootID {
		return errors.New("crash clock boot changed")
	}
	state.ReadyAt = now.Seconds
	body, _ = json.Marshal(state)
	return writeDurableDNSMarker(crashFile(paths), body)
}

// EmergencyPolicies deliberately uses the list-wide database choice. An old
// per-domain fallback does not authorize all traffic from that source.
func EmergencyPolicies(config settings.Config) ([]capture.EmergencyPolicy, error) {
	policies := make([]capture.EmergencyPolicy, 0, len(config.Base.Policies)+1)
	var common *capture.EmergencyPolicy
	var deviceScopes []int
	for _, p := range config.Base.Policies {
		if p.EgressPool {
			continue
		}
		behavior, err := p.ProxyOutageBehavior()
		if err != nil {
			return nil, err
		}
		scope := capture.EmergencyPolicy{SourceCIDRs: p.SourceCIDRs, SourceMACs: p.SourceMACs, AllowWAN: behavior == "wan"}
		for _, rule := range p.RulesWithDefaultPool() {
			if rule.Action == "block" || rule.PoolID != "" && !rule.AllowsPoolWAN() {
				// Kernel-only recovery cannot recover the rule's domain match.
				scope.AllowWAN = false
				break
			}
		}
		if p.Scoped() {
			if p.DeviceRules {
				deviceScopes = append(deviceScopes, len(policies))
			}
			policies = append(policies, scope)
		}
		if p.ID == config.Base.DefaultPolicy {
			copy := scope
			copy.SourceCIDRs = nil
			copy.SourceMACs = nil
			common = &copy
		}
	}
	if common == nil {
		return nil, errors.New("missing emergency default policy")
	}
	if _, hasCommon := config.Base.CommonPolicy(); hasCommon && !common.AllowWAN {
		for _, index := range deviceScopes {
			policies[index].AllowWAN = false
		}
	}
	return append(policies, *common), nil
}

func applyCrashFallback(config settings.Config, paths Paths) error {
	if !config.Enabled || !config.RouteEnabled {
		return nil
	}
	lock, err := acquireController(paths)
	if err != nil {
		return err
	}
	defer lock.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := withCaptureLifecycle(ctx, paths, func() error {
		if _, err := ReadCaptureRecovery(paths); errors.Is(err, os.ErrNotExist) {
			if err := admitFirstCaptureRecovery(ctx, paths, config); err != nil {
				return err
			}
		} else if err != nil {
			return err
		}
		return applyCaptureRecovery(ctx, paths)
	}); err != nil {
		return err
	}
	// The script commits the marker with the rules before DNS is restored.
	if err := RestoreManagedDNS(paths); err != nil {
		return fmt.Errorf("emergency WAN active; restore DNS: %w", err)
	}
	log.Printf("resproxy: repeated service failures; emergency source-policy routing active")
	return nil
}

// Procd keeps ownership of the timer and process. Only small RAM markers are
// needed; no resident wrapper or third Go process is introduced.
func RunSupervised(ctx context.Context, config settings.Config, paths Paths) error {
	if os.Getenv("RESPROXY_PROCD_INSTANCE") != "gateway" {
		return Run(ctx, config, paths)
	}
	now, err := crashNow()
	if err != nil {
		return err
	}
	attempts, err := beginCrashAttempt(paths, now)
	if err != nil {
		return RecoverStartupFailure(paths, err)
	}
	if attempts > crashFailureLimit && !StartupFailed(paths) {
		if err := applyCrashFallback(config, paths); err != nil {
			log.Printf("resproxy: emergency recovery: %v", err)
		}
	}
	err = Run(ctx, config, paths)
	if err != nil && ctx.Err() == nil && !plannedStop(paths) {
		err = ResumeAppliedNetwork(ctx, paths, err)
	}
	if ctx.Err() != nil && plannedStop(paths) {
		_ = os.Remove(crashFile(paths))
		_ = os.Remove(crashFallbackFile(paths))
	} else if attempts >= crashFailureLimit && !StartupFailed(paths) {
		if fallbackErr := applyCrashFallback(config, paths); fallbackErr != nil {
			log.Printf("resproxy: emergency recovery: %v", fallbackErr)
		}
	}
	return err
}
