// Adapted from SB Gateway 1.6.45 (AGPL-3.0).
package agentport

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/Ati054/xroute-openwrt/internal/catalog"
	"log"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/healthcontract"
)

const (
	historyRetentionDays   = 7
	historyReservoir       = 32
	outageRetryInterval    = 15 * time.Second
	failureRetryInterval   = 2 * time.Second
	activeLivenessInterval = 3 * time.Second
)

var healthTargets = []struct {
	label  string
	url    string
	status int
}{
	{"gstatic-204", "https://www.gstatic.com/generate_204", 204},
	{"cloudflare-trace", "https://www.cloudflare.com/cdn-cgi/trace", 200},
	{"example-web", "https://example.com/", 200},
}

type healthPool struct {
	CatalogRuntimeKeys map[string]string               `json:"catalog_runtime_keys,omitempty"`
	CatalogRef         *catalog.RecordRoot             `json:"catalog_ref,omitempty"`
	CatalogKeys        map[string]string               `json:"catalog_keys,omitempty"`
	ProbeBudget        int                             `json:"probe_budget,omitempty"`
	ProbeLanes         int                             `json:"probe_lanes,omitempty"`
	Version            int                             `json:"version"`
	Policies           map[string][]string             `json:"policies"`
	HealthPolicies     map[string]healthPolicyContract `json:"health_policies"`
	PolicyPrefixes     map[string]string               `json:"policy_prefixes"`
	BaseOutboundTags   []string                        `json:"base_outbound_tags"`
	Outbounds          map[string]json.RawMessage      `json:"outbounds"`
	DialTargets        map[string]healthDialTarget     `json:"dial_targets"`
}

type healthPolicyContract struct {
	WANFallbackSelector string                `json:"wan_fallback_selector,omitempty"`
	Policy              healthPolicy          `json:"policy"`
	Mode                string                `json:"mode"`
	Groups              []healthGroup         `json:"groups"`
	Candidates          []string              `json:"candidates"`
	Nodes               map[string]healthNode `json:"nodes"`
}

type healthGroup struct {
	Selector string   `json:"selector"`
	Members  []string `json:"members"`
}

type healthNode struct {
	SubscriptionID string `json:"subscription_id,omitempty"`
	Label          string `json:"label"`
	Country        string `json:"country"`
	Protocol       string `json:"protocol,omitempty"`
	Transport      string `json:"transport,omitempty"`
	Fingerprint    string `json:"fingerprint,omitempty"`
}

type healthPolicy = healthcontract.Policy

type healthState map[string]*policyHealthState

type policyHealthState struct {
	ownedDecision              *ownedHealthProof
	WarmPlanningMarker         string                    `json:"-"`
	WarmPlanningSignature      string                    `json:"-"`
	WarmPlanningSamples        map[string][]healthSample `json:"-"`
	WarmPlanningLastProbeAt    map[string]float64        `json:"-"`
	warmPlanningLatest         map[string]warmQualityEvidence
	warmPlanningCountedAt      map[string]time.Time
	qualityPair                *qualityPairContinuation
	qualityPeer                string
	qualityFinishedAt          time.Time
	displayComparisons         map[string]displayLatencyComparison
	activeTimeoutCPUOverloaded bool                      // Current-process evidence only; never restored.
	LatencyMeasurement         string                    `json:"latency_measurement,omitempty"`
	Selected                   string                    `json:"selected"`
	Failures                   map[string]int            `json:"failures"`
	AvailabilityFailures       map[string]int            `json:"availability_failures"`
	Recoveries                 map[string]int            `json:"recoveries"`
	Samples                    map[string][]healthSample `json:"samples"`
	LatestQuality              map[string]healthSample   `json:"latest_quality,omitempty"`
	SampleCadenceSeconds       int                       `json:"sample_cadence_seconds,omitempty"`
	planningSampleView         bool
	qualityCountedAt           map[string]float64
	DailySamples               map[string][]healthSample         `json:"daily_samples"`
	HistoryDays                map[string]map[string]dayBucket   `json:"history_days"`
	HistoryTruncated           bool                              `json:"history_truncated,omitempty"`
	HistoryBudgetKiB           int                               `json:"history_budget_kib,omitempty"`
	HistoryUsageKiB            int                               `json:"history_usage_kib,omitempty"`
	LastProbeAt                map[string]float64                `json:"last_probe_at"`
	LastGoodAt                 map[string]float64                `json:"last_good_at,omitempty"`
	CandidateSignature         string                            `json:"candidate_signature"`
	ScanQueue                  []string                          `json:"scan_queue"`
	LastSwitchAt               string                            `json:"last_switch_at,omitempty"`
	LastSwitchReason           string                            `json:"last_switch_reason,omitempty"`
	OptimizationBaseline       string                            `json:"optimization_baseline,omitempty"`
	OptimizationCandidate      string                            `json:"optimization_candidate,omitempty"`
	OptimizationChecks         int                               `json:"optimization_checks,omitempty"`
	OptimizationLastResult     *optimizationComparison           `json:"optimization_last_result,omitempty"`
	LatencyComparisons         map[string]latencyComparison      `json:"latency_comparisons,omitempty"`
	DailyStats                 map[string]healthStats            `json:"daily_stats"`
	PeriodStats                map[string]map[string]healthStats `json:"period_stats"`
	DelayMS                    map[string]*int                   `json:"delay_ms"`
	MedianDelayMS              map[string]*int                   `json:"median_delay_ms"`
	PacketLossPercent          map[string]float64                `json:"packet_loss_percent"`
	QualityOK                  map[string]bool                   `json:"quality_ok"`
	AvailabilityOK             map[string]bool                   `json:"availability_ok"`
	FailureClass               map[string]string                 `json:"failure_class,omitempty"`
	CandidateLabels            map[string]string                 `json:"candidate_labels"`
	CandidateNodes             map[string]healthNode             `json:"candidate_nodes"`
	CandidateGroups            map[string]int                    `json:"candidate_groups"`
	GroupLabels                map[string]string                 `json:"group_labels"`
	CandidateServiceStatus     map[string]serviceHealthStatus    `json:"candidate_service_status"`
	Shortlist                  []string                          `json:"shortlist"`
	ProbedCandidates           []string                          `json:"probed_candidates"`
	HTTPSProbeTargets          map[string]map[string]*int        `json:"https_probe_targets"`
	Mode                       string                            `json:"mode"`
	CandidateCount             int                               `json:"candidate_count"`
	HealthyReserves            int                               `json:"healthy_reserves"`
	ProbeLimits                probeLimits                       `json:"probe_limits"`
	QualityThresholds          qualityThresholds                 `json:"quality_thresholds"`
	CheckedAt                  string                            `json:"checked_at"`
	RuntimeSelected            string                            `json:"runtime_selected,omitempty"`
	RuntimeObservedAt          string                            `json:"runtime_observed_at,omitempty"`
	WANFallbackActive          bool                              `json:"wan_fallback_active,omitempty"`
	RuntimeConfirmed           bool                              `json:"runtime_confirmed"`
	RuntimeError               string                            `json:"runtime_error,omitempty"`
	LastWorkingSelection       *workingSelection                 `json:"last_working_selection,omitempty"`
	UnderlayFailure            string                            `json:"underlay_failure,omitempty"`
	UnderlayCheckedAt          string                            `json:"underlay_checked_at,omitempty"`
	OutageProbePending         bool                              `json:"-"`
	OutageBatchStartedAt       time.Time                         `json:"-"`
	LastPreflightAt            float64                           `json:"-"`
	PreflightClosed            map[string]bool                   `json:"-"`
}

type healthSample struct {
	At                   float64 `json:"at,omitempty"`
	OK                   bool    `json:"ok"`
	PrimaryQualityFailed bool    `json:"primary_quality_failed,omitempty"`
	DelayMS              *int    `json:"delay_ms"`
}

func (item *policyHealthState) UnmarshalJSON(body []byte) error {
	type plain policyHealthState
	var decoded plain
	if err := json.Unmarshal(body, &decoded); err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body, &fields); err != nil {
		return err
	}
	*item = policyHealthState(decoded)
	// Comparisons belong to a confirmed live selection, never a saved snapshot.
	item.LatencyComparisons = nil
	item.WANFallbackActive = false // Restore only after reading the live core.
	// A legacy speed comparison cannot become a latency confirmation on upgrade.
	// Keep availability, history and selected membership.
	for _, key := range []string{"speed_samples_bps", "speed_median_bps", "speed_degradation", "outage_penalty", "optimization_next_at", "optimization_backoff", "optimization_active_ms"} {
		if _, exists := fields[key]; exists {
			clearOptimizationCandidate(item)
			item.OptimizationLastResult = nil
			break
		}
	}
	return nil
}

type dayBucket struct {
	Samples             int   `json:"samples"`
	Successes           int   `json:"successes"`
	Failures            int   `json:"failures"`
	LatencyObservations int   `json:"latency_observations,omitempty"`
	LatencySamples      []int `json:"latency_samples"`
}

type healthStats struct {
	Samples                int      `json:"samples"`
	Successes              int      `json:"successes"`
	Failures               int      `json:"failures"`
	LossPercent            *float64 `json:"loss_percent"`
	AvailabilityPercent    *float64 `json:"availability_percent"`
	MedianMS               *int     `json:"median_ms"`
	P95MS                  *int     `json:"p95_ms"`
	Days                   int      `json:"days,omitempty"`
	LatencySampleCount     int      `json:"latency_sample_count,omitempty"`
	PercentilesApproximate bool     `json:"percentiles_approximate,omitempty"`
}

type serviceHealthStatus struct {
	Selector string `json:"selector"`
	Target   string `json:"target"`
	Allowed  bool   `json:"allowed"`
}

type probeLimits struct {
	Batch                int `json:"batch"`
	Shortlist            int `json:"shortlist"`
	ActiveSeconds        int `json:"active_seconds"`
	BackupSeconds        int `json:"backup_seconds"`
	LivenessSeconds      int `json:"liveness_seconds"`
	FailureRetrySeconds  int `json:"failure_retry_seconds"`
	BlockRecoverySeconds int `json:"block_recovery_seconds"`
}

type qualityThresholds struct {
	SwitchImprovementMS   int `json:"switch_improvement_ms"`
	FailureConfirmations  int `json:"failure_confirmations"`
	RecoveryConfirmations int `json:"recovery_confirmations"`
}

var errProbeSelectorUnavailable = errors.New("Xray probe selector is unavailable")

type probeEvidence struct {
	Warm                 *warmQualityEvidence
	Planning             *planningQualityEvidence
	CPUOverloaded        bool
	QualityUnmeasured    bool
	PrimaryQualityFailed bool
	ObservedAt           time.Time
	QualityStartedAt     time.Time
	QualityWave          uint64
	Deferred             bool
	LocalFailure         bool
	LocalError           error
	OK                   bool
	DelayMS              *int
	Targets              map[string]*int
	// TargetFailures contains only fixed health-target labels and failure classes,
	// never endpoint URLs or response bodies.
	TargetFailures map[string]probeFailureClass
	Failure        probeFailureClass
}

type selectorRuntime interface {
	Reload() (healthPool, bool, error)
	Current(string) (string, error)
	Select(string, string) error
	Probe(string) probeEvidence
	ProbeAvailability(string) probeEvidence
}

type policyReconciliation struct {
	Generation         hotRuntimeGeneration
	CandidateSignature string
	Mode               string
	Selected           string
}

type healthController struct {
	checkpointAt          time.Time
	checkpointFingerprint [32]byte
	checkpointPending     bool
	checkpointNow         func() time.Time
	probeBudget           *healthProbeBudget
	priorityPolicy        string
	opts                  Options
	runtime               selectorRuntime
	warmStarted           map[string]bool
	reconciled            map[string]policyReconciliation
	state                 healthState
	stateLoaded           bool
	preferredSelections   map[string]preferredSelection
	preferredLoaded       bool
	preferredRetryAt      time.Time
	monitorDay            string
	monitorRuntimeAt      time.Time
	historyLimitBytes     int
	regularNext           map[string]time.Time
	livenessAt            map[string]time.Time
	forceLiveness         map[string]bool
	lastSignalAt          map[string]time.Time
	yielded               bool
	transitions           map[string]*policyTransition
	processedPool         healthPool
	processedGeneration   hotRuntimeGeneration
	eventSink             func(healthEvent)
}

func runHealth(ctx context.Context, opts Options) error {
	if err := opts.validatePlanningMode(); err != nil {
		return err
	}
	control, err := newXrayControlClient(opts.XrayAPIServer)
	if err != nil {
		return fmt.Errorf("initialize Xray control API: %w", err)
	}
	defer control.close()
	signals, closeSignals, signalErr := listenXrayFailureSignals(ctx, firstNonEmpty(opts.XrayFailureSocket, opts.PassiveSocket))
	if signalErr != nil {
		log.Printf("agent: Xray failure signals unavailable; periodic health checks remain active: %v", signalErr)
	} else {
		defer closeSignals()
	}
	primary := newXraySelectorRuntime(opts)
	primary.probeContext = ctx
	primary.control = control
	controller := &healthController{
		opts:        opts,
		runtime:     primary,
		warmStarted: make(map[string]bool),
	}
	defer func() {
		if controller.checkpointPending && len(controller.state) > 0 {
			if err := controller.publishState(statePath(opts.StateRoot, "selector-health"), controller.state, time.Now()); err != nil {
				log.Printf("agent: final health checkpoint failed: %v", err)
			}
		}
	}()
	defer func() {
		cleanup, done := context.WithTimeout(context.Background(), 5*time.Second)
		defer done()
		if err := primary.closeOwned(cleanup); err != nil {
			log.Printf("agent: primary probe cleanup pending: %v", err)
		}
		primary.closeCatalog()
		if responsive, ok := controller.runtime.(*responsiveSelectorRuntime); ok {
			for _, lane := range responsive.backgrounds {
				if err := lane.closeOwned(cleanup); err != nil {
					log.Printf("agent: background probe cleanup pending: %v", err)
				}
				lane.closeCatalog()
			}
		}
	}()
	probeBasePort := opts.ProbeBasePort
	if probeBasePort == 0 {
		probeBasePort = 19082
	}
	backgroundOptions := opts
	backgroundOptions.DNSRoutes = nil
	backgroundOptions.ProbeURL = fmt.Sprintf("http://127.0.0.1:%d", probeBasePort+1)
	background := newXraySelectorRuntime(backgroundOptions)
	background.control = control
	background.poolCache = primary.poolCache
	background.probeSelector = "outbound-health-background"
	controller.runtime = &responsiveSelectorRuntime{
		selectorRuntime: primary, background: background, backgrounds: []*xraySelectorRuntime{background}, ctx: ctx,
		laneFactory: func(index int) *xraySelectorRuntime {
			laneOptions := opts
			laneOptions.DNSRoutes = nil
			laneOptions.ProbeURL = fmt.Sprintf("http://127.0.0.1:%d", probeBasePort+index)
			lane := newXraySelectorRuntime(laneOptions)
			lane.control = control
			lane.poolCache = primary.poolCache
			lane.probeSelector = fmt.Sprintf("outbound-health-background-%d", index)
			return lane
		},
		generationPaths: []string{opts.HealthPoolFile, opts.XrayReadyFile, opts.DNSGenerationFile},
		check: func() error {
			if opts.OnProgress != nil {
				opts.OnProgress()
			}
			return controller.checkDuringProbe(time.Now(), primary.pool)
		},
		signals: signals,
		acceptSignal: func(signal xrayFailureSignal) bool {
			return controller.acceptXrayFailureSignal(time.Now(), signal, primary)
		},
	}
	// The daemon starts health only after the core API and pool are ready.
	for {
		if ctx.Err() != nil {
			return nil
		}
		if opts.OnProgress != nil {
			opts.OnProgress()
		}
		tickErr := controller.Tick(time.Now())
		if tickErr != nil {
			if errors.Is(tickErr, errHealthYield) {
				continue
			}
			log.Printf("agent: selector health probe failed safely; keeping previous selector: %v", tickErr)
		} else if err := controller.publishHotRuntimeReady(); err != nil {
			log.Printf("agent: publish hot runtime readiness: %v", err)
		}
		if !controller.waitWithHealthCheckpoint(ctx, controller.nextIntervalAfterTick(tickErr), []string{opts.HealthPoolFile, opts.XrayReadyFile, opts.DNSGenerationFile}, 500*time.Millisecond, signals,
			func(signal xrayFailureSignal) bool {
				return controller.acceptXrayFailureSignal(time.Now(), signal, primary)
			}, opts.OnProgress) {
			return nil
		}
	}
}

func (controller *healthController) nextIntervalAfterTick(tickErr error) time.Duration {
	interval := controller.nextInterval()
	// An error before the first selector readback can leave no per-policy retry
	// scheduled. Retry promptly while the daemon is waiting for startup proof.
	if tickErr != nil && controller.opts.startupInProgress() {
		return min(interval, failureRetryInterval)
	}
	return interval
}

func (controller *healthController) nextInterval() time.Duration {
	return controller.nextIntervalAt(time.Now())
}

func (controller *healthController) nextIntervalAt(now time.Time) time.Duration {
	if controller.yielded {
		return 0
	}
	interval := controller.opts.HealthInterval
	if len(controller.transitions) > 0 && (interval <= 0 || interval > time.Second) {
		interval = time.Second
	}
	busy := controller.opts.BackgroundBusy != nil && controller.opts.BackgroundBusy()
	for id, item := range controller.state {
		if item == nil {
			continue
		}
		qualityReady := !busy && (item.Mode == "best" || primaryDegradationPending(item, item.Selected)) && item.RuntimeConfirmed && item.Selected != "block" && item.AvailabilityFailures[item.Selected] == 0
		if qualityReady && pairContinuationValid(now, item) && (interval <= 0 || interval > time.Second) {
			interval = time.Second
		}
		if next := controller.regularNext[id]; qualityReady && next.After(now) {
			remaining := max(time.Second, next.Sub(now))
			if interval <= 0 || remaining < interval {
				interval = remaining
			}
		}
		liveness := configuredHealthDuration(item.ProbeLimits.LivenessSeconds, activeLivenessInterval)
		failureRetry := configuredHealthDuration(item.ProbeLimits.FailureRetrySeconds, failureRetryInterval)
		blockRecovery := configuredHealthDuration(item.ProbeLimits.BlockRecoverySeconds, outageRetryInterval)
		if item.Selected != "" && item.Selected != "block" && interval > liveness {
			interval = liveness
		}
		if item.Selected == "block" {
			blockInterval := blockRecovery
			eligible := withoutClosedCandidates(strings.Split(item.CandidateSignature, "\n"), item.PreflightClosed)
			if (item.OutageProbePending || (len(eligible) > 0 && blockedRecoveryHasHistory(item))) && failureRetry < blockInterval {
				blockInterval = failureRetry
			}
			if item.OutageProbePending && !item.OutageBatchStartedAt.IsZero() {
				// A completed slow batch already paid the emergency retry interval.
				elapsed := max(now.Sub(item.OutageBatchStartedAt), time.Duration(0))
				blockInterval = min(blockInterval, max(failureRetry-elapsed, time.Duration(0)))
			}
			if interval > blockInterval {
				interval = blockInterval
			}
		} else if item.UnderlayFailure != "" && interval > failureRetry {
			interval = failureRetry
		} else if item.Selected != "block" && item.AvailabilityFailures[item.Selected] > 0 && interval > failureRetry {
			interval = failureRetry
		}
	}
	return interval
}

func configuredHealthDuration(seconds int, fallback time.Duration) time.Duration {
	if seconds <= 0 {
		return fallback
	}
	return time.Duration(seconds) * time.Second
}

// In a blocked route, recheck recently working nodes without waiting for an
// entire failed sweep to age out. Reserve a lane for the oldest eligible node
// so a large subscription cannot starve candidates outside the former pool.
func outageProbeTargets(now time.Time, candidates []string, item *policyHealthState, p effectivePolicySettings) []string {
	result := make([]string, 0, p.batch)
	if cap(result) == 0 {
		return result
	}
	interval := p.blockRecovery
	if item.Selected != "block" {
		interval = minInt(p.backup, p.blockRecovery)
	}
	if item.Selected == "block" && blockedRecoveryHasHistory(item) {
		// Keep recent working paths warm, but give a large emergency batch
		// enough lanes to discover never-tested subscription nodes promptly.
		hotLimit := minInt(cap(result)-1, maxInt(2, cap(result)/3))
		// A one-slot configuration alternates lanes only when an ordinary
		// candidate is due; otherwise the fast lane keeps its whole slot.
		if cap(result) == 1 {
			fairDue := false
			for _, candidate := range candidates {
				if item.LastProbeAt[candidate] == 0 || float64(now.Unix())-item.LastProbeAt[candidate] >= float64(interval) {
					fairDue = true
					break
				}
			}
			if !fairDue || (now.Unix()/int64(maxInt(p.failureRetry, 1)))%2 == 0 {
				hotLimit = 1
			}
		}
		lastWorking := ""
		if item.LastWorkingSelection != nil &&
			item.LastWorkingSelection.CandidateSignature == item.CandidateSignature &&
			item.LastWorkingSelection.Mode == item.Mode {
			lastWorking = item.LastWorkingSelection.Selected
		}
		for len(result) < hotLimit {
			oldest := ""
			for _, candidate := range candidates {
				if (item.LastGoodAt[candidate] <= 0 && candidate != lastWorking) ||
					contains(result, candidate) ||
					float64(now.Unix())-item.LastProbeAt[candidate] < float64(p.failureRetry) {
					continue
				}
				if oldest == "" || item.LastProbeAt[candidate] < item.LastProbeAt[oldest] ||
					(item.LastProbeAt[candidate] == item.LastProbeAt[oldest] && item.LastGoodAt[candidate] > item.LastGoodAt[oldest]) {
					oldest = candidate
				}
			}
			if oldest == "" {
				break
			}
			result = append(result, oldest)
		}
	}
	for len(result) < cap(result) {
		oldest := ""
		for _, candidate := range candidates {
			if contains(result, candidate) ||
				(item.LastProbeAt[candidate] != 0 && float64(now.Unix())-item.LastProbeAt[candidate] < float64(interval)) {
				continue
			}
			if oldest == "" || item.LastProbeAt[candidate] < item.LastProbeAt[oldest] {
				oldest = candidate
			}
		}
		if oldest == "" {
			break
		}
		result = append(result, oldest)
	}
	return result
}

func blockedRecoveryHasHistory(item *policyHealthState) bool {
	return (item.LastWorkingSelection != nil &&
		item.LastWorkingSelection.Mode == item.Mode &&
		item.LastWorkingSelection.CandidateSignature == item.CandidateSignature) || len(item.LastGoodAt) > 0
}

func (controller *healthController) Tick(now time.Time) error {
	controller.yielded = false
	controller.processedGeneration = hotRuntimeGeneration{}
	for _, item := range controller.state {
		if item != nil {
			item.OutageBatchStartedAt = time.Time{}
		}
	}
	pool, runtimeReset, err := controller.runtime.Reload()
	if err != nil {
		return err
	}
	controller.processedPool = pool
	if source, ok := controller.runtime.(hotRuntimeGenerationSource); ok {
		controller.processedGeneration = source.hotRuntimeGeneration()
	}
	if runtimeReset {
		controller.warmStarted = make(map[string]bool)
		controller.reconciled = nil
		controller.regularNext = nil
		controller.livenessAt = nil
	}
	if controller.warmStarted == nil {
		controller.warmStarted = make(map[string]bool)
	}
	if controller.regularNext == nil {
		controller.regularNext = make(map[string]time.Time)
		controller.livenessAt = make(map[string]time.Time)
	}
	stateFile := statePath(controller.opts.StateRoot, "selector-health")
	if !controller.stateLoaded {
		loaded := make(healthState)
		if err := readJSON(stateFile, &loaded); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("read selector health state: %w", err)
		}
		if loaded == nil {
			return errors.New("read selector health state: null state")
		}
		controller.state = loaded
		controller.stateLoaded = true
	}
	controller.historyLimitBytes = historyLimitBytes(pool)
	historyTrimmed := enforceHistoryBudget(controller.state, now, controller.historyLimitBytes)
	if runtimeReset {
		for policyID, item := range controller.state {
			if item == nil {
				continue
			}
			clearOptimizationCandidate(item)
			resetWarmPlanning(item)
			item.qualityPair = nil
			contract, managed := pool.HealthPolicies[policyID]
			if !managed {
				continue
			}
			failures := item.AvailabilityFailures[item.Selected]
			if failures > 0 && failures < policySettings(contract.Policy, contract.Mode).failureThreshold {
				controller.emitHealthEvent(healthEvent{At: now.UTC().Format(time.RFC3339Nano), Event: "probe-suppressed", Policy: policyID, Node: item.Selected, Reason: "runtime-changed"})
				item.AvailabilityFailures[item.Selected] = 0
				delete(item.FailureClass, item.Selected)
				delete(item.AvailabilityOK, item.Selected)
			}
		}
	}
	managed := make(healthState)
	policyIDs := make([]string, 0, len(pool.HealthPolicies))
	for policyID := range pool.HealthPolicies {
		policyIDs = append(policyIDs, policyID)
	}
	sort.Strings(policyIDs)
	controller.beginProbeBudget(pool, policyIDs)
	if err := controller.restoreWarmSelections(now, pool, policyIDs); err != nil {
		return err
	}
	sort.SliceStable(policyIDs, func(i, j int) bool {
		if policyIDs[i] == controller.priorityPolicy || policyIDs[j] == controller.priorityPolicy {
			return policyIDs[i] == controller.priorityPolicy
		}
		urgent := func(id string) bool {
			item := controller.state[id]
			// A policy which has just appeared in the applied contract has no
			// persisted state yet. Run it before routine quality checks for older
			// policies so a newly assigned client does not remain fail-closed while
			// unrelated route lists are being sampled.
			return item == nil || !item.RuntimeConfirmed || item.Selected == "" ||
				item.Selected == "block" || item.AvailabilityFailures[item.Selected] > 0
		}
		if urgent(policyIDs[i]) != urgent(policyIDs[j]) {
			return urgent(policyIDs[i])
		}
		if first, second := pairContinuationValid(now, controller.state[policyIDs[i]]), pairContinuationValid(now, controller.state[policyIDs[j]]); first != second {
			return first
		}
		first, second := controller.probeBudget.DeferredPolicies[policyIDs[i]], controller.probeBudget.DeferredPolicies[policyIDs[j]]
		firstDue := !first.IsZero() && !now.Before(controller.regularNext[policyIDs[i]])
		secondDue := !second.IsZero() && !now.Before(controller.regularNext[policyIDs[j]])
		if firstDue != secondDue {
			return firstDue
		}
		return firstDue && first.Before(second)
	})
	var failures []error
	dirty := historyTrimmed || runtimeReset || len(pool.HealthPolicies) != len(controller.state)
	pairPending := false
	for _, policyID := range policyIDs {
		if policyID == controller.priorityPolicy {
			controller.priorityPolicy = ""
		}
		contract := pool.HealthPolicies[policyID]
		item := controller.state[policyID]
		if item == nil {
			item = newPolicyHealthState()
		}
		controller.state[policyID] = item
		beforeSelected, beforeSwitchAt := item.Selected, item.LastSwitchAt
		beforePair := item.qualityPair
		var err error
		activeFailures := item.AvailabilityFailures[item.Selected]
		confirmingFailure := activeFailures > 0 && activeFailures < policySettings(contract.Policy, contract.Mode).failureThreshold
		reconciled, hasReconciliation := controller.reconciled[policyID]
		reconciliationMatches := hasReconciliation && reconciled == (policyReconciliation{controller.processedGeneration, strings.Join(uniqueCandidates(contract.Candidates), "\n"), contract.Mode, item.Selected})
		confirmedReconciliation := reconciliationMatches && item.RuntimeConfirmed && item.RuntimeSelected == item.Selected
		warmWork := !controller.warmStarted[policyID] && !(confirmingFailure && confirmedReconciliation)
		knownWorking := item.RuntimeConfirmed && item.RuntimeSelected == item.Selected || item.LastWorkingSelection != nil &&
			item.LastWorkingSelection.Selected == item.Selected && item.LastWorkingSelection.Mode == item.Mode &&
			item.LastWorkingSelection.CandidateSignature == item.CandidateSignature
		deferQuality := controller.opts.BackgroundBusy != nil && controller.opts.BackgroundBusy() &&
			activeFailures == 0 && reconciliationMatches && knownWorking
		deferQuality = deferQuality || controller.opts.startupInProgress() && confirmedReconciliation &&
			item.Selected != "" && item.Selected != "block" && activeFailures == 0
		// Finish a pending fast proof before due quality work. A confirmed outage
		// still enters tickPolicy immediately to probe reserves, not the active.
		if controller.transitions[policyID] != nil || warmWork || activeFailures >= policySettings(contract.Policy, contract.Mode).failureThreshold ||
			(!deferQuality && !controller.forceLiveness[policyID] && !confirmingFailure && (pairContinuationValid(now, item) || !now.Before(controller.regularNext[policyID]))) || item.Selected == "block" {
			delete(controller.forceLiveness, policyID)
			delete(controller.probeBudget.DeferredPolicies, policyID)
			err = controller.tickPolicy(now, policyID, contract, item)
			finishedAt := now
			if item.qualityFinishedAt.After(finishedAt) {
				finishedAt = item.qualityFinishedAt
			}
			// A short survey may finish before its responsive callback. Service
			// overdue active liveness without displacing the completed quality work.
			if err == nil && item.RuntimeConfirmed && item.Selected != "" && item.Selected != "block" && item.AvailabilityFailures[item.Selected] == 0 {
				var changed bool
				changed, err = controller.checkActiveAvailability(finishedAt, policyID, contract, item, false)
				dirty = dirty || changed
			}
			if !errors.Is(err, errHealthYield) {
				controller.regularNext[policyID] = finishedAt.Add(controller.remainingProbeInterval(finishedAt, contract, item))
			}
			dirty = true
		} else {
			var changed bool
			changed, err = controller.tickActiveAvailability(now, policyID, contract, item)
			dirty = dirty || changed
		}
		completed := err == nil
		if contract.WANFallbackSelector != "" && completed && item.RuntimeConfirmed {
			if fallback, ok := controller.runtime.(ruleFallbackRuntime); ok {
				var active bool
				var fallbackErr error
				if controller.opts.CoreScope != nil {
					owned, ok := controller.runtime.(interface {
						ReconcileOwnedRuleFallback(string, bool, ownedHealthProof) (bool, error)
					})
					if !ok || item.ownedDecision == nil {
						fallbackErr = errHealthYield
					} else {
						active, fallbackErr = owned.ReconcileOwnedRuleFallback(policyID, item.Selected == "block", *item.ownedDecision)
						if fallbackErr == nil {
							controller.rememberOwnedDecision(policyID, item.Selected, nil)
						}
					}
				} else {
					active, fallbackErr = fallback.ReconcileRuleFallback(policyID, item.Selected == "block")
				}
				dirty = dirty || active != item.WANFallbackActive
				item.WANFallbackActive = active
				if fallbackErr != nil {
					err = fallbackErr
				}
			} else {
				err = errors.New("rule fallback runtime is unavailable")
			}
		}
		if contract.WANFallbackSelector == "" || item.Selected != "block" {
			item.WANFallbackActive = false
		}
		if errors.Is(err, errHealthYield) {
			controller.regularNext[policyID] = time.Time{}
			controller.yielded = true
			dirty = true
			err = nil
		}
		if errors.Is(err, errPolicyTransitionPending) {
			controller.regularNext[policyID] = time.Time{}
			dirty = true
			err = nil
		}
		if err != nil {
			item.WANFallbackActive = false
			item.RuntimeError = err.Error()
			item.RuntimeConfirmed = false
			item.RuntimeObservedAt = time.Now().UTC().Format(time.RFC3339Nano)
			failures = append(failures, fmt.Errorf("policy %s: %w", policyID, err))
			dirty = true
		}
		if item.RuntimeConfirmed && item.Selected != beforeSelected {
			// A later policy can spend a whole probe window on routine work. Publish
			// the confirmed route now, retaining unprocessed but still managed state.
			snapshot := make(healthState, len(policyIDs))
			for _, id := range policyIDs {
				if value := controller.state[id]; value != nil {
					snapshot[id] = value
				}
			}
			if err := controller.publishState(stateFile, snapshot, now); err != nil {
				failures = append(failures, fmt.Errorf("publish policy %s switch: %w", policyID, err))
			}
		}
		if item.RuntimeConfirmed && item.Selected != beforeSelected && item.LastSwitchAt != beforeSwitchAt {
			controller.emitHealthEvent(healthEvent{At: item.LastSwitchAt, Event: "switch", Policy: policyID,
				From: beforeSelected, To: item.Selected, Reason: item.LastSwitchReason,
				Failure:    probeFailureClass(item.FailureClass[beforeSelected]),
				Quality:    switchQualityEvidence(now, item, beforeSelected, item.Selected, item.LastSwitchReason),
				Comparison: switchOptimizationEvidence(item, item.Selected, item.LastSwitchReason)})
		}
		managed[policyID] = item
		pairAt := now
		if item.qualityFinishedAt.After(pairAt) {
			pairAt = item.qualityFinishedAt
		}
		pairPending = item.qualityPair != beforePair && pairContinuationValid(pairAt, item)
		if controller.yielded || pairPending {
			// Consume the next ordinary slot for this pair before another list's
			// slow routine check can expire it. Failure handling still runs first.
			for _, id := range policyIDs {
				if value := controller.state[id]; value != nil {
					managed[id] = value
				}
			}
			break
		}
	}
	if dirty {
		if err := controller.publishRoutineState(stateFile, managed, now); err != nil {
			failures = append(failures, err)
		}
	}
	if !dirty && len(failures) == 0 {
		if err := controller.renewRuntime(stateFile, managed, now); err != nil {
			failures = append(failures, err)
		}
	}
	controller.state = managed
	if len(controller.probeBudget.Used) > 0 && !pairPending {
		controller.probeBudget.Cursor++
	}
	for id := range controller.transitions {
		if _, exists := pool.HealthPolicies[id]; !exists {
			delete(controller.transitions, id)
		}
	}
	for id := range controller.reconciled {
		if _, exists := pool.HealthPolicies[id]; !exists {
			delete(controller.reconciled, id)
		}
	}
	return errors.Join(failures...)
}

func (controller *healthController) regularInterval(contract healthPolicyContract) time.Duration {
	p := policySettings(contract.Policy, contract.Mode)
	qualityInterval := time.Duration(p.active) * time.Second
	if controller.opts.HealthInterval <= 0 || qualityInterval < controller.opts.HealthInterval {
		return qualityInterval
	}
	return controller.opts.HealthInterval
}

func newPolicyHealthState() *policyHealthState {
	return &policyHealthState{
		SampleCadenceSeconds: policySettings(healthPolicy{}, "best").active,
		Failures:             make(map[string]int), AvailabilityFailures: make(map[string]int), Recoveries: make(map[string]int),
		Samples: make(map[string][]healthSample), DailySamples: make(map[string][]healthSample), HistoryDays: make(map[string]map[string]dayBucket),
		LastProbeAt: make(map[string]float64), LastGoodAt: make(map[string]float64),
		FailureClass: make(map[string]string),
	}
}

func (controller *healthController) tickPolicy(now time.Time, policyID string, contract healthPolicyContract, item *policyHealthState) (tickErr error) {
	item.qualityPeer = ""
	item.qualityFinishedAt = now
	item.LatencyComparisons = nil
	item.OutageBatchStartedAt = time.Time{}
	trace := beginHealthStage("policy_tick", "controller", policyID, item.Selected)
	defer func() { trace.finish(tickErr == nil) }()
	ensureHealthMaps(item)
	candidates := uniqueCandidates(contract.Candidates)
	warm := !controller.warmStarted[policyID]
	coldSelection := warm && item.Selected == "" && item.LastWorkingSelection == nil && len(item.Samples) == 0
	// Preserve confirmed legacy history before a transient API error can clear it.
	rememberWorkingSelection(contract, item)
	if contract.Policy.LatencyMeasurement != "" && item.LatencyMeasurement != contract.Policy.LatencyMeasurement {
		item.LatencyMeasurement = contract.Policy.LatencyMeasurement
		item.Samples = make(map[string][]healthSample)
		item.LatestQuality, item.qualityCountedAt = nil, nil
		item.SampleCadenceSeconds = 0
		item.LastProbeAt = make(map[string]float64)
		item.Recoveries = make(map[string]int)
		item.Failures = make(map[string]int)
		item.MedianDelayMS = nil
		item.QualityOK = nil
		clearOptimizationCandidate(item)
		item.OptimizationLastResult = nil
		item.qualityPair, item.displayComparisons = nil, nil
	}
	previousSelected, previousConfirmed := item.RuntimeSelected, item.RuntimeConfirmed
	if len(candidates) == 0 {
		actual, err := controller.currentNode(policyID)
		if err != nil {
			return err
		}
		// Keep an already confirmed empty selector stable, including its rule WAN fallback.
		if actual != "block" || warm {
			if err := controller.selectNode(policyID, "block"); err != nil {
				return err
			}
			actual, err = controller.currentNode(policyID)
			if err != nil {
				return err
			}
		}
		if actual != "block" {
			return errors.New("empty route list is not blocked")
		}
		item.Selected, item.RuntimeSelected, item.RuntimeConfirmed = "block", "block", true
		item.RuntimeError = ""
		item.RuntimeObservedAt = time.Now().UTC().Format(time.RFC3339Nano)
		item.Mode, item.CandidateCount, item.HealthyReserves = contract.Mode, 0, 0
		item.CandidateSignature, item.CandidateLabels, item.CandidateNodes = "", nil, nil
		controller.warmStarted[policyID] = true
		return nil
	}
	p := policySettings(contract.Policy, contract.Mode)
	ensureQualityHistoryCadence(item, p)
	controller.prepareWarmPlanning(contract, item)
	measurement := controller.qualityMeasurementForPolicy(policyID, contract)
	if contract.Mode == "priority" {
		// Priority is the user's complete ordered queue, not a top-N pool.
		p.shortlist = len(candidates)
	}
	groupIndex, groupSelector, groupLabels := candidateGroups(contract.Groups, candidates, contract.Mode)
	signature := strings.Join(candidates, "\n")
	selected := item.Selected
	replacedRemovedActive := false
	actual, actualErr := controller.currentNode(policyID)
	if actualErr != nil {
		item.RuntimeConfirmed = false
		item.RuntimeSelected = ""
		item.RuntimeObservedAt = time.Now().UTC().Format(time.RFC3339Nano)
		return actualErr
	}
	if actual != item.Selected {
		item.activeTimeoutCPUOverloaded = false
	}
	changedOutbounds := invalidateChangedOutboundHealth(item, candidates, contract.Nodes)
	if len(changedOutbounds) > 0 {
		controller.emitHealthEvent(healthEvent{Event: "health-evidence-reset", Policy: policyID,
			Reason: "outbound-changed", Count: len(changedOutbounds)})
		item.LastPreflightAt = 0
		item.PreflightClosed = nil
		item.ScanQueue = uniqueCandidates(append(changedOutbounds, item.ScanQueue...))
	}

	if actual != "" {
		if !contains(candidates, actual) && actual != "block" {
			// A changed eligibility list does not invalidate the running handler.
			// Probe the replacement before withdrawing the working path. Cached
			// reserve quality determines probe order, not present availability.
			replacement, pending, transitionErr := controller.transitionRemovedActive(now, policyID, contract, item, actual, p)
			if transitionErr != nil {
				return transitionErr
			}
			if pending {
				return errPolicyTransitionPending
			}
			if err := controller.selectNode(policyID, replacement); err != nil {
				item.RuntimeConfirmed = false
				item.RuntimeSelected = actual
				item.RuntimeObservedAt = time.Now().UTC().Format(time.RFC3339Nano)
				return err
			}
			selected, actual = replacement, replacement
			replacedRemovedActive = replacement != "block"
			item.Selected = replacement
			item.RuntimeSelected = replacement
			item.RuntimeConfirmed = true
			item.LastSwitchAt = now.UTC().Format(time.RFC3339)
			item.LastSwitchReason = "active-removed"
			delete(controller.transitions, policyID)
		} else {
			delete(controller.transitions, policyID)
			selected = actual
			item.Selected = actual
			item.RuntimeSelected = actual
			item.RuntimeConfirmed = true
		}
	} else {
		item.RuntimeSelected = ""
		item.RuntimeConfirmed = false
	}
	if !contains(candidates, selected) && selected != "block" {
		selected = candidates[0]
	}
	// A parallel transition may finish before a preferred candidate's fresh
	// probe. Do not immediately replace its winner with that candidate's cache.
	if !replacedRemovedActive && contract.Mode == "priority" && item.CandidateSignature != "" && priorityGroupOrderChanged(item.CandidateSignature, candidates, groupIndex) && contains(candidates, selected) {
		for _, candidate := range candidates {
			if candidate == selected {
				break
			}
			if item.AvailabilityOK[candidate] {
				selected = candidate
				item.LastSwitchAt = now.UTC().Format(time.RFC3339)
				item.LastSwitchReason = "priority-order-updated"
				break
			}
		}
	}
	if !controller.warmStarted[policyID] || !item.RuntimeConfirmed || selected != actual {
		if err := controller.selectNode(policyID, selected); err != nil {
			return err
		}
		item.Selected = selected
		item.RuntimeSelected = selected
		item.RuntimeConfirmed = true
	}
	item.RuntimeObservedAt = time.Now().UTC().Format(time.RFC3339Nano)
	item.RuntimeError = ""
	if item.OptimizationCandidate != "" &&
		(contract.Mode != "best" || item.OptimizationBaseline != selected ||
			item.OptimizationCandidate == selected || !contains(candidates, item.OptimizationCandidate)) {
		clearOptimizationCandidate(item)
	}
	if item.CandidateSignature != signature {
		pruneRemovedCandidateHealth(item, candidates)
	}
	labels := make(map[string]string, len(candidates))
	nodes := make(map[string]healthNode, len(candidates))
	for _, candidate := range candidates {
		labels[candidate] = firstNonEmpty(contract.Nodes[candidate].Label, candidate)
		nodes[candidate] = contract.Nodes[candidate]
	}
	item.CandidateLabels = labels
	item.CandidateNodes = nodes
	item.CandidateCount = len(candidates)
	// Publish confirmed membership before quality probes. This is
	// one extra atomic write on startup/change, not another polling cache.
	if !controller.warmStarted[policyID] || !previousConfirmed || previousSelected != item.RuntimeSelected || item.CandidateSignature != signature || len(changedOutbounds) > 0 {
		if err := controller.publishState(statePath(controller.opts.StateRoot, "selector-health"), controller.state, now); err != nil {
			return err
		}
	}
	if item.CandidateSignature != signature {
		item.LastPreflightAt = 0
		item.PreflightClosed = nil
		item.ScanQueue = append([]string(nil), candidates...)
	}
	if item.Mode != "" && item.Mode != contract.Mode {
		clearOptimizationCandidate(item)
	}
	shortlist := workingShortlist(now, selected, candidates, contract.Mode, groupIndex, item, p)
	if controller.reconciled == nil {
		controller.reconciled = make(map[string]policyReconciliation)
	}
	// A canceled warm survey must not repeat slow work before the next fast
	// proof. Persisted confirmation alone cannot establish this startup prefix.
	controller.reconciled[policyID] = policyReconciliation{controller.processedGeneration, signature, contract.Mode, selected}

	probeTargets := []string{}
	emergencySwitched := false
	emergencyAttempted := false
	emergencyReason := ""
	var emergencyBatchStartedAt time.Time
	outage := selected == "block" || item.AvailabilityFailures[selected] >= p.failureThreshold
	if outage && selected != "block" {
		recoveringFromUnderlay := item.UnderlayFailure != ""
		if controller.suppressForUnderlayFailure(now, probeEvidence{Failure: probeFailureTimeout}, item) {
			// Revalidate the shared underlay at the last responsible moment. The
			// active fast lane may have crossed its threshold just as WAN/DNS became
			// unstable; never turn that race into a node hop.
			item.AvailabilityFailures[selected] = 0
			return nil
		}
		if recoveringFromUnderlay {
			// The shared WAN/DNS path has recovered, but the active-node counter
			// still describes the previous common outage. Re-probe the active node
			// before considering a reserve so recovery cannot cause a stale hop.
			item.AvailabilityFailures[selected] = 0
			outage = false
		}
		if outage {
			item.Recoveries[selected] = 0
		}
	}
	if !outage && !emergencySwitched && isPairedPlanningMeasurement(measurement) {
		p.batch = minInt(p.batch, 2)
	}
	if outage {
		emergencyAttempted = true
		emergency := p
		if selected != "block" {
			emergency.backup = minInt(p.backup, p.failureRetry)
		}
		probeTargets = controller.emergencyTargets(now, candidates, item, emergency)
		probeTargets = prioritizeEmergencyReserve(probeTargets,
			knownFreshReserve(now, selected, withoutClosedCandidates(candidates, item.PreflightClosed), contract.Mode, groupIndex, item, p), item.PreflightClosed, p.batch)
	} else if !emergencySwitched {
		if warm {
			probeTargets = append(probeTargets, selected)
			// Confirm the selected path for every profile before spending the
			// startup window surveying additional healthy candidates.
			batch := p.batch
			if controller.opts.startupInProgress() {
				batch = 1
			}
			if batch > 1 {
				for _, candidate := range uniqueCandidates(append(changedOutbounds, candidates...)) {
					if candidate != selected && len(probeTargets) < batch {
						probeTargets = append(probeTargets, candidate)
					}
				}
			}
		} else {
			probeTargets = regularProbeTargets(now, selected, candidates, shortlist, warmPlanningScheduleView(item), p)
		}
	}

	intendedTargets := append([]string(nil), probeTargets...)
	continuingPair := pairContinuationValid(now, item)
	if !outage && !warm && (contract.Mode == "best" || primaryDegradationPending(item, selected)) {
		if len(probeTargets) == 1 && probeTargets[0] == selected {
			oldest := ""
			for _, node := range candidates {
				if node != selected && (oldest == "" || item.LastProbeAt[node] < item.LastProbeAt[oldest]) &&
					float64(now.Unix())-item.LastProbeAt[node] >= float64(p.active) {
					oldest = node
				}
			}
			if oldest != "" {
				intendedTargets = append(intendedTargets, oldest)
			}
		}
		pairSettings := p
		if runtime, ok := controller.runtime.(interface{ qualityProbeParallelism() int }); ok {
			pairSettings.batch = minInt(p.batch, maxInt(1, runtime.qualityProbeParallelism()))
		}
		probeTargets = qualityBatchTargets(now, selected, probeTargets, item, pairSettings, qualityProbeWidth(controller.runtime) > 1)
	}
	if !outage {
		var deferred []string
		atomicPair := contract.Mode == "best" && qualityProbeWidth(controller.runtime) > 1 && len(probeTargets) > 1
		probeTargets, deferred = controller.claimProbeTargets(policyID, contract, probeTargets, atomicPair)
		item.ScanQueue = uniqueCandidates(append(deferred, item.ScanQueue...))
	}
	measured := make(map[string]probeEvidence)
	if outage {
		var emergencySelected string
		var probeErr error
		if len(probeTargets) > 0 {
			emergencyBatchStartedAt = time.Now()
		}
		measured, emergencySelected, probeErr = controller.probeEmergencyCandidates(now, policyID, probeTargets, p)
		if probeErr != nil {
			item.ScanQueue = uniqueCandidates(append(probeTargets, item.ScanQueue...))
			return probeErr
		}
		if emergencySelected != "" {
			emergencySwitched = true
			emergencyReason = "active-unavailable"
			if selected == "block" {
				emergencyReason = "fresh-path-available"
			}
			selected = emergencySelected
			item.Selected = emergencySelected
			item.RuntimeSelected = emergencySelected
			item.RuntimeConfirmed = true
			item.LastSwitchAt = now.UTC().Format(time.RFC3339)
			item.LastSwitchReason = emergencyReason
			outage = false
		}
	}
	if !outage && !emergencySwitched && len(probeTargets) > 1 {
		if _, ok := controller.runtime.(parallelQualityRuntime); ok {
			measured = controller.sharedQualityBatch(policyID, contract, probeTargets)
			if err := controller.takeSharedProbeInterruption(); err != nil {
				item.ScanQueue = uniqueCandidates(append(probeTargets, item.ScanQueue...))
				return err
			}
		}
	}
	deferredQuality := []string{}
	for index := 0; !emergencySwitched && !outage && index < len(probeTargets); index++ {
		candidate := probeTargets[index]
		if _, checked := measured[candidate]; !checked {
			measured[candidate] = controller.sharedQualityProbe(policyID, candidate, contract)
		}
		if err := controller.takeSharedProbeInterruption(); err != nil {
			item.ScanQueue = uniqueCandidates(append(probeTargets, item.ScanQueue...))
			return err
		}
		if measured[candidate].Deferred {
			delete(measured, candidate)
			deferredQuality = append(deferredQuality, candidate)
			item.ScanQueue = uniqueCandidates(append([]string{candidate}, item.ScanQueue...))
			controller.deferSharedProbe(policyID)
			continue
		}
		if measured[candidate].LocalFailure {
			return localProbeError(measured[candidate])
		}
		if candidate == selected {
			item.activeTimeoutCPUOverloaded = !measured[candidate].OK && measured[candidate].CPUOverloaded && measured[candidate].Failure == probeFailureTimeout
		}
		if candidate == selected && !measured[candidate].OK {
			item.FailureClass[selected] = string(measured[candidate].Failure)
			recoveringFromUnderlay := item.UnderlayFailure != ""
			if controller.suppressForUnderlayFailure(now, measured[candidate], item) {
				controller.emitHealthEvent(healthEvent{At: now.UTC().Format(time.RFC3339Nano), Event: "probe-suppressed", Policy: policyID, Node: selected,
					Failure: measured[candidate].Failure, Underlay: item.UnderlayFailure, Targets: probeTargetResults(measured[candidate])})
				item.AvailabilityFailures[selected] = 0
				delete(measured, candidate)
				continue
			}
			if recoveringFromUnderlay && item.UnderlayFailure == "" && measured[candidate].Failure != probeFailureTLS {
				// Match the fast lane: a first path-level failure just after the
				// common underlay recovers may be stale socket evidence.
				controller.emitHealthEvent(healthEvent{At: now.UTC().Format(time.RFC3339Nano), Event: "probe-suppressed", Policy: policyID, Node: selected,
					Failure: measured[candidate].Failure, Reason: "underlay-recovered", Targets: probeTargetResults(measured[candidate])})
				item.AvailabilityFailures[selected] = 0
				delete(measured, candidate)
				continue
			}
			controller.emitHealthEvent(healthEvent{At: now.UTC().Format(time.RFC3339Nano), Event: "probe-failed", Policy: policyID, Node: selected,
				Failure: measured[candidate].Failure, Count: item.AvailabilityFailures[selected] + 1,
				Threshold: startupFailureConfirmationThreshold(measured[candidate], p.failureThreshold, warm), Targets: probeTargetResults(measured[candidate])})
		} else if candidate == selected && measured[candidate].OK && item.AvailabilityFailures[selected] > 0 {
			controller.emitHealthEvent(healthEvent{At: now.UTC().Format(time.RFC3339Nano), Event: "probe-recovered", Policy: policyID, Node: selected,
				Targets: probeTargetResults(measured[candidate])})
		}
		if candidate == selected && !measured[candidate].OK &&
			item.AvailabilityFailures[selected]+1 >= startupFailureConfirmationThreshold(measured[candidate], p.failureThreshold, warm) {
			// Confirmed outage: probe reserves now, not after the backup timer.
			item.Recoveries[selected] = 0
			outage = true
			item.AvailabilityFailures[selected] = p.failureThreshold
			emergency := p
			emergency.backup = minInt(p.backup, p.failureRetry)
			eligibleReserves := make([]string, 0, len(candidates)-1)
			for _, reserve := range candidates {
				if reserve == selected {
					continue
				}
				if evidence, checked := measured[reserve]; checked && !evidence.OK {
					// A failed full probe in this tick is already fresh evidence.
					continue
				}
				eligibleReserves = append(eligibleReserves, reserve)
			}
			reserves := controller.emergencyTargets(now, eligibleReserves, item, emergency)
			reserves = prioritizeEmergencyReserve(reserves,
				knownFreshReserve(now, selected, withoutClosedCandidates(eligibleReserves, item.PreflightClosed), contract.Mode, groupIndex, item, p), item.PreflightClosed, p.batch)
			probeTargets = append([]string{selected}, reserves...)
			break
		}
	}
	probeTargets = without(probeTargets, deferredQuality)
	if outage && !emergencySwitched && !emergencyAttempted {
		emergencyAttempted = true
		var emergencySelected string
		var probeErr error
		reserveTargets := without(probeTargets, []string{selected})
		if len(reserveTargets) > 0 {
			emergencyBatchStartedAt = time.Now()
		}
		measuredReserves, selectedReserve, err := controller.probeEmergencyCandidates(now, policyID, reserveTargets, p)
		for candidate, evidence := range measuredReserves {
			measured[candidate] = evidence
		}
		emergencySelected, probeErr = selectedReserve, err
		if probeErr != nil {
			item.ScanQueue = uniqueCandidates(append(probeTargets, item.ScanQueue...))
			return probeErr
		}
		if emergencySelected != "" {
			emergencySwitched = true
			emergencyReason = "active-unavailable"
			selected = emergencySelected
			item.Selected = emergencySelected
			item.RuntimeSelected = emergencySelected
			item.RuntimeConfirmed = true
			item.LastSwitchAt = now.UTC().Format(time.RFC3339)
			item.LastSwitchReason = emergencyReason
			outage = false
		}
	}
	if outage {
		item.ScanQueue = without(item.ScanQueue, probeTargets)
	}
	controller.warmStarted[policyID] = true

	// Commit timestamps with the batch results, never for an interrupted batch.
	freshMeasured := make(map[string]bool, len(measured))
	for candidate, evidence := range measured {
		at := qualityTimestamp(now, evidence)
		item.LastProbeAt[candidate] = max(item.LastProbeAt[candidate], at)
		if evidence.OK {
			item.LastGoodAt[candidate] = max(item.LastGoodAt[candidate], at)
		}
		freshMeasured[candidate] = !unconfirmedCPUTimeout(evidence) && freshQualityEvidence(item, candidate, at)
	}

	for candidate, evidence := range measured {
		if evidence.QualityUnmeasured {
			evidence.DelayMS = nil
			measured[candidate] = evidence
		}
	}
	updateHistories(item, candidates, measured, now)
	enforceHistoryBudget(controller.state, now, controller.historyLimitBytes)
	dailyStats := make(map[string]healthStats)
	period7 := make(map[string]healthStats)
	period30 := make(map[string]healthStats)
	for _, candidate := range candidates {
		dailyStats[candidate] = summarizeDays(item.HistoryDays[candidate], 1, now)
		period7[candidate] = summarizeDays(item.HistoryDays[candidate], 7, now)
		period30[candidate] = summarizeDays(item.HistoryDays[candidate], historyRetentionDays, now)
	}

	qualityOK := make(map[string]bool)
	availabilityOK := make(map[string]bool)
	losses := make(map[string]float64)
	medians := make(map[string]*int)
	for _, candidate := range candidates {
		samples := append([]healthSample(nil), item.Samples[candidate]...)
		qualityRecorded := freshMeasured[candidate]
		if evidence, ok := measured[candidate]; ok && qualityRecorded &&
			(!evidence.OK || evidence.PrimaryQualityFailed || evidence.DelayMS != nil && !evidence.QualityUnmeasured) {
			sample := healthSample{At: qualityTimestamp(now, evidence), OK: evidence.OK, DelayMS: evidence.DelayMS, PrimaryQualityFailed: evidence.PrimaryQualityFailed}
			rememberQualityObservation(item, candidate, sample)
			if contract.Mode == "best" {
				samples = appendQualityHistory(qualityEvaluationTime(now, measured), samples, sample, p)
			} else {
				samples = []healthSample{sample}
			}
		}
		if contract.Mode == "best" {
			samples = cadenceQualitySamples(qualityEvaluationTime(now, measured), samples, p)
		}
		item.Samples[candidate] = samples
		failed := 0
		delays := []int{}
		for _, sample := range samples {
			if !sample.OK {
				failed++
			} else if sample.DelayMS != nil {
				delays = append(delays, *sample.DelayMS)
			}
		}
		loss := 100.0
		if len(samples) > 0 {
			loss = float64(failed) * 100 / float64(len(samples))
		}
		losses[candidate] = roundOne(loss)
		typical := recentQualityMedian(qualityEvaluationTime(now, measured), samples, p)
		medians[candidate] = typical
		latest := latestQualityObservation(item, candidate)
		latestAge := float64(qualityEvaluationTime(now, measured).UnixNano())/1e9 - latest.At
		hasLatest := latest.At > 0 && latestAge >= 0 && latestAge <= planningHistoryWindow(p)
		qualityOK[candidate] = hasLatest && latest.OK && !latest.PrimaryQualityFailed && latest.DelayMS != nil
		if hasLatest {
			if latest.OK {
				losses[candidate] = 0
			} else {
				losses[candidate] = 100
			}
		}
		if evidence, ok := measured[candidate]; ok && qualityRecorded {
			if evidence.OK {
				delete(item.FailureClass, candidate)
				if candidate == selected {
					clearUnderlayFailure(item)
				}
			} else {
				item.FailureClass[candidate] = string(evidence.Failure)
			}
			// Count independent bad probes. A good current response clears
			// the pending degradation streak; history never controls selection.
			probeQuality := evidence.OK && evidence.DelayMS != nil && !evidence.QualityUnmeasured
			if probeQuality && qualityRecorded || !probeQuality && evidence.OK && !evidence.PrimaryQualityFailed {
				item.Failures[candidate] = 0
			} else if qualityRecorded {
				item.Failures[candidate]++
			}
			if evidence.OK {
				item.AvailabilityFailures[candidate] = 0
			} else {
				threshold := startupFailureConfirmationThreshold(evidence, p.failureThreshold, warm && candidate == selected)
				item.AvailabilityFailures[candidate]++
				if item.AvailabilityFailures[candidate] >= threshold {
					item.AvailabilityFailures[candidate] = p.failureThreshold
				}
			}
			if evidence.OK && evidence.DelayMS == nil {
				// Availability is not a new confirmation of primary-origin quality.
				item.Recoveries[candidate] = 0
			} else if probeQuality {
				if qualityRecorded {
					item.Recoveries[candidate]++
				}
			} else {
				item.Recoveries[candidate] = 0
			}
		}
		anySuccess := hasLatest && latest.OK
		if hasLatest {
			availabilityOK[candidate] = anySuccess && item.AvailabilityFailures[candidate] < p.failureThreshold
		}
		if evidence, ok := measured[candidate]; ok && evidence.OK {
			availabilityOK[candidate] = true
		}
		// Give newly discovered good candidates enough independent quality
		// samples to qualify without waiting for another full-scan interval.
		if evidence, ok := measured[candidate]; ok && evidence.OK && item.Recoveries[candidate] > 0 && item.Recoveries[candidate] < p.recoveryThreshold && !contains(item.ScanQueue, candidate) {
			item.ScanQueue = append(item.ScanQueue, candidate)
		}
	}

	evaluationAt := qualityEvaluationTime(now, measured)
	if isPairedPlanningMeasurement(measurement) {
		collectWarmPlanning(evaluationAt, candidates, measured, item, p)
	}
	item.qualityFinishedAt = evaluationAt
	if !outage && !emergencySwitched && !warm && (contract.Mode == "best" || primaryDegradationPending(item, selected)) {
		planQualityContinuation(evaluationAt, selected, intendedTargets, probeTargets, measured, item, continuingPair)
	} else {
		item.qualityPair = nil
	}
	desired, reason := selectDesired(evaluationAt, contract.Mode, selected, candidates, groupIndex, dailyStats, medians, measured, qualityOK, availabilityOK, item, p)
	if reason == "local-cpu-busy" {
		// Reserves were still probed and any fresh success takes precedence. All
		// timeout results during local saturation cannot prove a remote outage.
		// Retain the proxy route, never substitute direct WAN, and retry normally.
		item.AvailabilityFailures[selected] = 0
		availabilityOK[selected] = item.AvailabilityOK[selected]
		item.activeTimeoutCPUOverloaded = false
		controller.emitHealthEvent(healthEvent{At: now.UTC().Format(time.RFC3339Nano), Event: "probe-suppressed", Policy: policyID, Node: selected, Failure: probeFailureTimeout, Reason: reason})
		reason = ""
	}
	if coldSelection && contract.Mode == "best" && !emergencySwitched {
		// Choose the lowest successful first-batch latency, not a tolerated
		// inventory default. Restarts with working history keep their selection.
		best, delay := "", 0
		for _, candidate := range candidates {
			evidence := measured[candidate]
			if evidence.OK && evidence.DelayMS != nil && *evidence.DelayMS > 0 &&
				(best == "" || *evidence.DelayMS < delay) {
				best, delay = candidate, *evidence.DelayMS
			}
		}
		if best != "" && best != selected {
			desired, reason = best, "initial-lowest-latency"
		}
	}
	if emergencySwitched {
		desired, reason = selected, emergencyReason
	} else if replacedRemovedActive && selected != "block" && item.AvailabilityFailures[selected] < p.failureThreshold {
		// Keep a freshly validated membership replacement for this Tick.
		// Later ticks may optimize it normally;
		// a confirmed failure above still retains the ordinary emergency path.
		desired, reason = selected, ""
	}
	var comparison *optimizationComparison
	if contract.Mode == "best" && reason == "meaningfully-faster" {
		comparison = planningComparison(evaluationAt, selected, desired, measured, item, qualityOK[desired], availabilityOK[desired], p)
	} else if contract.Mode == "best" && item.OptimizationCandidate != "" {
		candidate := item.OptimizationCandidate
		comparison = planningComparison(evaluationAt, selected, candidate, measured, item, qualityOK[candidate], availabilityOK[candidate], p)
	}
	desired, reason = gatePlannedOptimization(evaluationAt, selected, desired, reason, comparison, item, p)
	serviceStatus := make(map[string]serviceHealthStatus)
	if contract.Mode == "priority" && len(contract.Policy.CandidateServiceIDs) > 0 {
		desiredGroup := groupSelector[desired]
		blockTag := serviceBlockTag(policyID)
		for _, serviceID := range contract.Policy.CandidateServiceIDs {
			selector := serviceSelectorTag(policyID, serviceID)
			allowed := desired != "block" && contains(contract.Policy.CandidateServiceAccess[desiredGroup], serviceID)
			target := blockTag
			if allowed {
				target = desired
			}
			if err := controller.selectNode(selector, target); err != nil {
				return err
			}
			serviceStatus[serviceID] = serviceHealthStatus{selector, target, allowed}
		}
	}
	if desired != selected {
		if err := controller.selectNode(policyID, desired); err != nil {
			return err
		}
		item.Selected = desired
		item.LastSwitchAt = now.UTC().Format(time.RFC3339)
		if isPlannedOptimization(reason) && comparison != nil {
			item.LastSwitchAt = comparison.At
		}
		item.LastSwitchReason = reason
	} else {
		item.Selected = selected
	}
	item.RuntimeSelected = item.Selected
	item.RuntimeConfirmed = true
	item.RuntimeError = ""
	item.RuntimeObservedAt = time.Now().UTC().Format(time.RFC3339Nano)
	delayMap := make(map[string]*int)
	targetsMap := make(map[string]map[string]*int)
	for _, candidate := range candidates {
		if evidence, ok := measured[candidate]; ok {
			delayMap[candidate] = evidence.DelayMS
			targetsMap[candidate] = evidence.Targets
		} else {
			delayMap[candidate] = nil
		}
	}
	item.DailyStats = dailyStats
	item.PeriodStats = map[string]map[string]healthStats{"24h": dailyStats, "7d": period7, "30d": period30}
	item.DelayMS, item.MedianDelayMS, item.PacketLossPercent = delayMap, medians, losses
	item.QualityOK, item.AvailabilityOK = qualityOK, availabilityOK
	item.LatencyComparisons = currentLatencyComparisons(evaluationAt, item, candidates, p)
	shortlist = workingShortlist(now, item.Selected, candidates, contract.Mode, groupIndex, item, p)
	reserves := len(without(shortlist, []string{item.Selected}))
	item.CandidateLabels, item.CandidateGroups, item.GroupLabels = labels, groupIndex, groupLabels
	item.CandidateServiceStatus = serviceStatus
	item.CandidateSignature, item.Shortlist = signature, shortlist
	item.ProbedCandidates, item.HTTPSProbeTargets = probeTargets, targetsMap
	item.Mode, item.CandidateCount, item.HealthyReserves = contract.Mode, len(candidates), reserves
	item.ProbeLimits = probeLimits{
		Batch: p.batch, Shortlist: p.shortlist, ActiveSeconds: p.active,
		BackupSeconds:   p.backup,
		LivenessSeconds: p.liveness, FailureRetrySeconds: p.failureRetry,
		BlockRecoverySeconds: p.blockRecovery,
	}
	// Keep draining eligible, untested candidates at the emergency interval.
	// The cheaper block recovery interval applies after that sweep is exhausted.
	item.OutageProbePending = item.Selected == "block" && len(outageProbeTargets(now, withoutClosedCandidates(candidates, item.PreflightClosed), item, p)) > 0
	if item.OutageProbePending && len(measured) > 0 {
		item.OutageBatchStartedAt = emergencyBatchStartedAt
	}
	item.QualityThresholds = qualityThresholds{SwitchImprovementMS: p.improvement, FailureConfirmations: p.failureThreshold, RecoveryConfirmations: p.recoveryThreshold}
	item.CheckedAt = evaluationAt.UTC().Format(time.RFC3339Nano)
	rememberWorkingSelection(contract, item)
	return nil
}
