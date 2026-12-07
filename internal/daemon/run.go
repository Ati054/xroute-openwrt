package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/agentport"
	"github.com/Ati054/xroute-openwrt/internal/capture"
	"github.com/Ati054/xroute-openwrt/internal/catalog"
	"github.com/Ati054/xroute-openwrt/internal/connectioncatalog"
	"github.com/Ati054/xroute-openwrt/internal/connectiongraph"
	"github.com/Ati054/xroute-openwrt/internal/dnsproxy"
	"github.com/Ati054/xroute-openwrt/internal/dnsroute"
	"github.com/Ati054/xroute-openwrt/internal/generation"
	"github.com/Ati054/xroute-openwrt/internal/refresh"
	"github.com/Ati054/xroute-openwrt/internal/resources"
	"github.com/Ati054/xroute-openwrt/internal/rulesets"
	"github.com/Ati054/xroute-openwrt/internal/settings"
	"github.com/Ati054/xroute-openwrt/internal/sip003"
	"github.com/Ati054/xroute-openwrt/internal/subscription"
	"github.com/Ati054/xroute-openwrt/internal/xray"
	"github.com/xtls/xray-core/proxy/freedom"
)

type Paths struct {
	DataRoot                string
	RunRoot                 string
	Binary                  string
	recoveringConfiguration bool
	routeApplyRevision      settings.RouteApplyRevision
}

func (paths Paths) WithRouteApplyRevision(revision settings.RouteApplyRevision) Paths {
	paths.routeApplyRevision = revision
	return paths
}

func DefaultPaths() Paths {
	return Paths{DataRoot: "/etc/resproxy", RunRoot: "/var/run/resproxy", Binary: "/usr/libexec/resproxy/xray"}
}

func Run(ctx context.Context, config settings.Config, paths Paths) (runErr error) {
	if !config.Enabled {
		return errors.New("service is disabled in UCI")
	}
	controllerLock, err := acquireController(paths)
	if err != nil {
		return err
	}
	defer controllerLock.Close()
	graphMonitorPath := filepath.Join(paths.RunRoot, "health-state", graphMonitorFile)
	_ = os.Remove(graphMonitorPath)
	phase := "startup"
	parentCtx := ctx
	ctx, cancelCause := context.WithCancelCause(ctx)
	cancelRun := func() { cancelCause(context.Canceled) }
	defer cancelRun()
	instance := os.Getenv("RESPROXY_PROCD_INSTANCE")
	setStartupLease := func(seconds int) {
		if instance != "gateway" {
			return
		}
		lease, cancel := context.WithTimeout(ctx, 5*time.Second)
		err := setProcdWatchdog(lease, instance, seconds)
		cancel()
		if err != nil && ctx.Err() == nil {
			log.Printf("resproxy: could not renew the startup watchdog lease: %v", err)
		}
	}
	// procd retains the shorter runtime timeout when it respawns an
	// instance. Restore the bounded startup lease in every new process.
	setStartupLease(procdStartupWatchdogSeconds)
	const startupBudget = 120 * time.Second
	startupTimer := time.AfterFunc(startupBudget, func() { cancelCause(errors.New("service startup exceeded its deadline")) })
	defer startupTimer.Stop()
	recoverCapture := true
	defer func() {
		if config.RouteEnabled && recoverCapture {
			if parentCtx.Err() != nil && !plannedStop(paths) {
				runErr = errors.Join(runErr, parentCtx.Err())
			}
			runErr = recoverServiceFailure(paths, runErr, func() error {
				return errors.Join(context.Cause(ctx), rollbackStartupNetwork(paths, phase))
			})
		}
	}()
	planningMode, err := configuredURLTestPlanningMode(config.URLTestPlanningMode)
	if err != nil {
		return err
	}
	catalogLock, err := acquireCatalog(paths)
	if err != nil {
		return err
	}
	defer catalogLock.Close()
	store := generation.Store{Root: paths.DataRoot, MetadataRoot: paths.RunRoot, ConnectionOpenCache: &connectioncatalog.OpenCache{}}
	graphState, config, graphBase, graphPublication, err := prepareGraphStartup(ctx, store, config, paths)
	if err != nil {
		return fmt.Errorf("restore subscription graph: %w", err)
	}
	if graphPublication != nil {
		defer graphPublication.Close()
	}
	graphManaged := graphState != nil
	var activeGraph atomic.Pointer[xray.BaseConfig]
	if graphManaged {
		activeGraph.Store(&graphBase)
		defer graphState.Close()
	}
	if err := config.Base.Validate(); err != nil {
		return err
	}
	intent, err := captureIntentWithHistory(config, paths)
	if err != nil {
		return fmt.Errorf("read acknowledged routing intent: %w", err)
	}
	if config.RouteEnabled && !intent {
		if info, err := os.Stat(filepath.Join(paths.RunRoot, "firewall.nft")); err == nil && info.Size() > 0 || ProtectionActive(paths) || CrashFallbackActive(paths) {
			if err := ReleaseCapture(paths); err != nil {
				return err
			}
		}
		return errors.New("add a subscription and a route list before enabling LAN routing")
	}
	if config.RouteEnabled {
		// The first valid setup needs a recovery contract before capture. Keep
		// an existing acknowledged contract until this attempt is fully ready.
		_, readErr := ReadCaptureRecovery(paths)
		initial := errors.Is(readErr, os.ErrNotExist)
		if readErr != nil && !initial {
			return fmt.Errorf("read recovery policy: %w", readErr)
		}
		if err := checkCaptureFlowOffload(ctx); err != nil {
			// A refused first activation has no LAN or DNS state to roll back.
			// Existing installations still recover their acknowledged policy.
			recoverCapture = !initial || startupNetworkOwned(paths)
			return err
		}
		if initial {
			if err := saveCaptureRecovery(paths, config); err != nil {
				return fmt.Errorf("save initial recovery policy: %w", err)
			}
		}
		if err := requireCaptureCompatibility(ctx); err != nil {
			return err
		}
		if err := withCaptureLifecycle(ctx, paths, func() error {
			return prepareBridgeNetfilter(paths, bridgeSysctlRoot, config.Capture.IPv6Mode == "proxy")
		}); err != nil {
			return fmt.Errorf("prepare bridge netfilter for LAN capture: %w", err)
		}
	}
	if config.RouteEnabled && !ProtectionActive(paths) {
		if err := protectCapture(ctx, config, paths, capturePreflightAlreadyChecked, "bootstrap"); err != nil {
			return fmt.Errorf("protect LAN before startup: %w", err)
		}
	}
	if err := os.MkdirAll(paths.RunRoot, 0o700); err != nil {
		return err
	}
	if err := os.MkdirAll(paths.DataRoot, 0o700); err != nil {
		return err
	}
	// Recover an interrupted takeover before constructing a new DNS path.
	if err := RestoreManagedDNS(paths); err != nil {
		return fmt.Errorf("restore managed DNS: %w", err)
	}
	if err := rejectOtherXray(); err != nil {
		return err
	}
	rulesetSnapshot, compactedSnapshot := loadRulesetSnapshot(paths), false
	if !paths.recoveringConfiguration {
		rulesetSnapshot, compactedSnapshot, err = compactRulesetSnapshot(rulesetSnapshot, filepath.Join(paths.DataRoot, "geoip-assets"))
		if err != nil {
			return fmt.Errorf("prepare shared domain assets: %w", err)
		}
	}
	// Reset a stale request before publishing daemon.pid, so a request accepted
	// during startup cannot be erased by the background worker starting later.
	_ = os.Remove(filepath.Join(paths.RunRoot, "rulesets-refresh.request"))
	publishRulesetProgress(paths, initialRulesetProgress(config, rulesetSnapshot))
	routingBase := graphBase
	if !graphManaged {
		routingBase, err = runtimeRoutingBase(config, rulesetSnapshot, filepath.Join(paths.DataRoot, "geoip-assets"), paths.recoveringConfiguration)
		if err != nil {
			return err
		}
	}
	coreStartupBudget := xray.StartupTimeout(routingBase)
	if coreStartupBudget > 20*time.Second && startupTimer.Stop() {
		// Compiling a large ruleset must not consume the time reserved for
		// confirming the routes, DNS and capture after the core starts.
		deadline := coreStartupBudget + startupBudget
		startupTimer.Reset(deadline)
		if seconds := int(deadline/time.Second) + 15; seconds > procdStartupWatchdogSeconds {
			setStartupLease(seconds)
		}
	}
	if err := retainGeoIPAssets(paths, routingBase); err != nil {
		return err
	}
	base, err := xray.RenderBase(routingBase)
	if err != nil {
		return err
	}
	basePath := filepath.Join(paths.RunRoot, "xray.json")
	if err := os.WriteFile(basePath, base, 0o600); err != nil {
		return err
	}
	passiveSocket := filepath.Join(paths.RunRoot, "passive-failures.sock")
	vpnDNSPath := filepath.Join(paths.RunRoot, "system-vpn-dns")
	if err := replaceRuntimeValue(vpnDNSPath, []byte(config.DNSProxyURL)); err != nil {
		return fmt.Errorf("publish XRoute DNS for VPN: %w", err)
	}
	defer os.Remove(vpnDNSPath)
	if CoreExecutionMode == "embedded" {
		freedom.SetXRouteInterfaceDNSResolver(dnsproxy.NewSystemVPNResolver(vpnDNSPath).LookupIP)
		defer freedom.SetXRouteInterfaceDNSResolver(nil)
	}
	for key, value := range map[string]string{"RESPROXY_HEALTH_SOCKET": passiveSocket, "SB_XRAY_FAILURE_SOCKET": passiveSocket, "XRAY_LOCATION_ASSET": filepath.Join(paths.DataRoot, "geoip-assets"), dnsproxy.SystemVPNDNSFile: vpnDNSPath} {
		if err := os.Setenv(key, value); err != nil {
			return err
		}
	}
	// Retained history is not proof that a newly started core serves its routes.
	if err := agentport.InvalidateRuntimeHealth(filepath.Join(paths.RunRoot, "health-state")); err != nil {
		return fmt.Errorf("invalidate previous runtime health: %w", err)
	}
	if err := os.Remove(filepath.Join(paths.RunRoot, "hot-ready.json")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	packageProxyReady := filepath.Join(paths.RunRoot, "package-proxy.ready")
	if err := os.Remove(packageProxyReady); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	engine, err := startCore(CoreExecutionMode, base, basePath, paths.Binary, fmt.Sprintf("127.0.0.1:%d", config.Base.APIPort))
	if err != nil {
		return fmt.Errorf("start Xray (%s): %w", CoreExecutionMode, err)
	}
	supervisor := newSupervisedCore(engine)
	dnsSelectors := make([]string, 0, 2*len(config.Policies))
	selectors := make([]string, 0, len(config.Policies))
	for _, policy := range config.Policies {
		selectors = append(selectors, "resproxy-"+policy.ID)
		dnsSelectors = append(dnsSelectors, "resproxy-"+policy.ID, xray.WANFallbackTag(policy.ID))
	}
	for _, key := range graphProxyKeys(routingBase) {
		dnsSelectors = append(dnsSelectors, key.Selector(connectiongraph.TCPFlow))
	}
	routes := dnsroute.New(dnsSelectors)
	identity, identityErr := dnsroute.ProcessCore(engine.pid)
	if identityErr != nil {
		supervisor.Close()
		return fmt.Errorf("read Xray process identity: %w", identityErr)
	}
	supervisor.routes, supervisor.routeCore = routes, identity
	routes.SetCore(identity)
	restoreDNSOnExit := false
	var plugins *sip003.Manager
	wanDNSChanges := make(chan struct{}, 1)
	defer func() {
		var restore func() error
		if restoreDNSOnExit {
			restore = func() error { return RestoreManagedDNS(paths) }
		}
		if err := closeCoreAndRestoreDNS(supervisor.Close, restore); err != nil {
			log.Printf("resproxy: runtime cleanup failed: %v", err)
		}
		if plugins != nil && supervisor.stopped() {
			plugins.Close()
		}
	}()
	// Cancel slow refresh work immediately if a critical worker or core dies.
	// Workers finish before their core/API are closed.
	plugins = sip003.NewManager()
	manager := xray.NewManager(paths.Binary, fmt.Sprintf("127.0.0.1:%d", config.Base.APIPort), paths.RunRoot)
	manager.LivenessSOCKS = fmt.Sprintf("127.0.0.1:%d", config.Base.SocksPort)
	manager.Run = supervisor.Command
	manager.RouteObserver = supervisor.routeObserver
	if err := waitAPI(ctx, manager, "resproxy-"+config.Base.DefaultPolicy, engine.exited, coreStartupBudget); err != nil {
		return err
	}
	if err := engine.prepareOwnedWithResources(ctx, plugins.AcquireOwned); err != nil {
		return fmt.Errorf("initialize core path ownership: %w", err)
	}
	var policyEpoch atomic.Uint64
	policyEpoch.Store(1)
	policyGeneration := func() string {
		return strconv.FormatUint(policyEpoch.Load(), 10)
	}
	policiesWithFallback := make(map[string]string, len(routingBase.Policies))
	for _, policy := range routingBase.Policies {
		selector := "resproxy-" + policy.ID
		policiesWithFallback[selector] = ""
		if policy.HasWANFallback() {
			policiesWithFallback[selector] = xray.WANFallbackTag(policy.ID)
		}
	}
	manager.CoreScope = supervisor.pathScope
	manager.OwnedPolicy = func(selector string) xray.OwnedPolicyBinding {
		auxiliary, ok := policiesWithFallback[selector]
		if !ok {
			return xray.OwnedPolicyBinding{}
		}
		return xray.OwnedPolicyBinding{Generation: policyGeneration(), Auxiliary: auxiliary}
	}
	// API identity is available now. Fence embedded replacements as well as
	// process replacements before any DNS route is confirmed.
	engine.ownedMu.RLock()
	identity.Incarnation = engine.owned.CoreID()
	supervisor.dnsPaths.Store(engine.owned)
	engine.ownedMu.RUnlock()
	supervisor.routeCore = identity
	routes.SetCore(identity)
	for _, policy := range config.Policies {
		if err := manager.Restore(ctx, "resproxy-"+policy.ID, "block"); err != nil {
			return fmt.Errorf("initialize fail-closed policy %q: %w", policy.ID, err)
		}
	}
	if err := manager.Restore(ctx, xray.RefreshProbeTag, "block"); err != nil {
		return fmt.Errorf("initialize isolated subscription probe: %w", err)
	}
	if graphManaged {
		scope, err := supervisor.pathScope()
		if err != nil {
			return err
		}
		if !paths.recoveringConfiguration {
			candidate, publication, err := prepareStartupGraphPaths(ctx, store, config, graphState, scope, probeGraphPath)
			if err != nil {
				return fmt.Errorf("prepare initial graph paths: %w", err)
			}
			if candidate != nil {
				if graphPublication != nil {
					graphPublication.Close()
				}
				graphState.Close()
				graphState, graphPublication = candidate, publication
				defer candidate.Close()
				defer publication.Close()
			}
		}
		tags, err := restoreGraphRoutes(ctx, scope, graphState, routingBase.DefaultPolicy)
		if err != nil {
			return fmt.Errorf("confirm restored graph paths: %w", err)
		}
		routes.BatchPublisher(identity)(tags)
	}
	readyPath := filepath.Join(paths.RunRoot, "xray-ready")
	if err := os.WriteFile(readyPath, []byte(strconv.Itoa(engine.pid)+"\n"), 0o600); err != nil {
		return err
	}
	defer os.Remove(readyPath)
	poolPath := filepath.Join(paths.RunRoot, "health-pool.json")
	var nodes, graphNodes []catalog.Node
	if graphManaged {
		graphNodes, err = graphState.SelectionNodes(graphSourceIDs(config))
		graphState.Close()
		if err != nil {
			return err
		}
	} else {
		_, nodes, err = store.CurrentMetadata()
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("current subscription generation is invalid: %w", err)
		}
	}
	// A new startup may still fail. Filter its pool without destroying the
	// durable catalog required to recover the last working configuration.
	originalNodes := nodes
	nodes = configuredSourceNodes(nodes, config.Subscriptions)
	if graphManaged {
		publishCatalogSummary(paths.RunRoot, graphNodes)
	} else {
		publishCatalogSummary(paths.RunRoot, nodes)
	}
	if err := agentport.WritePool(poolPath, nodes, config.Policies); err != nil {
		return err
	}
	preferredSelections := filepath.Join(paths.DataRoot, "preferred-selections.json")
	if err := agentport.RestoreColdSelections(filepath.Join(paths.RunRoot, "health-state"), preferredSelections, poolPath); err != nil {
		log.Printf("resproxy: preferred servers could not be restored; using fresh selection: %v", err)
	}
	if !graphManaged {
		if err := store.Prune(3); err != nil {
			log.Printf("resproxy: subscription storage pruning skipped: %v", err)
		}
	}
	var updateDNS func([]dnsproxy.Policy) error
	var stageDNSProfiles func(context.Context, map[string]int, map[int]string) (func(), error)
	var retireDNSProfiles func(map[string]int, map[int]string)
	var prepareDNSResolvers func(context.Context, string, string) (func() error, error)
	var diagnoseDNS func(context.Context, string, string) ([]dnsproxy.DiagnosticReply, error)
	captureDNSPort := 0
	dnsInterop := DNSInterop{RequestedMode: config.DNSMode, EffectiveMode: "off"}
	if config.RouteEnabled {
		var directBootstrap dnsproxy.DirectBootstrap
		dnsConfig := func(mode, bootstrap string) dnsproxy.Config {
			return dnsproxy.Config{
				Routes:          routes,
				PathPinner:      supervisor.dnsPathPinner(),
				TrustLocalRelay: config.Base.ManagedDNSPort != 0,
				Port:            config.DNSPort, ProxyPort: config.Base.HTTPPort, PolicyProxyPorts: dnsProxyPortsFromBase(routingBase),
				ProfilePorts: routingBase.SourceProfileDNSPorts(),
				ProxyURL:     config.DNSProxyURL, DirectURL: config.DNSDirectURL, DirectBootstrapIP: bootstrap, DirectBootstrap: directBootstrap, WANChanges: wanDNSChanges,
				Mode: mode, DefaultPolicy: config.Base.DefaultPolicy, Policies: dnsPoliciesFromBase(routingBase),
				HealthStatePath: filepath.Join(paths.RunRoot, "health-state", "selector-runtime.json"),
				StatusPath:      filepath.Join(paths.RunRoot, "dns-status.json"),
				GenerationPath:  filepath.Join(paths.RunRoot, "dns-generation.json"),
			}
		}
		var preparationDone chan struct{}
		var preparedDNS *dnsproxy.Prepared
		var preparationErr error
		// Preparation is pure: no socket, worker, or system DNS ownership yet.
		// Always join it before leaving this startup attempt, including rollback.
		defer func() {
			if preparationDone != nil {
				<-preparationDone
			}
		}()
		handedOff := false
		directPreflightFailed := false
		directBootstrapIP := ""
		if config.DNSMode != "system" {
			var handoffCandidate bool
			if config.DNSHandoffConfirmed {
				service, inspectErr := activeExternalDNSServiceWithContext(ctx)
				if inspectErr != nil {
					return fmt.Errorf("inspect DNS owner before handoff: %w", inspectErr)
				}
				handoffCandidate = service == "https-dns-proxy"
			}
			if handoffCandidate {
				directBootstrap, err = dnsproxy.PreflightDirect(ctx, config.DNSDirectURL)
				directBootstrapIP = directBootstrap.IP
				if err != nil {
					directPreflightFailed = true
					log.Printf("resproxy: direct WAN DNS preflight failed; https-dns-proxy retained: %v", err)
				} else {
					preparedConfig := dnsConfig(config.DNSMode, directBootstrapIP)
					preparationDone = make(chan struct{})
					go func() {
						preparedDNS, preparationErr = dnsproxy.Prepare(preparedConfig)
						close(preparationDone)
					}()
					handedOff, err = acquireDNSHandoff(dnsHandoffFile(paths), true, httpsDNSProxyOpsWithContext(ctx))
					if err != nil {
						// A failed status probe may have followed a successful stop.
						// Never continue startup with uncertain DNS ownership.
						restoreDNSOnExit = true
						return fmt.Errorf("acquire DNS ownership: %w", err)
					}
				}
			}
		}
		if handedOff {
			restoreDNSOnExit = true
		}

		dnsInterop, err = settleDNSInterop(ctx, config.DNSMode, handedOff, currentDNSFirewallConflict, activeExternalDNSServiceWithContext, func() error { return RestoreDNSHandoff(paths) })
		if err != nil {
			return err
		}
		if directPreflightFailed && dnsInterop.Reason == "https-dns-proxy-running" {
			dnsInterop.Reason = "wan-dns-preflight-failed"
		}
		if dnsInterop.EffectiveMode == "system" && preparationDone != nil {
			<-preparationDone
			preparedDNS = nil
		}
		dnsPort := 0
		if dnsInterop.EffectiveMode != "system" {
			startDNS := func() (func(), func([]dnsproxy.Policy) error, error) {
				if preparationDone != nil {
					<-preparationDone
					if dnsInterop.EffectiveMode == config.DNSMode {
						if preparationErr != nil {
							return nil, nil, preparationErr
						}
						prepareDNSResolvers = preparedDNS.PrepareResolvers
						diagnoseDNS = preparedDNS.Diagnose
						stageDNSProfiles = preparedDNS.StageProfileTopology
						retireDNSProfiles = preparedDNS.RetireProfileTopology
						return preparedDNS.Start(ctx)
					}
				}
				prepared, err := dnsproxy.Prepare(dnsConfig(dnsInterop.EffectiveMode, directBootstrapIP))
				if err != nil {
					return nil, nil, err
				}
				prepareDNSResolvers = prepared.PrepareResolvers
				diagnoseDNS = prepared.Diagnose
				stageDNSProfiles = prepared.StageProfileTopology
				retireDNSProfiles = prepared.RetireProfileTopology
				return prepared.Start(ctx)
			}
			stopDNS, update, err := startDNS()
			preparedDNS = nil
			if err != nil {
				dnsInterop.EffectiveMode = "system"
				dnsInterop.Reason = "listener-failed"
				log.Printf("resproxy: LAN DNS listener unavailable; restoring previous DNS: %v", err)
				if restoreErr := RestoreDNSHandoff(paths); restoreErr != nil {
					return fmt.Errorf("restore previous DNS owner after listener failure: %w", errors.Join(err, restoreErr))
				}
				if retryErr := retryDNSStartupFailure(ctx, "DNS listener timeout", err); retryErr != nil {
					return retryErr
				}
				prepareDNSResolvers = nil
				stageDNSProfiles = nil
				retireDNSProfiles = nil
			} else {
				defer stopDNS()
				updateDNS = update
				dnsPort = config.DNSPort
				if handedOff {
					ops := systemDNSMasqOpsWithContext(ctx)
					ops.LANInterface = config.LANInterface
					ops.rollbackByCaller = true
					err = acquireDNSMasqHandoff(dnsmasqHandoffFile(paths), dnsPort, ops)
					localTakeoverFailed := err != nil
					if err == nil {
						err = verifyRouterDNS(ctx)
					}
					if err != nil {
						log.Printf("resproxy: router DNS takeover failed; restoring previous DNS: %v", err)
						if restoreErr := restoreManagedDNSWithinBudget(paths, dnsOwnerRecoveryBudget, 10*time.Second); restoreErr != nil {
							return fmt.Errorf("restore DNS owners after failed takeover: %w", errors.Join(err, restoreErr))
						}
						// A local UCI/service command timeout is retryable. A slow
						// external resolver during verifyRouterDNS must preserve the
						// working previous resolver and routing instead of core churn.
						if localTakeoverFailed || ctx.Err() != nil {
							if retryErr := retryDNSStartupFailure(ctx, "local router DNS handoff timeout", err); retryErr != nil {
								return retryErr
							}
						}
						dnsInterop.EffectiveMode = "system"
						dnsInterop.Reason = "router-dns-handoff-failed"
						dnsPort = 0
						prepareDNSResolvers = nil
					}
				}
			}
		}
		dnsInterop.HandoffConfirmed = config.DNSHandoffConfirmed
		if dnsInterop.Reason != "" {
			log.Printf("resproxy: DNS coexistence: %s", dnsInterop.Reason)
		}
		if err := publishDNSInterop(paths, dnsInterop); err != nil {
			log.Printf("resproxy: DNS coexistence status unavailable: %v", err)
		}
		captureDNSPort = dnsPort
		defer func() {
			if parentCtx.Err() != nil && plannedStop(paths) {
				log.Printf("resproxy: service stop requested; init will complete LAN/DNS transition")
			}
		}()
	}
	if !config.RouteEnabled {
		if err := publishDNSInterop(paths, dnsInterop); err != nil {
			log.Printf("resproxy: DNS coexistence status unavailable: %v", err)
		}
	}
	defer os.Remove(dnsInteropPath(paths))
	updatesReady := make(chan struct{})
	control := newSubscriptionControl(config)
	control.checkCaptureAdmission = checkCaptureFlowOffload
	control.recoveryMode = paths.recoveringConfiguration
	control.onFatal = cancelCause
	control.readApplyConfig = func(ctx context.Context) (settings.Config, settings.RouteApplyRevision, error) {
		next, revision, err := settings.ReadSystemUCIWithRouteApply(ctx)
		if err != nil {
			return next, revision, err
		}
		// Explicit disablement follows the ordinary stop path. It must not be
		// treated as a request to publish a different live routing policy.
		if base := activeGraph.Load(); base != nil && next.Enabled {
			next.Base.GraphRoutes = base.GraphRoutes
			previous := control.snapshot()
			next = retainGraphPolicySlots(previous, next)
			if candidate, removed := graphDeviceRemoval(previous, next); len(removed) != 0 {
				return candidate, revision, nil
			}
			if len(graphDeviceAddition(previous, next)) != 0 {
				return next, revision, nil
			}
			if !paths.recoveringConfiguration && graphRoutingRequiresRestart(previous, next) {
				return next, revision, ErrRestartRequired
			}
		}
		return next, revision, nil
	}
	control.readConfig = func(ctx context.Context) (settings.Config, error) {
		config, _, err := control.readApplyConfig(ctx)
		return config, err
	}
	control.routeApplyReady = func() bool {
		if ctx.Err() != nil || ConfigurationRecovered(paths) || StartupFailed(paths) || ProtectionActive(paths) || CrashFallbackActive(paths) {
			return false
		}
		scope, err := supervisor.pathScope()
		return err == nil && scope.Err() == nil
	}
	control.wakeRouteApply = func(id string) {
		// A missing, partial or old wake-up file only defers a probe. The
		// status RPC still verifies the current UCI revision and readiness.
		_ = os.WriteFile(filepath.Join(paths.RunRoot, "route-apply-ready"), []byte(id+"\n"), 0600)
	}
	packageProxyChanges := make(chan struct{}, 1)
	control.onApplied = func() {
		policyEpoch.Add(1)
		acknowledgeConfiguration(paths)
		select {
		case packageProxyChanges <- struct{}{}:
		default:
		}
	}
	control.beforeApply = func(requestCtx context.Context) error {
		select {
		case <-updatesReady:
			return nil
		case <-requestCtx.Done():
			return requestCtx.Err()
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	control.persistApplied = func(next settings.Config) error {
		recovery, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		return withCaptureLifecycle(recovery, paths, func() error { return saveAppliedNetwork(paths, next) })
	}
	control.poolNodes = nodes
	control.restoreCapture = func(ctx context.Context, config settings.Config) error {
		return RestoreFirewall(ctx, config, paths)
	}
	if prepareDNSResolvers != nil {
		control.wanChanges = wanDNSChanges
	}
	control.applyReload = func(requestCtx context.Context, previous, next settings.Config) error {
		return control.applyLiveReloadLocked(requestCtx, poolPath, previous, next, func(ctx context.Context, config settings.Config) error {
			return RestoreFirewall(ctx, config, paths)
		})
	}
	reloadRequests, stopReload, err := startReloadServer(ctx, paths, func(request reloadRequest) (reloadResult, bool) {
		if request.operation == "route-apply-status" {
			receipt, err := control.routeApplyStatus(request.ctx, request.routeApplyID, settings.ReadCommittedRouteApply)
			if err != nil {
				return reloadResult{Status: "error", Error: err.Error()}, true
			}
			return reloadResult{Status: "applied", RouteApply: &receipt}, true
		}
		if request.operation != "dns-test" {
			return control.handle(request)
		}
		if diagnoseDNS == nil || dnsInterop.EffectiveMode == "system" {
			return reloadResult{Status: "unavailable"}, true
		}
		reply, err := diagnoseDNS(request.ctx, request.domain, request.source)
		if err != nil {
			return reloadResult{Status: "error", Error: err.Error()}, true
		}
		return reloadResult{Status: "applied", DNS: reply}, true
	})
	if err != nil {
		return fmt.Errorf("start configuration reload: %w", err)
	}
	defer stopReload()
	// Recheck once after the control socket is ready: an interface event during
	// DNS startup may have preceded the hotplug command's ability to connect.
	if config.DNSDirectURL == dnsproxy.WANResolverURL {
		select {
		case wanDNSChanges <- struct{}{}:
		default:
		}
	}
	progress := newHealthProgress()
	startupDone := make(chan struct{})
	supervisor.mu.Lock()
	supervisor.onOOM = func() {
		if body, err := json.Marshal(time.Now().UTC()); err == nil {
			_ = os.WriteFile(filepath.Join(paths.RunRoot, "last-oom.json"), body, 0600)
		}
	}
	supervisor.mu.Unlock()
	healthOptions := agentport.Options{
		DNSRoutes:           routes,
		URLTestPlanningMode: planningMode,
		OnProgress:          progress.mark,
		StartupDone:         startupDone,
		BackgroundBusy:      resources.NewBackgroundBusy(),
		XrayProcessName:     engine.processName, RunXrayCommand: supervisor.Command,
		CoreScope: supervisor.pathScope, PolicyGeneration: policyGeneration,
		StateRoot:               filepath.Join(paths.RunRoot, "health-state"),
		PreferredSelectionsFile: preferredSelections,
		XrayBinary:              paths.Binary, XrayAPIServer: manager.Server,
		XrayReadyFile: readyPath, HealthInterval: 60 * time.Second,
		HealthPoolFile: poolPath, DNSGenerationFile: filepath.Join(paths.RunRoot, "dns-generation.json"), HotRuntimeReadyFile: hotRuntimeReadyPath(paths, dnsInterop),
		PassiveSocket: passiveSocket,
		ProbeURL:      fmt.Sprintf("http://127.0.0.1:%d", config.Base.ProbeBasePort),
		ProbeBasePort: config.Base.ProbeBasePort,
	}
	healthDone := make(chan struct{})
	defer func() { cancelRun(); <-healthDone }()
	go func() {
		defer close(healthDone)
		superviseCritical(ctx, cancelCause, "health controller", func(ctx context.Context) error {
			return agentport.RunHealth(ctx, healthOptions)
		})
	}()
	var background sync.WaitGroup
	background.Add(3)
	go func() { defer background.Done(); monitorResources(ctx, paths, supervisor) }()
	defer func() { cancelRun(); background.Wait() }()
	go func() { defer background.Done(); runGeoIPCleanup(ctx, paths) }()
	// Copy the initial configuration before scheduling the worker: the main
	// refresh loop replaces its own config variable with live snapshots.
	rulesCtx, stopLegacyRules := context.WithCancel(ctx)
	defer stopLegacyRules()
	legacyRulesDone := make(chan struct{})
	go func(initial settings.Config, restoreGraph bool) {
		defer background.Done()
		defer close(legacyRulesDone)
		select {
		case <-rulesCtx.Done():
			return
		case <-updatesReady:
		}
		if paths.recoveringConfiguration || restoreGraph {
			return
		}

		runRulesetUpdatesWithWork(rulesCtx, initial, paths, manager, rulesetSnapshot, routingBase, updateDNS, fetchSelectedRulesets, control.rulesetWorkContext)
	}(config, graphManaged)
	background.Add(2)
	go func() {
		defer background.Done()
		err := supervisor.run(ctx, xray.StartupTimeout(routingBase)+15*time.Second,
			func(check context.Context) error {
				return manager.CheckLiveness(check)
			},
			func() error {
				err := os.Remove(readyPath)
				if errors.Is(err, os.ErrNotExist) {
					err = nil
				}
				return errors.Join(err, replacePackageProxyReady(packageProxyReady, nil))
			},
			func(recovery context.Context) (*runningCore, error) {
				coreLifecycleMu.Lock()
				defer coreLifecycleMu.Unlock()
				current := control.snapshot()
				graph, _, recoveredBase, err := graphStartup(recovery, store, current, paths.recoveringConfiguration)
				if err == nil && graph == nil {
					recoveredBase, err = runtimeRoutingBase(current, loadRulesetSnapshot(paths), filepath.Join(paths.DataRoot, "geoip-assets"), paths.recoveringConfiguration)
				}
				if err != nil {
					return nil, err
				}
				if graph != nil {
					defer graph.Close()
				}
				body, err := xray.RenderBase(recoveredBase)
				if err != nil {
					return nil, err
				}
				if err = os.WriteFile(basePath, body, 0600); err != nil {
					return nil, err
				}
				replacement, err := startCore(CoreExecutionMode, body, basePath, paths.Binary, manager.Server)
				if err != nil {
					return nil, err
				}
				success := false
				defer func() {
					if !success {
						replacement.Close()
					}
				}()
				local := xray.NewManager(paths.Binary, manager.Server, paths.RunRoot)
				local.Run = replacement.Command
				if err = waitAPI(recovery, local, "resproxy-"+current.Base.DefaultPolicy, replacement.exited, xray.StartupTimeout(recoveredBase)); err != nil {
					return nil, err
				}
				if err = replacement.prepareOwnedWithResources(recovery, plugins.AcquireOwned); err != nil {
					return nil, fmt.Errorf("initialize recovered core path ownership: %w", err)
				}
				local.CoreScope = func() (*xray.CoreScope, error) { return replacement.pathScope(recovery) }
				selectors := make([]string, 0, len(current.Policies))
				for _, policy := range current.Policies {
					selectors = append(selectors, "resproxy-"+policy.ID)
				}
				if err = initializeCoreSelectors(recovery, local, selectors); err != nil {
					return nil, err
				}
				if graph != nil {
					scope, err := local.CoreScope()
					if err != nil {
						return nil, err
					}
					replacement.graphRoutes, err = restoreGraphRoutes(recovery, scope, graph, recoveredBase.DefaultPolicy)
					if err != nil {
						return nil, err
					}
				}
				if err = recovery.Err(); err != nil {
					return nil, err
				}
				if err = os.WriteFile(readyPath, []byte(strconv.Itoa(replacement.pid)+"\n"), 0600); err != nil {
					return nil, err
				}
				success = true
				return replacement, nil
			})
		if ctx.Err() == nil {
			cancelCause(err)
		}
	}()
	go func() {
		defer background.Done()
		// The init script grants a separate startup lease. Narrow it only
		// after confirming the routes and publishing the LAN/DNS contract.
		select {
		case <-startupDone:
		case <-ctx.Done():
			return
		}
		watchProcd(ctx, instance, progress, func(ctx context.Context) error {
			if supervisor.Recovering(time.Now()) {
				return nil
			}
			return manager.CheckLiveness(ctx)
		}, func(ctx context.Context) error { return setProcdWatchdog(ctx, instance, procdWatchdogSeconds) })
	}()
	// Recovery must run while initial routes are being confirmed. The supervisor
	// alone consumes child exits; startup waits on its fatal cancellation.
	if !graphManaged {
		if err := waitStartupRoutes(ctx, config, paths, nil, healthDone); err != nil {
			return errors.Join(err, context.Cause(ctx))
		}
	}
	if config.RouteEnabled {
		if err := waitInitialCapture(ctx, func(attempt context.Context) error {
			return withCaptureLifecycle(attempt, paths, func() error {
				if err := setFirewall(attempt, "ready", config.LANInterface, config.Base.TransparentPort, captureDNSPort, config.Capture); err != nil {
					return err
				}
				if err := os.Remove(startupFailureFile(paths)); err != nil && !errors.Is(err, os.ErrNotExist) {
					return err
				}
				if paths.recoveringConfiguration {
					return nil
				}
				if graphPublication != nil {
					if _, err := graphPublication.Publish(attempt); err != nil {
						return err
					}
					graphPublication = nil
				}
				return saveAppliedNetwork(paths, config, routingBase)
			})
		}, 2*time.Second); err != nil {
			return fmt.Errorf("restore recovered LAN capture: %w", err)
		}
	}
	if !startupTimer.Stop() || ctx.Err() != nil {
		return errors.Join(errors.New("service startup did not finish within its lease"), context.Cause(ctx))
	}
	if err := markCrashReadyNow(paths); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(paths.RunRoot, "daemon.pid"), []byte(strconv.Itoa(os.Getpid())+"\n"), 0o600); err != nil {
		return err
	}
	defer os.Remove(filepath.Join(paths.RunRoot, "daemon.pid"))
	phase = "runtime"
	close(startupDone)
	if graphManaged && !paths.recoveringConfiguration {
		if err := store.PruneOfflineCatalog(ctx); err != nil {
			log.Printf("resproxy: offline catalog cleanup deferred: %v", err)
		}
	}
	if !graphManaged {
		if err := refreshResolvedNetwork(ctx, paths, config.Base); err != nil {
			log.Printf("resproxy: could not refresh applied routing recovery snapshot: %v", err)
		}
	}
	if len(originalNodes) != len(nodes) {
		if _, err := retainConfiguredSources(store, originalNodes, config.Subscriptions); err != nil {
			// The confirmed live pool is already filtered. Deferred storage
			// cleanup must not take a working network back down.
			log.Printf("resproxy: deferred removed-source catalog cleanup: %v", err)
		}
	}
	if paths.recoveringConfiguration {
		if err := writeDurableDNSMarker(configurationRecoveryPath(paths), []byte("{\"active\":true}\n")); err != nil {
			return err
		}
	} else {
		if err := os.Remove(configurationRecoveryPath(paths)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := markServiceRecovered(paths); err != nil {
			log.Printf("resproxy: could not save recovered incident status: %v", err)
		}
	}
	if compactedSnapshot {
		if err := rulesets.Save(rulesetSnapshotPath(paths), rulesetSnapshot); err != nil {
			log.Printf("resproxy: domain cache migration not persisted: %v", err)
		}
	}

	service := &refresh.Service{Store: store, Runtime: manager,
		ConfiguredProviders: func() map[string]bool {
			return configuredProviderIDs(control.snapshot().Subscriptions)
		},
		GraphSourceAllowed: func(id string) bool {
			return slices.ContainsFunc(control.snapshot().Subscriptions, func(source settings.Subscription) bool { return source.ID == id })
		},
		GraphTargetsFor: graphTargetsFromState,
		OnRecovery: func(generation string, err error) {
			if err != nil {
				log.Printf("resproxy: subscription publication %s awaiting reconciliation: %v", generation, err)
			} else {
				log.Printf("resproxy: subscription publication %s reconciled", generation)
			}
		},
		AfterSwitch: func(previous, next []catalog.Node) (func() error, error) {
			if err := control.publishPool(poolPath, next); err != nil {
				return nil, err
			}
			return func() error { return control.publishPool(poolPath, previous) }, nil
		},
	}
	if graphManaged {
		service.GraphTargets = deriveGraphPolicyPools(config)
	}
	graphRuleEdits := make(chan settings.Config, 1)
	control.applyDerivedGraph = func(ctx context.Context, previous settings.Config, candidate *settings.Config) (bool, error) {
		next := *candidate
		base := activeGraph.Load()
		if base == nil {
			return false, nil
		}
		publishLayout := func(applied settings.Config, resolved xray.BaseConfig) {
			*candidate = applied
			activeGraph.Store(&resolved)
			select {
			case <-graphRuleEdits:
			default:
			}
			graphRuleEdits <- applied
		}
		if len(graphDeviceAddition(previous, next)) != 0 {
			var head generation.StateHead
			var err error
			for attempt := 0; attempt < 2; attempt++ {
				head, err = supervisor.applyGraphDeviceAddition(ctx, service, manager, paths, next, policyEpoch.Load(),
					graphProfileDNS{policies: updateDNS, stage: stageDNSProfiles}, probeGraphPath, publishLayout)
				if !errors.Is(err, generation.ErrStateConflict) {
					break
				}
			}
			if err != nil && head.StateID() != "" {
				cancelCause(err)
			}
			return true, err
		}
		if graphRulesOnly(previous, next) {
			var head generation.StateHead
			var err error
			for attempt := 0; attempt < 2; attempt++ {
				head, err = supervisor.applyGraphRuleEdit(ctx, service, manager, paths, next, policyEpoch.Load(), updateDNS,
					publishLayout)
				if !errors.Is(err, generation.ErrStateConflict) {
					break
				}
			}
			if err != nil && head.StateID() != "" {
				cancelCause(err)
			}
			return true, err
		}
		if _, removed := graphDeviceRemoval(previous, next); len(removed) != 0 {
			var head generation.StateHead
			var err error
			for attempt := 0; attempt < 2; attempt++ {
				head, err = supervisor.applyGraphDeviceRemoval(ctx, service, manager, paths, next, graphProfileDNS{policies: updateDNS, retire: retireDNSProfiles},
					func(resolved xray.BaseConfig) {
						control.mu.Lock()
						defer control.mu.Unlock()
						activeGraph.Store(&resolved)
						control.setConfigLocked(next)
					}, cancelCause)
				if !errors.Is(err, generation.ErrStateConflict) {
					break
				}
			}
			if err != nil && head.StateID() != "" {
				cancelCause(err)
			}
			return true, err
		}
		if graphResolverSettingsOnly(previous, next) {
			head, err := supervisor.applyGraphResolvers(ctx, service, next, func(ctx context.Context, proxy, direct string) (func() error, error) {
				apply := func() error { return nil }
				if next.DNSMode != "system" {
					if prepareDNSResolvers == nil {
						return nil, errors.New("managed DNS listener is unavailable")
					}
					var err error
					apply, err = prepareDNSResolvers(ctx, proxy, direct)
					if err != nil {
						return nil, err
					}
				}
				return func() error {
					if err := apply(); err != nil {
						return err
					}
					return replaceRuntimeValue(vpnDNSPath, []byte(proxy))
				}, nil
			})
			if err != nil && head.StateID() != "" {
				cancelCause(err)
			}
			return true, err
		}
		if !graphDerivedSettingsOnly(previous, next) {
			return false, nil
		}
		epoch := policyEpoch.Load()
		head, err := supervisor.applyGraphDerivedSettings(ctx, service, next, epoch, func() bool {
			return activeGraph.Load() == base && policyEpoch.Load() == epoch
		}, probeGraphPath)
		if err != nil && head.StateID() != "" {
			cancelCause(err)
		}
		if err == nil {
			pruneAcknowledgedGraph(ctx, store)
		}
		return true, err
	}
	packageBase := func() xray.BaseConfig {
		base := control.snapshot().Base
		if resolved := activeGraph.Load(); resolved != nil {
			base.GraphRoutes = resolved.GraphRoutes
		}
		return base
	}
	if config.Base.PackagePolicy != "" {
		// Confirm the startup selection before an awaiting Apply can return.
		if value := readPackageProxyReady(ctx, packageBase(), packageBase, supervisor.pathScope); len(value) != 0 {
			if err := replacePackageProxyReady(packageProxyReady, value); err != nil {
				log.Printf("resproxy: system package proxy readiness unavailable: %v", err)
			}
		}
	}
	background.Add(1)
	go func() {
		defer background.Done()
		watchPackageProxyReady(ctx, packageProxyReady, packageBase, supervisor.pathScope, packageProxyChanges)
	}()
	if !paths.recoveringConfiguration {
		control.applyMu.Lock()
		control.recordRouteApply(paths.routeApplyRevision, true)
		control.applyMu.Unlock()
	}
	close(updatesReady)
	sourceUpdates := newSubscriptionUpdates(paths, config.Subscriptions)
	defer service.Close()
	graphRulesCtx, stopGraphRules := context.WithCancel(ctx)
	defer stopGraphRules()
	var rulesWorkerMu sync.Mutex
	stopRulesWorker := func() {}
	startGraphRules := func(initial settings.Config) {
		if paths.recoveringConfiguration {
			return
		}
		rulesWorkerMu.Lock()
		stopRulesWorker()
		worker, stop := context.WithCancel(graphRulesCtx)
		stopRulesWorker = stop
		rulesWorkerMu.Unlock()
		background.Add(1)
		go func() {
			defer background.Done()
			select {
			case <-worker.Done():
				return
			case <-legacyRulesDone:
			}
			runRulesetUpdatesWithWork(worker, initial, paths, nil, loadRulesetSnapshot(paths), xray.BaseConfig{}, nil,
				fetchSelectedRulesets, control.rulesetWorkContext, func(ctx context.Context, snapshot rulesets.Snapshot) error {
					unlock := control.lockRoutingApply()
					defer unlock()
					if ctx.Err() != nil {
						return ctx.Err()
					}
					head, err := supervisor.applyGraphRulesets(ctx, service, manager, &activeGraph, paths, snapshot, updateDNS)
					if err != nil && head.StateID() != "" {
						cancelCause(err)
					}
					return err
				})
		}()
	}
	if graphManaged {
		startGraphRules(config)
	}
	background.Add(1)
	go func() {
		defer background.Done()
		for {
			select {
			case <-graphRulesCtx.Done():
				return
			case applied := <-graphRuleEdits:
				startGraphRules(applied)
			}
		}
	}()
	retirement := &retirementQueue{}
	sourceState := newSubscriptionRefreshState(config.Subscriptions)
	nextRefresh, etags, probeCursors := sourceState.nextRefresh, sourceState.etags, sourceState.probeCursors
	var requestJob sourceRefreshRequest
	for _, source := range config.Subscriptions {
		nextRefresh[source.ID] = time.Now()
	}
	if len(nodes)+len(graphNodes) > 0 {
		// Give health startup a chance to restore the prior live selection.
		for id := range nextRefresh {
			nextRefresh[id] = nextRefresh[id].Add(10 * time.Second)
		}
	}
	var clock routerClock
	daily := sourceState.daily
	hasDaily := false
	for _, source := range config.Subscriptions {
		hasDaily = hasDaily || source.UpdateMode == "daily"
	}
	clockFailed := false
	background.Add(3)
	go func() {
		defer background.Done()
		if err := service.RunRecovery(ctx); err != nil {
			cancelCause(fmt.Errorf("subscription publication recovery: %w", err))
		}
	}()
	go func() { defer background.Done(); watchPlugins(ctx, plugins, manager) }()
	go func() {
		defer background.Done()
		watchVPNRoutes(ctx, func(ctx context.Context) error {
			return control.restoreAcknowledgedCapture(ctx)
		})
	}()
	background.Add(1)
	go func() {
		defer background.Done()
		defer os.Remove(graphMonitorPath)
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		var monitor graphPoolMonitor
		var view graphMonitorView
		var nextDisplay time.Time
		var rebindVPN bool
		for {
			var now time.Time
			select {
			case <-ctx.Done():
				return
			case <-control.vpnChanges:
				rebindVPN = true
				now = time.Now()
			case now = <-ticker.C:
			}
			// Leave the last confirmed status visible while an interactive
			// reload is using the publication lock and Xray control API.
			if control.foregroundWork.Load() > 0 {
				continue
			}
			base := activeGraph.Load()
			if base == nil {
				continue
			}
			epoch := policyEpoch.Load()
			current := func() bool { return activeGraph.Load() == base && policyEpoch.Load() == epoch }
			if rebindVPN && !paths.recoveringConfiguration {
				work, finish := control.backgroundWorkContext(ctx, false, "graph-vpn-binding")
				err := supervisor.monitorGraphPools(work, service, base.DNSPolicyBasePort, base.ProbeBudget, epoch, current, &monitor, true)
				err = sourceWorkError(work, err)
				finish()
				rebindVPN = errors.Is(err, errManualRefreshPending)
				if err != nil && !rebindVPN && ctx.Err() == nil {
					monitor.nextCheck = time.Time{}
					log.Printf("resproxy: VPN binding will retry: %v", err)
				}
				continue
			}
			checkPools := !paths.recoveringConfiguration && (epoch != monitor.epoch || !now.Before(monitor.nextCheck))
			if checkPools {
				// Publish confirmed paths before any potentially slow health probes.
				nextDisplay = time.Time{}
			}
			if !now.Before(nextDisplay) {
				display, stop := context.WithTimeout(ctx, 3*time.Second)
				if scope, err := supervisor.pathScope(); err == nil {
					_ = view.publish(display, store, scope, &monitor, epoch, graphMonitorPath)
				}
				stop()
				nextDisplay = time.Now().Add(5 * time.Second)
			}
			if checkPools {
				work, finish := control.backgroundWorkContext(ctx, false, "graph-pool-health")
				err := supervisor.monitorGraphPools(work, service, base.DNSPolicyBasePort, base.ProbeBudget, epoch, current, &monitor, false)
				err = sourceWorkError(work, err)
				finish()
				if errors.Is(err, errManualRefreshPending) {
					monitor.nextCheck = time.Time{}
				} else if err != nil && ctx.Err() == nil {
					monitor.nextCheck = time.Now().Add(10 * time.Second)
					log.Printf("resproxy: graph pools will retry: %v", err)
				}
			}
		}
	}()
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	activateGraph := func(enrollment graphEnrollment) {
		stopLegacyRules()
		activeGraph.Store(&enrollment.base)
		graphManaged, graphNodes = true, enrollment.nodes
		config = control.snapshot()
		startGraphRules(config)
		publishCatalogSummary(paths.RunRoot, graphNodes)
	}
	var nextLocalGraphAttempt time.Time
	var preserveLegacyUntil time.Time
	var enrollmentEpoch uint64
	enroll := func(work context.Context, config settings.Config, input *graphImportInput, proxyAvailable bool) (bool, error) {
		epoch := policyEpoch.Load()
		if enrollmentEpoch != epoch {
			enrollmentEpoch = epoch
			preserveLegacyUntil = time.Time{}
		}
		preserve := preserveLegacyUntil.IsZero() || time.Now().Before(preserveLegacyUntil)
		published, err := enrollSourceGraph(work, supervisor, manager, control, service, paths, config, input,
			proxyAvailable, epoch, updateDNS, activateGraph, probeGraphPath, preserve)
		if errors.Is(err, errGraphReplacementUnconfirmed) && preserveLegacyUntil.IsZero() {
			preserveLegacyUntil = time.Now().Add(30 * time.Second)
		}
		return published, err
	}
	inventorySources := graphSourceIDs(config)
refreshLoop:
	for {
		config = control.snapshot()
		if requestJob.source != "" && refreshAcceptance(config.Subscriptions, requestJob.source, requestJob.signature).Status != "applied" {
			if requestJob.ticket != "" {
				current := graphNodes
				if !graphManaged {
					_, current, _ = store.CurrentMetadata()
				}
				attempt := sourceUpdates.begin(requestJob.source, current, requestJob.ticket)
				sourceUpdates.finish(requestJob.source, attempt, current, current, errSubscriptionSettingsChanged)
			}
			requestJob = sourceRefreshRequest{}
		}
		if sources := graphSourceIDs(config); graphManaged && !slices.Equal(sources, inventorySources) {
			current, err := graphInventory(ctx, store, config)
			if err == nil {
				graphNodes, inventorySources = current, sources
				publishCatalogSummary(paths.RunRoot, graphNodes)
			}
		}
		retirement.Receive(service, time.Now())
		hasDaily = sourceState.sync(config.Subscriptions, time.Now())
		var wallNow time.Time
		if hasDaily {
			var clockErr error
			wallNow, clockErr = clock.now(ctx, time.Now())
			if clockErr != nil && !clockFailed {
				log.Printf("resproxy: scheduled subscription updates paused: %v", clockErr)
			}
			clockFailed = clockErr != nil
		}
		for _, source := range config.Subscriptions {
			if requestJob.source == "" {
				// A manual request waits for the current catalog transaction,
				// then runs before the next scheduled source.
				select {
				case requestJob = <-control.refresh:
					continue refreshLoop
				default:
				}
			} else if !matchesRefreshSource(source, requestJob.source) {
				continue
			}
			requested := requestJob.source != ""
			if !requested && control.foregroundWork.Load() > 0 {
				continue
			}
			due := sourceRefreshDue(source, time.Now(), nextRefresh[source.ID], requested)
			if source.UpdateMode == "daily" {
				due = requested || (!wallNow.IsZero() && daily.due(source, wallNow) && !time.Now().Before(nextRefresh[source.ID]))
			}
			if !due {
				continue
			}
			if graphManaged {
				before := graphNodes
				attempt := sourceUpdates.begin(source.ID, before, requestJob.ticket)
				work, finish := control.sourceWorkContext(ctx, requested)
				nextETag, result, err := supervisor.refreshGraphOnce(ctx, work, service, paths, source,
					len(graphNodes) > 0, config.Base.HTTPPort, etags[source.ID], policyEpoch.Load(), nil,
					func() bool { return control.sourceCurrent(source) })
				finish()
				if err != nil && !control.sourceCurrent(source) {
					err = errSubscriptionSettingsChanged
				}
				if errors.Is(err, errManualRefreshPending) {
					sourceUpdates.finish(source.ID, attempt, before, before, err)
					log.Printf("resproxy: automatic subscription %s deferred for interactive work", source.ID)
					continue
				}
				if source.UpdateMode == "daily" && !wallNow.IsZero() {
					daily.attempted(source, wallNow)
				}
				if err == nil && result.Head.StateID() != "" {
					graphNodes, err = graphInventory(ctx, store, config)
					if err == nil {
						publishCatalogSummary(paths.RunRoot, graphNodes)
					} else {
						graphNodes = before
					}
					pruneAcknowledgedGraph(ctx, store)
				}
				sourceUpdates.finish(source.ID, attempt, before, graphNodes, err)
				if err != nil {
					log.Printf("resproxy: subscription %s graph refresh failed: %v", source.ID, err)
					nextRefresh[source.ID] = time.Now().Add(30 * time.Second)
				} else {
					etags[source.ID] = nextETag
					nextRefresh[source.ID] = time.Now().Add(time.Duration(source.UpdateSeconds) * time.Second)
				}
				continue
			}
			if err := retirement.Sweep(ctx, time.Now(), "resproxy-"+config.Base.DefaultPolicy, manager); err != nil {
				log.Printf("resproxy: postponed old outbound retirement: %v", err)
			}
			retirement.Receive(service, time.Now())
			if !retirement.HasCapacity() {
				log.Printf("resproxy: subscription %s refresh postponed: Xray outbound cleanup backlog is full", source.ID)
				if requestJob.ticket != "" {
					_, current, _ := store.CurrentMetadata()
					attempt := sourceUpdates.begin(source.ID, current, requestJob.ticket)
					sourceUpdates.finish(source.ID, attempt, current, current, errors.New("Xray outbound cleanup backlog is full"))
				}
				nextRefresh[source.ID] = time.Now().Add(30 * time.Second)
				continue
			}
			_, before, _ := store.CurrentMetadata()
			attempt := sourceUpdates.begin(source.ID, before, requestJob.ticket)
			cursor := probeCursors[source.ID]
			work, finish := control.sourceWorkContext(ctx, requested)
			newETag, oldTag, err := refreshOnceWithWork(ctx, work, source, config, paths, service, manager, etags[source.ID], &cursor, func() bool { return control.sourceCurrent(source) })
			if err != nil && !control.sourceCurrent(source) {
				err = errSubscriptionSettingsChanged
			}
			if errors.Is(err, errManualRefreshPending) {
				finish()
				sourceUpdates.finish(source.ID, attempt, before, before, err)
				log.Printf("resproxy: automatic subscription %s deferred for interactive work", source.ID)
				continue
			}
			retirement.Receive(service, time.Now())
			var graphInput *graphImportInput
			if errors.As(err, &graphInput) {
				published, graphErr := enroll(work, config, graphInput, len(before) > 0)
				if published {
					finish()
					if source.UpdateMode == "daily" && !wallNow.IsZero() {
						daily.attempted(source, wallNow)
					}
					sourceUpdates.finish(source.ID, attempt, before, graphNodes, graphErr)
					if graphErr != nil {
						return fmt.Errorf("finish graph activation: %w", graphErr)
					}
					etags[source.ID] = newETag
					nextRefresh[source.ID] = time.Now().Add(time.Duration(source.UpdateSeconds) * time.Second)
					log.Printf("resproxy: activated connection graph with %d nodes", len(graphNodes))
					pruneAcknowledgedGraph(ctx, store)
					continue
				}
				err = sourceWorkError(work, graphErr)
				if errors.Is(err, errManualRefreshPending) {
					finish()
					sourceUpdates.finish(source.ID, attempt, before, before, err)
					log.Printf("resproxy: automatic subscription %s deferred for interactive work", source.ID)
					continue
				}
			}
			if source.UpdateMode == "daily" && !wallNow.IsZero() {
				daily.attempted(source, wallNow)
			}
			finish()
			_, after, _ := store.CurrentMetadata()
			sourceUpdates.finish(source.ID, attempt, before, after, err)
			probeCursors[source.ID] = cursor
			if pruneErr := store.Prune(3); pruneErr != nil {
				log.Printf("resproxy: subscription storage pruning skipped: %v", pruneErr)
			}
			if err != nil {
				log.Printf("resproxy: subscription %s refresh failed: %v", source.ID, err)
				nextRefresh[source.ID] = time.Now().Add(30 * time.Second)
			} else {
				etags[source.ID] = newETag
				retirement.Observe(oldTag, time.Now())
				if _, current, currentErr := store.CurrentMetadata(); currentErr == nil {
					log.Printf("resproxy: subscription %s refresh completed; active catalog has %d nodes", source.ID, len(current))
				}
				nextRefresh[source.ID] = time.Now().Add(time.Duration(source.UpdateSeconds) * time.Second)
			}
		}
		requestJob = sourceRefreshRequest{}
		if control.foregroundWork.Load() == 0 && !graphManaged && config.RouteEnabled && !paths.recoveringConfiguration &&
			len(config.SystemVPNs)+len(config.Cascades) > 0 && !time.Now().Before(nextLocalGraphAttempt) {
			_, nodes, _ := store.CurrentMetadata()
			work, finish := control.backgroundWorkContext(ctx, false, "graph-enrollment")
			published, err := enroll(work, config, nil, len(nodes) > 0)
			err = sourceWorkError(work, err)
			finish()
			nextLocalGraphAttempt = time.Now().Add(30 * time.Second)
			if published && err != nil {
				return fmt.Errorf("finish local connection activation: %w", err)
			}
			if errors.Is(err, errManualRefreshPending) {
				nextLocalGraphAttempt = time.Now().Add(2 * time.Second)
			} else if err != nil {
				log.Printf("resproxy: local connection graph activation will retry: %v", err)
			}
		}
		select {
		case <-ctx.Done():
			if parentCtx.Err() != nil {
				return nil
			}
			return context.Cause(ctx)
		case requestJob = <-control.refresh:
		case request := <-reloadRequests:
			if request.operation == "refresh" {
				result := refreshAcceptance(config.Subscriptions, request.source, request.signature)
				if request.ctx.Err() != nil {
					result = reloadResult{Status: "error", Error: "refresh request expired"}
				} else if result.Status == "applied" {
					requestJob = sourceRefreshRequest{request.source, request.signature, request.ticket}
				}
				request.reply <- result
				continue
			}
			result := reloadResult{Status: "error"}
			candidate, reloadErr := control.readConfig(request.ctx)
			if reloadErr == nil {
				_, currentNodes, loadErr := store.CurrentMetadata()
				if errors.Is(loadErr, os.ErrNotExist) {
					loadErr = nil
				}
				reloadErr = loadErr
				if reloadErr == nil {
					if captureOnly(config, candidate) && !reflect.DeepEqual(config.Capture, candidate.Capture) {
						reloadErr = RestoreFirewall(request.ctx, candidate, paths)
					} else {
						reloadErr = applyMonitoringReload(request.ctx, config, candidate, currentNodes, poolPath)
					}
				}
			}
			if reloadErr == nil {
				config = candidate
				control.update(candidate)
				result.Status = "applied"
				log.Printf("resproxy: configuration applied without restarting Xray")
			} else if errors.Is(reloadErr, ErrRestartRequired) {
				result.Status = "restart"
			} else {
				result.Error = reloadErr.Error()
			}
			request.reply <- result
		case <-ticker.C:
			if err := retirement.Sweep(ctx, time.Now(), "resproxy-"+config.Base.DefaultPolicy, manager); err != nil {
				log.Printf("resproxy: postponed old outbound retirement: %v", err)
			}

		}
	}
}

func verifyRouterDNS(ctx context.Context) error {
	resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, "127.0.0.1:53")
	}}
	return waitRouterDNS(ctx, func(checkCtx context.Context) error {
		addresses, err := resolver.LookupNetIP(checkCtx, "ip4", "example.com")
		if err == nil && len(addresses) == 0 {
			err = errors.New("empty DNS response")
		}
		return err
	})
}

// procd can return from dnsmasq restart before the new listener is ready.
// Retry within the existing total deadline, with no delay on a working DNS path.
func waitRouterDNS(ctx context.Context, lookup func(context.Context) error) error {
	checkCtx, cancel := context.WithTimeout(ctx, 7*time.Second)
	defer cancel()
	for {
		if err := checkCtx.Err(); err != nil {
			return err
		}
		err := lookup(checkCtx)
		if err == nil {
			return nil
		}
		timer := time.NewTimer(200 * time.Millisecond)
		select {
		case <-checkCtx.Done():
			timer.Stop()
			return fmt.Errorf("router DNS did not answer through managed WAN path: %w", errors.Join(err, checkCtx.Err()))
		case <-timer.C:
		}
	}
}

func retainConfiguredSources(store generation.Store, nodes []catalog.Node, sources []settings.Subscription) ([]catalog.Node, error) {
	if len(nodes) == 0 {
		return nodes, nil
	}
	retained := configuredSourceNodes(nodes, sources)
	if len(retained) == len(nodes) {
		return nodes, nil
	}
	if len(retained) == 0 {
		if err := store.ClearCurrent(); err != nil {
			return nil, err
		}
	} else {
		id, err := store.Stage(retained)
		if err != nil {
			return nil, err
		}
		if err := store.Publish(id); err != nil {
			return nil, err
		}
	}
	log.Printf("resproxy: removed %d nodes from unconfigured subscription sources", len(nodes)-len(retained))
	return retained, nil
}

func configuredSourceNodes(nodes []catalog.Node, sources []settings.Subscription) []catalog.Node {
	allowed := configuredProviderIDs(sources)
	retained := make([]catalog.Node, 0, len(nodes))
	for _, node := range nodes {
		if allowed[node.ProviderID] {
			retained = append(retained, node)
		}
	}
	return retained
}

func configuredProviderIDs(sources []settings.Subscription) map[string]bool {
	allowed := make(map[string]bool, len(sources))
	for _, source := range sources {
		allowed[source.ID] = true
	}
	return allowed
}

func refreshDue(config settings.Config, now, next time.Time, requested bool) bool {
	return sourceRefreshDue(settings.Subscription{URL: config.SubscriptionURL, UpdateMode: config.UpdateMode}, now, next, requested)
}

func sourceRefreshDue(source settings.Subscription, now, next time.Time, requested bool) bool {
	return (source.URL != "" || source.Kind == "manual" && subscription.InputRef(source.InputRef).Valid()) && (requested || (source.UpdateMode == "automatic" && !now.Before(next)))
}

func setFirewall(ctx context.Context, action, iface string, port, dnsPort int, policy capture.Policy, restoreInput ...[]byte) error {
	arguments := []string{action}
	if action == "apply" || action == "emergency" || action == "guard" || action == "ready" || action == "restore" || action == "recovery" || action == "bootstrap" || action == "transition" {
		arguments = append(arguments, iface, strconv.Itoa(port), strconv.Itoa(dnsPort), policy.IPv6Mode)
		if policy.BlockPing {
			arguments = append(arguments, "--block-ping")
		}
		if policy.ProtocolDNS {
			arguments = append(arguments, "--protocol-dns")
		}
		if len(policy.ClientCIDRs) > 0 {
			arguments = append(arguments, "--clients="+strings.Join(policy.ClientCIDRs, ","))
		}
		if action == "ready" || action == "apply" {
			if len(policy.RetiredPorts) != 0 {
				body, err := json.Marshal(policy.RetiredPorts)
				if err != nil {
					return err
				}
				arguments = append(arguments, "--retired-profile-ports="+string(body))
			}
			if len(policy.SourceScopes) != 0 {
				body, err := json.Marshal(policy.SourceScopes)
				if err != nil {
					return err
				}
				arguments = append(arguments, "--source-scopes="+string(body))
			}
			if policy.OnlyScoped {
				arguments = append(arguments, "--only-scoped")
			}
		}
		arguments = append(arguments, policy.DirectIPs...)
	}
	if len(restoreInput) > 0 {
		if action != "restore" && action != "recovery" && action != "bootstrap" && action != "transition" {
			return errors.New("capture configuration input requires restore action")
		}
		arguments = append(arguments, "--restore-config-stdin")
	}
	command := boundedCommand(ctx, "/usr/libexec/resproxy-firewall", arguments...)
	if len(restoreInput) > 0 {
		command.Stdin = bytes.NewReader(restoreInput[0])
	}
	output, err := command.CombinedOutput()
	if err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("firewall %s: %w", action, ctx.Err())
		}
		return fmt.Errorf("firewall %s: %w: %s", action, err, strings.TrimSpace(string(output)))
	}
	return nil
}

func graphDNSAlias(key xray.GraphRouteKey) string {
	return strings.TrimPrefix(key.Selector(connectiongraph.TCPFlow), "resproxy-")
}

func dnsProxyPortsFromBase(base xray.BaseConfig) map[string]int {
	ports := make(map[string]int, len(base.Policies)+len(base.GraphRoutes))
	for index, policy := range base.Policies {
		ports[policy.ID] = base.PolicyDNSPort(index)
	}
	for _, key := range graphProxyKeys(base) {
		// The existing policy listener authenticates the exact pinned path in
		// the CONNECT header. Graph selectors do not need extra listeners.
		ports[graphDNSAlias(key)] = ports[key.Policy]
	}
	return ports
}

func dnsPoliciesFromBase(base xray.BaseConfig) []dnsproxy.Policy {
	policies := make([]dnsproxy.Policy, 0, len(base.Policies)+len(base.GraphRoutes))
	common, hasCommon := base.CommonPolicy()
	graphAliases := make(map[xray.GraphRouteKey]string, len(base.GraphRoutes))
	for _, key := range base.GraphRoutes {
		alias := graphDNSAlias(key)
		graphAliases[key] = alias
		policies = append(policies, dnsproxy.Policy{ID: alias, EgressPool: true})
	}
	for _, policy := range base.Policies {
		behavior, _ := policy.ProxyOutageBehavior()
		unmatchedWAN := policy.UnmatchedWAN
		commonPolicy := ""
		if policy.DeviceRules {
			commonPolicy = common.ID
		}
		rules := make([]dnsproxy.Rule, 0, len(policy.Rules))
		for _, rule := range policy.Rules {
			// DNS queries do not carry application ports/protocols or inbound tags.
			conditional := rule.Network != "" && rule.Network != "tcp,udp" || len(rule.Protocols)+len(rule.Inbounds) > 0 || rule.Ports != ""
			domains := slices.Concat(rule.Domains, rule.ExternalDomains, rule.CountryDomains, rule.ServiceDomains)
			if policy.UnmatchedWAN && rule.Action == "proxy" {
				// A DNS request cannot predict the resulting connection's IP or sniffed protocol.
				// Keep resolution through the proxy when the rule might protect that connection.
				if len(domains) == 0 || len(rule.CIDRs)+len(rule.ExternalCIDRs)+len(rule.CountryCIDRs) > 0 || rule.CountryGeoIP != "" {
					unmatchedWAN = false
				}
			} else if conditional {
				continue
			}
			outage := rule.OutageAction
			if rule.PoolID != "" && rule.AllowsPoolWAN() {
				outage = "wan"
			}
			dnsRule := dnsproxy.Rule{Action: rule.Action, OutageAction: outage, PoolID: rule.PoolID, FallbackToList: rule.FallbackToList, Domains: domains}
			if alias := graphAliases[xray.GraphRouteKey{Policy: policy.ID, Rule: rule.ID}]; alias != "" && rule.ID != "" {
				dnsRule.GraphPath, dnsRule.PoolID, dnsRule.FallbackToList = alias, "", false
				dnsRule.OutageAction = graphRuleOutage(behavior, rule)
			}
			rules = append(rules, dnsRule)
		}
		if policy.DeviceRules && !hasCommon {
			unmatchedWAN = true
		}
		policies = append(policies, dnsproxy.Policy{
			ProxyOutageAction: behavior, ID: policy.ID, SourceCIDRs: policy.SourceCIDRs, SourceMACs: policy.SourceMACs, EgressPool: policy.EgressPool,
			Rules: rules, GraphPath: graphAliases[xray.GraphRouteKey{Policy: policy.ID}], UnmatchedWAN: unmatchedWAN,
			DefaultPool: policy.DefaultPool, DefaultPoolWAN: policy.DefaultPoolWAN, CommonPolicy: commonPolicy,
			DefaultPoolGraph: graphAliases[xray.GraphRouteKey{Policy: policy.ID, Rule: xray.DefaultPoolRouteID}],
		})
	}
	return policies
}

func refreshOnce(ctx context.Context, source settings.Subscription, config settings.Config, paths Paths, service *refresh.Service, manager *xray.Manager, previousETag string, probeCursor *int, sourceCurrent func() bool) (string, string, error) {
	return refreshOnceWithWork(ctx, ctx, source, config, paths, service, manager, previousETag, probeCursor, sourceCurrent)
}

// Manual requests interrupt background downloads or node probes. Catalog
// publication and rollback retain the independent daemon context.
func refreshOnceWithWork(ctx, work context.Context, source settings.Subscription, config settings.Config, paths Paths, service *refresh.Service, manager *xray.Manager, previousETag string, probeCursor *int, sourceCurrent func() bool) (string, string, error) {
	release, leaseErr := resources.BeginUpdate(work)
	if leaseErr != nil {
		return "", "", sourceWorkError(work, leaseErr)
	}
	defer release()
	_, existing, currentErr := service.Store.CurrentMetadata()
	proxyAvailable := currentErr == nil && len(existing) > 0
	if currentErr != nil || len(existing) == 0 {
		previousETag = ""
	}
	body, etag, unchanged, err := fetchConfiguredSource(work, source, paths, proxyAvailable, config.Base.HTTPPort, previousETag)
	if work.Err() != nil {
		return "", "", sourceWorkError(work, work.Err())
	}
	if sourceCurrent != nil && !sourceCurrent() {
		return "", "", errSubscriptionSettingsChanged
	}
	if err != nil || unchanged {
		return etag, "", err
	}
	if len(config.Cascades)+len(config.SystemVPNs) > 0 {
		return etag, "", &graphImportInput{source: source, body: body, cause: errors.New("local connection paths require the connection graph")}
	}
	chosen := func(nodes []catalog.Node) (string, error) {
		if work.Err() != nil {
			return "", sourceWorkError(work, work.Err())
		}
		if sourceCurrent != nil && !sourceCurrent() {
			return "", errSubscriptionSettingsChanged
		}
		id, err := chooseAfterProbe(work, nodes, existing, config, paths, manager, probeCursor)
		if sourceCurrent != nil && !sourceCurrent() {
			return "", errSubscriptionSettingsChanged
		}
		return id, sourceWorkError(work, err)
	}
	result, err := service.ApplyWithPreparation(ctx, work, source.ID, body, source.MaxNodes, "resproxy-"+config.Base.DefaultPolicy, chosen)
	err = sourceWorkError(work, err)
	if subscription.RequiresConnectionGraph(err) {
		return etag, "", &graphImportInput{source: source, body: body, cause: err}
	}
	if err != nil {
		return "", "", err
	}
	if stats := result.ParseStats; stats.Skipped() > 0 {
		log.Printf("resproxy: subscription %q imported with skipped entries: invalid=%d unsupported=%d limit=%d", source.ID, stats.Invalid, stats.Unsupported, stats.Limited)
	}
	return etag, result.OldTag, nil
}

func fetchPorts(mode string, available bool, proxyPort int) []int {
	switch mode {
	case "direct-only":
		return []int{0}
	case "proxy-only":
		if available {
			return []int{proxyPort}
		}
		return nil
	case "direct-first":
		if available {
			return []int{0, proxyPort}
		}
		return []int{0}
	default:
		if available {
			return []int{proxyPort, 0}
		}
		return []int{0}
	}
}

func activeNode(path, selector string) string {
	body, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	// The health state is trusted local tmpfs data. A small partial decode keeps
	// subscription refresh independent of monitoring details.
	var states map[string]struct {
		Selected string `json:"selected"`
	}
	if json.Unmarshal(body, &states) != nil {
		return ""
	}
	return states[selector].Selected
}

func waitAPI(ctx context.Context, manager *xray.Manager, selector string, exited <-chan error, budget time.Duration) error {
	deadline := time.NewTimer(budget)
	defer deadline.Stop()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		probeCtx, cancel := context.WithTimeout(ctx, time.Second)
		_, err := manager.Current(probeCtx, selector)
		cancel()
		if err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline.C:
			return errors.New("Xray API did not become ready")
		case err := <-exited:
			return fmt.Errorf("Xray exited during startup: %w", err)
		case <-ticker.C:
		}
	}
}

func rejectOtherXray() error {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil // Non-Linux unit-test host.
	}
	for _, entry := range entries {
		if _, err := strconv.Atoi(entry.Name()); err != nil {
			continue
		}
		body, err := os.ReadFile(filepath.Join("/proc", entry.Name(), "comm"))
		if err == nil && strings.TrimSpace(string(body)) == "xray" {
			return errors.New("another Xray process is already running; disable its separate service before enabling resproxy")
		}
	}
	return nil
}

// RestoreFirewall preserves the effective DNS handoff when netifd removes
// TProxy plumbing. A missing handoff record must not enable interception.
func RestoreFirewall(ctx context.Context, config settings.Config, paths Paths) error {
	if !config.Enabled || !config.RouteEnabled {
		return nil
	}
	return withCaptureLifecycle(ctx, paths, func() error { return restoreFirewall(ctx, config, paths) })
}

func restoreFirewall(ctx context.Context, config settings.Config, paths Paths) error {
	if StartupFailed(paths) {
		return applyCaptureRecovery(ctx, paths)
	}
	owner := 0
	if body, err := os.ReadFile(filepath.Join(paths.RunRoot, "daemon.pid")); err == nil && strings.TrimSpace(string(body)) == strconv.Itoa(os.Getpid()) {
		owner = os.Getpid()
	}
	input, err := EncodeCaptureRestore(config, owner)
	if err != nil {
		return err
	}
	if err := setFirewall(ctx, "restore", config.LANInterface, config.Base.TransparentPort, config.DNSPort, config.Capture, input); err != nil {
		return err
	}
	return nil
}

func watchVPNRoutes(ctx context.Context, restore func(context.Context) error) {
	const checkInterval = 15 * time.Second
	tick := time.NewTicker(checkInterval)
	defer tick.Stop()
	fingerprint := func() string {
		inventory := capture.DiscoverVPNEndpoints(ctx)
		if !inventory.Complete {
			return ""
		}
		body, _ := json.Marshal(inventory)
		return string(body)
	}
	previous := fingerprint()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			next := fingerprint()
			if next == "" || next == previous {
				continue
			}
			refreshCtx, cancel := context.WithTimeout(ctx, 35*time.Second)
			err := restore(refreshCtx)
			cancel()
			if err == nil {
				previous = next
				tick.Reset(checkInterval)
			} else if ctx.Err() == nil {
				log.Printf("resproxy: VPN capture exclusions refresh failed: %v", err)
				tick.Reset(2 * checkInterval)
			}
		}
	}
}

func watchPlugins(ctx context.Context, plugins *sip003.Manager, manager *xray.Manager) {
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			if !plugins.HasEntries() {
				continue
			}
			tags, err := manager.Inventory(ctx)
			if err != nil {
				tags = nil
			}
			plugins.Sweep(ctx, tags)
		}
	}
}
