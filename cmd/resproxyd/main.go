package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/agentport"
	"github.com/Ati054/xroute-openwrt/internal/capture"
	"github.com/Ati054/xroute-openwrt/internal/daemon"
	"github.com/Ati054/xroute-openwrt/internal/dnsproxy"
	"github.com/Ati054/xroute-openwrt/internal/healthcontract"
	"github.com/Ati054/xroute-openwrt/internal/releaseupdate"
	"github.com/Ati054/xroute-openwrt/internal/resources"
	"github.com/Ati054/xroute-openwrt/internal/rulesets"
	"github.com/Ati054/xroute-openwrt/internal/settings"
	"github.com/Ati054/xroute-openwrt/internal/sip003"
	"github.com/Ati054/xroute-openwrt/internal/subscription"
	"github.com/Ati054/xroute-openwrt/internal/xray"
	"github.com/Ati054/xroute-openwrt/internal/xraycli"
	clog "github.com/xtls/xray-core/common/log"
)

var version = "dev"

func main() {
	if filepath.Base(os.Args[0]) == "wget" {
		if err := apkProxyFetch(context.Background(), os.Args[1:], os.Getenv("XROUTE_APK_HTTP_PROXY"), os.Stdout); err != nil {
			fmt.Fprintf(os.Stderr, ": %v\n", err)
			os.Exit(1)
		}
		return
	}
	configureStartupLog(os.Args)
	if filepath.Base(os.Args[0]) == "xray" {
		xraycli.Main()
		return
	}
	if err := execute(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "resproxyd:", err)
		if errors.Is(err, daemon.ErrRestartRequired) {
			os.Exit(2)
		}
		if errors.Is(err, daemon.ErrRouteApplyControllerUnavailable) {
			os.Exit(4)
		}
		if errors.Is(err, daemon.ErrRouteApplyRejected) {
			os.Exit(5)
		}
		if errors.Is(err, daemon.ErrRouteApplySuperseded) {
			os.Exit(6)
		}
		os.Exit(1)
	}
}

type discardInputValidationLogs struct{}

func (discardInputValidationLogs) Handle(clog.Message) {}

func configureStartupLog(args []string) {
	// The upload helper returns one JSON document. Upstream validation
	// warnings can also contain parts of the imported configuration.
	if len(args) > 1 && (args[1] == "input-import" || args[1] == "warp-register") && filepath.Base(args[0]) != "xray" {
		clog.RegisterHandler(discardInputValidationLogs{})
		return
	}
	// Configuration compilation precedes Xray's configured runtime logger.
	clog.ReplaceWithSeverityLogger(clog.Severity_Warning)
}

func execute(arguments []string) error {
	if len(arguments) == 1 && arguments[0] == "warp-settings" {
		return warpSettings()
	}
	if len(arguments) > 0 && arguments[0] == "warp-register" {
		return warpRegister(arguments[1:])
	}
	if len(arguments) > 0 && arguments[0] == "input-import" {
		if len(arguments) != 2 {
			return errors.New("one connection upload slot is required")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		admitGraph := func(ctx context.Context, body []byte) (subscription.ManualInputCounts, error) {
			return subscription.ValidateManualFileGraph(ctx, body, xray.ValidateOutbound, xray.AdmitNodeOutbound, xray.RenderOutbound, xray.AdmitOwnOutbound)
		}
		ref, counts, err := subscription.ImportConfigurationUpload(ctx, "/tmp", filepath.Join(daemon.DefaultPaths().DataRoot, "inputs"), arguments[1], xray.ValidateOutbound, admitGraph)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(struct {
			Ref subscription.InputRef `json:"ref"`
			subscription.ManualInputCounts
		}{ref, counts})
	}
	if len(arguments) == 3 && arguments[0] == "capture-prune-profile-dns" {
		var ports []int
		for _, raw := range strings.Fields(arguments[2]) {
			port, err := strconv.Atoi(raw)
			if err != nil {
				return err
			}
			ports = append(ports, port)
		}
		ctx, cancel := context.WithTimeout(context.Background(), capture.LegacyDNSCleanupTimeout)
		defer cancel()
		_, err := capture.PruneProfileDNS(ctx, arguments[1], ports)
		return err
	}
	if len(arguments) > 0 && arguments[0] == "capture-prune-dns" {
		if len(arguments) < 3 || len(arguments) > 4 {
			return errors.New("usage: capture-prune-dns IFNAME DNSPORT [--clients=CIDR,...]")
		}
		port, err := strconv.Atoi(arguments[2])
		if err != nil {
			return err
		}
		var clients []string
		if len(arguments) == 4 && arguments[3] != "" {
			if !strings.HasPrefix(arguments[3], "--clients=") || len(arguments[3]) > 65536 {
				return errors.New("invalid legacy DNS client scope")
			}
			clients = strings.Split(strings.TrimPrefix(arguments[3], "--clients="), ",")
		}
		ctx, cancel := context.WithTimeout(context.Background(), capture.LegacyDNSCleanupTimeout)
		defer cancel()
		removed, err := capture.PruneLegacyDNS(ctx, arguments[1], port, clients)
		if removed > 0 {
			fmt.Println(removed)
		}
		return err
	}
	if len(arguments) > 0 && (arguments[0] == "capture-rules" || arguments[0] == "capture-emergency-rules" || arguments[0] == "capture-guard-rules") {
		if len(arguments) < 5 || len(arguments) > 266 {
			return errors.New("usage: capture-rules IFNAME PORT DNSPORT IPV6MODE [--block-ping] [IP...]")
		}
		port, err := strconv.Atoi(arguments[2])
		if err != nil {
			return err
		}
		dnsPort, err := strconv.Atoi(arguments[3])
		if err != nil {
			return err
		}
		policy, err := capture.New(arguments[4], captureAddresses(arguments[5:]))
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		for _, option := range arguments[5:] {
			if option == "--block-ping" {
				policy.BlockPing = true
			} else if option == "--protocol-dns" {
				policy.ProtocolDNS = true
			} else if strings.HasPrefix(option, "--clients=") {
				value := strings.TrimPrefix(option, "--clients=")
				if policy.ClientCIDRs != nil || value == "" || len(value) > 65536 {
					cancel()
					return errors.New("invalid client capture scope")
				}
				policy.ClientCIDRs = strings.Split(value, ",")
			} else if option == "--only-scoped" {
				policy.OnlyScoped = true
			} else if value, ok := strings.CutPrefix(option, "--retired-profile-ports="); ok {
				if len(value) > 1024 || policy.RetiredPorts != nil || json.Unmarshal([]byte(value), &policy.RetiredPorts) != nil {
					cancel()
					return errors.New("invalid retired capture ports")
				}
			} else if strings.HasPrefix(option, "--source-scopes=") {
				value := strings.TrimPrefix(option, "--source-scopes=")
				if len(value) > 96<<10 || policy.SourceScopes != nil || json.Unmarshal([]byte(value), &policy.SourceScopes) != nil {
					cancel()
					return errors.New("invalid source capture scopes")
				}
			}
		}
		policy.Automatic = capture.Discover(ctx)
		cancel()
		if !policy.Automatic.Complete {
			return errors.New("VPN interface discovery unavailable; previous capture rules retained")
		}
		var body string
		if arguments[0] == "capture-emergency-rules" || arguments[0] == "capture-guard-rules" {
			readCtx, stop := context.WithTimeout(context.Background(), 10*time.Second)
			reader := settings.ReadSystemUCI
			if arguments[0] == "capture-guard-rules" {
				reader = settings.ReadProtectionSystemUCI
			}
			config, readErr := reader(readCtx)
			stop()
			if readErr != nil {
				return readErr
			}
			if !config.Enabled || !config.RouteEnabled || config.LANInterface != arguments[1] || config.Base.TransparentPort != port {
				return errors.New("emergency capture configuration mismatch")
			}
			scopes, scopeErr := daemon.EmergencyPolicies(config)
			if scopeErr != nil {
				return scopeErr
			}
			// Recovery may follow a live capture edit; use the same current UCI
			// snapshot for source authorization and destination/ping exceptions.
			config.Capture.Automatic = policy.Automatic
			if config.DNSMode != "system" {
				config.Capture.DNSListenerPort = config.DNSPort
			}
			body, err = capture.RenderEmergency(arguments[1], port, config.Capture, scopes)
		} else {
			body, err = capture.Render(arguments[1], port, dnsPort, policy)
		}
		if err != nil {
			return err
		}
		_, err = fmt.Print(body)
		return err
	}
	if len(arguments) > 0 && arguments[0] == "verify-release" {
		if len(arguments) != 3 {
			return errors.New("usage: verify-release MANIFEST SIGNATURE")
		}
		return releaseupdate.VerifyFiles(arguments[1], arguments[2])
	}
	if len(arguments) > 0 && arguments[0] == "validate-rule-input" {
		if len(arguments) != 2 {
			return errors.New("one rule validation request is required")
		}
		result, err := xray.ValidateRuleInput(arguments[1])
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(result)
	}
	if len(arguments) < 1 || len(arguments) > 2 && (len(arguments) != 3 || arguments[0] != "refresh") {
		return errors.New("usage: resproxyd {run|reload|render-base|refresh [source-id [request-id]]|status|health|locations|capture-restore|rulesets|rulesets-refresh|dns-restore|version}")
	}
	restoreInput := len(arguments) == 2 && (arguments[0] == "capture-restore-rules" || arguments[0] == "capture-recovery-rules" || arguments[0] == "capture-bootstrap-rules" || arguments[0] == "capture-transition-rules") && arguments[1] == "--config-stdin"
	if len(arguments) > 1 && !restoreInput {
		switch arguments[0] {
		case "reload", "init-reload", "route-apply-status", "refresh", "refresh-worker", "plugins-install", "plugins-worker", "route-test", "prepare-rule-feed", "backup-import":
		default:
			return errors.New("unexpected command argument")
		}
	}
	paths := daemon.DefaultPaths()
	switch arguments[0] {
	case "migrate-routes":
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		return settings.MigrateSystemRoutes(ctx)
	case "dns-uninstall":
		if os.Getenv("RESPROXY_KEEP_CAPTURE") == "1" {
			return nil
		}
		return daemon.PrepareDNSUninstall(paths)
	case "update-check", "update-download":
		timeout := 90 * time.Second
		if arguments[0] == "update-download" {
			timeout = 8 * time.Minute
		}
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		if arguments[0] == "update-check" {
			return releaseupdate.CheckWorker(ctx)
		}
		return releaseupdate.DownloadWorker(ctx)

	case "plugins-status":
		return json.NewEncoder(os.Stdout).Encode(sip003.Status())
	case "plugins-install", "plugins-worker":
		if len(arguments) != 2 {
			return errors.New("plugin name is required")
		}
		if arguments[0] == "plugins-worker" {
			return sip003.InstallWorker(arguments[1])
		}
		return sip003.BeginInstall(arguments[1])
	case "reload":
		if len(arguments) == 2 {
			return daemon.RequestRouteApply(context.Background(), paths, arguments[1])
		}
		return daemon.RequestReload(context.Background(), paths)
	case "init-reload":
		expectedID := ""
		if len(arguments) == 2 {
			expectedID = arguments[1]
		}
		return daemon.RequestInitReload(context.Background(), paths, expectedID)
	case "route-apply-status":
		expectedID := ""
		if len(arguments) == 2 {
			expectedID = arguments[1]
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		receipt, err := daemon.RouteApplyStatus(ctx, paths, expectedID)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(receipt)
	case "dns-wan-refresh":
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		return daemon.RequestWANDNSRefresh(ctx, paths)
	case "update-key":
		fmt.Println(releaseupdate.SigningPublicKeyHex())
		return nil
	case "version":
		fmt.Println(version)
		return nil
	case "capture-protect", "capture-reassert":
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		config, err := settings.ReadProtectionSystemUCI(ctx)
		if err != nil {
			return err
		}
		if arguments[0] == "capture-reassert" {
			return daemon.ReassertCapture(ctx, config, paths)
		}
		return daemon.ProtectCapture(ctx, config, paths)
	case "dns-restore":
		return daemon.RestoreManagedDNS(paths)
	case "capture-release":
		return daemon.ReleaseCapture(paths)
	case "doctor":
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		return json.NewEncoder(os.Stdout).Encode(struct {
			Version     string                 `json:"version"`
			LastFailure *daemon.ServiceFailure `json:"last_failure,omitempty"`
			daemon.CaptureCompatibility
		}{Version: version, LastFailure: daemon.LastServiceFailure(paths), CaptureCompatibility: daemon.InspectCaptureCompatibility(ctx)})
	case "refresh":
		requested := "*"
		ticket := ""
		if len(arguments) >= 2 {
			requested = arguments[1]
		}
		if len(arguments) == 3 {
			ticket = arguments[2]
			if !daemon.ValidRefreshTicket(ticket) || requested == "*" || requested == daemon.ManualRefreshSources {
				return errors.New("invalid subscription request ID")
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		defer cancel()
		config, err := settings.ReadSystemSubscriptions(ctx)
		if err != nil {
			return err
		}
		if requested == daemon.ManualRefreshSources && !slices.ContainsFunc(config.Subscriptions, func(source settings.Subscription) bool {
			return source.Kind == "manual"
		}) {
			return nil
		}
		if !config.Enabled {
			return daemon.BeginOfflineRefresh(ctx, config, paths, requested, ticket)
		}
		return daemon.RequestRefresh(ctx, paths, config.Subscriptions, requested, ticket)
	case "refresh-worker":
		if len(arguments) != 2 {
			return errors.New("refresh-worker requires a source ID")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
		defer cancel()
		resources.ConfigureDaemon()
		return daemon.OfflineRefreshWorker(ctx, paths, arguments[1])
	case "status":
		return printStatus(paths)
	case "rulesets":
		choices, err := rulesets.Featured()
		if err != nil {
			return err
		}
		names, err := rulesets.DatabaseNames()
		if err != nil {
			return err
		}
		var status any
		if body, err := os.ReadFile(filepath.Join(paths.RunRoot, "rulesets-status.json")); err == nil {
			_ = json.Unmarshal(body, &status)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		inventory := capture.Discover(ctx)
		var automatic any
		if inventory.Complete {
			automatic = inventory.Addresses
		}
		return json.NewEncoder(os.Stdout).Encode(map[string]any{"choices": choices, "database_names": names, "status": status, "automatic_ips": automatic})
	case "rulesets-refresh":
		if !running(paths) {
			return errors.New("service is not running")
		}
		return os.WriteFile(filepath.Join(paths.RunRoot, "rulesets-refresh.request"),
			[]byte(time.Now().UTC().Format(time.RFC3339Nano)), 0o600)
	case "health":
		return printHealth(paths)
	case "capture-restore":
		if daemon.StartupFailed(paths) {
			input, err := daemon.ReadCaptureRecovery(paths)
			if err != nil {
				return err
			}
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			return daemon.RestoreFirewall(ctx, input.Config(), paths)
		}
		protected := daemon.ProtectionActive(paths)
		if !protected && !daemon.CrashFallbackActive(paths) && !running(paths) {
			return nil
		}
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		defer cancel()
		if running(paths) {
			err := daemon.RequestCaptureRestore(ctx, paths)
			if err == nil {
				return nil
			}
			if !errors.Is(err, daemon.ErrRestartRequired) || (!protected && !daemon.CrashFallbackActive(paths)) {
				return err
			}
		}
		readConfig := settings.ReadSystemUCI
		if protected {
			// Boot protection precedes rpcd/netifd and the daemon PID file.
			readConfig = settings.ReadProtectionSystemUCI
		}
		config, err := readConfig(ctx)
		if err != nil {
			return err
		}
		return daemon.RestoreFirewall(ctx, config, paths)
	case "capture-bootstrap":
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		config, err := settings.ReadProtectionSystemUCI(ctx)
		if err != nil {
			enabled, enableErr := settings.UCIGet(ctx, "resproxy.main.enabled")
			routing, routeErr := settings.UCIGet(ctx, "resproxy.main.route_enabled")
			if enableErr == nil && enabled == "0" || routeErr == nil && routing == "0" {
				return nil
			}
			input, cacheErr := daemon.ReadCaptureRecovery(paths)
			if cacheErr != nil {
				return errors.Join(err, cacheErr)
			}
			config = input.Config()
		}
		return daemon.BootstrapCapture(ctx, config, paths)
	case "capture-recovery-rules", "capture-bootstrap-rules", "capture-transition-rules":
		if len(arguments) != 2 || arguments[1] != "--config-stdin" {
			return errors.New("capture recovery requires validated configuration input")
		}
		input, err := daemon.DecodeCaptureRestore(os.Stdin)
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		var body string
		switch arguments[0] {
		case "capture-bootstrap-rules":
			body, err = daemon.RenderBootstrapCapture(input)
		case "capture-transition-rules":
			body, err = daemon.RenderTransitionCapture(ctx, input, false)
		default:
			body, err = daemon.RenderCaptureRecovery(ctx, input)
		}
		if err != nil {
			return err
		}
		_, err = fmt.Print(body)
		return err
	case "capture-restore-rules":
		if daemon.StartupFailed(paths) || daemon.ProtectionActive(paths) || daemon.CrashFallbackActive(paths) {
			input, err := daemon.ReadCaptureRecovery(paths)
			if err != nil {
				return err
			}
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			var body string
			switch {
			case daemon.StartupFailed(paths), !daemon.ProtectionActive(paths):
				body, err = daemon.RenderCaptureRecovery(ctx, input)
			case daemon.TransitionProtectionActive(paths):
				body, err = daemon.RenderTransitionCapture(ctx, input, true)
			default:
				body, err = daemon.RenderCaptureProtection(ctx, input)
			}
			if err != nil {
				return err
			}
			_, err = fmt.Print(body)
			return err
		}
		// resproxy-firewall invokes this after taking its transaction lock.
		protected := daemon.ProtectionActive(paths)
		if !protected && !daemon.CrashFallbackActive(paths) && !running(paths) {
			fmt.Println("# resproxy-restore skip")
			return nil
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		var config settings.Config
		var scopes []capture.EmergencyPolicy
		var err error
		if len(arguments) == 2 && arguments[1] == "--config-stdin" {
			input, readErr := daemon.DecodeCaptureRestore(os.Stdin)
			if readErr != nil {
				return readErr
			}
			if !daemon.CaptureRestoreOwnerCurrent(input, paths) {
				fmt.Println("# resproxy-restore skip")
				return nil
			}
			config, scopes = input.Config(), input.Scopes
			// Transition guards belong to the current lifecycle, not an older
			// queued live snapshot. Re-read only this bootstrap/emergency case.
			if input.OwnerPID == 0 || protected || daemon.CrashFallbackActive(paths) {
				readConfig := settings.ReadSystemUCI
				if protected {
					readConfig = settings.ReadProtectionSystemUCI
				}
				config, err = readConfig(ctx)
				if err != nil {
					return err
				}
				scopes, err = daemon.EmergencyPolicies(config)
				if err != nil {
					return err
				}
			}
		} else {
			if len(arguments) != 1 {
				return errors.New("unexpected capture restore arguments")
			}
			readConfig := settings.ReadSystemUCI
			if protected {
				readConfig = settings.ReadProtectionSystemUCI
			}
			config, err = readConfig(ctx)
			if err != nil {
				return err
			}
			scopes, err = daemon.EmergencyPolicies(config)
			if err != nil {
				return err
			}
		}
		mode, dnsPort, err := daemon.RestoredCaptureMode(config, paths)
		if err != nil {
			return err
		}
		policy := config.Capture
		policy.Automatic = capture.Discover(ctx)
		if !policy.Automatic.Complete {
			return errors.New("VPN interface discovery unavailable; previous capture rules retained")
		}
		var body string
		if mode == "apply" {
			body, err = capture.Render(config.LANInterface, config.Base.TransparentPort, dnsPort, policy)
		} else {
			if config.DNSMode != "system" {
				policy.DNSListenerPort = config.DNSPort
			}
			body, err = capture.RenderEmergency(config.LANInterface, config.Base.TransparentPort, policy, scopes)
		}
		if err != nil {
			return err
		}
		_, err = fmt.Printf("# resproxy-restore %s %s %d %d\n%s", mode, config.LANInterface, config.Base.TransparentPort, dnsPort, body)
		return err
	case "locations":
		return printLocations(paths)
	case "route-draft-check-sources":
		if len(arguments) != 1 {
			return errors.New("unexpected route draft source check arguments")
		}
		return checkRouteDraftSources(paths, os.Stdin)
	case "prepare-rule-feed":
		if len(arguments) != 2 {
			return errors.New("one rule-list URL is required")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		return daemon.PrepareRuleFeed(ctx, paths, arguments[1])
	case "backup-export", "backup-import":
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		inputRoot := filepath.Join(paths.DataRoot, "inputs")
		if arguments[0] == "backup-export" && len(arguments) == 1 {
			body, err := settings.ExportBackup(ctx, inputRoot)
			if err != nil {
				return err
			}
			_, err = os.Stdout.Write(body)
			return err
		}
		if arguments[0] != "backup-import" || len(arguments) != 2 {
			return errors.New("one backup upload slot is required")
		}
		body, err := subscription.ConsumePrivateUpload(ctx, "/tmp", arguments[1], settings.MaxBackupBytes)
		if err != nil {
			return err
		}
		sections, err := settings.ImportBackup(ctx, inputRoot, body)
		if err != nil {
			return err
		}
		for _, section := range sections {
			if address, _ := section["list_url"].(string); section[".type"] == "rule" && address != "" {
				if err := daemon.PrepareRuleFeed(ctx, paths, address); err != nil {
					return err
				}
			}
		}
		return json.NewEncoder(os.Stdout).Encode(sections)
	case "route-test":
		if len(arguments) != 2 || len(arguments[1]) > 2048 {
			return errors.New("one route query is required")
		}
		var query struct {
			xray.RouteQuery
			ResolveDNS bool `json:"resolve_dns"`
		}
		if err := json.Unmarshal([]byte(arguments[1]), &query); err != nil {
			return errors.New("invalid route query")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		config, err := settings.ReadSystemUCI(ctx)
		if err != nil {
			return err
		}
		client, err := xray.NewAPIClient(fmt.Sprintf("127.0.0.1:%d", config.Base.APIPort))
		if err != nil {
			return err
		}
		defer client.Close()
		decision, err := client.TestClientRoute(ctx, query.RouteQuery, config.Base)
		if err != nil {
			return err
		}
		reply := struct {
			xray.RouteDecision
			DNS       []dnsproxy.DiagnosticReply `json:"dns,omitempty"`
			DNSStatus string                     `json:"dns_status,omitempty"`
		}{RouteDecision: decision}
		if _, ipErr := netip.ParseAddr(query.Destination); query.ResolveDNS && ipErr != nil {
			reply.DNS, err = daemon.RequestDNSTest(context.Background(), paths, query.Destination, query.Source)
			if errors.Is(err, daemon.ErrManagedDNSUnavailable) {
				reply.DNSStatus = "unavailable"
			} else if err != nil {
				reply.DNSStatus = "error"
			}
		}
		return json.NewEncoder(os.Stdout).Encode(reply)
	case "run", "render-base":
		runCtx := context.Background()
		if arguments[0] == "run" {
			resources.ConfigureDaemon()
			var stop context.CancelFunc
			runCtx, stop = signal.NotifyContext(runCtx, os.Interrupt, syscall.SIGTERM)
			defer stop()
		}
		ctx, cancel := context.WithTimeout(runCtx, 10*time.Second)
		config, revision, err := settings.ReadSystemUCIWithRouteApply(ctx)
		cancel()
		if err != nil {
			if arguments[0] == "run" {
				return daemon.ResumeAppliedNetwork(runCtx, paths, daemon.RecoverStartupFailure(paths, err))
			}
			return err
		}
		if arguments[0] == "render-base" {
			body, err := xray.RenderBase(config.Base)
			if err != nil {
				return err
			}
			_, err = os.Stdout.Write(append(body, '\n'))
			return err
		}
		return daemon.RunSupervised(runCtx, config, paths.WithRouteApplyRevision(revision))
	default:
		return errors.New("unknown subcommand")
	}
}

func printLocations(paths daemon.Paths) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	nodes, err := daemon.CatalogInventory(ctx, paths)
	if err != nil {
		return err
	}
	inventory, err := daemon.PublicLocationInventory(ctx, nodes)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(inventory)
}

func printStatus(paths daemon.Paths) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	nodes, err := daemon.CatalogInventory(ctx, paths)
	if err != nil {
		return err
	}
	type policyState struct {
		WANFallbackActive bool                        `json:"wan_fallback_active"`
		Selected          string                      `json:"selected"`
		RuntimeSelected   string                      `json:"runtime_selected"`
		RuntimeConfirmed  bool                        `json:"runtime_confirmed"`
		RuntimeError      string                      `json:"runtime_error"`
		LastSwitchReason  string                      `json:"last_switch_reason"`
		CheckedAt         string                      `json:"checked_at"`
		Node              *healthcontract.RuntimeNode `json:"node,omitempty"`
	}
	states := map[string]policyState{}
	if body, err := readHealthView(paths, "selector-runtime.json"); err == nil {
		var snapshot struct {
			Policies map[string]policyState `json:"policies"`
		}
		if json.Unmarshal(body, &snapshot) == nil {
			states = snapshot.Policies
		}
	} else if errors.Is(err, os.ErrNotExist) {
		if body, err := os.ReadFile(filepath.Join(paths.RunRoot, "health-state", "selector-health.json")); err == nil {
			_ = json.Unmarshal(body, &states)
		}
	}
	var dnsStatus any
	if body, err := os.ReadFile(filepath.Join(paths.RunRoot, "dns-status.json")); err == nil {
		_ = json.Unmarshal(body, &dnsStatus)
	}
	var dnsInterop any
	if body, err := os.ReadFile(filepath.Join(paths.RunRoot, "dns-interop.json")); err == nil {
		_ = json.Unmarshal(body, &dnsInterop)
	}
	var resourceStatus any
	if body, err := os.ReadFile(filepath.Join(paths.RunRoot, "resources.json")); err == nil {
		_ = json.Unmarshal(body, &resourceStatus)
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]any{
		"resources": resourceStatus, "running": running(paths), "configuration_recovered": daemon.ConfigurationRecovered(paths), "nodes": len(nodes), "policies": states,
		"dns": dnsStatus, "dns_interop": dnsInterop,
		"emergency_mode":       daemon.CrashFallbackActive(paths),
		"subscriptions":        daemon.SubscriptionUpdates(paths, nodes),
		"external_dns_service": daemon.ActiveExternalDNSService(),
	})
}

type nodeHealth struct {
	LatencyComparison *agentport.LatencyComparison `json:"latency_comparison"`
	LatestDelayMS     *int                         `json:"latest_delay_ms"`
	LatestQualityAt   float64                      `json:"latest_quality_at,omitempty"`
	LatencyDelta      *float64                     `json:"latency_delta_percent"`
	DeltaReason       string                       `json:"latency_delta_reason,omitempty"`
	CurrentMedianMS   *int                         `json:"current_median_ms"`
	LastGoodAt        float64                      `json:"last_good_at,omitempty"`
	ID                string                       `json:"id"`
	Label             string                       `json:"label"`
	Order             *int                         `json:"candidate_order,omitempty"`
	Selected          bool                         `json:"selected"`
	Available         bool                         `json:"available"`
	LastProbeAt       float64                      `json:"last_probe_at,omitempty"`
	FailureClass      string                       `json:"failure_class,omitempty"`
	PeriodStats       map[string]nodeHealthStats   `json:"period_stats"`
}

type nodeHealthStats struct {
	Samples      int      `json:"samples"`
	Availability *float64 `json:"availability_percent,omitempty"`
	MedianMS     *int     `json:"median_ms,omitempty"`
	Loss         *float64 `json:"https_error_percent,omitempty"`
}

type policyHealth struct {
	DeltaVersion int `json:"delta_version"`
	ProbeLimits  struct {
		ActiveSeconds int `json:"active_seconds"`
		BackupSeconds int `json:"backup_seconds"`
	} `json:"probe_limits,omitempty"`
	HistoryTruncated bool         `json:"history_truncated,omitempty"`
	HistoryBudgetKiB int          `json:"history_budget_kib,omitempty"`
	HistoryUsageKiB  int          `json:"history_usage_kib,omitempty"`
	ID               string       `json:"id"`
	Mode             string       `json:"mode"`
	Selected         string       `json:"selected"`
	HealthyReserves  int          `json:"healthy_reserves"`
	CandidateCount   int          `json:"candidate_count"`
	CheckedAt        string       `json:"checked_at"`
	UnderlayFailure  string       `json:"underlay_failure,omitempty"`
	Nodes            []nodeHealth `json:"nodes"`
}

// UI comparisons describe the last ordinary successful HTTPS measurements. They
// do not require recovery confirmations and never qualify a node for switching.
// Recalculate against the confirmed active node, including just after a switch.
func setFreshLatencyDeltas(nodes []nodeHealth, now time.Time, activeSeconds, backupSeconds int, stored ...bool) {
	if activeSeconds <= 0 {
		activeSeconds = 60
	}
	window := max(activeSeconds*2, 120)
	if backupSeconds > 0 {
		window = min(window, backupSeconds)
	}
	fresh := func(n nodeHealth) bool {
		age := float64(now.Unix()) - n.LatestQualityAt
		return n.Available && n.LatestDelayMS != nil && *n.LatestDelayMS >= 0 && n.LatestQualityAt > 0 && age >= 0 && age <= float64(window)
	}
	var active *nodeHealth
	for i := range nodes {
		if nodes[i].Selected {
			active = &nodes[i]
			break
		}
	}
	for i := range nodes {
		n := &nodes[i]
		n.LatencyDelta = nil
		if pair := n.LatencyComparison; pair != nil {
			if active != nil && pair.Active == active.ID && pair.ActiveDelayMS > 0 && n.Available && active.Available {
				delta := 100 * float64(pair.CandidateDelayMS-pair.ActiveDelayMS) / float64(pair.ActiveDelayMS)
				n.LatencyDelta, n.DeltaReason = &delta, ""
			} else {
				n.DeltaReason = "active-measurement-missing-or-stale"
			}
			continue
		}
		if len(stored) > 0 && stored[0] {
			n.DeltaReason = "paired-measurement-missing"
			continue
		}
		switch {
		case active == nil || !fresh(*active) || *active.LatestDelayMS <= 0:
			n.DeltaReason = "active-measurement-missing-or-stale"
		case !fresh(*n):
			n.DeltaReason = "node-measurement-missing-or-stale"
		case math.Abs(n.LatestQualityAt-active.LatestQualityAt) > 10:
			n.DeltaReason = "measurements-too-far-apart"
		default:
			delta := 100 * float64(*n.LatestDelayMS-*active.LatestDelayMS) / float64(*active.LatestDelayMS)
			n.LatencyDelta = &delta
			n.DeltaReason = ""
		}
	}
}

func readHealthView(paths daemon.Paths, legacy string) ([]byte, error) {
	root := filepath.Join(paths.RunRoot, "health-state")
	if body, err := os.ReadFile(filepath.Join(root, "graph-monitor.json")); !errors.Is(err, os.ErrNotExist) {
		return body, err
	}
	return os.ReadFile(filepath.Join(root, legacy))
}

func printHealth(paths daemon.Paths) error {
	// The controller already owns and summarizes history. CLI users consume the
	// same compact view as LuCI; legacy history is read only before its creation.
	if body, err := readHealthView(paths, "monitor.json"); err == nil {
		var snapshot struct {
			Health []policyHealth `json:"health"`
		}
		if err := json.Unmarshal(body, &snapshot); err != nil {
			return err
		}
		for i := range snapshot.Health {
			policy := &snapshot.Health[i]
			setFreshLatencyDeltas(policy.Nodes, time.Now(), policy.ProbeLimits.ActiveSeconds, policy.ProbeLimits.BackupSeconds, policy.DeltaVersion >= 1)
		}
		return json.NewEncoder(os.Stdout).Encode(snapshot.Health)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	type stats struct {
		Samples             int      `json:"samples"`
		AvailabilityPercent *float64 `json:"availability_percent"`
		MedianMS            *int     `json:"median_ms"`
		Loss                *float64 `json:"loss_percent"`
	}
	type state struct {
		HistoryTruncated   bool                                       `json:"history_truncated"`
		HistoryBudgetKiB   int                                        `json:"history_budget_kib"`
		HistoryUsageKiB    int                                        `json:"history_usage_kib"`
		RuntimeSelected    string                                     `json:"runtime_selected"`
		RuntimeConfirmed   bool                                       `json:"runtime_confirmed"`
		Mode               string                                     `json:"mode"`
		Selected           string                                     `json:"selected"`
		HealthyReserves    int                                        `json:"healthy_reserves"`
		CandidateCount     int                                        `json:"candidate_count"`
		CheckedAt          string                                     `json:"checked_at"`
		UnderlayFailure    string                                     `json:"underlay_failure"`
		CandidateSignature string                                     `json:"candidate_signature"`
		CandidateLabels    map[string]string                          `json:"candidate_labels"`
		HistoryDays        map[string]map[string]agentport.HistoryDay `json:"history_days"`
		PeriodStats        map[string]map[string]stats                `json:"period_stats"`
		AvailabilityOK     map[string]bool                            `json:"availability_ok"`
		LastProbeAt        map[string]float64                         `json:"last_probe_at"`
		LastGoodAt         map[string]float64                         `json:"last_good_at"`
		MedianDelayMS      map[string]*int                            `json:"median_delay_ms"`

		Samples map[string][]struct {
			At      float64 `json:"at"`
			OK      bool    `json:"ok"`
			DelayMS *int    `json:"delay_ms"`
		} `json:"samples"`

		FailureClass map[string]string `json:"failure_class"`
		DelayMS      map[string]*int   `json:"delay_ms"`
		ProbeLimits  struct {
			ActiveSeconds int `json:"active_seconds"`
			BackupSeconds int `json:"backup_seconds"`
		} `json:"probe_limits"`
	}
	values := map[string]state{}
	if body, err := os.ReadFile(filepath.Join(paths.RunRoot, "health-state", "selector-health.json")); err == nil {
		if err := json.Unmarshal(body, &values); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	result := make([]policyHealth, 0, len(values))
	for id, item := range values {
		entry := policyHealth{HistoryTruncated: item.HistoryTruncated, HistoryBudgetKiB: item.HistoryBudgetKiB, HistoryUsageKiB: item.HistoryUsageKiB, ID: strings.TrimPrefix(id, "resproxy-"), Mode: item.Mode,
			Selected: item.RuntimeSelected, HealthyReserves: item.HealthyReserves,
			CandidateCount: item.CandidateCount, CheckedAt: item.CheckedAt,
			UnderlayFailure: item.UnderlayFailure, Nodes: []nodeHealth{}}
		entry.ProbeLimits.ActiveSeconds = item.ProbeLimits.ActiveSeconds
		entry.ProbeLimits.BackupSeconds = item.ProbeLimits.BackupSeconds
		order := map[string]int{}
		for rank, nodeID := range strings.Split(item.CandidateSignature, "\n") {
			order[nodeID] = rank
		}
		for nodeID, label := range item.CandidateLabels {
			node := nodeHealth{ID: nodeID, Label: label, Selected: item.RuntimeConfirmed && nodeID == item.RuntimeSelected,
				Available: item.AvailabilityOK[nodeID], LastProbeAt: item.LastProbeAt[nodeID],
				FailureClass: item.FailureClass[nodeID], PeriodStats: map[string]nodeHealthStats{}}
			if rank, exists := order[nodeID]; exists {
				node.Order = &rank
			}
			if at := item.LastGoodAt[nodeID]; at > 0 {
				if delay := item.DelayMS[nodeID]; delay != nil && *delay >= 0 {
					node.CurrentMedianMS, node.LastGoodAt = delay, at
				}
			}
			if samples := item.Samples[nodeID]; len(samples) > 0 {
				latest := samples[len(samples)-1]
				if latest.OK && latest.DelayMS != nil && latest.At > 0 {
					node.LatestDelayMS = latest.DelayMS
					node.LatestQualityAt = latest.At
				}
			}

			for _, period := range []string{"today", "7d"} {
				if item.HistoryDays != nil {
					days := 1
					if period == "7d" {
						days = 7
					}
					summary := agentport.SummarizeHistoryDays(item.HistoryDays[nodeID], days, time.Now())
					node.PeriodStats[period] = nodeHealthStats{Samples: summary.Samples, Availability: summary.AvailabilityPercent, MedianMS: summary.MedianMS, Loss: summary.LossPercent}
					continue
				}

				if values := item.PeriodStats[period]; values != nil {
					summary := values[nodeID]
					node.PeriodStats[period] = nodeHealthStats{Samples: summary.Samples,
						Availability: summary.AvailabilityPercent, MedianMS: summary.MedianMS, Loss: summary.Loss}
				}
			}
			entry.Nodes = append(entry.Nodes, node)
		}
		setFreshLatencyDeltas(entry.Nodes, time.Now(), item.ProbeLimits.ActiveSeconds, item.ProbeLimits.BackupSeconds)
		sort.Slice(entry.Nodes, func(i, j int) bool {
			a, b := entry.Nodes[i], entry.Nodes[j]
			aStats, bStats := a.PeriodStats["today"], b.PeriodStats["today"]
			if aStats.Availability == nil || bStats.Availability == nil {
				return aStats.Availability != nil
			}
			if *aStats.Availability != *bStats.Availability {
				return *aStats.Availability > *bStats.Availability
			}
			if aStats.MedianMS != nil && bStats.MedianMS != nil && *aStats.MedianMS != *bStats.MedianMS {
				return *aStats.MedianMS < *bStats.MedianMS
			}
			return a.ID < b.ID
		})
		result = append(result, entry)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].ID < result[j].ID })
	return json.NewEncoder(os.Stdout).Encode(result)
}

func running(paths daemon.Paths) bool {
	body, err := os.ReadFile(filepath.Join(paths.RunRoot, "daemon.pid"))
	if err != nil {
		return false
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(body)))
	if err != nil || pid < 1 {
		return false
	}
	comm, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "comm"))
	return err == nil && strings.TrimSpace(string(comm)) == "resproxyd"
}

func captureAddresses(values []string) []string {
	var addresses []string
	for _, value := range values {
		if value != "--block-ping" && value != "--protocol-dns" && value != "--only-scoped" &&
			!strings.HasPrefix(value, "--clients=") && !strings.HasPrefix(value, "--source-scopes=") &&
			!strings.HasPrefix(value, "--retired-profile-ports=") {
			addresses = append(addresses, value)
		}
	}
	return addresses
}
