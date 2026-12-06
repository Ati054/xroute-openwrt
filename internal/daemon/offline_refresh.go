package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/catalog"
	"github.com/Ati054/xroute-openwrt/internal/connectioncatalog"
	"github.com/Ati054/xroute-openwrt/internal/generation"
	"github.com/Ati054/xroute-openwrt/internal/refresh"
	"github.com/Ati054/xroute-openwrt/internal/settings"
	"github.com/Ati054/xroute-openwrt/internal/subscription"
	"github.com/Ati054/xroute-openwrt/internal/xray"
)

var errCatalogBusy = errors.New("subscription loading or XRoute is already running")

// One owner may publish the catalog: the running daemon or a temporary
// offline importer. The kernel releases this lock even after SIGKILL.
func acquireCatalog(paths Paths) (*os.File, error) {
	if err := os.MkdirAll(paths.RunRoot, 0700); err != nil {
		return nil, err
	}
	file, err := os.OpenFile(filepath.Join(paths.RunRoot, "catalog.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err = lockCatalogFile(file); err != nil {
		file.Close()
		return nil, errCatalogBusy
	}
	return file, nil
}

func waitForCatalog(ctx context.Context, paths Paths) (*os.File, error) {
	retry := time.NewTicker(100 * time.Millisecond)
	defer retry.Stop()
	for ctx.Err() == nil {
		lock, err := acquireCatalog(paths)
		if !errors.Is(err, errCatalogBusy) {
			return lock, err
		}
		select {
		case <-ctx.Done():
		case <-retry.C:
		}
	}
	return nil, errors.Join(errCatalogBusy, ctx.Err())
}

func selectedSources(sources []settings.Subscription, id string) ([]settings.Subscription, error) {
	var selected []settings.Subscription
	for _, source := range sources {
		if matchesRefreshSource(source, id) {
			selected = append(selected, source)
		}
	}
	if len(selected) == 0 {
		return nil, errors.New("unknown subscription source")
	}
	return selected, nil
}

// BeginOfflineRefresh returns immediately to LuCI. The child only imports
// subscription data; it never starts the service or alters the network.
func BeginOfflineRefresh(ctx context.Context, config settings.Config, paths Paths, id, ticket string) error {
	if config.Enabled {
		return errors.New("offline import requires a disabled service")
	}
	selected, err := selectedSources(config.Subscriptions, id)
	if err != nil {
		return err
	}
	// The previous worker can publish its receipt before finishing catalog
	// cleanup. Allow a queued import to wait briefly for that owner to exit.
	ready, cancel := context.WithTimeout(ctx, 5*time.Second)
	lock, err := waitForCatalog(ready, paths)
	cancel()
	if err != nil {
		return err
	}
	defer lock.Close()
	binary, err := os.Executable()
	if err != nil {
		return err
	}
	null, err := os.OpenFile(os.DevNull, os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer null.Close()
	nodes, err := CatalogInventory(ctx, paths)
	if err != nil {
		return err
	}
	updates := newSubscriptionUpdates(paths, config.Subscriptions)
	for _, source := range selected {
		updates.begin(source.ID, nodes, ticket)
	}
	child := exec.Command(binary, "refresh-worker", id)
	child.Stdin, child.Stdout, child.Stderr = null, null, null
	// FD 3 transfers ownership without an unlocked gap between processes.
	child.ExtraFiles = []*os.File{lock}
	if err = child.Start(); err != nil {
		for _, source := range selected {
			updates.finish(source.ID, updates.values[source.ID].Attempt, nodes, nodes, err)
		}
		return err
	}
	return child.Process.Release()
}

func OfflineRefreshWorker(ctx context.Context, paths Paths, id string) (result error) {
	lock := os.NewFile(3, "catalog.lock")
	if lock == nil {
		return errors.New("offline import lock is unavailable")
	}
	defer lock.Close()
	// A directly invoked worker must also hold the actual catalog lock.
	info, err := lock.Stat()
	owner, ownerErr := os.Stat(filepath.Join(paths.RunRoot, "catalog.lock"))
	if err != nil || ownerErr != nil || !info.Mode().IsRegular() || !os.SameFile(info, owner) || lockCatalogFile(lock) != nil {
		return errors.New("invalid offline import lock")
	}
	updates := &subscriptionUpdates{path: filepath.Join(paths.RunRoot, "subscription-status.json"), values: readSubscriptionUpdates(paths)}
	defer func() {
		if result != nil {
			nodes, _ := CatalogInventory(ctx, paths)
			for source, status := range updates.values {
				// BeginOfflineRefresh marks only the selected sources loading
				// while holding the same exclusive catalog lock.
				if status.State == "loading" {
					updates.finish(source, status.Attempt, nodes, nodes, result)
				}
			}
		}
	}()
	config, err := settings.ReadSystemSubscriptions(ctx)
	if err != nil {
		return err
	}
	fetch := func(ctx context.Context, source settings.Subscription) ([]byte, error) {
		client := subscription.NewHTTPClient(0)
		defer client.CloseIdleConnections()
		body, _, _, err := fetchSourceInput(ctx, source, paths, client, "")
		return body, err
	}
	verify := func(ctx context.Context, source settings.Subscription) error {
		current, err := settings.ReadSystemSubscriptions(ctx)
		if err != nil {
			return err
		}
		selected, err := selectedSources(current.Subscriptions, source.ID)
		if current.Enabled || err != nil || !reflect.DeepEqual(selected[0], source) ||
			!reflect.DeepEqual(current.Subscriptions, config.Subscriptions) {
			return errSubscriptionSettingsChanged
		}
		return nil
	}
	return importOffline(ctx, config, paths, id, updates, fetch, verify)
}

func importOffline(ctx context.Context, config settings.Config, paths Paths, id string, updates *subscriptionUpdates,
	fetch func(context.Context, settings.Subscription) ([]byte, error), verify func(context.Context, settings.Subscription) error) error {
	if config.Enabled {
		return errors.New("offline import requires a disabled service")
	}
	selected, err := selectedSources(config.Subscriptions, id)
	if err != nil {
		return err
	}
	service := &refresh.Service{Store: generation.Store{Root: paths.DataRoot, MetadataRoot: paths.RunRoot}, AllowedProviders: configuredProviderIDs(config.Subscriptions)}
	head, err := service.Store.CaptureStateHead()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	graphManaged := head.StateID() != ""
	if !graphManaged {
		defer func() { _ = service.Store.PruneOfflineCatalog(ctx) }()
	}
	var failures []error
	for _, source := range selected {
		before, loadErr := CatalogInventory(ctx, paths)
		if loadErr != nil {
			return loadErr
		}
		attempt := updates.values[source.ID].Attempt
		if updates.values[source.ID].State != "loading" {
			attempt = updates.begin(source.ID, before, "")
		}
		var body []byte
		if source.Kind != "manual" && source.FetchVia == "proxy-only" {
			err = errors.New("proxy-only subscription loading requires a running proxy service")
		} else {
			body, err = fetch(ctx, source)
		}
		if err == nil {
			err = verify(ctx, source)
		}
		if err == nil {
			if graphManaged {
				err = importOfflineGraph(ctx, service.Store, config, source, body, verify)
			} else {
				err = importUnmanagedSource(ctx, service, config, source, body, before, verify)
			}
		}
		after, loadErr := CatalogInventory(ctx, paths)
		if loadErr != nil {
			after = before
			err = errors.Join(err, loadErr)
		}
		updates.finish(source.ID, attempt, before, after, err)
		if err != nil {
			// The detached worker has no stderr destination. Write only the
			// sanitized result to the same journal read by LuCI.
			logCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
			message := fmt.Sprintf("resproxy: subscription %q refresh failed: %s", source.ID, subscription.FailureDiagnostic(err))
			_ = exec.CommandContext(logCtx, "logger", "-t", "resproxyd", "-p", "daemon.err", message).Run()
			cancel()
			failures = append(failures, fmt.Errorf("subscription %q: %w", source.ID, err))
		}
	}
	if graphManaged {
		pruneAcknowledgedGraph(ctx, service.Store)
	} else {
		_ = service.Store.Prune(3)
	}
	return errors.Join(failures...)
}

func importUnmanagedSource(ctx context.Context, service *refresh.Service, config settings.Config, source settings.Subscription,
	body []byte, before []catalog.Node, verify func(context.Context, settings.Subscription) error,
) error {
	store := service.Store
	m, prior, err := store.OpenOfflineCatalog(ctx)
	if err != nil {
		return err
	}
	graphStore := connectioncatalog.Store{Root: store.OfflineConnectionsRoot(), Admit: xray.AdmitOwnOutbound}
	if prior == nil {
		if _, err := service.Import(ctx, source.ID, body, source.MaxNodes); !subscription.RequiresConnectionGraph(err) {
			return err
		}
		// Moving to a graph must keep previously imported providers and their
		// saved locations, without contacting any of them.
		bySource := map[string][]catalog.Node{}
		for _, node := range before {
			bySource[node.ProviderID] = append(bySource[node.ProviderID], node)
		}
		var legacy connectioncatalog.Draft
		for _, configured := range config.Subscriptions {
			if len(bySource[configured.ID]) == 0 {
				continue
			}
			part, err := subscription.LegacyCatalogDraft(ctx, configured.ID, bySource[configured.ID], xray.RenderOutbound, xray.AdmitOwnOutbound)
			if err != nil {
				return err
			}
			legacy.Bases = append(legacy.Bases, part.Bases...)
			legacy.Targets = append(legacy.Targets, part.Targets...)
		}
		if len(legacy.Targets) != 0 {
			ref, err := graphStore.Build(ctx, legacy)
			if err != nil {
				return err
			}
			prior, err = graphStore.Open(ctx, ref)
			if err != nil {
				return err
			}
			defer prior.Close()
			m.Bindings, _, err = connectioncatalog.Reconcile(ctx, nil, prior, nil)
			if err != nil {
				return err
			}
		}
	} else {
		defer prior.Close()
	}
	// No routing manifest, runtime policy, or DNS/capture acknowledgement is
	// available on a fresh stopped router. Publish only source definitions.
	incoming, _, err := refresh.AdmitSourceGraph(ctx, source.ID, body, source.MaxNodes)
	if err != nil {
		return err
	}
	ref, err := graphStore.ReplaceConfiguredSource(ctx, prior, source.ID, incoming, service.AllowedProviders)
	if err != nil {
		return err
	}
	if prior == nil || ref != prior.Ref() {
		next, err := graphStore.Open(ctx, ref)
		if err != nil {
			return err
		}
		defer next.Close()
		m.Bindings, _, err = connectioncatalog.Reconcile(ctx, prior, next, m.Bindings)
		if err != nil {
			return err
		}
	}
	if err := verify(ctx, source); err != nil {
		return err
	}
	present := map[string]bool{source.ID: true}
	for _, row := range before {
		present[row.ProviderID] = true
	}
	m.Sources = nil
	for _, configured := range config.Subscriptions {
		if present[configured.ID] {
			m.Sources = append(m.Sources, configured.ID)
		}
	}
	head, err := store.CaptureStateHead()
	if err != nil {
		return err
	}
	m.LegacyHead, m.Connections = head.Token(), ref
	return store.PublishOfflineCatalog(ctx, m)
}

// The catalog lock excludes a running daemon for this entire operation.
// Keep the acknowledged routing and DNS policy. Only source acquisition
// settings, stored definitions and their derived pools may change offline.
func importOfflineGraph(ctx context.Context, store generation.Store, config settings.Config, source settings.Subscription,
	body []byte, verify func(context.Context, settings.Subscription) error,
) error {
	head, previous, err := store.CurrentState(ctx, validateGraphNetworkState)
	if err != nil {
		return err
	}
	defer previous.Close()
	manifest, err := previous.Manifest()
	if err != nil {
		return err
	}
	var applied settings.Config
	if err := json.Unmarshal(manifest.Applied, &applied); err != nil {
		return err
	}
	sameMembership := slices.Equal(graphSourceIDs(applied), graphSourceIDs(config))
	applied.Subscriptions, applied.SubscriptionURL, applied.ProviderID = config.Subscriptions, config.SubscriptionURL, config.ProviderID
	derived := deriveGraphPolicyPools(applied)
	base := previous
	if !sameMembership {
		body, err := json.Marshal(applied)
		if err != nil {
			return err
		}
		base, err = store.PrepareDerivedGraph(ctx, previous, body, nil, configuredProviderIDs(config.Subscriptions), xray.AdmitOwnOutbound, derived, nil, validateGraphNetworkState)
		if err != nil {
			return err
		}
		defer base.Close()
	}
	imported, err := refresh.PrepareGraphSource(ctx, store, base, source.ID, body, source.MaxNodes, nil, derived, validateGraphNetworkState)
	if err != nil {
		return err
	}
	candidate := base
	if imported.State != nil {
		defer imported.State.Close()
		candidate = imported.State
		next, err := candidate.Manifest()
		if err != nil {
			return err
		}
		reseal := base != previous
		for id, member := range next.PoolChoices {
			if slices.Contains(imported.Delta.Changed, member) {
				next.PoolChoices[id] = ""
				reseal = true
			}
		}
		if reseal {
			next.Previous = head.StateID()
			candidate, err = store.PrepareState(ctx, next, validateGraphNetworkState)
			if err != nil {
				return err
			}
			defer candidate.Close()
		}
	}
	if err := verify(ctx, source); err != nil || candidate == previous {
		return err
	}
	publication, err := store.NewStatePublication(head, candidate)
	if err != nil {
		return err
	}
	defer publication.Close()
	_, err = publication.Publish(ctx)
	if generation.PublicationChanged(err) {
		_, err = publication.Confirm(ctx)
	}
	return err
}
