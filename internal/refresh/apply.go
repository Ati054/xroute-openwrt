// Package refresh coordinates a subscription generation with a live Xray
// selector. Fetching, health-based choice and old-handler retirement are
// separate responsibilities so they cannot force an Xray/procd restart here.
package refresh

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/Ati054/xroute-openwrt/internal/catalog"
	"github.com/Ati054/xroute-openwrt/internal/connectioncatalog"
	"github.com/Ati054/xroute-openwrt/internal/generation"
	"github.com/Ati054/xroute-openwrt/internal/subscription"
	"github.com/Ati054/xroute-openwrt/internal/xray"
)

type Runtime interface {
	Switch(context.Context, string, string, json.RawMessage) (xray.SwitchResult, error)
	Restore(context.Context, string, string) error
}

type stagedRuntime interface {
	BeginSwitch(context.Context, string, string, json.RawMessage) (xray.SwitchResult, error)
}

type Choose func([]catalog.Node) (string, error)

type Service struct {
	Store       generation.Store
	Runtime     Runtime
	AfterSwitch func(previous, next []catalog.Node) (rollback func() error, err error)
	// Non-nil is an immutable allowlist of configured providers. An empty
	// allowlist admits none; cleanup of an old durable generation is separate.
	AllowedProviders    map[string]bool
	ConfiguredProviders func() map[string]bool
	GraphSourceAllowed  func(string) bool
	GraphTargets        *connectioncatalog.DerivedTargets
	GraphTargetsFor     func(generation.StateManifest) (*connectioncatalog.DerivedTargets, error)
	InitialGraphChoices func(context.Context, *connectioncatalog.Snapshot, connectioncatalog.Bindings, map[string]string) error
	// Called outside mu, once on a recovery incident and once on resolution.
	// The generation binds the event to its immutable published state.
	OnRecovery      func(generation string, err error)
	mu              sync.Mutex
	publish         func(string) error
	pending         *pendingPublication
	closed          bool
	recoveryWake    chan struct{}
	recoveryRunning bool
	retirements     []xray.RetirementIntent
}

func (s *Service) providerSnapshot() map[string]bool {
	if s.ConfiguredProviders != nil {
		return s.ConfiguredProviders()
	}
	return s.AllowedProviders
}

type Result struct {
	GenerationID string
	SelectedID   string
	OldTag       string // Retire later, only after a drain period.
	Delta        catalog.Delta
	ParseStats   subscription.ParseStats
}

// Apply keeps the current generation untouched until parse, reconcile,
// rendering, staging and live selector readback all succeed. The choice is
// supplied by the health controller and must refer to the new full catalog.
// An empty choice imports an unselected catalog without switching traffic.
func (s *Service) Apply(ctx context.Context, providerID string, feed []byte, maxNodes int, selector string, choose Choose) (Result, error) {
	return s.ApplyWithPreparation(ctx, ctx, providerID, feed, maxNodes, selector, choose)
}

// ApplyWithPreparation lets interactive work interrupt catalog preparation.
// An admitted publication and its rollback keep the main operation context.
func (s *Service) ApplyWithPreparation(ctx, prepare context.Context, providerID string, feed []byte, maxNodes int, selector string, choose Choose) (Result, error) {
	return s.apply(ctx, prepare, providerID, feed, maxNodes, selector, choose, true)
}

// Import prepares a catalog while the proxy service is stopped. It validates
// every outbound and uses the same atomic generation transaction as Apply,
// without starting Xray, probing nodes or changing DNS/firewall configuration.
func (s *Service) Import(ctx context.Context, providerID string, feed []byte, maxNodes int) (Result, error) {
	if s.Runtime != nil || s.AfterSwitch != nil {
		return Result{}, errors.New("offline import cannot use a live runtime")
	}
	return s.apply(ctx, ctx, providerID, feed, maxNodes, "", func([]catalog.Node) (string, error) { return "", nil }, false)
}

func (s *Service) apply(ctx, prepare context.Context, providerID string, feed []byte, maxNodes int, selector string, choose Choose, live bool) (Result, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return Result{}, errors.New("subscription publication coordinator is closed")
	}
	if live && (s.Runtime == nil || choose == nil || selector == "") {
		return Result{}, errors.New("refresh runtime, selector and choice are required")
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	if err := s.reconcilePublication(ctx); err != nil {
		return Result{}, err
	}
	if len(s.retirements) != 0 {
		return Result{}, ErrRetirementDeliveryPending
	}
	if err := prepare.Err(); err != nil {
		return Result{}, err
	}
	providers := s.providerSnapshot()
	if providers != nil && !providers[providerID] {
		return Result{}, errors.New("subscription source is no longer configured")
	}
	previous := []catalog.Node{}
	previousID, current, err := s.Store.CurrentMetadata()
	if err == nil {
		previous = current
	} else if !errors.Is(err, os.ErrNotExist) {
		return Result{}, fmt.Errorf("current generation cannot be verified: %w", err)
	}
	retiredProviders := false
	if providers != nil {
		retained := make([]catalog.Node, 0, len(previous))
		for _, node := range previous {
			if providers[node.ProviderID] {
				retained = append(retained, node)
			} else {
				retiredProviders = true
			}
		}
		previous = retained
	}

	importRoot := s.Store.MetadataRoot
	if importRoot == "" {
		importRoot = s.Store.Root
	}
	if err := os.MkdirAll(importRoot, 0700); err != nil {
		return Result{}, err
	}
	// Runtime paths may use platform aliases such as OpenWrt's /var -> /tmp.
	// Resolve only our trusted staging parent; published catalog roots and
	// records retain the strict no-symlink validation in subscriptioncatalog.
	parentInfo, err := os.Stat(importRoot)
	if err != nil {
		return Result{}, err
	}
	importRoot, err = filepath.EvalSymlinks(importRoot)
	if err != nil {
		return Result{}, err
	}
	resolvedInfo, err := os.Lstat(importRoot)
	if err != nil || !resolvedInfo.IsDir() || !os.SameFile(parentInfo, resolvedInfo) {
		return Result{}, errors.New("subscription staging directory changed")
	}
	scratch, err := os.MkdirTemp(importRoot, ".subscription-import-")
	if err != nil {
		return Result{}, err
	}
	defer os.RemoveAll(scratch)
	defer catalog.ReleaseRecordReaders(scratch)
	defer catalog.ReleaseRecordReaders(s.Store.IndexedRoot())
	builder, err := generation.NewNodeBuilder(scratch, nil)
	if err != nil {
		return Result{}, err
	}
	defer builder.Abort()
	accepted := 0
	stats, err := subscription.StreamPrepared(prepare, providerID, feed, maxNodes, func(node *catalog.Node) error {
		return xray.ValidateCatalogOutbound(prepare, node)
	}, func(node catalog.Node) error {
		accepted++
		return builder.Append(prepare, fmt.Sprintf("row-%d", accepted), node)
	})
	if err != nil {
		return Result{}, err
	}
	imported, err := builder.Seal(prepare)
	if err != nil {
		return Result{}, err
	}
	parsed, err := generation.ReadNodeMetadata(prepare, imported)

	if err != nil {
		return Result{}, err
	}
	oldProvider := make([]catalog.Node, 0)
	for _, node := range previous {
		if node.ProviderID == providerID {
			oldProvider = append(oldProvider, node)
		}
	}
	updated, delta, err := catalog.Reconcile(providerID, oldProvider, parsed)
	if err != nil {
		return Result{}, err
	}
	next := make([]catalog.Node, 0, len(previous)-len(oldProvider)+len(updated))
	inserted := false
	for _, node := range previous {
		if node.ProviderID == providerID {
			if !inserted {
				// Keep the source in its existing catalog position. Moving an
				// unchanged source to the end also changes priority selectors.
				next = append(next, updated...)
				inserted = true
			}
			continue
		}
		next = append(next, node)
	}
	if !inserted {
		next = append(next, updated...)
	}
	selectedID, err := choose(next)
	if err != nil {
		return Result{}, err
	}
	var definition json.RawMessage
	if selectedID != "" {
		var selected *catalog.Node
		for index := range next {
			if next[index].ID == selectedID {
				selected = &next[index]
				break
			}
		}
		if selected == nil {
			return Result{}, errors.New("health choice is absent from the new catalog")
		}
		definition, err = xray.RenderOutbound(*selected)
		if err != nil {
			return Result{}, err
		}
	}
	metadataOnly := !retiredProviders && s.Store.MetadataRoot != "" && catalog.InformationalChangesOnly(previous, next)
	if metadataOnly {
		view, loadErr := s.Store.LoadMetadata(previousID)
		if loadErr != nil {
			return Result{}, loadErr
		}
		labels := make(map[string]catalog.Node, len(next))
		for _, node := range next {
			labels[node.ID] = node
		}
		for i := range view {
			if label, ok := labels[view[i].ID]; ok {
				view[i].Label, view[i].City = label.Label, label.City
			}
		}
		next = view
	}
	id := previousID
	if !metadataOnly {
		id, err = s.Store.StageIndexed(prepare, next, xray.RenderOutbound)
		if err != nil {
			return Result{}, err
		}
		next, err = s.Store.LoadMetadata(id)
		if err != nil {
			return Result{}, err
		}
	}

	pins, err := pinPublicationCatalogs(prepare, current, next)
	defer func() {
		for _, release := range pins {
			release()
		}
	}()
	if err != nil {
		return Result{}, err
	}
	if err := prepare.Err(); err != nil {
		return Result{}, err
	}
	retainRollback := func(repair *pendingRollback, publication xray.SwitchPublication) {
		s.pending = &pendingPublication{
			generation: id, publication: publication, release: pins, rollback: repair,
		}
		pins = nil
		s.signalRecoveryLocked()
	}
	var switched xray.SwitchResult
	if selectedID != "" {
		if staged, ok := s.Runtime.(stagedRuntime); ok {
			switched, err = staged.BeginSwitch(ctx, selector, selectedID, definition)
		} else {
			switched, err = s.Runtime.Switch(ctx, selector, selectedID, definition)
		}
		if err != nil {
			if switched.Publication != nil {
				repair := &pendingRollback{previous: previousID, selector: switched.Publication}
				if rollbackErr := repair.attempt(false); rollbackErr != nil {
					if switched.Publication.CoreExited() != nil {
						retainRollback(repair, switched.Publication)
					}
					err = errors.Join(err, rollbackErr)
				}
			}
			return Result{}, err
		}
	}
	var rollbackRuntime func() error
	rollback := func(cause error) error {
		repair := &pendingRollback{previous: previousID, pool: rollbackRuntime, selector: switched.Publication}
		repairErr := repair.attempt(false)
		var selectorErr error
		if switched.Publication == nil && switched.Changed {
			if switched.PreviousTag == "" {
				selectorErr = errors.New("prior selector is unknown")
			} else {
				selectorErr = s.Runtime.Restore(ctx, selector, switched.PreviousTag)
			}
		}
		// An old mutable runtime has no captured selector rollback receipt.
		// Only retain a repair the worker can actually execute safely.
		if repairErr != nil && selectorErr == nil &&
			(switched.Publication == nil || switched.Publication.CoreExited() != nil) {
			retainRollback(repair, switched.Publication)
		}
		if err := errors.Join(repairErr, selectorErr); err != nil {
			return errors.Join(cause, fmt.Errorf("runtime rollback uncertain: %w", err))
		}
		return cause
	}
	checkAdmission := func() error {
		if intent := switched.Retirement; intent != nil {
			if !switched.Changed || intent.Tag() != switched.PreviousTag || intent.Key() == "" || intent.CoreExited() == nil || switched.Publication != nil && switched.Publication.CoreExited() != intent.CoreExited() {
				return errors.New("invalid captured retirement ownership")
			}
			if err := intent.BeforePublish(); err != nil {
				return err
			}
		}
		if switched.Publication != nil && switched.Publication.CoreExited() == nil {
			return errors.New("publication has no captured core exit receipt")
		}
		if publication, ok := switched.Publication.(interface{ BeforePublish() error }); ok {
			return publication.BeforePublish()
		}
		return nil
	}
	if err := checkAdmission(); err != nil {
		return Result{}, rollback(err)
	}
	if s.AfterSwitch != nil {
		rollbackRuntime, err = s.AfterSwitch(previous, next)
		if err != nil {
			return Result{}, rollback(fmt.Errorf("runtime pool update failed: %w", err))
		}
	}
	var publishErr error
	if ctx.Err() != nil {
		return Result{}, rollback(ctx.Err())
	}
	if err := checkAdmission(); err != nil {
		return Result{}, rollback(err)
	}
	if metadataOnly {
		publishErr = s.Store.PublishMetadata(id, next)
	} else if s.publish != nil {
		publishErr = s.publish(id)
	} else {
		publishErr = s.Store.Publish(id)
	}
	if err := publishErr; err != nil {
		if generation.PublicationChanged(err) {
			// The pointer may already select the new catalog. Reverting only RAM
			// and Xray here would create a split state. No old handler is retired
			// on this path; a later publication retry must confirm durability.
			s.pending = &pendingPublication{generation: id, publication: switched.Publication, retirement: switched.Retirement, release: pins}
			pins = nil // Catalog-only imports also require durability recovery.
			s.signalRecoveryLocked()
			return Result{GenerationID: id, SelectedID: selectedID, Delta: delta, ParseStats: stats}, err
		}
		return Result{}, rollback(fmt.Errorf("generation publication failed: %w", err))
	}
	oldTag := ""
	if switched.Publication != nil {
		if err := switched.Publication.Commit(); err != nil {
			// The durable pointer already names this catalog. Keep the exact
			// transaction and both reader generations until reconciliation,
			// just as for a lost post-rename durability acknowledgement.
			s.pending = &pendingPublication{generation: id, publication: switched.Publication, retirement: switched.Retirement, release: pins}
			pins = nil
			s.signalRecoveryLocked()
			return Result{GenerationID: id, SelectedID: selectedID, Delta: delta, ParseStats: stats}, fmt.Errorf("catalog published but selector ownership commit is uncertain: %w", err)
		}
	} else if switched.Changed && switched.Retirement == nil {
		oldTag = switched.PreviousTag
	}
	if switched.Retirement != nil {
		s.retirements = append(s.retirements, switched.Retirement)
	}
	return Result{GenerationID: id, SelectedID: selectedID, OldTag: oldTag, Delta: delta, ParseStats: stats}, nil
}
