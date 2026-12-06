package xray

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"sort"
	"strings"
	"sync"
	"time"
)

// Serializes routing publications while allowing selector updates during compilation.
var routingMu sync.Mutex

func balancerTags(config BaseConfig) []string {
	tags := routingBalancerTags(config)
	sort.Strings(tags)
	return tags
}

func routingBalancerTags(config BaseConfig) []string {
	tags := make([]string, 0, len(config.Policies)+config.ProbeLaneCount()+1)
	defaultGraph := false
	for _, route := range config.GraphRoutes {
		tags = append(tags, route.selectors()...)
		if route.Policy == config.DefaultPolicy && route.Rule == "" {
			defaultGraph = true
		}
	}
	if defaultGraph {
		tags = append(tags, GraphProxyOnlySelector(config.DefaultPolicy))
	}
	if _, ready := config.PackageGraphRoute(); ready {
		tags = append(tags, PackageGraphSelector)
	}
	for _, policy := range config.Policies {
		tags = append(tags, "resproxy-"+policy.ID)
		if policy.HasWANFallback() {
			tags = append(tags, WANFallbackTag(policy.ID))
		}
	}
	tags = append(tags, HealthProbeTags(config)...)
	return append(tags, RefreshProbeTag)
}

func routingBalancers(config BaseConfig, selected map[string]string) []any {
	return routingBalancersFor(routingBalancerTags(config), selected)
}

func routingBalancersFor(tags []string, selected map[string]string) []any {
	balancers := make([]any, 0, len(tags))
	for _, tag := range tags {
		outbound := selected[tag]
		if outbound == "" {
			outbound = "block"
		}
		balancers = append(balancers, map[string]any{
			"tag": tag, "selector": []string{outbound}, "strategy": map[string]any{"type": "random"},
		})
	}
	return balancers
}

// routingDocument makes the current selected handler the *base* selector of
// each replacement balancer. The bundled core carries the latest override at
// publication. This base selector also provides a fail-closed fallback.
func routingDocument(config BaseConfig, balancers []any) ([]byte, error) {
	return json.Marshal(renderBase(config, balancers))
}

// PublishRouting replaces route rules in the running core, preserving every
// policy and probe lane. The caller persists the new ruleset only after this
// returns successfully. On failure, the previous routing is reapplied.
func (m *Manager) PublishRouting(ctx context.Context, previous, next BaseConfig) error {
	return m.publishRouting(ctx, previous, next, nil)
}

// PublishRoutingRemoval changes a subset of a running core's policy rules.
// The original selector slots remain declared so older sessions and an exact
// rollback keep their existing handlers. Only the rules authorize new traffic.
func (m *Manager) PublishRoutingRemoval(ctx context.Context, original, reduced BaseConfig, remove bool) error {
	if len(reduced.Policies) >= len(original.Policies) {
		return errors.New("a routing removal must remove at least one policy")
	}
	if stable, ok := reduced.RetainPolicySlots(original); !ok || !reflect.DeepEqual(stable.PolicySlots, reduced.PolicySlots) {
		return errors.New("a routing removal cannot move a surviving listener")
	}
	for _, policy := range reduced.Policies {
		found := false
		for _, old := range original.Policies {
			if reflect.DeepEqual(policy, old) {
				found = true
				break
			}
		}
		if !found {
			return errors.New("a routing removal cannot change a surviving policy")
		}
	}
	if !remove {
		return m.publishRouting(ctx, reduced, original, &original)
	}
	return m.publishRouting(ctx, original, reduced, &original)
}

func (m *Manager) publishRouting(ctx context.Context, previous, next BaseConfig, slots *BaseConfig) error {
	routingMu.Lock()
	defer routingMu.Unlock()
	if m.Binary == "" || m.Server == "" || m.Run == nil {
		return errors.New("incomplete Xray routing configuration")
	}
	if err := previous.Validate(); err != nil {
		return err
	}
	if err := next.Validate(); err != nil {
		return err
	}
	if reflect.DeepEqual(previous, next) {
		return nil // Do not rebuild an unchanged routing table.
	}
	previousTags, nextTags := balancerTags(previous), balancerTags(next)
	selectedTags := nextTags
	if slots == nil {
		if len(previousTags) != len(nextTags) {
			return errors.New("hot routing change cannot add or remove route lists")
		}
		for index := range previousTags {
			if previousTags[index] != nextTags[index] {
				return errors.New("hot routing change cannot rename route lists")
			}
		}
	} else {
		selectedTags = balancerTags(*slots)
		for _, tags := range [][]string{previousTags, nextTags} {
			for _, tag := range tags {
				if _, found := sort.Find(len(selectedTags), func(i int) int { return strings.Compare(tag, selectedTags[i]) }); !found {
					return errors.New("routing removal requires the original selector slots")
				}
			}
		}
	}
	if m.CoreScope != nil {
		scope, err := m.CoreScope()
		if err != nil {
			return err
		}
		// Compilation, readback and rollback all belong to the core which
		// admitted this routing update. A replacement core loads its own
		// acknowledged state and must never receive this transaction.
		m = &Manager{
			Binary: m.Binary, Server: m.Server, TempDir: m.TempDir,
			Run: scope.Command, RouteObserver: m.RouteObserver,
			CoreScope: func() (*CoreScope, error) { return scope, scope.Err() },
		}
	}
	// Snapshot and initialize overrides in one short critical section. The core
	// preserves changes made after this snapshot, including during rollback.
	selected, err := m.routingSelections(ctx, selectedTags)
	if err != nil {
		return err
	}
	slotConfig := next
	if slots != nil {
		slotConfig = *slots
	}
	balancers := routingBalancers(slotConfig, selected)
	newBody, err := routingDocument(next, balancers)
	if err != nil {
		return err
	}
	if err := m.applyRouting(ctx, newBody, selected, RoutingTimeout(next)); err == nil {
		return nil
	} else {
		// A cancelled update must still restore the prior routing. Keep the
		// routing publication lock until a bounded rollback is confirmed.
		rollbackCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 330*time.Second)
		defer cancel()
		if slots == nil {
			balancers = routingBalancers(previous, selected)
		}
		oldBody, rollbackErr := routingDocument(previous, balancers)
		if rollbackErr == nil {
			rollbackErr = m.applyRouting(rollbackCtx, oldBody, selected, RoutingTimeout(previous))
		}
		if rollbackErr != nil {
			return fmt.Errorf("Xray routing state uncertain: update failed: %v; rollback failed: %w", err, rollbackErr)
		}
		return fmt.Errorf("Xray routing update rolled back: %w", err)
	}
}

func (m *Manager) applyRouting(ctx context.Context, body []byte, selected map[string]string, budget time.Duration) error {
	file, err := os.CreateTemp(m.TempDir, "resproxyd-routing-*.json")
	if err != nil {
		return err
	}
	path := file.Name()
	defer os.Remove(path)
	if err := file.Chmod(0o600); err != nil {
		file.Close()
		return err
	}
	if _, err := file.Write(body); err != nil {
		file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	// adrules has its own three-second RPC deadline unless --timeout is set.
	// A selected country can exceed that on a 256 MiB router even when the
	// routing document is valid. Keep the outer process budget slightly longer
	// than the RPC deadline so failures are returned by Xray, not a killed CLI.
	rpcSeconds := 25
	if budget > 30*time.Second {
		rpcSeconds = 300
	}
	callCtx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	if _, err := m.Run(callCtx, m.Binary, "api", "adrules", fmt.Sprintf("--timeout=%d", rpcSeconds), "--server="+m.Server, path); err != nil {
		if callCtx.Err() != nil {
			return fmt.Errorf("Xray routing API exceeded %s: %w", budget, callCtx.Err())
		}
		return fmt.Errorf("Xray rejected replacement routing rules: %w", err)
	}
	// Do not reapply the pre-compilation snapshot: an emergency switch may
	// have selected a newer handler while adrules was compiling.
	MutationMu.Lock()
	defer MutationMu.Unlock()
	tags := balancerTagsFromSelected(selected)
	actual, err := m.readRoutingSelections(ctx, tags)
	if err != nil {
		return fmt.Errorf("selectors were not confirmed after routing update: %w", err)
	}
	for _, tag := range tags {
		if actual[tag] == "" {
			return fmt.Errorf("selector %q was not confirmed after routing update", tag)
		}
	}

	return nil
}

func balancerTagsFromSelected(selected map[string]string) []string {
	tags := make([]string, 0, len(selected))
	for tag := range selected {
		tags = append(tags, tag)
	}
	sort.Strings(tags)
	return tags
}

func (m *Manager) routingSelections(ctx context.Context, tags []string) (map[string]string, error) {
	MutationMu.Lock()
	defer MutationMu.Unlock()
	selected, err := m.readRoutingSelections(ctx, tags)
	if err != nil {
		return nil, err
	}
	for _, tag := range tags {
		if selected[tag] == "" {
			setBlock := m.override
			if m.CoreScope != nil {
				setBlock = m.Restore
			}
			if err := setBlock(ctx, tag, "block"); err != nil {
				return nil, err
			}
			selected[tag] = "block"
		}
	}
	return selected, nil
}

func (m *Manager) readRoutingSelections(ctx context.Context, tags []string) (map[string]string, error) {
	if m.CoreScope != nil {
		scope, err := m.CoreScope()
		if err != nil {
			return nil, err
		}
		request, cancel := scope.RequestContext(ctx)
		defer cancel()
		return scope.Paths.currentRoutingSelections(request, tags)
	}
	selected := make(map[string]string, len(tags))
	for _, tag := range tags {
		current, err := m.Current(ctx, tag)
		if err != nil {
			return nil, fmt.Errorf("read selector %q: %w", tag, err)
		}
		selected[tag] = current
	}
	return selected, nil
}
