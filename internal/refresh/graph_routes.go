package refresh

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/Ati054/xroute-openwrt/internal/capture"
	"github.com/Ati054/xroute-openwrt/internal/connectiongraph"
	"github.com/Ati054/xroute-openwrt/internal/generation"
	"github.com/Ati054/xroute-openwrt/internal/xray"
)

type GraphRoutePlan struct {
	Route      generation.StateRoute
	Flow       connectiongraph.FlowClass
	Target     string
	Definition json.RawMessage
	StaticTag  string
}

// BeginGraphRouteUpdate binds a prepared source change to the exact core.
// Hot source updates retain the same applied routing permissions and selector
// layout. Changing that policy requires the configuration apply transaction.
func BeginGraphRouteUpdate(ctx context.Context, scope *xray.CoreScope, previous, next *generation.StateSnapshot, epoch uint64,
	available connectiongraph.Availability, defaultPolicy string,
) (GraphRuntimePublication, error) {
	if previous == nil || next == nil || previous.PolicyDigest() != next.PolicyDigest() {
		return nil, generation.ErrInvalidState
	}
	batch, err := StageGraphRoutes(ctx, scope, next, epoch, available, defaultPolicy)
	if batch == nil {
		return nil, err
	}
	return batch, err
}

// StageGraphRoutes stages a validated state in the already-created core.
// Startup and hot publication share the exact same flow planning.
func StageGraphRoutes(ctx context.Context, scope *xray.CoreScope, state *generation.StateSnapshot, epoch uint64,
	available connectiongraph.Availability, defaultPolicy string,
) (*xray.OwnedRouteBatch, error) {
	return stageGraphRoutes(ctx, scope, state, epoch, available, defaultPolicy, nil)
}

func StageAddedGraphRoutes(ctx context.Context, scope *xray.CoreScope, state *generation.StateSnapshot, epoch uint64,
	defaultPolicy string, added map[xray.GraphRouteKey]bool,
) (*xray.OwnedRouteBatch, error) {
	return stageGraphRoutes(ctx, scope, state, epoch, nil, defaultPolicy, added)
}

func stageGraphRoutes(ctx context.Context, scope *xray.CoreScope, state *generation.StateSnapshot, epoch uint64,
	available connectiongraph.Availability, defaultPolicy string, added map[xray.GraphRouteKey]bool,
) (*xray.OwnedRouteBatch, error) {
	if state == nil || defaultPolicy == "" {
		return nil, generation.ErrInvalidState
	}
	manifest, err := state.Manifest()
	var base xray.BaseConfig
	if err != nil || json.Unmarshal(manifest.Resolved, &base) != nil {
		return nil, generation.ErrInvalidState
	}
	packageKey, packageGraph := base.PackageGraphRoute()
	return scope.BeginOwnedRouteBatch(ctx, func(stage func(xray.OwnedRouteChoice) error) error {
		return visitGraphRoutePlans(ctx, state, epoch, available, added, func(plan GraphRoutePlan) error {
			key := xray.GraphRouteKey{Policy: plan.Route.Policy, Rule: plan.Route.Rule}
			choice := xray.OwnedRouteChoice{
				Selector: key.Selector(plan.Flow),
				Node:     plan.Target, Definition: plan.Definition, StaticTag: plan.StaticTag,
			}
			if err := stage(choice); err != nil {
				return err
			}
			if plan.Flow != connectiongraph.TCPFlow {
				return nil
			}
			if choice.StaticTag == "direct-wan" {
				choice.StaticTag = "block"
			}
			if packageGraph && packageKey == key {
				choice.Selector = xray.PackageGraphSelector
				if err := stage(choice); err != nil {
					return err
				}
			}
			if key.Policy == defaultPolicy && key.Rule == "" {
				choice.Selector = xray.GraphProxyOnlySelector(defaultPolicy)
				return stage(choice)
			}
			return nil
		})
	})
}

// VisitGraphRoutePlans evaluates all routes against the same pinned state and
// pool choices. Preparation streams each private definition to the runtime
// coordinator without accumulating a second unbounded inventory in memory.
// The callback stages plans only; it must not publish a selector.
func VisitGraphRoutePlans(ctx context.Context, state *generation.StateSnapshot, epoch uint64, available connectiongraph.Availability, visit func(GraphRoutePlan) error) error {
	return visitGraphRoutePlans(ctx, state, epoch, available, nil, visit)
}

func visitGraphRoutePlans(ctx context.Context, state *generation.StateSnapshot, epoch uint64, available connectiongraph.Availability,
	added map[xray.GraphRouteKey]bool, visit func(GraphRoutePlan) error,
) error {
	if state == nil || visit == nil {
		return generation.ErrInvalidState
	}
	release, err := state.Hold()
	if err != nil {
		return err
	}
	defer release()
	manifest, err := state.Manifest()
	if err != nil {
		return err
	}
	graph := state.Connections()
	bound, choices, err := graph.ResolveBindings(manifest.Bindings, manifest.PoolChoices)
	if err != nil {
		return err
	}
	byID := make(map[string]connectiongraph.Target, len(bound))
	for _, t := range bound {
		byID[t.ID] = t
	}
	capabilities, err := graph.Evaluate(epoch, nil, choices)
	if err != nil {
		return err
	}
	observed := capabilities
	if available != nil {
		observed, err = graph.Evaluate(epoch, available, choices)
		if err != nil {
			return err
		}
	}
	flows := [...]struct {
		class   connectiongraph.FlowClass
		network string
		port    uint16
	}{
		{connectiongraph.TCPFlow, "tcp", 0},
		{connectiongraph.UDPFlow, "udp", 0},
		{connectiongraph.UDP443Flow, "udp", 443},
	}
	compile := xray.NewResolvedPathCompiler()
	for _, route := range manifest.Routes {
		if added != nil && !added[xray.GraphRouteKey{Policy: route.Policy, Rule: route.Rule}] {
			continue
		}
		for _, flow := range flows {
			if err := ctx.Err(); err != nil {
				return err
			}
			entry := GraphRoutePlan{Route: route, Flow: flow.class}
			try := func(logical string) (outage bool, err error) {
				root, exists := bound[logical]
				if !exists {
					return false, generation.ErrInvalidState
				}
				leaf := root
				disableUDP := leaf.DisableUDP
				for leaf.Kind == connectiongraph.Pool && choices[leaf.ID] != "" {
					leaf = byID[choices[leaf.ID]]
					disableUDP = disableUDP || leaf.DisableUDP
				}
				switch {
				case leaf.Kind == connectiongraph.Block || flow.class != connectiongraph.TCPFlow && disableUDP:
					entry.StaticTag = "block"
					return false, nil
				case leaf.Kind == connectiongraph.WAN:
					if route.Outage != "wan" {
						return false, generation.ErrInvalidState
					}
					entry.StaticTag = "direct-wan"
					return false, nil
				case leaf.Kind != connectiongraph.Node && leaf.Kind != connectiongraph.Pool && leaf.Kind != connectiongraph.Interface:
					return false, generation.ErrInvalidState
				}
				if leaf.Kind == connectiongraph.Pool {
					return true, nil
				}
				potential, err := capabilities.CouldCarry(root.ID, flow.network, flow.port)
				if err != nil {
					return false, err
				}
				usable, err := observed.EligibleFor(root.ID, flow.network, flow.port)
				if err != nil {
					return false, err
				}
				if len(usable) == 0 {
					if potential {
						return true, nil
					}
					// A transport restriction is not a proxy outage and
					// cannot authorize WAN or the backup for this flow.
					entry.StaticTag = "block"
					return false, nil
				}
				path, err := graph.Resolve(ctx, observed, root.ID, flow.network, flow.port)
				if err != nil {
					return false, err
				}
				entry.Definition, err = compile(ctx, path)
				if errors.Is(err, capture.ErrSystemVPNUnavailable) {
					return true, nil
				}
				entry.Target = logical
				return false, err
			}
			outage, err := try(route.Target)
			if err != nil {
				return err
			}
			if outage && route.FallbackTarget != "" {
				outage, err = try(route.FallbackTarget)
				if err != nil {
					return err
				}
			}
			if outage {
				if route.Outage != "wan" && route.Outage != "block" {
					return generation.ErrInvalidState
				}
				entry.StaticTag = "block"
				if route.Outage == "wan" {
					entry.StaticTag = "direct-wan"
				}
			}
			if err := visit(entry); err != nil {
				return err
			}
		}
	}
	return nil
}
