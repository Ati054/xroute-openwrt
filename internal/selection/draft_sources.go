package selection

import (
	"context"
	"errors"
	"net/url"
	"strings"

	"github.com/Ati054/xroute-openwrt/internal/catalog"
)

type DraftSelector struct {
	Order  []string `json:"order"`
	Filter Filter   `json:"filter"`
}

type DraftSourceCheck struct {
	Removed               []string        `json:"removed"`
	Surviving             []string        `json:"surviving"`
	Selectors             []DraftSelector `json:"selectors"`
	SubscriptionSelectors []string        `json:"subscription_selectors"`
}

var errRemovedDraftSource = errors.New("source removal could invalidate a route draft")

// Check tests only source references and selectors from the private route
// draft. An unscoped selection remains usable if a configured provider still
// has an eligible node. A missing catalog cannot authorize a changed selector
// if the removed source has already disappeared from the available metadata.
func (request DraftSourceCheck) Check(ctx context.Context, inventory func(context.Context) ([]catalog.Node, error)) error {
	removed := make(map[string]bool, len(request.Removed))
	for _, id := range request.Removed {
		removed[id] = true
	}
	for _, token := range request.SubscriptionSelectors {
		value, ok := strings.CutPrefix(token, "subscription:")
		id, err := url.PathUnescape(value)
		if !ok || err != nil || removed[id] {
			return errRemovedDraftSource
		}
	}
	if len(request.Selectors) == 0 {
		return nil
	}

	nodes, err := inventory(ctx)
	if err != nil {
		return err
	}
	retained := make(map[string]bool, len(request.Surviving))
	for _, id := range request.Surviving {
		retained[id] = true
	}
	seenRemoved := make(map[string]bool, len(request.Removed))
	for _, node := range nodes {
		if removed[node.ProviderID] {
			seenRemoved[node.ProviderID] = true
		}
	}
	for _, selector := range request.Selectors {
		if err := checkDraftSelector(ctx, selector, nodes, removed, retained, len(seenRemoved) != len(removed)); err != nil {
			return err
		}
	}
	return nil
}

func checkDraftSelector(ctx context.Context, selector DraftSelector, nodes []catalog.Node, removed, retained map[string]bool, missingCatalog bool) error {
	if len(selector.Order) == 0 {
		return nil
	}
	if err := selector.Filter.Validate(); err != nil {
		return err
	}
	for _, token := range selector.Order {
		if err := validateSelector(token); err != nil {
			return err
		}
	}
	include, _ := parseNameFilter(selector.Filter.Include)
	exclude, _ := parseNameFilter(selector.Filter.Exclude)
	lost := missingCatalog
	for _, node := range nodes {
		if err := ctx.Err(); err != nil {
			return err
		}
		kept := retained[node.ProviderID]
		if (!kept && (lost || !removed[node.ProviderID])) || !selector.Filter.matchesNames(node, include, exclude) {
			continue
		}
		for _, token := range selector.Order {
			if matches(token, node) {
				if kept {
					return nil
				}
				lost = true
				break
			}
		}
	}
	if lost {
		return errRemovedDraftSource
	}
	return nil
}
