package subscription

import (
	"errors"
	"slices"

	"github.com/Ati054/xroute-openwrt/internal/connectiongraph"
)

func isInvalidGraphConnection(err error) bool {
	var parse *subscriptionParseError
	return errors.As(err, &parse) && parse.code == "invalid-connection"
}

func omitSkippedConnections(pools []ImportedPool, targets []connectiongraph.Target, skipped map[string]bool, wan string) error {
	updated := make(map[string]*ImportedPool)
	byID := make(map[string]*ImportedPool, len(pools))
	for i := range pools {
		pool := &pools[i]
		byID[pool.ID] = pool
		if skipped[pool.Options.Preferred] {
			return graphFailure("invalid-pool-default")
		}
		members := slices.DeleteFunc(slices.Clone(pool.Members), func(id string) bool { return skipped[id] })
		if len(members) == 0 {
			return graphFailure("empty-pool")
		}
		if len(members) != len(pool.Members) {
			updated[pool.ID] = pool
			pool.Members = members
		}
	}
	for i := range targets {
		target := &targets[i]
		if skipped[target.Transit] {
			return graphFailure("invalid-transit-reference")
		}
		if pool := updated[target.ID]; pool != nil {
			// A mixed feed may include an explicitly allowed WAN fallback.
			// Never promote WAN to a group's initial choice by removing its
			// first proxy. Nested selectors must obey the same rule.
			if pool.Options.Preferred == "" && skipped[target.Members[0]] && defaultUsesWAN(pool.Members[0], byID, wan) {
				return graphFailure("invalid-pool-default")
			}
			revision, err := pool.Options.Revision(pool.Members)
			if err != nil {
				return graphFailure("pool-default-not-member")
			}
			target.Members, target.Revision = pool.Members, revision
		}
	}
	return nil
}

func defaultUsesWAN(id string, byID map[string]*ImportedPool, wan string) bool {
	seen := make(map[string]bool)
	for id != wan {
		pool := byID[id]
		if pool == nil || seen[id] {
			return false
		}
		seen[id] = true
		id = firstNonEmpty(pool.Options.Preferred, pool.Members[0])
	}
	return true
}
