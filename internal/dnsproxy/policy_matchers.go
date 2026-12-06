package dnsproxy

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
)

// Graph rules share their profile's existing pinned CONNECT listener. A rule
// admitted after DNS startup still uses the same profile port and exact pin.
func (c Config) proxyPolicyPort(policy string) int {
	if port := c.PolicyProxyPorts[policy]; port != 0 {
		return port
	}
	path, graph := strings.CutPrefix(policy, "graph:")
	owner, selector, hasOwner := strings.Cut(path, ":")
	selector, tcp := strings.CutSuffix(selector, ":tcp")
	rule, hasRule := strings.CutPrefix(selector, "rule:")
	if !graph || !hasOwner || !tcp || owner == "" ||
		selector != "default" && (!hasRule || rule == "") {
		return 0
	}
	return c.PolicyProxyPorts[owner]
}

func validateGraphDNSPaths(config Config, policies []Policy) error {
	check := func(path string) error {
		if path == "" {
			return nil
		}
		port := config.proxyPolicyPort(path)
		if config.PathPinner == nil || config.Routes == nil || port < 1024 || port > 65535 {
			return errors.New("graph DNS route has no pinned proxy inlet")
		}
		return nil
	}
	for _, policy := range policies {
		if err := check(policy.GraphPath); err != nil {
			return err
		}
		if err := check(policy.DefaultPoolGraph); err != nil {
			return err
		}
		for _, rule := range policy.Rules {
			if err := check(rule.GraphPath); err != nil {
				return err
			}
		}
	}
	return nil
}

// Share only immutable matching data inside one published generation. Client
// assignment, selected exits, cache keys and upstream transports remain owned
// by their original policies. Rebuild on reload, including external assets.
func compilePolicyMatchers(policies []Policy) (map[string]domainMatcher, error) {
	matchers := make(map[string]domainMatcher, len(policies))
	pools := make(map[string]bool)
	common := make(map[string]bool)
	for _, policy := range policies {
		if !policy.EgressPool && len(policy.SourceCIDRs)+len(policy.SourceMACs) == 0 && policy.CommonPolicy == "" {
			common[policy.ID] = true
		}
		if policy.EgressPool {
			if policy.ID == "" || len(policy.SourceCIDRs)+len(policy.Rules) != 0 {
				return nil, fmt.Errorf("invalid DNS egress pool %s", policy.ID)
			}
			pools[policy.ID] = true
		}
	}
	compiler := &matcherCompiler{}
	validGraph := func(path string) bool {
		return strings.HasPrefix(path, "graph:") && strings.HasSuffix(path, ":tcp") && pools[path]
	}
	type compiledPolicy struct {
		shape   Policy
		matcher domainMatcher
	}
	shared := make([]compiledPolicy, 0, len(policies))
	for _, policy := range policies {
		if policy.CommonPolicy != "" && (policy.EgressPool || !common[policy.CommonPolicy] || len(policy.SourceCIDRs)+len(policy.SourceMACs) == 0) {
			return nil, fmt.Errorf("policy %s has an invalid common DNS policy", policy.ID)
		}
		if policy.GraphPath != "" && (policy.EgressPool || !validGraph(policy.GraphPath)) {
			return nil, fmt.Errorf("policy %s has invalid graph DNS path", policy.ID)
		}
		if policy.DefaultPoolWAN && policy.DefaultPool == "" || policy.DefaultPool != "" && !pools[policy.DefaultPool] ||
			policy.DefaultPoolGraph != "" && (policy.DefaultPool == "" || !validGraph(policy.DefaultPoolGraph)) ||
			policy.DefaultPool != "" && (policy.UnmatchedWAN || policy.EgressPool) {
			return nil, fmt.Errorf("policy %s has invalid default DNS exit", policy.ID)
		}
		for _, rule := range policy.Rules {
			if rule.GraphPath != "" && (rule.Action != "proxy" || rule.PoolID != "" || rule.FallbackToList || !validGraph(rule.GraphPath)) {
				return nil, fmt.Errorf("policy %s DNS rule has invalid graph path", policy.ID)
			}
			if rule.FallbackToList && rule.PoolID == "" {
				return nil, fmt.Errorf("policy %s DNS rule has a fallback without an egress pool", policy.ID)
			}
			if rule.PoolID != "" && (rule.Action != "proxy" || !pools[rule.PoolID]) {
				return nil, fmt.Errorf("policy %s DNS rule has an invalid egress pool", policy.ID)
			}
		}
		shape := policy
		shape.ID, shape.SourceCIDRs = "", nil
		// Keep rule/domain order and every matching and outage option. Do not
		// serialize or copy domain lists just to identify duplicates. With at
		// most eight route policies, direct comparison is cheap; distinct lists
		// usually differ at their first rule or domain.
		var matcher domainMatcher
		var exists bool
		for _, entry := range shared {
			if reflect.DeepEqual(shape, entry.shape) {
				matcher, exists = entry.matcher, true
				break
			}
		}
		if !exists {
			var err error
			matcher, err = compiler.compile(policy, true)
			if err != nil {
				return nil, fmt.Errorf("policy %s DNS routing: %w", policy.ID, err)
			}
			shared = append(shared, compiledPolicy{shape, matcher})
		}
		matchers[policy.ID] = matcher
	}
	return matchers, nil
}

// A rule's action belongs to its policy wrapper. Its immutable domain index can
// be shared with another rule even when actions or outage behavior differ.
// Keep this cache inside one compilation so external assets reload normally.
type compiledDomainLeaf struct {
	shape        Policy
	allowCompact bool
	matcher      domainMatcher
}

type matcherCompiler struct{ leaves []compiledDomainLeaf }

func (compiler *matcherCompiler) cachedLeaf(policy Policy, compact bool) (domainMatcher, bool) {
	policy.ID, policy.SourceCIDRs = "", nil
	for _, leaf := range compiler.leaves {
		if leaf.allowCompact == compact && reflect.DeepEqual(leaf.shape, policy) {
			return leaf.matcher, true
		}
	}
	return domainMatcher{}, false
}

func (compiler *matcherCompiler) rememberLeaf(policy Policy, compact bool, matcher domainMatcher) {
	policy.ID, policy.SourceCIDRs = "", nil
	compiler.leaves = append(compiler.leaves, compiledDomainLeaf{policy, compact, matcher})
}
