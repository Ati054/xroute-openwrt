package dnsproxy

import (
	"net/netip"
	"slices"
)

type policyAssignments struct {
	prefixes []policyPrefix
	active   map[string]bool
	common   bool
}

func buildPolicyAssignments(policies []Policy) (*policyAssignments, error) {
	view := &policyAssignments{active: make(map[string]bool, len(policies)), common: len(policies) == 0}
	for _, policy := range policies {
		if policy.EgressPool {
			continue
		}
		view.active[policy.ID] = !policy.Suspended
		view.common = view.common || len(policy.SourceCIDRs)+len(policy.SourceMACs) == 0
		for _, raw := range policy.SourceCIDRs {
			prefix, err := netip.ParsePrefix(raw)
			if err != nil {
				return nil, err
			}
			view.prefixes = append(view.prefixes, policyPrefix{policy.ID, prefix})
		}
	}
	return view, nil
}

// SuspendPolicySources fences requests owned by a policy that is being
// removed. In particular a still-bound DNS scope cannot fall through to WAN.
func SuspendPolicySources(policies []Policy, ids map[string]bool) []Policy {
	next := slices.Clone(policies)
	for i := range next {
		next[i].Suspended = ids[next[i].ID]
	}
	return next
}

type dnsAssignment struct {
	policy  string
	direct  bool
	blocked bool
}

func (s *server) assignmentLocked(source netip.Addr, scope string) dnsAssignment {
	policy, assigned := s.policyForSourceLocked(source)
	assignment := dnsAssignment{policy: policy, direct: source.IsLoopback() || !assigned}
	if scope != "" {
		assignment = dnsAssignment{policy: scope}
	}
	if !assignment.direct && s.assignments != nil && (scope != "" || len(s.assignments.active) != 0) {
		assignment.blocked = !s.assignments.active[assignment.policy]
	}
	return assignment
}

func (s *server) currentAssignment(source netip.Addr, scope string) dnsAssignment {
	s.matcherMu.RLock()
	defer s.matcherMu.RUnlock()
	return s.assignmentLocked(source, scope)
}

func (s *server) authorizeDNS(source netip.Addr, scope, name string) (dnsAssignment, string, bool, bool, dnsWANPermission) {
	s.matcherMu.RLock()
	defer s.matcherMu.RUnlock()
	assignment := s.assignmentLocked(source, scope)
	if assignment.blocked {
		return assignment, blockedByRule, false, false, noDNSWAN
	}
	if assignment.direct {
		return assignment, assignment.policy, true, false, noDNSWAN
	}
	target, direct, fallback, permission := s.matchDNSRouteLocked(assignment.policy, name)
	return assignment, target, direct, fallback, permission
}
