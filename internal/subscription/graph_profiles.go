package subscription

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
)

type xrayProfileScope struct {
	label, scope string
	outbounds    []any
}

// Xray subscription arrays contain complete independent configurations, each
// commonly reusing tags such as "proxy" and "direct". Scope references inside
// each profile before combining its connections with the source graph.
func expandXrayProfileGraphs(root map[string]any) (map[string]any, error) {
	items, ok := root["outbounds"].([]any)
	if !ok {
		return root, nil
	}
	profiles := false
	budget := MaxFeedBytes
	for _, item := range items {
		if out := object(item); out["outbounds"] != nil && value(out, "protocol", "type") == "" {
			profiles = true
			break
		}
	}
	if !profiles {
		normalized, _, err := normalizeLegacyXrayOutbounds(items, &budget)
		if err != nil {
			return nil, err
		}
		root["outbounds"] = normalized
		return root, nil
	}
	normalizedProfiles := make([]xrayProfileScope, 0, len(items))
	scopeGroups := make(map[string][]int, len(items))
	for _, item := range items {
		profile := object(item)
		outbounds, ok := profile["outbounds"].([]any)
		if !ok || len(outbounds) == 0 {
			return nil, graphFailure("invalid-profile")
		}
		outbounds, _, err := normalizeLegacyXrayProfile(profile, outbounds, &budget)
		if err != nil {
			return nil, err
		}
		label := value(profile, "remarks", "remark")
		scope := xrayProfileBaseScope(label, outbounds)
		scopeGroups[scope] = append(scopeGroups[scope], len(normalizedProfiles))
		normalizedProfiles = append(normalizedProfiles, xrayProfileScope{label: label, scope: scope, outbounds: outbounds})
	}

	for scope, group := range scopeGroups {
		if len(group) == 1 {
			continue
		}
		variants := make([]string, len(group))
		distinct := false
		for i, index := range group {
			variant, err := xrayProfileVariantScope(normalizedProfiles[index].outbounds)
			if err != nil {
				return nil, err
			}
			variants[i] = variant
			distinct = distinct || variant != variants[0]
		}
		// Only distinct collisions need new IDs. Identical repetitions
		// keep the existing profile's ID.
		if distinct {
			for i, index := range group {
				normalizedProfiles[index].scope = scope + "-" + variants[i]
			}
		}
	}

	combined := []any{}
	seenScopes := make(map[string]bool, len(normalizedProfiles))
	sharedTransits, err := sharedXrayProfileTransits(normalizedProfiles)
	if err != nil {
		return nil, err
	}
	emittedTransits := make(map[string]bool)
	for _, profile := range normalizedProfiles {
		scope, outbounds := profile.scope, profile.outbounds
		if seenScopes[scope] {
			// This profile repeats the same imported outbounds. Original
			// DNS, inbounds and routing are outside the subscription graph.
			continue
		}
		seenScopes[scope] = true
		scope += "/"
		aliases := map[string]string{}
		for _, item := range outbounds {
			out := object(item)
			tag := value(out, "tag")
			if tag == "" {
				return nil, graphFailure("missing-profile-tag")
			}
			if _, exists := aliases[tag]; exists {
				return nil, graphFailure("ambiguous-name")
			}
			aliases[tag] = scope + tag
			if shared := sharedTransits[aliases[tag]]; shared != "" {
				aliases[tag] = shared
			}
			if plainPolicyBuiltin(out) {
				switch value(out, "protocol") {
				case "freedom", "direct":
					aliases[tag] = "DIRECT"
				case "blackhole", "block":
					aliases[tag] = "REJECT"
				}
			}
		}
		for _, item := range outbounds {
			out := cloneJSONObject(object(item))
			tag := value(out, "tag")
			if aliases[tag] == "DIRECT" || aliases[tag] == "REJECT" {
				continue
			}
			if sharedTransits[scope+tag] != "" {
				if emittedTransits[aliases[tag]] {
					continue
				}
				emittedTransits[aliases[tag]] = true
			}
			out["tag"] = aliases[tag]
			if profile.label != "" {
				out["_display_name"] = profile.label
			}
			for _, key := range []string{"dialer-proxy", "detour"} {
				if ref := value(out, key); ref != "" {
					resolved := aliases[ref]
					if resolved == "" {
						return nil, graphFailure("missing-profile-reference")
					}
					out[key] = resolved
				}
			}
			if sockopt := object(object(out["streamSettings"])["sockopt"]); sockopt != nil {
				if ref := value(sockopt, "dialerProxy"); ref != "" {
					resolved := aliases[ref]
					if resolved == "" {
						return nil, graphFailure("missing-profile-reference")
					}
					sockopt["dialerProxy"] = resolved
				}
			}
			combined = append(combined, out)
		}
	}
	return map[string]any{"outbounds": combined}, nil
}

// Two profile-local references can use the same standalone bridge. Qualify
// references first, then share only identical definitions and display names.
// A transit with its own dependency must keep its profile-local path.
func sharedXrayProfileTransits(profiles []xrayProfileScope) (map[string]string, error) {
	occurrences := make(map[string][]string)
	seenScopes := make(map[string]bool, len(profiles))
	for _, profile := range profiles {
		if seenScopes[profile.scope] {
			continue
		}
		seenScopes[profile.scope] = true
		references := make(map[string]bool)
		for _, item := range profile.outbounds {
			for _, ref := range xrayProfileReferences(object(item)) {
				if ref != "" {
					references[ref] = true
				}
			}
		}
		for _, item := range profile.outbounds {
			out := object(item)
			tag := value(out, "tag")
			if !references[tag] || plainPolicyBuiltin(out) || xrayProfileReferences(out) != [3]string{} {
				continue
			}
			data, err := canonicalJSON([]any{profile.label, out})
			if err != nil {
				return nil, graphFailure("invalid-profile")
			}
			sum := sha256.Sum256(data)
			shared := "shared-transit-" + hex.EncodeToString(sum[:])
			occurrences[shared] = append(occurrences[shared], profile.scope+"/"+tag)
		}
	}
	aliases := make(map[string]string)
	for shared, tags := range occurrences {
		if len(tags) > 1 {
			for _, tag := range tags {
				aliases[tag] = shared
			}
		}
	}
	return aliases, nil
}

func xrayProfileReferences(out map[string]any) [3]string {
	socket := object(object(out["streamSettings"])["sockopt"])
	return [3]string{value(out, "dialer-proxy"), value(out, "detour"), value(socket, "dialerProxy")}
}

func xrayProfileBaseScope(label string, outbounds []any) string {
	signatures := []string{label}
	for _, item := range outbounds {
		out := object(item)
		settings := object(out["settings"])
		endpoint := value(settings, "address") + ":" + value(settings, "port")
		for _, key := range []string{"servers", "vnext"} {
			if servers, ok := settings[key].([]any); ok && len(servers) == 1 {
				server := object(servers[0])
				endpoint = value(server, "address") + ":" + value(server, "port")
			}
		}
		if peers, ok := settings["peers"].([]any); ok && len(peers) > 0 {
			endpoint = value(object(peers[0]), "endpoint")
		}
		signatures = append(signatures, value(out, "tag")+"\x00"+value(out, "protocol")+"\x00"+endpoint)
	}
	sort.Strings(signatures)
	data, _ := canonicalJSON(signatures)
	sum := sha256.Sum256(data)
	return "profile-" + hex.EncodeToString(sum[:12])
}

func xrayProfileVariantScope(outbounds []any) (string, error) {
	digests := make([]string, 0, len(outbounds))
	for _, item := range outbounds {
		data, err := canonicalJSON(item)
		if err != nil {
			return "", graphFailure("invalid-profile")
		}
		sum := sha256.Sum256(data)
		digests = append(digests, hex.EncodeToString(sum[:]))
	}
	sort.Strings(digests)
	data, _ := canonicalJSON(digests)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}
