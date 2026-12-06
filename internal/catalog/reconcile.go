// Package catalog keeps subscription selections stable across unambiguous
// provider edits. Adapted from SB Gateway 1.6.21 subscription identity rules.
package catalog

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Node contains only client-side connection data. Credentials must be stored
// separately from the public catalog when this package is wired to OpenWrt.
type Node struct {
	Record                 *RecordLocator    `json:"-"`
	Identities             *IdentitySet      `json:"-"`
	DefinitionDigest       string            `json:"-"`
	RuntimeTagDigest       string            `json:"-"`
	HasTransit             bool              `json:"-"`
	CascadeExitChecked     bool              `json:"cascade_exit_checked,omitempty"`
	CascadeExitUnsupported bool              `json:"cascade_exit_unsupported,omitempty"`
	ID                     string            `json:"id"`
	SelectionIdentity      string            `json:"selection_identity"`
	ProviderIdentity       string            `json:"provider_identity,omitempty"`
	ProviderID             string            `json:"provider_id"`
	Label                  string            `json:"label"`
	Country                string            `json:"country,omitempty"`
	City                   string            `json:"city,omitempty"`
	Protocol               string            `json:"protocol"`
	Transport              string            `json:"transport,omitempty"`
	Server                 string            `json:"server"`
	Port                   int               `json:"port"`
	Settings               map[string]any    `json:"settings,omitempty"`
	Credentials            map[string]string `json:"-"`
}

type Delta struct {
	Added           []string
	RuntimeChanged  []string
	MetadataChanged []string
	Removed         []string
}

var slugPattern = regexp.MustCompile(`[^a-z0-9]+`)

// Reconcile matches declared source identities, exact definitions, unique
// endpoints and unique logical matches within a subscription.
func Reconcile(providerID string, previous, incoming []Node) ([]Node, Delta, error) {
	if providerID == "" {
		return nil, Delta{}, errors.New("provider ID is required")
	}
	if len(incoming) == 0 {
		return nil, Delta{}, errors.New("empty subscription cannot replace a working catalog")
	}
	for _, node := range append(append([]Node(nil), previous...), incoming...) {
		if node.ProviderID != providerID || node.Protocol == "" || node.Server == "" || node.Port < 1 || node.Port > 65535 {
			return nil, Delta{}, errors.New("invalid or foreign subscription node")
		}
		if node.ProviderIdentity != "" {
			decoded, err := hex.DecodeString(node.ProviderIdentity)
			if err != nil || len(decoded) != sha256.Size || node.ProviderIdentity != strings.ToLower(node.ProviderIdentity) {
				return nil, Delta{}, errors.New("invalid provider node identity")
			}
		}
		if node.Record != nil && node.Identities != nil && node.Label != node.Identities.Label {
			if _, err := node.Materialize(context.Background()); err != nil {
				return nil, Delta{}, err
			}
		}
	}
	oldBase, newBase := countKeys(previous, stableIdentity), countKeys(incoming, stableIdentity)
	exactKey := func(node Node, counts map[string]int) string {
		base := stableIdentity(node)
		if counts[base] > 1 {
			return base + ":" + credentialIdentity(node)
		}
		return base
	}
	oldExactKey := func(node Node) string { return exactKey(node, oldBase) }
	newExactKey := func(node Node) string { return exactKey(node, newBase) }
	oldStable, newStable := countKeys(previous, oldExactKey), countKeys(incoming, newExactKey)
	oldEndpoint, newEndpoint := countKeys(previous, endpointIdentity), countKeys(incoming, endpointIdentity)
	oldLogical, newLogical := countKeys(previous, logicalIdentity), countKeys(incoming, logicalIdentity)
	oldExactIndex := indexKeys(previous, oldExactKey)
	oldEndpointIndex := indexKeys(previous, endpointIdentity)
	oldLogicalIndex := indexKeys(previous, logicalIdentity)
	providerIdentity := func(node Node) string { return node.ProviderIdentity }
	oldProviderIndex := indexKeys(previous, providerIdentity)
	newProviderCounts := countKeys(incoming, providerIdentity)
	reservedOld := make(map[int]bool)
	providerMatches := make(map[int]int)
	for i, node := range incoming {
		identity := node.ProviderIdentity
		if identity == "" || newProviderCounts[identity] != 1 {
			continue
		}
		if oldIndex, exists := oldProviderIndex[identity]; exists && oldIndex >= 0 {
			providerMatches[i] = oldIndex
			reservedOld[oldIndex] = true
		}
	}
	usedOld := make([]bool, len(previous))
	usedIDs := make(map[string]bool, len(incoming))
	result := make([]Node, 0, len(incoming))
	delta := Delta{}
	for position, candidate := range incoming {
		node := candidate
		node.Settings = cloneSettings(candidate.Settings)
		node.Credentials = cloneCredentials(candidate.Credentials)
		oldIndex, declaredMatch := providerMatches[position]
		if !declaredMatch {
			oldIndex = -1
		}
		findCandidate := func(key string, indexes map[string]int) int {
			i := findIndexed(previous, usedOld, key, indexes, node)
			if i < 0 || reservedOld[i] || (node.ProviderIdentity != "" && previous[i].ProviderIdentity != "") {
				return -1
			}
			return i
		}
		stable := newExactKey(node)
		if oldIndex < 0 && oldStable[stable] == 1 && newStable[stable] == 1 {
			oldIndex = findCandidate(stable, oldExactIndex)
		}
		if oldIndex < 0 {
			endpoint := endpointIdentity(node)
			if oldEndpoint[endpoint] == 1 && newEndpoint[endpoint] == 1 {
				oldIndex = findCandidate(endpoint, oldEndpointIndex)
			}
		}
		if oldIndex < 0 {
			logical := logicalIdentity(node)
			if oldLogical[logical] == 1 && newLogical[logical] == 1 {
				oldIndex = findCandidate(logical, oldLogicalIndex)
			}
		}
		if oldIndex >= 0 && previous[oldIndex].ID != "" && !usedIDs[previous[oldIndex].ID] {
			old := previous[oldIndex]
			usedOld[oldIndex] = true
			node.ID = old.ID
			node.SelectionIdentity = old.SelectionIdentity
			if node.SelectionIdentity == "" {
				node.SelectionIdentity = oldExactKey(old)
			}
			if runtimeIdentity(old) != runtimeIdentity(node) {
				delta.RuntimeChanged = append(delta.RuntimeChanged, node.ID)
			} else if old.ProviderIdentity != node.ProviderIdentity || old.Label != node.Label || old.Country != node.Country || old.City != node.City {
				delta.MetadataChanged = append(delta.MetadataChanged, node.ID)
			}
		} else {
			if node.ProviderIdentity == "" {
				node.ID = newNodeID(node, newBase[stableIdentity(node)] > 1)
				node.SelectionIdentity = locationIdentity(providerID, stable, node.Country)
			} else {
				node.ID = "node-" + node.ProviderIdentity
			}
			base := node.ID
			for suffix := 2; usedIDs[node.ID]; suffix++ {
				node.ID = fmt.Sprintf("%s-%d", base, suffix)
			}
			delta.Added = append(delta.Added, node.ID)
		}
		usedIDs[node.ID] = true
		result = append(result, node)
	}
	for index, old := range previous {
		if !usedOld[index] {
			delta.Removed = append(delta.Removed, old.ID)
		}
	}
	return result, delta, nil
}

// InitialSelectionIdentities gives a connection importer the same location
// identifiers as the flat catalog before either has reconciled with history.
func InitialSelectionIdentities(providerID string, nodes []Node) []string {
	counts := countKeys(nodes, stableIdentity)
	ids := make([]string, len(nodes))
	for i, node := range nodes {
		stable := stableIdentity(node)
		if counts[stable] > 1 {
			stable += ":" + credentialIdentity(node)
		}
		ids[i] = locationIdentity(providerID, stable, node.Country)
	}
	return ids
}

func locationIdentity(providerID, stable, country string) string {
	return digest([]string{providerID, stable, strings.ToUpper(country)})[:24]
}

// Index identities once: recomputing JSON and SHA-256 for every candidate
// made a stable subscription refresh quadratic in catalog size. Ambiguous
// identities remain unusable even if one duplicate was already consumed.
func indexKeys(nodes []Node, identity func(Node) string) map[string]int {
	indexes := make(map[string]int, len(nodes))
	for i, node := range nodes {
		key := identity(node)
		if _, exists := indexes[key]; exists {
			indexes[key] = -1
		} else {
			indexes[key] = i
		}
	}
	return indexes
}

func findIndexed(previous []Node, used []bool, key string, indexes map[string]int, current Node) int {
	i, exists := indexes[key]
	if !exists || i < 0 || used[i] || knownCountryChanged(previous[i], current) {
		return -1
	}
	return i
}

func knownCountryChanged(old, current Node) bool {
	return old.Country != "" && current.Country != "" && !strings.EqualFold(old.Country, current.Country)
}

func countKeys(nodes []Node, identity func(Node) string) map[string]int {
	counts := make(map[string]int, len(nodes))
	for _, node := range nodes {
		counts[identity(node)]++
	}
	return counts
}

func stableIdentity(node Node) string {
	if node.Identities != nil && node.Identities.Label == node.Label {
		return node.Identities.Stable
	}
	if node.Record != nil {
		full, err := node.Materialize(context.Background())
		if err != nil {
			return "unavailable:" + node.ID
		}
		return stableIdentity(full)
	}
	return digest(struct {
		Label, Protocol, Transport, Server string
		Port                               int
		Settings                           map[string]any
	}{node.Label, node.Protocol, node.Transport, node.Server, node.Port, node.Settings})[:24]
}

func endpointIdentity(node Node) string {
	if node.Identities != nil {
		return node.Identities.Endpoint
	}
	return digest(struct {
		Protocol, Transport, Server string
		Port                        int
		Settings                    map[string]any
	}{node.Protocol, node.Transport, node.Server, node.Port, node.Settings})
}

func logicalIdentity(node Node) string {
	return digest([]string{node.Label, node.Protocol, node.Transport})
}

func runtimeIdentity(node Node) string {
	if node.Identities != nil {
		return node.Identities.Runtime
	}
	return digest(struct {
		Protocol, Transport, Server string
		Port                        int
		Settings                    map[string]any
		Credentials                 map[string]string
	}{node.Protocol, node.Transport, node.Server, node.Port, node.Settings, node.Credentials})
}

func newNodeID(node Node, duplicate bool) string {
	slug := strings.Trim(slugPattern.ReplaceAllString(strings.ToLower(node.Label), "-"), "-")
	if len(slug) > 48 {
		slug = strings.TrimRight(slug[:48], "-")
	}
	if slug == "" {
		slug = "node"
	}
	identity := node.ProviderID + ":" + stableIdentity(node) + ":" + strings.ToUpper(node.Country)
	if duplicate {
		identity += credentialIdentity(node)[:12]
	}
	return slug + "-" + digest(identity)[:10]
}

func digest(value any) string {
	body, _ := json.Marshal(value) // All input types in this package are JSON-compatible.
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

func credentialIdentity(node Node) string {
	if node.Identities != nil {
		return node.Identities.Credentials
	}
	return digest(node.Credentials)
}

func cloneSettings(settings map[string]any) map[string]any {
	if settings == nil {
		return nil
	}
	body, _ := json.Marshal(settings)
	var clone map[string]any
	_ = json.Unmarshal(body, &clone)
	return clone
}

func cloneCredentials(credentials map[string]string) map[string]string {
	if credentials == nil {
		return nil
	}
	clone := make(map[string]string, len(credentials))
	for key, value := range credentials {
		clone[key] = value
	}
	return clone
}

// SortedIDs is a stable display helper; catalog order itself follows the feed.
func SortedIDs(nodes []Node) []string {
	ids := make([]string, 0, len(nodes))
	for _, node := range nodes {
		ids = append(ids, node.ID)
	}
	sort.Strings(ids)
	return ids
}
