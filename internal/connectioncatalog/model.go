// Package connectioncatalog stores connection definitions separately from the
// paths and pools that use them. A generation is self-contained; references
// never name files or records in another generation.
package connectioncatalog

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Ati054/xroute-openwrt/internal/connectiongraph"
	"github.com/Ati054/xroute-openwrt/internal/outbounddefinition"
	"github.com/Ati054/xroute-openwrt/internal/subscriptioncatalog"
)

// LocalSource is reserved for targets built from applied router settings.
// Normal subscription IDs use the settings identifier grammar without ':'.
const LocalSource = "local:xroute"

const Schema = 1

var (
	ErrInvalid              = errors.New("connection catalog: invalid data")
	ErrLimit                = errors.New("connection catalog: byte budget exceeded")
	ErrClosed               = errors.New("connection catalog: closed")
	ErrIntegrity            = errors.New("connection catalog: integrity check failed")
	ErrUnsupportedTransport = errors.New("connection catalog: unsupported outer transport requirements")
)

// Base owns only its own Xray outbound, including private credentials. It must
// not contain a tag or a hidden detour. Paths name a Base and their own transit.
type Base struct {
	ID         string          `json:"id"`
	Source     string          `json:"source"`
	Definition json.RawMessage `json:"-"`
}

const StandbyPoolMode = "standby"

// PoolOptions are behavior, not presentation. Unsupported modes/options must
// be rejected by the importer rather than discarded on the way to this type.
type PoolOptions struct {
	Mode              string  `json:"mode"`
	Dialect           string  `json:"dialect,omitempty"`
	Preferred         string  `json:"preferred,omitempty"`
	ProbeURL          string  `json:"probe_url,omitempty"`
	IntervalMS        *int64  `json:"interval_ms,omitempty"`
	ToleranceMS       *uint32 `json:"tolerance_ms,omitempty"`
	IdleTimeoutMS     *int64  `json:"idle_timeout_ms,omitempty"`
	TimeoutMS         *uint32 `json:"timeout_ms,omitempty"`
	MaxFailures       *uint32 `json:"max_failures,omitempty"`
	Lazy              *bool   `json:"lazy,omitempty"`
	ExpectedStatus    string  `json:"expected_status,omitempty"`
	InterruptExisting bool    `json:"interrupt_existing,omitempty"`
	DisableUDP        bool    `json:"disable_udp,omitempty"`
}

func (p PoolOptions) Validate() error {
	if p.Mode != "select" && p.Mode != "url-test" && p.Mode != "fallback" &&
		!(p.Mode == StandbyPoolMode && p.Dialect == "xroute") {
		return ErrInvalid
	}
	if p.Dialect != "" && p.Dialect != "xroute" && p.Dialect != "clash" && p.Dialect != "sing-box" {
		return ErrInvalid
	}
	for _, n := range []*int64{p.IntervalMS, p.IdleTimeoutMS} {
		if n != nil && *n < 0 {
			return ErrInvalid
		}
	}
	if p.ProbeURL != "" {
		u, err := url.Parse(p.ProbeURL)
		if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.Fragment != "" {
			return ErrInvalid
		}
	}
	if p.ExpectedStatus != "" && p.ExpectedStatus != "*" {
		for _, part := range strings.Split(p.ExpectedStatus, "/") {
			bounds := strings.Split(part, "-")
			if len(bounds) > 2 {
				return ErrInvalid
			}
			last := 0
			for _, b := range bounds {
				n, err := strconv.Atoi(b)
				if err != nil || len(b) != 3 || n < 100 || n > 599 || n < last {
					return ErrInvalid
				}
				last = n
			}
		}
	}
	return nil
}

func (p PoolOptions) Revision(members []string) (string, error) {
	if p.Validate() != nil {
		return "", ErrInvalid
	}
	preferred := -1
	for i, ref := range members {
		if ref == p.Preferred {
			preferred = i
		}
	}
	if p.Preferred != "" && preferred < 0 {
		return "", ErrInvalid
	}
	p.Preferred = ""
	body, _ := json.Marshal(struct {
		Pool      PoolOptions
		Preferred int
	}{p, preferred})
	return digest(body), nil
}

type Target struct {
	Source string              `json:"source"`
	Label  string              `json:"label,omitempty"`
	Node   *NodeClassification `json:"node,omitempty"`
	// LogicalIdentity, when provided, must be derived by an admitted source
	// adapter with protocol, transport and parent-context guards. A display
	// label alone is not a safe reconciliation identity.
	LogicalIdentity string                 `json:"logical_identity,omitempty"`
	Base            string                 `json:"base,omitempty"`
	BaseSource      string                 `json:"base_source,omitempty"`
	Pool            *PoolOptions           `json:"pool,omitempty"`
	Interface       string                 `json:"interface,omitempty"`
	InterfaceDNS    []string               `json:"interface_dns,omitempty"`
	Graph           connectiongraph.Target `json:"graph"`
	// This projection is supplied by Store only when deriving local targets.
	// The persisted source of truth remains the admitted base transport.
	CascadeExitUnsupported bool `json:"-"`
}

// DefinitionSource is the owner of the private base. Router-defined paths
// can reuse a subscription connection without copying its credentials.
func (t Target) DefinitionSource() string {
	if t.BaseSource != "" {
		return t.BaseSource
	}
	return t.Source
}

// NodeClassification is the display and filter inventory a provider node
// contributes. Endpoints and credentials remain in separately read bases.
type NodeClassification struct {
	Protocol          string `json:"protocol"`
	Transport         string `json:"transport,omitempty"`
	Country           string `json:"country,omitempty"`
	City              string `json:"city,omitempty"`
	Position          int    `json:"position"`
	SelectionIdentity string `json:"selection_identity,omitempty"`
}

func (n NodeClassification) valid() bool {
	if !validID(n.Protocol) || n.Transport != "" && !validID(n.Transport) || n.Position < 0 ||
		len(n.City) > 512 || !utf8.ValidString(n.City) {
		return false
	}
	if n.SelectionIdentity != "" {
		decoded, err := hex.DecodeString(n.SelectionIdentity)
		if err != nil || len(decoded) != 12 || n.SelectionIdentity != strings.ToLower(n.SelectionIdentity) {
			return false
		}
	}
	return n.Country == "" ||
		len(n.Country) == 2 && n.Country[0] >= 'A' && n.Country[0] <= 'Z' && n.Country[1] >= 'A' && n.Country[1] <= 'Z'
}

type Draft struct {
	Bases   []Base
	Targets []Target
}

// GraphBytes bounds metadata retained by a snapshot, including edges and
// labels. Definition bytes are separately limited by the backing disk store
// and each detached plan. These are byte quotas, not node or hop counts.
type Limits struct {
	Storage    subscriptioncatalog.Limits
	GraphBytes int64
	PlanBytes  int64
}

func limits(l Limits) (Limits, error) {
	d := subscriptioncatalog.DefaultLimits()
	if l.Storage.MinFreeBytes == 0 {
		l.Storage.MinFreeBytes = subscriptioncatalog.OpenWrtReserve
	}
	if l.Storage.MaxRecordBytes == 0 {
		l.Storage.MaxRecordBytes = d.MaxRecordBytes
	}
	if l.Storage.MaxCanonicalBytes == 0 {
		l.Storage.MaxCanonicalBytes = d.MaxCanonicalBytes
	}
	if l.Storage.MaxDiskBytes == 0 {
		l.Storage.MaxDiskBytes = d.MaxDiskBytes
	}
	if l.GraphBytes == 0 {
		l.GraphBytes = 16 << 20
	}
	if l.PlanBytes == 0 {
		l.PlanBytes = 8 << 20
	}
	if l.GraphBytes < 1 || l.PlanBytes < 1 || l.Storage.MaxRecordBytes < 1 || l.Storage.MaxRecordBytes > d.MaxRecordBytes || l.Storage.MaxCanonicalBytes < 1 || l.Storage.MaxDiskBytes < 1 {
		return l, ErrLimit
	}
	return l, nil
}

type baseMetadata struct {
	Source    string                    `json:"source"`
	Revision  string                    `json:"revision"`
	Bytes     int64                     `json:"bytes"`
	Transport connectiongraph.Transport `json:"transport"`
}

type metadata struct {
	Schema int           `json:"schema"`
	Kind   string        `json:"kind"`
	Base   *baseMetadata `json:"base,omitempty"`
	Target *Target       `json:"target,omitempty"`
}

func validID(s string) bool {
	if len(s) == 0 || len(s) > 160 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("-_:.", c)) {
			return false
		}
	}
	return true
}

// OpenWrt subscription names can contain spaces. Source names are hashed for
// storage identity and compared as labels, never used as catalog file names.
func validSourceID(s string) bool {
	return len(s) <= 160 && strings.TrimSpace(s) == s && validID(strings.ReplaceAll(s, " ", ""))
}

func digest(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func decodeStrict(body []byte, value any) error {
	d := json.NewDecoder(bytes.NewReader(body))
	d.DisallowUnknownFields()
	if d.Decode(value) != nil {
		return ErrInvalid
	}
	if d.Decode(new(any)) != io.EOF {
		return ErrInvalid
	}
	return nil
}

func canonicalDefinition(body json.RawMessage) (json.RawMessage, string, error) {
	obj, err := outbounddefinition.Decode(body)
	if err != nil {
		return nil, "", ErrInvalid
	}
	protocol, ok := obj["protocol"].(string)
	if !ok || protocol == "" {
		return nil, "", ErrInvalid
	}
	for _, key := range []string{"tag", "proxySettings", "_xroute_path"} {
		if _, exists := obj[key]; exists {
			return nil, "", ErrInvalid
		}
	}
	if refs, err := outbounddefinition.References(obj); err != nil || len(refs) != 0 {
		return nil, "", ErrInvalid
	}
	// Never let private JSON smuggle a dependency past the checked graph.
	if stream, exists := obj["streamSettings"]; exists && stream != nil {
		m, ok := stream.(map[string]any)
		if !ok {
			return nil, "", ErrInvalid
		}
		if socket, exists := m["sockopt"]; exists && socket != nil {
			s, ok := socket.(map[string]any)
			if !ok {
				return nil, "", ErrInvalid
			}
			if _, exists := s["dialerProxy"]; exists {
				return nil, "", ErrInvalid
			}
		}
	}
	canonical, err := json.Marshal(obj)
	if err != nil {
		return nil, "", ErrInvalid
	}
	return canonical, digest(canonical), nil
}

// CanonicalOwnDefinition is shared with source adapters so identical own
// connections can be interned before Build. It never removes a transport field
// or detour to make a document fit the catalog model.
func CanonicalOwnDefinition(body json.RawMessage) (json.RawMessage, string, error) {
	return canonicalDefinition(body)
}

func ownRevision(t Target, base map[string]baseMetadata) (string, error) {
	if len(t.InterfaceDNS) > 0 && t.Graph.Kind != connectiongraph.Interface {
		return "", ErrInvalid
	}
	switch t.Graph.Kind {
	case connectiongraph.Node:
		b, ok := base[t.Base]
		if !ok || b.Source != t.DefinitionSource() || t.Pool != nil || t.Interface != "" {
			return "", ErrInvalid
		}
		if t.BaseSource != "" && (t.Source != LocalSource || t.BaseSource == t.Source || t.Graph.Transit == "") {
			return "", ErrInvalid
		}
		if b.Transport.UnresolvedDetour && t.Graph.Transit != "" {
			return "", ErrUnsupportedTransport
		}
		if !b.Transport.Allows(t.Graph) {
			return "", ErrInvalid
		}
		return b.Revision, nil
	case connectiongraph.Pool:
		if t.Base != "" || t.BaseSource != "" || t.Interface != "" || t.Pool == nil {
			return "", ErrInvalid
		}
		// Preferred references are aliases. Hash its ordered member position,
		// while connectiongraph hashes the members' effective revisions.
		return t.Pool.Revision(t.Graph.Members)
	case connectiongraph.Interface:
		if t.Source != LocalSource || t.Base != "" || t.BaseSource != "" || t.Pool != nil || !validID(t.Interface) {
			return "", ErrInvalid
		}
		if len(t.InterfaceDNS) > 3 {
			return "", ErrInvalid
		}
		for _, server := range t.InterfaceDNS {
			ip, err := netip.ParseAddr(server)
			if err != nil || ip.Zone() != "" || ip.IsUnspecified() || ip.IsLoopback() || ip.IsMulticast() {
				return "", ErrInvalid
			}
		}
		key := "interface\x00" + t.Interface
		for _, server := range t.InterfaceDNS {
			key += "\x00" + server
		}
		return digest([]byte(key)), nil
	case connectiongraph.WAN, connectiongraph.Block:
		if t.Base != "" || t.BaseSource != "" || t.Pool != nil || t.Interface != "" {
			return "", ErrInvalid
		}
		return digest([]byte(t.Graph.Kind)), nil
	default:
		return "", ErrInvalid
	}
}

func validateTargets(targets map[string]Target, bases map[string]baseMetadata) (*connectiongraph.Validated, error) {
	ids := make([]string, 0, len(targets))
	for id := range targets {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	g := connectiongraph.Graph{}
	for _, id := range ids {
		t := targets[id]
		if id != t.Graph.ID || !validSourceID(t.Source) || !utf8.ValidString(t.Label) || t.LogicalIdentity != "" && !validDigest(t.LogicalIdentity) {
			return nil, ErrInvalid
		}
		if t.Node != nil && (t.Graph.Kind != connectiongraph.Node || !t.Node.valid()) {
			return nil, ErrInvalid
		}
		revision, err := ownRevision(t, bases)
		if err != nil || revision != t.Graph.Revision {
			return nil, ErrInvalid
		}
		for _, refs := range [][]string{{t.Graph.Transit}, t.Graph.Members, t.Graph.Fallback} {
			for _, ref := range refs {
				if ref != "" {
					p, ok := targets[ref]
					if !ok || (p.Source != t.Source && t.Source != LocalSource) {
						return nil, ErrInvalid
					}
				}
			}
		}
		if t.Pool != nil && t.Pool.DisableUDP != t.Graph.DisableUDP {
			return nil, ErrInvalid
		}
		if t.Pool != nil && t.Pool.Mode == StandbyPoolMode {
			if t.Source != LocalSource || len(t.Graph.Members) != 2 {
				return nil, ErrInvalid
			}
			for _, id := range t.Graph.Members {
				child := targets[id]
				if child.Source != LocalSource || child.Pool == nil || child.Pool.Mode == StandbyPoolMode {
					return nil, ErrInvalid
				}
			}
		}
		g.Targets = append(g.Targets, t.Graph)
	}
	return g.Validate()
}
