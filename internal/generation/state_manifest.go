package generation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"path/filepath"
	"sync"
	"unicode/utf8"

	"github.com/Ati054/xroute-openwrt/internal/catalog"
	"github.com/Ati054/xroute-openwrt/internal/connectioncatalog"
	"github.com/Ati054/xroute-openwrt/internal/connectiongraph"
	"github.com/Ati054/xroute-openwrt/internal/subscriptioncatalog"
)

const StateSchema = 1
const maxStateBytes = 4 << 20

var ErrInvalidState = errors.New("invalid routing state manifest")

// StateManifest joins immutable graph data, applied settings and logical rule
// bindings. Filesystem paths and physical core tags are deliberately absent.
// Authorization is the daemon's normalized routing permission projection;
// planned pool selections are separate, so selecting a new exit alone does not
// revoke valid work already captured on the previous exit.
type StateManifest struct {
	Schema        int                        `json:"schema"`
	Connections   subscriptioncatalog.Ref    `json:"connections"`
	Nodes         *subscriptioncatalog.Ref   `json:"nodes,omitempty"`
	Applied       json.RawMessage            `json:"applied"`
	Resolved      json.RawMessage            `json:"resolved"`
	Capture       json.RawMessage            `json:"capture"`
	Authorization json.RawMessage            `json:"authorization"`
	Assets        json.RawMessage            `json:"assets"`
	Bindings      connectioncatalog.Bindings `json:"bindings"`
	Routes        []StateRoute               `json:"routes"`
	PoolChoices   map[string]string          `json:"pool_choices"`
	Previous      string                     `json:"previous,omitempty"`
	LastGood      string                     `json:"last_good,omitempty"`
	PolicyDigest  string                     `json:"policy_digest"`
}

type StateRoute struct {
	Policy         string `json:"policy"`
	Rule           string `json:"rule,omitempty"` // Empty denotes the policy default.
	Target         string `json:"target"`         // Persistent logical binding ID.
	FallbackTarget string `json:"fallback_target,omitempty"`
	Outage         string `json:"outage"` // Explicit "wan" or "block".
}

// StateValidator checks the typed settings/capture/assets against the resolved
// logical routes, including that Authorization is their exact projection. It
// must not fetch, mutate runtime state or dial. A missing validator never admits
// an opaque configuration merely because its JSON is well formed.
type StateValidator func(context.Context, StateManifest, StateGraph) error

// StateGraph exposes immutable operations, without transferring ownership of
// the graph's Close method to validators or borrowed state consumers.
type StateGraph interface {
	Ref() subscriptioncatalog.Ref
	Fingerprint(string) (string, error)
	ResolveBindings(connectioncatalog.Bindings, map[string]string) (map[string]connectiongraph.Target, map[string]string, error)
	Pools(connectioncatalog.Bindings) ([]connectioncatalog.PoolSelection, error)
	Evaluate(uint64, connectiongraph.Availability, map[string]string) (*connectiongraph.Evaluation, error)
	Resolve(context.Context, *connectiongraph.Evaluation, string, string, uint16) (connectioncatalog.ResolvedPlan, error)
}

// StateSnapshot owns the manifest, connection graph and optional node-view disk
// reader leases. Rollback states and assets must additionally be retained by
// their publication coordinator. Withdrawing the initial owner prevents new
// holds; existing holds finish.
type StateSnapshot struct {
	mu        sync.Mutex
	ref       subscriptioncatalog.Ref
	body      []byte
	graph     *connectioncatalog.Snapshot
	nodes     *subscriptioncatalog.Reader
	reader    *subscriptioncatalog.Reader
	refs      int
	closed    bool
	policy    string
	storeRoot string
}

func (s Store) StateRoot() string       { return filepath.Join(s.Root, "states") }
func (s Store) ConnectionsRoot() string { return filepath.Join(s.Root, "connections") }

func (s *StateSnapshot) Ref() subscriptioncatalog.Ref { return s.ref }
func (s *StateSnapshot) PolicyDigest() string         { return s.policy }

func (s *StateSnapshot) Manifest() (StateManifest, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.refs == 0 {
		return StateManifest{}, subscriptioncatalog.ErrClosed
	}
	var result StateManifest
	if err := json.Unmarshal(s.body, &result); err != nil {
		return result, ErrInvalidState
	}
	return result, nil
}

// Connections is borrowed for the duration of an existing state hold. Callers
// must retain their complete state hold throughout the operation.
func (s *StateSnapshot) Connections() StateGraph { return s.graph }

func (s *StateSnapshot) ConnectionLabels() map[string]string { return s.graph.Labels() }

// SelectionNodes reads the public inventory under this state's graph lease.
func (s *StateSnapshot) SelectionNodes(sources []string) ([]catalog.Node, error) {
	release, err := s.Hold()
	if err != nil {
		return nil, err
	}
	defer release()
	m, err := s.Manifest()
	if err != nil {
		return nil, err
	}
	return s.graph.SelectionNodes(m.Bindings, sources)
}

func (s *StateSnapshot) Hold() (func() error, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.refs == 0 {
		return nil, subscriptioncatalog.ErrClosed
	}
	s.refs++
	return sync.OnceValue(s.release), nil
}

func (s *StateSnapshot) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.mu.Unlock()
	return s.release()
}

func (s *StateSnapshot) release() error {
	s.mu.Lock()
	if s.refs <= 0 {
		s.mu.Unlock()
		return subscriptioncatalog.ErrClosed
	}
	s.refs--
	final := s.refs == 0
	s.mu.Unlock()
	if !final {
		return nil
	}
	var nodeErr error
	if s.nodes != nil {
		nodeErr = s.nodes.Close()
	}
	return errors.Join(nodeErr, s.graph.Close(), s.reader.Close())
}

func stateID(s string) bool {
	if s == "" || len(s) > 160 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == ':' || c == '.') {
			return false
		}
	}
	return true
}

func normalizeState(m StateManifest) (StateManifest, []byte, error) {
	if m.Schema != StateSchema || m.Connections.Generation == "" || (m.Previous != "" && !validID(m.Previous)) || (m.LastGood != "" && !validID(m.LastGood)) {
		return m, nil, ErrInvalidState
	}
	// Reject aggregate input size before parsing or marshaling private objects.
	remaining := int64(maxStateBytes - 4096)
	charge := func(n int) bool { remaining -= int64(n); return remaining >= 0 }
	for _, body := range []json.RawMessage{m.Applied, m.Resolved, m.Capture, m.Authorization, m.Assets} {
		if !charge(len(body)) {
			return m, nil, ErrInvalidState
		}
	}
	for logical, id := range m.Bindings {
		if !charge(len(logical) + len(id) + 16) {
			return m, nil, ErrInvalidState
		}
	}
	for logical, id := range m.PoolChoices {
		if !charge(len(logical) + len(id) + 16) {
			return m, nil, ErrInvalidState
		}
	}
	for _, route := range m.Routes {
		if !charge(len(route.Policy) + len(route.Rule) + len(route.Target) + len(route.FallbackTarget) + len(route.Outage) + 96) {
			return m, nil, ErrInvalidState
		}
	}
	m.Bindings = maps.Clone(m.Bindings)
	m.PoolChoices = maps.Clone(m.PoolChoices)
	m.Routes = append([]StateRoute(nil), m.Routes...)
	if m.Nodes != nil {
		copy := *m.Nodes
		m.Nodes = &copy
	}
	for _, body := range []*json.RawMessage{&m.Applied, &m.Resolved, &m.Capture, &m.Authorization, &m.Assets} {
		canonical, err := stateObjectAtDepth(*body, 1)
		if err != nil {
			return m, nil, err
		}
		*body = canonical
	}
	seen := map[[2]string]bool{}
	for _, route := range m.Routes {
		key := [2]string{route.Policy, route.Rule}
		if !stateID(route.Policy) || (route.Rule != "" && !stateID(route.Rule)) || m.Bindings[route.Target] == "" || (route.Outage != "wan" && route.Outage != "block") || seen[key] {
			return m, nil, ErrInvalidState
		}
		if route.FallbackTarget != "" && (route.FallbackTarget == route.Target || m.Bindings[route.FallbackTarget] == "") {
			return m, nil, ErrInvalidState
		}
		seen[key] = true
	}
	// Operational settings, pool choices and rollback bookkeeping belong to
	// state identity, but must not accidentally become authorization changes.
	security, err := json.Marshal(struct {
		Authorization json.RawMessage `json:"authorization"`
		Capture       json.RawMessage `json:"capture"`
		Assets        json.RawMessage `json:"assets"`
		Routes        []StateRoute    `json:"routes"`
	}{m.Authorization, m.Capture, m.Assets, m.Routes})
	if err != nil {
		return m, nil, ErrInvalidState
	}
	sum := sha256.Sum256(security)
	m.PolicyDigest = hex.EncodeToString(sum[:])
	body, err := json.Marshal(m)
	if err != nil || len(body) > maxStateBytes {
		return m, nil, ErrInvalidState
	}
	return m, body, nil
}

// stateObject rejects duplicate keys at every depth before canonicalizing
// JSON. This boundary accepts typed settings' existing capitalized field names;
// the Xray-specific outbound key-alias rules do not apply to the whole state.
func stateObject(body []byte) ([]byte, error) {
	return stateObjectAtDepth(body, 0)
}

func stateObjectAtDepth(body []byte, depth int) ([]byte, error) {
	if len(body) == 0 || len(body) > maxStateBytes || !utf8.Valid(body) {
		return nil, ErrInvalidState
	}
	d := json.NewDecoder(bytes.NewReader(body))
	d.UseNumber()
	var read func(int) (any, error)
	read = func(depth int) (any, error) {
		if depth > 128 {
			return nil, ErrInvalidState
		}
		t, err := d.Token()
		if err != nil {
			return nil, ErrInvalidState
		}
		if delimiter, ok := t.(json.Delim); ok {
			switch delimiter {
			case '{':
				m := map[string]any{}
				for d.More() {
					t, err := d.Token()
					if err != nil {
						return nil, ErrInvalidState
					}
					key, ok := t.(string)
					if !ok {
						return nil, ErrInvalidState
					}
					if _, exists := m[key]; exists {
						return nil, ErrInvalidState
					}
					value, err := read(depth + 1)
					if err != nil {
						return nil, err
					}
					m[key] = value
				}
				end, err := d.Token()
				if err != nil || end != json.Delim('}') {
					return nil, ErrInvalidState
				}
				return m, nil
			case '[':
				values := []any{}
				for d.More() {
					v, err := read(depth + 1)
					if err != nil {
						return nil, err
					}
					values = append(values, v)
				}
				end, err := d.Token()
				if err != nil || end != json.Delim(']') {
					return nil, ErrInvalidState
				}
				return values, nil
			default:
				return nil, ErrInvalidState
			}
		}
		return t, nil
	}
	value, err := read(depth)
	if err != nil {
		return nil, err
	}
	if _, ok := value.(map[string]any); !ok {
		return nil, ErrInvalidState
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, ErrInvalidState
	}
	return json.Marshal(value)
}

func (s Store) openStateInputs(ctx context.Context, m StateManifest, canonical []byte, validate StateValidator, verified *connectioncatalog.Snapshot) (*connectioncatalog.Snapshot, *subscriptioncatalog.Reader, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if validate == nil {
		return nil, nil, ErrInvalidState
	}
	graph := verified
	root := s.ConnectionsRoot()
	var err error
	if graph == nil {
		graph, err = (connectioncatalog.Store{Root: root, OpenCache: s.ConnectionOpenCache}).Open(ctx, m.Connections)
		if err != nil {
			return nil, nil, err
		}
	} else if graph.Root() != root || graph.Ref() != m.Connections {
		return nil, nil, ErrInvalidState
	}
	var nodes *subscriptioncatalog.Reader
	fail := func(err error) (*connectioncatalog.Snapshot, *subscriptioncatalog.Reader, error) {
		if verified == nil {
			_ = graph.Close()
		}
		if nodes != nil {
			_ = nodes.Close()
		}
		return nil, nil, err
	}
	if m.Nodes != nil {
		nodes, err = subscriptioncatalog.OpenContext(ctx, s.IndexedRoot(), *m.Nodes)
		if err != nil {
			return fail(err)
		}
	}
	targets, choices, err := graph.ResolveBindings(m.Bindings, m.PoolChoices)
	if err != nil {
		return fail(err)
	}
	// Refresh reconciles a complete stable identity map. A manifest with
	// missing or duplicate physical targets could otherwise publish once
	// successfully and prevent all future subscription replacements.
	if len(targets) != graph.TargetCount() {
		return fail(ErrInvalidState)
	}
	byID := make(map[string]connectiongraph.Target, len(targets))
	for _, target := range targets {
		if _, duplicate := byID[target.ID]; duplicate {
			return fail(ErrInvalidState)
		}
		byID[target.ID] = target
	}
	for _, route := range m.Routes {
		for _, logical := range []string{route.Target, route.FallbackTarget} {
			if logical == "" {
				continue
			}
			target, ok := targets[logical]
			if !ok {
				return fail(ErrInvalidState)
			}
			// A selected DIRECT member is a WAN exit, even through nested
			// pools. Transit to a proxy server is not a WAN exit.
			for target.Kind == connectiongraph.Pool && choices[target.ID] != "" {
				target = byID[choices[target.ID]]
			}
			if target.Kind == connectiongraph.WAN && route.Outage != "wan" {
				return fail(ErrInvalidState)
			}
		}
	}
	if err := validate(ctx, m, graph); err != nil {
		return fail(err)
	}
	// A validator must inspect the frozen input, not normalize shared maps,
	// slices or raw JSON and then accidentally approve a different document
	// from the one about to be sealed (or already loaded from disk).
	// The caller already normalized this manifest. Compare with that exact
	// encoding without parsing every embedded object a second time.
	after, err := json.Marshal(m)
	if err != nil || !bytes.Equal(canonical, after) {
		return fail(ErrInvalidState)
	}
	if err := ctx.Err(); err != nil {
		return fail(err)
	}
	return graph, nodes, nil
}

// PrepareState seals and pins a candidate only. The live publication coordinator
// must commit this Ref together with runtime/capture activation; this method
// never creates a second independent CURRENT pointer for the graph.
func (s Store) PrepareState(ctx context.Context, m StateManifest, validate StateValidator) (*StateSnapshot, error) {
	return s.prepareState(ctx, m, validate, nil)
}

// prepareState takes ownership of an already verified graph only on success.
// The caller retains its reader lease throughout validation and sealing.
func (s Store) prepareState(ctx context.Context, m StateManifest, validate StateValidator, verified *connectioncatalog.Snapshot) (*StateSnapshot, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if validate == nil {
		return nil, ErrInvalidState
	}
	m, body, err := normalizeState(m)
	if err != nil {
		return nil, err
	}
	graph, nodes, err := s.openStateInputs(ctx, m, body, validate, verified)
	if err != nil {
		return nil, err
	}
	keep := false
	defer func() {
		if !keep {
			if verified == nil {
				_ = graph.Close()
			}
			if nodes != nil {
				_ = nodes.Close()
			}
		}
	}()
	b, err := subscriptioncatalog.NewBuilder(s.StateRoot(), subscriptioncatalog.Limits{
		MaxRecordBytes: maxStateBytes + 4096, MaxCanonicalBytes: 2 * maxStateBytes, MaxDiskBytes: 4 * maxStateBytes,
		MinFreeBytes: subscriptioncatalog.OpenWrtReserve,
	})
	if err != nil {
		return nil, err
	}
	defer b.Abort()
	metadata, _ := json.Marshal(struct {
		Schema int    `json:"schema"`
		Policy string `json:"policy_digest"`
	}{StateSchema, m.PolicyDigest})
	if err := b.Append(ctx, subscriptioncatalog.Record{ID: "state", Metadata: metadata, Node: body}); err != nil {
		return nil, err
	}
	ref, err := b.Seal(ctx)
	if err != nil {
		return nil, err
	}
	reader, err := subscriptioncatalog.OpenContext(ctx, s.StateRoot(), ref)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		_ = reader.Close()
		return nil, err
	}
	keep = true
	return &StateSnapshot{ref: ref, body: body, graph: graph, nodes: nodes, reader: reader, refs: 1, policy: m.PolicyDigest, storeRoot: s.StateRoot()}, nil
}

func (s Store) OpenState(ctx context.Context, ref subscriptioncatalog.Ref, validate StateValidator) (*StateSnapshot, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// Open verifies entire file checksums before GetBounded. Reject oversized
	// descriptors before that I/O, including otherwise well-formed references.
	if ref.Count != 1 || validate == nil || ref.Records.Bytes > maxStateBytes+4100 || ref.Metadata.Bytes > 4096 {
		return nil, ErrInvalidState
	}
	reader, err := subscriptioncatalog.OpenContext(ctx, s.StateRoot(), ref)
	if err != nil {
		return nil, err
	}
	keep := false
	defer func() {
		if !keep {
			_ = reader.Close()
		}
	}()
	record, err := reader.GetBounded(ctx, "state", maxStateBytes+4096)
	if err != nil {
		return nil, err
	}
	var m StateManifest
	d := json.NewDecoder(bytes.NewReader(record.Node))
	d.DisallowUnknownFields()
	if d.Decode(&m) != nil {
		return nil, ErrInvalidState
	}
	// Normalize the raw objects once. Exact equality with the canonical
	// encoding also rejects duplicate fields in the typed manifest, trailing
	// data and other noncanonical encodings.
	policy := m.PolicyDigest
	m, body, err := normalizeState(m)
	if err != nil || policy != m.PolicyDigest || !bytes.Equal(body, record.Node) {
		return nil, ErrInvalidState
	}
	var metadata struct {
		Schema int    `json:"schema"`
		Policy string `json:"policy_digest"`
	}
	if json.Unmarshal(record.Metadata, &metadata) != nil || metadata.Schema != StateSchema || metadata.Policy != policy || (len(record.Secrets) != 0 && !bytes.Equal(record.Secrets, []byte("null"))) {
		return nil, ErrInvalidState
	}
	graph, nodes, err := s.openStateInputs(ctx, m, body, validate, nil)
	if err != nil {
		return nil, err
	}
	keep = true
	return &StateSnapshot{ref: ref, body: body, graph: graph, nodes: nodes, reader: reader, refs: 1, policy: policy, storeRoot: s.StateRoot()}, nil
}
