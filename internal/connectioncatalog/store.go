package connectioncatalog

import (
	"context"
	"encoding/json"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/Ati054/xroute-openwrt/internal/connectiongraph"
	"github.com/Ati054/xroute-openwrt/internal/subscriptioncatalog"
)

const targetRecordBody = `{"schema":1,"kind":"target"}`

// Store has a trusted root chosen by the daemon, never by subscription JSON.
// Build only seals a candidate. Its Ref must be committed together with route
// settings and selections by the authoritative generation transaction.
type Store struct {
	Root   string
	Limits Limits
	// OpenCache is optional and owned by one daemon instance.
	OpenCache *OpenCache
	// Admit must compile the canonical own definition using the pinned core
	// and derive its transport summary. Build cannot trust provider claims.
	Admit          func(context.Context, json.RawMessage) (connectiongraph.Transport, error)
	DerivedTargets *DerivedTargets
}

// DerivedTargets rebuilds only the named family of router-owned targets
// from current source metadata. Explicit local cascades keep their bindings.
type DerivedTargets struct {
	Prefix string
	Build  func([]Target) ([]Target, error)
}

func (d *DerivedTargets) owns(target Target) bool {
	return d != nil && d.Prefix != "" && target.Source == LocalSource && strings.HasPrefix(target.Graph.ID, d.Prefix)
}

type Snapshot struct {
	mu      sync.RWMutex
	reader  *subscriptioncatalog.Reader
	leases  *atomic.Int32
	root    string
	ref     subscriptioncatalog.Ref
	bases   map[string]baseMetadata
	targets map[string]Target
	graph   *connectiongraph.Validated
	limits  Limits
}

// OpenCache retains the parsed metadata for one small verified generation.
// Open still verifies the current manifest and every file digest and opens an
// independent lease on every call. The cache owns neither files nor secrets.
type OpenCache struct {
	mu   sync.Mutex
	last *openedCatalog
}

type openedCatalog struct {
	root    string
	ref     subscriptioncatalog.Ref
	limits  Limits
	bases   map[string]baseMetadata
	targets map[string]Target
	graph   *connectiongraph.Validated
}

const maxCachedGraphMetadataBytes = 2 << 20

func identity(source, kind, revision string) subscriptioncatalog.Key {
	if revision == "" {
		return subscriptioncatalog.Key{}
	}
	k, _ := subscriptioncatalog.ParseKey(digest([]byte(source + "\x00" + kind + "\x00" + revision)))
	return k
}

// Build validates all structural references before opening a staging builder.
// The private payload of a base is stored once, regardless of how many paths
// and pool memberships refer to it. Input slices are never mutated.
func (store Store) Build(ctx context.Context, draft Draft) (subscriptioncatalog.Ref, error) {
	return store.build(ctx, draft, nil, false)
}

func (store Store) build(ctx context.Context, draft Draft, replacement *sourceReplacement, verifiedDefinitions bool) (subscriptioncatalog.Ref, error) {
	var zero subscriptioncatalog.Ref
	if store.Admit == nil {
		return zero, ErrInvalid
	}
	l, err := limits(store.Limits)
	if err != nil {
		return zero, err
	}
	bases := make(map[string]baseMetadata)
	targets := make(map[string]Target)
	records := make([]subscriptioncatalog.Record, 0)
	definitions := make(map[string]json.RawMessage)
	var metadataBytes, canonicalBytes int64
	readDefinition := canonicalDefinition
	if verifiedDefinitions {
		// RebuildDerived owns these detached, canonical bytes. They already
		// passed the same definition validator when read from the old graph.
		// The pinned admission callback still rechecks every definition.
		readDefinition = func(body json.RawMessage) (json.RawMessage, string, error) {
			return body, digest(body), nil
		}
	}
	appendRecord := func(id string, m metadata, payload json.RawMessage, source, revision string) error {
		body, err := json.Marshal(m)
		if err != nil {
			return ErrInvalid
		}
		frame, _ := json.Marshal(subscriptioncatalog.MetadataRecord{ID: id, Data: body})
		if int64(len(frame)+4) > l.GraphBytes-metadataBytes {
			return ErrLimit
		}
		metadataBytes += int64(len(frame) + 4)
		stableKind := m.Kind
		if m.Target != nil && m.Target.Graph.Kind == connectiongraph.Pool {
			// Equal pool options do not imply shared ownership or selection.
			stableKind += ":" + m.Target.Graph.ID
		}
		record := subscriptioncatalog.Record{ID: id, Stable: identity(source, stableKind, revision), Metadata: body, Node: payload}
		encoded, err := json.Marshal(record)
		if err != nil {
			return ErrInvalid
		}
		if int64(len(encoded)) > l.Storage.MaxRecordBytes || int64(len(encoded)+len(frame)+8) > l.Storage.MaxCanonicalBytes-canonicalBytes {
			return ErrLimit
		}
		canonicalBytes += int64(len(encoded) + len(frame) + 8)
		// The draft already owns its input bytes. Keep only metadata until
		// validation is complete, then canonicalize/write one base at a time.
		if m.Kind == "base" {
			record.Node = nil
		}
		records = append(records, record)
		return nil
	}
	seenRevision := map[string]string{}
	for _, b := range draft.Bases {
		if err := ctx.Err(); err != nil {
			return zero, err
		}
		if !validID(b.ID) || !validSourceID(b.Source) {
			return zero, ErrInvalid
		}
		if _, duplicate := bases[b.ID]; duplicate {
			return zero, ErrInvalid
		}
		if int64(len(b.Definition)) > l.Storage.MaxRecordBytes {
			return zero, ErrLimit
		}
		definition, revision, err := readDefinition(b.Definition)
		if err != nil {
			return zero, err
		}
		key := b.Source + "\x00" + revision
		if _, duplicate := seenRevision[key]; duplicate {
			return zero, ErrInvalid
		}
		seenRevision[key] = b.ID
		transport, err := store.Admit(ctx, definition)
		if ctx.Err() != nil {
			return zero, ctx.Err()
		}
		if err != nil || !transport.TCP && !transport.UDP || transport.Endpoint != "" && !validDigest(transport.Endpoint) {
			return zero, ErrInvalid
		}
		m := baseMetadata{Source: b.Source, Revision: revision, Bytes: int64(len(definition)), Transport: transport}
		bases[b.ID] = m
		definitions["base:"+b.ID] = b.Definition
		if err := appendRecord("base:"+b.ID, metadata{Schema: Schema, Kind: "base", Base: &m}, definition, b.Source, revision); err != nil {
			return zero, err
		}
	}
	if replacement != nil {
		if err := replacement.rebase(ctx, draft.Targets, bases); err != nil {
			return zero, err
		}
	}
	if d := store.DerivedTargets; d != nil {
		if d.Prefix == "" || d.Build == nil {
			return zero, ErrInvalid
		}
		candidates := append([]Target(nil), draft.Targets...)
		for i := range candidates {
			candidates[i].CascadeExitUnsupported = bases[candidates[i].Base].Transport.UnresolvedDetour
		}
		generated, err := d.Build(candidates)
		if err != nil {
			return zero, err
		}
		for _, target := range generated {
			if !d.owns(target) {
				return zero, ErrInvalid
			}
		}
		draft.Targets = append(append([]Target(nil), draft.Targets...), generated...)
	}
	for _, original := range draft.Targets {
		if err := ctx.Err(); err != nil {
			return zero, err
		}
		// JSON copy detaches pool options and all edge slices from the caller.
		body, err := json.Marshal(original)
		if err != nil || int64(len(body)) > l.GraphBytes-metadataBytes {
			return zero, ErrLimit
		}
		var t Target
		if json.Unmarshal(body, &t) != nil || !validID(t.Graph.ID) {
			return zero, ErrInvalid
		}
		if _, duplicate := targets[t.Graph.ID]; duplicate {
			return zero, ErrInvalid
		}
		t, err = targetWithRevision(t, bases)
		if err != nil {
			return zero, err
		}
		targets[t.Graph.ID] = t
		if err := appendRecord("target:"+t.Graph.ID, metadata{Schema: Schema, Kind: "target", Target: &t}, json.RawMessage(targetRecordBody), t.Source, t.Graph.Revision); err != nil {
			return zero, err
		}
	}
	if _, err := validateTargets(targets, bases); err != nil {
		return zero, err
	}
	if err := validateBases(targets, bases); err != nil {
		return zero, err
	}
	builder, err := subscriptioncatalog.NewBuilder(store.Root, l.Storage)
	if err != nil {
		return zero, err
	}
	defer builder.Abort()
	sort.Slice(records, func(i, j int) bool { return records[i].ID < records[j].ID })
	for _, record := range records {
		if body, ok := definitions[record.ID]; ok {
			definition, revision, err := readDefinition(body)
			id := strings.TrimPrefix(record.ID, "base:")
			if err != nil || revision != bases[id].Revision || int64(len(definition)) != bases[id].Bytes {
				return zero, ErrIntegrity
			}
			record.Node = definition
		}
		if err := builder.Append(ctx, record); err != nil {
			return zero, err
		}
	}
	return builder.Seal(ctx)
}

func targetWithRevision(t Target, bases map[string]baseMetadata) (Target, error) {
	if t.Base != "" && t.Graph.Requirements == nil {
		t.Graph.Requirements = bases[t.Base].Transport.Requirements
	}
	revision, err := ownRevision(t, bases)
	if err != nil {
		return Target{}, err
	}
	if t.Graph.Revision != "" && t.Graph.Revision != revision {
		return Target{}, ErrInvalid
	}
	t.Graph.Revision = revision
	return t, nil
}

func validateBases(targets map[string]Target, bases map[string]baseMetadata) error {
	if len(targets) == 0 {
		return ErrInvalid
	}
	used := make(map[string]bool)
	for _, t := range targets {
		if t.Base != "" {
			used[t.Base] = true
		}
	}
	if len(used) != len(bases) {
		return ErrInvalid
	}
	return nil
}

// Open verifies one immutable generation once. The snapshot owns the backing
// reader lease from this point until Close. It has no mutable CURRENT lookup.
func (store Store) Open(ctx context.Context, ref subscriptioncatalog.Ref) (*Snapshot, error) {
	l, err := limits(store.Limits)
	if err != nil {
		return nil, err
	}
	if ref.Metadata.Bytes < 0 || ref.Metadata.Bytes > l.GraphBytes {
		return nil, ErrLimit
	}
	r, err := subscriptioncatalog.OpenContext(ctx, store.Root, ref)
	if err != nil {
		return nil, err
	}
	leases := &atomic.Int32{}
	leases.Store(1)
	s := &Snapshot{reader: r, leases: leases, root: store.Root, ref: ref, limits: l}
	fail := func(err error) (*Snapshot, error) { _ = r.Close(); return nil, err }
	cache := store.OpenCache
	if cache != nil && ref.Metadata.Bytes <= maxCachedGraphMetadataBytes {
		cache.mu.Lock()
		previous := cache.last
		cache.mu.Unlock()
		if previous != nil && previous.root == store.Root && previous.ref == ref && previous.limits == l {
			if err := ctx.Err(); err != nil {
				return fail(err)
			}
			s.bases, s.targets, s.graph = previous.bases, previous.targets, previous.graph
			return s, nil
		}
	}
	s.bases, s.targets = map[string]baseMetadata{}, map[string]Target{}
	var used int64
	seenRevision := map[string]bool{}
	err = r.WalkMetadata(ctx, func(record subscriptioncatalog.MetadataRecord) error {
		frame, _ := json.Marshal(record)
		if int64(len(frame)+4) > l.GraphBytes-used {
			return ErrLimit
		}
		used += int64(len(frame) + 4)
		var m metadata
		if decodeStrict(record.Data, &m) != nil || m.Schema != Schema {
			return ErrInvalid
		}
		switch m.Kind {
		case "base":
			if m.Base == nil || m.Target != nil || !validSourceID(m.Base.Source) || !validDigest(m.Base.Revision) || m.Base.Bytes < 1 || m.Base.Bytes > l.Storage.MaxRecordBytes || m.Base.Transport.Endpoint != "" && !validDigest(m.Base.Transport.Endpoint) {
				return ErrInvalid
			}
			id, ok := strings.CutPrefix(record.ID, "base:")
			if !ok || !validID(id) {
				return ErrInvalid
			}
			if _, duplicate := s.bases[id]; duplicate {
				return ErrInvalid
			}
			key := m.Base.Source + "\x00" + m.Base.Revision
			if seenRevision[key] {
				return ErrInvalid
			}
			seenRevision[key] = true
			s.bases[id] = *m.Base
		case "target":
			if m.Target == nil || m.Base != nil || record.ID != "target:"+m.Target.Graph.ID {
				return ErrInvalid
			}
			if _, duplicate := s.targets[m.Target.Graph.ID]; duplicate {
				return ErrInvalid
			}
			s.targets[m.Target.Graph.ID] = *m.Target
		default:
			return ErrInvalid
		}
		return nil
	})
	if err != nil {
		return fail(err)
	}
	if s.graph, err = validateTargets(s.targets, s.bases); err != nil {
		return fail(err)
	}
	if err := validateBases(s.targets, s.bases); err != nil {
		return fail(err)
	}
	if err := ctx.Err(); err != nil {
		return fail(err)
	}
	if cache != nil && ref.Metadata.Bytes <= maxCachedGraphMetadataBytes {
		cache.mu.Lock()
		cache.last = &openedCatalog{root: s.root, ref: s.ref, limits: s.limits, bases: s.bases, targets: s.targets, graph: s.graph}
		cache.mu.Unlock()
	}
	return s, nil
}

func validDigest(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func (s *Snapshot) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.reader == nil {
		return nil
	}
	reader := s.reader
	s.reader = nil
	if s.leases.Add(-1) == 0 {
		return reader.Close()
	}
	return nil
}

func (s *Snapshot) Ref() subscriptioncatalog.Ref { return s.ref }

func (s *Snapshot) Root() string { return s.root }

func (s *Snapshot) Fingerprint(id string) (string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.reader == nil {
		return "", ErrClosed
	}
	fp, ok := s.graph.Fingerprint(id)
	if !ok {
		return "", subscriptioncatalog.ErrNotFound
	}
	return fp, nil
}
