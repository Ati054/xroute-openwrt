package connectioncatalog

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"reflect"

	"github.com/Ati054/xroute-openwrt/internal/connectiongraph"
	"github.com/Ati054/xroute-openwrt/internal/subscriptioncatalog"
)

// Plan is a detached structural DAG, with dependencies before consumers. A
// shared parent/base occurs once. Pools remain pools: this API does not build
// a Cartesian product of possible paths, choose a live member or install core
// handlers. The executable selector must pin one concrete choice per pool.
// All private data is copied, so closing the snapshot cannot invalidate it.
type Plan struct {
	Root        string
	Fingerprint string
	Targets     []Target
	Bases       []Base
	Bytes       int64
}

// ResolvedPlan contains only one already chosen path, not every alternative in
// a pool. The private witness binds it to the exact immutable graph/epoch.
type ResolvedPlan struct {
	Plan
	Epoch   uint64
	Choices map[string]string
	witness *connectiongraph.Witness
	targets [][sha256.Size]byte
}

func (s *Snapshot) Evaluate(epoch uint64, available connectiongraph.Availability, choices map[string]string) (*connectiongraph.Evaluation, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.reader == nil {
		return nil, ErrClosed
	}
	return s.graph.Evaluate(epoch, available, choices)
}

func (s *Snapshot) Resolve(ctx context.Context, e *connectiongraph.Evaluation, id, network string, port uint16) (ResolvedPlan, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.reader == nil {
		return ResolvedPlan{}, ErrClosed
	}
	if e == nil {
		return ResolvedPlan{}, ErrInvalid
	}
	w, err := e.Witness(id, network, port)
	if err != nil || !w.BelongsTo(s.graph) {
		return ResolvedPlan{}, ErrInvalid
	}
	m, err := newPlanMaterializer(s, id)
	if err != nil {
		return ResolvedPlan{}, err
	}
	ids := w.IDs()
	choices := map[string]string{}
	targets := make([][sha256.Size]byte, 0, len(ids))
	for i := len(ids) - 1; i >= 0; i-- {
		if err := m.append(ctx, ids[i]); err != nil {
			return ResolvedPlan{}, err
		}
		body, err := json.Marshal(m.plan.Targets[len(m.plan.Targets)-1])
		if err != nil {
			return ResolvedPlan{}, ErrIntegrity
		}
		targets = append(targets, sha256.Sum256(body))
		if t, _ := w.Target(ids[i]); t.Kind == connectiongraph.Pool {
			choices[ids[i]] = w.Selected(ids[i])
		}
	}
	return ResolvedPlan{Plan: m.plan, Epoch: w.Epoch(), Choices: choices, witness: w, targets: targets}, nil
}

func (p ResolvedPlan) Validate() error {
	if p.witness == nil || p.Epoch != p.witness.Epoch() || p.Fingerprint != p.witness.Fingerprint() {
		return ErrInvalid
	}
	ids := p.witness.IDs()
	if len(ids) == 0 || p.Root != ids[0] || len(p.Targets) != len(ids) || len(p.targets) != len(ids) {
		return ErrInvalid
	}
	choices := 0
	for i, t := range p.Targets {
		expected, ok := p.witness.Target(ids[len(ids)-1-i])
		if !ok || !reflect.DeepEqual(t.Graph, expected) {
			return ErrIntegrity
		}
		// The graph witness covers capabilities and revisions. Also bind the
		// transport's private metadata, including the local interface name and
		// owning source, so the runtime cannot install a modified detached plan.
		body, err := json.Marshal(t)
		if err != nil || sha256.Sum256(body) != p.targets[i] {
			return ErrIntegrity
		}
		if t.Graph.Kind == connectiongraph.Pool {
			choices++
			if p.Choices[t.Graph.ID] != p.witness.Selected(t.Graph.ID) {
				return ErrIntegrity
			}
		}
	}
	if choices != len(p.Choices) {
		return ErrInvalid
	}
	return nil
}

func targetRefs(t Target) []string {
	refs := make([]string, 0, len(t.Graph.Members)+len(t.Graph.Fallback)+1)
	if t.Graph.Transit != "" {
		refs = append(refs, t.Graph.Transit)
	}
	refs = append(refs, t.Graph.Members...)
	return append(refs, t.Graph.Fallback...)
}

func (s *Snapshot) Plan(ctx context.Context, id string) (Plan, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.reader == nil {
		return Plan{}, ErrClosed
	}
	m, err := newPlanMaterializer(s, id)
	if err != nil {
		return Plan{}, err
	}
	type frame struct {
		id   string
		refs []string
		next int
	}
	stack := []frame{{id: id, refs: targetRefs(s.targets[id])}}
	seen := map[string]bool{id: true}
	for len(stack) > 0 {
		if err := ctx.Err(); err != nil {
			return Plan{}, err
		}
		f := &stack[len(stack)-1]
		if f.next < len(f.refs) {
			ref := f.refs[f.next]
			f.next++
			if !seen[ref] {
				seen[ref] = true
				stack = append(stack, frame{id: ref, refs: targetRefs(s.targets[ref])})
			}
			continue
		}
		if err := m.append(ctx, f.id); err != nil {
			return Plan{}, err
		}
		stack = stack[:len(stack)-1]
	}
	return m.plan, nil
}

type planMaterializer struct {
	s      *Snapshot
	plan   Plan
	loaded map[string]bool
}

func newPlanMaterializer(s *Snapshot, id string) (*planMaterializer, error) {
	fp, ok := s.graph.Fingerprint(id)
	if !ok {
		return nil, subscriptioncatalog.ErrNotFound
	}
	m := &planMaterializer{s: s, plan: Plan{Root: id, Fingerprint: fp}, loaded: map[string]bool{}}
	if err := m.charge(len(id) + len(fp)); err != nil {
		return nil, err
	}
	return m, nil
}

func (m *planMaterializer) charge(n int) error {
	if int64(n) > m.s.limits.PlanBytes-m.plan.Bytes {
		return ErrLimit
	}
	m.plan.Bytes += int64(n)
	return nil
}

func (m *planMaterializer) append(ctx context.Context, id string) error {
	base, err := m.appendTarget(ctx, id)
	if err != nil || base == "" || m.loaded[base] {
		return err
	}
	bound, err := m.baseRecordBound(base)
	if err != nil {
		return err
	}
	record, err := m.s.reader.GetBounded(ctx, "base:"+base, bound)
	if err != nil {
		return err
	}
	return m.appendBase(base, record)
}

func (m *planMaterializer) appendTarget(ctx context.Context, id string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	s := m.s
	t := s.targets[id]
	// Metadata was validated at Open, but callers still receive their own
	// slices/options rather than aliases into the snapshot's shared graph.
	t.Graph, _ = s.graph.Target(id)
	body, _ := json.Marshal(t)
	if err := m.charge(len(body)); err != nil {
		return "", err
	}
	var detached Target
	if json.Unmarshal(body, &detached) != nil {
		return "", ErrIntegrity
	}
	m.plan.Targets = append(m.plan.Targets, detached)
	return t.Base, nil
}

func (m *planMaterializer) baseRecordBound(id string) (int64, error) {
	b := m.s.bases[id]
	if err := m.charge(int(b.Bytes) + len(id) + len(b.Source)); err != nil {
		return 0, err
	}
	// Reject oversized records before reading private definitions.
	envelope, _ := json.Marshal(metadata{Schema: Schema, Kind: "base", Base: &b})
	return b.Bytes + int64(len(envelope)) + 1024, nil
}

func (m *planMaterializer) appendBase(id string, record subscriptioncatalog.Record) error {
	b := m.s.bases[id]
	if int64(len(record.Node)) != b.Bytes {
		return ErrIntegrity
	}
	definition, revision, err := canonicalDefinition(record.Node)
	if err != nil || revision != b.Revision {
		return ErrIntegrity
	}
	var envelope metadata
	if decodeStrict(record.Metadata, &envelope) != nil || envelope.Schema != Schema || envelope.Kind != "base" || envelope.Base == nil || !reflect.DeepEqual(*envelope.Base, b) || envelope.Target != nil {
		return ErrIntegrity
	}
	m.plan.Bases = append(m.plan.Bases, Base{ID: id, Source: b.Source, Definition: definition})
	m.loaded[id] = true
	return nil
}
