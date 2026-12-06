package connectiongraph

import "errors"

type FlowClass string

const (
	TCPFlow    FlowClass = "tcp"
	UDPFlow    FlowClass = "udp"
	UDP443Flow FlowClass = "udp443"
)

type Availability func(Target, FlowClass) bool

// Evaluation belongs to one immutable graph, availability epoch and set of
// pool choices. Compute it once per operation/epoch, then query candidates
// without rescanning the entire catalog for every DNS job or health candidate.
// A nil choices map is structural inspection, never an executable selection.
type Evaluation struct {
	graph    *Validated
	states   map[string]capabilityStates
	possible map[string]capabilityStates
	epoch    uint64
	choices  map[string]string
}

func (v *Validated) Evaluate(epoch uint64, available Availability, choices map[string]string) (*Evaluation, error) {
	var captured map[string]string
	if choices != nil {
		captured = map[string]string{}
		for id, t := range v.byID {
			if t.Kind != Pool {
				continue
			}
			member, ok := choices[id]
			if !ok {
				return nil, errors.New("pool choice is missing")
			}
			known := member == ""
			for _, ref := range t.Members {
				known = known || ref == member
			}
			if !known {
				return nil, errors.New("pool choice is not a member")
			}
			captured[id] = member
		}
		if len(captured) != len(choices) {
			return nil, errors.New("unknown pool choice")
		}
	}
	e := &Evaluation{graph: v, states: v.transportStates(available, captured, false), epoch: epoch, choices: captured}
	e.possible = e.states
	if available != nil {
		e.possible = v.transportStates(nil, captured, true)
		return e, nil
	}
	for _, member := range captured {
		if member == "" {
			e.possible = v.transportStates(nil, captured, true)
			break
		}
	}
	return e, nil
}

// CouldCarry includes unselected transit pools. It keeps restrictions on
// selected paths, so an unavailable transit and an unsupported flow lead
// to different outage decisions. It does not authorize a path.
func (e *Evaluation) CouldCarry(id, network string, port uint16) (bool, error) {
	need, err := flowMask(network, port)
	if err != nil {
		return false, err
	}
	if _, ok := e.graph.byID[id]; !ok {
		return false, errors.New("unknown connection target")
	}
	return e.possible[id].supports(need), nil
}

func flowMask(network string, port uint16) (uint8, error) {
	switch network {
	case "tcp":
		return capTCP, nil
	case "udp":
		if port == 443 {
			return capUDP443, nil
		}
		return capUDP, nil
	}
	return 0, errors.New("invalid connection network")
}

func (e *Evaluation) EligibleFor(id, network string, port uint16) ([]Target, error) {
	need, err := flowMask(network, port)
	if err != nil {
		return nil, err
	}
	t, ok := e.graph.byID[id]
	if !ok {
		return nil, errors.New("unknown connection target")
	}
	if !e.states[id].supports(need) {
		return nil, nil
	}
	ids := []string{id}
	if t.Kind == Pool {
		ids = t.Members
		if e.choices != nil {
			ids = []string{e.choices[id]}
		}
	}
	result := make([]Target, 0, len(ids))
	for _, id := range ids {
		if e.states[id].supports(need) {
			copy, _ := e.graph.Target(id)
			result = append(result, copy)
		}
	}
	return result, nil
}

// Witness identifies one concrete logical path. It does not own any core
// handlers: the runtime must acquire their leases and verify the captured
// settings/availability epoch before publishing a newly prepared selector.
type Witness struct {
	evaluation *Evaluation
	ids        []string // root before its selected transit; pool aliases retained
}

func (e *Evaluation) Witness(id, network string, port uint16) (*Witness, error) {
	if e.choices == nil {
		return nil, errors.New("structural evaluation is not an executable path")
	}
	need, err := flowMask(network, port)
	if err != nil {
		return nil, err
	}
	w := &Witness{evaluation: e}
	seen := map[string]bool{}
	for id != "" {
		if seen[id] || !e.states[id].supports(need) {
			return nil, errors.New("selected path cannot carry this flow")
		}
		seen[id] = true
		t := e.graph.byID[id]
		w.ids = append(w.ids, id)
		if t.Kind == Pool {
			id = e.choices[id]
			continue
		}
		if t.Transit == "" {
			break
		}
		var outer uint8
		for _, flow := range []uint8{capTCP, capUDP, capUDP443} {
			if need&flow != 0 {
				outer |= requirementMask(t, flow)
			}
		}
		need, id = outer, t.Transit
	}
	return w, nil
}

func (w *Witness) BelongsTo(v *Validated) bool {
	return w != nil && w.evaluation != nil && w.evaluation.graph == v
}
func (w *Witness) Epoch() uint64                   { return w.evaluation.epoch }
func (w *Witness) IDs() []string                   { return append([]string(nil), w.ids...) }
func (w *Witness) Target(id string) (Target, bool) { return w.evaluation.graph.Target(id) }
func (w *Witness) Selected(id string) string       { return w.evaluation.choices[id] }
func (w *Witness) Fingerprint() string {
	if len(w.ids) == 0 {
		return ""
	}
	fp, _ := w.evaluation.graph.Fingerprint(w.ids[0])
	return fp
}
