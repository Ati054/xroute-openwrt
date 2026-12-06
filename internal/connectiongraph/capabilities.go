package connectiongraph

func (v *Validated) EligibleMembers(id, network string, available func(Target, string) bool) ([]Target, error) {
	return v.EligibleFor(id, network, 0, available)
}

// EligibleFor filters one concrete selection edge. A subsequent executable
// resolver must pin one capable member at every nested pool, using all outer
// requirements of the requested flow together. Fallbacks are explicit policy.
func (v *Validated) EligibleFor(id, network string, port uint16, available func(Target, string) bool) ([]Target, error) {
	var adapted Availability
	if available != nil {
		adapted = func(t Target, c FlowClass) bool {
			n := "udp"
			if c == TCPFlow {
				n = "tcp"
			}
			return available(t, n)
		}
	}
	e, err := v.Evaluate(0, adapted, nil)
	if err != nil {
		return nil, err
	}
	return e.EligibleFor(id, network, port)
}
