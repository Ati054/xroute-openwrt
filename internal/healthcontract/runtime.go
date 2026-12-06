package healthcontract

import "time"

// RuntimeSnapshot is deliberately independent of retained measurement history.
// Its publication time is a lease, not evidence that a selector was confirmed.
type RuntimeSnapshot struct {
	UpdatedAt            time.Time                `json:"updated_at"`
	UpdatedUptimeSeconds float64                  `json:"updated_uptime_seconds,omitempty"`
	DisplayLeaseSeconds  int                      `json:"display_lease_seconds,omitempty"`
	Policies             map[string]RuntimePolicy `json:"policies"`
}

type RuntimePolicy struct {
	Selected          string       `json:"selected"`
	RuntimeSelected   string       `json:"runtime_selected"`
	RuntimeConfirmed  bool         `json:"runtime_confirmed"`
	WANFallbackActive bool         `json:"wan_fallback_active"`
	Outage            string       `json:"outage,omitempty"`
	NoCandidates      bool         `json:"no_candidates,omitempty"`
	RuntimeError      string       `json:"runtime_error,omitempty"`
	LastSwitchReason  string       `json:"last_switch_reason,omitempty"`
	CheckedAt         string       `json:"checked_at,omitempty"`
	Node              *RuntimeNode `json:"node,omitempty"`
}

type RuntimeNode struct {
	Label           string  `json:"label"`
	Available       bool    `json:"available"`
	LatestDelayMS   *int    `json:"latest_delay_ms"`
	LatestQualityAt float64 `json:"latest_quality_at,omitempty"`
}
