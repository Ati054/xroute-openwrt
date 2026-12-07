package daemon

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Inspect legacy handoff ownership before editing dnsmasq or confirming stop.
func orphanedDNSMasqState(ops dnsmasqHandoffOps) (dnsmasqHandoffState, error) {
	var state dnsmasqHandoffState
	if ops.OwnPort < 1024 || ops.OwnPort > 65535 {
		return state, nil
	}
	names := []string{"@dnsmasq[0]"}
	if ops.sections != nil {
		var err error
		names, err = ops.sections()
		if err != nil {
			return state, err
		}
	}
	if err := validDNSMasqSections(names); err != nil {
		return state, err
	}
	own := fmt.Sprintf("127.0.0.1#%d", ops.OwnPort)
	for _, name := range names {
		scoped := scopeDNSMasq(ops, name)
		servers, err := dnsmasqOptional(scoped, "server")
		if err != nil {
			return state, err
		}
		found := false
		for _, server := range strings.Fields(servers) {
			if server == own {
				found = true
			}
		}
		if !found {
			continue
		}
		// Without a marker the LAN handoff is the only evidence of ownership.
		// Other instances may deliberately use the same local upstream.
		if ops.LANInterface == "" && ops.readLANDevice != nil {
			ops.LANInterface, err = ops.readLANDevice()
			if err != nil {
				return state, err
			}
		}
		selected, err := servesLAN(scoped, ops.LANInterface, true)
		if err != nil {
			return state, err
		}
		if !selected {
			continue
		}
		noresolv, err := dnsmasqOptional(scoped, "noresolv")
		if err != nil {
			return state, err
		}
		state.Sections = append(state.Sections, dnsmasqOwnedState{Section: name, Server: own, HadNoResolv: noresolv != "" && noresolv != "1", NoResolv: noresolv})
	}
	return state, nil
}

// Repair an interrupted legacy handoff even when the other resolver/package
// is no longer installed. Read all sections before making any changes.
func repairOrphanedDNSMasq(path string, ops dnsmasqHandoffOps) error {
	state, err := orphanedDNSMasqState(ops)
	if err != nil || len(state.Sections) == 0 {
		return err
	}
	if ops.ensureRecovery != nil {
		if err := ops.ensureRecovery(); err != nil {
			return err
		}
	}
	body, err := json.Marshal(state)
	if err != nil {
		return err
	}
	if err := writeDurableDNSMarker(path, body); err != nil {
		return err
	}
	// The normal restoration transaction retains its marker across failed commit
	// or restart, so a retry also repairs the still-running dnsmasq process.
	return restoreDNSMasqHandoff(path, ops)
}
