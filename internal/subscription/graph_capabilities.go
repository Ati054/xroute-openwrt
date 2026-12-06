package subscription

import (
	"encoding/json"

	"github.com/Ati054/xroute-openwrt/internal/catalog"
)

// Mirror the pinned core's VLESS and XUDP decisions without rewriting the
// imported flow. Permitting UDP generally does not imply permitting UDP/443.
func graphDeniesUDP443(node catalog.Node) bool {
	flow, _ := node.Settings["flow"].(string)
	var native map[string]any
	if body := node.Credentials["native_outbound"]; body != "" && json.Unmarshal([]byte(body), &native) == nil {
		settings := object(native["settings"])
		account := settings
		if servers, ok := settings["vnext"].([]any); ok && len(servers) == 1 {
			if users, ok := object(servers[0])["users"].([]any); ok && len(users) == 1 {
				account = object(users[0])
			}
		}
		flow = value(account, "flow")
	}
	vision := node.Protocol == "vless" && flow == "xtls-rprx-vision"
	mux := object(native["mux"])
	if mux["enabled"] == true {
		policy := value(mux, "xudpProxyUDP443")
		if policy == "" || policy == "reject" {
			return true
		}
		// skip uses the ordinary proxy, as do disabled XUDP/main Mux paths.
		if policy == "skip" || textValue(mux["xudpConcurrency"]) == "-1" {
			return vision
		}
		if policy == "allow" {
			// Negative concurrency can use plain proxy processing. Conservatively
			// retain Vision's restriction unless the enabled path is unambiguous.
			main, xudp := numericGraphOption(mux["concurrency"]), numericGraphOption(mux["xudpConcurrency"])
			if xudp > 0 || (xudp == 0 && main >= 0) {
				return false
			}
		}
	}
	return vision
}

func numericGraphOption(raw any) int {
	switch n := raw.(type) {
	case float64:
		return int(n)
	case json.Number:
		value, err := n.Int64()
		if err == nil {
			return int(value)
		}
	case int:
		return n
	}
	return 0
}
