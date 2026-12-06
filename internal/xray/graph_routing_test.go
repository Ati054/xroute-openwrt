package xray

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/Ati054/xroute-openwrt/internal/connectiongraph"
)

func TestGraphRoutingPreservesRuleOrderAndPerFlowSelectors(t *testing.T) {
	base := DefaultBaseConfig()
	base.ProbeBudget = 1
	base.Policies[0].Rules = []RouteRule{
		{ID: "bank", Action: "direct", Domains: []string{"bank.example.test"}},
		{ID: "service", Action: "proxy", Domains: []string{"api.example.test"}, Ports: "80,440-444"},
		{ID: "ports", Action: "proxy", Domains: []string{"other.example.test"}, Ports: "22,53"},
	}
	service := GraphRouteKey{Policy: "main", Rule: "service"}
	ports := GraphRouteKey{Policy: "main", Rule: "ports"}
	base.GraphRoutes = []GraphRouteKey{service, ports, {Policy: "main"}}
	release := ownedTestLayout(t, &base)
	data, err := RenderBase(base)
	if err != nil {
		t.Fatal(err)
	}
	var document struct {
		Routing struct {
			Rules []struct {
				Domains  []string `json:"domain"`
				Network  string   `json:"network"`
				Port     string   `json:"port"`
				Balancer string   `json:"balancerTag"`
				Outbound string   `json:"outboundTag"`
			} `json:"rules"`
		} `json:"routing"`
	}
	if err := json.Unmarshal(data, &document); err != nil {
		t.Fatal(err)
	}
	foundDirect, serviceRules, otherRules := false, 0, 0
	for _, rule := range document.Routing.Rules {
		if len(rule.Domains) != 1 {
			continue
		}
		switch rule.Domains[0] {
		case "domain:bank.example.test":
			foundDirect = rule.Outbound == "direct-wan" && serviceRules == 0
		case "domain:api.example.test":
			wanted := []connectiongraph.FlowClass{connectiongraph.TCPFlow, connectiongraph.UDP443Flow, connectiongraph.UDPFlow}
			if !foundDirect || serviceRules >= len(wanted) || rule.Balancer != service.Selector(wanted[serviceRules]) {
				t.Fatal("incorrect graph rule priority or selector", rule)
			}
			if wanted[serviceRules] == connectiongraph.UDP443Flow {
				if rule.Network != "udp" || rule.Port != "443" {
					t.Fatal("UDP/443 did not keep its narrow match", rule)
				}
			} else if rule.Port != "80,440-444" {
				t.Fatal("existing range was widened", rule)
			}
			serviceRules++
		case "domain:other.example.test":
			if rule.Port != "22,53" || rule.Balancer == ports.Selector(connectiongraph.UDP443Flow) {
				t.Fatal("UDP/443 ignored the preceding port filter", rule)
			}
			otherRules++
		}
	}
	if !foundDirect || serviceRules != 3 || otherRules != 2 {
		t.Fatal("some applied flow rules were dropped")
	}
	release()
	engine, err := StartEmbedded(data, fmt.Sprintf("127.0.0.1:%d", base.APIPort))
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	for _, tag := range service.selectors() {
		if _, err := engine.Command(t.Context(), "", "api", "bi", tag); err != nil {
			t.Fatal("rendered selector is missing in the core", tag, err)
		}
	}
	base.GraphRoutes = append(base.GraphRoutes, GraphRouteKey{Policy: "main", Rule: "bank"})
	if _, err := RenderBase(base); err == nil {
		t.Fatal("a direct WAN rule was reassigned to an imported graph")
	}
}
