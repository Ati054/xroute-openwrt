package xray

import (
	"testing"
	"time"
)

func TestCompilationBudgetIncludesExternalRuleAssets(t *testing.T) {
	config := BaseConfig{Policies: []BasePolicy{{Rules: []RouteRule{{Domains: []string{"example.com"}}}}}}
	if StartupTimeout(config) != 20*time.Second || RoutingTimeout(config) != 30*time.Second {
		t.Fatal("ordinary rules should keep their usual budgets")
	}
	rule := &config.Policies[0].Rules[0]
	rule.ServiceDomains = []string{"ext:example.dat:services"}
	if StartupTimeout(config) != 90*time.Second || RoutingTimeout(config) != 90*time.Second {
		t.Fatal("external assets need time to expand even when the rule contains one entry")
	}
	rule.ExternalCIDRs = make([]string, 4097)
	if RoutingTimeout(config) != 330*time.Second {
		t.Fatal("large downloaded CIDR lists should keep the longer compilation budget")
	}
}
