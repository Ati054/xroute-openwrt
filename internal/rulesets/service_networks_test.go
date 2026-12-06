package rulesets

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestServiceNetworkCatalogRejectsUnsafeScopes(t *testing.T) {
	seed, err := seedNetworkCatalog()
	if err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []struct {
		name   string
		change func(*ServiceNetworkCatalog)
	}{
		{"non-canonical", func(c *ServiceNetworkCatalog) { c.Networks["meta"] = []string{"31.13.64.5/18"} }},
		{"private", func(c *ServiceNetworkCatalog) { c.Networks["meta"] = []string{"10.0.0.0/8"} }},
		{"default", func(c *ServiceNetworkCatalog) { c.Networks["meta"] = []string{"0.0.0.0/0"} }},
		{"unknown pack", func(c *ServiceNetworkCatalog) { c.Packs["bogus"] = c.Packs["meta"]; delete(c.Packs, "meta") }},
		{"invalid port", func(c *ServiceNetworkCatalog) { c.Packs["meta"].PortMatches[0].Ports = "65536" }},
		{"invalid protocol", func(c *ServiceNetworkCatalog) { c.Packs["meta"].PortMatches[0].Network = "all" }},
		{"whole network in legacy WhatsApp", func(c *ServiceNetworkCatalog) { c.Networks["whatsapp-stun"] = []string{"31.13.64.0/18"} }},
		{"all ports on Meta", func(c *ServiceNetworkCatalog) {
			meta := c.Packs["meta"]
			meta.IPSource = "meta"
			c.Packs["meta"] = meta
		}},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			var candidate ServiceNetworkCatalog
			if err := json.Unmarshal(serviceNetworkSeed, &candidate); err != nil {
				t.Fatal(err)
			}
			candidate.Revision++
			scenario.change(&candidate)
			body, err := json.Marshal(candidate)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := parseServiceNetworkCatalog(body, seed); err == nil {
				t.Fatal("accepted unsafe service network catalog")
			}
		})
	}
	if !reflect.DeepEqual(seed.Packs["meta"].PortMatches[0].Ports, "443,5222") {
		t.Fatal("catalog test mutated the seed")
	}
}
