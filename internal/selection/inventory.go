package selection

import (
	"net/url"
	"sort"
	"strings"

	"github.com/Ati054/xroute-openwrt/internal/catalog"
)

type Location struct {
	Value   string `json:"value"`
	Label   string `json:"label"`
	Count   int    `json:"count"`
	Country string `json:"country"`
	City    string `json:"city,omitempty"`
}

type Choice struct {
	ID                     string `json:"id"`
	Value                  string `json:"value"`
	Label                  string `json:"label"`
	Country                string `json:"country"`
	City                   string `json:"city"`
	Subscription           string `json:"subscription"`
	Protocol               string `json:"protocol"`
	Transport              string `json:"transport,omitempty"`
	HasTransit             bool   `json:"has_transit,omitempty"`
	CascadeExitUnsupported bool   `json:"cascade_exit_unsupported,omitempty"`
}

type Inventory struct {
	Regions   map[string]map[string]bool `json:"regions"`
	Locations []Location                 `json:"locations"`
	Nodes     []Choice                   `json:"nodes"`
}

// Public picker data contains no endpoints, transport settings or credentials.
// Nodes retain their order in the current combined subscription catalog.
func PublicInventory(nodes []catalog.Node) Inventory {
	result := Inventory{Regions: regions, Locations: []Location{}, Nodes: []Choice{}}
	byValue := map[string]*Location{}
	for _, node := range nodes {
		country := strings.ToUpper(node.Country)
		if node.SelectionIdentity != "" {
			choice := Choice{ID: node.ID, Value: "location:" + node.SelectionIdentity, Label: node.Label,
				Country: country, City: node.City, Subscription: node.ProviderID, Protocol: node.Protocol,
				HasTransit: node.HasTransit, CascadeExitUnsupported: node.CascadeExitUnsupported || node.Settings["plugin"] != nil}
			if strings.EqualFold(node.Transport, "xdrive") {
				choice.Transport = "xdrive"
			}
			result.Nodes = append(result.Nodes, choice)
		}
		if country == "" {
			continue
		}
		add := func(value, label, city string) {
			if entry := byValue[value]; entry != nil {
				entry.Count++
			} else {
				byValue[value] = &Location{Value: value, Label: label, Country: country, City: city, Count: 1}
			}
		}
		add("country:"+country, country, "")
		if node.City != "" {
			add("city:"+country+":"+url.PathEscape(node.City), country+" / "+strings.TrimPrefix(node.City, country+" "), node.City)
		}
	}
	for _, item := range byValue {
		result.Locations = append(result.Locations, *item)
	}
	sort.Slice(result.Locations, func(i, j int) bool { return result.Locations[i].Value < result.Locations[j].Value })
	return result
}
