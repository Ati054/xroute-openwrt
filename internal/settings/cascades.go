package settings

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

type Cascade struct {
	ID, Name      string
	Exit, Transit string
	TransitMode   string   `json:",omitempty"`
	TransitOrder  []string `json:",omitempty"`
}

var cascadeID = regexp.MustCompile(`^cascade-[a-z0-9-]{1,28}$`)
var locationID = regexp.MustCompile(`^location:[a-f0-9]{24}$`)

const CascadeSubscriptionPrefix = "subscription:"

func readCascades(ctx context.Context, get Getter) ([]Cascade, error) {
	var cascades []Cascade
	for index := 0; index <= 16; index++ {
		prefix := fmt.Sprintf("resproxy.@cascade[%d].", index)
		id, err := get(ctx, prefix+"id")
		if err != nil {
			break
		}
		value := func(field string) string {
			v, _ := get(ctx, prefix+field)
			return strings.TrimSpace(v)
		}
		c := Cascade{ID: strings.TrimSpace(id), Name: value("name"), Exit: value("exit"), Transit: value("transit")}
		if index == 16 || !cascadeID.MatchString(c.ID) || knownCascade(c.ID, cascades) ||
			c.Name == "" || !utf8.ValidString(c.Name) || utf8.RuneCountInString(c.Name) > 120 || strings.ContainsFunc(c.Name, unicode.IsControl) {
			return nil, fmt.Errorf("cascade %d has an invalid ID or name", index+1)
		}
		pool := strings.HasPrefix(c.Transit, CascadeSubscriptionPrefix)
		if !locationID.MatchString(c.Exit) || !pool && !locationID.MatchString(c.Transit) && !cascadeID.MatchString(c.Transit) && !systemVPNID.MatchString(c.Transit) || c.Exit == c.Transit || c.Transit == c.ID {
			return nil, fmt.Errorf("cascade %d must use distinct entry and exit connections", index+1)
		}
		if pool {
			c.TransitMode = value("transit_mode")
			if c.TransitMode == "" {
				c.TransitMode = "best"
			}
			if c.TransitMode != "best" && c.TransitMode != "priority" {
				return nil, fmt.Errorf("cascade %d has an invalid entry selection mode", index+1)
			}
			if order := value("transit_selection_order"); order != "" {
				c.TransitOrder = strings.Fields(order)
			}
			seen := make(map[string]bool, len(c.TransitOrder))
			for _, node := range c.TransitOrder {
				if !locationID.MatchString(node) || node == c.Exit || seen[node] {
					return nil, fmt.Errorf("cascade %d has an invalid or duplicate entry node", index+1)
				}
				seen[node] = true
			}
		}
		cascades = append(cascades, c)
	}
	for i, c := range cascades {
		if cascadeID.MatchString(c.Transit) && !knownCascade(c.Transit, cascades) {
			return nil, fmt.Errorf("cascade %d references an unknown entry cascade", i+1)
		}
	}
	return cascades, nil
}

func knownCascade(id string, cascades []Cascade) bool {
	return slices.ContainsFunc(cascades, func(c Cascade) bool { return c.ID == id })
}
