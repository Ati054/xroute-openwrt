package daemon

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/catalog"
	"github.com/Ati054/xroute-openwrt/internal/selection"
	"github.com/Ati054/xroute-openwrt/internal/settings"
	"github.com/Ati054/xroute-openwrt/internal/subscription"
	"github.com/Ati054/xroute-openwrt/internal/xray"
)

type SubscriptionUpdate struct {
	State     string                `json:"state"`
	Attempt   string                `json:"attempt,omitempty"`
	UpdatedAt time.Time             `json:"updated_at,omitzero"`
	Nodes     int                   `json:"nodes"`
	Added     int                   `json:"added"`
	Removed   int                   `json:"removed"`
	Revision  string                `json:"revision,omitempty"`
	Error     string                `json:"error,omitempty"`
	Requests  []SubscriptionAttempt `json:"requests,omitempty"`
}

type SubscriptionAttempt struct {
	ID    string `json:"id"`
	State string `json:"state"`
	Error string `json:"error,omitempty"`
}

func (value *SubscriptionUpdate) recordRequest() {
	if !ValidRefreshTicket(value.Attempt) {
		return
	}
	result := SubscriptionAttempt{ID: value.Attempt, State: value.State, Error: value.Error}
	for index, previous := range value.Requests {
		if previous.ID == result.ID {
			value.Requests[index] = result
			return
		}
	}
	const retained = 4
	if len(value.Requests) >= retained {
		value.Requests = value.Requests[len(value.Requests)-retained+1:]
	}
	value.Requests = append(value.Requests, result)
}

type subscriptionUpdates struct {
	path   string
	values map[string]SubscriptionUpdate
}

// One compact record per configured source, in tmpfs; no event history or flash writes.
func newSubscriptionUpdates(paths Paths, sources []settings.Subscription) *subscriptionUpdates {
	previous := readSubscriptionUpdates(paths)
	u := &subscriptionUpdates{path: filepath.Join(paths.RunRoot, "subscription-status.json"), values: map[string]SubscriptionUpdate{}}
	for _, source := range sources {
		value := previous[source.ID]
		if value.State == "loading" {
			value.State, value.Error = "error", "interrupted"
			value.recordRequest()
		}
		u.values[source.ID] = value
	}
	u.save()
	return u
}

func readSubscriptionUpdates(paths Paths) map[string]SubscriptionUpdate {
	values := map[string]SubscriptionUpdate{}
	if info, err := os.Stat(filepath.Join(paths.RunRoot, "subscription-status.json")); err == nil && info.Size() <= 16384 {
		if body, err := os.ReadFile(filepath.Join(paths.RunRoot, "subscription-status.json")); err == nil {
			_ = json.Unmarshal(body, &values)
		}
	}
	return values
}

// Counts always follow the published catalog, including after a reboot.
func SubscriptionUpdates(paths Paths, nodes []catalog.Node) map[string]SubscriptionUpdate {
	values := readSubscriptionUpdates(paths)
	counts, revisions := subscriptionCatalogRevisions(nodes)
	for id, value := range values {
		if value.Nodes != counts[id] || value.Revision != revisions[id] {
			value.Added, value.Removed = 0, 0
		}
		value.Nodes = counts[id]
		values[id] = value
	}
	for id, count := range counts {
		value := values[id]
		value.Nodes = count
		values[id] = value
	}
	return values
}

func subscriptionRevision(ids []string) string {
	if len(ids) == 0 {
		return ""
	}
	slices.Sort(ids)
	digest := sha256.Sum256([]byte(strings.Join(ids, "\x00")))
	return hex.EncodeToString(digest[:16])
}

func subscriptionCatalogRevisions(nodes []catalog.Node) (map[string]int, map[string]string) {
	ids := make(map[string][]string)
	for _, node := range nodes {
		ids[node.ProviderID] = append(ids[node.ProviderID], node.ID)
	}
	counts := make(map[string]int, len(ids))
	revisions := make(map[string]string, len(ids))
	for provider, members := range ids {
		counts[provider] = len(members)
		revisions[provider] = subscriptionRevision(members)
	}
	return counts, revisions
}

func sourceNodeIDs(id string, nodes []catalog.Node) map[string]bool {
	result := map[string]bool{}
	for _, node := range nodes {
		if node.ProviderID == id {
			result[node.ID] = true
		}
	}
	return result
}

func (u *subscriptionUpdates) begin(id string, nodes []catalog.Node, ticket string) string {
	value := u.values[id]
	if ticket == "" {
		ticket = strconv.FormatInt(time.Now().UnixNano(), 10)
	}
	value.State, value.Error, value.Attempt = "loading", "", ticket
	value.Nodes = len(sourceNodeIDs(id, nodes))
	value.recordRequest()
	u.values[id] = value
	u.save()
	return value.Attempt
}

func (u *subscriptionUpdates) finish(id, attempt string, before, after []catalog.Node, err error) {
	value := u.values[id]
	value.Attempt = attempt
	current, previous := sourceNodeIDs(id, after), sourceNodeIDs(id, before)
	value.Nodes = len(current)
	if err != nil {
		value.State, value.Error = "error", "failed"
		var httpFailure *subscription.HTTPError
		switch {
		case errors.Is(err, errManualRefreshPending):
			value.State, value.Error = "", ""
		case errors.Is(err, errSubscriptionSettingsChanged):
			if ValidRefreshTicket(attempt) {
				value.Error = "interrupted"
			} else {
				value.State, value.Error = "", ""
			}
		case strings.Contains(err.Error(), "reachable node"):
			value.Error = "unreachable"
		case strings.Contains(err.Error(), "HTTPS request"):
			value.Error = "network"
		case errors.As(err, &httpFailure):
			value.Error = "server"
		}
	} else {
		value.State, value.Error, value.UpdatedAt = "success", "", time.Now().UTC()
		value.Added, value.Removed = 0, 0
		ids := make([]string, 0, len(current))
		for node := range current {
			ids = append(ids, node)
			if !previous[node] {
				value.Added++
			}
		}
		for node := range previous {
			if !current[node] {
				value.Removed++
			}
		}
		value.Revision = subscriptionRevision(ids)
	}
	value.recordRequest()
	u.values[id] = value
	// A terminal receipt tells LuCI it can reload the catalog projection.
	publishCatalogSummary(filepath.Dir(u.path), after)
	u.save()
}

func (u *subscriptionUpdates) save() {
	body, err := json.Marshal(u.values)
	if err == nil {
		err = os.WriteFile(u.path+".tmp", body, 0600)
	}
	if err == nil {
		err = os.Rename(u.path+".tmp", u.path)
	}
	if err != nil {
		log.Printf("resproxy: subscription status unavailable: %v", err)
	}
}

// Only a successful catalog transaction (or startup) updates this bounded RAM
// summary. Monitoring never reloads subscription credentials to count nodes.
func publishCatalogSummary(root string, nodes []catalog.Node) {
	counts, revisions := subscriptionCatalogRevisions(nodes)
	body, err := json.Marshal(struct {
		Nodes     int               `json:"nodes"`
		Counts    map[string]int    `json:"counts"`
		Revisions map[string]string `json:"revisions"`
	}{len(nodes), counts, revisions})
	path := filepath.Join(root, "catalog-summary.json")
	if err == nil {
		err = os.WriteFile(path+".tmp", body, 0600)
	}
	if err == nil {
		err = os.Rename(path+".tmp", path)
	}
	if err != nil {
		log.Printf("resproxy: catalog monitoring summary unavailable: %v", err)
	}
	publishLocationInventory(root, nodes)
}

// PublicLocationInventory also handles flat catalogs committed before XRoute
// stored cascade compatibility. Current records need no outbound compilation.
func PublicLocationInventory(ctx context.Context, nodes []catalog.Node) (selection.Inventory, error) {
	var copied bool
	for index, node := range nodes {
		if node.CascadeExitChecked || node.CascadeExitUnsupported || node.HasTransit || node.SelectionIdentity == "" {
			continue
		}
		if err := ctx.Err(); err != nil {
			return selection.Inventory{}, err
		}
		capability, err := xray.AdmitNodeOutbound(ctx, node)
		if err != nil || capability.UnresolvedDetour {
			if !copied {
				nodes = slices.Clone(nodes)
				copied = true
			}
			nodes[index].CascadeExitUnsupported = true
		}
	}
	if err := ctx.Err(); err != nil {
		return selection.Inventory{}, err
	}
	return selection.PublicInventory(nodes), nil
}

// The LuCI picker only needs the public projection of the accepted catalog.
// Keep the fast path bounded on small routers. Larger catalogs use the CLI.
func publishLocationInventory(root string, nodes []catalog.Node) {
	path := filepath.Join(root, "location-inventory-v2.json")
	if len(nodes) > 4096 {
		_ = os.Remove(path)
		return
	}
	inventory, err := PublicLocationInventory(context.Background(), nodes)
	if err != nil {
		_ = os.Remove(path)
		return
	}
	body, err := json.Marshal(inventory)
	if len(body) > 2<<20 {
		_ = os.Remove(path)
		return
	}
	if err == nil {
		var temporary *os.File
		temporary, err = os.CreateTemp(root, ".location-inventory-")
		if err == nil {
			defer os.Remove(temporary.Name())
			_, err = temporary.Write(body)
			err = errors.Join(err, temporary.Close())
			if err == nil {
				err = os.Rename(temporary.Name(), path)
			}
		}
	}
	if err != nil {
		_ = os.Remove(path)
		log.Printf("resproxy: location inventory unavailable: %v", err)
	}
}
