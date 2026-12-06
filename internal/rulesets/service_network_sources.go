package rulesets

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	telegramCIDRs      = "telegram"
	discordCIDRs       = "discord"
	metaIPv4CIDRs      = "meta-ipv4"
	metaIPv6CIDRs      = "meta-ipv6"
	whatsappMediaCIDRs = "whatsapp-media"

	maxServiceNetworkSource = 24 << 10
	maxServicePrefixes      = 512
)

const itdogSubnets = "https://raw.githubusercontent.com/itdoginfo/allow-domains/main/Subnets/"

var serviceNetworkSources = map[string]string{
	telegramCIDRs:      "https://core.telegram.org/resources/cidr.txt",
	discordCIDRs:       itdogSubnets + "IPv4/discord.lst",
	metaIPv4CIDRs:      itdogSubnets + "IPv4/meta.lst",
	metaIPv6CIDRs:      itdogSubnets + "IPv6/meta.lst",
	whatsappMediaCIDRs: "https://raw.githubusercontent.com/vernette/rulesets/master/json/whatsapp.json",
}

var serviceNetworkFeeds = map[string][]string{
	"telegram": {telegramCIDRs},
	"discord":  {discordCIDRs},
	"meta":     {metaIPv4CIDRs, metaIPv6CIDRs, whatsappMediaCIDRs},
}

var discordCloudflare = netip.MustParsePrefix("104.16.0.0/12")

var nonPublicServiceNetworks = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("3fff::/20"),
}

var globalIPv6ServiceNetworks = netip.MustParsePrefix("2000::/3")

func (s Snapshot) ServiceNetworkSourcesChanged(previous Snapshot, id string) bool {
	for _, name := range serviceNetworkFeeds[id] {
		if !slices.Equal(s.ServiceNetworkSources[name], previous.ServiceNetworkSources[name]) {
			return true
		}
	}
	return false
}

func ServiceNetworkHTTPFetch(timeout time.Duration, transport http.RoundTripper) Fetch {
	client := &http.Client{Timeout: timeout, Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error {
		return errors.New("service-network source redirect is not allowed")
	}}
	return func(ctx context.Context, name string) (string, error) {
		target := serviceNetworkSources[name]
		if target == "" {
			return "", errors.New("unknown service-network source")
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			return "", err
		}
		resp, err := client.Do(req)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK || resp.ContentLength > maxServiceNetworkSource {
			return "", errors.New("service-network source unavailable or oversized")
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxServiceNetworkSource+1))
		if err != nil || len(body) > maxServiceNetworkSource {
			return "", errors.New("service-network source unavailable or oversized")
		}
		return string(body), nil
	}
}

func parseServiceNetworkSource(name, raw string) ([]string, error) {
	if len(raw) > maxServiceNetworkSource {
		return nil, errors.New("oversized service-network source")
	}
	var values []string
	if name == whatsappMediaCIDRs {
		var feed struct {
			Version int `json:"version"`
			Rules   []struct {
				DomainSuffix []string `json:"domain_suffix"`
				CIDRs        []string `json:"ip_cidr"`
				Port         int      `json:"port"`
			} `json:"rules"`
		}
		if decodeServiceNetworkJSON([]byte(raw), &feed) != nil || feed.Version != 2 {
			return nil, errors.New("unsupported WhatsApp rule format")
		}
		for _, rule := range feed.Rules {
			if len(rule.DomainSuffix) > 0 && len(rule.CIDRs) == 0 && rule.Port == 0 {
				continue // Domain lists are updated through GeoSite.
			}
			if len(rule.DomainSuffix) != 0 || len(rule.CIDRs) == 0 || rule.Port != 3478 {
				return nil, errors.New("unsupported WhatsApp media rule")
			}
			values = append(values, rule.CIDRs...)
		}
	} else {
		for line := range strings.SplitSeq(raw, "\n") {
			text, _, _ := strings.Cut(line, "#")
			if text = strings.TrimSpace(text); text != "" {
				values = append(values, text)
			}
		}
	}
	slices.Sort(values)
	values = slices.Compact(values)
	if err := validateServiceFeed(name, values); err != nil {
		return nil, err
	}
	return values, nil
}

func validateServiceFeed(name string, values []string) error {
	if serviceNetworkSources[name] == "" || len(values) == 0 || len(values) > maxServicePrefixes {
		return errors.New("invalid service-network source or prefix count")
	}
	var ipv4, ipv6 uint64
	for i, value := range values {
		prefix, err := netip.ParsePrefix(value)
		addr := prefix.Addr()
		if err != nil || value != prefix.Masked().String() || !addr.IsGlobalUnicast() ||
			addr.IsPrivate() || addr.Is4In6() || (i > 0 && value <= values[i-1]) ||
			slices.ContainsFunc(nonPublicServiceNetworks, prefix.Overlaps) {
			return errors.New("invalid or non-public service-network prefix")
		}
		if addr.Is4() {
			if name == metaIPv6CIDRs || prefix.Bits() < 12 {
				return errors.New("unexpected IPv4 service-network scope")
			}
			ipv4 += 1 << (32 - prefix.Bits())
		} else {
			// Count covered /64s, rounding up for individual hosts.
			if name == metaIPv4CIDRs || name == discordCIDRs || prefix.Bits() < 32 || !globalIPv6ServiceNetworks.Contains(addr) {
				return errors.New("unexpected IPv6 service-network scope")
			}
			ipv6 += 1 << max(0, 64-prefix.Bits())
		}
	}
	if ipv4 > 1<<23 || ipv6 > 1<<35 || (name == telegramCIDRs && (ipv4 == 0 || ipv6 == 0)) {
		return errors.New("unexpected service-network address coverage")
	}
	return nil
}

func applyServiceNetworkUpstreams(base *ServiceNetworkCatalog, sources map[string][]string) (*ServiceNetworkCatalog, error) {
	if len(sources) == 0 {
		return base, nil
	}
	for name, values := range sources {
		if err := validateServiceFeed(name, values); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
	}
	catalog := *base
	catalog.Networks = maps.Clone(base.Networks)
	catalog.Packs = maps.Clone(base.Packs)
	if values := sources[telegramCIDRs]; len(values) != 0 {
		catalog.Networks[telegramCIDRs] = values
		catalog.Packs["telegram"] = serviceNetworkBindings{IPSource: telegramCIDRs}
	}
	if values := sources[discordCIDRs]; len(values) != 0 {
		catalog.Networks["discord-voice"] = values
		matches := []servicePortBinding{{Network: "udp", Ports: "50000-65535", Source: "discord-voice"}}
		var cloudflare []string
		for _, value := range values {
			prefix := netip.MustParsePrefix(value)
			if discordCloudflare.Overlaps(prefix) {
				cloudflare = append(cloudflare, value)
			}
		}
		if len(cloudflare) != 0 {
			catalog.Networks["discord-cloudflare"] = cloudflare
			matches = append(matches, servicePortBinding{Network: "udp", Ports: "19000-20000", Source: "discord-cloudflare"})
		}
		catalog.Packs["discord"] = serviceNetworkBindings{PortMatches: matches}
	}
	v4, v6, media := sources[metaIPv4CIDRs], sources[metaIPv6CIDRs], sources[whatsappMediaCIDRs]
	if len(v4)+len(v6)+len(media) != 0 {
		if len(v4) == 0 || len(v6) == 0 || len(media) == 0 || len(v4)+len(v6) > maxServicePrefixes {
			return nil, errors.New("incomplete or oversized Meta network set")
		}
		catalog.Networks["meta"] = append(slices.Clone(v4), v6...)
		catalog.Networks[whatsappMediaCIDRs] = media
		catalog.Packs["meta"] = serviceNetworkBindings{PortMatches: []servicePortBinding{
			{Network: "tcp", Ports: "443,5222", Source: "meta"},
			{Network: "udp", Ports: "443,3478,34780-34820,49152-65535", Source: "meta"},
			{Network: "udp", Ports: "3478", Source: whatsappMediaCIDRs},
		}}
	}
	return &catalog, nil
}

// UpdateServiceNetworks stages one complete set per selected card. Downloads
// may finish independently, but publishing the snapshot remains transactional.
func UpdateServiceNetworks(ctx context.Context, selected []string, previous Snapshot, result *Snapshot, statuses []PackStatus, fetch Fetch) ([]PackStatus, error) {
	ids, err := Components(selected)
	if err != nil {
		return nil, err
	}
	result.ServiceNetworks = previous.ServiceNetworks
	result.ServiceNetworkSources = previous.ServiceNetworkSources
	old, err := previous.ServiceNetworks.CatalogWithSources(previous.ServiceNetworkSources)
	if err != nil {
		return nil, err
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}
	next := previous.ServiceNetworkSources
	type download struct {
		name   string
		values []string
		err    error
	}
	requests := make(map[string][]*download)
	var workers sync.WaitGroup
	for _, id := range ids {
		for _, name := range serviceNetworkFeeds[id] {
			work := &download{name: name}
			requests[id] = append(requests[id], work)
			workers.Go(func() {
				raw, err := fetch(ctx, work.name)
				if err == nil {
					work.values, err = parseServiceNetworkSource(work.name, raw)
				}
				work.err = err
			})
		}
	}
	workers.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	for _, id := range ids {
		if len(requests[id]) == 0 {
			continue
		}
		candidate := make(map[string][]string, len(serviceNetworkSources))
		maps.Copy(candidate, next)
		var issue error
		changed := false
		for _, work := range requests[id] {
			if work.err != nil {
				issue = fmt.Errorf("%s: %w", work.name, work.err)
				break
			}
			changed = changed || !slices.Equal(candidate[work.name], work.values)
			candidate[work.name] = work.values
		}
		status := PackStatus{ID: id, State: "unchanged", Entries: old.entries(id)}
		if issue == nil && changed {
			var catalog *ServiceNetworkCatalog
			catalog, issue = previous.ServiceNetworks.CatalogWithSources(candidate)
			if issue == nil {
				next = candidate
				result.ServiceNetworkSources = next
				status.State, status.Entries = "updated", catalog.entries(id)
			}
		}
		if issue != nil {
			status.State, status.Error = "stale", issue.Error()
		}
		slot := slices.IndexFunc(statuses, func(item PackStatus) bool { return item.ID == id })
		if slot < 0 {
			statuses = append(statuses, status)
			continue
		}
		status.Entries += statuses[slot].Entries
		if statuses[slot].Error != "" {
			status.State, status.Error = "stale", statuses[slot].Error
		} else if status.State == "unchanged" && statuses[slot].State == "updated" {
			status.State = "updated"
		}
		statuses[slot] = status
	}
	return statuses, nil
}
