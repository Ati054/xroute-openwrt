package rulesets

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

var serviceFeedFixture = map[string]string{
	telegramCIDRs:      "91.108.56.0/22\n2001:b28:f23d::/48\n",
	discordCIDRs:       "138.128.136.0/21\n104.16.0.0/12\n66.22.192.0/18\n",
	metaIPv4CIDRs:      "31.13.24.0/21\n",
	metaIPv6CIDRs:      "2a03:2880::/32\n",
	whatsappMediaCIDRs: `{"version":2,"rules":[{"domain_suffix":["whatsapp.net"]},{"ip_cidr":["147.75.208.0/20"],"port":3478}]}`,
}

func TestSelectedServiceNetworksRefreshAndKeepLastGood(t *testing.T) {
	selected := []string{"meta", "telegram", "discord"}
	initial := Snapshot{Version: SnapshotVersion, Packs: map[string]Rules{}}
	pending, err := PendingSelected(selected, nil, initial)
	if err != nil || !slices.Contains(pending, PackStatus{ID: "meta", State: "pending"}) {
		t.Fatalf("selected sources not pending: %+v, %v", pending, err)
	}
	var lock sync.Mutex
	var calls []string
	fetch := func(ctx context.Context, name string) (string, error) {
		lock.Lock()
		calls = append(calls, name)
		lock.Unlock()
		value, ok := serviceFeedFixture[name]
		if !ok {
			return "", fmt.Errorf("unknown request: %s", name)
		}
		return value, nil
	}
	current := initial
	statuses, err := UpdateServiceNetworks(t.Context(), selected, initial, &current, []PackStatus{
		{ID: "telegram", State: "unchanged", Entries: 10},
	}, fetch)
	slices.Sort(calls)
	if err != nil || !slices.Equal(calls, []string{"discord", "meta-ipv4", "meta-ipv6", "telegram", "whatsapp-media"}) ||
		len(statuses) != 3 || statuses[0] != (PackStatus{ID: "telegram", State: "updated", Entries: 12}) {
		t.Fatalf("unexpected requests or status: %v, %+v, %v", calls, statuses, err)
	}
	path := filepath.Join(t.TempDir(), "rulesets.json")
	if err := Save(path, current); err != nil {
		t.Fatal(err)
	}
	reloaded, err := Load(path)
	if err != nil || !reflect.DeepEqual(current, reloaded) {
		t.Fatalf("failed to restore sources: %v", err)
	}
	catalog, err := reloaded.ServiceNetworks.CatalogWithSources(reloaded.ServiceNetworkSources)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := ServiceCIDRs([]string{"telegram"}, catalog); !slices.Equal(got, []string{"2001:b28:f23d::/48", "91.108.56.0/22"}) {
		t.Fatalf("Telegram scopes: %v", got)
	}
	for _, tc := range []struct{ id, network, ports, cidr string }{
		{"discord", "udp", "50000-65535", "66.22.192.0/18"},
		{"discord", "udp", "19000-20000", "104.16.0.0/12"},
		{"meta", "tcp", "443,5222", "2a03:2880::/32"},
		{"meta", "udp", "3478", "147.75.208.0/20"},
		{"whatsapp", "udp", "3478", "31.13.78.51/32"},
	} {
		matches, err := ServicePortMatches([]string{tc.id}, catalog)
		if err != nil || !slices.ContainsFunc(matches, func(m PortMatch) bool {
			return m.Network == tc.network && m.Ports == tc.ports && slices.Contains(m.CIDRs, tc.cidr)
		}) {
			t.Fatalf("missing scoped rule %+v: %v, %v", tc, matches, err)
		}
	}
	if got, err := ServiceUDPCIDRs([]string{"discord"}, catalog); err != nil || len(got) != 0 {
		t.Fatalf("unrestricted Discord UDP after refresh: %v, %v", got, err)
	}

	updated := initial
	statuses, err = UpdateServiceNetworks(t.Context(), selected, current, &updated, nil, func(ctx context.Context, name string) (string, error) {
		switch name {
		case metaIPv4CIDRs:
			return "", errors.New("unavailable")
		case metaIPv6CIDRs:
			return "2a03:2887:ff00::/48", nil
		case discordCIDRs:
			return "138.128.136.0/21\n0.0.0.0/0", nil
		case telegramCIDRs:
			return "2001:b28:f23d::/48\n91.108.4.0/22\n", nil
		default:
			return fetch(ctx, name)
		}
	})
	if err != nil || len(statuses) != 3 {
		t.Fatalf("partial refresh: %+v, %v", statuses, err)
	}
	for _, status := range statuses {
		want := "stale"
		if status.ID == "telegram" {
			want = "updated"
		}
		if status.State != want {
			t.Fatalf("wrong status for partial refresh: %+v", status)
		}
	}
	for _, name := range []string{metaIPv4CIDRs, metaIPv6CIDRs, whatsappMediaCIDRs, discordCIDRs} {
		if !slices.Equal(updated.ServiceNetworkSources[name], current.ServiceNetworkSources[name]) {
			t.Fatalf("partial candidate replaced last good %s", name)
		}
	}
	if slices.Equal(updated.ServiceNetworkSources[telegramCIDRs], current.ServiceNetworkSources[telegramCIDRs]) {
		t.Fatal("unrelated failure blocked Telegram")
	}

	var unchanged Snapshot
	statuses, err = UpdateServiceNetworks(t.Context(), selected, current, &unchanged, nil, func(ctx context.Context, name string) (string, error) {
		if name == telegramCIDRs {
			return "# reordered with a duplicate\r\n2001:b28:f23d::/48\r\n91.108.56.0/22\r\n91.108.56.0/22", nil
		}
		return fetch(ctx, name)
	})
	if err != nil || !reflect.DeepEqual(unchanged.ServiceNetworkSources, current.ServiceNetworkSources) ||
		slices.ContainsFunc(statuses, func(s PackStatus) bool { return s.State != "unchanged" }) {
		t.Fatalf("identical rules would rewrite the snapshot: %+v, %v", statuses, err)
	}
	for _, id := range []string{"youtube", "instagram", "facebook", "whatsapp"} {
		var candidate Snapshot
		if _, err := UpdateServiceNetworks(t.Context(), []string{id}, current, &candidate, nil, func(context.Context, string) (string, error) {
			t.Errorf("%s triggered unused downloads", id)
			return "", nil
		}); err != nil || !reflect.DeepEqual(candidate.ServiceNetworkSources, current.ServiceNetworkSources) {
			t.Fatalf("deselection removed cache: %v", err)
		}
	}
}

func TestServiceNetworkSourcesRejectUnsafeUpdates(t *testing.T) {
	for _, tc := range []struct{ name, body string }{
		{discordCIDRs, "192.160.0.0/12"},
		{discordCIDRs, "172.16.0.0/12"},
		{discordCIDRs, "192.0.2.0/24"},
		{discordCIDRs, "31.13.24.1/21"},
		{discordCIDRs, "104.0.0.0/11"},
		{metaIPv6CIDRs, "31.13.24.0/21"},
		{metaIPv6CIDRs, "64:ff9b::/96"},
		{telegramCIDRs, "91.108.56.0/22"},
		{telegramCIDRs, "<!doctype html>"},
		{metaIPv4CIDRs, ""},
		{metaIPv4CIDRs, strings.Repeat(" ", maxServiceNetworkSource+1)},
		{whatsappMediaCIDRs, `{"version":2,"rules":[{"ip_cidr":["147.75.208.0/20"],"port":443}]}`},
		{whatsappMediaCIDRs, `{"version":2,"rules":[{"ip_cidr":["147.75.208.0/20"],"port":3478,"invert":true}]}`},
		{whatsappMediaCIDRs, `{"version":2,"rules":[{"ip_cidr":["147.75.208.0/20"],"port":3478}]} {}`},
	} {
		if _, err := parseServiceNetworkSource(tc.name, tc.body); err == nil {
			t.Errorf("accepted unsafe %s data %.100q", tc.name, tc.body)
		}
	}
}

func TestServiceNetworkDownloadTargets(t *testing.T) {
	requests := 0
	transport := routeTransport(func(req *http.Request) (*http.Response, error) {
		requests++
		if req.URL.String() != "https://core.telegram.org/resources/cidr.txt" {
			t.Fatalf("unexpected URL: %s", req.URL)
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(strings.Repeat("x", maxServiceNetworkSource+1)))}, nil
	})
	fetch := ServiceNetworkHTTPFetch(time.Second, transport)
	if _, err := fetch(t.Context(), "https://example.org"); err == nil || requests != 0 {
		t.Fatal("arbitrary feed accepted")
	}
	if _, err := fetch(t.Context(), telegramCIDRs); err == nil || requests != 1 {
		t.Fatal("oversized chunked response accepted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	var candidate Snapshot
	if _, err := UpdateServiceNetworks(ctx, []string{"discord"}, Snapshot{}, &candidate, nil, func(context.Context, string) (string, error) {
		t.Error("canceled refresh attempted a fetch")
		return "", nil
	}); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation not propagated: %v", err)
	}
}
