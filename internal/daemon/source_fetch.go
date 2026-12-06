package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"sync"

	"github.com/Ati054/xroute-openwrt/internal/settings"
	"github.com/Ati054/xroute-openwrt/internal/subscription"
)

func fetchConfiguredSource(ctx context.Context, source settings.Subscription, paths Paths, proxyAvailable bool, proxyPort int, previousETag string) ([]byte, string, bool, error) {
	if source.Kind == "manual" {
		return fetchSourceInput(ctx, source, paths, nil, "")
	}
	ports := fetchPorts(source.FetchVia, proxyAvailable, proxyPort)
	if len(ports) == 0 {
		return nil, "", false, errors.New("proxy-only fetch requested before a live catalog exists")
	}
	var err error
	for _, port := range ports {
		client := subscription.NewHTTPClient(port)
		var body []byte
		var etag string
		var unchanged bool
		var usage subscription.Usage
		body, etag, unchanged, err = subscription.FetchWithUsage(ctx, client, source.URL, previousETag, &usage)
		client.CloseIdleConnections()
		if err == nil && (usage.Present || !unchanged) {
			saveSubscriptionUsage(paths, source.ID, usage)
		}
		if err == nil || ctx.Err() != nil {
			return body, etag, unchanged, err
		}
	}
	return nil, "", false, err
}

var usageMu sync.Mutex

func saveSubscriptionUsage(paths Paths, id string, usage subscription.Usage) {
	usageMu.Lock()
	defer usageMu.Unlock()
	path := filepath.Join(paths.RunRoot, "subscription-usage.json")
	values := make(map[string]subscription.Usage)
	if body, err := os.ReadFile(path); err == nil && len(body) <= 8192 {
		_ = json.Unmarshal(body, &values)
	}
	if values == nil || len(values) > 32 {
		values = make(map[string]subscription.Usage)
	}
	if usage.Present {
		values[id] = usage
	} else {
		delete(values, id)
	}
	if body, err := json.Marshal(values); err == nil {
		_ = writeDurableDNSMarker(path, body)
	}
}

func fetchSourceInput(ctx context.Context, source settings.Subscription, paths Paths, client *http.Client, etag string) ([]byte, string, bool, error) {
	if source.Kind == "manual" {
		body, err := subscription.ReadInput(ctx, filepath.Join(paths.DataRoot, "inputs"), subscription.InputRef(source.InputRef))
		return body, source.InputRef, false, err
	}
	return subscription.Fetch(ctx, client, source.URL, etag)
}
