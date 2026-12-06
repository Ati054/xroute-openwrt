package daemon

import (
	"context"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"

	"github.com/Ati054/xroute-openwrt/internal/rulesets"
	"github.com/Ati054/xroute-openwrt/internal/settings"
	"github.com/Ati054/xroute-openwrt/internal/subscription"
	"github.com/Ati054/xroute-openwrt/internal/xray"
)

func preparedRuleFeed(root, key string) (rulesets.ExternalList, error) {
	keyBytes, err := hex.DecodeString(key)
	if err != nil || len(keyBytes) != 32 {
		return rulesets.ExternalList{}, errors.New("invalid external rule-list ID")
	}
	snapshot, err := rulesets.Load(filepath.Join(root, "rule-feeds", key+".json"))
	if err != nil {
		return rulesets.ExternalList{}, err
	}
	list, found := snapshot.External[key]
	if !found {
		return list, errors.New("prepared rule list is missing")
	}
	return list, nil
}

func PrepareRuleFeed(ctx context.Context, paths Paths, address string) error {
	key, err := rulesets.ExternalKey(address)
	if err != nil {
		return err
	}
	if _, err := preparedRuleFeed(paths.DataRoot, key); err == nil {
		return nil
	}
	client := subscription.NewHTTPClient(0)
	defer client.CloseIdleConnections()
	list, err := rulesets.FetchExternal(ctx, client, address, xray.NormalizeRuleDomain, xray.NormalizeRuleIP)
	if err != nil {
		return err
	}
	root := filepath.Join(paths.DataRoot, "rule-feeds")
	if err := os.MkdirAll(root, 0700); err != nil {
		return err
	}
	return rulesets.Save(filepath.Join(root, key+".json"), rulesets.Snapshot{
		Version: rulesets.SnapshotVersion, External: map[string]rulesets.ExternalList{key: list},
	})
}

func selectedRuleFeeds(config settings.Config) map[string]string {
	feeds := make(map[string]string)
	for _, policy := range config.Base.Policies {
		for _, rule := range policy.Rules {
			if address := config.RuleFeeds[rule.ExternalKey]; address != "" {
				feeds[rule.ExternalKey] = address
			}
		}
	}
	return feeds
}

func refreshRuleFeeds(ctx context.Context, feeds map[string]string, proxyPort int, candidate *rulesets.Snapshot) error {
	candidate.External = nil
	if len(feeds) == 0 {
		return nil
	}
	candidate.External = make(map[string]rulesets.ExternalList, len(feeds))
	client := subscription.NewHTTPClient(proxyPort)
	defer client.CloseIdleConnections()
	for key, address := range feeds {
		list, err := rulesets.FetchExternal(ctx, client, address, xray.NormalizeRuleDomain, xray.NormalizeRuleIP)
		if err != nil {
			// A failed download cannot change the active matcher.
			return err
		}
		candidate.External[key] = list
	}
	return nil
}
