// Package rulesets exposes reviewed service packs and selected country lists.
// Updates retain the last good snapshot and publish routing changes live.
package rulesets

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
)

//go:embed service-packs.json
var catalogJSON []byte

type pack struct {
	ID                   string   `json:"id"`
	Country              string   `json:"country"`
	Name                 string   `json:"name"`
	Description          string   `json:"description"`
	IncludedPackIDs      []string `json:"included_pack_ids"`
	FallbackExactDomains []string `json:"fallback_exact_domains,omitempty"`
	FallbackDomains      []string `json:"fallback_domains,omitempty"`
	seedHash             string
	UpstreamName         string `json:"upstream_name"`
}

// PortMatch limits IP-based service routing to one transport and its ports.
type PortMatch struct {
	Network string   `json:"network"`
	Ports   string   `json:"ports"`
	CIDRs   []string `json:"cidrs"`
}

type Choice struct {
	ID          string `json:"id"`
	Country     string `json:"country"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Legacy      bool   `json:"legacy,omitempty"`
}

var featuredIDs = []string{
	"youtube", "discord", "telegram", "meta", "whatsapp", "instagram", "threads", "facebook", "tiktok", "twitter", "twitch", "netflix", "spotify",
	"openai", "claude", "google-gemini", "cursor", "xai", "github", "docker", "steam", "playstation", "xbox", "epicgames", "supercell", "okx",
	"binance", "bybit", "gateio",
	"ewelink", "xiaomi-home", "tuya", "aqara", "shelly",
	"ru-government", "ru-banks", "ru-marketplaces", "yandex", "mailru-group",
	"ru-travel", "ru-telecom", "ru-media", "ru-education-work-it", "ru-all",
	"ir-ads", "cn-ai", "cn-automobile", "cn-banks", "ir-banks", "cn-blog", "ir-bourse", "cn-cdn", "cn-collaborate", "cn-dev", "cn-documents", "cn-education", "ir-education", "cn-electronic", "cn-enterprise-query-platform", "cn-entertainment", "cn-food", "ir-forums", "cn-game-accelerator", "cn-games", "ir-government", "cn-hospital", "cn-httpdns", "ir-insurance", "cn-logistics", "cn-marketplaces", "cn-media", "ir-media", "cn-mooc", "cn-netdisk", "cn-network-security", "ir-news", "cn-ntp", "cn-number-verification", "cn-outsource", "ir-payment", "cn-scholar", "ir-scholar", "cn-securities", "ir-shopping", "cn-social", "ir-social-media", "ir-tech", "ir-travel", "cn-wiki", "cn-all", "ir-all",
}

// CanonicalServiceID keeps rules and backups created with a retired card usable.
func CanonicalServiceID(id string) string {
	if id == "antigravity" {
		return "google-gemini"
	}
	return id
}

// The embedded index is immutable after validation and shared by compilers.
var index = sync.OnceValues(loadIndex)

func loadIndex() (map[string]pack, error) {
	var catalog []pack
	if err := json.Unmarshal(catalogJSON, &catalog); err != nil {
		return nil, fmt.Errorf("decode service-pack baseline: %w", err)
	}
	result := make(map[string]pack, len(catalog))
	for _, item := range catalog {
		if item.ID == "" || result[item.ID].ID != "" {
			return nil, errors.New("invalid or duplicate service-pack ID")
		}
		if len(item.FallbackDomains)+len(item.FallbackExactDomains) > 0 {
			sum := sha256.Sum256([]byte(strings.Join(item.FallbackDomains, "\n") + "\x00" + strings.Join(item.FallbackExactDomains, "\n")))
			item.seedHash = hex.EncodeToString(sum[:])
		}
		result[item.ID] = item
	}
	for _, item := range catalog {
		for _, included := range item.IncludedPackIDs {
			if result[included].ID == "" {
				return nil, fmt.Errorf("unknown included service pack %q", included)
			}
		}
	}
	return result, nil
}

func Featured() ([]Choice, error) {
	packs, err := index()
	if err != nil {
		return nil, err
	}
	choices := make([]Choice, 0, len(featuredIDs))
	legacyMeta := packs["meta"].IncludedPackIDs
	for _, id := range featuredIDs {
		item := packs[id]
		if item.ID == "" {
			return nil, fmt.Errorf("featured service pack %q is missing", id)
		}
		country := item.Country
		if country == "" {
			country = "ru"
		}
		choices = append(choices, Choice{ID: id, Country: country, Name: item.Name,
			Description: item.Description, Legacy: slices.Contains(legacyMeta, id)})
	}
	return choices, nil
}

// PackSeedHash identifies the built-in domains already included in a compact asset.
func PackSeedHash(id string) string {
	packs, _ := index()
	return packs[CanonicalServiceID(id)].seedHash
}

// DatabaseNames includes dependency labels so the status table can present all
// reported databases without exposing catalog component IDs.
func DatabaseNames() (map[string]string, error) {
	packs, err := index()
	if err != nil {
		return nil, err
	}
	names := make(map[string]string, len(packs))
	for id, item := range packs {
		names[id] = item.Name
	}
	return names, nil
}

// ValidateSelection checks selectable cards and their dependency graph.
func ValidateSelection(selected []string) error {
	_, err := Components(selected)
	return err
}

// Components resolves selectable cards into unique catalog components. Keeping
// each component separate lets aggregate cards reuse immutable domain assets.
func Components(selected []string) ([]string, error) {
	packs, err := index()
	if err != nil {
		return nil, err
	}
	return selectedPacks(selected, packs)
}
