package rulesets

import (
	"context"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestPopularServiceCardsIncludeApplicationEndpoints(t *testing.T) {
	for _, row := range []struct{ id, domain string }{{"youtube", "googlevideo.com"}, {"discord", "discordapp.net"}, {"openai", "oaiusercontent.com"}, {"okx", "wsus.okx.com"}} {
		got, err := Expressions([]string{row.id}, Snapshot{})
		if err != nil || !slices.Contains(got, "domain:"+row.domain) {
			t.Fatal("service dependency missing", row, got, err)
		}
	}
	networks, err := ServiceCIDRs([]string{"telegram"})
	if err != nil || !slices.Contains(networks, "149.154.160.0/20") || !slices.Contains(networks, "2001:b28:f23d::/48") {
		t.Fatal("Telegram destinations missing", networks, err)
	}
	choices, err := Featured()
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, c := range choices {
		if c.Country == "ww" {
			seen[c.ID] = true
		}
	}
	for _, id := range []string{"youtube", "discord", "telegram", "whatsapp", "instagram", "facebook", "tiktok", "netflix", "spotify", "openai", "claude", "google-gemini", "github", "steam", "okx"} {
		if !seen[id] {
			t.Fatal("service card missing", id)
		}
	}
}

func TestNewServiceCardsMatchOfflineApplicationHosts(t *testing.T) {
	choices, err := Featured()
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range []struct {
		id      string
		domains []string
	}{
		{"twitter", []string{"x.com", "twitter.com", "twimg.com", "t.co"}},
		{"threads", []string{"threads.com", "threads.net"}},
		{"twitch", []string{"twitch.tv", "ttvnw.net", "jtvnw.net"}},
		{"google-gemini", []string{"gemini.google.com", "notebooklm.google.com", "aistudio.google.com", "generativelanguage.googleapis.com", "antigravity.google", "aiplatform.googleapis.com", "servicedirectory.googleapis.com"}},
		{"cursor", []string{"cursor.com", "cursorapi.com"}},
		{"xai", []string{"grok.com", "grok.x.com", "x.ai"}},
		{"playstation", []string{"playstation.net", "playstation.com"}},
		{"xbox", []string{"xboxlive.com", "xboxservices.com"}},
		{"epicgames", []string{"epicgames.com", "epicgamescdn.com", "fortnite.com", "unrealengine.com", "fab.com"}},
		{"supercell", []string{"brawlstars.com", "clashroyale.com", "supercellid.com"}},
		{"docker", []string{"docker.com", "docker.io", "registry-1.docker.io"}},
	} {
		if !slices.ContainsFunc(choices, func(choice Choice) bool { return choice.ID == item.id && choice.Country == "ww" }) {
			t.Fatalf("service %q is missing from the worldwide picker", item.id)
		}
		expressions, err := Expressions([]string{item.id}, Snapshot{})
		if err != nil {
			t.Fatal(err)
		}
		for _, host := range item.domains {
			if !slices.Contains(expressions, "domain:"+host) {
				t.Fatalf("%s is missing its offline rule for %s", item.id, host)
			}
		}
		for _, broad := range []string{"google.com", "googleapis.com", "microsoft.com", "cloudfront.net", "akamai.net", "cloudflarestorage.com"} {
			if slices.Contains(expressions, "domain:"+broad) {
				t.Fatalf("%s catches unrelated traffic on %s", item.id, broad)
			}
		}
	}
	if slices.ContainsFunc(choices, func(choice Choice) bool { return choice.ID == "antigravity" }) {
		t.Fatal("old Antigravity card is still displayed separately")
	}
}

func TestGoogleGeminiOldIDAndUpstreamExpansion(t *testing.T) {
	var fetched []string
	snapshot, _, err := Build(context.Background(), []string{"antigravity", "google-gemini"}, Snapshot{}, func(_ context.Context, name string) (string, error) {
		fetched = append(fetched, name)
		if name == "google-gemini" {
			return "include:google-deepmind\n", nil
		}
		return "full:geminiweb-pa.clients6.google.com\n", nil
	})
	if err != nil || !slices.Equal(fetched, []string{"google-gemini", "google-deepmind"}) {
		t.Fatalf("old ID did not share the new upstream component: %v, %v", fetched, err)
	}
	old, err := Expressions([]string{"antigravity"}, snapshot)
	current, currentErr := Expressions([]string{"google-gemini"}, snapshot)
	if err != nil || currentErr != nil || !reflect.DeepEqual(old, current) ||
		!slices.Contains(current, "full:geminiweb-pa.clients6.google.com") || !slices.Contains(current, "domain:antigravity.google") {
		t.Fatalf("the alias and downloaded domain did not retain local seeds: %v, %v", err, currentErr)
	}
}

func TestEpicGamesUsesUpstreamCDNRules(t *testing.T) {
	snapshot, _, err := Build(t.Context(), []string{"epicgames"}, Snapshot{}, func(_ context.Context, name string) (string, error) {
		if name != "epicgames" {
			t.Fatalf("unexpected upstream list: %s", name)
		}
		return "regexp:^epicgames-download[0-9]+\\.akamaized\\.net$\n", nil
	})
	if err != nil {
		t.Fatal(err)
	}
	rules, err := Expressions([]string{"epicgames"}, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(rules, `regexp:^epicgames-download[0-9]+\.akamaized\.net$`) {
		t.Fatalf("Epic Games upstream CDN rule missing: %v", rules)
	}
}

func TestExchangeCardsIncludeAPIsAndAcceptLegacyAPIRules(t *testing.T) {
	choices, err := Featured()
	if err != nil {
		t.Fatal(err)
	}
	for _, api := range []string{"okx-api", "bybit-api", "gateio-api"} {
		for _, choice := range choices {
			if choice.ID == api {
				t.Fatal("API shown separately", api)
			}
		}
		legacy, err := Expressions([]string{api}, Snapshot{})
		if err != nil || len(legacy) == 0 {
			t.Fatal(api, legacy, err)
		}
		parent := api[:len(api)-4]
		combined, err := Expressions([]string{parent}, Snapshot{})
		if err != nil {
			t.Fatal(err)
		}
		for _, domain := range legacy {
			if !slices.Contains(combined, domain) {
				t.Fatal(parent, "missing API endpoint", domain)
			}
		}
	}
}

func TestAuditedServiceSeedsSurviveOldCompactAssets(t *testing.T) {
	cases := map[string]string{
		"claude":               "domain:claude.com domain:clau.de domain:claudemcpclient.com",
		"ru-education-work-it": "domain:hh.ru domain:habr.com domain:stepik.org domain:selectel.ru domain:timeweb.cloud",
		"ru-telecom":           "domain:beeline.ru domain:dom.ru",
		"tiktok":               "domain:ibytedtos.com domain:ibyteimg.com",
		"threads":              "domain:threads.net domain:cdninstagram.com domain:fbcdn.net full:i.instagram.com",
		"instagram":            "domain:fbcdn.net",
		"facebook":             "domain:messenger.com domain:metacdn.com",
		"whatsapp":             "domain:fbcdn.net",
		"playstation":          "domain:account.sony.com",
		"xbox":                 "domain:forzamotorsport.net domain:mojang.com full:login.live.com",
		"epicgames":            "domain:rocketleague.com domain:psyonix.com",
		"xiaomi-home":          "domain:home.mi.com full:fds.api.xiaomi.com",
		"shelly":               "domain:shelly.com domain:allterco.com",
		"aqara":                "domain:lumiunited.com domain:lumiunited.cn",
		"ewelink":              "domain:sonoff.tech",
		"ru-all":               "domain:ru domain:su domain:xn--p1ai domain:habr.com",
		"ru-travel":            "domain:pobeda.aero domain:aeroflot.ru",
		"ru-marketplaces":      "domain:cdek.ru domain:pochta.ru",
		"ru-media":             "domain:zvuk.com domain:rbc.ru domain:vkvideo.ru",
		"ru-banks":             "domain:privetmir.ru domain:mirpay.ru domain:tstatic.ru",
		"docker":               "full:dseasb33srnrn.cloudfront.net",
		"bybit":                "domain:bydstatic.com",
		"youtube":              "full:jnn-pa.googleapis.com domain:widevine.com",
		"google-gemini":        "full:idx.google.com domain:firebase.studio",
		"cn-social":            "domain:wechat.com domain:qq.com",
		"cn-marketplaces":      "domain:taobao.com domain:tmall.com domain:jd.com domain:pinduoduo.com domain:alicdn.com",
		"discord":              "domain:discord.media domain:discordcdn.com",
	}
	for id, required := range cases {
		const old = "ext:previous.dat:services"
		for _, snapshot := range []Snapshot{{}, {Packs: map[string]Rules{id: {Reference: old, Entries: 1}}}} {
			expressions, err := PackExpressions(id, snapshot)
			if err != nil {
				t.Fatal(err)
			}
			for _, expression := range strings.Fields(required) {
				if !slices.Contains(expressions, expression) {
					t.Errorf("%s has no %s", id, expression)
				}
			}
			if len(snapshot.Packs) != 0 && !slices.Contains(expressions, old) {
				t.Errorf("%s discarded its old compact list", id)
			}
		}
	}
	names, err := DatabaseNames()
	if err != nil || names["ru-telecom-megafon"] != "MegaFon" || names["cn-marketplaces"] != "Chinese marketplaces" {
		t.Fatalf("missing catalog labels: %v", err)
	}
}

func TestServiceMediaDoesNotCaptureSharedCloudNetworks(t *testing.T) {
	empty, err := ServiceUDPCIDRs([]string{"whatsapp"})
	if err != nil || empty != nil {
		t.Fatalf("unexpected UDP condition on a domain-only service: %v, %v", empty, err)
	}
	udp, err := ServiceUDPCIDRs([]string{"discord", "whatsapp", "telegram"})
	if err != nil || !slices.Equal(udp, []string{"66.22.192.0/18"}) {
		t.Fatalf("raw UDP destinations: %v, %v", udp, err)
	}
	any, err := ServiceCIDRs([]string{"discord", "whatsapp"})
	if err != nil || len(any) != 0 {
		t.Fatalf("raw TCP destinations: %v, %v", any, err)
	}
	matches, err := ServicePortMatches([]string{"whatsapp", "instagram", "facebook", "whatsapp"})
	if err != nil || len(matches) != 4 {
		t.Fatalf("WhatsApp transport matches: %v, %v", matches, err)
	}
	for _, match := range matches {
		for _, network := range match.CIDRs {
			if !strings.HasSuffix(network, "/32") && !strings.HasSuffix(network, "/128") {
				t.Fatalf("WhatsApp transport uses a shared subnet: %s", network)
			}
		}
	}
	other, err := ServicePortMatches([]string{"instagram", "facebook", "threads"})
	if err != nil || other != nil {
		t.Fatalf("unrelated services got WhatsApp transport matches: %v, %v", other, err)
	}
	discord, err := ServicePortMatches([]string{"discord"})
	if err != nil || len(discord) != 1 || discord[0].Network != "udp" || discord[0].Ports != "49152-65535" ||
		!slices.Equal(discord[0].CIDRs, []string{"138.128.136.0/21"}) {
		t.Fatalf("Discord relay transport: %v, %v", discord, err)
	}
}

func TestMetaUsesAllServiceComponentsAndPreservesLegacyIDs(t *testing.T) {
	legacy := []string{"facebook", "instagram", "threads", "whatsapp"}
	components, err := Components(append([]string{"meta"}, legacy...))
	if err != nil || !slices.Equal(components, []string{"facebook", "instagram", "meta", "threads", "whatsapp"}) {
		t.Fatalf("Meta components: %v, %v", components, err)
	}
	choices, err := Featured()
	if err != nil {
		t.Fatal(err)
	}
	var old []string
	for _, choice := range choices {
		if choice.Legacy {
			old = append(old, choice.ID)
		}
	}
	slices.Sort(old)
	if !slices.Equal(old, legacy) {
		t.Fatalf("unexpected compatibility cards: %v", old)
	}
	domains, err := Expressions([]string{"meta"}, Snapshot{})
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"whatsapp.net", "instagram.com", "facebook.com", "messenger.com", "threads.com"} {
		if !slices.Contains(domains, "domain:"+host) {
			t.Errorf("Meta is missing %s", host)
		}
	}
	media, err := ServicePortMatches([]string{"meta", "whatsapp"})
	metaOnly, metaErr := ServicePortMatches([]string{"meta"})
	if err != nil || metaErr != nil || len(media) != 6 || !reflect.DeepEqual(media, metaOnly) {
		t.Fatalf("the consolidated card lost or duplicated call routing: %v, %v", err, metaErr)
	}
}
