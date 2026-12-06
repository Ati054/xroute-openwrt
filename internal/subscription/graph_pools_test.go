package subscription

import (
	"fmt"
	"testing"
)

func TestConnectionGraphPoolPreservesPreferenceTimingAndUDPPolicy(t *testing.T) {
	body := `{"proxies":[{"name":"A","type":"socks5","server":"a.example.test","port":1080},{"name":"B","type":"socks5","server":"b.example.test","port":1080}],"proxy-groups":[{"name":"Choice","type":"select","proxies":["A","B"],"default-selected":"B","url":"https://example.test/check","interval":120,"timeout":4000,"max-failed-times":3,"tolerance":75,"lazy":false,"disable-udp":true,"expected-status":"200/204-206","hidden":true,"icon":"fixture-icon"}]}`
	g, err := ParseConnectionGraph(t.Context(), "feed", []byte(body), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(g.Pools) != 1 {
		t.Fatal(g)
	}
	p := g.Pools[0]
	if p.Options.Preferred != g.Connections[1].ID || p.Options.Dialect != "clash" || p.Options.IntervalMS == nil || *p.Options.IntervalMS != 120000 || p.Options.TimeoutMS == nil || *p.Options.TimeoutMS != 4000 || p.Options.MaxFailures == nil || *p.Options.MaxFailures != 3 || p.Options.Lazy == nil || *p.Options.Lazy || !p.Options.DisableUDP || p.Options.ExpectedStatus != "200/204-206" || !p.Hidden || p.Icon != "fixture-icon" {
		t.Fatalf("pool options changed: %+v", p)
	}
	if members, err := g.Validated.EligibleFor(p.ID, "udp", 53, nil); err != nil || len(members) != 0 {
		t.Fatal("pool ignored disable-udp", members, err)
	}
	if members, err := g.Validated.EligibleFor(p.ID, "tcp", 443, nil); err != nil || len(members) != 2 {
		t.Fatal("pool lost TCP members", members, err)
	}
}

func TestConnectionGraphSingBoxPoolDurationAndDefaultAreNotClashSeconds(t *testing.T) {
	body := `{"outbounds":[{"type":"socks","tag":"A","server":"a.example.test","server_port":1080},{"type":"socks","tag":"B","server":"b.example.test","server_port":1080},{"type":"selector","tag":"Choice","outbounds":["A","B"],"default":"B","interrupt_exist_connections":true},{"type":"urltest","tag":"Auto","outbounds":["Choice"],"interval":"1.5s","idle_timeout":"30m","tolerance":0}]}`
	g, err := ParseConnectionGraph(t.Context(), "feed", []byte(body), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !g.Pools[0].Options.InterruptExisting || g.Pools[0].Options.Preferred != g.Connections[1].ID {
		t.Fatal("selector behavior discarded")
	}
	p := g.Pools[1].Options
	if p.Dialect != "sing-box" || p.IntervalMS == nil || *p.IntervalMS != 1500 || p.IdleTimeoutMS == nil || *p.IdleTimeoutMS != 1800000 || p.ToleranceMS == nil || *p.ToleranceMS != 0 {
		t.Fatalf("duration/default semantics changed: %+v", p)
	}
}

func TestConnectionGraphPoolRejectsUnrepresentedOrMalformedOptions(t *testing.T) {
	for _, option := range []string{
		`"filter":"A"`, `"interface-name":"vpn"`, `"routing-mark":123`, `"unknown-option":true`,
		`"default-selected":"Missing"`, `"default-selected":"B"`, `"disable-udp":"true"`, `"interval":-1`, `"tolerance":1.5`, `"timeout":4294967296`, `"lazy":0`, `"icon":123`, `"expected-status":"599-200"`, `"url":"file:///etc/config/network"`,
	} {
		body := fmt.Sprintf(`{"proxies":[{"name":"A","type":"socks5","server":"a.example.test","port":1080},{"name":"B","type":"socks5","server":"b.example.test","port":1080}],"proxy-groups":[{"name":"Choice","type":"select","proxies":["A"],%s}]}`, option)
		if g, err := ParseConnectionGraph(t.Context(), "feed", []byte(body), nil); err == nil || g.Validated != nil {
			t.Fatal("pool option silently ignored", option)
		}
	}
}
