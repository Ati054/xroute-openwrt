package dnsproxy

import (
	"bytes"
	"io"
	"net/http"
	"reflect"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func TestDiagnosticReturnsManagedDNSAnswersAndKeepsMACBlock(t *testing.T) {
	policies := []Policy{
		{ID: "phone", SourceMACs: []string{"02:aa:00:00:00:01"}, Rules: []Rule{{Action: "block", Domains: []string{"example.com"}}}},
		{ID: "main", UnmatchedWAN: true},
	}
	matchers, err := compilePolicyMatchers(policies)
	if err != nil {
		t.Fatal(err)
	}
	direct := &http.Client{Transport: transportFunc(func(r *http.Request) (*http.Response, error) {
		wire, err := io.ReadAll(r.Body)
		if err != nil {
			return nil, err
		}
		var response dnsmessage.Message
		if err := response.Unpack(wire); err != nil {
			return nil, err
		}
		response.Response = true
		q := response.Questions[0]
		answer := dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, TTL: 60}}
		if q.Type == dnsmessage.TypeA {
			answer.Body = &dnsmessage.AResource{A: [4]byte{192, 0, 2, 33}}
		} else {
			answer.Body = &dnsmessage.AAAAResource{AAAA: [16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x33}}
		}
		response.Answers = []dnsmessage.Resource{answer}
		wire, err = response.Pack()
		if err != nil {
			return nil, err
		}
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/dns-message"}},
			Body: io.NopCloser(bytes.NewReader(wire))}, nil
	})}
	s := &server{config: Config{Policies: policies, DefaultPolicy: "main", DirectURL: "https://wan.example/dns-query"},
		direct: direct, matchers: matchers, cacheBudget: 1 << 20}
	prepared := &Prepared{server: s}
	t.Cleanup(func() { s.requests().close(); s.workers.Wait() })
	got, err := prepared.Diagnose(t.Context(), "example.com", "02:aa:00:00:00:02")
	want := []DiagnosticReply{{Type: "A", Addresses: []string{"192.0.2.33"}}, {Type: "AAAA", Addresses: []string{"2001:db8::33"}}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("wrong managed DNS response: %+v (%v)", got, err)
	}
	got, err = prepared.Diagnose(t.Context(), "example.com", "02:aa:00:00:00:01")
	want = []DiagnosticReply{{Type: "A", RCode: 2}, {Type: "AAAA", RCode: 2}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("strict MAC used cached WAN addresses: %+v (%v)", got, err)
	}
}
