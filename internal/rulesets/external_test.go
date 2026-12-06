package rulesets_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/Ati054/xroute-openwrt/internal/rulesets"
	"github.com/Ati054/xroute-openwrt/internal/xray"
)

func TestExternalHTTPSListRejectsInvalidReplacements(t *testing.T) {
	const valid = "# comment\nexample.com\n*.example.net\n203.0.113.9\n2001:db8::/48\nexample.com\n"
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/valid":
			fmt.Fprint(w, valid)
		case "/invalid":
			fmt.Fprint(w, "example.com\nhttps://invalid.example/\n")
		case "/empty":
			fmt.Fprint(w, "# empty\n")
		case "/failure":
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	t.Cleanup(server.Close)
	read := func(path string) (rulesets.ExternalList, error) {
		return rulesets.FetchExternal(t.Context(), server.Client(), server.URL+path, xray.NormalizeRuleDomain, xray.NormalizeRuleIP)
	}
	list, err := read("/valid")
	if err != nil || !reflect.DeepEqual(list.CIDRs, []string{"203.0.113.9/32", "2001:db8::/48"}) || len(list.Domains) != 2 {
		t.Fatalf("unexpected external rules: %+v, %v", list, err)
	}
	for _, path := range []string{"/invalid", "/empty", "/failure"} {
		candidate, err := read(path)
		if err == nil || len(candidate.Domains)+len(candidate.CIDRs) != 0 {
			t.Fatalf("partial list admitted for %s", path)
		}
	}
}
