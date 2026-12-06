package outbounddefinition

import (
	"strings"
	"testing"
)

func TestDecodeRejectsAmbiguityBeforeMapOverwrite(t *testing.T) {
	for _, body := range []string{
		`{"protocol":"vless","protocol":"socks"}`,
		`{"protocol":"vless","StreamSettings":{}}`,
		`{"protocol":"vless","streamSettings":{"Sockopt":{"dialerProxy":"hidden"}}}`,
		`{"protocol":"vless","streamSettings":{"sockopt":{"DialerProxy":"hidden"}}}`,
		`{"protocol":"vless","ProxySettings":{"tag":"hidden"}}`,
		`{"protocol":"vless"} {}`,
		`{"x":` + strings.Repeat("[", 130) + `0` + strings.Repeat("]", 130) + `}`,
	} {
		if _, err := Decode([]byte(body)); err == nil {
			t.Fatal("ambiguous JSON accepted", body)
		}
	}
}

func TestReferencesIncludesEveryNestedDownloadStream(t *testing.T) {
	for _, nested := range []string{
		`"downloadSettings":{"sockopt":{"dialerProxy":"parent"}}`,
		`"extra":{"downloadSettings":{"sockopt":{"dialerProxy":"parent"}}}`,
	} {
		m, err := Decode([]byte(`{"protocol":"vless","streamSettings":{"xhttpSettings":{` + nested + `}}}`))
		if err != nil {
			t.Fatal(err)
		}
		refs, err := References(m)
		if err != nil || len(refs) != 1 || refs[0] != "parent" {
			t.Fatal(refs, err)
		}
	}
}

func TestLocalXDriveStorageDetection(t *testing.T) {
	for _, tc := range []struct {
		config string
		local  bool
	}{
		{`{"streamSettings":{"xdriveSettings":{"service":"local"}}}`, true},
		{`{"streamSettings":{"xhttpSettings":{"downloadSettings":{"XDriveSettings":{"Service":"local"}}}}}`, true},
		{`{"streamSettings":{"xdriveSettings":{"service":"s3","remoteFolder":"local"}}}`, false},
		{`{"streamSettings":{"xdriveSettings":{"service":"template","template":{"service":"local"}}}}`, false},
	} {
		definition, err := Decode([]byte(tc.config))
		if err != nil || UsesLocalXDrive(definition) != tc.local {
			t.Errorf("unexpected storage classification for %s: %v", tc.config, err)
		}
	}
}
