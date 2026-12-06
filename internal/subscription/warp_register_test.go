package subscription

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/catalog"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/transport/internet"
)

const (
	warpTestDevice = "11111111-2222-3333-4444-555555555555"
	warpTestToken  = "private-warp-registration-test-token"
)

func TestWARPRegistrationStagesPrivateProfile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("private input storage requires Unix modes")
	}
	for _, test := range []struct {
		name, mode, version string
		methods             []string
		options             WARPTunnelOptions
	}{
		{"wireguard", "wireguard", "v0a5641", []string{"POST", "GET"}, WARPTunnelOptions{}},
		{"masque", "masque", "v0a4471", []string{"POST", "PATCH"}, WARPTunnelOptions{}},
		{"masque-h2", "masque", "v0a4471", []string{"POST", "PATCH"}, WARPTunnelOptions{Transport: "h2", ServerName: "edge.example.test", Fragment: true}},
		{"masque-h3-udp", "masque", "v0a4471", []string{"POST", "PATCH"}, WARPTunnelOptions{Transport: "h3", ServerName: "edge.example.test", UDPNoise: true, UDPPorts: "443, 08443"}},
		{"wireguard-udp", "wireguard", "v0a5641", []string{"POST", "GET"}, WARPTunnelOptions{UDPNoise: true, UDPPorts: "2408, 0443"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			var serverKey []byte
			if test.mode == "wireguard" {
				key, err := ecdh.X25519().GenerateKey(rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				serverKey = key.PublicKey().Bytes()
			} else {
				key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				serverKey, err = x509.MarshalPKIXPublicKey(&key.PublicKey)
				if err != nil {
					t.Fatal(err)
				}
			}
			registeredPublic := make(chan string, 2)
			methods := make(chan string, 8)
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				methods <- r.Method
				if r.Method == http.MethodPost {
					var data warpCreateRequest
					if r.URL.Path != "/"+test.version+"/reg" ||
						r.UserAgent() != "XRoute" || r.Header.Get("Authorization") != "" ||
						json.NewDecoder(r.Body).Decode(&data) != nil || data.KeyType != "curve25519" || data.TunnelType != "wireguard" || data.Tos == "" {
						t.Error("initial registration did not send the expected public profile")
						http.Error(w, "", http.StatusBadRequest)
						return
					}
					registeredPublic <- data.Key
					_ = json.NewEncoder(w).Encode(warpResponse{ID: warpTestDevice, Token: warpTestToken})
					return
				}
				if r.Header.Get("Authorization") != "Bearer "+warpTestToken ||
					r.URL.Path != "/"+test.version+"/reg/"+warpTestDevice {
					t.Error("missing authorization for the newly registered device")
					http.Error(w, "", http.StatusForbidden)
					return
				}
				if r.Method == http.MethodPatch {
					var data warpRequest
					if json.NewDecoder(r.Body).Decode(&data) != nil || data.KeyType != "secp256r1" || data.TunnelType != "masque" {
						t.Error("invalid MASQUE enrollment")
						http.Error(w, "", http.StatusBadRequest)
						return
					}
					registeredPublic <- data.Key
				}
				var config warpConfig
				config.ClientID = "AQID"
				config.Interface.Addresses = warpAddresses{V4: "172.16.0.2", V6: "2001:db8::2"}
				peer := struct {
					PublicKey string       `json:"public_key"`
					Endpoint  warpEndpoint `json:"endpoint"`
				}{
					PublicKey: base64.StdEncoding.EncodeToString(serverKey),
					Endpoint:  warpEndpoint{V4: "198.51.100.1:0", V6: "[2001:db8::1]:0", Ports: []int{2408}},
				}
				config.Peers = append(config.Peers, peer)
				_ = json.NewEncoder(w).Encode(warpResponse{ID: warpTestDevice, Config: config})
			}))
			defer server.Close()

			root := filepath.Join(t.TempDir(), "inputs")
			options := test.options
			options.Endpoint = "[2001:db8::3]:8443"
			ref, err := (warpRegistration{server.URL, server.Client()}).save(t.Context(), root, test.mode, true, options, func(node catalog.Node) error {
				var compiled conf.OutboundDetourConfig
				if err := json.Unmarshal([]byte(node.Credentials["native_outbound"]), &compiled); err != nil {
					return err
				}
				_, err := compiled.Build()
				return err
			})
			if err != nil || !ref.Valid() {
				t.Fatalf("registration failed: %v", err)
			}
			var gotMethods []string
			for len(methods) > 0 {
				gotMethods = append(gotMethods, <-methods)
			}
			if !slices.Equal(gotMethods, test.methods) {
				t.Fatalf("unexpected method sequence: %v", gotMethods)
			}
			body, err := ReadInput(t.Context(), root, ref)
			if err != nil || strings.Contains(string(body), warpTestToken) || strings.Contains(string(body), warpTestDevice) {
				t.Fatal("private tunnel material retained an account credential", err)
			}
			display, hasDisplay := ReadWARPSettings(t.Context(), root, ref)
			if hasDisplay != (test.mode == "masque") {
				t.Fatal("display settings did not identify the saved MASQUE input")
			}
			if hasDisplay {
				expected := options
				if _, err := expected.validate(test.mode); err != nil {
					t.Fatal(err)
				}
				transport := firstNonEmpty(expected.Transport, "h3")
				sni := firstNonEmpty(strings.ToLower(expected.ServerName), "consumer-masque.cloudflareclient.com")
				if display != (WARPSettings{Transport: transport, Endpoint: options.Endpoint, SNI: sni,
					Fragment: expected.Fragment, UDPNoise: expected.UDPNoise, UDPPorts: expected.UDPPorts}) {
					t.Fatalf("display does not match the saved settings: %+v", display)
				}
			}
			var outbounds []map[string]any
			if err := json.Unmarshal(body, &outbounds); err != nil || len(outbounds) != 1 {
				t.Fatal("stored profile is not reusable", err)
			}
			outbound := outbounds[0]
			stream := object(outbound["streamSettings"])
			mask := object(stream["finalmask"])
			switch {
			case options.Fragment:
				tcp := mask["tcp"].([]any)
				if len(tcp) != 1 || object(tcp[0])["type"] != "fragment" || mask["udp"] != nil {
					t.Fatal("invalid TCP masks for MASQUE H2")
				}
			case options.UDPNoise:
				udp := mask["udp"].([]any)
				hop := object(object(udp[1])["settings"])
				if len(udp) != 2 || object(udp[0])["type"] != "noise" || object(udp[1])["type"] != "udphop" || hop["mode"] != "perConnRemote" || strings.Contains(hop["remotePorts"].(string), " ") {
					t.Fatal("invalid UDP masks or port syntax")
				}
			default:
				if mask != nil {
					t.Fatal("standard registration gained a tunnel mask")
				}
			}
			var gotPublic []byte
			wantPublic := <-registeredPublic
			if test.mode == "wireguard" {
				settings := object(outbound["settings"])
				var config struct{ Peers []struct{ Endpoint string } }
				raw, _ := json.Marshal(settings)
				if err := json.Unmarshal(raw, &config); err != nil || len(config.Peers) != 1 ||
					config.Peers[0].Endpoint != "[2001:db8::3]:8443" {
					t.Fatal("WireGuard did not retain the selected endpoint", err)
				}
				secret, err := base64.StdEncoding.DecodeString(value(settings, "secretKey"))
				if err != nil {
					t.Fatal(err)
				}
				key, err := ecdh.X25519().NewPrivateKey(secret)
				if err != nil || value(settings, "reserved") != "AQID" {
					t.Fatal("invalid WireGuard key or reservation in stored config", err)
				}
				gotPublic = key.PublicKey().Bytes()
			} else {
				tls := object(stream["tlsSettings"])
				if tls["allowInsecure"] != nil || (options.ServerName != "" && tls["serverName"] != options.ServerName) ||
					listValue(tls["alpn"]) != firstNonEmpty(options.Transport, "h3") {
					t.Fatal("MASQUE transport or server identity options were changed")
				}
				settings := object(outbound["settings"])
				if settings["address"] != "2001:db8::3" || settings["port"] != float64(8443) {
					t.Fatal("MASQUE did not retain the selected endpoint")
				}
				warp := object(object(object(outbound["streamSettings"])["masqueSettings"])["warp"])
				secret, err := base64.StdEncoding.DecodeString(value(warp, "privateKey"))
				if err != nil {
					t.Fatal(err)
				}
				key, err := x509.ParseECPrivateKey(secret)
				if err != nil {
					t.Fatal(err)
				}
				gotPublic, err = x509.MarshalPKIXPublicKey(&key.PublicKey)
				if err != nil {
					t.Fatal(err)
				}
				wantPublic = <-registeredPublic
			}
			if base64.StdEncoding.EncodeToString(gotPublic) != wantPublic {
				t.Fatal("stored private key does not match the published key")
			}
		})
	}
}

func TestWARPRegistrationRejectsBeforeNetworkWithoutConsent(t *testing.T) {
	client := warpRegistration{}
	if _, err := client.save(t.Context(), t.TempDir(), "masque", false, WARPTunnelOptions{}, nil); !errors.Is(err, errWarpOptions) {
		t.Fatal("registration proceeded without consent", err)
	}
	if _, err := client.save(t.Context(), t.TempDir(), "unknown", true, WARPTunnelOptions{}, nil); !errors.Is(err, errWarpOptions) {
		t.Fatal("invalid protocol reached network", err)
	}
	for _, endpoint := range []string{"localhost:443", "127.0.0.1:443", "192.168.1.1:443", "198.51.100.5:0", "[fe80::1%eth0]:443", "[::ffff:198.51.100.5]:443"} {
		if _, err := client.save(t.Context(), t.TempDir(), "masque", true, WARPTunnelOptions{Endpoint: endpoint}, nil); !errors.Is(err, errWarpOptions) {
			t.Fatalf("invalid endpoint %q reached network: %v", endpoint, err)
		}
	}
}

func TestWARPTunnelOptionsRejectInvalidCombinationsBeforeRegistration(t *testing.T) {
	for _, test := range []struct {
		mode    string
		options WARPTunnelOptions
	}{
		{"masque", WARPTunnelOptions{Transport: "h2", UDPNoise: true}},
		{"masque", WARPTunnelOptions{Transport: "h2", UDPPorts: "443,8443"}},
		{"masque", WARPTunnelOptions{Transport: "h3", Fragment: true}},
		{"masque", WARPTunnelOptions{Transport: "auto"}},
		{"masque", WARPTunnelOptions{ServerName: "https://edge.example.test/"}},
		{"masque", WARPTunnelOptions{ServerName: "127.0.0.1"}},
		{"wireguard", WARPTunnelOptions{ServerName: "edge.example.test"}},
		{"wireguard", WARPTunnelOptions{Transport: "h2"}},
		{"wireguard", WARPTunnelOptions{UDPPorts: "443,00443"}},
		{"wireguard", WARPTunnelOptions{UDPPorts: "443,65536"}},
		{"wireguard", WARPTunnelOptions{UDPPorts: "443,0"}},
		{"wireguard", WARPTunnelOptions{UDPPorts: "443-450,8443"}},
	} {
		if _, err := (warpRegistration{}).save(t.Context(), t.TempDir(), test.mode, true, test.options, nil); !errors.Is(err, errWarpTunnelOptions) {
			t.Fatalf("invalid tunnel options reached registration: %v", err)
		}
	}
	options := WARPTunnelOptions{Transport: "h2"}
	endpoint, err := options.validate("masque")
	if err != nil || endpoint.String() != "162.159.198.2:443" {
		t.Fatalf("unexpected HTTP/2 default: %v, %v", endpoint, err)
	}
}

func TestWARPTunnelCombinedMasksSendNoiseAndPayloadToSelectedPort(t *testing.T) {
	open := func() *net.UDPConn {
		t.Helper()
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		return conn
	}
	first, second := open(), open()
	firstPort, secondPort := first.LocalAddr().(*net.UDPAddr).Port, second.LocalAddr().(*net.UDPAddr).Port
	options := WARPTunnelOptions{UDPNoise: true, UDPPorts: fmt.Sprintf("%d,%d", firstPort, secondPort)}
	endpoint, err := options.validate("wireguard")
	if err != nil {
		t.Fatal(err)
	}
	profile := map[string]any{"protocol": "wireguard"}
	options.apply(profile, endpoint)
	raw, err := json.Marshal(profile["streamSettings"])
	if err != nil {
		t.Fatal(err)
	}
	var config conf.StreamConfig
	if err := json.Unmarshal(raw, &config); err != nil {
		t.Fatal(err)
	}
	compiled, err := config.Build()
	if err != nil {
		t.Fatal(err)
	}
	stream, err := internet.ToMemoryStreamConfig(compiled)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := stream.FinalMask.DialUDP(t.Context(), xnet.UDPDestination(xnet.IPAddress(net.IPv4(127, 0, 0, 1)), xnet.Port(firstPort)))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	const payload = "fixture payload"
	if _, err := conn.Write([]byte(payload)); err != nil {
		t.Fatal(err)
	}

	packets := make(chan []string, 2)
	for _, listener := range []*net.UDPConn{first, second} {
		go func() {
			var observed []string
			var buffer [128]byte
			listener.SetReadDeadline(time.Now().Add(time.Second))
			for len(observed) < 3 {
				length, _, err := listener.ReadFromUDP(buffer[:])
				if err != nil {
					break
				}
				observed = append(observed, string(buffer[:length]))
			}
			packets <- observed
		}()
	}
	for range 2 {
		if observed := <-packets; len(observed) > 0 {
			if len(observed) != 3 || len(observed[0]) < 40 || len(observed[1]) < 60 || observed[2] != payload {
				t.Fatalf("expected the noise and payload on one selected port, received %d packets", len(observed))
			}
			return
		}
	}
	t.Fatal("neither selected port received the tunnel data")
}

func TestWARPRequestStopsAtRedirectOrDeniedResponse(t *testing.T) {
	second := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("registration followed an upstream redirect")
		w.WriteHeader(http.StatusOK)
	}))
	defer second.Close()
	first := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/denied":
			http.Error(w, warpTestToken, http.StatusForbidden)
		case "/limited":
			http.Error(w, warpTestToken, http.StatusTooManyRequests)
		default:
			http.Redirect(w, r, second.URL, http.StatusTemporaryRedirect)
		}
	}))
	defer first.Close()
	client := warpRegistration{first.URL, first.Client()}
	for path, want := range map[string]error{"/denied": errWarpDenied, "/limited": errWarpLimited, "/redirect": errWarpRequest} {
		if _, err := client.request(t.Context(), http.MethodPatch, path, warpTestToken, &warpRequest{}); !errors.Is(err, want) {
			t.Fatalf("%s returned an unexpected error: %v", path, err)
		}
	}
}

func TestWARPRegistrationRollsBackFreshDeviceOnEnrollmentFailure(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("private input storage requires Unix modes")
	}
	for _, cleanupStatus := range []int{http.StatusNoContent, http.StatusForbidden} {
		methods := make(chan string, 8)
		emulator := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			methods <- r.Method
			switch r.Method {
			case http.MethodPost:
				_ = json.NewEncoder(w).Encode(warpResponse{ID: warpTestDevice, Token: warpTestToken})
			case http.MethodDelete:
				if !strings.HasSuffix(r.URL.Path, "/reg/"+warpTestDevice) || r.Header.Get("Authorization") != "Bearer "+warpTestToken {
					t.Error("cleanup must only use the identity returned for the new device")
				}
				w.WriteHeader(cleanupStatus)
			default:
				http.Error(w, warpTestToken, http.StatusForbidden)
			}
		}))
		root := filepath.Join(t.TempDir(), "inputs")
		ref, err := (warpRegistration{emulator.URL, emulator.Client()}).save(t.Context(), root, "masque", true, WARPTunnelOptions{}, nil)
		emulator.Close()
		want := errWarpDenied
		if cleanupStatus != http.StatusNoContent {
			want = errWarpCleanup
		}
		if ref != "" || !errors.Is(err, want) {
			t.Fatalf("failed registration was published or reported incorrectly: %v", err)
		}
		var got []string
		for len(methods) > 0 {
			got = append(got, <-methods)
		}
		if !slices.Equal(got, []string{"POST", "PATCH", "DELETE"}) {
			t.Fatalf("registration retried or failed to remove the incomplete device: %v", got)
		}
	}
}
