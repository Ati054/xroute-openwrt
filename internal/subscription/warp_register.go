package subscription

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/catalog"
)

const warpAPIBase = "https://api.cloudflareclient.com"

var (
	errWarpRequest       = errors.New("request")
	errWarpDenied        = errors.New("denied")
	errWarpLimited       = errors.New("rate_limit")
	errWarpProfile       = errors.New("profile")
	errWarpStorage       = errors.New("storage")
	errWarpCleanup       = errors.New("cleanup")
	errWarpOptions       = errors.New("options")
	errWarpTunnelOptions = errors.New("tunnel_options")
	warpDeviceID         = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

type warpRequest struct {
	Key        string `json:"key"`
	KeyType    string `json:"key_type"`
	TunnelType string `json:"tunnel_type"`
}

type warpCreateRequest struct {
	warpRequest
	Tos          string `json:"tos"`
	Model        string `json:"model"`
	Locale       string `json:"locale"`
	InstallID    string `json:"install_id"`
	FCMToken     string `json:"fcm_token"`
	SerialNumber string `json:"serial_number"`
}

type warpResponse struct {
	ID     string     `json:"id"`
	Token  string     `json:"token"`
	Config warpConfig `json:"config"`
}

type warpConfig struct {
	ClientID  string `json:"client_id"`
	Interface struct {
		Addresses warpAddresses `json:"addresses"`
	} `json:"interface"`
	Peers []struct {
		PublicKey string       `json:"public_key"`
		Endpoint  warpEndpoint `json:"endpoint"`
	} `json:"peers"`
}

type warpAddresses struct {
	V4 string `json:"v4"`
	V6 string `json:"v6"`
}

type warpEndpoint struct {
	Host  string `json:"host"`
	V4    string `json:"v4"`
	V6    string `json:"v6"`
	Ports []int  `json:"ports"`
}

type warpRegistration struct {
	origin string
	client *http.Client
}

// RegisterWARPInput creates a consumer WARP device, validates the tunnel profile
// and stages it in private storage. It does not change the active configuration.
func RegisterWARPInput(ctx context.Context, privateRoot, mode string, acceptTerms bool, proxyPort int, options WARPTunnelOptions, validate func(catalog.Node) error) (InputRef, error) {
	client := NewHTTPClient(proxyPort)
	defer client.CloseIdleConnections()
	registration := warpRegistration{warpAPIBase, client}
	return registration.save(ctx, privateRoot, mode, acceptTerms, options, validate)
}

func (client warpRegistration) save(ctx context.Context, privateRoot, mode string, acceptTerms bool, options WARPTunnelOptions, validate func(catalog.Node) error) (ref InputRef, err error) {
	if !acceptTerms || mode != "masque" && mode != "wireguard" {
		return "", errWarpOptions
	}
	override, err := options.validate(mode)
	if err != nil {
		return "", err
	}
	if _, err := privateInputRoot(privateRoot, true); err != nil {
		return "", errWarpStorage
	}
	// The consumer API versions used by usque (MASQUE) and wgcf (WireGuard).
	path := "/v0a5641/reg"
	if mode == "masque" {
		path = "/v0a4471/reg"
	}
	wireguardKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", errWarpProfile
	}
	var masqueKey *ecdsa.PrivateKey
	if mode == "masque" {
		masqueKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return "", errWarpProfile
		}
	}
	created, err := client.request(ctx, http.MethodPost, path, "", warpCreateRequest{
		warpRequest: warpRequest{Key: base64.StdEncoding.EncodeToString(wireguardKey.PublicKey().Bytes()), KeyType: "curve25519", TunnelType: "wireguard"},
		Tos:         time.Now().Format("2006-01-02T15:04:05.000-07:00"), Model: "XRoute", Locale: "en_US",
	})
	if err != nil {
		return "", err
	}
	if !warpDeviceID.MatchString(created.ID) || !validWARPToken(created.Token) {
		return "", errWarpProfile
	}
	path += "/" + created.ID
	defer func() {
		if err == nil {
			return
		}
		// Compensate only for the registration made by this request. Use an
		// independent deadline so a cancelled RPC can still release the device.
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer cancel()
		if _, cleanupErr := client.request(cleanupCtx, http.MethodDelete, path, created.Token, nil); cleanupErr != nil {
			err = errWarpCleanup
		}
	}()
	config := created.Config
	var profile map[string]any
	if masqueKey != nil {
		publicKey, marshalErr := x509.MarshalPKIXPublicKey(&masqueKey.PublicKey)
		if marshalErr != nil {
			return "", errWarpProfile
		}
		response, requestErr := client.request(ctx, http.MethodPatch, path, created.Token, &warpRequest{
			Key: base64.StdEncoding.EncodeToString(publicKey), KeyType: "secp256r1", TunnelType: "masque",
		})
		if requestErr != nil {
			return "", requestErr
		}
		config = response.Config
	}
	if len(config.Peers) == 0 {
		response, requestErr := client.request(ctx, http.MethodGet, path, created.Token, nil)
		if requestErr != nil {
			return "", requestErr
		}
		config = response.Config
	}
	if masqueKey != nil {
		profile, err = config.masqueProfile(masqueKey)
	} else {
		if override.IsValid() && len(config.Peers) == 1 {
			config.Peers[0].Endpoint.Host = override.String()
		}
		profile, err = config.wireguardProfile(wireguardKey)
	}
	if err != nil {
		return "", errWarpProfile
	}
	options.apply(profile, override)
	body, err := canonicalJSON(profile)
	if err != nil {
		return "", errWarpProfile
	}
	prepared, count, err := PrepareManualInput(ctx, body, validate)
	if err != nil || count != 1 {
		return "", errWarpProfile
	}
	ref, err = PutInput(ctx, privateRoot, bytes.NewReader(prepared))
	if err != nil {
		return "", errWarpStorage
	}
	return ref, nil
}

func validWARPToken(token string) bool {
	return token != "" && len(token) <= 8192 && strings.IndexFunc(token, func(r rune) bool { return r <= ' ' || r > '~' }) < 0
}

func (client warpRegistration) request(ctx context.Context, method, path, token string, data any) (warpResponse, error) {
	var result warpResponse
	var body io.Reader
	if data != nil {
		encoded, err := json.Marshal(data)
		if err != nil {
			return result, errWarpProfile
		}
		body = bytes.NewReader(encoded)
	}
	req, err := http.NewRequestWithContext(ctx, method, client.origin+path, body)
	if err != nil {
		return result, errWarpRequest
	}
	req.Header.Set("User-Agent", "XRoute")
	if data != nil {
		req.Header.Set("Content-Type", "application/json; charset=UTF-8")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	// Keep the authorization header on the service selected by the router.
	httpClient := *client.client
	httpClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, err := httpClient.Do(req)
	if err != nil {
		return result, errWarpRequest
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case http.StatusNoContent:
		if method == http.MethodPatch || method == http.MethodDelete {
			return result, nil
		}
		return result, errWarpProfile
	case http.StatusUnauthorized, http.StatusForbidden:
		return result, errWarpDenied
	case http.StatusTooManyRequests:
		return result, errWarpLimited
	case http.StatusOK, http.StatusCreated:
		if method == http.MethodDelete {
			return result, nil
		}
	default:
		return result, errWarpRequest
	}
	const maxResponse = 128 << 10
	payload, err := io.ReadAll(io.LimitReader(res.Body, maxResponse+1))
	if err != nil || len(payload) > maxResponse || json.Unmarshal(payload, &result) != nil {
		return warpResponse{}, errWarpProfile
	}
	return result, nil
}
