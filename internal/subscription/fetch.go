package subscription

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const MaxFeedBytes = 8 << 20

type HTTPError struct {
	Status int
	Code   string
}

func (failure *HTTPError) Error() string {
	status := fmt.Sprintf("subscription server returned HTTP %d", failure.Status)
	if failure.Code != "" {
		status += " (" + failure.Code + ")"
	}
	return status
}

func invalidContentResponse(body io.Reader) bool {
	const maxErrorBody = 4096
	data, err := io.ReadAll(io.LimitReader(body, maxErrorBody+1))
	if err != nil || len(data) > maxErrorBody {
		return false
	}
	// Error can also be a descriptive string. Inspect only the bounded code
	// and never retain the response or its human-readable fields.
	var envelope struct {
		Code  string          `json:"code"`
		Error json.RawMessage `json:"error"`
	}
	if json.Unmarshal(data, &envelope) != nil {
		return false
	}
	if envelope.Code != "" {
		return envelope.Code == "invalid_content"
	}
	var detail struct {
		Code string `json:"code"`
	}
	var shorthand string
	return json.Unmarshal(envelope.Error, &detail) == nil && detail.Code == "invalid_content" ||
		json.Unmarshal(envelope.Error, &shorthand) == nil && shorthand == "invalid_content"
}

// HTTP validators are representation-specific. The prefix is used only in the
// local refresh state and is never sent as a server validator.
const legacyETagPrefix = "\x1fxroute-compatible:"

func opaqueETag(value string) (string, bool) {
	tag := strings.TrimPrefix(strings.Trim(value, " \t"), "W/")
	if len(tag) < 2 || tag[0] != '"' || tag[len(tag)-1] != '"' {
		return "", false
	}
	for i := 1; i < len(tag)-1; i++ {
		ch := tag[i]
		if ch <= ' ' || ch == '"' || ch == 0x7f {
			return "", false
		}
	}
	return tag, true
}

// NewHTTPClient uses the current Xray HTTP inbound when port is nonzero.
// Bootstrap (no current route) uses a direct client. No insecure TLS mode is
// offered for subscription secrets.
func NewHTTPClient(proxyPort int) *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.MaxIdleConns = 2
	transport.MaxIdleConnsPerHost = 2
	transport.IdleConnTimeout = 30 * time.Second
	if proxyPort > 0 {
		proxy := &url.URL{Scheme: "http", Host: "127.0.0.1:" + strconv.Itoa(proxyPort)}
		transport.Proxy = http.ProxyURL(proxy)
	} else {
		transport.Proxy = nil
	}
	return &http.Client{
		Timeout: 30 * time.Second, Transport: transport,
		CheckRedirect: func(request *http.Request, via []*http.Request) error {
			if len(via) >= 3 || request.URL.Scheme != "https" || request.URL.User != nil {
				return errors.New("unsafe subscription redirect")
			}
			request.Header.Del("Referer") // A subscription URL can carry a private token.
			return nil
		},
	}
}

func Fetch(ctx context.Context, client *http.Client, rawURL, etag string) ([]byte, string, bool, error) {
	return FetchWithUsage(ctx, client, rawURL, etag, nil)
}

type Usage struct {
	Upload   uint64 `json:"upload"`
	Download uint64 `json:"download"`
	Total    uint64 `json:"total"`
	Expires  int64  `json:"expires,omitempty"`
	Present  bool   `json:"-"`
}

func parseUsage(header string) Usage {
	var info Usage
	for _, entry := range strings.Split(header, ";") {
		name, value, ok := strings.Cut(strings.TrimSpace(entry), "=")
		if !ok {
			continue
		}
		number, err := strconv.ParseUint(strings.TrimSpace(value), 10, 63)
		if err != nil {
			continue
		}
		switch strings.TrimSpace(name) {
		case "upload":
			info.Upload = number
		case "download":
			info.Download = number
		case "total":
			info.Total = number
		case "expire":
			if number <= 253402300799 {
				info.Expires = int64(number)
			}
		default:
			continue
		}
		info.Present = true
	}
	return info
}

func FetchWithUsage(ctx context.Context, client *http.Client, rawURL, etag string, usage *Usage) ([]byte, string, bool, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil {
		return nil, "", false, errors.New("invalid HTTPS subscription URL")
	}
	if client == nil {
		return nil, "", false, errors.New("HTTP client is required")
	}
	if client.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, client.Timeout)
		defer cancel()
	}
	compatible, wasCompatible := strings.CutPrefix(etag, legacyETagPrefix)
	native := etag
	if wasCompatible {
		native = ""
	}
	body, token, unchanged, declined, err := fetchRepresentation(ctx, client, rawURL, native, false, usage)
	if !declined {
		return body, token, unchanged, err
	}
	if !wasCompatible {
		compatible = ""
	}
	nativeErr := err
	body, token, unchanged, _, err = fetchRepresentation(ctx, client, rawURL, compatible, true, usage)
	var httpFailure *HTTPError
	if err != nil && errors.As(nativeErr, &httpFailure) && httpFailure.Code == "invalid_content" {
		return nil, "", false, fmt.Errorf("%w; alternate format: %w", nativeErr, err)
	}
	if token != "" {
		token = legacyETagPrefix + token
	}
	return body, token, unchanged, err
}

func fetchRepresentation(ctx context.Context, client *http.Client, rawURL, etag string, compatible bool, usage *Usage) ([]byte, string, bool, bool, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, "", false, false, errors.New("invalid subscription request")
	}
	if compatible {
		request.Header.Set("Accept", "text/plain, application/octet-stream, */*")
		request.Header.Set("User-Agent", "resproxyd/0.1")
	} else {
		request.Header.Set("Accept", "application/json, text/plain;q=0.9, application/yaml;q=0.8, application/octet-stream;q=0.7, */*;q=0.5")
		request.Header.Set("User-Agent", "XRoute/0.1 (Xray-core)")
	}
	requestTag, conditional := opaqueETag(etag)
	if conditional {
		request.Header.Set("If-None-Match", etag)
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, "", false, false, errors.New("subscription HTTPS request failed")
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNotModified {
		if !conditional {
			return nil, "", false, false, errors.New("unexpected subscription HTTP 304")
		}
		tags := response.Header.Values("ETag")
		if len(tags) > 0 {
			responseTag, valid := opaqueETag(tags[0])
			if len(tags) != 1 || !valid || responseTag != requestTag {
				return nil, "", false, false, errors.New("subscription HTTP 304 returned a different or invalid ETag")
			}
		}
		if usage != nil {
			*usage = parseUsage(response.Header.Get("Subscription-Userinfo"))
		}
		return nil, etag, true, false, nil
	}
	if response.StatusCode != http.StatusOK {
		declined := response.StatusCode == http.StatusNotAcceptable || response.StatusCode == http.StatusUnsupportedMediaType
		failure := &HTTPError{Status: response.StatusCode}
		if response.StatusCode == http.StatusUnprocessableEntity && invalidContentResponse(response.Body) {
			failure.Code = "invalid_content"
			declined = true
		}
		return nil, "", false, declined, failure
	}
	if response.ContentLength > MaxFeedBytes {
		return nil, "", false, false, errors.New("subscription exceeds size limit")
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, MaxFeedBytes+1))
	if err != nil || len(body) > MaxFeedBytes {
		return nil, "", false, false, errors.New("subscription body is incomplete or too large")
	}
	if len(body) == 0 {
		return nil, "", false, false, errors.New("subscription body is empty")
	}
	if strings.HasPrefix(http.DetectContentType(body), "text/html;") {
		return nil, "", false, true, errors.New("subscription server returned an HTML page")
	}
	if usage != nil {
		*usage = parseUsage(response.Header.Get("Subscription-Userinfo"))
	}
	token := ""
	tags := response.Header.Values("ETag")
	if len(tags) == 1 {
		if _, valid := opaqueETag(tags[0]); valid {
			token = tags[0]
		}
	}
	return body, token, false, false, nil
}
