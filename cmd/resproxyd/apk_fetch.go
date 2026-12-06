package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/xray"
)

// apkProxyFetch implements the downloader invocation used by OpenWrt's apk.
// The original apk process still owns archive and repository verification.
func apkProxyFetch(ctx context.Context, args []string, proxyAddress string, output io.Writer) error {
	address := fmt.Sprintf("http://127.0.0.1:%d", xray.PackageProxyPort)
	if len(args) < 6 || len(args) > 7 || args[0] != "-q" || args[1] != "-T" {
		return errors.New("unsupported OpenWrt APK downloader arguments")
	}
	timeout, err := time.ParseDuration(args[2] + "s")
	if _, numberErr := strconv.ParseUint(args[2], 10, 31); numberErr != nil || err != nil || timeout <= 0 {
		return errors.New("invalid OpenWrt APK download timeout")
	}
	args = args[3:]
	unverified := args[0] == "--no-check-certificate"
	if unverified {
		args = args[1:]
	}
	if len(args) != 3 || args[1] != "-O" || args[2] != "-" {
		return errors.New("unsupported OpenWrt APK downloader arguments")
	}
	destination, err := url.Parse(args[0])
	if err != nil || destination.Hostname() == "" || (destination.Scheme != "http" && destination.Scheme != "https") {
		return errors.New("invalid OpenWrt repository URL")
	}
	exclusions := os.Getenv("no_proxy")
	if exclusions == "" {
		exclusions = os.Getenv("NO_PROXY")
	}
	profile := os.Getenv("XROUTE_APK_PROFILE")
	proxy, _ := url.Parse(address)
	return downloadAPKWithProxy(ctx, destination, timeout, unverified, output, func(request *http.Request) (*url.URL, error) {
		if apkBypassProxy(request.URL, exclusions) {
			return nil, nil
		}
		if profile != "" {
			if err := waitForAPKProfile(request.Context(), "/var/run/resproxy/package-proxy.ready", profile, min(timeout, 20*time.Second)); err != nil {
				return nil, err
			}
		} else if proxyAddress != address {
			return nil, errors.New("the XRoute system package profile is not ready")
		}
		return proxy, nil
	})
}

func waitForAPKProfile(ctx context.Context, path, profile string, budget time.Duration) error {
	want := fmt.Sprintf("%s %d\n", profile, xray.PackageProxyPort)
	wait, stop := context.WithTimeout(ctx, budget)
	defer stop()
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		if body, err := os.ReadFile(path); err == nil && string(body) == want {
			return nil
		}
		select {
		case <-wait.Done():
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return errors.New("the XRoute system package profile is not ready")
		case <-ticker.C:
		}
	}
}

// Reevaluate exclusions on every redirect, so a local mirror cannot make
// unrelated external downloads bypass the selected package route.
func apkBypassProxy(destination *url.URL, exclusions string) bool {
	host := strings.ToLower(strings.TrimSuffix(destination.Hostname(), "."))
	address, addressErr := netip.ParseAddr(host)
	port := destination.Port()
	if port == "" {
		port = "80"
		if destination.Scheme == "https" {
			port = "443"
		}
	}
	for _, item := range strings.Split(exclusions, ",") {
		item = strings.ToLower(strings.TrimSpace(item))
		if item == "*" {
			return true
		}
		if prefix, err := netip.ParsePrefix(item); err == nil {
			if addressErr == nil && prefix.Contains(address) {
				return true
			}
			continue
		}
		if match, expectedPort, err := net.SplitHostPort(item); err == nil {
			if expectedPort != port {
				continue
			}
			item = match
		}
		item = strings.TrimSuffix(strings.Trim(item, "[]"), ".")
		if peer, err := netip.ParseAddr(item); err == nil {
			if addressErr == nil && address == peer {
				return true
			}
			continue
		}
		if item == "" || addressErr == nil {
			continue
		}
		domain := strings.TrimPrefix(item, "*")
		if strings.HasPrefix(domain, ".") {
			if strings.HasSuffix(host, domain) {
				return true
			}
		} else if host == domain || strings.HasSuffix(host, "."+domain) {
			return true
		}
	}
	return false
}

func downloadAPKWithProxy(ctx context.Context, destination *url.URL, timeout time.Duration, unverified bool, output io.Writer, proxy func(*http.Request) (*url.URL, error)) error {
	dialer := &net.Dialer{Timeout: timeout}
	transport := &http.Transport{
		Proxy: proxy, TLSHandshakeTimeout: timeout, ResponseHeaderTimeout: timeout,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: unverified},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, err := dialer.DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			return &apkDownloadConn{Conn: conn, timeout: timeout}, nil
		},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: func(next *http.Request, via []*http.Request) error {
		if len(via) >= 10 || (via[len(via)-1].URL.Scheme == "https" && next.URL.Scheme != "https") {
			return errors.New("invalid OpenWrt repository redirect")
		}
		return nil
	}}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, destination.String(), nil)
	if err != nil {
		return errors.New("invalid OpenWrt download request")
	}
	response, err := client.Do(request)
	for _, delay := range []time.Duration{250 * time.Millisecond, 750 * time.Millisecond, 1500 * time.Millisecond} {
		if response != nil || !retryAPKRequest(ctx, err) {
			break
		}
		if ctx.Err() != nil {
			err = ctx.Err()
			break
		}
		select {
		case <-ctx.Done():
			err = ctx.Err()
		case <-time.After(delay + rand.N(delay/2)):
			response, err = client.Do(request)
		}
	}
	if err != nil {
		// The repository URL may include a private token.
		var failure *url.Error
		if errors.As(err, &failure) {
			err = failure.Err
		}
		return fmt.Errorf("OpenWrt download through XRoute failed: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("OpenWrt repository returned HTTP %d", response.StatusCode)
	}
	_, err = io.Copy(output, response.Body)
	return err
}

// Retry only transport failures before the HTTP response. After the headers,
// the caller may have already received bytes and must get a single body.
func retryAPKRequest(ctx context.Context, err error) bool {
	if err == nil || ctx.Err() != nil {
		return false
	}
	var networkError net.Error
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, syscall.ECONNREFUSED) || (errors.As(err, &networkError) && networkError.Timeout())
}

type apkDownloadConn struct {
	net.Conn
	timeout time.Duration
}

func (c *apkDownloadConn) Read(buf []byte) (int, error) {
	if err := c.SetReadDeadline(time.Now().Add(c.timeout)); err != nil {
		return 0, err
	}
	return c.Conn.Read(buf)
}

func (c *apkDownloadConn) Write(buf []byte) (int, error) {
	if err := c.SetWriteDeadline(time.Now().Add(c.timeout)); err != nil {
		return 0, err
	}
	return c.Conn.Write(buf)
}
