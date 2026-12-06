package subscription

import (
	"net"
	"net/url"
	"strconv"
	"strings"
)

// Forward proxies use the same verified TLS/transport normalization as other
// connections. Authentication stays in the dedicated private credential map.
func parseSubscriptionForwardProxyLink(link string, index int) (map[string]any, error) {
	u, err := url.Parse(link)
	if err != nil || u.Opaque != "" || u.Path != "" && u.Path != "/" {
		return nil, invalidProtocol("Forward proxy")
	}
	scheme := strings.ToLower(u.Scheme)
	protocol, port := "http", u.Port()
	switch scheme {
	case "http":
		if port == "" {
			port = "80"
		}
	case "https":
		if port == "" {
			port = "443"
		}
	case "socks", "socks5":
		protocol = "socks"
		if port == "" {
			port = "1080"
		}
	default:
		return nil, invalidProtocol("Forward proxy")
	}
	parsedPort, err := strconv.Atoi(port)
	if err != nil || parsedPort < 1 || parsedPort > 65535 || !validReserveHost(u.Hostname()) {
		return nil, invalidProtocol("Forward proxy")
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return nil, invalidProtocol("Forward proxy")
	}
	if scheme == "https" {
		if q.Get("security") != "" && q.Get("security") != "tls" {
			return nil, invalidProtocol("HTTPS proxy")
		}
		q.Set("security", "tls")
	}
	username, password := "", ""
	if u.User != nil {
		username = u.User.Username()
		password, _ = u.User.Password()
		if !validPassword(username) || len(password) > 4096 || strings.ContainsAny(password, "\r\n\x00") || protocol == "socks" && (len(username) > 255 || !validPassword(password) || len(password) > 255) {
			return nil, invalidProtocol("Forward proxy")
		}
	}
	node, err := sharedStreamNode(protocol, net.JoinHostPort(u.Hostname(), port), q, u.Fragment, index)
	if err != nil {
		return nil, err
	}
	if username != "" {
		node["_username"], node["_password"] = username, password
	}
	setSubscriptionNodeID(node, index)
	return node, nil
}
