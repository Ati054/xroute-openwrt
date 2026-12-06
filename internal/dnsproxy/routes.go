package dnsproxy

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/Ati054/xroute-openwrt/internal/dnsroute"
)

var errDNSRouteChanged = errors.New("DNS route generation changed")

func (s *server) recordUpstreamRouteFailure(viaWAN bool, protocol string, err error, query []byte, policy string, started dnsroute.Stamp, pin *pinnedRouteOwner, wan *wanDNSSnapshot) {
	var sample upstreamFailureRoute
	switch {
	case started.Epoch != 0:
		s.config.Routes.Read("resproxy-"+policy, func(current dnsroute.Stamp) {
			sample = upstreamFailureRoute{StartedEpoch: started.Epoch, ObservedEpoch: current.Epoch,
				CoreChanged: started.CoreID != "" && started.CoreID != current.CoreID, ExactPath: pin != nil}
		})
	case wan != nil:
		current := s.wanDNS.current.Load()
		sample.WANResolverChanged = current == nil || current.key != wan.key
	}
	s.upstreamErrors.recordRoute(viaWAN, protocol, err, query, sample)
}

type routeClient struct {
	stamp  dnsroute.Stamp
	client *http.Client
	pinned *pinnedRouteOwner
}

func usableRoute(stamp dnsroute.Stamp) bool {
	return stamp.Epoch != 0 && stamp.Tag != "" && stamp.Tag != "block" && stamp.Tag != "direct-wan"
}

// Called under a registry lock. Publication uses its writer lock; a lookup may
// retry one failed local retain under a reader lock. routeMu serializes those
// retries. No network wait; exact old jobs keep their immutable client.
func (s *server) routeChanged(selector string, stamp dnsroute.Stamp) func() {
	if dnsroute.IsWANFallbackSelector(selector) {
		return nil
	}
	s.routeMu.Lock()
	defer s.routeMu.Unlock()
	if s.routeClients == nil {
		s.routeClients = make(map[string]routeClient)
	}
	previous := s.routeClients[selector]
	if previous.stamp == stamp && (previous.client != nil || !usableRoute(stamp)) {
		return nil
	}
	var closeIdle func()
	if previous.pinned != nil {
		closeIdle = previous.pinned.retire()
	} else if previous.client != nil {
		if owner, ok := previous.client.Transport.(*recoveringTransport); ok {
			owner.mu.Lock()
			owner.closed = true
			transport := owner.current
			owner.mu.Unlock()
			closeIdle = transport.CloseIdleConnections
		} else {
			closeIdle = previous.client.CloseIdleConnections
		}
	}
	policy := strings.TrimPrefix(selector, "resproxy-")
	var client *http.Client
	var pinned *pinnedRouteOwner
	if usableRoute(stamp) {
		template := s.proxy
		if specific := s.currentProfileTopology().clients[policy]; specific != nil {
			template = specific
		}
		if owner, ok := template.Transport.(*recoveringTransport); ok {
			var path *dnsroute.PinnedPath
			valid := s.config.PathPinner == nil
			port := s.proxyPolicyPort(policy)
			if s.config.PathPinner != nil {
				var err error
				path, err = s.config.PathPinner(selector, stamp)
				valid = err == nil && path.Valid() && path.Tag() == stamp.Tag && port >= 1024 && port <= 65535
				if !valid && path != nil {
					path.Release()
				}
			}
			// A failed local retain performs neither a transport allocation nor
			// a cache sweep. It can be retried on the next query without storms
			// of transport clones or whole-cache walks under the registry lock.
			if valid {
				owner.mu.Lock()
				transport := owner.current.Clone()
				owner.mu.Unlock()
				if path != nil {
					// Force the dedicated local DNS inbound. An injected/template
					// Proxy function must not turn a scoped path into a direct dial.
					transport.Proxy = proxyHTTPTransport(port).Proxy
					transport.ProxyConnectHeader = path.Headers()
					// A template callback takes precedence over static headers.
					transport.GetProxyConnectHeader = func(context.Context, *url.URL, string) (http.Header, error) {
						if path.Context().Err() != nil {
							return nil, errDNSRouteChanged
						}
						return path.Headers(), nil
					}
					transport.OnProxyConnectResponse = func(_ context.Context, _ *url.URL, _ *http.Request, response *http.Response) error {
						if response.StatusCode != http.StatusOK {
							return errDNSRouteChanged
						}
						return nil
					}
					client = newDoHClient(transport)
					pinned = &pinnedRouteOwner{client: client, path: path, systemVPN: newSystemVPNUpstreams(path.InterfaceDNS())}
				} else {
					client = newDoHClient(transport)
				}
			}
		} else {
			// Production clients always own a recoveringTransport; retain this
			// branch for injected deterministic test transports only.
			if s.config.PathPinner == nil {
				copy := *template
				client = &copy
			}
		}
	}
	s.routeClients[selector] = routeClient{stamp: stamp, client: client, pinned: pinned}
	if previous.stamp != stamp {
		s.cacheMu.Lock()
		for key, entry := range s.cache {
			if strings.HasPrefix(key, "proxy:"+policy+":") {
				s.removeCacheEntry(entry)
			}
		}
		s.cacheMu.Unlock()
	}
	var deliverQueued func()
	if s.config.PathPinner == nil {
		deliverQueued = s.requests().retireQueuedPath("proxy:" + policy)
	}
	// TLS close_notify may write to a socket. Registry runs this cleanup only
	// after releasing its route lock, so cache/queries never wait for it.
	if deliverQueued == nil {
		return closeIdle
	}
	return func() {
		deliverQueued()
		if closeIdle != nil {
			closeIdle()
		}
	}
}

func (s *server) routeLookup(policy string, query []byte, revision string) (key string, client *http.Client, stamp dnsroute.Stamp, cached []byte, pinned *pinnedRouteOwner, release func()) {
	selector := "resproxy-" + policy
	var cleanup func()
	s.config.Routes.Read(selector, func(current dnsroute.Stamp) {
		stamp = current
		if !usableRoute(current) {
			return
		}
		s.routeMu.Lock()
		owner := s.routeClients[selector]
		s.routeMu.Unlock()
		if owner.stamp == current && owner.client == nil && s.config.PathPinner != nil {
			// One on-demand local retry; no timer, RPC or mutable fallback.
			cleanup = s.routeChanged(selector, current)
			s.routeMu.Lock()
			owner = s.routeClients[selector]
			s.routeMu.Unlock()
		}
		if owner.stamp != current {
			return
		}
		client = owner.client
		if owner.pinned != nil && owner.pinned.systemVPN != nil {
			// Its explicit resolver changes with the owned path stamp.
			revision = ""
		}
		key = fmt.Sprintf("proxy:%s:%d:", policy, current.Epoch) + revision + string(query[2:])
		cached = s.cached(key, query[:2])
		if owner.pinned != nil {
			var ok bool
			release, ok = owner.pinned.acquire()
			if !ok {
				client = nil
				return
			}
			pinned = owner.pinned
		}
	})
	if cleanup != nil {
		cleanup()
	}
	return
}

func (s *server) routeCurrent(policy string, stamp dnsroute.Stamp, use func()) bool {
	valid := false
	s.config.Routes.Read("resproxy-"+policy, func(current dnsroute.Stamp) {
		valid = usableRoute(current) && current == stamp
		if valid && use != nil {
			use()
		}
	})
	return valid
}

func (s *server) closeRouteClients() {
	s.routeMu.Lock()
	var cleanup []func()
	for id, route := range s.routeClients {
		if route.pinned != nil {
			cleanup = append(cleanup, route.pinned.retire())
		} else if route.client != nil {
			cleanup = append(cleanup, route.client.CloseIdleConnections)
		}
		delete(s.routeClients, id)
	}
	s.routeMu.Unlock()
	for _, close := range cleanup {
		close()
	}
}
