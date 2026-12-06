# Embedded Xray source

Pinned upstream: XTLS/Xray-core v26.11.9, commit
676eaf66f8f05d4d558ee7a74b4736623d3feeb9. Licensed under MPL-2.0;
see LICENSE. The complete source is retained here for reproducible builds.

The source includes the existing gateway patches for passive failure signals,
Vision/xhttp/TLS behavior and atomic routing publication with current balancer
overrides. The integrated release additionally passes RPC cancellation into
routing compilation and checks it before publishing the replacement table.
`resproxy-upstream.patch` records the initial changes against the previous upstream commit
b26a91de4f3294e26a0ad0a970b81a386a41f789. `resproxy-current.patch`
records the baseline gateway delta against the current pinned commit.
The full delta includes the TCP sniffing correction, health-probe cleanup,
client-session counters and shared Linux domain matchers. The smaller patches
are retained as historical change records; do not apply them again on top.

The command entry points in internal/xraycli are adapted from upstream main,
run and version. Their original copyright/license remain MPL-2.0. The gateway
entry point uses this CLI only when invoked through the xray compatibility
symlink. Normal gateway operation runs this executable as a separate core process
and uses a persistent local API client.

Go module dependencies are pinned by go.mod/go.sum and included in vendor.
After changing this tree, run `python3 tools/check-xray-vendor.py --sync` from
the repository root. CI and SDK builds check the vendored copy before compiling.
The independent Xray binary in testlab is a test reference and is not installed.

Route-only TCP sniffing allows five seconds for the initial HTTP/TLS data. This
prevents a delayed ClientHello from missing domain rules under CPU contention.
UDP and destination-replacement sniffing retain the upstream 200 ms budget.

`resproxy-health-probe-close.patch` bounds internal health and refresh CONNECT
requests to eight seconds, including blocked upstream TLS/REALITY handshakes.
Probe failures release raw sockets and skip REALITY camouflage browsing after
invalid authentication. Normal client streams and their camouflage behavior
remain unchanged. Failed ordinary TCP TLS handshakes also release their socket.

Managed external port-53 listeners classify DNS before handing it to the local
backend. Other TCP/UDP protocols retain their original destination and normal
client routing. The loopback DNS relay uses bounded PROXY-v2 address metadata
to preserve client policy. Each managed UDP DNS datagram is dispatched separately
and releases its relay sockets after the reply, including requests sharing a
client source port. TCP supports pipelined requests with a ten-second idle
timeout, leaving room for the backend's five-second deadline and error reply.
Ordinary transparent listeners keep their existing classifiers and flow cache.

Partial managed TCP DNS length/header prefixes use the existing shared sniffing
deadline without consuming the two undecided read attempts. Other classifiers
remain available until a complete DNS header identifies the protocol.

Managed DNS carries fixed, local PROXY-v2 provenance metadata. It checks accepted
UDP-buffer or parsed TCP-frame bytes across relay copying; it does not claim to
verify raw TCP reassembly or kernel UDP truncation flags. Digests stay transient.
XRoute packages enable provenance by default. The fixed diagnostic ring is
bounded, root-only, and published in runtime storage without names or payloads.
Build-time and environment overrides remain available for controlled comparisons;
the generic Xray source default keeps the legacy relay envelope without hashing.

The gateway pins klauspost/compress 1.20.2 for its decoder fixes. Module and
vendor checks retain upstream 26.11.9 TLS fingerprints and gateway patches.

The development tree also hardens outbound-handler admission. Duplicate tags,
failed starts and cancelled additions do not publish a default handler or
selector membership, including cancellation while Start is running. The API
passes its request context to admission while constructing the handler with
the core's lifetime, so completing an installation request does not cancel
the installed transport. Failed additions close newly created, unregistered proxy
resources; a handler retained by a manager is kept alive even if the manager
returns an acknowledgement error. Removal checks cancellation after acquiring
the manager lock, before changing handler or selector state. The complete modified source is retained in
this directory and mirrored in vendor. Root-package regression tests exercise
the actual bundled manager and core admission path.

The development tree adds session leases acquired under the outbound manager
lock and an observable drain completion. Planned retirement keeps existing
streams alive; forced core shutdown cancels their producers. Mux leases include
the final input frame, output reader and outer producer. Transport cleanup must
finish before a handler reports drained. Unregistration remains distinct from
that completion.

A private local owned-path API reserves unique tags per core incarnation and
installation. Admission status survives unregistration, so a lost API response
cannot turn a graceful retirement into forced close. Removal compares handler
identity under the manager lock. Resource reservations include preparing and
retiring tickets until terminal acknowledgement; they are an admission budget,
not a measurement or cap of transport RSS. Per-controller allocation sequences
reject delayed Reserve retries after acknowledgement. Wait observes completion
events and its RPC deadline does not cancel an old client stream. This API is
still being integrated with cascades and per-rule routing in the development
tree; its presence is not proof that those features are complete.

Scoped selector mutations require a controller operation identity. A bounded
high-water mark per controller and selector, updated under the same lock as the
actual compare-and-set, fences delayed commands before a rollback releases its
candidate. Fences also consume identities for absent policies. Controller
transactions retain previous and candidate leases through catalog publication;
an error after pointer rename is distinguished from a failed publication.

Explicit selector choices also have monotonically increasing revisions. Their
compare-and-set replies capture the receipt under the router publication lock;
the bounded controller/selector fence record retains the last owned receipt.
Rollback cannot adopt a newer writer merely because its tag is the same.
Rules-only reload carries both the latest explicit override and its revision;
this selection revision is separate from the configuration/security generation.
Empty overrides are not evidence of a concrete selected proxy path.

The package can configure an ordered list of fallback balancers on a rule.
The router tries the next balancer only when the current one selects
`block`, reading the choices under the selector mutation lock. The renderer
uses this to try a route-list proxy after a dedicated pool and before an
explicitly allowed WAN fallback.

The private loopback DNS HTTP inbounds accept an exact-path CONNECT envelope.
It validates the original core identity and owned handler tag, then dispatches
through the existing forced-outbound mechanism, which rejects missing handlers
without default-route fallback. Ordinary and nonlocal HTTP inbounds cannot use
this envelope. The DNS caller must pin that path through its complete upstream
operation; production job pinning and route-client integration remain pending.

XDRIVE storage clients distinguish service templates, TLS parameters, QUIC,
fronting and socket options. Explicit detours and final masks also retain the
compiled stream identity in the cache key. Unused warmed sessions and their
refill timer are released after streams and warm-up requests drain. Scoped
cloud HTTP clients cancel their connection pools at that same boundary. Cascade
admission stays disabled until carrier requirements and cloud interoperability
have been verified end to end.

Direct single-peer WireGuard can use additional addresses from the same DNS
answer on native handshake retransmission. A cookie challenge gets one more
attempt at that address. Data stays on the authenticated peer address. A
configured transit, final mask or DNS service-record rewrite keeps its own
transport behavior.

An XRoute system VPN exit uses a Freedom outbound with a verified Linux
interface binding. Its domain resolver sends DNS to that VPN's configured
servers over sockets bound to the same device. An empty VPN DNS list uses
XRoute's applied proxy DNS over the same device, including bootstrap for a
hostname upstream. Provider imports cannot set these local socket and DNS options.
The dedicated OpenWrt package inbound checks the resolved address against the
private-address policy before a Freedom outbound dials it.

Direct single-peer WireGuard can use additional addresses from the same DNS
answer on native handshake retransmission. Each address gets a second attempt
for a cookie challenge. Data stays on the authenticated peer address. A
configured transit, final mask or DNS service-record rewrite keeps its own
transport behavior.

WARP HTTP/3 over a proxied UDP pipe sends a 1200-byte QUIC Initial. Its
`max_udp_payload_size` limits the server's handshake and later datagrams
to 1200 bytes on a narrow or unknown path. The bundled apernet/quic-go
preserves the normal and Chrome defaults when no receive limit is set.
For WARP profiles with IPv6, known narrow WireGuard and directly bound
system VPN paths skip MTU discovery. A hostname uses the conservative IPv6
header allowance until its destination family is known. A wider configured
interface permits one tentative 1326-byte
receive limit, with a bounded retry at 1200 on timeout. On an unknown path,
QUIC PING keeps native DPLPMTUD active for up to one second. If it confirms
enough space for IPv6, a second QUIC handshake offers the larger limit
before sending CONNECT-IP. The first handshake remains the IPv4 fallback.
The exposure of IPv6 requires room for a complete 1280-byte IP packet in
both directions, as required by RFC 9484. IPv4-only profiles skip discovery.
Direct WARP, generic CONNECT-IP and explicit HTTP/2 retain their defaults.
QUIC teardown closes the packet pipe first to unblock reads when the
proxied connection does not implement deadlines.
