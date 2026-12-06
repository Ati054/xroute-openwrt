package masque

import (
	"context"
	gotls "crypto/tls"
	goerrors "errors"
	"net/http"
	"net/netip"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/net/cnc"
	"github.com/xtls/xray-core/common/utils"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/hysteria/congestion"
	"github.com/xtls/xray-core/transport/internet/hysteria/congestion/bbr"
	"github.com/xtls/xray-core/transport/internet/masque/connectip"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
	"golang.org/x/net/http2"
)

type warpPacketMode uint8

const (
	warpConservative warpPacketMode = iota
	warpPreferKnownWide
	warpConfirmedWide
)

const (
	MinPacketSize     = 1280
	initialPacketSize = 1350
	// Leave room for the entry tunnel's headers while still carrying a
	// 1280-byte IP packet in a single QUIC datagram, including WARP's CID.
	cascadedInitialPacketSize = 1328
	warpInitialPacketSize     = 1200
	// Reserve the QUIC, DATAGRAM and CONNECT-IP headers around a full IPv6 packet.
	warpPacketOverhead    = 46
	warpWidePacketSize    = MinPacketSize + warpPacketOverhead
	minWarpIPv4MTU        = 576
	warpMTUProbeBudget    = time.Second
	warpMTUProbeInterval  = 40 * time.Millisecond
	warpWideConnectBudget = 2 * time.Second
)

func Dial(ctx context.Context, dest net.Destination, streamSettings *internet.MemoryStreamConfig) (stat.Connection, error) {
	tlsConfig := tls.ConfigFromStreamSettings(streamSettings)
	if tlsConfig == nil {
		return nil, errors.New("tls config is nil")
	}
	config := streamSettings.ProtocolSettings.(*Config)
	if usesHTTP2(tlsConfig) {
		return dialHTTP2(ctx, dest, streamSettings, tlsConfig, config)
	}
	dest.Network = net.Network_UDP

	gotlsConfig := tlsConfig.GetTLSConfig(tls.WithDestination(dest))
	gotlsConfig.NextProtos = []string{http3.NextProtoH3}
	if err := useWarp(config, gotlsConfig); err != nil {
		return nil, err
	}

	quicParams := streamSettings.QuicParams
	if quicParams == nil {
		quicParams = &internet.QuicParams{
			BbrProfile: string(bbr.ProfileStandard),
		}
	}
	quicConfig := &quic.Config{
		InitialStreamReceiveWindow:     quicParams.InitStreamReceiveWindow,
		MaxStreamReceiveWindow:         quicParams.MaxStreamReceiveWindow,
		InitialConnectionReceiveWindow: quicParams.InitConnReceiveWindow,
		MaxConnectionReceiveWindow:     quicParams.MaxConnReceiveWindow,
		MaxIdleTimeout:                 time.Duration(quicParams.MaxIdleTimeout) * time.Second,
		KeepAlivePeriod:                time.Duration(quicParams.KeepAlivePeriod) * time.Second,
		MaxIncomingStreams:             -1,
		InitialPacketSize:              initialPacketSize,
		DisablePathMTUDiscovery:        quicParams.DisablePathMtuDiscovery || (runtime.GOOS != "linux" && runtime.GOOS != "windows" && runtime.GOOS != "darwin"),
		EnableDatagrams:                true,
		DisablePathManager:             true,
	}
	if quicParams.MaxIdleTimeout == 0 {
		quicConfig.MaxIdleTimeout = 30 * time.Second
	}
	if quicParams.KeepAlivePeriod == 0 {
		if keepAlivePeriod := config.keepAlivePeriod(); keepAlivePeriod == 0 {
			quicConfig.KeepAlivePeriod = net.QuicgoH3KeepAlivePeriod
		} else if keepAlivePeriod > 0 {
			quicConfig.KeepAlivePeriod = keepAlivePeriod
		}
	}

	warp := config.Warp != nil
	discover := warp && !quicConfig.DisablePathMTUDiscovery && slices.ContainsFunc(config.Warp.Address, func(address string) bool {
		prefix, err := netip.ParsePrefix(address)
		return err == nil && prefix.Addr().Is6()
	})
	mode := warpConservative
	if discover {
		mode = warpPreferKnownWide
	}
	qconn, ceiling, err := dialQUIC(ctx, dest, streamSettings, gotlsConfig, quicConfig, warp, mode, quicParams.DisableGSO)
	if err != nil && mode == warpPreferKnownWide && ceiling >= warpWidePacketSize && ctx.Err() == nil && goerrors.Is(err, context.DeadlineExceeded) {
		qconn, _, err = dialQUIC(ctx, dest, streamSettings, gotlsConfig, quicConfig, warp, warpConservative, quicParams.DisableGSO)
		ceiling = warpInitialPacketSize // This path already failed to receive the wider flight.
	}
	if err != nil {
		return nil, err
	}
	host := authority(config, gotlsConfig.ServerName, dest.Port)
	limit := qconn.Config().MaxUDPPayloadSize
	if discover && limit != 0 && (ceiling == 0 || ceiling >= warpWidePacketSize) && discoverWarpMTU(ctx, qconn) && limit == warpInitialPacketSize {
		// The negotiated receive limit is fixed for a connection. Keep the
		// working handshake as fallback while opening a wider one on the same
		// route. No CONNECT-IP request was sent on the first QUIC connection.
		wideCtx, cancel := context.WithTimeout(ctx, warpWideConnectBudget)
		wider, _, err := dialQUIC(wideCtx, dest, streamSettings, gotlsConfig, quicConfig, true, warpConfirmedWide, quicParams.DisableGSO)
		if err == nil {
			conn, err := establishHTTP3(wideCtx, wider, config, quicParams, host)
			if err == nil {
				cancel()
				closeQUIC(qconn)
				return conn, nil
			}
		}
		cancel()
	}
	return establishHTTP3(ctx, qconn, config, quicParams, host)
}

func dialQUIC(ctx context.Context, dest net.Destination, streamSettings *internet.MemoryStreamConfig, tlsConfig *gotls.Config, quicConfig *quic.Config, warp bool, mode warpPacketMode, disableGSO bool) (*quic.Conn, int, error) {
	config := quicConfig.Clone()
	var pktConn net.PacketConn
	var udpAddr net.Addr
	var ceiling int
	var cascade bool
	if streamSettings.FinalMask != nil {
		conn, err := streamSettings.FinalMask.DialUDP(ctx, dest)
		if err != nil {
			return nil, 0, errors.New("failed to dial to dest").Base(err)
		}
		pktConn = conn.(*net.PacketConnWrapper).PacketConn
		udpAddr = conn.RemoteAddr()
		cascade = warp && streamSettings.SocketSettings.GetDialerProxy() != ""
	} else {
		conn, err := internet.DialSystem(ctx, dest, streamSettings.SocketSettings)
		if err != nil {
			return nil, 0, errors.New("failed to dial to dest").Base(err)
		}
		switch c := conn.(type) {
		case *net.PacketConnWrapper:
			pktConn = c.PacketConn
			udpAddr = c.RemoteAddr()
		case *cnc.Connection:
			pktConn = &internet.FakePacketConn{Conn: c}
			udpAddr = &net.UDPAddr{IP: []byte{0, 0, 0, 0}}
			cascade = true
			ceiling = c.UDPPayloadCeiling()
		default:
			panic(reflect.TypeOf(c))
		}
	}
	if cascade {
		config.InitialPacketSize = cascadedInitialPacketSize
		if warp {
			// A small client Initial alone does not limit the peer's reply.
			config.InitialPacketSize = warpInitialPacketSize
			config.MaxUDPPayloadSize = warpInitialPacketSize
			if ceiling > 0 && ceiling < warpWidePacketSize {
				config.DisablePathMTUDiscovery = true
			}
			switch {
			case mode == warpConfirmedWide:
				config.InitialPacketSize = warpWidePacketSize
				config.MaxUDPPayloadSize = warpWidePacketSize
			case mode == warpPreferKnownWide && ceiling >= warpWidePacketSize:
				// A configured tunnel ceiling is not proof of path MTU. If this
				// tentative receive limit fails, Dial retries conservatively.
				config.MaxUDPPayloadSize = warpWidePacketSize
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, warpWideConnectBudget)
				defer cancel()
			}
		}
	}

	tr := &quic.Transport{Conn: pktConn, DisableGSO: disableGSO}
	closeTransport := func() {
		// A redirected packet pipe cannot interrupt ReadFrom via a deadline.
		// Close it before waiting for the QUIC transport's reader to stop.
		_ = pktConn.Close()
		_ = tr.Close()
	}
	if warp {
		tr.ConnectionIDLength = 20
	}
	qconn, err := tr.Dial(ctx, udpAddr, tlsConfig, config)
	if err != nil {
		closeTransport()
		return nil, ceiling, err
	}
	context.AfterFunc(qconn.Context(), closeTransport)
	return qconn, ceiling, nil
}

func closeQUIC(qconn *quic.Conn) {
	_ = qconn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "")
}

func establishHTTP3(ctx context.Context, qconn *quic.Conn, config *Config, quicParams *internet.QuicParams, host string) (*Conn, error) {
	switch quicParams.Congestion {
	case "reno":
	case "", "bbr", "brutal":
		congestion.UseBBR(qconn, bbr.Profile(quicParams.BbrProfile))
	case "force-brutal":
		congestion.UseBrutal(qconn, quicParams.BrutalUp, quicParams.BrutalDisableLossCompensation)
	default:
		closeQUIC(qconn)
		return nil, errors.New("unknown congestion control: ", quicParams.Congestion)
	}

	h3 := &http3.Transport{EnableDatagrams: true, DisableCompression: true}
	if config.Warp != nil {
		h3.AdditionalSettings = map[uint64]uint64{connectip.SettingDatagramDraft00: 1}
	}
	cc := h3.NewClientConn(qconn)
	var client tunnelClient = connectip.NewClientConn(cc)
	if config.Warp != nil {
		client = connectip.NewCloudflareClientConn(cc, qconn)
	}
	conn, err := establish(ctx, client, quicConn{qconn}, func() {
		qconn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeRequestCanceled), "")
	}, config, host, qconn.Config().MaxUDPPayloadSize)
	if err != nil {
		closeQUIC(qconn)
		return nil, err
	}
	return conn, nil
}

func usesHTTP2(config *tls.Config) bool {
	return slices.Contains(config.NextProtocol, http2.NextProtoTLS) && !slices.Contains(config.NextProtocol, http3.NextProtoH3)
}

func dialHTTP2(ctx context.Context, dest net.Destination, streamSettings *internet.MemoryStreamConfig, tlsConfig *tls.Config, config *Config) (stat.Connection, error) {
	dest.Network = net.Network_TCP
	gotlsConfig := tlsConfig.GetTLSConfig(tls.WithDestination(dest))
	gotlsConfig.NextProtos = []string{http2.NextProtoTLS}
	if err := useWarp(config, gotlsConfig); err != nil {
		return nil, err
	}

	var conn net.Conn
	var err error
	if streamSettings.FinalMask != nil {
		conn, err = streamSettings.FinalMask.DialTCP(ctx, dest)
	} else {
		conn, err = internet.DialSystem(ctx, dest, streamSettings.SocketSettings)
	}
	if err != nil {
		return nil, errors.New("failed to dial to dest").Base(err)
	}
	if fingerprint := tls.GetFingerprint(tlsConfig.Fingerprint); fingerprint != nil {
		conn = tls.UClient(conn, gotlsConfig, fingerprint)
	} else {
		conn = tls.Client(conn, gotlsConfig)
	}
	tlsConn := conn.(tls.Interface)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		conn.Close()
		return nil, err
	}
	if protocol := tlsConn.NegotiatedProtocol(); protocol != http2.NextProtoTLS && (config.Warp == nil || protocol != "") {
		conn.Close()
		return nil, errors.New("the server negotiated ", strconv.Quote(protocol), " instead of h2")
	}

	keepAlivePeriod := config.keepAlivePeriod()
	if keepAlivePeriod == 0 {
		keepAlivePeriod = net.ChromeH2KeepAlivePeriod
	}
	cc, err := newHTTP2ClientConn(conn, keepAlivePeriod)
	if err != nil {
		conn.Close()
		return nil, err
	}
	var client tunnelClient = connectip.NewHTTP2ClientConn(cc)
	if config.Warp != nil {
		client = connectip.NewCloudflareHTTP2ClientConn(cc)
	}
	mconn, err := establish(ctx, client, cc, func() { cc.Close() }, config, authority(config, gotlsConfig.ServerName, dest.Port), 0)
	if err != nil {
		cc.Close()
		return nil, err
	}
	return mconn, nil
}

type tunnelClient interface {
	Dial(*connectip.Request) (*connectip.Conn, *http.Response, error)
}

func establish(ctx context.Context, client tunnelClient, hconn httpConn, abort func(), config *Config, host string, receiveLimit uint16) (*Conn, error) {
	stop := context.AfterFunc(ctx, abort)
	defer stop()

	req, err := connectip.NewRequest(ctx, "https://"+host+config.Path)
	if err != nil {
		return nil, err
	}
	header := req.Header()
	for k, v := range config.Headers {
		header.Set(k, v)
	}
	setUserAgent(header)

	ipConn, _, err := client.Dial(req)
	if err != nil {
		if ctx.Err() != nil {
			err = context.Cause(ctx)
		}
		return nil, errors.New("CONNECT-IP request failed").Base(err)
	}

	mtu := min(MinPacketSize, ipConn.MaxPacketSize())
	if receiveLimit != 0 {
		mtu = min(mtu, int(receiveLimit)-warpPacketOverhead)
	}
	if mtu < MinPacketSize && (receiveLimit == 0 || mtu < minWarpIPv4MTU) {
		ipConn.Close()
		return nil, errors.New("the tunnel can only carry ", mtu, "-byte packets, less than ", MinPacketSize)
	}

	var local []netip.Addr
	if config.Warp != nil {
		prefixes := make([]netip.Prefix, 0, len(config.Warp.Address))
		for _, s := range config.Warp.Address {
			prefix, err := netip.ParsePrefix(s)
			if err != nil {
				ipConn.Close()
				return nil, errors.New("invalid WARP address ", s).Base(err)
			}
			prefixes = append(prefixes, prefix)
		}
		// RFC 9484 requires space for a 1280-byte IPv6 packet in a QUIC
		// DATAGRAM. On a smaller path expose only the IPv4 address.
		if mtu < MinPacketSize {
			prefixes = slices.DeleteFunc(prefixes, func(prefix netip.Prefix) bool {
				return !prefix.Addr().Is4()
			})
		}
		for _, prefix := range prefixes {
			local = append(local, prefix.Addr())
		}
		if len(local) == 0 {
			ipConn.Close()
			if mtu < MinPacketSize {
				return nil, errors.New("the tunnel MTU is too small for IPv6 and WARP has no IPv4 address")
			}
			return nil, errors.New("WARP needs an address")
		}
		if mtu < MinPacketSize {
			errors.LogInfo(ctx, "MASQUE: WARP IPv4-only tunnel with path MTU ", mtu)
		}
		ipConn.SetAssignedAddresses(prefixes)
	} else {
		if _, err := ipConn.RequestAddresses([]netip.Prefix{
			netip.PrefixFrom(netip.IPv4Unspecified(), 32),
			netip.PrefixFrom(netip.IPv6Unspecified(), 128),
		}); err != nil {
			ipConn.Close()
			return nil, err
		}
		for len(local) == 0 {
			assigned, err := ipConn.ReceiveAddressAssignment(ctx)
			if err != nil {
				ipConn.Close()
				return nil, errors.New("no address assigned").Base(err)
			}
			local = localAddrs(assigned)
		}
	}
	if !stop() {
		ipConn.Close()
		return nil, errors.New("no address assigned").Base(context.Cause(ctx))
	}

	conn := &Conn{
		ipConn:   ipConn,
		httpConn: hconn,
		local:    local,
		mtu:      mtu,
	}
	go conn.serveAddressAssignments()
	go conn.serveAddressRequests()
	return conn, nil
}

func discoverWarpMTU(ctx context.Context, qconn *quic.Conn) bool {
	// Preserve enough time to return a usable IPv4 connection even when the
	// handshake and CONNECT-IP have consumed most of the setup budget.
	budget := warpMTUProbeBudget
	if deadline, ok := ctx.Deadline(); ok {
		budget = min(budget, time.Until(deadline)-warpMTUProbeInterval)
	}
	if budget <= 0 {
		return false
	}
	deadline := time.NewTimer(budget)
	defer deadline.Stop()
	tick := time.NewTicker(warpMTUProbeInterval)
	defer tick.Stop()
	for qconn.CurrentUDPPayloadSize() < warpWidePacketSize {
		// Keep the packet scheduler running while native DPLPMTUD probes.
		qconn.Ping()
		select {
		case <-ctx.Done():
			return false
		case <-qconn.Context().Done():
			return false
		case <-deadline.C:
			return false
		case <-tick.C:
		}
	}
	return true
}

func localAddrs(assigned []connectip.AssignedAddress) []netip.Addr {
	var local []netip.Addr
	var has4, has6 bool
	for _, a := range assigned {
		if a.Rejected() {
			continue
		}
		addr := a.IPPrefix.Addr()
		if a.IPPrefix.Bits() != addr.BitLen() {
			addr = a.IPPrefix.Masked().Addr().Next()
		}
		if addr.Is4() && !has4 {
			has4 = true
			local = append(local, addr)
		} else if addr.Is6() && !has6 {
			has6 = true
			local = append(local, addr)
		}
	}
	return local
}

func authority(config *Config, serverName string, port net.Port) string {
	if config.Host != "" {
		return config.Host
	}
	host := strings.TrimSuffix(strings.TrimPrefix(serverName, "["), "]")
	if port == 443 {
		if addr, err := netip.ParseAddr(host); err == nil && addr.Is6() {
			return "[" + host + "]"
		}
		return host
	}
	return net.JoinHostPort(host, port.String())
}

func setUserAgent(header http.Header) {
	if _, ok := header["User-Agent"]; !ok {
		header.Set("User-Agent", "chrome")
	}
	switch header.Get("User-Agent") {
	case "":
		header["User-Agent"] = nil
	case "chrome":
		header.Set("User-Agent", utils.ChromeUA)
	case "firefox":
		header.Set("User-Agent", utils.FirefoxUA)
	case "safari":
		header.Set("User-Agent", utils.SafariUA)
	case "edge":
		header.Set("User-Agent", utils.MSEdgeUA)
	case "curl":
		header.Set("User-Agent", utils.CurlUA)
	case "golang":
		header.Del("User-Agent")
	}
}

func init() {
	common.Must(internet.RegisterTransportDialer(protocolName, Dial))
}
