package freedom

import (
	"context"
	"errors"
	stdnet "net"
	"strings"
	"syscall"
	"time"

	"github.com/xtls/xray-core/common/net"
	"golang.org/x/sys/unix"
)

func lookupInterfaceDNS(ctx context.Context, device string, servers []string, name string) (net.Address, error) {
	if device == "" {
		return nil, errors.New("missing VPN interface")
	}
	if len(servers) == 1 && servers[0] == XRouteInterfaceDNS {
		if resolver := xrouteInterfaceResolver.Load(); resolver != nil {
			ip, err := (*resolver)(ctx, device, name)
			if err != nil {
				return nil, err
			}
			if address := net.IPAddress(ip); address != nil {
				return address, nil
			}
		}
		return nil, errors.New("XRoute VPN DNS resolution unavailable")
	}
	dialer := stdnet.Dialer{Control: func(_, _ string, raw syscall.RawConn) error {
		var bindErr error
		if err := raw.Control(func(fd uintptr) {
			bindErr = unix.BindToDevice(int(fd), device)
		}); err != nil {
			return err
		}
		return bindErr
	}}
	for _, server := range servers {
		resolver := stdnet.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (stdnet.Conn, error) {
			return dialer.DialContext(ctx, network, stdnet.JoinHostPort(server, "53"))
		}}
		probe, stop := context.WithTimeout(ctx, 1500*time.Millisecond)
		addresses, err := resolver.LookupIPAddr(probe, strings.TrimSuffix(name, ".")+".")
		stop()
		if err == nil {
			for _, address := range addresses {
				if ip := net.IPAddress(address.IP); ip != nil {
					return ip, nil
				}
			}
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	return nil, errors.New("VPN interface DNS resolution failed")
}
