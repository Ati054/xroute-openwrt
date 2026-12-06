//go:build linux

package dnsproxy

import (
	"context"
	"errors"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/Ati054/xroute-openwrt/internal/capture"
)

func bindWANInterface(device string) func(string, string, syscall.RawConn) error {
	return func(_, _ string, raw syscall.RawConn) error {
		var bindErr error
		if err := raw.Control(func(fd uintptr) {
			bindErr = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, device)
		}); err != nil {
			return err
		}
		return bindErr
	}
}

func bindDNSInterfaceIndex(ctx context.Context, endpoint Endpoint) func(string, string, syscall.RawConn) error {
	return func(_, _ string, raw syscall.RawConn) error {
		bind := func(index int) error {
			return bindConfirmedVPNIndex(raw, index, endpoint.Interface)
		}
		err := bind(endpoint.InterfaceIndex)
		if !errors.Is(err, unix.ENODEV) || endpoint.VPNNetwork == "" || endpoint.Interface == "" {
			return err
		}
		// A tunnel can reappear before its new index has been published with
		// the route graph. Revalidate the same acknowledged logical network
		// and device through netifd and the kernel before sending any data.
		binding, err := capture.ResolveSystemVPN(ctx, endpoint.VPNNetwork, nil)
		if err != nil {
			return err
		}
		if binding.Device != endpoint.Interface || binding.Index == endpoint.InterfaceIndex {
			return unix.ENODEV
		}
		return bind(binding.Index)
	}
}

func bindConfirmedVPNIndex(raw syscall.RawConn, index int, device string) error {
	var bindErr error
	if err := raw.Control(func(fd uintptr) {
		socket := int(fd)
		bindErr = unix.SetsockoptInt(socket, unix.SOL_SOCKET, unix.SO_BINDTOIFINDEX, index)
		if bindErr == nil && device != "" {
			var name string
			name, bindErr = unix.GetsockoptString(socket, unix.SOL_SOCKET, unix.SO_BINDTODEVICE)
			if bindErr == nil && name != device {
				bindErr = unix.ENODEV
			}
		}
	}); err != nil {
		return err
	}
	return bindErr
}
