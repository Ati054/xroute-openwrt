//go:build !linux

package dnsproxy

import (
	"context"
	"errors"
	"syscall"
)

func bindWANInterface(string) func(string, string, syscall.RawConn) error {
	return func(string, string, syscall.RawConn) error {
		return errors.New("binding ISP DNS to its uplink requires Linux")
	}
}

func bindDNSInterfaceIndex(context.Context, Endpoint) func(string, string, syscall.RawConn) error {
	return func(string, string, syscall.RawConn) error {
		return errors.New("binding VPN DNS to its interface requires Linux")
	}
}
