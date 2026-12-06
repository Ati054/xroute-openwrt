//go:build !linux

package freedom

import (
	"context"
	"errors"

	"github.com/xtls/xray-core/common/net"
)

func lookupInterfaceDNS(context.Context, string, []string, string) (net.Address, error) {
	return nil, errors.New("VPN interface DNS is only available on Linux")
}
