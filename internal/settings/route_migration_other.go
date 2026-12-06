//go:build !linux

package settings

import "errors"

func replaceRouteConfig(_, _ string, _, _ []byte) error {
	return errors.New("OpenWrt routing migration requires Linux")
}
