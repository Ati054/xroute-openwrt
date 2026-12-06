package capture

import (
	"context"
	"net"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func kernelLinks(ctx context.Context) []link {
	if ctx.Err() != nil {
		return nil
	}
	timeout := time.Second
	if deadline, ok := ctx.Deadline(); ok {
		timeout = min(timeout, time.Until(deadline))
	}
	if timeout < time.Microsecond {
		return nil
	}
	handle, err := netlink.NewHandle(unix.NETLINK_ROUTE)
	if err != nil {
		return nil
	}
	defer handle.Close()
	if err := handle.SetSocketTimeout(timeout); err != nil {
		return nil
	}
	list, err := handle.LinkList()
	if err != nil || ctx.Err() != nil {
		return nil
	}
	links := make([]link, 0, len(list))
	for _, device := range list {
		attrs := device.Attrs()
		links = append(links, link{name: attrs.Name, kind: device.Type(), up: attrs.Flags&net.FlagUp != 0, index: attrs.Index})
	}
	return links
}
