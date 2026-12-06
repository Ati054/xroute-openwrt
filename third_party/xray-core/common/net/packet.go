package net

// UDPPayloadCeiling excludes the UDP and IP headers from a link MTU. An
// unresolved destination may be IPv6, so only a literal IPv4 can use 28 bytes.
func UDPPayloadCeiling(mtu int, addr Address) int {
	if addr != nil && addr.Family().IsIPv4() {
		return max(0, mtu-28)
	}
	return max(0, mtu-48)
}

// PacketConnWrapper wraps a PacketConn into a Conn with a fixed destination address.
type PacketConnWrapper struct {
	PacketConn
	Dest Addr
}

func (c *PacketConnWrapper) Read(p []byte) (int, error) {
	n, _, err := c.PacketConn.ReadFrom(p)
	return n, err
}

func (c *PacketConnWrapper) Write(p []byte) (int, error) {
	return c.PacketConn.WriteTo(p, c.Dest)
}

func (c *PacketConnWrapper) RemoteAddr() Addr {
	return c.Dest
}
