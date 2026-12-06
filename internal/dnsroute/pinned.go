package dnsroute

import (
	"context"
	"encoding/hex"
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
)

// PathPinner runs under the route registry lock. It must only retain a known
// local owner; it must not perform RPC/network I/O or lock a core supervisor.
// Each call returns a fresh independently owned pin. Its Release callback must
// likewise be local/nonblocking: an invalid pin is released under this lock.
type PathPinner func(string, Stamp) (*PinnedPath, error)

// InterfaceDNS is present only on a standalone, confirmed system VPN path.
// The index binds DNS sockets to the device selected when the path was built.
type InterfaceDNS struct {
	Index   int
	Network string
	Device  string
	Servers [3]netip.Addr
}

type PinnedPath struct {
	core, tag string
	life      context.Context
	release   func()
	once      sync.Once
	released  atomic.Bool
	dns       InterfaceDNS
}

func NewPinnedPath(core, tag string, life context.Context, release func()) (*PinnedPath, error) {
	return NewPinnedPathWithInterfaceDNS(core, tag, life, release, InterfaceDNS{})
}

func NewPinnedPathWithInterfaceDNS(core, tag string, life context.Context, release func(), dns InterfaceDNS) (*PinnedPath, error) {
	decoded, err := hex.DecodeString(core)
	valid := err == nil && len(decoded) == 16 && core == strings.ToLower(core) && len(tag) > 0 && len(tag) <= 256 && life != nil && release != nil
	for _, c := range tag {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("-_:./", c)) {
			valid = false
		}
	}
	if valid && life.Err() == nil {
		return &PinnedPath{core: core, tag: tag, life: life, release: release, dns: dns}, nil
	}
	if release != nil {
		release()
	}
	return nil, errors.New("DNS exact path unavailable")
}

func (p *PinnedPath) Valid() bool {
	return p != nil && p.life != nil && p.release != nil && p.core != "" && p.tag != "" && !p.released.Load() && p.life.Err() == nil
}
func (p *PinnedPath) Release() {
	if p != nil {
		p.once.Do(func() {
			p.released.Store(true)
			if p.release != nil {
				p.release()
			}
		})
	}
}
func (p *PinnedPath) Context() context.Context   { return p.life }
func (p *PinnedPath) Tag() string                { return p.tag }
func (p *PinnedPath) InterfaceDNS() InterfaceDNS { return p.dns }
func (p *PinnedPath) Headers() http.Header {
	return http.Header{"X-Xroute-Core": []string{p.core}, "X-Xroute-Path": []string{p.tag}}
}
