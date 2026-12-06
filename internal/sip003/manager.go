package sip003

import (
	"bufio"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

const Metadata = "_resproxy_plugin"

type helper struct {
	config Config
	host   string
	remote int
	port   int
	cmd    *exec.Cmd
	done   chan error
	owners map[string]bool
	last   time.Time
}
type Manager struct {
	mu         sync.Mutex
	entries    map[string]*helper
	tags       map[string]string
	owned      map[string]int
	BinaryPath func(string) string
	closed     bool
}

func NewManager() *Manager {
	return &Manager{entries: map[string]*helper{}, tags: map[string]string{}, owned: map[string]int{}, BinaryPath: Binary}
}

// Prepare is called at use time, never while importing an entire subscription.
// Stable loopback ports allow an exited helper to restart without replacing Xray.
func (m *Manager) Prepare(ctx context.Context, out map[string]any) error {
	return m.prepare(ctx, out, false)
}

// AcquireOwned returns one helper lease for an actual core handler incarnation.
// Inventory sweep and the legacy Release API cannot revoke this lease.
func (m *Manager) AcquireOwned(ctx context.Context, out map[string]any) (func(), error) {
	if _, exists := out[Metadata]; !exists {
		return nil, nil
	}
	tag, _ := out["tag"].(string)
	if err := m.prepare(ctx, out, true); err != nil {
		return nil, err
	}
	var once sync.Once
	return func() { once.Do(func() { m.releaseOwned(tag) }) }, nil
}

func (m *Manager) prepare(ctx context.Context, out map[string]any, owned bool) error {
	plugin, exists, err := DescribeOutbound(out)
	if err != nil {
		return err
	}
	if !exists {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	cfg, host, port := plugin.Config, plugin.Host, plugin.Port
	settings := out["settings"].(map[string]any)
	tag, _ := out["tag"].(string)
	if tag == "" {
		return errors.New("invalid plugin endpoint")
	}
	key := fmt.Sprintf("%x", sha256.Sum256([]byte(cfg.Name+"\x00"+cfg.Options+"\x00"+net.JoinHostPort(host, strconv.Itoa(port)))))
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return errors.New("plugin supervisor is stopped")
	}
	if old := m.tags[tag]; old != "" && old != key {
		return errors.New("plugin owner already has another endpoint")
	}
	if !owned && m.owned[tag] > 0 {
		return errors.New("plugin owner requires its retained lease")
	}
	if owned && m.tags[tag] != "" && m.owned[tag] == 0 {
		return errors.New("legacy plugin owner cannot become an owned lease")
	}
	h := m.entries[key]
	if h == nil {
		if len(m.entries) >= 256 {
			m.pruneMetadata()
		}
		if len(m.entries) >= 256 {
			return errors.New("plugin inventory limit reached")
		}
		var listenConfig net.ListenConfig
		listenConfig.SetMultipathTCP(false)
		listener, err := listenConfig.Listen(ctx, "tcp", "127.0.0.1:0")
		if err != nil {
			return errors.New("plugin port unavailable")
		}
		local := listener.Addr().(*net.TCPAddr).Port
		listener.Close()
		h = &helper{config: cfg, host: host, remote: port, port: local, owners: map[string]bool{}}
		m.entries[key] = h
	}
	m.observe(h)
	if h.cmd == nil {
		running := 0
		for _, existing := range m.entries {
			m.observe(existing)
			if existing.cmd != nil && len(existing.owners) == 0 && !hasConnections(existing.port) {
				m.stop(existing)
			}
			if existing.cmd != nil {
				running++
			}
		}
		if running >= 4 {
			return errors.New("plugin process limit reached")
		}
		if err := m.start(ctx, h); err != nil {
			return err
		}
	}
	h.owners[tag] = true
	h.last = time.Now()
	m.tags[tag] = key
	if owned {
		m.owned[tag]++
	}
	delete(out, Metadata)
	settings["address"] = "127.0.0.1"
	settings["port"] = h.port
	// SIP003 forwards TCP only. UDP reaches no listening socket and fails closed;
	// it must never bypass the plugin by contacting the remote SS server directly.
	return nil
}
func (m *Manager) start(ctx context.Context, h *helper) error {
	binary := m.BinaryPath(h.config.Name)
	if binary == "" {
		return errors.New("unknown plugin")
	}
	cmd := exec.Command(binary)
	cmd.Env = append(os.Environ(), "SS_REMOTE_HOST="+h.host, "SS_REMOTE_PORT="+strconv.Itoa(h.remote), "SS_LOCAL_HOST=127.0.0.1", "SS_LOCAL_PORT="+strconv.Itoa(h.port), "SS_PLUGIN_OPTIONS="+h.config.Options, "GOMEMLIMIT=16MiB", "GOGC=50")
	configureChild(cmd)
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("install %s to use this node", h.config.Name)
	}
	h.cmd = cmd
	h.done = make(chan error, 1)
	done := h.done
	go func() { done <- cmd.Wait() }()
	deadline := time.NewTimer(3 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(30 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			m.stop(h)
			return ctx.Err()
		case <-deadline.C:
			m.stop(h)
			return errors.New("plugin did not open its local TCP port")
		case <-h.done:
			h.cmd = nil
			return errors.New("plugin failed to start")
		case <-tick.C:
			conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(h.port)), 30*time.Millisecond)
			if err == nil {
				conn.Close()
				return nil
			}
		}
	}
}
func (m *Manager) observe(h *helper) {
	if h.cmd != nil {
		select {
		case <-h.done:
			h.cmd = nil
		default:
		}
	}
}
func (m *Manager) stop(h *helper) {
	if h.cmd == nil {
		return
	}
	_ = h.cmd.Process.Kill()
	<-h.done
	h.cmd = nil
}
func (m *Manager) Release(tag string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.owned[tag] > 0 {
		return
	}
	if key := m.tags[tag]; key != "" {
		delete(m.entries[key].owners, tag)
		delete(m.tags, tag)
	}
}

func (m *Manager) releaseOwned(tag string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.owned[tag] > 1 {
		m.owned[tag]--
		return
	}
	if m.owned[tag] == 0 {
		return
	}
	delete(m.owned, tag)
	if key := m.tags[tag]; key != "" {
		h := m.entries[key]
		delete(h.owners, tag)
		delete(m.tags, tag)
		// Legacy owners can still have accepted TCP streams after unregister.
		// Preserve that compatibility until the common watcher observes idle.
		if len(h.owners) == 0 && !hasConnections(h.port) {
			m.stop(h)
		}
	}
}

// Reconciliation also cleans up handlers whose CLI acknowledgement was lost.
func (m *Manager) Sweep(ctx context.Context, loaded map[string]bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return
	}
	if loaded != nil {
		for tag, key := range m.tags {
			if m.owned[tag] > 0 {
				continue
			}
			if !loaded[tag] {
				delete(m.entries[key].owners, tag)
				delete(m.tags, tag)
			}
		}
	}
	for _, h := range m.entries {
		m.observe(h)
		if len(h.owners) == 0 {
			if time.Since(h.last) > 30*time.Second && !hasConnections(h.port) {
				m.stop(h)
			}
			continue
		}
		if h.cmd == nil {
			_ = m.start(ctx, h)
		}
	}
}
func (m *Manager) pruneMetadata() {
	for key, h := range m.entries {
		if len(h.owners) == 0 && time.Since(h.last) > time.Minute && !hasConnections(h.port) {
			m.stop(h)
			delete(m.entries, key)
		}
	}
}
func (m *Manager) Close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	for _, h := range m.entries {
		m.stop(h)
	}
}

// Retiring an Xray handler does not end its existing streams. Keep the helper
// while any accepted TCP connection still uses its loopback port.
func hasConnections(port int) bool {
	file, err := os.Open("/proc/net/tcp")
	if err != nil {
		return runtime.GOOS == "linux"
	}
	defer file.Close()
	return pluginTCPInUse(file, port)
}

func pluginTCPInUse(table io.Reader, port int) bool {
	endpoint := fmt.Sprintf("0100007F:%04X", port)
	limited := &io.LimitedReader{R: table, N: (1 << 20) + 1}
	rows := bufio.NewScanner(limited)
	for rows.Scan() {
		fields := strings.Fields(rows.Text())
		if len(fields) < 4 || fields[1] != endpoint && fields[2] != endpoint {
			continue
		}
		// A half-closed socket can still transfer data in the other
		// direction. Only the listening and fully closed states are idle.
		switch fields[3] {
		case "06", "07", "0A": // TIME_WAIT, CLOSE, LISTEN
		default:
			return true
		}
	}
	// An unreadable or incomplete inventory is no proof that the process is idle.
	return rows.Err() != nil || limited.N == 0
}

func (m *Manager) HasEntries() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.entries) > 0 && !m.closed
}
