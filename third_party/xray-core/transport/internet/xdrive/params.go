package xdrive

import (
	"context"
	"sync/atomic"
	"time"
)

const (
	defaultSegmentBytes    = 512 * 1024
	defaultFlushInterval   = 20 * time.Millisecond
	defaultMinPollInterval = 50 * time.Millisecond
	defaultMaxPollInterval = 500 * time.Millisecond
	defaultEagerWindow     = 2 * time.Second
	defaultHoleTimeout     = 30 * time.Second
	defaultSessionTTL      = 5 * time.Minute
	defaultConcurrency     = 8

	maxSegmentBytes = 16 * 1024 * 1024
	maxConcurrency  = 256
)

type params struct {
	segmentBytes    int
	receiveBytes    int
	flushInterval   time.Duration
	minPollInterval time.Duration
	maxPollInterval time.Duration
	eagerWindow     time.Duration
	holeTimeout     time.Duration
	sessionTTL      time.Duration
	concurrency     int
}

var clientMemoryBudget atomic.Int64

// SetClientMemoryBudget applies the router's XDRIVE envelope. It limits
// outbound tuning only, leaving standalone Xray server settings intact.
func SetClientMemoryBudget(bytes int64) {
	clientMemoryBudget.Store(bytes)
}

func (p params) forClient() params {
	budget := clientMemoryBudget.Load()
	if budget > 0 {
		// Leave room for traffic queues in both directions and completed
		// reads waiting to be delivered. Preserve the standard peer MTU.
		capBytes := min(int64(maxSegmentBytes), max(int64(defaultSegmentBytes), budget/32))
		p.segmentBytes = min(p.segmentBytes, int(capBytes))
		p.receiveBytes = int(capBytes)
		p.concurrency = min(p.concurrency, max(2, int(budget/(8*capBytes))))
	}
	return p
}

func (p params) receiveLimit() int {
	if p.receiveBytes > 0 {
		return p.receiveBytes
	}
	return maxSegmentBytes
}

// maxBodyKey lets a caller impose a tighter response limit for payloads.
type maxBodyKey struct{}

func responseLimit(ctx context.Context, limit int64) int64 {
	if size, ok := ctx.Value(maxBodyKey{}).(int64); ok && size > 0 {
		return min(limit, size)
	}
	return limit
}

func millis(value uint32, fallback time.Duration) time.Duration {
	if value == 0 {
		return fallback
	}
	return time.Duration(value) * time.Millisecond
}

func seconds(value uint32, fallback time.Duration) time.Duration {
	if value == 0 {
		return fallback
	}
	return time.Duration(value) * time.Second
}

func capped(value uint32, fallback, limit int) int {
	if value == 0 {
		return fallback
	}
	if uint64(value) > uint64(limit) {
		return limit
	}
	return int(value)
}

func paramsFromConfig(c *Config) params {
	p := params{
		segmentBytes:    capped(c.SegmentBytes, defaultSegmentBytes, maxSegmentBytes),
		flushInterval:   millis(c.FlushIntervalMs, defaultFlushInterval),
		minPollInterval: millis(c.PollIntervalMs, defaultMinPollInterval),
		maxPollInterval: millis(c.MaxPollIntervalMs, defaultMaxPollInterval),
		eagerWindow:     millis(c.EagerWindowMs, defaultEagerWindow),
		holeTimeout:     millis(c.HoleTimeoutMs, defaultHoleTimeout),
		sessionTTL:      seconds(c.SessionTtlSeconds, defaultSessionTTL),
		concurrency:     capped(c.Concurrency, defaultConcurrency, maxConcurrency),
	}
	if p.maxPollInterval < p.minPollInterval {
		p.maxPollInterval = p.minPollInterval
	}
	return p
}

// paramsForStorage applies the Drive slot-path defaults only where the storage
// is a slotStore and only to fields the config leaves at 0; wal-based backends
// keep the defaults above because their concurrency and flush mean other things
func paramsForStorage(c *Config, storage Storage) params {
	if _, ok := storage.(slotStore); ok {
		cc := *c
		if cc.Concurrency == 0 {
			cc.Concurrency = 64
		}
		if cc.FlushIntervalMs == 0 {
			cc.FlushIntervalMs = 10
		}
		if cc.MaxPollIntervalMs == 0 {
			cc.MaxPollIntervalMs = 200
		}
		c = &cc
	}
	return paramsFromConfig(c)
}
