package daemon

import (
	"context"
	"errors"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/refresh"
	"github.com/Ati054/xroute-openwrt/internal/xray"
)

const outboundDrainGrace = 30 * time.Minute
const maxDrainingOutbounds = 8

type outboundRetirer interface {
	Current(context.Context, string) (string, error)
	Retire(context.Context, string, string) error
}

type retiredOutbound struct {
	tag        string
	addedAt    time.Time
	retryAfter time.Time
	intent     xray.RetirementIntent
}

type retirementQueue struct{ entries []retiredOutbound }

// Observe keeps the previous handler available for existing connections.
// Frequent endpoint churn is bounded to eight draining handlers; the oldest
// Older generations are retired after a subsequent update; the patched Xray
// core keeps already-open streams alive while their transport drains.
func (q *retirementQueue) Observe(tag string, now time.Time) {
	if tag == "" || tag == "block" || tag == "direct-wan" {
		return
	}
	for _, entry := range q.entries {
		if entry.tag == tag {
			return
		}
	}
	q.entries = append(q.entries, retiredOutbound{tag: tag, addedAt: now})
}

func (q *retirementQueue) Sweep(ctx context.Context, now time.Time, selector string, runtime outboundRetirer) error {
	if runtime == nil || selector == "" {
		return errors.New("outbound retirement runtime is unavailable")
	}
	var failures []error
	for index, budget := 0, 4; index < len(q.entries) && budget > 0; {
		entry := &q.entries[index]
		if entry.intent != nil {
			select {
			case <-entry.intent.CoreExited():
				q.entries = append(q.entries[:index], q.entries[index+1:]...)
				continue
			default:
			}
		}
		due := now.Sub(entry.addedAt) >= outboundDrainGrace || index < len(q.entries)-1
		if !due || now.Before(entry.retryAfter) {
			index++
			continue
		}
		budget--
		var current string
		var err error
		if entry.intent != nil {
			current, err = entry.intent.Current(ctx)
		} else {
			current, err = runtime.Current(ctx, selector)
		}
		if err != nil {
			entry.retryAfter = now.Add(time.Minute)
			failures = append(failures, err)
			index++
			continue
		}
		if current == entry.tag {
			entry.addedAt = now // It became active again; restart its drain grace.
			index++
			continue
		}
		if entry.intent != nil {
			err = entry.intent.Retire(ctx)
		} else {
			err = runtime.Retire(ctx, selector, entry.tag)
		}
		if err != nil {
			entry.retryAfter = now.Add(time.Minute)
			failures = append(failures, err)
			index++
			continue
		}
		q.entries = append(q.entries[:index], q.entries[index+1:]...)
	}
	return errors.Join(failures...)
}

func (q *retirementQueue) HasCapacity() bool { return len(q.entries) < maxDrainingOutbounds }

// Called only by the main queue owner, never the recovery goroutine. Keeping
// the intent in Service until insertion is acknowledged avoids both lost
// cleanup and callbacks under the publication coordinator's mutex.
func (q *retirementQueue) Receive(service *refresh.Service, now time.Time) {
	for {
		intent := service.PeekRetirement()
		if intent == nil {
			return
		}
		select {
		case <-intent.CoreExited():
			if !service.AcknowledgeRetirement(intent.Key()) {
				return
			}
			continue
		default:
		}
		known := false
		for _, entry := range q.entries {
			known = known || entry.intent != nil && entry.intent.Key() == intent.Key()
		}
		if !known {
			if !q.HasCapacity() {
				return
			}
			q.entries = append(q.entries, retiredOutbound{tag: intent.Tag(), addedAt: now, intent: intent})
		}
		if !service.AcknowledgeRetirement(intent.Key()) {
			return
		}
	}
}
