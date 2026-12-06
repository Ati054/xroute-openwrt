package dnsproxy

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/dnsroute"
	"github.com/Ati054/xroute-openwrt/internal/resources"
)

// Pending UDP recipients have no goroutine, TLS state or private response
// buffer. Only the leader owns upstream work; a concurrent transport fallback
// needs its own reservation from the same work budget. TCP connections retain
// their independently budgeted reader, with one outstanding query each.
const dnsRecipientMemory int64 = 512
const dnsLookupTimeout = 5 * time.Second

var errDNSAdmission = errors.New("DNS request memory budget exhausted")
var errDNSQueued = errors.New("DNS request canceled before upstream exchange")

type canceledDNSRecipient struct{ cause error }

func (e canceledDNSRecipient) Error() string { return "DNS recipient canceled" }
func (e canceledDNSRecipient) Unwrap() error { return e.cause }

type dnsRecipient struct {
	id    [2]byte
	done  func([]byte, error)
	ctx   context.Context
	job   *dnsJob
	group *dnsCancelGroup
	index int
}

// UDP listeners share one cancellation context. Register one callback per
// Done channel, not one goroutine/callback for every copy in a cold burst.
type dnsCancelGroup struct {
	key        <-chan struct{}
	ctx        context.Context
	stop       func() bool
	recipients map[*dnsRecipient]bool
}

type dnsJob struct {
	key, path  string
	ctx        context.Context
	query      []byte
	work       func(context.Context) ([]byte, error)
	recipients []*dnsRecipient
	pending    int64
	active     bool
	stop       func() bool
	cancel     context.CancelFunc
	stopCore   func()
	completed  bool
}

type dnsPath struct {
	queue     []*dnsJob
	used      int64
	pending   int64
	executing int64
}

type dnsRequests struct {
	mu                         sync.Mutex
	owner                      *server
	jobs                       map[string]*dnsJob
	groups                     map[<-chan struct{}]*dnsCancelGroup
	paths                      map[string]*dnsPath
	order                      []string
	next                       int
	budget, pendingLimit       int64
	used, pending              int64
	executing                  int64
	active, queued, recipients int64
	hedged                     int64
	rejected                   uint64
	queueTimeouts              uint64
	closed                     bool
}

func (s *server) requests() *dnsRequests {
	s.requestsOnce.Do(func() {
		budget := s.requestBudget
		if budget == 0 {
			budget = dnsWorkBudget(resources.CurrentBudget().Total)
		}
		r := &dnsRequests{owner: s, jobs: make(map[string]*dnsJob), groups: make(map[<-chan struct{}]*dnsCancelGroup), paths: make(map[string]*dnsPath), budget: budget, pendingLimit: budget / 2}
		for _, path := range []string{"local", "wan", "proxy:" + s.config.DefaultPolicy} {
			r.path(path)
		}
		for _, policy := range s.config.Policies {
			r.path("proxy:" + policy.ID)
		}
		for _, prefix := range s.prefixes {
			r.path("proxy:" + prefix.id)
		}
		s.dnsRequests = r
	})
	return s.dnsRequests
}

func (r *dnsRequests) path(name string) *dnsPath {
	if p := r.paths[name]; p != nil {
		return p
	}
	p := &dnsPath{}
	r.paths[name] = p
	r.order = append(r.order, name)
	return p
}

// Most capacity is shared. A small reservation for each configured path keeps
// a saturated slow resolver from blocking the first queries on another path.
// Tiny synthetic budgets that cannot hold one operation per path have no such
// reservation, but retain the same bounded queue and round-robin dispatch.
func (r *dnsRequests) permits(path string, bytes int64, pending bool) bool {
	if !pending {
		// Each pool already reserves capacity for other paths. Reserving it
		// again in the combined budget can reject a queued recipient even
		// while both its metadata pool and the total still have free space.
		return r.used+bytes <= r.budget
	}
	limit, used := r.pendingLimit, r.pending
	reserve := min(int64(4<<10), r.pendingLimit/int64(4*len(r.order)))
	if r.budget < int64(len(r.order))*2*(2*dnsRequestMemory+dnsRecipientMemory) {
		reserve = 0
	}
	for name, p := range r.paths {
		if name == path {
			continue
		}
		limit -= max(int64(0), reserve-p.pending)
	}
	return used+bytes <= limit
}

// Keep queue metadata from competing with TLS/response memory. Otherwise an
// early burst of running operations could fill the budget before later queries
// can join the bounded queue.
func (r *dnsRequests) canStart(path string) bool {
	limit := r.budget - r.pendingLimit
	reserve := min(int64(32<<10), limit/int64(2*len(r.order)))
	if r.budget < int64(len(r.order))*2*(2*dnsRequestMemory+dnsRecipientMemory) {
		reserve = 0
	}
	for name, p := range r.paths {
		if name != path {
			limit -= max(int64(0), reserve-p.executing)
		}
	}
	return r.executing+dnsRequestMemory <= limit && r.permits(path, dnsRequestMemory, false)
}

// A hedged wire exchange consumes the same work/memory allowance as any other
// upstream operation. It never waits while retaining its leader's reservation.
func (r *dnsRequests) borrowTransport(ctx context.Context, path string) (func(), bool) {
	r.mu.Lock()
	if r.closed || ctx.Err() != nil || !r.canStart(path) {
		r.mu.Unlock()
		return nil, false
	}
	p := r.path(path)
	r.used += dnsRequestMemory
	r.executing += dnsRequestMemory
	r.hedged++
	p.used += dnsRequestMemory
	p.executing += dnsRequestMemory
	r.mu.Unlock()
	return func() {
		r.mu.Lock()
		r.used -= dnsRequestMemory
		r.executing -= dnsRequestMemory
		r.hedged--
		p.used -= dnsRequestMemory
		p.executing -= dnsRequestMemory
		r.dispatch()
		r.mu.Unlock()
	}, true
}

func (r *dnsRequests) submit(ctx context.Context, path, key string, query []byte, work func(context.Context) ([]byte, error), done func([]byte, error)) error {
	return r.submitPinned(ctx, path, key, query, work, done, nil)
}

func (r *dnsRequests) submitPinned(ctx context.Context, path, key string, query []byte, work func(context.Context) ([]byte, error), done func([]byte, error), pin *dnsroute.PinnedPath) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || ctx.Err() != nil {
		return context.Canceled
	}
	p := r.path(path)
	job := r.jobs[key]
	charge := dnsRecipientMemory
	if job == nil {
		charge += int64(2 * len(query))
	}
	if !r.permits(path, charge, true) || !r.permits(path, charge, false) {
		r.rejected++
		return errDNSAdmission
	}
	if job == nil {
		// A shared lookup belongs to all its recipients. A short deadline or
		// disconnect of the first client must not cancel everybody else.
		lookupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), dnsLookupTimeout)
		job = &dnsJob{key: key, path: path, ctx: lookupCtx, query: query, work: work, cancel: cancel}
		if pin != nil {
			job.ctx, job.stopCore = withPinnedPath(lookupCtx, pin)
		}
		r.jobs[key] = job
		p.queue = append(p.queue, job)
		r.queued++
		r.owner.workers.Add(1) // Includes queued leaders until completion/cancellation.
		job.stop = context.AfterFunc(job.ctx, func() { r.cancelQueued(job) })
	}
	recipient := &dnsRecipient{id: [2]byte{query[0], query[1]}, done: done, ctx: ctx, job: job, index: len(job.recipients)}
	job.recipients = append(job.recipients, recipient)
	if key := ctx.Done(); key != nil {
		group := r.groups[key]
		if group == nil {
			group = &dnsCancelGroup{key: key, ctx: ctx, recipients: map[*dnsRecipient]bool{}}
			r.groups[key] = group
			group.stop = context.AfterFunc(ctx, func() { r.cancelRecipients(group) })
		}
		recipient.group = group
		group.recipients[recipient] = true
	}
	job.pending += charge
	r.pending += charge
	r.used += charge
	p.pending += charge
	p.used += charge
	r.recipients++
	r.dispatch()
	return nil
}

// Called under mu. Remove the cancellation registration without invoking a
// response callback or retaining a tombstone in a long-lived shared job.
func (r *dnsRequests) unlinkRecipient(recipient *dnsRecipient) {
	if group := recipient.group; group != nil {
		delete(group.recipients, recipient)
		if len(group.recipients) == 0 {
			if r.groups[group.key] == group {
				delete(r.groups, group.key)
			}
			group.stop()
		}
		recipient.group = nil
	}
}

func (r *dnsRequests) cancelRecipients(group *dnsCancelGroup) {
	r.mu.Lock()
	if r.groups[group.key] != group {
		r.mu.Unlock()
		return
	}
	delete(r.groups, group.key)
	type canceledRecipient struct {
		recipient *dnsRecipient
		err       error
	}
	var canceled []canceledRecipient
	var queued []*dnsJob
	doomed := map[*dnsJob]bool{}
	doomedPaths := map[string]bool{}
	var cancelJobs []context.CancelFunc
	charges := map[string]int64{}
	for recipient := range group.recipients {
		job := recipient.job
		if job.completed {
			continue
		}
		r.unlinkRecipient(recipient)
		last := len(job.recipients) - 1
		job.recipients[recipient.index] = job.recipients[last]
		job.recipients[recipient.index].index = recipient.index
		job.recipients[last] = nil
		job.recipients = job.recipients[:last]
		// Transfer the charge out of the job, but retain it globally until
		// the detached response callback has finished.
		job.pending -= dnsRecipientMemory
		charges[job.path] += dnsRecipientMemory
		var recipientErr error = canceledDNSRecipient{group.ctx.Err()}
		canceled = append(canceled, canceledRecipient{recipient, recipientErr})
		if len(job.recipients) == 0 && r.jobs[job.key] == job {
			if !job.active {
				delete(r.jobs, job.key)
				job.completed = true
				r.queued--
				doomed[job] = true
				doomedPaths[job.path] = true
				queued = append(queued, job)
			} else {
				delete(r.jobs, job.key)
			}
			cancelJobs = append(cancelJobs, job.cancel)
		}
	}
	// A common UDP/service cancellation may own thousands of queued leaders.
	// Filter each path once rather than shift its slice for every removed job.
	for name := range doomedPaths {
		p := r.paths[name]
		original := p.queue
		kept := original[:0]
		for _, job := range original {
			if !doomed[job] {
				kept = append(kept, job)
			}
		}
		clear(original[len(kept):])
		p.queue = kept
	}
	if len(canceled) > 0 {
		r.owner.workers.Add(1)
	}
	r.mu.Unlock()
	for _, cancel := range cancelJobs {
		cancel()
	}
	for _, canceled := range canceled {
		recipient := canceled.recipient
		body := servfail(recipient.job.query)
		if len(body) >= 2 {
			copy(body[:2], recipient.id[:])
		}
		recipient.done(body, canceled.err)
	}
	if len(canceled) > 0 {
		r.mu.Lock()
		for path, charge := range charges {
			p := r.paths[path]
			p.pending -= charge
			p.used -= charge
			r.pending -= charge
			r.used -= charge
		}
		r.recipients -= int64(len(canceled))
		r.dispatch()
		r.mu.Unlock()
		defer r.owner.workers.Done()
	}
	for _, job := range queued {
		r.deliver(job, nil, errDNSQueued)
	}
}

// Called under mu. Jobs own their goroutine only while actually executing;
// dispatch advances across paths instead of waiting behind a full slow path.
func (r *dnsRequests) dispatch() {
	if r.closed {
		return
	}
	for {
		started := false
		for i := 0; i < len(r.order); i++ {
			index := (r.next + i) % len(r.order)
			name := r.order[index]
			p := r.paths[name]
			if len(p.queue) == 0 || !r.canStart(name) {
				continue
			}
			job := p.queue[0]
			p.queue[0] = nil
			p.queue = p.queue[1:]
			job.active = true
			r.queued--
			r.active++
			r.used += dnsRequestMemory
			p.used += dnsRequestMemory
			r.executing += dnsRequestMemory
			p.executing += dnsRequestMemory
			r.next = (index + 1) % len(r.order)
			go func() {
				var body []byte
				err := job.ctx.Err()
				if err == nil {
					borrow := dnsTransportBorrow(func() (func(), bool) { return r.borrowTransport(job.ctx, job.path) })
					body, err = job.work(context.WithValue(job.ctx, dnsTransportBudgetKey{}, borrow))
				} else {
					// Cancellation can win just after dispatch reserves a slot but
					// before its worker starts. No exchange occurred in that case.
					if errors.Is(err, context.DeadlineExceeded) {
						r.mu.Lock()
						r.queueTimeouts++
						r.mu.Unlock()
					}
					err = errDNSQueued
				}
				if err == nil && job.ctx.Err() != nil {
					body, err = nil, job.ctx.Err()
				}
				r.complete(job, body, err)
			}()
			started = true
			break
		}
		if !started {
			return
		}
	}
}

func (r *dnsRequests) cancelQueued(job *dnsJob) {
	r.mu.Lock()
	if r.jobs[job.key] != job || job.active {
		r.mu.Unlock()
		return
	}
	r.removeQueued(job)
	if errors.Is(job.ctx.Err(), context.DeadlineExceeded) {
		r.queueTimeouts++
	}
	r.mu.Unlock()
	r.deliver(job, nil, errDNSQueued)
}

// Detach a stale queue in one pass. Delivery runs after the route writer
// unlocks; canceling thousands of contexts here would spawn a callback
// goroutine per queued leader. A racing active job validates its own epoch.
func (r *dnsRequests) retireQueuedPath(path string) func() {
	r.mu.Lock()
	p := r.paths[path]
	if p == nil || len(p.queue) == 0 {
		r.mu.Unlock()
		return nil
	}
	jobs := p.queue
	p.queue = nil
	for _, job := range jobs {
		delete(r.jobs, job.key)
	}
	r.queued -= int64(len(jobs))
	r.mu.Unlock()
	return func() {
		for _, job := range jobs {
			r.deliver(job, nil, errDNSQueued)
		}
	}
}

func (r *dnsRequests) removeQueued(job *dnsJob) {
	delete(r.jobs, job.key)
	job.completed = true
	p := r.paths[job.path]
	for i, entry := range p.queue {
		if entry == job {
			copy(p.queue[i:], p.queue[i+1:])
			p.queue[len(p.queue)-1] = nil
			p.queue = p.queue[:len(p.queue)-1]
			break
		}
	}
	r.queued--
}

func (r *dnsRequests) complete(job *dnsJob, body []byte, err error) {
	r.mu.Lock()
	if r.jobs[job.key] == job {
		delete(r.jobs, job.key)
	}
	job.completed = true
	r.mu.Unlock()
	r.deliver(job, body, err)
}

func (r *dnsRequests) deliver(job *dnsJob, body []byte, err error) {
	r.mu.Lock()
	job.completed = true
	recipients := job.recipients
	job.recipients = nil
	for _, recipient := range recipients {
		r.unlinkRecipient(recipient)
	}
	r.mu.Unlock()
	if job.stop != nil {
		job.stop()
	}
	job.cancel()
	if job.stopCore != nil {
		job.stopCore()
	}
	if err != nil {
		body = servfail(job.query)
	}
	// Keep the memory charge while sending responses. Each callback receives
	// its own bytes; transaction IDs and TCP buffers can never alias.
	for _, recipient := range recipients {
		response := append([]byte(nil), body...)
		if len(response) >= 2 {
			copy(response[:2], recipient.id[:])
		}
		if cause := recipient.ctx.Err(); cause != nil {
			response = servfail(job.query)
			if len(response) >= 2 {
				copy(response[:2], recipient.id[:])
			}
			recipient.done(response, canceledDNSRecipient{cause})
		} else {
			recipient.done(response, err)
		}
	}
	r.mu.Lock()
	p := r.paths[job.path]
	r.pending -= job.pending
	p.pending -= job.pending
	charge := job.pending
	if job.active {
		charge += dnsRequestMemory
		r.active--
		r.executing -= dnsRequestMemory
		p.executing -= dnsRequestMemory
	}
	r.used -= charge
	p.used -= charge
	r.recipients -= int64(len(recipients))
	r.dispatch()
	r.mu.Unlock()
	r.owner.workers.Done()
}

func (r *dnsRequests) close() {
	r.mu.Lock()
	r.closed = true
	var queued []*dnsJob
	var active []*dnsJob
	for _, job := range r.jobs {
		if !job.active {
			r.removeQueued(job)
			queued = append(queued, job)
		} else {
			active = append(active, job)
		}
	}
	r.mu.Unlock()
	for _, job := range active {
		job.cancel()
	}
	for _, job := range queued {
		r.deliver(job, nil, errDNSQueued)
	}
}

func (r *dnsRequests) stats() map[string]uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return map[string]uint64{"active_upstream": uint64(r.active + r.hedged), "queued_upstream": uint64(r.queued), "waiting_shared": uint64(max(int64(0), r.recipients-r.active-r.queued)), "pending_query_bytes": uint64(r.pending), "dns_work_bytes": uint64(r.used), "dns_admission_rejected": r.rejected, "dns_queue_timeouts": r.queueTimeouts}
}
