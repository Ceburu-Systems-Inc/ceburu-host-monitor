package hostmonitor

// The Runner turns a Config into tasks (one per target and group) and polls each on its own
// interval with a fixed worker pool. No goroutine is started per device.

import (
	"container/heap"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	mathrand "math/rand/v2"
	"sync"
	"sync/atomic"
	"time"
)

// TaskStatus is the latest outcome of one target/group, for the agent's monitor_status op.
type TaskStatus struct {
	TargetID            string    `json:"target_id"`
	Group               Group     `json:"group"`
	LastAttempt         time.Time `json:"last_attempt,omitzero"`
	LastSuccess         time.Time `json:"last_success,omitzero"`
	NextPoll            time.Time `json:"next_poll,omitzero"`
	LastDurationMS      int64     `json:"last_duration_ms"`
	LastRecords         int       `json:"last_records"` // rows sent by the last successful poll
	ConsecutiveFailures int       `json:"consecutive_failures"`
	Excluded            bool      `json:"excluded,omitempty"` // kept out of monitoring by exclude_devices; polls only report "ignored"
	Code                string    `json:"code,omitempty"`     // why the last poll failed or collected nothing
	Message             string    `json:"message,omitempty"`
}

// Summary is the runner's self-health in one line.
type Summary struct {
	Tasks    int    `json:"tasks"`
	Failing  int    `json:"failing"`  // tasks whose last poll failed
	Polls    uint64 `json:"polls"`    // since start
	Failures uint64 `json:"failures"` // since start
}

type task struct {
	key       string // stable across restarts: hash of target and group, keys the saved state
	target    Target
	group     Group
	schedule  Schedule
	next      time.Time
	index     int // position in its protocol queue; -1 while running
	running   bool
	triggered bool // poll again as soon as the running poll ends
	ignored   bool // the target is excluded: the poll reports "ignored" and collects nothing
}

type Runner struct {
	config     Config
	collectors map[Group]Collector
	sink       Sink
	logger     *slog.Logger
	tasks      []*task
	byKey      map[string]*task
	triggers   chan string
	running    atomic.Bool
	polls      atomic.Uint64
	failures   atomic.Uint64

	mu              sync.Mutex // guards everything below
	saveMu          sync.Mutex // one state save at a time
	states          map[string]taskState
	statuses        map[string]TaskStatus
	entryCount      int
	stateBytes      int64
	reservedEntries int
	reservedBytes   int64
}

type Option func(*Runner)

func WithLogger(l *slog.Logger) Option {
	return func(r *Runner) {
		if l != nil {
			r.logger = l
		}
	}
}

// New validates the config, builds the tasks and loads saved state. Nothing runs until Run. On a
// vCenter Server appliance it monitors the appliance as WithLocalVCenter describes.
func New(c Config, collectors map[Group]Collector, sink Sink, options ...Option) (*Runner, error) {
	c, err := deepCopy(c) // the caller may keep editing its Config
	if err != nil {
		return nil, err
	}
	c = c.WithLocalVCenter()
	if err := c.Validate(); err != nil {
		return nil, err
	}
	if sink == nil {
		return nil, errors.New("sink required")
	}
	r := &Runner{config: c, collectors: map[Group]Collector{}, sink: sink, logger: slog.Default(), byKey: map[string]*task{},
		states: map[string]taskState{}, statuses: map[string]TaskStatus{}, triggers: make(chan string, 1024)}
	for g, collector := range collectors {
		if collector != nil {
			r.collectors[g] = collector
		}
	}
	for _, option := range options {
		option(r)
	}
	for _, target := range c.Targets {
		target = c.Bind(target)
		if c.Excluded(target) {
			// One task per excluded target keeps reporting its status, so it stays listed as ignored.
			t := &task{key: taskKey(target, System), target: target, group: System, schedule: c.Schedules[System], index: -1, ignored: true}
			r.tasks = append(r.tasks, t)
			r.byKey[t.key] = t
			r.statuses[t.key] = TaskStatus{TargetID: target.ID, Group: System, Excluded: true}
			continue
		}
		for _, g := range c.targetGroups(target) {
			if r.collectors[g] == nil {
				return nil, fmt.Errorf("collector missing for %s", g)
			}
			schedule := c.Schedules[g]
			if d, ok := target.Intervals[g]; ok {
				schedule.Interval = d
			}
			t := &task{key: taskKey(target, g), target: target, group: g, schedule: schedule, index: -1}
			r.tasks = append(r.tasks, t)
			r.byKey[t.key] = t
			r.statuses[t.key] = TaskStatus{TargetID: target.ID, Group: g}
		}
	}
	return r, r.loadState()
}

func deepCopy(c Config) (Config, error) {
	data, err := json.Marshal(c)
	if err == nil {
		err = json.Unmarshal(data, &c)
	}
	return c, err
}

// taskKey ignores disabled_groups, so pausing and resuming a group keeps its change baseline.
func taskKey(target Target, g Group) string {
	target.DisabledGroups = nil
	identity, _ := json.Marshal(struct {
		Target Target
		Group  Group
	}{target, g})
	sum := sha256.Sum256(identity)
	return hex.EncodeToString(sum[:])
}

func (r *Runner) Status() []TaskStatus {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]TaskStatus, 0, len(r.tasks))
	for _, t := range r.tasks {
		out = append(out, r.statuses[t.key])
	}
	return out
}

func (r *Runner) Summary() Summary {
	s := Summary{Tasks: len(r.tasks), Polls: r.polls.Load(), Failures: r.failures.Load()}
	for _, status := range r.Status() {
		if status.ConsecutiveFailures > 0 {
			s.Failing++
		}
	}
	return s
}

// Running stays true while a worker outlives a shutdown timeout.
func (r *Runner) Running() bool { return r.running.Load() }

// Trigger asks for an early poll; a running poll is not overlapped but repeated when it ends.
// False means an unknown task or a full trigger queue.
func (r *Runner) Trigger(targetID string, group Group) bool {
	for _, t := range r.tasks {
		if t.target.ID == targetID && t.group == group {
			select {
			case r.triggers <- t.key:
				return true
			default:
				return false
			}
		}
	}
	return false
}

// Run polls until ctx ends. The first poll of each task is spread over a few seconds so a probe
// with many targets does not open every connection at once.
func (r *Runner) Run(ctx context.Context) error { return r.run(ctx, false) }

// RunOnce polls every task once, immediately, and fails if any poll failed.
func (r *Runner) RunOnce(ctx context.Context) error { return r.run(ctx, true) }

func (r *Runner) run(ctx context.Context, once bool) (err error) {
	if !r.running.CompareAndSwap(false, true) {
		return errors.New("runner already active")
	}
	workerCtx, cancel := context.WithCancel(ctx)
	work := make(chan *task)
	done := make(chan finishedPoll, r.config.Limits.Workers)
	var workers sync.WaitGroup
	for range r.config.Limits.Workers {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for t := range work {
				done <- finishedPoll{t, r.poll(workerCtx, t)}
			}
		}()
	}
	defer func() {
		cancel()
		close(work)
		err = errors.Join(err, r.stopWorkers(&workers))
	}()

	queues := r.queue(once)
	active := map[string]int{} // running polls per protocol
	inflight, completed, failed := 0, 0, 0
	save := time.NewTicker(time.Duration(r.config.StateSaveInterval))
	defer save.Stop()
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	for {
		if once && completed == len(r.tasks) {
			if failed > 0 {
				return errors.New("one or more collections failed; inspect Status")
			}
			return nil
		}
		var send chan *task
		var wait <-chan time.Time
		next := r.nextDue(queues, active, inflight)
		if next != nil {
			if delay := time.Until(next.next); delay <= 0 {
				send = work
			} else {
				resetTimer(timer, delay)
				wait = timer.C
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case send <- next:
			heap.Pop(queues[next.target.Transport])
			next.running = true
			inflight++
			active[next.target.Transport]++
		case p := <-done:
			p.task.running = false
			inflight--
			active[p.task.target.Transport]--
			completed++
			if p.err != nil {
				failed++
			}
			if !once {
				r.reschedule(p.task, p.err != nil)
				heap.Push(queues[p.task.target.Transport], p.task)
			}
		case key := <-r.triggers:
			if t := r.byKey[key]; t != nil && !once {
				if t.running {
					t.triggered = true
				} else if t.index >= 0 {
					t.next = time.Now()
					heap.Fix(queues[t.target.Transport], t.index)
				}
			}
		case <-save.C:
			if err := r.saveState(); err != nil {
				r.logger.Error("state persistence failed", "code", "state_write_failed")
				return err
			}
		case <-wait:
		}
	}
}

type finishedPoll struct {
	task *task
	err  error
}

// queue puts every task in its protocol's queue, due now (once) or within its startup spread.
func (r *Runner) queue(once bool) map[string]*taskHeap {
	queues := map[string]*taskHeap{}
	now := time.Now()
	for _, t := range r.tasks {
		t.running, t.triggered, t.next = false, false, now
		if spread := min(time.Duration(t.schedule.Interval)/4, 10*time.Second); !once && spread > 0 {
			t.next = now.Add(time.Duration(mathrand.Int64N(int64(spread))))
		}
		if queues[t.target.Transport] == nil {
			queues[t.target.Transport] = &taskHeap{}
		}
		heap.Push(queues[t.target.Transport], t)
		r.mu.Lock()
		status := r.statuses[t.key]
		status.NextPoll = t.next
		r.statuses[t.key] = status
		r.mu.Unlock()
	}
	return queues
}

// nextDue looks at one queue head per protocol: a saturated protocol is skipped without scanning
// its waiting targets, and never blocks the others.
func (r *Runner) nextDue(queues map[string]*taskHeap, active map[string]int, inflight int) *task {
	if inflight >= r.config.Limits.Workers {
		return nil
	}
	var next *task
	for protocol, q := range queues {
		limit := r.config.Limits.ProtocolWorkers[protocol]
		if limit == 0 {
			limit = r.config.Limits.Workers
		}
		if len(*q) > 0 && active[protocol] < limit && (next == nil || (*q)[0].next.Before(next.next)) {
			next = (*q)[0]
		}
	}
	return next
}

// reschedule sets the next poll: one interval later, sooner after a failure (backoff from 2 s
// doubling up to the interval, with jitter), or now when a trigger arrived meanwhile.
func (r *Runner) reschedule(t *task, failed bool) {
	interval := time.Duration(t.schedule.Interval)
	r.mu.Lock()
	defer r.mu.Unlock()
	status := r.statuses[t.key]
	if failed {
		backoff := min(time.Second<<min(status.ConsecutiveFailures, 10), interval)
		interval = backoff + time.Duration(mathrand.Int64N(max(1, int64(backoff/5))))
	}
	t.next = time.Now().Add(interval)
	if t.triggered {
		t.next, t.triggered = time.Now(), false
	}
	status.NextPoll = t.next
	r.statuses[t.key] = status
}

// stopWorkers waits up to shutdown_timeout for running polls, then saves state.
func (r *Runner) stopWorkers(workers *sync.WaitGroup) error {
	finished := make(chan struct{})
	go func() { workers.Wait(); close(finished) }()
	select {
	case <-finished:
	case <-time.After(time.Duration(r.config.Limits.ShutdownTimeout)):
		go func() { <-finished; r.running.Store(false) }()
		return errors.New("collector ignored cancellation; shutdown timed out")
	}
	defer r.running.Store(false)
	return r.saveState()
}

func resetTimer(timer *time.Timer, d time.Duration) {
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
	timer.Reset(d)
}

// taskHeap orders one protocol's tasks by next poll time.
type taskHeap []*task

func (h taskHeap) Len() int           { return len(h) }
func (h taskHeap) Less(i, j int) bool { return h[i].next.Before(h[j].next) }
func (h taskHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i]; h[i].index = i; h[j].index = j }
func (h *taskHeap) Push(v any)        { t := v.(*task); t.index = len(*h); *h = append(*h, t) }
func (h *taskHeap) Pop() any {
	old := *h
	t := old[len(old)-1]
	old[len(old)-1] = nil
	*h = old[:len(old)-1]
	t.index = -1
	return t
}
