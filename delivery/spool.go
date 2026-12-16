package delivery

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	mathrand "math/rand/v2"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	hostmonitor "github.com/Ceburu-Systems-Inc/ceburu-host-monitor"
)

// SpoolLimits bound the disk queue. Like the OTel Collector's file queue and Fluent Bit's
// storage.total_limit_size, a full queue drops its oldest batches so the agent never stops.
type SpoolLimits struct {
	MaxBytes      int64         // disk cap; the oldest batches are dropped to admit new ones
	MaxFiles      int           // batch-count cap, dropped the same way
	MaxAge        time.Duration // optional: batches older than this are dropped; 0 keeps them
	RetryMin      time.Duration // first retry delay after a failed send
	RetryMax      time.Duration // the exponential backoff stops growing here; retries never stop
	MaxBatchBytes int
	// Batching, as in the OTel batch processor: queued batches are combined into one request (up to
	// the sender's max_items and byte limits). A request goes out once BatchSize items are queued,
	// or BatchTimeout after the oldest queued batch arrived. BatchTimeout 0 sends immediately.
	BatchSize    int
	BatchTimeout time.Duration
}

// SpoolLimitsFor maps a config's output block onto spool limits.
func SpoolLimitsFor(c hostmonitor.Config) SpoolLimits {
	o := c.Output
	return SpoolLimits{MaxBytes: o.SpoolMaxBytes, MaxFiles: 100000, RetryMin: time.Duration(o.RetryInitial), RetryMax: time.Duration(o.RetryMax),
		MaxBatchBytes: c.Limits.MaxBatchBytes, BatchSize: o.SendBatchSize, BatchTimeout: time.Duration(o.BatchTimeout)}
}

// SpoolStats are cumulative since the spool was opened; the agent reports them as self-health.
type SpoolStats struct {
	Files      int       `json:"files"`
	Bytes      int64     `json:"bytes"`
	Oldest     time.Time `json:"oldest,omitzero"`
	Sent       uint64    `json:"sent"`
	Dropped    uint64    `json:"dropped"`     // oldest batches evicted by MaxBytes, MaxFiles or MaxAge
	Rejected   uint64    `json:"rejected"`    // refused permanently by the receiver; not retried
	Corrupt    uint64    `json:"corrupt"`     // unreadable spool files removed
	SendErrors uint64    `json:"send_errors"` // failed attempts that will be retried
	LastError  string    `json:"last_error,omitempty"`
}

type spoolEntry struct {
	name string
	size int64
	at   time.Time
}

type Spool struct {
	mu         sync.Mutex
	dir        string
	limits     SpoolLimits
	downstream hostmonitor.Sink
	entries    []spoolEntry // oldest first
	bytes      int64
	sending    map[string]bool // entries the drain loop is sending; eviction skips them
	stats      SpoolStats
	wake       chan struct{}
	running    bool
}

func NewSpool(dir string, l SpoolLimits, downstream hostmonitor.Sink) (*Spool, error) {
	var err error
	l.MaxBatchBytes, err = batchLimit(l.MaxBatchBytes)
	if err != nil {
		return nil, err
	}
	if dir == "" || downstream == nil || l.MaxBytes < int64(l.MaxBatchBytes) || l.MaxBytes > 1<<40 || l.MaxFiles < 1 || l.MaxFiles > 100000 || l.MaxAge < 0 || l.MaxAge > 365*24*time.Hour || l.RetryMin < time.Millisecond || l.RetryMax < l.RetryMin || l.RetryMax > time.Hour || l.BatchSize < 0 || l.BatchTimeout < 0 || l.BatchTimeout > time.Minute {
		return nil, errors.New("invalid spool directory, downstream, capacity, age, or retry limits")
	}
	if dir, err = filepath.Abs(dir); err != nil {
		return nil, err
	}
	if err = rejectSymlinks(dir); err != nil {
		return nil, err
	}
	if err = os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	s := &Spool{dir: dir, limits: l, downstream: downstream, sending: map[string]bool{}, wake: make(chan struct{}, 1)}
	files, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, de := range files {
		name := de.Name()
		info, e := de.Info()
		switch {
		case spoolTempName.MatchString(name) || strings.HasSuffix(name, ".json.blocked"):
			_ = os.Remove(filepath.Join(dir, name)) // crash leftovers, and repair markers from older versions
		case e != nil || !strings.HasSuffix(name, ".json") || !info.Mode().IsRegular():
			slog.Warn("telemetry spool ignores unexpected entry", "name", name)
		case info.Size() <= 0 || info.Size() > int64(l.MaxBatchBytes):
			s.stats.Corrupt++
			_ = os.Remove(filepath.Join(dir, name))
		default:
			s.entries = append(s.entries, spoolEntry{name: name, size: info.Size(), at: info.ModTime()})
			s.bytes += info.Size()
		}
	}
	sort.Slice(s.entries, func(i, j int) bool {
		if s.entries[i].at.Equal(s.entries[j].at) {
			return s.entries[i].name < s.entries[j].name
		}
		return s.entries[i].at.Before(s.entries[j].at)
	})
	s.mu.Lock()
	s.evict(0)
	s.mu.Unlock()
	return s, nil
}

// Write acknowledges only after an atomic, synced disk commit. When the spool is full it makes
// room by dropping the oldest batches, counted in Pending().Dropped.
func (s *Spool) Write(ctx context.Context, b hostmonitor.Batch) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	data, err := encodeBatch(b, s.limits.MaxBatchBytes)
	if err != nil {
		return err
	}
	if validator, ok := s.downstream.(interface {
		ValidateBatch(context.Context, hostmonitor.Batch) error
	}); ok {
		if err = validator.ValidateBatch(ctx, b); err != nil {
			return err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err = ctx.Err(); err != nil {
		return err
	}
	if !s.evict(int64(len(data))) {
		return ErrCapacity // only the batch being sent is left and the new one still does not fit
	}
	if err = rejectSymlinks(s.dir); err != nil {
		return err
	}
	var random [16]byte
	if _, err = rand.Read(random[:]); err != nil {
		return err
	}
	name := fmt.Sprintf("%020d-%s.json", time.Now().UnixNano(), hex.EncodeToString(random[:]))
	temp := filepath.Join(s.dir, "."+name+".tmp")
	if err = writeSynced(temp, data); err != nil {
		_ = os.Remove(temp)
		return err
	}
	if err = os.Rename(temp, filepath.Join(s.dir, name)); err != nil {
		_ = os.Remove(temp)
		return err
	}
	s.entries = append(s.entries, spoolEntry{name: name, size: int64(len(data)), at: time.Now()})
	s.bytes += int64(len(data))
	if err = syncDir(s.dir); err != nil {
		return err
	}
	select {
	case s.wake <- struct{}{}:
	default:
	}
	return nil
}

func writeSynced(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	return errors.Join(err, f.Close())
}

// evict drops expired batches, then the oldest ones until `incoming` more bytes and one more file
// fit. It never touches the batch being sent. Called with s.mu held.
func (s *Spool) evict(incoming int64) bool {
	fits := func() bool {
		files := len(s.entries)
		if incoming > 0 {
			files++
		}
		return files <= s.limits.MaxFiles && s.bytes+incoming <= s.limits.MaxBytes
	}
	for i := 0; i < len(s.entries); {
		expired := s.limits.MaxAge > 0 && time.Since(s.entries[i].at) > s.limits.MaxAge
		switch {
		case s.sending[s.entries[i].name]:
			i++
		case expired || !fits():
			s.removeAt(i)
			s.stats.Dropped++
			reason := "max_bytes"
			if expired {
				reason = "max_age"
			}
			slog.Warn("telemetry spool dropped its oldest batch", "reason", reason, "dropped_total", s.stats.Dropped)
		default:
			return true // oldest first: everything after this is newer, and the new batch fits
		}
	}
	return fits()
}

// removeAt deletes one entry's file; a file that cannot be deleted is forgotten anyway, so a
// locked file costs one duplicate after restart rather than a stuck queue. Called with s.mu held.
func (s *Spool) removeAt(i int) {
	if err := os.Remove(filepath.Join(s.dir, s.entries[i].name)); err != nil && !errors.Is(err, os.ErrNotExist) {
		slog.Warn("telemetry spool could not delete a batch file", "error", err)
	}
	s.bytes -= s.entries[i].size
	s.entries = append(s.entries[:i], s.entries[i+1:]...)
}

// finish removes the sent (or refused) entry if eviction has not already taken it.
func (s *Spool) finish(name string, counter *uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.sending, name)
	for i, entry := range s.entries {
		if entry.name == name {
			s.removeAt(i)
			break
		}
	}
	*counter++
	_ = syncDir(s.dir)
}

func (s *Spool) Pending() SpoolStats {
	s.mu.Lock()
	defer s.mu.Unlock()
	stats := s.stats
	stats.Files, stats.Bytes = len(s.entries), s.bytes
	if len(s.entries) > 0 {
		stats.Oldest = s.entries[0].at
	}
	return stats
}

func (s *Spool) read(entry spoolEntry) (hostmonitor.Batch, []byte, error) {
	var b hostmonitor.Batch
	path := filepath.Join(s.dir, entry.name)
	if err := rejectSymlinks(path); err != nil {
		return b, nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return b, nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, int64(s.limits.MaxBatchBytes)+1))
	if err != nil {
		return b, nil, err
	}
	if len(data) > s.limits.MaxBatchBytes {
		return b, nil, errors.New("spool batch exceeds byte limit")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err = decoder.Decode(&b); err != nil {
		return b, nil, fmt.Errorf("corrupt spool file %s: %w", entry.name, err)
	}
	if err = decoder.Decode(new(any)); !errors.Is(err, io.EOF) || b.ID == "" {
		return b, nil, fmt.Errorf("corrupt spool file %s: invalid batch", entry.name)
	}
	return b, data, nil
}

// queued is a spool entry read back for sending.
type queued struct {
	entry spoolEntry
	batch hostmonitor.Batch
	raw   []byte
}

// Run drains the queue oldest first until ctx ends. Failed sends retry forever with exponential
// backoff and jitter, capped at RetryMax and stretched by Retry-After, so a backlog drains on its
// own when the receiver returns. Run one loop per spool directory.
func (s *Spool) Run(ctx context.Context) error {
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New("spool drain already running")
	}
	s.running = true
	s.mu.Unlock()
	defer func() { s.mu.Lock(); s.running, s.sending = false, map[string]bool{}; s.mu.Unlock() }()
	backoff := s.limits.RetryMin
	cache := map[string]queued{} // entries already read while waiting for a batch to fill
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		group, wait := s.nextGroup(cache)
		if len(group) == 0 {
			if err := s.sleep(ctx, wait, true); err != nil {
				return err
			}
			continue
		}
		err := s.send(ctx, group)
		for _, q := range group {
			delete(cache, q.entry.name)
		}
		if err == nil {
			backoff = s.limits.RetryMin
			continue
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		s.mu.Lock()
		for _, q := range group {
			delete(s.sending, q.entry.name)
		}
		s.stats.SendErrors++
		s.stats.LastError = safeError(err)
		s.mu.Unlock()
		delay := backoff/2 + time.Duration(mathrand.Int64N(int64(backoff/2)+1))
		var status *HTTPError
		if errors.As(err, &status) && status.RetryAfter > delay {
			delay = status.RetryAfter
		}
		if err = s.sleep(ctx, min(delay, s.limits.RetryMax), false); err != nil {
			return err
		}
		backoff = min(backoff*2, s.limits.RetryMax)
	}
}

// nextGroup picks the oldest queued batches for one request and marks them as sending. It returns
// none, with how long to wait, while the queue is empty or a batch is still filling.
func (s *Spool) nextGroup(cache map[string]queued) ([]queued, time.Duration) {
	s.mu.Lock()
	s.evict(0) // apply MaxAge while the receiver is down
	pending := append([]spoolEntry(nil), s.entries[:min(len(s.entries), 1000)]...)
	s.mu.Unlock()
	names := map[string]bool{}
	for _, entry := range pending {
		names[entry.name] = true
	}
	for name := range cache {
		if !names[name] {
			delete(cache, name) // evicted while it waited
		}
	}
	sender, batching := s.downstream.(*HTTP)
	var group []queued
	items := 0
	for _, entry := range pending {
		q, ok := cache[entry.name]
		if !ok {
			b, raw, err := s.read(entry)
			if err != nil {
				slog.Warn("telemetry spool removed an unreadable batch", "error", err)
				s.finish(entry.name, &s.stats.Corrupt)
				continue
			}
			q = queued{entry, b, raw}
			cache[entry.name] = q
		}
		group = append(group, q)
		items += max(1, len(q.batch.Records)+len(q.batch.Changes))
		if !batching || items >= max(1, s.limits.BatchSize) || items >= sender.config.MaxItems {
			break
		}
	}
	if len(group) == 0 {
		return nil, -1 // wait for a write
	}
	if batching && items < s.limits.BatchSize && s.limits.BatchTimeout > 0 {
		if age := time.Since(group[0].entry.at); age < s.limits.BatchTimeout {
			return nil, s.limits.BatchTimeout - age // let the batch fill
		}
	}
	s.mu.Lock()
	for _, q := range group {
		s.sending[q.entry.name] = true
	}
	s.mu.Unlock()
	return group, 0
}

// send delivers a group, halving it while it is too big for one request. A permanent refusal of a
// combined request is retried batch by batch, so only the refused batch is dropped.
func (s *Spool) send(ctx context.Context, group []queued) error {
	if len(group) > 1 {
		sender := s.downstream.(*HTTP)
		batches, raws := make([]hostmonitor.Batch, len(group)), make([][]byte, len(group))
		for i, q := range group {
			batches[i], raws[i] = q.batch, q.raw
		}
		err := sender.exportMany(ctx, batches, raws)
		var permanent *PermanentError
		switch {
		case err == nil:
			for _, q := range group {
				s.finish(q.entry.name, &s.stats.Sent)
			}
			return nil
		case errors.Is(err, errDoesNotFit):
			half := len(group) / 2
			if err = s.send(ctx, group[:half]); err != nil {
				return err
			}
			return s.send(ctx, group[half:])
		case !errors.As(err, &permanent):
			return err
		}
		for _, q := range group {
			if err = s.send(ctx, []queued{q}); err != nil {
				return err
			}
		}
		return nil
	}
	q := group[0]
	var err error
	if raw, ok := s.downstream.(interface {
		writeJSON(context.Context, []byte) error
	}); ok {
		err = raw.writeJSON(ctx, q.raw)
	} else {
		err = s.downstream.Write(ctx, q.batch)
	}
	var permanent *PermanentError
	switch {
	case err == nil:
		s.finish(q.entry.name, &s.stats.Sent)
	case ctx.Err() == nil && errors.As(err, &permanent):
		// Retrying a refused or partially accepted request would never succeed (OTLP spec);
		// drop it, count it and keep draining.
		slog.Warn("telemetry receiver refused a batch; dropped", "code", permanent.Code, "status", permanent.StatusCode)
		s.finish(q.entry.name, &s.stats.Rejected)
	default:
		return err
	}
	return nil
}

// sleep waits d (negative: forever) or until ctx ends; a new write ends it early only when wakeable,
// so writes during an outage do not cut the retry backoff short.
func (s *Spool) sleep(ctx context.Context, d time.Duration, wakeable bool) error {
	var timer <-chan time.Time
	var written <-chan struct{}
	if wakeable {
		written = s.wake
	}
	if d >= 0 {
		t := time.NewTimer(d)
		defer t.Stop()
		timer = t.C
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-written:
	case <-timer:
	}
	return nil
}

// safeError keeps receiver text out of status: only our own error strings, bounded.
func safeError(err error) string {
	var status *HTTPError
	if errors.As(err, &status) {
		return status.Error()
	}
	text := err.Error()
	if len(text) > 200 {
		text = text[:200]
	}
	return text
}

func syncDir(path string) error {
	// Windows file Sync flushes payload; directory handles do not support fsync.
	if runtime.GOOS == "windows" {
		return nil
	}
	d, err := os.Open(path)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

var spoolTempName = regexp.MustCompile(`^\.[0-9]{20}-[0-9a-f]{32}\.json\.tmp$`)

// Output is where a runner's batches go, as a config's output block describes.
type Output struct {
	Sink  hostmonitor.Sink
	Stats func() any                      // the spool's or the file's counters, for self-health
	Flush func(ctx context.Context) error // waits until everything queued was sent (a file has nothing to wait for)
	Close func()                          // closes the file, or waits for the drain loop after ctx ends
}

// Open builds the output both the Host Agent and cmd/hostmonitor use: without an endpoint a
// rotating JSONL file at jsonlPath (32 MiB x 3); with one, HTTPS behind the disk queue in spoolDir,
// drained until ctx ends. The bearer token is read from output.token_env on every request, so a
// rotated token needs no restart.
func Open(ctx context.Context, cfg hostmonitor.Config, jsonlPath, spoolDir string, logger *slog.Logger) (*Output, error) {
	o := cfg.Output
	if o.Endpoint == "" {
		if o.Format != "json" {
			return nil, errors.New("OTLP output needs an endpoint")
		}
		file, err := NewJSONL(jsonlPath, 32<<20, 3)
		if err != nil {
			return nil, err
		}
		return &Output{Sink: file, Stats: func() any { return file.Stats() }, Flush: func(context.Context) error { return nil }, Close: func() { file.Close() }}, nil
	}
	var token func(context.Context) (string, error)
	if o.Token != "" {
		token = func(context.Context) (string, error) { return o.Token, nil }
	} else if o.TokenEnv != "" {
		token = func(context.Context) (string, error) {
			if v := os.Getenv(o.TokenEnv); v != "" {
				return v, nil
			}
			return "", errors.New("delivery token missing: " + o.TokenEnv + " is not set")
		}
	}
	sender, err := NewHTTP(HTTPConfig{URL: o.Endpoint, AllowHTTP: o.AllowHTTP, Gzip: o.Gzip, Format: o.Format, MaxItems: o.MaxItems,
		MaxPayloadBytes: o.MaxPayloadBytes, MaxWireBytes: o.MaxWireBytes, MaxResponseBytes: o.MaxResponseBytes, MaxInFlight: o.MaxInFlight,
		Timeout: time.Duration(o.Timeout), MaxBatchBytes: cfg.Limits.MaxBatchBytes, Token: token, Logger: logger,
		ConfigID: o.ConfigID, CollectorID: cfg.CollectorID, MetricsOnly: o.MetricsOnly})
	if err != nil {
		return nil, err
	}
	spool, err := NewSpool(spoolDir, SpoolLimitsFor(cfg), sender)
	if err != nil {
		return nil, err
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = spool.Run(ctx) // returns only when ctx ends; failures are retried and counted inside
	}()
	if o.ConfigID != "" {
		beat := make(chan struct{})
		go func() {
			defer close(beat)
			sender.runHeartbeat(ctx, time.Duration(o.HeartbeatInterval), sender.config.Logger)
		}()
		return &Output{Sink: spool, Stats: func() any { return spool.Pending() }, Flush: spool.Flush, Close: func() { <-done; <-beat }}, nil
	}
	return &Output{Sink: spool, Stats: func() any { return spool.Pending() }, Flush: spool.Flush, Close: func() { <-done }}, nil
}

// Flush waits until the queue is empty, for a one-shot run that should not exit with data queued.
func (s *Spool) Flush(ctx context.Context) error {
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for s.Pending().Files > 0 {
		select {
		case <-ctx.Done():
			return fmt.Errorf("%d batches still queued: %w", s.Pending().Files, ctx.Err())
		case <-ticker.C:
		}
	}
	return nil
}
