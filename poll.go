package hostmonitor

// One poll of one target/group: collect -> compare with the saved state -> deliver -> commit.
// State and cursors move forward only after the sink accepted the batch, so a failed delivery is
// collected again next time instead of being lost. Failure codes and their messages live here too.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

func (r *Runner) poll(ctx context.Context, t *task) (err error) {
	start := time.Now()
	r.polls.Add(1)
	defer func() {
		if p := recover(); p != nil {
			err = failure("collector_panic", fmt.Errorf("collector panic: %v", p))
		}
		if err != nil && ctx.Err() == nil { // shutdown is not a failure
			r.recordFailure(ctx, t, err, time.Since(start))
		}
	}()
	if t.ignored {
		return r.pollIgnored(ctx, t, start)
	}
	if limit := r.config.Limits.MaxHeapBytes; limit > 0 {
		var mem runtime.MemStats
		runtime.ReadMemStats(&mem)
		if mem.HeapAlloc > limit {
			return failure("memory_pressure", errors.New("go heap above max_heap_bytes"))
		}
	}
	r.mu.Lock()
	previous := r.states[t.key]
	r.mu.Unlock()
	child, cancel := context.WithTimeout(ctx, time.Duration(t.schedule.Timeout))
	defer cancel()

	result, err := r.collectors[t.group].Collect(child, Request{Target: t.target, Group: t.group, Cursor: append(json.RawMessage(nil), previous.Cursor...),
		MaxRecords: r.config.Limits.MaxRecords, MaxOutputBytes: r.config.Limits.MaxOutputBytes, Interval: time.Duration(t.schedule.Interval)})
	switch {
	case errors.Is(child.Err(), context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded):
		return failure("collection_timeout", cmpErr(err, child.Err()))
	case errors.Is(err, ErrVCenterManaged) || errors.Is(err, ErrVCenterPending):
		r.recordLeftToVCenter(t, start, err)
		return nil
	case err != nil:
		return err // classified in recordFailure
	}
	next, records, changes, err := prepareState(previous, result, t.schedule.ChangesOnly, r.config.Limits.MaxRecords)
	if err != nil {
		return failure("invalid_result", err)
	}
	commit, err := r.reserve(t.key, previous, next)
	if err != nil {
		return err
	}
	delivered := false
	defer func() { commit(delivered) }()

	batch := r.batch(t, start)
	batch.Records, batch.Changes = records, changes
	batch.Health = Health{Status: "ok", DurationMS: time.Since(start).Milliseconds(), Partial: result.Partial}
	if result.Partial {
		batch.Health.Status = "partial"
	}
	if encoded, err := json.Marshal(batch); err != nil || len(encoded) > r.config.Limits.MaxBatchBytes {
		return failure("batch_limit", errors.New("batch exceeds max_batch_bytes"))
	}
	if err := r.writeBatch(child, batch); err != nil {
		return failure("delivery_failed", err)
	}
	if err := child.Err(); err != nil {
		return failure("delivery_timeout", err)
	}
	delivered = true
	r.mu.Lock()
	status := r.statuses[t.key]
	r.statuses[t.key] = TaskStatus{TargetID: t.target.ID, Group: t.group, LastAttempt: start, LastSuccess: time.Now(), NextPoll: status.NextPoll,
		LastDurationMS: time.Since(start).Milliseconds(), LastRecords: len(records)}
	r.mu.Unlock()
	return nil
}

// ErrVCenterManaged ends the poll of an ESXi host a monitored vCenter lists: that vCenter collects
// it, so the host is not signed in to. ErrVCenterPending ends it while a target that may be its
// vCenter has not reported yet. Neither sends a batch or counts as a failure.
var (
	ErrVCenterManaged = errors.New("the ESXi host is collected through its vCenter")
	ErrVCenterPending = errors.New("waiting for a vCenter's inventory")
)

// recordLeftToVCenter keeps the informational status of a poll that ErrVCenterManaged or
// ErrVCenterPending ended, and logs it when it changes.
func (r *Runner) recordLeftToVCenter(t *task, start time.Time, err error) {
	code := "vcenter_managed"
	if errors.Is(err, ErrVCenterPending) {
		code = "vcenter_pending"
	}
	r.mu.Lock()
	status := r.statuses[t.key]
	changed := status.Code != code
	r.statuses[t.key] = TaskStatus{TargetID: t.target.ID, Group: t.group, LastAttempt: start, LastSuccess: status.LastSuccess, NextPoll: status.NextPoll,
		LastDurationMS: time.Since(start).Milliseconds(), Code: code, Message: FailureMessage(code)}
	r.mu.Unlock()
	if changed {
		r.logger.Info("collection left to vCenter", "target_id", t.target.ID, "group", t.group, "code", code)
	}
}

// pollIgnored reports an excluded target as "ignored". Nothing is collected and no credential is used.
func (r *Runner) pollIgnored(ctx context.Context, t *task, start time.Time) error {
	child, cancel := context.WithTimeout(ctx, time.Duration(t.schedule.Timeout))
	defer cancel()
	b := r.batch(t, start)
	b.Health = Health{Status: "ignored", Code: "user_excluded", Message: FailureMessage("user_excluded")}
	if err := r.writeBatch(child, b); err != nil {
		return failure("delivery_failed", err)
	}
	r.mu.Lock()
	r.statuses[t.key] = TaskStatus{TargetID: t.target.ID, Group: t.group, LastAttempt: start, LastSuccess: time.Now(), NextPoll: r.statuses[t.key].NextPoll,
		LastDurationMS: time.Since(start).Milliseconds(), Excluded: true}
	r.mu.Unlock()
	return nil
}

func cmpErr(errs ...error) error {
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

// recordFailure updates the task status, logs once and sends a "failed" health batch so the
// backend sees the outage, not just missing data.
func (r *Runner) recordFailure(ctx context.Context, t *task, err error, took time.Duration) {
	r.failures.Add(1)
	classified := ClassifyCollectionError(err)
	r.mu.Lock()
	status := r.statuses[t.key]
	status.LastAttempt, status.LastDurationMS = time.Now(), took.Milliseconds()
	status.ConsecutiveFailures++
	status.Code, status.Message = classified.Code, classified.Message
	r.statuses[t.key] = status
	r.mu.Unlock()
	cause := ""
	if err != nil {
		cause = err.Error()
		if len(cause) > 300 {
			cause = cause[:300]
		}
	}
	// The cause stays in the local log only; telemetry carries just the code.
	r.logger.Warn("host collection failed", "target_id", t.target.ID, "group", t.group, "code", status.Code, "failures", status.ConsecutiveFailures, "cause", cause)
	// A target that exists only because a vCenter reported the VM ships nothing until its guest is
	// collected, so an unreachable guest stays VMware-only rather than a failed device.
	if t.target.Labels[OriginLabel] == OriginVCenterVM {
		return
	}
	b := r.batch(t, time.Now())
	b.Health = Health{Status: "failed", Code: status.Code, Message: status.Message, ConsecutiveFailures: status.ConsecutiveFailures, DurationMS: took.Milliseconds()}
	child, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	_ = r.writeBatch(child, b)
}

func (r *Runner) batch(t *task, at time.Time) Batch {
	var id [16]byte
	_, _ = rand.Read(id[:])
	return Batch{SchemaVersion: SchemaVersion, ID: hex.EncodeToString(id[:]), ObservedAt: at.UTC(), CollectorID: r.config.CollectorID, Group: t.group,
		Target: TargetIdentity{ID: t.target.ID, Class: t.target.Class, Address: t.target.Address, OS: t.target.OS, Transport: t.target.Transport, Labels: t.target.Labels, Resource: t.target.Resource}}
}

// writeBatch keeps a panicking sink from taking a worker down.
func (r *Runner) writeBatch(ctx context.Context, b Batch) (err error) {
	defer func() {
		if recover() != nil {
			err = errors.New("sink_panic")
		}
	}()
	return r.sink.Write(ctx, b)
}

// CollectionError is a failure with an operator-safe message for health batches. Cause stays
// available to errors.Is/As but never reaches telemetry or Error().
type CollectionError struct {
	Code    string
	Message string
	Cause   error
}

func failure(code string, cause error) error { return &CollectionError{Code: code, Cause: cause} }

func (e *CollectionError) Error() string {
	if e == nil {
		return FailureMessage("collection_failed")
	}
	if e.Message != "" {
		return e.Message
	}
	return FailureMessage(e.Code)
}

func (e *CollectionError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Cause
}

var failureMessages = map[string]string{
	"permission_denied":       "Permission denied; this monitoring group requires additional read access.",
	"credential_check_failed": "Credential validation failed; check the configured credential reference and account.",
	"credentials_unavailable": "Credential validation failed; check the configured credential reference and account.",
	"user_excluded":           "The device is excluded from monitoring (exclude_devices).",
	"vcenter_managed":         "A monitored vCenter manages this ESXi host; it is collected through that vCenter.",
	"vcenter_pending":         "Waiting for a monitored vCenter's inventory before signing in to this ESXi host.",
	"winrm_untrusted_host":    "WinRM over HTTP needs this address in the probe's TrustedHosts list (or use HTTPS).",
	"unreachable":             "The device or monitoring service could not be reached.",
	"dns_failed":              "The device hostname could not be resolved.",
	"trust_failed":            "The server certificate or SSH host key could not be verified.",
	"unsupported":             "This platform or collection method is unsupported.",
	"dependency_missing":      "A required OS tool, module or executor is missing.",
	"collection_timeout":      "Collection exceeded its timeout; credential validity is unknown.",
	"memory_pressure":         "Collection was deferred because the Go heap exceeded its configured limit.",
	"state_capacity":          "The change-state budget is full; increase the budget or reduce the monitored inventory.",
	"batch_limit":             "The collected batch exceeds its configured output limit.",
	"invalid_result":          "The collector returned invalid or duplicate records.",
	"delivery_failed":         "Collected data could not be accepted by the output destination.",
	"delivery_timeout":        "Collected data could not be accepted by the output destination.",
	"collector_panic":         "The collector failed internally.",
}

func FailureMessage(code string) string {
	if message, ok := failureMessages[code]; ok {
		return message
	}
	return "Collection failed; inspect device connectivity, permissions and required dependencies."
}

// ClassifyCollectionError gives any error a health code. Typed errors keep their code; others are
// recognised from their type or text (scripts report OS errors as text).
func ClassifyCollectionError(err error) *CollectionError {
	var typed *CollectionError
	if errors.As(err, &typed) && typed != nil {
		classified := *typed
		classified.Message = safeStatusText(classified.Error())
		return &classified
	}
	code := "collection_failed"
	if err == nil {
		return &CollectionError{Code: code, Message: FailureMessage(code)}
	}
	text := strings.ToLower(err.Error())
	has := func(words ...string) bool {
		for _, w := range words {
			if strings.Contains(text, w) {
				return true
			}
		}
		return false
	}
	var dns *net.DNSError
	var command *exec.Error
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		code = "collection_timeout"
	case errors.As(err, &dns):
		code = "dns_failed"
	case errors.Is(err, os.ErrPermission) || has("access denied", "access is denied", "unauthorized", "permission denied", "elevated status"):
		code = "permission_denied"
	case errors.As(err, &command) || has("executable file not found", "requires an executor"):
		code = "dependency_missing"
	case has("unsupported", "not implemented"):
		code = "unsupported"
	case has("credentials unavailable", "credential resolution"):
		code = "credentials_unavailable"
	}
	return &CollectionError{Code: code, Message: FailureMessage(code), Cause: err}
}

// safeStatusText strips control characters and caps length before text reaches health batches.
func safeStatusText(value string) string {
	value = strings.Map(func(r rune) rune {
		if r < 32 || r == 127 {
			return ' '
		}
		return r
	}, value)
	if len(value) > 512 {
		value = value[:512]
	}
	return value
}
