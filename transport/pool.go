package transport

import (
	"context"
	"errors"
	"sync"
	"time"

	hostmonitor "github.com/Ceburu-Systems-Inc/ceburu-host-monitor"
)

// A target may list several credential names. They are tried in turn, only when the failure is an
// authentication failure or the name has no secret on this machine; an unreachable host or a timeout
// is not the credential's fault and stops the walk, so a dead device never triggers a failed logon per
// credential. The name that worked is remembered per target and tried first next time. After every
// credential fails authentication the target is left alone for a growing period (5 minutes doubling to
// 6 hours) so a wrong pool cannot lock an account out by retrying every poll.

const (
	poolBackoffStart = 5 * time.Minute
	poolBackoffMax   = 6 * time.Hour
)

type poolState struct {
	resolving sync.Mutex // held while the first poll of a target is still finding a working credential
	winner    string
	fails     int
	until     time.Time
}

var credentialMemory = struct {
	sync.Mutex
	targets map[string]*poolState
	now     func() time.Time
}{targets: map[string]*poolState{}, now: time.Now}

func init() {
	hostmonitor.SaveCredentialNames = Winners
	hostmonitor.RestoreCredentialNames = RestoreWinners
}

// ErrCredentialMismatch is returned by an attempt for a credential that is not of the kind the target
// needs, such as an SNMP community offered to an SNMPv3 attempt. It is skipped like a name with no secret,
// not counted as a failed logon, so mixed credential lists work and nothing is locked out or backed off.
var ErrCredentialMismatch = errors.New("credential is not of the kind this target needs")

// ErrCredentialBackoff means every credential failed recently and the target is being left alone.
var ErrCredentialBackoff = &hostmonitor.CollectionError{Code: "credential_backoff", Cause: errors.New("all credentials failed recently; waiting before trying again")}

// Winners returns the working credential name per target, for saving in the state file.
func Winners() map[string]string {
	credentialMemory.Lock()
	defer credentialMemory.Unlock()
	out := make(map[string]string, len(credentialMemory.targets))
	for id, s := range credentialMemory.targets {
		if s.winner != "" {
			out[id] = s.winner
		}
	}
	return out
}

// RestoreWinners loads names saved by Winners. Names only, never secrets.
func RestoreWinners(saved map[string]string) {
	credentialMemory.Lock()
	defer credentialMemory.Unlock()
	for id, ref := range saved {
		if id == "" || ref == "" || len(id) > 256 || len(ref) > 128 {
			continue
		}
		s := credentialMemory.targets[id]
		if s == nil {
			s = &poolState{}
			credentialMemory.targets[id] = s
		}
		s.winner = ref
	}
}

// poolKey names a target's credential state. The device and the method are both part of it: discovery
// may try one address over SNMP and then SSH, and a pool that failed over one must not block the other.
func poolKey(target hostmonitor.Target) string { return target.ID + "|" + target.Transport }

func stateFor(id string) *poolState {
	credentialMemory.Lock()
	defer credentialMemory.Unlock()
	s := credentialMemory.targets[id]
	if s == nil {
		s = &poolState{}
		credentialMemory.targets[id] = s
	}
	return s
}

func hasWinner(s *poolState) bool {
	credentialMemory.Lock()
	defer credentialMemory.Unlock()
	return s.winner != ""
}

// CredentialOrder returns the target's pool with the remembered winner first.
func CredentialOrder(target hostmonitor.Target) []string {
	pool := target.CredentialPool()
	credentialMemory.Lock()
	defer credentialMemory.Unlock()
	s := credentialMemory.targets[poolKey(target)]
	if s == nil || s.winner == "" || len(pool) < 2 {
		return pool
	}
	out := make([]string, 0, len(pool))
	found := false
	for _, ref := range pool {
		if ref == s.winner {
			found = true
		}
	}
	if !found {
		return pool
	}
	out = append(out, s.winner)
	for _, ref := range pool {
		if ref != s.winner {
			out = append(out, ref)
		}
	}
	return out
}

// CredentialBlocked reports whether the target is inside its back-off period after all credentials failed.
func CredentialBlocked(target hostmonitor.Target) bool {
	if len(target.CredentialPool()) < 2 {
		return false // a single credential keeps the old behaviour
	}
	credentialMemory.Lock()
	defer credentialMemory.Unlock()
	s := credentialMemory.targets[poolKey(target)]
	return s != nil && credentialMemory.now().Before(s.until)
}

func recordCredentialSuccess(target hostmonitor.Target, ref string) {
	credentialMemory.Lock()
	defer credentialMemory.Unlock()
	s := credentialMemory.targets[poolKey(target)]
	if s == nil {
		s = &poolState{}
		credentialMemory.targets[poolKey(target)] = s
	}
	s.winner, s.fails, s.until = ref, 0, time.Time{}
}

func recordCredentialExhausted(target hostmonitor.Target) {
	if len(target.CredentialPool()) < 2 {
		return
	}
	credentialMemory.Lock()
	defer credentialMemory.Unlock()
	s := credentialMemory.targets[poolKey(target)]
	if s == nil {
		s = &poolState{}
		credentialMemory.targets[poolKey(target)] = s
	}
	wait := poolBackoffStart << min(s.fails, 7)
	if wait > poolBackoffMax {
		wait = poolBackoffMax
	}
	s.fails++
	s.until = credentialMemory.now().Add(wait)
}

// isAuthFailure is true when trying a different credential could help.
func isAuthFailure(err error) bool {
	if errors.Is(err, ErrCredentials) {
		return true
	}
	var ce *hostmonitor.CollectionError
	return errors.As(err, &ce) && ce.Code == "credential_check_failed"
}

// WithCredentials runs attempt with each credential in the target's pool until one works.
func WithCredentials[T any](ctx context.Context, credentials Credentials, target hostmonitor.Target, attempt func(Credential) (T, error)) (T, error) {
	var zero T
	if credentials == nil || len(target.CredentialPool()) == 0 {
		return zero, ErrCredentials
	}
	if len(target.CredentialPool()) > 1 && !hasWinner(stateFor(poolKey(target))) {
		// Every group of a target polls at the same moment. Only one of them may search for the working
		// credential; the rest wait and then reuse it, so one device sees one failed logon, not one per group.
		st := stateFor(poolKey(target))
		st.resolving.Lock()
		if hasWinner(st) {
			st.resolving.Unlock()
		} else {
			defer st.resolving.Unlock()
		}
	}
	if CredentialBlocked(target) {
		return zero, ErrCredentialBackoff
	}
	var last error = ErrCredentials
	order, mismatched := CredentialOrder(target), 0
	for _, ref := range order {
		credential, err := credentials.Resolve(ctx, ref)
		if err != nil {
			if ctx.Err() != nil {
				return zero, ctx.Err()
			}
			last = ErrCredentials
			continue // no secret for this name on this machine
		}
		value, err := attempt(credential)
		if errors.Is(err, ErrCredentialMismatch) {
			mismatched++
			continue
		}
		if err == nil {
			recordCredentialSuccess(target, ref)
			return value, nil
		}
		if ctx.Err() != nil {
			return zero, ctx.Err()
		}
		last = err
		if !isAuthFailure(err) {
			return value, err // unreachable, timeout, trust: another credential will not help; keep partial output
		}
	}
	if mismatched < len(order) { // a list with nothing usable for this attempt has not failed anywhere
		recordCredentialExhausted(target)
	}
	return zero, last
}
