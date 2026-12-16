package transport

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	hostmonitor "github.com/Ceburu-Systems-Inc/ceburu-host-monitor"
)

type names map[string]string // credential name -> username; missing = no secret on this machine

func (n names) Resolve(_ context.Context, ref string) (Credential, error) {
	if u, ok := n[ref]; ok {
		return Credential{Username: u}, nil
	}
	return Credential{}, ErrCredentials
}

func resetMemory() {
	credentialMemory.Lock()
	credentialMemory.targets = map[string]*poolState{}
	credentialMemory.now = time.Now
	credentialMemory.Unlock()
}

var authFail = &hostmonitor.CollectionError{Code: "credential_check_failed", Cause: ErrCredentials}

func TestPoolTriesNextOnAuthFailureThenRemembersWinner(t *testing.T) {
	resetMemory()
	target := hostmonitor.Target{ID: "dev", CredentialRefs: []string{"A", "B", "C"}}
	creds := names{"A": "a", "B": "b", "C": "c"}
	var tried []string
	run := func(c Credential) (string, error) {
		tried = append(tried, c.Username)
		if c.Username != "b" {
			return "", authFail
		}
		return "ok", nil
	}
	if v, err := WithCredentials(context.Background(), creds, target, run); err != nil || v != "ok" {
		t.Fatal(v, err)
	}
	if len(tried) != 2 || tried[0] != "a" || tried[1] != "b" {
		t.Fatalf("first poll tried %v", tried)
	}
	tried = nil
	if _, err := WithCredentials(context.Background(), creds, target, run); err != nil || len(tried) != 1 || tried[0] != "b" {
		t.Fatalf("second poll should go straight to b: %v %v", tried, err)
	}
	if Winners()[poolKey(target)] != "B" {
		t.Fatal("winner not remembered")
	}
}

func TestPoolStopsOnUnreachableAndSkipsMissingSecrets(t *testing.T) {
	resetMemory()
	target := hostmonitor.Target{ID: "dev", CredentialRefs: []string{"MISSING", "A", "B"}}
	creds := names{"A": "a", "B": "b"}
	var tried []string
	down := &hostmonitor.CollectionError{Code: "unreachable", Cause: errors.New("no route")}
	_, err := WithCredentials(context.Background(), creds, target, func(c Credential) (int, error) {
		tried = append(tried, c.Username)
		return 0, down
	})
	if !errors.Is(err, down) || len(tried) != 1 {
		t.Fatalf("an unreachable host must not try every credential: %v %v", tried, err)
	}
}

func TestPoolBacksOffAfterEveryCredentialFails(t *testing.T) {
	resetMemory()
	now := time.Now()
	credentialMemory.now = func() time.Time { return now }
	target := hostmonitor.Target{ID: "dev", CredentialRefs: []string{"A", "B"}}
	creds := names{"A": "a", "B": "b"}
	calls := 0
	run := func(Credential) (int, error) { calls++; return 0, authFail }
	if _, err := WithCredentials(context.Background(), creds, target, run); err == nil || calls != 2 {
		t.Fatal(err, calls)
	}
	if _, err := WithCredentials(context.Background(), creds, target, run); !errors.Is(err, ErrCredentialBackoff) || calls != 2 {
		t.Fatalf("should be backing off without new logons: %v calls=%d", err, calls)
	}
	now = now.Add(6 * time.Minute)
	if _, err := WithCredentials(context.Background(), creds, target, run); errors.Is(err, ErrCredentialBackoff) || calls != 4 {
		t.Fatalf("should retry after the back-off: %v calls=%d", err, calls)
	}
	resetMemory()
}

func TestSingleCredentialKeepsOldBehaviour(t *testing.T) {
	resetMemory()
	target := hostmonitor.Target{ID: "dev", CredentialRefs: []string{"A"}}
	calls := 0
	for range 3 {
		_, _ = WithCredentials(context.Background(), names{"A": "a"}, target, func(Credential) (int, error) { calls++; return 0, authFail })
	}
	if calls != 3 {
		t.Fatalf("a single credential must be retried every poll, got %d", calls)
	}
}

func TestPoolSearchesOncePerTargetWhenGroupsPollTogether(t *testing.T) {
	resetMemory()
	target := hostmonitor.Target{ID: "dev", CredentialRefs: []string{"BAD", "GOOD"}}
	creds := names{"BAD": "bad", "GOOD": "good"}
	var mu sync.Mutex
	bad := 0
	run := func(c Credential) (int, error) {
		time.Sleep(20 * time.Millisecond) // a real login takes time, so the other polls pile up behind it
		if c.Username == "bad" {
			mu.Lock()
			bad++
			mu.Unlock()
			return 0, authFail
		}
		return 1, nil
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := WithCredentials(context.Background(), creds, target, run); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if bad != 1 {
		t.Fatalf("the bad credential was used %d times; one device must see one failed logon", bad)
	}
}

func TestPoolSkipsCredentialsOfAnotherKindWithoutBackingOff(t *testing.T) {
	resetMemory()
	target := hostmonitor.Target{ID: "dev", CredentialRefs: []string{"COMMUNITY", "USER"}}
	creds := names{"COMMUNITY": "", "USER": "user"}
	var tried []string
	run := func(c Credential) (string, error) {
		tried = append(tried, c.Username)
		if c.Username == "" {
			return "", ErrCredentialMismatch
		}
		return "ok", nil
	}
	if v, err := WithCredentials(context.Background(), creds, target, run); err != nil || v != "ok" || len(tried) != 2 {
		t.Fatal(v, err, tried)
	}
	// A list with nothing usable for this attempt fails without being counted as a failed logon, so the
	// next attempt (another SNMP version, say) is not held back.
	resetMemory()
	only := hostmonitor.Target{ID: "dev2", CredentialRefs: []string{"COMMUNITY"}}
	if _, err := WithCredentials(context.Background(), creds, only, run); !errors.Is(err, ErrCredentials) {
		t.Fatal(err)
	}
	if CredentialBlocked(only) {
		t.Fatal("a list with no credential of the right kind must not back the target off")
	}
}

func TestPoolBackoffIsPerMethodNotPerDevice(t *testing.T) {
	resetMemory()
	snmp := hostmonitor.Target{ID: "10.0.0.5", Transport: "snmp", CredentialRefs: []string{"A", "B"}}
	ssh := hostmonitor.Target{ID: "10.0.0.5", Transport: "ssh", CredentialRefs: []string{"A", "B"}}
	creds := names{"A": "a", "B": "b"}
	if _, err := WithCredentials(context.Background(), creds, snmp, func(Credential) (string, error) { return "", authFail }); err == nil {
		t.Fatal("every credential rejected, yet no error")
	}
	if !CredentialBlocked(snmp) {
		t.Fatal("the failed method must back off")
	}
	if CredentialBlocked(ssh) {
		t.Fatal("a pool that failed over SNMP must not block SSH to the same address")
	}
}
