package hostmonitor

import (
	"context"
	"testing"
)

func TestMatchesDevice(t *testing.T) {
	for name, c := range map[string]struct {
		patterns []string
		ids      []string
		want     bool
	}{
		"exact ip":                    {[]string{"10.0.0.5"}, []string{"10.0.0.5"}, true},
		"exact hostname, no case":     {[]string{"PM-04"}, []string{"10.0.0.9", "pm-04"}, true},
		"other device":                {[]string{"10.0.0.5"}, []string{"10.0.0.6", "web-01"}, false},
		"glob host":                   {[]string{"printer-*"}, []string{"10.0.0.9", "printer-3f"}, true},
		"glob suffix":                 {[]string{"*.lab.internal"}, []string{"a.lab.internal"}, true},
		"glob miss":                   {[]string{"*.lab.internal"}, []string{"a.prod.internal"}, false},
		"glob single char":            {[]string{"10.0.0.?"}, []string{"10.0.0.7"}, true},
		"glob single char long":       {[]string{"10.0.0.?"}, []string{"10.0.0.17"}, false},
		"cidr":                        {[]string{"10.0.1.0/24"}, []string{"10.0.1.200"}, true},
		"cidr outside":                {[]string{"10.0.1.0/24"}, []string{"10.0.2.1"}, false},
		"cidr ignores names":          {[]string{"10.0.1.0/24"}, []string{"10.0.1.0/24"}, false},
		"blank entry matches nothing": {[]string{" "}, []string{"", "x"}, false},
		"no patterns":                 {nil, []string{"10.0.0.5"}, false},
	} {
		if got := MatchesDevice(c.patterns, c.ids...); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestValidateExcludeDevices(t *testing.T) {
	if err := ValidateExcludeDevices([]string{"10.0.0.5", "host-*", "10.1.0.0/16"}); err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]string{{""}, {"  "}, {"10.0.0.0/33"}, {"fe80::/10"}, {"not/a/cidr"}} {
		if ValidateExcludeDevices(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// An excluded target is never collected from; it reports "ignored" and stays listed in the status.
func TestExcludedTargetReportsIgnoredAndCollectsNothing(t *testing.T) {
	c := testConfig()
	c.Targets = []Target{
		{ID: "one", OS: "linux", Transport: "local", Groups: []Group{Services}},
		{ID: "two", Address: "10.0.0.9", OS: "linux", Transport: "ssh", Groups: []Group{Services}, Labels: map[string]string{"hostname": "pm-04"}},
	}
	c.ExcludeDevices = []string{"PM-*"}
	c.Credentials.Linux = []string{"LINUX_MONITOR"}
	sink := &captureSink{}
	calls := map[string]int{}
	r := newTestRunner(t, c, CollectorFunc(func(_ context.Context, req Request) (Result, error) {
		calls[req.Target.ID]++
		return Result{}, nil
	}), sink)
	if err := r.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if calls["one"] != 1 || calls["two"] != 0 {
		t.Fatalf("collector calls %v", calls)
	}
	var ignored *Batch
	for i := range sink.batches {
		if sink.batches[i].Target.ID == "two" {
			ignored = &sink.batches[i]
		}
	}
	if ignored == nil || ignored.Health.Status != "ignored" || ignored.Health.Code != "user_excluded" || ignored.Group != System || len(ignored.Records) != 0 {
		t.Fatalf("ignored batch %+v", ignored)
	}
	excluded := 0
	for _, s := range r.Status() {
		if s.Excluded {
			excluded++
			if s.TargetID != "two" || s.ConsecutiveFailures != 0 {
				t.Fatalf("status %+v", s)
			}
		}
	}
	if excluded != 1 || r.Summary().Failing != 0 {
		t.Fatalf("excluded %d summary %+v", excluded, r.Summary())
	}
}
