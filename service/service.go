// Package service keeps discovery and monitoring running together and gives the host agent the
// controls the backend uses: run discovery now, cancel it, test credentials, reload the config, and
// read the status.
package service

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"sync"
	"time"

	hostmonitor "github.com/Ceburu-Systems-Inc/ceburu-host-monitor"
	"github.com/Ceburu-Systems-Inc/ceburu-host-monitor/credtest"
	"github.com/Ceburu-Systems-Inc/ceburu-host-monitor/hypervisor"
	"github.com/Ceburu-Systems-Inc/ceburu-host-monitor/sweep"
	"github.com/Ceburu-Systems-Inc/ceburu-host-monitor/transport"
)

// Service runs one config at a time. Reload swaps it for another.
type Service struct {
	Collectors map[hostmonitor.Group]hostmonitor.Collector
	Sink       hostmonitor.Sink
	Logger     *slog.Logger
	// Credentials resolves the credential references a credential test names: the agent's own logins.
	// Nil allows only tests that carry their credentials.
	Credentials transport.Credentials

	reload chan hostmonitor.Config

	mu     sync.Mutex
	engine *sweep.Engine
	runner *hostmonitor.Runner
	life   context.Context // set while Run is active; ends credential tests with the agent

	testMu     sync.Mutex
	cancelTest context.CancelFunc // set while a credential test runs
	testDone   chan struct{}      // closed when that test ends
}

// New returns a Service; Run starts it.
func New(collectors map[hostmonitor.Group]hostmonitor.Collector, sink hostmonitor.Sink, logger *slog.Logger) *Service {
	return &Service{Collectors: collectors, Sink: sink, Logger: logger, reload: make(chan hostmonitor.Config, 1)}
}

// NewEngine wires discovery to the same sink and collectors monitoring uses. The system collector (the
// hypervisor collector for a vSphere endpoint) is what proves a login works: its answer confirms the
// guess and names the host. On a vCenter Server appliance the appliance's own names are not swept.
func NewEngine(cfg hostmonitor.Config, collectors map[hostmonitor.Group]hostmonitor.Collector, sink hostmonitor.Sink, logger *slog.Logger) (*sweep.Engine, error) {
	store, err := sweep.OpenStore(cfg.Discovery.StatePath, max(cfg.Discovery.MaxHosts*2, 1024))
	if err != nil {
		return nil, err
	}
	skip := map[string]bool{}
	for _, t := range cfg.Targets {
		skip[t.Address] = true
	}
	if local, ok := hostmonitor.DetectLocalVCenter(); ok {
		for _, name := range local.Names {
			skip[name] = true
		}
	}
	return &sweep.Engine{Config: cfg.Discovery, Credentials: cfg.Credentials, WinRM: cfg.WinRM, VSphere: cfg.VSphere, CollectorID: cfg.CollectorID, Store: store, Sink: sink, Identify: hostmonitor.CollectorFunc(func(ctx context.Context, req hostmonitor.Request) (hostmonitor.Result, error) {
		collector := collectors[req.Group]
		if collector == nil {
			return hostmonitor.Result{}, transport.ErrUnsupported
		}
		return collector.Collect(ctx, req)
	}), Logger: logger, Skip: skip, Exclude: cfg.ExcludeDevices, Guests: hypervisor.GuestVMs, VCenterOwner: hypervisor.VCenterOwner,
		AwaitVCenters: func(ctx context.Context) { hypervisor.AwaitVCenters(ctx, cfg.WithLocalVCenter().PossibleVCenters()) }}, nil
}

// WithDiscovered adds the devices discovery logged in to. Targets written by hand win: a discovered one
// with the same ID or address is dropped, so nothing is monitored twice.
func WithDiscovered(base hostmonitor.Config, engine *sweep.Engine) (hostmonitor.Config, error) {
	found, err := sweep.LoadTargets(base.Discovery.TargetsFile)
	if err != nil {
		return base, err
	}
	cfg := base
	cfg.Targets = slices.Clone(base.Targets)
	for _, t := range found {
		if engine.Skip[t.Address] || slices.ContainsFunc(base.Targets, func(m hostmonitor.Target) bool { return m.ID == t.ID }) {
			continue
		}
		cfg.Targets = append(cfg.Targets, t)
	}
	return cfg, cfg.Validate()
}

// RunDiscovery starts a full sweep now. It returns sweep.ErrBusy if a pass is running, and an error
// if the config has discovery off.
func (s *Service) RunDiscovery() error {
	engine := s.currentEngine()
	if engine == nil {
		return errors.New("discovery is not enabled in the config")
	}
	return engine.Request()
}

// CancelDiscovery stops a running pass and waits up to wait for it to end. It reports whether
// discovery is idle.
func (s *Service) CancelDiscovery(wait time.Duration) bool {
	engine := s.currentEngine()
	return engine == nil || engine.Cancel(wait)
}

// Reload replaces the running config. A config that does not validate is refused and the old one keeps
// running; the newest of several quick reloads wins.
func (s *Service) Reload(cfg hostmonitor.Config) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	for {
		select {
		case s.reload <- cfg:
			return nil
		default:
			select {
			case <-s.reload:
			default:
			}
		}
	}
}

// credentialTestTimeout bounds a credential test whose caller set no deadline.
const credentialTestTimeout = 10 * time.Minute

var (
	// ErrCredentialTestBusy means a credential test is already running.
	ErrCredentialTestBusy = errors.New("a credential test is already running")
	// ErrNotRunning means Run is not active.
	ErrNotRunning = errors.New("the agent is not running")
)

// TestCredentials runs the jobs now and returns one result per job, in order. It is on demand, beside
// monitoring and discovery (enabled or not) and without their workers: one test runs at a time
// (ErrCredentialTestBusy), as one discovery pass does, and it ends with ctx, its deadline (10 minutes
// when ctx has none), CancelCredentialTest or the agent. A job's CredentialRef is resolved with
// Credentials. Jobs carry secrets: they are never logged or written anywhere.
func (s *Service) TestCredentials(ctx context.Context, jobs []credtest.Job) (results []credtest.JobResult, err error) {
	s.mu.Lock()
	life := s.life
	s.mu.Unlock()
	if life == nil {
		return nil, ErrNotRunning
	}
	s.testMu.Lock()
	if s.cancelTest != nil {
		s.testMu.Unlock()
		return nil, ErrCredentialTestBusy
	}
	if _, ok := ctx.Deadline(); !ok {
		var stop context.CancelFunc
		ctx, stop = context.WithTimeout(ctx, credentialTestTimeout)
		defer stop()
	}
	ctx, cancel := context.WithCancel(ctx)
	stopWithAgent := context.AfterFunc(life, cancel)
	done := make(chan struct{})
	s.cancelTest, s.testDone = cancel, done
	s.testMu.Unlock()
	started := time.Now()
	defer func() {
		if recover() != nil {
			results, err = nil, errors.New("the credential test failed internally")
		}
		stopWithAgent()
		cancel()
		s.testMu.Lock()
		s.cancelTest, s.testDone = nil, nil
		close(done)
		s.testMu.Unlock()
		if s.Logger == nil {
			return
		}
		if err != nil {
			s.Logger.Warn("credential_test_failed", "jobs", len(jobs), "error", err.Error())
			return
		}
		statuses := map[string]int{}
		for _, r := range results {
			statuses[r.Status]++
		}
		s.Logger.Info("credential_test", "jobs", len(jobs), "results", statuses, "duration_ms", time.Since(started).Milliseconds())
	}()
	var refs credtest.Credentials
	if s.Credentials != nil {
		refs = credtest.TransportCredentials{Provider: s.Credentials}
	}
	return credtest.RunJobs(ctx, jobs, refs)
}

// CancelCredentialTest stops the running credential test, if any, and waits up to wait for it to
// end. It reports whether no test is running any more.
func (s *Service) CancelCredentialTest(wait time.Duration) bool {
	s.testMu.Lock()
	cancel, done := s.cancelTest, s.testDone
	s.testMu.Unlock()
	if cancel == nil {
		return true
	}
	cancel()
	select {
	case <-done:
		return true
	case <-time.After(wait):
		return false
	}
}

// Status is a snapshot of monitoring, discovery and credential testing.
type Status struct {
	Summary               hostmonitor.Summary      `json:"summary"`
	Tasks                 []hostmonitor.TaskStatus `json:"tasks"`
	DiscoveryEnabled      bool                     `json:"discovery_enabled"`
	DiscoveryRunning      bool                     `json:"discovery_running"`
	CredentialTestRunning bool                     `json:"credential_test_running"`
}

// Status reads the running config's tasks, discovery state and whether a credential test runs.
func (s *Service) Status() Status {
	s.mu.Lock()
	engine, runner := s.engine, s.runner
	s.mu.Unlock()
	var st Status
	if runner != nil {
		st.Summary, st.Tasks = runner.Summary(), runner.Status()
	}
	if engine != nil {
		st.DiscoveryEnabled, st.DiscoveryRunning = true, engine.Running()
	}
	s.testMu.Lock()
	st.CredentialTestRunning = s.cancelTest != nil
	s.testMu.Unlock()
	return st
}

func (s *Service) currentEngine() *sweep.Engine {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.engine
}

func (s *Service) set(engine *sweep.Engine, runner *hostmonitor.Runner) {
	s.mu.Lock()
	s.engine, s.runner = engine, runner
	s.mu.Unlock()
}

// Run runs cfg until ctx ends, switching to a new config on each Reload. A runner has a fixed target
// list, so when discovery logs in to a new device the runner is restarted with the longer list; its
// saved state means no device starts over.
func (s *Service) Run(ctx context.Context, cfg hostmonitor.Config) error {
	ctx, stop := context.WithCancel(ctx) // stopped on return, which ends a running credential test
	defer stop()
	s.mu.Lock()
	s.life = ctx
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.life = nil
		s.mu.Unlock()
	}()
	for {
		next, err := s.runConfig(ctx, cfg)
		if err != nil || next == nil {
			return err
		}
		cfg = *next
	}
}

// runConfig returns the config to switch to when it ended because of a Reload, nil otherwise.
func (s *Service) runConfig(ctx context.Context, base hostmonitor.Config) (*hostmonitor.Config, error) {
	var engine *sweep.Engine
	if base.Discovery.Enabled {
		var err error
		if engine, err = NewEngine(base, s.Collectors, s.Sink, s.Logger); err != nil {
			return nil, err
		}
	}
	defer s.set(nil, nil)
	cfgCtx, stopConfig := context.WithCancel(ctx)
	changed := make(chan struct{}, 1)
	notify := func() {
		select {
		case changed <- struct{}{}:
		default:
		}
	}
	var background sync.WaitGroup
	if engine != nil {
		background.Add(1)
		go func() {
			defer background.Done()
			engine.Run(cfgCtx, notify)
		}()
	}
	if local, ok := hostmonitor.DetectLocalVCenter(); ok && local.Provisional {
		background.Add(1)
		go func() {
			defer background.Done()
			awaitLocalVCenter(cfgCtx, local, notify)
		}()
	}
	defer background.Wait()
	defer stopConfig()
	for {
		cfg := base
		if engine != nil {
			var err error
			if cfg, err = WithDiscovered(base, engine); err != nil {
				return nil, err
			}
		}
		runner, err := hostmonitor.New(cfg, s.Collectors, s.Sink, hostmonitor.WithLogger(s.Logger))
		if err != nil {
			return nil, err
		}
		s.set(engine, runner)
		runCtx, stop := context.WithCancel(cfgCtx)
		finished := make(chan error, 1)
		go func() { finished <- runner.Run(runCtx) }()
		select {
		case <-changed:
			stop()
			if err = <-finished; !CancellationOnly(err) {
				return nil, err
			}
		case next := <-s.reload:
			stop()
			if err = <-finished; !CancellationOnly(err) {
				return nil, err
			}
			stopConfig()
			background.Wait()
			return &next, nil
		case err = <-finished:
			stop()
			return nil, FinishRun(err)
		case <-ctx.Done():
			stop()
			return nil, FinishRun(<-finished)
		}
	}
}

// localVCenterRetry is how often a provisional identity of the vCenter Server appliance the agent
// runs on is checked again.
var localVCenterRetry = time.Minute

// awaitLocalVCenter checks the provisional identity of the appliance the agent runs on again until
// its certificate names it, and calls changed when the identity differs from the provisional one:
// the runner is then built again with the appliance's vCenter at its real name.
func awaitLocalVCenter(ctx context.Context, provisional hostmonitor.LocalAppliance, changed func()) {
	ticker := time.NewTicker(localVCenterRetry)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		local, ok := hostmonitor.DetectLocalVCenter()
		if ok && local.Provisional {
			continue
		}
		if !ok || local.Endpoint != provisional.Endpoint || !slices.Equal(local.Names, provisional.Names) {
			changed()
		}
		return
	}
}

// FinishRun treats cancellation as success but keeps any other error joined to it, such as a failed
// state save on the way out.
func FinishRun(err error) error {
	if CancellationOnly(err) {
		return nil
	}
	return err
}

// CancellationOnly reports whether err is nothing but context cancellation.
func CancellationOnly(err error) bool {
	if err == nil || err == context.Canceled {
		return true
	}
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		for _, child := range joined.Unwrap() {
			if !CancellationOnly(child) {
				return false
			}
		}
		return true
	}
	if wrapped := errors.Unwrap(err); wrapped != nil {
		return CancellationOnly(wrapped)
	}
	return false
}
