// Command hostmonitor runs a config standalone, to try one before the Host Agent gets it.
// It follows the agent's flow: LoadConfig -> delivery.Open -> hostmonitor.New -> Run.
//
//	hostmonitor -config config.yaml -check                 validate, list every target's groups, exit
//	hostmonitor -config config.yaml -once                  poll every task once, send everything, exit
//	hostmonitor -config config.yaml -once -target web-01 -group system,storage
//	hostmonitor -config config.yaml                        run until Ctrl+C
//
// Exit status: 0 success, 1 a poll or the config failed (details on stderr as JSON log lines).
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	hostmonitor "github.com/Ceburu-Systems-Inc/ceburu-host-monitor"
	"github.com/Ceburu-Systems-Inc/ceburu-host-monitor/delivery"
	"github.com/Ceburu-Systems-Inc/ceburu-host-monitor/monitor"
	"github.com/Ceburu-Systems-Inc/ceburu-host-monitor/service"
	"github.com/Ceburu-Systems-Inc/ceburu-host-monitor/sweep"
	"github.com/Ceburu-Systems-Inc/ceburu-host-monitor/transport"
)

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("hostmonitor", flag.ContinueOnError)
	configPath := flags.String("config", "", "YAML configuration file (JSON also accepted)")
	check := flags.Bool("check", false, "validate the config, list each target's groups, collect nothing")
	discover := flags.Bool("discover", false, "sweep the configured discovery ranges once, log in to what is found, print the devices and exit")
	once := flags.Bool("once", false, "poll each task once, wait until it is sent, then exit")
	targets := flags.String("target", "", "only these target IDs (comma-separated)")
	groups := flags.String("group", "", "only these groups (comma-separated)")
	output := flags.String("output", "telemetry.jsonl", "local JSONL file when the config has no output.endpoint")
	endpoint := flags.String("http", "", "override output.endpoint")
	spoolDir := flags.String("spool", "spool", "disk queue directory when an endpoint is set")
	maxProcs := flags.Int("max-procs", 2, "Go scheduler threads for this command")
	memory := flags.Int64("memory-limit", 256<<20, "Go soft memory limit in bytes (not an RSS cap)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *configPath == "" {
		return errors.New("-config required")
	}
	if *maxProcs < 1 || *memory < 16<<20 {
		return errors.New("invalid CPU/memory bounds")
	}
	cfg, err := loadConfig(*configPath, *endpoint, split(*targets), split(*groups))
	if err != nil {
		return err
	}
	if *check {
		return printTasks(stdout, cfg)
	}
	runtime.GOMAXPROCS(*maxProcs)
	debug.SetMemoryLimit(*memory)
	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	out, err := delivery.Open(ctx, cfg, *output, *spoolDir, logger)
	if err != nil {
		return err
	}
	defer out.Close()
	defer cancel() // runs before Close: stops the drain loop Close waits for
	defer transport.CloseIdle()
	credentials := transport.EnvCredentials{}
	collectors := monitor.Collectors(transport.New(credentials), credentials)
	var engine *sweep.Engine
	if cfg.Discovery.Enabled {
		if engine, err = service.NewEngine(cfg, collectors, out.Sink, logger); err != nil {
			return err
		}
	} else if *discover {
		return errors.New("-discover needs discovery.enabled in the config")
	}
	if *discover || (*once && engine != nil) {
		summary, sweepErr := engine.Sweep(ctx)
		if _, err = engine.WriteTargets(); err != nil {
			return err
		}
		fmt.Fprintln(stdout, summaryLine(summary))
		printDiscovery(stdout, engine)
		if *discover {
			flushCtx, stop := context.WithTimeout(ctx, 30*time.Second)
			defer stop()
			return errors.Join(sweepErr, out.Flush(flushCtx))
		}
		if sweepErr != nil {
			return sweepErr
		}
	}
	if !*once {
		// The Service runs monitoring, discovery when enabled, and on-demand credential tests
		// (TestCredentials), which resolve credential references as monitoring does.
		agent := service.New(collectors, out.Sink, logger)
		agent.Credentials = credentials
		return service.FinishRun(agent.Run(ctx, cfg))
	}
	if engine != nil {
		if cfg, err = service.WithDiscovered(cfg, engine); err != nil {
			return err
		}
	}
	runner, err := hostmonitor.New(cfg, collectors, out.Sink, hostmonitor.WithLogger(logger))
	if err != nil {
		return err
	}
	err = runner.RunOnce(ctx)
	flushCtx, stop := context.WithTimeout(ctx, 30*time.Second)
	defer stop()
	return errors.Join(service.FinishRun(err), out.Flush(flushCtx))
}

// loadConfig reads the file and applies the command-line overrides and filters.
func loadConfig(path, endpoint string, targets, groups []string) (hostmonitor.Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return hostmonitor.Config{}, err
	}
	defer f.Close()
	cfg, err := hostmonitor.LoadConfig(f)
	if err != nil {
		return cfg, err
	}
	if endpoint != "" {
		cfg.Output.Endpoint = endpoint
		if cfg.Output, err = hostmonitor.NormalizeOutputConfig(cfg.Output); err != nil {
			return cfg, err
		}
	}
	if len(targets) > 0 {
		cfg.Targets = slices.DeleteFunc(cfg.Targets, func(t hostmonitor.Target) bool { return !slices.Contains(targets, t.ID) })
		if len(cfg.Targets) == 0 {
			return cfg, fmt.Errorf("no target matches -target %s", strings.Join(targets, ","))
		}
	}
	if len(groups) > 0 {
		for _, g := range groups {
			if !slices.Contains(hostmonitor.Groups, hostmonitor.Group(g)) {
				return cfg, fmt.Errorf("unknown group %q", g)
			}
		}
		for i, t := range cfg.Targets {
			for _, g := range cfg.GroupsForTarget(t) {
				if !slices.Contains(groups, string(g)) {
					cfg.Targets[i].DisabledGroups = append(cfg.Targets[i].DisabledGroups, g)
				}
			}
		}
	}
	return cfg, cfg.Validate()
}

func printTasks(w io.Writer, cfg hostmonitor.Config) error {
	cfg = cfg.WithLocalVCenter()
	tasks := 0
	for _, t := range cfg.Targets {
		groups := cfg.GroupsForTarget(t)
		tasks += len(groups)
		names := make([]string, len(groups))
		for i, g := range groups {
			names[i] = string(g)
		}
		fmt.Fprintf(w, "%s\t%s/%s\t%s\n", t.ID, t.OS, t.Transport, strings.Join(names, ","))
	}
	fmt.Fprintf(w, "config ok: %d targets, %d tasks\n", len(cfg.Targets), tasks)
	return nil
}

func split(list string) []string {
	var out []string
	for _, item := range strings.Split(list, ",") {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}
