# Ceburu Host Monitor

A Go library that polls hosts on a schedule and emits telemetry batches: metrics every interval, and
inventory only when it changes. It runs inside the Ceburu Host Agent as the `selfmon`, `credtest` and
`scanner` modules. Importing it starts nothing. The caller owns lifecycle, credentials and the sink.

One library covers both styles:

- **Agent-based**: `transport: local` monitors the machine the agent runs on, mostly with native Go calls.
- **Agentless**: a probe reaches other machines over SSH, WinRM, WMI, SNMP or vSphere with a login named under the top-level `credentials` key.

## How it fits together

The Host Agent and `cmd/hostmonitor` run the same four calls:

```go
cfg, err := hostmonitor.LoadConfig(file)                          // defaults + YAML, normalised and validated
out, err := delivery.Open(ctx, cfg, "telemetry.jsonl", "spool", log) // JSONL file, or HTTPS behind the disk queue
runner, err := hostmonitor.New(cfg, monitor.Collectors(transport.New(creds), creds), out.Sink)
err = runner.Run(ctx)                                              // then out.Close() and transport.CloseIdle()
```

```text
config.yaml -> Runner -> per target/group schedule -> collector -> change detection -> sink
                                                                    (hashes, cursors)    (JSONL, HTTPS + disk spool)
```

1. Each target/group pair is a task with its own interval. A fixed worker pool runs due tasks, with a
   concurrency cap per protocol (`local`, `ssh`, `winrm`, `wmi`, `snmp`). No goroutine runs per device.
2. The collector returns records. Metrics are always sent. Inventory attributes are hashed, and with
   `changes_only` only added, changed or removed rows are sent. Event groups use a cursor and never resend an event.
3. The batch goes to the sink. Change state and cursors advance only after the sink accepts the batch,
   so a failed delivery is retried on the next poll instead of being lost.
4. A failed poll sends a `failed` health batch with a safe message and retries with backoff, capped at the interval.
   `Trigger(target, group)` polls a task early. The agent's `poll_now` op uses it.
5. On start, first polls are spread over up to 10 s (a quarter of the interval at most), so a probe
   with many targets does not open every connection at the same moment.
6. `Status()` gives each task's last attempt and success, next poll, duration, rows sent and failure
   code; `Summary()` gives tasks, failing tasks, polls and failures. The agent's `monitor_status` op
   returns both with the output counters.

## Configuration

See [config.example.yaml](config.example.yaml). Only `collector_id` and `targets` are required. Everything
else has a default, and an override replaces only the fields you write. For example,
`services: {interval: 1m}` keeps the default timeout. The same structure can be built in Go with
`hostmonitor.DefaultConfig()`. Unknown fields, duplicate keys and YAML aliases are rejected.

| Group | What it collects | Default interval | Sends |
|---|---|---|---|
| system, storage, network, processes | Host identity, CPU, memory, volumes, interfaces, process table | 30 s | every poll |
| services, files, registry | Service state, file hashes (explicit paths), registry values (explicit keys) | 30 s | changes |
| iis, hypervisor | IIS sites and pools, VMs and datastores (opt-in with `options.hypervisor`) | 5 min | every poll |
| ping | Four ICMP echoes: up, latency, jitter, packet loss. On by default for snmp targets; name it in `groups` for any other target with an address. Uses an unprivileged ICMP socket, `IcmpSendEcho` on Windows, or the system `ping` on Linux when the process may not open a socket | 30 s | every poll |
| ldap_response, dns_response | LDAP bind and read latency, DNS lookup latency, timed from the probe | 5 min | every poll |

`disabled_groups` pauses groups globally or per target. A paused group keeps its baseline.

`exclude_devices` keeps whole devices out of monitoring: exact IPs or hostnames, wildcards
(`printer-*`) and IPv4 CIDRs. Discovery still finds an excluded device, classifies it from its ports and
banner, reports it up or down and may read it over SNMP, and its discovery documents are sent as usual; it
never logs in to one over SSH, WinRM or WMI, so such a device has no authenticated OS or hostname. Nothing
is collected from it, and it reports the status `ignored` (the operator chose it, as opposed
to a `failed` poll) with only an outcome marker, never `collection.success`. It stays listed in `Status()` as
`excluded`. A hostname matches a target's `hostname` label, so a hand-written target needs that label for it.

### Host metrics

The same names come from the native Go collector (local), the PowerShell scripts (WinRM/WMI) and the
Python or shell scripts (SSH), so a host reports the same series however it is reached. They follow
the OpenTelemetry `hostmetrics` receiver's coverage.

| Record | Metrics | Attributes |
|---|---|---|
| system `host` | `cpu_percent`; `cpu_user`, `cpu_system`, `cpu_idle` (+ `iowait`, `irq`, `softirq`, `steal` on Linux) as cumulative seconds; `load_1`, `load_5`, `load_15` (not Windows); `memory_total`, `memory_available`, `memory_used`, `memory_used_percent`; `swap_total`, `swap_used`; `process_count`; `uptime` | hostname, OS, kernel, architecture, `cpu_model`, `cpu_logical_cores`, manufacturer/model/serial where readable |
| storage, per volume | `total`, `used`, `free`, `used_percent`; `inodes_total`, `inodes_used` (Unix) | device, mountpoint, filesystem |
| storage `disk:<name>` | `read_bytes`, `write_bytes`, `read_ops`, `write_ops`, `io_time` (counters) | disk |
| network, per interface | sent/received bytes and packets, errors and drops (counters) | MAC, addresses, MTU, flags |
| network `tcp` | `tcp_established`, `tcp_listen`, `tcp_time_wait`, ... (connections per state) | |
| processes, per process | `cpu_user`, `cpu_system` (s), `resident_memory`, `virtual_memory`, `threads`, read/write bytes and operations | pid, name, executable, parent pid, start time |

Counters are cumulative; the backend derives rates. A reading the host refuses (for example another
user's process without admin rights) is left out and the poll is marked partial; nothing is reported as zero.

Credentials never appear in the config, only their names, listed once by kind of device and shared by
discovery and monitoring (a target never names its own login):

```yaml
credentials:
  windows: [WINDOWS_MONITOR]   # winrm, wmi
  linux:   [LINUX_MONITOR]     # ssh
  snmp:    [NETWORK_MONITOR]   # snmp
  vsphere: [VSPHERE_MONITOR]   # vsphere
  ldap:    [AD_READER]         # ldap_response
```

A device is tried only with the list for its transport, in order, moving on only when the device
rejects a login. Each name is resolved at run time. The
built-in `EnvCredentials` reads `LINUX_MONITOR_USERNAME`, `_PASSWORD`, `_PRIVATE_KEY`,
`_PRIVATE_KEY_PASSPHRASE`, `_TLS_CA_FILE`, `_TLS_CERT_FILE`, `_TLS_KEY_FILE`,
`_SNMP_COMMUNITY`, `_SNMP_AUTH_PASSWORD` and `_SNMP_PRIVACY_PASSWORD`. The agent replaces this with
its credential store once `cred_ref` lands.

WinRM runs through the probe's own Windows PowerShell (`Invoke-Command -Authentication Negotiate`), as the
C++ agent does, so **a WinRM probe must run on Windows**. PowerShell encrypts its own messages, so HTTP
(5985) works without `AllowUnencrypted` on the targets. Over HTTP, an address that is not in the same
domain must be in the probe's WinRM `TrustedHosts` list (`winrm_untrusted_host` otherwise); HTTPS does not
need that. The top-level `winrm` block sets HTTP or HTTPS (the default, port 5986) for every WinRM target
and for discovery:

```yaml
winrm:
  use_ssl: true                # false = HTTP on 5985 (needs TrustedHosts on the probe; trusted networks only)
  certificate_validation: full # none = accept any certificate (HTTPS only; lab use). full uses the Windows certificate store
```

For a private CA, set `WINDOWS_MONITOR_TLS_CA_FILE` instead of turning validation off.

The top-level `vsphere` block does the same for every ESXi and vCenter target and for discovery, which
reaches devices by IP address, so with `full` the certificate must name that address:

```yaml
vsphere:
  certificate_validation: full # none = accept any certificate (lab use). full uses the system roots plus VSPHERE_MONITOR_TLS_CA_FILE
```

SSH does not verify the server's host key, like the Ceburu Host Agent's `StrictHostKeyChecking=no`, so no
known_hosts file is needed. A password login is offered as both `password` and `keyboard-interactive`, so
PAM-only hosts work.

vSphere is HTTPS. SNMP defaults to v3, and v2c needs `snmp_version: "2c"`. The v3 security level (authPriv by default, or authNoPriv, noAuthNoPriv) and the authentication and privacy protocols are set on the login (`_SNMP_SECURITY_LEVEL`, `_SNMP_AUTH_PROTOCOL`, `_SNMP_PRIVACY_PROTOCOL`), not on the device; SNMPv1 is not supported. SNMP targets collect system (CPU, memory, swap and
identity from HOST-RESOURCES-MIB and ENTITY-MIB, with Cisco, Juniper, Fortinet, HPE and UCD OIDs for what a device does not
answer there), storage, network (IF-MIB plus each interface's IPv4) and ping.

A vSphere target (an ESXi host, or vCenter) is read in the `hypervisor` group over the SOAP API: host product, license and CPU
topology, VMs (guest OS and IP, Tools, snapshots, storage, ballooned and swapped memory), datastores, and the host's physical NICs,
vSwitches, port groups, VMkernel adapters, HBAs, SCSI LUNs and multipath. One `QueryPerf` per host and one per 50 powered-on VMs (at
most 500) adds the 20-second real-time counters: VM CPU ready and usage, network and worst disk latency; host swap, disk, kernel
latency and network; per-vmnic traffic and errors; per-datastore read/write latency. A counter failure or cap leaves the batch
`partial` instead of failing it. The delivered names are the `agentless.esxi.*` ones the asset backend reads. A standalone ESXi host
reads one sample of each counter per poll and is logged out after it. Through a vCenter (`class: virtualization_manager`), every host
it manages becomes a resource of its own, linked to the vCenter, with its VMs, NICs, adapters and mounted datastores; an excluded host
reports only its outcome and a disconnected one reads `non-monitoring`. Its counters cover the poll interval (up to fifteen samples,
each series labelled with the window), and the session is kept for the next poll. The vCenter's own series (`agentless.vcenter.*`)
come from the same login: its inventory, clusters, networks, uplinks, alarms, events and tasks, and its appliance's health and vMon
services through the appliance API, with the appliance's operating system read over SSH when `credentials.linux` names a login.

On a vCenter Server appliance (Linux with vMon and vpxd's configuration) the agent monitors the appliance itself with no target
written: a vsphere target for its vCenter, at the name its certificate is issued to unless one is configured or discovered at one
of its names, logs in with the `vsphere` list; a local target sends the operating system's groups and reads the vMon services
locally (python3 and vmon-cli, part of the appliance), so no SSH login is needed. Both report one resource, the vCenter's, and its
service totals count each vMon service once. A failed vSphere login fails only the vCenter's task. Discovery skips the appliance.
Started before the appliance's HTTPS listener answers, the agent names the vCenter by its host name or address and switches to
the certificate's name, without a restart, once the certificate can be read.

### Connectivity

- **SSH** keeps one connection per target and credential. Each poll opens a session on it instead of a
  new TCP connect and key exchange. A connection idle for 30 s is checked with a keepalive before reuse,
  a dead one is redialled once, and one idle for 5 min is closed.
- **WinRM** opens one PowerShell remoting session per poll; there is no connection pool.
- A rotated credential gets a new connection (pool keys include a hash of the credential, never the secret).
- Connect timeouts: 10 s TCP, 15 s SSH handshake, 10 s TLS, 20 s to open a WinRM session; the
  group's `timeout` bounds the whole poll.
- A failed connection says why in the poll's health code: `dns_failed`, `unreachable`, `trust_failed`
  (host key or certificate) or `credential_check_failed` (login refused).
- `transport.CloseIdle()` closes every pooled connection; the agent calls it when monitoring stops.

## Why there are .ps1 and .py files

They are embedded with `go:embed` and run **on the monitored machine**. A Windows server reached over
WinRM can only run PowerShell, and a Linux server reached over SSH runs Python 3. Locally, system,
storage, network, processes and Windows services are native Go. Only the groups with no
simple native API still start PowerShell or Python: registry and IIS. The scripts live in `collectors/scripts/windows/` (one file per group plus
`common.ps1` and `result.ps1`) and `collectors/scripts/linux/collect.py`. Windows scripts are split per
group because each poll sends one group's script as an `-EncodedCommand` argument, and one combined
script would exceed the 32 K command-line limit.

Linux targets run `collect.py` with `python3`, or with `/usr/libexec/platform-python` on RHEL 8+
minimal (the script works on Python 3.6). A target with neither, such as Alpine, BusyBox or a container
image, falls back to `collect.sh`, which needs only POSIX `sh`, `awk`, `sed` and `df`. The fallback
covers system, storage, network, processes and services, with the same record IDs as the Python
collector. Other groups (files) report `dependency_missing` and name python3 as the missing piece.

## Delivery

`delivery` provides three sinks:

- `NewJSONL`: a rotating local file.
- `NewHTTP`: native JSON, OTLP/JSON or OTLP/protobuf over HTTPS, gzip, and requests split by item and byte limits.
- `NewSpool`: wraps HTTP with a disk queue. A batch is accepted once it is synced to disk, and a drain
  loop sends the backlog oldest first.

**Batching.** Every poll of every target produces one small batch. The drain loop combines queued
batches into one request, the way the OTel batch processor does. A request goes out when
`send_batch_size` records and changes (default 200) are waiting, or `batch_timeout` (default 1 s) after
the oldest batch arrived, whichever comes first. `max_items` and the two byte limits cap every
request; a single poll larger than that is split. A combined native-JSON request is NDJSON, one batch
per line, sent as `application/x-ndjson`, and `X-Ceburu-Batch-ID` lists every batch ID. A combined OTLP
request carries one resource per batch. If the receiver refuses a combined request, its batches are
retried one by one, so only the bad batch is dropped. On a single host the 5 to 12 batches of a 30 s
cycle usually leave as one or two requests.

**Ceburu ingestion service.** Set `format: otlp_protobuf`, `metrics_only: true` and `endpoint` to the ingestion
URL (for example `https://ingest.example.test/asset`), with the key in `token` (in the file) or in the variable `token_env` names (not both). Metrics
go to the endpoint plus `/v1/metrics`, as the OTel Collector's `otlphttp` exporter does, and no logs are sent. `config_id` is added to
every resource, as the OTel Collector did. While `config_id` is set, the agent also sends `agentless.probe.alive`
every `heartbeat_interval` (default 15 s) with `agent.id` (the `collector_id`, which must be the config's
`agent_id`), `service.version`, `agentless.signal=agent.heartbeat` and `agentless.health.status=okay`; that is what
marks the agent alive. Set the version at build time with `-ldflags "-X github.com/Ceburu-Systems-Inc/ceburu-host-monitor.Version=1.2.3"`.

Like the OTel Collector's file queue and Fluent Bit's filesystem buffer, delivery never stops on its own:

| Situation | What happens | Counter |
|---|---|---|
| Receiver down or slow | Retries forever, backoff from `retry_initial` (1 s) doubling to `retry_max` (5 min), longer if `Retry-After` asks | `send_errors`, `last_error` |
| Queue reaches `spool_max_bytes` (256 MiB) | The oldest batches are dropped to admit new ones | `dropped` |
| Receiver refuses a batch permanently (an OTLP 4xx other than 429, or an OTLP partial rejection) | That batch is dropped; the queue moves on | `rejected` |
| A queue file is unreadable | It is removed; the queue moves on | `corrupt` |
| JSONL file write fails (disk full, locked) | Output pauses and the file reopens after 1 s, doubling to 1 min; the next row starts on a clean line | `write_errors` |

The counters come from `Spool.Pending()` and `JSONL.Stats()`. The Host Agent shows them in the
selfmon health line and in `monitor_status`. A batch that could not be delivered is reported as a
`delivery_failed` poll and collected again on the next interval, so change state never skips it.

## Finding devices and up/down status

Set `discovery.enabled` and list `ranges`; the same binary then works as an agentless probe that finds
its own devices (see `config.example.yaml`).

- **Sweep** (every `interval`): probes each address by TCP on `ports`. An accepted or refused connection
  proves the host is alive. Banners (SSH, HTTP `Server`, TLS certificate subject) and the open ports give
  a guess of OS and transport: 5986 means WinRM HTTPS, 135 means WMI, an SSH banner means Linux (network
  gear is recognised but needs a hand-written target). When `credentials.vsphere` names a login, a device
  with 443 open is also asked, anonymously, whether it is ESXi or vCenter.
- **Login**: each device that looks monitorable is tried with the `credentials` list for the transport it
  was classified as (never another kind's); the system collector (the hypervisor collector for ESXi and
  vCenter) confirms the guess. An SSH device whose OpenSSH banner names no distribution (appliances and
  NAS boxes look like that) is asked over SNMP first, with the `snmp` list; if SNMP does not answer, SSH
  is tried as usual. Devices a login worked on are written to `targets_file` and polled like any other
  target; the runner restarts itself when that list changes.
- **Status** (every `status_interval`): re-probes known devices and writes a `reachability` batch per
  device: `up` (confirmed state), `probe_alive` (last probe), `consecutive_misses`, `rtt`, `open_ports`.
  `up` turns 0 after `down_after` missed checks and back to 1 on the first answer. Devices stay in
  `state_path` while down.
- **Import file** (`discovery.import_file`, optional): a CSV of single hosts (`ip,mac,os_name,machine_id`),
  re-read every sweep. Listed hosts are always probed and reported, as `unreachable` while they have
  never answered. Discovery's findings win; the file only fills a missing OS and any disagreement is
  flagged in `import_comment`. A missing file means no import, and a broken one keeps the last good list.
- **vCenter guests** (`discovery.vcenter_guests`, optional): every sweep also checks the guest addresses
  of the running Windows and Linux VMs with VMware Tools that a monitored vCenter reported in the last
  hour (never the vCenter's own appliance), so they are logged in to and monitored like any discovered
  device. A guest whose address no range or import names becomes a target of its own,
  `vm:<instance uuid>`; turning the option off makes it a plain device again.
- `hostmonitor -config my.yaml -discover` does one sweep, prints the devices and exits.

Limits: IPv4 only; the import file takes up to `max_hosts` rows (at most 262,144); no ICMP (so a host that
drops every probed port reads as down); SNMP and SSH on Windows are not logged in to automatically. ESXi
and vCenter are, with the `vsphere` list, once an anonymous vSphere probe on 443 has confirmed them.
vCenters are logged in to first, and discovery waits up to two minutes for the monitored ones to list
their hosts: an ESXi host a monitored vCenter manages is collected only through it and never logged in to,
whether discovered, imported or listed under `targets` (its status reads `vcenter_managed`, with no batch
and no failure, or `vcenter_pending` while a monitored peer that may be its vCenter has not yet listed its
hosts). That ownership is kept in the state file across restarts and vCenter outages, and ends when a
vCenter inventory no longer lists the host or the vCenter is no longer monitored.

## Discovery and credential checks

- `discovery.Scanner` runs the CeburuAI Device Scanner executable for anonymous network discovery
  (ICMP, ARP and ports, Windows only) and parses its NDJSON output. `discovery.Registry` assigns stable
  device IDs from strong identifiers. An IP or DNS name alone is never treated as identity.
- `inventory.Scanner.Scan(plan)` is the single discovery entry point for both cases. Anonymous
  scanning, Active Directory computers, credential checks and credentialed enrichment (system and
  network groups through the same collectors as monitoring) are all optional parts of one `Plan`. Their
  results merge into one asset list.
- `credtest` checks 24 credential kinds (SSH, WinRM, WMI, SMB, LDAP, SNMP, vSphere/ESXi, PostgreSQL, MySQL,
  MSSQL, MongoDB, Redis, HTTP/OAuth2, Fortinet, Palo Alto, Meraki, Mist, NetBox, AWS, Azure, GCP and Kubernetes). Failed authentication, denied permission,
  unreachable service and unknown validity each get a distinct result.

## Performance and load

These figures were measured on an i9-9900K running Windows 11 (`go test -bench BenchmarkFleetPoll`).

| Item | Measured |
|---|---|
| Runner overhead (scheduling, hashing, state, encoding) | about 0.3 ms CPU per poll on one core, so about 3,000 polls/s per core |
| 10,000 targets, one group each | about 23 MB heap growth, 84 ms per sweep with stub collectors |
| Local Windows collectors per poll | processes 20 ms, services 65 ms, network with TCP states 85 ms, storage with disk I/O under 1 ms, system 0.2 s (mostly a CPU sampling sleep) |
| PowerShell groups per poll (CPU) | iis 0.6 s |


**Probe sizing**: polls per second = targets × groups / interval, and concurrent workers needed = polls
per second × remote poll latency. For example, 1,000 Windows servers × 4 groups at 30 s is 133 polls/s.
At about 1.5 s per WinRM poll that needs about 200 workers (`limits.workers`, at most 256), with
WinRM's protocol cap raised to match. The probe's own CPU is about 4% of a core, because the PowerShell
cost lands on the monitored servers. Beyond that, shard targets across probes.

All limits are budgets (records, bytes, state entries, Go heap admission), not hard RSS caps. The agent
should still run inside a job object or cgroup.

## Develop

```powershell
go test ./... -timeout 120s
go vet ./...
go test -run '^$' -bench BenchmarkFleetPoll -benchmem .
go test -short ./...                                         # skips the real every-group poll
```

The standalone command (`go run ./cmd/hostmonitor ...` or the built `hostmonitor.exe`):

| Command | What it does |
|---|---|
| `-config my.yaml -check` | Validates the config and lists each target's groups; collects nothing |
| `-config my.yaml -once` | Polls every task once, waits up to 30 s until everything is sent, exits non-zero if a poll failed |
| `-config my.yaml -once -target web-01 -group system,storage` | Same for chosen targets and groups only |
| `-config my.yaml` | Runs until Ctrl+C |
| `-output file.jsonl`, `-http URL`, `-spool dir` | Where telemetry goes (file when the config has no endpoint, else HTTPS through the queue) |

`go test ./...` also polls every group this OS supports on the machine running the tests
(`TestEveryLocalGroupPolls`), runs each command mode end to end (`cmd/hostmonitor`), and the Host
Agent's module tests run the selfmon, credtest and scanner ops.

Requires Go 1.25 or newer.

| Path | Role |
|---|---|
| `types.go`, `config.go` | Telemetry schema; configuration, output options and validation |
| `runner.go` | Tasks, worker pool and schedule, triggers, status and summary |
| `poll.go` | One poll: collect, compare, deliver, commit; failure codes and messages |
| `state.go` | Change hashes, event cursors, state budget and the state file |
| `collectors/` | `native.go` (local Go collectors and files), `collectors.go` (dispatch, scripts); `scripts/windows`, `scripts/linux` hold the remote scripts |
| `transport/` | Local, SSH (pooled), WinRM (PowerShell remoting) and WMI command execution |
| `snmp/`, `hypervisor/` | SNMP; vSphere, Hyper-V and libvirt |
| `monitor/` | Assembles all collectors, plus LDAP and DNS response checks |
| `delivery/` | `Open` (one output for agent and command), JSONL, HTTPS (JSON and OTLP), disk spool |
| `discovery/`, `inventory/`, `asset/` | Scanner adapter, identity registry, unified discovery, asset model |
| `credtest/` | Credential checks: `host.go`, `db.go`, `http.go`, `cloud.go`, `checker.go` |
| `cmd/hostmonitor/` | Standalone runner for testing a config |
