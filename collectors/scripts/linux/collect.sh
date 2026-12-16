# Ceburu Linux collector in POSIX sh + awk, for targets without Python 3 (Alpine, BusyBox, minimal
# images). Covers system, storage, network, processes and services with the same record IDs and
# envelope as collect.py; other groups report the missing dependency. Request JSON arrives on stdin.
LC_ALL=C
export LC_ALL
request=$(cat)
group=$(printf '%s' "$request" | sed -n 's/^{"group":"\([a-z_]*\)".*/\1/p')
limit=$(printf '%s' "$request" | sed -n 's/.*"max_records":\([0-9]*\).*/\1/p')
budget=$(printf '%s' "$request" | sed -n 's/.*"max_bytes":\([0-9]*\).*/\1/p')
hz=$(getconf CLK_TCK 2>/dev/null || echo 100)

# Shared awk helpers: JSON string escaping and metric objects. Concatenation, not gsub, so
# backslashes behave the same in every awk.
AWK_LIB='
function esc(s,   out, i, c) {
  out = ""
  for (i = 1; i <= length(s); i++) {
    c = substr(s, i, 1)
    if (c == "\\") out = out "\\\\"; else if (c == "\"") out = out "\\\""; else if (c < " ") out = out " "; else out = out c
  }
  return "\"" out "\""
}
function metric(v, unit, kind) { return sprintf("{\"value\":%s,\"unit\":\"%s\",\"type\":\"%s\"}", num(v), unit, kind) }
function num(v) { return (v == int(v)) ? sprintf("%.0f", v) : sprintf("%.6f", v) }
'

# emit wraps one JSON record per line into the envelope, enforcing the record and byte limits;
# a "#partial" line marks the result partial.
emit() {
	awk -v limit="${limit:-1000}" -v budget="${budget:-1048576}" '
		/^#partial$/ { partial = 1; next }
		{ if (n >= limit || used + length($0) + 1 > budget) { partial = 1; next }
		  rows = rows (n ? "," : "") $0; n++; used += length($0) + 1 }
		END { printf "{\"records\":[%s],\"partial\":%s}\n", rows, (partial ? "true" : "false") }' used=512
}

fail() { printf '{"error":"%s"}\n' "$1"; exit 0; }

collect_system() {
	# Capture every cpu line so host total and per-core share one sample window.
	stat1=$(grep '^cpu' /proc/stat)
	sleep 0.2 2>/dev/null || sleep 1
	{
		printf '%s\n' "$stat1" | sed 's/^/STAT1 /'
		grep '^cpu' /proc/stat | sed 's/^/STAT2 /'
		cat /proc/meminfo
		echo "UPTIME $(cut -d ' ' -f 1 /proc/uptime)"
		echo "LOAD $(cut -d ' ' -f 1-3 /proc/loadavg)"
		set -- /proc/[0-9]*
		echo "PROCS $#"
		echo "CPUS $(grep -c '^processor' /proc/cpuinfo)"
		grep -m 1 '^model name' /proc/cpuinfo | sed 's/^[^:]*: */MODEL /'
		echo "HOST $(cat /proc/sys/kernel/hostname)"
		echo "KERNEL $(uname -r)"
		echo "ARCH $(uname -m)"
		if [ -r /proc/sys/fs/file-nr ]; then echo "HANDLES $(awk '{print $1}' /proc/sys/fs/file-nr)"; fi
		threads=0
		for dir in /proc/[0-9]*/task; do
			[ -d "$dir" ] || continue
			set -- "$dir"/*
			threads=$((threads + $#))
		done
		echo "THREADS $threads"
		for pair in sys_vendor:manufacturer product_name:model product_serial:serial; do
			file=/sys/class/dmi/id/${pair%%:*}
			[ -e "$file" ] || continue
			if value=$(cat "$file" 2>/dev/null); then echo "DMI ${pair#*:} $value"; else echo "#partial"; fi
		done
	} | awk -v hz="$hz" "$AWK_LIB"'
		/^#partial$/ { print; next }
		$1 == "STAT1" && $2 == "cpu" {
			for (i = 3; i <= 10; i++) a[i] = $i
			for (i = 3; i <= NF && i <= 12; i++) cpu[i] = $i
			next
		}
		$1 == "STAT1" && $2 ~ /^cpu[0-9]+$/ {
			core = substr($2, 4)
			for (i = 3; i <= 10; i++) ca[core, i] = $i
			cores[core] = 1
			next
		}
		$1 == "STAT2" && $2 == "cpu" {
			for (i = 3; i <= 10; i++) { b[i] = $i; total += b[i] - a[i] }
			next
		}
		$1 == "STAT2" && $2 ~ /^cpu[0-9]+$/ {
			core = substr($2, 4)
			cores[core] = 1
			ctotal = 0
			for (i = 3; i <= 10; i++) {
				cb[core, i] = $i
				ctotal += $i - ca[core, i]
			}
			if (ctotal > 0)
				cpercent[core] = 100 * (1 - (((cb[core, 6] + cb[core, 7]) - (ca[core, 6] + ca[core, 7])) / ctotal))
			next
		}
		$1 ~ /^(MemTotal|MemAvailable|SwapTotal|SwapFree):$/ { mem[substr($1, 1, length($1) - 1)] = $2 * 1024; next }
		$1 == "LOAD" { m = m sprintf(",\"load_1\":%s,\"load_5\":%s,\"load_15\":%s", metric($2 + 0, "1", "gauge"), metric($3 + 0, "1", "gauge"), metric($4 + 0, "1", "gauge")); next }
		$1 == "PROCS" { m = m ",\"process_count\":" metric($2 + 0, "{process}", "gauge"); next }
		$1 == "CPUS" { cpus = $2 + 0; next }
		$1 == "MODEL" { model = substr($0, 7); next }
		$1 == "UPTIME" { m = m ",\"uptime\":" metric($2 + 0, "s", "gauge"); next }
		$1 == "HOST" { host = substr($0, 6); next }
		$1 == "KERNEL" { kernel = $2; next }
		$1 == "ARCH" { arch = $2; next }
		$1 == "HANDLES" { if ($2 + 0 > 0) m = m ",\"cpu_handle_count\":" metric($2 + 0, "1", "gauge"); next }
		$1 == "THREADS" { if ($2 + 0 > 0) m = m ",\"cpu_thread_count\":" metric($2 + 0, "1", "gauge"); next }
		$1 == "DMI" { dmi = dmi sprintf(",\"%s\":%s", $2, esc(substr($0, length($2) + 6))); next }
		END {
			split("user nice system idle iowait irq softirq steal guest guest_nice", names, " ")
			for (i = 3; i <= 12; i++) if (i in cpu) m = m sprintf(",\"cpu_%s\":%s", names[i - 2], metric(cpu[i] / hz, "s", "counter"))
			if (total > 0) m = m ",\"cpu_percent\":" metric(100 * (1 - ((b[6] + b[7] - a[6] - a[7]) / total)), "%", "gauge")
			else print "#partial"
			if (("MemTotal" in mem) && ("MemAvailable" in mem) && mem["MemTotal"] > 0)
				m = m sprintf(",\"memory_total\":%s,\"memory_available\":%s,\"memory_used\":%s,\"memory_used_percent\":%s", metric(mem["MemTotal"], "By", "gauge"),
				  metric(mem["MemAvailable"], "By", "gauge"), metric(mem["MemTotal"] - mem["MemAvailable"], "By", "gauge"), metric(100 * (mem["MemTotal"] - mem["MemAvailable"]) / mem["MemTotal"], "%", "gauge"))
			if (("SwapTotal" in mem) && ("SwapFree" in mem))
				m = m sprintf(",\"swap_total\":%s,\"swap_used\":%s", metric(mem["SwapTotal"], "By", "gauge"), metric(mem["SwapTotal"] - mem["SwapFree"], "By", "gauge"))
			if (cpus) {
				dmi = dmi ",\"cpu_logical_cores\":" cpus
				m = m ",\"cpu_logical_processors\":" metric(cpus, "1", "gauge") ",\"cpu_cores\":" metric(cpus, "1", "gauge")
			}
			if (model != "") dmi = dmi ",\"cpu_model\":" esc(model)
			printf "{\"id\":\"host\",\"attributes\":{\"hostname\":%s,\"os\":\"linux\",\"kernel_version\":%s,\"architecture\":%s%s},\"metrics\":{%s}}\n", esc(host), esc(kernel), esc(arch), dmi, substr(m, 2)
			for (core in cpercent) {
				printf "{\"id\":%s,\"attributes\":{\"cpu\":%s},\"metrics\":{\"usage_per_core\":%s}}\n", esc("cpu:" core), esc(core), metric(cpercent[core], "%", "gauge")
			}
		}'
}

collect_storage() {
	tab=$(printf '\t')
	while read -r device mount fs _; do
		case $fs in proc | sysfs | cgroup | cgroup2 | devpts | securityfs | debugfs | tracefs) continue ;; esac
		mount=$(printf '%s' "$mount" | sed "s/\\\\040/ /g; s/\\\\011/$tab/g; s/\\\\134/\\\\/g")
		usage=$(df -P -k "$mount" 2>/dev/null | awk 'NR == 2 { print $2, $3 }')
		if [ -z "$usage" ]; then echo "#partial"; continue; fi
		printf '%s\t%s\t%s\t%s\n' "$device" "$mount" "$fs" "$usage"
	done </proc/mounts | awk -F '\t' "$AWK_LIB"'
		/^#partial$/ { print; next }
		{ split($4, u, " "); total = u[1] * 1024; used = u[2] * 1024
		  pct = total > 0 ? ",\"used_percent\":" metric(100 * used / total, "%", "gauge") : ""
		  printf "{\"id\":%s,\"attributes\":{\"device\":%s,\"mountpoint\":%s,\"filesystem\":%s},\"metrics\":{\"total\":%s,\"used\":%s,\"free\":%s%s}}\n",
		    esc($1 ":" $2), esc($1), esc($2), esc($3), metric(total, "By", "gauge"), metric(used, "By", "gauge"), metric(total - used, "By", "gauge"), pct }'
	# Per-disk I/O from /proc/diskstats (512-byte sectors); loop and ram devices are skipped.
	awk "$AWK_LIB"'
		NF >= 13 && $3 !~ /^(loop|ram)/ {
			printf "{\"id\":%s,\"attributes\":{\"disk\":%s},\"metrics\":{\"read_ops\":%s,\"read_bytes\":%s,\"write_ops\":%s,\"write_bytes\":%s,\"io_time\":%s}}\n",
			  esc("disk:" $3), esc($3), metric($4, "{operation}", "counter"), metric($6 * 512, "By", "counter"), metric($8, "{operation}", "counter"),
			  metric($10 * 512, "By", "counter"), metric($13 / 1000, "s", "counter")
		}' /proc/diskstats
}

collect_network() {
	{
		# "ip" prints IPv4 and compressed IPv6 with prefixes; without it addresses are left out.
		ip -o addr show 2>/dev/null | awk '{ print "ADDR", $2, $4 }'
		for dir in /sys/class/net/*; do
			[ -e "$dir" ] || continue
			echo "MAC ${dir##*/} $(cat "$dir/address" 2>/dev/null)"
			echo "MTU ${dir##*/} $(cat "$dir/mtu" 2>/dev/null)"
		done
		tail -n +3 /proc/net/dev | sed 's/:/ /'
	} | awk "$AWK_LIB"'
		$1 == "ADDR" { addresses[$2] = addresses[$2] (addresses[$2] == "" ? "" : ",") esc($3); next }
		$1 == "MAC" { mac[$2] = $3; next }
		$1 == "MTU" { mtu[$2] = $3; next }
		{
			name = $1
			split("received_bytes:2:By received_packets:3:{packet} receive_errors:4:{error} receive_drops:5:{packet} sent_bytes:10:By sent_packets:11:{packet} send_errors:12:{error} send_drops:13:{packet}", spec, " ")
			m = ""
			for (i = 1; i <= 8; i++) { split(spec[i], s, ":"); m = m (i > 1 ? "," : "") sprintf("\"%s\":%s", s[1], metric($(s[2]) + 0, s[3], "counter")) }
			if (!(name in mac) || !(name in mtu)) print "#partial"
			printf "{\"id\":%s,\"attributes\":{\"interface\":%s,\"scope\":\"host_interface\",\"addresses\":[%s],\"mac_address\":%s,\"mtu\":%s},\"metrics\":{%s}}\n",
			  esc(name), esc(name), addresses[name], esc(mac[name]), esc(mtu[name]), m
		}'
	# TCP connections per state, as the native "tcp" record.
	cat /proc/net/tcp /proc/net/tcp6 2>/dev/null | awk "$AWK_LIB"'
		BEGIN { split("01:established 02:syn_sent 03:syn_recv 04:fin_wait1 05:fin_wait2 06:time_wait 07:close 08:close_wait 09:last_ack 0A:listen 0B:closing", pairs, " ")
		        for (i in pairs) { split(pairs[i], kv, ":"); name[kv[1]] = kv[2] } }
		$4 in name { count[name[$4]]++ }
		END { for (s in count) m = m sprintf(",\"tcp_%s\":%s", s, metric(count[s], "{connection}", "gauge"))
		      printf "{\"id\":\"tcp\",\"attributes\":{\"scope\":\"host_tcp\"},\"metrics\":{%s}}\n", substr(m, 2) }'
}

collect_processes() {
	page=$(getconf PAGESIZE 2>/dev/null || echo 4096)
	boot=$(awk '$1 == "btime" { print $2 }' /proc/stat)
	{
		grep -sH -e '^read_bytes' -e '^write_bytes' /proc/[0-9]*/io
		echo "#partial-check"
		cat /proc/[0-9]*/stat 2>/dev/null
	} | awk -v hz="$hz" -v page="$page" -v boot="$boot" "$AWK_LIB"'
		/^#partial-check$/ { stats = 1; next }
		!stats { split($1, p, "/"); key = substr(p[4], 4, length(p[4]) - 4); io[p[3], key] = $2; next } # /proc/PID/io:read_bytes:
		{
			lp = index($0, "("); rp = 0 # the name may itself contain ")", so take the last one
			for (i = length($0); i > lp; i--) if (substr($0, i, 1) == ")") { rp = i; break }
			if (!lp || !rp) { print "#partial"; next }
			pid = substr($0, 1, lp - 2); name = substr($0, lp + 1, rp - lp - 1)
			n = split(substr($0, rp + 2), f, " ")
			if (n < 22) { print "#partial"; next }
			created = boot * 1000 + int(f[20] * 1000 / hz)
			m = sprintf("\"cpu_user\":%s,\"cpu_system\":%s,\"virtual_memory\":%s,\"resident_memory\":%s,\"threads\":%s",
			  metric(f[12] / hz, "s", "counter"), metric(f[13] / hz, "s", "counter"), metric(f[21], "By", "gauge"), metric(f[22] * page, "By", "gauge"), metric(f[18], "{thread}", "gauge"))
			if ((pid, "read_bytes") in io) m = m sprintf(",\"read_bytes\":%s,\"write_bytes\":%s", metric(io[pid, "read_bytes"], "By", "counter"), metric(io[pid, "write_bytes"], "By", "counter"))
			else print "#partial"
			printf "{\"id\":\"%s:%s\",\"attributes\":{\"pid\":%s,\"name\":%s,\"parent_pid\":%s,\"state\":%s,\"created_unix_ms\":%s},\"metrics\":{%s}}\n",
			  pid, num(created), pid, esc(name), f[2], esc(f[1]), num(created), m
		}'
}

collect_services() {
	systemctl list-units --type=service --all --no-legend --plain --no-pager 2>/dev/null | awk "$AWK_LIB"'
		NF >= 4 { printf "{\"id\":%s,\"attributes\":{\"name\":%s,\"load_state\":%s,\"active_state\":%s,\"sub_state\":%s}}\n", esc($1), esc($1), esc($2), esc($3), esc($4) }'
}

[ -r /proc/stat ] || fail "/proc is not readable on the target"
command -v awk >/dev/null 2>&1 || fail "the shell collector needs awk on the target: executable file not found"
case $group in
services)
	command -v systemctl >/dev/null 2>&1 || fail "services needs systemd on the target: executable file not found"
	collect_services | emit
	;;
system | storage | network | processes) "collect_$group" | emit ;;
*) fail "$group needs python3 on the target (the shell fallback covers system, storage, network, processes and services): executable file not found" ;;
esac
