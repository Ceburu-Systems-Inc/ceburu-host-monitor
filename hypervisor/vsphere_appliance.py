import json, os, socket, struct, sys, time

# REQUEST is prepended by the agent: {"detail": bool, "services": [vCenter service ids]}.
detail = bool(REQUEST.get('detail'))
wanted = [s for s in REQUEST.get('services') or [] if s and all(c.isalnum() or c in '._-' for c in s)]

def rd(path):
    try:
        with open(path, 'r', encoding='utf-8', errors='replace') as f:
            return f.read()
    except Exception:
        return ''

def cpu_rows():
    out = {}
    for ln in rd('/proc/stat').splitlines():
        if ln.startswith('cpu'):
            f = ln.split()
            v = [int(x) for x in f[1:]]
            out[f[0]] = (sum(v), v[3] + (v[4] if len(v) > 4 else 0))
    return out

def busy(a, b):
    if not a or not b or b[0] <= a[0]:
        return None
    return max(0.0, min(100.0, (1.0 - (b[1] - a[1]) / float(b[0] - a[0])) * 100.0))

def okdisk(n):
    if n.startswith(('loop', 'ram', 'dm-', 'fd', 'md')): return False
    if n.startswith('nvme') and 'p' in n[4:]: return False
    if len(n) >= 4 and n[-1].isdigit() and n[:3] in ('sda','sdb','sdc','sdd','sde','sdf','sdg','sdh','sdi','sdj','sdk','vda','vdb','vdc','vdd','hda','hdb','xvd'): return False
    return True

def diskstats():
    out = {}
    for ln in rd('/proc/diskstats').splitlines():
        p = ln.split()
        if len(p) >= 14 and okdisk(p[2]):
            out[p[2]] = [int(p[3]), int(p[7]), int(p[5]), int(p[9]), int(p[12])]
    return out

def netdev():
    out = {}
    for ln in rd('/proc/net/dev').splitlines()[2:]:
        if ':' not in ln: continue
        nm, rest = ln.split(':', 1)
        p = rest.split()
        if len(p) >= 16:
            out[nm.strip()] = (int(p[0]), int(p[8]), int(p[2]) + int(p[3]), int(p[10]) + int(p[11]))
    return out

def procs():
    out = {}
    for pid in os.listdir('/proc'):
        if not pid.isdigit(): continue
        try:
            st = rd('/proc/%s/stat' % pid); r = st.rfind(')'); f = st[r + 2:].split()
            ticks = int(f[11]) + int(f[12])
        except Exception:
            continue
        rb = wb = 0
        for ln in rd('/proc/%s/io' % pid).splitlines():
            if ln.startswith('read_bytes:'): rb = int(ln.split()[1])
            elif ln.startswith('write_bytes:'): wb = int(ln.split()[1])
        out[int(pid)] = (rb, wb, ticks, st[st.find('(') + 1:r], f)
    return out

c1, n1, d1, p1 = cpu_rows(), netdev(), diskstats(), procs()
w0 = time.time(); time.sleep(1); wdt = max(time.time() - w0, 0.001)
c2, n2, d2, p2 = cpu_rows(), netdev(), diskstats(), procs()

mem = {}
for ln in rd('/proc/meminfo').splitlines():
    k, _, v = ln.partition(':')
    try: mem[k] = int(v.split()[0]) * 1024
    except Exception: pass
mt = mem.get('MemTotal', 0); ma = mem.get('MemAvailable', mem.get('MemFree', 0))
up = float((rd('/proc/uptime').split() or ['0'])[0])
cores = os.cpu_count() or 1
clk = os.sysconf('SC_CLK_TCK'); page = os.sysconf('SC_PAGE_SIZE')
out = {'memory_total': mt, 'memory_used': max(mt - ma, 0), 'swap_total': mem.get('SwapTotal', 0),
       'swap_used': max(mem.get('SwapTotal', 0) - mem.get('SwapFree', 0), 0), 'uptime': up, 'kernel': os.uname().release,
       'logical_processors': cores, 'load': list(os.getloadavg()), 'restart_window_hours': round(up / 3600.0, 4)}
pct = busy(c1.get('cpu'), c2.get('cpu'))
if pct is not None: out['cpu_percent'] = round(pct, 2)
out['usage_per_core'] = [{'cpu': k[3:], 'usage': round(busy(c1[k], c2[k]), 2)} for k in sorted(c2, key=lambda x: (len(x), x))
                         if k != 'cpu' and busy(c1.get(k), c2[k]) is not None]
for ln in rd('/proc/cpuinfo').splitlines():
    if ln.startswith('model name'):
        out['cpu_model'] = ln.split(':', 1)[1].strip(); break
freqs = {i: int(rd('/sys/devices/system/cpu/cpu%d/cpufreq/scaling_cur_freq' % i) or 0) for i in range(cores)}
freqs = {i: f for i, f in freqs.items() if f > 0}
if freqs:
    out['frequency_ghz'] = round(sum(freqs.values()) / len(freqs) / 1e6, 3)
    for key, name in (('max_frequency_ghz', 'scaling_max_freq'), ('min_frequency_ghz', 'scaling_min_freq')):
        vals = [int(rd('/sys/devices/system/cpu/cpu%d/cpufreq/%s' % (i, name)) or 0) for i in freqs]
        if all(vals):
            out[key] = round((max(vals) if key[1] == 'a' else min(vals)) / 1e6, 3)
threads = 0
for pid in p2:
    try: threads += len(os.listdir('/proc/%d/task' % pid))
    except Exception: pass
out['thread_count'] = threads
users = []
for ln in os.popen('who 2>/dev/null').read().splitlines():
    p = ln.split()
    if p and p[0] not in users: users.append(p[0])
out['logged_in_users'] = users

skip = {'squashfs','tmpfs','ramfs','overlay','overlayfs','proc','sysfs','devtmpfs','cgroup2','cgroup','autofs','tracefs','debugfs','securityfs',
        'pstore','bpf','hugetlbfs','mqueue','fusectl','configfs','binfmt_misc','efivarfs','devpts','iso9660','udf'}
fs, seen = [], set()
for ln in rd('/proc/mounts').splitlines():
    p = ln.split()
    if len(p) < 3 or not p[0].startswith('/dev/') or p[2] in skip: continue
    mnt = p[1].replace('\\040', ' ')
    if mnt in seen: continue
    try: v = os.statvfs(mnt)
    except Exception: continue
    total = v.f_frsize * v.f_blocks
    if total <= 0: continue
    seen.add(mnt)
    fs.append({'device': p[0], 'mountpoint': mnt, 'type': p[2], 'total': total,
               'used': min(v.f_frsize * max(v.f_blocks - v.f_bfree, 0), total), 'free': min(v.f_frsize * v.f_bavail, total)})
out['filesystems'] = fs

out['disks'] = [{'name': nm, 'read_bytes_per_sec': round((cur[2] - d1[nm][2]) * 512.0 / wdt, 2), 'write_bytes_per_sec': round((cur[3] - d1[nm][3]) * 512.0 / wdt, 2),
                 'io_utilization_percent': round(min((cur[4] - d1[nm][4]) / (10.0 * wdt), 100.0), 2),
                 'iops': round((cur[0] - d1[nm][0] + cur[1] - d1[nm][1]) / wdt, 2)} for nm, cur in sorted(d2.items()) if nm in d1]

def ipv4(name):
    try:
        import fcntl
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            return socket.inet_ntoa(fcntl.ioctl(s.fileno(), 0x8915, struct.pack('256s', name[:15].encode()))[20:24])
    except Exception:
        return ''

nics = []
for nm, cur in sorted(n2.items()):
    if nm == 'lo': continue
    pv = n1.get(nm, (0, 0, 0, 0))
    nics.append({'name': nm, 'mac': rd('/sys/class/net/%s/address' % nm).strip(), 'ipv4': ipv4(nm),
                 'in_octets': cur[0], 'out_octets': cur[1], 'in_errors': cur[2], 'out_errors': cur[3],
                 'in_kbps': round(max(cur[0] - pv[0], 0) * 8.0 / 1024.0 / wdt, 2), 'out_kbps': round(max(cur[1] - pv[1], 0) * 8.0 / 1024.0 / wdt, 2),
                 'in_errors_per_min': round(max(cur[2] - pv[2], 0) / wdt * 60, 2), 'out_errors_per_min': round(max(cur[3] - pv[3], 0) / wdt * 60, 2)})
out['interfaces'] = nics

# Per-process figures over the shared window, joined to services by PID.
rows = {}
for pid, cur in p2.items():
    f = cur[4]
    try: rss = int(f[21]) * page
    except Exception: rss = 0
    row = {'pid': pid, 'ppid': int(f[1]), 'state': f[0], 'name': cur[3], 'memory_bytes': rss,
           'memory_percent': round(100.0 * rss / mt, 2) if mt else 0.0, 'thread_count': int(f[17]), 'cpu_percent': 0.0,
           'read_bytes_per_sec': 0.0, 'write_bytes_per_sec': 0.0}
    prev = p1.get(pid)
    if prev:
        row['cpu_percent'] = round(min(max(cur[2] - prev[2], 0) / float(clk) / (wdt * max(cores, 1)) * 100.0, 100.0), 2)
        row['read_bytes_per_sec'] = round(max(cur[0] - prev[0], 0) / wdt, 2)
        row['write_bytes_per_sec'] = round(max(cur[1] - prev[1], 0) / wdt, 2)
    rows[pid] = row

def counters(pid):
    r = rows.get(pid)
    if not r: return {'counters_available': False}
    return {'counters_available': True, 'cpu_percent': r['cpu_percent'], 'memory_bytes': r['memory_bytes'], 'memory_percent': r['memory_percent'],
            'read_bytes_per_sec': r['read_bytes_per_sec'], 'write_bytes_per_sec': r['write_bytes_per_sec']}

if detail:
    out['processes'] = sorted(rows.values(), key=lambda r: r['pid'])
    for r in out['processes']:
        try: r['command_line'] = rd('/proc/%d/cmdline' % r['pid']).replace('\0', ' ').strip()[:1024]
        except Exception: pass
    units = {}
    if wanted:
        raw = os.popen("systemctl show -p Id,LoadState,Description,MainPID,NRestarts,User,MemoryCurrent --no-pager " +
                       ' '.join(s + '.service' for s in wanted) + ' 2>/dev/null').read()
        for block in raw.split('\n\n'):
            d = dict(ln.split('=', 1) for ln in block.splitlines() if '=' in ln)
            if not d.get('Id', '').endswith('.service') or d.get('LoadState') in ('not-found', ''): continue
            def num(v):
                try:
                    n = int(v)
                    return 0 if n < 0 or n >= 18446744073709551615 else n
                except Exception:
                    return 0
            pid = num(d.get('MainPID'))
            u = {'pid': pid, 'account': d.get('User') or 'root', 'display_name': d.get('Description', ''), 'restarts': num(d.get('NRestarts'))}
            u.update(counters(pid) if pid else {'counters_available': False})
            mc = num(d.get('MemoryCurrent'))
            if mc > 0:
                u['memory_bytes'] = mc; u['counters_available'] = True
            units[d['Id'][:-8]] = u
    out['units'] = units
    vmon, complete = {}, False
    cli = next((c for c in ('/usr/sbin/vmon-cli', '/usr/lib/vmware-vmon/vmon-cli', '/bin/vmon-cli', '/usr/bin/vmon-cli') if os.path.exists(c)), None)
    if cli:
        names, bad = [], False
        lp = os.popen(cli + ' --list 2>/dev/null'); lo = lp.read(); lrc = lp.close()
        for ln in lo.splitlines():
            n = ln.strip()
            if not n: continue
            if not all(c.isalnum() or c in '._-' for c in n): bad = True; continue
            if n not in names: names.append(n)
        if names:
            cur, kvs = None, {}
            cmd = 'for s in ' + ' '.join(names) + '; do echo "@@CEBURU_VMON@@$s"; ' + cli + ' --status "$s" 2>/dev/null; done'
            for ln in os.popen(cmd).read().splitlines():
                if ln.startswith('@@CEBURU_VMON@@'):
                    cur = ln[15:].strip(); kvs[cur] = {}; continue
                if cur and ':' in ln:
                    k, v = ln.split(':', 1); kvs[cur][''.join(c for c in k.lower() if c.isalnum())] = v.strip()
            for n in names:
                kv = kvs.get(n, {}); pid = 0
                for k in ('mainprocessid', 'processid', 'pid'):
                    try: pid = int((kv.get(k, '') or '0').split()[0])
                    except Exception: pid = 0
                    if pid > 0: break
                row = {'pid': max(pid, 0), 'account': kv.get('runasuser', '') or kv.get('user', ''),
                       'run_state': kv.get('runstate', ''), 'start_type': kv.get('starttype', ''), 'health': kv.get('healthstate', '')}
                row.update(counters(pid) if pid > 0 else {'counters_available': False})
                vmon[n] = row
        complete = lrc is None and bool(names) and not bad and len(vmon) == len(names)
    out['vmon'] = vmon; out['vmon_complete'] = complete
sys.stdout.write('CEBURU_APPLIANCE:' + json.dumps(out, separators=(',', ':')) + '\n')
sys.stdout.flush()
