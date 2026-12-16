import datetime, hashlib, json, os, pathlib, shutil, socket, ssl, stat, struct, subprocess, sys, time

request = json.load(sys.stdin)
group = request['group']
options = request.get('options') or {}
limit = max(1, min(int(request.get('max_records', 1000)), 100000))
budget = max(128, int(request.get('max_bytes', 1048576)))
result = {'records': [], 'partial': False}
used_bytes = 512
read_cap = 16 * 1024 * 1024

def add(identity, attributes=None, metrics=None):
    global used_bytes
    row = {'id': str(identity)}
    if attributes is not None: row['attributes'] = attributes
    if metrics is not None: row['metrics'] = metrics
    if len(result['records']) >= limit:
        result['partial'] = True
        return False
    size = len(json.dumps(row, ensure_ascii=True).encode()) + 1
    if used_bytes + size > budget:
        result['partial'] = True
        return False
    result['records'].append(row)
    used_bytes += size
    return True

def metric(value, unit, kind='gauge'):
    return {'value': value, 'unit': unit, 'type': kind}

def read(path, max_bytes=65536):
    with open(path, 'r', encoding='utf-8', errors='replace') as stream:
        value = stream.read(max_bytes + 1)
    if len(value) > max_bytes: raise RuntimeError('read limit exceeded: ' + path)
    return value

def lines(command, max_line=65536):
    process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    completed = False
    try:
        while True:
            line = process.stdout.readline(max_line + 1)
            if not line: break
            if len(line) > max_line: raise RuntimeError('subprocess line exceeds read limit')
            yield line.decode('utf-8', errors='replace').rstrip('\n')
        completed = True
        error = process.stderr.read(4096).decode('utf-8', errors='replace')
        status = process.wait()
        if status != 0 or 'not seeing messages' in error or 'insufficient permissions' in error:
            raise RuntimeError(error.strip() or command[0] + ' failed')
    finally:
        if not completed: process.terminate()
        process.stdout.close()
        process.stderr.close()
        try: process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()

def run_text(command):
    try:
        done = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=5)
        return done.stdout[:65536].decode('utf-8', errors='replace').strip()
    except (OSError, subprocess.SubprocessError):
        return ''

def read_head(path, max_chars):
    try:
        with open(path, 'r', encoding='utf-8', errors='replace') as stream:
            return stream.read(max_chars)
    except OSError:
        return ''

def os_release():
    values = {}
    for line in read_head('/etc/os-release', 16384).splitlines():
        if '=' in line and not line.lstrip().startswith('#'):
            key, value = line.split('=', 1)
            values[key.strip()] = value.strip().strip('"').strip("'")
    return values

def file_record(path):
    info = os.lstat(path)
    attrs = {'path': path, 'size_bytes': info.st_size, 'mode': oct(stat.S_IMODE(info.st_mode)), 'modified_unix_ns': info.st_mtime_ns}
    if not stat.S_ISREG(info.st_mode):
        attrs['hash_status'] = 'not_regular'
        result['partial'] = True
    elif info.st_size > read_cap:
        attrs['hash_status'] = 'read_limit'
        result['partial'] = True
    else:
        digest = hashlib.sha256()
        consumed = 0
        with open(path, 'rb') as stream:
            while True:
                chunk = stream.read(min(65536, read_cap + 1 - consumed))
                if not chunk: break
                consumed += len(chunk)
                digest.update(chunk)
                if consumed > read_cap: break
            after = os.fstat(stream.fileno())
        if consumed > read_cap or after.st_ino != info.st_ino or after.st_dev != info.st_dev or after.st_size != info.st_size or after.st_mtime_ns != info.st_mtime_ns:
            attrs['hash_status'] = 'read_failed_or_changed'
            result['partial'] = True
        else: attrs['sha256'] = digest.hexdigest()
    return attrs

def _cpu_stat_rows():
    """Return (total_fields, [(core_index, fields), ...]) from /proc/stat."""
    total, cores = None, []
    for line in read('/proc/stat', 1048576).splitlines():
        if not line.startswith('cpu'):
            continue
        parts = line.split()
        fields = list(map(int, parts[1:]))
        if parts[0] == 'cpu':
            total = fields
        elif parts[0].startswith('cpu') and parts[0][3:].isdigit():
            cores.append((int(parts[0][3:]), fields))
    return total, cores

def _cpu_busy_percent(first, second):
    """Busy percent over a sample window; idle is idle+iowait, matching the C++ Linux script."""
    a, b = first[:8], second[:8]
    if len(a) < 5 or len(b) < 5:
        return None
    total = sum(b) - sum(a)
    if total <= 0:
        return None
    idle = (b[3] + b[4]) - (a[3] + a[4])
    return 100.0 * (1.0 - (idle / total))

def collect_system():
    # Same metric names as the native Go collector.
    mem = {}
    for line in read('/proc/meminfo').splitlines():
        key, value = line.split(':', 1)
        mem[key] = int(value.split()[0]) * 1024
    metrics = {'uptime': metric(float(read('/proc/uptime').split()[0]), 's'), 'up': metric(1, '1')}
    if 'MemTotal' in mem and 'MemAvailable' in mem:
        total, available = mem['MemTotal'], mem['MemAvailable']
        metrics.update(memory_total=metric(total, 'By'), memory_available=metric(available, 'By'), memory_used=metric(total - available, 'By'),
                       memory_used_percent=metric(100.0 * (total - available) / total if total else 0, '%'))
    if 'SwapTotal' in mem and 'SwapFree' in mem:
        metrics.update(swap_total=metric(mem['SwapTotal'], 'By'), swap_used=metric(mem['SwapTotal'] - mem['SwapFree'], 'By'),
                       swap_used_percent=metric(100.0 * (mem['SwapTotal'] - mem['SwapFree']) / mem['SwapTotal'] if mem['SwapTotal'] else 0, '%'))
    load1, load5, load15 = os.getloadavg()
    metrics.update(load_1=metric(load1, '1'), load_5=metric(load5, '1'), load_15=metric(load15, '1'))
    metrics['process_count'] = metric(sum(1 for name in os.listdir('/proc') if name.isdigit()), '{process}')
    first_total, first_cores = _cpu_stat_rows()
    if first_total is None:
        result['partial'] = True
        times = []
    else:
        times = first_total
        for name, value in zip(('user','nice','system','idle','iowait','irq','softirq','steal','guest','guest_nice'), times):
            metrics['cpu_' + name] = metric(int(value) / os.sysconf('SC_CLK_TCK'), 's', 'counter')
    time.sleep(0.2)
    second_total, second_cores = _cpu_stat_rows()
    host_pct = _cpu_busy_percent(first_total or [], second_total or []) if first_total and second_total else None
    if host_pct is not None:
        metrics['cpu_percent'] = metric(host_pct, '%')
    else:
        result['partial'] = True
    logical = os.cpu_count() or 0
    if logical:
        metrics['cpu_logical_processors'] = metric(logical, '1')
        metrics['cpu_cores'] = metric(logical, '1')
    try:
        fields = read('/proc/sys/fs/file-nr').split()
        if fields:
            metrics['cpu_handle_count'] = metric(int(fields[0]), '1')
    except (OSError, ValueError):
        result['partial'] = True
    thread_count = 0
    try:
        for name in os.listdir('/proc'):
            if not name.isdigit():
                continue
            try:
                thread_count += len(os.listdir('/proc/%s/task' % name))
            except OSError:
                pass
    except OSError:
        result['partial'] = True
    if thread_count > 0:
        metrics['cpu_thread_count'] = metric(thread_count, '1')
    freqs = []
    for i in range(max(logical, 1)):
        try:
            freqs.append(int(read('/sys/devices/system/cpu/cpu%d/cpufreq/scaling_cur_freq' % i)))
        except (OSError, ValueError):
            pass
    if freqs:
        metrics['cpu_current_frequency_ghz'] = metric(round(sum(freqs) / len(freqs) / 1e6, 3), 'GHz')
        try:
            mx = [int(read('/sys/devices/system/cpu/cpu%d/cpufreq/scaling_max_freq' % j)) for j in range(len(freqs))]
            mn = [int(read('/sys/devices/system/cpu/cpu%d/cpufreq/scaling_min_freq' % j)) for j in range(len(freqs))]
            if mx:
                metrics['cpu_max_frequency_ghz'] = metric(round(max(mx) / 1e6, 3), 'GHz')
            if mn:
                metrics['cpu_min_frequency_ghz'] = metric(round(min(mn) / 1e6, 3), 'GHz')
        except (OSError, ValueError):
            result['partial'] = True
    else:
        mhz = []
        for line in read('/proc/cpuinfo', 4194304).splitlines():
            if 'cpu MHz' in line:
                try:
                    mhz.append(float(line.split(':', 1)[1].strip()))
                except ValueError:
                    pass
        if mhz:
            cur = round(sum(mhz) / len(mhz) / 1000.0, 3)
            metrics['cpu_current_frequency_ghz'] = metric(cur, 'GHz')
            metrics['cpu_max_frequency_ghz'] = metric(cur, 'GHz')
            metrics['cpu_min_frequency_ghz'] = metric(cur, 'GHz')
    attrs={'hostname': socket.gethostname(), 'os': 'linux', 'kernel_version': os.uname().release, 'architecture': os.uname().machine,
           'cpu_logical_cores': logical or None}
    if attrs['cpu_logical_cores'] is None:
        del attrs['cpu_logical_cores']
    for line in read('/proc/cpuinfo', 4194304).splitlines():
        if line.startswith('model name'):
            attrs['cpu_model'] = line.split(':', 1)[1].strip()
            break
    for key,path in [('manufacturer','/sys/class/dmi/id/sys_vendor'),('model','/sys/class/dmi/id/product_name'),('serial','/sys/class/dmi/id/product_serial')]:
        if not os.path.exists(path):continue
        try:attrs[key]=read(path).strip()
        except OSError:result['partial']=True
    release = os_release()
    os_name = release.get('PRETTY_NAME') or release.get('NAME')
    os_version = release.get('VERSION_ID') or release.get('VERSION')
    machine_id = read_head('/etc/machine-id', 128).strip() or read_head('/var/lib/dbus/machine-id', 128).strip()
    try:
        fqdn = socket.getaddrinfo(attrs['hostname'], None, flags=socket.AI_CANONNAME)[0][3]
    except (OSError, IndexError):
        fqdn = ''
    users = []
    for line in run_text(['who']).splitlines():
        parts = line.split()
        if parts and parts[0] not in users and len(users) < 100: users.append(parts[0])
    virt = run_text(['systemd-detect-virt'])
    if not virt and (os.path.exists('/.dockerenv') or os.path.exists('/run/.containerenv')): virt = 'docker'
    for key, value in (('os_name', os_name), ('os_version', os_version), ('host_id', machine_id), ('fqdn', fqdn), ('virtualization', virt)):
        if value: attrs[key] = value
    attrs['logged_in_users'] = users
    add('host', attrs, metrics)
    # Per-core usage from the same sample window as host cpu_percent (C++ usage_per_core).
    by_first = {idx: fields for idx, fields in first_cores}
    for idx, second in second_cores:
        first = by_first.get(idx)
        if first is None:
            continue
        pct = _cpu_busy_percent(first, second)
        if pct is None:
            continue
        core = str(idx)
        if not add('cpu:' + core, {'cpu': core}, {'usage_per_core': metric(pct, '%')}):
            return

def collect_storage():
    for line in read('/proc/mounts', 1048576).splitlines():
        device, mount, filesystem = line.split()[:3]
        mount = mount.replace('\\040', ' ').replace('\\011', '\t').replace('\\134', '\\')
        if filesystem in ('proc','sysfs','cgroup','cgroup2','devpts','securityfs','debugfs','tracefs'): continue
        try:
            usage = os.statvfs(mount)
            total = usage.f_blocks * usage.f_frsize
            free = usage.f_bfree * usage.f_frsize
            metrics = {'total': metric(total,'By'), 'used': metric(total-free,'By'), 'free': metric(free,'By')}
            if total: metrics['used_percent'] = metric(100.0 * (total - free) / total, '%')
            if usage.f_files: metrics.update(inodes_total=metric(usage.f_files, '{inode}'), inodes_used=metric(usage.f_files - usage.f_ffree, '{inode}'))
            if not add(device + ':' + mount, {'device': device, 'mountpoint': mount, 'filesystem': filesystem}, metrics): return
        except OSError: result['partial'] = True
    # Per-disk I/O from /proc/diskstats (sectors are 512 bytes); loop and ram devices are skipped.
    for line in read('/proc/diskstats', 1048576).splitlines():
        f = line.split()
        if len(f) < 13 or f[2].startswith(('loop', 'ram')): continue
        if not add('disk:' + f[2], {'disk': f[2]}, {'read_ops': metric(int(f[3]), '{operation}', 'counter'), 'read_bytes': metric(int(f[5]) * 512, 'By', 'counter'),
                   'write_ops': metric(int(f[7]), '{operation}', 'counter'), 'write_bytes': metric(int(f[9]) * 512, 'By', 'counter'), 'io_time': metric(int(f[12]) / 1000, 's', 'counter')}): return

def tcp_states():
    names = {'01': 'established', '02': 'syn_sent', '03': 'syn_recv', '04': 'fin_wait1', '05': 'fin_wait2', '06': 'time_wait', '07': 'close', '08': 'close_wait', '09': 'last_ack', '0A': 'listen', '0B': 'closing'}
    counts = {}
    for path in ('/proc/net/tcp', '/proc/net/tcp6'):
        if not os.path.exists(path): continue
        for line in read(path, 64 * 1024 * 1024).splitlines()[1:]:
            state = names.get(line.split()[3])
            if state: counts['tcp_' + state] = counts.get('tcp_' + state, 0) + 1
    return {name: metric(n, '{connection}') for name, n in counts.items()}

def collect_network():
    import fcntl
    ipv6={}
    if os.path.exists('/proc/net/if_inet6'):
        for line in read('/proc/net/if_inet6',1048576).splitlines():
            f=line.split();ipv6.setdefault(f[5],[]).append(socket.inet_ntop(socket.AF_INET6,bytes.fromhex(f[0]))+'/'+str(int(f[2],16)))
    for line in read('/proc/net/dev',1048576).splitlines()[2:]:
        name, counters = line.split(':',1)
        name=name.strip()
        data = list(map(int,counters.split()))
        metrics = {}
        for key,index,unit in [('received_bytes',0,'By'),('received_packets',1,'{packet}'),('receive_errors',2,'{error}'),('receive_drops',3,'{packet}'),('sent_bytes',8,'By'),('sent_packets',9,'{packet}'),('send_errors',10,'{error}'),('send_drops',11,'{packet}')]: metrics[key]=metric(data[index],unit,'counter')
        attrs={'interface':name,'scope':'host_interface','addresses':ipv6.get(name,[])}
        try:
            with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
                value=fcntl.ioctl(sock.fileno(),0x8915,struct.pack('256s',name[:15].encode()))
                attrs['addresses'].append(socket.inet_ntop(socket.AF_INET,value[20:24]))
        except OSError:pass
        for key,path in [('mac_address','address'),('mtu','mtu')]:
            try:attrs[key]=read('/sys/class/net/'+name+'/'+path).strip()
            except OSError:result['partial']=True
        if not add(name,attrs,metrics): break
    add('tcp', {'scope': 'host_tcp'}, tcp_states())

def collect_processes():
    ticks=os.sysconf('SC_CLK_TCK')
    boot=int(next(line.split()[1] for line in read('/proc/stat',1048576).splitlines() if line.startswith('btime ')))
    for entry in os.scandir('/proc'):
        if not entry.name.isdigit(): continue
        if len(result['records']) >= limit: result['partial']=True;break
        try:
            data=read(entry.path+'/stat'); right=data.rfind(')'); fields=data[right+2:].split()
            created=boot*1000+int(fields[19])*1000//ticks
            attrs={'pid':int(entry.name),'name':data[data.find('(')+1:right],'parent_pid':int(fields[1]),'state':fields[0],'created_unix_ms':created}
            metrics={'cpu_user':metric(int(fields[11])/ticks,'s','counter'),'cpu_system':metric(int(fields[12])/ticks,'s','counter'),'virtual_memory':metric(int(fields[20]),'By'),'resident_memory':metric(int(fields[21])*os.sysconf('SC_PAGE_SIZE'),'By'),'threads':metric(int(fields[17]),'{thread}')}
            command_line=read_head(entry.path+'/cmdline',4096).replace('\0',' ').strip()[:1024]
            if command_line:attrs['command_line']=command_line
            try:
                for line in read(entry.path+'/io').splitlines():
                    key,value=line.split(':',1)
                    if key in ('read_bytes','write_bytes'):metrics[key]=metric(int(value),'By','counter')
            except OSError: result['partial']=True
            if not add(entry.name+':'+str(created),attrs,metrics):break
        except (OSError,ValueError,IndexError):result['partial']=True

def collect_files():
    paths=options.get('files') or []
    if not paths:raise RuntimeError('files requires an explicit path allowlist')
    for path in paths:
        try:attrs=file_record(path)
        except OSError as error:attrs={'path':path,'error':str(error)};result['partial']=True
        if not add(path,attrs):break

def collect_services():
    units = []
    for line in lines(['systemctl','list-units','--type=service','--all','--no-legend','--plain','--no-pager']):
        f = line.split(None, 4)
        if len(f) >= 4: units.append((f[0], f[1], f[2], f[3]))
    props = 'Id,MainPID,NRestarts,ExecMainStatus,UnitFileState,MemoryCurrent,CPUUsageNSec,ActiveEnterTimestampMonotonic,User,FragmentPath,Description,Type,Requires,After,TasksCurrent,IOReadBytes,IOWriteBytes'
    detail = {}
    for i in range(0, len(units), 100):
        names = [u[0] for u in units[i:i + 100]]
        try:
            block = {}
            for line in list(lines(['systemctl', 'show', '-p', props, '--no-pager'] + names)) + ['']:
                if not line:
                    if 'Id' in block: detail[block['Id']] = block
                    block = {}
                elif '=' in line:
                    k, v = line.split('=', 1); block[k] = v
        except (RuntimeError, OSError):
            result['partial'] = True
    now_us = float(read('/proc/uptime').split()[0]) * 1e6

    def num(value):
        try: return int(value)
        except (TypeError, ValueError): return None

    def accounted(value):
        # systemd reports uint64 max (or "[not set]") when accounting is off for the unit.
        n = num(value)
        return n if n is not None and n < 2 ** 63 else None

    def dependencies(d):
        text = ';'.join((d.get('Requires') or d.get('After') or '').split())
        return text if len(text) <= 512 else text[:512].rpartition(';')[0]

    pid_units = {}
    for name, _, _, _ in units:
        pid = num(detail.get(name, {}).get('MainPID'))
        if pid: pid_units[pid] = pid_units.get(pid, 0) + 1

    for name, load, active, sub in units:
        d = detail.get(name, {})
        attrs = {'name': name, 'load_state': load, 'active_state': active, 'sub_state': sub}
        pid = num(d.get('MainPID'))
        if pid: attrs['pid'] = pid
        if d.get('UnitFileState'): attrs['unit_file_state'] = d['UnitFileState']
        for key, value in (('account', d.get('User') or 'root'), ('path', d.get('FragmentPath')), ('display_name', (d.get('Description') or '')[:256]),
                           ('service_type', d.get('Type')), ('depends_on', dependencies(d))):
            if value: attrs[key] = value
        m = {'up': metric(int(active == 'active'), '1'),
             'expected_running': metric(int(d.get('UnitFileState') in ('enabled', 'enabled-runtime')), '1')}
        if num(d.get('NRestarts')) is not None: m['restarts'] = metric(num(d['NRestarts']), '{restart}')
        if num(d.get('ExecMainStatus')) is not None: m['exit_code'] = metric(num(d['ExecMainStatus']), '1')
        if accounted(d.get('MemoryCurrent')) is not None: m['working_set'] = metric(accounted(d['MemoryCurrent']), 'By')
        for key, prop, unit, kind in (('thread_count', 'TasksCurrent', '{thread}', 'gauge'), ('read_bytes', 'IOReadBytes', 'By', 'counter'), ('write_bytes', 'IOWriteBytes', 'By', 'counter')):
            if accounted(d.get(prop)) is not None: m[key] = metric(accounted(d[prop]), unit, kind)
        if pid: m['shared_process'] = metric(int(pid_units[pid] > 1), '1')
        if num(d.get('CPUUsageNSec')) is not None: m['cpu_time'] = metric(num(d['CPUUsageNSec']) / 1e9, 's', 'counter')
        entered = num(d.get('ActiveEnterTimestampMonotonic'))
        if active == 'active' and entered: m['uptime'] = metric(max(0.0, (now_us - entered) / 1e6), 's')
        if not add(name, attrs, m): break


try:
    handlers={'system':collect_system,'storage':collect_storage,'network':collect_network,'processes':collect_processes,'files':collect_files,'services':collect_services}
    if group not in handlers:raise RuntimeError('unsupported linux group: '+group)
    handlers[group]()
except Exception as error:
    result={'error':str(error)}
encoded=json.dumps(result,ensure_ascii=True,separators=(',',':'))
if len(encoded.encode())>budget:encoded=json.dumps({'error':'collector envelope exceeds output limit'})
print(encoded)
