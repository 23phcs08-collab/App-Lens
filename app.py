#!/usr/bin/env python3
"""AppLens v4: Per-Application Resource Profiler + Dashboard + deep App Profile 
Run: python3 app.py  ->  http://127.0.0.1:5000      (needs: pip install flask, Linux /proc)
"""
import os, re, pwd, socket, hashlib, time, stat, csv, io, sqlite3, threading, subprocess, platform, signal, shutil
from collections import deque
from flask import Flask, jsonify, request, Response

CLK = os.sysconf('SC_CLK_TCK')
PAGE = os.sysconf('SC_PAGE_SIZE')
NCPU = os.cpu_count() or 1
DB = 'applens.db'
INTERVAL = 2

app = Flask(__name__)
CUR, PREV, APPS, PREVT = {}, {}, [], None
SAMPLES = 0
SYS = {}
HIST = deque(maxlen=120)                 # system history (~4 minutes)
APP_HIST = {}                            # per-application history {name: deque[(cpu, rss)]}
PREV_CPU, PREV_NET = {}, None
CFG = {'cpu_app': 80.0, 'mem_sys': 85.0, 'zombies': 1.0}   # alert thresholds
LAST_ALERT = {}
HASHES = {}


# ---------------------------------------------------------------- security
@app.before_request
def guard():
    if request.host.split(':')[0] not in ('127.0.0.1', 'localhost'):
        return ('Forbidden host', 403)                       # blocks DNS rebinding
    if request.method == 'POST' and request.headers.get('X-AppLens') != '1':
        return ('Forbidden', 403)                            # blocks cross-site POSTs


# ---------------------------------------------------------------- /proc readers
def rd(path):
    try:
        with open(path) as f:
            return f.read()
    except Exception:
        return ''


def mem_info():
    m = {}
    for l in rd('/proc/meminfo').splitlines():
        k, _, v = l.partition(':')
        try:
            m[k] = int(v.split()[0]) * 1024
        except Exception:
            pass
    return m


def read_cpu_times():
    out = []
    for l in rd('/proc/stat').splitlines():
        if l.startswith('cpu'):
            f = l.split()
            v = list(map(int, f[1:9]))
            out.append((f[0], sum(v), v[3] + v[4]))          # name, total, idle+iowait
    return out


def read_net():
    rx = tx = 0
    for l in rd('/proc/net/dev').splitlines()[2:]:
        n, _, v = l.partition(':')
        if n.strip() == 'lo' or not v:
            continue
        f = v.split()
        rx += int(f[0]); tx += int(f[8])
    return rx, tx


def read_temp():
    for z in range(12):
        t = rd(f'/sys/class/thermal/thermal_zone{z}/temp').strip()
        if t.lstrip('-').isdigit():
            return int(t) / 1000
    return None


def read_proc(pid):
    s = rd(f'/proc/{pid}/stat')
    if not s:
        return None
    try:
        i = s.rfind(')')
        comm = s[s.find('(') + 1:i]
        r = s[i + 2:].split()
        p = dict(pid=pid, comm=comm, state=r[0], ppid=int(r[1]), minflt=int(r[7]), majflt=int(r[9]),
                 utime=int(r[11]), stime=int(r[12]), prio=int(r[15]), nice=int(r[16]),
                 threads=int(r[17]), start=int(r[19]), vsz=int(r[20]), rss=int(r[21]) * PAGE)
    except Exception:
        return None
    p.update(vcs=0, ncs=0, swap=0, rbytes=0, wbytes=0, syscr=0, syscw=0, fds=0, cpu=0.0)
    for line in rd(f'/proc/{pid}/status').splitlines():
        if line.startswith('voluntary_ctxt_switches'):
            p['vcs'] = int(line.split()[1])
        elif line.startswith('nonvoluntary_ctxt_switches'):
            p['ncs'] = int(line.split()[1])
        elif line.startswith('VmSwap'):
            p['swap'] = int(line.split()[1]) * 1024
    for line in rd(f'/proc/{pid}/io').splitlines():          # only readable for own processes
        k, _, v = line.partition(':')
        if k == 'read_bytes': p['rbytes'] = int(v)
        elif k == 'write_bytes': p['wbytes'] = int(v)
        elif k == 'syscr': p['syscr'] = int(v)
        elif k == 'syscw': p['syscw'] = int(v)
    try:
        p['fds'] = len(os.listdir(f'/proc/{pid}/fd'))
    except Exception:
        pass
    return p


# ---------------------------------------------------------------- static system information
def os_name():
    for l in rd('/etc/os-release').splitlines():
        if l.startswith('PRETTY_NAME='):
            return l.split('=', 1)[1].strip().strip('"')
    return platform.system()


def cpu_model():
    for l in rd('/proc/cpuinfo').splitlines():
        if l.startswith('model name'):
            return l.split(':', 1)[1].strip()
    return platform.processor() or 'unknown'


STATIC = dict(hostname=platform.node(), os=os_name(), arch=platform.machine(), cpu_model=cpu_model(),
              python=platform.python_version())


# ---------------------------------------------------------------- database + alerts
def db():
    c = sqlite3.connect(DB)
    c.execute('CREATE TABLE IF NOT EXISTS hist(ts REAL, app TEXT, cpu REAL, rss INTEGER, rd REAL, wr REAL)')
    c.execute('CREATE TABLE IF NOT EXISTS alerts(ts REAL, level TEXT, msg TEXT)')
    return c


def log_alert(key, level, msg):
    t = time.time()
    if t - LAST_ALERT.get(key, 0) < 60:                      # 60 s cooldown per alert
        return
    LAST_ALERT[key] = t
    try:
        c = db()
        c.execute('INSERT INTO alerts VALUES(?,?,?)', (t, level, msg))
        c.commit(); c.close()
    except Exception:
        pass


def check_alerts(apps, s):
    active = []
    for a in apps[:15]:
        if a['cpu'] > CFG['cpu_app']:
            m = f"High CPU: {a['name']} is using {a['cpu']}% of a core"
            active.append(m); log_alert('cpu:' + a['name'], 'warn', m)
    if s['mem_pct'] > CFG['mem_sys']:
        m = f"High memory: system RAM at {s['mem_pct']}%"
        active.append(m); log_alert('mem', 'crit', m)
    if s['zombies'] >= CFG['zombies']:
        m = f"Zombie processes detected: {s['zombies']}"
        active.append(m); log_alert('zombie', 'warn', m)
    return active


def save_history(apps, ts):
    try:
        c = db()
        c.executemany('INSERT INTO hist VALUES(?,?,?,?,?,?)',
                      [(ts, a['name'], a['cpu'], a['rss'], a['read_bps'], a['write_bps'])
                       for a in apps if a['cpu'] > 0.1 or a['rss'] > 50e6])
        c.execute('DELETE FROM hist WHERE ts < ?', (ts - 3600,))
        c.execute('DELETE FROM alerts WHERE ts < ?', (ts - 86400,))
        c.commit(); c.close()
    except Exception:
        pass


# ---------------------------------------------------------------- sampler
def sample():
    global CUR, PREV, APPS, PREVT, SAMPLES, SYS, PREV_NET
    now = time.time()
    cur = {}
    for d in os.listdir('/proc'):
        if d.isdigit():
            p = read_proc(int(d))
            if p:
                cur[p['pid']] = p
    dt = (now - PREVT) if PREVT else None

    apps, states, threads = {}, {}, 0
    for pid, p in cur.items():
        a = apps.setdefault(p['comm'], dict(
            name=p['comm'], procs=0, threads=0, rss=0, vsz=0, swap=0, cpu_u=0.0, cpu_s=0.0,
            read_bps=0.0, write_bps=0.0, rbytes=0, wbytes=0, syscr=0, syscw=0, fds=0,
            vcs=0, ncs=0, minflt=0, majflt=0, states={}))
        a['procs'] += 1
        a['threads'] += p['threads']
        threads += p['threads']
        for k in ('rss', 'vsz', 'swap', 'rbytes', 'wbytes', 'syscr', 'syscw', 'fds',
                  'vcs', 'ncs', 'minflt', 'majflt'):
            a[k] += p[k]
        a['states'][p['state']] = a['states'].get(p['state'], 0) + 1
        states[p['state']] = states.get(p['state'], 0) + 1
        q = PREV.get(pid)
        if q and dt:
            a['cpu_u'] += (p['utime'] - q['utime']) / CLK / dt * 100
            a['cpu_s'] += (p['stime'] - q['stime']) / CLK / dt * 100
            a['read_bps'] += max(0, p['rbytes'] - q['rbytes']) / dt
            a['write_bps'] += max(0, p['wbytes'] - q['wbytes']) / dt
            p['cpu'] = round(((p['utime'] - q['utime']) + (p['stime'] - q['stime'])) / CLK / dt * 100, 1)
    out = []
    for a in apps.values():
        a['cpu'] = round(a['cpu_u'] + a['cpu_s'], 1)          # 100 = one full core
        a['cpu_u'], a['cpu_s'] = round(a['cpu_u'], 1), round(a['cpu_s'], 1)
        a['sys_pct'] = round(a['cpu'] / NCPU, 1)
        out.append(a)
        APP_HIST.setdefault(a['name'], deque(maxlen=90)).append((a['cpu'], a['rss']))
    out.sort(key=lambda x: (-x['cpu'], -x['rss']))
    for n in [k for k in APP_HIST if k not in apps]:
        del APP_HIST[n]

    # ---- system-wide numbers for the dashboard
    cores, cpu_total = [], 0.0
    for name, total, idle in read_cpu_times():
        pt = PREV_CPU.get(name)
        pct = 0.0
        if pt and total > pt[0]:
            pct = round(100 * (1 - (idle - pt[1]) / (total - pt[0])), 1)
        PREV_CPU[name] = (total, idle)
        if name == 'cpu':
            cpu_total = pct
        else:
            cores.append(pct)
    rx, tx = read_net()
    rx_bps = tx_bps = 0
    if PREV_NET and dt:
        rx_bps = max(0, (rx - PREV_NET[0]) / dt)
        tx_bps = max(0, (tx - PREV_NET[1]) / dt)
    PREV_NET = (rx, tx)
    m = mem_info()
    mt = m.get('MemTotal', 1)
    mused = mt - m.get('MemAvailable', 0)
    st, sf = m.get('SwapTotal', 0), m.get('SwapFree', 0)
    du = shutil.disk_usage('/')
    s = dict(cpu=cpu_total, cores=cores, mem_total=mt, mem_used=mused, mem_pct=round(mused / mt * 100, 1),
             swap_total=st, swap_pct=round((st - sf) / st * 100, 1) if st else 0,
             disk_total=du.total, disk_used=du.used, disk_pct=round(du.used / du.total * 100, 1),
             rx_bps=rx_bps, tx_bps=tx_bps,
             rd_bps=sum(a['read_bps'] for a in out), wr_bps=sum(a['write_bps'] for a in out),
             temp=read_temp(), procs=len(cur), threads=threads, states=states,
             zombies=states.get('Z', 0))
    s['active'] = check_alerts(out, s)
    HIST.append(dict(t=int(now), cpu=cpu_total, mem=s['mem_pct'], rx=rx_bps, tx=tx_bps))

    CUR, PREV, APPS, PREVT, SYS = cur, cur, out, now, s
    SAMPLES += 1
    if SAMPLES % 3 == 0:
        save_history(out, now)


def loop():
    while True:
        try:
            sample()
        except Exception as e:
            print('sample error', e)
        time.sleep(INTERVAL)


# ---------------------------------------------------------------- helpers for per-app views
def proc_details(name, limit=20):
    rows = []
    try:
        up = float(rd('/proc/uptime').split()[0])
    except Exception:
        up = 0
    plist = sorted((p for p in CUR.values() if p['comm'] == name), key=lambda p: (-p['cpu'], -p['rss']))
    for p in plist[:limit]:
        pid = p['pid']
        d = dict(pid=pid, ppid=p['ppid'], state=p['state'], nice=p['nice'], prio=p['prio'],
                 threads=p['threads'], rss=p['rss'], cpu=p['cpu'],
                 age=max(0, int(up - p['start'] / CLK)),
                 wchan=rd(f'/proc/{pid}/wchan') or '-',
                 cmd=rd(f'/proc/{pid}/cmdline').replace('\0', ' ')[:110] or name,
                 exe='-', perms='-', owner='-', files=[])
        try:
            exe = os.readlink(f'/proc/{pid}/exe')
            st = os.stat(exe)
            d.update(exe=exe, perms=stat.filemode(st.st_mode), owner=st.st_uid)
        except Exception:
            pass
        try:
            for fd in os.listdir(f'/proc/{pid}/fd')[:40]:
                t = os.readlink(f'/proc/{pid}/fd/{fd}')
                if t.startswith('/') and not t.startswith(('/dev/', '/proc/')):
                    d['files'].append(t)
                if len(d['files']) >= 8:
                    break
        except Exception:
            pass
        rows.append(d)
    return rows


def resolve(query):
    """Find the application the user typed: exact name, partial name, then command line."""
    ql = query.lower().strip()
    if not ql:
        return None, []
    by_cpu = {a['name']: a['cpu'] for a in APPS}
    names = [a['name'] for a in APPS]                        # already sorted by CPU desc
    exact = [n for n in names if n.lower() == ql]
    if exact:
        return exact[0], []
    part = [n for n in names if ql in n.lower()]
    if not part:
        found = set()
        for p in list(CUR.values()):
            if ql in rd(f"/proc/{p['pid']}/cmdline").lower():
                found.add(p['comm'])
        part = sorted(found, key=lambda n: -by_cpu.get(n, 0))
    if not part:
        return None, []
    return part[0], part[1:8]


def insights(a, s):
    out = []
    if a['cpu'] < 0.5:
        out.append(('ok', 'Idle right now: almost no CPU is being used.'))
    else:
        if a['cpu_s'] > a['cpu_u'] and a['cpu_s'] > 5:
            out.append(('warn', 'Most CPU time is spent in kernel space, so this app is system-call or I/O heavy.'))
        elif a['cpu_u'] > 5:
            out.append(('info', 'Mostly user-space computation (application code) with few kernel calls.'))
        if a['cpu'] > CFG['cpu_app']:
            out.append(('crit', f"CPU is above your alert threshold ({CFG['cpu_app']:.0f}% of a core)."))
        elif a['cpu'] > 50:
            out.append(('warn', 'Using more than half of a CPU core.'))
    share = a['rss'] / max(1, s.get('mem_total', 1)) * 100
    if share > 20:
        out.append(('warn', f'Uses {share:.1f}% of total RAM.'))
    if a['states'].get('Z'):
        out.append(('crit', 'Has zombie process(es): children that finished but were not reaped by their parent.'))
    if a['states'].get('D'):
        out.append(('warn', 'Has process(es) in uninterruptible disk wait (state D): waiting on I/O.'))
    if a['states'].get('T'):
        out.append(('info', 'Has stopped process(es) (state T), for example paused with SIGSTOP.'))
    if a['majflt'] > 1000:
        out.append(('warn', 'Many major page faults: data had to be read from disk, which can mean memory pressure.'))
    if a['swap'] > 0:
        out.append(('info', f"Part of its memory is in swap ({a['swap'] // 1024 // 1024} MB)."))
    if a['ncs'] > 1000 and a['ncs'] > a['vcs'] * 0.5:
        out.append(('warn', 'High involuntary context switches: the scheduler is preempting it often (CPU contention).'))
    if a['read_bps'] + a['write_bps'] > 5e6:
        out.append(('warn', 'Heavy disk I/O at the moment.'))
    if a['fds'] > 200:
        out.append(('info', f"Many open file descriptors ({a['fds']})."))
    if a['threads'] > 50:
        out.append(('info', f"Highly multi-threaded ({a['threads']} threads)."))
    return out


# ---------------------------------------------------------------- deep information (identity, network, security...)
TCP_STATES = {'01': 'ESTABLISHED', '02': 'SYN_SENT', '03': 'SYN_RECV', '04': 'FIN_WAIT1', '05': 'FIN_WAIT2',
              '06': 'TIME_WAIT', '07': 'CLOSE', '08': 'CLOSE_WAIT', '09': 'LAST_ACK', '0A': 'LISTEN', '0B': 'CLOSING'}
SCHED = {0: 'SCHED_OTHER (normal)', 1: 'SCHED_FIFO (real-time)', 2: 'SCHED_RR (real-time)',
         3: 'SCHED_BATCH', 5: 'SCHED_IDLE', 6: 'SCHED_DEADLINE'}


def hex_ip(h):
    try:
        b = bytes.fromhex(h)
        if len(b) == 4:
            return socket.inet_ntoa(b[::-1])
        return socket.inet_ntop(socket.AF_INET6, b''.join(b[i:i + 4][::-1] for i in range(0, 16, 4)))
    except Exception:
        return h


def net_table():
    """Map socket inode -> connection info from /proc/net/{tcp,tcp6,udp,udp6}."""
    t = {}
    for proto, path in (('TCP', '/proc/net/tcp'), ('TCP6', '/proc/net/tcp6'),
                        ('UDP', '/proc/net/udp'), ('UDP6', '/proc/net/udp6')):
        for l in rd(path).splitlines()[1:]:
            f = l.split()
            if len(f) < 10:
                continue
            try:
                la, lp = f[1].split(':')
                ra, rp = f[2].split(':')
                state = TCP_STATES.get(f[3], f[3]) if proto.startswith('TCP') else ('UNCONN' if f[3] == '07' else 'ACTIVE')
                t[f[9]] = dict(proto=proto, local=f'{hex_ip(la)}:{int(lp, 16)}',
                               remote=f'{hex_ip(ra)}:{int(rp, 16)}', state=state, lport=int(lp, 16))
            except Exception:
                continue
    return t


def kb(v):
    try:
        return int(v.split()[0]) * 1024
    except Exception:
        return 0


def uname(u):
    try:
        return pwd.getpwuid(u).pw_name
    except Exception:
        return str(u)


def deep_info(name):
    plist = sorted((p for p in CUR.values() if p['comm'] == name), key=lambda p: -p['rss'])[:20]
    if not plist:
        return None
    main = plist[0]
    pid = main['pid']
    st = {}
    for l in rd(f'/proc/{pid}/status').splitlines():
        k, _, v = l.partition(':')
        st[k] = v.strip()
    uid = (st.get('Uid') or '0 0 0 0').split()
    gid = (st.get('Gid') or '0 0 0 0').split()
    ruid, euid = int(uid[0]), int(uid[1])
    d = dict(main_pid=pid, ruid=ruid, euid=euid, user=uname(ruid), euser=uname(euid), gid=int(gid[0]),
             tracer=int(st.get('TracerPid', '0') or 0))

    # identity
    try:
        d['cwd'] = os.readlink(f'/proc/{pid}/cwd')
    except Exception:
        d['cwd'] = '-'
    d['exe'], d['exe_size'], d['exe_mtime'], d['exe_perms'] = '-', 0, '-', '-'
    d['setuid'] = d['world_writable'] = d['deleted'] = False
    try:
        exe = os.readlink(f'/proc/{pid}/exe')
        d['exe'] = exe
        d['deleted'] = exe.endswith(' (deleted)')
        s = os.stat(f'/proc/{pid}/exe')
        d['exe_size'] = s.st_size
        d['exe_mtime'] = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(s.st_mtime))
        d['exe_perms'] = stat.filemode(s.st_mode)
        d['setuid'] = bool(s.st_mode & stat.S_ISUID)
        d['world_writable'] = bool(s.st_mode & 0o022)
    except Exception:
        pass
    try:
        up = float(rd('/proc/uptime').split()[0])
        d['started'] = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(time.time() - up + main['start'] / CLK))
    except Exception:
        d['started'] = '-'
    chain, cp = [], main
    for _ in range(8):
        par = CUR.get(cp['ppid'])
        if not par:
            break
        chain.append(f"{par['comm']} ({par['pid']})")
        cp = par
    d['chain'] = list(reversed(chain))
    pids = {p['pid'] for p in plist}
    kids = {}
    for p in CUR.values():
        if p['ppid'] in pids and p['comm'] != name:
            kids[p['comm']] = kids.get(p['comm'], 0) + 1
    d['kids'] = sorted(kids.items(), key=lambda x: -x[1])[:10]
    d['environ'] = len([x for x in rd(f'/proc/{pid}/environ').split('\0') if x])
    cg = rd(f'/proc/{pid}/cgroup').strip().splitlines()
    d['cgroup'] = cg[0].split(':')[-1] if cg else '-'

    # memory deep-dive
    mem = dict(pss=0, shared=0, private=0, anon=0)
    for p in plist:
        for l in rd(f"/proc/{p['pid']}/smaps_rollup").splitlines():
            k, _, v = l.partition(':')
            if k == 'Pss': mem['pss'] += kb(v)
            elif k in ('Shared_Clean', 'Shared_Dirty'): mem['shared'] += kb(v)
            elif k in ('Private_Clean', 'Private_Dirty'): mem['private'] += kb(v)
            elif k == 'Anonymous': mem['anon'] += kb(v)
    for k_out, k_in in (('vm_peak', 'VmPeak'), ('rss_peak', 'VmHWM'), ('rss_anon', 'RssAnon'), ('rss_file', 'RssFile'),
                        ('rss_shmem', 'RssShmem'), ('vm_data', 'VmData'), ('vm_stack', 'VmStk'),
                        ('vm_exe', 'VmExe'), ('vm_lib', 'VmLib'), ('vm_swap', 'VmSwap')):
        mem[k_out] = kb(st.get(k_in, '0'))
    d['mem'] = mem

    # network sockets
    tab, conns, seen, nsock = net_table(), [], set(), 0
    for p in plist:
        try:
            fds = os.listdir(f"/proc/{p['pid']}/fd")
        except Exception:
            continue
        for fd in fds:
            try:
                t = os.readlink(f"/proc/{p['pid']}/fd/{fd}")
            except Exception:
                continue
            if t.startswith('socket:['):
                nsock += 1
                inode = t[8:-1]
                c = tab.get(inode)
                if c and (p['pid'], inode) not in seen:
                    seen.add((p['pid'], inode))
                    conns.append(dict(c, pid=p['pid']))
    d['nsock'] = nsock
    d['conns'] = conns[:40]
    d['listen'] = sorted({f"{c['proto']} {c['lport']}" for c in conns
                          if c['state'] == 'LISTEN' or (c['proto'].startswith('UDP') and c['lport'])})[:12]
    d['established'] = sum(1 for c in conns if c['state'] == 'ESTABLISHED')

    # maps: libraries and W+X regions (main process)
    libs, wx, nmaps = set(), 0, 0
    for l in rd(f'/proc/{pid}/maps').splitlines():
        f = l.split(None, 5)
        nmaps += 1
        if len(f) > 1 and f[1][1:3] == 'wx':
            wx += 1
        if len(f) > 5 and '.so' in os.path.basename(f[5]):
            libs.add(os.path.basename(f[5]))
    d['nmaps'], d['wx'], d['nlibs'], d['libs'] = nmaps, wx, len(libs), sorted(libs)[:12]

    # scheduling, limits, security flags
    try:
        d['sched'] = SCHED.get(os.sched_getscheduler(pid), 'unknown')
        d['aff'] = len(os.sched_getaffinity(pid))
    except Exception:
        d['sched'], d['aff'] = '-', 0
    d['cpus_total'] = NCPU
    stat_line = rd(f'/proc/{pid}/stat')
    try:
        d['last_cpu'] = int(stat_line[stat_line.rfind(')') + 2:].split()[36])
    except Exception:
        d['last_cpu'] = '-'
    lim = {}
    for l in rd(f'/proc/{pid}/limits').splitlines():
        mt = re.match(r'^(Max [a-z ]+?)\s{2,}(\S+)\s+(\S+)', l)
        if mt:
            lim[mt.group(1).strip()] = mt.group(2) + ' / ' + mt.group(3)
    d['limits'] = {'Open files (soft / hard)': lim.get('Max open files', '-'),
                   'Processes (soft / hard)': lim.get('Max processes', '-'),
                   'Stack size (soft / hard)': lim.get('Max stack size', '-')}
    try:
        d['caps'] = bin(int(st.get('CapEff', '0'), 16)).count('1')
    except Exception:
        d['caps'] = 0
    d['nonewprivs'] = st.get('NoNewPrivs', '0') == '1'
    d['seccomp'] = {'0': 'disabled', '1': 'strict', '2': 'filter'}.get(st.get('Seccomp', '0'), '-')
    tn = {}
    try:
        for t in os.listdir(f'/proc/{pid}/task')[:300]:
            c = rd(f'/proc/{pid}/task/{t}/comm').strip()
            tn[c] = tn.get(c, 0) + 1
    except Exception:
        pass
    d['thread_names'] = sorted(tn.items(), key=lambda x: -x[1])[:8]

    # extra I/O
    io_x = dict(rchar=0, wchar=0, cancelled=0)
    for p in plist:
        for l in rd(f"/proc/{p['pid']}/io").splitlines():
            k, _, v = l.partition(':')
            if k == 'rchar': io_x['rchar'] += int(v)
            elif k == 'wchar': io_x['wchar'] += int(v)
            elif k == 'cancelled_write_bytes': io_x['cancelled'] += int(v)
    d['io'] = io_x

    # security findings
    f = []
    if d['euid'] == 0:
        f.append(('warn', 'Runs as root (effective UID 0): a compromise would have full system access.'))
    if d['tracer']:
        f.append(('crit', f"Is being traced/debugged by PID {d['tracer']} (TracerPid)."))
    if d['deleted']:
        f.append(('crit', 'The executable file was deleted from disk while still running (common in malware).'))
    if d['world_writable']:
        f.append(('crit', 'The executable is writable by group/others, so it could be replaced.'))
    if d['setuid']:
        f.append(('warn', 'The executable has the setuid bit: it runs with its owner\'s privileges.'))
    if d['listen']:
        f.append(('info', 'Listening for connections: ' + ', '.join(d['listen']) + '.'))
    if d['established']:
        f.append(('info', f"{d['established']} established network connection(s)."))
    if d['wx']:
        f.append(('info', f"{d['wx']} memory region(s) are writable and executable (normal for JIT engines such as browsers)."))
    if d['caps'] > 20 and d['euid'] != 0:
        f.append(('warn', f"Holds {d['caps']} Linux capabilities."))
    if not f:
        f.append(('ok', 'No risky settings found.'))
    d['findings'] = f
    return d


# ---------------------------------------------------------------- API
def static_info():
    up = float(rd('/proc/uptime').split()[0])
    ctxt = intr = 0
    for l in rd('/proc/stat').splitlines():
        if l.startswith('ctxt'): ctxt = int(l.split()[1])
        elif l.startswith('intr'): intr = int(l.split()[1])
    return dict(STATIC, kernel=platform.release(), cpus=NCPU, uptime=up, ctxt=ctxt, intr=intr,
                load=rd('/proc/loadavg').split()[:3],
                boot=time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(time.time() - up)))


@app.route('/api/overview')
def api_overview():
    alerts = []
    try:
        c = db()
        alerts = [dict(ts=r[0], level=r[1], msg=r[2]) for r in
                  c.execute('SELECT ts,level,msg FROM alerts ORDER BY ts DESC LIMIT 12')]
        c.close()
    except Exception:
        pass
    return jsonify(sys=SYS, hist=list(HIST), static=static_info(), alerts=alerts, cfg=CFG)


@app.route('/api/apps')
def api_apps():
    return jsonify(APPS[:200])


@app.route('/api/profile')
def api_profile():
    qs = request.args.get('q', '')
    name, others = resolve(qs)
    if not name:
        return jsonify(found=False, query=qs, suggestions=[a['name'] for a in APPS[:10]])
    a = next((x for x in APPS if x['name'] == name), None)
    if not a:
        return jsonify(found=False, query=qs, suggestions=[x['name'] for x in APPS[:10]])
    h = list(APP_HIST.get(name, []))
    return jsonify(found=True, name=name, others=others, app=a, procs=proc_details(name),
                   hist=[dict(cpu=x[0], rss=x[1]) for x in h], insights=insights(a, SYS),
                   ram_pct=round(a['rss'] / max(1, SYS.get('mem_total', 1)) * 100, 1))


@app.route('/api/deep')
def api_deep():
    name = request.args.get('name', '')
    try:
        d = deep_info(name)
    except Exception as e:
        return jsonify(found=False, error=str(e))
    return jsonify(found=d is not None, deep=d)


@app.route('/api/hash/<int:pid>')
def api_hash(pid):
    if pid not in CUR:
        return jsonify(ok=False, msg='Process not found')
    path = f'/proc/{pid}/exe'
    try:
        s = os.stat(path)
        if s.st_size > 300 * 1024 * 1024:
            return jsonify(ok=False, msg='Binary is larger than 300 MB, skipped')
        key = (s.st_dev, s.st_ino, s.st_mtime)
        if key not in HASHES:
            h = hashlib.sha256()
            with open(path, 'rb') as f:
                for chunk in iter(lambda: f.read(1 << 20), b''):
                    h.update(chunk)
            HASHES[key] = h.hexdigest()
        return jsonify(ok=True, sha256=HASHES[key], size=s.st_size)
    except Exception as e:
        return jsonify(ok=False, msg=f'Cannot read binary: {e}')


@app.route('/api/config', methods=['POST'])
def api_config():
    j = request.get_json(force=True)
    for k in CFG:
        if k in j:
            try:
                CFG[k] = max(1.0, min(1000.0, float(j[k])))
            except Exception:
                pass
    return jsonify(ok=True, cfg=CFG)


@app.route('/api/app/<name>')
def api_app(name):
    return jsonify(proc_details(name, 15))


@app.route('/api/signal', methods=['POST'])
def api_signal():
    j = request.get_json(force=True)
    sigs = {'STOP': signal.SIGSTOP, 'CONT': signal.SIGCONT, 'TERM': signal.SIGTERM}
    try:
        pid = int(j.get('pid', 0))
    except Exception:
        return jsonify(ok=False, msg='Bad pid')
    if pid <= 1 or pid == os.getpid() or j.get('sig') not in sigs:
        return jsonify(ok=False, msg='Not allowed')
    try:
        os.kill(pid, sigs[j['sig']])
        return jsonify(ok=True, msg=f"SIG{j['sig']} sent to {pid}")
    except Exception as e:
        return jsonify(ok=False, msg=str(e))


@app.route('/api/renice', methods=['POST'])
def api_renice():
    j = request.get_json(force=True)
    try:
        pid, n = int(j.get('pid', 0)), int(j.get('nice', 0))
    except Exception:
        return jsonify(ok=False, msg='Bad value')
    if pid <= 1 or not -20 <= n <= 19:
        return jsonify(ok=False, msg='Not allowed')
    try:
        os.setpriority(os.PRIO_PROCESS, pid, n)
        return jsonify(ok=True, msg=f'nice of {pid} set to {n}')
    except Exception as e:
        return jsonify(ok=False, msg=f'{e} (lowering nice needs root)')


@app.route('/api/kernel')
def api_kernel():
    name = request.args.get('app', '').lower()
    try:
        r = subprocess.run(['dmesg'], capture_output=True, text=True, timeout=5)
        if r.returncode != 0:
            raise RuntimeError(r.stderr.strip())
        lines, err = r.stdout.splitlines(), ''
    except Exception as e:
        lines, err = [], f'dmesg unavailable: {e}. Run with sudo or: sudo sysctl kernel.dmesg_restrict=0'
    key = ('oom', 'killed process', 'segfault', 'out of memory')
    related = [l for l in lines if (name and name in l.lower()) or any(k in l.lower() for k in key)]
    mods = []
    for l in rd('/proc/modules').splitlines()[:25]:
        f = l.split()
        mods.append(dict(name=f[0], size=int(f[1]), used=f[2]))
    return jsonify(error=err, recent=lines[-25:], related=related[-25:], modules=mods)


@app.route('/api/history/<name>')
def api_history(name):
    c = db()
    rows = c.execute('SELECT ts,cpu,rss FROM hist WHERE app=? ORDER BY ts', (name,)).fetchall()
    c.close()
    return jsonify([dict(ts=r[0], cpu=r[1], rss=r[2]) for r in rows[-120:]])


@app.route('/api/export.csv')
def api_export_csv():
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(['app', 'procs', 'threads', 'cpu_pct', 'user_pct', 'kernel_pct', 'rss_bytes', 'vsz_bytes',
                'swap_bytes', 'minor_faults', 'major_faults', 'vol_ctx', 'invol_ctx', 'open_fds',
                'read_Bps', 'write_Bps', 'syscr', 'syscw'])
    for a in APPS:
        w.writerow([a['name'], a['procs'], a['threads'], a['cpu'], a['cpu_u'], a['cpu_s'], a['rss'], a['vsz'],
                    a['swap'], a['minflt'], a['majflt'], a['vcs'], a['ncs'], a['fds'],
                    int(a['read_bps']), int(a['write_bps']), a['syscr'], a['syscw']])
    return Response(buf.getvalue(), mimetype='text/csv',
                    headers={'Content-Disposition': 'attachment; filename=applens_report.csv'})


@app.route('/api/export.json')
def api_export_json():
    r = jsonify(generated=time.strftime('%Y-%m-%d %H:%M:%S'), system=SYS, static=static_info(), apps=APPS)
    r.headers['Content-Disposition'] = 'attachment; filename=applens_report.json'
    return r


# ---------------------------------------------------------------- UI
PAGE_HTML = r"""<!doctype html><html><head><meta charset="utf-8"><title>AppLens</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
:root{--bg:#0f172a;--card:#1e293b;--card2:#334155;--tx:#e2e8f0;--mut:#94a3b8;--acc:#38bdf8;--ok:#22c55e;--bad:#ef4444;--warn:#fbbf24;--pre:#0b1220}
body.light{--bg:#f1f5f9;--card:#ffffff;--card2:#e2e8f0;--tx:#0f172a;--mut:#64748b;--acc:#0284c7;--pre:#f1f5f9}
body{font-family:Segoe UI,Arial,sans-serif;margin:0;background:var(--bg);color:var(--tx)}
header{padding:12px 22px;background:var(--card);display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px}
h1{margin:0;font-size:20px}.sub{color:var(--mut);font-size:12px}
#gs{width:340px;max-width:90vw;font-size:15px;padding:9px 14px;border-radius:22px;border:2px solid var(--acc);background:var(--bg);color:var(--tx)}
#banner{display:none;background:var(--bad);color:#fff;padding:8px 22px;font-size:14px}
nav{display:flex;gap:6px;padding:12px 22px 0;flex-wrap:wrap}
nav button{background:var(--card);color:var(--mut);border:0;padding:10px 16px;border-radius:8px 8px 0 0;cursor:pointer}
nav button.on{background:var(--acc);color:#fff;font-weight:600}
main{padding:14px 22px}
#tools{display:none;gap:8px;margin-bottom:10px;align-items:center}
input[type=text],input[type=number]{background:var(--card);color:var(--tx);border:1px solid var(--card2);border-radius:6px;padding:6px 10px}
button.act,button.tb{background:var(--card2);color:var(--tx);border:0;padding:5px 10px;border-radius:6px;cursor:pointer;margin-right:3px}
button.act:hover,button.tb:hover{background:var(--acc);color:#fff}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px}
.kpi{background:var(--card);border-radius:10px;padding:10px 14px;font-size:12px;color:var(--mut)}
.kpi b{display:block;font-size:20px;color:var(--acc);margin-top:3px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:12px;margin-top:12px}
.panel{background:var(--card);border-radius:10px;padding:12px;font-size:13px;margin-top:12px}
.grid .panel{margin-top:0}
.panel h3{margin:0 0 8px;font-size:14px;color:var(--acc)}
table{width:100%;border-collapse:collapse;font-size:13px}
th{background:var(--card);text-align:left;padding:7px;position:sticky;top:0;cursor:pointer;white-space:nowrap}
td{padding:6px 7px;border-bottom:1px solid var(--card2);word-break:break-word}
tr.row{cursor:pointer}tr.row:hover,tr.sel{background:var(--card2)}
.bar{background:var(--card2);height:8px;border-radius:4px;width:110px;display:inline-block;vertical-align:middle}
.bar i{display:block;height:8px;border-radius:4px;background:var(--ok)}
.split{display:flex;height:12px;border-radius:6px;overflow:hidden;background:var(--card2);margin:8px 0}
.bl{display:flex;align-items:center;gap:8px;margin:5px 0;cursor:pointer}.bl span:first-child{width:90px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.bl .bar{flex:1;width:auto}.bl b{width:70px;text-align:right}
.core{display:inline-block;width:62px;margin:3px;text-align:center;font-size:11px;color:var(--mut)}
.core .bar{width:100%;display:block;margin-top:2px}
.star{cursor:pointer;color:var(--warn)}
.ins{padding:5px 0;border-bottom:1px solid var(--card2)}
.hash{font-family:monospace;font-size:11px;word-break:break-all;margin-top:6px}
pre{background:var(--pre);padding:8px;border-radius:6px;overflow:auto;max-height:180px;font-size:12px;margin:6px 0}
.warn{color:var(--warn)}.note{color:var(--mut);font-size:12px}.crit{color:var(--bad)}.okc{color:var(--ok)}
a{color:var(--acc)}.legend span{margin-right:10px;font-size:12px}
</style></head><body>
<header><div><h1>AppLens</h1><div class="sub">Per-Application Resource Profiler </div></div>
<div><input id="gs" list="applist" placeholder="Type an application name (firefox, python3, code...) + Enter" autocomplete="off">
<datalist id="applist"></datalist></div>
<div><button class="tb" id="pausebtn">Pause</button><button class="tb" id="themebtn">Theme</button>
<a href="/api/export.csv" style="text-decoration:none"><button class="tb">CSV</button></a>
<a href="/api/export.json" style="text-decoration:none"><button class="tb">JSON</button></a></div></header>
<div id="banner"></div>
<nav id="tabs"></nav>
<main>
 <div id="tools"><input type="text" id="q" placeholder="Filter table..." size="26">
  <span class="note">Click a column header to sort. Click ☆ to pin an application.</span></div>
 <div id="dash"></div><div id="prof"></div><div id="tbl"></div><div id="detail"></div>
</main>
<script>
const TABS=[[0,'Dashboard'],[5,'🔍 App Profile'],[1,'1. System & CPU'],[2,'2. Process & Memory'],[3,'3. File & I/O'],[4,'4. Kernel & Control']];
let tab=0,sel=null,apps=[],OV=null,PROF=null,paused=false,q='',sortKey='cpu',sortDir=-1,lastNames='';
const KC={},DEEP={},DEEPBUSY={},HASHRES={};
let pins=new Set(JSON.parse(localStorage.getItem('pins')||'[]'));
const $=id=>document.getElementById(id);
const esc=s=>String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const j=async u=>(await fetch(u)).json();
const post=async(u,b)=>(await fetch(u,{method:'POST',headers:{'Content-Type':'application/json','X-AppLens':'1'},body:JSON.stringify(b)})).json();
const B=b=>b>=1e9?(b/1e9).toFixed(2)+' GB':b>=1e6?(b/1e6).toFixed(1)+' MB':b>=1e3?(b/1e3).toFixed(0)+' KB':Math.round(b)+' B';
const bar=(v,c)=>`<span class="bar"><i style="width:${Math.min(100,v)}%;${c?'background:'+c:''}"></i></span>`;
const SN={R:'Running',S:'Sleeping',D:'Disk wait',T:'Stopped',Z:'Zombie',I:'Idle',t:'Traced'};
const sts=s=>Object.entries(s).map(([k,v])=>`${k}:${v}`).join(' ');
const age=s=>s>=86400?Math.floor(s/86400)+' d '+Math.floor(s%86400/3600)+' h':s>=3600?Math.floor(s/3600)+' h '+Math.floor(s%3600/60)+' m':s>=60?Math.floor(s/60)+' m '+(s%60)+' s':s+' s';
const kv=rows=>'<table>'+rows.map(r=>`<tr><td class="note">${r[0]}</td><td><b>${r[1]}</b></td></tr>`).join('')+'</table>';
const yn=v=>v?'<span class="warn">yes</span>':'no';
const LVL={ok:['okc','✔'],info:['','ℹ'],warn:['warn','⚠'],crit:['crit','✖']};
if(localStorage.getItem('theme')==='light')document.body.classList.add('light');

function spark(vals,color,max){
 if(vals.length<2)return '<span class="note">collecting...</span>';
 const W=300,H=90,mx=max||Math.max(1,...vals);
 const pts=vals.map((v,i)=>`${(i*W/(vals.length-1)).toFixed(1)},${(H-2-v/mx*(H-6)).toFixed(1)}`).join(' ');
 return `<svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" width="100%" height="${H}"><polygon fill="${color}" opacity=".15" points="0,${H} ${pts} ${W},${H}"/><polyline fill="none" stroke="${color}" stroke-width="2" points="${pts}"/></svg>`}
function donut(parts){
 const tot=parts.reduce((a,p)=>a+p[1],0)||1,C=2*Math.PI*40;let acc=0;
 const arcs=parts.map(p=>{const l=p[1]/tot*C;const s=`<circle cx="50" cy="50" r="40" fill="none" stroke="${p[2]}" stroke-width="16" stroke-dasharray="${l} ${C-l}" stroke-dashoffset="${-acc}" transform="rotate(-90 50 50)"/>`;acc+=l;return s}).join('');
 return `<div style="display:flex;align-items:center;gap:14px"><svg viewBox="0 0 100 100" width="120">${arcs}</svg><div class="legend">${parts.map(p=>`<div><span style="color:${p[2]}">&#9632;</span> ${p[0]}: <b>${p[1]}</b></div>`).join('')}</div></div>`}
const barlist=(arr,fn,mx,fmt)=>arr.map(a=>`<div class="bl" data-n="${esc(a.name)}"><span>${esc(a.name)}</span>${bar(fn(a)/mx*100)}<b>${fmt(fn(a))}</b></div>`).join('')||'<span class="note">no data</span>';

/* ---------------- Dashboard ---------------- */
function renderDash(o){
 const s=o.sys,h=o.hist,st=o.static;if(!s||!s.cores)return;
 const tc=[...apps].sort((a,b)=>b.cpu-a.cpu).slice(0,5),tm=[...apps].sort((a,b)=>b.rss-a.rss).slice(0,5);
 const kp=[['CPU',s.cpu+'%'],['RAM',s.mem_pct+'% ('+B(s.mem_used)+')'],['Swap',s.swap_pct+'%'],['Disk /',s.disk_pct+'%'],
  ['Network in',B(s.rx_bps)+'/s'],['Network out',B(s.tx_bps)+'/s'],['Disk read / write',B(s.rd_bps)+' / '+B(s.wr_bps)],
  ['Temperature',s.temp==null?'n/a':s.temp.toFixed(0)+' °C'],['Processes',s.procs+' ('+s.threads+' thr)'],
  ['Load 1/5/15',st.load.join(' ')],['Uptime',(st.uptime/3600).toFixed(1)+' h'],['Kernel',esc(st.kernel)]];
 const sc={R:'#22c55e',S:'#38bdf8',D:'#fbbf24',T:'#a78bfa',Z:'#ef4444',I:'#64748b'};
 const parts=Object.entries(s.states).map(([k,v])=>[(SN[k]||k),v,sc[k]||'#94a3b8']);
 const lv={warn:'warn',crit:'crit'};
 $('dash').innerHTML=`<div class="kpis">${kp.map(x=>`<div class="kpi">${x[0]}<b>${x[1]}</b></div>`).join('')}</div>
 <div class="grid">
  <div class="panel"><h3>System CPU %</h3>${spark(h.map(x=>x.cpu),'#38bdf8',100)}</div>
  <div class="panel"><h3>Memory used %</h3>${spark(h.map(x=>x.mem),'#a78bfa',100)}</div>
  <div class="panel"><h3>Network (in = green, out = orange)</h3>${spark(h.map(x=>x.rx),'#22c55e')}${spark(h.map(x=>x.tx),'#fb923c')}</div>
  <div class="panel"><h3>Per-core CPU</h3>${s.cores.map((c,i)=>`<div class="core">C${i} ${c}%${bar(c,c>80?'#ef4444':'')}</div>`).join('')}</div>
  <div class="panel"><h3>Top 5 by CPU</h3>${barlist(tc,a=>a.cpu,Math.max(100,tc[0]?tc[0].cpu:100),v=>v+'%')}</div>
  <div class="panel"><h3>Top 5 by RAM</h3>${barlist(tm,a=>a.rss,tm[0]?tm[0].rss||1:1,B)}</div>
  <div class="panel"><h3>Process states</h3>${donut(parts)}</div>
  <div class="panel"><h3>System information</h3>${kv([['Hostname',esc(st.hostname)],['Operating system',esc(st.os)],['Kernel',esc(st.kernel)],
   ['Architecture',esc(st.arch)],['CPU model',esc(st.cpu_model)],['Cores',st.cpus],['RAM total',B(s.mem_total)],['Disk / total',B(s.disk_total)],
   ['Booted',esc(st.boot)],['Python',esc(st.python)],['Context switches',st.ctxt.toLocaleString()],['Interrupts',st.intr.toLocaleString()]])}</div>
  <div class="panel"><h3>Alert thresholds</h3>
   App CPU % <input type="number" id="c1" value="${o.cfg.cpu_app}" style="width:70px"><br><br>
   System RAM % <input type="number" id="c2" value="${o.cfg.mem_sys}" style="width:70px"><br><br>
   Zombie count <input type="number" id="c3" value="${o.cfg.zombies}" style="width:70px">
   <button class="act" id="cfgsave">Save</button><div class="note" id="cfgmsg"></div></div>
 </div>
 <div class="panel"><h3>Alert history</h3>${o.alerts.map(a=>`<div class="${lv[a.level]||''}">${new Date(a.ts*1000).toLocaleTimeString()} &nbsp; ${esc(a.msg)}</div>`).join('')||'<span class="note">No alerts yet.</span>'}</div>`;
}

/* ---------------- Deep information panels ---------------- */
function deepHtml(name){
 const D=DEEP[name];
 if(!D)return '<div class="panel note">Loading more information...</div>';
 if(!D.found||!D.d)return '';
 const d=D.d,m=d.mem,hs=HASHRES[d.main_pid];
 const conns=d.conns.length?'<div style="overflow-x:auto"><table><tr><th>Proto</th><th>Local</th><th>Remote</th><th>State</th><th>PID</th></tr>'+
  d.conns.map(c=>`<tr><td>${esc(c.proto)}</td><td>${esc(c.local)}</td><td>${esc(c.remote)}</td><td>${esc(c.state)}</td><td>${c.pid}</td></tr>`).join('')+'</table></div>':'<span class="note">No TCP/UDP connections found for this application.</span>';
 return `<h2 style="margin:22px 0 0;color:var(--acc)">More information about ${esc(name)}</h2><div class="grid">
  <div class="panel"><h3>Identity and ownership</h3>${kv([
   ['Main PID',d.main_pid],['Parent chain',esc(d.chain.join(' → ')||'-')],
   ['Child apps',esc(d.kids.map(k=>k[0]+' x'+k[1]).join(', ')||'none')],
   ['Owner (real / effective)',esc(d.user)+' ('+d.ruid+') / '+esc(d.euser)+' ('+d.euid+')'],
   ['Started',esc(d.started)],['Working directory',esc(d.cwd)],['Executable',esc(d.exe)],
   ['Environment variables',d.environ],['Cgroup / unit',esc(d.cgroup)]])}</div>
  <div class="panel"><h3>Binary and integrity</h3>${kv([
   ['File size',B(d.exe_size)],['Last modified',esc(d.exe_mtime)],['Permissions',esc(d.exe_perms)],
   ['Setuid bit',yn(d.setuid)],['Writable by group/others',yn(d.world_writable)],['Deleted from disk',yn(d.deleted)]])}
   <button class="act" data-hash="${d.main_pid}" style="margin-top:8px">Compute SHA-256</button>
   ${hs?`<div class="hash">${esc(hs)}</div>`:''}</div>
  <div class="panel"><h3>Memory deep-dive</h3>${kv([
   ['PSS (fair share)',B(m.pss)],['Shared memory',B(m.shared)],['Private memory',B(m.private)],['Anonymous memory',B(m.anon)],
   ['Peak virtual / peak RAM',B(m.vm_peak)+' / '+B(m.rss_peak)],['RSS anon / file / shmem',B(m.rss_anon)+' / '+B(m.rss_file)+' / '+B(m.rss_shmem)],
   ['Data / stack / code / libs',B(m.vm_data)+' / '+B(m.vm_stack)+' / '+B(m.vm_exe)+' / '+B(m.vm_lib)],['Swap',B(m.vm_swap)]])}
   <div class="note">PSS splits shared pages between the processes using them, so it is a fairer total than RSS.</div></div>
  <div class="panel"><h3>Security checks</h3>${d.findings.map(i=>`<div class="ins ${LVL[i[0]][0]}">${LVL[i[0]][1]} ${esc(i[1])}</div>`).join('')}</div>
  <div class="panel"><h3>Scheduling, limits and privileges</h3>${kv([
   ['Scheduling policy',esc(d.sched)],['Allowed CPUs',d.aff+' of '+d.cpus_total],['Last CPU used',d.last_cpu],
   ...Object.entries(d.limits).map(([k,v])=>[esc(k),esc(v)]),
   ['Linux capabilities',d.caps],['NoNewPrivs',d.nonewprivs?'yes':'no'],['Seccomp',esc(d.seccomp)]])}</div>
  <div class="panel"><h3>Threads and libraries</h3>${kv([
   ['Thread names',esc(d.thread_names.map(t=>t[0]+' x'+t[1]).join(', ')||'-')],['Memory mappings',d.nmaps],
   ['Shared libraries',d.nlibs],['Writable+executable regions',d.wx]])}
   <pre>${d.libs.map(esc).join('\n')||'no libraries visible'}</pre></div>
  <div class="panel"><h3>Extra I/O</h3>${kv([['Characters read (incl. cache)',B(d.io.rchar)],['Characters written (incl. cache)',B(d.io.wchar)],
   ['Cancelled writes',B(d.io.cancelled)]])}</div>
 </div>
 <div class="panel"><h3>Network (${d.nsock} sockets, ${d.established} established${d.listen.length?', listening: '+esc(d.listen.join(', ')):''})</h3>${conns}</div>`;
}
function ensureDeep(name){
 const c=DEEP[name];
 if(DEEPBUSY[name]||(c&&Date.now()-c.t<6000))return;
 DEEPBUSY[name]=1;
 j('/api/deep?name='+encodeURIComponent(name)).then(r=>{
  DEEP[name]={t:Date.now(),found:r.found,d:r.deep};DEEPBUSY[name]=0;
  if(tab===5&&PROF&&PROF.found&&PROF.name===name)renderProfile(PROF)}).catch(()=>{DEEPBUSY[name]=0});
}

/* ---------------- App Profile (all features of one application) ---------------- */
function renderProfile(p){
 const el=$('prof');
 if(!sel){el.innerHTML='<div class="panel note">Type an application name in the search bar above (for example <b>firefox</b>, <b>python3</b>, <b>code</b>, <b>bash</b>) and press Enter to see all its features.</div>';return}
 if(!p){el.innerHTML='<div class="panel note">Loading...</div>';return}
 if(!p.found){el.innerHTML=`<div class="panel"><h3>No running application matches "${esc(p.query)}"</h3>
  <div class="note">Start the application first, or pick one that is running:</div><p>${p.suggestions.map(n=>`<button class="act" data-n="${esc(n)}">${esc(n)}</button>`).join(' ')}</p></div>`;return}
 const a=p.app,S=esc(p.name),pr=p.procs,tot=Math.max(a.cpu_u+a.cpu_s,0.0001);
 const nices=pr.map(x=>x.nice),nr=nices.length?(Math.min(...nices)===Math.max(...nices)?Math.min(...nices):Math.min(...nices)+' to '+Math.max(...nices)):'-';
 const files=[...new Set(pr.flatMap(x=>x.files))].slice(0,10);
 const first=pr[0]||{};
 const oldest=pr.length?Math.max(...pr.map(x=>x.age)):0;
 const kp=[['CPU (100 = 1 core)',a.cpu+'%'],['RAM',B(a.rss)+' ('+p.ram_pct+'%)'],['Processes / threads',a.procs+' / '+a.threads],
  ['Open files',a.fds],['Disk read / write',B(a.read_bps)+' / '+B(a.write_bps)],['Syscalls r / w',a.syscr+' / '+a.syscw]];
 const kc=KC[p.name];
 el.innerHTML=`<h2 style="margin:4px 0 10px">${S} ${p.others.length?`<span class="note">also matched: ${p.others.map(n=>`<button class="act" data-n="${esc(n)}">${esc(n)}</button>`).join(' ')}</span>`:''}</h2>
 <div class="kpis">${kp.map(x=>`<div class="kpi">${x[0]}<b>${x[1]}</b></div>`).join('')}</div>
 <div class="grid">
  <div class="panel"><h3> CPU and system behaviour</h3>
   <div class="split"><div style="width:${a.cpu_u/tot*100}%;background:#38bdf8"></div><div style="width:${a.cpu_s/tot*100}%;background:#f97316"></div></div>
   <div class="note"><span style="color:#38bdf8">&#9632;</span> user space &nbsp; <span style="color:#f97316">&#9632;</span> kernel space</div>
   ${kv([['CPU total',a.cpu+'%'],['User-space',a.cpu_u+'%'],['Kernel-space',a.cpu_s+'%'],['Share of whole machine',a.sys_pct+'%'],
    ['System calls (read / write)',a.syscr+' / '+a.syscw],['Running for (oldest process)',age(oldest)]])}</div>
  <div class="panel"><h3> Process and memory</h3>
   ${kv([['Process states',esc(Object.entries(a.states).map(([k,v])=>(SN[k]||k)+': '+v).join(', '))],['Threads',a.threads],['Nice value',nr],
    ['RSS (physical RAM)',B(a.rss)+' ('+p.ram_pct+'% of RAM)'],['Virtual memory',B(a.vsz)],['Swap used',B(a.swap)],
    ['Page faults minor / major',a.minflt+' / '+a.majflt],['Context switches vol / invol',a.vcs+' / '+a.ncs]])}</div>
  <div class="panel"><h3> File system and I/O</h3>
   ${kv([['Open file descriptors',a.fds],['Disk read / write now',B(a.read_bps)+'/s / '+B(a.write_bps)+'/s'],
    ['Total read / written',B(a.rbytes)+' / '+B(a.wbytes)],['Executable',esc(first.exe||'-')],
    ['Permissions / owner UID',esc(first.perms||'-')+' / '+esc(first.owner==null?'-':first.owner)]])}
   <div class="note" style="margin-top:6px">Open files:</div><pre>${files.map(esc).join('\n')||'none visible (or no permission)'}</pre></div>
  <div class="panel"><h3> Kernel interaction</h3>
   <div class="note">Kernel events mentioning this app, OOM kills and segfaults:</div>
   <div id="pk">${kc?(kc.error?`<div class="warn">${esc(kc.error)}</div>`:'')+`<pre>${kc.related.map(esc).join('\n')||'none'}</pre>`:'loading...'}</div>
   <div class="note">Use the process table below to Pause (SIGSTOP), Resume (SIGCONT), Terminate (SIGTERM) or Renice.</div></div>
  <div class="panel"><h3>CPU history (~3 min)</h3>${spark(p.hist.map(x=>x.cpu),'#38bdf8',Math.max(10,...p.hist.map(x=>x.cpu)))}</div>
  <div class="panel"><h3>RAM history (~3 min)</h3>${spark(p.hist.map(x=>x.rss),'#a78bfa')}</div>
  <div class="panel"><h3>Insights</h3>${p.insights.map(i=>`<div class="ins ${LVL[i[0]][0]}">${LVL[i[0]][1]} ${esc(i[1])}</div>`).join('')||'<span class="note">Nothing notable.</span>'}</div>
 </div>
 <div class="panel"><h3>Processes of ${S}</h3><div style="overflow-x:auto"><table><tr><th>PID</th><th>PPID</th><th>State</th><th>CPU %</th><th>RSS</th><th>Threads</th><th>Nice/Prio</th><th>Age</th><th>Kernel wait (wchan)</th><th>Command</th><th>Actions</th></tr>`+
  pr.map(x=>`<tr><td>${x.pid}</td><td>${x.ppid}</td><td>${x.state} (${SN[x.state]||'?'})</td><td>${x.cpu}</td><td>${B(x.rss)}</td><td>${x.threads}</td><td>${x.nice}/${x.prio}</td><td>${age(x.age)}</td><td>${esc(x.wchan)}</td><td>${esc(x.cmd)}</td><td>
   <button class="act" data-sig="STOP" data-pid="${x.pid}">Pause</button><button class="act" data-sig="CONT" data-pid="${x.pid}">Resume</button>
   <button class="act" data-sig="TERM" data-pid="${x.pid}">Terminate</button><button class="act" data-renice="${x.pid}">Renice</button></td></tr>`).join('')+
  `</table></div><div id="msg" class="warn"></div></div>`+deepHtml(p.name);
 if(!kc&&!KC['_'+p.name]){KC['_'+p.name]=1;j('/api/kernel?app='+encodeURIComponent(p.name)).then(k=>{KC[p.name]=k;if(tab===5&&PROF&&PROF.name===p.name)renderProfile(PROF)})}
}
async function loadProfile(){
 if(!sel){PROF=null;render();return}
 PROF=await j('/api/profile?q='+encodeURIComponent(sel));
 if(PROF.found){sel=PROF.name;if(document.activeElement!==$('gs'))$('gs').value=sel;ensureDeep(PROF.name)}
 if(tab===5)render();
}

/* ---------------- Phase tabs ---------------- */
const COLS={
1:[['Application',a=>esc(a.name),'name'],['Procs',a=>a.procs,'procs'],['CPU % (100 = 1 core)',a=>a.cpu+' '+bar(a.cpu),'cpu'],
   ['User-space %',a=>a.cpu_u,'cpu_u'],['Kernel-space %',a=>a.cpu_s,'cpu_s'],['% of system',a=>a.sys_pct,'sys_pct'],
   ['Syscalls r / w',a=>a.syscr+' / '+a.syscw,'syscr']],
2:[['Application',a=>esc(a.name),'name'],['Procs',a=>a.procs,'procs'],['Threads',a=>a.threads,'threads'],['States',a=>sts(a.states),null],
   ['RSS (RAM)',a=>B(a.rss),'rss'],['Virtual',a=>B(a.vsz),'vsz'],['Swap',a=>B(a.swap),'swap'],
   ['Minor faults',a=>a.minflt,'minflt'],['Major faults',a=>a.majflt,'majflt'],['Vol ctx',a=>a.vcs,'vcs'],['Invol ctx',a=>a.ncs,'ncs']],
3:[['Application',a=>esc(a.name),'name'],['Open FDs',a=>a.fds,'fds'],['Read/s',a=>B(a.read_bps),'read_bps'],['Write/s',a=>B(a.write_bps),'write_bps'],
   ['Total read',a=>B(a.rbytes),'rbytes'],['Total written',a=>B(a.wbytes),'wbytes']],
4:[['Application',a=>esc(a.name),'name'],['CPU %',a=>a.cpu,'cpu'],['RSS',a=>B(a.rss),'rss'],['Procs',a=>a.procs,'procs']]};

function view(){
 let a=apps.filter(x=>x.name.toLowerCase().includes(q));
 if(sortKey)a=[...a].sort((x,y)=>(typeof x[sortKey]==='string'?x[sortKey].localeCompare(y[sortKey]):x[sortKey]-y[sortKey])*sortDir);
 a=[...a].sort((x,y)=>(pins.has(y.name)?1:0)-(pins.has(x.name)?1:0));
 return a.slice(0,50)}
function render(){
 const d=tab===0,p5=tab===5,ph=tab>=1&&tab<=4;
 $('dash').style.display=d?'block':'none';$('prof').style.display=p5?'block':'none';
 $('tbl').style.display=ph?'block':'none';$('detail').style.display=ph?'block':'none';$('tools').style.display=ph?'flex':'none';
 if(d){if(OV)renderDash(OV);return}
 if(p5){renderProfile(PROF);return}
 const c=COLS[tab];
 $('tbl').innerHTML='<table><tr>'+c.map(x=>`<th ${x[2]?`data-sort="${x[2]}"`:''}>${x[0]}${sortKey===x[2]?(sortDir<0?' ▼':' ▲'):''}</th>`).join('')+'</tr>'+
  view().map(a=>`<tr class="row ${a.name===sel?'sel':''}" data-n="${esc(a.name)}">`+c.map((x,i)=>
   `<td>${i===0?`<span class="star" data-star="${esc(a.name)}">${pins.has(a.name)?'★':'☆'}</span> `:''}${x[1](a)}</td>`).join('')+'</tr>').join('')+'</table>'}

async function loadDetail(){
 const d=$('detail');
 if(tab<1||tab>4)return;
 if(!sel){d.innerHTML='<div class="panel note">Select an application above (or search for one at the top) to see details.</div>';return}
 const ps=await j('/api/app/'+encodeURIComponent(sel)),S=esc(sel);let h='';
 if(tab===1){const a=apps.find(x=>x.name===sel);if(a)h=`<div class="panel"><h3>${S}: user vs kernel space</h3>
  User-space ${a.cpu_u}% + Kernel-space ${a.cpu_s}% = ${a.cpu}% of one core (${a.sys_pct}% of the whole machine).<br>
  <span class="note">Kernel-space time is CPU spent inside system calls made on behalf of this application.</span></div>`}
 if(tab===2)h=`<div class="panel"><h3>${S}: processes and scheduling</h3><table><tr><th>PID</th><th>State</th><th>Nice</th><th>Priority</th><th>Threads</th><th>RSS</th><th>Waiting in kernel (wchan)</th></tr>`+
  ps.map(p=>`<tr><td>${p.pid}</td><td>${p.state} (${SN[p.state]||'?'})</td><td>${p.nice}</td><td>${p.prio}</td><td>${p.threads}</td><td>${B(p.rss)}</td><td>${esc(p.wchan)}</td></tr>`).join('')+'</table></div>';
 if(tab===3)h=`<div class="panel"><h3>${S}: executable, permissions, open files</h3><table><tr><th>PID</th><th>Executable</th><th>Permissions</th><th>Owner UID</th><th>Open files</th></tr>`+
  ps.map(p=>`<tr><td>${p.pid}</td><td>${esc(p.exe)}</td><td>${esc(p.perms)}</td><td>${esc(p.owner)}</td><td>${p.files.map(esc).join('<br>')||'-'}</td></tr>`).join('')+'</table></div>';
 if(tab===4){
  h=`<div class="panel"><h3>${S}: control (signals and scheduling)</h3><table><tr><th>PID</th><th>State</th><th>Nice</th><th>Command</th><th>Actions</th></tr>`+
  ps.map(p=>`<tr><td>${p.pid}</td><td>${p.state}</td><td>${p.nice}</td><td>${esc(p.cmd)}</td><td>
   <button class="act" data-sig="STOP" data-pid="${p.pid}">Pause</button><button class="act" data-sig="CONT" data-pid="${p.pid}">Resume</button>
   <button class="act" data-sig="TERM" data-pid="${p.pid}">Terminate</button><button class="act" data-renice="${p.pid}">Renice</button></td></tr>`).join('')+
  `</table><div id="msg" class="warn"></div></div><div class="panel"><h3>${S}: CPU history (~12 min)</h3><div id="hist"></div></div>
   <div class="panel"><h3>Kernel log and modules</h3><div id="kern">loading...</div></div>`}
 d.innerHTML=h;
 if(tab===4){drawHist();drawKern()}}
async function drawHist(){
 const h=await j('/api/history/'+encodeURIComponent(sel)),el=$('hist');if(!el)return;
 if(h.length<2){el.innerHTML='<span class="note">Collecting data... wait a few seconds.</span>';return}
 const mx=Math.max(10,...h.map(x=>x.cpu));
 el.innerHTML=spark(h.map(x=>x.cpu),'#38bdf8',mx)+`<div class="note">CPU % over time (peak ${mx.toFixed(1)}%)</div>`}
async function drawKern(){
 const k=await j('/api/kernel?app='+encodeURIComponent(sel)),el=$('kern');if(!el)return;
 el.innerHTML=(k.error?`<div class="warn">${esc(k.error)}</div>`:'')+
  `<b>Related events (app name / OOM / segfault):</b><pre>${k.related.map(esc).join('\n')||'none'}</pre>
   <b>Latest kernel messages:</b><pre>${k.recent.map(esc).join('\n')||'-'}</pre>
   <b>Loaded kernel modules:</b><pre>${k.modules.map(m=>esc(m.name).padEnd(28)+B(m.size).padEnd(10)+'used by '+esc(m.used)).join('\n')}</pre>`}

/* ---------------- events ---------------- */
document.addEventListener('click',async e=>{
 const t=e.target;let x;
 if((x=t.closest('[data-star]'))){const n=x.dataset.star;pins.has(n)?pins.delete(n):pins.add(n);
   localStorage.setItem('pins',JSON.stringify([...pins]));render();return}
 if((x=t.closest('[data-sort]'))){const k=x.dataset.sort;if(sortKey===k)sortDir*=-1;else{sortKey=k;sortDir=k==='name'?1:-1}render();return}
 if((x=t.closest('[data-sig]'))){const r=await post('/api/signal',{pid:+x.dataset.pid,sig:x.dataset.sig});$('msg').textContent=r.msg;return}
 if((x=t.closest('[data-renice]'))){const n=prompt('New nice value (-20..19, higher = lower priority)','10');if(n===null)return;
   const r=await post('/api/renice',{pid:+x.dataset.renice,nice:+n});$('msg').textContent=r.msg;return}
 if((x=t.closest('[data-hash]'))){const pid=x.dataset.hash;HASHRES[pid]='Computing...';render();
   const r=await j('/api/hash/'+pid);HASHRES[pid]=r.ok?'SHA-256: '+r.sha256:r.msg;render();return}
 if(t.id==='cfgsave'){await post('/api/config',{cpu_app:$('c1').value,mem_sys:$('c2').value,zombies:$('c3').value});
   $('cfgmsg').textContent='Saved.';return}
 if((x=t.closest('[data-n]'))){sel=x.dataset.n;$('gs').value=sel;
   if(tab===0)setTab(5);else if(tab===5){PROF=null;loadProfile()}else{render();loadDetail()}}
});
$('gs').addEventListener('change',e=>{const v=e.target.value.trim();if(!v)return;sel=v;PROF=null;
 if(tab===5)loadProfile();else setTab(5)});
$('q').oninput=e=>{q=e.target.value.toLowerCase();render()};
$('pausebtn').onclick=e=>{paused=!paused;e.target.textContent=paused?'Resume':'Pause'};
$('themebtn').onclick=()=>{document.body.classList.toggle('light');
 localStorage.setItem('theme',document.body.classList.contains('light')?'light':'dark')};
$('tabs').innerHTML=TABS.map(t=>`<button id="t${t[0]}" data-tab="${t[0]}">${t[1]}</button>`).join('');
$('tabs').onclick=e=>{const b=e.target.closest('[data-tab]');if(b)setTab(+b.dataset.tab)};
function setTab(n){tab=n;document.querySelectorAll('nav button').forEach(b=>b.classList.remove('on'));
 $('t'+n).classList.add('on');render();if(n===5)loadProfile();else loadDetail()}

async function refresh(){
 if(paused)return;
 try{
  apps=await j('/api/apps');OV=await j('/api/overview');
  const names=apps.map(a=>a.name).sort(),key=names.join('|');
  if(key!==lastNames){$('applist').innerHTML=names.map(n=>`<option value="${esc(n)}">`).join('');lastNames=key}
  const act=(OV.sys&&OV.sys.active)||[],b=$('banner');
  b.style.display=act.length?'block':'none';b.innerHTML=act.map(esc).join(' &nbsp;|&nbsp; ');
  if(tab===0){if(document.activeElement.tagName!=='INPUT')renderDash(OV)}
  else if(tab===5){await loadProfile()}
  else{render();if(tab!==4)loadDetail();else if(sel)drawHist()}
 }catch(e){console.log(e)}
}
setTab(0);refresh();setInterval(refresh,2000);
</script></body></html>"""


@app.route('/')
def index():
    return PAGE_HTML


if __name__ == '__main__':
    sample()
    threading.Thread(target=loop, daemon=True).start()
    app.run(host='127.0.0.1', port=5000, debug=False)
