#!/usr/bin/env python3
"""Rigorous microSD/USB-card validator (Opus 5.6-reviewed protocol).

Destructive: every write test overwrites the target card. Run as root on Linux.

Usage:
  sudo python3 sdtest.py [--device /dev/sda] identify
  sudo python3 sdtest.py [--device /dev/sda] probe              # optional f3probe + read sample
  sudo python3 sdtest.py [--device /dev/sda] quick <label>      # 64 tagged O_DIRECT writes + verify
  sudo python3 sdtest.py [--device /dev/sda] write <label>      # full-card offset-tagged write
  sudo python3 sdtest.py [--device /dev/sda] verify <label>     # requires physical reseat
  sudo python3 sdtest.py [--device /dev/sda] rand4k <label>     # 120 s random 4 KiB O_DIRECT test

For full recovery workflow use recover.py. State is saved atomically in
<state-dir>/<label>.json and marked INCOMPLETE until a post-reseat full
verification produces a final verdict.
Exit codes: GOOD/QUICK_PASS/RAND4K_PASS=0, SUSPECT=1, BAD=2, INCOMPLETE=3.

Optional guard for a live card you must never overwrite:
  --protect 0x22d631a0@62410752   (disk signature @ exact sector count, repeatable)
"""
import os, sys, json, time, mmap, struct, hashlib, random, secrets, subprocess, datetime, re, glob, argparse

DEV = '/dev/sda'
SECTOR = 4096
CHUNK = 4 * 1024 * 1024
MAGIC = b'WLCARD01'
def default_state_dir():
    """Root (sudo/pkexec) has HOME=/root or /nonexistent, so never use '~' as root."""
    env = os.environ.get('SDTEST_STATE_DIR')
    if env:
        return os.path.expanduser(env)
    if os.geteuid() == 0:
        sudo_user = os.environ.get('SUDO_USER')
        if sudo_user and sudo_user != 'root':
            try:
                import pwd
                return os.path.join(pwd.getpwnam(sudo_user).pw_dir, '.local/share/sdtest')
            except KeyError:
                pass
        return '/var/lib/sdtest'
    return os.path.expanduser('~/.local/share/sdtest')

STATE_DIR = default_state_dir()
PROTECTED = []          # list of (diskid_lower, size_bytes)
MIN_WRITE_MIB = 9.5     # 10 MB/s (SD Class 10 / U1 minimum sustained write)
DEVNAME = 'sda'
SYSDEV = '/sys/block/sda'
KERR_RE = None
USB_PORT = None

def _build_kerr(port):
    d = re.escape(DEVNAME)
    usb_part = rf'usb\s+{re.escape(port)}:\s*reset' if port else r'(?!)'
    return re.compile(
        rf'(I/O error, dev {d}|Buffer I/O error on dev {d}|blk_update_request:.*{d}|'
        rf'DID_ERROR|Sense Key\s*:\s*(Medium|Hardware|Illegal)|{usb_part}|'
        rf'sd [\d:]+:.*(error|failed|timeout))', re.I)

def _usb_port_from_devpath(devpath):
    for part in devpath.split('/'):
        if re.match(r'^\d+-[\d.]+$', part):
            return part
    return None

def configure(dev, state_dir, protected, min_write_mib):
    global DEV, STATE_DIR, PROTECTED, MIN_WRITE_MIB, DEVNAME, SYSDEV, KERR_RE, USB_PORT
    if not dev.startswith('/dev/'):
        raise RuntimeError('device must be a /dev/ path')
    DEV = dev
    DEVNAME = os.path.basename(dev)
    SYSDEV = os.path.join('/sys/block', DEVNAME)
    STATE_DIR = os.path.expanduser(state_dir)
    PROTECTED = protected
    MIN_WRITE_MIB = min_write_mib
    USB_PORT = None
    try:
        USB_PORT = _usb_port_from_devpath(os.path.realpath(os.path.join(SYSDEV, 'device')))
    except OSError:
        pass
    KERR_RE = _build_kerr(USB_PORT)

class Incomplete(Exception):
    pass

def cmd(s):
    p = subprocess.run(s, shell=True, capture_output=True, text=True)
    return p.returncode, (p.stdout + p.stderr).strip()

def state_path(label):
    safe = re.sub(r'[^A-Za-z0-9_.-]', '', label)
    if not safe:
        raise RuntimeError('empty label')
    return os.path.join(STATE_DIR, safe + '.json')

def save_state(path, d):
    os.makedirs(STATE_DIR, exist_ok=True)
    os.chmod(STATE_DIR, 0o755)
    tmp = path + '.tmp'
    with open(tmp, 'w') as f:
        json.dump(d, f, indent=2)
        f.flush()
        os.fsync(f.fileno())
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)

def size_sectors():
    return int(open(os.path.join(SYSDEV, 'size')).read().strip())

def diskseq():
    return int(open(os.path.join(SYSDEV, 'diskseq')).read().strip())

def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds')

def chunks_for(size):
    if size % SECTOR:
        raise RuntimeError('size not a multiple of 4096')
    out = []
    off = 0
    while off + CHUNK <= size:
        out.append((off, CHUNK))
        off += CHUNK
    if off < size:
        out.append((off, size - off))
    return out

def read_diskid():
    """MBR disk signature as 0x%08x, '' if no valid MBR, None if the read failed."""
    try:
        fd = os.open(DEV, os.O_RDONLY)
        try:
            mbr = os.pread(fd, 512, 0)
        finally:
            os.close(fd)
    except OSError:
        return None
    if len(mbr) >= 512 and mbr[510:512] == b'\x55\xaa':
        return '0x%08x' % struct.unpack_from('<I', mbr, 440)[0]
    return ''

def safety_check(require_writable=False):
    """Fail closed unless DEV is a removable USB device, unmounted and unprotected."""
    global USB_PORT, KERR_RE
    size = size_sectors() * 512
    rc, hotplug = cmd(f'lsblk -d -n -o HOTPLUG {DEV}')
    removable = open(os.path.join(SYSDEV, 'removable')).read().strip()
    write_cache = open(os.path.join(SYSDEV, 'queue/write_cache')).read().strip()
    devpath = os.path.realpath(os.path.join(SYSDEV, 'device'))
    USB_PORT = _usb_port_from_devpath(devpath)
    KERR_RE = _build_kerr(USB_PORT)
    diskid = read_diskid()
    with open('/proc/mounts') as f:
        mounts = [l.strip() for l in f if l.startswith(DEV)]
    holders = glob.glob(os.path.join(SYSDEV, f'{DEVNAME}*/holders/*'))
    print(f'DEV={DEV} size={size} ({size/2**30:.3f} GiB) diskseq={diskseq()} '
          f'hotplug={hotplug!r} removable={removable!r} write_cache={write_cache!r} '
          f'diskid={diskid} usb={"usb" in devpath.lower()} usbport={USB_PORT} '
          f'mounts={len(mounts)} holders={len(holders)}', flush=True)
    print(f'devpath={devpath}', flush=True)
    if removable != '1' or 'usb' not in devpath.lower():
        raise RuntimeError(f'REFUSE: {DEV} is not a removable USB device')
    if size < 1 * 2**30 or size > 4 * 2**40:
        raise RuntimeError('REFUSE: implausible device size')
    if PROTECTED and diskid is None:
        raise RuntimeError('REFUSE: --protect configured but disk signature could not be read')
    for pid, psize in PROTECTED:
        if diskid and pid == diskid and (psize is None or psize == size):
            raise RuntimeError(f'REFUSE: protected disk signature {pid} @ {psize}')
    if mounts or holders:
        raise RuntimeError(f'REFUSE: device busy (mounts={mounts}, holders={holders})')
    chunks = chunks_for(size)
    base = {'size': size, 'diskseq': diskseq(), 'diskid': diskid,
            'devpath': devpath, 'chunks': len(chunks), 'boot_id': boot_id()}
    if not require_writable:
        return base
    # Hold O_EXCL|O_DIRECT for the entire destructive phase
    fd = os.open(DEV, os.O_RDWR | os.O_EXCL | os.O_DIRECT)
    base['fd'] = fd
    return base

def boot_id():
    try:
        return open('/proc/sys/kernel/random/boot_id').read().strip()
    except OSError:
        return None

def oom_kill_count():
    try:
        with open('/proc/vmstat') as f:
            for line in f:
                if line.startswith('oom_kill '):
                    return int(line.split()[1])
    except OSError:
        pass
    return None

def kernel_scan(start, end):
    """Return {'errors': [...], 'missed': N} for the window.

    'missed' counts journald 'Missed N kernel messages' lines (kernel log gaps
    that could hide device errors). Raises Incomplete if journalctl is unavailable.
    """
    rc, out = cmd(f"journalctl -k --no-pager --since '{start}' --until '{end}' -o short-iso")
    if rc != 0:
        raise Incomplete(f'kernel log unavailable (journalctl rc={rc})')
    errs = [l for l in out.splitlines() if KERR_RE.search(l)]
    rc2, out2 = cmd(
        f"journalctl --no-pager --since '{start}' --until '{end}' -o cat "
        f"SYSLOG_IDENTIFIER=systemd-journald 2>/dev/null")
    missed = 0
    if rc2 == 0:
        for m in re.finditer(r'Missed (\d+) kernel messages', out2):
            missed += int(m.group(1))
    else:
        raise Incomplete(f'journald missed-message log unavailable (rc={rc2})')
    return {'errors': errs, 'missed': missed}

def kernel_errors(start, end):
    return kernel_scan(start, end)['errors']

def chunk_data(nonce, off, length):
    rng = random.Random(hashlib.blake2b(f'WLCARD:{nonce}:{off}:{length}'.encode(), digest_size=32).digest())
    data = bytearray(rng.randbytes(length))
    for j in range(length // SECTOR):
        struct.pack_into('<8sQQQ', data, j * SECTOR, MAGIC, nonce, off + j * SECTOR, j)
    return data

def stats(vals, chunk_mib=4.0):
    if not vals:
        return {'median': 0, 'p99': 0, 'over5s': 0, 'over1s': 0, 'max': 0, 'min': 0}
    s = sorted(vals)
    res = {
        'median': round(s[len(s)//2], 4),
        'p99': round(s[min(len(s)-1, int(len(s)*0.99))], 4),
        'max': round(s[-1], 4),
        'min': round(s[0], 4),
        'over5s': sum(1 for x in vals if x > 5.0),
        'over1s': sum(1 for x in vals if x > 1.0),
    }
    # worst 256 MiB window (nominal, ignores the short tail chunk)
    if chunk_mib > 0:
        win = max(1, int(round(256.0 / chunk_mib)))
        if len(vals) >= win:
            cur = sum(vals[:win])
            worst, worst_i = cur, win
            for i in range(win, len(vals)):
                cur += vals[i] - vals[i - win]
                if cur > worst:
                    worst, worst_i = cur, i + 1
            res['worst_window_mib'] = round(win * chunk_mib / max(worst, 1e-9), 2)
            res['worst_window_start_gib'] = round((worst_i - win) * chunk_mib / 1024.0, 2)
    return res

def do_identify():
    safety_check()
    print('=== usb ===')
    print(cmd('lsusb | grep -iE "reader|sd|mmc|0bda"')[1])
    print('=== partitions ===')
    print(cmd(f'fdisk -l {DEV} 2>&1 | head -n 20')[1])
    print('=== blkid ===')
    print(cmd(f'blkid {DEV} {DEV}1 {DEV}2 2>&1')[1])

def do_probe():
    info = safety_check(require_writable=True)
    fd = info.pop('fd')
    if os.path.exists('/usr/bin/f3probe'):
        print('=== f3probe --destructive ===', flush=True)
        t0 = time.time()
        p = subprocess.run(['f3probe', '--destructive', '--time-ops', DEV],
                           capture_output=True, text=True)
        print(p.stdout + p.stderr, flush=True)
        print(f'f3probe rc={p.returncode} elapsed={time.time()-t0:.1f}s', flush=True)
        if p.returncode != 0 or re.search(r'Bad|fake|smaller than announced', p.stdout + p.stderr, re.I):
            os.close(fd)
            print('PROBE: SUSPECT/BAD — fake capacity or probe failure', flush=True)
            return 2
    else:
        print('f3probe not installed; skipping', flush=True)
    buf = mmap.mmap(-1, CHUNK)
    mv = memoryview(buf)
    for label, off in [('start', 0),
                       ('middle', (info['size'] // 2 // CHUNK) * CHUNK),
                       ('end', info['size'] - CHUNK)]:
        t0 = time.time()
        try:
            buf.seek(0)
            n = os.preadv(fd, [mv], off)
            if n != CHUNK:
                print(f'READ {label}: SHORT {n}', flush=True)
            else:
                print(f'READ {label} @{off/2**30:.2f}GiB: {CHUNK/2**20/(time.time()-t0):.1f} MiB/s', flush=True)
        except OSError as e:
            print(f'READ {label} @{off/2**30:.2f}GiB: ERROR {e}', flush=True)
    os.close(fd)
    return 0

def do_quick(label):
    """Bounded O_DIRECT screening: 64 tagged 4 MiB chunks across the whole card,
    fsync + cache drop + re-read (catches fake/wrapped capacity, unreadable regions,
    slow cards). Cannot certify GOOD (no physical reseat) — only reject or advance."""
    info = safety_check(require_writable=True)
    fd = info.pop('fd')
    size = info['size']
    nonce = secrets.randbits(64)
    n = min(64, size // CHUNK)
    offs = [((size - CHUNK) * i // max(1, n - 1)) // CHUNK * CHUNK for i in range(n)]
    random.Random(nonce).shuffle(offs)  # separate address from elapsed time (FTL/cache state)
    w_start = now()
    oom0 = oom_kill_count()
    buf = mmap.mmap(-1, CHUNK)
    mv = memoryview(buf)
    wlat, rlat, wfail_lat = [], [], []
    werr, rerr, bad = [], [], []
    failed_offs = set()
    consec_err = 0
    for off in offs:
        data = chunk_data(nonce, off, CHUNK)
        buf.seek(0)
        buf.write(data)
        t0 = time.monotonic()
        try:
            k = os.pwritev(fd, [mv], off)
            if k != CHUNK:
                raise OSError(f'short write {k}')
            wlat.append(time.monotonic() - t0)
            consec_err = 0
        except OSError as e:
            wfail_lat.append(time.monotonic() - t0)
            werr.append({'off': off, 'err': str(e)})
            failed_offs.add(off)
            consec_err += 1
            print(f'QUICK WRITE ERROR @{off/2**30:.2f}GiB: {e}', flush=True)
            if consec_err >= 3:
                print('QUICK ABORT: 3 consecutive write errors — card is BAD', flush=True)
                break
    try:
        os.fsync(fd)
    except OSError as e:
        werr.append({'off': 'fsync', 'err': str(e)})
        print(f'QUICK FSYNC ERROR: {e}', flush=True)
    w_end = now()
    try:
        seq_w = diskseq()
    except OSError:
        seq_w = None
    subprocess.run(['blockdev', '--flushbufs', DEV], capture_output=True)
    subprocess.run(['sync'], capture_output=True)
    with open('/proc/sys/vm/drop_caches', 'w') as f:
        f.write('3\n')
    time.sleep(1)
    v_start = now()
    for off in offs:
        if off in failed_offs:
            continue  # don't count failed writes as silent corruption
        want = chunk_data(nonce, off, CHUNK)
        t0 = time.monotonic()
        try:
            buf.seek(0)
            got_b = 0
            while got_b < CHUNK:
                got_n = os.preadv(fd, [mv[got_b:]], off + got_b)
                if got_n <= 0:
                    raise OSError('short read / EOF')
                got_b += got_n
            rlat.append(time.monotonic() - t0)
            got = buf[:]
            if got != want:
                first = next((k for k in range(0, CHUNK, SECTOR) if got[k:k+SECTOR] != want[k:k+SECTOR]), 0)
                tag = struct.unpack_from('<8sQQQ', got, first)
                kind = 'WRAP_OR_SHIFT' if tag[0] == MAGIC and tag[2] != off + first else (
                       'WRONG_OR_STALE_RUN' if tag[0] == MAGIC and tag[1] != nonce else 'CORRUPT_OR_ZEROED')
                bad.append({'off': off, 'kind': kind, 'tag': [tag[0].hex(), int(tag[1]), int(tag[2]), int(tag[3])]})
                print(f'QUICK MISMATCH @{off/2**30:.2f}GiB kind={kind}', flush=True)
        except OSError as e:
            rerr.append({'off': off, 'err': str(e)})
            print(f'QUICK READ ERROR @{off/2**30:.2f}GiB: {e}', flush=True)
    v_end = now()
    os.close(fd)
    try:
        sw = kernel_scan(w_start, w_end)
        sv = kernel_scan(v_start, v_end)
        kerrs = sw['errors'] + sv['errors']
        missed = sw['missed'] + sv['missed']
    except Incomplete as e:
        print('INCOMPLETE:', e, flush=True)
        return 3
    oom1 = oom_kill_count()
    host_interference = missed > 0 or (oom0 is not None and oom1 is not None and oom1 > oom0)
    w_mib = round(len(wlat) * CHUNK / 2**20 / max(sum(wlat), 0.01), 2)
    r_mib = round(len(rlat) * CHUNK / 2**20 / max(sum(rlat), 0.01), 2)
    wstat, rstat = stats(wlat), stats(rlat)
    w_stalls = wstat['over5s'] + sum(1 for x in wfail_lat if x > 5.0)
    if bad or werr or rerr or kerrs:
        verdict = 'BAD'
    elif w_mib < MIN_WRITE_MIB or w_stalls > 0 or rstat['over5s'] > 0 or host_interference:
        verdict = 'SUSPECT'
    else:
        verdict = 'QUICK_PASS'
    print(f'=== QUICK {verdict} ({label}) ===', flush=True)
    print(f'write={w_mib} MiB/s read={r_mib} MiB/s silent_corrupt={len(bad)} werr={len(werr)} '
          f'rerr={len(rerr)} kerr_lines={len(kerrs)} missed_kernel_msgs={missed} '
          f'host_interference={host_interference} '
          f'w_stalls>5s={w_stalls} r_stalls>5s={rstat["over5s"]} '
          f'diskseq={info["diskseq"]}->{seq_w}', flush=True)
    print(f'write per-chunk seconds: min={wstat["min"]} median={wstat["median"]} '
          f'p99={wstat["p99"]} max={wstat["max"]} over1s={wstat["over1s"]} '
          f'worst256MiB={wstat.get("worst_window_mib")} MiB/s@{wstat.get("worst_window_start_gib")}GiB', flush=True)
    print(f'read  per-chunk seconds: min={rstat["min"]} median={rstat["median"]} '
          f'p99={rstat["p99"]} max={rstat["max"]} over1s={rstat["over1s"]}', flush=True)
    for l in kerrs[-10:]:
        print('  KERR:', l, flush=True)
    rec = {'label': label, 'nonce': nonce, 'verdict': verdict, 'size': size,
           'write_mib': w_mib, 'read_mib': r_mib, 'bad': bad, 'werr': werr,
           'rerr': rerr, 'kerr': kerrs, 'missed_kernel_msgs': missed,
           'host_interference': host_interference,
           'write_stats': wstat, 'read_stats': rstat,
           'write_latencies': [round(x, 4) for x in wlat],
           'read_latencies': [round(x, 4) for x in rlat],
           'start': w_start, 'end': v_end}
    os.makedirs(STATE_DIR, exist_ok=True)
    with open(os.path.join(STATE_DIR, 'quick-results.log'), 'a') as f:
        f.write(json.dumps(rec) + '\n')
    return {'QUICK_PASS': 0, 'SUSPECT': 1, 'BAD': 2}[verdict]

def do_write(label):
    sp = state_path(label)
    if os.path.exists(sp):
        raise RuntimeError(f'run {label} already exists; use a fresh card/label')
    info = safety_check(require_writable=True)
    fd = info.pop('fd')
    nonce = secrets.randbits(64)
    w_start = now()
    st = {
        'label': label, 'nonce': nonce, 'status': 'INCOMPLETE',
        'started': w_start, 'size': info['size'], 'diskseq_start': info['diskseq'],
        'diskid': info['diskid'], 'boot_id_start': info.get('boot_id'),
        'oom_kill_start': oom_kill_count(),
        'chunk_size': CHUNK, 'chunks': info['chunks'],
        'write_errors': [], 'write_latencies': [], 'history': [],
        'write_stalls': [],
    }
    save_state(sp, st)

    clist = chunks_for(info['size'])
    buf = mmap.mmap(-1, CHUNK)
    mv = memoryview(buf)
    last_len = clist[-1][1] if clist[-1][1] != CHUNK else 0
    buf_last = mmap.mmap(-1, last_len) if last_len else None
    lat = []
    t_all = time.monotonic()
    try:
        for i, (off, length) in enumerate(clist):
            data = chunk_data(nonce, off, length)
            if length == CHUNK:
                buf.seek(0)
                buf.write(data)
                view = mv
            else:
                buf_last.seek(0)
                buf_last.write(data)
                view = memoryview(buf_last)
            t0 = time.monotonic()
            try:
                n = os.pwritev(fd, [view], off)
                if n != length:
                    raise OSError(f'short write {n}/{length}')
                dt = time.monotonic() - t0
                lat.append(dt)
                if dt > 5.0:
                    print(f'STALL write @{off/2**30:.3f}GiB {dt:.2f}s', flush=True)
                    st['write_stalls'].append({'off': off, 'sec': round(dt, 3), 'at': now()})
                if i % 16 == 15 or i == info['chunks'] - 1:
                    os.fsync(fd)
            except OSError as e:
                removed_err = e.errno in (19, 123)  # ENODEV, ENOMEDIUM
                st['write_errors'].append({'off': off, 'err': str(e), 'errno': e.errno})
                print(f'WRITE {"REMOVED" if removed_err else "ERROR"} @{off/2**30:.3f}GiB: {e}', flush=True)
                status = 'INCOMPLETE' if removed_err else 'BAD'
                st['status'] = status
                st['history'].append({'phase': 'write', 'end': now(), 'status': status})
                save_state(sp, st)
                os.close(fd)
                return 3 if removed_err else 2
            if i % 256 == 0 or i == info['chunks'] - 1:
                st['write_latencies'] = lat
                save_state(sp, st)
                done_mib = (off + length) / 2**20
                print(f'WRITE {i+1}/{info["chunks"]} ({done_mib/1024:.1f} GiB) '
                      f'avg={done_mib/max(sum(lat),0.01):.1f} MiB/s '
                      f'elapsed={time.monotonic()-t_all:.0f}s errors={len(st["write_errors"])}', flush=True)
        os.fsync(fd)
    except Exception as e:
        st['status'] = 'INCOMPLETE'
        st['history'].append({'phase': 'write', 'end': now(), 'status': 'INCOMPLETE', 'err': str(e)})
        save_state(sp, st)
        os.close(fd)
        raise
    w_end = now()
    seq_end = diskseq()
    os.close(fd)
    subprocess.run(['sync'], capture_output=True)
    if seq_end != info['diskseq']:
        print(f'INCOMPLETE: diskseq changed during write ({info["diskseq"]} -> {seq_end})', flush=True)
        st['status'] = 'INCOMPLETE'
        save_state(sp, st)
        return 3
    wstat = stats(lat)
    io_time = sum(lat)
    total_mib = info['size'] / 2**20
    w_mib = round(total_mib / max(io_time, 0.01), 2)
    w_wall = round(total_mib / max(time.monotonic() - t_all, 0.01), 2)
    st.update({
        'write_status': 'WRITE_DONE', 'write_end': w_end, 'diskseq_end': seq_end,
        'boot_id_end': boot_id(), 'oom_kill_end': oom_kill_count(),
        'write_avg_mib': w_mib, 'write_wall_mib': w_wall, 'write_stats': wstat,
    })
    try:
        scan = kernel_scan(w_start, w_end)
    except Incomplete as e:
        st['status'] = 'INCOMPLETE'
        save_state(sp, st)
        print('INCOMPLETE:', e, flush=True)
        return 3
    st['write_kernel_errors'] = scan['errors']
    st['write_missed_kernel_msgs'] = scan['missed']
    oom_inc = (st['oom_kill_start'] is not None and st['oom_kill_end'] is not None
               and st['oom_kill_end'] > st['oom_kill_start'])
    st['write_host_interference'] = bool(scan['missed'] > 0 or oom_inc)
    save_state(sp, st)
    print(f'WRITE_DONE run={label} avg_io={w_mib} MiB/s wall={w_wall} MiB/s '
          f'median={wstat["median"]}s p99={wstat["p99"]}s over1s={wstat["over1s"]} '
          f'stalls>5s={wstat["over5s"]} worst256MiB={wstat.get("worst_window_mib")}MiB/s'
          f'@{wstat.get("worst_window_start_gib")}GiB '
          f'kernel_errors={len(scan["errors"])} missed_kernel_msgs={scan["missed"]} '
          f'oom_kill_inc={oom_inc} elapsed={time.monotonic()-t_all:.0f}s', flush=True)
    print('NOW REMOVE THE CARD FOR >=10s, THEN REINSERT THE SAME CARD AND RUN verify', flush=True)
    return 0

def do_verify(label):
    sp = state_path(label)
    if not os.path.exists(sp):
        raise RuntimeError(f'no state for {label}')
    st = json.load(open(sp))
    if st.get('write_status') != 'WRITE_DONE':
        raise RuntimeError(f'run {label} has no completed write')
    if st['status'] == 'BAD':
        print('BAD is permanent for this run; use a new label for a retest', flush=True)
        return 2
    # Refuse to re-verify an old label after a newer write exists
    try:
        import glob as _glob
        for other in _glob.glob(os.path.join(STATE_DIR, '*.json')):
            if os.path.abspath(other) == os.path.abspath(sp):
                continue
            try:
                od = json.load(open(other))
            except Exception:
                continue
            if od.get('write_status') == 'WRITE_DONE' and od.get('write_end', '') > st.get('write_end', ''):
                print(f'REFUSE: newer write state exists ({os.path.basename(other)}); '
                      f'verify that label instead of old {label}', flush=True)
                return 3
    except OSError:
        pass
    cur_seq = diskseq()
    cur_boot = boot_id()
    saved_boot = st.get('boot_id_end') or st.get('boot_id_start')
    boot_changed = bool(saved_boot and cur_boot and cur_boot != saved_boot)
    print(f'RESEAT CHECK: saved diskseq={st["diskseq_end"]} current={cur_seq} '
          f'boot_changed={boot_changed}', flush=True)
    if cur_seq == st['diskseq_end'] and not boot_changed:
        print('INCOMPLETE: card was not physically reseated (diskseq unchanged, same boot)', flush=True)
        return 3
    v_start = now()
    oom_v0 = oom_kill_count()
    info = safety_check(require_writable=False)
    if info['size'] != st['size']:
        print(f'BAD: size changed {st["size"]} -> {info["size"]}', flush=True)
        st['status'] = 'BAD'
        st['history'].append({'phase': 'verify', 'end': now(), 'status': 'BAD', 'reason': 'size'})
        save_state(sp, st)
        return 2
    fd = os.open(DEV, os.O_RDONLY | os.O_EXCL | os.O_DIRECT)
    clist = chunks_for(info['size'])
    buf = mmap.mmap(-1, CHUNK)
    mv = memoryview(buf)
    last_len = clist[-1][1] if clist[-1][1] != CHUNK else 0
    buf_last = mmap.mmap(-1, last_len) if last_len else None
    mismatches = []
    lat = []
    t_all = time.monotonic()
    removed = False
    matched_chunks = 0
    for i, (off, length) in enumerate(clist):
        want = chunk_data(st['nonce'], off, length)
        target_buf = buf if length == CHUNK else buf_last
        target_mv = mv if length == CHUNK else memoryview(buf_last)
        t0 = time.monotonic()
        n = 0
        try:
            while n < length:
                got_n = os.preadv(fd, [target_mv[n:]], off + n)
                if got_n <= 0:
                    raise OSError('short read / EOF')
                n += got_n
        except OSError as e:
            if e.errno in (19, 123):  # ENODEV, ENOMEDIUM
                removed = True
                print(f'INCOMPLETE: device removed mid-verify @{off/2**30:.3f}GiB', flush=True)
                break
            mismatches.append({'off': off, 'err': str(e), 'kind': 'READ_ERROR'})
            print(f'READ ERROR @{off/2**30:.3f}GiB: {e}', flush=True)
            if len(mismatches) >= 10:
                break
            continue
        dt = time.monotonic() - t0
        got = target_buf[:]
        lat.append(dt)
        if dt > 5.0:
            print(f'STALL read @{off/2**30:.3f}GiB {dt:.2f}s', flush=True)
        if got == want:
            matched_chunks += 1
        else:
            first = next((k for k in range(0, length, SECTOR) if got[k:k+SECTOR] != want[k:k+SECTOR]), 0)
            tag = struct.unpack_from('<8sQQQ', got, first) if length - first >= 32 else (b'', 0, 0, 0)
            if tag[0] == MAGIC and tag[1] != st['nonce']:
                kind = 'WRONG_OR_STALE_RUN'
            elif tag[0] == MAGIC and tag[2] != off + first:
                kind = 'WRAP_OR_SHIFT'
            elif tag[0] == MAGIC:
                kind = 'CORRUPT_STAMPED'
            else:
                kind = 'CORRUPT_OR_ZEROED'
            mismatches.append({
                'off': off, 'first_bad_sector_off': off + first, 'kind': kind,
                'tag': [tag[0].hex(), int(tag[1]), int(tag[2]), int(tag[3])],
            })
            print(f'MISMATCH @{off/2**30:.3f}GiB sector_off={off+first} kind={kind}', flush=True)
            if len(mismatches) >= 10:
                print('... stopping after 10 mismatches', flush=True)
                break
        if i % 256 == 0 or i == info['chunks'] - 1:
            print(f'VERIFY {i+1}/{info["chunks"]} ({(off+length)/2**30:.1f} GiB) '
                  f'avg={CHUNK/2**20/(sum(lat)/max(len(lat),1)):.1f} MiB/s '
                  f'bad={len(mismatches)} elapsed={time.monotonic()-t_all:.0f}s', flush=True)
            st['verify_mismatches'] = mismatches
            save_state(sp, st)
    os.close(fd)
    v_end = now()
    try:
        seq_end = diskseq()
    except OSError:
        seq_end = None
    boot_end = boot_id()
    scan_err = None
    try:
        sv = kernel_scan(v_start, v_end)
    except Incomplete as e:
        sv = None
        scan_err = str(e)
    if sv is None and not mismatches and not removed:
        st['status'] = 'INCOMPLETE'
        st['history'].append({'phase': 'verify', 'end': v_end, 'status': 'INCOMPLETE', 'err': scan_err})
        save_state(sp, st)
        print('INCOMPLETE:', scan_err, flush=True)
        return 3
    kerrs = (sv['errors'] if sv else []) + st.get('write_kernel_errors', [])
    missed = (sv['missed'] if sv else 0) + st.get('write_missed_kernel_msgs', 0)
    oom_v1 = oom_kill_count()
    oom_inc_v = (oom_v0 is not None and oom_v1 is not None and oom_v1 > oom_v0)
    warm = st.get('oom_kill_start') is not None and st.get('oom_kill_end') is not None
    oom_inc_w = warm and st['oom_kill_end'] > st['oom_kill_start']
    host_interference = bool(missed > 0 or oom_inc_v or oom_inc_w)
    rstat = stats(lat)
    r_mib = round(info['size'] / 2**20 / max(sum(lat), 0.01), 2)
    w_mib = st['write_avg_mib']
    wstat = st.get('write_stats') or {}
    w_stalls = wstat.get('over5s', 0)
    wrong_card = any(m.get('kind') == 'WRONG_OR_STALE_RUN' for m in mismatches)
    swapped = wrong_card and matched_chunks == 0
    if removed or seq_end != cur_seq or boot_end != cur_boot:
        verdict = 'INCOMPLETE'
        reason = 'card removed or changed during verify'
    elif swapped:
        verdict = 'INCOMPLETE'
        reason = 'different/erased card (no chunk matched this run)'
    elif mismatches or kerrs:
        verdict = 'BAD'
        reason = 'mismatch or kernel error in write/verify window'
    elif host_interference:
        verdict = 'INCOMPLETE'
        reason = 'host interference (missed kernel log messages or OOM kill); rerun on a quiet host'
    elif (w_mib < MIN_WRITE_MIB or w_stalls > 0 or rstat['over5s'] > 0 or
          (rstat['median'] > 0 and rstat['p99'] / rstat['median'] > 5)):
        verdict = 'SUSPECT'
        reason = 'clean data but slow/stalling (or stall >5s)'
    else:
        verdict = 'GOOD'
        reason = 'full write + post-reseat verify clean'
    st.update({
        'verify_end': v_end, 'verify_diskseq': seq_end, 'read_avg_mib': r_mib,
        'read_stats': rstat, 'verify_kernel_errors': sv['errors'] if sv else [],
        'verify_missed_kernel_msgs': sv['missed'] if sv else None,
        'host_interference': host_interference, 'matched_chunks': matched_chunks,
        'mismatch_count': len(mismatches), 'status': verdict, 'verdict_reason': reason,
    })
    st['history'].append({'phase': 'verify', 'end': v_end, 'status': verdict,
                          'mismatches': len(mismatches), 'kernel_errors': len(kerrs),
                          'reason': reason})
    save_state(sp, st)
    print(f'=== FINAL VERDICT {verdict} ===', flush=True)
    print(f'reason: {reason}', flush=True)
    print(f'write={w_mib} MiB/s read={r_mib} MiB/s mismatches={len(mismatches)} '
          f'matched_chunks={matched_chunks} '
          f'stalls>5s(write/read)={w_stalls}/{rstat["over5s"]} '
          f'over1s(write/read)={wstat.get("over1s", 0)}/{rstat["over1s"]} '
          f'worst256MiB={wstat.get("worst_window_mib")}MiB/s@{wstat.get("worst_window_start_gib")}GiB '
          f'p99/median={rstat["p99"]/max(rstat["median"],0.0001):.1f} '
          f'kernel_errors={len(kerrs)} missed_kernel_msgs={missed} '
          f'host_interference={host_interference} '
          f'seq={cur_seq}->{seq_end} boot_changed={boot_changed} '
          f'elapsed={time.monotonic()-t_all:.0f}s', flush=True)
    for l in kerrs[-10:]:
        print('  KERR:', l, flush=True)
    return {'GOOD': 0, 'SUSPECT': 1, 'BAD': 2, 'INCOMPLETE': 3}[verdict]

def do_rand4k(label, seconds=120):
    """Random 4 KiB O_DIRECT tagged writes in a 1 GiB region, then cache-drop
    readback. Boot-media style IOPS/latency screen: errors BAD, any write >2 s
    or host interference SUSPECT, else RAND4K_PASS."""
    info = safety_check(require_writable=True)
    fd = info.pop('fd')
    size = info['size']
    region = min(1 << 30, (size // 2 // SECTOR) * SECTOR)
    base = ((size // 2 - region // 2) // SECTOR) * SECTOR
    slots = (region - SECTOR) // SECTOR + 1
    nonce = secrets.randbits(64)
    rng = random.Random(nonce)
    buf = mmap.mmap(-1, SECTOR)
    mv = memoryview(buf)
    w_start = now()
    oom0 = oom_kill_count()
    wlat, werr, bad, rerr = [], [], [], []
    records = []
    stalls = []
    t_start = time.monotonic()
    t_end = t_start + seconds
    while time.monotonic() < t_end:
        off = base + rng.randrange(slots) * SECTOR
        data = chunk_data(nonce, off, SECTOR)
        buf.seek(0)
        buf.write(data)
        t0 = time.monotonic()
        try:
            n = os.pwritev(fd, [mv], off)
            if n != SECTOR:
                raise OSError(f'short write {n}/{SECTOR}')
            dt = time.monotonic() - t0
            wlat.append(dt)
            records.append(off)
            if dt > 2.0:
                stalls.append({'off': off, 'sec': round(dt, 3)})
                print(f'RAND4K STALL write @{off/2**30:.3f}GiB {dt:.2f}s', flush=True)
        except OSError as e:
            werr.append({'off': off, 'err': str(e), 'errno': e.errno})
            print(f'RAND4K WRITE ERROR @{off/2**30:.3f}GiB: {e}', flush=True)
            if len(werr) >= 3:
                print('RAND4K ABORT: 3 write errors — card is BAD', flush=True)
                break
    try:
        os.fsync(fd)
    except OSError as e:
        werr.append({'off': 'fsync', 'err': str(e)})
        print(f'RAND4K FSYNC ERROR: {e}', flush=True)
    w_end = now()
    subprocess.run(['blockdev', '--flushbufs', DEV], capture_output=True)
    subprocess.run(['sync'], capture_output=True)
    with open('/proc/sys/vm/drop_caches', 'w') as f:
        f.write('3\n')
    time.sleep(1)
    v_start = now()
    rlat = []
    for off in sorted(set(records)):
        want = chunk_data(nonce, off, SECTOR)
        t0 = time.monotonic()
        try:
            buf.seek(0)
            n = 0
            while n < SECTOR:
                got = os.preadv(fd, [mv[n:]], off + n)
                if got <= 0:
                    raise OSError('short read / EOF')
                n += got
            rlat.append(time.monotonic() - t0)
            if buf[:] != want:
                bad.append({'off': off, 'kind': 'CORRUPT_OR_STALE'})
                print(f'RAND4K MISMATCH @{off/2**30:.3f}GiB', flush=True)
        except OSError as e:
            rerr.append({'off': off, 'err': str(e)})
            print(f'RAND4K READ ERROR @{off/2**30:.3f}GiB: {e}', flush=True)
    v_end = now()
    os.close(fd)
    try:
        sw = kernel_scan(w_start, w_end)
        sv = kernel_scan(v_start, v_end)
        kerrs = sw['errors'] + sv['errors']
        missed = sw['missed'] + sv['missed']
    except Incomplete as e:
        print('INCOMPLETE:', e, flush=True)
        return 3
    oom1 = oom_kill_count()
    oom_inc = oom0 is not None and oom1 is not None and oom1 > oom0
    host_interference = bool(missed > 0 or oom_inc)
    dur = max(time.monotonic() - t_start, 0.01)
    wstat = stats(wlat, chunk_mib=SECTOR / 2**20)
    rstat = stats(rlat, chunk_mib=SECTOR / 2**20)
    iops = round(len(wlat) / dur, 1)
    if bad or werr or rerr or kerrs:
        verdict = 'BAD'
    elif stalls or host_interference:
        verdict = 'SUSPECT'
    else:
        verdict = 'RAND4K_PASS'
    print(f'=== RAND4K {verdict} ({label}) ===', flush=True)
    print(f'writes={len(wlat)} in {dur:.0f}s ({iops} IOPS) write_p99={wstat["p99"]}s '
          f'write_max={wstat["max"]}s read_p99={rstat["p99"]}s read_max={rstat["max"]}s '
          f'werr={len(werr)} rerr={len(rerr)} silent_corrupt={len(bad)} '
          f'stalls>2s={len(stalls)} kerr={len(kerrs)} missed={missed} '
          f'host_interference={host_interference}', flush=True)
    rec = {'label': label, 'verdict': verdict, 'size': size, 'region_base': base,
           'region_bytes': region, 'seconds': dur, 'writes': len(wlat), 'iops': iops,
           'write_stats': wstat, 'read_stats': rstat, 'werr': werr, 'rerr': rerr,
           'bad': bad, 'stalls': stalls, 'kerr': kerrs, 'missed': missed,
           'host_interference': host_interference, 'start': w_start, 'end': v_end}
    os.makedirs(STATE_DIR, exist_ok=True)
    with open(os.path.join(STATE_DIR, f'rand4k-{re.sub(r"[^A-Za-z0-9_.-]", "", label)}.json'), 'w') as f:
        json.dump(rec, f, indent=2)
    return {'RAND4K_PASS': 0, 'SUSPECT': 1, 'BAD': 2}[verdict]

def parse_protect(spec):
    """Parse DISKID[@SIZE_SECTORS], e.g. 0x22d631a0@62410752."""
    if '@' in spec:
        did, secs = spec.split('@', 1)
        return (did.strip().lower(), int(secs.strip()) * 512)
    return (spec.strip().lower(), None)

def main(argv=None):
    ap = argparse.ArgumentParser(description='Rigorous microSD card health validator (destructive)')
    ap.add_argument('--device', default='/dev/sda', help='target block device (default: /dev/sda)')
    ap.add_argument('--state-dir', default=None,
                    help='state directory (default: $SDTEST_STATE_DIR, else $SUDO_USER home, '
                         'else /var/lib/sdtest for root, else ~/.local/share/sdtest)')
    ap.add_argument('--protect', action='append', default=[],
                    help='never touch this disk id, optionally @SIZE_SECTORS (repeatable)')
    ap.add_argument('--min-write-mib', type=float, default=9.5,
                    help='minimum sustained write MiB/s for GOOD (default: 9.5 = 10 MB/s)')
    ap.add_argument('--rand4k-seconds', type=int, default=120,
                    help='duration of rand4k test in seconds (default: 120)')
    ap.add_argument('action', choices=['identify', 'probe', 'quick', 'write', 'verify', 'rand4k'])
    ap.add_argument('label', nargs='?', help='run label (required for write/verify/rand4k)')
    args = ap.parse_args(argv)
    if args.action in ('write', 'verify', 'rand4k') and not args.label:
        ap.error(f'{args.action} requires a label')
    state_dir = args.state_dir or default_state_dir()
    configure(args.device, state_dir, [parse_protect(p) for p in args.protect],
              args.min_write_mib)
    label = args.label or now()
    if args.action == 'identify':
        do_identify()
        return 0
    if args.action == 'probe':
        return do_probe()
    if args.action == 'quick':
        return do_quick(label)
    if args.action == 'write':
        return do_write(label)
    if args.action == 'rand4k':
        return do_rand4k(label, args.rand4k_seconds)
    return do_verify(label)

if __name__ == '__main__':
    try:
        sys.exit(main())
    except (RuntimeError, OSError) as e:
        print(f'ERROR: {e}', file=sys.stderr)
        sys.exit(3)
