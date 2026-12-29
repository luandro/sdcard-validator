#!/usr/bin/env python3
"""Rigorous microSD/USB-card validator (Opus 5.6-reviewed protocol).

Destructive: every write test overwrites the target card. Run as root on Linux.

Usage:
  sudo python3 sdtest.py [--device /dev/sda] identify
  sudo python3 sdtest.py [--device /dev/sda] probe              # optional f3probe + read sample
  sudo python3 sdtest.py [--device /dev/sda] quick <label>      # 64 tagged O_DIRECT writes + verify
  sudo python3 sdtest.py [--device /dev/sda] write <label>      # full-card offset-tagged write
  sudo python3 sdtest.py [--device /dev/sda] verify <label>     # requires physical reseat

State is saved atomically in ~/.local/share/sdtest/<label>.json and marked
INCOMPLETE until a post-reseat full verification produces a final verdict.
Exit codes: GOOD/QUICK_PASS=0, SUSPECT=1, BAD=2, INCOMPLETE=3.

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

def configure(dev, state_dir, protected, min_write_mib):
    global DEV, STATE_DIR, PROTECTED, MIN_WRITE_MIB, DEVNAME, SYSDEV, KERR_RE
    if not dev.startswith('/dev/'):
        raise RuntimeError('device must be a /dev/ path')
    DEV = dev
    DEVNAME = os.path.basename(dev)
    SYSDEV = os.path.join('/sys/block', DEVNAME)
    STATE_DIR = os.path.expanduser(state_dir)
    PROTECTED = protected
    MIN_WRITE_MIB = min_write_mib
    d = re.escape(DEVNAME)
    KERR_RE = re.compile(
        rf'(I/O error, dev {d}|Buffer I/O error on dev {d}|blk_update_request:.*{d}|'
        rf'DID_ERROR|Sense Key:\s*(Medium|Hardware|Illegal)|usb\s+[\d.-]+:\s*reset|'
        rf'sd [\d:]+:.*(error|failed|timeout))', re.I)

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

def safety_check(require_writable=False):
    """Fail closed unless DEV is a removable USB device, unmounted and unprotected."""
    size = size_sectors() * 512
    rc, hotplug = cmd(f'lsblk -d -n -o HOTPLUG {DEV}')
    removable = open(os.path.join(SYSDEV, 'removable')).read().strip()
    write_cache = open(os.path.join(SYSDEV, 'queue/write_cache')).read().strip()
    devpath = os.path.realpath(os.path.join(SYSDEV, 'device'))
    _, diskid = cmd(f'sfdisk --disk-id {DEV} 2>/dev/null')
    diskid = diskid.lower()
    with open('/proc/mounts') as f:
        mounts = [l.strip() for l in f if l.startswith(DEV)]
    holders = glob.glob(os.path.join(SYSDEV, f'{DEVNAME}*/holders/*'))
    print(f'DEV={DEV} size={size} ({size/2**30:.3f} GiB) diskseq={diskseq()} '
          f'hotplug={hotplug!r} removable={removable!r} write_cache={write_cache!r} '
          f'diskid={diskid} usb={"usb" in devpath.lower()} '
          f'mounts={len(mounts)} holders={len(holders)}', flush=True)
    print(f'devpath={devpath}', flush=True)
    if removable != '1' or 'usb' not in devpath.lower():
        raise RuntimeError(f'REFUSE: {DEV} is not a removable USB device')
    if size < 1 * 2**30 or size > 4 * 2**40:
        raise RuntimeError('REFUSE: implausible device size')
    for pid, psize in PROTECTED:
        if pid == diskid and (psize is None or psize == size):
            raise RuntimeError(f'REFUSE: protected disk signature {pid} @ {psize}')
    if mounts or holders:
        raise RuntimeError(f'REFUSE: device busy (mounts={mounts}, holders={holders})')
    chunks = chunks_for(size)
    if not require_writable:
        return {'size': size, 'diskseq': diskseq(), 'diskid': diskid,
                'devpath': devpath, 'chunks': len(chunks)}
    # Hold O_EXCL|O_DIRECT for the entire destructive phase
    fd = os.open(DEV, os.O_RDWR | os.O_EXCL | os.O_DIRECT)
    return {'size': size, 'diskseq': diskseq(), 'diskid': diskid,
            'devpath': devpath, 'chunks': len(chunks), 'fd': fd}

def kernel_errors(start, end):
    rc, out = cmd(f"journalctl -k --no-pager --since '{start}' --until '{end}' -o short-iso")
    if rc != 0:
        raise Incomplete(f'kernel log unavailable (journalctl rc={rc})')
    return [l for l in out.splitlines() if KERR_RE.search(l)]

def chunk_data(nonce, off, length):
    rng = random.Random(hashlib.blake2b(f'WLCARD:{nonce}:{off}:{length}'.encode(), digest_size=32).digest())
    data = bytearray(rng.randbytes(length))
    for j in range(length // SECTOR):
        struct.pack_into('<8sQQQ', data, j * SECTOR, MAGIC, nonce, off + j * SECTOR, j)
    return data

def stats(vals):
    if not vals:
        return {'median': 0, 'p99': 0, 'over5s': 0, 'max': 0, 'min': 0}
    s = sorted(vals)
    return {
        'median': round(s[len(s)//2], 4),
        'p99': round(s[min(len(s)-1, int(len(s)*0.99))], 4),
        'max': round(s[-1], 4),
        'min': round(s[0], 4),
        'over5s': sum(1 for x in vals if x > 5.0),
    }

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
        t0 = time.time()
        try:
            k = os.pwritev(fd, [mv], off)
            if k != CHUNK:
                raise OSError(f'short write {k}')
            wlat.append(time.time() - t0)
            consec_err = 0
        except OSError as e:
            wfail_lat.append(time.time() - t0)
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
    seq_w = diskseq()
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
        t0 = time.time()
        try:
            buf.seek(0)
            got_b = 0
            while got_b < CHUNK:
                got_n = os.preadv(fd, [mv[got_b:]], off + got_b)
                if got_n <= 0:
                    raise OSError('short read / EOF')
                got_b += got_n
            rlat.append(time.time() - t0)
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
        kerrs = kernel_errors(w_start, w_end) + kernel_errors(v_start, v_end)
    except Incomplete as e:
        print('INCOMPLETE:', e, flush=True)
        return 3
    w_mib = round(len(wlat) * CHUNK / 2**20 / max(sum(wlat), 0.01), 2)
    r_mib = round(len(rlat) * CHUNK / 2**20 / max(sum(rlat), 0.01), 2)
    wstat, rstat = stats(wlat), stats(rlat)
    w_stalls = wstat['over5s'] + sum(1 for x in wfail_lat if x > 5.0)
    if bad or werr or rerr or kerrs:
        verdict = 'BAD'
    elif w_mib < MIN_WRITE_MIB or w_stalls > 0 or rstat['over5s'] > 0:
        verdict = 'SUSPECT'
    else:
        verdict = 'QUICK_PASS'
    print(f'=== QUICK {verdict} ({label}) ===', flush=True)
    print(f'write={w_mib} MiB/s read={r_mib} MiB/s silent_corrupt={len(bad)} werr={len(werr)} '
          f'rerr={len(rerr)} kerr_lines={len(kerrs)} (~{len(kerrs)//3} failed cmds) '
          f'w_stalls>5s={w_stalls} r_stalls>5s={rstat["over5s"]} '
          f'diskseq={info["diskseq"]}->{seq_w}', flush=True)
    print(f'write per-chunk seconds: min={wstat["min"]} median={wstat["median"]} '
          f'p99={wstat["p99"]} max={wstat["max"]}; first8={ [round(x,2) for x in wlat[:8]] } '
          f'last8={ [round(x,2) for x in wlat[-8:]] }', flush=True)
    print(f'read  per-chunk seconds: min={rstat["min"]} median={rstat["median"]} '
          f'p99={rstat["p99"]} max={rstat["max"]}', flush=True)
    for l in kerrs[-10:]:
        print('  KERR:', l, flush=True)
    rec = {'label': label, 'nonce': nonce, 'verdict': verdict, 'size': size,
           'write_mib': w_mib, 'read_mib': r_mib, 'bad': bad, 'werr': werr,
           'rerr': rerr, 'kerr': kerrs, 'write_stats': wstat, 'read_stats': rstat,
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
        'diskid': info['diskid'], 'chunk_size': CHUNK, 'chunks': info['chunks'],
        'write_errors': [], 'write_latencies': [], 'history': [],
    }
    save_state(sp, st)

    clist = chunks_for(info['size'])
    buf = mmap.mmap(-1, CHUNK)
    mv = memoryview(buf)
    last_len = clist[-1][1] if clist[-1][1] != CHUNK else 0
    buf_last = mmap.mmap(-1, last_len) if last_len else None
    lat = []
    t_all = time.time()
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
            t0 = time.time()
            try:
                n = os.pwritev(fd, [view], off)
                if n != length:
                    raise OSError(f'short write {n}/{length}')
                dt = time.time() - t0
                lat.append(dt)
                if dt > 5.0:
                    print(f'STALL write @{off/2**30:.3f}GiB {dt:.2f}s', flush=True)
                if i % 16 == 15 or i == info['chunks'] - 1:
                    os.fsync(fd)
            except OSError as e:
                st['write_errors'].append({'off': off, 'err': str(e)})
                print(f'WRITE ERROR @{off/2**30:.3f}GiB: {e}', flush=True)
                st['status'] = 'BAD'
                st['history'].append({'phase': 'write', 'end': now(), 'status': 'BAD'})
                save_state(sp, st)
                os.close(fd)
                return 2
            if i % 256 == 0 or i == info['chunks'] - 1:
                st['write_latencies'] = lat
                save_state(sp, st)
                done_mib = (off + length) / 2**20
                print(f'WRITE {i+1}/{info["chunks"]} ({done_mib/1024:.1f} GiB) '
                      f'avg={done_mib/max(sum(lat),0.01):.1f} MiB/s '
                      f'elapsed={time.time()-t_all:.0f}s errors={len(st["write_errors"])}', flush=True)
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
    w_wall = round(total_mib / max(time.time() - t_all, 0.01), 2)
    st.update({
        'write_status': 'WRITE_DONE', 'write_end': w_end, 'diskseq_end': seq_end,
        'write_avg_mib': w_mib, 'write_wall_mib': w_wall, 'write_stats': wstat,
    })
    try:
        st['write_kernel_errors'] = kernel_errors(w_start, w_end)
    except Incomplete as e:
        st['status'] = 'INCOMPLETE'
        save_state(sp, st)
        print('INCOMPLETE:', e, flush=True)
        return 3
    save_state(sp, st)
    print(f'WRITE_DONE run={label} avg_io={w_mib} MiB/s wall={w_wall} MiB/s '
          f'median={wstat["median"]}s p99={wstat["p99"]}s stalls>5s={wstat["over5s"]} '
          f'kernel_errors={len(st["write_kernel_errors"])} elapsed={time.time()-t_all:.0f}s', flush=True)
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
    cur_seq = diskseq()
    print(f'RESEAT CHECK: saved diskseq={st["diskseq_end"]} current={cur_seq}', flush=True)
    if cur_seq == st['diskseq_end']:
        print('INCOMPLETE: card was not physically reseated (diskseq unchanged)', flush=True)
        return 3
    v_start = now()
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
    t_all = time.time()
    removed = False
    for i, (off, length) in enumerate(clist):
        want = chunk_data(st['nonce'], off, length)
        target_buf = buf if length == CHUNK else buf_last
        target_mv = mv if length == CHUNK else memoryview(buf_last)
        t0 = time.time()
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
        dt = time.time() - t0
        got = target_buf[:]
        lat.append(dt)
        if dt > 5.0:
            print(f'STALL read @{off/2**30:.3f}GiB {dt:.2f}s', flush=True)
        if got != want:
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
                  f'bad={len(mismatches)} elapsed={time.time()-t_all:.0f}s', flush=True)
            st['verify_mismatches'] = mismatches
            save_state(sp, st)
    os.close(fd)
    v_end = now()
    seq_end = diskseq()
    try:
        kerrs = kernel_errors(v_start, v_end)
    except Incomplete as e:
        st['status'] = 'INCOMPLETE'
        st['history'].append({'phase': 'verify', 'end': v_end, 'status': 'INCOMPLETE', 'err': str(e)})
        save_state(sp, st)
        print('INCOMPLETE:', e, flush=True)
        return 3
    rstat = stats(lat)
    r_mib = round(info['size'] / 2**20 / max(sum(lat), 0.01), 2)
    w_mib = st['write_avg_mib']
    wstat = st.get('write_stats') or {}
    wrong_card = any(m.get('kind') == 'WRONG_OR_STALE_RUN' for m in mismatches)
    if removed or seq_end != cur_seq or wrong_card:
        verdict = 'INCOMPLETE'
    elif mismatches or kerrs:
        verdict = 'BAD'
    elif (w_mib < MIN_WRITE_MIB or wstat.get('over5s', 0) > 0 or rstat['over5s'] > 0 or
          (rstat['median'] > 0 and rstat['p99'] / rstat['median'] > 5)):
        verdict = 'SUSPECT'
    else:
        verdict = 'GOOD'
    st.update({
        'verify_end': v_end, 'verify_diskseq': seq_end, 'read_avg_mib': r_mib,
        'read_stats': rstat, 'verify_kernel_errors': kerrs,
        'mismatch_count': len(mismatches), 'status': verdict,
    })
    st['history'].append({'phase': 'verify', 'end': v_end, 'status': verdict,
                          'mismatches': len(mismatches), 'kernel_errors': len(kerrs)})
    save_state(sp, st)
    print(f'=== FINAL VERDICT {verdict} ===', flush=True)
    print(f'write={w_mib} MiB/s read={r_mib} MiB/s mismatches={len(mismatches)} '
          f'stalls>5s(write/read)={wstat.get("over5s", 0)}/{rstat["over5s"]} '
          f'p99/median={rstat["p99"]/max(rstat["median"],0.0001):.1f} '
          f'kernel_errors={len(kerrs)} seq={cur_seq}->{seq_end} elapsed={time.time()-t_all:.0f}s', flush=True)
    for l in kerrs[-10:]:
        print('  KERR:', l, flush=True)
    return {'GOOD': 0, 'SUSPECT': 1, 'BAD': 2, 'INCOMPLETE': 3}[verdict]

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
    ap.add_argument('action', choices=['identify', 'probe', 'quick', 'write', 'verify'])
    ap.add_argument('label', nargs='?', help='run label (auto-generated timestamp if omitted)')
    args = ap.parse_args(argv)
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
    return do_verify(label)

if __name__ == '__main__':
    try:
        sys.exit(main())
    except (RuntimeError, OSError) as e:
        print(f'ERROR: {e}', file=sys.stderr)
        sys.exit(3)
