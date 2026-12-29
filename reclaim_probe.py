#!/usr/bin/env python3
"""Two-pass O_DIRECT write probe on a slow zone vs a fast zone.

If pass 2 is much faster than pass 1, FTL garbage-collection / mapping debt is
plausible and a full sequential overwrite or native-slot erase may help. If not,
the slowness is likely intrinsic (worn or low-grade NAND).

DESTRUCTIVE: overwrites 256 MiB at the two chosen offsets. Run as root.
"""
import argparse, os, mmap, time, random

CHUNK = 4 * 1024 * 1024
N = 32  # 128 MiB per zone

def run(fd, buf, mv, label, start, n=N):
    lat = []
    for i in range(n):
        off = start + i * CHUNK
        data = random.Random(start + i * 7).randbytes(CHUNK)
        buf.seek(0)
        buf.write(data)
        t0 = time.time()
        k = os.pwritev(fd, [mv], off)
        if k != CHUNK:
            raise OSError(f'short write {k} at {off}')
        lat.append(time.time() - t0)
    os.fsync(fd)
    mib = n * CHUNK / 2**20 / sum(lat)
    print(f'{label}: {mib:.1f} MiB/s (min={min(lat):.3f}s max={max(lat):.3f}s '
          f'first4={[round(x, 2) for x in lat[:4]]} last4={[round(x, 2) for x in lat[-4:]]})',
          flush=True)
    return mib

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--device', default='/dev/sda')
    ap.add_argument('--slow-gib', type=float, default=4.0, help='start of slow zone in GiB')
    ap.add_argument('--fast-gib', type=float, default=26.0, help='start of fast zone in GiB')
    args = ap.parse_args()
    size = int(open(f'/sys/block/{os.path.basename(args.device)}/size').read().strip()) * 512
    slow = int(args.slow_gib * 2**30 // CHUNK) * CHUNK
    fast = int(args.fast_gib * 2**30 // CHUNK) * CHUNK
    if slow + N * CHUNK > size or fast + N * CHUNK > size:
        raise SystemExit('zone exceeds device size; adjust --slow-gib / --fast-gib')
    fd = os.open(args.device, os.O_RDWR | os.O_EXCL | os.O_DIRECT)
    buf = mmap.mmap(-1, CHUNK)
    mv = memoryview(buf)
    a1 = run(fd, buf, mv, 'SLOW zone pass1', slow)
    a2 = run(fd, buf, mv, 'SLOW zone pass2', slow)
    b1 = run(fd, buf, mv, 'FAST zone pass1', fast)
    print(f'RECLAIM_GAIN={a2 / max(a1, 0.01):.2f}x', flush=True)
    os.close(fd)

if __name__ == '__main__':
    main()
