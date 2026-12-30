#!/usr/bin/env python3
"""SD card recovery workflow orchestrator.

Runs, per pass: quick screen -> full tagged write -> wait for a real physical
removal (>=10 s) and reinsertion of the SAME card -> full post-reseat verify.

Refuses to start without --device and an explicit sector-count confirmation
(unless --yes). Use sudo or pkexec; state directory is auto-resolved by
sdtest (or pass --state-dir explicitly under pkexec).

Examples:
  sudo python3 recover.py --device /dev/sda card-A
  sudo python3 recover.py --device /dev/sda --passes 2 --protect 0x22d631a0@62410752 --yes card-A
  sudo python3 recover.py --device /dev/sda --skip-quick card-A    # resume at write
"""
import argparse, json, os, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sdtest

def wait_reseat(device, saved_size, saved_diskseq, saved_boot, timeout):
    name = os.path.basename(device)
    sysdev = f'/sys/block/{name}'
    print(f'\n>>> REMOVE {device} PHYSICALLY for at least 10 seconds, then reinsert the SAME card.', flush=True)
    print('>>> Waiting for removal + reinsertion...', flush=True)
    start = time.monotonic()
    absent_since = None
    removed_seen = False
    last_msg = None
    while time.monotonic() - start < timeout:
        size_file = os.path.join(sysdev, 'size')
        present = os.path.exists(size_file)
        sz = 0
        if present:
            try:
                sz = int(open(size_file).read().strip()) * 512
            except OSError:
                sz = 0
        if (not present) or sz == 0:
            if absent_since is None:
                absent_since = time.monotonic()
                removed_seen = True
                print('>>> card removed; keep it out for >=10 s...', flush=True)
        else:
            if absent_since is not None:
                absent_for = time.monotonic() - absent_since
                absent_since = None
                try:
                    seq = sdtest.diskseq()
                except OSError:
                    seq = None
                boot = sdtest.boot_id()
                boot_changed = bool(saved_boot and boot and boot != saved_boot)
                ok = absent_for >= 10 and sz == saved_size and (seq != saved_diskseq or boot_changed)
                if ok:
                    print(f'>>> RESEAT OK: absent {absent_for:.0f}s, diskseq {saved_diskseq}->{seq}, '
                          f'size {sz} matches', flush=True)
                    return True
                msg = (f'card returned after {absent_for:.0f}s: size={sz} (need {saved_size}), '
                       f'diskseq {saved_diskseq}->{seq}, boot_changed={boot_changed}')
                if msg != last_msg:
                    print(f'>>> NOT ACCEPTED: {msg}. Remove >=10 s and reinsert the SAME card.', flush=True)
                    last_msg = msg
            elif not removed_seen and last_msg is None:
                print('>>> card still present; remove it now for >=10 s...', flush=True)
                last_msg = 'waiting'
        time.sleep(1)
    print('TIMEOUT waiting for physical reseat; run verify manually after reseating.', flush=True)
    return False

def main():
    ap = argparse.ArgumentParser(description='SD card recovery workflow (destructive)')
    ap.add_argument('--device', required=True, help='target block device, e.g. /dev/sda')
    ap.add_argument('--state-dir', default=None)
    ap.add_argument('--protect', action='append', default=[],
                    help='never touch this disk id, optionally @SIZE_SECTORS (repeatable)')
    ap.add_argument('--passes', type=int, default=1, help='number of full write+verify passes (default 1)')
    ap.add_argument('--skip-quick', action='store_true', help='skip the quick screen')
    ap.add_argument('--yes', action='store_true', help='skip typing the sector count confirmation')
    ap.add_argument('--wait-timeout', type=int, default=1800,
                    help='seconds to wait for physical reseat (default 1800)')
    ap.add_argument('card', help='base label, e.g. card-A (passes become card-A-p1, card-A-p2)')
    args = ap.parse_args()

    if os.geteuid() != 0:
        print('ERROR: run as root (sudo or pkexec)', file=sys.stderr)
        return 3
    state_dir = args.state_dir or sdtest.default_state_dir()
    sdtest.configure(args.device, state_dir, [sdtest.parse_protect(p) for p in args.protect], 9.5)
    info = sdtest.safety_check()
    sectors = info['size'] // 512
    print(f'TARGET: {args.device} size={info["size"]} bytes = {sectors} sectors '
          f'({info["size"]/2**30:.3f} GiB), state={state_dir}', flush=True)
    print(f'This DESTROYS all data on {args.device}. Ctrl-C now to abort.', flush=True)
    if not args.yes:
        if not sys.stdin.isatty():
            print('ERROR: stdin is not a terminal; pass --yes only if you are certain of the device', file=sys.stderr)
            return 3
        typed = input(f'Type the sector count ({sectors}) to confirm: ').strip()
        if typed != str(sectors):
            print('Confirmation did not match; aborting.', file=sys.stderr)
            return 3

    for p in range(1, args.passes + 1):
        label = f'{args.card}-p{p}'
        sp = sdtest.state_path(label)
        write_done = False
        if os.path.exists(sp):
            try:
                st = json.load(open(sp))
            except Exception as e:
                print(f'ERROR reading state {sp}: {e}', file=sys.stderr)
                return 3
            if st.get('write_status') == 'WRITE_DONE':
                print(f'=== Pass {p}/{args.passes}: resuming at verify for {label} ===', flush=True)
                write_done = True
            elif st.get('status') in ('BAD', 'SUSPECT', 'GOOD'):
                print(f'=== Pass {p}/{args.passes}: {label} already finished as {st.get("status")}; '
                      f'use a new base label to run again ===', flush=True)
                return {'GOOD': 0, 'SUSPECT': 1, 'BAD': 2}.get(st.get('status'), 3)
            else:
                print(f'ERROR: state {label} exists but write is incomplete; use a new base label', file=sys.stderr)
                return 3

        if not write_done:
            print(f'\n=== Pass {p}/{args.passes}: {label} ===', flush=True)
            if not args.skip_quick:
                print('--- quick screen ---', flush=True)
                rc = sdtest.do_quick(label + '-quick')
                if rc == 2:
                    print('STOP: quick screen BAD — card is bad', flush=True)
                    return 2
                if rc == 3:
                    print('STOP: quick screen INCOMPLETE', flush=True)
                    return 3
                if rc == 1:
                    print('quick screen SUSPECT (slow), continuing to full pass', flush=True)
            print('--- full write ---', flush=True)
            rc = sdtest.do_write(label)
            if rc != 0:
                print(f'STOP: write failed with code {rc}', flush=True)
                return rc

        st = json.load(open(sp))
        if not wait_reseat(args.device, st['size'], st.get('diskseq_end'), st.get('boot_id_end'),
                           args.wait_timeout):
            return 3
        print('--- full post-reseat verify ---', flush=True)
        rc = sdtest.do_verify(label)
        if rc == 0:
            print(f'=== Pass {p}/{args.passes}: {label} GOOD ===', flush=True)
            if p < args.passes:
                continue
            print(f'FINAL: {args.card} GOOD after {args.passes} full pass(es).', flush=True)
            print('For boot-media use also run: sdtest.py rand4k <label>-rand4k and a third clean pass.', flush=True)
            return 0
        if rc == 1:
            print(f'FINAL: {label} SUSPECT (clean data but slow/stall). '
                  f'Scratch/non-critical use only unless rerun explains it.', flush=True)
            return 1
        if rc == 2:
            print(f'FINAL: {label} BAD — destroy the card.', flush=True)
            return 2
        print(f'FINAL: {label} INCOMPLETE ({sdtest.state_path(label)}). Rerun verify or repeat pass on a quiet host.', flush=True)
        return 3
    return 0

if __name__ == '__main__':
    sys.exit(main())
