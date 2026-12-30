# sdcard-validator

A Linux utility to decide whether a removable SD/microSD card is **GOOD**, **SUSPECT**, or **BAD** — with a defensible GOOD verdict that survives a physical power cycle. Built after diagnosing several counterfeit/failing 32 GB cards in a USB 3.0 card reader, and reviewed by Claude Opus 5.6.

**Warning: destructive.** `quick`, `probe`, and `write` overwrite the target device. The safety check refuses non-removable, non-USB, mounted, or explicitly protected devices, but you are responsible for passing the right `--device`.

## Why not just `badblocks` or `f3`?

- Buffered `fsync` + readback proves almost nothing: reads come from the Linux page cache, and many USB card readers report `write_cache = write through` (so `fsync` sends no flush command to the card). Data can later reappear stale or zeroed.
- Repeated-pattern tools (`badblocks -w`, `f3write`) can miss **wrap-around counterfeit capacity** because the same pattern repeats at aliased offsets.
- Sampling a few percent of the card cannot certify GOOD.

This tool writes **deterministic, offset-tagged pseudorandom 4 KiB sectors** (magic + per-run 64-bit nonce + absolute byte offset + sector index) using aligned `O_DIRECT` I/O, then verifies every 4 KiB sector after a **physical removal and reinsertion** (enforced via `/sys/block/.../diskseq`).

## Requirements

- Linux with Python 3.10+ (`os.preadv` / `os.pwritev`), `lsblk`, `sfdisk`, `blockdev`, `journalctl`.
- Root privileges (`sudo` or `pkexec`), because it opens the block device with `O_EXCL | O_DIRECT` and drops caches.
- A removable USB card reader exposing `/sys/block/<dev>/removable = 1`.

Optional: `f3` (`f3probe --destructive`) for fast fake-capacity screening, installed separately.

## Usage

```bash
# 0. Identify the card (read-only): size, disk signature, partitions, USB path, removable flag
sudo python3 sdtest.py --device /dev/sda identify

# 1. Fast screen (~1-2 min on a healthy 32 GB card): 64 shuffled tagged 4 MiB chunks,
#    fsync + flushbufs + drop_caches + O_DIRECT re-read. Aborts after 3 consecutive EIOs.
#    A slow (SUSPECT) quick does NOT block the full pass; only BAD stops it.
sudo python3 sdtest.py --device /dev/sda quick card-A

# 2. Full-card sequential tagged write (unattended; ~45 min on a 32 GB card)
sudo python3 sdtest.py --device /dev/sda write card-A-full

# 3. Physically REMOVE the card for >=10 seconds, then reinsert the SAME card.
#    verify refuses to run unless diskseq changed (or the machine rebooted).
sudo python3 sdtest.py --device /dev/sda verify card-A-full

# Optional: random 4 KiB write/read latency test (boot-media style)
sudo python3 sdtest.py --device /dev/sda rand4k card-A-rand4k --rand4k-seconds 120

# Optional: two-pass zone probe to test FTL/garbage-collection theory on a slow card
sudo python3 reclaim_probe.py --device /dev/sda --slow-gib 4 --fast-gib 26
```

State is stored atomically in `<state-dir>/<label>.json` and stays `INCOMPLETE` until a post-reseat full verify produces a verdict. A `BAD` verdict is permanent for that run. With root privileges (`sudo`), the default is `$SUDO_USER`'s `~/.local/share/sdtest`; under `pkexec` (no `SUDO_USER`) it is `/var/lib/sdtest`. Override with `--state-dir` or `$SDTEST_STATE_DIR` — the same state dir must be passed to `write` and `verify`.

## Recovery workflow

`recover.py` orchestrates the whole repeatable recovery loop: quick screen → full tagged write → wait until the card has really been removed for ≥10 s and reinserted (same size, new `diskseq`) → full post-reseat verify. It requires `--device` and an explicit sector-count confirmation unless `--yes`.

```bash
# Single full recovery pass; stops on BAD/SUSPECT, resumes at verify if write is already done
sudo python3 recover.py --device /dev/sda card-A
sudo python3 recover.py --device /dev/sda --protect 0x22d631a0@62410752 --yes card-A

# Two full passes (for cards you want to trust more; boot media needs a third clean pass)
sudo python3 recover.py --device /dev/sda --passes 2 card-A
```

Stop conditions: any mismatch, I/O error or card-related kernel error → **BAD, destroy**. Clean data but a >5 s stall on a quiet host or sustained write <9.5 MiB/s → **SUSPECT, scratch/non-critical only**. Host interference (journald "Missed N kernel messages" gaps or OOM kills during the run) makes a clean pass **INCOMPLETE** — rerun on a quiet host. Cap retries: one rerun if the host interfered, plus a third pass only for boot media.

### Native-slot erase (optional, for stubborn SUSPECT cards)

Through a USB reader you cannot send SD erase (CMD38). On a board with a native `/dev/mmcblk` SD slot (Raspberry Pi / RK3328 booted from USB or network), `native_erase.sh` runs `blkdiscard` with strict guards (device type must be `SD`, size must match, not mounted/swap/root):

```bash
./native_erase.sh --sectors 62410752 /dev/mmcblk0          # dry run
sudo ./native_erase.sh --sectors 62410752 --yes /dev/mmcblk0
```

Note: Linux sends DISCARD instead of ERASE if the card advertises support, and this is not a factory reset. Use it before a final full pass or before formatting, not instead of one.

### Formatting a card for non-critical/scratch use

```bash
./format_card.sh --device /dev/sda --sectors 62410752 --fs exfat --name SCRATCH   # dry run
sudo ./format_card.sh --device /dev/sda --sectors 62410752 --fs exfat --name SCRATCH --yes
```

Creates one MBR partition at 4 MiB, formats FAT32 (`--fs fat32`, default, 4 GiB file limit) or exFAT (`--fs exfat`, files >4 GiB), then runs a read-only fsck. Never format a card that is still failing.

### Protecting a live card

If you keep a known-good card in another device and sometimes insert it in the same reader, register its exact `(disk ID, sector count)` so the tool refuses it:

```bash
sudo python3 sdtest.py --protect 0x22d631a0@62410752 quick test-card
```

`--protect` may be repeated. Disk IDs alone are not enough: cards cloned from the same image share the disk ID.

## Verdict rubric

| Verdict | Criteria | Action |
|---|---|---|
| `GOOD` | Full write + post-reseat full verify, 0 mismatches, 0 device kernel errors, sustained write ≥ 9.5 MiB/s (10 MB/s), no chunk > 5 s, stable `diskseq` | Keep |
| `SUSPECT` | Data intact, but slow (< 9.5 MiB/s), stalls > 5 s, or large speed swings; `quick` cannot certify GOOD | Clean contacts, reseat, repeat; never use for boot media |
| `BAD` | Any silent corruption / wrong-address data / wrap-around / stale data after reseat, reproducible I/O error, fake capacity, or device kernel errors | Destroy |
| `INCOMPLETE` | Interrupted, card removed mid-run, different card (no chunk matched), host interference (lost kernel messages / OOM kill), or kernel log unavailable | Rerun; never counts as GOOD |

Exit codes: `0` = GOOD / QUICK_PASS, `1` = SUSPECT, `2` = BAD, `3` = INCOMPLETE / error.

## What the tool checks

- **Safety (fail closed):** `removable = 1`, USB sysfs path, no mounts in `/proc/mounts`, no holders, `O_EXCL` open, plausible size, optional `--protect` signatures (refuses if `--protect` is set but the disk signature cannot be read).
- **Offset-tagged data:** every 4 KiB sector starts with `WLCARD01` + 64-bit run nonce + absolute offset + sector index, followed by seeded pseudorandom bytes. A mismatch is classified as `WRAP_OR_SHIFT`, `WRONG_OR_STALE_RUN`, `CORRUPT_STAMPED`, or `CORRUPT_OR_ZEROED`. Stale/wrong-run data counts as BAD if any chunk matched this run; only a completely different/blank card is INCOMPLETE.
- **Physical reseat enforcement:** `write` records `/sys/block/<dev>/diskseq` and the kernel `boot_id`; `verify` refuses if both are unchanged, and marks `INCOMPLETE` if the card disappears/changes mid-verify. It also refuses to re-verify an old label once a newer write state exists.
- **Kernel errors:** `journalctl -k` scanned in separate write/verify windows for device-specific `I/O error`, `DID_ERROR`, `Sense Key: Medium/Hardware/Illegal`, USB resets on the card's own USB port, and timeouts. Write-window kernel errors count toward the final verdict. Lost kernel messages (`Missed N kernel messages`) and OOM kills make a run INCOMPLETE (rerun on a quiet host). Unreadable logs fail closed as INCOMPLETE unless mismatches were already found (then BAD).
- **Honest accounting:** shuffled offsets separate address from elapsed time/FTL state; monotonic clock for latencies; failed writes are counted separately from silent corruption; failed-write timeouts count toward stalls; report `over1s`, worst 256 MiB window, and kernel error lines (~3 lines per failed command). `rand4k` tests 4 KiB random writes/reads in a 1 GiB region.

## Limitations

- No test can prove future endurance. GOOD means "every sector stored and returned its tagged data across a power cycle at acceptable speed".
- Through a USB card reader you generally cannot send the card's native erase command (CMD38). If a card is badly fragmented/worn, a native SD slot (e.g. a Raspberry Pi booted from USB/network) with `blkdiscard /dev/mmcblkN` is the only realistic controller-level reset attempt.
- Some cards pass a full write+verify once and fail weeks later. For critical boot media, keep backups and run a second full pass under a new label.

See [docs/METHODOLOGY.md](docs/METHODOLOGY.md) for the full protocol rationale and [docs/CASE_STUDY.md](docs/CASE_STUDY.md) for the three real cards that motivated this tool.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## License

MIT — see [LICENSE](LICENSE).
