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
sudo python3 sdtest.py --device /dev/sda quick card-A

# 2. Only if quick returned QUICK_PASS: full-card sequential tagged write (unattended)
sudo python3 sdtest.py --device /dev/sda write card-A-full

# 3. Physically REMOVE the card for >=10 seconds, then reinsert the SAME card.
#    verify refuses to run unless diskseq changed.
sudo python3 sdtest.py --device /dev/sda verify card-A-full

# Optional: two-pass zone probe to test FTL/garbage-collection theory on a slow card
sudo python3 reclaim_probe.py --device /dev/sda --slow-gib 4 --fast-gib 26
```

State is stored atomically in `<state-dir>/<label>.json` and stays `INCOMPLETE` until a post-reseat full verify produces a verdict. A `BAD` verdict is permanent for that run. With root privileges (`sudo`), the default is `$SUDO_USER`'s `~/.local/share/sdtest`; under `pkexec` (no `SUDO_USER`) it is `/var/lib/sdtest`. Override with `--state-dir` or `$SDTEST_STATE_DIR` — the same state dir must be passed to `write` and `verify`.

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
| `INCOMPLETE` | Interrupted, card removed mid-run, wrong card, or kernel log unavailable | Rerun; never counts as GOOD |

Exit codes: `0` = GOOD / QUICK_PASS, `1` = SUSPECT, `2` = BAD, `3` = INCOMPLETE / error.

## What the tool checks

- **Safety (fail closed):** `removable = 1`, USB sysfs path, no mounts in `/proc/mounts`, no holders, `O_EXCL` open, plausible size, optional `--protect` signatures.
- **Offset-tagged data:** every 4 KiB sector starts with `WLCARD01` + 64-bit run nonce + absolute offset + sector index, followed by seeded pseudorandom bytes. A mismatch is classified as `WRAP_OR_SHIFT`, `WRONG_OR_STALE_RUN`, `CORRUPT_STAMPED`, or `CORRUPT_OR_ZEROED`.
- **Physical reseat enforcement:** `write` records `/sys/block/<dev>/diskseq`; `verify` refuses if unchanged and marks `INCOMPLETE` if it changes mid-verify.
- **Kernel errors:** `journalctl -k` scanned in separate write/verify windows for device-specific `I/O error`, `DID_ERROR`, `Sense Key: Medium/Hardware/Illegal`, USB resets, and timeouts. Unreadable logs fail closed as `INCOMPLETE`.
- **Honest accounting:** shuffled offsets separate address from elapsed time/FTL state; failed writes are counted separately from silent corruption; failed-write timeouts count toward stalls; kernel error lines are reported with approximate failed-command count (~3 lines per failure).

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
