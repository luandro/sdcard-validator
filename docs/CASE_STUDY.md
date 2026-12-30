# Case study: three 32 GB cards (Dec 2026)

Three nominally 32 GB microSD cards were screened in a Linux laptop with a built-in USB 3.0 Realtek `0bda:0316` reader (`removable=1`, `hotplug=0`, `write_cache=write through`, `discard_granularity=0`). All had previously held Raspberry Pi / RK3328 boot images. A known-good 29.76 GiB card wrote a full image in ~22 min (~23 MiB/s) through the same reader.

| Card | Size | Quick-screen result | Verdict |
|---|---|---|---|
| card1 / card1r | 29.760 GiB | 0 mismatches, 0 errors; write 3.2 → 6.57 MiB/s after reseat; read 81–89 MiB/s; per-chunk write 1.3–43 MiB/s | **SUSPECT** — reject for boot media |
| card2 | 29.119 GiB | 44 write EIOs (from 9.24 GiB onward), 52 mismatches (8 silent corruptions), ~174 failed commands / 522 kernel log lines | **BAD** — destroy |
| card3 | 29.119 GiB | 52 write EIOs (from 5.54 GiB onward), 60 mismatches (8 silent corruptions), ~206 failed commands / 620 kernel log lines, 0.38 MiB/s write, one `diskseq` reset | **BAD** — destroy |

## Key findings

1. **Card 2 returned data from the wrong address.** Reads at 8.32 and 8.78 GiB contained valid tags for 4.62 and 5.08 GiB — controller/FTL corruption, not bad electrical contacts. Card 2 and card 3 both silently corrupted ~8 successfully written chunks each, so neither is fit even for scratch storage.
2. **Card 1 was SUSPECT, not proven dead.** In run 1 its fastest chunk took 0.235 s; in run 2, 31 of the same 64 offsets took <0.18 s, so "slow 0–11 GiB / fast 11–30 GiB" was a fallacy caused by an ascending pass (position confounded with elapsed time/FTL state). A two-pass 128 MiB overwrite in a slow zone gave 2.9 → 2.7 MiB/s (0.94×), which only shows a small overwrite does not reclaim the card — not that the NAND is worn. Opus 5.6 estimated ~25–35% chance of passing a full sequential write + post-reseat verify and ~10–15% trustworthiness as boot media; recommended one full unattended pass before discarding, or simply buying a replacement.
3. **Buffered readback had produced false confidence earlier.** A previous card had "passed" a `chunk_write.py` verification that used `O_SYNC` + buffered `pread` (both served from page cache); an `O_DIRECT` test later found real mismatches. This motivated the `O_DIRECT` + physical-reseat design.
4. **A prior "168 EIO" incident was a card swap mid-test**, not flash failure: the kernel logged `Not Ready / Medium not present` at 5.39 GiB and another card appeared 11 s later. Always cross-check kernel logs and `diskseq` before attributing failures to NAND.

## Follow-up: card 1 recovery attempt (Dec 29, 2026)

- `quick` screen again: SUSPECT (write 5.27 MiB/s, read 88.13 MiB/s, 0 errors).
- Full sequential `write`: 15.56 MiB/s avg I/O (11.56 MiB/s wall), 0 errors, 0 kernel errors, one 5.42 s stall, `diskseq` 94.
- Physical removal ≥10 s + reinsert (`diskseq` 94→96), then full `verify`: read 91.26 MiB/s, **0 mismatches**, 0 kernel errors, p99/median 1.1.
- Final verdict: **SUSPECT** — speed and integrity recovered (~3–5× faster than scattered quick writes), supporting FTL/GC-debt rather than dead NAND, but the single >5 s write stall bars a GOOD verdict. Not for boot media; optional second full write+verify under a new label for non-critical use.
- Two bugs surfaced and fixed in this repo: `verify` referenced undefined `wstat` at the verdict step (now reads saved `write_stats`), and the default state dir used `~` (under pkexec that resolves to `/root`, so state was not found; root now resolves `$SUDO_USER` home or `/var/lib/sdtest`, overridable via `--state-dir` / `$SDTEST_STATE_DIR`).

### Final outcome: card 1 recovered to GOOD

After the Opus-reviewed recovery workflow was added (`recover.py`, `rand4k`, `native_erase.sh`, `format_card.sh`), card 1 was run through a final pass on a quiet host:

- quick screen: QUICK_PASS — 15.51 MiB/s write, 89.89 MiB/s read, 0 errors/stalls
- full write `card1_opus3-p1`: 17.14 MiB/s avg (15.44 wall), median 0.266 s, p99 0.458 s, 0 stalls >5 s, 0 kernel errors, 0 missed kernel messages, no OOM kills
- `recover.py` auto-detected physical reseat (absent 17 s, `diskseq` 98→100, size matched)
- full verify: read 91.44 MiB/s, 0 mismatches (7,619/7,619 chunks matched), 0 stalls, 0 kernel errors → **GOOD**

An intermediate pass (`card1_opus2-p1`) was data-clean (0 mismatches, 0 stalls) but marked INCOMPLETE because the host OOM-killed processes and journald missed 1,904 kernel messages during the write — demonstrating the host-interference withholding rule. Card 1 is now GOOD for general storage; boot-media use additionally needs a clean `rand4k` test and a third clean full pass.

## Lessons encoded in the tool

- Shuffled offsets in `quick` (separate address from time).
- Abort after 3 consecutive write EIOs (dead cards should not cost 1–2 h of 34 s timeouts).
- Count silent corruption separately from failed writes.
- Include failed-write timeouts in stall statistics; divide kernel error lines by ~3 to estimate failed commands.
- `diskseq`-enforced physical reseat before any GOOD verdict.
- `--protect DISKID@SIZE_SECTORS` to guard a live card without blocking other cards cloned from the same image (disk IDs alone are shared).
