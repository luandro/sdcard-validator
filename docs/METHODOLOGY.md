# Test methodology

This protocol was developed while triaging a batch of nominally 32 GB microSD cards in a built-in USB 3.0 Realtek `0bda:0316` card reader and reviewed adversarially with Claude Opus 5.6 (`claude-opus-5-6`).

## Failure modes it must catch

1. **Unreadable sectors / dead NAND** — `EIO`, 30+ s command timeouts, `DID_ERROR`, `Sense Key: Hardware Error`.
2. **Silent write corruption / reversion** — write succeeds, later read returns zeros, old data, or data from another address.
3. **Counterfeit / wrapped capacity** — a card reporting 30 GiB but backed by 4/8/16 GiB of flash that wraps around.
4. **Insufficient sustained write speed** — cards below SD Class 10 / U1 (10 MB/s = 9.54 MiB/s) are unsuitable for OS/boot media even if they hold data once.
5. **Controller write-cache reversion** — `fsync`, `blockdev --flushbufs`, and `drop_caches` clear only Linux caches. Many USB readers expose `write_cache = write through` and do not issue a card-level flush, so a cached readback can be fooled while the card later reverts.

## Why offset-tagged `O_DIRECT` data

Each 4 MiB chunk is generated deterministically from `(run_nonce, absolute_offset, length)`: seeded pseudorandom bytes with a 32-byte header stamped into **every 4 KiB sector**:

```
<8s magic="WLCARD01"> <Q run_nonce> <Q absolute_byte_offset> <Q sector_index>
```

Verification regenerates the exact expected bytes and compares them. A mismatch identifies the first bad 4 KiB sector and classifies it:

- `WRAP_OR_SHIFT`: valid tag, but absolute offset differs → fake/wrapped capacity or FTL address shift.
- `WRONG_OR_STALE_RUN`: valid tag from a different run → wrong card or stale data.
- `CORRUPT_STAMPED` / `CORRUPT_OR_ZEROED`: tag destroyed or zeroed.

Random data is used (not a repeated pattern) so aliased offsets on a counterfeit card never accidentally match.

## Two stages: `quick` then `write` + reseat + `verify`

| Stage | Work | What it proves |
|---|---|---|
| `identify` | read-only sysfs/partition/blkid/USB inspection | target identity, removable USB, nothing mounted |
| `quick <label>` | 64 shuffled 4 MiB tagged `O_DIRECT` writes spread over the card, `fsync` + flushbufs + `drop_caches`, `O_DIRECT` re-read; aborts after 3 consecutive EIOs | fast rejection of dead cards, fake capacity, slow cards (~1–2 min on a healthy 32 GB card). **Cannot certify GOOD** (no power cycle, ~0.8% coverage) |
| `write <label>` | full-capacity sequential aligned `O_DIRECT` tagged write, per-chunk latency, `fsync`, journalctl error window, atomic `INCOMPLETE` state | every sector accepted at measured speed |
| *physical removal ≥10 s + reinsert* | user action; `diskseq` must change | cuts card power, clears controller RAM/FTL caches |
| `verify <label>` | refuses unless `diskseq` changed; full-capacity `O_DIRECT` tagged read, journalctl error window, final verdict | every sector persisted across power loss |

Shuffling `quick`'s offsets matters: an ascending pass confounds logical address with elapsed time, making SLC-cache bursts or garbage collection look like "good zones".

## Comparison with other tools

| Tool | Usefulness |
|---|---|
| `f3probe --destructive` | Good fast fake-capacity check; optional companion |
| `f3write` / `f3read` | Good independent full-pass check, but no enforced physical reseat; repeated `0xFF` patterns can miss wrap-around |
| `badblocks -wsv` | Finds bad sectors; four write/read passes are slow (~14 h on a 3 MiB/s card) and repeated patterns can miss wrap-around |
| `smartctl`, `sdparm` | Little value on consumer SD over USB (they see the reader, not the card) |
| CID/CSD sysfs | Only via a native `/dev/mmcblkN` slot; CIDs can be cloned, so supporting evidence only |

## Recovery workflow (`recover.py`)

For a card that is only SUSPECT (clean data but slow/stalling) or for re-validating after a format/erase, `recover.py` runs per pass: quick screen → full tagged write → wait for real physical removal (≥10 s, same size, new `diskseq` or new `boot_id`) → full post-reseat verify. It requires `--device` and an explicit sector-count confirmation (unless `--yes`), auto-labels `CARD-p1`, `CARD-p2`, resumes at verify when a write is already done, and stops on BAD/SUSPECT/INCOMPLETE.

Rules derived from real-card triage:

- Run full passes on a quiet host. Any OOM kill or journald "Missed N kernel messages" gap during the run makes a clean pass **INCOMPLETE** (host interference), not SUSPECT/BAD; rerun once on a quiet host.
- Any mismatch, I/O error, or card-related kernel error in the write or verify window → **BAD**.
- Clean data with a >5 s stall on a quiet host or sustained write <9.5 MiB/s → **SUSPECT** (scratch-only). Don't loosen the 5 s threshold after seeing a result.
- Retry budget: pass 1, optional pass 2 for recovery, one rerun only if the host interfered, plus a third clean pass and a clean `rand4k` only if the card is intended as boot media.
- Don't erase before pass 2 (it changes two things at once); native-slot `blkdiscard` (`native_erase.sh`) is optional before a final full pass or before formatting.
- Card identity: label cards physically; `--protect DISKID@SECTORS` guards a live card. Do not swap cards or run with similar cards nearby.
- Never pull the card during a write/erase/format; wait for `WRITE_DONE` before the reseat step.
- Keep a known-good image backup; never use a suspect card for swap, databases, logging, or the only copy of anything.

Formatting (`format_card.sh`) is only for cards that passed integrity and are used as non-critical/scratch storage: one MBR partition at 4 MiB, FAT32 or exFAT, read-only fsck.

## Verdicts and limits

- **GOOD**: full write + post-reseat full verify, zero mismatches, zero device kernel errors, ≥ 9.5 MiB/s sustained write, no chunk > 5 s.
- **SUSPECT**: data intact but slow, stalling, or only sampled. Clean contacts, reseat, repeat once. Never for boot media.
- **BAD**: any post-reseat mismatch, silent corruption, wrong-address data, reproducible I/O error, fake capacity, or device kernel errors. Destroy.
- **INCOMPLETE**: interrupted, removed mid-run, wrong card, or kernel log unavailable. Never counts as GOOD.

No one-day test proves long-term endurance. GOOD means "every sector stored and returned its own tagged data across a power cycle at acceptable speed". For critical boot media, run a second full write/verify under a new label and keep backups.

### Recovery attempts (only for SUSPECT)

- Through a USB reader: effectively none. ATA SECURITY ERASE, SCSI SANITIZE, and `mmc erase` do not reach the card; `discard_granularity=0` means `blkdiscard` is a no-op.
- In a native SD slot (e.g. a Raspberry Pi booted from USB/network): `native_erase.sh` runs `blkdiscard /dev/mmcblkN` (Linux sends DISCARD if the card advertises it, else CMD38 ERASE) as the best available attempt, followed by a full write/reseat/verify. It is not a factory reset and may not restore speed. Guards require `/sys/block/mmcblkN/device/type = SD` (eMMC is `MMC`), exact sector count, and unmounted/not-root.
- Formatting only writes filesystem metadata and cannot fix raw block write speed.
- Repartitioning to "avoid slow LBAs" is not defensible: the FTL does not tie logical addresses to fixed physical NAND.
