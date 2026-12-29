# Nikon D300 Firmware Emulator · QEMU `fr-softmmu`

<p align="center">
  <a href="README.md"><img src="https://img.shields.io/badge/中文-README-lightgrey?style=for-the-badge" alt="中文"></a>
  <a href="README.en.md"><img src="https://img.shields.io/badge/English-current-blue?style=for-the-badge" alt="English"></a>
</p>

> **The only runtime is QEMU 8.2+ `fr-softmmu` (`qemu-system-fr`)**, supporting both Nikon D300 A/B big-endian firmware sections (`-M d300-a` / `-M d300-b`). The early pure-Python implementation `emu/frbox` is kept only as a **read-only Oracle** for generating golden snapshots and verification baselines.

| Area | Status (2026-12-29, Round 133) |
| --- | --- |
| Instructions & semantics | 168/168 encodings covered; A/B golden snapshots **35/35 bit-exact**; checkpoints **13/13**; zero difference in per-instruction PC sequences |
| Firmware upgrade chain | Full chain runs without ROM substitutes (`0x17AC50` → record area written → main upgrade → image rewritten); fault/power-off/negative-path/timing profiles all covered by regression |
| Display & operation | 180 real firmware contexts rendered as 640×480 8bpp screens; Web console + live-cmd menu mapping (71 states / 768 bindings); [screen gallery](results/analysis/ui_gallery.html) |
| Dual-CPU IPC & protocol | A↔B confirmed as a **1-byte full-duplex SPI shift register**; `cmd 0x02` passes naturally on both firmwares (zero synthetic bytes, `D300_A_UART3_TX_ANY_RX=1`); integrated into `d300_ab_bridge.py` as `--spi-duplex` with continuous clocking, B-side TX poll/response and A-side length/check gates dynamically closed |
| Full acceptance | `qemu-fr/tools/gate_all.sh` **71/71 dimensions pass, 0 SKIP, 0 FAIL** (`SPEC=37 PARITY=8 BASELINE=5 STUB=21`); `audit_assertions.py` audits **297 probes: 0 FAIL / 75 existing WARN** |

## Contents

1. [Project scope and hard rules](#project-scope-and-hard-rules)
2. [Current status](#current-status)
3. [Quick start](#quick-start)
4. [Machine models and directory layout](#machine-models-and-directory-layout)
5. [Porting stages and measured status](#porting-stages-and-measured-status)
6. [Natural boot and common debug properties](#natural-boot-and-common-debug-properties)
7. [Key reverse-engineering findings](#key-reverse-engineering-findings)
8. [Documentation index](#documentation-index)
9. [Compliance and further reading](#compliance-and-further-reading)

## Project scope and hard rules

| Item | Content |
| --- | --- |
| Target architecture | Fujitsu FR30/FR60, **big-endian**, 16/32/48-bit variable-length instructions |
| Runtime | QEMU 8.2.x + `--target-list=fr-softmmu` (artifact `qemu-system-fr`) |
| Machine models | `d300-a` (IO coprocessor, 512KB+2), `d300-b` (main controller, 7MB firmware; with `D300_FLASH=1` the whole 8MB flash is modeled as writable) |
| Decoding & semantics | `tools/gen_decodetree.py` converts GNU binutils `fr30.cpu` into 16/32/48 decodetrees; checked instruction-by-instruction against the Oracle `fr_emu` |
| Engineering boundary | **`qemu-fr/` is the product, `emu/` is the measuring instrument, `tests/golden/` is the scale** (QEMU core is not modified; changes are injected idempotently by scripts) |

Three hard rules (effective since 2026-12-06):

1. **QEMU is the only runtime**: a test passes only when `qemu-system-fr` reaches the same PC and **all 35 fields are bit-exact**.
2. **Golden data comes from the Oracle**: `emu/frbox` only generates `qemu-fr/tests/golden/*.json` and is not part of end-user functionality.
3. **Do not intrude into QEMU core**: all changes stay in `qemu-fr/target/fr/`, `qemu-fr/hw/fr/`, and `qemu-fr/configs/`.

> **Evidence boundary (do not confuse "consistent" with "correct")**: the Oracle and QEMU are not independent in every detail — several times in history both sides were fixed to the same manual interpretation (e.g. 5 instruction semantics), and a few device details were aligned from the Oracle to QEMU (reset values / byte-wise real-time encoding of `PrioEncoder`, `dev_serial` SSR reset 0x00; see `qemu-fr/docs/device-acceptance.md` §5.5 and the `*` markers in `disp_regs_diff.py`). For these points, `35/35` or all-green diffs only prove "the two sides agree" (a common-mode contract), not independent specification evidence; independent evidence comes from manual-directed tests (`oracle_sem_test.py`, etc.) and device gates with negative controls. Golden snapshots are a regression scale, not a proof of specification; `D300_TIMER_TICK`, `D300_TICK_INJECT`, `evtat-set`, etc. are emulation test stubs. All new probes pass the tautology audit (`audit_assertions.py`): observations are classified as INFO, hard assertions need independent criteria; `gate_all.sh` counts results by tier `SPEC/PARITY/BASELINE/STUB`.

## Current status

**Latest commit**: Round 133 (2026-12-29) — per KNOWN_ISSUES.md §1 P1, closes the natural-writer and bit2 gate chain of `[0x3F0EA]`/`[0x3F0EB]`: `probe_r133_3f0ea_3f0eb_writers.py` **15 PASS / 0 FAIL** (static/pure 9 + dynamic 5 + dynamic summary pure 1; forensic only, no C/H change, no new env var). ① Full-image immediate references: 52 hits for `0x3F0EA` and 44 for `0x3F0EB` (all `ldi:20`); `[0x3F0EB]` six-site mask sequence `0x8134A borl#8 → 0x817B0 bandh#D / 0x817B6 bandh#E → 0x817E4 borh#2 → 0x814BA borh#4 → 0x81566 bandl#B` composes to `(v&0x83)|0x68` (0→0x68); `[0x3F0EA]` four writes `0x8257E/0x825C6/0x825E0/0x82600` (plan B handshake 0x00→0x10→0x30; pure default only two clears). ② bit2 gate: `0x8155A ldi #0x3F7B5,r0` + `0x8155E btstl#8` + `0x81560 bne:d→0x8156A`; bit3=1 takes `0x8156C borl#4` → 0x6C, bit3=0 takes `0x81566 bandl#B` → 0x68, then `0x816A8 btstl#4` routes 0x68 to the `0x816BC` error branch. ③ `[0x3F7B5]` is copied from `[0x3FDF6+1]` by `0x99702/0x99782` and remains 0; the `0x3FDF6` source block sees only BSS `0x80518` zeroing in plan B 46 s with no runtime writer. ④ Runtime: plan B `stw 0x3F0EA len2` gives exactly six EB writes 0x00→0x08→0x28→0x68→0x68 plus four EA writes 0x00→0x10→0x30; pure default gives EB six writes and EA two clears only (no 0x825E0/0x82600); plan B `stw 0x3F7B5 len1` gives only `0x99702/0x99782` 0→0 (pure default only `0x99702`); `stw 0x3FDF6 len8` shows BSS only. Remaining open narrows to the `[0x3FDF6]` source block / `[0x3F7B5].bit3` upstream natural writer; see [r133_3f0ea_3f0eb_writers.md](results/analysis/r133_3f0ea_3f0eb_writers.md).

**Previous Round 132 (2026-12-29)**: per KNOWN_ISSUES.md §1 P1, closes the full reference/writer/consumer loop of the `[0x45571]` bit7 state byte: `probe_r132_45571_bit7_state.py` **13 PASS / 0 FAIL** (8 static/pure + 4 dynamic + 1 dynamic-summary pure; forensics only, no C/H change, no new env vars). (1) **References & writers**: exactly four `ldi:20` immediates equal 0x45571 in the image — 0x0816B4+0x0816B8 `bandh #7` (mask 0x7F clears bit7), 0x0816D4+0x0816D8 `borh #8` (mask 0x80 sets bit7 in the error branch), 0x08170A+0x08170E `btsth #8` consumer A, and 0x081A36 `ldi #0x45571,r10` (same function as 0x081A32 r9=0x3F0EA and 0x081A3E call 0xAF2A2; the 45-insn callee writes neither r9 nor r10). (2) **Consumers**: consumer A (`0x8170A..0x81732`) with bit7=1 first runs 0x81720 `wai_flg(4,0x800,2)` then merges at 0x81732 `wai_flg(9,0x200,2)`; bit7=0 takes beq and skips it. Consumer B (`0x81A98..0x81AC8`) with bit7=0 runs `clr_flg(4,~0x800)`+`sta_tsk(6,2)`+`wai_flg(4,0x800,2)` then 0x81AC6 `borh #8,r10` self-sets bit7; bit7=1 takes bne straight to 0x81AC8 `call 0x8C658`. The 256-value truth tables show clear/set each change 128 values and A/B are complementary 128/256. (3) **Dynamic (real dual firmware)**: under plan B (G1+G2) for 85 s, `stw 0x45571 len1` logs exactly two writes — 0x080518 BSS 4B@0x45570 0->0 and 0x0816D8 1B@0x45571 **old=0x00 -> new=0x80** — with no 0x816B8/0x81AC6 write; pure default 35 s logs only the BSS write and no 0x0816D8; reglog 0x0816D8 hits once with r0=0x45571 and dump `[0x45571]=0x80` (post-write value) cross-checks it. Consumer A (`0x8170A`) still 0 hits at 85 s (0x9DC94 has not returned) and consumer B (`0x81A98`) 0 hits (Task1 state-1 host 0x081AE2 inactive): branch semantics are closed while natural runtime hits remain open, see [r132_45571_bit7_state.md](results/analysis/r132_45571_bit7_state.md). Previous Round 131 (`0x82E2A` conditional-branch static structure and runtime path, `probe_r131_82e2a_branch_path.py` **22 PASS / 0 FAIL**, corrected the "plan B stops at G3" inference, see [r131_82e2a_branch_path.md](results/analysis/r131_82e2a_branch_path.md)).

**External reference update (2026-12-29)**: [`docs/d300-open-source-references.md`](docs/d300-open-source-references.md) now lists six previously uncovered public projects/resources — `marcuslow/D3-Manual-focus-Epic`, `ioelectro/fujitsu-dev`, `davidgfb/NikonHacker`, `noahengelking/nikon-d7500-firmware-notes`, `AL-255/Awesome-Camera-Hacking`, and the apertus Lens Mounts Wiki — filed into tiers 1–3 as same-generation EXPEED 1/FR dual-firmware evidence, Softune simulator, NikonHacker B-firmware archive, offline validation engineering, camera-hacking index, and F-mount protocol pointers, with the §5 quick lookup updated accordingly. All six are candidates only (not yet adopted); the already-adopted list and the 71-dimension gate behavior are unchanged. Also fixed documentation-consistency issues: corrected Ghidra `FujitsuFR` to a manually installed third-party module (not bundled upstream), split the glued §4.5 table row, clarified the §4.5 anchor/baseline, repaired the dead link and old repository name in `docs/03-frbox.md`, unified the README tree root to `Nikon-D300-QEMU/`, and removed the top-level placeholder wording in the references doc.

**Documentation split (README must not bloat per round)**: this file keeps only the current status and entry points, with no per-round long paragraphs; active issues and verification boundaries are in [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md), the Round 2–133 per-round log is in [`docs/progress-log.md`](docs/progress-log.md), and per-round forensic details are in [`docs/archive/known-issues-round-log-r18-r65.md`](docs/archive/known-issues-round-log-r18-r65.md).

## Quick start

### 1. Build (WSL2 / Linux, ext4 recommended)

```bash
sudo apt update
sudo apt install -y build-essential ninja-build pkg-config git \
                    libglib2.0-dev libpixman-1-dev python3-venv

cd qemu-fr
bash tools/wsl_build.sh --clone   # shallow-clones v8.2.9 when <QEMU_SRC> is missing, injects target and builds with ninja -Werror
bash tools/wsl_smoke.sh           # A-section smoke test
```

> When calling `wsl.exe` from Windows Git Bash, first run `export MSYS2_ARG_CONV_EXCL='*' MSYS_NO_PATHCONV=1`. Build pitfalls and equivalent manual steps are in [qemu-fr/README.md](qemu-fr/README.md).

### 2. Launch the interactive Web UI

**Windows one-click**: double-click [start-d300.bat](start-d300.bat) in the repo root (automatically starts a `d300-b` VNC + live-cmd session in WSL and opens `http://127.0.0.1:8765/` in the browser); `start-d300.bat 2` selects display 2, `start-d300.bat stop` stops sessions.

**Manual launch (two terminals)**:

```bash
# Terminal 1 (WSL): real firmware + VNC + live-cmd control channel
bash qemu-fr/tools/run-ui.sh --op --n 1
# Terminal 2 (Windows or WSL; browser mode does not require Pillow)
python qemu-fr/tools/d300_view.py --op --port 5901
# open http://127.0.0.1:8765/ in a browser
```

- **Operating the real firmware menu**: `playlist` → press `MENU` → camera menu root → `↑/↓` to select, `OK`/`▶` to enter, `BACK`/`◀`/`MENU` to exit. Mapping rules are in `qemu-fr/tools/op_keymap.json` (71 states / 768 bindings), injected atomically through `fr-cpu.live-cmd-file`; per-manual verification in [`results/analysis/menu_pdf_check.md`](results/analysis/menu_pdf_check.md).
- **Mechanism note (to avoid misunderstanding)**: keys are `SCREEN` pseudo-commands that switch the firmware's real menu context and trigger firmware redraw — they are **not** physical key events injected into firmware; pixels are generated by the firmware's own drawing functions, not reconstructed images.
- **Camera & lens simulation HUD**: click **"Camera HUD"**, press `Tab`, or open `?hud=1` to overlay a 30-key camera/lens panel (exposure triangle, EV100, white balance, AF, flash, Live View, 4 lens presets, etc.); when closed, firmware pixels are unchanged.

### 3. Run acceptance

```bash
cd qemu-fr
bash tools/parity_run.sh            # A/B golden snapshots 35/35 bit-exact
bash tools/parity_checkpoints.sh    # 13 checkpoint regression
bash tools/parity_mnem.sh           # instruction distribution acceptance (A 45/45, B 55/55)
bash tools/parity_audit.sh          # unmapped-read / unimplemented-instruction audit
bash tools/gate_all.sh              # 71-dimension full acceptance; exits non-zero on any rc!=0 or FAIL
python3 tools/audit_assertions.py tools  # static audit for tautological probe assertions
```

## Machine models and directory layout

| Item | `d300-a` | `d300-b` |
| --- | --- | --- |
| Role | IO coprocessor | Main controller |
| Firmware | `A3000111.bin` (524,290 bytes) | `B3000111.bin` (7MB; repo also has modified 1.12B `B3000112.bin`) |
| ROM | 512KB+2 from `0x00080000` | 7MB from `0x00040000` (`D300_FLASH=1`: whole 8MB writable model, including upper 1MB record area `0x740000..0x840000`) |
| RAM | `0x00001000–0x0007FFFF` | `0x00001000–0x0003FFFF` |
| Extra windows | — | `0x68000000` kernel object area, `0x9F800000` task stack area, `0x9F580000` 2.5MB SDRAM |
| TBR / SSP | `0x000FFC00` / `0x0007F000` | `0x000EFC00` / `0x0003F000` |
| Reset entry | `0x000FC000` | `0x00040000` |
| Golden baseline | 43,445 steps @ `0x000FE50C` | 191,519 steps @ `0x000407D8` |

```text
Nikon-D300-QEMU/
├── qemu-fr/                 # core: QEMU fr-softmmu target (only runtime)
│   ├── target/fr/           # CPU / TCG translation / helpers / generated decodetrees
│   ├── hw/fr/               # nikon_d300.c and device models (ui/cam/lcd/expeed/ser50/dual60/disp, etc.)
│   ├── configs/             # targets and devices configuration
│   ├── tools/               # build, diff, probe, UI and Web console scripts (see docs/tools-inventory.md)
│   ├── tests/golden/        # Oracle-generated golden snapshots (d300-a / d300-b)
│   └── docs/                # engineering and reverse-engineering docs (incl. device-env-vars.md / tools-inventory.md)
├── emu/                     # legacy prototype / read-only Oracle (fr30.cpu, fr_emu.py, frbox/)
├── data/                    # firmware images and materials (firmware-archive/ holds D300 v1.02–v1.11)
├── docs/                    # stage docs, upgrade-chain archive and Round 2–50 progress log (progress-log.md)
├── results/                 # 284 topic reports, screen gallery and probe artifacts (analysis/, ptp/, realos/, etc.)
├── start-d300.bat           # Windows one-click launcher
├── KNOWN_ISSUES.md          # known issues
└── BUILD.md                 # current build entry + early Python-line history
```

## Porting stages and measured status

| Stage | Content | Status |
| --- | --- | --- |
| **1 Skeleton** | `fr-softmmu` target, register model, three decodetrees, `-M d300-a/b` mapping, `-Werror` build | **Done** (Debian 13 / gcc 14.2.0 / QEMU 8.2.0, zero warnings) |
| **2 Semantics** | Delay slots, CCR, stack switching, EIT and all 168 encodings | **Done**: A 43,445 steps, B 191,519 steps **35/35 bit-exact**; checkpoints **13/13**; instruction distribution A **45/45**, B **55/55**; zero PC-sequence difference; coverage ledger **168/168 (100.0%)** |
| **3 Peripherals** | ROM read-only, IRQ injection, scheduler, serial, dual60, CF/IDE controller + FR30 on-chip DMAC, EXPEED bit-serial, LCD registers, Flash model | **In progress**: main chains have directed regressions (IRQ 12/12, CF/IDE+DMAC 52 items, FAT32 mount 64 items, upgrade full chain 12 items, Flash commands/timing 98 items, key matrix 84 items, etc.); `gate_all.sh` **71/71 all-green (0 SKIP / 0 FAIL)** |
| **4 Display** | `d300-ui` menu reconstruction and help table + `vram` framebuffer mirroring + Web console + camera HUD | **Done**: 6/6 menu text matches Oracle with 0 diff; 79 firmware help links; **180 real contexts** rendered and verified via `0x1FB206` as 640×480 8bpp screens; live-cmd end-to-end menu operation and camera HUD regressions all green |

Performance reference: with `-d` / `trace-insn` off, B-section runs at about **4M steps/sec** (the earlier "3–4M step ceiling" came only from log-writing overhead).

## Natural boot and common debug properties

### Recommended natural-boot combination (`d300-b`, 18/29 tasks)

```bash
D300_DISPATCH=1 D300_EXPEED_PORTS=1 D300_SER50_IRQ=1 \
D300_DUAL60_DEV=1 D300_DUAL60_STATUS=0x8C \
qemu-system-fr -M d300-b -bios data/B3000111.bin \
  -global fr-cpu.tick-every=10000
```

Within 10M steps, `qemu-fr/tools/probe_natural_boot_18.sh` verifies: `FR-SER50` ch0 receives `0x2000` and reads back event byte `0x6B000034→0x01`, `FR-DUAL60` dual-channel init with `+0x100→0x8C`, `FR-DISP` dispatches ≥1100 times (1,133 measured), and 18 tasks active in kernel RAM.

### Common debug properties (without modifying QEMU core)

```bash
-global fr-cpu.dump-at=0x000fe50c        # export 35-field snapshot and exit when reaching this PC
-global fr-cpu.dump-at-step=20000        # stop after N executed instructions
-global fr-cpu.trace-insn=2000           # emit per-instruction "step pc" trace
-global fr-cpu.trace-file=/tmp/trace.txt
-global fr-cpu.call-after-step=200000   # call-on-pc fires only after N executed steps
-global fr-cpu.call-seq="0x1A4000:0:0:0:0;0x1A5000:r0:0:0:0"  # multi-step serial calls (; separated)
```

> **All peripheral environment variables (`D300_*`, all default off to keep the 35/35 golden path unchanged)** and the full debug-property reference are in [`qemu-fr/docs/device-env-vars.en.md`](qemu-fr/docs/device-env-vars.en.md) ([中文](qemu-fr/docs/device-env-vars.md)), grouped by Flash / display DMA / CF card / serial EXPEED / keys reset; the **complete tool inventory** is in [`qemu-fr/docs/tools-inventory.en.md`](qemu-fr/docs/tools-inventory.en.md) ([中文](qemu-fr/docs/tools-inventory.md)).

## Key reverse-engineering findings

### Display subsystem and framebuffer (`0x40040000` / `0x9F3E2B20`)

- **No frame drawn in early boot**: within 10M natural-boot steps (without calling the UI drawing function), the CPU does not write a 640×480 framebuffer to SDRAM or `0x9F3E2B20`; `0x40020000` (DMA) receives only four zeros.
- **Calling the UI entry renders real pixels**: via `0x1FB206` with a real context `C` (e.g. `0x9F5BDD30`, `0x9F5B6ED0`, and the **180 scanned contexts**) for 12M steps, the firmware writes the real 640×480 8bpp menu picture to **`0x9F3E2B20`**, which `d300-ui` `vram` mode mirrors live and supports interactive operation.
- **Display controller init**: `0x14C07E` writes 270 entries / 266 addresses to `0x40040000` (`+0x14/+0x16` = 640×480, etc.); `d300_lcd.c` records and reads back these registers when `D300_LCD=1`. Bit-serial paths `0x70000000` (EXPEED channels A/B) and `0x50000000` are command channels; `reg 0x26` is a heartbeat query.
- **Pitfalls**: `reglog` needs `-d unimp -D` to output; `d300_watch` has fixed `valid.max_access_size=4`. See [`display-controller.md`](qemu-fr/docs/display-controller.md).

### CF/IDE controller and FR30 on-chip DMAC (`0x60000000` / `0x61000000` + `0x0DC0` / `0x0DE0`)

- **Single CF slot**: D300 has only **one** CompactFlash slot (Type I/II) at `0x60000000` (`0x4000` B, mountable via `D300_CF_IMG`); `0x61000000` is a second MMIO window of the same controller, unwired on D300, so the model always reports an empty slot (`+0x100` reads `0x80`). Slot control/status is `dual60`-compatible: `+0x100` defaults `0x2C`, `+0x103` CF IRQ status (**W1C**, bit2 complete / bit3 CD change), `+0x10A` bit0 IRQ enable (→ `vec 0x2C`).
- **ATA taskfile**: Memory mode `+0x2000..+0x2007` (DATA/ERR/SECCNT/LBA0-2/DEVHEAD/CMD-STAT) and `+0x200E`, I/O-mode alias `+0x0200..+0x0207`; supports `0xEC` IDENTIFY, `0x20/0x21` READ, `0x30/0x31` WRITE, etc.; unknown commands return `ERR|ABRT`. Read-only mode (`D300_CF_RW=0`) rejects writes with `ERR|ABRT` (status `0x51`).
- **FR30 on-chip DMAC**: `0x0DC0` (slot) / `0x0DE0` (unwired second channel), `0x20` B per channel: `+0x00` direction/mode (`0x0123` read / `0x0213` write), `+0x04` control/start (bit15 enable, self-clears on completion), `+0x08` peripheral port, `+0x0C` SDRAM address, `+0x18` byte count; on completion `+0x02` u16 gets `0x2000` (TC OK) and `+0x103` bit5 `0x20` + `vec 0x3C`/`0x3D`. `D300_CF` is off by default and does not affect the 35/35 golden path.

### Real-device PTP probing (Bootloader boundary)

See [results/ptp/ptp_probe_report.md](results/ptp/ptp_probe_report.md): the device uses PTP 1.0 (PIMA 15740:2000) numbering, self-reporting **44 commands / 13 events / 21 properties** (matching the constructor `0x16BC7E` traversal in exact order); the static table `0x1CADB0` (16 entries) is outside the capability table and stalled directly by the real transport layer; no memory-read command exists anywhere, so the `0x00000000–0x0003FFFF` Bootloader cannot be read over USB-PTP. Permission gate `0x9F59EE68` tracing is in [gate-and-boot-stub.md](qemu-fr/docs/gate-and-boot-stub.md).

## Documentation index

| Location | What's there | Start here |
| --- | --- | --- |
| [`qemu-fr/docs/`](qemu-fr/docs/README.md) | Engineering handover and reverse-engineering topics (incl. [environment-variable tables](qemu-fr/docs/device-env-vars.en.md), [tool inventory](qemu-fr/docs/tools-inventory.en.md), display controller, device acceptance, RealOS scheduling long-form) | [`code-review-handover.md`](qemu-fr/docs/code-review-handover.md) §9 per-round handover · [`realos-dispatch.md`](qemu-fr/docs/realos-dispatch.md) |
| [`docs/`](docs/README.md) | Stage docs, upgrade-chain archive and [`progress-log.md`](docs/progress-log.md) (Round 2–101 per-round log) | [`cf-fw-update-chain.md`](docs/cf-fw-update-chain.md) · [`ghidra-reconstruction.md`](docs/ghidra-reconstruction.md) (Ghidra 11.3.2 reconstruction map in `<WORKSPACE>/gh\` outside the repo: FR base `0x80000`/`0x40000`, 11 persistent projects, function tables vs emulator anchors) · [`d300-open-source-references.md`](docs/d300-open-source-references.md) (curated external open-source projects that could improve this emulator: three tiers, gap-to-project quick lookup, already-integrated/excluded list) · [`UPLOAD_RULES.md`](docs/UPLOAD_RULES.md) (**mandatory rules**: every upload must update README + no local host paths anywhere; verify with `check_upload_rules.py` before submitting) · [`NO_LOCAL_PATHS.md`](docs/NO_LOCAL_PATHS.md) (no-local-paths detail) |
| [`results/analysis/`](results/analysis/README.md) | **284 topic reports** + [screen gallery](results/analysis/ui_gallery.html) (180 real firmware screens, trilingual) + `screens/` (243 PNG) + `artifacts/` | [`results/analysis/README.md`](results/analysis/README.md) topic index |
| [`results/`](results/README.md) | Real-device PTP probes, RealOS active stats, archived `frbox/` | [`results/README.md`](results/README.md) |
| Repository root | [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md) open issues · [`BUILD.md`](BUILD.md) build entry + history · [`data/README.md`](data/README.md) firmware notes · [`emu/NOTICE.md`](emu/NOTICE.md) license | — |

## Compliance and further reading

- `data/B3000112.bin` is **modified D300 1.12B firmware** (64GB FAT32 patch v3, SHA-256 `5fe04aa17f9cdeb3d7510b97b67414ee6f0a8286d39ce6920778b202860e8d61`); release and download at **[D300 1.12b - 64GB FAT32 patch v3 (B3000112)](https://github.com/Pinksert/D300-64GB-FAT32-analysis/releases/tag/d300-112b-v3)**; file notes in [data/README.md](data/README.md).
- `data/A3000111.bin` and `data/B3000111.bin` are Nikon firmware images (already present in repository history, commit 8cdb101), used only for compatibility analysis; remove them before any external distribution. `emu/fr30.cpu` and `emu/fr30-opc.c` come from GNU binutils (GPLv3, see [emu/NOTICE.md](emu/NOTICE.md)). `data/*.bin` (including modified `B3000112`) are only for local QEMU probes and regression research; no distribution-license guarantee is provided, and compliance is the user's responsibility.
- Further docs: [qemu-fr/README.md](qemu-fr/README.md) (stage 1/2 engineering details) · [qemu-fr/docs/README.md](qemu-fr/docs/README.md) (engineering topic index) · [display-controller.md](qemu-fr/docs/display-controller.md) · [gate-and-boot-stub.md](qemu-fr/docs/gate-and-boot-stub.md) · [progress-log.md](docs/progress-log.md) · [d300-open-source-references.md](docs/d300-open-source-references.md) (curated external open-source projects relevant to improving this emulator) · [KNOWN_ISSUES.md](KNOWN_ISSUES.md) · [BUILD.md](BUILD.md).
