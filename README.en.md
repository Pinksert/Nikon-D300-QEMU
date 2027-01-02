# Nikon D300 Firmware Emulator · QEMU `fr-softmmu`

<p align="center">
  <a href="README.md"><img src="https://img.shields.io/badge/中文-README-lightgrey?style=for-the-badge" alt="中文"></a>
  <a href="README.en.md"><img src="https://img.shields.io/badge/English-current-blue?style=for-the-badge" alt="English"></a>
</p>

> **The only runtime is QEMU 8.2+ `fr-softmmu` (`qemu-system-fr`)**, emulating both Nikon D300 A/B big-endian firmware sections (`-M d300-a` / `-M d300-b`). The early pure-Python implementation `emu/frbox` is kept only as a **read-only Oracle** for golden snapshots and verification baselines.

| Area | Status (2027-01-02) |
| --- | --- |
| Instructions & semantics | 168/168 encodings covered; A/B golden snapshots **35/35 bit-exact**; checkpoints **13/13**; zero difference in per-instruction PC sequences |
| Firmware upgrade chain | Full chain runs without ROM substitutes (`0x17AC50` → record area written → main upgrade → image rewritten); fault/power-off/negative-path/timing profiles covered by regression |
| Display & operation | 180 real firmware contexts rendered as 640×480 8bpp screens; Web console + live-cmd menu mapping (71 states / 768 bindings); [screen gallery](results/analysis/ui_gallery.html) |
| Dual-CPU IPC & protocol | A↔B confirmed as a **1-byte full-duplex SPI shift register**; `cmd 0x02` passes naturally on both firmwares (zero synthetic bytes); `d300_ab_bridge.py --spi-duplex` clocks continuously and closes B TX / A gate checks |
| Full acceptance | `qemu-fr/tools/gate_all.sh` **71/71 pass, 0 SKIP, 0 FAIL** (`SPEC=37 PARITY=8 BASELINE=5 STUB=21`); `audit_assertions.py` audits **493 probe/script files: 0 FAIL** |
| P1 (real A↔B IPC & A boot chain) | **Still OPEN**. Many intermediate gates closed and old claims corrected; remaining gaps converge on 6 groups of external trigger sources (see below and [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md) §1.1) |
| P2 peripherals & default-off models | Manual-anchored FR60/FR80 UART bit-timing/FIFO/overflow, DIM↔ICR, Reload Timer (`D300_B_TICK48`), FRT_BE, SER560 models are all **default off** and leave the golden path unchanged; see [`device-env-vars.en.md`](qemu-fr/docs/device-env-vars.en.md) |
| Build, CI & gate speedup | QEMU pinned to `v8.2.9` (`327f76f`); [`.github/workflows/qemu-fr-build.yml`](.github/workflows/qemu-fr-build.yml) builds with `-Werror`; `gate_all.sh` supports parallel/cached/tiered runs — `GATE_JOBS=12 GATE_INNER_JOBS=2` measured **304 s, 71/71 green** on 12 cores (vs ~1642 s serial) |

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
| Machine models | `d300-a` (IO coprocessor, 512KB+2), `d300-b` (main controller, 7MB firmware; whole 8MB flash writable with `D300_FLASH=1`) |
| Decoding & semantics | `tools/gen_decodetree.py` converts GNU binutils `fr30.cpu` into 16/32/48 decodetrees; checked instruction-by-instruction against the Oracle `fr_emu` |
| Engineering boundary | **`qemu-fr/` is the product, `emu/` is the measuring instrument, `tests/golden/` is the scale** (QEMU core is not modified; injected idempotently by scripts) |

Three hard rules (effective since 2026-12-06):

1. **QEMU is the only runtime**: a test passes only when `qemu-system-fr` reaches the same PC and **all 35 fields are bit-exact**.
2. **Golden data comes from the Oracle**: `emu/frbox` only generates `qemu-fr/tests/golden/*.json` and is not part of end-user functionality.
3. **Do not intrude into QEMU core**: all changes stay in `qemu-fr/target/fr/`, `qemu-fr/hw/fr/`, and `qemu-fr/configs/`.

> **Evidence boundary (consistency ≠ specification proof)**: some Oracle and QEMU details were historically aligned to the same manual interpretation (e.g. 5 instruction semantics and parts of `PrioEncoder`/`dev_serial` reset values; see [`device-acceptance.md`](qemu-fr/docs/device-acceptance.md) §5.5). `35/35` on those points only proves agreement between the two (common-mode contract); independent specification evidence requires manual-directed tests (`oracle_sem_test.py`) and device gates with negative controls. `D300_TIMER_TICK`, `D300_TICK_INJECT`, `evtat-set` are emulation test stubs; new probes must pass `audit_assertions.py` (observations as INFO, hard assertions with independent criteria), and `gate_all.sh` reports tiered `SPEC/PARITY/BASELINE/STUB` counts.

## Current status

### Open P1 gaps (6 groups, all tied to real external trigger sources; P1 is not claimed to be naturally solved)

1. **Task 1 G6 `wai_flg(1,0x4000,2)` and `/install` upstream**: all 3 `flag1 0x4000` writers are 0 on clean base (R219 corrects R170: `0xAF6B6` is not a natural writer); G6→`0x8C712` is the only `/install` start channel passing the `stacd` gate (R217).
2. **A UART0 `0x60..0x67` `"SS"` handshake attachment**: default-off `D300_A_UART0_IRQ=1`→`vec 0x1B` wiring added (R229); external `"SS"` triggers ISR `0x080BD4`, but slot `[0x3F048]` is held by boot callback `0x88A96`, forming a **three-node self-lock** with `[0x3FE6A]` bit3/bit5 (R231/R232) that blocks `0x899A0` from installing `0x89B60`.
3. **Natural source of `[0x560].bit3` / A-vec `0x25`** (R189) and **A-vec `0x11` peripheral request line** (ICR01 naturally enabled, R201/R202).
4. **Writer1 / Task 9 / Task 2 protocol outer gates**: writer1 outer gates and `wai_flg(10,0x4400,2)` are not the primary blockers (R198/R205/R207); dispatch input is. Task 9's unique `sel==3` arm site `0x8A62E` (from "ES" descriptor `0xE3CE4`) has 0 clean-base hits (R215/R218). All 4 `sta_tsk(2,0)` sites are 0: dispatch index `[0x41A5E]` comes from UART3 RX byte0 `[0x42052]`, whose natural frames do not contain k=7/8/9 indices (R223/R230; R298 corrects R223 `fw_initial_idx=0xA6` as a negative-index misread).
5. **KI#191 real increment frequency**: B `0x48/0x4E` is identified as FR 16-bit Reload Timer ch.0, but the real input clock is unproven; `D300_B_TICK48_PERIOD_US` default 5000 us is only a model parameter (R196).
6. **`[0xB1].bit6` external latch and one-shot vec `0x3E` FRT IRQ timing**: bit6 has 0 firmware setters, and natural bit4 setting occurs ≈2.46e9 steps after the unique ISR (R209/R211).

### Recent highlights and milestones

> 2026-12-31 slimming: the original per-round long bullets and the recent-rounds quick table were moved verbatim to [`docs/archive/readme-milestones-2026-12-31.md`](docs/archive/readme-milestones-2026-12-31.md) (English: [`docs/archive/readme-milestones-2026-12-31.en.md`](docs/archive/readme-milestones-2026-12-31.en.md)); the recent rounds quick table is in [`results/analysis/README.md`](results/analysis/README.md#逐轮报告索引与最近速查) and per-round progress in [`docs/progress-log.md`](docs/progress-log.md), with historical P1 details via the archive pointers in [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md).

- **P1 main chain (still OPEN)**: real A↔B IPC and A-side Task 1/Task 6 boot chain have advanced through Task 1 one-shot bootstrap exit, Task 4 mode3 relaunch and the three normal Task 2 start gates; remaining gaps are external trigger sources and upstream protocol gates (`[0x560].bit3`, A-vec `0x25`/`0x11`, `[0xB1]` bit6/bit7, writer1/Task 9/Task 2 gates, real-hardware tick), not claimed as naturally solved. See [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md) §1.1.
- **Latest P1 §1.1 evidence (R326, read-only with zero C/H/new-env/injection; g4b is the existing default-off diagnostic control, 10 PASS)**: corrects R321's "double cutoff" observation artifact at `[0x3F050]`. The `0xAE0FE call:d r12` delay slot `0xAE100 st r9,r0` executes before jumping into `0xAF4A6`, writing `r0=0x000AE08A` (`trans_callrd` sets RP=PC+4 and uses a delayed jump). `d300_watch.c` splits 32-bit accesses per byte, and with `D300_WATCH_LEN=1` the guard drops the low 3 bytes, leaving only first byte `00` on the 4-byte write and making the 32-bit read return 0 (ISR falls to `0x81336`). With `D300_WATCH_LEN=4`, the g4b diagnostic chain reaches `0xAE08A=5090/0xAE104=2545/0xAF6B6=1`, the first complete 4-byte watch word is `00 0A E0 8A`→`0x000AE08A`, and after `0xAF6B6 set_flg(1,0x4000)` Task 1 G6 returns at `0x81960` while the first `0x8C712` returns at `0x8196A` (second return point `0x81972=0`; `0x81970` is a delay slot, correcting R154 D3's sampling point). Clean len4 still has `0xAE08A/0xAE104=0` and only a boot slot clear; P1 §1.1 remains OPEN and A↔B closure is not claimed. See [`report`](results/analysis/r326_watch_width_3f050_correction.md) and [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md) §1.1.
- **Recent P1 §一.1 evidence chain (R297–R312 read-only with zero C/H/new-env/injection; R313 localizes the R312 dynamic stall root cause and adds a compat switch; R314 adds the default-off unified RDRF contract; R315 read-only supply-rate quantification and gate invariant closure; R316 read-only UART0 event-code countdown handshake gate closure localizing fast bit2 clear and bit3=0 cutoff; R317 read-only closure of the `[0x0E].bit1` invariant-zero hard gate inside `0x89D62` and UART0 `SSR.FRE` mapping; R318 read-only closure of the `0x8884A` synchronous event 0x7D ack → `0x888E4` fast `[0x3F409].bit2` clear chain; R319 read-only closure of the `0x8884A` side-band marker write side; R320 read-only closure of the `[0x3F8C7].bit6` (cmd 0x0E) clear side `0xACFC4`, 4 setters and command-table entry; R321 read-only closure of the Task 1 G6 upstream `0xAE08A`/`[0x3F050]`/`[0x44C90]` state machine and R219 `btsth` erratum; R322 read-only closure of the B-side Task 22 outer gate `0x196222→0x199258`, `0x196236` 7 conditions and A106B 5 write sites; R323 read-only closure of the D00 gate-field writers as the unique `0x19B8F0` double latch plus `0x369` setter/clearer; R324 read-only closure of the B-side Task22 dispatch selector `u32[0x9F59F8B8]` writers and `_WT4????.BIN` upstream; R325 read-only closure of the Task22 upstream `u16[0x9F5B4A98]` writers and the static read sites of its sole nonzero source `u16[0x9F59EECA]`; R326 read-only correction of R321's 1-byte watch-width artifact at `[0x3F050]` and `call:d` delay-slot misread, with the 4-byte g4b diagnostic chain reaching `0xAF6B6→0x81960/0x8196A` while clean remains 0)**: A-side closes cmd0x32 bitmap, selector, record source, callback routing, Task 1 gate-to-producer branch, and checksum-valid UART1 frame → `[0x3F0EB]` bit2 → producer-branch static/Oracle closure (R297–R300, R304–R305, R311–R312); B-side closes cmd0x31/0x32 producers, payload, header queue, D87B gate, Task 2 D08F consumer gate and B command-byte ingress DA83→dispatcher routing (R300–R303, R306–R309). Per-round conclusions and report links are in [`results/analysis/README.md`](results/analysis/README.md) and [`docs/progress-log.md`](docs/progress-log.md).
- **P1 §一.3 evidence (R296, 9 PASS)**: closes aux DMA row-table filler `0x1A3C6C..0x1A3CBA` three branches, unique caller and default-off model combo D1–D3; see [`report`](results/analysis/r296_aux_row0_filler_branch_closure.md) and [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md) §1.3.
- **A↔B dual-CPU IPC & protocol**: confirmed as a 1-byte full-duplex SPI shift register; `cmd 0x0D` RX frame contract and B-side producer gates, `cmd 0x0E`/`0x1F` session-restart ring and bit14→Task 2 chain are closed (R257–R264); natural runs still emit no `cmd 0x0D`/`0x0E`/`0x1F`.
- **P2 default-off peripheral models**: FR60 GPIO/EXTINT (PDR/DDR/PFR, EIRR/ENIR/ELVR, pin driver/HS handshake), UART1 non-FIFO RIE RX / FRIIE timeline / CSIO-FBYTE / RXFIFO-OVF, BSM conformance and SER50 bit timing have landed with `_SELFTEST` and default-off zero-change counterexamples; see [`device-env-vars.en.md`](qemu-fr/docs/device-env-vars.en.md).
- **Display & interaction**: 180 real firmware contexts at 640×480 8bpp; Web console + live-cmd menu mapping (71 states / 768 bindings); gallery at [`ui_gallery.html`](results/analysis/ui_gallery.html).
- **Upgrade & storage**: ROM-substitute-free full upgrade chain, fault/power-loss/negative-path/timing profiles and Spansion configuration covered by regressions.
- **Quality & engineering**: `gate_all.sh` **71/71**; `audit_assertions.py` 493 files 0 FAIL; `audit_docs.py` 0 broken links; 2026-12-31 C/Python module splits (e.g. `nikon_d300.c` 5028→1347 lines, `helper.c` 2360→1169 lines) with `fr_src_view.read_source()` keeping legacy probe source anchors working.
- **Historical errata**: `0x31×3` is B's real C01 version `"111"` (R192); A UART1 vec `0x23` fires naturally 7 times on the plain base (R214 erratum to R188/R195); R220's 78 vec `0x19` came from the bridge default synthetic RLT50 period (R221 erratum).

**Documentation split and per-round tidy-up (README must not bloat per round)**: README keeps only overview status, usage instructions and entry points. Active issues and errata live in [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md), per-round progress in [`docs/progress-log.md`](docs/progress-log.md) (older records archived under `docs/archive/`, indexed by [`docs/README.md`](docs/README.md)), and all **479** topic reports in [`results/analysis/README.md`](results/analysis/README.md) (per-round index ranges `round-index-r28-r198.md` through `round-index-r322.md` and the recent-round quick table are maintained by that main index). Every automation round tidies docs per [`docs/DOCUMENTATION_GUIDE.md`](docs/DOCUMENTATION_GUIDE.md) and runs `audit_docs.py` (active docs ≤100 KB, 0 broken links), **without running full `gate_all.sh`**.

## Quick start

### 1. Build (WSL2 / Linux, ext4 recommended)

```bash
sudo apt update
sudo apt install -y build-essential ninja-build pkg-config git \
                    libglib2.0-dev libpixman-1-dev python3-venv

cd qemu-fr
bash tools/wsl_build.sh --clone   # shallow-clones QEMU v8.2.9, injects fr-softmmu and builds with ninja -Werror
bash tools/wsl_smoke.sh           # A-section smoke test
```

> For desktop-free/container builds use `bash tools/wsl_build.sh --headless`. When calling `wsl.exe` from Windows Git Bash, run `export MSYS2_ARG_CONV_EXCL='*' MSYS_NO_PATHCONV=1` first. Manual steps and pitfalls: [qemu-fr/README.md](qemu-fr/README.md), [`BUILD.md`](BUILD.md).

### 2. Launch the interactive Web UI

**Windows one-click**: double-click [start-d300.bat](start-d300.bat) in the repo root (starts a WSL `d300-b` VNC + live-cmd session and opens `http://127.0.0.1:8765/`); `start-d300.bat 2` selects display 2, `start-d300.bat stop` stops sessions.

**Manual launch (two terminals)**:

```bash
# Terminal 1 (WSL): real firmware + VNC + live-cmd control channel
bash qemu-fr/tools/run-ui.sh --op --n 1
# Terminal 2 (Windows or WSL; browser mode does not require Pillow)
python qemu-fr/tools/d300_view.py --op --port 5901
# open http://127.0.0.1:8765/ in a browser
```

- **Menu operation mechanism**: after `playlist`, press `MENU` for the camera menu; `↑/↓` select, `OK`/`▶` enter, `BACK`/`◀`/`MENU` exit. Keys are `SCREEN` pseudo-commands switching real firmware menu contexts and triggering firmware redraw (**not physical key events injected into firmware**; pixels are drawn by firmware). Mappings are in `qemu-fr/tools/op_keymap.json` (71 states / 768 bindings; manual check in [`menu_pdf_check.md`](results/analysis/menu_pdf_check.md)).
- **Camera HUD**: click **Camera HUD**, press `Tab`, or open `?hud=1` for the 30-key camera/lens panel (exposure, EV100, WB, AF, flash, 4 lens presets, etc.); when closed, firmware pixels are unchanged.

### 3. Run acceptance and static audits

```bash
cd qemu-fr
bash tools/parity_run.sh            # A/B golden snapshots 35/35 bit-exact
bash tools/parity_checkpoints.sh    # 13 checkpoint regression
bash tools/parity_mnem.sh           # instruction distribution acceptance (A 45/45, B 55/55)
bash tools/parity_audit.sh          # unmapped-read / unimplemented-instruction audit
bash tools/gate_all.sh              # 71-dimension full acceptance (GATE_JOBS/GATE_INNER_JOBS speed it up)
python3 tools/audit_assertions.py tools   # static audit for tautological probe assertions
python3 tools/audit_docs.py         # broken links / file size / duplicate heading audit
python3 tools/check_upload_rules.py --mode head  # upload rules check (README sync + no local paths)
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
│   ├── target/fr/           # CPU / TCG translation / helpers (module split: fr_live_cmd.c, fr_irq.c) / generated decodetrees
│   ├── hw/fr/               # nikon_d300.c + split modules d300_a_uart/d300_a_frt_be/d300_a_misc_devs/d300_a_rlt50/d300_b_tick48/d300_clk_misc and ui/cam/lcd/expeed/ser50/dual60/disp models
│   ├── configs/             # targets and devices configuration
│   ├── tools/               # build, diff, probe, UI and Web console scripts (see docs/tools-inventory.md)
│   ├── tests/golden/        # Oracle-generated golden snapshots (d300-a / d300-b)
│   └── docs/                # engineering and reverse-engineering docs (incl. device-env-vars.md / tools-inventory.md)
├── emu/                     # legacy prototype / read-only Oracle (fr30.cpu, fr_emu.py, frbox/)
├── data/                    # firmware images and materials (firmware-archive/ holds D300 v1.02–v1.11)
├── docs/                    # cross-stage topics, rules, per-round progress log (progress-log.md) and archives
├── results/                 # 477 topic reports, screen gallery and probe artifacts (analysis/, ptp/, realos/, etc.)
├── start-d300.bat           # Windows one-click launcher
├── KNOWN_ISSUES.md          # known issues and P1/P2 gap list
└── BUILD.md                 # current build entry + early Python-line history
```

## Porting stages and measured status

| Stage | Content | Status |
| --- | --- | --- |
| **1 Skeleton** | `fr-softmmu` target, register model, three decodetrees, `-M d300-a/b` mapping, `-Werror` build | **Done** (zero warnings) |
| **2 Semantics** | Delay slots, CCR, stack switching, EIT and all 168 encodings | **Done**: A 43,445 steps, B 191,519 steps **35/35 bit-exact**; checkpoints **13/13**; instruction distribution A **45/45**, B **55/55**; zero PC-sequence difference |
| **3 Peripherals** | ROM read-only, IRQ injection, scheduler, serial, dual60, CF/IDE + FR30 DMAC, EXPEED, LCD, Flash | **In progress**: main chains have directed regressions (IRQ 12/12, CF/IDE+DMAC 52 items, FAT32 mount 64 items, upgrade chain 12 items, Flash 98 items, key matrix 84 items, etc.); `gate_all.sh` **71/71 all-green (0 SKIP / 0 FAIL)**; full natural closure of higher-level A↔B protocol commands still tracked in P1 |
| **4 Display** | `d300-ui` menu text/help tables + `vram` framebuffer mirroring + Web console + camera HUD | **Done**: 6/6 menu text matches Oracle with 0 diff, 79 help links; `0x1FB206` renders **180 real contexts** as 640×480 8bpp screens |

Performance reference: with `-d` / `trace-insn` off, B-section runs at about **4M steps/sec** (log-writing overhead caused the earlier "3–4M step ceiling").

## Natural boot and common debug properties

### Recommended natural-boot combination (`d300-b`, 18/29 tasks)

```bash
D300_DISPATCH=1 D300_EXPEED_PORTS=1 D300_SER50_IRQ=1 \
D300_DUAL60_DEV=1 D300_DUAL60_STATUS=0x8C \
qemu-system-fr -M d300-b -bios data/B3000111.bin \
  -global fr-cpu.tick-every=10000
```

Within 10M steps, `qemu-fr/tools/probe_natural_boot_18.sh` verifies: `FR-SER50` ch0 receives `0x2000` and reads back `0x6B000034→0x01`, `FR-DUAL60` dual-channel init `+0x100→0x8C`, `FR-DISP` dispatches ≥1100 times (1,133 measured), and 18 tasks active in kernel RAM.

### Common debug properties (without modifying QEMU core)

```bash
-global fr-cpu.dump-at=0x000fe50c        # export 35-field snapshot and exit when reaching this PC
-global fr-cpu.dump-at-step=20000        # stop after N executed instructions
-global fr-cpu.trace-insn=2000           # emit per-instruction "step pc" trace (needs -d/-D log file)
-global fr-cpu.trace-file=/tmp/trace.txt
-global fr-cpu.call-after-step=200000   # call-on-pc fires only after N executed steps
-global fr-cpu.call-seq="0x1A4000:0:0:0:0;0x1A5000:r0:0:0:0"  # multi-step serial calls (; separated)
```

> **All peripheral environment variables (`D300_*`, all default off to keep the 35/35 golden path unchanged)** and the full debug-property reference: [`device-env-vars.en.md`](qemu-fr/docs/device-env-vars.en.md) ([中文](qemu-fr/docs/device-env-vars.md)); complete tool inventory: [`tools-inventory.en.md`](qemu-fr/docs/tools-inventory.en.md).

## Key reverse-engineering findings

### Display subsystem and framebuffer (`0x40040000` / `0x9F3E2B20`)

- **No frame drawn in early boot**: within 10M natural-boot steps the CPU does not write a 640×480 framebuffer to `0x9F3E2B20`. Calling UI entry `0x1FB206` with a real context (180 scanned contexts available) for 12M steps makes firmware write real 640×480 8bpp pixels, which `d300-ui` `vram` mode mirrors live.
- The display controller is initialized by 270 writes / 266 addresses from `0x14C07E` (`+0x14/+0x16` = 640×480); `reglog` requires `-d unimp -D` to emit. See [`display-controller.md`](qemu-fr/docs/display-controller.md).

### CF/IDE controller and FR30 on-chip DMAC (`0x60000000` + `0x0DC0`)

- D300 has only **one CF slot** (`0x60000000`, `0x4000` B, mountable via `D300_CF_IMG`; `0x61000000` is an unwired second MMIO window, always reporting empty slot `+0x100=0x80`); IRQ status `+0x103` W1C, IRQ enable `+0x10A` bit0 (→ vec `0x2C`), ATA taskfile at `+0x2000..+0x200E` (I/O alias `+0x0200`).
- On-chip DMAC channels are at `0x0DC0`/`0x0DE0` (`0x20` B each); completion sets TC `0x2000` + `+0x103` bit5 and requests `vec 0x3C`/`0x3D`. `D300_CF` is off by default.

### Real-device PTP probing (Bootloader boundary)

The device self-reports PTP 1.0 with **44 commands / 13 events / 21 properties** (matching constructor `0x16BC7E`); static table `0x1CADB0` (16 entries) is outside the capability table and stalls on real transport; no memory-read command exists, so Bootloader `0x0–0x3FFFF` cannot be read over USB-PTP. See [`ptp_probe_report.md`](results/ptp/ptp_probe_report.md).

## Documentation index

| Location | What's there | Start here |
| --- | --- | --- |
| [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md) | Current baseline, active P1/P2 gaps and historical errata | §1.1 P1 main chain and open items |
| [`qemu-fr/docs/`](qemu-fr/docs/README.md) | Engineering handover, environment variables, tool inventory and reverse-engineering topics | [`device-env-vars.en.md`](qemu-fr/docs/device-env-vars.en.md) · [`tools-inventory.en.md`](qemu-fr/docs/tools-inventory.en.md) · [`realos-dispatch.md`](qemu-fr/docs/archive/realos-dispatch.md) |
| [`docs/`](docs/README.md) | Cross-stage topics, upload rules and per-round progress log (with `archive/`) | [`progress-log.md`](docs/progress-log.md) · [`cf-fw-update-chain.md`](docs/cf-fw-update-chain.md) · [`UPLOAD_RULES.md`](docs/UPLOAD_RULES.md) (README sync on every upload + no local host paths) |
| [`results/analysis/`](results/analysis/README.md) | **477 topic reports**, topic index + [screen gallery](results/analysis/ui_gallery.html) (243 PNGs) + `artifacts/` | [`results/analysis/README.md`](results/analysis/README.md) |
| [`results/`](results/README.md) / root | Real-device PTP probes and RealOS stats; build and firmware notes | [`BUILD.md`](BUILD.md) · [`data/README.md`](data/README.md) · [`emu/NOTICE.md`](emu/NOTICE.md) |

## Compliance and further reading

- `data/B3000112.bin` is **modified D300 1.12B firmware** (64GB FAT32 patch v3, SHA-256 `5fe04aa17f9cdeb3d7510b97b67414ee6f0a8286d39ce6920778b202860e8d61`); release page: [D300 1.12b - 64GB FAT32 patch v3](https://github.com/Pinksert/D300-64GB-FAT32-analysis/releases/tag/d300-112b-v3); file notes in [data/README.md](data/README.md).
- `data/A3000111.bin` and `data/B3000111.bin` are Nikon firmware images (introduced in commit `8cdb101`, for compatibility analysis only — remove before any external distribution). `data/*.bin` are for local QEMU probes and regression research only; no distribution-license guarantee is provided. `emu/fr30.cpu` and `emu/fr30-opc.c` come from GNU binutils (GPLv3, see [emu/NOTICE.md](emu/NOTICE.md)).
- Further docs: [qemu-fr/README.md](qemu-fr/README.md) (stage 1/2 details) · [`display-controller.md`](qemu-fr/docs/display-controller.md) · [`gate-and-boot-stub.md`](qemu-fr/docs/gate-and-boot-stub.md) · [`d300-open-source-references.md`](docs/d300-open-source-references.md) (curated external open-source references).
