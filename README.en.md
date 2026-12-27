# Nikon D300 Firmware Emulator · QEMU `fr-softmmu`

<p align="center">
  <a href="README.md"><img src="https://img.shields.io/badge/中文-README-lightgrey?style=for-the-badge" alt="中文"></a>
  <a href="README.en.md"><img src="https://img.shields.io/badge/English-current-blue?style=for-the-badge" alt="English"></a>
</p>

> **The only runtime is QEMU 8.2+ `fr-softmmu` (`qemu-system-fr`)**, supporting both Nikon D300 A/B big-endian firmware sections (`-M d300-a` / `-M d300-b`). The early pure-Python implementation `emu/frbox` is kept only as a **read-only Oracle** for generating golden snapshots and verification baselines.

| Area | Status (2026-12-27, Round 65) |
| --- | --- |
| Instructions & semantics | 168/168 encodings covered; A/B golden snapshots **35/35 bit-exact**; checkpoints **13/13**; zero difference in per-instruction PC sequences |
| Firmware upgrade chain | Full chain runs without ROM substitutes (`0x17AC50` → record area written → main upgrade → image rewritten); fault/power-off/negative-path/timing profiles all covered by regression |
| Display & operation | 180 real firmware contexts rendered as 640×480 8bpp screens; Web console + live-cmd menu mapping (71 states / 768 bindings); [screen gallery](results/analysis/ui_gallery.html) |
| Dual-CPU IPC & protocol | A↔B confirmed as a **1-byte full-duplex SPI shift register**; `cmd 0x02` passes naturally on both firmwares (zero synthetic bytes, `D300_A_UART3_TX_ANY_RX=1`); integrated into `d300_ab_bridge.py` as `--spi-duplex` with continuous clocking, B-side TX poll/response and A-side length/check gates dynamically closed |
| Full acceptance | `qemu-fr/tools/gate_all.sh` **71/71 dimensions pass, 0 SKIP, 0 FAIL** (`SPEC=37 PARITY=8 BASELINE=5 STUB=21`); `audit_assertions.py` audits **234 probes: 0 FAIL / 75 existing WARN** |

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

**Latest commit**: Round 50 (2026-12-26) — 1-byte full-duplex SPI shift register alignment and natural `cmd 0x02` pass on both firmwares: `qemu-fr/hw/fr/nikon_d300.c` adds a default-off switch `D300_A_UART3_TX_ANY_RX=1` (incrementally rebuilt), new `probe_r50_spi_duplex.py` (43 PASS / 0 FAIL / 3 INFO), report [`r50_spi_duplex.md`](results/analysis/r50_spi_duplex.md). Closes all three R48/R49 leftovers: A↔B is a **1-byte full-duplex SPI shift register**, `cmd_b + (~cmd_b & 0xFF) == 0xFF` is by protocol design rather than a firmware defect; both `spi_duplex_ff` and `spi_duplex_pure` (zero synthetic bytes) hit A's check gate `0x0AD316`, then zero `0x02` retries and B enters `st=0x07`; negative control `neg_no_any_rx` shows 0 hits without the switch. Verification: `audit_assertions.py` 221 probes 0 FAIL / 75 existing WARN; `gate_all.sh` **71/71 all-green** (`gate_r50.log`).

**Round 53 (2026-12-26)**: corrected the earlier "no local QEMU / toolchain" misjudgment (the WSL Ubuntu check missed **WSL Debian**, which has gcc 14 / ninja / glib and `~/qemu/build-fr/qemu-system-fr` built 2026-12-26 21:50 with `D300_A_UART3_TX_ANY_RX`, source matching the repo); re-ran `probe_r50_spi_duplex.py` on real dual-CPU QEMU (**43 PASS / 0 FAIL / 3 INFO**), then live-ran `--spi-duplex` to expose and fix two `SpiDuplexBridge` timing bugs (`serve_u3` failing to record `sr.xfers` in `spi` phase; `serve_ctr` switching phase at byte 8 before forwarding it to A). Both B firmwares now give `b_count=56 xfers=25 cmd02_windows=2` with MISO `01 00×9 FE` → PASS, closing the R51/R52 dynamic leftover. Report [`r53_spi_duplex_live.md`](results/analysis/r53_spi_duplex_live.md). Previously R52 statically closed the `0x12E6F8` caller / queue-state-machine question (`probe_r52_ipc_queue.py` 24/24 PASS). None of these rounds changed C/H; `gate_all.sh` 71/71 all-green.

**Round 54 (2026-12-26)**: live QEMU byte-stream forensics located the `cmd 0x03+` breakpoint on the A side (`probe_r54_spi_clock.py` 12/12 PASS, report [`r54_spi_clock_advance.md`](results/analysis/r54_spi_clock_advance.md)) — passive mode extended to 30s still emits only 2 complete `cmd 0x02` frames before A stops clocking, while B keeps transmitting and A's timer runs normally; `D300_WATCH` over SDRAM breaks dual-CPU socket timing and is unusable here. `SpiDuplexBridge` gains default-off `watch_a`/`watch_b`/`spi_clock_ms` (post-cmd02 active clocking breaks A's stall via `TX_ANY_RX`, yet A still resends `0x02` with no `0x03`, confirming the trigger is not on the SPI line). Default `--spi-duplex` behavior unchanged; `gate_all.sh` 71/71 all-green.

**Round 55 (2026-12-27)**: statically closed A's command-number state machine (`0x41A5C` bitmap-selected command / `0x41A5D` RX first byte / `0x41A5E` current TX command / command table `0x0E6908` / TX DMA `0x0AD658`), and switched to QEMU's built-in `reglog-on-pc=0x0ACF0C` **non-intrusive register sampling** (replacing R54's timing-breaking `D300_WATCH`) to observe the command number at frame-build time on real dual-CPU QEMU. After active clocking breaks A's stall, `[0x41A5E]` stays pinned at 2 (matching MOSI constantly `0x02` with no `0x03`), tying together R49's length-gate/check-gate retry causality and closing R54's first leftover — `cmd 0x02` resends are the deterministic result of "response not accepted by the length gate → RLT50 retry", not a clock-supply shortage. New `probe_r55_a_cmd_schedule.py` (**28 PASS / 0 FAIL**), report [`r55_a_cmd_schedule.md`](results/analysis/r55_a_cmd_schedule.md). No C/H change; `gate_all.sh` 71/71 all-green.

**Round 56 (2026-12-27)**: statically closed A's `[0x41848]` extension-length chain (26 key instruction words verified one by one: init 2, `count==len` accumulates the current byte, length gate `len+[0x41848]-1`, check gate `0x0AD316`), formalized three frame formats' gate targets, and settled the R49 open question with non-intrusive `reglog-on-pc` forensics on real dual-CPU QEMU — the length-gate mismatch stems from the serial CTR bridge's byte stream having one fewer byte than the full-duplex SPI bridge (missing the Clock 0 collision byte), causing the trailing `FE` to land in the extension-length field (`[0x41848]`→`0x0100`, gate 264 vs actual 10), a bridge-model alignment issue rather than a firmware defect. After the bridge supplies an equivalent 11-byte `00×10 FF` frame, the check gate hits `r0=0xFF`, A's frame-build `[0x41A5E]` moves from `[1,2,2,2,2]` (pinned at 2) to `[1,2,2,0,0]` and stops resending `0x02` — the first time `cmd 0x02` response acceptance and command advance are achieved on the serial bridge. New `probe_r56_len_gate_extension.py` (**23 PASS / 0 FAIL**), report [`r56_len_gate_extension.md`](results/analysis/r56_len_gate_extension.md). No C/H change; `gate_all.sh` 71/71 all-green.

**Round 57 (2026-12-27)**: corrected the `call:d` delay-slot backtracking semantics per QEMU's `trans_callrd` / `fr_jump_to` (a `call:d 0x12E6F8` passes its `r4` from the delay slot), statically closing R52 leftover 2 — "`cmd 0x07`'s `r4=7` enqueue source": among 317 call edges (307 `call:d` + 10 non-delayed), `ldi:8 #0x7, r4` occurs **45 times** (43 delay slots + 2 predecessors); R52's forward 16-byte scan missed the delay slots and misjudged it as "runtime-computed". Live QEMU single-CPU B `reglog-on-pc=0x12E6F8` non-intrusive sampling saw 6 enqueues with r4∈{1,5,7,0xB,0x29,0x45}, all inside the static immediate set; the r4=7 sample (`r8=0x9F58D475`/`r9=0x9F596DEC`/`r0=r8+0x11`) pins S1 (`0x120642+0x120644`, record-status-block change notification). New `probe_r57_cmd07_enqueue.py` (**17 PASS / 0 FAIL**), report [`r57_cmd07_enqueue.md`](results/analysis/r57_cmd07_enqueue.md). No C/H change.

**Round 58 (2026-12-27)**: closed R56's leftover "unify the `0xFF`/`0xFE` response checksum convention between the serial CTR bridge and full-duplex SPI bridge" — extracted a shared checksum-convention API in `d300_ab_bridge.py` (`A_CHECKSUM_TARGET=0xFF`, `b_complement`, `ipc_checksum_identity`, `build_ipc_response_frame`, `verify_ipc_response_frame`); the full-duplex SPI bridge `SpiDuplexShiftRegister` gains frame construction/verification/observation (`--spi-selftest` 12→**20/20**, `SpiDuplexBridge.run()` returns `checksum_frames`, `--spi-duplex` adds an observation line with default behavior unchanged). The two bridges differ only in collision byte X (SPI `01 00×9 FE`, CTR rewrite `00×10 FF`) and both satisfy "11-byte `X 00×9 Y`, `frame[9]==0`, `X+Y==0xFF`"; live QEMU `reglog-on-pc=0x0AD316` forensics shows both hit the same A-side check gate `r0=0xFF/r1=0x0A/r9=0x4184C/r10=0x41A63/r11=0x41848/r12=0x41844`, differing only in trailing byte `r4` (`0xFE`/`0xFF`). New `probe_r58_checksum_unify.py` (**20 PASS / 0 FAIL**), report [`r58_checksum_unify.md`](results/analysis/r58_checksum_unify.md). No C/H change; default `--smoke-secs` path untouched.

**Round 59 (2026-12-27)**: closed A's `cmd 0x03+` response-chain advance condition — statically closed Task8 entry `0x0ACC32`'s four-call round (`0x0ACDC0` bitmap command select → `0x0ACE4A` frame send/RX → `0x0ACEAC` command load → `0x0ACEF2` TX frame build; 29 key instruction words verified one by one), confirming `[0x41A5E]` load priority `[0x41A5C]` (bitmap `0x3F8C6`) > `[0x41A5D]` (=RX buffer `[0x41952]` first byte, sole writer `0x0ACE90`) > `0`, with `0x0ACEE6` as a `bra:d` delay slot; live dual-CPU `reglog-on-pc` forensics shows natural `[0x41A5D]∈{0,1}`, `[0x41A5C]∈{0,2}`, `[0x41A5E]=[1,2,2,1,1]`, none equal to 3, MOSI always `cmd 0x02`, while counterfactual `a_rx_first_override=0x03` loads `[0x41A5D]`/`[0x41A5E]` with exactly `0x3` (proving the load chain is governed by the RX first byte and A's scheduler is sound; that first byte also carries the c01 negotiation role, so the natural chain can never yield 3). New `probe_r59_cmd03_advance.py` (**16 PASS / 0 FAIL**), report [`r59_cmd03_advance.md`](results/analysis/r59_cmd03_advance.md). No C/H change; default path untouched.

**Round 60 (2026-12-27)**: timing separation untangled R59's "response first byte=3 coupled with c01 negotiation" — c01's 8 bytes `01 03 31 31 31 68 00 00` and the spi response frame `01 00×9 FE` belong to distinct phases; `SpiDuplexBridge` adds a default-`None` `a_rx_response_first_override`, remapping `0x01→X'` / `0xFE→~X'` in pairs only during `phase==spi` to keep R58's unified convention (11 bytes, `frame[9]==0`, `X'+Y'==0xFF`). On real dual-CPU QEMU with `X'=0x03` (`03 00×9 FC`), c01 negotiation is unchanged, cmd 0x02 windows `[0,14]` survive, `0x0AD316` hits `r0=0xFF`, and `[0x41A5D]`/`[0x41A5E]` load exactly `3` (contrast R59's c01 rewrite → `windows=[]`); the boundary MOSI still sends `cmd 0x02`. Also converged the A Task8 / B tid8 natural external-event-source gap (R22/R23/R25/R31/R45). New `probe_r60_response_first_byte.py` (**16 PASS / 0 FAIL**), report [`r60_response_first_byte.md`](results/analysis/r60_response_first_byte.md). No C/H change; default path untouched.

**Round 61 (2026-12-27)**: closed R60's leftover "`[0x41A5E]=3` → MOSI sends `cmd 0x03`" — 32 key instruction words verified one by one plus live dual-CPU `reglog-on-pc` prove MOSI's first byte and `[0x41A5E]` belong to **two independent state chains**: (A) command-byte chain `[0x41A5F]` retry latch (`0x0ACD88`←`[0x41A5C]`) or bitmap `0x3F8C6` × command table `0x0E6908` scan (`0x0ACE1C`) → `[0x41A5C]` → `0x0ACE3E..0x0ACE44` sole writer of `[0x4184E]` → `0x0ACE7C` → `0x0AD64E dmovh #150` (direct page `0x96` UART3 TX DR); (B) frame-metadata chain `[0x41A5D]` → `[0x41A5E]` → `0x0ACEF2` writes `[0x4184F]`/`[0x41844]`, never `[0x4184E]+0`. R60's counterfactual loads `[0x41A5E]=[1,2,2,3,3]`, yet `[0x4184E]` is `[0,2,2,0,0,0]` in both natural and counterfactual, `0x0AD658` r13 still starts `02 06`, and MOSI constantly emits the `cmd 0x02` frame; `nikon_d300.c`'s TX re-arm condition governs timing only, not the command number. New `probe_r61_tx_rearm.py` (**22 PASS / 0 FAIL**), report [`r61_tx_rearm.md`](results/analysis/r61_tx_rearm.md). No C/H change; default path untouched.

**Round 62 (2026-12-27)**: moved the frame remapping from the Python bridge into `nikon_d300.c` (default-off `D300_A_IPC_RESP_FIRST`, 1..255): `d300_a_uart_ipc_remap()` on A UART3 RX passes the 8-byte c01 negotiation through unchanged, then byte-wise reproduces R60's `0x01→X'` / `0xFE→~X'` remapping (keeping `frame[9]==0`, `X'+Y'==0xFF`); `0x03` loads `[0x41A5E]=[1,2,2,3,3]`, default-off path untouched byte-for-byte. Localized the upstream trigger for `[0x41A5C]=3` to bitmap `0x3F8C6` bit3 set `0x09DF96 borl #8` (condition `[0x41A82]!=[0x3F916]`) or `[0x41A5F]` retry latch `0x0ACD88` (r0=2); all three chains converge on mirror region `0x41A70..0x41A82` with no natural hardware writer. New `probe_r62_c_frame_remap.py` (**15 PASS / 0 FAIL**), report [`r62_c_frame_remap.md`](results/analysis/r62_c_frame_remap.md). Full `gate_all.sh` **71/71 green**.

**Round 63 (2026-12-27)**: live dual-CPU forensics falsified R62's static attribution of `0x09DF96 borl #8` as the natural upstream of `[0x41A5C]=3` — `0x09DF8E` (cmp) and `0x09DF96` (bit3 set) both had **0 hits**, and the `0x09DD..0x09DF` sync function family never ran during the cmd 0x02 exchange; the actual bitmap set was Task1's startup chain `0x08160C call:d r12 → 0x09DB48 → 0x09DB90 borl #4` (bit2) plus `0x0ACD88` latch r0=2, so the gap is deeper: the bit3-setting function family is never called. Measured C-side `D300_A_IPC_RESP_FIRST=0x03` works on the SPI bridge but not the CTR bridge (leading 00 + double-FE frame phase), so the two bridges should not be forcibly unified. New `probe_r63_bitmap_caller.py` (**12 PASS / 0 FAIL**), report [`r63_bitmap_caller.md`](results/analysis/r63_bitmap_caller.md); added an erratum note atop R62's report. No C/H change.

**Round 64 (2026-12-27)**: C-side frame-remap observability + CLI integration — `nikon_d300.c` `D300AUart` gains default-off `ipc_resp_log`/`ipc_resp_frames`, counting one frame on trailing `0xFE→~X'` and printing `IPC-REMAP frame#N 0x01->X' 0xFE->~X' (X'+Y'=0xFF)` only when `D300_A_IPC_RESP_LOG=1`, so verifying the C-side remap no longer needs intrusive `reglog-on-pc`; `d300_ab_bridge.py` adds `--spi-response-first=0xNN` / `--spi-response-log` to pass through the C-side knobs (appending an `A/B IPC-REMAP` line to `--spi-duplex`), default `None/False` untouched. A 25s long-window recheck of R63: `0x09DF8E`/`0x09DF96` still 0 hits and `0x09DB90` still 1 hit, confirming the never-called bit3-setting family holds over time. New `probe_r64_ipc_remap_log.py` (**10 PASS / 0 FAIL**), report [`r64_ipc_remap_log.md`](results/analysis/r64_ipc_remap_log.md). C/H changed; default path untouched.

**Round 65 (2026-12-27)**: statically closed the full chain `[0x3F8C6]` bit3 → `[0x41A5C]=3` → `[0x4184E]=3` → MOSI `cmd 0x03` (41 key instruction words verified one by one), and proved the bit3 setter `0x09DF96` has a single static entry from Task1's startup chain `0x0816E2 ldi:20 #0x9DC94,r12` + `0x0816E6 call:d r12` (delay slot `r4=1` bypasses the 19-field compare chain). Live dual-CPU forensics pinned the first stall at `0x081622 svc 0xD2 = wai_flg(flgid=4, waiptn=0x2000, mode=2)`: natural hits `0x081604`/`0x08160C`/`0x081610`/`0x081614`/`0x081622` once each and `0x081624` 0 times, with downstream `0x0816E2`/`0x09DC94`/`0x09DEAE`/`0x09DF96` all 0 hits; A firmware has exactly 7 `set_flg(4,0x2000)` sites, all in `0x0A6A..0x0A91` (Task6/Task7 module, 0 natural hits). A real-`sys_set_flg` counterfactual confirms that gate can be released but is insufficient alone to drive the whole chain, converging the gap onto A's flag4 peripheral event model (same root as R6/R7). New `probe_r65_task1_flag4_bit3.py` (**20 PASS / 0 FAIL**), report [`r65_task1_flag4_bit3.md`](results/analysis/r65_task1_flag4_bit3.md). No C/H change, default path untouched.

Open issues and next-round candidates follow [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md) (organized 2026-12-27; per-round addenda in [`docs/archive/known-issues-round-log-r18-r65.md`](docs/archive/known-issues-round-log-r18-r65.md)); the main line has advanced from "locating the dual-CPU IPC break" to "live QEMU review of firmware behavior after protocol closure" (the upstream trigger to set `[0x41A5C]=3` converges onto natural modeling of A's flag4 peripheral event source, moving the frame remapping into B's protocol stack / bridge frame model, and the external-event-source gap in A Task8 / B tid8 natural trigger chains). **The complete Round 2–65 log is in [`docs/progress-log.md`](docs/progress-log.md)**.

## Quick start

### 1. Build (WSL2 / Linux, ext4 recommended)

```bash
sudo apt update
sudo apt install -y build-essential ninja-build pkg-config git \
                    libglib2.0-dev libpixman-1-dev python3-venv

cd qemu-fr
bash tools/wsl_build.sh --clone   # shallow-clones v8.2.0 when ~/qemu is missing, injects target and builds with ninja -Werror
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
D300-emulator-analysis/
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
├── results/                 # 227 topic reports, screen gallery and probe artifacts (analysis/, ptp/, realos/, etc.)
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
~/qemu/build-fr/qemu-system-fr -M d300-b -bios data/B3000111.bin \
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
| [`docs/`](docs/README.md) | Stage docs, upgrade-chain archive and [`progress-log.md`](docs/progress-log.md) (complete Round 2–50 log) | [`cf-fw-update-chain.md`](docs/cf-fw-update-chain.md) · [`ghidra-reconstruction.md`](docs/ghidra-reconstruction.md) (Ghidra 11.3.2 reconstruction map in `D:\Documents\Workbuddy\gh\` outside the repo: FR base `0x80000`/`0x40000`, 11 persistent projects, function tables vs emulator anchors) |
| [`results/analysis/`](results/analysis/README.md) | **227 topic reports** + [screen gallery](results/analysis/ui_gallery.html) (180 real firmware screens, trilingual) + `screens/` (243 PNG) + `artifacts/` | [`results/analysis/README.md`](results/analysis/README.md) topic index |
| [`results/`](results/README.md) | Real-device PTP probes, RealOS active stats, archived `frbox/` | [`results/README.md`](results/README.md) |
| Repository root | [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md) open issues · [`BUILD.md`](BUILD.md) build entry + history · [`data/README.md`](data/README.md) firmware notes · [`emu/NOTICE.md`](emu/NOTICE.md) license | — |

## Compliance and further reading

- `data/B3000112.bin` is **modified D300 1.12B firmware** (64GB FAT32 patch v3, SHA-256 `5fe04aa17f9cdeb3d7510b97b67414ee6f0a8286d39ce6920778b202860e8d61`); release and download at **[D300 1.12b - 64GB FAT32 patch v3 (B3000112)](https://github.com/Pinksert/D300-64GB-FAT32-analysis/releases/tag/d300-112b-v3)**; file notes in [data/README.md](data/README.md).
- `data/A3000111.bin` and `data/B3000111.bin` are Nikon firmware images (already present in repository history, commit 8cdb101), used only for compatibility analysis; remove them before any external distribution. `emu/fr30.cpu` and `emu/fr30-opc.c` come from GNU binutils (GPLv3, see [emu/NOTICE.md](emu/NOTICE.md)). `data/*.bin` (including modified `B3000112`) are only for local QEMU probes and regression research; no distribution-license guarantee is provided, and compliance is the user's responsibility.
- Further docs: [qemu-fr/README.md](qemu-fr/README.md) (stage 1/2 engineering details) · [qemu-fr/docs/README.md](qemu-fr/docs/README.md) (engineering topic index) · [display-controller.md](qemu-fr/docs/display-controller.md) · [gate-and-boot-stub.md](qemu-fr/docs/gate-and-boot-stub.md) · [progress-log.md](docs/progress-log.md) · [KNOWN_ISSUES.md](KNOWN_ISSUES.md) · [BUILD.md](BUILD.md).
