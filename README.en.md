# Nikon D300 Firmware Emulator · QEMU `fr-softmmu`

<p align="center">
  <a href="README.md"><img src="https://img.shields.io/badge/中文-README-lightgrey?style=for-the-badge" alt="中文"></a>
  <a href="README.en.md"><img src="https://img.shields.io/badge/English-current-blue?style=for-the-badge" alt="English"></a>
</p>

> **The only runtime is QEMU 8.2+ `fr-softmmu` (`qemu-system-fr`)**, supporting both Nikon D300 A/B big-endian firmware sections (`-M d300-a` / `-M d300-b`). The early pure-Python implementation `emu/frbox` is kept only as a **read-only Oracle** for generating golden snapshots and verification baselines.

| Area | Status (2026-12-29, Round 122) |
| --- | --- |
| Instructions & semantics | 168/168 encodings covered; A/B golden snapshots **35/35 bit-exact**; checkpoints **13/13**; zero difference in per-instruction PC sequences |
| Firmware upgrade chain | Full chain runs without ROM substitutes (`0x17AC50` → record area written → main upgrade → image rewritten); fault/power-off/negative-path/timing profiles all covered by regression |
| Display & operation | 180 real firmware contexts rendered as 640×480 8bpp screens; Web console + live-cmd menu mapping (71 states / 768 bindings); [screen gallery](results/analysis/ui_gallery.html) |
| Dual-CPU IPC & protocol | A↔B confirmed as a **1-byte full-duplex SPI shift register**; `cmd 0x02` passes naturally on both firmwares (zero synthetic bytes, `D300_A_UART3_TX_ANY_RX=1`); integrated into `d300_ab_bridge.py` as `--spi-duplex` with continuous clocking, B-side TX poll/response and A-side length/check gates dynamically closed |
| Full acceptance | `qemu-fr/tools/gate_all.sh` **71/71 dimensions pass, 0 SKIP, 0 FAIL** (`SPEC=37 PARITY=8 BASELINE=5 STUB=21`); `audit_assertions.py` audits **286 probes: 0 FAIL / 75 existing WARN** |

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

**Latest commit**: Round 122 (2026-12-29) — per KNOWN_ISSUES.md §1 P1, added a default-off CPU-side **non-perturbing store watch** (`qemu-fr/target/fr/`: `cpu.h`/`cpu.c` add `fr-cpu.stw-addr`/`stw-len`/`stw-max`; `helper.h`/`helper.c` add `HELPER(fr_storewatch)` (uint32-safe range check + `address_space_ldub` big-endian old value + `stw-max` cap); `insns-impl.c` funnels all 16 store-form sites into `fr_do_store` (only when `stw_len != 0` is a helper emitted before `qemu_st`; zero TCG instructions by default, byte-identical default path); `translate.c` `fr_needs_exact_insn` includes `stw_len != 0`; no MMIO region, no TB splitting, so unlike `D300_WATCH` it does not perturb the A-side flow (pure-default 35 s: `phase=spi`/`b_count=65`)). Pure-default 35 s pinned the 7 stores into `0x46630..0x4663F`: `0x08C48A enter #3`→`[0x4663C]=0` (sets `r14=0x4663C`), **`0x08C492 sth`→`[0x46636]=0x8082` (the writer of `[0x46636]=0x80`, the very byte tested by `0x08C5C6 btsth #0x8,[r14-6]`)**, `0x08E134`→`[0x46630]=2`, `0x0988E0`→`[0x46630]=0x8C5D0`, `0x0FE77A stm1`×3→`[0x46630]=0x4663C`; the only write covering `0x46636` is that single one and nothing clears it until 35 s end — **corrects Round 120's “bit7 of `[0x46636]` is no longer 1 afterwards”** (the gate is evaluated once because Task5 entry `0x08C486` executes only once; the area is Task5's stack frame/local area); `stw 0x3F8D0 len 4` yields 3 stores (`0x080518` size=4 `0→0` + `0x0AD0CA` size=1 `00→02`, `02→06`, bit5 still not set), cross-checking Round 121 `D300_WATCH`; negative control `0x10000000` yields 0. `probe_r122_storewatch.py` **10 PASS/0 FAIL**, report [`r122_storewatch.md`](results/analysis/r122_storewatch.md). Previous Round 121 (2026-12-29) — per KNOWN_ISSUES.md §1 P1, fixed the `D300_WATCH` read-through defect in the watch facility (`qemu-fr/hw/fr/d300_watch.c/.h`: before covering the range, `memory_region_find` obtains the backing RAM host pointer; reset does `memcpy(shadow, backing)`, writes sync back to `backing`, read log `fflush`; the window is only created when `D300_WATCH` is set, default path byte-exact unchanged, no new env vars, no fabricated upstream events), plus watch-window perturbation forensics: a `0x3F8D0` window does not perturb the dual-CPU flow in pure default 35 s (`phase=spi`/`b_count=65`), with 6 W lines = boot BSS clear loop `0x080518` (same-value `00→00`, clearing `[0x3F000, 0x4592C)`) + two set-bit helper `0x0AD0CA` writes `0x00→0x02`, `0x02→0x06` (bit5 not set), and 13 R lines (gates `0x0A175C`/`0x0A179E` read `0x00`, post-set read returns `0x02`); whereas a `0x46634` window stalls the 15 s dual-CPU run at `c01`/`b_count=1`/0 W, and standalone `d300-a` 2 s `-d in_asm` goes 671→26173 TBs with `0xfc018` gone — **withdrawing Round 120's "`0x46636` zero writes in 35 s" evidence**; pure-default windowless read-only `logw` sampling confirms `[0x46634]=0x00008082`, `[0x3F8D0]=0x02000000`. `probe_r121_watch_through.py` **11 PASS/0 FAIL**, report [`r121_watch_through.md`](results/analysis/r121_watch_through.md). Previous Round 120 (2026-12-29) — per KNOWN_ISSUES.md §1 P1, following Round 119's G1-upstream gap (`0x0988E0→0x0A156C`), this round uses the independent third-party implementation `FrInstructionSet.java` from `nikon-firmware-tools` (file commit `d15a443`) as a semantics oracle and pins Task5 entry `0x08C486`'s dispatch chain to the memory-byte-bit reading (no C/H change, no new env vars, byte-exact default-off, no fabricated upstream events): Java oracle / `emu/fr_emu.py` / QEMU `insns-impl.c` agree on 8 four-bit-immediate bit ops (`BANDL/BANDH/BTSTL/BTSTH/BORL/BORH/BEORL/BEORH`) — 128 mask cases, 8192 btst N/Z cases, 24576 write-back cases — and all three read the **memory byte at @Ri**; statically `0x08C486` dispatches on `[r14-6]` via `mov r14,r0; add2 #-6,r0; btst*` (bit7→`0x0988E0`, bit6→`0x0A4848`, bit5→`0x091576`, bit4→`0x08ED70`, bit3→`0x091F32`, bit2→`0x0AC930`, bit1→`0x09DAAA`); pure-default 35 s dynamics: `0x08C486` entry `r4=0x00008082`/`r14=0`, at gate `0x08C5C6` `r14=0x0004663C`, `r0=r14-6=0x46636` and **`[0x46636]=0x80`** (bit7=1 → memory-mode gate true, `beq` not taken, falls into `0x08C5CA` calling `0x0988E0`), and `0x0988E0` (`r12=0x000988E0`) / `0x0A156C` are naturally hit in pure default — correcting Round 117–119's gate-false / no-second-entry reading; the remaining gap narrows to '`0x0A156C` ran before `[0x3F8D0].bit5` was set, and afterwards `[0x46636]` bit7 is no longer 1'. `probe_r120_task5_dispatch_oracle.py` **12 PASS/0 FAIL**, report [`r120_task5_dispatch_oracle.md`](results/analysis/r120_task5_dispatch_oracle.md). Previous Round 119 (2026-12-28) — per KNOWN_ISSUES.md §1 P1, following Round 118's census, read-only D300_WATCH write tracing plus fr-cpu.reglog-on-pc/dumpmem-on-pc correct that conclusion (no C/H change, no new env vars, byte-exact default-off, no fabricated upstream events): [0x3F8D0] is a firmware-maintained event bitmap whose setter is helper 0x0AD0B0 (idx==0 no-op; byte=0x3F8D0+(idx>>3), mask=1<<(idx&7), orb; sole call site 0x0AD0A6 inside 0x0AD030, whose sole caller is 0x0ACC90 in the Task8 dispatch section), clear helper 0x0AD0CE uses base 0x3F8DA; pure replay of [1,2,7,5,11]→0x3F8D0=0xA6/0x3F8DB=0x08 and 1<<5==btsth #0x2 mask 0x20 cross-check; dynamically, within one run gate 0x0A1798 hits once before the first non-zero [0x3F8D0] write, the write sequence 0x02→0x06→0x86→0xA6 all comes from pc=0x0AD0CA (bit5 is in fact set naturally by firmware), [0x3F943] has no post-boot write, the source block [0x41A9A..] is all zero at gate time and only filled later by pc=0x0AD716 with 11 00 20 00 81 00 39 90 ([0x41AAF]=0x00, >>6!=3), 0x08C486 (Task5 entry, task table 0xFE074)/0x0988E0 hit once each, G1-after 0x081624 0 and no cmd 0x03/0x2C; the gap narrows to single evaluation of the mode-init chain plus late source fill with [0x41AAF]=0x00. probe_r119_event_bitmap_bit5.py **16 PASS/0 FAIL**, report [r119_event_bitmap_bit5.md](results/analysis/r119_event_bitmap_bit5.md). Previous Round 118 (2026-12-28) — per KNOWN_ISSUES.md §1 P1, following Round 117 with an FR80 bit-mask semantics correction and `[0x3F8D0]` writer census (no C/H change, no new env vars, byte-exact default-off, no fabricated upstream events): verified in `emu/fr_emu.py:556-578` that FR80 `btstl/btsth/borl/borh/bandl/bandh` immediates are 4-bit **masks** (`h` suffix shifted left 4), so `0x0A179E btsth #0x2,[0x3F8D0]` tests `0x20` (**bit5, correcting Round 117's bit2**) and `0x0A175C btstl #0x2` tests `0x02` (bit1); Round 117's causal chain is unchanged; `[0x3F8D0]` has **0 setting writers** across all 7 refs (no `borl/borh`, no `st*` to `[0x3F8D0..0x3F8D3]`), only 3 clearing (0xFD/0xDF/0x7F) and 3 test ops, so bit5 has no runtime setting path and can only come from boot-time RAM init/DMA; dynamically `0x09898C→0x0A156C→0x0A1758`/`0x0A1798` each hit once, `logw [0x3F8D0]=0x02000000`, `0x0A1794` clear-bit1 path 0, `dumpmem [0x3F943]=0x00`, G1-after `0x081624` still 0 with no cmd `0x03/0x2C`, G2 upstream `0x082618` 1, dequeue 6, and `evtat` injection releases G1 with cmd `0x03/0x2C`. `probe_r118_bit5_mask_semantics.py` **10 PASS / 0 FAIL**, report [`r118_bit5_mask_semantics.md`](results/analysis/r118_bit5_mask_semantics.md). Prior rounds: Round 117 (2026-12-28) — per KNOWN_ISSUES.md §1 P1, following Round 116's gap (`[0x3F943]>>6==3` state gate not releasing), closed the G1 upstream chain down to the bit level (no C/H change, no new env vars, byte-exact default-off, no fabricated upstream events): statically verified `[0x3F943]` 45 refs / 33 `ldub` reads / 22 `>>6` gates (`{3:17,2:4,1:1}`), its sole byte writer capable of setting the high 2 bits `0x0A18AE` inside the 29-byte RAM copy chain `0x0A17A8..` (i=21 `[0x41AAF]→[0x3F943]`), gated by `0x0A179E btsth #0x2,[0x3F8D0]` inside `0x0A1798`; under pure-natural scheme B the existing read-only `dumpmem-on-pc` dump proves **`[0x3F8D0]=0x02` (bit2=0), `[0x3F943]=0x00` (`>>6=0`)**, with `0x0A1798`/`0x0A179E` each naturally hit once while chain entry/writer/`>>6` gate all 0, G1-after `0x081624` still 0 and no MOSI cmd `0x03/0x2C`; G2 upstream `0x082618` 1, B→A dequeue 6, and `evtat` injection releases G1 with cmd `0x03/0x2C` — full causal chain `[0x3F8D0].bit2=0` → bypass copy chain → `[0x3F943]=0x00` → 22 gates unsatisfied → 7 `set_flg(4,0x2000)` all 0 → G1 blocked. `probe_r117_mode_gate_bit2.py` **10 PASS / 0 FAIL**, report [`r117_mode_gate_bit2.md`](results/analysis/r117_mode_gate_bit2.md). Prior rounds: Round 116 (2026-12-28) — per KNOWN_ISSUES.md §1 P1, following Round 115's sole gap (G1 `wai_flg(4,0x2000)` natural event source), narrowed the gap from "7 `set_flg(4,0x2000)` sites naturally 0-hit" to instruction/RAM gate level (no C/H change, no new env vars, byte-exact default-off, no fabricated upstream events): statically verified the 7 sites' `ldi`/`int #0x40` trigger PCs (`0x0A6AFC`/`0x0A6BBE`/`0x0A6CAA`/`0x0A6CDC`/`0x0A7400`/`0x0A8EB8`/`0x0A9170`), the Task6/Task7 module's three entries, and RAM state gates `[0x3F943]>>6==3`, `[0x3F92F].bit1`+`[0x41A9B].bit1`; under pure-natural scheme B all 7 int trigger PCs are **0-hit**, yet module entries `0x0A6088`/`0x0A62D8` are **naturally hit once each** while state gates `0x0A61F8`/`0x0A6204` remain **0-hit** — so the gap is not "module unscheduled" but "RAM state gate not releasing into the 7 sites"; G2 upstream `0x082618` baseline naturally hit once, B→A dequeue 6, MISO `0x05`/`0x07`, and `evtat 4:0x2000+9:0x1000` injection releases G1 with cmd `0x03`/`0x2C`. `probe_r116_g1_flag4_sources.py` **9 PASS / 0 FAIL**, report [`r116_g1_flag4_sources.md`](results/analysis/r116_g1_flag4_sources.md). Prior rounds: Round 115 (2026-12-28) — per KNOWN_ISSUES.md §1 P1, following Round 114 response consumption, removed `evtat` injection for a pure-natural scheme B check (no C/H change, byte-exact default-off, no fabricated upstream events): G2 upstream `0x082618` (`set_flg(9,0x1000)` path 2) is **naturally hit once by firmware code** (`r4=9`/`r5=0x1000`), with B→A dequeue 6, MISO cmd 0x05/0x07, and `0x0AD316` check-point hit 4 times; however G1 gate `0x081624` (`wai_flg(4,0x2000)`), G2 gate `0x081656`, and bit3 `0x09DF96` are all 0, with no MOSI cmd 0x03/0x2C — restoring `evtat 4:0x2000+9:0x1000` releases G1 and yields cmd 0x03/0x2C, proving the sole natural gap is the G1 flag4 `0x2000` event source. `probe_r115_natural_g2.py` **10 PASS / 0 FAIL**, report [`r115_natural_g2.md`](results/analysis/r115_natural_g2.md). Prior rounds: Round 114 (2026-12-28) — per KNOWN_ISSUES.md §1 P1, following Round 113 scheme B dequeue breakthrough, verified A-side natural consumption of the B→A response loop (no C/H change, byte-exact default-off, no fabricated upstream events): overlaying A-side default-off `D300_A_UART3_FRAME`+`D300_A_UART3_RXGATE` diagnostics on a three-way real dual-CPU comparison — scheme B is the only case combining B→A dequeue (6) with the highest A-side length-gate passes (`len_pass=16`) and `0x0AD316` check-point hits (12); A-side `IPC3-RXGATE` 363 lines / `IPC3-FRAME` 353 lines, with a passing contract frame `01 00×9 FE` (`01+FE=0xFF`); honest boundary: `gate=1` also appears once in base (not scheme-B-exclusive), A-side 18 reset clusters still come from the RLT50 timeout arm, and Task1/Task6 full-chain natural convergence stays open. `probe_r114_response_consumption.py` **8 PASS / 0 FAIL**, report [`r114_response_consumption.md`](results/analysis/r114_response_consumption.md). Prior rounds: Round 113 (2026-12-28) — per KNOWN_ISSUES.md §1 P1, corrected a multi-round observational false-negative and confirmed the B→A response loop is naturally connected (no C/H change, byte-exact default-off, no fabricated upstream events): Rounds 108–112 counted dequeues via `re.findall(r"0x12E6A2", b_log)`, but plain `-d unimp` logs do not print per-instruction addresses, so it was always 0; using exact PC sampling `fr-cpu.reglog-on-pc=0x12E6A2`, scheme B shows `0x12E6A2` and `0x124F7A` (`list_unlink` entry) each naturally hit **6 times**, matching the 6 `0x12E6F8` enqueues (base/scheme A = 0); B CTR5C emits full response frames `0x0B`/`0x05` + complement `0xEF`, MISO carries `0x0B/0xEF/0x05` and C01 payload `01 03 31 31 31 68`, A-side `vec=0x24` RX IRQ fires 363 times; also refined Round 112 timing (enqueue set steps≈190k vs dequeue gate steps≈13e9+, last 6 slot addresses match one-to-one). `probe_r113_exact_unlink.py` **11 PASS / 0 FAIL**, report [`r113_exact_unlink.md`](results/analysis/r113_exact_unlink.md). Prior rounds: Round 112 (2026-12-28) — per KNOWN_ISSUES.md §1 P1, pinned the two open questions from Round 111 scheme B to instruction/RAM level (byte-exact default-off zero change, no fabricated upstream events): (1) A-CPU UART3 reset cluster `wr 0x00092=0x91/0x90`+`wr 0x00090=0x82` (18 clusters / 54 lines) is triggered by firmware's own `vec=0x3F` dispatcher (18/18 clusters have a dispatcher within 6 preceding lines), preceded by `vec=0x24` RX IRQ `cnt=5->1` chain and RLT50 500ms timeout arm `arm vec=0x19` (~393); write sites `0x0AD5F8..0x0AD660` and symmetric copy `0x0F3172/0x0FB172`; (2) B-CPU dequeue consumer `0x12E674` is naturally called 13 times, gate `0x12E69A btsth #0x8,[r8+9]` tests bit8 of slot `r8=0x9F58D508+[0x9F58DA82]*12`, all 13 read 0 and take `0x12E69C beq` skipping `0x12E6A2` (`list_unlink`) — root cause: 7 of the requested cmds (`0x02/0x04/0x18/0x03/0x11/0x15/0x2C`) were never enqueued by `0x12E6F8`, bit8 is only set by `0x12E72E borh #0x8` for 6 B-generated cmds; `probe_r112_reset_and_dequeue.py` **14 PASS / 0 FAIL**, report [`r112_reset_and_dequeue.md`](results/analysis/r112_reset_and_dequeue.md). Prior rounds: Round 111 (2026-12-28) — per KNOWN_ISSUES.md §1 P1 "A↔B real IPC", following Round 110 scheme A (FIFO), landed user-proposed **scheme B**: `d300_ctr5c.c` adds default-off `D300_CTR5C_TX_IRQ_SPI_GATE=1` + `tx_bytes_sent` counter (the first 8 c01 bytes still use self-clock; once `tx_bytes_sent>=8` self-clock stops and B's vec `0x1B` is driven beat-by-beat by A's SPI RX bytes), `d300_ab_bridge.py` adds `b_tx_irq_spi_gate=False`, default-off zero change; `-Werror` clean. `probe_r111_tx_irq_spi_gate.py` **11 PASS/0 FAIL**: four-way real dual-CPU test (G1+G2 + `D300_A_UART3_TX_ZERO_ACK=1`) — scheme B preserves both MOSI `cmd 0x03`/`0x2C` and the full MISO B→A cmd 0x01 payload `01 03 31 31 31 68 00 00`, `xfers` 149→355 (scheme A loses cmd 0x03/0x2C), but A-CPU resets rise to 54 and `0x12E6A2` dequeue stays 0 in all four (no natural link claim), report [`r111_tx_irq_spi_gate.md`](results/analysis/r111_tx_irq_spi_gate.md). Prior rounds: Round 110 (scheme A default-off `miso_fifo` lightweight FIFO, `probe_r110_miso_fifo.py` 12 PASS, see [`r110_miso_fifo.md`](results/analysis/r110_miso_fifo.md)), Round 106–109 (B-CPU IPC dispatch/enqueue forensics + `D300_A_UART3_TX_ZERO_ACK` knob, see [`r106_r109_b_ipc_probe.md`](results/analysis/r106_r109_b_ipc_probe.md)), Main line: A↔B is confirmed to be a 1-byte full-duplex SPI shift register with `cmd 0x02` passing naturally on both firmwares; `cmd 0x03+` advance converges onto natural `[0x41A5E]` progression to cmd5/cmd7, Task8 activation, and the external-event-source gap in A Task8 / B tid8; P2 peripheral timing is being hardened against FR60/FR80-manual specs (real-device Φ unmeasured, autonomous bit-level waveform timing engine and silicon-level voltage/edge measurement still open). **Mandatory upload rules (hard-coded)**: (1) every upload must update this README's "Current status" section; (2) no local host paths anywhere in the repo. Run `check_upload_rules.py` to PASS before submitting (see [`UPLOAD_RULES.md`](docs/UPLOAD_RULES.md)). Full gate stays 71/71 green; per convention ordinary rounds do not run the full `gate_all.sh`. [`qemu-fr/tools/clean_gate_cache.sh`](qemu-fr/tools/clean_gate_cache.sh) cleans runtime caches after each full gate; the scheduled task no longer includes the full gate step.

**Documentation split (README must not bloat per round)**: this file keeps only the current status and entry points, with no per-round long paragraphs; active issues and verification boundaries are in [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md), the Round 2–122 per-round log is in [`docs/progress-log.md`](docs/progress-log.md), and per-round forensic details are in [`docs/archive/known-issues-round-log-r18-r65.md`](docs/archive/known-issues-round-log-r18-r65.md).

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
├── results/                 # 273 topic reports, screen gallery and probe artifacts (analysis/, ptp/, realos/, etc.)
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
| [`results/analysis/`](results/analysis/README.md) | **273 topic reports** + [screen gallery](results/analysis/ui_gallery.html) (180 real firmware screens, trilingual) + `screens/` (243 PNG) + `artifacts/` | [`results/analysis/README.md`](results/analysis/README.md) topic index |
| [`results/`](results/README.md) | Real-device PTP probes, RealOS active stats, archived `frbox/` | [`results/README.md`](results/README.md) |
| Repository root | [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md) open issues · [`BUILD.md`](BUILD.md) build entry + history · [`data/README.md`](data/README.md) firmware notes · [`emu/NOTICE.md`](emu/NOTICE.md) license | — |

## Compliance and further reading

- `data/B3000112.bin` is **modified D300 1.12B firmware** (64GB FAT32 patch v3, SHA-256 `5fe04aa17f9cdeb3d7510b97b67414ee6f0a8286d39ce6920778b202860e8d61`); release and download at **[D300 1.12b - 64GB FAT32 patch v3 (B3000112)](https://github.com/Pinksert/D300-64GB-FAT32-analysis/releases/tag/d300-112b-v3)**; file notes in [data/README.md](data/README.md).
- `data/A3000111.bin` and `data/B3000111.bin` are Nikon firmware images (already present in repository history, commit 8cdb101), used only for compatibility analysis; remove them before any external distribution. `emu/fr30.cpu` and `emu/fr30-opc.c` come from GNU binutils (GPLv3, see [emu/NOTICE.md](emu/NOTICE.md)). `data/*.bin` (including modified `B3000112`) are only for local QEMU probes and regression research; no distribution-license guarantee is provided, and compliance is the user's responsibility.
- Further docs: [qemu-fr/README.md](qemu-fr/README.md) (stage 1/2 engineering details) · [qemu-fr/docs/README.md](qemu-fr/docs/README.md) (engineering topic index) · [display-controller.md](qemu-fr/docs/display-controller.md) · [gate-and-boot-stub.md](qemu-fr/docs/gate-and-boot-stub.md) · [progress-log.md](docs/progress-log.md) · [d300-open-source-references.md](docs/d300-open-source-references.md) (curated external open-source projects relevant to improving this emulator) · [KNOWN_ISSUES.md](KNOWN_ISSUES.md) · [BUILD.md](BUILD.md).
