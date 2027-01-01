# Nikon D300 Firmware Emulator · QEMU `fr-softmmu`

<p align="center">
  <a href="README.md"><img src="https://img.shields.io/badge/中文-README-lightgrey?style=for-the-badge" alt="中文"></a>
  <a href="README.en.md"><img src="https://img.shields.io/badge/English-current-blue?style=for-the-badge" alt="English"></a>
</p>

> **The only runtime is QEMU 8.2+ `fr-softmmu` (`qemu-system-fr`)**, emulating both Nikon D300 A/B big-endian firmware sections (`-M d300-a` / `-M d300-b`). The early pure-Python implementation `emu/frbox` is kept only as a **read-only Oracle** for golden snapshots and verification baselines.

| Area | Status (2027-01-01) |
| --- | --- |
| Instructions & semantics | 168/168 encodings covered; A/B golden snapshots **35/35 bit-exact**; checkpoints **13/13**; zero difference in per-instruction PC sequences |
| Firmware upgrade chain | Full chain runs without ROM substitutes (`0x17AC50` → record area written → main upgrade → image rewritten); fault/power-off/negative-path/timing profiles covered by regression |
| Display & operation | 180 real firmware contexts rendered as 640×480 8bpp screens; Web console + live-cmd menu mapping (71 states / 768 bindings); [screen gallery](results/analysis/ui_gallery.html) |
| Dual-CPU IPC & protocol | A↔B confirmed as a **1-byte full-duplex SPI shift register**; `cmd 0x02` passes naturally on both firmwares (zero synthetic bytes); `d300_ab_bridge.py --spi-duplex` clocks continuously and closes B TX / A gate checks |
| Full acceptance | `qemu-fr/tools/gate_all.sh` **71/71 pass, 0 SKIP, 0 FAIL** (`SPEC=37 PARITY=8 BASELINE=5 STUB=21`); `audit_assertions.py` audits **469 probe/script files: 0 FAIL** |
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

> 2026-12-31 slimming: the original per-round long bullets and the recent-rounds quick table were moved verbatim to [`docs/archive/readme-milestones-2026-12-31.md`](docs/archive/readme-milestones-2026-12-31.md) (English: [`docs/archive/readme-milestones-2026-12-31.en.md`](docs/archive/readme-milestones-2026-12-31.en.md)); the recent rounds quick table is in [`results/analysis/README.md`](results/analysis/README.md#逐轮报告索引与最近速查) and per-round progress in [`docs/progress-log.md`](docs/progress-log.md).

- **P1 main chain (still OPEN)**: real A↔B IPC and A-side Task 1/Task 6 boot chain have advanced through Task 1 one-shot bootstrap exit, Task 4 mode3 relaunch and the three normal Task 2 start gates; remaining gaps are external trigger sources and upstream protocol gates (`[0x560].bit3`, A-vec `0x25`/`0x11`, `[0xB1]` bit6/bit7, writer1/Task 9/Task 2 gates, real-hardware tick), not claimed as naturally solved. See [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md) §1.1.
- **Latest P1 §一.1 evidence (R302, read-only, zero C/H changes, zero new env, zero injection, 9 PASS)**: closes the B-side cmd 0x32 callback `0x12F15A` D08F setter and `[0x9F58D873]` bit4 edge latch — all 19 B-ROM `ldi #0x9F58D08F` sites have only two writers: `0x12F180` writes 1 and `0x12ECF4` writes 0 (the other 17 are `ldub` reads); `0x12F15A` compares D098 bit7 with D873 bit4: equal emits only `set_flg(3,0x200000)`, rising sets D08F=1 and latch=1, falling emits `set_flg(1,0x10000)` and clears latch, and all paths end with `set_flg(3,0x200000)`; table entry `0x1BC340={0x9F58D098,3,0,0x12F15A}`, and `0x12F15A` has only one raw BE pointer `0x1BC34C`; P1 65,536 cases + O1 32 + O2 12 all 0 mismatches; real A+B bridge `phase=spi/b_count=987/spi_xfers_n=603/settle.ok=true`, B reglog `0x12F15A/0x12F180/0x12ECF4=0/0/0`, A `0x82632/0x81EB4/0x81874=0/0/0`, HMP settle/final B `[0x9F58D098]=00/00`, `[0x9F58D08F]=00/00`, `[0x9F58D873]=00/0xC4` (bit4=0/0), B shows no regression; P1 §一.1 stays OPEN ([`report`](results/analysis/r302_b_d08f_edge_latch_cmd32_cb.md)).
- **Previous P1 §一.1 evidence (R301, read-only, zero C/H changes, zero new env, zero injection, 11 PASS)**: closes the B-side cmd 0x31 producer chain and `[0x9F58D09B]` bit7 writers — Task 2 `0x1200C4` aliases `r11=0x9F58D09B`; the only bit7 setter is `0x1202C6 borh #0x8,r11`, the only clearer is `0x120336 bandh #0x7,r11` (mask 0x7F); all 8 B-ROM `ldi #0x9F58D09B` sites (7 are read-only `btsth #0x8` gates), 10 raw BE pointers / 0 LE; both slot 0x31 enqueues sit in `0x12E6F8` call delay slots `0x1202E0/0x120350 ldi #0x31,r4` (path A stops at `0x1202E2`, path B at `0x120352`; bit7=0 goes via `0x1203AC` waiting on flag3 bit21); main entry `0x1BC330={0x9F58D09B,1,1,0x12ECE2}`, auxiliary `0x1CA9B8` six words; dispatcher `0x12E1EC` with dir==1 copies 1 byte D09B→D97C (B TX staging, correcting R300’s receive wording), callback `0x12ECE2` clears `[0x9F58D08F]=0` only when bit7=1 and always emits `set_flg(3,0x400000)`; five P1 counterexamples are non-tautological, O1 path A 3 values / O2 path B 6 cases / O3 dispatcher 4 values / O4 callback 12 cases all 0 mismatches; real A+B bridge `phase=spi/b_count=987/spi_xfers_n=604/settle.ok=true`, B reglog `0x1202C6/0x120322/0x120350=0/1/0` (bit7 gate hit once but D09B=00 skips clear/enqueue), A `0x82632/0x81EB4/0x81874=0/0/0`, HMP settle/final `[0x9F58D09B]=00/00`, `[0x9F58D08F]=00/00`, `[0x9F58D098..9C]=0000000000/0000000000`, A `[0x41CA3]=00/00`, `[0x3F8CC]=00/00`, `[0x3F0EA]=00/30`, `[0x3F0EC]=00/00`, B `stw` only `0x40384 addr=0x9F58D098 size=4 old=new=0`, B shows no regression (response contains `0e03400000ae`, B `40000040/mode=2/t7_state=0x100004/done=0`); P1 §一.1 stays OPEN ([`report`](results/analysis/r301_b_cmd31_producer_task2_chain.md)).
- **Earlier P1 §一.1 evidence (R299, read-only, zero C/H changes, zero new env, zero injection, 12 PASS)**: closes the A-side dispatch selector upstream c/d and `[0x41952]` record source (c 3 writers / unique d `0xACE90` / unique record base `0xAD2B0` / `0xAD5EA→[0x3F078]→0x80DBA` callback chain, 266 bridge rows and 36 d←r4 row-by-row checks); P1 §一.1 remains OPEN ([`report`](results/analysis/r299_a_selector_cd_upstream_closure.md)).
- **Earlier P1 §一.1 evidence (R298, read-only, zero C/H changes, zero new env, zero injection, 10 PASS)**: closes the `[0x41A5E]` selector writer/clear/consumer closure and corrects R223's initial value (11 direct refs / 4 `stb` writers / 19 `ldub` readers, full 65,536-case real-ROM Oracle 65280/79/177, 49-row real-bridge clear0↔write-index alternation); P1 §一.1 remains OPEN ([`report`](results/analysis/r298_a_selector_41a5e_writer_closure.md)).
- **Latest P1 §一.3 evidence (R296, read-only, zero C/H changes, zero new env, zero injection, 9 PASS)**: closes R39 residual item 3 — the aux DMA row-table filler `0x1A3C6C..0x1A3CBA` (correcting the R39 truncation: `0x1A3C6A` is a `ret:d` delay slot of the previous function, and the tail contains the third branch `0x1A3CA4..0x1A3CB4` and `sth u16[row+0x28]=1`); three branches `byte[row+0x41]!=0→(0xCA,0xC8)+state=1`, `=0 && u16[row+0x28]!=1→(0xC5,0xC4)`, `byte==0 && u16==1→(0x30,0x20)` at `0x1A3CA8/0x1A3CAE/0x1A3CB4`, `0x1A3C9A/0x1A3CA2`, `0x1A3C8E/0x1A3C96`, row formula `row=0x8400+r4*0x50`; unique caller `0x1A2218 ldi:32 #0x1A3C6C,r12` (direct call sites 0) with `0x1A221E call:d r12` and delay slot `0x1A2220 mov r9,r4`, return-code gates jump to `0x1A2224`; P1 30 pure cases and O1 real-ROM zero-stub 16 cases 0 mismatches; D0 default B-only 8 s hits `0x40384` once while `0x1A1E80/0x1A3C6C` are 0; under the existing default-off CF/CIS22 + blank FAT32 + TIMER_TICK model combo D1–D3, `0x1A3C6C` enters once with `r4=0`, `stw` records `0x8428=1`/`0x8425 0→0x30`/`0x8426 0→0x20`, HMP final row0 `0x8423=0x98/0x8425=0x30/0x8426=0x20/u16[0x8428]=1/0x8441=0` and row1 0; P1 §一.3 stays OPEN (not a no-model default natural run, [`report`](results/analysis/r296_aux_row0_filler_branch_closure.md)).
- **Recent P1 §1 evidence (R295, read-only, zero C/H changes, zero new env, zero injection, 9 PASS)**: closes the `[0x3F0EA]` bit6/bit7 writer/read-gate sets and natural zero — 426 same-page origins / 62 sites (19 bit writers + 43 bit tests, no full-byte store/load); bit6 is set only at `0x8189C` (mask `0x40`) and cleared only at `0x818A0` (mask `0xBF`), while bit7 is set only at `0x81AD4/0x82374` and cleared only at `0x81F44/0x81FF0` (mask `0x7F`); bit6 is tested only at `0xA143C`, bit7 tests are the six sites `0x8BEBA/0x9F9F0/0xA48F2/0xA73A8/0xA7716/0xA8A2A`, and the other 13 bit writers touch neither bit6 nor bit7; `0x81892..0x818A0` branches on `r8&1` to set/clear bit6, and `0xA1434..0xA1446` sets/clears `[0x3FA95]` bit7 from bit6; O1 boot clear writes 6,732 words covering word `0x3F0E8` index 58 with sentinel `0x3EFFC=0x11` preserved; O2 covers 512 conditional-gate cases + 1,536 six-writer single-step cases = 2,048 with 0 mismatches, and O3 covers 512 bit6 read-gate cases + 1,536 six bit7 read-gate cases = 2,048 with 0 mismatches; P1 has 1,024 single-step cases with 128 changes each plus 512 gate cases with 256 changes, natural `0x30` high bits 0, and non-tautological counterexamples; in the real bridge `phase=spi/b_count=785/spi_xfers_n=405/settle.ok=true`, `stw [0x3F0EA]` has exactly the 5 rows `0x80518→0x8257E→0x825C6→0x825E0→0x82600` with high two bits always 0, HMP settle/final `[0x3F0EA]=0x00/0x30`, reglog `0x8189C/0x81AD4/0x82374` 0/0/0, and B `mode=2/t7_state=0x100004/done=0/D44B=40000040` shows no regression; P1 §1 stays OPEN ([`report`](results/analysis/r295_3f0ea_bit67_writers.md)).
- **Recent and earlier P1 §1 evidence (R300–R276, read-only, zero C/H changes, zero new env, zero injection)**: R300 closes the cmd0x31↔cmd0x32 static loop and read-only real-bridge checks (`0x82632`/`0x12ECE2` 0 hits, both cmd31 bytes 00/00, 9 PASS, [`report`](results/analysis/r300_cmd31_flag9_cmd32_bridge_closure.md)); R294 closes the `[0x3F0EA]` bit4/bit5 bilateral handshake (set only at `0x825E0/0x82600`, mutual tests `0x825EA/0x8260A`, no clear writer, handler table `[0x3F15C]` registration chain, O1 boot clear index 58 + O2 512 cases 0 mismatches, pure model 45/54 orders converge, real bridge 5 rows `00→10→30` final `0x30`, 9 PASS, [`report`](results/analysis/r294_3f0ea_bit45_handshake.md)); R291 closes the natural IRQ source for A-side vector 0x30 (`0xFFF3C`→`0x80F8A`) and the `[0x3F0A4]` lifecycle (vector word `0x00080F8A`, two ICR `[0x460]=0x1A` initializers, slot 0 always 0 / slot 4 five zero writers + one installer, O1 6,732 words / O2 5 cases / O3 512 cases with 0 mismatches, real bridge reglog 0/0/0, 12 PASS, [`report`](results/analysis/r291_vec30_80f8a_natural_source.md)); R290 closes the writers and natural zero value of `[0x455CC]` bits6/7 (52 direct refs / 123 sites, boot zero index 6515, O1–O5 all 0 mismatches, real bridge only `0x80518` old=new=0, 11 PASS, [`report`](results/analysis/r290_455cc_hi2_natural_source.md)); R289 closes the natural upstream gate and boot zero of `[0x455ED]` bit2 (26 access sites = 10 tests + 8 setters + 8 clears, boot zero index 6523, O1 256 bytes + O2 1024 vectors with 0 mismatches, real bridge only `0x80518` old=new=0, 8 PASS, [`report`](results/analysis/r289_455ed_bit2_natural_source.md)); R288 closes the three read gates and natural zero value of `[0x40010]` (3 refs all read gates, boot zero index 1028, 768 Oracle vectors, 8 PASS, [`report`](results/analysis/r288_40010_bit6_natural_value.md)); R287 closes the 61 candidate writers and natural zero of `[0x3F413]` (boot zero index 260, O1 15,616 vectors, 8 PASS, [`report`](results/analysis/r287_3f413_writer_chain.md)); R286 closes natural `[0x7]` bit1 (303 `ldi #7`, only 3 address reads, two boot direct zero writes, 9 PASS, [`report`](results/analysis/r286_0007_bit1_natural_value.md)); R284/R283 close the `0xA7C16` callers and constant r4 `0x41834` (`0xA7D14→0xA82E2` statically unreachable) and the `0xA8A98` call gate ([`R284`](results/analysis/r284_a7c16_r4_caller_bypass.md), [`R283`](results/analysis/r283_a8a98_caller_gate.md)); R281/R280 close the `[0x4561D]` bit0 writer chain and `[0x3F81D]` bit0 ([`R281`](results/analysis/r281_4561d_bit0_writer_chain.md), [`R280`](results/analysis/r280_3f81d_bit0_writer_chain.md)); R279/R278/R277/R276 close the `0x83522` non-tail branch, `[0x455D0]` bit7, `[0x40042]` bit7/`[0x455D4]` bit1 and `[0x40040]` thresholds ([`R279`](results/analysis/r279_83522_non_tail_branch.md), [`R278`](results/analysis/r278_455d0_bit7_natural_chain.md), [`R277`](results/analysis/r277_40042_bit7_455d4_bit1_natural_chain.md), [`R276`](results/analysis/r276_40040_natural_writer_5level_gate.md)).
- **Earlier P1 §1 evidence (R271/R269)**: R271 shows both flag12 writes are T7 self-produced and Task 2 blocks at `wai_flg(3,0x200000)` ([`report`](results/analysis/r271_flag12_bit23_producer_chain.md)); R269 runs the pass-through real two-process A+B bridge through `cmd 0x0D → A bit14/0x880CA → cmd 0x0E → B wake` ([`report`](results/analysis/r269_cmd0d_live_ab_bridge_handoff.md)).
- **A↔B dual-CPU IPC & protocol**: confirmed as a 1-byte full-duplex SPI shift register; `cmd 0x0D` RX frame contract and B-side producer gates, `cmd 0x0E`/`0x1F` session-restart ring and bit14→Task 2 chain are closed (R257–R264); natural runs still emit no `cmd 0x0D`/`0x0E`/`0x1F`.
- **P2 default-off peripheral models**: FR60 GPIO/EXTINT (PDR/DDR/PFR, EIRR/ENIR/ELVR, pin driver/HS handshake), UART1 non-FIFO RIE RX / FRIIE timeline / CSIO-FBYTE / RXFIFO-OVF, BSM conformance and SER50 bit timing have landed with `_SELFTEST` and default-off zero-change counterexamples; see [`device-env-vars.en.md`](qemu-fr/docs/device-env-vars.en.md).
- **Display & interaction**: 180 real firmware contexts at 640×480 8bpp; Web console + live-cmd menu mapping (71 states / 768 bindings); gallery at [`ui_gallery.html`](results/analysis/ui_gallery.html).
- **Upgrade & storage**: ROM-substitute-free full upgrade chain, fault/power-loss/negative-path/timing profiles and Spansion configuration covered by regressions.
- **Quality & engineering**: `gate_all.sh` **71/71**; `audit_assertions.py` 469 files 0 FAIL; `audit_docs.py` 0 broken links; 2026-12-31 C/Python module splits (e.g. `nikon_d300.c` 5028→1347 lines, `helper.c` 2360→1169 lines) with `fr_src_view.read_source()` keeping legacy probe source anchors working.
- **Historical errata**: `0x31×3` is B's real C01 version `"111"` (R192); A UART1 vec `0x23` fires naturally 7 times on the plain base (R214 erratum to R188/R195); R220's 78 vec `0x19` came from the bridge default synthetic RLT50 period (R221 erratum).

**Documentation split and per-round tidy-up (README must not bloat per round)**: README keeps only overview status, usage instructions and entry points. Active issues and errata live in [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md), per-round progress in [`docs/progress-log.md`](docs/progress-log.md) (older records archived under `docs/archive/`, indexed by [`docs/README.md`](docs/README.md)), and all **455** topic reports in [`results/analysis/README.md`](results/analysis/README.md) (per-round indexes consolidated into `round-index-r28-r198.md`, `round-index-r199-r222.md`, `round-index-r223-r253.md`, `round-index-r254-r269.md` and `round-index-r270-r279.md`, `round-index-r280.md`, `round-index-r281.md`, `round-index-r282.md`, `round-index-r283.md` `round-index-r284.md`, `round-index-r285.md`, `round-index-r286.md`, `round-index-r287.md` `round-index-r288.md` and `round-index-r289.md` and `round-index-r290.md`, plus the recent-round quick table in the main index). Every automation round tidies docs per [`docs/DOCUMENTATION_GUIDE.md`](docs/DOCUMENTATION_GUIDE.md) and runs `audit_docs.py` (active docs ≤100 KB, 0 broken links), **without running full `gate_all.sh`**.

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
├── results/                 # 455 topic reports, screen gallery and probe artifacts (analysis/, ptp/, realos/, etc.)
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
| [`results/analysis/`](results/analysis/README.md) | **455 topic reports**, topic index + [screen gallery](results/analysis/ui_gallery.html) (243 PNGs) + `artifacts/` | [`results/analysis/README.md`](results/analysis/README.md) |
| [`results/`](results/README.md) / root | Real-device PTP probes and RealOS stats; build and firmware notes | [`BUILD.md`](BUILD.md) · [`data/README.md`](data/README.md) · [`emu/NOTICE.md`](emu/NOTICE.md) |

## Compliance and further reading

- `data/B3000112.bin` is **modified D300 1.12B firmware** (64GB FAT32 patch v3, SHA-256 `5fe04aa17f9cdeb3d7510b97b67414ee6f0a8286d39ce6920778b202860e8d61`); release page: [D300 1.12b - 64GB FAT32 patch v3](https://github.com/Pinksert/D300-64GB-FAT32-analysis/releases/tag/d300-112b-v3); file notes in [data/README.md](data/README.md).
- `data/A3000111.bin` and `data/B3000111.bin` are Nikon firmware images (introduced in commit `8cdb101`, for compatibility analysis only — remove before any external distribution). `data/*.bin` are for local QEMU probes and regression research only; no distribution-license guarantee is provided. `emu/fr30.cpu` and `emu/fr30-opc.c` come from GNU binutils (GPLv3, see [emu/NOTICE.md](emu/NOTICE.md)).
- Further docs: [qemu-fr/README.md](qemu-fr/README.md) (stage 1/2 details) · [`display-controller.md`](qemu-fr/docs/display-controller.md) · [`gate-and-boot-stub.md`](qemu-fr/docs/gate-and-boot-stub.md) · [`d300-open-source-references.md`](docs/d300-open-source-references.md) (curated external open-source references).
