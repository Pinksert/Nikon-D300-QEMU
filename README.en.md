# Nikon D300 Firmware Emulator · QEMU `fr-softmmu`

<p align="center">
  <a href="README.md"><img src="https://img.shields.io/badge/中文-README-lightgrey?style=for-the-badge" alt="中文"></a>
  <a href="README.en.md"><img src="https://img.shields.io/badge/English-current-blue?style=for-the-badge" alt="English"></a>
</p>

> **The only runtime is QEMU 8.2+ `fr-softmmu` (`qemu-system-fr`)**, supporting both Nikon D300 A/B big-endian firmware sections (`-M d300-a` / `-M d300-b`). The early pure-Python implementation `emu/frbox` is kept only as a **read-only Oracle** for generating golden snapshots and verification baselines.

| Area | Status (2026-12-30, Round 224) |
| --- | --- |
| Instructions & semantics | 168/168 encodings covered; A/B golden snapshots **35/35 bit-exact**; checkpoints **13/13**; zero difference in per-instruction PC sequences |
| Firmware upgrade chain | Full chain runs without ROM substitutes (`0x17AC50` → record area written → main upgrade → image rewritten); fault/power-off/negative-path/timing profiles all covered by regression |
| Display & operation | 180 real firmware contexts rendered as 640×480 8bpp screens; Web console + live-cmd menu mapping (71 states / 768 bindings); [screen gallery](results/analysis/ui_gallery.html) |
| Dual-CPU IPC & protocol | A↔B confirmed as a **1-byte full-duplex SPI shift register**; `cmd 0x02` passes naturally on both firmwares (zero synthetic bytes, `D300_A_UART3_TX_ANY_RX=1`); integrated into `d300_ab_bridge.py` as `--spi-duplex` with continuous clocking, B-side TX poll/response and A-side length/check gates dynamically closed |
| Full acceptance | `qemu-fr/tools/gate_all.sh` **71/71 dimensions pass, 0 SKIP, 0 FAIL** (`SPEC=37 PARITY=8 BASELINE=5 STUB=21`); `audit_assertions.py` audits **387 probe files: 0 FAIL / 76 existing WARN** |
| P1 progress | Natural closures: `flag9 0x1000` (cmd07/05), `0x800` (cmd09), `0x100` (`0x82F12` middle exit, R194), G6 `flag1 0x4000` writer closure (R219 erratum to R170: `0xAF6B6` is not a natural writer), Task4 `flag6 0x80` clear (`0xAC942`, preserve-mask `clr_flg`) → `0xAA160` re-arm (R173–R181); `[0x41A66..68]=0x31×3` is B's real C01 version `"111"` (Ver.1.11), so `0x825C6` is expected, not a blocker (R192 + erratum). **Four open gaps**: (1) Natural writer for Task 1 G6 `0x8195E wai_flg(1,0x4000,2)` (R217 merges `/install` with G6: all 5 `sta_tsk(4,stacd)` passing `(stacd&0x3F)>=5` lie in `0x8C712` reached only after G6; natural channel `0x8C7BE→sta_tsk(4,0x8082)` takes early exit, R214/R216/R217); (2) A `[0x560].bit3` / A-vec `0x25` source (`0x560..0x567` byte-wise serial master window, R189); (3) writer1 `[0x44C90].bit1` stays 0 at runtime and `[0x3F3FE].bit1` sparse pulses miss the checkpoints (R184/R191/R197; R198 rules out the `[0x44C92].bit7` outer gate with 2,750/2,750 checkpoints naturally satisfied; **R203 errata**: `[0x44C90].bit1` actually has 4 static setters via the `0xB5846 call @r12→0xB6984` indirect path, dormant at runtime with active `0xAE564` clearing; `0xAF342` belongs to the `0xAF30A` tail block, not `0xAF372`'s upstream gate); (4) KI#191 real 0x68000110 increment rate; (5) A-vec `0x11` peripheral request line (R201/R202); (6) real source of the `[0xB1].bit6` external latch plus the one-shot vec `0x3E` FRT IRQ timing (R209/R211: bit6 has 0 firmware setters, and the natural bit4 setter fires ≈2.46e9 steps after the only ISR). R215 closes R213's `sel==3` first-gate firmware arm path (`0xE3CE4→0x8A5CC→0x8A62E sta_tsk(9,0x302)→0xAD74E`, clean-base 0 hits; `0xE3CE4` dispatcher activation and `[0x3F4CA]` second gate stay OPEN, 12 PASS). R218 closes the `0xE3CE4` dispatch chain: table `0xE3C5C` has 53 entries with idx11 tag "ES"/handler `0x8A5CC`, Task2 entry `0x89632` gates on `[0x3F5D2].bit0==0` and `[0x3FE6A].bits1|2==0` to call reader1 `0x898AA`, `[0x3FE66]` has 1 read/2 writes fed only by parser tag lookup, all four `sta_tsk(2,0)` sites and the whole chain are 0 over clean-base 40 s×5; errata: 53 table entries, derived writer `0x8A646=5` to `[0x3F4CA]`, and handler/downstream mode intersection uniquely `0x20` (17 PASS). See [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md) §1.1 |
| P2 peripherals | Default-off DIM `IOS[0]`↔ICR vec `0x3F` cross-link (`D300_A_DIM_ICR_LINK=1`/`_LINK_SELFTEST=1`, 26 PASS, [`r172_dim_icr_link.md`](results/analysis/r172_dim_icr_link.md)); R190 default-off `D300_A_UART_WAVE_TIMING=1` TX virtual-clock timing engine (27 PASS), R199 default-off `D300_A_UART_RX_TIMING=1` RX mid-bit sampling-timing engine (23 PASS, [`r199_uart_rx_timing.md`](results/analysis/r199_uart_rx_timing.md)), and R206 default-off `D300_A_UART_RX_LINE=1` continuous asynchronous RX line / start-edge / glitch and clock-tolerance model (29 PASS, [`r206_uart_rx_line.md`](results/analysis/r206_uart_rx_line.md)), and R212 default-off `D300_A_UART_TXFIFO_BIND=1` TX FIFO byte-to-shift-register level binding diagnostic model (34 PASS, [`r212_uart_txfifo_bind.md`](results/analysis/r212_uart_txfifo_bind.md)); manual-anchored default-off UART/ICR/DIM/TBR/BSM models listed in [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md) §1.4 |
| Gate speedup | `gate_all.sh` keeps `GATE_JOBS=1`/`GATE_INNER_JOBS=1` compatible and supports `SKIP_SLOW`, `GATE_TIER_FILTER`, LPT, `GATE_FAIL_FAST`/`GATE_CACHE`/`GATE_DIFF_FILTER` (`GATE_CACHE` key includes QEMU + firmware + all `tools` scripts + `emu/*.py` + `D300_*` + CLI; atomic `mv` writes). Eliminated `fw_full`/`fw_faults` socket collisions and global QEMU process assertions; key probes use the `GATE_INNER_JOBS` inner pool. 12-core: `GATE_JOBS=12` **328 s**, `GATE_JOBS=12 GATE_INNER_JOBS=2` **304 s**, both 71/71 PASS (~5.4× vs ~1642 s serial; `GATE_INNER_JOBS=3` oversubscribes). R186 selectively adopted 5 non-conflicting items from the `a0d5531` bundle and rejected 3 regressions, see [`r186_gate_opt_bundle_selective_adoption.md`](results/analysis/r186_gate_opt_bundle_selective_adoption.md) |
| Build baseline & CI | Upstream QEMU pinned to `v8.2.9` (commit `327f76f`); `wsl_build.sh --clone` verifies the commit and `--headless` supports desktop-free/container builds (`--disable-user --disable-dbus-display`). New [`.github/workflows/qemu-fr-build.yml`](.github/workflows/qemu-fr-build.yml) caches the source on push/PR, installs the `fr-softmmu` overlay and builds `qemu-system-fr` with `--headless --enable-werror` (v8.2.9 configure and incremental `-Werror` build verified locally; `runner.temp` context scope fixed via the `Set QEMU source directory` step writing `$GITHUB_ENV` (with multi-line `\` continuations restored)) | [`wsl_build.sh`](qemu-fr/tools/wsl_build.sh), [`qemu-fr/README.md`](qemu-fr/README.md) |
| A-side 0x560 min model | R200 adds default-off `D300_A_SER560` (4 knobs; requests A `vec 0x25`/`0x17` after a `[0x566]` write); targeted probe 9 PASS / 0 FAIL, 0 `[0x566]` TX writes in 30 s natural runs (upstream `0xA9560` not reached), so P1 stays OPEN; R201 further shows the TX buffer `[0x45622]=1`/`[0x45625]=0` is naturally ready while vec `0x11` (`ICR01=0x442`) has no requester and the three PCs are 0 over 30 s × 2 (9 PASS; gap narrowed to the vec `0x11` event itself); R202 shows `ICR01=[0x442]=0x1A` (level 26) is naturally enabled, ruling out ICR disable and narrowing the gap uniquely to the vec `0x11` peripheral request line (7 PASS); see [`r200_a_ser560_min_model.md`](results/analysis/r200_a_ser560_min_model.md), [`r201_ser560_upstream_vec11_gate.md`](results/analysis/r201_ser560_upstream_vec11_gate.md), [`r202_a_vec11_icr01_enable_audit.md`](results/analysis/r202_a_vec11_icr01_enable_audit.md) |
| writer1 direct-window erratum | R204 corrects the direct-window false negative on `[0x44C90].bit1`: independently confirms concurrent R203's indirect callee `0xB6984` 4 `borl #2 @r5` setters; runtime bit1=0 is path dormancy + active `0xAE564` clearing (7 PASS, [`r204_writer1_44c90_direct_window_erratum.md`](results/analysis/r204_writer1_44c90_direct_window_erratum.md)) |
| writer1 indirect writer gates | R205 shows the three `0xB57F8` gate bytes `[0x44C93]`/`[0x458F0]`/`[0x458F1]` never naturally set bit7 (non-blocking); `0xADF34`/`0xAE014→0xB5846→0xB6984` stays dormant solely because both callers lie downstream of `0xADEE8 wai_flg(10,0x4400,2)`. `0xAF750` naturally hits once over two 75 s runs, giving a natural upstream for the sparse `[0x3F3FE].bit1` pulse (12 PASS, [`r205_writer1_b57f8_indirect_gate_activation.md`](results/analysis/r205_writer1_b57f8_indirect_gate_activation.md)) |
| writer1 flag10 windows | R207 closes both upstream dispatch chains of `wai_flg(10,0x4400,2)` and shows both windows fire naturally under `D300_B_TICK48=1` (`0xAF648`/`0xAF7B6`, temporally disjoint) while `0xADEE8` stays 0, ruling out the flag10 wait itself (11 PASS, [`r207_writer1_flag10_4400_unlock_chain.md`](results/analysis/r207_writer1_flag10_4400_unlock_chain.md)) |
| A-side FRT_BE min model | R208 adds default-off `D300_A_FRT_BE` next to `D300_A_SER560` (5 knobs; `[0xAA]` compare + `[0xBE]` free-run → A vec `0x3E`); clean-base 40 s runs show match `#1 cnt=0x0271` and natural ISR `0x08129C`, but `[0xB1]` never reaches `0x50` and `0x0A92E8` is not called (10 PASS, P1 stays OPEN; [`r208_frtbe_ser560_chain.md`](results/analysis/r208_frtbe_ser560_chain.md)) |
| `[0xB1]` bit6 gate | R209 closes full-image `[0xB1]` writers: bit4 is naturally set by `0xAF470`/`0xE1BC8` (19 hits in 40 s), while bit6 has 0 firmware setters, 0 direct writes and 31 `bandh` ops that only preserve or clear it → classified as an external latch, pinpointing the R208 `vec 0x3E→0x0A92E8` blocker (9 PASS, [`r209_b1_bit6_external_latch_audit.md`](results/analysis/r209_b1_bit6_external_latch_audit.md)) |
| `[0xB1]` exact masks & one-shot IRQ timing | R211 refines R209 with `insns-impl.c` exact masks: full-image `[0xB1]` has 17 `bor*` with set-mask union `{0x01,0x02,0x10,0x20}` (no bit6), 50 `band*` (4 `bandh #0xb` clear bit6, 46 preserve), and 0 direct `dmov*`/byte/word writes; clean-base 40 s × 2 shows the only vec `0x3E` ISR `0x0812B2` at step `1,309,002,544` with `[0xB1]=0x22`, while the first natural bit4 setter `0xAF470` occurs at step `3,772,650,652` (≈2.46e9 steps later), so the one-shot FRT IRQ cannot retroactively call `0x0A92E8` (12 PASS, [`r211_b1_bit4_bit6_gate_mask_timing.md`](results/analysis/r211_b1_bit4_bit6_gate_mask_timing.md)) |
| Continuous maintenance | Unbounded hourly automation follows [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md) §6 for single-gap P1 forensics, doc/baseline sync and static gate checks (**no full `gate_all.sh`**), then audits and pushes to GitHub |
| flag10 mode dispatch | R210 shows 3 flag10 `0x4400` waiters and `0xB57F8` share dispatcher `0xAEBAA` with `idx=0x20-[0x3F4CA]` over the 32-entry `0xE6CC8` table; the mode byte has 0 firmware writers and stays 0 on clean base → idx32 out of bounds, 0 dispatch hits (8 PASS, [`r210_flag10_mode_dispatch_3f4ca.md`](results/analysis/r210_flag10_mode_dispatch_3f4ca.md)) |
| Task 2 `sta_tsk(2,0)` / vec `0x1B` | R222 verifies the "SS"/"ES" chain and refines `0x8199A` entry, `[0x3F0EA].bit3` gate and `0x89BD4∈0x89B60` (not `0x89BEA`); clean-base vec `0x1B` ISR `0x080BD4` 0 hits, `[0x3F048]` only `{0,0x88A96}`, all 4 start sites and both `[0x3FE66]` writers 0; QEMU A UART0 `0x60..0x67` gated by `D300_A_UART` is absent (11 PASS, [`r222_task2_sta_vec1b_uart60_closure.md`](results/analysis/r222_task2_sta_vec1b_uart60_closure.md)) |\n| vec `0x19` source / R220 erratum | R221 corrects R220 "natural 78 vec `0x19` hits": `d300_ab_bridge.py:854` hardcodes `D300_A_RLT50=1` / `500000 us`, whose `0x0050..0x0057` model defaults to `vec=0x19/lvl=0x10` (unique full 256-vector `0x19→0x080B78`). Turning `D300_A_RLT50=0` drops RLT50 fires and accepted vec `0x19` 79→0, `0x080B92` 79→0, `0xAD430`/`0xADFC2` 0, B→A traffic 331→9 → no natural vec `0x19` source for `0xAD430` (6 PASS, [`r221_vec19_rlt50_diagnostic_source_erratum.md`](results/analysis/r221_vec19_rlt50_diagnostic_source_erratum.md)) |\n| `0xAD430` vec `0x19` slot window | R220 refines R219: `0xADFC2` lies in callback `0xAD430`, whose `0xADF80` constant-address test (`r0=0x3F0EA`) unconditionally skips `wai_flg(4,0x4,2)`; real gate is `0xAD430` being installed in shared slot `[0x3F040]` at vec `0x19` firing time. 78 ISR hits strictly inside `0xACAFE`/`0xAD4F4` windows, 0 inside 175 `0xAD430` windows (10 PASS, [`r220_ad430_vec19_slot_window_closure.md`](results/analysis/r220_ad430_vec19_slot_window_closure.md)) |\n| G6 `flag1 0x4000` writer closure | R219 closes all 3 `sys_set_flg(1,0x4000)` sites (`0xADFC2`/`0xAF6B6`/`0xB6664`; 0 hits on 40 s clean base), starving `0x8195E`/`0x820C4`. Erratum to R170: `0xAF64C` (containing `0xAF6B6`) has sole call `0x8062E` behind `0x8062A btsth #0x8,r10` with constant `r10=0x3F404` (`&0x80=0`, 20,920/20,920 samples), so it is unreachable (8 PASS, [`r219_flag1_4000_writer_closure_and_af6b6_erratum.md`](results/analysis/r219_flag1_4000_writer_closure_and_af6b6_erratum.md)) |
| `0xE3CE0` dispatcher activation | R218 closes the `0xE3CE4` (table idx11 tag "ES"/handler `0x8A5CC`) activation chain: table `0xE3C5C` has 53 entries (correcting R44's 51), Task2 entry `0x89632` gates on `[0x3F5D2].bit0==0` and `[0x3FE6A].bits1|2==0` to call reader1 `0x898AA`, `[0x3FE66]` has 1 read/2 writes both after `0x89AD2` tag lookup in parsers `0x89A26`/`0x89BEA`, and all four `sta_tsk(2,0)` sites plus the chain are 0 over clean-base 40 s×5; erratum: derived writer `0x8A646=5` to `[0x3F4CA]`, handler/downstream mode intersection uniquely `0x20` (17 PASS, [`r218_e3ce0_dispatcher_activation.md`](results/analysis/r218_e3ce0_dispatcher_activation.md)) |
| UART1 vec `0x23` / `/install` chain | R214 corrects R188/R195: vector `0x23`→`0x080D8A`, ICR `[0x453]=0x1A`; 7 natural hits in both 40 s clean base and 5 s all-default-off control, boot `0xA67E4` installs `0xA6938` into `[0x3F074]` and sets `[0x8F].bit0`; the dormant part is `/install` `0x8C50C→0x8EB2C→0x8EBA0→0x8EC2A→0x8ED40` (7 PCs, 0 hits). Also corrects R202: vec `0x11` ICR is `[0x441]`, not `[0x442]` (10 PASS, [`r214_uart1_vec23_install_gate_closure.md`](results/analysis/r214_uart1_vec23_install_gate_closure.md)) |
| Task 4 start-channel split / G6 | R217 splits all 23 `sys_sta_tsk(4,stacd)` sites into channel A (`0x81544/0x8154C→0x8C7BE`, writes `[0x3FF5F]=3`, `sta_tsk(4,0x8082)` → early exit) and channel B (5 passing sites `0x8C842`/`0x8CF3E`/`0x8CF7E`/`0x8CFC0`/`0x8CFFC` all inside `0x8C712`, called only after `wai_flg(1,0x4000,2)`). Clean-base 40 s × 2 + 5 s default-off: channel A active, G6/`0x8C712` 0 hits (9 PASS, [`r217_task4_two_start_channels_g6_closure.md`](results/analysis/r217_task4_two_start_channels_g6_closure.md)) |
| Task 4 `stacd` early-exit gate | R216 closes the upstream gate of `/install`: `0x8C486` is Task 4 entry (`0xFE064`); `(stacd&0x3F)-5` bit7 test at `0x8C49E` sends `(stacd&0x3F)<5` to early path `0x8C57E` bypassing `0x8C50C`/`0x8EB2C`. Of 23 `sys_sta_tsk(4,stacd)` sites, `0x8082` takes early exit while `0x6`/`0x30`/`0x31`/`0x832` pass; clean-base `stacd=0x8082` (5 s all-default-off too), `flag2 0x4000` naturally set twice, `[0x3FF5F]==8` only orders `0x8E134` vs `0x8EB2C` (10 PASS, [`r216_task4_stacd_install_entry_gate.md`](results/analysis/r216_task4_stacd_install_entry_gate.md)) |
| Task 9 `sel==3` gate closure | R215 closes the firmware-side arm path of R213's first necessary gate: `[0x458D9]` has 3 `stb` writers (`0xAD772` unique `bits5..7←(r4>>8)&7`; `0xAD78A`/`0xAD962` preserve `bits5..7`), 2 `bandl #0xC` clearers and 8 `btsth #0xE` read-only tests of `sel`; of 108 `sys_sta_tsk` sites (no computed tid) the 6 tid=9 sites give `sel=0/1/0/3/1/2`, with only `0x8A62E sta_tsk(9,0x302)` producing `[0x458D9]=0x68`, `sel==3→0xAEBAA` (inside function `0x8A5CC`; sole raw 4B reference in descriptor table `0xE3CE4`, tag `0x45530001`). Clean-base 40 s × 2 + 5 s default-off: `0x8A62E` 0 hits, `0xAD74E` 1 hit with r4=1, `sel` stays 0, `0xAEBAA` 0 hits (12 PASS, [`r215_task9_stacd_sel3_closure.md`](results/analysis/r215_task9_stacd_sel3_closure.md)); `0xE3CE4` dispatcher activation and `[0x3F4CA]` second gate stay OPEN |
| Task 9 `[0x458D9]` gate | R213 locates the only immediate reference to `0xAEBAA` (`0xAD7AC`) in RealOS Task 9 entry `0xAD74E` (task descriptor `0xFE100`, tid=9/prio=3); exact decode of the `[0x458D9]` bit merge and `sel=[0x458D9]>>5` five-way switch makes `sel==3` a second independent necessary gate alongside R210 `[0x3F4CA]∈[1,0x20]`; the other 6 `[0x3F4CA]` consumers are decoded; clean-base Task 9 runs once naturally (`r4=1`, `[SP]=0` user-stack entry), merges `[0x458D9] 0->4` matching the static formula, `sel` stays 0 and `0xAEBAA`/all 6 consumers have 0 hits (12 PASS, [`r213_task9_458d9_gate_and_mode_byte_consumers.md`](results/analysis/r213_task9_458d9_gate_and_mode_byte_consumers.md)) |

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

**Latest commit**: Round 224 (P1 §1 Task 1 G6 third `flag1 0x4000` writer `0xB6664` and `[0x458F0].bit7` gate upstream closure) — all 23 `ldi:20 #0x458F0` references classify into 9 direct-bit-write sites / 11 bit-write instructions, 10 direct bit reads, and 4 pointer-passed reads; bit7 has a unique static setter `0xB6560 borh #8` inside `0xB5F2C`, and bit7 clearers are only `0xB5F24`/`0xB65B8`/`0xB80F2`; `0xB5F2C` has 5 direct call sites (`0xAEC74`/`0xAEDF0`/`0xB801C`/`0xB5816`/`0xB58D4`) plus table slot `0xE6CD4`, while `0xB57F8` is called from `0xADF30`/`0xAE010` plus table slot `0xE6CD0`, and external callers sit behind `wai_flg(10,0x4400,2)`; `0xB65E4` is referenced only at `0xB5818` (normal branch of `[0x44C93].bit7==0`); its entry tests `[0x458F0].bit7`, clearing `[0x45902]` and returning when 0, and reaches `0xB6664 set_flg(1,0x4000)` only when `mode5=([0x458F1]>>3)∉{3,4}`, `([0x458D9]&0xE0)==0`, and `uint8([0x45902]+1)>=10`; the 32-entry `0xAEBAA` table needs mode=0x1E/0x1D for idx2/idx3, outside the `0x8A5CC` arm gate `0x20..0x3F`; clean-base 40 s × 3 + 5 s default-off show 0 hits for `0xB57F8`/`0xB5F2C`/`0xB65E4`/`0xB6560`/`0xB6664` and `0xADF30`/`0xAEC74`/`0xB801C`, with `[0x458F0]` always 0 (positive control `0xAF6F6`=18), 14/14 PASS, see [`r224_flag1_4000_third_writer_bit7_gate_closure.md`](results/analysis/r224_flag1_4000_third_writer_bit7_gate_closure.md).

**Prior commit (R223)**: Round 223 (P1 §1 boot callback dispatch closure for all four `sys_sta_tsk(2,0)` sites) — `0xAD144` (sole caller in the boot chain `0x81516`) installs 20 callbacks into `[0x3F15C+k*4]` (k=7→`0x880AC` gate helper, k=8→`0x9EBE0`→`0x880CA`→`0x880FA`, k=9→`0x89A26`→`0x89A5C`; k=0 cleared, no k=18/19 entries); `0xAD112` (sole caller `0xACC9C`) dispatches `idx=[0x41A5E]`→`k=[0xE6908+idx*12+3]`→`fn=[0x3F15C+k*4]`; over a 256-entry table scan, k=7/8/9 index sets are 7:[13,214,215], 8:[14,115,120,216,217], 9:[31,159,218,219]. Clean-base 40 s: 11 natural dispatches with k∈{0,1,2,3,4,18,19} and fn∈{0,0x82572,0x825DC,0x825FC,0x8261C}, 0 k=7/8/9 and 0 Task2-starting callbacks; every fn matches the live slot value, and slots are one-shot (`0x825C4` clears `[0x3F160]`→0). `0x8199A` (`0x81998` is a `ret:d` delay slot) is called only from `0x8136C`/`0x813B4` behind `[0x3F0EA].bit3` with 0 clean-base hits; `0x89BD4∈0x89B60` and `0x89BEA` via `[0x3F048]` are self-referential to Task2. All four start sites 0; 5 s all-default-off control still dispatches 6 times with 0 k=7/8/9. `probe_r223_task2_sta_dispatch_closure.py` **15/15 PASS**, see [`r223_task2_sta_dispatch_closure.md`](results/analysis/r223_task2_sta_dispatch_closure.md).\n\n**Prior commit (R222)**: (P1 §1 Task 2 four `sys_sta_tsk(2,0)` vec `0x1B` / `[0x3F048]` attachment and A UART0 gap) — verifies "SS"/"ES" protocol chain and refines `0x8199A` entry (`0x81998` is `ret:d` delay slot), `[0x3F0EA].bit3` gate, `0x89BD4∈0x89B60`; clean-base vec `0x1B` ISR `0x080BD4` 0 hits, `[0x3F048]` only `{0,0x88A96}` never `0x89B60`/`0x89BEA`, all 4 start sites and both `[0x3FE66]` writers 0, `0x8199A`/`0x8136C`/`0x813B4` 0; QEMU A UART0 `0x60..0x67` gated by `D300_A_UART` is not built (11/11 PASS, [`r222_task2_sta_vec1b_uart60_closure.md`](results/analysis/r222_task2_sta_vec1b_uart60_closure.md)).\n\n**Prior commit (R221)**: vec `0x19` source attribution and R220 erratum — `d300_ab_bridge.py:854` hardcodes `D300_A_RLT50=1` / `D300_A_RLT50_DELAY_US=500000` (500 ms); A `0x0050..0x0057` RLT50 defaults to `vec=0x19/lvl=0x10`, the unique `0x19→0x080B78` entry among all 256 vectors. 40 s control with `D300_A_RLT50=0`: RLT50 fires 79→0, accepted vec `0x19` 79→0, `0x080B92` 79→0, `0xAD430`/`0xADFC2` 0, B→A traffic 331→9, proving R220's 78 interrupts are synthetic diagnostic ticks (6/6 PASS, [`r221_vec19_rlt50_diagnostic_source_erratum.md`](results/analysis/r221_vec19_rlt50_diagnostic_source_erratum.md)).\n\n**Prior commit (R220)**: `0xADFC2` callback `0xAD430` vec `0x19` shared-slot `[0x3F040]` window closure) — `0xAD430` is installed by `0xAD016→0xAD408(r4=1)→0xAD67C` into `[0x3F040]`, dispatched by vec `0x19` ISR `0x080B78` (ICR `[0x449]=0x1A`); inside `0xAD430`, constant `r0=0x3F0EA` at `0xADF7C` makes `0xADF80 btstl #0x2,r0` always true and `0xADF82 bne` **skips** `0xADFB4 wai_flg(4,0x4,2)` before `0xADFC2 set_flg(1,0x4000)` (refining R219). All 78 clean-base vec `0x19` hits fall inside `0xACAFE`(74)/`0xAD4F4`(4) windows, while all 175 `0xAD430` windows have 0 hits → `0xADFC2` 0 hits, 10/10 PASS, see [`r220_ad430_vec19_slot_window_closure.md`](results/analysis/r220_ad430_vec19_slot_window_closure.md).\n\n**Prior commit (R219)**: G6 `flag1 0x4000` writer closure and R170 erratum. **Round 218 (P1 §1 `0xE3CE4` "ES" command-descriptor dispatcher activation and `[0x3FE66]` closure) — full-image address-register closure proves the command descriptor table at `0xE3C5C` has 53 entries × 12 bytes (idx 0..52, last `0xE3ECC`, zero terminator `0xE3ED8`; correcting R44's 51-entry count), with idx 11 at `0xE3CE0` tag `0x45530001` ("ES") / handler `0x8A5CC` (R215's `0xE3CE4` is the `+4` handler slot); Task2 entry `0x89632` reaches reader1 `0x898AA` only when `[0x3F5D2].bit0==0` and `[0x3FE6A].bits1|2==0`, and reader1 indexes the table by `[0x3FE66]`×12 then `call [entry+4]`; `[0x3FE66]` has exactly one `ldub` read (`0x898B0`) and two `stb` writers (`0x89AAA`/`0x89C6E`), both inside parsers `0x89A26`/`0x89BEA` immediately after `call 0x89AD2` (53-entry tag scan) + `extuh r4`; Task2 must first be created by one of four `sys_sta_tsk(2,0)` sites (`0x819D2`/`0x880FA`/`0x89A5C`/`0x89BD4`, the last two in parser "SS" branches); clean-base 40 s × 5 + 5 s default-off runs show 0 hits for Task2 entry, both gate calls, both parsers, the lookup, both writers, `0x8A5CC`, and all four creation sites; also corrects R210/R213's "zero firmware writers to `[0x3F4CA]`": direct `ldi #0x3F4CA` has no writer, but handler `0x8A5CC` writes 5 through `0x3F4C8+2` at `0x8A646` on the `0x40..0x5F` branch; the handler calls `0x8A62E sta_tsk(9,0x302)` only for `0x20<=mode<=0x3F`, whose 256-value intersection with downstream `0xAEBAA` valid index `1<=mode<=0x20` is uniquely `mode==0x20`. `probe_r218_e3ce0_dispatcher_activation.py` **17 PASS / 0 FAIL**; see [`r218_e3ce0_dispatcher_activation.md`](results/analysis/r218_e3ce0_dispatcher_activation.md).

**Prior commits (R217–R214)**: R217 splits Task 4's two start channels and merges the `/install` chain with Task 1 G6 (9 PASS); R216 closes Task 4's `stacd` early-exit gate (10 PASS); R215 closes Task 9's `sel==3` firmware-side arm path to `0xE3CE4→0x8A5CC→0x8A62E` (12 PASS); R214 corrects R188/R195 on the natural UART1 vec `0x23` dispatch and `/install` chain (10 PASS). See [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md) §1.1 and [`docs/progress-log.md`](docs/progress-log.md).

**Prior commits (R211/R210)**: R211 exact-mask `[0xB1]` closure and one-shot vec `0x3E` IRQ timing mismatch (12 PASS); R210 flag10 mode dispatch table `0xE6CC8` (8 PASS). See [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md) §1.1 and [`docs/progress-log.md`](docs/progress-log.md).

**Prior commits (R204/R203)**: R204 corrects the direct-window false negative on `[0x44C90].bit1` (7 PASS); Round 203 (P1 §1 writer1 gate-closure full-image static writers and same-run gate-state forensics, correcting two historical static claims) — full-image basic-block address-register tracking closes the `0xAF342` four gate bytes and `[0x44C90].bit1` writers: (1) erratum to R191: `0xAF342` has 0 direct calls/branches/immediates/function-pointer refs and is the tail block of `0x8D392 call @r12→0xAF30A` (`0xAF36E int #0x40` calls `sys_set_flg(10,0x2000)`, `0xAF370 ret` separates it from `0xAF372`), not `0xAF372`'s upstream gate; (2) erratum to R184/R195: `[0x44C90].bit1` has 4 real firmware setters `0xB6A4C/0xB6A5A/0xB6A72/0xB6AA8` inside the indirect callee `0xB6984` (`0xB5846 call @r12`, consumed at `0xB5848`), so "no firmware setter" was a false negative from R195's `+0x60`-byte window; (3) `[0x3F767]` has firmware bit/byte writes (`0x8CD14 stb`), not a pure external latch. Over 75 s × 4 on the `D300_B_TICK48=1` base, the static setter and `0xAF342` paths have 0 hits, `[0x44C90].bit1` has 0 sets while `0xAE564` actively clears 2,474 times, and 2,556+2,542 `0xADEDA` checkpoints still miss the single `0xAF376` natural pulse. `probe_r203_writer1_af342_gate_closure.py` **11 PASS / 0 FAIL**; see [`r203_writer1_gate_closure_errata.md`](results/analysis/r203_writer1_gate_closure_errata.md).

**Prior commit (R199)**: Round 199 (P2 §4 FR80 UART1 autonomous bit-level RX virtual-clock sampling timing engine) — per Cypress/Infineon MB91610 FR80 Hardware Manual Ch.24 §24.5.1 Fig.24-13, Tables 24-6/7/8 and §24.4.8 BGR, adds default-off `D300_A_UART_RX_TIMING=1` (requires `D300_A_UART_BGR_TIMING=1`, A-CPU UART1 only): builds per-bit levels and mid-bit sample offsets `floor((2*pos+1)*bit_ns/2)` from `bit_ns=round(1e9/bps)`, then an independent `QEMUTimer(QEMU_CLOCK_VIRTUAL)` steps sample and end-of-frame boundaries emitting `RX-TIMING PLAN/SAMPLE/END` with `due/now`, decoded data and PE/FRE errors. All 10 selftest vectors (8 clean + 2 error counterexamples) PASS; 16 MHz natural RX injection yields 4 frames with 0 sample mismatches, the 8 MHz counterfactual doubles the bit period, and the default-off run under identical stimulus emits 0 RX-TIMING lines. `probe_r199_uart_rx_timing.py` **23 PASS / 0 FAIL**; see [`r199_uart_rx_timing.md`](results/analysis/r199_uart_rx_timing.md).

**Prior commit**: Round 198 (P1 §1 full-image closure and same-run gating of writer1's outer `[0x44C92].bit7` gate) — basic-block address-register tracking closes bit7 with 2 setters (`0xAF4CC`/`0xB81BA`), 6 clearers (active `0xAE55C`), and 5 testers mapped 1:1 onto R183's five parallel `wai_flg(10,0x4400,2)` waiters. In a 90 s `D300_B_TICK48=1` run, `0xAF4CC` sets bit7 2,499 times and `0xAE55C` clears it 2,498 times, with **2,750/2,750** `0xADEDA` checkpoints passing bit7=1: the outer gate is naturally satisfied, not the writer1 blocker. `probe_r198_writer1_44c92_bit7_gate_closure.py` **12 PASS / 0 FAIL**. See [`r198_writer1_44c92_bit7_gate_closure.md`](results/analysis/r198_writer1_44c92_bit7_gate_closure.md).

**Recent milestones (2026-12-30; full per-round log in [`docs/progress-log.md`](docs/progress-log.md))**

| Round | Finding | Topic report |
| --- | --- | --- |
| R212 | Default-off `D300_A_UART_TXFIFO_BIND=1` FR80 UART1 TX FIFO byte-to-shift-register level binding diagnostic model: enqueue/shift/flush replay + 11 selftest (8 frames/invalid bit_ns/FIFO order/FSEL route) + 16 MHz natural 05 00 traffic 0 mismatch + 8 MHz 2× + default-off 0 lines (34 PASS) | [`r212_uart_txfifo_bind.md`](results/analysis/r212_uart_txfifo_bind.md) |
| R206 | Default-off `D300_A_UART_RX_LINE=1` FR80 UART1 continuous asynchronous RX line model: start-edge/glitch filtering/inverted polarity/clock tolerance, 13 selftest + 16 MHz 4 frames 0 mismatch + 8 MHz 2× + `CLK_PPM=200000` counterfactual + default-off 0 lines (29 PASS) | [`r206_uart_rx_line.md`](results/analysis/r206_uart_rx_line.md) |
| R203 | Full-image gate closure and runtime gate-state forensics: errata to R191 (`0xAF342` is `0xAF30A` tail block, not `0xAF372` upstream gate) and R184/R195 (`[0x44C90].bit1` has 4 indirect-call static setters; runtime 0 via dormant path + `0xAE564` clearing), 11 PASS | [`r203_writer1_gate_closure_errata.md`](results/analysis/r203_writer1_gate_closure_errata.md) |
| R202 | `ICR01=[0x442]=0x1A` naturally enabled; excludes ICR-disable hypothesis for vec `0x11`, narrowing gap to the peripheral request line (7 PASS) | [`r202_a_vec11_icr01_enable_audit.md`](results/analysis/r202_a_vec11_icr01_enable_audit.md) |
| R201 | R200 upstream vec `0x11`/`0xA9560` reachability: TX buffer naturally ready while vec `0x11` three PCs are 0 (9 PASS) | [`r201_ser560_upstream_vec11_gate.md`](results/analysis/r201_ser560_upstream_vec11_gate.md) |
| R200 | Default-off `D300_A_SER560` minimal echo model and upstream reachability (0 `[0x566]` TX writes in 30 s, 9 PASS) | [`r200_a_ser560_min_model.md`](results/analysis/r200_a_ser560_min_model.md) |
| R199 | Default-off `D300_A_UART_RX_TIMING=1` RX autonomous bit-level sampling timing engine (8+2 selftest, 16 MHz 4 frames 0 mismatch, 8 MHz 2× counterfactual, default-off 0 lines, 23 PASS) | [`r199_uart_rx_timing.md`](results/analysis/r199_uart_rx_timing.md) |
| R198 | `[0x44C92].bit7` outer gate closure (2 setters / 6 clearers / 5 testers, 1:1 with five waiters); 2,750/2,750 checkpoints naturally bit7=1, active writers `0xAF4CC`/`0xAE55C` (12 PASS) | [`r198_writer1_44c92_bit7_gate_closure.md`](results/analysis/r198_writer1_44c92_bit7_gate_closure.md) |
| R197 | `D300_B_TICK48=1`: 11,413 `0xADEDA` checkpoints have 0 overlap with `[0x3F3FE].bit1` pulse windows (7 PASS) | [`r197_writer1_btick48_pulse_window.md`](results/analysis/r197_writer1_btick48_pulse_window.md) |
| R196 | KI#191: B `0x48/0x4E` identified as FR 16-bit Reload Timer ch.0; full scan confirms 6 startup `dmovh` sites and 0 callers of `0x0404AC`; real input clock/rate still unproven | [`r196_ki191_reload_timer_ch0_identity.md`](results/analysis/r196_ki191_reload_timer_ch0_identity.md) |
| R195 | `0x8ED40` has no byte state machine and never reads RDR; `0x55 0x57` is not a frame; missing natural vec `0x23` event after `0x8EC2A` (7 PASS) | [`r195_uart1_rx_callback_protocol.md`](results/analysis/r195_uart1_rx_callback_protocol.md) |
| R194 | `0x82E2A` middle exit `0x82F12` naturally writes `flag9 0x100`; records R192 erratum (7 PASS) | [`r194_82e2a_flag9_100_exits.md`](results/analysis/r194_82e2a_flag9_100_exits.md) |
| R193 | `[0x6].bit2` has no firmware setter in the entire image; dual gate blocks `[0x3FDF6]` source-block copy (8 PASS) | [`r193_6_bit2_3f7c9_gate.md`](results/analysis/r193_6_bit2_3f7c9_gate.md) |
| R192 | Erratum: `0x31×3` is B's real C01 version reply `"111"` (Ver.1.11); taking `0x825C6` is expected, not a P1 blocker (8 PASS) | [`r192_41a66_aa_handshake_branch.md`](results/analysis/r192_41a66_aa_handshake_branch.md) |
| R191 | `[0x3F3FE].bit1` sparse pulse misses 8,094 `0xADEDA` checkpoints; reconciles R153/R184 (11 PASS) | [`r191_writer1_3f3fe_bit1_pulse_window.md`](results/analysis/r191_writer1_3f3fe_bit1_pulse_window.md) |
| R190 | Default-off `D300_A_UART_WAVE_TIMING=1` autonomous bit-level TX virtual-clock engine (27 PASS) | [`r190_uart_wave_timing.md`](results/analysis/r190_uart_wave_timing.md) |
| R189 / R188 | A vec `0x25` / `0x560..0x567` serial-master window contract (10 PASS); excludes A self-TX closure (10 PASS) | [`r189_a_vec25_560_bit3_contract.md`](results/analysis/r189_a_vec25_560_bit3_contract.md), [`r188_uart1_natural_source_closure.md`](results/analysis/r188_uart1_natural_source_closure.md) |
| R186 / R185 / R184 / R183 | Selective gate optimization bundle; `D300_B_TICK48` model + full code review; `[0x44C90].bit1` three-PC audit; flag10 OR-wait semantics | [`r186_gate_opt_bundle_selective_adoption.md`](results/analysis/r186_gate_opt_bundle_selective_adoption.md), [`r185_b_tick48_vec18_model.md`](results/analysis/r185_b_tick48_vec18_model.md), [`r184_writer1_gate_bit1_44c90_audit.md`](results/analysis/r184_writer1_gate_bit1_44c90_audit.md), [`r183_writer1_flag10_4400_or_wait.md`](results/analysis/r183_writer1_flag10_4400_or_wait.md) |
| R182 / R181 / R180 | `[0x560].bit3` gate; `reglog-on-pc2` dual-PC sampling; B vec `0x18` audit (including ISR `0x1A` ACK erratum) | [`r182_a_560_bit3_vec25_gate.md`](results/analysis/r182_a_560_bit3_vec25_gate.md), [`r181_flag6_80_same_run_rearm.md`](results/analysis/r181_flag6_80_same_run_rearm.md), [`r180_b_vec18_icr08_source_audit.md`](results/analysis/r180_b_vec18_icr08_source_audit.md) |
| R172–R157 | DIM↔ICR link, Task6 startup chain, default-off `D300_A_D582`/`D300_A_DMA208` models, delayed UART1 diagnostic injection | [`docs/progress-log.md`](docs/progress-log.md), [`results/analysis/README.md`](results/analysis/README.md) |

**Documentation split and per-round tidy-up (README must not bloat per round)**: this file keeps only the current status and entry points; active issues live in [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md), the Round 171+ log in [`docs/progress-log.md`](docs/progress-log.md) (R27–170 archived in [`docs/archive/progress-log-r27-r170.md`](docs/archive/progress-log-r27-r170.md)), and topic reports in [`results/analysis/README.md`](results/analysis/README.md) (full per-round table: [`round-index-r28-r198.md`](results/analysis/round-index-r28-r198.md), [`round-index-r199-r209.md`](results/analysis/round-index-r199-r209.md), [`round-index-r210-r222.md`](results/analysis/round-index-r210-r222.md)). **Every automation round** tidies documentation per [`docs/DOCUMENTATION_GUIDE.md`](docs/DOCUMENTATION_GUIDE.md) and runs `qemu-fr/tools/audit_docs.py`, keeping active docs ≤100 KB with 0 broken links.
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
├── results/                 # 377 topic reports, screen gallery and probe artifacts (analysis/, ptp/, realos/, etc.)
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
| [`docs/`](docs/README.md) | Cross-stage topics, mandatory rules and [`progress-log.md`](docs/progress-log.md) (Round 2–209 per-round log) + historical archive (index in [`docs/README.md`](docs/README.md)) | [`cf-fw-update-chain.md`](docs/cf-fw-update-chain.md) (CF file I/O + firmware-update detection chain + Appendix A full `B3000112`/`B3000111` diff audit) · [`natural-boot-cf-trace.md`](docs/natural-boot-cf-trace.md) (natural boot to CF check/mount) · [`ghidra-reconstruction.md`](docs/ghidra-reconstruction.md) (Ghidra 11.3.2 reconstruction map in `<WORKSPACE>/gh\` outside the repo: FR base `0x80000`/`0x40000`, 11 persistent projects, function tables vs emulator anchors) · [`d300-open-source-references.md`](docs/d300-open-source-references.md) (external open-source references: three tiers, gap-to-project quick lookup, integrated/excluded list) · [`UPLOAD_RULES.md`](docs/UPLOAD_RULES.md) (**mandatory rules**: every upload must update README + no local host paths anywhere; verify with `check_upload_rules.py` before submitting; includes full local-path policy) |
| [`results/analysis/`](results/analysis/README.md) | **377 topic reports** + [screen gallery](results/analysis/ui_gallery.html) (180 real firmware screens, trilingual) + `screens/` (243 PNG) + `artifacts/` | [`results/analysis/README.md`](results/analysis/README.md) topic index |
| [`results/`](results/README.md) | Real-device PTP probes, RealOS active stats, archived `frbox/` | [`results/README.md`](results/README.md) |
| Repository root | [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md) open issues · [`BUILD.md`](BUILD.md) build entry + history · [`data/README.md`](data/README.md) firmware notes · [`emu/NOTICE.md`](emu/NOTICE.md) license | — |

## Compliance and further reading

- `data/B3000112.bin` is **modified D300 1.12B firmware** (64GB FAT32 patch v3, SHA-256 `5fe04aa17f9cdeb3d7510b97b67414ee6f0a8286d39ce6920778b202860e8d61`); release and download at **[D300 1.12b - 64GB FAT32 patch v3 (B3000112)](https://github.com/Pinksert/D300-64GB-FAT32-analysis/releases/tag/d300-112b-v3)**; file notes in [data/README.md](data/README.md).
- `data/A3000111.bin` and `data/B3000111.bin` are Nikon firmware images (already present in repository history, commit 8cdb101), used only for compatibility analysis; remove them before any external distribution. `emu/fr30.cpu` and `emu/fr30-opc.c` come from GNU binutils (GPLv3, see [emu/NOTICE.md](emu/NOTICE.md)). `data/*.bin` (including modified `B3000112`) are only for local QEMU probes and regression research; no distribution-license guarantee is provided, and compliance is the user's responsibility.
- Further docs: [qemu-fr/README.md](qemu-fr/README.md) (stage 1/2 engineering details) · [qemu-fr/docs/README.md](qemu-fr/docs/README.md) (engineering topic index) · [display-controller.md](qemu-fr/docs/display-controller.md) · [gate-and-boot-stub.md](qemu-fr/docs/gate-and-boot-stub.md) · [progress-log.md](docs/progress-log.md) · [d300-open-source-references.md](docs/d300-open-source-references.md) (curated external open-source projects relevant to improving this emulator) · [KNOWN_ISSUES.md](KNOWN_ISSUES.md) · [BUILD.md](BUILD.md).
