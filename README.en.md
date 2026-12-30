# Nikon D300 Firmware Emulator · QEMU `fr-softmmu`

<p align="center">
  <a href="README.md"><img src="https://img.shields.io/badge/中文-README-lightgrey?style=for-the-badge" alt="中文"></a>
  <a href="README.en.md"><img src="https://img.shields.io/badge/English-current-blue?style=for-the-badge" alt="English"></a>
</p>

> **The only runtime is QEMU 8.2+ `fr-softmmu` (`qemu-system-fr`)**, supporting both Nikon D300 A/B big-endian firmware sections (`-M d300-a` / `-M d300-b`). The early pure-Python implementation `emu/frbox` is kept only as a **read-only Oracle** for generating golden snapshots and verification baselines.

| Area | Status (2026-12-30, Round 185) |
| --- | --- |
| Instructions & semantics | 168/168 encodings covered; A/B golden snapshots **35/35 bit-exact**; checkpoints **13/13**; zero difference in per-instruction PC sequences |
| Firmware upgrade chain | Full chain runs without ROM substitutes (`0x17AC50` → record area written → main upgrade → image rewritten); fault/power-off/negative-path/timing profiles all covered by regression |
| Display & operation | 180 real firmware contexts rendered as 640×480 8bpp screens; Web console + live-cmd menu mapping (71 states / 768 bindings); [screen gallery](results/analysis/ui_gallery.html) |
| Dual-CPU IPC & protocol | A↔B confirmed as a **1-byte full-duplex SPI shift register**; `cmd 0x02` passes naturally on both firmwares (zero synthetic bytes, `D300_A_UART3_TX_ANY_RX=1`); integrated into `d300_ab_bridge.py` as `--spi-duplex` with continuous clocking, B-side TX poll/response and A-side length/check gates dynamically closed |
| Full acceptance | `qemu-fr/tools/gate_all.sh` **71/71 dimensions pass, 0 SKIP, 0 FAIL** (`SPEC=37 PARITY=8 BASELINE=5 STUB=21`); `audit_assertions.py` audits **349 committed probes (350 on disk including concurrent uncommitted R184): 0 FAIL / 76 existing WARN** |
| P1 progress | `[0x456D7]` corrected to a `stacd & 0x0F` four-way dispatch (`==4→set_flg(6,0x80)`, `0xB→0x40`, `1→0x100`, `2→0x20`, else bypass); only immediate `0x0AC9AA sta_tsk(7,0x24)` arms `0x80` and naturally executes `0xAA160 set_flg(6,0x80)` (2/2 reproduction), while Task1 `0x8193C` (`0x11`) only reaches `0x100`; Task4 `0x8C562` / 3rd `0x8C600` write still require R159 late UART1 injection ([`r173_task7_flag6_80_stacd_gate.md`](results/analysis/r173_task7_flag6_80_stacd_gate.md)); R174 narrows natural `flag6 0x1000` producers to `0x08144E`/`0x0AA1EA`, with Task4 calling `0xAC930` twice to clear bit7=`0x80` while preserving bit12 (R176 correction) before re-arming `0x0AC9AA` via `0xAC996 pol_flg` ([`r174_flag6_1000_producer_gate.md`](results/analysis/r174_flag6_1000_producer_gate.md)); R175 corrects `0xAC930` `btsth` masks to `0x10/0x20/0x80` and shows `[0x3FAF0/1]`/`[0x3F7A1]` stay `0x00` (no hardware latch), leaving `pol_flg` naturally reachable ([`r175_ac930_gate_masks_writers.md`](results/analysis/r175_ac930_gate_masks_writers.md)); R176 corrects `clr_flg` to a keep-mask (`flg & clrptn`), so `0xAC942` is the sole clearer of `flag6 0x80` and the pulse window with `0xAA160` re-arming is the remaining natural gap ([`r176_flag6_80_clear_rearm_pulse.md`](results/analysis/r176_flag6_80_clear_rearm_pulse.md)); R177 closes the clear→re-arm pulse with a single-run store-watch on flag6 mode word `0x45C90`, showing bit7 stays set long-term and adding the TA_CLR whole-word clear path ([`r177_flag6_mode_word_pulse.md`](results/analysis/r177_flag6_mode_word_pulse.md)); R178 contrasts `flag6 0x80` persistence against `flag7 0x2000` absence in one run, closing all intermediate gates and reducing the first natural gap to post-install UART1 RX byte source ([`r178_flag6_80_vs_flag7_2000_task4_gate.md`](results/analysis/r178_flag6_80_vs_flag7_2000_task4_gate.md)); R180 shows B-side vec `0x18` firmware config is complete and the remaining gap is a QEMU B hardware-timer model gap ([`r180_b_vec18_icr08_source_audit.md`](results/analysis/r180_b_vec18_icr08_source_audit.md)); R181 adds the default-off `fr-cpu.reglog-on-pc2` dual-PC sampler, showing a stable same-run `0xAC942`→`0xAA160` order in 4/4 runs and cross-checking kernel `0xFEDD6`/`0xFEEA4`/`0xFED42` writes ([`r181_flag6_80_same_run_rearm.md`](results/analysis/r181_flag6_80_same_run_rearm.md)); R182 narrows the Task6/vec `0x25` gap to an external `[0x560]` bit3 setter (`0xA93AE` requires `&0x08` to raise `flag4 0x400`; no firmware bit3/bit4 setter exists, [`r182_a_560_bit3_vec25_gate.md`](results/analysis/r182_a_560_bit3_vec25_gate.md)); R183 corrects R153's "three flag10 `0x4400` delivery branches" (`0xAEBC4`/`0xAEC84`/`0xAED1E`): full-image decoding finds exactly **5 competing `wai_flg(10,0x4400,2)` waiters** and no immediate `set_flg(10,0x4400)`, while RealOS `mode=2` is an OR wait; `0xAF648 set_flg(10,0x4000)` naturally satisfies it in 3/3 runs (~97M-step window) and `0xAF7B6 set_flg(10,0x0400)` forms a disjoint second window after the clear, with zero simultaneous `0x4400` bits — excluding the AND-coexistence hypothesis and narrowing writer1 to the upstream `[0x44C92]` bit7 / `[0x3F3FE]` bit1 gates ([`r183_writer1_flag10_4400_or_wait.md`](results/analysis/r183_writer1_flag10_4400_or_wait.md)); R170 confirmed natural G6 writer `0xAF6B6` and `0x81960→0x8C79C`; R185 adds default-off B-side `0x48/0x4E` MMIO-contract periodic model `D300_B_TICK48` (errata for R180: ISR `0x04047A dmovh dir9=0x27` writes `[0x4E]=0x1A` MMIO ack rather than "no MMIO ack", and prior V54 `dev_tick18` / `fr-cpu.tick-every` facilities were omitted); without `D300_TIMER_TICK` or `D300_CF`, firmware writing `0x1B` drives `vec 0x18` -> ISR `0x1A` ack -> 64-bit tick counter increments -> Task17 `0x019EAA6` `cmd09` naturally (probe 9 PASS / 0 FAIL; period is a model parameter, KI#191 real device/frequency still open; see [`r185_b_tick48_vec18_model.md`](results/analysis/r185_b_tick48_vec18_model.md)) plus full code review ([`code_review_r185_all.md`](results/analysis/code_review_r185_all.md)) |
| P2 peripherals | Default-off DIM `IOS[0]`↔ICR vec `0x3F` level-source cross-link (`D300_A_DIM_ICR_LINK=1`/`D300_A_DIM_ICR_LINK_SELFTEST=1`, requires `D300_A_DIM=1`+`D300_ICR=1`+`D300_ICU_ICR_LEVELS=1`): 4 live samples (ICR23=23/ICR47=30/disabled/0x0F→16) plus natural-firmware IOS=1/0 and link-off counterfactuals all PASS ([`r172_dim_icr_link.md`](results/analysis/r172_dim_icr_link.md)) |
| Gate speedup | `gate_all.sh` keeps `GATE_JOBS=1`/`GATE_INNER_JOBS=1` order/criteria compatible and adds `SKIP_SLOW`, `GATE_TIER_FILTER`, per-dimension timing, `GATE_SLOWEST (Top 10)`, LPT Top-10 scheduling and default-off `GATE_FAIL_FAST`/`GATE_CACHE`/`GATE_DIFF_FILTER` (`GATE_CACHE` key covers QEMU, firmware, all `tools` scripts, Oracle, `D300_*` env and command line — verified to invalidate on a single `.py` edit). Fixed `fw_full`/`fw_faults` fixed-socket collisions (profile+pid unique paths), replaced 4 global QEMU process-count assertions with own-PGID/cmdline checks, removed `flock` group locks, and added `GATE_INNER_JOBS`-bounded inner pools to the three key-navigation probes with cross-process port allocation lock. On 12 cores: `GATE_JOBS=12` **328 s / 71/71 PASS**, `GATE_JOBS=12 GATE_INNER_JOBS=2` **304 s / 71/71 PASS** (23% vs previous 396 s, ~5.4× vs ~1642 s serial; `GATE_INNER_JOBS=3` oversubscribes and flakes) |
| Continuous maintenance | Unbounded hourly automation follows [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md) §6 for single-gap P1 forensics, document/baseline sync and static gate-maintenance checks (**no full `gate_all.sh`**); after `audit_assertions.py`/`audit_boundaries.py`/`check_upload_rules.py` pass, it syncs README and commits/pushes to GitHub |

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

**Latest commit**: Round 185 (2026-12-30) — adds default-off B-side low-page `0x48/0x4E` MMIO-contract periodic event-source model `D300_B_TICK48` (firmware `[0x4E]=0x1B` arms, ISR `0x1A` ack keeps period running, `0x00` stops, `qemu_register_reset` registered, byte-exact default off; period `D300_B_TICK48_PERIOD_US` default 5000 us is an explicit model parameter, KI#191 real silicon identity/frequency still open) and completes a full static/targeted code review (fixed `audit_boundaries.py` cross-drive `--json` crash, documented `D300_GDB_TIMEOUT` and gate tuning vars, hardened `GATE_CACHE` with `emu/*.py` hashing and atomic `mv` writes, removed dead `run_guard` and invalid escapes; 130/130 `.sh` `bash -n` pass, `probe_reset_devices.py` 26/26 pass, `audit_assertions.py` 0 FAIL / 76 existing WARN). Without `D300_TIMER_TICK` or `D300_CF`, `probe_r185_b_tick48_vec18_model.py` **9 PASS / 0 FAIL**. See [`r185_b_tick48_vec18_model.md`](results/analysis/r185_b_tick48_vec18_model.md) and [`code_review_r185_all.md`](results/analysis/code_review_r185_all.md). Prior Round 183 (2026-12-30): P1 §1 RealOS OR-wait semantics and five competing waiters for writer1 `wai_flg(10,0x4400,2)`: full-image decoding via `emu/fr_emu.py` plus first-hand `d300_itron_flg.c`/`emu/frbox/itron.py` semantics show `mode=2` is an OR wait with exactly 5 `wai_flg(10,0x4400,2)` sites (`0xADEF6`/`0xAEC6A`/`0xAED10`/`0xAEDE6`/`0xB8010`) and no immediate `set_flg(10,0x4400)`, correcting R153's "three delivery branches". In 3 × 60 s same-run dual-PC samples (`reglog-on-pc`/`reglog-on-pc2`) plus store-watch on flag10 mode word `0x45CD0`, `0xAF648 set_flg(10,0x4000)` naturally satisfies the wait in 3/3 runs (~97M-step window), and `0xAF7B6 set_flg(10,0x0400)` forms a disjoint second window after the clear; `0x4000` and `0x0400` are never simultaneously set, excluding the AND-coexistence hypothesis and narrowing writer1 to the upstream `[0x44C92]` bit7 / `[0x3F3FE]` bit1 gates. `probe_r183_writer1_flag10_4400_or_wait.py` **9 PASS / 0 FAIL**; see [`r183_writer1_flag10_4400_or_wait.md`](results/analysis/r183_writer1_flag10_4400_or_wait.md). Prior rounds: 182 (Task6/vec `0x25` `[0x560]` bit3 gate narrowing, 8 PASS), 181 (default-off `reglog-on-pc2` same-run `flag6 0x80` clear→rearm order, 11 PASS), 180 (B-side vec `0x18` ICR08 natural-source audit, 9 PASS).

**Earlier Round 172 / 171 / 170 / 169**: Round 172 default-off DIM `IOS[0]`↔ICR vec `0x3F` level-source cross-link (26 PASS, [`r172_dim_icr_link.md`](results/analysis/r172_dim_icr_link.md)); Round 171 ICR pending-request rearbitration pure function (16 PASS, [`r171_icr_pending_rearb.md`](results/analysis/r171_icr_pending_rearb.md)); Round 170 `D300_A_DMA208_DELAY_US` falsifies the writer1 phase hypothesis and confirms natural G6 writer `0xAF6B6` (11 PASS, [`r170_dma208_delay_writer1_phase.md`](results/analysis/r170_dma208_delay_writer1_phase.md)); Round 169 (2026-12-30) — P2 §4 Flash model: default-off SST39VF6401B datasheet Device ID option (`D300_FLASH_SST_ID_6401B=1`, SST profile only): `0x90` ID and CFI `0x02..0x03` mirror switch from legacy `00BF/234A` to the DS20005008B/C Table 3 official `00BF/236D`, while manufacturer high 16 bits, other CFI bytes, timing and command set stay unchanged; with Spansion profile enabled Spansion wins. `probe_r169_flash_sst_id_6401b.py` **10 PASS / 0 FAIL**, existing `probe_flash_model.py` remains 98/98; see [`r169_flash_sst_id_6401b.md`](results/analysis/r169_flash_sst_id_6401b.md).

**Earlier Round 167** (2026-12-30) — default-off FR60 DIM `DICR 0x38` alias model option (`D300_A_DIM_ALIAS38=1`, requires `D300_A_DIM=1`): `d300_dim.c/.h` adds `D300_DIM_DICR38 0x00000038U` and conditional `dicr38_iomem`, sharing the same state, `d300_dim_byte_ops` and IRQ path with `0x44`; the real `address_space` self-test round-trips both ways (write `0x38=1` → read `0x44`/`0x38=1`; write `0x44=0` → read both 0), while without the alias env there are zero `FR-DIM-ALIAS` lines and the original 12 `FR-DIM-TEST` plus `probe_r74_dim.py` 23/23 remain unchanged. `probe_r167_dim_alias38.py` **12 PASS / 0 FAIL** (7 static + 5 dynamic); see [`r167_dim_alias38.md`](results/analysis/r167_dim_alias38.md).

**Earlier Round 164 (2026-12-30)**: `D300_A_D582` log-denoise observability switch (default off `D300_A_D582_LOG_QUIET=1`, requires `D300_A_D582=1`): `D300AD582` gains `bool log_quiet` controlling only the `FR-A-D582` `LOG_UNIMP` in `timer_cb`; trigger/timer/IRQ/register semantics unchanged. `probe_r164_d582_log_quiet_observability.py` **8 PASS / 0 FAIL** (10 s three-way: default 3118 logs/ISR 3118, `QUIET=1` 0 logs/ISR 3180, `QUIET=0` 3127/3127). See [`r164_d582_log_quiet_observability.md`](results/analysis/r164_d582_log_quiet_observability.md).

**Earlier Round 163 (2026-12-30)**: read-only evaluation of `D300_A_D582` re-arm and log flood: the C model `D300AD582` has only `pending` (no `fired/armed` latch), and `timer_cb` only clears pending, sets `regs[5]` bit0, requests vec `0x1D`, and emits the `FR-A-D582` `LOG_UNIMP` log; it does not call `update/timer_mod`. The firmware vec `0x1D` ISR `0x080C24` → slot `0x3F050` handler `0x0AE08A` (state2) → `0xAE0FE call 0xAF4A6` → `0xAE100` writes `0xAE08A` back to the slot; `0xAF558..0xAF570` rewrites `[0x582]`/`[0x585]=0x10` on every event, while the `0xAF5E2` clear block (`0xAF600/0xAF612` clear `0x585`/slot) is followed by the state2 rewrite. In 10 s, 11 runs (9 on + 2 off controls, concurrency 4): 2642–2850 log lines, `0x080C24` 2660 matching logs 1:1, `0xAF568` 2723, `0xAF570` 2680, `0xAF600` 2691, `0xAF612` 2698, `0xAE0FE` 2678, `0xAE11E` 2649; D582-off controls show `0x080C24=0`/log 0/`0xAF570=4`. Conclusion: a finite burst driven by the firmware re-arm loop, not a model pending self-loop; not a claim of fully natural dual-firmware linkage. 6 static + 8 dynamic + 1 summary, `probe_r163_d582_rearm_and_log_flood_evaluation.py` **15 PASS / 0 FAIL**. See [`r163_d582_rearm_and_log_flood_evaluation.md`](results/analysis/r163_d582_rearm_and_log_flood_evaluation.md).

**Earlier Round 162 (2026-12-30)**: audited all 10 A-side Task6 `sys_sta_tsk(6,*)` sites (stacd=0/1/2/3/4; stacd=1 only `0x822A2/0x8A850`, stacd=2 only `0x816D2/0x81AB2/0x8A87E`): Task1 `0x81400` Path B issues `sta_tsk(6,2)` at `0x816D2` and sets `[0x45571]` bit7=`0x80` at `0x816D8`, so the fallback `0x81AB2` inside `0x81A2C` is always skipped by the `btsth #8` gate (`bne→0x81AC8`); Task2 command-table entry index 14 `"GE"` (`0xE3D04→0x8A838`) is a sequential launcher `clr_flg(4,~0x2000)→0x8A850 sta_tsk(6,1)→wai_flg(4,0x2000,2)→clr_flg→0x8A87E sta_tsk(6,2)→wai_flg(4,0x2000,2)`, but Task2 entry `0x89632` has 0 hits in 90 s. 90 s, 20 runs (13 baseline reglog + 1 stw + 6 diagnostic reglog, concurrency 6; all `phase=spi`/`error=None`, `b_count=1124–1184`); 7 static + 7 dynamic + 1 summary, `probe_r162_task6_all_sta_tsk_sites_and_task2_ge_handler.py` **15 PASS / 0 FAIL**. See [`r162_task6_all_sta_tsk_sites_and_task2_ge_handler.md`](results/analysis/r162_task6_all_sta_tsk_sites_and_task2_ge_handler.md).

**Earlier Round 161 (2026-12-30)**: traced the upstream of Task6 `stacd=1`: Task1 (`0x8133A`) takes the `0x8135C cmp #0,r8` gate (r8=0 here) and calls `0x81400` at `0x81360`; `0x81400` initializes flags then calls scheduler `0x81744` at `0x8145A..0x81462` with `r4=1/r5=0xC/r6=0x8225E`, writing `[0x417F0]=0xC`, `[0x417EC]=0x8225E`, `[0x3F404]|=2`; dispatcher `0x80588` (word table `0xFFF50`) calls `0x8223A` via `0x80602 btstl #2`, which decrements the countdown and fires `0x8225E→(10)0x82278 set_flg(9,0x400)→(8)0x82298/0x822A2 sta_tsk(6,1)→(30)0x822B6 set_flg(9,0x200)`; Task6 then enters `0xA6A30` with r4=1 and blocks at `0xA7FC6 wai_flg(4,0x780,2)`, while Task1's later `0x816D2 sta_tsk(6,2)` returns `r12=0xFFFFFFC1` (E_OBJ). 90 s, 12 runs (10 reglog + 2 stw, concurrency 6; all `phase=spi`/`error=None`, `b_count=1124–1148`); 7 static + 14 dynamic + 1 summary, `probe_r161_task1_boot_timer_chain_spawns_task6_stacd1.py` **22 PASS / 0 FAIL**. See [`r161_task1_boot_timer_chain_spawns_task6_stacd1.md`](results/analysis/r161_task1_boot_timer_chain_spawns_task6_stacd1.md).

**Earlier Round 160 (2026-12-30)**: re-ran the g4b configuration (`D300_A_D582=1`) with `setflg-on-pc=0x81720` removed to test the natural G4b (`0x81720 wai_flg(4,0x800,2)`) path: 7 static + 13 dynamic + 1 summary, `probe_r160_task6_stacd1_blocks_g4b_case2.py` **21 PASS / 0 FAIL**; 90 s, 12 runs (10 reglog + 2 stw, concurrency 6; all `phase=spi`/`error=None`, `b_count=1126–1133`). Key finding: Task6 was already started early (step≈1.3e8) by `0x822A2 sys_sta_tsk(6,1)` (entry `0xA6A30`, r4=1), ran case1 and blocks forever at `0xA7FC6 wai_flg(4,0x780,2)`; Task1's later `0x816D2 sta_tsk(6,2)` returns `r12=0xFFFFFFC1` (E_OBJ, `0x816D4` 1 hit), so Task6 case2 PCs `0xA6CB2`/`0xA6CC4`/`0xA6CDC`/`0xA6D16` are all 0 hits (`0xA89EE` never entered), and Task1 blocks at `0x81720`; stw flag4 pattern `0x45C70` shows no `0x800` set (only `0x2000` at step 2,362,983,396 from another writer), stw `0x45571` shows `0x816D8` setting `0x80`. See [`r160_task6_stacd1_blocks_g4b_case2.md`](results/analysis/r160_task6_stacd1_blocks_g4b_case2.md).

**Earlier Round 159 (2026-12-30)**: added default-off diagnostic injection knobs to the bridge (`a_uart1_late_pairs=0` in `d300_ab_bridge.py`; default path unchanged, no QEMU C model/default-env change) to test sending extra A-side UART1 RX bytes after `0x8ECA8`. This lets writer B (`0x8ED40→0x8EC34(0x12,0x8ECCC)` → vec `0x1E` → `0x8ECCC` → `0x8ECFE set_flg(7,0x2000)`) run naturally for the first time: 90 s, 20 runs (4 baseline + 14 late-injection reglog + 2 stw, concurrency 6); baseline `0x8ECFE`/`0x8ED40`/`0x8199A` are 0 and `0x8C600=2`; with 15 late byte pairs, `0x8ED40`/`0x8ECFE`/`0x8EB9E`/`0x96AA4`/`0x8C562` hit 15 each, vec `0x23` accepted 22 (7+15), UART1 RX IRQ log 22 lines, stw flag7 `0x45CA0` shows `0xFED42` setting `0x2000` 15 times and `0xFEDD6` clearing it 15 times; Task4 returned from `0x8EB7A` and once reached `0x8C5EC→0x8C600 set_flg(1,0x8000)` (`0x8C600` 3 hits = 2 boot + 1 late; stw flag1 `0x45C40` shows `0x4220→0xC220`), Task1 returned from `0x8C79C` (only 1 hit) and ran through `0x81972→0x81980 wai_flg(9,0x100,2)→0x81984→0x81996`, `0x8136C call 0x8199A` (`0x8199A`/`0x819DE` 1 each), `0x81378`/`0x813D6` 1 each, and finally `0x813F2 int 0xEB sys_ext_tsk` self-terminated (`0x813FE ret=0`); writer C is still 0-hit and only 1 of 15 `0x8C562` hits continued to `0x8C5EC`. `probe_r159_flag7_2000_late_uart1_unlock.py` **15 PASS / 0 FAIL** (6 static + 8 dynamic + 1 summary). See [`r159_flag7_2000_late_uart1_unlock.md`](results/analysis/r159_flag7_2000_late_uart1_unlock.md).

**Earlier Round 158 (2026-12-30)**: read-only forensic round on the trigger conditions of the three natural `flag7 0x2000` writers (`0x8E954`/`0x8ECFE`/`0x8ED3C`); no model/default-path change. All three are slot callbacks: vec `0x12` ISR `0x080A22` reads slot `0x3F024` (chain `0x8E87E→0x8E91A`; no QEMU device requests vec `0x12`), vec `0x1E` ISR `0x080C52` (gated by `[0x595]` bit0) reads slot `0x3F054` (chains `0x8ED40→0x8ECCC`, `0x8ED02→0x8ED16→0x8ED2A`), vec `0x23` ISR `0x080D8A` reads slot `0x3F074`; each writer clears its own slot before `set_flg(7,0x2000)`. Task4 `0x8EB2C`: `0x8EB52→0x8EBA0` installs `[0x3F074]=0x8ED40`, `0x8EB6A→0x8EC34` installs `[0x3F054]=0x8ECA8`, then blocks at `0x8EB7A wai_flg(7,0x2000,2)`. Dynamic (g4b+D582, 70 s, 12 runs, concurrency 5): `0x8EC2A` really writes `[0x3F074] 0→0x8ED40` (step 3,146,632,123) and `0x8EB7A` hits once (step 3,146,632,235, +112 steps, r5=7/r6=0x2000/r7=2); in the same run all 7 vec `0x23` (UART1 RX, max step 2,720,681,233) and 7 vec `0x1E` happen before the install, the only post-install vec `0x1E` dispatches slot `0x3F054=0x8ECA8`, and there is no post-install vec `0x23`; `0x8ED40`/`0x8ECFE`/`0x8ED3C`/`0x8E954` all 0, vec `0x12` accepted 0, `0x8EC34` is called exactly once (r5=0x8ECA8). Conclusion: writer B needs a vec `0x23` after `0x8EC2A` (installing `0x8ECCC` into `0x3F054`) plus a vec `0x1E`; writer C needs three vec `0x1E` after `0x8EB7A` returns; writer A needs a vec `0x12` device source — the missing piece is event-source timing rather than a firmware branch. Gap-3 quantification: in 70 s `FR-A-D582` 2647 lines = 2647 accepted vec `0x1D`, `FR-A-D592` 8 lines = 8 vec `0x1E`. `probe_r158_flag7_2000_writer_triggers.py` **15 PASS / 0 FAIL** (6 static + 8 dynamic + 1 summary). See [`r158_flag7_2000_writer_triggers.md`](results/analysis/r158_flag7_2000_writer_triggers.md).

**Earlier Round 157 (2026-12-29)**: located and filled the A-side low-page DMA completion gap with an opt-in, default-off `D300_A_DMA208=1` model: `0x80CB6` is the vector-table `0xFFF78`/vec `0x21` ISR, and `0x80CBE` is its `[0x3F064]` slot dispatch; `0xAF79C` reads `[0x20D]&7==3` and sends flag10 `0x0400` via `0xAF7B6`. Only `0x80CD0`/`0xAF79E` reference `[0x20D]` immediately; no firmware instruction writes completion code 3. QEMU previously mapped `0x000–0xFFF` as plain `d300-a.mmio` RAM with no vec `0x21` source. The new `D300ADma208` (0x208–0x20F, 8 B big-endian) raises `[0x20D]|=0x0B` and vec `0x21` level 0x10 0.2 ms after `0x208.bit7` starts, latches `fired`, and cancels timer/IRQ when `0x208.bit7` clears. Dynamic (g4b+D582, 70 s, 10 runs: 2 off + 8 on, concurrency 5): both off runs stayed silent; 5/8 on runs raised `FR-A-DMA208 status=0x1b` and accepted `vec=0x21→0x00080cb6`; stw captured `0xAF3E0` `[0x208]` `0x18→0x98` and `0xAF42C` clearing `[0x20C]` from `0x041b0002` (`[0x20D]=0x1B`) to 0; `0xAF7B6` hit twice (`r4=0xA/r5=0x400/r12 low byte 0xD0`), truly sending flag10 `0x0400`. The non-zero-slot ISR skips `0x80CD4 bandl` via the `bra` delay slot, so status survives until `0xAF3E4` cleanup. writer1 still took `0xADEE2` 32 times and `0xADFC2=0`; the bit1 window is only about 5.4k steps (start→cleanup +5404). Boundary: 0.2 ms/fixed level 0x10 is a diagnostic model, 5/8 on runs are sparse, and the chain still depends on g4b+D582 diagnostics, not fully natural linkage; no poke or B-side forgery. All 10 runs were `phase=spi`/`b_count=944–948`. `probe_r157_dma208_vec21_completion.py` **13 PASS / 0 FAIL** (6 static + 6 dynamic + 1 summary). See [`r157_dma208_vec21_completion.md`](results/analysis/r157_dma208_vec21_completion.md).

**Earlier Round 154 (2026-12-29)**: integrated the supplied default-off `D300_A_D582` (A `0x580–0x58F` / vec `0x1D`, symmetric to R13 `D300_A_D592`) into `qemu-fr/hw/fr/nikon_d300.c` (only corrected the comment register offsets to `0x583(regs[3])`/`0x585(regs[5])`; trigger/timer semantics unchanged; default off, default env/baseline unchanged). (1) Static: `D300AD582` 16-byte MMIO at priority 3, trigger `regs[3]&3==3 && regs[5]&0x10`, after 0.2 ms sets `regs[5]` bit0 and requests vec `0x1D` level `0x10`; ISR `0x080C24` clears `[0x585]` bit0 then calls slot `0x3F050` (`0xAE08A`); `0xAE13A` sets `[0x44C92]` bit6 and `0x156` sets `[0x3F404]` bit7; writer2 guard `0x8062A` / entry `0x8062E`. (2) Dynamic (25 runs = 17 g4b + 3 staged + 5 off; g4b/staged 50 s, off 25 s, concurrency 4; all `phase=spi`/`error=None`, `b_count` 534–764): with `D300_A_D582=1`, `0x80C24`/`0xAE13A`/`0xAE156` each hit 16 (reglog cap) and `FR-A-D582` logs 2589–2854 lines; writer2 `0x8062A`/`0x8062E` each 16, first natural entry; with diagnostic `setflg-on-pc=0x81720` flag4 `0x800`, Task1 hits `0x81720`/`0x81732`/`0x8195E`/`0x81960` once each and stops after the second `0x8C712` call at `0x8196E` (`0x81970=0`, never reaches `0x8199A`/`0x819DE`/`0x8136C`). Writer1 `0xADEDA=16` but `0xADEE8`/`0xADFC2` and flag10 `0x4400` producers `0xAEBC4`/`0xAEC84`/`0xAED1E` remain all 0. Default-off control has `FR-A-D582=0`, `0x8062E`/`0xADEDA`/`0x80C24`/`0xAE13A` all 0 and preserves `0x8195E=1`; staged+D582 stops at G4b (`0x81720=1`/`0x81732=0`/`0x8195E=0`). (3) Boundary: retained trigger bits cause repeated re-arming / about 2.6k–2.9k IRQ logs per 50 s (model semantics unchanged; edge/arm-clear behavior to evaluate later); passing G6 relies on diagnostic `setflg-on-pc=0x81720`, not fully natural linkage. `probe_r154_d582_vec1d_g6_writer2.py` **13 PASS / 0 FAIL** (5 static + 7 dynamic + 1 summary). See [`r154_d582_vec1d_g6_writer2.md`](results/analysis/r154_d582_vec1d_g6_writer2.md).

**Previous Round 148/143/142/141/139/138/137/136/135 (2026-12-29)**: Round 148 added existing default-off `D300_CF=1`+`D300_TIMER_TICK=1` on top of R147 G1: B Task17 passed `0x1391F0 sys_dly_tsk(1)` and naturally sent cmd09, A G4/G5 cleared, and Task1 reached the new blocker G6 `0x8195E wai_flg(1,0x4000,2)` (24 PASS, [`r148_btick_task17_cmd09_g4_818c4.md`](results/analysis/r148_btick_task17_cmd09_g4_818c4.md)); Round 143 read-only dual-firmware follow-up (unique dispatcher of slot `0x3F0E4` is A vec `0x3E` ISR `0x8129C`/`0x812F0`; vec `0x3E` and `[0xB1]` event source missing; **11 PASS / 0 FAIL**, see [`r143_vec3e_slot3f0e4_dispatcher.md`](results/analysis/r143_vec3e_slot3f0e4_dispatcher.md)); Round 142 corrected dual-firmware semantics (A-side flag4 writer callback-slot ownership, B-side `0x12E4C8` not a permanent wait, **15 PASS / 0 FAIL**, see [`r142_flag4_writer_callback_semantics.md`](results/analysis/r142_flag4_writer_callback_semantics.md)); Round 141 reviewed task-table offsets and Task1/Task6 blocks (`0x81622`/`0xA7FC6`, `18 PASS`; its "all after `0xA7FC6` / Task6 self-lock" claim is corrected by R142); Round 139 verified attachment §9 read-only (`0xACD18 btstl #8` tests `[0x3F0EA].bit3`, `0xACD10 btsth #8,r9` tests `[0x3F5D4].bit7`; in the 38 s zero-knob run the real path is `0xACCF2 -> 0xACD02 -> 0xACDAA -> sys_ext_tsk -> 0xADEC8 wai_flg(0xA,0x2800,2)`; its B permanent-wait `0x12E4C8` claim is corrected by R142; `[0x3F5D4].bit7` and `[0x3F0EA].bit3` are set as a pair by `0x825AE/0x825AC`; the count is bistable in `{231/216/2, 250/236/4}`; **10 PASS / 0 FAIL**, see [`r139_a_exit_gate_3f0ea.md`](results/analysis/r139_a_exit_gate_3f0ea.md), with its EA bit7 setter conclusion corrected by R140); Round 138 landed the two stage-1 de-knob proposals as default-off switches (`D300_A_UART3_MODE2_TX_ACK=1`, `D300_CTR5C_SPI_GATE_NATURAL=1`; `probe_r138_zero_knob_stage1.py` **10 PASS**, see [`r138_zero_knob_stage1.md`](results/analysis/r138_zero_knob_stage1.md)); Round 137 verified the attachment's B-side `cmd 0x09` send chain and `[0x9F59705A]` writers (**15 PASS**, [`r137_cmd09_enqueue_705a.md`](results/analysis/r137_cmd09_enqueue_705a.md)); Round 136 pinned Task1 state-1/0x10 activation behind state-0 host `0x081400` returning (**18 PASS**, [`r136_task1_state_activation.md`](results/analysis/r136_task1_state_activation.md)); Round 135 located the consumer A block at `0x081700 wai_flg(9,0x800,2)` (**14 PASS**, [`r135_9dc94_return_81700_gate.md`](results/analysis/r135_9dc94_return_81700_gate.md)).


**External reference update (2026-12-29)**: [`docs/d300-open-source-references.md`](docs/d300-open-source-references.md) now lists six previously uncovered public projects/resources — `marcuslow/D3-Manual-focus-Epic`, `ioelectro/fujitsu-dev`, `davidgfb/NikonHacker`, `noahengelking/nikon-d7500-firmware-notes`, `AL-255/Awesome-Camera-Hacking`, and the apertus Lens Mounts Wiki — filed into tiers 1–3 as same-generation EXPEED 1/FR dual-firmware evidence, Softune simulator, NikonHacker B-firmware archive, offline validation engineering, camera-hacking index, and F-mount protocol pointers, with the §5 quick lookup updated accordingly. All six are candidates only (not yet adopted); the already-adopted list and the 71-dimension gate behavior are unchanged. Also fixed documentation-consistency issues: corrected Ghidra `FujitsuFR` to a manually installed third-party module (not bundled upstream), split the glued §4.5 table row, clarified the §4.5 anchor/baseline, repaired the dead link and old repository name in `docs/03-frbox.md`, unified the README tree root to `Nikon-D300-QEMU/`, and removed the top-level placeholder wording in the references doc.

**Documentation tidy-up (2026-12-29)**: trimmed [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md) (462 lines / 157.9 KB -> 397 lines / 57.4 KB): the Round 48–136 forensic log under §1.1 and the old long "latest commit" row moved to [`docs/archive/known-issues-open-issue-details-r48-r136.md`](docs/archive/known-issues-open-issue-details-r48-r136.md) (pre-tidy snapshot, preserved verbatim except relative link prefixes); active open items collapse to seven selectable sub-items, the baseline table becomes one-line summaries, and audit/report counts are corrected (307 probes / 75 WARN; `device_vars=261`/`undocumented_device=35`; 297 analysis reports / `artifacts/` `r3_*`–`r144_*`).

**docs/ consolidation (2026-12-29)**: rebuilt [`docs/README.md`](docs/README.md) as an "active docs / historical archive / related entry points" index; merged `b3000112-diff-audit.md` into [`cf-fw-update-chain.md`](docs/cf-fw-update-chain.md) Appendix A, `NO_LOCAL_PATHS.md` into [`UPLOAD_RULES.md`](docs/UPLOAD_RULES.md) "Rule 2 full policy", and `expeed-blocker.md` + `transition-plan.md` into [`docs/archive/early-design-notes.md`](docs/archive/early-design-notes.md); updated progress log, data notes and script references.

**Documentation split (README must not bloat per round)**: this file keeps only the current status and entry points, with no per-round long paragraphs; active issues and verification boundaries are in [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md), the Round 2–162 per-round log is in [`docs/progress-log.md`](docs/progress-log.md), and per-round forensic details are in [`docs/archive/known-issues-round-log-r18-r65.md`](docs/archive/known-issues-round-log-r18-r65.md) and [`docs/archive/known-issues-open-issue-details-r48-r136.md`](docs/archive/known-issues-open-issue-details-r48-r136.md).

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
├── results/                 # 336 topic reports, screen gallery and probe artifacts (analysis/, ptp/, realos/, etc.)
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
| [`docs/`](docs/README.md) | Cross-stage topics, mandatory rules and [`progress-log.md`](docs/progress-log.md) (Round 2–154 per-round log) + historical archive (index in [`docs/README.md`](docs/README.md)) | [`cf-fw-update-chain.md`](docs/cf-fw-update-chain.md) (CF file I/O + firmware-update detection chain + Appendix A full `B3000112`/`B3000111` diff audit) · [`natural-boot-cf-trace.md`](docs/natural-boot-cf-trace.md) (natural boot to CF check/mount) · [`ghidra-reconstruction.md`](docs/ghidra-reconstruction.md) (Ghidra 11.3.2 reconstruction map in `<WORKSPACE>/gh\` outside the repo: FR base `0x80000`/`0x40000`, 11 persistent projects, function tables vs emulator anchors) · [`d300-open-source-references.md`](docs/d300-open-source-references.md) (external open-source references: three tiers, gap-to-project quick lookup, integrated/excluded list) · [`UPLOAD_RULES.md`](docs/UPLOAD_RULES.md) (**mandatory rules**: every upload must update README + no local host paths anywhere; verify with `check_upload_rules.py` before submitting; includes full local-path policy) |
| [`results/analysis/`](results/analysis/README.md) | **336 topic reports** + [screen gallery](results/analysis/ui_gallery.html) (180 real firmware screens, trilingual) + `screens/` (243 PNG) + `artifacts/` | [`results/analysis/README.md`](results/analysis/README.md) topic index |
| [`results/`](results/README.md) | Real-device PTP probes, RealOS active stats, archived `frbox/` | [`results/README.md`](results/README.md) |
| Repository root | [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md) open issues · [`BUILD.md`](BUILD.md) build entry + history · [`data/README.md`](data/README.md) firmware notes · [`emu/NOTICE.md`](emu/NOTICE.md) license | — |

## Compliance and further reading

- `data/B3000112.bin` is **modified D300 1.12B firmware** (64GB FAT32 patch v3, SHA-256 `5fe04aa17f9cdeb3d7510b97b67414ee6f0a8286d39ce6920778b202860e8d61`); release and download at **[D300 1.12b - 64GB FAT32 patch v3 (B3000112)](https://github.com/Pinksert/D300-64GB-FAT32-analysis/releases/tag/d300-112b-v3)**; file notes in [data/README.md](data/README.md).
- `data/A3000111.bin` and `data/B3000111.bin` are Nikon firmware images (already present in repository history, commit 8cdb101), used only for compatibility analysis; remove them before any external distribution. `emu/fr30.cpu` and `emu/fr30-opc.c` come from GNU binutils (GPLv3, see [emu/NOTICE.md](emu/NOTICE.md)). `data/*.bin` (including modified `B3000112`) are only for local QEMU probes and regression research; no distribution-license guarantee is provided, and compliance is the user's responsibility.
- Further docs: [qemu-fr/README.md](qemu-fr/README.md) (stage 1/2 engineering details) · [qemu-fr/docs/README.md](qemu-fr/docs/README.md) (engineering topic index) · [display-controller.md](qemu-fr/docs/display-controller.md) · [gate-and-boot-stub.md](qemu-fr/docs/gate-and-boot-stub.md) · [progress-log.md](docs/progress-log.md) · [d300-open-source-references.md](docs/d300-open-source-references.md) (curated external open-source projects relevant to improving this emulator) · [KNOWN_ISSUES.md](KNOWN_ISSUES.md) · [BUILD.md](BUILD.md).
