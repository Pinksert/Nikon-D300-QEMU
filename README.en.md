# Nikon D300 Firmware Emulator · QEMU `fr-softmmu`

<p align="center">
  <a href="README.md"><img src="https://img.shields.io/badge/中文-README-lightgrey?style=for-the-badge" alt="中文"></a>
  <a href="README.en.md"><img src="https://img.shields.io/badge/English-current-blue?style=for-the-badge" alt="English"></a>
</p>

> **The only runtime is QEMU 8.2+ `fr-softmmu` (`qemu-system-fr`)**, emulating both Nikon D300 A/B big-endian firmware sections (`-M d300-a` / `-M d300-b`). The early pure-Python implementation `emu/frbox` is kept only as a **read-only Oracle** for golden snapshots and verification baselines.

| Area | Status (2026-12-31) |
| --- | --- |
| Instructions & semantics | 168/168 encodings covered; A/B golden snapshots **35/35 bit-exact**; checkpoints **13/13**; zero difference in per-instruction PC sequences |
| Firmware upgrade chain | Full chain runs without ROM substitutes (`0x17AC50` → record area written → main upgrade → image rewritten); fault/power-off/negative-path/timing profiles covered by regression |
| Display & operation | 180 real firmware contexts rendered as 640×480 8bpp screens; Web console + live-cmd menu mapping (71 states / 768 bindings); [screen gallery](results/analysis/ui_gallery.html) |
| Dual-CPU IPC & protocol | A↔B confirmed as a **1-byte full-duplex SPI shift register**; `cmd 0x02` passes naturally on both firmwares (zero synthetic bytes); `d300_ab_bridge.py --spi-duplex` clocks continuously and closes B TX / A gate checks |
| Full acceptance | `qemu-fr/tools/gate_all.sh` **71/71 pass, 0 SKIP, 0 FAIL** (`SPEC=37 PARITY=8 BASELINE=5 STUB=21`); `audit_assertions.py` audits **415 probe/script files: 0 FAIL** |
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
4. **Writer1 / Task 9 / Task 2 protocol outer gates**: writer1 outer gates and `wai_flg(10,0x4400,2)` are not the primary blockers (R198/R205/R207); dispatch input is. Task 9's unique `sel==3` arm site `0x8A62E` (from "ES" descriptor `0xE3CE4`) has 0 clean-base hits (R215/R218). All 4 `sta_tsk(2,0)` sites are 0: dispatch index `[0x41A5E]` comes from UART3 RX byte0 `[0x41952]`, whose natural frames do not contain k=7/8/9 indices (R223/R230).
5. **KI#191 real increment frequency**: B `0x48/0x4E` is identified as FR 16-bit Reload Timer ch.0, but the real input clock is unproven; `D300_B_TICK48_PERIOD_US` default 5000 us is only a model parameter (R196).
6. **`[0xB1].bit6` external latch and one-shot vec `0x3E` FRT IRQ timing**: bit6 has 0 firmware setters, and natural bit4 setting occurs ≈2.46e9 steps after the unique ISR (R209/R211).

### Recent highlights and milestones

- **P2 FR60 BSM change-point and BSD1 save/restore conformance (R248)**: per AN205373 §2.2–§3.1 and MB91460 manual Ch.28 §5.3, `d300_bsm_detect_change` now scans `bit i` vs `bit(i-1)` from MSB to LSB for the first 0→1/1→0 change (position 1..31; no change = 32). Default-off `D300_A_BSM_CONFORM=1` (requires `D300_A_BSM=1`) runs 11 device-level checks over real MMIO: 8 BSDC vectors, AN205373 §3.1 three-mode sample, BSD1 save/restore across ISR interruption, non-trivial restore, and BSRR/BSD1 big-endian byte view. Probe **22 PASS**; 0 CONFORM lines when off or with only BSM enabled, existing R72 13-check selftest unchanged; see [`r248_bsm_change_restore_conform.md`](results/analysis/r248_bsm_change_restore_conform.md).
- **P2 UART1 CSIO/FBYTE frame-budget and SCK-pulse model (R245)**: default-off `D300_A_UART_SYNC_SCK=1` (A-CPU UART1 only) on top of R102's single-frame model: `FCR1:FSEL` selects TX FIFO and the matching `FCR0:FE1/FE2`/`FBYTE1/FBYTE2` drive the frame budget (1 frame when FIFO disabled; FBYTE 0..255 when enabled), multiplied by 5/6/7/8/9-bit width to yield `pulses=frames*bits`/`edges=pulses*2` (slave, non-mode2 or illegal width gives 0); an explicit `SCR:MS`+`SMR:SCKE` pair check is pure-function only. 16/16 C self-tests, 38 natural d300-a TDR `SYNC-SCK` lines replayed with 0 mismatches, 0 lines when off with legacy TX retained, probe **14 PASS**; see [`r245_uart1_sync_sck_fbyte.md`](results/analysis/r245_uart1_sync_sck_fbyte.md).
- **P2 UART1 FRIIE continuous RX-idle timeline model (R242)**: adds default-off `D300_A_UART_FRIIE_TIMELINE=1` (A-CPU UART1 only) on top of R82 instantaneous predicates, maintaining sticky RDRF, the 7/8 idle-clock boundary and the `RIE && RDRF` interrupt line across RX/RDR/FCR/SCR events; an empty-FIFO read clears RDRF and restarts counting, non-empty reads keep it sticky, and FCR disable/clear resets state. 18/18 C pure-function self-tests, 49 timeline events from a real d300-a 48-byte injection with 0 invariant mismatches, 0 timeline lines with legacy RX retained when off, probe **14 PASS**, data path/IRQ untouched; see [`r242_uart1_friie_event_timeline.md`](results/analysis/r242_uart1_friie_event_timeline.md).
- **P1 Task 1 `0x81622` writer-ownership closure (R235)**: all 7 `set_flg(4,0x2000)` writers lie in Task 6-private code (4 in the main loop, 3 in private callees, zero callback-slot 4-byte pointers); under `mode=2` OR semantics, `flag4 0x2000` cannot satisfy Task 6 `0xA7FC6 wai_flg(4,0x780,2)`. On the standard base over 40 s, Task 6 entry `0xA6A30`=1, wait `0xA7FC6`=1, all 7 writers=0, and Task 1 `0x81622`=1/`0x81624`=0; the default-off R146 diagnostic counterfactual fires only `0xA6CAA` and releases `0x81624`. P1 remains OPEN; see [`r235_flag4_2000_writer_task6_gate_closure.md`](results/analysis/r235_flag4_2000_writer_task6_gate_closure.md).
- **P1 Task 1 internal chain advance and R225 erratum (R234)**: `flag3.0x2000` is naturally set via mailbox 1 (`0x8179C`) → Task 5 `0x0A63E2`, and Task 1's `0x81490 wai_flg(3,0x2000,2)` **does return naturally** (proven by sampling `0x81492` after the `int`; R225 sampled `0x81490` which only logs syscall entry). After wake it passes `0x8149C`/`0x81516`/`0x8157E`, and the new exact stall inside `0x81400` is **`0x81622 wai_flg(4,0x2000,2)`** (flag4 `0x2000`; all 7 literal writers were closed by R235 as Task 6-private paths with 0 hits on the standard base), P1 remains OPEN. See [`r234_task5_mailbox1_flag3_wakeup_downstream.md`](results/analysis/r234_task5_mailbox1_flag3_wakeup_downstream.md).
- **Task 6 `0x780` external three-source closure and vec `0x3E` half-split erratum (R237)**: of the 9 `set_flg(4,...)` sites touching mask `0x780`, the post-wake writer `0xA8158` is proven not to be a first-wake source, and `stw` shows all three callback slots (`[0x3F07C]`/`[0x3F020]`/`[0x3F0E4]`) stay armed with `0xA93AE`/`0xA9560`/`0xA92E8` for 40 s (ruling out unarmed/cleared slots). Upstream narrows to vec `0x25` (`0x080DDA`), vec `0x11` (`0x0809F0`) and external latch bits `[0xB1]` bit6/bit7 (bit4/bit5 already set, bit6/bit7 always 0). Also refines the vec `0x3E` ISR `0x08129C` dispatch: Half A (`0x50` bits) calls `[0x3F0E0]` (re-armed on base with `0xAE08A`) while Half B (`0xA0` bits) calls `[0x3F0E4]` (`0xA92E8`), P1 remains OPEN ([`r237_task6_780_producers_slot_arming_and_gates.md`](results/analysis/r237_task6_780_producers_slot_arming_and_gates.md)).
- **Task 1 finishes one-shot bootstrap via `sys_ext_tsk` and writer1 loop revives (R241)**: shows R240's `[0x3F0EA].bit3` gate belongs to the special `AA AA AA` branch of slot-1 C01 `cmd1` callback `0x82572` (normal B version `'111'` takes the clear branch per R192's erratum; no `AA AA AA` injection). After `0x8199A` returns, Task 1 runs **`sys_ext_tsk` at `0x813F6` and exits cleanly** — its bootstrap role is complete. The Task 10 (`stacd=0`) and Task 9 (`stacd=0x101` → `sel=1`) instances it spawned do start and run, driving writer1 loop `0xADE7E` into hundreds of real sleep/wake cycles on **`flag10 0x2800` and `flag10 0x4400`** (`0xADEF8` return count up to 547 vs 0 without `LATCH`). Dormant `0xB57F8` and its indirect writer chain (`0xB6984`/`0xB6A72`) execute and `stw` confirms `[0x44C90].bit1` gets set (`0x12`/`0x72`), letting writer1 pass the `bit1` gate (`0xADF38 beq` not taken → `0xADF44`) up to the `sel` branch (`0xADFC6` taken for `sel=1`, skipping `sel==0` writer `0xADFC2`). Task 2's remaining `sta_tsk(2,0)` paths and entry `0x89632` stay 0; P1 remains OPEN ([`r241_bootstrap_exit_writer1_flag10_bit1_activation.md`](results/analysis/r241_bootstrap_exit_writer1_flag10_bit1_activation.md)).
- **Normal Task 2 startup gates and root cause of SPI quiescence (R243)**: maps the three remaining normal `sys_sta_tsk(2,0)` sites precisely. `0x880FA` (in `0x880CA`) is reached from C01 sub-table slot 8 `0x9EBE0` when SPI command byte `[0x41A5E]=0x0E` (subject to `[0x3F9A3]` bit gates). `0x89A5C` (in slot 9 `0x89A26`) requires SPI cmd `0x1F` with `'SS'` at `[0x41952+2..3]`. `0x89BD4` (in UART0 consumer `0x89B60`) needs the firmware re-arm helper `0x899A0` to switch UART0 slot `[0x3F048]` away from its self-locked callback; `0x899A0` is called only from `0x89E2E` when `[0x3F5CC]=='G'` (0x47) and `[0x3FE6A].bit3=1`. With slots armed on the `LATCH=1` + external late-UART1-byte base, B only sent commands `0x01`/`0x07`/`0x05`/`0x09` (dispatching handlers `0x82572`/`0x825DC`/`0x825FC`/`0x8261C`), so all three handlers and Task 2 entry `0x89632` stay 0. Upstream cause is two-sided: A's SPI TX Task 8 sleeps at `0xACE80 slp_tsk` waiting on `wup_tsk(8)` — of the only 3 literal `wup_tsk(8)` sites, sole active source `0xAD39A` stops firing halfway through the run's step timeline (ratio 0.504 vs ongoing tick interrupts; `0xAD402`/`0xAD4C2` stay 0), so Task 8 drains pending wake credits (29 fills `0xACE44` == 29 wakes `0xACE86`) and sleeps forever while A sends only idle `0x00` fill bytes; B's IPC task then repeatedly times out in `twai_flg(3,0x74,2,timeout=0x64)` (75 entries / 74 returns at `0x12E1D4`, 48 writes of `st=0x14` at `0x12E53E`) inside its recovery loop. P1 stays OPEN ([`r243_task2_normal_start_gates_spi_t8_quiescence.md`](results/analysis/r243_task2_normal_start_gates_spi_t8_quiescence.md)).
- **Task 8 one-shot restart chain and SPI bidirectional quiescence (R244, corrects R243's Task 8 model)**: proves Task 8 (tid 8, entry `0xACC32` from ROM task record `0xFE0E4` in table `0xFE020`) is a one-shot task, not a resident `slp_tsk` loop: `0xACE4A` has no back-edge, each activation sleeps once, wakes once, closes UART3 RX callback slot `[0x3F078]` itself via `0xAD5EA(2)` (`0xAD64A` writes 0), dispatches and exits via `sys_ext_tsk` at `0xACDB8` (entry:wake:exit = 29:29:29 in one run). The stall is failure to *restart* after the last `ext_tsk`: literal `sta_tsk(8,0)` sites are only `0xACB2C` (timer callback `0xACAFE`, gated on `[0x41A56]&0x80` and `ref_tsk` DORMANT `0x10`) and `0xACC16` (TX callback `0xACBDA`, gated on `0x40`; 0 hits). `0xACAFE` stays alive to 99.3% of the same-run step axis, but terminal `[0x41A56]` is `0x0A` (bit7/bit6 clear) and `0xACBDA` stops running, breaking the bit7 arming relay. The `vec 0x24` chain drops zero interrupts (`rx`/`raise_rx`/accepted/wrapper/ISR counts all 311). Because the bridge only replies to A UART3 TX bytes by default, A's silence also starves B's CTR5C RX: B's three-stage IPC loop fails mainly at stage 1 `twai_flg` (fail arm `0x12DFC6` 44 hits up to 98.8% of B's clock vs all-pass `0x12DFFE` 26 hits only up to 44.0%) while B's TX-byte producer `0x12E0F8` returns only `0` (`0x12E158` 57 hits all `r4=0`). Bridge `miso_fifo=True` or `spi_clock_ms=30` (`auto_clocks=175`) counterfactuals still fail to reach cmd `0x0E`/`0x1F` handlers (see [`r244_task8_oneshot_restart_and_ipc_quiescence.md`](results/analysis/r244_task8_oneshot_restart_and_ipc_quiescence.md)).
- **B command-slot selector and queue starvation closing why B never sends `cmd 0x0E`/`0x1F` (R246)**: shows B's 70-entry command descriptor table `0x1BC020` shares the SPI command numbering space with A's command byte `[0x41A5E]` (cmd `0x0E`/`0x1F` are slots 14/31). The variable selecting B's next command slot (`slot_idx = [0x9F58DA82]`, sole selector store at `0x12E242`) takes either byte `R` just received from A (`!=0` and `<0x46`) or, when `R==0`, byte `T` B itself just sent. B's stage-1 source queue `0x9F58D500` is enqueued only 10 times in the first **0.43%** of the step axis, and all 5 verified main-ROM runtime call sites of the slot enqueuer `0x12E6F8` stay at **0 hits** over 40 s. `stw` proves the queue drains back to a self-linked empty list at step ratio 0.295 with zero head writes thereafter, while consumer `0x12E0F8` keeps running up to 99.6% of B's clock. With `T` always 0 and A's reply `R` never equal to `0x0E`/`0x1F`, `slot_idx` stores (25 stores == stage-2 successes == stage-3 kicks, last at 29.1%) never contain `0x0E` or `0x1F`: stage 3's `0x1F` special branch `0x12E3A6` and completion callbacks `0x12F276`/`0x12EE6A` all stay 0 while B's main IPC loop call site runs up to 99.7% (see [`r246_b_cmd_slot_selector_queue_starvation.md`](results/analysis/r246_b_cmd_slot_selector_queue_starvation.md)).
- **A UART3 TX IRQ starvation and bridge `spi`-latch circular TX/RX wait (R247)**: explains R246's B-side command starvation as the downstream symptom of A's UART3 TX chain halting early. While active the link is 100% lossless (A UART3 TDR writes equal B CTR5C RX byte drains 1:1, e.g. 479:479 and 365:365; `vec 0x1B` accepts equal `0x12FDB4` ISR entries). Corrects a misleading disassembly reading: TX callback `0xACBDA` calls `0xAD58E` with `r4=2`, whose `0xAD5DA` store **clears slot `[0x3F028]` to 0 ignoring `r6`** — it self-disarms rather than installing `0xAD74C`. Same-run `stw` + `reglog` captures the terminal **orphaned callback arm**: after the last TX ISR wrapper `0x80A54` run and last `0xACBDA` run, timer callback `0xAD4F4` runs for its final (2nd) time, stores `0xACBDA` back into `[0x3F028]` (last `stw` write) and restarts polling timer `0xACAFE` — which keeps running to 99.6% of A's clock without ever setting bit7 via `0xACBDA` or executing `sta_tsk(8,0)` again. Circular wait: `0xACBDA` can only run on `vec 0x13`, QEMU's `tx_timer` is armed only inside `d300_a_uart_rx_poll` (single `timer_mod` site in `nikon_d300.c`, bounded by the 62-byte `rx_buf` drain cap), Task 8 closes RX on exit via `0xAD5EA(2)` (`stw` terminal SCR write `0x90` clearing RX IRQ bits `0x03`, RX slot `[0x3F078]` cleared), and bridge `serve_ctr` in `spi` phase only latches B's CTR5C bytes into `miso_latch` without pushing them to A until A transmits first. Bridge active timer clocking counterfactual `spi_clock_ms=20` (235 auto-clocks pushed) still stalls A's putc and TX ISR at ~21% of A's step axis (see [`r247_a_tx_irq_starvation_bridge_spi_latch_deadlock.md`](results/analysis/r247_a_tx_irq_starvation_bridge_spi_latch_deadlock.md)).
- **Supervisor timer `0xACAFE` end-game recovery input gate and single-slot timer preemption (R249)**: explains why supervisor `0xACAFE` keeps firing past 99% of A's clock while `sta_tsk(8,0)` restarts of Task 8 have stopped. All these protocol timers share **one hardware timer and one callback slot `[0x3F040]`**: `vec 0x19` IRQs (77) == wrapper `0x80B78` entries (77) == callbacks `0xACAFE` (75) + `0xAD4F4` (2) (zero lost interrupts, zero dummy calls). Timer registration API `0xAD67C` is called 815 times (385 cancels with `r5=0`, 430 non-zero installs) matching `stw` slot stores 1:1 (385 stores of 0 from `0xAD6EA`, 430 callback stores from `0xAD69C`, plus 1 boot clear from `0x80518`). Period-3 callback `0xAD430` is installed into `[0x3F040]` 352 times (`r5` always 3) yet **executes 0 times** — every slot tenure ends by overwrite/cancel before a timer IRQ fires. Meanwhile the last 46 bit7==0 polls of `0xACAFE` **all** see pending-work halfwords non-zero and enter recovery branch `0xACB72`, but **46/46 fail the first inner gate `0xACB7A`** requiring bit 3 of byte `[0x06]` (`0xAD56C(0)` return `r4` set strictly `[0]`). Overlap-correct `stw` shows `[0x06]` is plain RAM with no device MMIO overlay (all MMIO subregion bases in `d300_a_init` >= `0x60`): only 3 CPU writes touch it all run, none setting bit 3, last writing `0x00` at step ratio 0.00922 — while the read instruction `0xAD584` executes 584 times up to ratio 0.99616 (see [`r249_acafe_recovery_port06_gate_and_timer_slot_preemption.md`](results/analysis/r249_acafe_recovery_port06_gate_and_timer_slot_preemption.md)).
- **Low-4K hardware register identity and `vec 0x13` source closure (R250, refining R249's pin attribution and R244/R247's vector label)**: cross-checking first-hand FR60 manuals with boot code proves byte `[0x06]` is **GPIO port data register `PDR6`** (`0x406`=`DDR6` initialized to `0x92`), so bit 3 (`P63`) read by `0xAD56C` is an **external GPIO input pin** whose silicon level comes only from external hardware — not a software RAM variable firmware forgot to write. Registers `0x40`/`0x41`/`0x42..0x43` are external interrupt unit `EIRR0`/`ENIR0`/`ELVR0`, and `vec 0x10..0x17` are `INT0..INT7`; specifically **`vec 0x13` is external pin interrupt `INT3`, not UART3 TX** (ISR `0x80A54` W0-clears `EIRR0` bit3; configurator `0xAD58E` only touches `[0x3F028]`, `ENIR0` bit3 and `ELVR0` `LB3:LA3` edge bits, never UART3 `0x90..0x93`). In QEMU every `vec 0x13` interrupt comes from two bridge-enabled synthetic timer stand-ins (`D300_A_UART3_TX_IRQ` with `tx_vec=0x13` and `D300_A_TICK2` capped at 6 shots): same-run counts reconcile exactly (`479 raise_TX + 6 TICK2 = 485` accepted `vec 0x13` == 485 `0x80A54` entries, and `365+6=371` in a second run) while `EIRR0` is never hardware-set (all 489 CPU stores write `0x0`) and `INT1`/`INT2` (`vec 0x11/12`) accept zero IRQs despite ICR levels `0x1A` enabled. Counterfactual `D300_A_UART3_TX_IRQ=0` leaves only 6 `TICK2` pulses, drops feeder `0xAD212` to **0**, cuts A UART3 TX bytes to 6, and drops B `b_count` from 508 to **153** (30.1%). Also finds `vec 0x2B` tick hook `0xA9656` polls `PDR6` bit1 (`P61`) at `0xA971A` **7,221 times up to step ratio 1.0**, always seeing `P61=0` and skipping `sta_tsk(6,0)` (`0xA9722` = 0) (see [`r250_pdr6_gpio_and_int3_external_irq_model_gap.md`](results/analysis/r250_pdr6_gpio_and_int3_external_irq_model_gap.md)).
- **Default-off FR60 GPIO port 6/B and external-interrupt register model (R251, P1 §1 model substrate)**: per FR60 MB91301 Ch.5 Fig.5.2-1/I/O Map Table A-1, MB91260B p.119–120, AN205262 Table 2-3 and AN205264 Table 1, adds default-off `D300_A_EXTINT=1` (A-side) mapping `PDR6/DDR6/PFR6`, `PDRB/DDRB/PFRB` and `EIRR0/ENIR0/ELVR0`: PDR read bitwise selects output latch or external pin sample by DDR (with boot values `PDR6=0x02/DDR6=0x92/PFR6=0x64`, `P63=0/1` reads `0x02/0x0A`), ELVR0 is a 16-bit big-endian halfword with all four `LB:LA` trigger modes, EIRR0 is W0C and ENIR0 gates `INT0..INT7`; `D300_A_EXTINT_SELFTEST=1` replays 17 device-level checks through the real MMIO functions and emits `FR-EXTINT-TEST`, while default-off / selftest-without-master emit none; a real `d300-a` boot logs six port-register first writes (`02/92/64/08/08/02`). No natural board signal source is wired and no fake interrupt is injected; static pin knobs `D300_A_EXTINT_P6/_PB/_INT` are diagnostic only; P1 §1 remains OPEN (probe 23 PASS, see [`r251_extint_gpio_model.md`](results/analysis/r251_extint_gpio_model.md)).
- **External `P63` pin-level gating of A's UART3 byte chain and command-source echo starvation (R252, pure read-only)**: a single-bit external pin experiment on R251's `D300_A_EXTINT=1` model (`D300_A_EXTINT_P6=0x00` vs `0x08`) shows that with external `P63` high (pin level overrides guest PDR latch writes) A transmits **strictly zero** UART3 bytes, feeder callback `0xAD212` never runs and B stalls at `b_count=9`, whereas with `P63` low all 346 `0xAD212` runs pass the gate. Also closes the exact `0xAD58E` 3-mode INT3 controller FSM under QEMU's true bit-RMW masks (`mode 2` clears slot `[0x3F028]` to 0 ignoring `r6`, masks `ENIR0` bit3; `mode 1`/`3` semantics and `0xAD56C`'s `PB3` side-effect store mapped out). Sustained `INT3` pulse counterfactuals (`TICK2` virtual timer driving `vec 0x13` with `D300_A_UART3_TX_IRQ=0`) revive A's UART3 TX/RX chain and B's `R` byte handler (`0x12F77A`) to >0.97 step ratio (proving B's `R` starvation was downstream of A losing `INT3` pulses), but `TICK2` bypasses `ENIR0` so 98.64% of interrupts land on the disarmed dummy slot, firmware never re-arms `0xAD212` in mode 3 after ratio 0.615 (while Task 8 keeps restarting to 0.994), and A's next command byte sourced from UART3 RX first byte `[0x41952]` is `0x00` after 40% of the run — neither side autonomously generates `cmd 0x0E`/`0x1F` and Task 2 entry stays 0 (see [`r252_int3_pin_gate_and_cmd_source_starvation.md`](results/analysis/r252_int3_pin_gate_and_cmd_source_starvation.md)).
- **Task 1/Task 4 doorbell closure and first entry into `0x8199A` (R240)**: resolves R239's `0x8C79C wai_flg(1,0x8000,2)` stall: `0x8C712(0)` clears `flag1 0x8000`, starts generation-3 Task 4 with `stacd=0xFE01` and returns immediately, and `0x8C712(1)` then waits for it. Earlier Task 4 generations already emitted `flag1 0x8000` (cleared by `0x8C712(0)`), while gen-3 Task 4 stalls at `0x8EB7A wai_flg(7,0x2000,2)` inside `/install` helper `0x8EB2C`: slot `[0x3F074]` only switches to debounce callback `0x8ED40` long after the bridge's default 7 early UART1 byte pairs were sent, and timer cb `0x8ECA8` merely enables UART1 RX. Supplying late UART1 bytes via the bridge's external serial socket parameter (`a_uart1_late_pairs`) together with `D300_A_FRT_BE_LATCH=1` (late bytes alone without `LATCH` yield all-zero milestones) lets firmware itself run `0x8ED40`→debounce `0x8ECCC`→`set_flg(7,0x2000)`→Task 4 wake→`flag1 0x8000`→**Task 1 wakes into `0x8199A` and executes `sys_sta_tsk(10,0)` and `sys_sta_tsk(9,0x101)`**, then takes `beq` over `sys_sta_tsk(2,0)` (`0x819D2`) because `[0x3F0EA].bit3` is 0. External bytes and the diagnostic FRT model are not natural-hardware proof; P1 remains OPEN ([`r240_uart1_rx_timing_chain_to_8199a_bit3_gate.md`](results/analysis/r240_uart1_rx_timing_chain_to_8199a_bit3_gate.md)).
- **Opt-in FRT latch model and Task 1 advance past G6 (R239)**: implemented default-off submode `D300_A_FRT_BE_LATCH=1` (requires `D300_A_FRT_BE=1`; without `LATCH` legacy behavior is unchanged), mapping `0xA8` and `0xB1` MMIO and setting HW pending bits (`0xB1` bit6/bit7) on 16-bit compare match when software-enabled, requesting `vec 0x3E` while the firmware ISR self-acks via `bandh` (`stw` observes reads `0xa2`/`0x51` written back without bit6/bit7). The model never writes flags or slots directly: firmware's own callbacks (`0xA92E8`→`0xA9616`→`0xA95F2`) and Task 6 private code wake Task 6 twice (`0xA7FC8`=2) and run private `set_flg(4,0x2000)` writer `0xA6CAA`, letting Task 1 wake from `0x81622`, finish the entire `0x81400` function and return (`0x8173C`→`0x81362`), then pass **G6 `0x8195E`** (also starting Task 7 via `sta_tsk(7,0x11)`). The new exact stall is **`0x8C79C wai_flg(1,0x8000,2)`** (unique literal `flag1 0x8000` writer `0x8C600` gated by `0x8C5BE wai_flg(6,0x80,2)`). Real FRT clock remains unproven, P1 stays OPEN ([`r239_frtbe_latch_model_task1_post_g6_advance.md`](results/analysis/r239_frtbe_latch_model_task1_post_g6_advance.md)).
- **FRT two compare channels, `0xB1` latch contract and R208 `FRT_BE` model contract bug (R238)**: `[0xB1]` is the shared MMIO status/control byte for FRT channel A (compare `0xA8`, SW enable bit4 `0x10`, HW pending bit6 `0x40`, slot `[0x3F0E0]`) and channel B (compare `0xAA`, SW enable bit5 `0x20`, HW pending bit7 `0x80`, slot `[0x3F0E4]`); ISR `0x08129C` clears bit6/bit7 itself before calling callbacks. Firmware only sets software bits `{0,1,4,5}` and has zero setters for bit6/bit7, yet QEMU maps `0xB1` as plain RAM. Three model contract bugs in R208 `D300_A_FRT_BE` are identified: arm bit reads `cmp[1]&0x20` (`0xAB` low-byte bit5) instead of `0xB1` (comment wrongly claims `0xA7FA8` targets `0xAB`; `stw` proves it writes `0xB1`), `0xA8`/`0xB1` windows unmodeled, and match sets `d->armed=false` without ever writing `0xB1` event flags (first fire only happened because `0x271` low byte `0x71` coincidentally has bit5). Half B chain `0xA92E8`→`0xA9616` alone can yield `0x100`/`0x200` for Task 6 `0x780` OR-wake, but pure-function counterfactual without HW bit7 fails on tick 2; P1 remains OPEN ([`r238_frtbe_arm_bit_mismatch_and_b1_latch_contract.md`](results/analysis/r238_frtbe_arm_bit_mismatch_and_b1_latch_contract.md)).
- **Code and tool quality fixes (latest commits)**: fixed the R233 `rxfifo_ovf` model where FCLx/FE reset did not clear `rxfifo_st` (probe **15 PASS**, [`r233_uart_rxfifo_overflow.md`](results/analysis/r233_uart_rxfifo_overflow.md)), and further hardened that diagnostic model: cap each non-blocking poll drain at 256 bytes (preventing main-loop monopolization after bypassing the `rx_buf` limit) and factor out `d300_a_uart_rxfifo_ovf_on_ssr_write` to two-way sync `regs[0].bit3` with internal sticky ORE; `check_upload_rules.py` fixed the empty-pending false failure on missing README and now uses `argparse` to strictly validate `--mode` (missing/invalid value exits with code 2 instead of raising `IndexError` or silently falling back).
- **Specification-level default-off models (P2)**: R185 `D300_B_TICK48`, R190/R199/R206/R212 UART TX/RX virtual-clock and FIFO-binding models, and R233 `D300_A_UART_RXFIFO_OVF` all ship with `_SELFTEST` and default-off zero-change counterexamples; see [`results/analysis/README.md`](results/analysis/README.md).
- **Key errata summary**: `0x31×3` is B's real C01 version `"111"` (R192 erratum, not a blocker); A UART1 vec `0x23` fires naturally 7 times — the dormant part is the `/install` chain (R214 erratum to R188/R195); R220's 78 vec `0x19` interrupts came from the bridge's default RLT50 synthetic 500 ms timer, not a natural source (R221 erratum).

| Recent round | One-line finding | Topic report |
| --- | --- | --- |
| R252 | Proves external `P63` pin level gates A's UART3 byte start via R251 `EXTINT` (`P63=1` -> 0 UART3 TX bytes, 0 `0xAD212`); closes `0xAD58E` 3-mode FSM and `0xAD56C` `PB3` side-effect under exact FR bit masks; sustained `TICK2` `INT3` pulses revive A/B byte flow to >0.97 ratio but expose 98.64% dummy-slot flood and `0x00` RX-echo command starvation leaving `0x0E`/`0x1F` and Task 2 at 0 (14 PASS) | [`r252_int3_pin_gate_and_cmd_source_starvation.md`](results/analysis/r252_int3_pin_gate_and_cmd_source_starvation.md) |
| R251 | Default-off `D300_A_EXTINT=1` models FR60 low-page GPIO port 6/B (`PDR6/DDR6/PFR6`, `PDRB/DDRB/PFRB`) and external interrupt `EIRR0/ENIR0/ELVR0`: PDR read bitwise selects latch/external pin by DDR (boot `P63=0/1→0x02/0x0A`), ELVR0 big-endian four modes, EIRR0 W0C, ENIR0 gating; 17 real-MMIO device checks PASS, real `d300-a` boot logs six port first writes `02/92/64/08/08/02`, default-off/selftest-without-master emit 0 lines; no natural signal source or fake interrupt, P1 remains OPEN (23 PASS) | [`r251_extint_gpio_model.md`](results/analysis/r251_extint_gpio_model.md) |
| R250 | Manual + firmware + `stw`/`dumpmem` closes low-4K identity and `vec 0x13` stand-in sources: `[0x06]`=`PDR6` with input pin `P63`; `0x40/0x41/0x43`=`EIRR0/ENIR0/ELVR0`, corrects `vec 0x13` to external `INT3` (100% fed by UART3-TX and `TICK2` timer stand-ins `479+6=485`); disabling TX stand-in drops `0xAD212` to 0 and B `b_count` 508→153; tick hook polls `P61=0` 7,221 times with 0 `sta_tsk(6,0)` (14 PASS) | [`r250_pdr6_gpio_and_int3_external_irq_model_gap.md`](results/analysis/r250_pdr6_gpio_and_int3_external_irq_model_gap.md) |
| R249 | Closes why `0xACAFE` runs to 99%+ but never restarts Task 8: 46/46 bit7==0 polls enter recovery on pending work yet 46/46 fail first inner gate `[0x06].bit3==1` (plain RAM stuck at `0x00` from ratio 0.00922); timer chain 77==77==75+2 lossless with 1:1 slot accounting while `0xAD430` is installed 352 times and runs 0 times (14 PASS) | [`r249_acafe_recovery_port06_gate_and_timer_slot_preemption.md`](results/analysis/r249_acafe_recovery_port06_gate_and_timer_slot_preemption.md) |
| R248 | Default-off `D300_A_BSM_CONFORM=1`: AN205373 BSDC bidirectional change-point scan, BSD1 save/restore and BSRR/BSD1 big-endian byte view; 11 device checks, probe 22 PASS | [`r248_bsm_change_restore_conform.md`](results/analysis/r248_bsm_change_restore_conform.md) |
| R247 | Closes cross-machine circular wait between A UART3 TX IRQ starvation and bridge `spi`-latch passivity: zero byte/IRQ loss while active; proves `0xACBDA` self-clears `[0x3F028]` (r4=2 ignores `r6`); timer `0xAD4F4` arms `0xACBDA` for a TX IRQ that never arrives after last Task 8 restart; `spi_clock_ms=20` active clocking still stalls early (14 PASS) | [`r247_a_tx_irq_starvation_bridge_spi_latch_deadlock.md`](results/analysis/r247_a_tx_irq_starvation_bridge_spi_latch_deadlock.md) |
| R246 | Closes B-side mechanism never issuing `cmd 0x0E`/`0x1F`: B command table `0x1BC020` shares numbering with A's command byte, `slot_idx` chosen from A reply or B's own TX byte; slot queue starves after 0.43% boot window (all 5 runtime enqueuer call sites 0), 25 `slot_idx` stores lack `0x0E`/`0x1F` and both command callbacks stay 0 (14 PASS) | [`r246_b_cmd_slot_selector_queue_starvation.md`](results/analysis/r246_b_cmd_slot_selector_queue_starvation.md) |
| R245 | Default-off `D300_A_UART_SYNC_SCK=1` UART1 CSIO/FBYTE frame budget and SCK pulse/edge diagnostics: FSEL->TX FIFO/FE/FBYTE, 5-9 bit width, explicit SCR:MS pair; 16/16 self-tests, 14 PASS | [`r245_uart1_sync_sck_fbyte.md`](results/analysis/r245_uart1_sync_sck_fbyte.md) |
| R244 | Corrects R243 Task 8 sleep-loop model: one-shot Task 8 (`0xACC32`) wakes and `ext_tsk`s 29/29 times, stalls because restart bit7 arming stops; zero lost `vec 0x24` IRQs and firmware self-closes `[0x3F078]`; B stuck in stage-1 `twai_flg` timeout with all-zero TX byte producer (14 PASS) | [`r244_task8_oneshot_restart_and_ipc_quiescence.md`](results/analysis/r244_task8_oneshot_restart_and_ipc_quiescence.md) |
| R243 | Closes all 3 normal `sta_tsk(2,0)` gates (SPI cmd `0x0E`/`0x1F`, UART0 `'G'` re-arm to `0x89B60`) and traces quiescence to A Task 8 `wup_tsk(8)` starvation plus B `st=1`/`st=0x14` `twai_flg` retry loop (14 PASS) | [`r243_task2_normal_start_gates_spi_t8_quiescence.md`](results/analysis/r243_task2_normal_start_gates_spi_t8_quiescence.md) |
| R242 | Default-off `D300_A_UART_FRIIE_TIMELINE=1` UART1 FRIIE continuous event timeline: sticky RDRF/7-8 clock/empty-read clear/FCR reset; 18/18 self-tests, 14 PASS | [`r242_uart1_friie_event_timeline.md`](results/analysis/r242_uart1_friie_event_timeline.md) |
| R235 | Close all 7 `flag4 0x2000` writers as Task 6-private code (no slot pointers); standard-base 40 s all 0, diagnostic counterfactual only `0xA6CAA` (10 PASS) | [`r235_flag4_2000_writer_task6_gate_closure.md`](results/analysis/r235_flag4_2000_writer_task6_gate_closure.md) |
| R241 | Clarifies `[0x3F0EA].bit3` special-mode role and proves Task 1 exits via `sys_ext_tsk`; spawned Task 10/9 revive writer1 `flag10` wake loop and cross `[0x44C90].bit1` (14 PASS) | [`r241_bootstrap_exit_writer1_flag10_bit1_activation.md`](results/analysis/r241_bootstrap_exit_writer1_flag10_bit1_activation.md) |
| R240 | Closes Task 1/Task 4 doorbell and UART1 RX timing chain: Task 1 reaches `0x8199A` and runs `sta_tsk(10,0)`/`sta_tsk(9,0x101)`; new gate `[0x3F0EA].bit3` (14 PASS) | [`r240_uart1_rx_timing_chain_to_8199a_bit3_gate.md`](results/analysis/r240_uart1_rx_timing_chain_to_8199a_bit3_gate.md) |
| R239 | Default-off `D300_A_FRT_BE_LATCH=1` latch contract: wakes Task 6 and advances Task 1 past `0x81400` and G6 to `0x8C79C wai_flg(1,0x8000,2)` (14 PASS) | [`r239_frtbe_latch_model_task1_post_g6_advance.md`](results/analysis/r239_frtbe_latch_model_task1_post_g6_advance.md) |
| R238 | Identifies `[0xB1]` as shared FRT ch.A/B status MMIO (bit6/bit7 HW pending, ISR self-ack); finds R208 `FRT_BE` arms on wrong byte (`0xAB` bit5) and never sets latches (14 PASS) | [`r238_frtbe_arm_bit_mismatch_and_b1_latch_contract.md`](results/analysis/r238_frtbe_arm_bit_mismatch_and_b1_latch_contract.md) |
| R237 | Closes all 9 Task 6 `0x780` writers and rules out unarmed slots; narrows to vec `0x25`/`0x11` and `[0xB1]` bit6/bit7 (14 PASS) | [`r237_task6_780_producers_slot_arming_and_gates.md`](results/analysis/r237_task6_780_producers_slot_arming_and_gates.md) |
| R236 | Closes Task 5 `slp_tsk` 7-sleep wake loop; bridge-default `D300_A_D592=1` is the actual wake source (`D592=0` leaves Task 5 and Task 1 asleep; 14 PASS) | [`r236_task5_slp_tsk_d592_timer_source.md`](results/analysis/r236_task5_slp_tsk_d592_timer_source.md) |
| R234 | R225 erratum: `0x81490` wakes and returns via Task 5 mailbox (`0x81492`); new stall at `0x81622 wai_flg(4,0x2000,2)` (14 PASS) | [`r234_task5_mailbox1_flag3_wakeup_downstream.md`](results/analysis/r234_task5_mailbox1_flag3_wakeup_downstream.md) |
| R233 | Default-off `D300_A_UART_RXFIFO_OVF=1` UART1 RX FIFO 64B queue/overflow/ORE model (15 PASS) | [`r233_uart_rxfifo_overflow.md`](results/analysis/r233_uart_rxfifo_overflow.md) |
| R232 | Exhaustive 6-writer closure of `[0x3F048]` and boot callback `0x88A96` dual-path consumption (5 PASS) | [`r232_uart0_boot_cb_88a96_slot_writer_enum.md`](results/analysis/r232_uart0_boot_cb_88a96_slot_writer_enum.md) |
| R231 | Three-node self-lock closure across `[0x3F048]` and `[0x3FE6A]` bit5/bit3/`'G'` (6 PASS) | [`r231_uart0_slot_selflock_3fe6a_closure.md`](results/analysis/r231_uart0_slot_selflock_3fe6a_closure.md) |
| R230 | Closes all 4 `stb` writers of dispatch index `[0x41A5E]` and direct UART3 RX byte0 link (14 PASS) | [`r230_41a5e_idx_writer_closure.md`](results/analysis/r230_41a5e_idx_writer_closure.md) |
| R229 | Default-off `D300_A_UART0_IRQ=1`→vec `0x1B` wiring and external `"SS"` injection control (8 PASS) | [`r229_uart0_irq_vec1b_external_ss_closure.md`](results/analysis/r229_uart0_irq_vec1b_external_ss_closure.md) |
| R228–R225 | UART0 vs UART3 model audit; 4 `sta_tsk(2,0)` sites; Task 1 `0x8133A` `wai_flg(3,0x2000,2)` (R234 erratum: returns; real stall at `0x81622`) | [`results/analysis/README.md`](results/analysis/README.md) |
| R223 / R218 | Closes `sta_tsk(2,0)` callback table `[0x3F15C]`/`0xE6908` and `"ES"` descriptor `0xE3CE4` activation | [`r223_task2_sta_dispatch_closure.md`](results/analysis/r223_task2_sta_dispatch_closure.md), [`r218_e3ce0_dispatcher_activation.md`](results/analysis/r218_e3ce0_dispatcher_activation.md) |
| R219–R221 | All 3 `flag1 0x4000` writers at 0 (R170 erratum); `0xAD430` slot window; vec `0x19` from diagnostic RLT50 | [`r221_vec19_rlt50_diagnostic_source_erratum.md`](results/analysis/r221_vec19_rlt50_diagnostic_source_erratum.md) |

**Documentation split and per-round tidy-up (README must not bloat per round)**: README keeps only overview status, usage instructions and entry points. Active issues and errata live in [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md), per-round progress in [`docs/progress-log.md`](docs/progress-log.md) (older records archived under `docs/archive/`, indexed by [`docs/README.md`](docs/README.md)), and all **397** topic reports in [`results/analysis/README.md`](results/analysis/README.md) (per-round indexes consolidated into `round-index-r28-r198.md` and `round-index-r199-r222.md`, plus the latest rounds quick table in the main index). Every automation round tidies docs per [`docs/DOCUMENTATION_GUIDE.md`](docs/DOCUMENTATION_GUIDE.md) and runs `audit_docs.py` (active docs ≤100 KB, 0 broken links), **without running full `gate_all.sh`**.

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
│   ├── target/fr/           # CPU / TCG translation / helpers / generated decodetrees
│   ├── hw/fr/               # nikon_d300.c and device models (ui/cam/lcd/expeed/ser50/dual60/disp, etc.)
│   ├── configs/             # targets and devices configuration
│   ├── tools/               # build, diff, probe, UI and Web console scripts (see docs/tools-inventory.md)
│   ├── tests/golden/        # Oracle-generated golden snapshots (d300-a / d300-b)
│   └── docs/                # engineering and reverse-engineering docs (incl. device-env-vars.md / tools-inventory.md)
├── emu/                     # legacy prototype / read-only Oracle (fr30.cpu, fr_emu.py, frbox/)
├── data/                    # firmware images and materials (firmware-archive/ holds D300 v1.02–v1.11)
├── docs/                    # cross-stage topics, rules, per-round progress log (progress-log.md) and archives
├── results/                 # 405 topic reports, screen gallery and probe artifacts (analysis/, ptp/, realos/, etc.)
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
| [`qemu-fr/docs/`](qemu-fr/docs/README.md) | Engineering handover, environment variables, tool inventory and reverse-engineering topics | [`device-env-vars.en.md`](qemu-fr/docs/device-env-vars.en.md) · [`tools-inventory.en.md`](qemu-fr/docs/tools-inventory.en.md) · [`realos-dispatch.md`](qemu-fr/docs/realos-dispatch.md) |
| [`docs/`](docs/README.md) | Cross-stage topics, upload rules and per-round progress log (with `archive/`) | [`progress-log.md`](docs/progress-log.md) · [`cf-fw-update-chain.md`](docs/cf-fw-update-chain.md) · [`UPLOAD_RULES.md`](docs/UPLOAD_RULES.md) (README sync on every upload + no local host paths) |
| [`results/analysis/`](results/analysis/README.md) | **405 topic reports**, topic index + [screen gallery](results/analysis/ui_gallery.html) (243 PNGs) + `artifacts/` | [`results/analysis/README.md`](results/analysis/README.md) |
| [`results/`](results/README.md) / root | Real-device PTP probes and RealOS stats; build and firmware notes | [`BUILD.md`](BUILD.md) · [`data/README.md`](data/README.md) · [`emu/NOTICE.md`](emu/NOTICE.md) |

## Compliance and further reading

- `data/B3000112.bin` is **modified D300 1.12B firmware** (64GB FAT32 patch v3, SHA-256 `5fe04aa17f9cdeb3d7510b97b67414ee6f0a8286d39ce6920778b202860e8d61`); release page: [D300 1.12b - 64GB FAT32 patch v3](https://github.com/Pinksert/D300-64GB-FAT32-analysis/releases/tag/d300-112b-v3); file notes in [data/README.md](data/README.md).
- `data/A3000111.bin` and `data/B3000111.bin` are Nikon firmware images (introduced in commit `8cdb101`, for compatibility analysis only — remove before any external distribution). `data/*.bin` are for local QEMU probes and regression research only; no distribution-license guarantee is provided. `emu/fr30.cpu` and `emu/fr30-opc.c` come from GNU binutils (GPLv3, see [emu/NOTICE.md](emu/NOTICE.md)).
- Further docs: [qemu-fr/README.md](qemu-fr/README.md) (stage 1/2 details) · [`display-controller.md`](qemu-fr/docs/display-controller.md) · [`gate-and-boot-stub.md`](qemu-fr/docs/gate-and-boot-stub.md) · [`d300-open-source-references.md`](docs/d300-open-source-references.md) (curated external open-source references).
