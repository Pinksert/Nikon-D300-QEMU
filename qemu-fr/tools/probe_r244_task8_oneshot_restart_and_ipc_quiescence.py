#!/usr/bin/env python3
"""Round 244: P1 pure forensics — Task 8 is a restarted one-shot task (not a slp_tsk loop),
its RX-slot close is firmware-executed, and B IPC quiescence is stage-1 twai_flg failure with
an always-zero TX producer byte.

Pure read-only verification (no C model edit this round; reuses R239's already-built default-off
D300_A_FRT_BE_LATCH model plus bridge built-in external UART1 socket parameter a_uart1_late_pairs,
and tests bridge's built-in miso_fifo / spi_clock_ms pacing parameters as counterfactuals).
Internal flags, slots, callbacks and task starts/exits are all executed by guest firmware itself;
observation only uses reglog-on-pc (<=3 PCs per CPU per run) and stw write-watch.

Key verified facts:
1. Corrects R243's "Task 8 permanently sleeps in a loop" model:
   - Function 0xACE4A..0xACEAA is straight-line with zero bra instructions and one ret at 0xACEAA.
     It is called once at 0xACC70 inside 0xACC32 (no branches from 0xACC32 to 0xACC70).
   - 0xACC32 is the entry of Task 8 (tid=8) in ROM task table base 0xFE020 (stride 0x1C):
     tid 1 record at 0xFE020 -> entry 0x8133A; tid 2 record at 0xFE03C -> entry 0x89632
     (matches R241/R243 Task 1/Task 2); tid 8 record at 0xFE0E4 -> entry 0xACC32, stack 0x4699C.
   - Task 8 0xACC32 runs once per activation: clears [0x41A56] low nibble (0xACC50 bandl #0),
     calls 0xACDC0 (fills [0x4184E] at 0xACE44), opens UART3 RX via 0xAD5EA(1) (0xACC6C call:d with
     r4=1 delay slot -> writes 0xAD28E to [0x3F078] at 0xAD5F6), calls 0xACE4A (sends [0x4184E]
     via 0xAD64E at 0xACE7E then sys_slp_tsk int at 0xACE84, returns at 0xACE86), closes UART3 RX
     via 0xAD5EA(2) (0xACC88 call:d with r4=2 delay slot at 0xACC8A -> writes 0 to [0x3F078] at
     0xAD64A), dispatches cmd via 0xAD112 at 0xACC9C and exits via sys_ext_tsk int at 0xACDB8
     (r12=0xEB extsb -> 0xFFFFFFEB). So every activation enters 0xACC32 once, wakes at 0xACE86
     once, and exits at 0xACDB8 once (1:1:1); Task 8 is RE-STARTED, never looped.
2. UART3 RX IRQ chain is lossless: wrapper 0x80DB2 (vec 0x24 slot 0xFFF6C -> 0x80DB2) calls
   [0x3F078]. In A logs u3 socket rx count == raise RX IRQ count == accepted vec 0x24 count ==
   0x80DB2 hits == 0xAD28E hits. Firmware's own 0xAD5EA(2) clears [0x3F078] after each wake and
   bridge serve_u3 only replies to A UART3 TX bytes (passive unless spi_clock_ms set), so once
   Task 8 stops being restarted both socket directions go quiet together. Not ILM/I masking
   (A tick vec 0x2B lvl 18 keeps running to window end while level-1 vec 0x24/0x13 run whenever
   bytes flow, and ILM<2 would mask 18 before 1 under this emulator's irq_lvl < ILM rule).
3. Literal sys_sta_tsk(8,0) census has exactly 2 sites (r12=0xE9, r4=8, r5=0):
   - 0xACB2C inside timer callback 0xACAFE: path requires [0x41A56] & 0x80 (btsth #8) and
     sys_ref_tsk(buf,8) state word == 0x10 (DORMANT). Sets [0x41A56] = (v|0x20)&0x3F and starts.
     0xACAFE itself keeps running to end of window (max step > last 0xACB2C step).
   - 0xACC16 inside TX IRQ callback 0xACBDA ([0x3F028] slot, vec 0x13 wrapper 0x80A54): path
     requires 0xAD56C(0) return == 0 and [0x41A56] & 0x40 (btsth #4). 0 hits in 40s.
     When bit6 is clear, 0xACBDA else branch 0xACC1A checks [0x3F5D4] bit6 (0x40): if clear,
     0xACC22 sets [0x41A56] |= 0x80 (arming 0xACAFE's restart path).
   Terminal state after last Task 8 ext_tsk has [0x41A56] with bits 0x80/0x40 clear (0x0A,
   including 0x08 from 0xACEA2 when first RX byte [0x41952]==0), and no further TX IRQ callback
   runs to re-arm bit7, while 0xACAFE keeps polling and finding bit7==0.
4. B main IPC loop 0x12DFAE has 3 conditional stages before 0x12DFFE pass point:
   stage 1 0x12E162 (fail arm 0x12DFC6 -> 0x12E48E(0)), stage 2 0x12E1EC (fail arm 0x12DFD6),
   stage 3 0x12E326 (fail arm 0x12DFE6); 0x12DFFE (call 0x12E674) is reached only when all 3 pass.
   B failure is dominated by stage 1 twai_flg timeouts persisting to end of B's own clock axis,
   while full 3-stage passes all happen early. B's TX byte producer 0x12E0F8 always stores 0:
   [0x9F58D87B] path 0x12E112 never runs, 0x12E140 zero-store runs, and post-wai_flg store
   0x12E158 always sees r4==0 (0x12E636 producer returns 0); B CTR5C socket bytes are >40% 0x00.
5. Bridge pacing counterfactuals miso_fifo=True and spi_clock_ms=30 (plus default latch/pair
   counterfactual off) do NOT unlock cmd 0x0E/0x1F handlers 0x9EBE0/0x89A26 or Task 2 0x89632,
   and 0xAD13E only ever dispatches the 4 early handlers.

P1 remains OPEN: FRT latch is a virtual-clock diagnostic model and late UART1 bytes are external
socket stimuli; no flags, IRQs, stacd, slots or protocol frames are injected.
"""
import json
import re
import sys
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "emu"))
sys.path.insert(0, str(REPO / "qemu-fr" / "tools"))
from fr_src_view import read_source  # Round 265 split-module source view

import fr_dis  # noqa: E402
import probe_r209_b1_bit6_external_latch_audit as p209  # noqa: E402
import probe_r219_flag1_4000_writer_closure_and_af6b6_erratum as p219  # noqa: E402
import probe_r124_cmd05_payload_chain as p124  # noqa: E402
import probe_r225_task1_8133a_wai_flg3_2000_closure as r225  # noqa: E402
import probe_r155_task4_fe01_flag7_2000_blocker as p155  # noqa: E402
import probe_r208_frtbe_ser560_chain as p208  # noqa: E402
import probe_r154_d582_vec1d_g6_writer2 as p154  # noqa: E402
import probe_r147_flag9_1000_cmd05_g4_81700 as p147  # noqa: E402
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402

fr_dis.ANNOTATE = True
BASE = 0x80000
B_BASE = 0x40000
DATA = (REPO / "data" / "A3000111.bin").read_bytes()
B_DATA = (REPO / "data" / "B3000111.bin").read_bytes()
BRIDGE_SRC = read_source((REPO / "qemu-fr" / "tools" / "d300_ab_bridge.py"), encoding="utf-8")

OUT_DIR = REPO / "results" / "analysis" / "artifacts" / "r244_task8_oneshot_restart_and_ipc_quiescence"
OUT_JSON = OUT_DIR / "r244_task8_oneshot_restart_and_ipc_quiescence.json"

ALLOWED_EARLY_HANDLERS = {0x82572, 0x825DC, 0x825FC, 0x8261C}


def _disasm(lo, hi):
    return [x.lower() for x in fr_dis.disasm_addr(DATA, lo, hi, BASE)]


def _b_disasm(lo, hi):
    return [x.lower() for x in fr_dis.disasm_addr(B_DATA, lo, hi, B_BASE)]


def _has(lines, pc, needle):
    pref = f"{pc:08x}"
    return any(l.startswith(pref) and needle in l for l in lines)


def _rom_w(addr):
    off = addr - BASE
    return int.from_bytes(DATA[off:off + 4], "big")


def task8_record_entry(tid):
    """ROM task table base 0xFE020 (tid 1 at 0xFE020, tid 2 at 0xFE03C), stride 0x1C."""
    rec_va = 0xFE020 + (tid - 1) * 0x1C
    return _rom_w(rec_va), _rom_w(rec_va + 4), rec_va


def acafe_sta8_path(b41a56, ref_state):
    """Pure model of 0xACB08..0xACB2C restart path inside 0xACAFE."""
    if (b41a56 & 0x80) == 0:  # 0xACB08 btsth #8 -> mask 0x80, beq -> 0xACB3E
        return False
    return ref_state == 0x10  # 0xACB1A cmp r1,r0 with r1=0x10; bne -> 0xACB30 rearm


def acbda_sta8_path(io06_val, b41a56):
    """Pure model of 0xACBEA..0xACC16 restart path inside TX callback 0xACBDA."""
    if io06_val != 0:  # 0xACBEA cmp #0, r4; bne -> 0xACC2C
        return False
    return (b41a56 & 0x40) != 0  # 0xACBFC btsth #4 -> mask 0x40; beq -> 0xACC1A


def acbda_bit7_arm_path(io06_val, b41a56, b3f5d4):
    """Pure model of reaching 0xACC22 (borh #8 on [0x41A56], sets 0x80 bit7)."""
    if io06_val != 0:
        return False
    if (b41a56 & 0x40) != 0:  # takes sta_tsk(8) branch instead
        return False
    return (b3f5d4 & 0x40) == 0  # 0xACC1E btsth #4 on [0x3F5D4]; bne -> 0xACC2C


def b_ipc_stage_route(r4_s1, r4_s2, r4_s3):
    """Pure model of B main loop 0x12DFC2..0x12DFFE three-stage branch routing."""
    if r4_s1 == 0:
        return "s1_fail"  # falls into 0x12DFC6 fail arm
    if r4_s2 == 0:
        return "s2_fail"  # falls into 0x12DFD6 fail arm
    if r4_s3 == 0:
        return "s3_fail"  # falls into 0x12DFE6 fail arm
    return "pass_all3"  # 0x12DFE4 bne:d taken -> 0x12DFFE


def b_10f8_branch(da7b_val, first_12e636_ret):
    """Pure model of 0x12E10C..0x12E140 TX byte branch selection."""
    if da7b_val != 0:
        return "da7b_nonzero_zero_store"  # 0x12E10E beq not taken -> 0x12E110/0x12E112
    if first_12e636_ret == 0:
        return "zero_store_then_wai9"  # 0x12E13E bne:d not taken -> 0x12E140
    return "skip_zero_store"  # 0x12E13E bne:d taken -> 0x12E15A


class Rep:
    def __init__(self):
        self.checks = []

    def check(self, name, ok, detail):
        self.checks.append({"name": name, "ok": bool(ok), "detail": detail})
        print(f"[{'PASS' if ok else 'FAIL'}] {name}", flush=True)


def _run_case(spec):
    label, a_pcs, b_pcs, stw_addr, stw_len, latch_on, late_pairs, miso_fifo, clk_ms = spec
    wb = dict(p147.ZERO_W_B)
    wb.pop("D300_TIMER_TICK", None)
    wb.pop("D300_CF", None)
    wb["D300_B_TICK48"] = "1"
    wa = dict(p147.ZERO_W_A)
    wa.update({
        "D300_A_D582": "1", "D300_A_DMA208": "1", "D300_A_DMA208_DELAY_US": "20000",
        "D300_A_FRT_BE": "1", "D300_A_FRT_BE_LOG": "1", "D300_A_FRT_BE_PERIOD_US": "1000",
        "D300_A_SER560": "1", "D300_A_SER560_LOG": "1", "D300_A_SER560_DELAY_US": "200",
    })
    if latch_on:
        wa["D300_A_FRT_BE_LATCH"] = "1"
    ag = p208._clean_globals(a_pcs[0])
    for i, pc in enumerate(a_pcs):
        key = "fr-cpu.reglog-on-pc" + ("" if i == 0 else str(i + 1))
        ag += ["-global", f"{key}=0x{pc:X}"]
    ag += ["-global", "fr-cpu.reglog-max=400000"]
    if stw_addr is not None:
        ag += ["-global", f"fr-cpu.stw-addr=0x{stw_addr:X}",
               "-global", f"fr-cpu.stw-len={stw_len}", "-global", "fr-cpu.stw-max=200000"]
    bg = []
    for i, pc in enumerate(b_pcs):
        key = "fr-cpu.reglog-on-pc" + ("" if i == 0 else str(i + 1))
        bg += ["-global", f"{key}=0x{pc:X}"]
    if b_pcs:
        bg += ["-global", "fr-cpu.reglog-max=200000"]
    kw = {}
    if late_pairs:
        kw.update(a_uart1_late_pairs=late_pairs, a_uart1_late_start_s=5.0, a_uart1_late_period_s=4.0)
    if miso_fifo:
        kw["miso_fifo"] = True
    if clk_ms is not None:
        kw["spi_clock_ms"] = clk_ms
    r = None
    for _ in range(2):
        br = SpiDuplexBridge(p154.QEMU, p154.FWA, str(r225.REPO / "data" / "B3000111.bin"),
                             runtime_b=40.0, reg_pc="0x%X" % a_pcs[0], a_globals=ag, watch_a=wa,
                             watch_b=wb, b_globals=bg, **kw)
        r = br.run(label=label)
        if r.get("phase") == "spi" and r.get("error") is None and Path(r["a_log"]).is_file():
            break
    la = Path(r["a_log"]).read_text(encoding="utf-8", errors="replace").splitlines()
    lb = (Path(r["b_log"]).read_text(encoding="utf-8", errors="replace").splitlines()
          if r.get("b_log") and Path(r["b_log"]).is_file() else [])

    def _parse_reg(lines, pcs):
        per = {pc: [] for pc in pcs}
        for line in lines:
            m = p124.REG_RE.search(line)
            if m and int(m.group(1), 16) in per:
                kv = {int(k): int(v, 16) for k, v in p124.REG_KV.findall(m.group(3))}
                per[int(m.group(1), 16)].append((int(m.group(5)), kv))
        return per

    per_a = _parse_reg(la, a_pcs)
    per_b = _parse_reg(lb, b_pcs)
    stw = []
    if stw_addr is not None:
        stw = [e for e in p155._stw_events(la) if stw_addr <= e["addr"] < stw_addr + stw_len]
    last_by_addr = {}
    stw_pcs_by_addr = defaultdict(set)
    stw_n_by_addr = Counter()
    for e in sorted(stw, key=lambda x: x["steps"]):
        last_by_addr[hex(e["addr"])] = hex(e["new"])
        stw_pcs_by_addr[hex(e["addr"])].add(hex(e["pc"]))
        stw_n_by_addr[hex(e["addr"])] += 1

    a_tick_steps = []
    irq24_steps = []
    for line in la:
        m = re.search(r"受理中断 vec=0x2[bB] .*?steps=(\d+)", line)
        if m:
            a_tick_steps.append(int(m.group(1)))
        m24 = re.search(r"受理中断 vec=0x24 .*?steps=(\d+)", line)
        if m24:
            irq24_steps.append(int(m24.group(1)))
    b_irq_steps = defaultdict(list)
    for line in lb:
        m = re.search(r"受理中断 vec=0x([0-9A-Fa-f]+) .*?steps=(\d+)", line)
        if m:
            b_irq_steps[int(m.group(1), 16)].append(int(m.group(2)))
    b_clock_vec = max(b_irq_steps, key=lambda k: len(b_irq_steps[k])) if b_irq_steps else None
    b_clock_max = max(b_irq_steps[b_clock_vec]) if b_clock_vec is not None else None

    u3_rx = sum(1 for l in la if re.search(r"FR-A-UART\[0x00090\]: rx 0x", l))
    u3_raise_rx = sum(1 for l in la if "FR-A-UART[0x00090]" in l and "raise RX IRQ" in l)
    b_tx_vals = Counter()
    for line in lb:
        m = re.search(r"IPC TX byte #\d+ val=0x([0-9a-fA-F]{2})", line)
        if m:
            b_tx_vals[int(m.group(1), 16)] += 1

    return {
        "label": label, "runtime": 40.0, "phase": r.get("phase"), "error": r.get("error"),
        "b_count": r.get("b_count"), "latch_on": latch_on, "late_pairs": late_pairs,
        "miso_fifo": miso_fifo, "spi_clock_ms": clk_ms, "auto_clocks": r.get("auto_clocks"),
        "a_tick_max_step": max(a_tick_steps) if a_tick_steps else None,
        "b_clock_vec": (hex(b_clock_vec) if b_clock_vec is not None else None),
        "b_clock_max_step": b_clock_max,
        "u3_rx": u3_rx, "u3_raise_rx": u3_raise_rx,
        "irq24_n": len(irq24_steps), "irq24_max_step": (max(irq24_steps) if irq24_steps else None),
        "b_tx_total": sum(b_tx_vals.values()), "b_tx_zero_n": b_tx_vals.get(0, 0),
        "a_counts": {hex(pc): len(per_a[pc]) for pc in a_pcs},
        "a_steps_max": {hex(pc): (max(s for s, _ in per_a[pc]) if per_a[pc] else None) for pc in a_pcs},
        "a_r0_sets": {hex(pc): sorted({kv.get(0, 0) for _, kv in per_a[pc]}) for pc in a_pcs},
        "a_r4_sets": {hex(pc): sorted({kv.get(4, 0) for _, kv in per_a[pc]}) for pc in a_pcs},
        "b_counts": {hex(pc): len(per_b[pc]) for pc in b_pcs},
        "b_steps_max": {hex(pc): (max(s for s, _ in per_b[pc]) if per_b[pc] else None) for pc in b_pcs},
        "b_r0_sets": {hex(pc): sorted({kv.get(0, 0) for _, kv in per_b[pc]}) for pc in b_pcs},
        "b_r4_sets": {hex(pc): sorted({kv.get(4, 0) for _, kv in per_b[pc]}) for pc in b_pcs},
        "stw_last": last_by_addr,
        "stw_pcs": {k: sorted(v) for k, v in stw_pcs_by_addr.items()},
        "stw_n": dict(stw_n_by_addr),
    }


def main():
    rep = Rep()
    idx, order = p209._decode()
    svcs = p219._svc_call_settings(idx, order)

    # S1: Task 8 one-shot identity, table record and straight-line 0xACE4A body
    d_main = _disasm(0xACC32, 0xACDC0)
    d_t8 = _disasm(0xACE4A, 0xACEAC)
    e1, s1, va1 = task8_record_entry(1)
    e2, s2, va2 = task8_record_entry(2)
    e8, s8, va8 = task8_record_entry(8)
    mnems_t8 = [l.split()[2] for l in d_t8 if len(l.split()) > 2]
    rep.check("静态 S1（Task 8 身份与一次性生命周期模型更正 R243 循环假设）：ROM 任务表基址 `0xFE020`（步长 "
              "`0x1C`）中 tid 1 记录 `0xFE020` 入口 `0x8133A`（含 R241 的 `0x813F6` `ext_tsk` 任务体区）、tid 2 "
              "记录 `0xFE03C` 入口 `0x89632`（R243 实证 Task 2 入口），tid 8 记录精确位于 `0xFE0E4` 且 "
              "`entry=0xACC32`、`stack=0x4699C`。函数 `0xACE4A..0xACEAA` 全直线（`bra` 指令 **0 条**、`ret` 于 "
              "`0xACEAA`），仅由 `0xACC70` 在 `0xACC32` 体内调用一次（`0xACC32` 到 `0xACC70` 间无任何分支）。"
              "`0xACC32` 一次激活依次执行 `0xAD5EA(1)` 开 UART3 RX（`0xACC6E` 延迟槽 `r4=1`）、`0xACE4A` "
              "（`can_wup(8)` `0xACE74`、`0xAD64E` 发送 `0xACE7E`、`slp_tsk` `0xACE84`），醒后于 `0xACC88` 调 "
              "`0xAD5EA(2)` 关 RX（`0xACC8A` 延迟槽 `r4=2`），`0xACC9C` 调分派器 `0xAD112`，最终于 `0xACDB8` "
              "执行 `sys_ext_tsk`（`0xACDB4` `r12=0xEB`、`0xACDB6` `extsb`）退出",
              e1 == 0x8133A and e2 == 0x89632 and va1 == 0xFE020 and va2 == 0xFE03C and va8 == 0xFE0E4
              and e8 == 0xACC32 and s8 == 0x4699C and (va8 - va1) == 7 * 0x1C
              and "bra" not in mnems_t8 and _has(d_t8, 0xACEAA, "ret")
              and _has(d_t8, 0xACE80, "#0xda, r12") and _has(d_t8, 0xACE84, "int      #0x40")
              and _has(d_t8, 0xACE7E, "call")
              and _has(d_main, 0xACC6C, "call:d") and _has(d_main, 0xACC6E, "#0x1, r4")
              and _has(d_main, 0xACC70, "0x0ace4a")
              and _has(d_main, 0xACC88, "call:d") and _has(d_main, 0xACC8A, "#0x2, r4")
              and _has(d_main, 0xACC9C, "0x0ad112")
              and _has(d_main, 0xACDB4, "#0xeb, r12") and _has(d_main, 0xACDB8, "int      #0x40")
              and _has(d_main, 0xACDBE, "ret"),
              {"rec_t8": hex(va8), "entry_t8": hex(e8), "bra_in_ace4a": mnems_t8.count("bra")})

    # S2: UART3 RX slot open/close writers and vector wrapper chain
    d_open = _disasm(0xAD5EA, 0xAD64E)
    d_wrx = _disasm(0x80DB2, 0x80DDA)
    d_wtx = _disasm(0x80A54, 0x80A86)
    rep.check("静态 S2（`[0x3F078]` RX 回调槽开合写者与 `vec 0x24`/`vec 0x13` 向量链）：ROM 向量槽 "
              "`0xFFF6C`（`TBR=0xFFC00`、`vec 0x24`）存 `0x80DB2`，其 `0x80DBA` 读槽 `[0x3F078]` 并经 "
              "`0x80DC8 call r0` 调用；`0xAD5EA` 入口设 `r5=0x3F078`，`r4==1` 分支在 `0xAD5F6` 把 `0xAD28E` "
              "写入 `[0x3F078]`，而 `r4!=1` 分支在 `0xAD648` 置 `r0=0` 后于 `0xAD64A` 把 **`0`** 写入同一槽。TX "
              "槽 `0x3F028` 对应向量槽 `0xFFFB0`（`vec 0x13`）→ `0x80A54` 包装器，`0x80A70 call r0` 调 "
              "`[0x3F028]`。即 Task 8 每次醒后自行清零 RX 回调槽是固件设计，非外部破坏或槽损坏",
              _rom_w(0xFFF6C) == 0x80DB2 and _rom_w(0xFFFB0) == 0x80A54
              and _has(d_wrx, 0x80DBA, "#0x3f078") and _has(d_wrx, 0x80DC8, "call     r0")
              and _has(d_wtx, 0x80A5E, "#0x3f028") and _has(d_wtx, 0x80A70, "call     r0")
              and _has(d_open, 0xAD5EA, "#0x3f078, r5") and _has(d_open, 0xAD5EE, "cmp")
              and _has(d_open, 0xAD5F2, "#0xad28e") and _has(d_open, 0xAD5F6, "st")
              and _has(d_open, 0xAD648, "#0x0, r0") and _has(d_open, 0xAD64A, "st")
              and _has(d_open, 0xAD64C, "ret"),
              {"slot_vec24": hex(_rom_w(0xFFF6C)), "slot_vec13": hex(_rom_w(0xFFFB0))})

    # S3: literal sta_tsk(8,0) census + 0xACAFE / 0xACBDA gate pure models
    d_a = _disasm(0xACAFE, 0xACB30)
    d_b = _disasm(0xACBDA, 0xACC32)
    sta8 = sorted(pc for pc, v in svcs if v.get(12) == 0xE9 and v.get(4) == 8)
    sta8_0 = sorted(pc for pc, v in svcs if v.get(12) == 0xE9 and v.get(4) == 8 and v.get(5) == 0)
    ta = [(0x80, 0x10, True), (0x00, 0x10, False), (0x80, 0x0F, False), (0x40, 0x10, False)]
    tb1 = [(0, 0x40, True), (0, 0x00, False), (1, 0x40, False), (0, 0x80, False)]
    tb2 = [(0, 0x00, 0x00, True), (0, 0x40, 0x00, False), (0, 0x00, 0x40, False), (1, 0x00, 0x00, False)]
    rep.check("静态 S3（`sta_tsk(8,0)` 全镜像字面量普查与两个重启回调门控真值表）：全镜像 `sys_sta_tsk` "
              "（`r12=0xE9`）字面量 `r4=8` 恰 **2 处**（`0xACB2C`、`0xACC16`）且 `r5` 全 0。`0xACB2C` 位于定时器"
              "回调 `0xACAFE`：需 `[0x41A56] & 0x80`（`0xACB08 btsth #8`）且 `sys_ref_tsk`（`0xACB0E r12=0xEC`、"
              "`r5=8`）返回状态 `[buf]==0x10`（DORMANT），随后 `0xACB20`/`0xACB22` 写 `0x20`、清 `0xC0` 并启动。"
              "`0xACC16` 位于 TX 回调 `0xACBDA`：需 `0xAD56C(0)` 返回 0 且 `[0x41A56] & 0x40`（`0xACBFC btsth #4` "
              "掩码 `0x40`）；否则在 `0xACC1A` 查 `[0x3F5D4]` 的 `0x40` 位，若也为 0 则于 `0xACC22` 置 "
              "`[0x41A56] |= 0x80`（为 `0xACAFE` 的 bit7 重启门预装条件）。三组纯函数真值表正反样例全部吻合",
              sta8 == [0xACB2C, 0xACC16] and sta8_0 == sta8
              and _has(d_a, 0xACB08, "btsth    #0x8") and _has(d_a, 0xACB0E, "#0xec, r12")
              and _has(d_a, 0xACB16, "int      #0x40") and _has(d_a, 0xACB1A, "#0x10, r1")
              and _has(d_a, 0xACB20, "borh") and _has(d_a, 0xACB22, "bandh")
              and _has(d_a, 0xACB2C, "int      #0x40")
              and _has(d_b, 0xACBDE, "#0x41a56") and _has(d_b, 0xACBEA, "cmp") and _has(d_b, 0xACBEC, "bne")
              and _has(d_b, 0xACBFC, "btsth    #0x4") and _has(d_b, 0xACBFE, "beq")
              and _has(d_b, 0xACC12, "#0xe9, r12") and _has(d_b, 0xACC16, "int      #0x40")
              and _has(d_b, 0xACC1A, "#0x3f5d4") and _has(d_b, 0xACC1E, "btsth    #0x4")
              and _has(d_b, 0xACC20, "bne") and _has(d_b, 0xACC22, "borh")
              and all(acafe_sta8_path(b, st) is exp for b, st, exp in ta)
              and all(acbda_sta8_path(io6, b) is exp for io6, b, exp in tb1)
              and all(acbda_bit7_arm_path(io6, b, d4) is exp for io6, b, d4, exp in tb2),
              {"sta8": [hex(x) for x in sta8]})

    # S4: B 3-stage failure arms, st=0x14 fail-only block and pure routing model
    d_bm = _b_disasm(0x12DFB8, 0x12E006)
    d_b14 = _b_disasm(0x12E51E, 0x12E550)
    troute = [(0, 1, 1, "s1_fail"), (1, 0, 1, "s2_fail"), (1, 1, 0, "s3_fail"), (1, 1, 1, "pass_all3")]
    rep.check("静态 S4（B 主 IPC 循环三段失败分派臂与 `0x12DFFE` 全过汇合点、`st=0x14` 仅失败写入）：B 主任务 "
              "`0x12DFAE` 循环体依次调用 `0x12E162`（`0x12DFBE`，失败臂 `0x12DFC6`→`0x12DFCA` 调 `0x12E48E(0)`）、"
              "`0x12E1EC`（`0x12DFD0`，失败臂 `0x12DFD6`→`0x12DFDA`）、`0x12E326`（`0x12DFE0`，失败臂 "
              "`0x12DFE6`→`0x12DFEA`）；只有三段返回 `r4` 全非 0 才到达 `0x12DFFE`（调 `0x12E674`），随后调 "
              "`0x12E48E(1)`（`0x12E002` 延迟槽 `r4=1`）正常收尾。`0x12E48E` 内 `0x12E524` 判 `r9`（入参 `r4`），"
              "`0x12E526 bne` 在非 0 时跳过整段 `st=0x14` 块——证实 `0x12E53E` 写 `st=0x14` 严格属于 `r4=0` 失败恢复"
              "而非每次正常循环都执行。纯函数 `b_ipc_stage_route` 4 组路由真值表吻合",
              _has(d_bm, 0x12DFBE, "call") and _has(d_bm, 0x12DFC2, "cmp") and _has(d_bm, 0x12DFC4, "bne")
              and _has(d_bm, 0x12DFC6, "#0x10") and _has(d_bm, 0x12DFCA, "call")
              and _has(d_bm, 0x12DFD0, "call") and _has(d_bm, 0x12DFD6, "#0x10") and _has(d_bm, 0x12DFDA, "call")
              and _has(d_bm, 0x12DFE0, "call") and _has(d_bm, 0x12DFE6, "#0x10") and _has(d_bm, 0x12DFEA, "call")
              and _has(d_bm, 0x12DFFE, "0x12e674") and _has(d_bm, 0x12E002, "#0x1, r4")
              and _has(d_b14, 0x12E524, "cmp") and _has(d_b14, 0x12E526, "bne")
              and _has(d_b14, 0x12E53E, "#0x14, r0") and _has(d_b14, 0x12E546, "stb")
              and all(b_ipc_stage_route(a, b, c) == exp for a, b, c, exp in troute),
              {"route_table": [[a, b, c, exp] for a, b, c, exp in troute]})

    # S5: B 0x12E0F8 TX byte producer branch model
    d_b10 = _b_disasm(0x12E0F8, 0x12E160)
    t10f8 = [(0, 0, "zero_store_then_wai9"), (0, 5, "skip_zero_store"),
             (1, 0, "da7b_nonzero_zero_store"), (2, 7, "da7b_nonzero_zero_store")]
    rep.check("静态 S5（B 主循环发送字节 `[0x9F58DA84]` 生产函数 `0x12E0F8` 路径模型）：`0x12E0FE` 先测 "
              "`[0x9F58D87B]`，非 0 走 `0x12E112` 零写后 `wai_flg`；为 0 时 `0x12E138` 调队列字节生产函数 "
              "`0x12E636`，返回 0 才走 `0x12E140` 零写 + `wai_flg(3,9,2)`（`0x12E150 int #0x40`）并在醒来后 "
              "`0x12E154` 再次调 `0x12E636`、由 `0x12E158 stb` 把 `r4` 写入 `[0x9F58DA84]`；返回非 0 则 "
              "`0x12E13E bne:d` 直接跳 `0x12E15A` 跳过零写。纯函数 `b_10f8_branch` 4 组分支真值表吻合",
              _has(d_b10, 0x12E0FE, "#0x9f58d87b") and _has(d_b10, 0x12E10E, "beq")
              and _has(d_b10, 0x12E112, "[r8] <- r0") and _has(d_b10, 0x12E122, "int      #0x40")
              and _has(d_b10, 0x12E138, "0x12e636") and _has(d_b10, 0x12E13E, "bne:d")
              and _has(d_b10, 0x12E140, "[r8] <- r0") and _has(d_b10, 0x12E150, "int      #0x40")
              and _has(d_b10, 0x12E154, "call:d") and _has(d_b10, 0x12E158, "[r8] <- r4")
              and all(b_10f8_branch(d7b, ret) == exp for d7b, ret, exp in t10f8),
              {"t10f8": [[a, b, exp] for a, b, exp in t10f8]})

    # S6: bridge passive request-response default contract (pure source/signature check)
    import inspect
    sig = inspect.signature(SpiDuplexBridge.__init__)
    rep.check("静态 S6（桥接 A↔B 字节流默认被动应答契约）：`SpiDuplexBridge.__init__` 默认 `spi_clock_ms=None` "
              "与 `miso_fifo=False`；`serve_u3` 在收到 A 的 UART3 字节后才 `c.sendall(bytes([tx_miso]))` 回送 MISO "
              "（主动补拍仅在 `self.spi_clock_ms` 非空时执行），`serve_ctr` 在 `spi` 阶段只更新 MISO 锁存/队列而不"
              "直接向 `conn_a` 推字节——故一旦 A 的 Task 8 停止重启并发 TDR，桥接两个方向都会同时停止供字节",
              sig.parameters["spi_clock_ms"].default is None
              and sig.parameters["miso_fifo"].default is False
              and "if self.spi_clock_ms:" in BRIDGE_SRC
              and "c.sendall(bytes([tx_miso]))" in BRIDGE_SRC,
              {"default_spi_clock_ms": sig.parameters["spi_clock_ms"].default,
               "default_miso_fifo": sig.parameters["miso_fifo"].default})

    # Dynamic runs (9 runs x 40 s, <=3 reglog PCs per CPU per run, pure read-only)
    specs = [
        ("t8_life", (0xACC32, 0xACDB8, 0xACE86), (), None, 0, True, 6, False, None),
        ("rx_close", (0x80DB2, 0xAD28E, 0xAD64A), (), 0x3F078, 4, True, 6, False, None),
        ("restart_chain", (0xACB2C, 0xACB1A, 0xACAFE), (), None, 0, True, 6, False, None),
        ("restart_arm", (0xACBDA, 0xACC16, 0xACC22), (), 0x41A56, 1, True, 6, False, None),
        ("bridge_fifo", (0xAD13E, 0x9EBE0, 0x89A26), (), None, 0, True, 6, True, None),
        ("bridge_clk30", (0xAD13E, 0x9EBE0, 0x89A26), (), None, 0, True, 6, False, 30),
        ("b_fail_main", (0x81624, 0x89A26, 0x89632), (0x12E162, 0x12DFC6, 0x12DFFE), None, 0, True, 6, False, None),
        ("b_byte_prod", (0xACC32, 0xACDB8, 0xAD39A), (0x12E140, 0x12E112, 0x12E158), None, 0, True, 6, False, None),
        ("cf_default", (0x81624, 0x89A26, 0xACC32), (), None, 0, False, 0, False, None),
    ]
    runs = {}
    with ThreadPoolExecutor(max_workers=5) as ex:
        for r in ex.map(_run_case, specs):
            runs[r["label"]] = r
            print(f"  [run {r['label']}] phase={r['phase']} b={r['b_count']} a={r['a_counts']} b_pc={r['b_counts']}", flush=True)

    rep.check("动态 D1（9 组 40 s 运行全部有效且反事实 Task 1 底座指标归零）：全部运行 `phase='spi'`、`error=None` "
              "且 `b_count > 100`；8 组 `LATCH` 开启组中底座推进与 Task 8 启动真实发生（`t8_life` `0xACC32`>=5）；"
              "不开 `LATCH` 也不发晚期 UART1 字节的反事实 `cf_default` 中 Task 1 底座返回点 `0x81624` 与 SPI 子 "
              "handler `0x89A26` 均为 **0**（同时记录其 `0xACC32` 计数于明细：证明 Task 8 在早期基础握手期默认底座"
              "也会运行十余次，并非 LATCH 专属）",
              all(r["phase"] == "spi" and r["error"] is None and (r["b_count"] or 0) > 100 for r in runs.values())
              and runs["t8_life"]["a_counts"]["0xacc32"] >= 5
              and runs["cf_default"]["a_counts"]["0x81624"] == 0
              and runs["cf_default"]["a_counts"]["0x89a26"] == 0,
              {"phase": {k: r["phase"] for k, r in runs.items()},
               "b_count": {k: r["b_count"] for k, r in runs.items()},
               "cf_default": runs["cf_default"]["a_counts"]})

    life, rb = runs["t8_life"], runs["b_byte_prod"]
    rep.check("动态 D2（Task 8 每次激活 `进入 == 醒来返回 == ext_tsk 退出` 1:1:1，非永睡循环；`wup_tsk(8)` "
              "同运行提前停发）：`t8_life` 与 `b_byte_prod` 两组中 Task 8 入口 `0xACC32` 命中次数均等于 "
              "`0xACDB8`（`ext_tsk` `int #0x40`）命中次数且 >=5；`t8_life` 中 `slp_tsk` 返回点 `0xACE86` 次数也"
              "等于入口次数（每次 `slp_tsk` 都被唤醒一次后返回并退出任务）。`b_byte_prod` 中 `0xAD39A` "
              "（`wup_tsk(8)`）最晚步小于同运行 A tick 最晚步的 85%",
              life["a_counts"]["0xacc32"] == life["a_counts"]["0xace86"] == life["a_counts"]["0xacdb8"]
              and life["a_counts"]["0xacc32"] >= 5
              and rb["a_counts"]["0xacc32"] == rb["a_counts"]["0xacdb8"]
              and rb["a_counts"]["0xacc32"] >= 5
              and rb["a_steps_max"]["0xad39a"] is not None and rb["a_tick_max_step"] is not None
              and rb["a_steps_max"]["0xad39a"] < int(0.85 * rb["a_tick_max_step"]),
              {"t8_life": life["a_counts"], "b_byte_prod_a": rb["a_counts"],
               "ad39a_max": rb["a_steps_max"]["0xad39a"], "a_tick_max": rb["a_tick_max_step"]})

    rc = runs["rx_close"]
    rep.check("动态 D3（`vec 0x24` 收字节链零丢中断，停发源于固件 `0xAD5EA(2)` 清零槽 + 双向无新字节）："
              "`rx_close` 组同一次运行内 UART3 socket 收字节数 `u3_rx`、QEMU `raise RX IRQ` 次数、`vec 0x24` "
              "受理中断次数、ISR 包装器 `0x80DB2` 命中与 ISR 体 `0xAD28E` 命中五者**完全相等**且 >=10；固件清零"
              "函数点 `0xAD64A` 命中 >=10，`stw` 证明 `[0x3F078]` 写者 PC 集合恰为 `{0x80518, 0xad5f6, 0xad64a}`"
              " 的子集且含 `0xad64a`、末值 `0x0`；`vec 0x24` 最晚受理步小于同运行 A tick 最晚步的 85%",
              rc["u3_rx"] == rc["u3_raise_rx"] == rc["irq24_n"]
              and rc["a_counts"]["0x80db2"] == rc["irq24_n"]
              and rc["a_counts"]["0xad28e"] == rc["irq24_n"] and rc["irq24_n"] >= 10
              and rc["a_counts"]["0xad64a"] >= 10
              and rc["stw_last"].get("0x3f078") == "0x0"
              and set(rc["stw_pcs"].get("0x3f078", [])).issubset({"0x80518", "0xad5f6", "0xad64a"})
              and "0xad64a" in rc["stw_pcs"].get("0x3f078", [])
              and rc["irq24_max_step"] is not None and rc["a_tick_max_step"] is not None
              and rc["irq24_max_step"] < int(0.85 * rc["a_tick_max_step"]),
              {"eq_chain": {"u3_rx": rc["u3_rx"], "raise_rx": rc["u3_raise_rx"], "irq24": rc["irq24_n"],
                            "80db2": rc["a_counts"]["0x80db2"], "ad28e": rc["a_counts"]["0xad28e"]},
               "ad64a": rc["a_counts"]["0xad64a"], "stw_last": rc["stw_last"], "stw_pcs": rc["stw_pcs"]})

    rchain = runs["restart_chain"]
    rep.check("动态 D4（重启由仍存活的定时器回调 `0xACAFE` 经 DORMANT 检查驱动，最后一次重启后 `0xACAFE` "
              "继续运行）：`restart_chain` 中 `0xACB2C`（`sta_tsk(8,0)` 调用指令）命中 >=5 且 `r4` 集合严格为 "
              "`{8}`；其前 `ref_tsk` 状态读取点 `0xACB1A` 的 `r0` 集合严格为 `{0x10}`（DORMANT）；定时器回调入口 "
              "`0xACAFE` 命中次数大于 `0xACB2C` 且其最晚执行步严格大于最后一次 `0xACB2C` 步数——证明 "
              "`0xACAFE` 没有死，而是最后一次之后重启条件不再成立",
              rchain["a_counts"]["0xacb2c"] >= 5
              and rchain["a_r4_sets"]["0xacb2c"] == [8]
              and rchain["a_r0_sets"]["0xacb1a"] == [0x10]
              and rchain["a_counts"]["0xacafe"] > rchain["a_counts"]["0xacb2c"]
              and rchain["a_steps_max"]["0xacafe"] is not None and rchain["a_steps_max"]["0xacb2c"] is not None
              and rchain["a_steps_max"]["0xacafe"] > rchain["a_steps_max"]["0xacb2c"],
              {"counts": rchain["a_counts"], "r4_at_acb2c": rchain["a_r4_sets"]["0xacb2c"],
               "r0_at_acb1a": rchain["a_r0_sets"]["0xacb1a"],
               "max_steps": {"acafe": rchain["a_steps_max"]["0xacafe"], "acb2c": rchain["a_steps_max"]["0xacb2c"]}})

    rarm = runs["restart_arm"]
    last_41a56 = int(rarm["stw_last"].get("0x41a56", "0"), 16)
    rep.check("动态 D5（`0xACBDA` 的另一 `sta_tsk` 臂 `0xACC16` 全程 0，末态 `[0x41A56]` 清除了 bit7/bit6 重启门）："
              "`restart_arm` 中 `0xACBDA` 入口命中 >=1 且其 bit7 置位臂 `0xACC22` 命中 >=1，而 `0xACBDA` 内的 "
              "`sta_tsk(8,0)` 点 `0xACC16` 命中为 **0**；`stw` 给出末态 `[0x41A56]` 满足 `(val & 0xC0) == 0`"
              "（bit7 `0x80` 与 bit6 `0x40` 两个重启条件位均已清零）",
              rarm["a_counts"]["0xacbda"] >= 1 and rarm["a_counts"]["0xacc22"] >= 1
              and rarm["a_counts"]["0xacc16"] == 0 and (last_41a56 & 0xC0) == 0,
              {"counts": rarm["a_counts"], "stw_last_41a56": rarm["stw_last"].get("0x41a56")})

    bf, bc = runs["bridge_fifo"], runs["bridge_clk30"]
    rep.check("动态 D6（桥接内建 `miso_fifo=True` 与 `spi_clock_ms=30` 主动时钟反事实均不能推进到 cmd "
              "`0x0E`/`0x1F` 子 handler）：两组 `0x9EBE0`（槽 8）与 `0x89A26`（槽 9）命中均全 0；`0xAD13E` "
              "间接 `call r0` 的 `r0` 值集合非空子集于早期 4 handler `{0x82572,0x825DC,0x825FC,0x8261C}`；且 "
              "`bridge_clk30` 组桥接主动补拍 `auto_clocks > 0`（证明主动时钟分支确已激活而非参数未生效）",
              all(r["a_counts"]["0x9ebe0"] == 0 and r["a_counts"]["0x89a26"] == 0 for r in (bf, bc))
              and all(set(r["a_r0_sets"]["0xad13e"]).issubset(ALLOWED_EARLY_HANDLERS) for r in (bf, bc))
              and (bc["auto_clocks"] or 0) > 0,
              {"fifo_counts": bf["a_counts"], "fifo_r0": bf["a_r0_sets"]["0xad13e"],
               "clk_counts": bc["a_counts"], "clk_r0": bc["a_r0_sets"]["0xad13e"], "auto_clocks": bc["auto_clocks"]})

    bfm = runs["b_fail_main"]
    rep.check("动态 D7（B 侧失败主在第一阶段 `twai_flg` 超时并持续到 B 自身时钟末端，而三段全过只发生在早期）："
              "`b_fail_main` 同一次运行内 B 的 `0x12E162` 入口 >=20、`0x12DFC6`（stage 1 失败臂）>=10，"
              "`0x12DFFE`（三段全过汇合点）>=1 且小于 `0x12E162` 入口数；且同运行 B 时钟轴（`b_clock_vec` "
              "最频繁受理中断向量）上，`0x12DFFE` 最晚步 < 0.5×`b_clock_max_step` 而 `0x12DFC6` 最晚步 > "
              "0.8×`b_clock_max_step`（早期之后 B 再未完成过三段全交换，但一直卡在 stage 1 失败循环到窗口末）。"
              "同组 A `0x81624`>=1、`0x89A26` 与 `0x89632` 为 0",
              bfm["b_counts"]["0x12e162"] >= 20 and bfm["b_counts"]["0x12dfc6"] >= 10
              and 1 <= bfm["b_counts"]["0x12dffe"] < bfm["b_counts"]["0x12e162"]
              and bfm["b_steps_max"]["0x12dffe"] is not None and bfm["b_clock_max_step"] is not None
              and bfm["b_steps_max"]["0x12dffe"] < int(0.5 * bfm["b_clock_max_step"])
              and bfm["b_steps_max"]["0x12dfc6"] is not None
              and bfm["b_steps_max"]["0x12dfc6"] > int(0.8 * bfm["b_clock_max_step"])
              and bfm["a_counts"]["0x81624"] >= 1 and bfm["a_counts"]["0x89a26"] == 0
              and bfm["a_counts"]["0x89632"] == 0,
              {"b_counts": bfm["b_counts"], "b_steps_max": bfm["b_steps_max"],
               "b_clock_vec": bfm["b_clock_vec"], "b_clock_max": bfm["b_clock_max_step"],
               "a_counts": bfm["a_counts"]})

    bbp = runs["b_byte_prod"]
    rep.check("动态 D8（B 发送字节生产函数 `0x12E0F8` 在卡死期产出的发送字节恒为 `0x00`，B CTR5C 字节含大量空闲 "
              "`0x00`）：`b_byte_prod` 同运行 B 侧 `[0x9F58D87B]!=0` 分支零写点 `0x12E112` 命中 **0**，而 "
              "`0x12E636` 返回 0 的零写点 `0x12E140` >=10；醒来后 `0x12E158 stb`（写 `[0x9F58DA84]=r4`）>=10 "
              "且其 `r4` 值集合严格为 `{0}`；全窗口 B 发往桥接的 CTR5C 字节中 `0x00` 占比 >40% 且总数 >=100",
              bbp["b_counts"]["0x12e112"] == 0 and bbp["b_counts"]["0x12e140"] >= 10
              and bbp["b_counts"]["0x12e158"] >= 10 and bbp["b_r4_sets"]["0x12e158"] == [0]
              and bbp["b_tx_total"] >= 100 and bbp["b_tx_zero_n"] > int(0.4 * bbp["b_tx_total"]),
              {"b_counts": bbp["b_counts"], "r4_at_12e158": bbp["b_r4_sets"]["0x12e158"],
               "b_tx_total": bbp["b_tx_total"], "b_tx_zero_n": bbp["b_tx_zero_n"]})

    npass = sum(1 for c in rep.checks if c["ok"])
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    OUT_JSON.write_text(json.dumps({"round": 244, "pass": npass, "total": len(rep.checks),
                                    "checks": rep.checks, "runs": list(runs.values())},
                                   ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"SUMMARY: {npass}/{len(rep.checks)} PASS -> {OUT_JSON}", flush=True)
    return 0 if npass == len(rep.checks) else 1


if __name__ == "__main__":
    sys.exit(main())
