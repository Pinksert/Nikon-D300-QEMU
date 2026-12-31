#!/usr/bin/env python3
"""Round 247: P1 pure forensics — A UART3 TX IRQ starvation, orphaned [0x3F028] callback arm and
bridge spi-phase passive latch close the cross-machine TX<->RX circular-wait deadlock behind
R246's B slot_idx starvation.

Pure read-only probe (no C/H model edit; no guest register/RAM/IRQ/flag injection).
Uses existing default-off diagnostic model D300_A_FRT_BE_LATCH=1 and existing bridge socket
parameter a_uart1_late_pairs=6 on the diagnostic base, plus existing bridge counterfactual
spi_clock_ms=20 (active timer clocking) and non-LATCH baseline control.
Observation only via reglog-on-pc (<=3 PCs per CPU per run) and non-perturbing stw write-watch.

Key verified facts (this round):
1. While the link is active it is 100% lossless at every layer: A's UART3 TDR write count (tx log
   lines and putc 0xAD64E hits) equals B's CTR5C device RX byte feed count (IPC RX byte lines);
   B's CTR5C RX FIFO remain is 0 throughout; B's accepted vec 0x1B IRQ count equals ISR 0x12FDB4
   entry count. So the stall is NOT socket loss, CTR5C FIFO overflow, or dropped RX interrupts.
2. A's UART3 putc 0xAD64E has exactly 5 direct call/call:d sites in A ROM:
   0xACE7E (Task 8 subroutine 0xACE4A sending single byte [0x4184E]) and
   0xAD258/0xAD25E/0xAD274/0xAD284 inside TX feeder callback 0xAD212. TX ISR wrapper 0x80A54
   (vec 0x13 handler) calls callback slot [0x3F028] (or dummy 0x81336 when 0).
   Slot installer 0xAD58E uses selector r4: r4==1 or r4==3 stores non-zero r6 (0xAD5A4/0xAD5E0);
   r4==2 stores 0 at 0xAD5DA IGNORING r6. TX callback 0xACBDA itself passes r4=2 with r6=0xAD74C
   at 0xACBEE..0xACBFA, so 0xACBDA SELF-CLEARS [0x3F028] to 0 on execution (it does NOT install
   0xAD74C into the slot; it also calls 0xAD74C nowhere there — the 0xAD74C ldi is for r6).
3. When 0xACBDA executes, it then either restarts Task 8 directly (0xACC16 sta_tsk(8,0) when
   [0x41A56] bit6 mask 0x40 is set) or sets [0x41A56] bit7 (mask 0x80 at 0xACC22 borh #0x8) when
   [0x3F5D4] bit6 is clear. Timer callback 0xACAFE polls bit7 at 0xACB08 (btsth #0x8 mask 0x80)
   and executes sta_tsk(8,0) at 0xACB2C only when bit7 set and ref_tsk state == 0x10 (DORMANT).
   Timer callback 0xAD4F4 (scheduled by 0xAD4CC via 0xAD67C) installs [0x3F028]=0xACBDA via
   0xAD502 (r4=1 branch -> 0xAD5A4) and schedules 0xACAFE.
4. Dynamically in one run (cb_orphan / watchdog_arm): the LAST store to [0x3F028] writes 0xACBDA
   (pc 0xAD5A4) at a step AFTER both 0xACBDA's last execution and the last TX ISR wrapper 0x80A54
   execution; 0xAD4F4's last entry matches that final arming step and happens after the last
   sta_tsk(8,0) restart at 0xACB2C. So 0xACBDA is left armed in [0x3F028] expecting a TX IRQ
   that never arrives. Meanwhile timer 0xACAFE keeps executing to >99% of A's tick step axis
   without ever taking its 0xACB2C restart branch again.
5. Why no further vec 0x13 TX IRQ arrives: in QEMU's UART model (nikon_d300.c), timer_mod of
   u->tx_timer occurs exactly once in the entire file — inside d300_a_uart_rx_poll's socket-drain
   loop (re-armed by incoming RX bytes when tx_ack_pending && TXIE). That drain loop stops calling
   recv() once guest stops reading RDR and rx_count reaches sizeof(rx_buf)-2 (=62 for rx_buf[64]);
   additionally Task 8 closes RX before exit via 0xAD5EA(2) (0xAD63E/0xAD640 clear SCR bits 0x03
   leaving SCR=0x90 with TXIE still set, 0xAD64A writes [0x3F078]=0), disabling RX IRQs in SCR.
6. Bridge spi-phase push asymmetry closes the loop on B: in d300_ab_bridge.py serve_ctr, during
   spi phase B's CTR5C TX bytes are only latched into sr.miso_latch / sr.miso_q and b_tx_ev.set();
   conn_a[0].sendall appears only in serve_u3 (one single conn_b[0].sendall writer in whole file
   is serve_u3 line forwarding A->B). Thus B keeps running its stage-1 twai_flg(3,0x74,2,100)
   timeout loop past 99% of B's clock, but its late CTR5C TX bytes never reach A's UART3 RX
   without A speaking first — while A waits for a TX IRQ needing an RX byte. Circular wait.
   Counterfactual spi_clock_ms=20 active timer clocking from the bridge pushes auto_clocks>20
   bytes to A RX yet still leaves A putc and TX ISR stopping early (<75% of A tick step axis).

P1 stays OPEN: relies on diagnostic LATCH model + external late UART1 socket bytes. Nothing injected.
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
NIKON_C = read_source((REPO / "qemu-fr" / "hw" / "fr" / "nikon_d300.c"), encoding="utf-8", errors="replace")
BRIDGE_PY = read_source((REPO / "qemu-fr" / "tools" / "d300_ab_bridge.py"), encoding="utf-8", errors="replace")

OUT_DIR = REPO / "results" / "analysis" / "artifacts" / "r247_a_tx_irq_starvation_bridge_spi_latch_deadlock"
OUT_JSON = OUT_DIR / "r247_a_tx_irq_starvation_bridge_spi_latch_deadlock.json"

A_PUT_C = 0xAD64E
EXPECTED_PUT_C_CALLS = {0xACE7E, 0xAD258, 0xAD25E, 0xAD274, 0xAD284}


def _disasm(lo, hi):
    return [x.lower() for x in fr_dis.disasm_addr(DATA, lo, hi, BASE)]


def _has(lines, pc, needle):
    pref = f"{pc:08x}"
    return any(l.startswith(pref) and needle in l for l in lines)


def find_direct_calls_a(target):
    """Exact scan of A ROM even offsets for 16-bit call / call:d to target (verified by fr_dis line)."""
    hits = []
    for off in range(0, min(len(DATA) - 2, 0x80000), 2):
        w = (DATA[off] << 8) | DATA[off + 1]
        if (w & 0xF000) == 0xD000:
            va = BASE + off
            ls = [x.lower() for x in fr_dis.disasm_addr(DATA, va, va + 4, BASE)]
            if ls and ls[0].startswith(f"{va:08x}") and re.search(r"\bcall(?::d)?\b.*0x0*" + format(target, "x") + r"\b", ls[0]):
                hits.append(va)
    return sorted(set(hits))


def cb_slot_store(r4_sel, r6_val, cur):
    """Pure model of 0xAD58E slot selector write to [0x3F028] (r7).

    0xAD592 cmp #1 -> 0xAD5A0: if r6 != 0 store r6 at 0xAD5A4 (else no store).
    0xAD596 cmp #2 -> 0xAD5D0: r0=0 at 0xAD5D6 and store 0 at 0xAD5DA (r6 ignored).
    0xAD59A cmp #3 -> 0xAD5DC: if r6 != 0 store r6 at 0xAD5E0 (else no store).
    Any other r4 branches to 0xAD5E8 without store.
    """
    if r4_sel in (1, 3):
        return r6_val & 0xFFFFFFFF if r6_val != 0 else cur
    if r4_sel == 2:
        return 0
    return cur


def rx_tx_timer_action(tx_ack_pending, scr, rx_byte, tx_any_rx=True, has_timer=True, irq_en=True):
    """Pure model of nikon_d300.c d300_a_uart_rx_poll lines 2461..2468 tx_timer branch."""
    if not (has_timer and irq_en and tx_ack_pending):
        return "noop_outer"
    if (tx_any_rx or (rx_byte & 0xFF) == 0x00) and (scr & 0x10):
        return "rearm_tx_timer"
    if (rx_byte & 0xFF) != 0x00:
        return "clear_ack_and_del_timer"
    return "noop_inner_else"


def b_stage1_pass(flag_after):
    """Pure model of 0x12E1D8..0x12E1E2 check (flag_after & 0x74) == 0x10."""
    return (flag_after & 0x74) == 0x10


class Rep:
    def __init__(self):
        self.checks = []

    def check(self, name, ok, detail):
        self.checks.append({"name": name, "ok": bool(ok), "detail": detail})
        print(f"[{'PASS' if ok else 'FAIL'}] {name}", flush=True)


def _run_case(spec):
    label, a_pcs, b_pcs, a_stw_addr, a_stw_len, latch_on, late_pairs, clk_ms = spec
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
    if a_stw_addr is not None:
        ag += ["-global", f"fr-cpu.stw-addr=0x{a_stw_addr:X}",
               "-global", f"fr-cpu.stw-len={a_stw_len}", "-global", "fr-cpu.stw-max=200000"]
    bg = []
    for i, pc in enumerate(b_pcs):
        key = "fr-cpu.reglog-on-pc" + ("" if i == 0 else str(i + 1))
        bg += ["-global", f"{key}=0x{pc:X}"]
    if b_pcs:
        bg += ["-global", "fr-cpu.reglog-max=400000"]
    kw = dict(a_uart1_late_pairs=late_pairs,
              a_uart1_late_start_s=5.0 if late_pairs else 40.0,
              a_uart1_late_period_s=4.0 if late_pairs else 2.0)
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

    a_irq_steps = defaultdict(list)
    for line in la:
        m = re.search(r"受理中断 vec=0x([0-9A-Fa-f]+) .*?steps=(\d+)", line)
        if m:
            a_irq_steps[int(m.group(1), 16)].append(int(m.group(2)))
    b_irq_steps = defaultdict(list)
    for line in lb:
        m = re.search(r"受理中断 vec=0x([0-9A-Fa-f]+) .*?steps=(\d+)", line)
        if m:
            b_irq_steps[int(m.group(1), 16)].append(int(m.group(2)))
    a_tick_max = max(a_irq_steps.get(0x2B, [0])) or max([s for v in a_irq_steps.values() for s in v] or [0])
    b_clock_vec = max(b_irq_steps, key=lambda k: len(b_irq_steps[k])) if b_irq_steps else None
    b_clock_max = max(b_irq_steps[b_clock_vec]) if b_clock_vec is not None else None

    stw_a = []
    if a_stw_addr is not None:
        stw_a = sorted([e for e in p155._stw_events(la) if a_stw_addr <= e["addr"] < a_stw_addr + a_stw_len],
                       key=lambda x: x["steps"])
    stw_last = {hex(e["addr"]): hex(e["new"]) for e in stw_a[-1:]} if False else {}
    last_by_addr = {}
    stw_pcs_by_addr = defaultdict(set)
    stw_n_by_addr = Counter()
    for e in stw_a:
        last_by_addr[hex(e["addr"])] = hex(e["new"])
        stw_pcs_by_addr[hex(e["addr"])].add(hex(e["pc"]))
        stw_n_by_addr[hex(e["addr"])] += 1

    last_stw_entry = None
    if stw_a:
        e = stw_a[-1]
        last_stw_entry = {"addr": hex(e["addr"]), "new": hex(e["new"]), "pc": hex(e["pc"]), "step": e["steps"]}

    a_u3_tx_lines = sum(1 for l in la if "FR-A-UART[0x00090]: tx " in l)
    a_u3_rx_lines = sum(1 for l in la if "FR-A-UART[0x00090]: rx 0x" in l)
    b_ctr_rx_feed = sum(1 for l in lb if "D300-CTR5C: IPC RX byte=" in l)
    b_remains = [int(m.group(1)) for l in lb for m in [re.search(r"IPC RX byte=.*remain=(\d+)", l)] if m]
    b_ctr_tx_total = sum(1 for l in lb if "D300-CTR5C: IPC TX byte #" in l)

    return {
        "label": label, "phase": r.get("phase"), "error": r.get("error"), "b_count": r.get("b_count"),
        "auto_clocks": r.get("auto_clocks") or 0,
        "a_tick_max_step": a_tick_max, "b_clock_vec": hex(b_clock_vec) if b_clock_vec is not None else None,
        "b_clock_max_step": b_clock_max,
        "a_counts": {hex(k): len(v) for k, v in per_a.items()},
        "a_steps_max": {hex(k): (v[-1][0] if v else None) for k, v in per_a.items()},
        "a_r4_sets": {hex(k): sorted({kv.get(4, 0) for _, kv in v}) for k, v in per_a.items()},
        "a_r0_sets": {hex(k): sorted({kv.get(0, 0) for _, kv in v}) for k, v in per_a.items()},
        "b_counts": {hex(k): len(v) for k, v in per_b.items()},
        "b_steps_max": {hex(k): (v[-1][0] if v else None) for k, v in per_b.items()},
        "b_r0_sets": {hex(k): sorted({kv.get(0, 0) for _, kv in v}) for k, v in per_b.items()},
        "b_r4_sets": {hex(k): sorted({kv.get(4, 0) for _, kv in v}) for k, v in per_b.items()},
        "irq13_n": len(a_irq_steps.get(0x13, [])),
        "irq13_max_step": max(a_irq_steps.get(0x13, [0]) or [0]),
        "irq24_n": len(a_irq_steps.get(0x24, [])),
        "irq24_max_step": max(a_irq_steps.get(0x24, [0]) or [0]),
        "b_vec1b_n": len(b_irq_steps.get(0x1B, [])),
        "b_vec1b_max_step": max(b_irq_steps.get(0x1B, [0]) or [0]),
        "a_stw_n": len(stw_a), "a_stw_max_step": (stw_a[-1]["steps"] if stw_a else None),
        "stw_last": last_by_addr, "stw_pcs": {k: sorted(v) for k, v in stw_pcs_by_addr.items()},
        "stw_n_by_addr": dict(stw_n_by_addr), "last_stw_entry": last_stw_entry,
        "a_u3_tx_lines": a_u3_tx_lines, "a_u3_rx_lines": a_u3_rx_lines,
        "b_ctr_rx_feed": b_ctr_rx_feed, "b_ctr_tx_total": b_ctr_tx_total,
        "b_rx_remain_max": max(b_remains) if b_remains else None,
    }


def main():
    specs = [
        ("rx_conservation", (0xAD64E, 0x81624, 0xAD13E), (0x12FDB4, 0x12F77A, 0x12E1D2), None, 0, True, 6, None),
        ("cb_orphan", (0x80A54, 0xACBDA, 0xAD212), (0x12F77A, 0x12E242, 0x12E1D2), 0x3F028, 4, True, 6, None),
        ("scr_close", (0xAD64E, 0xAD5EA, 0xACE7E), (0x12F77A, 0x12E242, 0x12E1D2), 0x92, 1, True, 6, None),
        ("watchdog_arm", (0xAD4F4, 0xACAFE, 0xACB2C), (0x12F77A, 0x12E242, 0x12E1D2), 0x3F028, 4, True, 6, None),
        ("cf_clocks", (0xAD64E, 0x80A54, 0xAD13E), (0x12F77A, 0x12E242, 0x12E1D2), None, 0, True, 6, 20),
        ("cf_default", (0x81624, 0x89A26, 0x9EBE0), (0x12F77A, 0x12E242, 0x12E1D2), None, 0, False, 0, None),
    ]
    runs = {}
    with ThreadPoolExecutor(max_workers=3) as ex:
        for r in ex.map(_run_case, specs):
            runs[r["label"]] = r

    rep = Rep()
    d_a = DATA

    # S1: A putc 0xAD64E exact call-site closure (5 direct sites in 2 functions)
    put_calls = find_direct_calls_a(A_PUT_C)
    rep.check("静态 S1（A UART3 TDR 原语 `0xAD64E` 直接调用点闭包仅 5 处、分属 2 个函数）：全镜像 `call`/`call:d` "
              "直接目标为 `0xAD64E` 的地址集合精确等于 `{0xACE7E, 0xAD258, 0xAD25E, 0xAD274, 0xAD284}`；其中 "
              "`0xACE7E` 位于 Task 8 子程序 `0xACE4A`–`0xACEAA` 内（前一条 `0xACE7C` 为 `ldub` 读 `[0x4184E]` 到 `r4`，"
              "`0xACE7E` 后紧跟 `slp_tsk`），其余 4 处均位于 TX 喂帧回调 `0xAD212`–`0xAD28C` 内（`0xAD258`/`0xAD284` "
              "用 `r13` 索引缓冲并带 `pos++` 回写，`0xAD25E`/`0xAD274` 在延迟槽传 `r4=0` 发填充字节）",
              put_calls == sorted(EXPECTED_PUT_C_CALLS)
              and _has(_disasm(0xACE70, 0xACE88), 0xACE7C, "ldub")
              and _has(_disasm(0xACE70, 0xACE88), 0xACE7E, "0x0ad64e")
              and _has(_disasm(0xACE70, 0xACE88), 0xACE80, "#0xda")
              and all(0xAD212 <= p < 0xAD28C for p in put_calls if p != 0xACE7E),
              {"put_calls": [hex(x) for x in put_calls]})

    # S2: TX/RX ISR wrappers indirect via callback slots with dummy fallback 0x81336
    d_txisr = _disasm(0x80A54, 0x80A86)
    d_rxisr = _disasm(0x80DB2, 0x80DDA)
    rep.check("静态 S2（`vec 0x13` TX ISR 包装器 `0x80A54` 与 `vec 0x24` RX 包装器 `0x80DB2` 均经回调槽间接调用，"
              "槽空时落入哑处理 `0x81336`）：`0x80A54` 加载 `0x3F028` 到 `r4`、非零时 `ld [r4]` 后 `call r0`（`0x80A70`），"
              "零分支 `0x80A74` 加载 `0x81336`；`0x80DB2` 加载 `0x3F078` 并调用 `0xAD28E` 之外同样回退 `0x81336`",
              _has(d_txisr, 0x80A5E, "#0x3f028") and _has(d_txisr, 0x80A70, "call     r0")
              and _has(d_txisr, 0x80A74, "#0x81336") and _has(d_txisr, 0x80A84, "reti")
              and _has(d_rxisr, 0x80DBA, "#0x3f078") and _has(d_rxisr, 0x80DC8, "call     r0")
              and _has(d_rxisr, 0x80DCC, "0x081336"),
              {"tx_wrap": d_txisr[6:14], "rx_wrap": d_rxisr[6:14]})

    # S3: 0xAD58E selector semantics & 0xACBDA self-clear of [0x3F028] via r4=2 (ignores r6=0xAD74C)
    d_sel = _disasm(0xAD58E, 0xAD5EA)
    d_acb = _disasm(0xACBDA, 0xACC32)
    rep.check("静态 S3（`0xAD58E` 选择子语义与 `0xACBDA` 自清槽）：`0xAD58E` 以 `r4` 为选择子，1→`0xAD5A4` 存非零 `r6`，"
              "2→`0xAD5DA` 无条件存 `0`（忽略 `r6`），3→`0xAD5E0` 存非零 `r6`；`0xACBDA` 在 `0xACBEE` 设 `r4=2`、"
              "`0xACBF2` 设 `r6=0xAD74C` 后调 `0xAD58E`（`0xACBFA`），即**每次执行都把 `[0x3F028]` 清成 `0` 而不是安装 "
              "`0xAD74C`**；随后 `0xACBFC btsth #0x4`（掩码 `0x40`，测 `[0x41A56]` bit6）分派到 `0xACC16`（`sta_tsk(8,0)`）"
              "或 `0xACC22`（`borh #0x8` 掩码 `0x80`，置 `[0x41A56]` bit7）",
              _has(d_sel, 0xAD592, "cmp") and _has(d_sel, 0xAD5A4, "st ") and _has(d_sel, 0xAD5DA, "st ")
              and _has(d_sel, 0xAD5E0, "st ") and _has(d_sel, 0xAD5D6, "#0x0, r0")
              and _has(d_acb, 0xACBEE, "#0x2, r4") and _has(d_acb, 0xACBF6, "#0xad58e") and _has(d_acb, 0xACBFA, "call")
              and _has(d_acb, 0xACBFC, "btsth") and _has(d_acb, 0xACC16, "int      #0x40")
              and _has(d_acb, 0xACC22, "borh     #0x8"),
              {"acbda_branch": [l for l in d_acb if any(p in l for p in ("0acbfa", "0acbfc", "0acc16", "0acc22"))]})

    # S4: timer callback 0xAD4F4 arms 0xACBDA & restarts 0xACAFE; 0xACAFE bit7+DORMANT gate to sta_tsk(8,0)
    d_wd = _disasm(0xAD4F4, 0xAD550)
    d_tmr = _disasm(0xACAFE, 0xACB40)
    rep.check("静态 S4（定时器回调 `0xAD4F4` 武装 `0xACBDA` 并重启 `0xACAFE`；`0xACAFE` 的 `sta_tsk(8,0)` 需 bit7 与 "
              "DORMANT 双门）：`0xAD4F4` 先调 `0xAD4CC(2)`（`0xAD4F8`），再经 `0xAD502` `0xAD58E(r4=1,r6=0xACBDA)` "
              "把 `[0x3F028]` 设为 `0xACBDA`，最后两个分支 `0xAD53E`/`0xAD548` 都把 `r4=0xACAFE` 传给定时器注册函数 "
              "`0xAD67C`；`0xACAFE` 在 `0xACB08` 用 `btsth #0x8`（掩码 `0x80`）测 `[0x41A56]` bit7，`0xACB1A` 比较 "
              "`ref_tsk` 状态与 `0x10`（DORMANT）并清除 bit7/bit6（`borh #0x2`+`bandh #0x3`）后才到 `0xACB2C` 执行 "
              "`sta_tsk(8,0)`（`r4=8, r5=0`）",
              _has(d_wd, 0xAD4FC, "#0xacbda, r6") and _has(d_wd, 0xAD502, "ad58e")
              and _has(d_wd, 0xAD53A, "#0xacafe") and _has(d_wd, 0xAD544, "#0xacafe")
              and _has(d_tmr, 0xACB08, "btsth") and _has(d_tmr, 0xACB1A, "#0x10, r1")
              and _has(d_tmr, 0xACB24, "#0x8, r4") and _has(d_tmr, 0xACB2C, "int      #0x40"),
              {"wd_tail": d_wd[14:20], "tmr_head": d_tmr[4:12]})

    # S5: RX close 0xAD5EA(2) clears SCR 0x03 bits and [0x3F078]; Task 8 calls it with r4=2
    d_rxclose = _disasm(0xAD5EA, 0xAD64E)
    d_t8 = _disasm(0xACC84, 0xACC90)
    rep.check("静态 S5（`0xAD5EA(2)` 关 RX 清 SCR 低 2 位与 `[0x3F078]`，Task 8 退出前调用它）：`0xAD5EA` 比较 `r4` "
              "是否 1，`r4 != 1` 走 `0xAD63A` 分支，连续用 `bandl` 清掉 `0x92`(SCR) 的 `0x02` 与 `0x01`（`0xAD63E`/`0xAD640` "
              "写回），并在 `0xAD64A` 把 `r5` 指向的 `[0x3F078]` 写为 `0`（`r5=0x3F078` 于 `0xAD5EA` 装载）；Task 8 主体 "
              "`0xACC88` 经 `call:d r12` 调 `0xAD5EA`，延迟槽 `0xACC8A` 装载 `r4=2`",
              _has(d_rxclose, 0xAD5EA, "#0x3f078") and _has(d_rxclose, 0xAD5EE, "cmp")
              and _has(d_rxclose, 0xAD63E, "bandl") and _has(d_rxclose, 0xAD640, "bandl")
              and _has(d_rxclose, 0xAD64A, "st ") and _has(d_t8, 0xACC88, "call:d")
              and _has(d_t8, 0xACC8A, "#0x2, r4"),
              {"close_tail": d_rxclose[-8:], "t8_call": d_t8})

    # S6: QEMU model + bridge Python source structural invariants
    # 1) timer_mod(u->tx_timer appears exactly once in whole nikon_d300.c, inside d300_a_uart_rx_poll
    n_ttx_mod = NIKON_C.count("timer_mod(u->tx_timer")
    p_rxpoll_start = NIKON_C.index("static void d300_a_uart_rx_poll(D300AUart *u)")
    p_txcb_start = NIKON_C.index("static void d300_a_uart_tx_cb(void *opaque)")
    rxpoll_body = NIKON_C[p_rxpoll_start:p_txcb_start]
    txcb_end = NIKON_C.index("\n}\n", p_txcb_start)
    txcb_body = NIKON_C[p_txcb_start:txcb_end]
    # 2) bridge serve_ctr else branch (spi phase) has no conn_a sendall; serve_u3 has single conn_b[0].sendall
    b_ctr_start = BRIDGE_PY.index("def serve_ctr():")
    b_ctr_end = BRIDGE_PY.index("for fn in (serve_u1, serve_u3, serve_ctr):", b_ctr_start)
    ctr_body = BRIDGE_PY[b_ctr_start:b_ctr_end]
    b_u3_start = BRIDGE_PY.index("def serve_u3():")
    u3_body = BRIDGE_PY[b_u3_start:b_ctr_start]
    # exact check on the 'else:' block of 'if not was_spi:' (last else: in ctr_body)
    last_else_idx = ctr_body.rfind("else:")
    ctr_spi_block = ctr_body[last_else_idx:]
    rep.check("静态 S6（C 模型与桥接源码结构硬约束：TX IRQ 定时器只在 RX 排干环内武装，桥接 `spi` 阶段不主动向 A 推送）："
              "整个 `nikon_d300.c` 中 `timer_mod(u->tx_timer` 仅 **1** 次且位于 `d300_a_uart_rx_poll` 内，"
              "`d300_a_uart_tx_cb` 内无 `timer_mod`；`rx_poll` 的 `recv` 循环受 `rx_count < sizeof(rx_buf) - 2` 容量约束"
              "（`rx_buf` 为 64 字节 → 上限 62 字节）。桥接 `serve_ctr` 的 `spi` 分支只写 `sr.miso_latch`/`miso_q` 与 "
              "`b_tx_ev.set()`、不含 `conn_a` 发送；全桥接文件 `conn_b[0].sendall` 仅 1 次（`serve_u3` 转发 A 字节到 B）",
              n_ttx_mod == 1 and "timer_mod(u->tx_timer" in rxpoll_body and "timer_mod" not in txcb_body
              and "d300_a_uart_rx_count(u) < (int)sizeof(u->rx_buf) - 2" in rxpoll_body
              and "uint8_t rx_buf[64];" in NIKON_C
              and "sr.miso_latch = byte & 0xFF" in ctr_spi_block and "b_tx_ev.set()" in ctr_spi_block
              and "conn_a" not in ctr_spi_block and "conn_b[0].sendall" not in ctr_spi_block
              and BRIDGE_PY.count("conn_b[0].sendall") == 1 and "conn_b[0].sendall" in u3_body,
              {"n_ttx_mod": n_ttx_mod, "ctr_spi_block_head": ctr_spi_block.strip()[:140]})

    # G1: pure-function truth tables (both positive and negative cases explicitly evaluated)
    cb_cases = [
        (1, 0xACBDA, 0, 0xACBDA),
        (3, 0xAD212, 0, 0xAD212),
        (2, 0xAD74C, 0xACBDA, 0),        # r4=2 ignores non-zero r6 and clears slot!
        (2, 0, 0xAD212, 0),
        (1, 0, 0xAD212, 0xAD212),        # r6==0 no store
        (3, 0, 0xACBDA, 0xACBDA),
        (0, 0xACBDA, 0x1111, 0x1111),    # unsupported selector: no store
    ]
    cb_ok = all(cb_slot_store(a, b, c) == exp for a, b, c, exp in cb_cases)

    rx_cases = [
        (1, 0x90, 0x00, True, True, True, "rearm_tx_timer"),        # SCR=0x90 TXIE set, tx_any_rx=1, ack=1
        (1, 0x90, 0x00, False, True, True, "rearm_tx_timer"),       # b==0 also arms when tx_any_rx=0
        (1, 0x90, 0x12, False, True, True, "clear_ack_and_del_timer"),  # b!=0 and tx_any_rx=0 -> clear+del
        (1, 0x83, 0x12, True, True, True, "clear_ack_and_del_timer"),  # SCR TXIE (0x10) clear, b!=0 -> clear+del
        (1, 0x83, 0x00, True, True, True, "noop_inner_else"),       # SCR TXIE clear, b==0 -> inner noop (ack stays 1)
        (0, 0x90, 0x00, True, True, True, "noop_outer"),            # ack==0 -> outer gate fails, never arms timer!
        (1, 0x90, 0x00, True, False, True, "noop_outer"),           # no tx_timer -> outer fails
        (1, 0x90, 0x00, True, True, False, "noop_outer"),           # irq_en==0 -> outer fails
    ]
    rx_ok = all(rx_tx_timer_action(a, b, c, d, e, f) == g for a, b, c, d, e, f, g in rx_cases)

    bf_cases = [(0x10, True), (0x90, True), (0x11, True), (0x04, False), (0x14, False), (0x30, False), (0x50, False), (0x00, False), (0x74, False)]
    bf_ok = all(b_stage1_pass(x) == exp for x, exp in bf_cases)

    rep.check("门控真值表 G1（三组纯函数正反边界真值表全部实跑通过）：① `cb_slot_store` 覆盖 `r4=1/2/3/其他` 与 "
              "`r6=0/非零`（重点：`r4=2` 即使 `r6=0xAD74C` 也返回 `0`）；② `rx_tx_timer_action` 覆盖 `ack=0`、"
              "无定时器、`irq_en=0` 外门失败与 `SCR TXIE` 开关 × `b==0/非零` 内分支；③ `b_stage1_pass` 验证 "
              "`(flag&0x74)==0x10` 对 `0x90` 与仅带掩码外 `0x01` 位的 `0x11` 通过，而对掩码内多置 `0x04` 位的 `0x04`/`0x14` 类与 `0x30`/`0x50`/`0x00` 拒绝",
              cb_ok and rx_ok and bf_ok,
              {"cb_cases": len(cb_cases), "rx_cases": len(rx_cases), "b_stage1_cases": len(bf_cases),
               "cb_results": [cb_slot_store(a, b, c) for a, b, c, _ in cb_cases],
               "rx_results": [rx_tx_timer_action(a, b, c, d, e, f) for a, b, c, d, e, f, _ in rx_cases]})

    # D1: all 6 runs valid + non-LATCH baseline cf_default stays blocked
    cfd = runs["cf_default"]
    rep.check("动态 D1（6 组 40 s 运行全部有效进入 `spi` 且反事实无 LATCH 基线被阻断）：全部运行 `phase='spi'`、"
              "`error is None` 且 `b_count > 100`；不开 `LATCH` 且不发晚期 UART1 字节的 `cf_default` 中 Task 1 后续点 "
              "`0x81624`、槽 9 `0x89A26`、槽 8 `0x9EBE0` 命中全为 **0**",
              all(r["phase"] == "spi" and r["error"] is None and (r["b_count"] or 0) > 100 for r in runs.values())
              and cfd["a_counts"] == {"0x81624": 0, "0x89a26": 0, "0x9ebe0": 0},
              {"phase": {k: r["phase"] for k, r in runs.items()},
               "b_count": {k: r["b_count"] for k, r in runs.items()},
               "cf_default_a": cfd["a_counts"]})

    # D2: rx_conservation byte-exact lossless A->B and B vec 0x1B ISR delivery
    rc = runs["rx_conservation"]
    rep.check("动态 D2（活跃期 A→B 字节与 `vec 0x1B` ISR 链 100% 无损，排除丢字节/丢中断假说）：`rx_conservation` 同运行 "
              "A 的 UART3 TDR 写日志条数 `a_u3_tx_lines` == B 的 CTR5C 设备 RX 排干日志条数 `b_ctr_rx_feed`（>=100），"
              "B 侧 CTR5C RX FIFO 峰值积压 `b_rx_remain_max == 0`；B 受理 `vec 0x1B` 次数 `b_vec1b_n` == ISR 体 "
              "`0x12FDB4` 进入次数且 >=50；A 的 `0xAD64E` putc 次数 >= `a_u3_tx_lines`（另有极少量其他 putc 路径或全部相等）",
              rc["a_u3_tx_lines"] == rc["b_ctr_rx_feed"] and rc["a_u3_tx_lines"] >= 100
              and rc["b_rx_remain_max"] == 0
              and rc["b_vec1b_n"] == rc["b_counts"]["0x12fdb4"] and rc["b_vec1b_n"] >= 50
              and rc["a_counts"]["0xad64e"] >= rc["a_u3_tx_lines"],
              {"a_u3_tx_lines": rc["a_u3_tx_lines"], "b_ctr_rx_feed": rc["b_ctr_rx_feed"],
               "b_rx_remain_max": rc["b_rx_remain_max"], "b_vec1b_n": rc["b_vec1b_n"],
               "b_12fdb4_n": rc["b_counts"]["0x12fdb4"], "a_putc_n": rc["a_counts"]["0xad64e"]})

    # D3: step-axis asymmetry: B retry loop alive to >90% of B clock, B RX handler / slot_idx stop early; slot_idx never 0x0E/0x1F
    bo = runs["cb_orphan"]
    rc_bmax = rc["b_clock_max_step"] or 1
    bo_bmax = bo["b_clock_max_step"] or 1
    bo_slot_r0 = bo["b_r0_sets"]["0x12e242"]
    rep.check("动态 D3（同一 B 时钟轴上 B 主 stage-1 超时重试环活到窗口末端而收字节写 `R`/`slot_idx` 早早停摆，且 "
              "`slot_idx` 全程不含 `0x0E`/`0x1F`）：`rx_conservation` 中 B stage-1 `twai_flg` 调用点 `0x12E1D2` 最晚步比 "
              ">0.90，而 `st=1` 收字节处理 `0x12F77A` 最晚步比 <0.70 且与 `vec 0x1B` 最晚受理步比相差 <0.02（最后一次 "
              "`vec 0x1B` 就是最后一次 `st=1` 收字节）；`cb_orphan` 中 `0x12E242`（`slot_idx` 写入）最晚步比 <0.80 且其 "
              "`r0` 值集合不含 `0x0E` 与 `0x1F`，而同运行 `0x12E1D2` 最晚步比 >0.90",
              rc["b_steps_max"]["0x12e1d2"] is not None
              and rc["b_steps_max"]["0x12e1d2"] > int(0.9 * rc_bmax)
              and rc["b_steps_max"]["0x12f77a"] is not None
              and rc["b_steps_max"]["0x12f77a"] < int(0.7 * rc_bmax)
              and abs(rc["b_vec1b_max_step"] - rc["b_steps_max"]["0x12f77a"]) < int(0.02 * rc_bmax)
              and bo["b_steps_max"]["0x12e1d2"] is not None
              and bo["b_steps_max"]["0x12e1d2"] > int(0.9 * bo_bmax)
              and bo["b_steps_max"]["0x12e242"] is not None
              and bo["b_steps_max"]["0x12e242"] < int(0.8 * bo_bmax)
              and len(bo_slot_r0) >= 1 and 0x0E not in bo_slot_r0 and 0x1F not in bo_slot_r0,
              {"rc_12e1d2_ratio": rc["b_steps_max"]["0x12e1d2"] / rc_bmax if rc["b_steps_max"]["0x12e1d2"] else None,
               "rc_12f77a_ratio": rc["b_steps_max"]["0x12f77a"] / rc_bmax if rc["b_steps_max"]["0x12f77a"] else None,
               "rc_vec1b_ratio": rc["b_vec1b_max_step"] / rc_bmax if rc_bmax else None,
               "bo_slot_last_ratio": bo["b_steps_max"]["0x12e242"] / bo_bmax if bo["b_steps_max"]["0x12e242"] else None,
               "slot_r0_sample": [hex(x) for x in bo_slot_r0[:25]]})

    # D4: cb_orphan orphaned terminal [0x3F028]=0xACBDA after last callback and last TX ISR execution
    cbo = runs["cb_orphan"]
    cb_last_step = cbo["a_steps_max"]["0xacbda"]
    txisr_last_step = cbo["a_steps_max"]["0x80a54"]
    stw_max = cbo["a_stw_max_step"]
    rep.check("动态 D4（终态孤立武装：`[0x3F028]` 最后一次写入为 `0xACBDA`，发生在回调自身与 TX ISR 包装器最后一次执行之后）："
              "`cb_orphan` 中 `stw` 抓到的 `[0x3F028]` 末次写入值严格等于 **`0xacbda`**（写者 PC 集合含 `0xad5a4`），且末次写入步 "
              "严格大于 `0xACBDA` 最晚执行步、也严格大于 TX ISR 包装器 `0x80A54` 的最晚执行步；`0x80A54` 与喂帧器 `0xAD212` "
              "最晚执行步比均 <0.85，而 `0xAD212` 执行次数远多于 `0xACBDA`（喂帧与自清回调两阶段都真实跑过）",
              cbo["stw_last"].get("0x3f028") == "0xacbda"
              and "0xad5a4" in cbo["stw_pcs"].get("0x3f028", [])
              and stw_max is not None and cb_last_step is not None and txisr_last_step is not None
              and stw_max > cb_last_step and stw_max > txisr_last_step
              and txisr_last_step < int(0.85 * cbo["a_tick_max_step"])
              and cbo["a_steps_max"]["0xad212"] is not None
              and cbo["a_steps_max"]["0xad212"] < int(0.85 * cbo["a_tick_max_step"])
              and cbo["a_counts"]["0xad212"] > cbo["a_counts"]["0xacbda"] > 0,
              {"stw_last_3f028": cbo["stw_last"].get("0x3f028"), "stw_last_entry": cbo["last_stw_entry"],
               "acbda_last_ratio": cb_last_step / cbo["a_tick_max_step"] if cb_last_step else None,
               "txisr_last_ratio": txisr_last_step / cbo["a_tick_max_step"] if txisr_last_step else None,
               "stw_last_ratio": stw_max / cbo["a_tick_max_step"] if stw_max else None,
               "counts": {k: cbo["a_counts"][k] for k in ("0x80a54", "0xacbda", "0xad212")}})

    # D5: scr_close firmware closes RX leaving SCR=0x90 (RX IRQ bits cleared, TXIE set)
    sc = runs["scr_close"]
    sc_last = sc["last_stw_entry"]
    sc_new = int(sc_last["new"], 16) if sc_last else -1
    rep.check("动态 D5（`stw` 证实固件最后对 SCR `0x92` 的写入来自 `0xAD5EA(2)` 关闭分支，留下 `0x90`：RX 中断使能位 "
              "`0x03` 清零而 TXIE `0x10` 仍开）：`scr_close` 中 `0x92` 的最后一次 `stw` 写入值低字节严格为 `0x90`、写者 PC "
              "属于 `{0xad63e, 0xad640}`，其执行步比 <0.85；同运行 `0xAD5EA` 入参 `r4` 集合同时包含 `1`（开 RX）与 `2`（关 RX），"
              "且 UART3 putc `0xAD64E` 最晚执行步比 <0.85",
              sc_last is not None and sc_last["addr"] == "0x92"
              and sc_new == 0x90 and (sc_new & 0x03) == 0 and (sc_new & 0x10) != 0
              and sc_last["pc"] in ("0xad63e", "0xad640")
              and sc_last["step"] < int(0.85 * sc["a_tick_max_step"])
              and 1 in sc["a_r4_sets"]["0xad5ea"] and 2 in sc["a_r4_sets"]["0xad5ea"]
              and sc["a_steps_max"]["0xad64e"] is not None
              and sc["a_steps_max"]["0xad64e"] < int(0.85 * sc["a_tick_max_step"]),
              {"last_scr_write": sc_last, "ad5ea_r4_set": [hex(x) for x in sc["a_r4_sets"]["0xad5ea"]],
               "putc_last_ratio": sc["a_steps_max"]["0xad64e"] / sc["a_tick_max_step"] if sc["a_steps_max"]["0xad64e"] else None})

    # D6: watchdog_arm 0xAD4F4 last run arms [0x3F028]=0xACBDA after last 0xACB2C restart while 0xACAFE outlives it
    wa_r = runs["watchdog_arm"]
    wd_last = wa_r["a_steps_max"]["0xad4f4"]
    tmr_last = wa_r["a_steps_max"]["0xacafe"]
    rst_last = wa_r["a_steps_max"]["0xacb2c"]
    w_stw = wa_r["last_stw_entry"]
    w_stw_step = w_stw["step"] if w_stw else None
    rep.check("动态 D6（定时器回调 `0xAD4F4` 在最后一次 `sta_tsk(8,0)` 重启之后把 `[0x3F028]` 武装成 `0xACBDA` 并重启 "
              "`0xACAFE`，此后重启门再不打开）：`watchdog_arm` 同运行内 `stw` 末次写 `[0x3F028]` 值为 `0xacbda`，"
              "写入步 **不早于 `0xAD4F4` 最晚进入步且差值 <0.2% A 时钟**（确属同一次 `0xAD4F4` 调用的 `0xAD502` 存储），"
              "且该写入步 **严格晚于** `0xACB2C`（`sta_tsk(8,0)`）最晚执行步；同时 `0xACAFE` 最晚执行步比 >0.90 而活到最后，"
              "`0xACB2C` 命中数 < `0xACAFE` 且最晚步比 <0.75",
              wa_r["stw_last"].get("0x3f028") == "0xacbda" and w_stw_step is not None and wd_last is not None
              and 0 <= w_stw_step - wd_last < int(0.002 * wa_r["a_tick_max_step"])
              and rst_last is not None and w_stw_step > rst_last
              and tmr_last is not None and tmr_last > int(0.9 * wa_r["a_tick_max_step"])
              and wa_r["a_counts"]["0xacb2c"] < wa_r["a_counts"]["0xacafe"]
              and rst_last < int(0.75 * wa_r["a_tick_max_step"]),
              {"ad4f4_last_ratio": wd_last / wa_r["a_tick_max_step"] if wd_last else None,
               "stw_last": w_stw, "acb2c_last_ratio": rst_last / wa_r["a_tick_max_step"] if rst_last else None,
               "acafe_last_ratio": tmr_last / wa_r["a_tick_max_step"] if tmr_last else None,
               "acafe_n": wa_r["a_counts"]["0xacafe"], "acb2c_n": wa_r["a_counts"]["0xacb2c"]})

    # D7: cf_clocks spi_clock_ms=20 counterfactual active bridge clocking cannot reopen A's TX IRQ chain
    cfc = runs["cf_clocks"]
    rep.check("动态 D7（桥接主动定时补拍反事实 `spi_clock_ms=20` 仍救不回 A 的 UART3 TX/ISR 停摆）：`cf_clocks` 中桥接主动 "
              "向 A 的 UART3 RX 套接字推送了 `auto_clocks >= 20` 次节拍字节，但 A 的 putc `0xAD64E` 与 TX ISR 包装器 "
              "`0x80A54` 最晚执行步比仍都 <0.75（链在早期照样停摆，并非单靠桥接主动推送字节即可解除）",
              cfc["auto_clocks"] >= 20
              and cfc["a_steps_max"]["0xad64e"] is not None
              and cfc["a_steps_max"]["0xad64e"] < int(0.75 * cfc["a_tick_max_step"])
              and cfc["a_steps_max"]["0x80a54"] is not None
              and cfc["a_steps_max"]["0x80a54"] < int(0.75 * cfc["a_tick_max_step"]),
              {"auto_clocks": cfc["auto_clocks"], "a_putc_n": cfc["a_counts"]["0xad64e"],
               "putc_last_ratio": cfc["a_steps_max"]["0xad64e"] / cfc["a_tick_max_step"] if cfc["a_steps_max"]["0xad64e"] else None,
               "txisr_last_ratio": cfc["a_steps_max"]["0x80a54"] / cfc["a_tick_max_step"] if cfc["a_steps_max"]["0x80a54"] else None,
               "irq13_n": cfc["irq13_n"]})

    npass = sum(1 for c in rep.checks if c["ok"])
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    OUT_JSON.write_text(json.dumps({"round": 247, "pass": npass, "total": len(rep.checks),
                                    "checks": rep.checks, "runs": list(runs.values())},
                                   ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"SUMMARY: {npass}/{len(rep.checks)} PASS -> {OUT_JSON}", flush=True)
    return 0 if npass == len(rep.checks) else 1


if __name__ == "__main__":
    sys.exit(main())
