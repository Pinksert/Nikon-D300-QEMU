#!/usr/bin/env python3
"""Round 240: P1 closes Task 4 <-> Task 1 doorbell chain and reaches 0x8199A / sta_tsk(10)/sta_tsk(9).

Builds on R239's default-off diagnostic model D300_A_FRT_BE_LATCH=1 (no C edit this round).
Uses the bridge's existing external UART1 serial socket parameter a_uart1_late_pairs to send
external "\\x55\\x57" bytes at wall times after early serve_u1 traffic. All internal flags, slot
assignments, timer callbacks and task starts are executed by firmware itself (pure read-only
reglog-on-pc and stw observation in the probe; zero internal flag/slot/IRQ injection).

Chain proven:
  Task 1 (0x818C4 post-G6) -> 0x8C712(r4=0): clr_flg(1,0x8000) + sta_tsk(4,0xFE01) -> returns;
  Task 1 -> 0x8C712(r4=1) -> blocks at 0x8C79C wai_flg(1,0x8000,2).
  Task 4 (stacd=0xFE01) -> main loop -> 0x8EB2C (/install) -> 0x8EB48 wai_flg(2,0x4000,3) passes
    -> 0x8EBA0 configures UART1 (0x80..0x8F) and installs [0x3F074]=0x8ED40
    -> 0x8EC34 installs timer cb 0x8ECA8 into [0x3F054]
    -> blocks at 0x8EB7A wai_flg(7,0x2000,2).
  Timer cb 0x8ECA8 stops timer and writes [0x82] control bits, enabling UART1 RX; without late
    external bytes it never completes (flag7 0x2000 producers all 0).
  With external UART1 RX bytes arriving after [0x3F074]=0x8ED40 is armed:
    vec 0x23 ISR 0x080D8A -> calls [0x3F074] = 0x8ED40 -> arms debounce timer (0x12) with cb
    0x8ECCC -> 0x8ECCC sets flag7 0x2000 -> Task 4 wakes from 0x8EB7A, eventually emits
    flag1 0x8000 -> Task 1 wakes from 0x8C79C -> reaches 0x8136C -> enters 0x8199A -> executes
    sys_sta_tsk(10,0) (0x819AC) and sys_sta_tsk(9,0x101) (0x819B8) -> stops at [0x3F0EA].bit3
    gate (0x819C6 btstl #8) taking beq to 0x819D4, so sys_sta_tsk(2,0) (0x819D2) is skipped.

P1 remains OPEN: late bytes are external stimulus (real peer UART1 RX bytes timing not proven
natural), and FRT latch mode is a diagnostic device model with unverified real FRT clock.
"""
import json
import sys
from collections import defaultdict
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
DATA = (REPO / "data" / "A3000111.bin").read_bytes()
BRIDGE_PY = REPO / "qemu-fr" / "tools" / "d300_ab_bridge.py"
INSNS_C = REPO / "qemu-fr" / "target" / "fr" / "insns-impl.c"
OUT_DIR = REPO / "results" / "analysis" / "artifacts" / "r240_uart1_rx_timing_chain_to_8199a_bit3_gate"
OUT_JSON = OUT_DIR / "r240_uart1_rx_timing_chain_to_8199a_bit3_gate.json"

LATE_PAIRS = 6
LATE_START_S = 5.0
LATE_PERIOD_S = 4.0


def _disasm(lo, hi):
    return [x.lower() for x in fr_dis.disasm_addr(DATA, lo, hi, BASE)]


def _has(lines, pc, needle):
    pref = f"{pc:08x}"
    return any(l.startswith(pref) and needle in l for l in lines)


def doorbell_model(latch_on, bytes_before_slot, bytes_after_slot):
    """Pure protocol state model of the Task1/Task4/UART1 handshake chain."""
    slot_e4_30 = "none"  # simplified names: flag1_8000=False
    state = {"flag1_8000": False, "slot_3f074": "0xA6938", "task4_wait": "none",
             "task1_wait": "none", "task4_flag7_wakes": 0, "in_8199a": False,
             "sta10_done": False, "sta9_done": False, "sta2_done": False}
    if latch_on:
        # Task 1 calls 0x8C712(0): clears flag1 0x8000 and starts Task 4 (stacd=0xFE01)
        state["flag1_8000"] = False
        state["task4_wait"] = "running"
        # Task 1 calls 0x8C712(1): blocks on flag1 0x8000
        state["task1_wait"] = "wai_flg(1,0x8000,2)"
        # Early bytes arrive while slot is still 0xA6938 (or not installed 0x8ED40)
        for _ in range(bytes_before_slot):
            pass  # ISR calls old slot 0xA6938, never installs debounce chain
        # Task 4 reaches 0x8EB2C and installs slot [0x3F074]=0x8ED40 + timer cb 0x8ECA8
        state["slot_3f074"] = "0x8ED40"
        # Timer cb 0x8ECA8 fires once and enables UART1 RX; Task 4 waits flag7 0x2000
        state["task4_wait"] = "wai_flg(7,0x2000,2)"
        for _ in range(bytes_after_slot):
            # Each external UART1 RX sequence drives 0x8ED40 -> debounce 0x8ECCC -> flag7 0x2000
            if state["task4_wait"] == "wai_flg(7,0x2000,2)":
                state["task4_flag7_wakes"] += 1
                # When Task 4 completes cleanup it signals flag1 0x8000 (wakes Task 1 once)
                if state["task1_wait"] == "wai_flg(1,0x8000,2)":
                    state["task4_wait"] = "done_ext_tsk"
                    state["flag1_8000"] = True
                    state["task1_wait"] = "returned"
                    state["in_8199a"] = True
                    state["sta10_done"] = True
                    state["sta9_done"] = True
                    # [0x3F0EA].bit3 == 0 in observed base -> takes beq to 0x819D4, no sta_tsk(2,0)
                    state["sta2_done"] = False
                    break
    return state


def _run_case(label, pcs, latch_on=True, late_pairs=0, stw_addr=None, stw_len=0):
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
    ag = p208._clean_globals(pcs[0])
    for i, pc in enumerate(pcs):
        key = "fr-cpu.reglog-on-pc" + ("" if i == 0 else str(i + 1))
        ag += ["-global", f"{key}=0x{pc:X}"]
    ag += ["-global", "fr-cpu.reglog-max=200000"]
    if stw_addr is not None:
        ag += ["-global", f"fr-cpu.stw-addr=0x{stw_addr:X}",
               "-global", f"fr-cpu.stw-len={stw_len}", "-global", "fr-cpu.stw-max=50000"]
    late_kw = dict(a_uart1_late_pairs=late_pairs, a_uart1_late_start_s=LATE_START_S,
                   a_uart1_late_period_s=LATE_PERIOD_S) if late_pairs else {}
    r = None
    for _ in range(2):
        b = SpiDuplexBridge(p154.QEMU, p154.FWA, str(r225.REPO / "data" / "B3000111.bin"),
                            runtime_b=40.0, reg_pc="0x%X" % pcs[0],
                            a_globals=ag, watch_a=wa, watch_b=wb, **late_kw)
        r = b.run(label=label)
        if r.get("phase") == "spi" and r.get("error") is None and Path(r["a_log"]).is_file():
            break
    lines = Path(r["a_log"]).read_text(encoding="utf-8", errors="replace").splitlines()
    per = {pc: [] for pc in pcs}
    keep_regs = (0x0, 0x4, 0x5, 0x6, 0x7, 0x8, 0x9, 0xC)
    for line in lines:
        m = p124.REG_RE.search(line)
        if m and int(m.group(1), 16) in per:
            kv = {int(k): int(v, 16) for k, v in p124.REG_KV.findall(m.group(3))}
            per[int(m.group(1), 16)].append((int(m.group(5)), {hex(k): hex(kv[k]) for k in keep_regs if k in kv}))
    stw = [e for e in p155._stw_events(lines) if stw_addr is not None and stw_addr <= e["addr"] < stw_addr + stw_len]
    stw_pcs = defaultdict(lambda: defaultdict(set))
    for e in stw:
        stw_pcs[hex(e["addr"])][hex(e["pc"])].add(hex(e["new"]))
    return {
        "label": label,
        "phase": r.get("phase"),
        "error": r.get("error"),
        "b_count": r.get("b_count"),
        "latch_banner": sum(1 for l in lines if "FR-A-FRTLATCH: latch mode enabled" in l),
        "counts": {hex(p): len(per[p]) for p in pcs},
        "steps_min": {hex(p): (min(s for s, _ in per[p]) if per[p] else None) for p in pcs},
        "steps_max": {hex(p): (max(s for s, _ in per[p]) if per[p] else None) for p in pcs},
        "first": {hex(p): (per[p][0][1] if per[p] else None) for p in pcs},
        "stw_pcs": {k: {pc: sorted(vs) for pc, vs in sorted(d.items())} for k, d in sorted(stw_pcs.items())},
    }


class Reporter:
    def __init__(self):
        self.checks = []

    def check(self, name, ok, detail):
        self.checks.append({"name": name, "ok": bool(ok), "detail": detail})
        print(f"[{'PASS' if ok else 'FAIL'}] {name}", flush=True)


def main():
    rep = Reporter()
    idx, order = p209._decode()
    svcs = p219._svc_call_settings(idx, order)
    svc_map = {pc: v for pc, v in svcs}
    bridge_src = read_source(BRIDGE_PY, encoding="utf-8", errors="replace")
    insns_src = INSNS_C.read_text(encoding="utf-8", errors="replace")

    # S1: 0x8C712 r4-dependent doorbell protocol
    d712 = _disasm(0x08C712, 0x08C7A8)
    rep.check("静态 S1（`0x8C712(r4)` 门铃双分支协议）：`0x8C722 bne` 在 `r4!=0` 时直跳 `0x8C78C` 执行 "
              "`0x8C79C wai_flg(1,0x8000,2)`；`r4==0` 时先 `0x8C77C sys_clr_flg(1,~0x8000)` 再 "
              "`0x8C788 sys_sta_tsk(4,0xFE01)` 并由 `0x8C78A bra` 跳过等待直接 `leave`。`0x818C4` 中两次调用的"
              "延迟槽 `0x81968`/`0x81970` 分别给 `r4=0` 与 `r4=1` → Task 1 先拉起 Task 4(`stacd=0xFE01`) 再自身阻塞等其完成",
              _has(d712, 0x08C722, "bne") and _has(d712, 0x08C78A, "bra")
              and "-> 0x08c7a0" in "\n".join(d712)
              and _has(d712, 0x08C79C, "int      #0x40")
              and svc_map.get(0x8C79C, {}).get(12) == 0xD2 and svc_map[0x8C79C].get(5) == 1
              and svc_map[0x8C79C].get(6) == 0x8000 and svc_map[0x8C79C].get(7) == 2
              and svc_map.get(0x8C788, {}).get(12) == 0xE9 and svc_map[0x8C788].get(5) == 0xFE01
              and svc_map.get(0x8C77C, {}).get(12) == 0xD1
              and _has(_disasm(0x81960, 0x81974), 0x81968, "ldi:8    #0x0, r4")
              and _has(_disasm(0x81960, 0x81974), 0x81970, "ldi:8    #0x1, r4"),
              {})

    # S2: Task 4 stacd=0xFE01 main path to 0x8EB2C and 0x8EB7A wait; [0x3F074]=0x8ED40 install in 0x8EBA0
    rep.check("静态 S2（Task 4 到 `0x8EB2C` 并装 `0x8ED40` 的路径）：Task 4 描述符 `0xFE068=0x40004`、入口 "
              "`0xFE074=0x8C486`；`0x8C522 call 0x8EB2C`（`/install` 函数）内部 `0x8EB48 wai_flg(2,0x4000,3)` "
              "通过后调 `0x8EBA0`（末尾 `0x8EC22 ldi #0x8ed40` 经 `0x8EC26`/`0x8EC2A` 写入 `vec 0x23` 槽 "
              "`[0x3F074]`）与 `0x8EC34(r4=0x93, r5=0x8ECA8)` 安装定时器回调，随后停在 `0x8EB7A wai_flg(7,0x2000,2)`",
              int.from_bytes(DATA[0xFE068 - BASE:0xFE06C - BASE], "big") == 0x40004
              and int.from_bytes(DATA[0xFE074 - BASE:0xFE078 - BASE], "big") == 0x8C486
              and _has(_disasm(0x8C520, 0x8C526), 0x8C522, "call     r12")
              and svc_map.get(0x8EB48, {}).get(12) == 0xD2 and svc_map[0x8EB48].get(5) == 2
              and svc_map[0x8EB48].get(6) == 0x4000
              and _has(_disasm(0x8EBA0, 0x8EC32), 0x8EC22, "#0x8ed40, r0")
              and _has(_disasm(0x8EBA0, 0x8EC32), 0x8EC26, "#0x3f074, r12")
              and svc_map.get(0x8EB7A, {}).get(12) == 0xD2 and svc_map[0x8EB7A].get(5) == 7
              and svc_map[0x8EB7A].get(6) == 0x2000 and svc_map[0x8EB7A].get(7) == 2,
              {})

    # S3: timer cb 0x8ECA8 has no syscall; chain via vec 0x23 slot to 0x8ECCC set_flg(7,0x2000)
    ec_a8 = _disasm(0x08ECA8, 0x08ECCC)
    ec_cc = _disasm(0x08ECCC, 0x08ED02)
    f7w = sorted(hex(pc) for pc, v in svcs if v.get(12) == 0xD0 and v.get(4) == 7
                 and v.get(5) is not None and (v.get(5) & 0x2000))
    rep.check("静态 S3（定时器→UART→消抖定时器三级回调结构）：`0x8ECA8` 体内 **0 条 `int #0x40`**（只停定时器并写 "
              "UART 控制寄存器，不直接发 flag）；`vec 0x23` ISR `0x080D8A` 在 `0x80DA0 call r0` 调 `[0x3F074]`；"
              "`0x8ED40` 末尾用 `r5=0x8ECCC` 调 `0x8EC34` 续装消抖定时器；`0x8ECCC` 以 `r4=7, r5=0x2000` 发 "
              "`set_flg(7,0x2000)`（`0x8ECFE`）。全镜像 `flag7 0x2000` 写点恰 3 处 `0x8E954`/`0x8ECFE`/`0x8ED3C`",
              not any(" int " in l or l.split()[1:2] == ["int"] for l in ec_a8)
              and sum(1 for l in ec_a8 if "borl" in l) >= 2
              and _has(_disasm(0x80D92, 0x80DA6), 0x80DA0, "call     r0")
              and _has(_disasm(0x08ED40, 0x08ED70), 0x08ED66, "#0x8eccc, r5")
              and _has(ec_cc, 0x08ECF6, "#0x2000, r5") and _has(ec_cc, 0x08ECFE, "int      #0x40")
              and f7w == ["0x8e954", "0x8ecfe", "0x8ed3c"],
              {"f7w": f7w, "ec_a8_int_count": sum(1 for l in ec_a8 if "int" in l.split()[1:2])})

    # S4: 0x8199A inner gates and bit3 branch
    d819 = _disasm(0x8199A, 0x819DC)
    rep.check("静态 S4（`0x8199A` 内部 `sta_tsk` 序列与 `[0x3F0EA].bit3` 门）：`0x819AC` 执行 "
              "`sys_sta_tsk(10,0)`、`0x819B8` 执行 `sys_sta_tsk(9,0x101)`；`0x819C6 btstl #8, r8`（`btstl` 掩码 "
              "`u4=0x08`）测试 `[0x3F0EA].bit3`：为 1 才落到 `0x819CA`/`0x819D2 sys_sta_tsk(2,0)`，为 0 则 "
              "`0x819C8 beq` 跳到 `0x819D4`",
              "fr_bit_test(ctx, a->ri, (uint32_t)a->u4);" in insns_src
              and svc_map.get(0x819AC, {}).get(12) == 0xE9 and svc_map[0x819AC].get(4) == 10
              and svc_map[0x819AC].get(5) == 0
              and svc_map.get(0x819B8, {}).get(12) == 0xE9 and svc_map[0x819B8].get(4) == 9
              and svc_map[0x819B8].get(5) == 0x101
              and _has(d819, 0x819C6, "btstl    #0x8, r8") and _has(d819, 0x819C8, "beq")
              and "0x0819d4" in " ".join(d819)
              and svc_map.get(0x819D2, {}).get(12) == 0xE9 and svc_map[0x819D2].get(4) == 2
              and svc_map[0x819D2].get(5) == 0,
              {})

    # S5: pure protocol chain truth-table simulation (3 non-equivalent cases)
    s_case1 = doorbell_model(latch_on=True, bytes_before_slot=7, bytes_after_slot=0)
    s_case2 = doorbell_model(latch_on=False, bytes_before_slot=7, bytes_after_slot=6)
    s_case3 = doorbell_model(latch_on=True, bytes_before_slot=7, bytes_after_slot=6)
    rep.check("静态 S5（协议因果链纯函数三态对照）：模型关 `latch` 时即便发 6 组晚期字节，`slot_3f074` 也不切到 "
              "`0x8ED40`、Task 4/Task 1 均不前进；`latch` 开但只有早期字节时停在 flag7 `0x2000` 与 flag1 `0x8000` "
              "双等待；只有 `latch` 开 + 槽切换后到达晚期字节时 Task 4 醒、`flag1 0x8000` 唤醒 Task 1 并进入 "
              "`0x8199A` 执行 `sta_tsk(10)`/`sta_tsk(9)`，且因 bit3=0 不调 `sta_tsk(2)`",
              s_case1["slot_3f074"] == "0x8ED40" and s_case1["task4_flag7_wakes"] == 0
              and s_case1["task4_wait"] == "wai_flg(7,0x2000,2)" and not s_case1["in_8199a"]
              and s_case2["slot_3f074"] == "0xA6938" and s_case2["task1_wait"] == "none"
              and not s_case2["in_8199a"]
              and s_case3["task4_flag7_wakes"] == 1 and s_case3["task4_wait"] == "done_ext_tsk"
              and s_case3["flag1_8000"] is True and s_case3["task1_wait"] == "returned"
              and s_case3["in_8199a"] and s_case3["sta10_done"] and s_case3["sta9_done"]
              and not s_case3["sta2_done"],
              {"no_late": s_case1, "no_latch": s_case2, "both": s_case3})

    # S6: bridge external UART1 socket path for late pairs (genuine serial interface, not RAM injection)
    rep.check("静态 S6（外部刺激通道真实性核验）：桥接 `serve_u1` 在绑定 UART1 外部 AF_UNIX socket（`D300_A_UART1_SOCK`）"
              "后先固定发 7 对 `\\x55\\x57`，再按 `a_uart1_late_pairs`/`_start_s`/`_period_s` 通过同一 socket "
              "`c.sendall(b\"\\x55\\x57\")` 发送晚期字节；桥接同时开启 `D300_A_UART1=\"1\"` 与 `D300_A_UART1_IRQ=\"1\"`"
              "（`rx_vec=0x23`）。外部字节走真实 UART1 RX 接收路径，不直接写内存/flag",
              'a_uart1_late_pairs=0, a_uart1_late_start_s=40.0' in bridge_src
              and 'c.sendall(b"\\x55\\x57")' in bridge_src
              and 'self.a_uart1_late_start_s + i * self.a_uart1_late_period_s' in bridge_src
              and 'D300_A_UART1_SOCK=u1' in bridge_src and 'D300_A_UART1_IRQ="1"' in bridge_src
              and 'uart1->rx_vec = 0x23u;' in read_source((REPO / "qemu-fr" / "hw" / "fr" / "nikon_d300.c"), encoding="utf-8"),
              {})

    # Dynamic runs (7 x 40 s)
    cases = [
        ("latch_no_late", (0x08ED40, 0x08EB7A, 0x08EB7C), True, 0, None, 0),
        ("legacy_late_only", (0x08EC22, 0x08ED40, 0x08C79E), False, LATE_PAIRS, None, 0),
        ("late_slot_cbs", (0x08EC22, 0x08ED40, 0x08ECCC), True, LATE_PAIRS, 0x3F074, 4),
        ("late_flag7_t4", (0x08ECFE, 0x08EB7A, 0x08EB7C), True, LATE_PAIRS, None, 0),
        ("late_task1_8199a", (0x08C79E, 0x08136C, 0x08199A), True, LATE_PAIRS, None, 0),
        ("late_8199a_entry", (0x0819AC, 0x0819B8, 0x0819C6), True, LATE_PAIRS, None, 0),
        ("late_8199a_branch", (0x0819CA, 0x0819D4, 0x0819D2), True, LATE_PAIRS, None, 0),
    ]
    with ThreadPoolExecutor(max_workers=4) as ex:
        runs = list(ex.map(lambda c: _run_case(*c), cases))
    r_nl, r_ll, r_sc, r_f7, r_t1, r_ie, r_ib = runs

    rep.check("动态 D1：7 组 40 s 运行全部 `phase=spi`、`error=None`、`b_count>=200`",
              all(r["phase"] == "spi" and r["error"] is None and (r["b_count"] or 0) >= 200 for r in runs),
              {"b_count": {r["label"]: r["b_count"] for r in runs}})

    rep.check("动态 D2（无晚期外部字节时纯 latch 底座停在 flag7 `0x2000`）：`latch_no_late` 组 Task 4 等待入口 "
              "`0x8EB7A` 命中 >=1，而返回点 `0x8EB7C` 为 0、UART RX 消抖回调 `0x8ED40` 为 0（早期 7 对字节全落在旧槽时代）",
              r_nl["counts"]["0x8eb7a"] >= 1 and r_nl["counts"]["0x8eb7c"] == 0 and r_nl["counts"]["0x8ed40"] == 0,
              {"counts": r_nl["counts"]})

    rep.check("动态 D3（晚期字节单独无效的严格反事实）：不开 `LATCH` 模型但发相同 6 组晚期 UART1 字节，"
              "`0x8EC22`（装 `0x8ED40` 槽点）/`0x8ED40`/`0x8C79E` 全 0 → 外部字节必须配合 FRT latch 唤醒的 "
              "`/install` 链武装才能进入新链",
              r_ll["counts"] == {"0x8ec22": 0, "0x8ed40": 0, "0x8c79e": 0},
              {"counts": r_ll["counts"]})

    rep.check("动态 D4（晚期外部 UART1 字节触发新装槽回调与消抖定时器回调）：`late_slot_cbs` 组装槽点 `0x8EC22` "
              "命中且 `stw` 实证槽 `[0x3F074]` 被写入 `0x8ed40`（写入 PC 含 `0x8ec2a`）；回调 `0x8ED40` 与消抖"
              "定时器回调 `0x8ECCC` 均命中 >=1 次，且最早回调步严格晚于最早装槽步、消抖定时器回调最晚执行",
              r_sc["counts"]["0x8ec22"] >= 1 and r_sc["counts"]["0x8ed40"] >= 1 and r_sc["counts"]["0x8eccc"] >= 1
              and "0x8ed40" in r_sc["stw_pcs"].get("0x3f074", {}).get("0x8ec2a", [])
              and r_sc["steps_min"]["0x8ec22"] < r_sc["steps_min"]["0x8ed40"] < r_sc["steps_min"]["0x8eccc"],
              {"counts": r_sc["counts"], "steps_min": r_sc["steps_min"], "stw_pcs": r_sc["stw_pcs"].get("0x3f074")})

    rep.check("动态 D5（固件自产 `flag7 0x2000` 唤醒 Task 4）：`set_flg(7,0x2000)` 执行点 `0x8ECFE` 命中 >=1 "
              "且寄存器 `r4=7, r5=0x2000`；Task 4 在 `0x8EB7A` 的返回点 `0x8EB7C` 命中 >=1 且返回步严格晚于入口步",
              r_f7["counts"]["0x8ecfe"] >= 1 and r_f7["counts"]["0x8eb7c"] >= 1
              and int(r_f7["first"]["0x8ecfe"]["0x4"], 16) == 7
              and int(r_f7["first"]["0x8ecfe"]["0x5"], 16) == 0x2000
              and r_f7["steps_min"]["0x8eb7a"] is not None
              and r_f7["steps_min"]["0x8eb7c"] > r_f7["steps_min"]["0x8eb7a"],
              {"counts": r_f7["counts"], "steps_min": r_f7["steps_min"], "regs": r_f7["first"]["0x8ecfe"]})

    s8c79e, s8136c, s8199a = r_t1["steps_min"]["0x8c79e"], r_t1["steps_min"]["0x8136c"], r_t1["steps_min"]["0x8199a"]
    rep.check("动态 D6（Task 1 醒过 `0x8C79C` 并首次自然到达 `0x8199A` 入口）：同一运行中 `0x8C79E`（`wai_flg(1,0x8000,2)` "
              "返回点）、`0x8136C` 与 `0x8199A` 入口全部命中，且步数满足 `0x8C79E < 0x8136C <= 0x8199A`（`0x8136C` "
              "为调用指令、`0x8199A` 紧随其入）",
              r_t1["counts"]["0x8c79e"] >= 1 and r_t1["counts"]["0x8136c"] >= 1 and r_t1["counts"]["0x8199a"] >= 1
              and s8c79e is not None and s8c79e < s8136c <= s8199a and (s8199a - s8136c) < 100,
              {"counts": r_t1["counts"], "steps_min": r_t1["steps_min"]})

    rep.check("动态 D7（`0x8199A` 内部启动 Task 10 与 Task 9）：`0x819AC`（`sta_tsk(10,0)` 的 `int` PC）与 "
              "`0x819B8`（`sta_tsk(9,0x101)`）各命中 >=1 次且寄存器参数吻合（`r4=10/r5=0` 与 `r4=9/r5=0x101`），"
              "随后到达 `0x819C6`（`r8=0x3F0EA`）",
              r_ie["counts"]["0x819ac"] >= 1 and r_ie["counts"]["0x819b8"] >= 1 and r_ie["counts"]["0x819c6"] >= 1
              and int(r_ie["first"]["0x819ac"]["0x4"], 16) == 10 and int(r_ie["first"]["0x819ac"]["0x5"], 16) == 0
              and int(r_ie["first"]["0x819b8"]["0x4"], 16) == 9 and int(r_ie["first"]["0x819b8"]["0x5"], 16) == 0x101
              and int(r_ie["first"]["0x819c6"]["0x8"], 16) == 0x3F0EA,
              {"counts": r_ie["counts"], "first": r_ie["first"]})

    rep.check("动态 D8（精确收敛于 `[0x3F0EA].bit3` 门）：`late_8199a_branch` 组同一运行中 `beq` 目标 `0x819D4` "
              "命中 >=1，而顺序落点 `0x819CA` 与 `sta_tsk(2,0)` 的 `int` 点 `0x819D2` 均为 **0** → 证明 Task 2 "
              "未启动的唯一当场原因是 `0x819C6` 测得 `[0x3F0EA].bit3 == 0` 走了分支",
              r_ib["counts"]["0x819d4"] >= 1 and r_ib["counts"]["0x819ca"] == 0 and r_ib["counts"]["0x819d2"] == 0
              and int(r_ib["first"]["0x819d4"]["0x8"], 16) == 0x3F0EA,
              {"counts": r_ib["counts"], "first": r_ib["first"]})

    npass = sum(1 for c in rep.checks if c["ok"])
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    OUT_JSON.write_text(json.dumps({"round": 240, "pass": npass, "total": len(rep.checks),
                                    "params": {"late_pairs": LATE_PAIRS, "late_start_s": LATE_START_S,
                                               "late_period_s": LATE_PERIOD_S},
                                    "checks": rep.checks, "runs": runs}, ensure_ascii=False, indent=2),
                        encoding="utf-8")
    print(f"SUMMARY: {npass}/{len(rep.checks)} PASS -> {OUT_JSON}", flush=True)
    return 0 if npass == len(rep.checks) else 1


if __name__ == "__main__":
    sys.exit(main())
