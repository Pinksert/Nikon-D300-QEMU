#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R252 P1 探针：INT3 双回调的 P63 引脚门控、INT3 配置 FSM 精确闭包与持续脉冲下命令源枯竭。

选点：承接 R251（默认关 ``D300_A_EXTINT=1`` 寄存器模型落地但未接入板级信号源、未跑入任务链）
与 R250（``vec 0x13`` 为外部中断 ``INT3``、被 UART3 TX 定时器替身驱动）。纯只读探针：本脚本
不改任何 C/H、不重新编译 QEMU、不向客户机 RAM/flag/槽/帧写入任何字节；只做：

1. 用 QEMU ``target/fr/insns-impl.c`` 真实位掩码与移位公式（``bandl`` 掩码 ``u4|0xF0``、
   ``bandh`` 掩码 ``(u4<<4)|0x0F``、``borl`` 掩码 ``u4``、``borh`` 掩码 ``u4<<4``，
   ``lsl2/lsr2`` 移位量 ``u4+16``）重新核对 ``0xAD58E``（``[0x3F028]``/``ENIR0`` bit3/``ELVR0``
   ``LB3:LA3`` 三模式状态机）、``0xAD56C``（对 ``PDRB`` bit3 副作用写 + 返回 ``PDR6`` bit3）、
   ``0xACBDA`` / ``0xAD212`` 两个 ``INT3`` 回调以及 Task 8 命令选择器 ``0xACEAC``
   （``[0x41A5D]`` 来源为 ``[0x41952]`` 首字节，合法窗 ``0x01..0x4F``）。
2. 用已在二进制内的 R251 ``D300_A_EXTINT=1`` 模型做受控单引脚反事实：
   ``D300_A_EXTINT_P6=0x00`` 与 ``D300_A_EXTINT_P6=0x08`` 外部引脚输入字节只差 bit3（``P63``），
   验证外部引脚 ``P63`` 高电平能否覆盖客户机 PDR 锁存写并阻断 A 侧 UART3 字节链。
3. 用 QEMU 既有 ``D300_A_TICK2``（vec ``0x13``、``MAX=0`` 不限次数、周期 1ms / 5ms）作为显式
   周期外部 ``INT3`` 脉冲替身并关掉 ``D300_A_UART3_TX_IRQ``（排除 UART3 TX 定时器自时钟），
   测量持续 ``INT3`` 中断下 A 链路与 B 接收 ``R`` 处理是否复活、为何 ``0xAD212`` 仍停发、
   以及下游 ``cmd 0x0E`` / ``0x1F`` 是否仍不可达。并配不开 ``LATCH``、不发晚期 UART1 字节的
   负对照组 ``cf_default``。

边界：所有反事实激励（``D300_A_EXTINT_P6`` 静态引脚电平、``TICK2`` 脉冲定时器、``LATCH`` 模型、
外部 UART1 socket 字节）均为诊断激励而非自然硬件信号；``TICK2`` 直接调 ``fr_request_irq``
绕过 ``EIRR0/ENIR0`` 门控（属于已知模型简化，本探针实测其虚槽空转占比并如实标注）。P1 仍 OPEN。
"""
from __future__ import annotations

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
import probe_r243_task2_normal_start_gates_spi_t8_quiescence as r243  # noqa: E402
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402

fr_dis.ANNOTATE = True
p147, p208, p154, r225, p155 = r243.p147, r243.p208, r243.p154, r243.r225, r243.p155

SLUG = "r252_int3_pin_gate_and_cmd_source_starvation"
ART_DIR = REPO / "results" / "analysis" / "artifacts" / SLUG
JSON_PATH = ART_DIR / f"{SLUG}.json"
MD_PATH = REPO / "results" / "analysis" / f"{SLUG}.md"
BRIDGE_PY = read_source((REPO / "qemu-fr" / "tools" / "d300_ab_bridge.py"), encoding="utf-8")
C_UART = read_source((REPO / "qemu-fr" / "hw" / "fr" / "nikon_d300.c"), encoding="utf-8")

# QEMU target/fr/insns-impl.c 真实位操作与移位公式
def bandl_mask(u4: int) -> int:
    return u4 | 0xF0


def bandh_mask(u4: int) -> int:
    return ((u4 << 4) | 0x0F) & 0xFF


def borl_mask(u4: int) -> int:
    return u4 & 0xFF


def borh_mask(u4: int) -> int:
    return (u4 << 4) & 0xFF


def btsth_mask(u4: int) -> int:
    return (u4 << 4) & 0xFF


def p63_bit_from_pdr6(pdr6_byte: int) -> int:
    # lsl2 #0xc -> <<(0xc+16)=<<28；lsr2 #0xf -> >>(0xf+16)=>>31
    v = ((pdr6_byte & 0xFF) << (0xC + 16)) & 0xFFFFFFFF
    v = v >> (0xF + 16)
    return v & 1


def ad58e_mode_effects(mode: int, r5: int, r6: int, slot_in: int, enir_in: int, elvr43_in: int):
    """按 0xAD58E 真实掩码语义返回 (slot_out, enir_out, elvr43_out)。"""
    slot, enir, e43 = slot_in, enir_in & 0xFF, elvr43_in & 0xFF
    if mode == 1:
        if r6 != 0:
            slot = r6 & 0xFFFFFFFF
        enir = enir & bandl_mask(0x7)          # 清 ENIR0 bit3 (0x08)
        if r5 == 1:
            e43 = e43 | borh_mask(0xC)         # LB3:LA3 = 11 -> 下降沿 (AN205264 Table 1)
        else:
            # 0xAD5B8..0xAD5C6: r1 = (e43 & 0x3F) | 0x80 -> LB3:LA3 = 10 (上升沿)
            e43 = (e43 & 0x3F) | borl_mask(0x80)
        enir = enir | borl_mask(0x8)           # 重新使能 ENIR0 bit3
        return slot, enir, e43
    if mode == 2:
        enir = enir & bandl_mask(0x7)          # 清 ENIR0 bit3
        return 0, enir, e43                    # 0xAD5DA st r7, r0 (r0=0)，忽略 r6
    if mode == 3:
        if r6 != 0:
            slot = r6 & 0xFFFFFFFF
        enir = enir | borl_mask(0x8)           # 置 ENIR0 bit3，ELVR0 不变
        return slot, enir, e43
    return slot, enir, e43                     # 其它 mode 直接 ret


def ad56c_model(r4: int, pdrb: int, pdr6: int):
    """返回 (pdrb_after_or_None, ret_p63)：r4==2 清 PB3(0x08)，r4==3 置 PB3(0x08)，再读 P63。"""
    pdrb_after = None
    if r4 == 2:
        pdrb_after = pdrb & bandl_mask(0x7)
    elif r4 == 3:
        pdrb_after = pdrb | borl_mask(0x8)
    return pdrb_after, p63_bit_from_pdr6(pdr6)


def acbda_path(p63: int, f41a56: int, b3f5d4: int) -> str:
    """按 0xACBDA 精确分支语义返回路径标签。"""
    if (p63 & 1) != 0:
        return "early_ret_p63"                 # 0xACBEC bne -> 0xACC2C（不解除武装）
    # P63==0：先走 0xACBEE mode2 解除 INT3 武装（清槽 [0x3F028]=0）
    if (f41a56 & btsth_mask(0x4)) != 0:        # btsth #0x4 -> 掩码 0x40，测 bit6
        return "sta8_arm_path"                 # 0xACC00..0xACC16 sta_tsk(8,0)
    if (b3f5d4 & btsth_mask(0x4)) != 0:        # [0x3F5D4] bit6 置位
        return "ret_b3f5d4_bit6"               # 0xACC20 bne -> 0xACC2C
    return "setbit7_pb3_high"                  # 0xACC22 置 0x41A56 bit7，0xACC24 r4=3 置 PB3 高


def ad212_path(p63: int) -> str:
    if (p63 & 1) != 0:
        return "ret_keep_int3_armed_no_tx"     # 0xAD224 bne -> 0xAD288，不发送也不解武装
    return "disarm_int3_and_send_one_byte"     # 0xAD226..0xAD236 mode2 解武装 -> 0xAD64E 发 1 字节


def task8_cmd_select(b41a5c: int, b41a5d: int):
    """0xACEAC 纯函数：返回 (state_41a5b, cmd_41a5e, arm_label)。"""
    b41a5c &= 0xFF
    b41a5d &= 0xFF
    if b41a5c != 0:
        return 1, b41a5c, "arm_acee8_from_41a5c"
    if b41a5d == 0 or b41a5d > 0x4F:
        return 0, 0, "arm_aced4_zero"
    return 2, b41a5d, "arm_acede_from_41a5d"


def b_stage1_flag_pass(flag3: int) -> bool:
    return (flag3 & 0x74) == 0x10


def _disasm_map(buf: bytes, base: int, lo: int, hi: int) -> dict:
    out = {}
    for line in fr_dis.disasm_addr(buf, lo, hi, base):
        parts = line.lower().split(None, 2)
        if len(parts) >= 3:
            out[int(parts[0], 16)] = parts[2]
    return out


def _has(d: dict, pc: int, *needles: str) -> bool:
    txt = d.get(pc, "")
    return all(n.lower() in txt for n in needles)


class Rep:
    def __init__(self):
        self.checks = []

    def check(self, name, ok, detail):
        self.checks.append({"name": name, "ok": bool(ok), "detail": detail})
        print(f"[{'PASS' if ok else 'FAIL'}] {name}", flush=True)


def _clean_a_globals(pcs):
    ag = p208._clean_globals(pcs[0])
    for i, pc in enumerate(pcs):
        key = "fr-cpu.reglog-on-pc" + ("" if i == 0 else str(i + 1))
        ag += ["-global", f"{key}=0x{pc:X}"]
    ag += ["-global", "fr-cpu.reglog-max=500000"]
    return ag


def _clean_b_globals(pcs):
    if not pcs:
        return []
    bg = []
    for i, pc in enumerate(pcs):
        key = "fr-cpu.reglog-on-pc" + ("" if i == 0 else str(i + 1))
        bg += ["-global", f"{key}=0x{pc:X}"]
    bg += ["-global", "fr-cpu.reglog-max=500000"]
    return bg


def _parse_reg(lines, pcs):
    per = {pc: [] for pc in pcs}
    for line in lines:
        m = r243.p124.REG_RE.search(line)
        if m and int(m.group(1), 16) in per:
            kv = {int(k): int(v, 16) for k, v in r243.p124.REG_KV.findall(m.group(3))}
            per[int(m.group(1), 16)].append((int(m.group(5)), kv))
    return per


def run_case(spec):
    label = spec["label"]
    latch = spec.get("latch", True)
    late_uart1 = spec.get("late_uart1", True)
    pulse_ms = spec.get("pulse_ms")  # 非 None 时启用持续 INT3 脉冲反事实
    ext_p6 = spec.get("ext_p6")      # 非 None 时开 D300_A_EXTINT=1 并设 P6 静态外部引脚输入字节
    a_pcs = tuple(spec.get("a_pcs", ()))
    b_pcs = tuple(spec.get("b_pcs", ()))
    stw_base = spec.get("stw_base")
    stw_len = spec.get("stw_len", 0)

    wb = dict(p147.ZERO_W_B)
    wb.pop("D300_TIMER_TICK", None)
    wb.pop("D300_CF", None)
    wb["D300_B_TICK48"] = "1"

    wa = dict(p147.ZERO_W_A)
    if latch:
        wa.update({
            "D300_A_D582": "1", "D300_A_DMA208": "1", "D300_A_DMA208_DELAY_US": "20000",
            "D300_A_FRT_BE": "1", "D300_A_FRT_BE_LOG": "1", "D300_A_FRT_BE_PERIOD_US": "1000",
            "D300_A_SER560": "1", "D300_A_SER560_LOG": "1", "D300_A_SER560_DELAY_US": "200",
            "D300_A_FRT_BE_LATCH": "1",
        })
    if pulse_ms is not None:
        wa.update({
            "D300_A_UART3_TX_IRQ": "0",
            "D300_A_TICK2": "1", "D300_TIMER2_VEC": "0x13", "D300_TIMER2_LVL": "0x10",
            "D300_TIMER2_MS": str(pulse_ms), "D300_TIMER2_MAX": "0",
        })
    if ext_p6 is not None:
        wa.update({"D300_A_EXTINT": "1", "D300_A_EXTINT_P6": ext_p6})

    ag = _clean_a_globals(a_pcs)
    if stw_base is not None:
        ag += ["-global", f"fr-cpu.stw-addr=0x{stw_base:X}",
               "-global", f"fr-cpu.stw-len={stw_len}",
               "-global", "fr-cpu.stw-max=300000"]
    bg = _clean_b_globals(b_pcs)

    kw = dict(a_uart1_late_pairs=6, a_uart1_late_start_s=5.0, a_uart1_late_period_s=4.0) if late_uart1 else {}
    br = SpiDuplexBridge(p154.QEMU, p154.FWA, str(r225.REPO / "data" / "B3000111.bin"),
                         runtime_b=40.0, reg_pc="0x%X" % a_pcs[0], a_globals=ag,
                         watch_a=wa, watch_b=wb, b_globals=bg, **kw)
    r = br.run(label=label)
    la = Path(r["a_log"]).read_text(encoding="utf-8", errors="replace").splitlines()
    lb = (Path(r["b_log"]).read_text(encoding="utf-8", errors="replace").splitlines()
          if r.get("b_log") and Path(r["b_log"]).is_file() else [])

    pa = _parse_reg(la, a_pcs)
    pb = _parse_reg(lb, b_pcs)
    amax = max([int(m.group(1)) for l in la for m in
                [re.search(r"受理中断 vec=0x2[bB] .*?steps=(\d+)", l)] if m] or [1])
    v13 = [int(m.group(1)) for l in la for m in
           [re.search(r"受理中断 vec=0x13 .*?steps=(\d+)", l)] if m]
    v24 = [int(m.group(1)) for l in la for m in
           [re.search(r"受理中断 vec=0x24 .*?steps=(\d+)", l)] if m]
    b_irq_max = {}
    for l in lb:
        m = re.search(r"受理中断 vec=0x([0-9A-Fa-f]+) .*?steps=(\d+)", l)
        if m:
            v = int(m.group(1), 16)
            b_irq_max[v] = max(b_irq_max.get(v, 0), int(m.group(2)))
    bmax = max(b_irq_max.values() or [1])

    stw_events = []
    if stw_base is not None:
        stw_events = sorted([e for e in p155._stw_events(la)
                             if stw_base <= e["addr"] < stw_base + stw_len],
                            key=lambda e: e["steps"])

    out = {
        "label": label, "phase": r.get("phase"), "error": r.get("error"),
        "b_count": r.get("b_count"), "auto_clocks": r.get("auto_clocks"),
        "amax": amax, "bmax": bmax,
        "v13_n": len(v13), "v13_max_ratio": (v13[-1] / amax if v13 else None),
        "v24_n": len(v24), "v24_max_ratio": (v24[-1] / amax if v24 else None),
        "a_u3_tx_lines": sum(1 for l in la if "FR-A-UART[0x00090]: tx " in l),
        "a_u3_rx_lines": sum(1 for l in la if "FR-A-UART[0x00090]: rx " in l),
        "a_counts": {hex(k): len(v) for k, v in pa.items()},
        "a_ratios_max": {hex(k): (round(v[-1][0] / amax, 5) if v else None) for k, v in pa.items()},
        "a_r0_sets": {hex(k): sorted({kv.get(0, 0) for _, kv in v}) for k, v in pa.items()},
        "a_r4_sets": {hex(k): sorted({kv.get(4, 0) for _, kv in v}) for k, v in pa.items()},
        "b_counts": {hex(k): len(v) for k, v in pb.items()},
        "b_ratios_max": {hex(k): (round(v[-1][0] / bmax, 5) if v else None) for k, v in pb.items()},
        "b_r4_sets": {hex(k): sorted({kv.get(4, 0) for _, kv in v}) for k, v in pb.items()},
        "stw_pcs": sorted({hex(e["pc"]) for e in stw_events}),
        "stw_last_new": (hex(stw_events[-1]["new"]) if stw_events else None),
        "stw_last_ratio": (round(stw_events[-1]["steps"] / amax, 5) if stw_events else None),
    }

    # 特化汇总（全部同运行内部计算）
    if 0x80A70 in pa:
        tgt_hist = Counter(kv.get(0, 0) for _, kv in pa[0x80A70])
        last_by_tgt = {}
        for s, kv in pa[0x80A70]:
            t = kv.get(0, 0)
            if t not in last_by_tgt or s > last_by_tgt[t]:
                last_by_tgt[t] = s
        out["cb_target_hist"] = {hex(k): v for k, v in sorted(tgt_hist.items())}
        out["cb_target_last_ratio"] = {hex(k): round(s / amax, 5) for k, s in sorted(last_by_tgt.items())}
    if stw_base == 0x3F028:
        vals = Counter(e["new"] & 0xFFFFFFFF for e in stw_events if e["addr"] == 0x3F028 and e.get("size", 4) == 4)
        out["slot_stw_val_hist"] = {hex(k): v for k, v in sorted(vals.items())}
        out["slot_stw_addr_set"] = sorted({hex(e["addr"]) for e in stw_events})
    if stw_base == 0x41:
        by_a = defaultdict(list)
        for e in stw_events:
            sz = e.get("size", 1) or 1
            for a in range(max(0x41, e["addr"]), min(0x44, e["addr"] + sz)):
                shift = 8 * (e["addr"] + sz - 1 - a)
                by_a[a].append(((e["new"] >> shift) & 0xFF, hex(e["pc"]), round(e["steps"] / amax, 5)))
        out["enir_elvr_stw"] = {
            hex(a): {"n": len(v), "last_val": hex(v[-1][0]) if v else None,
                     "last_ratio": v[-1][2] if v else None,
                     "top_bits_last": (hex(v[-1][0] & 0xC0) if a == 0x43 and v else None)}
            for a, v in sorted(by_a.items())
        }

    if 0xAD58E in pa:
        lst = pa[0xAD58E]
        combos = Counter((kv.get(4, 0), kv.get(5, 0), kv.get(6, 0)) for _, kv in lst)
        out["ad58e_combo_hist"] = {f"{m},{r5},{cb:#x}": n for (m, r5, cb), n in sorted(combos.items())}
        mode_last = {}
        for m in {kv.get(4, 0) for _, kv in lst}:
            ss = [s for s, kv in lst if kv.get(4, 0) == m]
            mode_last[str(m)] = round(max(ss) / amax, 5) if ss else None
        out["ad58e_mode_last_ratio"] = mode_last

    if 0xACE90 in pa:
        qs = defaultdict(Counter)
        for s, kv in pa[0xACE90]:
            b = min(4, int(5 * s / amax))
            qs[b][kv.get(0, 0)] += 1
        out["ace90_r0_by_quintile"] = {
            str(b): {hex(k): v for k, v in sorted(c.items())} for b, c in sorted(qs.items())
        }

    # B 侧末段 20% 时钟内 0x12F77A 收到的字节 r4 集合
    if 0x12F77A in pb and bmax > 0:
        tail_vals = sorted({kv.get(4, 0) for s, kv in pb[0x12F77A] if s >= 0.8 * bmax})
        out["b_12f77a_tail20_r4_set"] = tail_vals
    return out


def build_specs():
    return [
        {"label": "ext_low_feed", "ext_p6": "0x00",
         "a_pcs": (0xAD212, 0xAD226, 0xAD586), "b_pcs": ()},
        {"label": "ext_high_feed", "ext_p6": "0x08",
         "a_pcs": (0xAD212, 0xAD226, 0xAD586), "b_pcs": ()},
        {"label": "ext_low_cbda", "ext_p6": "0x00",
         "a_pcs": (0xACBDA, 0xACBEE, 0xACC16), "b_pcs": ()},
        {"label": "ext_high_cbda", "ext_p6": "0x08",
         "a_pcs": (0xACBDA, 0xACBEE, 0x80A54), "b_pcs": ()},
        {"label": "base_dispatch",
         "a_pcs": (0x80A54, 0x80A70, 0x80A74), "b_pcs": (), "stw_base": 0x3F028, "stw_len": 4},
        {"label": "base_config_fsm",
         "a_pcs": (0xAD58E, 0xAD56C, 0xAD212), "b_pcs": (0x12F77A, 0x12E242, 0x12DFC6),
         "stw_base": 0x41, "stw_len": 3},
        {"label": "cf_ms1_dispatch", "pulse_ms": 1,
         "a_pcs": (0x80A54, 0x80A70, 0x80A74), "b_pcs": (0x12F77A, 0x12E242, 0x12DFC6)},
        {"label": "cf_ms1_config", "pulse_ms": 1,
         "a_pcs": (0xAD58E, 0xAD212, 0xACDB8), "b_pcs": (0x12DFFE, 0x12F276, 0x12EE6A)},
        {"label": "cf_ms5_sel", "pulse_ms": 5,
         "a_pcs": (0xACE90, 0xACEDE, 0xACF98), "b_pcs": (0x12F77A, 0x12E242, 0x12DFFE)},
        {"label": "cf_ms1_cmd_targets", "pulse_ms": 1,
         "a_pcs": (0x9EBE0, 0x89A26, 0x89632), "b_pcs": (0x12E1D2, 0x12E53E, 0x12E242)},
        {"label": "cf_default", "latch": False, "late_uart1": False,
         "a_pcs": (0x81624, 0x89A26, 0x9EBE0), "b_pcs": ()},
    ]


def main():
    rep = Rep()
    d_a = lambda lo, hi: _disasm_map((REPO / "data" / "A3000111.bin").read_bytes(), 0x80000, lo, hi)
    da_58e = d_a(0xAD58E, 0xAD5EA)
    da_56c = d_a(0xAD56C, 0xAD58E)
    da_cbda = d_a(0xACBDA, 0xACC32)
    da_212 = d_a(0xAD212, 0xAD28E)
    da_sel = d_a(0xACE4A, 0xACEF2)
    da_wrap = d_a(0x80A54, 0x80A86)

    # S1: INT3 配置状态机 0xAD58E 精确反汇编 + 真实掩码/模式真值表
    s1_dis_ok = (
        _has(da_58e, 0xAD58E, "#0x3f028") and _has(da_58e, 0xAD592, "#0x1")
        and _has(da_58e, 0xAD594, "beq") and _has(da_58e, 0xAD596, "#0x2")
        and _has(da_58e, 0xAD598, "0x0ad5d0") and _has(da_58e, 0xAD59a, "#0x3")
        and _has(da_58e, 0xAD59c, "0x0ad5dc") and _has(da_58e, 0xAD5A4, "st")
        and _has(da_58e, 0xAD5AA, "bandl") and _has(da_58e, 0xAD5B4, "borh")
        and _has(da_58e, 0xAD5C2, "#0x80") and _has(da_58e, 0xAD5CC, "borl")
        and _has(da_58e, 0xAD5D4, "bandl") and _has(da_58e, 0xAD5D6, "#0x0")
        and _has(da_58e, 0xAD5DA, "[r7] <- r0") and _has(da_58e, 0xAD5E0, "st")
        and _has(da_58e, 0xAD5E6, "borl")
        and bandl_mask(0x7) == 0xF7 and borl_mask(0x8) == 0x08 and borh_mask(0xC) == 0xC0
    )
    t1 = ad58e_mode_effects(1, 1, 0xAD212, 0, 0x00, 0x00)
    t1c = ad58e_mode_effects(1, 1, 0xAD212, 0, 0xF0, 0x00)
    t2 = ad58e_mode_effects(1, 3, 0xACBDA, 0x111, 0x00, 0xFF)
    t2b = ad58e_mode_effects(1, 3, 0xACBDA, 0x111, 0x00, 0x00)
    t3 = ad58e_mode_effects(2, 0, 0xAD74C, 0xACBDA, 0xFF, 0xC0)
    t4 = ad58e_mode_effects(3, 9, 0xAD212, 0, 0x00, 0x55)
    s1_tt_ok = (
        t1 == (0xAD212, 0x08, 0xC0)          # r5=1 下降沿 11 -> 0xC0，ENIR bit3 开
        and t1c == (0xAD212, 0xF8, 0xC0)     # 高 4 位 ENIR 状态保留，仅 bit3 被重开
        and t2 == (0xACBDA, 0x08, 0xBF)      # r5!=1 分支保留低 6 位并置 0x80：(0xFF&0x3F)|0x80=0xBF
        and t2b == (0xACBDA, 0x08, 0x80)      # 从 0x00 起算得标准 10 上升沿编码 0x80
        and t3 == (0, 0xF7, 0xC0)            # mode2 槽写 0（忽略 r6=0xAD74C）、清 ENIR bit3、ELVR 不动
        and t4 == (0xAD212, 0x08, 0x55)      # mode3 装回调开 ENIR、ELVR 不动
    )
    rep.check("静态 S1（INT3 控制器 0xAD58E 三模式作用于固定槽 [0x3F028]、ENIR0 bit3 与 ELVR0 LB3:LA3，掩码精确核实）："
              "mode1 装回调并按 r5==1 设 11 下降沿（0xC0）/否则 10 上升沿（0x80）后开 ENIR0 bit3；mode2 清 ENIR0 bit3 "
              "且无视 r6 把槽写 0；mode3 装回调并开 ENIR0 bit3 不改 ELVR；纯函数六组边界样例精确匹配",
              s1_dis_ok and s1_tt_ok, {"t1": t1, "t2": t2, "t2b": t2b, "t3": t3, "t4": t4})

    # S2: 0xAD56C 双功能（PDRB bit3 副作用 + 读 PDR6 bit3）
    s2_dis_ok = (
        _has(da_56c, 0xAD56C, "#0x2") and _has(da_56c, 0xAD570, "#0x3")
        and _has(da_56c, 0xAD576, "#0xb") and _has(da_56c, 0xAD57A, "bandl")
        and _has(da_56c, 0xAD57E, "#0xb") and _has(da_56c, 0xAD582, "borl")
        and _has(da_56c, 0xAD584, "dmovb") and _has(da_56c, 0xAD588, "#0xc")
        and _has(da_56c, 0xAD58C, "#0xf")
        and p63_bit_from_pdr6(0x08) == 1 and p63_bit_from_pdr6(0x00) == 0 and p63_bit_from_pdr6(0xF7) == 0
    )
    mism = 0
    for pdrb in range(256):
        for pdr6 in (0x00, 0x08, 0x02, 0xFF):
            for r4 in (0, 1, 2, 3):
                pa, bit = ad56c_model(r4, pdrb, pdr6)
                exp_pa = None if r4 not in (2, 3) else ((pdrb & ~0x08) if r4 == 2 else (pdrb | 0x08))
                if pa != exp_pa or bit != ((pdr6 >> 3) & 1):
                    mism += 1
    rep.check("静态 S2（0xAD56C 不是单纯读脚函数：先按 r4 对 PDRB(0x0B) bit3 做 RMW 副作用，再读 PDR6 bit3 返回）："
              "r4=2 清 PB3（bandl #7 掩码 0xF7）、r4=3 置 PB3（borl #8 掩码 0x08），随后 dmovb #6 读 PDR6 并经 "
              "lsl2 #0xc/lsr2 #0xf（<<28 / >>31）提取 bit3；256×4×4=4096 组合真值表 0 失配",
              s2_dis_ok and mism == 0, {"truth_table_cases": 4096, "mismatches": mism})

    # S3: 0xACBDA 与 0xAD212 回调精确分支差异
    s3_dis_ok = (
        _has(da_cbda, 0xACBE2, "#0xad56c") and _has(da_cbda, 0xACBEC, "bne")
        and _has(da_cbda, 0xACBFA, "call") and _has(da_cbda, 0xACBFC, "btsth")
        and _has(da_cbda, 0xACBFE, "0x0acc1a") and _has(da_cbda, 0xACC12, "#0xe9")
        and _has(da_cbda, 0xACC16, "int") and _has(da_cbda, 0xACC1A, "#0x3f5d4")
        and _has(da_cbda, 0xACC22, "borh") and _has(da_cbda, 0xACC28, "call")
        and _has(da_cbda, 0xACC2A, "#0x3, r4") and _has(da_cbda, 0xACC2E, "ret:d")
        and _has(da_212, 0xAD21E, "call") and _has(da_212, 0xAD224, "bne")
        and _has(da_212, 0xAD232, "call") and _has(da_212, 0xAD236, "ldi")
    )
    # 显式核对 0xAD212 内 4 个 TDR 发送调用点
    tx_sites_in_212 = [hex(pc) for pc, t in da_212.items() if "call" in t and "ad64e" in t]
    s3_paths_ok = (
        acbda_path(1, 0x40, 0) == "early_ret_p63"
        and acbda_path(0, 0x40, 0) == "sta8_arm_path"
        and acbda_path(0, 0x00, 0x40) == "ret_b3f5d4_bit6"
        and acbda_path(0, 0x00, 0) == "setbit7_pb3_high"
        and ad212_path(1) == "ret_keep_int3_armed_no_tx"
        and ad212_path(0) == "disarm_int3_and_send_one_byte"
        and sorted(tx_sites_in_212) == ["0xad258", "0xad25e", "0xad274", "0xad284"]
    )
    rep.check("静态 S3（两个 INT3 回调对 P63 的极性门控相同但动作与解武装策略不同）：二者都在 P63!=0 时立即返回；"
              "差别在于 P63!=0 时 0xACBDA 与 0xAD212 都不解武装，P63==0 时二者都先经 mode2 解武装（清槽 [0x3F028] "
              "并关 ENIR0 bit3），随后 0xAD212 必发 1 个 UART3 字节（4 个 0xAD64E 调用点精确匹配），0xACBDA 仅在 "
              "[0x41A56].bit6(掩码 0x40) 为 1 时走 sta_tsk(8,0)（0xACC16），否则置 bit7(0x80) 并驱动 PB3=1",
              s3_dis_ok and s3_paths_ok, {"ad212_tx_call_sites": tx_sites_in_212})

    # S4: INT3 包装器 0x80A54 空槽落哑点与槽写来源
    s4_ok = (
        _has(da_wrap, 0x80A5E, "#0x3f028") and _has(da_wrap, 0x80A62, "#0x40")
        and _has(da_wrap, 0x80A66, "bandl") and _has(da_wrap, 0x80A70, "call     r0")
        and _has(da_wrap, 0x80A74, "#0x81336") and _has(da_wrap, 0x80A78, "call")
        and _has(da_wrap, 0x80A84, "reti")
    )
    rep.check("静态 S4（vec 0x13 包装器 0x80A54 分发结构）：读槽 [0x3F028]，槽非 0 在 0x80A70 执行 `call r0` "
              "（reglog 在 0x80A70 可逐笔读出实际回调目标 r0），槽为 0 在 0x80A74 分支调用哑函数 0x81336；"
              "进入处 0x80A66 以 `bandl #7`（掩码 0xF7）对 0x40 清 bit3（W0 语义清 EIRR0 bit3）",
              s4_ok, {"has_call_r0_at_80a70": _has(da_wrap, 0x80A70, "call     r0")})

    # S5: Task 8 命令源 [0x41952] -> [0x41A5D] -> [0x41A5E] 链路与桥接默认配置
    s5_fw = (
        _has(da_sel, 0xACE8A, "ldub") and _has(da_sel, 0xACE90, "stb")
        and _has(da_sel, 0xACECE, "#0x4f") and _has(da_sel, 0xACED2, "ble")
        and _has(da_sel, 0xACED4, "ldi") and _has(da_sel, 0xACEDE, "ldi")
        and _has(da_sel, 0xACEF0, "ret")
    )
    s5_bridge = (
        'D300_A_UART3_TX_IRQ="1"' in BRIDGE_PY and 'D300_TIMER2_MAX="6"' in BRIDGE_PY
        and 'D300_TIMER2_VEC="0x13"' in BRIDGE_PY and "env_a.update(self.watch_a)" in BRIDGE_PY
        and BRIDGE_PY.index("env_a.update(self.watch_a)") > BRIDGE_PY.index('D300_A_UART3_TX_IRQ="1"')
        and BRIDGE_PY.index("env_b.update(self.watch_b)") > BRIDGE_PY.index("env_b = os.environ.copy()")
        and "timer_mod(u->tx_timer" in C_UART
    )
    rep.check("静态 S5（A 侧下一命令字 [0x41A5E] 的上游来源与桥接替身覆盖顺序）：Task 8 子程序 0xACE4A 醒后于 "
              "0xACE8A 读 UART3 RX 首字节缓冲 [0x41952]、0xACE90 存入 [0x41A5D]；选择器 0xACEAC 仅当 [0x41A5C]==0 "
              "且 1<=[0x41A5D]<=0x4F 时把 [0x41A5D] 选为命令字 [0x41A5E]。桥接默认硬编码 UART3_TX_IRQ=1、TICK2 "
              "vec 0x13/MAX=6，且 watch_a 在其后 update（探针显式 watch_a 覆盖生效）",
              s5_fw and s5_bridge, {"watch_override_after_default": True})

    # G1: 选择器纯函数全穷举真值表（256×256 全输入域）
    g1_bad = 0
    cmd_0e_1f_inputs = 0
    for a in range(256):
        for b in range(256):
            st, cmd, lab = task8_cmd_select(a, b)
            if a != 0:
                exp = (1, a, "arm_acee8_from_41a5c")
            elif b == 0 or b > 0x4F:
                exp = (0, 0, "arm_aced4_zero")
            else:
                exp = (2, b, "arm_acede_from_41a5d")
            if (st, cmd, lab) != exp:
                g1_bad += 1
            if cmd in (0x0E, 0x1F):
                cmd_0e_1f_inputs += 1
                # 真值判据：要产生 cmd 0x0E/0x1F，必须 a==该值 或 (a==0 且 b==该值)，且绝不来自 b==0 分支
                if not (a in (0x0E, 0x1F) or (a == 0 and b in (0x0E, 0x1F))):
                    g1_bad += 1
    rep.check("门控 G1（Task 8 命令选择器 task8_cmd_select 全 65536 输入穷举真值表 + 精确条件判据）："
              "输出 cmd 等于 0x0E 或 0x1F 当且仅当 [0x41A5C] 自身为 0x0E/0x1F、或 [0x41A5C]==0 且 "
              "[0x41A5D] 为 0x0E/0x1F；[0x41A5D]==0 或 >0x4F 且 [0x41A5C]==0 时恒产 cmd=0",
              g1_bad == 0 and cmd_0e_1f_inputs == 514,
              {"input_vectors": 65536, "mismatches": g1_bad, "cmd0E_or_1F_input_combos": cmd_0e_1f_inputs})

    # 运行动态用例（11 组 40 s，并行 4 worker）
    specs = build_specs()
    runs = {}
    with ThreadPoolExecutor(max_workers=4) as ex:
        for r in ex.map(run_case, specs):
            runs[r["label"]] = r

    # D1: 全部运行有效 + 负对照组依赖边界
    cf_d = runs["cf_default"]
    d1_ok = all(r["phase"] == "spi" and r["error"] is None and (r["b_count"] or 0) > 0 for r in runs.values()) \
        and cf_d["a_counts"]["0x81624"] == 0 and cf_d["a_counts"]["0x89a26"] == 0 and cf_d["a_counts"]["0x9ebe0"] == 0
    rep.check("动态 D1（11 组 40 s 运行全部有效，负对照 cf_default 证明诊断源依赖边界）：全部组 phase='spi' 且 "
              "b_count>0；不开 LATCH 且不发晚期 UART1 字节的 cf_default 中 0x81624、0x89A26、0x9EBE0 全为 0",
              d1_ok, {"phases": {k: r["phase"] for k, r in runs.items()},
                      "b_counts": {k: r["b_count"] for k, r in runs.items()},
                      "cf_default": cf_d["a_counts"]})

    # D2: R251 EXTINT 模型下外部 P63 单引脚电平（P6=0x00 vs 0x08）对 0xAD212 发送链的决定性门控
    lo_f, hi_f = runs["ext_low_feed"], runs["ext_high_feed"]
    d2_ok = (
        lo_f["a_counts"]["0xad212"] == lo_f["a_counts"]["0xad226"] > 100
        and lo_f["a_u3_tx_lines"] > 200 and (lo_f["b_count"] or 0) > 300
        and hi_f["a_counts"]["0xad212"] == 0 and hi_f["a_counts"]["0xad226"] == 0
        and hi_f["a_u3_tx_lines"] == 0 and (hi_f["b_count"] or 0) < 50
        and hi_f["a_counts"]["0xad586"] >= 1
    )
    rep.check("动态 D2（R251 EXTINT 模型上单引脚 P63 外部电平受控实验：P6=0x00 与 0x08 仅差 bit3）：P63 外部输入 "
              "为低时 0xAD212 全部穿过 P63==0 门进入解武装发送块（入口数 == 0xAD226 命中数 >100），A UART3 TX>200 字节；"
              "P63 外部输入为高时 0xAD212 发送块 0 命中（本窗口 0xAD212 入口 0 次），A UART3 TDR 写日志数严格为 0、"
              "B 侧 b_count 卡在启动早期（<50）",
              d2_ok, {"low": {k: lo_f[k] for k in ("b_count", "a_u3_tx_lines", "a_counts")},
                      "high": {k: hi_f[k] for k in ("b_count", "a_u3_tx_lines", "a_counts")}})

    # D3: P63 对 0xACBDA 的门控与位6门未开实证
    lo_c, hi_c = runs["ext_low_cbda"], runs["ext_high_cbda"]
    d3_ok = (
        lo_c["a_counts"]["0xacbda"] == lo_c["a_counts"]["0xacbee"] > 5
        and lo_c["a_counts"]["0xacc16"] == 0
        and hi_c["a_counts"]["0x80a54"] > hi_c["a_counts"]["0xacbda"]
        and hi_c["a_counts"]["0xacbee"] < hi_c["a_counts"]["0xacbda"]
        and hi_c["a_counts"]["0xacbda"] >= 1
    )
    rep.check("动态 D3（P63 同样门控 0xACBDA，且 0xACBDA 内 sta_tsk(8,0) 分支 0xACC16 从不触达）：P63=0 时 0xACBDA "
              "入口数 == 过门解武装块 0xACBEE 命中数（>5），而 0xACC16 恒 0；P63=1 时 vec 0x13 包装器 0x80A54 仍在执行"
              "（外部中断替身仍在来），但 0xACBDA 至少有一次在 0xACBEC 提前返回（0xACBDA 数 > 0xACBEE 数）",
              d3_ok, {"low": lo_c["a_counts"], "high": hi_c["a_counts"]})

    # D4: 基线 INT3 分发守恒与早停 + 槽值闭包
    bd = runs["base_dispatch"]
    d4_ok = (
        bd["v13_n"] == bd["a_counts"]["0x80a54"] > 100
        and bd["a_counts"]["0x80a54"] == bd["a_counts"]["0x80a70"] + bd["a_counts"]["0x80a74"]
        and set(bd["cb_target_hist"].keys()) <= {"0xacbda", "0xad212"}
        and len(bd["cb_target_hist"]) == 2 and all(v > 5 for v in bd["cb_target_hist"].values())
        and bd["slot_stw_addr_set"] == ["0x3f028"]
        and set(bd["slot_stw_val_hist"].keys()) <= {"0x0", "0xacbda", "0xad212"}
        and bd["a_ratios_max"]["0x80a54"] < 0.6
        and bd["stw_last_ratio"] is not None and bd["stw_last_ratio"] > bd["a_ratios_max"]["0x80a54"]
    )
    rep.check("动态 D4（基线 vec 0x13 分发逐笔守恒与早停、槽值闭包）：同运行 vec 0x13 受理数 == 包装器 0x80A54 "
              "进入数 == 非空分发 0x80A70 + 空槽落哑 0x80A74；非空回调目标 r0 集合恰为 {0xACBDA, 0xAD212} 且各>5；"
              "stw 槽写只写 {0, 0xACBDA, 0xAD212} 且地址严格 0x3F028；包装器最晚步比 <0.6（基线 INT3 链早停）",
              d4_ok, {"v13_n": bd["v13_n"], "counts": bd["a_counts"], "cb_targets": bd["cb_target_hist"],
                      "slot_stw_vals": bd["slot_stw_val_hist"], "last_ratio": bd["a_ratios_max"]["0x80a54"]})

    # D5: 基线 0xAD58E 调用签名闭包与 B 侧早停对照
    bc = runs["base_config_fsm"]
    exp_combos = {"1,1,0xacbda", "2,0,0xad74c", "3,0,0xad212"}
    d5_ok = (
        set(bc["ad58e_combo_hist"].keys()) == exp_combos
        and bc["a_counts"]["0xad58e"] > 300 and bc["a_ratios_max"]["0xad58e"] < 0.6
        and bc["b_counts"]["0x12f77a"] > 0 and bc["b_ratios_max"]["0x12f77a"] < 0.65
        and bc["b_ratios_max"]["0x12dfc6"] > 0.9
    )
    rep.check("动态 D5（基线 0xAD58E 全运行调用签名严格只有三种参数组合且提前停手，B 侧随后困在 stage1 超时重试）："
              "同运行 0xAD58E 被调 >300 次，(r4,r5,r6) 组合集合恰为 {(1,1,0xACBDA), (2,0,0xAD74C), (3,0,0xAD212)}，"
              "最晚调用步比 <0.6；同运行 B 侧 R 存字节处 0x12F77A 最晚步比 <0.65，stage1 失败臂 0x12DFC6 持续 >0.9",
              d5_ok, {"ad58e_combos": bc["ad58e_combo_hist"], "ad58e_last": bc["a_ratios_max"]["0xad58e"],
                      "b_ratios": bc["b_ratios_max"]})

    # D6: 持续 INT3 脉冲反事实下 A/B 链复活与「ENIR0 未门控虚槽空转」定量实证
    c1 = runs["cf_ms1_dispatch"]
    d6_ok = (
        c1["v13_n"] == c1["a_counts"]["0x80a54"] > 10000
        and c1["a_counts"]["0x80a54"] == c1["a_counts"]["0x80a70"] + c1["a_counts"]["0x80a74"]
        and c1["a_counts"]["0x80a74"] / c1["a_counts"]["0x80a54"] > 0.90
        and c1["a_ratios_max"]["0x80a54"] > 0.95
        and c1["v24_n"] > 400 and (c1["v24_max_ratio"] or 0) > 0.90
        and c1["a_u3_tx_lines"] > 550
        and (c1["b_ratios_max"]["0x12f77a"] or 0) > 0.90
        and (c1["b_ratios_max"]["0x12e242"] or 0) < 0.75
        and c1["b_12f77a_tail20_r4_set"] == [0]
    )
    rep.check("动态 D6（持续 TICK2 INT3 脉冲反事实 ms=1 使 A UART3 链与 B 的 R 字节中断处理复活至窗口末端，但暴露"
              "虚槽空转洪泛与末端零载荷）：vec 0x13 受理与 0x80A54 同为 >10000 次且活到 >0.95 步比；其中空槽落哑 "
              "0x80A74 占比 >90%（因 TICK2 直接 fr_request_irq 绕过 ENIR0/EIRR0，固件 mode2 解武装后仍被打断）；"
              "A UART3 TX>550 字节且 vec 0x24 RX 中断活到 >0.9；B 的 R 写入 0x12F77A 活到 >0.9 但末 20% B 时钟里收到的"
              "字节 r4 集合严格为 {0}，B 的 slot_idx 写 0x12E242 仍停在 <0.75 步比",
              d6_ok, {"v13_n": c1["v13_n"], "counts": c1["a_counts"], "v24_max_ratio": c1["v24_max_ratio"],
                      "a_tx": c1["a_u3_tx_lines"], "b_ratios": c1["b_ratios_max"],
                      "b_tail_r4": c1["b_12f77a_tail20_r4_set"]})

    # D7: 持续脉冲下 0xAD212 停发根因（最后一次 mode3 重装 0xAD212 在 ~0.6，此后只解武装/装 0xACBDA）而 Task 8 仍活到末端
    c2 = runs["cf_ms1_config"]
    d7_ok = (
        (c2["ad58e_mode_last_ratio"].get("3") or 1) < 0.75
        and (c2["ad58e_mode_last_ratio"].get("2") or 0) > 0.90
        and (c2["a_ratios_max"]["0xad212"] or 1) < 0.75
        and (c2["a_ratios_max"]["0xacdb8"] or 0) > 0.95
        and c2["b_counts"]["0x12f276"] == 0 and c2["b_counts"]["0x12ee6a"] == 0
        and (c2["b_ratios_max"]["0x12dffe"] or 1) < 0.75
    )
    rep.check("动态 D7（持续脉冲下 0xAD212 停发并非中断断了，而是 firmware 自 0.6 步比后再未 mode3 重装它，Task 8 "
              "本体却仍被重启到末端）：同运行 0xAD58E 的 mode3 最后调用步比 <0.75、mode2 解武装仍活到 >0.9；0xAD212 "
              "最后执行步比 <0.75，而 Task 8 一次性退出点 0xACDB8 活到 >0.95 步比；B 三段全过点 0x12DFFE 最晚 <0.75 "
              "且两条命令完成回调 0x12F276/0x12EE6A 全 0",
              d7_ok, {"mode_last_ratios": c2["ad58e_mode_last_ratio"], "a_ratios": c2["a_ratios_max"],
                      "b_ratios": c2["b_ratios_max"], "b_cb_counts": c2["b_counts"]})

    # D8: ms=5 参数鲁棒性 + 选择器末端 [0x41952]=0 与 P1 下游 cmd/Task2 目标全 0
    c5 = runs["cf_ms5_sel"]
    ct = runs["cf_ms1_cmd_targets"]
    late_q_keys = [k for k in c5["ace90_r0_by_quintile"] if int(k) >= 2]
    late_r0_vals = set()
    for k in late_q_keys:
        late_r0_vals |= set(c5["ace90_r0_by_quintile"][k].keys())
    d8_ok = (
        c5["a_counts"]["0xace90"] > 20 and late_q_keys == ["2", "3", "4"] and late_r0_vals == {"0x0"}
        and (c5["a_ratios_max"]["0xace90"] or 0) > 0.90
        and (c5["a_ratios_max"]["0xacede"] or 1) < 0.60
        and all(0 <= v <= 0x4F for v in c5["a_r4_sets"]["0xacf98"])
        and 0x0E not in c5["a_r4_sets"]["0xacf98"] and 0x1F not in c5["a_r4_sets"]["0xacf98"]
        and (c5["b_ratios_max"]["0x12f77a"] or 0) > 0.90
        and ct["a_counts"]["0x9ebe0"] == 0 and ct["a_counts"]["0x89a26"] == 0 and ct["a_counts"]["0x89632"] == 0
        and ct["b_counts"]["0x12e53e"] > 10 and (ct["b_ratios_max"]["0x12e53e"] or 0) > 0.8
    )
    rep.check("动态 D8（脉冲周期参数鲁棒与 P1 末端目标封闭：换 ms=5 脉冲周期结论不变）：第 3–5 五分位（40% 步比后）Task 8 读入 "
              "[0x41A5D] 的字节 [0x41952] 全部为 0x00（0xACE90 总次数 >20 且活到 >0.9 步比），来自 [0x41A5D] 的合法 "
              "命令选择臂 0xACEDE 最晚步比 <0.6；实际用于组帧的命令字节 r4@[0xACF98] 全部落在 [0,0x4F] 且绝不含 "
              "0x0E/0x1F；B 在 ms=5 下 R 处理仍活到 >0.9 但 P1 下游 cmd 0x0E/0x1F handler（0x9EBE0/0x89A26）、Task 2 "
              "入口（0x89632）全 0，B 的 st=0x14 恢复写 0x12E53E 持续 >0.8",
              d8_ok, {"ace90_quintiles": c5["ace90_r0_by_quintile"],
                      "cmd_byte_r4_set": [hex(v) for v in c5["a_r4_sets"]["0xacf98"]],
                      "a_last_ratios": c5["a_ratios_max"], "cmd_targets_a": ct["a_counts"],
                      "b_recov_ratio": ct["b_ratios_max"]["0x12e53e"]})

    payload = {
        "round": "R252", "slug": SLUG, "pass": sum(1 for c in rep.checks if c["ok"]),
        "total": len(rep.checks), "all_pass": all(c["ok"] for c in rep.checks),
        "checks": rep.checks, "runs": [runs[s["label"]] for s in specs],
    }
    ART_DIR.mkdir(parents=True, exist_ok=True)
    JSON_PATH.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"SUMMARY {payload['pass']}/{payload['total']} -> {JSON_PATH.relative_to(REPO)}", flush=True)
    return 0 if payload["all_pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
