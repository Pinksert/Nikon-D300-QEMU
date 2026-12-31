#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r253_extint_drv_pin_edges_and_task4_bitmap_starvation.py — Round 253 (P1 §1).

承接 R252（持续 TICK2 脉冲救活 INT3/UART3 链但绕过 ENIR0 造成 98.64% 空槽落哑，末端暴露 A/B
互回 0 的命令源饥饿）与 R251（d300_extint.c 预留 d300_extint_set_int_pins 设备内引脚接口）：

1. 模型落地（默认关、不改 nikon_d300.c、不改基线路径）：
   在 qemu-fr/hw/fr/d300_extint.c 内新增 D300_A_EXTINT_DRV=1（须配 D300_A_EXTINT=1）外部 INT
   引脚方波诊断激励驱动器：QEMUTimer 按 HALF_US 翻转 DRV_MASK 选中的 int_pins 位，每次翻转
   只走 d300_extint_set_int_pins()（真实 ELVR0 边沿/电平检测 → EIRR0 锁存 → ENIR0 门控 →
   fr_request_irq/fr_cancel_irq 同步），绝不绕过 ENIR0 直接 fr_request_irq。自检在定时器
   创建之前运行，R251 的 17 项 SELFTEST 契约保持原样。
2. 纯函数核对：drv_next_pins 波形翻转纯函数大样本真值表；ELVR0 四模式 × 前后电平触发真值；
   Task 8 本地命令挑选器 0xACDC0 优先级最小 byte2 选择模型（含 [0x41A5F] 覆盖支路与同分取
   首个索引规则）；0xACEAC 命令选择器与静态 ROM 0xE6908 表 byte2 一致性。
3. 纯引脚驱动反事实（同时关 D300_A_UART3_TX_IRQ 与 D300_A_TICK2 两个 vec 0x13 定时器替身）：
   证明 INT3 方波经 EIRR0/ENIR0 模型后 vec 0x13 受理 == 包装器分发 == 真回调调用、空槽落哑
   为 0（相对 R252 TICK2 的 98.64% 落哑），链路持续运行到步比 >0.95；INT2 引脚同步翻转
   而 ENIR0 bit2 未使能时 vec 0x12 受理与 INT2 包装器严格为 0（ENIR 通道选择性）。
4. 残余命令饥饿闭环（解释为何链路满速到窗口末端仍不发 cmd 0x0E/0x1F）：
   - Task 8 本地命令挑选器 0xACDC0 活到 >0.95 步比，但 stw 对 [0x3F8C6..0x3F8CF] 10 字节
     挂起位图证明：所有生产者在窗口前段（<0.70 步比）后停止写位，消费清位点 0xACFE6 清完后
     位图保持全 0（终值逐字节 0），而 picker 仍空转到窗口末端；
   - 生产者由 18 函数批调度器 0x9DAAA 成批调用（0x9DAAA 入口数 == 首个调用点 0x9DAB4 数，
     入口门 [0x3F8EA] 从未跳过批调用），其唯一调用点为 Task 4 主循环内 0x8C542 / 0x8C59A；
   - Task 4 早代经 0x8C5EC 退出（ext_tsk），末代循环头 0x8C4A2 停在 <0.75 步比，同运行
     入口/返回配对证明其末次卡死在 0x8EB7A wai_flg(7,0x2000,2)：int 进入数减返回点计数严格
     等于 1（flag7 0x2000 三写者依赖 vec 0x12 INT2 槽回调或 vec 0x1E 晚装槽回调，均不来）。

纯只读运行 + 默认关模型参数，不注入 RAM/flag/槽值/协议帧，不宣称自然打通，P1 仍 OPEN。
退出码：0 全 PASS；1 有 FAIL；2 环境缺失。
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = Path(os.path.dirname(os.path.dirname(HERE)))
sys.path.insert(0, os.path.join(REPO, "emu"))
sys.path.insert(0, HERE)
from fr_src_view import read_source  # Round 265 split-module source view

import fr_dis  # noqa: E402
import probe_r243_task2_normal_start_gates_spi_t8_quiescence as r243  # noqa: E402
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402

p147, p208, p154, r225, p155 = r243.p147, r243.p208, r243.p154, r243.r225, r243.p155
fr_dis.ANNOTATE = True

QEMU = str(p154.QEMU)
FWA = str(REPO / "data" / "A3000111.bin")
FWB = str(REPO / "data" / "B3000111.bin")
CEXT = Path(REPO) / "qemu-fr" / "hw" / "fr" / "d300_extint.c"
DEVENV = Path(REPO) / "qemu-fr" / "docs" / "device-env-vars.md"
DEVENV_EN = Path(REPO) / "qemu-fr" / "docs" / "device-env-vars.en.md"
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r253_extint_drv_pin_edges_and_task4_bitmap_starvation"
JSON_OUT = ART / "r253_extint_drv_pin_edges_and_task4_bitmap_starvation.json"
REPORT_NAME = "r253_extint_drv_pin_edges_and_task4_bitmap_starvation.md"

INT2_WRAPPER = 0x80A22
INT3_WRAPPER = 0x80A6A     # 0x80A54 内 cmp #0, r0 处（真实分发点，TB 起始）
INT3_CALL_CB = 0x80A70     # call r0（非延迟槽，真回调调用）
INT3_DUMMY = 0x80A74       # ldi #0x81336, r12（空槽哑调用块首，分支目标）
DUMMY_FN = 0x81336


# ---------------------------------------------------------------------------
# 纯函数模型（与 QEMU helper.c / d300_extint.c / 固件指令语义一一对应）
# ---------------------------------------------------------------------------

def drv_next_pins(cur, init, mask):
    """d300_extint_drv_next_pins：掩码内位翻转，掩码外位保持 init 初值。"""
    cur &= 0xFF
    init &= 0xFF
    mask &= 0xFF
    return ((cur ^ mask) & mask) | (init & (mask ^ 0xFF))


def elvr_triggers(mode, prev, cur):
    """AN205264 Table 1 / d300_extint_triggers：00=L,01=H,10=上升沿,11=下降沿。"""
    if mode == 0:
        return cur == 0
    if mode == 1:
        return cur == 1
    if mode == 2:
        return prev == 0 and cur == 1
    return prev == 1 and cur == 0


def task8_local_picker(b41a64, b41a5f, bitmap10, table_b2):
    """Task 8 本地挑选器 0xACDC0 纯函数（输入均为无符号字节列表/整数）。

    返回 (picked_cmd, path_tag, min_byte2)：
    - 0xACDCE 用 ldub 零扩展读 [0x41A64]（32 位值 0..255）后 cmp #0 + ble（LE = Z|(N^V)，
      对 0..255 仅在 ==0 时成立）：故仅当 b41a64 != 0 且 [0x41A5F] != 0 时走 0xACDDE/0xACDE0
      写 [0x41A5C]=[0x41A5F] 并跳到 0xACE3E（不扫位图）；
    - 否则 0xACDE4 先写 0，随后扫 10 字节位图 bit0..bit79（索引 r4 = row*8 + col，
      对应 table_b2[idx] = ROM 0xE6908 + 12*idx + 2 的 byte2）；r1 初值 0xFF，
      0xACE14 cmp r1, r0 + 0xACE16 bge：仅当当前 byte2 < 当前最优 r1 时更新 r1 与
      [0x41A5C] = r4（同分保留更小索引，因为 bge 在 r0 >= r1 时跳过更新）。
    """
    if (b41a64 & 0xFF) != 0 and (b41a5f & 0xFF) != 0:
        return b41a5f & 0xFF, "override_41a5f", None
    best_idx = 0
    best_b2 = 0xFF
    for row in range(10):
        b = bitmap10[row] & 0xFF
        for col in range(8):
            if (b >> col) & 1:
                idx = row * 8 + col
                b2 = table_b2[idx] & 0xFF
                if b2 < best_b2:
                    best_b2 = b2
                    best_idx = idx
    return (best_idx if best_b2 < 0xFF else 0), "bitmap_scan", best_b2


def task8_cmd_select(b41a5c, b41a5d):
    """0xACEAC 选择器（与 R252 一致）：返回 (state_41a5b, cmd_41a5e)。"""
    b41a5c &= 0xFF
    b41a5d &= 0xFF
    if b41a5c != 0:
        return 1, b41a5c
    if b41a5d == 0 or b41a5d > 0x4F:
        return 0, 0
    return 2, b41a5d


def rom_byte2_table(d, base=0xE6908, count=46):
    off0 = base - 0x80000
    out = []
    for i in range(count):
        out.append(d[off0 + 12 * i + 2])
    return out


# ---------------------------------------------------------------------------
# 反汇编与源码静态检查工具
# ---------------------------------------------------------------------------

def _disasm_map(buf, base, lo, hi):
    out = {}
    for line in fr_dis.disasm_addr(buf, lo, hi, base):
        parts = line.lower().split(None, 2)
        if len(parts) >= 3:
            out[int(parts[0], 16)] = parts[2]
    return out


def _has(d, pc, *needles):
    t = d.get(pc, "")
    return all(n.lower() in t for n in needles)


def _c_func_body(src, sig):
    start = src.index(sig)
    brace = src.index("{", start)
    depth = 0
    for i in range(brace, len(src)):
        if src[i] == "{":
            depth += 1
        elif src[i] == "}":
            depth -= 1
            if depth == 0:
                return src[start:i + 1]
    raise AssertionError(f"unterminated function {sig}")


class Rep:
    def __init__(self):
        self.checks = []
        self.static = {}
        self.dynamic = {}

    def check(self, name, ok, detail=None):
        self.checks.append({"name": name, "ok": bool(ok), "detail": detail})
        print(f"[{'PASS' if ok else 'FAIL'}] {name}", flush=True)


rep = Rep()


# ---------------------------------------------------------------------------
# 静态检查 S1–S4
# ---------------------------------------------------------------------------

def static_checks():
    src = read_source(CEXT, encoding="utf-8")
    body_tick = _c_func_body(src, "static void d300_extint_drv_tick_cb(void *opaque)")
    body_next = _c_func_body(src, "static uint8_t d300_extint_drv_next_pins(")
    body_reset = _c_func_body(src, "static void d300_extint_reset(void *opaque)")
    body_add = _c_func_body(src, "void d300_add_extint(MachineState *machine, CPUArchState *env)")

    # S1: 驱动回调只走 set_int_pins，不直接 fr_request_irq；复位停表重调度；定时器自检后建
    s1_ok = (
        "d300_extint_set_int_pins(s, next);" in body_tick
        and "fr_request_irq" not in body_tick
        and "d300_extint_drv_next_pins" in body_tick
        and "timer_mod" in body_tick
        and "cur ^ mask" in body_next
        and "timer_del(s->drv_timer);" in body_reset
        and body_reset.index("timer_del(s->drv_timer);") < body_reset.index("d300_extint_reset_regs(s);")
        and body_reset.index("d300_extint_reset_regs(s);") < body_reset.index("d300_extint_drv_schedule_initial(s);")
        and body_add.index("d300_extint_selftest(s);") < body_add.index("timer_new_ns(")
        and body_add.index('d300_env_on("D300_A_EXTINT_DRV")') > body_add.index("d300_extint_selftest(s);")
        and body_next.count("return") == 1
    )
    rep.check("静态 S1：C 驱动回调只经 set_int_pins 走 EIRR0/ENIR0/ELVR0（无直接 fr_request_irq），复位先停表重调度，定时器在 SELFTEST 之后创建且 DRV 关闭不建",
              s1_ok,
              {"tick_calls_set_pins": "d300_extint_set_int_pins(s, next);" in body_tick,
               "tick_has_fr_request_irq": "fr_request_irq" in body_tick,
               "drv_created_after_selftest": body_add.index("d300_extint_selftest(s);") < body_add.index("timer_new_ns(")})

    # S2: 双语环境变量文档已登记
    dzh = DEVENV.read_text(encoding="utf-8")
    den = DEVENV_EN.read_text(encoding="utf-8")
    s2_ok = (
        "D300_A_EXTINT_DRV=1" in dzh and REPORT_NAME in dzh
        and "D300_A_EXTINT_DRV=1" in den and REPORT_NAME in den
        and "D300_A_EXTINT_DRV_HALF_US" in dzh and "D300_A_EXTINT_DRV_HALF_US" in den
    )
    rep.check("静态 S2：device-env-vars.md 与 .en.md 均已登记 D300_A_EXTINT_DRV 系列开关与 R253 报告链接",
              s2_ok, {"zh_has": "D300_A_EXTINT_DRV=1" in dzh, "en_has": "D300_A_EXTINT_DRV=1" in den})

    # S3: A 固件关键反汇编锚点（Task 8 picker/selector/clear helper、生产者调度器、Task 4 等待与向量）
    d = Path(FWA).read_bytes()
    b2_tbl = rom_byte2_table(d, 0xE6908, 46)
    d_pk = _disasm_map(d, 0x80000, 0xACDC0, 0xACE4A)
    d_sel = _disasm_map(d, 0x80000, 0xACEAC, 0xACEF2)
    d_clr = _disasm_map(d, 0x80000, 0xACFC4, 0xACFEA)
    d_sch = _disasm_map(d, 0x80000, 0x9DAAA, 0x9DB48)
    d_t4 = _disasm_map(d, 0x80000, 0x8C53A, 0x8C550)
    d_w7 = _disasm_map(d, 0x80000, 0x8EB6E, 0x8EB80)
    d_w1 = _disasm_map(d, 0x80000, 0x8EB40, 0x8EB4C)

    # 调度器 0x9DAAA 内 0x9DAB4..0x9DB38 共 18 处 call（16 处 call:d r12 间接 + 0x9DAB4/0x9DAB8 2 处直接 call:d）
    call_pcs = [pc for pc in sorted(d_sch) if 0x9DAB4 <= pc <= 0x9DB38
                and d_sch[pc].startswith("call")]
    r12_call_pcs = [pc for pc in call_pcs if "r12" in d_sch[pc]]
    pk_ok = (
        _has(d_pk, 0xACDC0, "enter") and _has(d_pk, 0xACDC2, "#0x41a5c")
        and _has(d_pk, 0xACDCE, "ldub") and _has(d_pk, 0xACDD4, "ble")
        and _has(d_pk, 0xACDDE, "bra:d") and _has(d_pk, 0xACDE4, "stb")
        and _has(d_pk, 0xACDE6, "#0x3f8c6") and _has(d_pk, 0xACDF2, "stb")
        and _has(d_pk, 0xACE1C, "stb") and _has(d_pk, 0xACE44, "stb")
        and _has(d_sel, 0xACEAC, "ldi:20") and _has(d_sel, 0xACEDE, "ldi:8", "#0x2")
        and _has(d_sel, 0xACEE8, "ldi:8", "#0x1")
        and _has(d_clr, 0xACFC4, "#0x3f8c6") and _has(d_clr, 0xACFE6, "andb")
        and _has(d_sch, 0x9DAB0, "btsth") and _has(d_sch, 0x9DAB2, "bne")
        and len(call_pcs) == 18 and len(r12_call_pcs) == 16
        and _has(d_t4, 0x8C53E, "btstl") and _has(d_t4, 0x8C542, "#0x9daaa") and _has(d_t4, 0x8C546, "call")
        and _has(d_w7, 0x8EB6E, "#0x7, r5") and _has(d_w7, 0x8EB70, "#0x2000, r6")
        and _has(d_w7, 0x8EB7A, "int") and _has(d_w7, 0x8EB7C, "st")
        and _has(d_w1, 0x8EB48, "int") and _has(d_w1, 0x8EB4A, "st")
    )
    # 向量表核验：INT2 vec 0x12 -> 0x80A22，INT3 vec 0x13 -> 0x80A54
    def vec_tgt(v):
        slot = 0xFFC00 + (255 - v) * 4
        return int.from_bytes(d[slot - 0x80000:slot - 0x80000 + 4], "big")

    s3_ok = pk_ok and vec_tgt(0x12) == INT2_WRAPPER and vec_tgt(0x13) == 0x80A54
    rep.check("静态 S3：A 固件 picker 0xACDC0、selector 0xACEAC、清位 0xACFE6、18 调用批调度器 0x9DAAA、Task 4 调用点 0x8C542 与 wai_flg(7,0x2000) 0x8EB7A 及 INT2/INT3 向量目标全部精确匹配",
              s3_ok,
              {"scheduler_total_calls": len(call_pcs), "scheduler_r12_calls": len(r12_call_pcs), "vec12_tgt": hex(vec_tgt(0x12)), "vec13_tgt": hex(vec_tgt(0x13))})

    # S4: 纯函数真值表与非恒真性（含 ROM 0xE6908 静态表约束）
    bad_next = 0
    total_next = 0
    for mask in (0x00, 0x01, 0x04, 0x08, 0x0C, 0x80, 0xFF, 0x5A, 0xA5):
        for cur in range(256):
            for init in range(0, 256, 7):
                got = drv_next_pins(cur, init, mask)
                exp = init
                for bit in range(8):
                    if (mask >> bit) & 1:
                        exp = (exp & ~(1 << bit)) | (((cur >> bit) & 1) ^ 1) << bit
                if got != exp or (got & ~mask & 0xFF) != (init & ~mask & 0xFF):
                    bad_next += 1
                total_next += 1

    trig_tt = {(m, p, c): int(elvr_triggers(m, p, c)) for m in range(4) for p in range(2) for c in range(2)}
    trig_sigs = {tuple(trig_tt[(m, p, c)] for p in range(2) for c in range(2)) for m in range(4)}

    # picker 边界与同分规则真值表（用 ROM 实际 b2 表）
    tt_cases = [
        # (b41a64, b41a5f, bitmap10, expected)
        (0xFF, 0x05, [0] * 10, (5, "override_41a5f", None)),   # ldub 零扩展 0xFF=255>0，ble 不跳 -> 覆盖
        (0x00, 0x05, [0] * 10, (0, "bitmap_scan", 0xFF)),      # b41a64=0 跳过覆盖
        (0x01, 0x05, [0] * 10, (5, "override_41a5f", None)),   # 非零 a64 且 a5f!=0 走覆盖
        (0x7F, 0x1F, [0] * 10, (0x1F, "override_41a5f", None)),
        (0x80, 0x05, [0] * 10, (5, "override_41a5f", None)),   # 0x80 零扩展为 128>0 -> 仍走覆盖
        (0x01, 0x00, [0x04, 0] + [0] * 8, (2, "bitmap_scan", b2_tbl[2])),  # a5f=0 落位图
        # cmd 0x0E (idx 14 = row1 col6，byte1 bit6=0x40, b2=0x14) 与 cmd 0x1F (idx 31 = row3 col7，byte3=0x80, b2=0x1E) 同时挂起 -> idx 14 胜
        (0x00, 0x00, [0, 0x40, 0, 0x80, 0, 0, 0, 0, 0, 0], (14, "bitmap_scan", 0x14)),
        # cmd 0x02 (idx 2, b2=0x0A) 优先级高于 cmd 0x0E (b2=0x14)：位图 {idx 2, idx 14} 同时置位选 2
        (0x00, 0x00, [0x04, 0x40, 0, 0, 0, 0, 0, 0, 0, 0], (2, "bitmap_scan", 0x0A)),
        # cmd 0x18 (idx 24, b2=0x14) 与 cmd 0x04 (idx 4, b2=0x14) 同分 0x14 -> 同分取索引更小者 idx 4
        (0x00, 0x00, [0x10, 0, 0, 1, 0, 0, 0, 0, 0, 0], (4, "bitmap_scan", 0x14)),
    ]
    tt_bad = sum(1 for a, b, m, exp in tt_cases if task8_local_picker(a, b, m, b2_tbl) != exp)

    # 选择器 task8_cmd_select 全 65536 穷举自检（与规则表达式一致且覆盖 3 类分支）
    sel_counts = Counter()
    sel_bad = 0
    for a in range(256):
        for b in range(256):
            st, cmd = task8_cmd_select(a, b)
            sel_counts[st] += 1
            if (st == 1 and cmd != a) or (st == 2 and (cmd != b or not (1 <= b <= 0x4F))) or (st == 0 and cmd != 0):
                sel_bad += 1

    rep.static["truth_tables"] = {
        "drv_next_vectors": total_next, "drv_next_bad": bad_next,
        "elvr_trigger_table": {f"{m},{p},{c}": v for (m, p, c), v in sorted(trig_tt.items())},
        "picker_tt_cases": len(tt_cases), "picker_tt_bad": tt_bad,
        "cmd_select_65536_branch_counts": {str(k): v for k, v in sel_counts.items()},
        "cmd_select_bad": sel_bad, "rom_e6908_entry_count": 46,
        "rom_b2_cmd0e": b2_tbl[14], "rom_b2_cmd1f": b2_tbl[31],
    }
    s4_ok = (
        bad_next == 0 and len(trig_sigs) == 4 and tt_bad == 0
        and sel_bad == 0 and len(sel_counts) == 3
        and sel_counts[1] > 0 and sel_counts[2] > 0 and sel_counts[0] > 0
        and b2_tbl[14] == 0x14 and b2_tbl[31] == 0x1E
        and min(b2_tbl[:46]) == 0x0A and b2_tbl[2] == 0x0A
    )
    rep.check("静态 S4：drv_next_pins 真值表、ELVR 四模式触发签名、picker 9 组边界/同分真值表及 cmd 选择器 65536 全输入穷举全部 0 失配且非恒真",
              s4_ok, rep.static["truth_tables"])


# ---------------------------------------------------------------------------
# 动态运行
# ---------------------------------------------------------------------------

def _clean_globals(pcs, max_log=500000):
    ag = p208._clean_globals(pcs[0])
    for i, pc in enumerate(pcs):
        key = "fr-cpu.reglog-on-pc" + ("" if i == 0 else str(i + 1))
        ag += ["-global", f"{key}=0x{pc:X}"]
    ag += ["-global", f"fr-cpu.reglog-max={max_log}"]
    return ag


def run_bridge_case(spec):
    label = spec["label"]
    a_pcs = tuple(spec.get("a_pcs", ()))
    b_pcs = tuple(spec.get("b_pcs", ()))
    wb = dict(p147.ZERO_W_B)
    wb.pop("D300_TIMER_TICK", None)
    wb.pop("D300_CF", None)
    wb["D300_B_TICK48"] = "1"

    wa = dict(p147.ZERO_W_A)
    if spec.get("latch", True):
        wa.update({
            "D300_A_D582": "1", "D300_A_DMA208": "1", "D300_A_DMA208_DELAY_US": "20000",
            "D300_A_FRT_BE": "1", "D300_A_FRT_BE_LOG": "1", "D300_A_FRT_BE_PERIOD_US": "1000",
            "D300_A_SER560": "1", "D300_A_SER560_LOG": "1", "D300_A_SER560_DELAY_US": "200",
            "D300_A_FRT_BE_LATCH": "1",
        })
    # EXTINT 默认配置（未开 EXTINT 时传 None）
    if spec.get("extint", False):
        wa["D300_A_EXTINT"] = "1"
        if spec.get("drv", False):
            wa["D300_A_EXTINT_DRV"] = "1"
            wa["D300_A_EXTINT_DRV_MASK"] = hex(spec.get("drv_mask", 0x08))
            wa["D300_A_EXTINT_DRV_HALF_US"] = str(spec.get("half_us", 1000))
        if spec.get("ext_log", False):
            wa["D300_A_EXTINT_LOG"] = "1"
    if spec.get("no_v13_standins", False):
        wa["D300_A_UART3_TX_IRQ"] = "0"
        wa["D300_A_TICK2"] = "0"
        wa["D300_TIMER2_MAX"] = "0"

    ag = _clean_globals(a_pcs) if a_pcs else p208._clean_globals(0xACDC0)
    if not a_pcs:
        # 仍需至少一个合法 reglog 目标时按 p208 默认保留；这里所有 bridge 组均带 >=1 PC
        pass
    if spec.get("stw_base") is not None:
        ag += ["-global", f"fr-cpu.stw-addr=0x{spec['stw_base']:X}",
               "-global", f"fr-cpu.stw-len={spec['stw_len']}",
               "-global", "fr-cpu.stw-max=400000"]
    bg = []
    for i, pc in enumerate(b_pcs):
        key = "fr-cpu.reglog-on-pc" + ("" if i == 0 else str(i + 1))
        bg += ["-global", f"{key}=0x{pc:X}"]
    if b_pcs:
        bg += ["-global", "fr-cpu.reglog-max=500000"]

    kw = dict(a_uart1_late_pairs=6, a_uart1_late_start_s=5.0, a_uart1_late_period_s=4.0) if spec.get("late_uart1", True) else {}
    br = SpiDuplexBridge(QEMU, FWA, FWB, runtime_b=40.0,
                         reg_pc="0x%X" % (a_pcs[0] if a_pcs else 0xACDC0),
                         a_globals=ag, watch_a=wa, watch_b=wb, b_globals=bg, **kw)
    r = br.run(label=label)
    la = Path(r["a_log"]).read_text(encoding="utf-8", errors="replace").splitlines()
    lb = (Path(r["b_log"]).read_text(encoding="utf-8", errors="replace").splitlines()
          if r.get("b_log") and Path(r["b_log"]).is_file() else [])

    per_a = {pc: [] for pc in a_pcs}
    per_b = {pc: [] for pc in b_pcs}
    for l in la:
        m = r243.p124.REG_RE.search(l)
        if m and int(m.group(1), 16) in per_a:
            kv = {int(k): int(v, 16) for k, v in r243.p124.REG_KV.findall(m.group(3))}
            per_a[int(m.group(1), 16)].append((int(m.group(5)), kv))
    for l in lb:
        m = r243.p124.REG_RE.search(l)
        if m and int(m.group(1), 16) in per_b:
            kv = {int(k): int(v, 16) for k, v in r243.p124.REG_KV.findall(m.group(3))}
            per_b[int(m.group(1), 16)].append((int(m.group(5)), kv))

    amax = max([int(m.group(1)) for l in la for m in
                [re.search(r"受理中断 vec=0x2[bB].*?steps=(\d+)", l)] if m] or [1])
    irq_a = Counter()
    for l in la:
        m = re.search(r"受理中断 vec=0x([0-9A-Fa-f]+) ", l)
        if m:
            irq_a[int(m.group(1), 16)] += 1

    a_tx = sum(1 for l in la if "FR-A-UART[0x00090]: tx " in l)
    a_rx = sum(1 for l in la if "FR-A-UART[0x00090]: rx " in l)
    b_rx_feed = sum(1 for l in lb if "D300-CTR5C: IPC RX byte=" in l)
    bmax = max([int(m.group(2)) for l in lb for m in
                [re.search(r"受理中断 vec=0x([0-9A-Fa-f]+) .*?steps=(\d+)", l)] if m] or [1])

    out = {
        "_a_log": r["a_log"],
        "label": label,
        "phase": r.get("phase"), "error": r.get("error"), "b_count": r.get("b_count"),
        "amax": amax,
        "a_counts": {hex(k): len(v) for k, v in per_a.items()},
        "a_ratios_max": {hex(k): (round(v[-1][0] / amax, 5) if v else None) for k, v in per_a.items()},
        "b_counts": {hex(k): len(v) for k, v in per_b.items()},
        "b_ratios_max": {hex(k): (round(v[-1][0] / bmax, 5) if v else None) for k, v in per_b.items()},
        "a_r0_sets": {hex(k): sorted({kv.get(0, 0) for _, kv in v}) for k, v in per_a.items()},
        "a_r4_sets": {hex(k): sorted({kv.get(4, 0) for _, kv in v}) for k, v in per_a.items()},
        "irq13": irq_a[0x13], "irq12": irq_a[0x12], "irq24": irq_a[0x24],
        "a_u3_tx": a_tx, "a_u3_rx": a_rx, "b_ctr_rx_feed": b_rx_feed,
        "drv_start_lines": [l.strip() for l in la if l.startswith("FR-EXTINT-DRV: start")],
        "drv_edge_lines": [l.strip() for l in la if l.startswith("FR-EXTINT-DRV: edge=")],
    }

    # 解析 stw 并折算到逐字节写入（大端 size 展开）
    if spec.get("stw_base") is not None:
        sbase, slen = spec["stw_base"], spec["stw_len"]
        evs = sorted([e for e in p155._stw_events(la)
                      if e["addr"] < sbase + slen and e["addr"] + (e.get("size") or 1) > sbase],
                     key=lambda e: e["steps"])
        per_byte = {}
        for e in evs:
            sz = e.get("size") or 1
            lo_a = max(sbase, e["addr"])
            hi_a = min(sbase + slen, e["addr"] + sz)
            for a in range(lo_a, hi_a):
                shift = 8 * (e["addr"] + sz - 1 - a)
                old_b = (e["old"] >> shift) & 0xFF
                new_b = (e["new"] >> shift) & 0xFF
                per_byte.setdefault(a, []).append((e["steps"], old_b, new_b, e["pc"]))
        byte_summary = {}
        for a, lst in sorted(per_byte.items()):
            last_ratio_pc = {}
            for s, _, _, pcx in lst:
                last_ratio_pc[hex(pcx)] = round(s / amax, 5)
            byte_summary[hex(a)] = {
                "n": len(lst), "last_val": lst[-1][2],
                "last_ratio_overall": round(lst[-1][0] / amax, 5),
                "last_ratio_by_pc": last_ratio_pc,
                "pcs": sorted({hex(x[3]) for x in lst}),
            }
        out["stw_byte_summary"] = byte_summary
    return out


def run_selftest_direct(label, env_extra):
    tmp = tempfile.mkdtemp(prefix=f"probe_r253_{label}_")
    log_path = os.path.join(tmp, "qemu.log")
    env = os.environ.copy()
    env.update(env_extra)
    proc = subprocess.Popen(
        [QEMU, "-M", "d300-a", "-nographic", "-monitor", "none", "-serial", "none",
         "-d", "unimp", "-D", log_path, "-bios", FWA],
        env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        dl = time.time() + 4.0
        txt = ""
        while time.time() < dl:
            if os.path.exists(log_path):
                txt = open(log_path, "r", errors="replace").read()
                if "FR-EXTINT-DRV: start" in txt or (not env_extra.get("D300_A_EXTINT_DRV") and "FR-EXTINT-TEST: RESULT" in txt):
                    time.sleep(0.3)
                    break
            time.sleep(0.08)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)
    lines = open(log_path, "r", errors="replace").read().splitlines() if os.path.exists(log_path) else []
    shutil.rmtree(tmp, ignore_errors=True)
    return lines


def dynamic_checks():
    # 先跑两组直接自检（不开模型主开关/开主开关不开自检已在 R251 验证，此处聚焦 DRV 对 17 项自检零扰动）
    st_off = run_selftest_direct("selftest_off", {"D300_A_EXTINT": "1", "D300_A_EXTINT_SELFTEST": "1"})
    st_on = run_selftest_direct("selftest_on", {
        "D300_A_EXTINT": "1", "D300_A_EXTINT_SELFTEST": "1",
        "D300_A_EXTINT_DRV": "1", "D300_A_EXTINT_DRV_HALF_US": "500",
    })
    rep.dynamic["selftest_off"] = {"n_lines": len(st_off)}
    rep.dynamic["selftest_on"] = {"n_lines": len(st_on)}

    specs = [
        {"label": "cf_default", "latch": False, "late_uart1": False, "extint": False,
         "a_pcs": (0x81624, 0x89A26, 0x9EBE0)},
        {"label": "drv_off_base", "extint": True, "drv": False,
         "a_pcs": (0xACDC0, 0x80A70, 0x80A74)},
        {"label": "cf_no_drv_no_standins", "extint": True, "drv": False, "no_v13_standins": True,
         "a_pcs": (0x80A6A, 0x80A70, 0x80A74)},
        {"label": "pure_drv_hu1000", "extint": True, "drv": True, "drv_mask": 0x08, "half_us": 1000,
         "no_v13_standins": True, "a_pcs": (0x80A6A, 0x80A70, 0x80A74)},
        {"label": "pure_drv_hu5000", "extint": True, "drv": True, "drv_mask": 0x08, "half_us": 5000,
         "no_v13_standins": True, "a_pcs": (0x80A6A, 0x80A70, 0x80A74)},
        {"label": "pure_drv_targets", "extint": True, "drv": True, "drv_mask": 0x08, "half_us": 5000,
         "no_v13_standins": True, "a_pcs": (0x9EBE0, 0x89A26, 0x89632),
         "b_pcs": (0x12F77A, 0x12E242, 0x12DFFE)},
        {"label": "drv_log_verify", "extint": True, "drv": True, "drv_mask": 0x08, "half_us": 1000,
         "no_v13_standins": True, "ext_log": True, "a_pcs": (0x80A6A, 0x80A70, 0x80A74)},
        {"label": "drv_int2_masked", "extint": True, "drv": True, "drv_mask": 0x0C, "half_us": 1000,
         "no_v13_standins": True, "ext_log": True, "a_pcs": (0x80A22, 0x8E954, 0x80A70)},
        {"label": "bitmap_stw", "extint": True, "drv": True, "drv_mask": 0x08, "half_us": 1000,
         "no_v13_standins": True, "stw_base": 0x3F8C6, "stw_len": 10,
         "a_pcs": (0xACDC0, 0xACE1C, 0x8C5EC)},
        {"label": "sched_t4", "extint": True, "drv": True, "drv_mask": 0x08, "half_us": 1000,
         "no_v13_standins": True, "a_pcs": (0x9DAAA, 0x9DAB4, 0x8C542)},
        {"label": "t4_wai7_block", "extint": True, "drv": True, "drv_mask": 0x08, "half_us": 1000,
         "no_v13_standins": True, "a_pcs": (0x8EB7A, 0x8EB7C, 0x8C4A2)},
    ]
    runs = {}
    with ThreadPoolExecutor(max_workers=6) as ex:
        for out in ex.map(run_bridge_case, specs):
            runs[out["label"]] = out
            print(f"[done] {out['label']} phase={out['phase']} b_count={out['b_count']}", flush=True)
    rep.dynamic["runs"] = runs

    # D1: 全部 11 组 bridge 运行有效；自检 17 项全 PASS 且 DRV 在自检之后启动
    all_valid = all(r["phase"] == "spi" and r["error"] is None and
                    ((r["b_count"] or 0) <= 20 if r["label"] == "cf_no_drv_no_standins" else (r["b_count"] or 0) > 100)
                    for r in runs.values())
    t_off_lines = [l for l in st_off if "FR-EXTINT-TEST: kind=" in l]
    t_on_lines = [l for l in st_on if "FR-EXTINT-TEST: kind=" in l]
    res_off = [l for l in st_off if "FR-EXTINT-TEST: RESULT PASS fails=0 total=17" in l]
    res_on = [l for l in st_on if "FR-EXTINT-TEST: RESULT PASS fails=0 total=17" in l]
    drv_lines_st_on = [i for i, l in enumerate(st_on) if "FR-EXTINT-DRV" in l]
    res_idx_st_on = next((i for i, l in enumerate(st_on) if "FR-EXTINT-TEST: RESULT" in l), -1)
    rep.check("动态 D1：11 组 40 s bridge 运行全部 phase=spi/error=None（10 组 b_count>100，无引脚边沿且无替身的 cf_no_drv_no_standins 负对照停于 b_count<=20）；两种自检均 17/17 PASS，开 DRV 时自检行仍在驱动定时器启动行之前且自检零驱动行",
              all_valid and len(t_off_lines) == 17 and len(t_on_lines) == 17
              and len(res_off) == 1 and len(res_on) == 1
              and sum(1 for l in st_off if "FR-EXTINT-DRV" in l) == 0
              and len(drv_lines_st_on) >= 1 and res_idx_st_on >= 0
              and all(i > res_idx_st_on for i in drv_lines_st_on),
              {"all_bridge_valid": all_valid, "t_off_n": len(t_off_lines), "t_on_n": len(t_on_lines),
               "res_on": res_on, "res_idx": res_idx_st_on, "drv_line_indices_head": drv_lines_st_on[:3]})

    # D2: DRV 关闭默认路径无驱动行；负对照 cf_default 全 0；无替身且无 DRV 时 vec13 几乎为零
    off_b = runs["drv_off_base"]
    no_drv = runs["cf_no_drv_no_standins"]
    cfd = runs["cf_default"]
    rep.check("动态 D2：DRV 关闭组 0 条驱动行且无 start 行；不开 LATCH/晚期字节负对照 cf_default 三目标全 0；同时关两个 vec 0x13 定时器替身且不开 DRV 时 INT3 中断 <=2 次",
              len(off_b["drv_edge_lines"]) == 0 and len(off_b["drv_start_lines"]) == 0
              and cfd["a_counts"]["0x81624"] == 0 and cfd["a_counts"]["0x89a26"] == 0 and cfd["a_counts"]["0x9ebe0"] == 0
              and no_drv["irq13"] <= 2 and no_drv["a_counts"]["0x80a70"] <= 2,
              {"cf_default": cfd["a_counts"], "no_drv_irq13": no_drv["irq13"], "no_drv_a70": no_drv["a_counts"]["0x80a70"]})

    # D3: 纯引脚驱动（无任何 vec 0x13 定时器替身）下中断 1:1 到真回调、0 空槽落哑并活到窗口后段
    p1 = runs["pure_drv_hu1000"]
    p5 = runs["pure_drv_hu5000"]
    d3_terms = {}
    for r in (p1, p5):
        k = r["label"]
        c = r["a_counts"]
        d3_terms[k] = (
            r["irq13"] >= 400
            and r["irq13"] == c["0x80a6a"] == c["0x80a70"]
            and c["0x80a74"] == 0
            and (r["a_ratios_max"]["0x80a70"] or 0) > 0.95
            and r["a_u3_tx"] >= 400
            and len(r["drv_start_lines"]) == 1
        )
    rep.check("动态 D3：关全部 vec 0x13 定时器替身后，纯 INT3 引脚方波经 EIRR0/ENIR0 模型使 vec 0x13 受理==0x80A6A 分发==0x80A70 真回调（>=400 次）且 0x80A74 空槽落哑严格 0，最晚步比 >0.95",
              all(d3_terms.values()),
              {k: {"irq13": r["irq13"], "a_counts": r["a_counts"], "ratios": r["a_ratios_max"], "a_tx": r["a_u3_tx"]}
               for k, r in (("hu1000", p1), ("hu5000", p5))})

    # D4: 与无驱动负对照同参比较：纯驱动显著复活 INT3/UART3 链（同窗口指标倍数比较，非跨运行绝对步）
    rep.check("动态 D4：同底座对照下，纯引脚驱动相比无驱动无替身组将 INT3 真回调执行数提升 >=50 倍并将 A UART3 TX 字节数从 <=10 提升到 >=400（链路复活由引脚边沿驱动，非定时器替身）",
              p5["a_counts"]["0x80a70"] >= 50 * max(1, no_drv["a_counts"]["0x80a70"])
              and p5["a_u3_tx"] >= 400 and no_drv["a_u3_tx"] <= 10,
              {"no_drv_a70": no_drv["a_counts"]["0x80a70"], "drv_a70": p5["a_counts"]["0x80a70"],
               "no_drv_atx": no_drv["a_u3_tx"], "drv_atx": p5["a_u3_tx"]})

    # D5: C 波形日志与 Python drv_next_pins 逐沿 parity 一致 + 每次 INT3 assert 均满足 EIRR0&ENIR0 使能位
    dl = runs["drv_log_verify"]
    edge_re = re.compile(r"FR-EXTINT-DRV: edge=(\d+) int_pins=0x([0-9a-f]{2}) eirr=0x([0-9a-f]{2}) enir=0x([0-9a-f]{2})")
    edges_parsed = []
    for l in dl["drv_edge_lines"]:
        m = edge_re.search(l)
        if m:
            edges_parsed.append((int(m.group(1)), int(m.group(2), 16), int(m.group(3), 16), int(m.group(4), 16)))
    expected_ok = len(edges_parsed) >= 5
    prev_n = 0
    for n_edge, pval, eirr, enir in edges_parsed:
        exp_pins = 0x08 if (n_edge % 2 == 1) else 0x00  # init_int_pins=0，奇数沿 bit3=1，偶数沿 bit3=0
        if pval != exp_pins or n_edge <= prev_n:
            expected_ok = False
        prev_n = n_edge
    # 用 drv_next_pins 纯函数逐沿迭代独立验证前 5 个连续边沿
    iter_pin = 0x00
    for k in range(1, 6):
        iter_pin = drv_next_pins(iter_pin, 0x00, 0x08)
        match_row = [p for (n, p, _, _) in edges_parsed if n == k]
        if not match_row or match_row[0] != iter_pin:
            expected_ok = False
    rep.dynamic["drv_log_verify_parsed"] = {"edges_n": len(edges_parsed), "sample": edges_parsed[:6]}

    a_log_path = dl.get("_a_log")
    assert_lines = []
    if a_log_path and os.path.exists(a_log_path):
        with open(a_log_path, encoding="utf-8", errors="replace") as f:
            assert_lines = [l.strip() for l in f if "FR-EXTINT: irq INT3 vec=0x13 assert" in l]
    a_re = re.compile(r"assert eirr=0x([0-9a-f]{2}) enir=0x([0-9a-f]{2})")
    enir_viol = 0
    for l in assert_lines:
        m = a_re.search(l)
        if not m:
            enir_viol += 1
        else:
            eirr, enir = int(m.group(1), 16), int(m.group(2), 16)
            if not (eirr & 0x08 and enir & 0x08):
                enir_viol += 1
    rep.check("动态 D5：驱动日志前 5 沿与逐沿 drv_next_pins 迭代一致、抽样沿严格符合奇偶闭式与非掩码位恒 0；所有 INT3 assert 行均满足 eirr&0x08 且 enir&0x08（零 ENIR 旁路）",
              expected_ok and len(assert_lines) >= 200 and enir_viol == 0,
              {"edges_n": len(edges_parsed), "expected_ok": expected_ok, "assert_lines_n": len(assert_lines), "enir_violations": enir_viol})

    # D6: INT2 通道选择性：DRV_MASK=0x0C 同时翻转 INT2 引脚（日志证实 int_pins bit2 有 0/1 两态），但 ENIR0 bit2 未开时 vec 0x12 受理、0x80A22 包装器与写者 0x8E954 全 0
    m0c = runs["drv_int2_masked"]
    m0c_log = m0c.get("_a_log")
    pin2_vals = set()
    if m0c_log and os.path.exists(m0c_log):
        with open(m0c_log, encoding="utf-8", errors="replace") as f:
            for l in f:
                if l.startswith("FR-EXTINT: int_pins 0x"):
                    mm = re.search(r"int_pins 0x[0-9a-f]{2}->0x([0-9a-f]{2})", l)
                    if mm:
                        pin2_vals.add((int(mm.group(1), 16) >> 2) & 1)
    rep.check("动态 D6：DRV_MASK=0x0C 下日志证明 INT2 外部引脚确实发生 0↔1 电平翻转，但固件未开 ENIR0 bit2 时 vec 0x12 受理数、INT2 包装器 0x80A22 与 flag7 写者 0x8E954 严格全 0（ENIR 通道级门控有效）",
              pin2_vals == {0, 1} and m0c["irq12"] == 0
              and m0c["a_counts"]["0x80a22"] == 0 and m0c["a_counts"]["0x8e954"] == 0
              and m0c["a_counts"]["0x80a70"] >= 100,
              {"pin2_vals_observed": sorted(pin2_vals), "irq12": m0c["irq12"],
               "a_counts": m0c["a_counts"]})

    # D7: 链路满速到窗口末端但 cmd 0x0E/0x1F 与 Task 2 仍 0（证明残余卡点不在 UART3 传输层）
    pt = runs["pure_drv_targets"]
    rep.check("动态 D7：纯驱动高活性组同运行 A 的 UART3 TDR 写与 B CTR5C RX 排干字节 1:1（>=400 且相等），B 的 R 字节写点 0x12F77A 与 slot_idx 选定写 0x12E242 均活到 >0.95 步比（>=30 次），但 cmd 0x0E handler 0x9EBE0、cmd 0x1F handler 0x89A26 与 Task 2 入口 0x89632 仍严格为 0",
              pt["a_u3_tx"] == pt["b_ctr_rx_feed"] and pt["a_u3_tx"] >= 400 and
              (pt["b_counts"]["0x12f77a"] >= 30) and (pt["b_ratios_max"]["0x12f77a"] or 0) > 0.95 and
              (pt["b_counts"]["0x12e242"] >= 30) and (pt["b_ratios_max"]["0x12e242"] or 0) > 0.95 and
              pt["a_counts"]["0x9ebe0"] == 0 and pt["a_counts"]["0x89a26"] == 0 and pt["a_counts"]["0x89632"] == 0,
              {"a_u3_tx": pt["a_u3_tx"], "b_ctr_rx_feed": pt["b_ctr_rx_feed"],
               "b_counts": pt["b_counts"], "b_ratios": pt["b_ratios_max"], "a_counts": pt["a_counts"]})

    # D8: stw 位图生产者早停 + 终值全 0 + picker 空转到窗口末端
    bs = runs["bitmap_stw"]
    stw_b = bs.get("stw_byte_summary", {})
    prod_pcs = set()
    prod_last_max = 0.0
    consumer_last = None
    all_final_zero = True
    all_last_ratio_max = 0.0
    for a_hex, info in stw_b.items():
        if info["last_val"] != 0:
            all_final_zero = False
        all_last_ratio_max = max(all_last_ratio_max, info["last_ratio_overall"])
        for pcx, lr in info["last_ratio_by_pc"].items():
            pc_int = int(pcx, 16)
            if pc_int == 0x80518:
                continue  # 启动清表写
            if pc_int == 0xACFE6:
                consumer_last = max(consumer_last or 0.0, lr)
            else:
                prod_pcs.add(pc_int)
                prod_last_max = max(prod_last_max, lr)
    picker_ratio = bs["a_ratios_max"]["0xacdc0"]
    rep.check("动态 D8：stw 证明位图 [0x3F8C6..0x3F8CF] 生产者 PC 非空但其最晚写全部早于 0.70 步比、消费清位写者含 0xACFE6、全部 10 字节末值均为 0x00，而同运行 picker 0xACDC0 活到 >0.95 步比且命中分支 0xACE1C >=5 次",
              len(prod_pcs) >= 3 and prod_last_max < 0.70
              and consumer_last is not None and 0xACFE6 in {int(p, 16) for i in stw_b.values() for p in i["pcs"]}
              and all_final_zero and all_last_ratio_max < 0.85
              and (picker_ratio or 0) > 0.95 and bs["a_counts"]["0xace1c"] >= 5,
              {"prod_pcs": [hex(x) for x in sorted(prod_pcs)], "prod_last_max": prod_last_max,
               "consumer_last": consumer_last, "all_final_zero": all_final_zero,
               "all_last_ratio_max": all_last_ratio_max, "picker_ratio": picker_ratio,
               "ace1c_n": bs["a_counts"]["0xace1c"], "t4_exit_0x8c5ec": {"n": bs["a_counts"]["0x8c5ec"], "last_ratio": bs["a_ratios_max"]["0x8c5ec"]}})

    # D9: 18 函数批调度器 0x9DAAA 内部入口门未跳过（入口数==首个调用点数）但整体早停；Task 4 调用点 0x8C542 对应
    sc = runs["sched_t4"]
    rep.check("动态 D9：生产者批调度器 0x9DAAA 每次进入均执行到首个生产者调用点 0x9DAB4（计数严格相等，入口 [0x3F8EA] 门未跳过），但 0x9DAAA 与 Task 4 调用点 0x8C542 均早停（最晚步比 <0.75）。",
              sc["a_counts"]["0x9daaa"] == sc["a_counts"]["0x9dab4"] and sc["a_counts"]["0x9daaa"] >= 2
              and (sc["a_ratios_max"]["0x9daaa"] or 1) < 0.75
              and (sc["a_ratios_max"]["0x8c542"] or 1) < 0.75
              and sc["a_counts"]["0x8c542"] <= sc["a_counts"]["0x9daaa"]
              and sc["a_counts"]["0x8c542"] >= 1,
              {"counts": sc["a_counts"], "ratios": sc["a_ratios_max"]})

    # D10: Task 4 末代循环头早停且同运行卡死在 0x8EB7A wai_flg(7,0x2000,2)：int 进入 - 返回 = 1
    t4 = runs["t4_wai7_block"]
    unret = t4["a_counts"]["0x8eb7a"] - t4["a_counts"]["0x8eb7c"]
    rep.check("动态 D10：同一次运行内 Task 4 末代在 0x8EB7A wai_flg(7,0x2000,2) 的 syscall int 进入数比其后返回指令 0x8EB7C 执行数恰多 1（存在 1 次未返回阻塞），且 Task 4 主循环头 0x8C4A2 最晚执行步比 <0.75",
              t4["a_counts"]["0x8eb7a"] >= 3 and unret == 1
              and (t4["a_ratios_max"]["0x8c4a2"] or 1) < 0.75
              and (t4["a_ratios_max"]["0x8eb7a"] or 0) > 0.5,
              {"counts": t4["a_counts"], "unreturned_wai_flg_7_2000": unret, "ratios": t4["a_ratios_max"]})


def main():
    for p in (QEMU, FWA, FWB, str(CEXT), str(DEVENV), str(DEVENV_EN)):
        if not os.path.exists(p):
            print(f"MISSING {p}", file=sys.stderr)
            return 2
    static_checks()
    dynamic_checks()
    ART.mkdir(parents=True, exist_ok=True)
    runs = rep.dynamic.get("runs", {})
    # 剔除临时日志宿主路径，不把本地路径写入提交工件
    for r in runs.values():
        r.pop("_a_log", None)
    n_pass = sum(1 for c in rep.checks if c["ok"])
    n_fail = len(rep.checks) - n_pass
    out = {
        "round": 253,
        "probe": os.path.basename(__file__),
        "pass": n_pass, "fail": n_fail, "total": len(rep.checks),
        "checks": rep.checks,
        "static": rep.static,
        "dynamic": rep.dynamic,
    }
    JSON_OUT.write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"SUMMARY {n_pass}/{len(rep.checks)} PASS, {n_fail} FAIL", flush=True)
    return 0 if n_fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
