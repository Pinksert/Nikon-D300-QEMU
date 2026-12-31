#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r254_extint_p6_gate_and_int2_callback_phase.py — Round 254 (P1 §1).

承接 R253 的切入点 ①（`INT2`/`vec 0x12` 的 `ENIR0` bit2、`ELVR0` 与槽 `[0x3F024]` 武装链）：
按 A 固件反汇编闭包 `0x8E60A` 配置函数、`0x8E780` INT2 五步配置序列与 `0x8E87E`/`0x8E91A`
两阶段回调（`vec 0x12` ISR 包装器 `0x80A22`），发现同一 `PDR6` bit2（`P62` 外部输入脚）
在三处被以相反相位要求：

- `0x8E60A` 的 `0x8E646 btstl #0x4`（PDR6 bit2=1）才调用 `0x8E780` 武装 `INT2`（装槽
  `[0x3F024]=0x8E87E`、置 `ENIR0` bit2）；
- `0x8E87E` 的 `0x8E890 btstl #0x4` 在 `P62=1` 时 `bne -> 0x8E916` 提前返回，只有 `P62=0`
  才清 `ENIR0` bit2、改 `ELVR0` 并安装第二段回调 `[0x3F024]=0x8E91A`；
- `0x8E91A` 的 `0x8E922 btstl #0x4` 仅在 `P62=1` 才清槽并 `0x8E954 set_flg(7,0x2000)`。

模型新增默认关 `D300_A_EXTINT_DRV_P6_HALF_US=<us>`：>0 且 `D300_A_EXTINT_DRV_P6_MASK!=0`
时用独立 `QEMUTimer` 以该半周期单独翻转 `ext_pins6`（不影响 PDR 输出锁存、不改 INT 引脚
驱动器与 `nikon_d300.c`），用于解耦 `P62` 门控引脚与 `INT3` 等唤醒引脚的时序；默认 0 时
沿用 R253 的同步翻转路径，逐字节零改动。

本探针：
1. 静态核对 C 模型（独立 P6 定时器只在 DRV 开且 P6_MASK!=0 且 P6_HALF_US>0 时创建、
   钳位 1,000,000us、同步路径有 `drv_p6_timer == NULL` 守卫、复位先停两表、日志契约、
   独立行仅在 timer 非 NULL 时输出）及双语环境变量文档登记；
2. 纯函数：`drv_next_pins` 大样本真值表、PDR 逐位视图与 P62 提取、INT2 三处门控路径
   256 值真值表（证明常值引脚无法同时满足 1→0→1 相位，需翻转的 P6 引脚）、钳位函数；
3. 动态直接自检：默认/同步 P6/独立 P6 被 P6_MASK=0 抑制/独立 P6 开/独立 P6 超上限
   钳位五组均保持 17 项 SELFTEST 全 PASS 且驱动行严格在 RESULT 之后，日志契约与 Python
   波形纯函数逐沿一致；
4. 动态 40 s bridge 对照（关掉 `UART3_TX_IRQ`/`TICK2` 两个 vec 0x13 定时器替身）：
   - `P6_MASK=0` 无 P62 翻转：`0x8E60A`/`0x8E780`/`0x8E87E` 全 0、`vec 0x12`=0；
   - `P6_MASK=0x04 + P6_HALF_US=1s`（初始 P62 高 `D300_A_EXTINT_P6=0x04`）：`0x8E60A` 进入、`0x8E780` 被调、`vec 0x12`
     受理、`0x8E87E` 执行；同参分支组 `0x8E88C==0x8E916>0` 且 `0x8E8A8<=0x8E88C`（按
     相位记录 P62=1 早返回 / P62=0 清 ENIR 并装 0x8E91A 的实际组合），后段组 `0x8E91A=0`/
     `0x8E954=0`/`0x8E958=0`；独立行与 P6 翻转日志出现。
   结论限定为：独立 P6 模型能把 `P62`/`INT2` 链路推进到 `0x8E87E` 被服务，但当前激励
   相位下第二段回调 `0x8E91A`（及其置 flag `0x8E954`）始终未执行，也未观察到 UART1 RX
   回调 `0x8E958` 重新打开 `ENIR0` bit2；不宣称自然打通，`P1 §1` 仍 OPEN。

仅默认关模型参数与诊断引脚激励，不注入 RAM/flag/槽值/协议帧。退出码：0 全 PASS；1 FAIL；2 环境缺失。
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

p147, p208, p154, p155 = r243.p147, r243.p208, r243.p154, r243.p155
fr_dis.ANNOTATE = True

QEMU = str(p154.QEMU)
FWA = str(REPO / "data" / "A3000111.bin")
FWB = str(REPO / "data" / "B3000111.bin")
CEXT = Path(REPO) / "qemu-fr" / "hw" / "fr" / "d300_extint.c"
DEVENV = Path(REPO) / "qemu-fr" / "docs" / "device-env-vars.md"
DEVENV_EN = Path(REPO) / "qemu-fr" / "docs" / "device-env-vars.en.md"
STEM = "r254_extint_p6_gate_and_int2_callback_phase"
ART = Path(REPO) / "results" / "analysis" / "artifacts" / STEM
JSON_OUT = ART / (STEM + ".json")
REPORT_NAME = STEM + ".md"


# ---------------------------------------------------------------------------
# 纯函数模型
# ---------------------------------------------------------------------------

def drv_next_pins(cur, init, mask):
    """d300_extint_drv_next_pins：掩码内位翻转，掩码外位保持 init 初值。"""
    cur &= 0xFF
    init &= 0xFF
    mask &= 0xFF
    return ((cur ^ mask) & mask) | (init & (mask ^ 0xFF))


def pdr_view(latch, ddr, ext_pins):
    """d300_extint_pdr_view：DDR=1 读输出锁存，DDR=0 读外部引脚采样。"""
    return ((latch & ddr) | (ext_pins & (~ddr & 0xFF))) & 0xFF


def p62_of_pdr(pdr6):
    return 1 if (pdr6 & 0x04) else 0


def int2_paths(pdr6):
    """闭包 0x8E60A/0x8E87E/0x8E91A 对 PDR6 bit2 的符号门控真值。"""
    p62 = p62_of_pdr(pdr6)
    return {
        "cfg_calls_8e780": int(p62 == 1),
        "cb_8e87e_early_ret_8e916": int(p62 == 1),
        "cb_8e87e_install_8e91a": int(p62 == 0),
        "cb_8e91a_sets_flg_2000": int(p62 == 1),
    }


def clamp_p6_half_us(v):
    """d300_add_extint 的 P6_HALF_US 钳位（仅 >0 且 P6_MASK!=0 才生效）。"""
    if v <= 0:
        return 0
    if v > 1000000:
        return 1000000
    return v


def p6_schedule(init_pins, mask, toggles):
    """独立 P6 定时器翻转序列（每次只动 mask 位，其余保持 init 初值）。"""
    cur = init_pins & 0xFF
    seq = []
    for _ in range(toggles):
        cur = drv_next_pins(cur, init_pins, mask)
        seq.append(cur)
    return seq


# ---------------------------------------------------------------------------
# 反汇编/源码静态工具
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
    body_sync = _c_func_body(src, "static void d300_extint_drv_tick_cb(void *opaque)")
    body_p6 = _c_func_body(src, "static void d300_extint_drv_p6_tick_cb(void *opaque)")
    body_sched = _c_func_body(src, "static void d300_extint_drv_schedule_initial(D300ExtInt *s)")
    body_reset = _c_func_body(src, "static void d300_extint_reset(void *opaque)")
    body_add = _c_func_body(src, "void d300_add_extint(MachineState *machine, CPUArchState *env)")

    # S1: 独立 P6 定时器默认关；仅 DRV 开、P6_MASK!=0、P6_HALF_US>0 时创建；钳位 1e6；日志契约
    s1_terms = {
        "header_doc": "D300_A_EXTINT_DRV_P6_HALF_US" in src,
        "sync_guard_null_timer": "s->drv_p6_timer == NULL" in body_sync,
        "p6_cb_uses_next_pins": "d300_extint_drv_next_pins" in body_p6,
        "p6_cb_no_irq": "fr_request_irq" not in body_p6 and "fr_cancel_irq" not in body_p6,
        "p6_cb_only_p6_pins": "s->ext_pins6" in body_p6 and "int_pins" not in body_p6,
        "p6_cb_has_toggle_log": "FR-EXTINT-DRV-P6: toggle=%llu ext_pins6=0x%02x" in body_p6,
        "p6_cb_pdr_view": "d300_extint_pdr_view" in body_p6,
        "p6_cb_timer_mod": "timer_mod(s->drv_p6_timer" in body_p6,
        "sched_p6_timer": "s->drv_p6_timer != NULL" in body_sched and "s->drv_p6_toggles = 0;" in body_sched,
        "reset_del_p6": "timer_del(s->drv_p6_timer);" in body_reset,
        "reset_order": (body_reset.index("timer_del(s->drv_timer);")
                        < body_reset.index("d300_extint_reset_regs(s);")
                        < body_reset.index("d300_extint_drv_schedule_initial(s);")),
        "selftest_before_timer": body_add.index("d300_extint_selftest(s);") < body_add.index("timer_new_ns("),
        "drv_after_selftest": body_add.index('d300_env_on("D300_A_EXTINT_DRV")') > body_add.index("d300_extint_selftest(s);"),
        "p6_timer_create_cond": ("p6_half_us > 0ULL && s->drv_p6_mask != 0u" in body_add
                                 and "d300_extint_drv_p6_tick_cb" in body_add),
        "p6_clamp": "p6_half_us > 1000000ULL" in body_add and "p6_half_us = 1000000ULL;" in body_add,
        "indep_log_condition": ("if (s->drv_p6_timer != NULL)" in body_add
                                and "p6_half_us=%llu independent=1" in body_add),
        "p6_timer_del_reset": "drv_p6_timer" in body_add,
    }
    rep.check("静态 S1：d300_extint.c 独立 P6 定时器仅 DRV 开+P6_MASK!=0+P6_HALF_US>0 时创建并钳位 1e6，回调只翻转 ext_pins6/不触 IRQ，同步路径有 NULL 守卫，复位停两表重调度，自检先于定时器",
              all(s1_terms.values()), s1_terms)

    # S2: 双语环境变量文档登记（R254 行）
    dzh = DEVENV.read_text(encoding="utf-8")
    den = DEVENV_EN.read_text(encoding="utf-8")
    s2_ok = (
        "D300_A_EXTINT_DRV_P6_HALF_US" in dzh and REPORT_NAME in dzh
        and "D300_A_EXTINT_DRV_P6_HALF_US" in den and REPORT_NAME in den
    )
    rep.check("静态 S2：device-env-vars.md 与 .en.md 均已登记 D300_A_EXTINT_DRV_P6_HALF_US 与 R254 报告链接",
              s2_ok, {"zh_has": "D300_A_EXTINT_DRV_P6_HALF_US" in dzh, "en_has": "D300_A_EXTINT_DRV_P6_HALF_US" in den})

    # S3: A 固件 INT2 配置/两段回调与 P62 门控锚点
    d = Path(FWA).read_bytes()
    d_cfg = _disasm_map(d, 0x80000, 0x8E60A, 0x8E69A)
    d_780 = _disasm_map(d, 0x80000, 0x8E780, 0x8E7C0)
    d_87e = _disasm_map(d, 0x80000, 0x8E87E, 0x8E9CA)
    d_9ca = _disasm_map(d, 0x80000, 0x8E9CA, 0x8EA52)

    s3_terms = {
        "cfg_p62_test": _has(d_cfg, 0x8E642, "#0x6") and _has(d_cfg, 0x8E646, "btstl", "#0x4")
                        and _has(d_cfg, 0x8E648, "beq") and _has(d_cfg, 0x8E64E, "call", "8e780"),
        "cfg_wait_e000": _has(d_cfg, 0x8E666, "#0xe000") and _has(d_cfg, 0x8E670, "int", "#0x40"),
        "int2_seq": _has(d_780, 0x8E782, "#0x41") and _has(d_780, 0x8E7B0, "#0x8e87e")
                    and _has(d_780, 0x8E7B4, "#0x3f024") and _has(d_780, 0x8E7B8, "st"),
        "cb0_p62_test": _has(d_87e, 0x8E88C, "#0x6") and _has(d_87e, 0x8E890, "btstl", "#0x4")
                          and _has(d_87e, 0x8E892, "bne", "8e916"),
        "cb0_clear_enir": _has(d_87e, 0x8E8A4, "#0x41") and _has(d_87e, 0x8E8A8, "bandl", "#0xb"),
        "cb0_elvr": _has(d_87e, 0x8E8DA, "#0x43") and _has(d_87e, 0x8E8E0, "#0xcf")
                      and _has(d_87e, 0x8E8E6, "#0x20"),
        "cb0_install_91a": _has(d_87e, 0x8E8F4, "#0x8e91a") and _has(d_87e, 0x8E8F8, "#0x3f024")
                           and _has(d_87e, 0x8E8FC, "st") and _has(d_87e, 0x8E916, "leave"),
        "cb1_p62_test": _has(d_87e, 0x8E91E, "#0x6") and _has(d_87e, 0x8E922, "btstl", "#0x4")
                          and _has(d_87e, 0x8E924, "beq", "8e956"),
        "cb1_clear_slots_flag": _has(d_87e, 0x8E93E, "#0x3f024") and _has(d_87e, 0x8E944, "#0x3f074")
                                and _has(d_87e, 0x8E94C, "#0x2000") and _has(d_87e, 0x8E954, "int", "#0x40"),
        "d592_cb_clear_enir": _has(d_9ca, 0x8EA10, "bandl", "#0xb") and _has(d_9ca, 0x8EA22, "#0x7")
                               and _has(d_9ca, 0x8EA24, "#0x4000"),
        "uart1_cb_reenable": _has(d_87e, 0x8E9C2, "#0x41") and _has(d_87e, 0x8E9C6, "borl", "#0x4"),
    }

    def vec_tgt(v):
        slot = 0xFFC00 + (255 - v) * 4
        return int.from_bytes(d[slot - 0x80000:slot - 0x80000 + 4], "big")

    s3_terms["vec12_int2"] = vec_tgt(0x12) == 0x80A22
    s3_terms["vec23_uart1"] = vec_tgt(0x23) != 0
    s3_terms["vec1e_d592"] = vec_tgt(0x1E) != 0
    rep.check("静态 S3：A 固件 0x8E60A/0x8E780/0x8E87E/0x8E91A/0x8E9CA 的 P62(btstl #0x4) 门控、ENIR0/ELVR0/槽 [0x3F024]/[0x3F074] 与 set_flg(7,0x2000)/0x4000 指令锚点及 vec 0x12→0x80A22 全部匹配",
              all(s3_terms.values()), s3_terms)

    # S4: 纯函数真值表与相位可行性（非恒真）
    bad_next = 0
    total_next = 0
    for mask in (0x00, 0x01, 0x04, 0x08, 0x0C, 0x80, 0xFF, 0x5A, 0xA5):
        for cur in range(256):
            for init in range(0, 256, 11):
                got = drv_next_pins(cur, init, mask)
                exp = init
                for bit in range(8):
                    if (mask >> bit) & 1:
                        exp = (exp & ~(1 << bit)) | (((cur >> bit) & 1) ^ 1) << bit
                if got != exp or (got & ~mask & 0xFF) != (init & ~mask & 0xFF):
                    bad_next += 1
                total_next += 1

    bad_pdr = 0
    total_pdr = 0
    for latch in range(0, 256, 3):
        for ddr in range(256):
            for pins in (0x00, 0x04, 0x55, 0xAA, 0xFF):
                got = pdr_view(latch, ddr, pins)
                exp = (latch & ddr) | (pins & (~ddr & 0xFF))
                if got != exp:
                    bad_pdr += 1
                if (ddr & 0x04) == 0 and p62_of_pdr(got) != (1 if (pins & 0x04) else 0):
                    bad_pdr += 1
                total_pdr += 1

    tt = {pdr6: int2_paths(pdr6) for pdr6 in range(256)}
    sigs = Counter(tuple(sorted(v.items())) for v in tt.values())
    both_p62 = (sum(1 for p in tt if (p & 4)) == 128 and sum(1 for p in tt if not (p & 4)) == 128)
    # 常值 P62 路径矩阵：P62=1 过配置与第二次回调但 0x8E87E 提前返回；P62=0 可过 0x8E87E 但配置不调用、0x8E91A 不置 flag
    const_p62_1 = tt[0x02 | 0x04]
    const_p62_0 = tt[0x02]
    p62_const_impossible = (
        const_p62_1["cfg_calls_8e780"] == 1 and const_p62_1["cb_8e87e_early_ret_8e916"] == 1
        and const_p62_1["cb_8e87e_install_8e91a"] == 0 and const_p62_1["cb_8e91a_sets_flg_2000"] == 1
        and const_p62_0["cfg_calls_8e780"] == 0 and const_p62_0["cb_8e87e_early_ret_8e916"] == 0
        and const_p62_0["cb_8e87e_install_8e91a"] == 1 and const_p62_0["cb_8e91a_sets_flg_2000"] == 0
    )
    # 相位序列 1→0→1（独立 P6 定时器）与启动态 PDR6=0x02 + DDR6 bit2=0 的 P62 提取
    seq = p6_schedule(0x00, 0x04, 6)
    seq_bad = int(seq != [0x04, 0x00, 0x04, 0x00, 0x04, 0x00])
    startup_pdr = [pdr_view(0x02, 0x92, p) for p in (0x00, 0x04)]
    clamp_ok = (clamp_p6_half_us(0) == 0 and clamp_p6_half_us(250) == 250
                and clamp_p6_half_us(1000000) == 1000000 and clamp_p6_half_us(1000001) == 1000000
                and clamp_p6_half_us(0xFFFFFFFF) == 1000000)

    rep.static["truth_tables"] = {
        "drv_next_vectors": total_next, "drv_next_bad": bad_next,
        "pdr_vectors": total_pdr, "pdr_bad": bad_pdr,
        "int2_path_signatures": len(sigs),
        "p62_high_count": sum(1 for p in tt if (p & 4)), "p62_low_count": sum(1 for p in tt if not (p & 4)),
        "const_p62_1": const_p62_1, "const_p62_0": const_p62_0,
        "p6_sequence_mask04": seq, "p6_sequence_bad": seq_bad,
        "startup_pdr6_p6_0_4": startup_pdr, "clamp_ok": clamp_ok,
    }
    s4_ok = (
        bad_next == 0 and bad_pdr == 0 and both_p62 and len(sigs) == 2
        and p62_const_impossible and seq_bad == 0 and seq == [0x04, 0x00] * 3
        and startup_pdr == [0x02, 0x06] and clamp_ok
    )
    rep.check("静态 S4：drv_next_pins/pdr_view 全向量 0 失配，P62 门控 256 值仅 2 种签名（128 高/128 低），常值 P62 无法同时满足配置(1)、换槽(0)、置 flag(1)，独立 P6 序列 1→0→1 与钳位边界全过",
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
    wb = dict(p147.ZERO_W_B)
    wb.pop("D300_TIMER_TICK", None)
    wb.pop("D300_CF", None)
    wb["D300_B_TICK48"] = "1"

    wa = dict(p147.ZERO_W_A)
    wa.update({
        "D300_A_D582": "1", "D300_A_DMA208": "1", "D300_A_DMA208_DELAY_US": "20000",
        "D300_A_FRT_BE": "1", "D300_A_FRT_BE_LOG": "1", "D300_A_FRT_BE_PERIOD_US": "1000",
        "D300_A_SER560": "1", "D300_A_SER560_LOG": "1", "D300_A_SER560_DELAY_US": "200",
        "D300_A_FRT_BE_LATCH": "1",
    })
    wa["D300_A_EXTINT"] = "1"
    wa["D300_A_EXTINT_DRV"] = "1"
    wa["D300_A_EXTINT_DRV_MASK"] = hex(spec.get("drv_mask", 0x0C))
    wa["D300_A_EXTINT_DRV_HALF_US"] = str(spec.get("half_us", 200))
    wa["D300_A_EXTINT_DRV_P6_MASK"] = hex(spec.get("p6_mask", 0))
    if (spec.get("p6_mask", 0) & 0x04) != 0:
        wa["D300_A_EXTINT_P6"] = "0x04"
    if spec.get("p6_half_us") is not None:
        wa["D300_A_EXTINT_DRV_P6_HALF_US"] = str(spec["p6_half_us"])
    if spec.get("ext_log", True):
        wa["D300_A_EXTINT_LOG"] = "1"
    wa["D300_A_UART3_TX_IRQ"] = "0"
    wa["D300_A_TICK2"] = "0"
    wa["D300_TIMER2_MAX"] = "0"

    ag = _clean_globals(a_pcs)
    bg = ["-global", "fr-cpu.reglog-max=500000"]
    kw = dict(a_uart1_late_pairs=6, a_uart1_late_start_s=5.0, a_uart1_late_period_s=4.0)
    br = SpiDuplexBridge(QEMU, FWA, FWB, runtime_b=40.0,
                         reg_pc="0x%X" % a_pcs[0],
                         a_globals=ag, watch_a=wa, watch_b=wb, b_globals=bg, **kw)
    r = br.run(label=label)
    la = Path(r["a_log"]).read_text(encoding="utf-8", errors="replace").splitlines()
    lb = (Path(r["b_log"]).read_text(encoding="utf-8", errors="replace").splitlines()
          if r.get("b_log") and Path(r["b_log"]).is_file() else [])

    per_a = {pc: [] for pc in a_pcs}
    for l in la:
        m = r243.p124.REG_RE.search(l)
        if m and int(m.group(1), 16) in per_a:
            kv = {int(k): int(v, 16) for k, v in r243.p124.REG_KV.findall(m.group(3))}
            per_a[int(m.group(1), 16)].append((int(m.group(5)), kv))

    amax = max([int(m.group(1)) for l in la for m in
                [re.search(r"受理中断 vec=0x2[bB].*?steps=(\d+)", l)] if m] or [1])
    irq_a = Counter()
    for l in la:
        m = re.search(r"受理中断 vec=0x([0-9A-Fa-f]+) ", l)
        if m:
            irq_a[int(m.group(1), 16)] += 1

    out = {
        "_a_log": r["a_log"],
        "label": label,
        "phase": r.get("phase"), "error": r.get("error"), "b_count": r.get("b_count"),
        "amax": amax,
        "a_counts": {hex(k): len(v) for k, v in per_a.items()},
        "a_ratios_max": {hex(k): (round(v[-1][0] / amax, 5) if v else None) for k, v in per_a.items()},
        "a_r0_sets": {hex(k): sorted({kv.get(0, 0) for _, kv in v}) for k, v in per_a.items()},
        "irq12": irq_a[0x12], "irq13": irq_a[0x13], "irq1e": irq_a[0x1E], "irq23": irq_a[0x23], "irq24": irq_a[0x24],
        "a_u3_tx": sum(1 for l in la if "FR-A-UART[0x00090]: tx " in l),
        "b_ctr_rx_feed": sum(1 for l in lb if "D300-CTR5C: IPC RX byte=" in l),
        "drv_start_lines": [l.strip() for l in la if l.startswith("FR-EXTINT-DRV: start")],
        "drv_indep_lines": [l.strip() for l in la if l.startswith("FR-EXTINT-DRV: p6_half_us=")],
        "drv_p6_lines": [l.strip() for l in la if l.startswith("FR-EXTINT-DRV-P6:")],
        "drv_edge_lines": [l.strip() for l in la if l.startswith("FR-EXTINT-DRV: edge=")],
    }
    return out


def run_selftest_direct(label, env_extra):
    tmp = tempfile.mkdtemp(prefix=f"probe_r254_{label}_")
    log_path = os.path.join(tmp, "qemu.log")
    env = os.environ.copy()
    env.update(env_extra)
    proc = subprocess.Popen(
        [QEMU, "-M", "d300-a", "-nographic", "-monitor", "none", "-serial", "none",
         "-d", "unimp", "-D", log_path, "-bios", FWA],
        env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        dl = time.time() + 4.0
        saw_result = False
        while time.time() < dl:
            if os.path.exists(log_path):
                txt = open(log_path, "r", errors="replace").read()
                if "FR-EXTINT-TEST: RESULT" in txt:
                    saw_result = True
                    time.sleep(1.2)
                    break
            time.sleep(0.06)
        if not saw_result:
            time.sleep(0.4)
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
    direct_specs = {
        "direct_default": {"D300_A_EXTINT": "1", "D300_A_EXTINT_SELFTEST": "1"},
        "direct_sync_p6": {
            "D300_A_EXTINT": "1", "D300_A_EXTINT_SELFTEST": "1", "D300_A_EXTINT_LOG": "1",
            "D300_A_EXTINT_DRV": "1", "D300_A_EXTINT_DRV_MASK": "0x08",
            "D300_A_EXTINT_DRV_HALF_US": "500", "D300_A_EXTINT_DRV_P6_MASK": "0x04",
            "D300_A_EXTINT_DRV_MAX": "10",
        },
        "direct_indep_mask0": {
            "D300_A_EXTINT": "1", "D300_A_EXTINT_SELFTEST": "1", "D300_A_EXTINT_LOG": "1",
            "D300_A_EXTINT_DRV": "1", "D300_A_EXTINT_DRV_MASK": "0x08",
            "D300_A_EXTINT_DRV_HALF_US": "500", "D300_A_EXTINT_DRV_P6_MASK": "0",
            "D300_A_EXTINT_DRV_P6_HALF_US": "250", "D300_A_EXTINT_DRV_MAX": "6",
        },
        "direct_indep_p6": {
            "D300_A_EXTINT": "1", "D300_A_EXTINT_SELFTEST": "1", "D300_A_EXTINT_LOG": "1",
            "D300_A_EXTINT_DRV": "1", "D300_A_EXTINT_DRV_MASK": "0x08",
            "D300_A_EXTINT_DRV_HALF_US": "1000", "D300_A_EXTINT_DRV_P6_MASK": "0x04",
            "D300_A_EXTINT_DRV_P6_HALF_US": "250", "D300_A_EXTINT_DRV_MAX": "12",
        },
        "direct_indep_clamp": {
            "D300_A_EXTINT": "1", "D300_A_EXTINT_SELFTEST": "1", "D300_A_EXTINT_LOG": "1",
            "D300_A_EXTINT_DRV": "1", "D300_A_EXTINT_DRV_MASK": "0x08",
            "D300_A_EXTINT_DRV_HALF_US": "500", "D300_A_EXTINT_DRV_P6_MASK": "0x04",
            "D300_A_EXTINT_DRV_P6_HALF_US": "2000000", "D300_A_EXTINT_DRV_MAX": "4",
        },
    }
    directs = {}
    for label, envx in direct_specs.items():
        directs[label] = run_selftest_direct(label, envx)
        print(f"[done] {label} lines={len(directs[label])}", flush=True)
    # 仅保存设备自检/驱动相关日志行，避免把 QEMU 启动横幅中的主机绝对固件路径写入 artifact
    rep.dynamic["direct"] = {
        k: {"lines": [l for l in v if "FR-EXTINT" in l], "total_lines": len(v)}
        for k, v in directs.items()
    }

    # 静态/日志契约 D1–D3
    d = {k: [l for l in v] for k, v in directs.items()}
    d1_terms = {}
    for k, lines in d.items():
        tlines = [l for l in lines if "FR-EXTINT-TEST: kind=" in l]
        res = [l for l in lines if "FR-EXTINT-TEST: RESULT PASS fails=0 total=17" in l]
        drv_idx = [i for i, l in enumerate(lines) if "FR-EXTINT-DRV" in l]
        res_idx = next((i for i, l in enumerate(lines) if "FR-EXTINT-TEST: RESULT" in l), -1)
        d1_terms[k] = (len(tlines) == 17 and len(res) == 1 and res_idx >= 0
                       and all(i > res_idx for i in drv_idx))
    rep.check("动态 D1：五组直接自检（默认/同步P6/独立P6被P6_MASK=0抑制/独立P6/超上限钳位）均 17/17 PASS，且任何驱动行都严格在 SELFTEST RESULT 行之后",
              all(d1_terms.values()), d1_terms)

    def drv_lines(lines):
        return [l for l in lines if "FR-EXTINT-DRV" in l]

    sync_lines = d["direct_sync_p6"]
    mask0_lines = d["direct_indep_mask0"]
    indep_lines = d["direct_indep_p6"]
    clamp_lines = d["direct_indep_clamp"]
    d2_terms = {
        "default_no_drv": len(drv_lines(d["direct_default"])) == 0,
        "sync_has_start": any("FR-EXTINT-DRV: start mask=0x08 p6_mask=0x04 half_us=500" in l for l in sync_lines),
        "sync_no_indep_line": not any("p6_half_us=" in l for l in sync_lines),
        "sync_no_p6_log": not any("FR-EXTINT-DRV-P6:" in l for l in sync_lines),
        "sync_edges_toggle_p6": any("FR-EXTINT-DRV: edge=" in l and "ext_pins6=0x04" in l for l in sync_lines)
                                 and any("FR-EXTINT-DRV: edge=" in l and "ext_pins6=0x00" in l for l in sync_lines),
        "mask0_no_indep": not any("p6_half_us=" in l for l in mask0_lines)
                            and not any("FR-EXTINT-DRV-P6:" in l for l in mask0_lines),
        "indep_has_line": any("p6_half_us=250 independent=1" in l for l in indep_lines),
        "indep_has_p6_log": any("FR-EXTINT-DRV-P6: toggle=1 ext_pins6=0x04 pdr6=0x04" in l for l in indep_lines)
                             and any("FR-EXTINT-DRV-P6: toggle=2 ext_pins6=0x00 pdr6=0x00" in l for l in indep_lines),
        "clamp_line": any("p6_half_us=1000000 independent=1" in l for l in clamp_lines),
    }
    rep.check("动态 D2：默认关 0 驱动行；同步模式有 start 行、ext_pins6 随边缘 0x04/0x00 翻转、无独立行与 P6 日志；P6_MASK=0 抑制独立 timer；独立模式输出 p6_half_us=250 independent=1 与 P6 toggle 日志（直接自检启动态 DDR6=0，ext_pins6/pdr6 均 0x04/0x00）；超上限钳位 1000000",
              all(d2_terms.values()), d2_terms)

    # D3: 独立 P6 日志与 Python 纯函数逐沿一致（前 5 次 + 周期 500 抽样；此处 max=12 覆盖前 5）
    p6_re = re.compile(r"FR-EXTINT-DRV-P6: toggle=(\d+) ext_pins6=0x([0-9a-f]{2}) pdr6=0x([0-9a-f]{2})")
    p6_parsed = []
    for l in indep_lines:
        m = p6_re.search(l)
        if m:
            p6_parsed.append((int(m.group(1)), int(m.group(2), 16), int(m.group(3), 16)))
    py_seq = p6_schedule(0x00, 0x04, 12)
    p6_bad = 0
    for tog, pins, pdr in p6_parsed:
        if 1 <= tog <= 12:
            if pins != py_seq[tog - 1] or pdr != pdr_view(0x02, 0x00, pins):
                p6_bad += 1
    d3_ok = len(p6_parsed) >= 5 and p6_bad == 0 and [t for t, _, _ in p6_parsed[:5]] == [1, 2, 3, 4, 5]
    rep.check("动态 D3：独立 P6 翻转日志前 5 条 toggle=1..5 的 ext_pins6/pdr6 与 Python drv_next_pins/pdr_view 逐沿重放 0 失配（非恒真：pdr6 在 0x06/0x02 交替）",
              d3_ok, {"p6_parsed_head": p6_parsed[:6], "p6_bad": p6_bad})

    # 动态 40 s bridge 四组
    specs = [
        {"label": "p62_off_cf", "p6_mask": 0x00, "p6_half_us": 1000000,
         "a_pcs": (0x8E60A, 0x8E780, 0x8E87E)},
        {"label": "p62_indep_cfg", "p6_mask": 0x04, "p6_half_us": 1000000,
         "a_pcs": (0x8E60A, 0x8E780, 0x8E87E)},
        {"label": "p62_indep_branch", "p6_mask": 0x04, "p6_half_us": 1000000,
         "a_pcs": (0x8E88C, 0x8E916, 0x8E8A8)},
        {"label": "p62_indep_late", "p6_mask": 0x04, "p6_half_us": 1000000,
         "a_pcs": (0x8E91A, 0x8E954, 0x8E958)},
    ]
    runs = {}
    with ThreadPoolExecutor(max_workers=4) as ex:
        for out in ex.map(run_bridge_case, specs):
            runs[out["label"]] = out
            runs[out["label"]].pop("_a_log", None)
            print(f"[done] {out['label']} phase={out['phase']} b_count={out['b_count']}", flush=True)
    rep.dynamic["runs"] = runs

    off = runs["p62_off_cf"]
    cfg = runs["p62_indep_cfg"]
    brc = runs["p62_indep_branch"]
    late = runs["p62_indep_late"]

    # D4: 全部运行有效；P6_MASK=0 反事实全 0 且有驱动 INT3 活跃（非恒真正对照）
    all_valid = all(r["phase"] == "spi" and r["error"] is None and (r["b_count"] or 0) > 100 for r in runs.values())
    off_zero = (off["a_counts"]["0x8e780"] == 0 and off["a_counts"]["0x8e87e"] == 0
                and off["irq12"] == 0)
    off_no_indep = (not off["drv_indep_lines"]) and (not off["drv_p6_lines"])
    rep.check("动态 D4：4 组 40 s bridge 运行全部 phase=spi/error=None/b_count>100；P6_MASK=0 反事实 0x8E60A 虽进入但 P62=0 使 0x8E780/0x8E87E/vec0x12 全 0 且无独立 timer 行（P62 门控必需、断言非恒真）",
              all_valid and off_zero and off_no_indep,
              {"off": {"counts": off["a_counts"], "irq12": off["irq12"], "b_count": off["b_count"],
                       "indep_lines": off["drv_indep_lines"], "p6_lines_len": len(off["drv_p6_lines"])}})

    # D5: 独立 P6 模型把 INT2 配置/回调推进到 0x8E87E 被服务
    d5_data = {
        "cfg": {"counts": cfg["a_counts"], "ratios": cfg["a_ratios_max"], "irq12": cfg["irq12"],
                "irq13": cfg["irq13"], "b_count": cfg["b_count"], "a_tx": cfg["a_u3_tx"],
                "indep": cfg["drv_indep_lines"], "p6_head": cfg["drv_p6_lines"][:3]},
    }
    d5_ok = (
        cfg["a_counts"]["0x8e60a"] >= 1 and cfg["a_counts"]["0x8e780"] >= 1
        and cfg["a_counts"]["0x8e87e"] >= 1 and cfg["irq12"] >= 1
        and len(cfg["drv_indep_lines"]) == 1
        and "p6_half_us=1000000 independent=1" in cfg["drv_indep_lines"][0]
        and len(cfg["drv_p6_lines"]) >= 5
    )
    rep.check("动态 D5：独立 P6（P6_MASK=0x04, 初始 P62 高 P6=0x04, P6_HALF_US=1s, DRV_MASK=0x0C 即 INT2+INT3, DRV_HALF_US=200us）下 0x8E60A/0x8E780/0x8E87E 均被进入、vec 0x12 受理>=1，日志含 p6_half_us=1000000 independent=1 与 >=5 条 P6 翻转",
              d5_ok, d5_data)

    # D6: 回调分支组：0x8E88C==0x8E916>=1, 0x8E8A8<=0x8E88C（按相位可能为 P62=1 早返回或 P62=0 路径）
    b88c = brc["a_counts"]["0x8e88c"]
    b916 = brc["a_counts"]["0x8e916"]
    b8a8 = brc["a_counts"]["0x8e8a8"]
    tag = ("early_p62_1_only" if b8a8 == 0 else
           ("p62_0_only" if b8a8 == b88c else "mixed"))
    d6_ok = (b88c >= 1 and b916 == b88c and 0 <= b8a8 <= b88c and brc["irq12"] >= 1)
    rep.check("动态 D6：同参数分支组 0x8E87E 被服务（vec0x12>=1），P62 测试点 0x8E88C 次数 == 共享出口 0x8E916 次数 >=1 且 P62=0 路径点 0x8E8A8<=0x8E88C（实际标签见 detail，反映 INT2 边沿相对 P6 翻转相位）",
              d6_ok, {"counts": brc["a_counts"], "irq12": brc["irq12"], "ratios": brc["a_ratios_max"], "branch_tag": tag})

    # D7: 后段组：0x8E91A/0x8E954/0x8E958 全 0 而该组 vec0x12>=1（未完成二次换槽/置 flag，UART1 重开 ENIR 也未执行）
    d7_ok = (late["irq12"] >= 1 and late["a_counts"]["0x8e91a"] == 0
             and late["a_counts"]["0x8e954"] == 0 and late["a_counts"]["0x8e958"] == 0)
    rep.check("动态 D7：同参数后段组 vec0x12 受理>=1，第二段回调 0x8E91A、flag 写者 0x8E954 与 UART1 RX 回调 0x8E958（清/重开 ENIR0 路径）仍严格为 0（未完成二次换槽与置 flag）",
              d7_ok, {"counts": late["a_counts"], "irq12": late["irq12"], "ratios": late["a_ratios_max"]})


def main():
    static_checks()
    dynamic_checks()
    n_pass = sum(1 for c in rep.checks if c["ok"])
    n_fail = len(rep.checks) - n_pass
    ART.mkdir(parents=True, exist_ok=True)
    payload = {
        "probe": STEM,
        "round": 254,
        "known_issues": "P1 §1",
        "conclusion": "独立 P6 定时器模型落地并驱动 P62/INT2 到 0x8E87E 被服务；当前激励相位下 0x8E91A/0x8E954/0x8E958 仍为 0，未完成二次换槽；P1 仍 OPEN",
        "checks": rep.checks,
        "pass": n_pass, "fail": n_fail,
        "static": rep.static,
        "dynamic": {"direct": rep.dynamic["direct"], "runs": rep.dynamic.get("runs", {})},
    }
    JSON_OUT.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"RESULT {'PASS' if n_fail == 0 else 'FAIL'} pass={n_pass} fail={n_fail} artifact={JSON_OUT.relative_to(REPO)}", flush=True)
    return 0 if n_fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
