#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r256_uart1_rie_nonfifo_rx_and_int2_handshake.py — Round 256 (P1 §1).

子缺口：R254/R255 定位的 INT2 两阶段回调（0x8E87E -> 0x8E91A）与 writer A
（0x8E954 sys_set_flg(7,0x2000)）为何在既有模型下不可达，以及打通 writer A 后
Task 4 的 0x8EB7A writer B 返回与 0x9DAAA 批调度器是否推进。

闭环结论（静态闭包 + 同运行 reglog/stw + 双因子消融 + 外部字节反事实）：
1. 固件协议状态机（纯静态精确解码）：
   - 0x8E6FE 装槽 [0x3F074]=0x8E958、清零 RX 字节计数 [0x3F7C7]，配置 UART1 寄存器但不写
     FCR0(0x8F) 开 FIFO 使能（由调用方/上一状态留下的 FCR0 或后续 0x8EBA0 决定）；0x8E780 配
     ELVR0(0x43) bits[5:4]=0x30（INT2 下降沿），装槽 [0x3F024]=0x8E87E 并置 ENIR0(0x41) bit2。
   - 0x8E87E 仅在进入时 P62(PDR6 bit2)=0 才执行主体：清 ENIR0 bit2、置 SCR.RIE(0x82 bit4=0x10)
     并向 UART1 TDR 发一字节；只有当 [0x3F7C7] == [0x3F7C8]-1（0x8E8C4 bne 不跳）时才把
     ELVR0 切为 (x&0xCF)|0x20 = 0x20（INT2 上升沿）并把槽 [0x3F024] 换成 0x8E91A（0x8E8F4/0x8E8FC）。
   - 此后每次 UART1 RX 若走 0x8E958 非 ORE 分支（0x8E992 入口），读 RDR、递增 [0x3F7C7]、重装
     D592 定时器，并在 0x8E9C6 执行 ENIR0 |= 4 —— 全簇唯一「只重开 ENIR0 bit2 而不覆写槽
     [0x3F024] 或 ELVR0」的指令（另一处 ENIR0 |= 4 在 0x8E7BA，属于 0x8E780 会重装 0x8E87E 槽）。
   - 下一次 INT2 上升沿落到槽 0x8E91A，0x8E91A 在 0x8E924 要求 P62=1 才清双槽并执行 0x8E954
     set_flg(7,0x2000)（0x2000 ⊂ 0x8E60A 在 0x8E670 等待的 flag7 掩码 0xE000）。

2. 既有模型的两层缺口（均由严格默认关、显式开关模型补齐，默认路径零改动）：
   (a) UART1 非 FIFO SCR.RIE 接收路径缺失：QEMU 的 UART1(reg_size=16) 原先只在 FCR0.FE 或
       fifo_fbyte 阈值满足时请求 vec 0x23，从不维护 SSR.RDRF，读 RDR 也不清 rx_pending_irq，
       完全不看 SCR.RIE。但固件在 0x8E6FE/0x8E87E/0x8E958 路径刻意用非 FIFO SCR.RIE 收流。
       本轮新增默认关 D300_A_UART_RIE_RX=1（d300_uart_scr.c 纯函数 d300_uart_rie_rx_irq /
       d300_uart_rie_rx_ssr_rdrf + nikon_d300.c 接线）：仅当选中 RX FIFO 的 FE 位为 0（按
       FCR1:FSEL 选择）时按 Table 24-12 的 RIE && (RDRF|PE|FRE|ORE) 请求 vec 0x23、维护 SSR.RDRF
       并在读 RDR 后清 rx_pending_irq；FIFO 使能时该分支恒 false，沿用原 FIFO 路径。
   (b) 相位失锁与 200 µs D592 窗口约束：自由方波下 INT2 半周期若 >=200 µs（如 R254 的 200 µs、
       R253 的 1000 µs），D592 超时回调 0x8E9CA 总在 INT2 下降沿到来前把 ENIR0 bit2 清 0；
       即便把半周期降到 10–40 µs，自由 P62 与 INT2 相位抽签仍使 writer A 命中率仅约 10–20%。
       本轮新增默认关 D300_A_EXTINT_HS=1 因果握手引脚响应器（d300_extint.c）：空闲保持
       P62=1、INT2=1，监测设备自身 ENIR0 bit2 的 0->1 写，在虚拟时钟 +10/+20 µs 两步经
       d300_extint_set_int_pins/ext_pins6 驱动引脚——mode 3 给 P62=0 下 INT2 下降沿，mode 2
       给 P62=1 下 INT2 上升沿。不直调 fr_request_irq、不写客户机 RAM/槽/flag，所有中断仍由
       既有 EIRR0/ELVR0/ENIR0 门控自然产生。

3. 外部字节与负边界：UART1 RX 字节全部经桥接 UART1 socket 外部字节参数供给；双因子消融
   （仅 HS 无 RIE_RX，或仅 RIE_RX 无 HS）下 0x8E91A 与 0x8E954 严格全 0。打通后 writer B
   0xEB7A 返回与 0x9DAAA 批调度从个位数跃升至百次级，但 cmd 0x0E(0x9EBE0)/0x1F(0x89A26)
   与 Task 2(0x89632) 仍全 0——非自然打通，P1 仍 OPEN，不跑全量 gate_all.sh。

退出码：0 全 PASS；1 有 FAIL；2 环境缺失。
"""
import ctypes
import json
import os
import re
import subprocess
import sys
import tempfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = Path(os.path.dirname(os.path.dirname(HERE)))
sys.path.insert(0, os.path.join(REPO, "emu"))
sys.path.insert(0, HERE)
from fr_src_view import read_source  # Round 265 split-module source view

import fr_dis  # noqa: E402
import fr_emu  # noqa: E402
import probe_r253_extint_drv_pin_edges_and_task4_bitmap_starvation as r253  # noqa: E402

fr_dis.ANNOTATE = True

p147, r243 = r253.p147, r253.r243
QEMU, FWA, FWB = r253.QEMU, r253.FWA, r253.FWB

SCR_C = Path(REPO) / "qemu-fr" / "hw" / "fr" / "d300_uart_scr.c"
SCR_H = Path(REPO) / "qemu-fr" / "hw" / "fr" / "d300_uart_scr.h"
FCR_C = Path(REPO) / "qemu-fr" / "hw" / "fr" / "d300_uart_fcr.c"
EXT_C = Path(REPO) / "qemu-fr" / "hw" / "fr" / "d300_extint.c"
NIKON_C = Path(REPO) / "qemu-fr" / "hw" / "fr" / "nikon_d300.c"
ENV_ZH = Path(REPO) / "qemu-fr" / "docs" / "device-env-vars.md"
ENV_EN = Path(REPO) / "qemu-fr" / "docs" / "device-env-vars.en.md"

ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r256_uart1_rie_nonfifo_rx_and_int2_handshake"
JSON_OUT = ART / "r256_uart1_rie_nonfifo_rx_and_int2_handshake.json"

# 目标字节计数（0x3F7C7 期望值 = [0x3F7C8]-1）对应的合法 r0 集合
LEGAL_TARGETS = {11, 13, 32, 45, 47, 58}


class Rep:
    def __init__(self):
        self.checks = []
        self.static = {}
        self.dynamic = {}

    def check(self, name, ok, detail=None):
        ok = bool(ok)
        self.checks.append({"name": name, "ok": ok, "detail": detail})
        print("[%s] %s" % ("PASS" if ok else "FAIL", name), flush=True)


rep = Rep()


# ---------------------------------------------------------------------------
# 独立参考函数（与 C 纯函数分开实现）
# ---------------------------------------------------------------------------

def extint_triggers_ref(mode, prev, cur):
    if mode == 0:
        return cur == 0
    if mode == 1:
        return cur != 0
    if mode == 2:
        return prev == 0 and cur != 0
    return prev != 0 and cur == 0


def elvr_mode_ref(elvr, ch):
    return (elvr >> (2 * ch)) & 3


def rie_rx_irq_ref(fcr0, fcr1, scr, ssr, mon):
    fe_mask = 1 if (fcr1 % 2 == 1) else 2
    if mon == 0:
        return 0
    if fcr0 & fe_mask:
        return 0
    return 1 if ((scr & 0x10) != 0 and (ssr & 0x3C) != 0) else 0


def ssr_rdrf_ref(ssr, cnt, mon):
    if mon == 0:
        return ssr & 0xFF
    if cnt > 0:
        return (ssr | 0x04) & 0xFF
    return ssr & 0xFB & 0xFF


def expected_rx_cnt(mode):
    # 对应 0x8E16E 各 mode 分支写入 [0x3F7C8] 的立即数减 1（0x8E87E 用 [0x3F7C8]-1）
    lengths = {1: 0x30, 2: 0x0E, 3: 0x21, 4: 0x2E, 5: 0x0C, 6: 0x3B}
    return lengths[mode] - 1 if mode in lengths else None


# ---------------------------------------------------------------------------
# 反汇编辅助
# ---------------------------------------------------------------------------

def _disasm_map(buf, base, lo, hi):
    out = {}
    for line in fr_dis.disasm_addr(buf, lo, hi, base):
        parts = line.split(None, 2)
        if len(parts) >= 3:
            out[int(parts[0], 16)] = parts[2]
    return out


def _has(d, pc, *needles):
    t = d.get(pc, "").lower()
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
    raise RuntimeError("unterminated function body")


def _call_closure(rom, base, targets):
    tbl = fr_emu.TABLE
    direct = {t: [] for t in targets}
    ldi = {t: [] for t in targets}
    for off in range(0, min(len(rom) - 8, 0x80000), 2):
        dec = tbl.decode(rom, off)
        if dec is None:
            continue
        mnem = dec[0]
        if mnem not in ("call", "call:d") and not mnem.startswith("ldi"):
            continue
        line, _ = fr_dis.line(rom, off, base)
        body = line.split(None, 2)[2] if len(line.split(None, 2)) >= 3 else ""
        if mnem in ("call", "call:d"):
            m = re.search(r"-> 0x0*([0-9A-Fa-f]+)", body)
            if m:
                t = int(m.group(1), 16)
                if t in direct:
                    direct[t].append("0x%X" % (off + base))
        else:
            m = re.search(r"#0x([0-9A-Fa-f]+),", body)
            if m:
                t = int(m.group(1), 16)
                if t in ldi:
                    ldi[t].append("0x%X" % (off + base))
    return direct, ldi


# ---------------------------------------------------------------------------
# 静态 S1–S5
# ---------------------------------------------------------------------------

def static_checks():
    rom = Path(FWA).read_bytes()
    base = 0x80000

    d_e6fe = _disasm_map(rom, base, 0x8E6FE, 0x8E780)
    d_cb = _disasm_map(rom, base, 0x8E958, 0x8E9CA)
    d_60a = _disasm_map(rom, base, 0x8E60A, 0x8E6C4)
    d_arm = _disasm_map(rom, base, 0x8E780, 0x8E7C0)
    d_s1 = _disasm_map(rom, base, 0x8E87E, 0x8E91A)
    d_s2 = _disasm_map(rom, base, 0x8E91A, 0x8E958)
    d_len = _disasm_map(rom, base, 0x8E1BC, 0x8E260)

    # S1: 0x8E6FE 槽安装/计数清零/不写 FCR0 + 0x8E958 两分支与目标长度表
    fcr_imms_in_6fe = [
        pc for pc, t in d_e6fe.items()
        if re.search(r"#0x(8F|8E)\b", t, re.I)
    ]
    len_imm_ok = (
        _has(d_len, 0x8E1C2, "#0x30, r0") and _has(d_len, 0x8E1C4, "stb")
        and _has(d_len, 0x8E1DA, "#0xE, r0") and _has(d_len, 0x8E1DC, "stb")
        and _has(d_len, 0x8E1EA, "#0x21, r0") and _has(d_len, 0x8E1EC, "stb")
        and _has(d_len, 0x8E202, "#0x2E, r0") and _has(d_len, 0x8E204, "stb")
        and _has(d_len, 0x8E216, "#0xC, r0") and _has(d_len, 0x8E218, "stb")
        and _has(d_len, 0x8E228, "#0x3B, r0") and _has(d_len, 0x8E22A, "stb")
    )
    exp_cnt_map = {m: expected_rx_cnt(m) for m in range(1, 7)}
    s1 = {
        "slot074_install_8e958": _has(d_e6fe, 0x8E768, "#0x8E958") and _has(d_e6fe, 0x8E76C, "#0x3F074") and _has(d_e6fe, 0x8E770, "st"),
        "counter_reset_8e77e": _has(d_e6fe, 0x8E778, "#0x3F7C7") and _has(d_e6fe, 0x8E77E, "stb") and "ret:d" in d_e6fe.get(0x8E77C, ""),
        "no_fcr_imm_in_6fe": fcr_imms_in_6fe == [],
        "cb_ore_gate_0x80_bit3": _has(d_cb, 0x8E978, "btstl", "#0x8, r6") and _has(d_cb, 0x8E97A, "beq") and "0x08e992" in d_cb.get(0x8E97A, "").lower(),
        "cb_ore_branch_sets_8000": _has(d_cb, 0x8E984, "#0x8000, r5") and _has(d_cb, 0x8E988, "#0xD0, r12") and _has(d_cb, 0x8E98C, "int"),
        "cb_nonore_reads_rdr_and_counts": _has(d_cb, 0x8E992, "#0x6, r13") and _has(d_cb, 0x8E994, "lduh") and _has(d_cb, 0x8E9A4, "stb"),
        "cb_nonore_reopens_enir_bit2": _has(d_cb, 0x8E9C2, "#0x41, r0") and _has(d_cb, 0x8E9C6, "borl", "#0x4"),
        "target_length_imm_table_and_expected": len_imm_ok and exp_cnt_map == {1: 47, 2: 13, 3: 32, 4: 45, 5: 11, 6: 58},
    }
    rep.static["s1_items"] = s1
    rep.check(
        "静态 S1：0x8E6FE 装槽 0x3F074=0x8E958/清零计数 0x3F7C7/全函数无 FCR 立即数写，0x8E958 按 SSR.ORE 分流（ORE 支置 flag7 0x8000 早退，非 ORE 支读 RDR/计数并于 0x8E9C6 置 ENIR0|=4），及 6 种 mode 目标长度立即数表精确匹配",
        all(s1.values()),
        s1,
    )

    # S2: 阶段状态机静态序列 + ELVR0 沿模式纯逻辑对照
    mode_falling = elvr_mode_ref(0x30, 2)
    after_elvr = (0x30 & 0xCF) | 0x20
    mode_rising = elvr_mode_ref(after_elvr, 2)
    trig_truth = (
        extint_triggers_ref(mode_falling, 1, 0) is True
        and extint_triggers_ref(mode_falling, 0, 1) is False
        and extint_triggers_ref(mode_rising, 0, 1) is True
        and extint_triggers_ref(mode_rising, 1, 0) is False
        and after_elvr == 0x20
    )
    s2 = {
        "60a_p62_arm_calls_and_wai_e000": _has(d_60a, 0x8E646, "btstl", "#0x4") and _has(d_60a, 0x8E648, "beq")
        and _has(d_60a, 0x8E64C, "call") and _has(d_60a, 0x8E64E, "call")
        and _has(d_60a, 0x8E666, "#0xE000") and _has(d_60a, 0x8E66C, "#0xD2") and _has(d_60a, 0x8E670, "int", "#0x40"),
        "780_elvr30_slot87e_enir4": _has(d_arm, 0x8E79C, "#0x43, r0") and _has(d_arm, 0x8E7A0, "borh", "#0x3")
        and _has(d_arm, 0x8E7B0, "#0x8E87E") and _has(d_arm, 0x8E7B8, "st") and _has(d_arm, 0x8E7BA, "borl", "#0x4"),
        "s1_p62_0_gate_and_enir_clear": _has(d_s1, 0x8E890, "btstl", "#0x4") and _has(d_s1, 0x8E892, "bne") and _has(d_s1, 0x8E8A8, "bandl", "#0xB"),
        "s1_count_cmp_bne_and_slot8e91a": _has(d_s1, 0x8E8C2, "cmp", "r1, r0") and _has(d_s1, 0x8E8C4, "bne")
        and _has(d_s1, 0x8E8F4, "#0x8E91A") and _has(d_s1, 0x8E8FC, "st"),
        "s1_elvr_to_0x20_tx_and_rie": _has(d_s1, 0x8E8E0, "#0xCF, r2") and _has(d_s1, 0x8E8E6, "#0x20, r2")
        and _has(d_s1, 0x8E90A, "sth") and _has(d_s1, 0x8E914, "borh", "#0x1"),
        "s2_p62_1_gate_clear_slots_set_2000": _has(d_s2, 0x8E922, "btstl", "#0x4") and _has(d_s2, 0x8E924, "beq")
        and _has(d_s2, 0x8E93E, "#0x3F024") and _has(d_s2, 0x8E944, "#0x3F074")
        and _has(d_s2, 0x8E94A, "r4") and _has(d_s2, 0x8E94C, "#0x2000, r5")
        and _has(d_s2, 0x8E950, "#0xD0, r12") and _has(d_s2, 0x8E954, "int", "#0x40"),
        "elvr_polarity_transition_truth": trig_truth and mode_falling == 3 and mode_rising == 2,
    }
    rep.static["s2_items"] = s2
    rep.check(
        "静态 S2：0x8E60A→0x8E780→0x8E87E→0x8E91A 四相门控与槽切换指令锚点全中，且 ELVR0 0x30(mode 3 下降沿)→0x20(mode 2 上升沿) 极性迁移与触发真值表一致",
        all(s2.values()),
        s2,
    )

    # S3: 全半字 InsnTable 调用/引用闭包 + 簇内 ENIR0 |= 4 写点集合
    direct, ldi = _call_closure(rom, base, (0x8E91A, 0x8E958))
    d_cluster = _disasm_map(rom, base, 0x8E600, 0x8EA00)
    borl4_in_cluster = []
    reg_val = {}
    for pc in sorted(d_cluster):
        body = d_cluster[pc]
        m_ldi = re.search(r"ldi:\d+\s+#0x([0-9A-Fa-f]+), (r\d+)", body)
        if m_ldi:
            reg_val[m_ldi.group(2)] = int(m_ldi.group(1), 16)
        elif "borl" in body and "#0x4," in body:
            m_r = re.search(r"#0x4, (r\d+)", body)
            if m_r and reg_val.get(m_r.group(1)) == 0x41:
                borl4_in_cluster.append("0x%X" % pc)
        else:
            # 仅普通寄存器写指令使目的寄存器值失效；band/bor/btst 为内存 RMW 不改地址寄存器本身
            mnem = body.split()[0].replace(":d", "")
            m_dst = re.search(r", (r\d+)$", body)
            if m_dst and mnem in ("mov", "add", "add2", "sub", "ld", "ldub", "lduh", "and", "or", "xor", "extub", "extsb"):
                reg_val.pop(m_dst.group(1), None)
    s3 = {
        "8e91a_zero_direct_unique_ldi_8e8f4": direct[0x8E91A] == [] and ldi[0x8E91A] == ["0x8E8F4"],
        "8e958_zero_direct_unique_ldi_8e768": direct[0x8E958] == [] and ldi[0x8E958] == ["0x8E768"],
        "cluster_borl_enir_bit2_exact_two_pcs": borl4_in_cluster == ["0x8E7BA", "0x8E9C6"],
    }
    # 0x8E958 非 ORE 支 0x8E992..0x8E9C8 内无任何对槽 0x3F024 的立即数引用
    refs_slot024_in_cb_nonore = [
        hex(pc) for pc in range(0x8E992, 0x8E9C9, 2)
        if "3F024" in d_cb.get(pc, "").upper()
    ]
    s3["only_8e9c6_reopens_without_slot_write"] = (refs_slot024_in_cb_nonore == [])
    rep.static["s3_closure"] = {"direct": direct, "ldi": ldi, "borl4_in_cluster": borl4_in_cluster}
    rep.static["s3_items"] = s3
    rep.check(
        "静态 S3：0x8E91A 与 0x8E958 全 ROM 零直接调用、各只有唯一 ldi 引用（0x8E8F4 与 0x8E768）；簇 0x8E600..0x8EA00 内 borl #0x4 置位 ENIR0 恰在 0x8E7BA 与 0x8E9C6，其中 0x8E958 非 ORE 支不引用槽 0x3F024",
        all(s3.values()),
        s3,
    )

    # S4: 模型源码锚点与默认关契约 + 双语 env 登记
    nc = read_source(NIKON_C, encoding="utf-8")
    sc = SCR_C.read_text(encoding="utf-8")
    ex = read_source(EXT_C, encoding="utf-8")
    zh = ENV_ZH.read_text(encoding="utf-8")
    en = ENV_EN.read_text(encoding="utf-8")
    body_irq = _c_func_body(sc, "bool d300_uart_rie_rx_irq(")
    body_ssr = _c_func_body(sc, "uint8_t d300_uart_rie_rx_ssr_rdrf(")
    body_hson = _c_func_body(ex, "static void d300_extint_hs_on_enir(")
    body_hstick = _c_func_body(ex, "static void d300_extint_hs_tick_cb(")
    s4 = {
        "scr_c_pure_funcs_present": "d300_uart_fcr_rx_enabled(fcr0, fcr1)" in body_irq and "d300_uart_scr_rx_irq(scr, ssr)" in body_irq and "if (!model_on" in body_irq and "remaining_cnt > 0" in body_ssr,
        "scr_h_decls_and_env_doc_tokens": "d300_uart_rie_rx_irq" in SCR_H.read_text(encoding="utf-8") and all(k in zh and k in en for k in ("D300_A_UART_RIE_RX", "D300_A_UART_RIE_RX_SELFTEST", "D300_A_EXTINT_HS")),
        "nikon_default_off_uart1_only": 'u->rie_rx = d300_env_on("D300_A_UART_RIE_RX") && reg_size >= 16;' in nc and "u->rx_pending_irq = 0;" in _c_func_body(nc, "static uint64_t d300_a_uart_read(") and "(rie non-fifo cnt=%d" in nc,
        "ext_c_hs_default_off_and_no_direct_irq_or_ram": 's->hs_on = d300_env_on("D300_A_EXTINT_HS");' in ex and "fr_request_irq" not in body_hstick and "cpu_physical_memory_write" not in body_hstick and "fr_request_irq" not in body_hson,
        "ext_c_hs_enir0_hook_and_reset_timer_del": "d300_extint_hs_on_enir(s, prev_enir, s->enir0);" in ex and "timer_del(s->hs_timer);" in ex,
        "hs_10us_steps_and_mode2_mode3_polarity": "10000ULL" in body_hstick and "0x04u" in body_hson,
    }
    rep.static["s4_items"] = s4
    rep.check(
        "静态 S4：新增 D300_A_UART_RIE_RX(_SELFTEST) 与 D300_A_EXTINT_HS 三个默认关模型开关源码接线、UART1 限定、非 FIFO FE 门控与无双侧文档遗漏全部核验通过；HS 定时器不直调 fr_request_irq 也不写物理 RAM",
        all(s4.values()),
        s4,
    )

    # S5: host gcc -Wall -Werror 编译真实 C 纯函数，与 Python 参考实现大样本交叉测试
    c_cross = run_host_c_cross_check()
    rep.static["c_cross"] = c_cross
    rep.check(
        "静态 S5：真实编译的 d300_uart_rie_rx_irq（163,840 向量）与 d300_uart_rie_rx_ssr_rdrf（2,560 向量）与独立 Python 参考 0 失配，且 model_on=0 真例为 0、model_on=1 真例非空（非恒真）",
        c_cross["compiled"] and c_cross["irq_vectors"] == 163840 and c_cross["irq_mismatch"] == 0
        and c_cross["ssr_vectors"] == 2560 and c_cross["ssr_mismatch"] == 0
        and c_cross["mon0_true"] == 0 and c_cross["mon1_true"] > 0,
        c_cross,
    )


def run_host_c_cross_check():
    out = {"compiled": False}
    with tempfile.TemporaryDirectory(prefix="r256_rie_pure_") as td:
        shdir = Path(td) / "shim" / "qemu"
        shdir.mkdir(parents=True)
        (shdir / "osdep.h").write_text(
            "#pragma once\n#include <stdint.h>\n#include <stdbool.h>\n#include <stddef.h>\n#include <stdio.h>\n#include <string.h>\n"
            "#define ARRAY_SIZE(x) (sizeof(x)/sizeof((x)[0]))\n",
            encoding="utf-8",
        )
        (shdir / "log.h").write_text(
            "#pragma once\n#define LOG_UNIMP 1\nstatic inline void qemu_log_mask(int m, const char *fmt, ...) { (void)m; (void)fmt; }\n",
            encoding="utf-8",
        )
        so = str(Path(td) / "libscr.so")
        cmd = [
            "gcc", "-std=gnu11", "-O2", "-Wall", "-Werror", "-shared", "-fPIC",
            "-I" + str(Path(td) / "shim"),
            "-I" + str(SCR_C.parent),
            str(SCR_C), str(FCR_C), "-o", so,
        ]
        subprocess.run(cmd, check=True)
        lib = ctypes.CDLL(so)
        lib.d300_uart_rie_rx_irq.argtypes = [ctypes.c_uint8] * 5
        lib.d300_uart_rie_rx_irq.restype = ctypes.c_bool
        lib.d300_uart_rie_rx_ssr_rdrf.argtypes = [ctypes.c_uint8, ctypes.c_int, ctypes.c_uint8]
        lib.d300_uart_rie_rx_ssr_rdrf.restype = ctypes.c_uint8

        bad_irq = 0
        tot_irq = 0
        mon0_true = 0
        mon1_true = 0
        for fcr0 in range(256):
            for fcr1 in (0x00, 0x01, 0x10, 0x05):
                for scr in (0x00, 0x10, 0x12, 0x13, 0x90, 0x93, 0x02, 0xFF):
                    for ssr in (0x00, 0x02, 0x04, 0x07, 0x08, 0x10, 0x20, 0x3C, 0x80, 0xFF):
                        for mon in (0, 1):
                            a = int(lib.d300_uart_rie_rx_irq(fcr0, fcr1, scr, ssr, mon))
                            b = rie_rx_irq_ref(fcr0, fcr1, scr, ssr, mon)
                            tot_irq += 1
                            if a != b:
                                bad_irq += 1
                            if a and mon == 1:
                                mon1_true += 1
                            if a and mon == 0:
                                mon0_true += 1
        tot_s = 0
        bad_s = 0
        for ssr in range(256):
            for cnt in (-1, 0, 1, 2, 63):
                for mon in (0, 1):
                    a = int(lib.d300_uart_rie_rx_ssr_rdrf(ssr, cnt, mon))
                    b = ssr_rdrf_ref(ssr, cnt, mon)
                    tot_s += 1
                    if a != b:
                        bad_s += 1
        out.update({
            "compiled": True, "irq_vectors": tot_irq, "irq_mismatch": bad_irq,
            "ssr_vectors": tot_s, "ssr_mismatch": bad_s,
            "mon0_true": mon0_true, "mon1_true": mon1_true,
        })
    return out


# ---------------------------------------------------------------------------
# 动态运行：直接 QEMU 自检 + 桥接双机 40 s 矩阵
# ---------------------------------------------------------------------------

def run_direct_qemu(label, env_extra, secs=4):
    log = tempfile.NamedTemporaryFile(prefix="r256_%s_" % label, suffix=".log", delete=False)
    log.close()
    lp = log.name
    try:
        env = os.environ.copy()
        for k in ("D300_A_UART_RIE_RX", "D300_A_UART_RIE_RX_SELFTEST",
                  "D300_A_EXTINT_HS", "D300_A_EXTINT", "D300_A_EXTINT_SELFTEST"):
            env.pop(k, None)
        env.update(env_extra)
        p = subprocess.Popen(
            [QEMU, "-M", "d300-a", "-bios", FWA, "-display", "none",
             "-serial", "none", "-D", lp, "-d", "unimp"],
            env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        try:
            p.wait(timeout=secs)
        except subprocess.TimeoutExpired:
            p.terminate()
            try:
                p.wait(timeout=3)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait(timeout=3)
        lines = Path(lp).read_text(encoding="utf-8", errors="replace").splitlines()
        return {
            "rierx_test_lines": sum(1 for l in lines if "FR-UART-RIERX-TEST:" in l),
            "rierx_pass_lines": sum(1 for l in lines if re.search(r"FR-UART-RIERX-TEST: .* PASS$", l)),
            "rie_nonfifo_raises": sum(1 for l in lines if "(rie non-fifo" in l),
            "hs_start_lines": sum(1 for l in lines if "FR-EXTINT-HS: start" in l),
            "hs_pin_lines": sum(1 for l in lines if "FR-EXTINT-HS: step=" in l),
            "ext_test_result_lines": [l for l in lines if "FR-EXTINT-TEST: RESULT" in l],
            "scr_test_lines": sum(1 for l in lines if "FR-UART-SCR-TEST:" in l),
            "scr_pass_lines": sum(1 for l in lines if re.search(r"FR-UART-SCR-TEST: .* PASS$", l)),
        }
    finally:
        try:
            os.unlink(lp)
        except OSError:
            pass


def clean_globals(pcs, max_log=500000):
    ag = r253.p208._clean_globals(pcs[0])
    for i, pc in enumerate(pcs):
        key = "fr-cpu.reglog-on-pc" + ("" if i == 0 else str(i + 1))
        ag += ["-global", "%s=0x%X" % (key, pc)]
    ag += ["-global", "fr-cpu.reglog-max=%d" % max_log]
    return ag


BRIDGE_JOBS = []
def _add_group(prefix, hs, rie, latch, lp, ls, lper, pcs, n, burst=1):
    for i in range(n):
        BRIDGE_JOBS.append({
            "label": "%s_r%d" % (prefix, i), "hs": hs, "rie": rie, "latch": latch,
            "lp": lp, "ls": ls, "lper": lper, "pcs": pcs, "burst": burst,
        })


# 完全匹配的桥接外部 UART1 字节参数；固定 INT3 DRV（不碰 INT2/P62）并关闭两个 vec 0x13 替身
V2 = (500, 1.0, 0.02)   # (late_pairs, start_s, period_s)
V3 = (200, 2.0, 0.2)

# B4：连续外部字节流（burst=4）+ 组 A 采样 PC，writer A 高复现配置（负对照同 burst 同 PC）
B4 = (400, 1.2, 0.05)
_add_group("cf_rie0_A", 1, 0, 1, *B4, (0x8E91A, 0x8E954, 0x8C5EC), 2, burst=4)
_add_group("cf_rie0_H2", 1, 0, 1, *B4, (0x8E992, 0x8E8C4, 0x8E8F4), 1, burst=4)
_add_group("cf_rie0_E", 1, 0, 1, *V3, (0x8E954, 0x8EB7C, 0x9DAAA), 2)
_add_group("cf_hs0_A", 0, 1, 1, *V2, (0x8E91A, 0x8E954, 0x8E8F4), 2)
_add_group("cf_latch0", 1, 1, 0, *V3, (0x8E954, 0x9EBE0, 0x89A26), 1)
_add_group("act_A", 1, 1, 1, *B4, (0x8E91A, 0x8E954, 0x8C5EC), 5, burst=4)
_add_group("act_B", 1, 1, 1, *V2, (0x8E992, 0x8E8C4, 0x8E8F4), 3)
_add_group("act_E", 1, 1, 1, *V3, (0x8E954, 0x8EB7C, 0x9DAAA), 4)
_add_group("act_Z", 1, 1, 1, *V3, (0x9EBE0, 0x89A26, 0x89632), 3)


def run_bridge_job(spec):
    pcs = spec["pcs"]
    wb = dict(p147.ZERO_W_B)
    wb.pop("D300_TIMER_TICK", None)
    wb.pop("D300_CF", None)
    wb["D300_B_TICK48"] = "1"

    wa = dict(p147.ZERO_W_A)
    wa.update({
        "D300_A_D582": "1", "D300_A_DMA208": "1", "D300_A_DMA208_DELAY_US": "20000",
        "D300_A_FRT_BE": "1", "D300_A_FRT_BE_LOG": "1", "D300_A_FRT_BE_PERIOD_US": "1000",
        "D300_A_SER560": "1", "D300_A_SER560_LOG": "1", "D300_A_SER560_DELAY_US": "200",
        "D300_A_EXTINT": "1",
        # INT3-only 方波保持 UART3 链路活性，不触碰 INT2/P62；INT2 初值 1
        "D300_A_EXTINT_DRV": "1", "D300_A_EXTINT_DRV_MASK": "0x08",
        "D300_A_EXTINT_DRV_HALF_US": "1000", "D300_A_EXTINT_INT": "0x04",
        "D300_A_UART3_TX_IRQ": "0", "D300_A_TICK2": "0", "D300_TIMER2_MAX": "0",
    })
    if spec["latch"]:
        wa["D300_A_FRT_BE_LATCH"] = "1"
    if spec["hs"]:
        wa["D300_A_EXTINT_HS"] = "1"
    else:
        wa["D300_A_EXTINT_P6"] = "0x04"
    if spec["rie"]:
        wa["D300_A_UART_RIE_RX"] = "1"

    ag = clean_globals(pcs)
    br = r253.SpiDuplexBridge(
        QEMU, FWA, FWB, runtime_b=40.0,
        reg_pc="0x%X" % pcs[0], a_globals=ag, watch_a=wa, watch_b=wb,
        a_uart1_late_pairs=spec["lp"], a_uart1_late_start_s=spec["ls"],
        a_uart1_late_period_s=spec["lper"], a_uart1_late_burst=spec.get("burst", 1),
    )
    r = br.run(label=spec["label"])
    la = Path(r["a_log"]).read_text(encoding="utf-8", errors="replace").splitlines()
    per_a = {p: [] for p in pcs}
    for l in la:
        m = r243.p124.REG_RE.search(l)
        if m and int(m.group(1), 16) in per_a:
            kv = {int(k): int(v, 16) for k, v in r243.p124.REG_KV.findall(m.group(3))}
            per_a[int(m.group(1), 16)].append((int(m.group(5)), int(m.group(2), 16), kv))
    amax = max([int(m.group(1)) for l in la for m in
                [re.search(r"受理中断 vec=0x2[bB].*?steps=(\d+)", l)] if m] or [1])

    s954 = [s for s, _, _ in per_a.get(0x8E954, [])]
    out = {
        "label": spec["label"],
        "hs": spec["hs"], "rie": spec["rie"], "latch": spec["latch"],
        "lp": spec["lp"], "ls": spec["ls"], "lper": spec["lper"], "burst": spec.get("burst", 1),
        "phase": r.get("phase"), "error": r.get("error"), "b_count": r.get("b_count"),
        "amax": amax,
        "v12": sum(1 for l in la if "受理中断 vec=0x12 " in l),
        "v23": sum(1 for l in la if "受理中断 vec=0x23 " in l),
        "rie_raises": sum(1 for l in la if "(rie non-fifo" in l),
        "rx80": sum(1 for l in la if "FR-A-UART[0x00080]: rx 0x" in l),
        "counts": {hex(k): len(v) for k, v in per_a.items()},
        "last_ratios": {hex(k): (round(v[-1][0] / amax, 5) if v else None) for k, v in per_a.items()},
        "first_954_ratio": round(s954[0] / amax, 5) if s954 else None,
        "bad_954_args": sum(
            1 for _, ps, kv in per_a.get(0x8E954, [])
            if not (kv.get(4) == 7 and kv.get(5) == 0x2000 and kv.get(12) == 0xFFFFFFD0
                    and ((ps >> 16) & 0x1F) == 0x1A)),
    }
    if 0x8E8C4 in per_a:
        pairs = [(kv.get(0, 0), kv.get(1, 0)) for _, _, kv in per_a[0x8E8C4]]
        out["cmp_pairs_head"] = pairs[:16]
        out["cmp_match"] = sum(1 for a, b in pairs if a == b)
        out["cmp_targets_seen"] = sorted(set(a for a, _ in pairs))
    if 0x8C5EC in per_a and s954:
        out["c5_after_954"] = sum(1 for s, _, _ in per_a[0x8C5EC] if s > s954[0])
    if 0x8EB7C in per_a and s954:
        out["eb_after_954"] = sum(1 for s, _, _ in per_a[0x8EB7C] if s > s954[0])
        out["daaa_after_954"] = sum(1 for s, _, _ in per_a[0x9DAAA] if s > s954[0])
    return spec["label"], out


def dynamic_data():
    direct_specs = [
        ("selftest_rie", {"D300_A_UART_RIE_RX_SELFTEST": "1"}),
        ("selftest_rie_with_model_on", {"D300_A_UART_RIE_RX": "1", "D300_A_UART_RIE_RX_SELFTEST": "1"}),
        ("default_off", {}),
        ("model_on_no_selftest", {"D300_A_UART_RIE_RX": "1"}),
        ("extint_default_selftest", {"D300_A_EXTINT": "1", "D300_A_EXTINT_SELFTEST": "1"}),
        ("extint_hs_selftest", {"D300_A_EXTINT": "1", "D300_A_EXTINT_SELFTEST": "1", "D300_A_EXTINT_HS": "1"}),
    ]
    direct = {}
    with ThreadPoolExecutor(max_workers=6) as ex:
        for (k, _), res in zip(direct_specs, ex.map(lambda sp: run_direct_qemu(sp[0], sp[1], 4), direct_specs)):
            direct[k] = res
    runs = {}
    with ThreadPoolExecutor(max_workers=6) as ex:
        for label, out in ex.map(run_bridge_job, BRIDGE_JOBS):
            runs[label] = out
    return direct, runs


def evaluate_dynamic(direct, runs):
    rep.dynamic["direct"] = direct
    rep.dynamic["runs"] = runs
    cnt = lambda r, pc: r.get("counts", {}).get(pc, 0)

    # D1: 新自检与默认关零行
    rep.check(
        "动态 D1：D300_A_UART_RIE_RX_SELFTEST=1 输出 14 条 FR-UART-RIERX-TEST 全 PASS（同时开 RIE_RX 亦全过），默认关与仅开模型不开自检均 0 自检行且默认关 0 行 rie non-fifo 日志",
        direct["selftest_rie"].get("rierx_test_lines") == 14
        and direct["selftest_rie"].get("rierx_pass_lines") == 14
        and direct["selftest_rie_with_model_on"].get("rierx_pass_lines") == 14
        and direct["default_off"].get("rierx_test_lines") == 0
        and direct["default_off"].get("rie_nonfifo_raises") == 0
        and direct["model_on_no_selftest"].get("rierx_test_lines") == 0,
        direct,
    )

    # D2: EXTINT 17 项自检在 HS=0/1 下均过，且 HS 行按开关有无
    ext_def_ok = any("total=17" in l and "fails=0" in l for l in direct["extint_default_selftest"].get("ext_test_result_lines", []))
    ext_hs_ok = any("total=17" in l and "fails=0" in l for l in direct["extint_hs_selftest"].get("ext_test_result_lines", []))
    rep.check(
        "动态 D2：既有 R251 EXTINT 17 项自检在 HS=0 与 HS=1 下均 total=17 fails=0；默认关无 FR-EXTINT-HS start 行而开 HS 有 1 行 start",
        ext_def_ok and ext_hs_ok
        and direct["extint_default_selftest"].get("hs_start_lines") == 0
        and direct["extint_hs_selftest"].get("hs_start_lines") == 1,
        {
            "ext_default_result": direct["extint_default_selftest"].get("ext_test_result_lines"),
            "ext_hs_result": direct["extint_hs_selftest"].get("ext_test_result_lines"),
        },
    )

    grp = lambda prefix: {k: v for k, v in runs.items() if k.startswith(prefix + "_r")}

    # D3: 仅 HS 无 RIE_RX
    rie0_all = {**grp("cf_rie0_A"), **grp("cf_rie0_H2")}
    rie0_ok = all(
        cnt(r, "0x8e954") == 0 and cnt(r, "0x8e91a") == 0 and cnt(r, "0x8e8f4") == 0
        and r.get("rie_raises", 0) == 0 and r.get("b_count", 0) > 100
        for r in rie0_all.values()
    )
    rep.check(
        "动态 D3：单因子消融反事实①——仅开 HS=1 而关掉 D300_A_UART_RIE_RX 时，模型非 FIFO RIE 中断 raise 行全为 0，0x8E91A 计数吻合装槽点 0x8E8F4、0x8E91A 入口与 writer A 0x8E954 全部严格为 0（个别组 0x8E992 仍可因既有 FIFO 窗口常规 vec 0x23 少量命中槽 0x8E958，但完不成握手；B 链 b_count>100）",
        rie0_ok and len(rie0_all) == 3,
        {k: {"b": r.get("b_count"), "counts": r.get("counts"), "rie_raises": r.get("rie_raises")} for k, r in rie0_all.items()},
    )

    # D4: 仅 RIE_RX 无 HS
    hs0 = grp("cf_hs0_A")
    hs0_ok = all(
        cnt(r, "0x8e8f4") == 0 and cnt(r, "0x8e91a") == 0 and cnt(r, "0x8e954") == 0
        and r.get("b_count", 0) > 100
        for r in hs0.values()
    )
    rep.check(
        "动态 D4：单因子消融反事实②——保持 RIE_RX=1 但关掉 HS（INT2/P62 无握手驱动）时，0x8E91A 装槽点 0x8E8F4、0x8E91A 入口与 writer A 0x8E954 仍全部严格为 0，证明因果引脚响应器同样必需",
        hs0_ok and len(hs0) == 2,
        {k: r.get("counts") for k, r in hs0.items()},
    )

    # D5: 阶段 1 计数吻合 == 0x8E91A 装槽次数（act_B 恒等式每组成立，跨组安装总数 >=1）
    b_runs = grp("act_B")
    tot_install_b = sum(cnt(r, "0x8e8f4") for r in b_runs.values())
    b_ok = all(
        cnt(r, "0x8e992") > 0
        and cnt(r, "0x8e8c4") >= cnt(r, "0x8e8f4")
        and cnt(r, "0x8e8f4") == r.get("cmp_match")
        and set(r.get("cmp_targets_seen", [])).issubset(LEGAL_TARGETS)
        for r in b_runs.values()
    )
    rep.check(
        "动态 D5：双模型同开 act_B 3 组中每组均发生非 ORE 字节读取(0x8E992>0)，同运行 0x8E8C4 比较点 r0==r1（达到期望字节数）次数与 0x8E91A 装槽指令 PC 0x8E8F4 次数严格 1:1 相等（每组恒等），且比较目标值 r0 全部属于静态合法集合",
        b_ok and len(b_runs) == 3,
        {k: {"counts": r.get("counts"), "cmp_match": r.get("cmp_match"), "targets": r.get("cmp_targets_seen"), "pairs_head": r.get("cmp_pairs_head")} for k, r in b_runs.items()},
    )

    # D6: writer A 0x8E954 直接命中与精确参数/IPL + 同运行 Task 4 退出块时间序（act_A 5 组）
    a_runs = grp("act_A")
    e_runs = grp("act_E")
    all_with_954 = {**e_runs, **a_runs}
    tot_954_a = sum(cnt(r, "0x8e954") for r in a_runs.values())
    hit_a = [r for r in a_runs.values() if cnt(r, "0x8e954") > 0]
    hit_ok = all(
        cnt(r, "0x8e91a") >= cnt(r, "0x8e954") >= 1 and r.get("c5_after_954", 0) >= 1
        for r in hit_a
    )
    tot_bad_args = sum(r.get("bad_954_args", 0) for r in all_with_954.values())
    rep.check(
        "动态 D6：act_A（5 组同参数 burst=4 外部 UART1 字节流 + 固定采样组 0x8E91A/0x8E954/0x8C5EC）中至少 3 组命中 writer A 0x8E954，且每次命中运行均满足 0x8E91A 入口数 >= 0x8E954 次数 >=1、首次 0x8E954 之后执行了 Task 4 正常退出块 0x8C5EC；全部采样组内每次 0x8E954 均满足 r4=7(flag7)、r5=0x2000、r12=0xFFFFFFD0(sys_set_flg) 且 PSR IPL=0x1A（INT2 ISR）",
        len(hit_a) >= 3 and tot_954_a >= 3 and hit_ok and tot_bad_args == 0,
        {
            "act_A_total_954": tot_954_a, "act_A_hit_runs": len(hit_a),
            "act_A_rows": {k: (cnt(r, "0x8e91a"), cnt(r, "0x8e954"), r.get("c5_after_954"), r.get("first_954_ratio")) for k, r in a_runs.items()},
            "bad_args_total": tot_bad_args,
        },
    )

    # D7: writer B 0xEB7C 返回与 0x9DAAA 批调度推进
    rie0_e = grp("cf_rie0_E")
    sum_daaa_act = sum(cnt(r, "0x9daaa") for r in e_runs.values())
    sum_daaa_cf = sum(cnt(r, "0x9daaa") for r in rie0_e.values())
    sum_eb_act = sum(cnt(r, "0x8eb7c") for r in e_runs.values())
    both_hit_and_fwd = [
        r for r in e_runs.values()
        if cnt(r, "0x8e954") > 0 and cnt(r, "0x8eb7c") > 0
    ]
    seq_ok = all(r.get("eb_after_954", 0) >= 1 and r.get("daaa_after_954", 0) >= 1 for r in both_hit_and_fwd)
    rep.check(
        "动态 D7：同插桩组对比下 act_E（4 组）的 0x9DAAA 批调度总次数与 0x8EB7C(writer B 0x8EB7A 返回)总次数较 RIE_RX=0 对照组（2 组）增加 >=20（实测跃升至百次级），且凡同组内 writer A(0x8E954) 与 0xEB7C 均非零的运行（若有），首次 0x8E954 之后均发生了后续 0x8EB7C 与 0x9DAAA（同运行 steps 时间序）",
        sum_daaa_act > sum_daaa_cf + 20 and sum_eb_act > 20 and seq_ok,
        {
            "sum_daaa_act": sum_daaa_act, "sum_daaa_cf": sum_daaa_cf,
            "sum_eb_act": sum_eb_act,
            "act_E_rows": {k: (cnt(r, "0x8e954"), cnt(r, "0x8eb7c"), cnt(r, "0x9daaa"), r.get("eb_after_954"), r.get("daaa_after_954")) for k, r in e_runs.items()},
            "cf_rie0_E_rows": {k: r.get("counts") for k, r in rie0_e.items()},
        },
    )

    # D8: 外部字节消费与中断守恒上界（同运行不等式）
    act_s_runs = {k: r for k, r in runs.items() if r.get("rie") and "0x8e992" in r.get("counts", {})}
    cons_ok = bool(act_s_runs) and all(
        0 < cnt(r, "0x8e992") <= r.get("v23", 0) and cnt(r, "0x8e992") <= r.get("rx80", 0)
        for r in act_s_runs.values()
    )
    rep.check(
        "动态 D8：同运行消费上界守恒——所有采样了 0x8E992 的 RIE_RX=1 桥接组均满足 0 < 0x8E958 非 ORE 读字节次数 <= 同运行 vec 0x23 受理总数，且读字节数 <= 同运行 UART1 模型实际收字节数 rx80（零注入假字节）",
        cons_ok,
        {k: {"read_branch": cnt(r, "0x8e992"), "v23": r.get("v23"), "rx80": r.get("rx80")} for k, r in act_s_runs.items()},
    )

    # D9: 末端目标命令与 Task 2 边界
    z_runs = grp("act_Z")
    l_runs = grp("cf_latch0")
    z_vals = {k: (cnt(r, "0x9ebe0"), cnt(r, "0x89a26"), cnt(r, "0x89632")) for k, r in z_runs.items()}
    l_vals = {k: (cnt(r, "0x9ebe0"), cnt(r, "0x89a26")) for k, r in l_runs.items()}
    rep.check(
        "动态 D9：边界闭合核验——即便 writer A 与百次级批调度已推进，act_Z 三组中 cmd 0x0E(0x9EBE0)、cmd 0x1F(0x89A26)、Task 2(0x89632) 命中仍严格全为 0（非自然打通，P1 仍 OPEN）；cf_latch0 组 cmd 0x0E/0x1F 亦全为 0",
        len(z_runs) == 3 and all(v == (0, 0, 0) for v in z_vals.values())
        and len(l_runs) == 1 and all(v == (0, 0) for v in l_vals.values()),
        {"act_Z": z_vals, "cf_latch0": l_vals},
    )


def main():
    for p in (QEMU, FWA, FWB, str(SCR_C), str(SCR_H), str(FCR_C), str(EXT_C), str(NIKON_C)):
        if not os.path.exists(p):
            print("MISSING %s" % p, file=sys.stderr)
            return 2
    static_checks()
    direct_data, runs_data = dynamic_data()
    evaluate_dynamic(direct_data, runs_data)
    ART.mkdir(parents=True, exist_ok=True)
    n_pass = sum(1 for c in rep.checks if c["ok"])
    n_fail = len(rep.checks) - n_pass
    out = {
        "round": 256,
        "probe": os.path.basename(__file__),
        "pass": n_pass, "fail": n_fail, "total": len(rep.checks),
        "checks": rep.checks,
        "static": rep.static,
        "dynamic": rep.dynamic,
    }
    JSON_OUT.write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    print("SUMMARY %d/%d PASS, %d FAIL" % (n_pass, len(rep.checks), n_fail), flush=True)
    return 0 if n_fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
