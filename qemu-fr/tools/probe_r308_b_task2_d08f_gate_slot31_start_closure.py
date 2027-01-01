#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r308_b_task2_d08f_gate_slot31_start_closure.py — Round 308（P1 §1）

本轮选点：承接 R302 留问“D08F 在 Task 2 `0x120170` 分支与 `0x120184` 的消费语义”，
闭合 B 侧 Task 2 循环头（`0x120160`）对 `[0x9F58D08F]` 的消费门，以及它到两处
slot 0x31 入队点（`0x1202E0` 路径 A / `0x120350` 路径 B）的路由闭包：

  * `D08F=0`：`0x12017C ldi r12=0x120302` / `0x120182 jmp r12` 直接绕过整个
    `0x120184..0x120300` 块，进入 `0x120302` 顶部旁路；此后只有在
    `D098 bit7=0 && D08E... && D09B bit7=1` 时才会经 `0x120322` 路径 B
    入队 slot 0x31，否则落 `0x1203AC..0x1203BE wai_flg(3,0x200000)`；
  * `D08F!=0`：`0x12017A bne ->0x120184` 进入块内；`D09B bit7=1` 仍直接跳
    `0x1201AA -> 0x1203AC` 等 flag3 bit21；`D09B bit7=0` 时走块尾
    `0x1202C6 borh #8,r11` 置 D09B bit7 并经 `0x1202E0 ldi #0x31,r4`
    路径 A 入队 slot 0x31，随后等 `flag3 0x400000`（cmd31 完成回调事件）。

关键结论：两处 slot 0x31 入队点的共同上游是“D08F!=0 或 D09B bit7=1”；而 D08F
唯一置位者是 cmd32 回调 `0x12F180`（需 D098 bit7=1 的上升沿），D09B bit7 唯一
置位者是路径 A 内的 `0x1202C6`。因此从自然零态 `(D08F=0, D09B bit7=0)` 出发，
Task 2 自身无法启动 slot 0x31 生产，必须先由外部 cmd32 接收把 D08F 置 1 或把
D09B bit7 预置 1；当前无外部 cmd32 到达时 Task 2 循环停在
`0x1203BE wai_flg(3,0x200000)`，与 R271/R301/R302 观测一致。

纯只读取证，零 C/H 改动、零新增环境变量、零 RAM/flag/IRQ/协议帧注入。
动态 D1-D3 沿用既有默认关 CF/CIS22/TIMER 模型组合 + B tid7 跳板（显式替身），
不是默认自然启动或自然双固件联通的声明。
"""
from __future__ import annotations

import json
import os
import struct
import sys
import tempfile
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(REPO / "emu"))

import fr_dis  # noqa: E402
import fr_emu  # noqa: E402
import probe_r268_cmd0d_fs_crc_producer_chain as r268  # noqa: E402
import probe_r269_cmd0d_live_ab_bridge_handoff as r269  # noqa: E402
import probe_r293_3f0ea_bit1_writer_chain as r293  # noqa: E402
import probe_r299_a_selector_cd_upstream_closure as r299  # noqa: E402
import probe_r301_b_cmd31_producer_task2_chain as r301  # noqa: E402
import probe_r302_b_d08f_edge_latch_cmd32_cb as r302  # noqa: E402
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402

QEMU = r268.QEMU
FWA = r268.FWA
FWB = r268.FWB
A_BASE = 0x80000
B_BASE = 0x40000
B_TID7_TCB = 0x68000244
NAME = "r308_b_task2_d08f_gate_slot31_start_closure"
ART_DIR = REPO / "results" / "analysis" / "artifacts" / NAME
ART_JSON = ART_DIR / (NAME + ".json")

# A-side zero-regression observation anchors (same as R302)
DISP_82632 = 0x82632
GATE_81EB4 = 0x81EB4
HELPER_81874 = 0x81874
BITMAP_3F8CC = 0x3F8CC
IPC_41CA3 = 0x41CA3
EA_3F0EA = 0x3F0EA
EC_3F0EC = 0x3F0EC

# B-side Task 2 gate / queue addresses
B_TASK2_ENTRY = 0x1200AC
B_TASK2_END = 0x120472
B_LOOP_HEAD = 0x120160
B_D08F = 0x9F58D08F
B_D09B = 0x9F58D09B
B_D098 = 0x9F58D098
B_D08E = 0x9F58D08E
B_D450 = 0x9F58D450
B_D454 = 0x9F58D454
B_DEA4 = 0x9F58DEA4
B_D873 = 0x9F58D873
B_GATE_D08F = 0x120170
B_BRANCH_D08F = 0x12017A
B_SET_TARGET = 0x120184
B_BYPASS_LDI = 0x12017C
B_BYPASS_TARGET = 0x120302
B_TEST_D098_7_A = 0x120302
B_GATE_D09B_B = 0x120322
B_SET_D09B = 0x1202C6
B_CLR_D09B = 0x120336
B_ENQ_FN = 0x12E6F8
B_ENQ_A_CALL = 0x1202DE
B_ENQ_A_SLOT = 0x1202E0
B_ENQ_B_CALL = 0x12034E
B_ENQ_B_SLOT = 0x120350
B_WAIT_21 = 0x1203AC
B_WAIT_21_SVC = 0x1203BE
B_STOP_WAIT = 0x1203C0
B_STOP_A = 0x1202F6
B_STOP_B = 0x120366
B_CB32 = 0x12F15A
B_CB32_STOP = 0x12F1AA
B_SET_D08F = 0x12F180
B_CB31 = 0x12ECE2
B_CB31_STOP = 0x12ED04
B_CLR_D08F = 0x12ECF4
B_ENTRY31 = 0x1BC330
B_ENTRY32 = 0x1BC340
B_D500 = 0x9F58D500
B_D508 = 0x9F58D508

RESULTS = []
METRICS = {}
WORK_ROOT = None


def check(name, cond, detail=""):
    RESULTS.append({"name": name, "pass": bool(cond), "detail": str(detail)[:4000]})
    print(("PASS " if cond else "FAIL ") + name, flush=True)
    if detail and not cond:
        print("  detail:", str(detail)[:1200], flush=True)


def outcome_task2_head(d08f, d09b, d098):
    """Pure Task 2 loop-head routing model.

    Returns one of:
      enqueue_A  : D08F!=0, D09B bit7=0 -> 0x1202C6 sets D09B bit7, path A
                   enqueues slot 0x31 at 0x1202E0, waits flag3 bit22.
      enqueue_B  : D08F==0, D098 bit7=0, D09B bit7=1 -> 0x120322 clears
                   D09B bit7, path B enqueues slot 0x31 at 0x120350,
                   waits flag3 bit22.
      wait_21    : D08F==0 & (D098 bit7=1 or D09B bit7=0), or
                   D08F!=0 & D09B bit7=1 -> 0x1203AC..0x1203BE
                   waits flag3 bit21.
    """
    d08f_nz = (d08f & 0xFF) != 0
    d09b7 = (d09b >> 7) & 1
    d0987 = (d098 >> 7) & 1
    if d08f_nz:
        if d09b7:
            return "wait_21"
        return "enqueue_A"
    if d0987:
        return "wait_21"
    if d09b7:
        return "enqueue_B"
    return "wait_21"


def pure_audit():
    # All 8 bit-level combinations
    table = {}
    for d08f in (0, 1):
        for d09b7 in (0, 1):
            for d0987 in (0, 1):
                key = (d08f, d09b7, d0987)
                got = outcome_task2_head(d08f, d09b7 << 7, d0987 << 7)
                table["%d%d%d" % key] = got
    exp_table = {
        "000": "wait_21",
        "001": "wait_21",
        "010": "enqueue_B",
        "011": "wait_21",
        "100": "enqueue_A",
        "101": "enqueue_A",
        "110": "wait_21",
        "111": "wait_21",
    }
    table_ok = table == exp_table

    # Enumerate full byte space for D09B/D098 and representative D08F bytes
    counts = {"enqueue_A": 0, "enqueue_B": 0, "wait_21": 0}
    zero_state_wait_all = True
    for d08f in (0x00, 0x01, 0x5A, 0xFF):
        for d09b in range(256):
            for d098 in range(256):
                got = outcome_task2_head(d08f, d09b, d098)
                counts[got] += 1
                if d08f == 0 and (d09b & 0x80) == 0:
                    if got != "wait_21":
                        zero_state_wait_all = False
    exp_counts = {
        "enqueue_A": 3 * 128 * 256,
        "enqueue_B": 1 * 128 * 128,
        "wait_21": 3 * 128 * 256 + 1 * 128 * 256 + 1 * 128 * 128,
    }
    counts_ok = counts == exp_counts

    # Autonomous-starter trace: zero state without/with external cmd32 rise.
    def simulate(cmd32_rise, d098_7_after=1):
        d08f, d09b7, d0987 = 0, 0, 0
        enq = []
        events = []
        if cmd32_rise:
            # cmd32 callback 0x12F15A rise requires d0987=1 and latch=0
            d0987 = 1
            d08f = 1
            events.append("cmd32_rise_D08F=1")
            events.append("flag3_bit21")
        # Task 2 path A / wait
        out1 = outcome_task2_head(d08f, d09b7 << 7, d0987 << 7)
        if out1 == "enqueue_A":
            d09b7 = 1
            enq.append(0x31)
            events.append("enqueue_A_slot31")
            # cmd31 completion callback clears D08F because D09B bit7=1
            d08f = 0
            events.append("cmd31_cb_D08F=0")
            events.append("flag3_bit22")
            d0987 = d098_7_after
            out2 = outcome_task2_head(d08f, d09b7 << 7, d0987 << 7)
            if out2 == "enqueue_B":
                d09b7 = 0
                enq.append(0x31)
                events.append("enqueue_B_slot31")
                events.append("cmd31_cb_flag3_bit22")
            else:
                events.append("task2_wait_bit21")
        else:
            events.append("task2_wait_bit21")
        return {"enq": enq, "events": events}

    trace_no_ext = simulate(False)
    trace_cmd32_keep1 = simulate(True, d098_7_after=1)
    trace_cmd32_clear0 = simulate(True, d098_7_after=0)
    trace_ok = (
        trace_no_ext["enq"] == []
        and trace_cmd32_keep1["enq"] == [0x31]
        and trace_cmd32_clear0["enq"] == [0x31, 0x31]
    )

    # Counterfactuals prove the gate table is not tautological
    cf = [
        outcome_task2_head(0, 0x80, 0x00) == "enqueue_B",  # B path reachable
        outcome_task2_head(1, 0x00, 0x00) == "enqueue_A",  # A path reachable
        outcome_task2_head(1, 0x80, 0x00) == "wait_21",    # D09B bites
        outcome_task2_head(0, 0x80, 0x80) == "wait_21",    # D098 bit7 bites
        (outcome_task2_head(1, 0x00, 0x00) != outcome_task2_head(0, 0x00, 0x00)),
        (outcome_task2_head(0, 0x80, 0x00) != outcome_task2_head(0, 0x00, 0x00)),
    ]
    METRICS["P1"] = {
        "table": table, "table_ok": table_ok,
        "counts": counts, "exp_counts": exp_counts, "counts_ok": counts_ok,
        "zero_state_wait_all": zero_state_wait_all,
        "trace_no_ext": trace_no_ext,
        "trace_cmd32_keep1": trace_cmd32_keep1,
        "trace_cmd32_clear0": trace_cmd32_clear0,
        "trace_ok": trace_ok, "cf": cf,
    }
    check(
        "P1：Task 2 循环头纯函数路由表——8 组位级输入全匹配：`D08F!=0 && D09B.bit7=0` 恒走 "
        "enqueue_A（路径 A），`D08F=0 && D098.bit7=0 && D09B.bit7=1` 走 enqueue_B（路径 B），"
        "其余全部 wait_21；代表字节空间 %d 组计数 enqueue_A/enqueue_B/wait_21=%d/%d/%d（期望一致=%s）；"
        "零态 `(D08F=0,D09B.bit7=0)` 对全部 256 个 D098 恒 wait_21=%s；启动轨迹：无外部 cmd32 "
        "→ 0 次 slot31，有 cmd32 rise 且 D098.bit7 保持 1 → 1 次 slot31（路径 A），"
        "若 D098.bit7 清 0 → 额外 1 次（路径 B）共 2 次=%s；6 组反事实全非恒真=%s" % (
            sum(counts.values()), counts["enqueue_A"], counts["enqueue_B"],
            counts["wait_21"], counts_ok, zero_state_wait_all, trace_ok, all(cf)),
        table_ok and counts_ok and zero_state_wait_all and trace_ok and all(cf),
        str(METRICS["P1"]),
    )


def static_audit(brom):
    ann = r302.disasm_map(brom)

    # S1: D08F reference set + Task 2 gate anchors (0x120160..0x120184 / 0x120302..0x120324)
    ldi_pcs = r301.scan_refs(ann, B_D08F)
    raw = r301.raw_ptr_hits_b(brom, B_D08F)
    task2_d08f = [pc for pc in ldi_pcs if B_TASK2_ENTRY <= pc < B_TASK2_END]
    anchors1 = {
        0x120160: "ldi:32 #0xFFDFFFFF, r5",
        0x120166: "ldi:8 #0xD1, r12",
        0x120168: "ldi:8 #0x3, r4",
        0x12016C: "int #0x40",
        0x120170: "ldi:32 #0x9F58D08F, r12",
        0x120176: "ldub r12, r0",
        0x120178: "cmp #0x0, r0",
        0x12017A: "bne cc=3",
        0x12017C: "ldi:32 #0x120302, r12",
        0x120182: "jmp r12",
        0x120184: "ldi:32 #0x9F58D450, r0",
        0x1201A0: "btsth #0x8, r11",
        0x1201A4: "ldi:32 #0x1203AC, r12",
        0x1201AA: "jmp r12",
        0x1202C6: "borh #0x8, r11",
        0x1202D8: "ldi:32 #0x12E6F8, r12",
        0x1202DE: "call:d r12",
        0x1202E0: "ldi:8 #0x31, r4",
        0x1202E8: "ldi:32 #0x400000, r6",
        0x1202F4: "int #0x40",
        0x1202F8: "ldi:32 #0x120160, r12",
        0x120302: "btsth #0x8, r8",
        0x120304: "bne cc=3",
        0x120322: "btsth #0x8, r11",
        0x120324: "beq:d cc=2",
        0x120336: "bandh #0x7, r11",
        0x120348: "ldi:32 #0x12E6F8, r12",
        0x12034E: "call:d r12",
        0x120350: "ldi:8 #0x31, r4",
        0x120358: "ldi:32 #0x400000, r6",
        0x120364: "int #0x40",
        0x1203AC: "mov r14, r4",
        0x1203B0: "ldi:8 #0x3, r5",
        0x1203B2: "ldi:32 #0x200000, r6",
        0x1203BE: "int #0x40",
        0x1203C2: "ldi:32 #0x120160, r12",
    }
    miss1 = [hex(pc) for pc, s in anchors1.items()
             if not r301.has(ann.get(pc, ""), s)]
    br_ok = (
        "-> 0x120184" in ann.get(0x12017A, "")
        and "-> 0x1203AC" in ann.get(0x120304, "")
        and "-> 0x1203AC" in ann.get(0x120324, "")
    )
    # Task 2's only D08F reference is the read gate at 0x120170
    task2_read_ok = (
        task2_d08f == [0x120170]
        and r301.has(ann.get(0x120176, ""), "ldub r12, r0")
        and r301.has(ann.get(0x12017A, ""), "bne")
    )
    slot31_sites = [pc for pc in sorted(ann)
                    if B_TASK2_ENTRY <= pc < B_TASK2_END
                    and r301.has(ann[pc], "ldi:8 #0x31, r4")]
    slot31_ok = slot31_sites == [0x1202E0, 0x120350]
    s1_ok = (
        ldi_pcs == r302.D08F_LDI_PCS
        and raw["be"] == [hex(x + 2) for x in r302.D08F_LDI_PCS]
        and raw["le"] == []
        and not miss1 and br_ok and task2_read_ok and slot31_ok
    )
    METRICS["S1"] = {
        "task2_d08f": [hex(x) for x in task2_d08f],
        "ldi_n": len(ldi_pcs), "raw_be_n": len(raw["be"]), "raw_le": raw["le"],
        "anchors_missing": miss1, "br_ok": br_ok,
        "task2_read_ok": task2_read_ok,
        "slot31_sites": [hex(x) for x in slot31_sites], "slot31_ok": slot31_ok,
    }
    check(
        "S1：Task 2 `[0x9F58D08F]` 消费门与分支锚点闭合——全 B ROM `ldi #D08F` 精确 %d 条、"
        "BE raw %d/LE 0，Task 2 区间内唯一 D08F 引用为 `0x120170 ldi` → `0x120176 ldub` → "
        "`0x120178 cmp #0` → `0x12017A bne ->0x120184`；为零则 `0x12017C ldi 0x120302`/"
        "`0x120182 jmp r12` 直接进 `0x120302`；34 个锚点缺 %d=%s，`0x120304/0x120324` 均跳 "
        "`0x1203AC`；Task 2 仅两处 `ldi #0x31,r4` 且精确为 `0x1202E0/0x120350`=%s" % (
            len(ldi_pcs), len(raw["be"]), len(miss1), miss1, slot31_ok),
        s1_ok,
        str(METRICS["S1"]),
    )

    # S2: upstream write/clear closure around D08F + D09B bit7 (callback side)
    cb32_anchors = {
        0x12F15A: "ldi:32 #0x9F58D098, r6",
        0x12F160: "ldi:32 #0x9F58D873, r7",
        0x12F166: "ldub r6, r0",
        0x12F168: "ldub r7, r1",
        0x12F16A: "lsr #0x7, r0",
        0x12F170: "cmp r1, r0",
        0x12F172: "beq cc=2",
        0x12F174: "btsth #0x8, r6",
        0x12F176: "beq cc=2",
        0x12F178: "ldi:8 #0x1, r0",
        0x12F17A: "ldi:32 #0x9F58D08F, r12",
        0x12F180: "stb r12, r0",
        0x12F19C: "ldi:8 #0x3, r4",
        0x12F19E: "ldi:32 #0x200000, r5",
        0x12F1A8: "int #0x40",
        0x12F1AA: "ret",
    }
    cb31_anchors = {
        0x12ECE2: "ldi:32 #0x9F58D09B, r0",
        0x12ECE8: "btsth #0x8, r0",
        0x12ECEC: "ldi:8 #0x0, r0",
        0x12ECEE: "ldi:32 #0x9F58D08F, r12",
        0x12ECF4: "stb r12, r0",
        0x12ECF6: "ldi:8 #0x3, r4",
        0x12ECF8: "ldi:32 #0x400000, r5",
        0x12ED02: "int #0x40",
        0x12ED04: "ret",
    }
    miss2 = [hex(pc) for pc, s in {**cb32_anchors, **cb31_anchors}.items()
             if not r301.has(ann.get(pc, ""), s)]
    ent_ok = (
        brom[B_ENTRY31 - B_BASE:B_ENTRY31 - B_BASE + 16]
        == struct.pack(">IIII", B_D09B, 1, 1, B_CB31)
        and brom[B_ENTRY32 - B_BASE:B_ENTRY32 - B_BASE + 16]
        == struct.pack(">IIII", B_D098, 3, 0, B_CB32)
    )
    cb32_branches = (
        "-> 0x12F19C" in ann.get(0x12F172, "")
        and "-> 0x12F184" in ann.get(0x12F176, "")
        and "-> 0x12F19A" in ann.get(0x12F194, "")
    )
    s2_ok = (not miss2 and ent_ok and cb32_branches)
    METRICS["S2"] = {
        "anchors_missing": miss2, "entry_ok": ent_ok,
        "cb32_branches": cb32_branches,
    }
    check(
        "S2：上游置位/清位链复核——`0x12F15A` cmd32 回调在 `D098 bit7=1` 且 `D873 bit4=0` "
        "的上升沿经 `0x12F180 stb` 写 `D08F=1` 并恒发 `set_flg(3,0x200000)`；`0x12ECE2` "
        "cmd31 回调在 `D09B bit7=1` 时经 `0x12ECF4 stb` 清 `D08F=0` 并恒发 "
        "`set_flg(3,0x400000)`；表项 `0x1BC330/0x1BC340` 与 25 锚点缺 %d=%s、分支 %s" % (
            len(miss2), miss2, cb32_branches),
        s2_ok,
        str(METRICS["S2"]),
    )


def _run_oracle(brom, d08f, d09b, d098, stop_pc, d08e=0, d450=0,
                dea4=0, max_steps=1600):
    mem = r301.new_bmem(brom)
    r301._init_queue(mem)
    mem.wr(B_D08F, 1, d08f)
    mem.wr(B_D09B, 1, d09b)
    mem.wr(B_D098, 1, d098)
    mem.wr(B_D08E, 1, d08e)
    mem.wr(B_D450, 1, d450)
    mem.wr(B_DEA4, 1, dea4)
    m = fr_emu.Fr(mem, fr_emu.TABLE)
    m.pc = B_LOOP_HEAD
    m.r[15] = 0x9F57F000
    # Registers preloaded as in Task 2 prologue 0x1200B2..0x1200C4
    m.r[8] = B_D098
    m.r[9] = 0x9F5A31FA
    m.r[10] = B_D08E
    m.r[11] = B_D09B
    svcs = []
    path = []
    enq = []

    def hook(mm, num, pc):
        if num == 0x40:
            svcs.append((mm.r[12] & 0xFF, mm.r[4] & 0xFFFFFFFF,
                         mm.r[5] & 0xFFFFFFFF, mm.r[6] & 0xFFFFFFFF))

    m.svc_hook = hook
    for _ in range(max_steps):
        path.append(m.pc)
        if m.pc == B_ENQ_FN:
            enq.append(m.r[4] & 0xFFFFFFFF)
        if m.pc == stop_pc and m.pc != B_LOOP_HEAD:
            break
        if m.pc < B_BASE or m.pc >= B_BASE + len(brom):
            break
        m.step()
    return {
        "mem": mem, "m": m, "svcs": svcs, "path": path, "enq": enq,
        "stop": m.pc,
        "d08f": mem.rd(B_D08F, 1),
        "d09b": mem.rd(B_D09B, 1),
        "d098": mem.rd(B_D098, 1),
        "d08e": mem.rd(B_D08E, 1),
    }


def oracle_task2_gate(brom):
    # O1: zero state D08F=0, D09B bit7=0 -> wait flag3 bit21, no enqueue
    rows1 = []
    bad1 = []
    for d09b in (0x00, 0x7F):
        for d098 in (0x00, 0x01, 0x7F, 0x80, 0xFF):
            r = _run_oracle(brom, 0, d09b, d098, B_STOP_WAIT)
            svcs = r["svcs"]
            good = (
                r["stop"] == B_STOP_WAIT
                and not r["enq"]
                and r["d08f"] == 0 and r["d09b"] == d09b and r["d098"] == d098
                and B_GATE_D08F in r["path"]
                and B_BYPASS_TARGET in r["path"]
                and B_WAIT_21 in r["path"] and B_WAIT_21_SVC in r["path"]
                and B_SET_TARGET not in r["path"]
                and B_SET_D09B not in r["path"] and B_ENQ_FN not in r["path"]
                and (0xD1, 3, 0xFFDFFFFF, 0) in [(s[0], s[1], s[2], 0) for s in svcs]
                and (0xD2, 0xFFFFFFFC, 3, 0x200000) in svcs
            )
            row = {
                "d08f": 0, "d09b": hex(d09b), "d098": hex(d098),
                "outcome": outcome_task2_head(0, d09b, d098),
                "stop": hex(r["stop"]), "enq": r["enq"],
                "svcs": svcs, "path_has_bypass": B_BYPASS_TARGET in r["path"],
                "path_has_184": B_SET_TARGET in r["path"],
            }
            rows1.append(row)
            if not good:
                bad1.append(row)
    METRICS["O1"] = {"n": len(rows1), "bad": bad1[:4], "sample": rows1[:3]}
    check(
        "O1：真实 ROM Oracle Task 2 循环头零态（起步 `0x120160`，D08F=0、D09B∈{00,7F}、"
        "D098∈{00,01,7F,80,FF}，10 组）——全部零入队、零 `0x1202C6` 命中、路径含 "
        "`0x120170`→`0x120302`→`0x1203AC`→`0x1203BE`、`0x120184` 不命中、D08B/D09B/D098 "
        "保持不变，末次 SVC 为 `(0xD2,r4=-4,r5=3,r6=0x200000)`=%s" % (not bad1),
        not bad1,
        str(METRICS["O1"]),
    )

    # O2: D08F!=0, D09B bit7=0 -> path A enqueue slot31 at 0x1202E0 + wait bit22
    rows2 = []
    bad2 = []
    for d09b in (0x00, 0x15, 0x7F):
        for d098 in (0x00, 0x01, 0x02, 0x7F):
            r = _run_oracle(brom, 1, d09b, d098, B_STOP_A)
            svcs = r["svcs"]
            good = (
                r["stop"] == B_STOP_A
                and r["enq"] == [0x31]
                and r["d08f"] == 1 and r["d09b"] == (d09b | 0x80)
                and r["d098"] == d098
                and B_SET_TARGET in r["path"]
                and B_GATE_D08F in r["path"]
                and B_SET_D09B in r["path"]
                and B_ENQ_A_CALL in r["path"] and B_ENQ_FN in r["path"]
                and B_BYPASS_TARGET not in r["path"]
                and B_GATE_D09B_B not in r["path"]
                and (0xD2, 0xFFFFFFFC, 3, 0x400000) in svcs
            )
            row = {
                "d08f": 1, "d09b": hex(d09b), "d098": hex(d098),
                "outcome": outcome_task2_head(1, d09b, d098),
                "stop": hex(r["stop"]), "enq": r["enq"],
                "d09b_out": hex(r["d09b"]), "svcs": svcs[-2:],
            }
            rows2.append(row)
            if not good:
                bad2.append(row)
    METRICS["O2"] = {"n": len(rows2), "bad": bad2[:4], "sample": rows2[:3]}
    check(
        "O2：真实 ROM Oracle D08F=1 且 D09B bit7=0（12 组：D09B∈{00,15,7F}×"
        "D098∈{00,01,02,7F}）——全部经 `0x120184`→`0x1202C6` 置 D09B bit7，"
        "`0x1202E0 ldi #0x31,r4` 入队 `0x12E6F8` 恰 1 次，D09B 输出=原值|0x80，"
        "停在 `0x1202F6` 且末 SVC 为 `(0xD2,r4=-4,r5=3,r6=0x400000)`=%s" % (not bad2),
        not bad2,
        str(METRICS["O2"]),
    )

    # O3: D08F=0, D098 bit7=0, D09B bit7=1 -> path B enqueue slot31 at 0x120350
    rows3 = []
    bad3 = []
    for d09b in (0x80, 0x95, 0xFF):
        for d098 in (0x00, 0x01, 0x7F):
            r = _run_oracle(brom, 0, d09b, d098, B_STOP_B)
            svcs = r["svcs"]
            good = (
                r["stop"] == B_STOP_B
                and r["enq"] == [0x31]
                and r["d08f"] == 0 and r["d09b"] == (d09b & 0x7F)
                and r["d098"] == d098
                and B_BYPASS_TARGET in r["path"]
                and B_GATE_D09B_B in r["path"]
                and B_CLR_D09B in r["path"]
                and B_ENQ_B_CALL in r["path"] and B_ENQ_FN in r["path"]
                and B_SET_TARGET not in r["path"]
                and B_SET_D09B not in r["path"]
                and (0xD2, 0xFFFFFFFC, 3, 0x400000) in svcs
            )
            row = {
                "d08f": 0, "d09b": hex(d09b), "d098": hex(d098),
                "outcome": outcome_task2_head(0, d09b, d098),
                "stop": hex(r["stop"]), "enq": r["enq"],
                "d09b_out": hex(r["d09b"]), "svcs": svcs[-2:],
            }
            rows3.append(row)
            if not good:
                bad3.append(row)
    METRICS["O3"] = {"n": len(rows3), "bad": bad3[:4], "sample": rows3[:3]}
    check(
        "O3：真实 ROM Oracle D08F=0 旁路下 D09B bit7=1 且 D098 bit7=0（9 组）——"
        "经 `0x120302`→`0x120322`→`0x120336 bandh` 清 D09B bit7，`0x120350 ldi #0x31,r4` "
        "入队 `0x12E6F8` 恰 1 次，D09B 输出=原值&0x7F，停在 `0x120366` 且末 SVC 为 "
        "`(0xD2,r4=-4,r5=3,r6=0x400000)`=%s" % (not bad3),
        not bad3,
        str(METRICS["O3"]),
    )

    # O4: D08F=0, D098 bit7=1 -> wait bit21 before D09B gate; D09B bit7 irrelevant
    rows4 = []
    bad4 = []
    for d09b in (0x00, 0x80):
        for d098 in (0x80, 0xFF):
            r = _run_oracle(brom, 0, d09b, d098, B_STOP_WAIT)
            good = (
                r["stop"] == B_STOP_WAIT
                and not r["enq"]
                and r["d09b"] == d09b and r["d098"] == d098
                and B_BYPASS_TARGET in r["path"]
                and B_GATE_D09B_B not in r["path"]
                and B_SET_TARGET not in r["path"]
                and B_ENQ_FN not in r["path"]
                and (0xD2, 0xFFFFFFFC, 3, 0x200000) in r["svcs"]
            )
            row = {"d08f": 0, "d09b": hex(d09b), "d098": hex(d098),
                   "stop": hex(r["stop"]), "enq": r["enq"],
                   "path_has_322": B_GATE_D09B_B in r["path"]}
            rows4.append(row)
            if not good:
                bad4.append(row)
    METRICS["O4"] = {"n": len(rows4), "bad": bad4[:4], "rows": rows4}
    check(
        "O4：真实 ROM Oracle D08F=0 且 D098 bit7=1（4 组）——在 `0x120304 bne ->0x1203AC` "
        "直接等 flag3 bit21，绕过 `0x120322` D09B 门、零入队、零 D09B 改写=%s" % (not bad4),
        not bad4,
        str(METRICS["O4"]),
    )

    # O5: D08F!=0, D09B bit7=1 -> 0x1201A0 -> 0x1201AA -> wait bit21, no enqueue
    rows5 = []
    bad5 = []
    for d09b in (0x80, 0xFF):
        for d098 in (0x00, 0x7F):
            r = _run_oracle(brom, 1, d09b, d098, B_STOP_WAIT)
            good = (
                r["stop"] == B_STOP_WAIT
                and not r["enq"]
                and r["d09b"] == d09b
                and B_SET_TARGET in r["path"]
                and B_SET_D09B not in r["path"]
                and B_ENQ_FN not in r["path"]
                and B_WAIT_21 in r["path"]
                and (0xD2, 0xFFFFFFFC, 3, 0x200000) in r["svcs"]
            )
            row = {"d08f": 1, "d09b": hex(d09b), "d098": hex(d098),
                   "stop": hex(r["stop"]), "enq": r["enq"],
                   "path_has_2C6": B_SET_D09B in r["path"]}
            rows5.append(row)
            if not good:
                bad5.append(row)
    METRICS["O5"] = {"n": len(rows5), "bad": bad5[:4], "rows": rows5}
    check(
        "O5：真实 ROM Oracle D08F=1 且 D09B bit7=1（4 组）——经 `0x120184`→`0x1201A0 "
        "btsth #8,r11` 非零→`0x1201AA jmp 0x1203AC` 等 flag3 bit21，零入队、D09B 不变=%s"
        % (not bad5),
        not bad5,
        str(METRICS["O5"]),
    )

    # O6: D08E side path only changes D08E/flag6, never enqueues without D09B bit7
    rows6 = []
    bad6 = []
    for d098 in (0x00, 0x01):
        for d08e_in in (0x55, 0x00):
            r = _run_oracle(brom, 0, 0x00, d098, B_STOP_WAIT, d08e=d08e_in)
            svcs = r["svcs"]
            exp_d08e = 0 if (d08e_in and d098 == 0x00) else d08e_in
            has_320 = (0xD0, 6, 0x320, 0) in [(s[0], s[1], s[2], 0) for s in svcs]
            exp_320 = (d08e_in != 0 and (d098 & 0x01) == 0)
            good = (
                r["stop"] == B_STOP_WAIT
                and not r["enq"]
                and r["d08e"] == exp_d08e
                and has_320 == exp_320
                and B_ENQ_FN not in r["path"]
                and (0xD2, 0xFFFFFFFC, 3, 0x200000) in svcs
            )
            row = {"d098": hex(d098), "d08e_in": hex(d08e_in),
                   "d08e_out": hex(r["d08e"]), "has_set_flg6_320": has_320,
                   "enq": r["enq"]}
            rows6.append(row)
            if not good:
                bad6.append(row)
    METRICS["O6"] = {"n": len(rows6), "bad": bad6[:4], "rows": rows6}
    check(
        "O6：真实 ROM Oracle D08F=0 旁路 D08E 侧支（4 组：D098∈{00,01}×D08E∈{00,55}）"
        "——仅 D08E!=0 且 D098 bit0=0 时清 D08E=0 并 `set_flg(6,0x320)`，"
        "仍无法在 D09B bit7=0 时入队 slot 0x31=%s" % (not bad6),
        not bad6,
        str(METRICS["O6"]),
    )


def run_bridge_case(brom):
    work = Path(tempfile.mkdtemp(prefix="r308_case_", dir=WORK_ROOT))
    fat_img = work / "fat.img"
    r268.build_image(fat_img, [("A3000111", "BIN", FWA.read_bytes())])
    tramp, done_pc = r268.build_pure_tramp(((0x17A60E, None), (0x17AC50, 0)))
    pb_port = r269.free_port()
    amon = str(work / "amon.sock")
    bmon = str(work / "bmon.sock")
    wb = {
        "D300_CF": "1", "D300_CF_IMG": str(fat_img), "D300_CF_RW": "1",
        "D300_FW_STAGE": "1", "D300_SER50_IRQ": "1",
        "D300_TIMER_TICK": "1", "D300_TIMER_MS": "2", "D300_TIMER_LVL": "0x12",
        "D300_TIMER_MAX": "200000",
        "D300_FW_DEV": "1", "D300_CTR5C_SPI_GATE_NATURAL": "1",
        "D300_FLASH": "1", "D300_FLASH_IMG": str(work / "flash.img"),
        "D300_EXPEED": "1", "D300_EXPEED_BUS_OTHER": "1",
        "D300_CF_CIS22": "1",
        "D300_FW_PEER": "0", "D300_FW_PEER_LOG": "0", "D300_B_TICK48": "0",
    }
    wa = r269.r262_wa()
    a_regpcs = (DISP_82632, GATE_81EB4, HELPER_81874)
    b_regpcs = (B_GATE_D08F, B_BYPASS_TARGET, B_WAIT_21_SVC)
    ag = []
    for i, pc in enumerate(a_regpcs, start=1):
        key = "fr-cpu.reglog-on-pc" if i == 1 else "fr-cpu.reglog-on-pc%d" % i
        ag += ["-global", "%s=0x%X" % (key, pc)]
    ag += [
        "-global", "fr-cpu.reglog-max=200000",
        "-global", "fr-cpu.stw-addr=0x%X" % BITMAP_3F8CC,
        "-global", "fr-cpu.stw-len=1",
        "-global", "fr-cpu.stw-max=20000",
        "-monitor", "unix:%s,server,nowait" % amon,
    ]
    bg = []
    for i, pc in enumerate(b_regpcs, start=1):
        key = "fr-cpu.reglog-on-pc" if i == 1 else "fr-cpu.reglog-on-pc%d" % i
        bg += ["-global", "%s=0x%X" % (key, pc)]
    bg += [
        "-global", "fr-cpu.reglog-max=200000",
        "-global", "fr-cpu.stw-addr=0x%X" % B_D09B,
        "-global", "fr-cpu.stw-len=1",
        "-global", "fr-cpu.stw-max=200000",
        "-S",
        "-gdb", "tcp:127.0.0.1:%d" % pb_port,
        "-monitor", "unix:%s,server,nowait" % bmon,
    ]
    min_tick = 180
    max_wait = 25.0
    est_settle_wall = max(0.6, min_tick / 470.0) + 2.0
    runtime_b = est_settle_wall + max_wait + 14.0
    label = "r308_natural"
    br = SpiDuplexBridge(
        str(QEMU), str(FWA), str(FWB), runtime_a=2.45, runtime_b=runtime_b,
        reg_pc="0xAD0B0", miso_fifo=False, spi_clock_ms=None,
        a_globals=ag, b_globals=bg, watch_a=wa, watch_b=wb,
        a_uart1_late_pairs=12, a_uart1_late_start_s=12.0, a_uart1_late_period_s=2.0,
    )
    box = {}
    th = threading.Thread(target=lambda: box.setdefault("res", br.run(label=label)),
                          daemon=True)
    t_thread0 = time.time()
    th.start()
    hb = ha = gb = None
    settle = {}
    hijack = {"tries": 0}
    passive = {}
    snap_b = {"settle": {}, "end": {}}
    a_bytes = {"settle": {}, "end": {}}
    a_abs = {
        "41ca3_1": (IPC_41CA3, 1),
        "3f8cc_1": (BITMAP_3F8CC, 1),
        "3f0ea_1": (EA_3F0EA, 1),
        "3f0ec_1": (EC_3F0EC, 1),
    }
    b_abs = {
        "d098_1": (B_D098, 1),
        "d08f_1": (B_D08F, 1),
        "d08e_1": (B_D08E, 1),
        "d873_1": (B_D873, 1),
        "d09b_1": (B_D09B, 1),
        "d44b_4": (0x9F58D44B, 4),
    }
    try:
        t0 = time.time()
        while not os.path.exists(bmon) and time.time() - t0 < 15:
            time.sleep(0.05)
        time.sleep(0.2)
        hb = r293.open_hmp(bmon)
        ha = r293.open_hmp(amon)
        gb = r269.pnf.Gdb(pb_port, timeout=10.0)
        gb.cont()
        b_boot_s = time.time()
        time.sleep(0.45)
        for _ in range(240):
            time.sleep(0.35)
            tk_v = r269.hmp_u32(hb, work, 0x68000114, "st")
            if tk_v >= min_tick:
                fs_v = r269.hmp_read(hb, work, 0x9F5AF21C + 0x33, 1, "st")[0]
                d442_v = r269.hmp_read(hb, work, 0x9F58D442, 1, "st")[0]
                f7_v = r269.hmp_u32(hb, work, 0x68000920, "st")
                settle = {
                    "fs": fs_v, "d442": d442_v, "f7": hex(f7_v), "tick": tk_v,
                    "ok": fs_v == 3 and bool(d442_v & 0x20) and bool(f7_v & 0x2),
                    "wall_after_boot_s": round(time.time() - b_boot_s, 3),
                }
                if ha is not None:
                    for tag, (addr, n) in a_abs.items():
                        a_bytes["settle"][tag] = r269.hmp_read(
                            ha, work, addr, n, "a_s_" + tag).hex()
                for tag, (addr, n) in b_abs.items():
                    snap_b["settle"][tag] = r269.hmp_read(
                        hb, work, addr, n, "b_s_" + tag).hex()
                break
        ld_b = None
        for _ in range(60):
            ds = sorted(Path(WORK_ROOT).glob("d300_ab_spi_%s_*" % label),
                        key=lambda p: p.stat().st_mtime, reverse=True)
            if ds and (Path(ds[0]) / "b.log").exists():
                ld_b = Path(ds[0]) / "b.log"
                break
            time.sleep(0.05)
        t_hij = time.time()
        if settle.get("ok"):
            tries, prev_st = r268.hijack_blocked_task(gb, B_TID7_TCB, 6, tramp)
            hijack = {"tries": tries, "prev_state": prev_st}
            gb.cont()
        while time.time() - t_hij < max_wait:
            time.sleep(0.05)
        passive.update({"wall_s": round(time.time() - t_hij, 3)})
        snap_b["end"] = {
            "d44b_4": r269.hmp_read(hb, work, 0x9F58D44B, 4, "finb").hex(),
            "mode": r269.hmp_u32(hb, work, 0x9F59F8B8, "finb"),
            "t7_state": hex(r269.hmp_u32(hb, work, B_TID7_TCB + 8, "finb")),
            "done": hex(r269.hmp_u32(hb, work, 0x9F7F0204, "finb")),
        }
        for tag, (addr, n) in b_abs.items():
            snap_b["end"][tag] = r269.hmp_read(hb, work, addr, n, "b_e_" + tag).hex()
        if ha is not None:
            for tag, (addr, n) in a_abs.items():
                a_bytes["end"][tag] = r269.hmp_read(
                    ha, work, addr, n, "a_e_" + tag).hex()
    finally:
        if ha is not None:
            ha.close()
        if hb is not None:
            hb.close()
        if gb is not None:
            gb.close()
        budget = (runtime_b + 2.45 + 8.0) - (time.time() - t_thread0)
        th.join(timeout=max(20.0, budget))
    res = box.get("res", {})
    if res:
        la, lb = res.get("a_log", ""), res.get("b_log", "")
    else:
        ds = sorted(Path(WORK_ROOT).glob("d300_ab_spi_%s_*" % label),
                    key=lambda p: p.stat().st_mtime, reverse=True)
        la = str(Path(ds[0]) / "a.log") if ds else ""
        lb = str(Path(ds[0]) / "b.log") if ds else ""
    a_reg = r293.parse_a_reg_full(la, a_regpcs)
    a_stw = r299.parse_a_stw_range(la, BITMAP_3F8CC, BITMAP_3F8CC + 1)
    _, b_reg, _ = r269.parse_b_events(lb, b_regpcs)
    b_stw = r301.parse_b_stw_range(lb, B_D09B, B_D09B + 1)
    spi = res.get("spi_xfers") or []
    mosi_b = bytes(x["mosi"] for x in spi)
    mosi_frames = r269.find_frames(mosi_b)
    return {
        "bridge_done": bool(res),
        "bridge": {"phase": res.get("phase"), "b_count": res.get("b_count"),
                   "spi_xfers_n": len(spi), "error": res.get("error")} if res else None,
        "settle": settle, "hijack": hijack, "passive": passive,
        "snap_b": snap_b, "a_bytes": a_bytes,
        "a_reg": {hex(p): v for p, v in a_reg.items()},
        "b_reg": {hex(p): v for p, v in b_reg.items()},
        "a_stw": a_stw, "b_stw": b_stw,
        "mosi_frames_hex": [f.hex() for _, f in mosi_frames],
        "tramp_done_pc": done_pc,
    }


def dynamic_audit(brom):
    d = run_bridge_case(brom)
    METRICS["dynamic"] = d
    a_counts = {k: len(v) for k, v in d["a_reg"].items()}
    b_counts = {k: len(v) for k, v in d["b_reg"].items()}
    d44 = bytes.fromhex(d["snap_b"]["end"].get("d44b_4", "00000000"))
    base_ok = (
        d["bridge_done"] and d["bridge"] and d["bridge"]["phase"] == "spi"
        and d["settle"].get("ok") and d["hijack"].get("tries", 0) >= 1
        and "0e03400000ae" in d["mosi_frames_hex"]
        and d44[:1] == b"\x40"
        and d["snap_b"]["end"].get("mode") == 2
        and d["snap_b"]["end"].get("t7_state") == "0x100004"
        and d["snap_b"]["end"].get("done") == "0x0"
    )
    METRICS["D1"] = {
        "a_counts": a_counts, "b_counts": b_counts,
        "a_stw_n": len(d["a_stw"]), "b_stw_n": len(d["b_stw"]),
        "a_bytes_end": d["a_bytes"]["end"],
        "b_bytes_end": d["snap_b"]["end"],
    }
    check(
        "D1：真实 A+B 双进程桥零回归（既有默认关 CF/CIS22/TIMER 模型组合 + B tid7 跳板，"
        "零注入）——桥 `phase=spi`、settle.ok=%s、hijack tries=%s、应答含 `0e03400000ae`、"
        "B `D44B..D44E=%s`、mode=2、t7_state=0x100004、done=0；A reglog %s，B reglog %s；"
        "HMP settle/末态 A `[0x41CA3]=%s/%s` `[0x3F8CC]=%s/%s`，B `[0x9F58D098]=%s/%s` "
        "`[0x9F58D08F]=%s/%s` `[0x9F58D09B]=%s/%s` `[0x9F58D08E]=%s/%s`" % (
            d["settle"].get("ok"), d["hijack"].get("tries"),
            d["snap_b"]["end"].get("d44b_4"), a_counts, b_counts,
            d["a_bytes"]["settle"].get("41ca3_1"),
            d["a_bytes"]["end"].get("41ca3_1"),
            d["a_bytes"]["settle"].get("3f8cc_1"),
            d["a_bytes"]["end"].get("3f8cc_1"),
            d["snap_b"]["settle"].get("d098_1"),
            d["snap_b"]["end"].get("d098_1"),
            d["snap_b"]["settle"].get("d08f_1"),
            d["snap_b"]["end"].get("d08f_1"),
            d["snap_b"]["settle"].get("d09b_1"),
            d["snap_b"]["end"].get("d09b_1"),
            d["snap_b"]["settle"].get("d08e_1"),
            d["snap_b"]["end"].get("d08e_1")),
        base_ok,
        "bridge=%s settle=%s hijack=%s a_counts=%s b_counts=%s snap_b=%s a_bytes=%s" % (
            d["bridge"], d["settle"], d["hijack"], a_counts, b_counts,
            d["snap_b"], d["a_bytes"]),
    )
    n_gate = b_counts.get(hex(B_GATE_D08F), 0)
    n_bypass = b_counts.get(hex(B_BYPASS_TARGET), 0)
    n_wait = b_counts.get(hex(B_WAIT_21_SVC), 0)
    n_a = {hex(pc): a_counts.get(hex(pc), 0) for pc in (DISP_82632, GATE_81EB4, HELPER_81874)}
    b098_s = bytes.fromhex(d["snap_b"]["settle"].get("d098_1", "00"))
    b098_e = bytes.fromhex(d["snap_b"]["end"].get("d098_1", "00"))
    b08f_s = bytes.fromhex(d["snap_b"]["settle"].get("d08f_1", "00"))
    b08f_e = bytes.fromhex(d["snap_b"]["end"].get("d08f_1", "00"))
    b08e_s = bytes.fromhex(d["snap_b"]["settle"].get("d08e_1", "00"))
    b08e_e = bytes.fromhex(d["snap_b"]["end"].get("d08e_1", "00"))
    b09b_s = bytes.fromhex(d["snap_b"]["settle"].get("d09b_1", "00"))
    b09b_e = bytes.fromhex(d["snap_b"]["end"].get("d09b_1", "00"))
    stw_task2 = [r for r in d["b_stw"] if r["pc"] in (
        B_SET_D09B, B_CLR_D09B, B_ENQ_A_SLOT, B_ENQ_B_SLOT)]
    stw_ok = all(r["old"] == r["new"] == 0 for r in d["b_stw"]) and not stw_task2
    zero_state_ok = (
        b08f_s == b"\x00" and b08f_e == b"\x00"
        and b09b_s == b"\x00" and b09b_e == b"\x00"
    )
    d2_ok = (
        base_ok and n_gate >= 1 and n_bypass >= 1 and n_wait >= 1
        and all(v == 0 for v in n_a.values()) and stw_ok and zero_state_ok
    )
    METRICS["D2"] = {
        "n_gate_120170": n_gate, "n_bypass_120302": n_bypass,
        "n_wait_1203be": n_wait, "a_counts": n_a,
        "d098_settle": b098_s.hex(), "d098_end": b098_e.hex(),
        "d08f_settle": b08f_s.hex(), "d08f_end": b08f_e.hex(),
        "d08e_settle": b08e_s.hex(), "d08e_end": b08e_e.hex(),
        "d09b_settle": b09b_s.hex(), "d09b_end": b09b_e.hex(),
        "b_stw": d["b_stw"], "stw_task2": stw_task2, "stw_ok": stw_ok,
        "zero_state_ok": zero_state_ok, "ok": d2_ok,
    }
    check(
        "D2：真实桥 Task 2 消费门只读观测——B reglog `0x120170`（读 D08F 门）%d 次、"
        "`0x120302`（D08F=0 旁路目标）%d 次、`0x1203BE`（wait flag3 bit21）%d 次；"
        "A `0x82632/0x81EB4/0x81874`=%d/%d/%d；HMP settle/末态 B `[D08F]=%s/%s`、"
        "`[D09B]=%s/%s`、`[D098]=%s/%s`、`[D08E]=%s/%s`；B `stw` 命中 D09B 窗口 %d 条且 "
        "无 Task2 写点=%s，全为零写=%s；零态=%s" % (
            n_gate, n_bypass, n_wait, n_a[hex(DISP_82632)],
            n_a[hex(GATE_81EB4)], n_a[hex(HELPER_81874)],
            b08f_s.hex(), b08f_e.hex(), b09b_s.hex(), b09b_e.hex(),
            b098_s.hex(), b098_e.hex(), b08e_s.hex(), b08e_e.hex(),
            len(d["b_stw"]), not stw_task2, stw_ok, zero_state_ok),
        d2_ok,
        str(METRICS["D2"]),
    )
    b08f_last = b08f_e[0] if b08f_e else 0
    b09b_last = b09b_e[0] if b09b_e else 0
    b098_last = b098_e[0] if b098_e else 0
    model_cur = outcome_task2_head(b08f_last, b09b_last, b098_last)
    model_cf_a = outcome_task2_head(1, b09b_last, b098_last)
    model_cf_b = outcome_task2_head(0, 0x80, 0x00)
    d3_ok = (
        model_cur == "wait_21"
        and model_cf_a == "enqueue_A"
        and model_cf_b == "enqueue_B"
        and n_gate >= 1 and n_bypass >= 1 and n_wait >= 1
        and all(v == 0 for v in n_a.values())
        and stw_ok and zero_state_ok
    )
    METRICS["D3"] = {
        "d08f_end": b08f_e.hex(), "d09b_end": b09b_e.hex(),
        "d098_end": b098_e.hex(), "model_cur": model_cur,
        "model_cf_force_d08f1": model_cf_a, "model_cf_force_d09b7": model_cf_b,
        "ok": d3_ok,
    }
    check(
        "D3：动态观测非恒真核对——当前末态 D08F=%s、D09B=%s、D098=%s 回灌纯模型得 `%s`"
        "（与动态 0x120170→0x120302→0x1203BE 且 D09B 窗口零 Task2 写一致）；反事实把 "
        "D08F 置 1→`%s`、把 D09B bit7 置 1 且 D08F=0/D098 bit7=0→`%s`，与当前观测不同=%s" % (
            b08f_e.hex(), b09b_e.hex(), b098_e.hex(), model_cur,
            model_cf_a, model_cf_b, d3_ok),
        d3_ok,
        str(METRICS["D3"]),
    )
    return d


def main():
    global WORK_ROOT
    for p in (QEMU, FWA, FWB):
        if not Path(p).exists():
            print("ENV MISSING:", p, flush=True)
            sys.exit(2)
    WORK_ROOT = tempfile.mkdtemp(prefix="r308_ab_")
    os.environ["TMPDIR"] = WORK_ROOT
    tempfile.tempdir = WORK_ROOT
    fr_dis.ANNOTATE = True
    brom = FWB.read_bytes()
    pure_audit()
    static_audit(brom)
    oracle_task2_gate(brom)
    dynamic_audit(brom)
    ART_DIR.mkdir(parents=True, exist_ok=True)
    n_pass = sum(1 for r in RESULTS if r["pass"])
    n_fail = len(RESULTS) - n_pass
    artifact = {
        "round": 308, "pass": n_pass, "fail": n_fail, "results": RESULTS,
        "metrics": METRICS,
        "scope": "pure read-only P1 §1 B-side Task 2 D08F consumer gate at 0x120170 "
                 "and slot 0x31 enqueue routing; dynamic D1-D3 uses existing "
                 "default-off CF/CIS22/TIMER model combination + B tid7 trampoline "
                 "on A+B bridge; not a natural-boot or natural dual-firmware "
                 "link-up claim",
    }
    ART_JSON.write_text(json.dumps(artifact, ensure_ascii=False, indent=2) + "\n",
                        encoding="utf-8")
    print("\nSUMMARY pass=%d fail=%d artifact=%s" % (n_pass, n_fail, ART_JSON),
          flush=True)
    sys.exit(0 if n_fail == 0 else 1)


if __name__ == "__main__":
    main()
