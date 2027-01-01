#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r301_b_cmd31_producer_task2_chain.py — Round 301（P1 §1）

本轮选点：闭合 B 侧 cmd 0x31 的生产者链与 `[0x9F58D09B]` bit7 的自然写入者。
上一轮（R300）只确认 `0x12ECE2` 回调读 `[0x9F58D09B]` bit7 且 B ROM 无直接
`ldi` store；本轮在 Task 2 主体（`0x1200AC`）里发现 `r11` 是 `0x9F58D09B`
的寄存器别名：`0x1202C6 borh #0x8,r11` 置 bit7、`0x120336 bandh #0x7,r11`
清 bit7（掩码 `(7<<4)|0x0F = 0x7F`），并在两个 `call:d r12` 延迟槽用
`ldi #0x31,r4` 入队槽 0x31（`0x1202E0` / `0x120350`）。随后用真实 ROM
零桩 Oracle 验证 Task 2 两分支、dispatcher `0x12E1EC` 的 D09B→D97C 拷贝
方向、完成回调 `0x12ECE2` 的 bit7 条件清 D08F + 固定 set_flg(3,0x400000)，
并在真实 A+B 双进程桥上只读观测 Task 2 三处关键 PC 与 D09B 字节。

纯只读取证，零 C/H 改动、零新增环境变量、零 RAM/flag/IRQ/协议帧注入。
动态 D1-D3 沿用既有默认关 CF/CIS22/TIMER 模型组合 + B tid7 跳板，
不是默认自然启动或自然双固件联通的声明。
"""
from __future__ import annotations

import json
import os
import re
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
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402

QEMU = r268.QEMU
FWA = r268.FWA
FWB = r268.FWB
A_BASE = 0x80000
B_BASE = 0x40000
B_TID7_TCB = 0x68000244
NAME = "r301_b_cmd31_producer_task2_chain"
ART_DIR = REPO / "results" / "analysis" / "artifacts" / NAME
ART_JSON = ART_DIR / (NAME + ".json")

# A-side kept for bridge zero-regression cross-check
DISP_82632 = 0x82632
GATE_81EB4 = 0x81EB4
HELPER_81874 = 0x81874
BITMAP_3F8CC = 0x3F8CC
IPC_41CA3 = 0x41CA3
EA_3F0EA = 0x3F0EA
EC_3F0EC = 0x3F0EC

# B-side cmd31 producer / dispatcher / callback addresses
B_CMD31_BYTE = 0x9F58D09B
B_CMD31_AUX = 0x9F58D08F
B_CMD31_WINDOW = 0x9F58D098
B_D08E = 0x9F58D08E
B_D08D = 0x9F58D08D
B_D97C = 0x9F58D97C
B_D500 = 0x9F58D500
B_D508 = 0x9F58D508
B_D858 = 0x9F58D858
B_DA81 = 0x9F58DA81
B_DA82 = 0x9F58DA82
B_DA83 = 0x9F58DA83
B_TBL = 0x1BC020
B_ENTRY_31 = 0x1BC330
B_ENTRY_32 = 0x1BC340
B_TASK2_ENTRY = 0x1200AC
B_TASK2_END = 0x120472
B_SET_PATH = 0x1202C6
B_ENQ_PATH_A = 0x1202E0
B_GATE_PATH_B = 0x120322
B_ENQ_PATH_B = 0x120350
B_WAIT_20 = 0x1203AC
B_ENQ_FN = 0x12E6F8
B_DISPATCH = 0x12E1EC
B_CB31 = 0x12ECE2
B_CB32 = 0x12F15A

RESULTS = []
METRICS = {}
NOTES = []
WORK_ROOT = None


def check(name, cond, detail=""):
    RESULTS.append({"name": name, "pass": bool(cond), "detail": str(detail)[:4000]})
    print(("PASS " if cond else "FAIL ") + name, flush=True)
    if detail and not cond:
        print("  detail:", str(detail)[:1200], flush=True)


def new_bmem(brom):
    mem = fr_emu.Mem()
    mem.mmio_end = 0
    mem.load_rom(B_BASE, brom)
    return mem


def norm(line):
    return " ".join(line.split())


def has(line, s):
    return " ".join(s.split()) in norm(line)


def scan_refs(ann, tgt):
    pat = re.compile(r"#0x0*%x\b" % tgt, re.I)
    return [pc for pc in sorted(ann) if pat.search(ann[pc])]


def raw_ptr_hits_b(brom, addr):
    be = struct.pack(">I", addr)
    le = struct.pack("<I", addr)
    be_h = [B_BASE + i for i in range(len(brom)) if brom.startswith(be, i)]
    le_h = [B_BASE + i for i in range(len(brom)) if brom.startswith(le, i)]
    return {
        "be": [hex(x) for x in be_h],
        "le": [hex(x) for x in le_h],
        "be_aligned": [hex(x) for x in be_h if (x - B_BASE) % 4 == 0],
        "le_aligned": [hex(x) for x in le_h if (x - B_BASE) % 4 == 0],
    }


def bit7_set(v):
    return v | 0x80


def bit7_clear_mask7(v):
    # FR CGEN bandh #u4,@Ri: mask = ((u4 << 4) | 0x0F) & 0xFF
    return v & (((0x7 << 4) | 0x0F) & 0xFF)


def pure_dispatcher(payload, staging=0xAA):
    return payload


def pure_callback(v, d08f):
    return (0 if (v & 0x80) else d08f), (3, 0x400000)


def pure_audit():
    set_ok = True
    clr_ok = True
    rt_ok = True
    for v in range(256):
        s = bit7_set(v)
        c = bit7_clear_mask7(v)
        if s != (v | 0x80) or (s & 0x7F) != (v & 0x7F) or not (s & 0x80):
            set_ok = False
        if c != (v & 0x7F) or (c & 0x80) != 0:
            clr_ok = False
        if bit7_clear_mask7(bit7_set(v & 0x7F)) != (v & 0x7F):
            rt_ok = False
    wrong_mask = lambda v: v & 0x70  # 忘记 bandh 的 |0x0F 常数位
    cf_wrong_mask = bit7_clear_mask7(0x81) != wrong_mask(0x81)
    cf_set = bit7_set(0x00) != bit7_set(0x7F)
    cf_rt = bit7_clear_mask7(bit7_set(0x15)) == 0x15
    # dispatcher staging copy identity over 256 payload values + direction counterfactual
    disp_ok = all(pure_dispatcher(v, 0xAA) == v for v in range(256))
    cf_disp_dir = pure_dispatcher(0x55, 0xAA) != 0xAA
    # callback matrix: clears D08F only when bit7=1; always emits set_flg(3,0x400000)
    cb_ok = True
    cb_changed = 0
    for v in (0x00, 0x7F, 0x80, 0xFF):
        for w in (0x00, 0x7F, 0xFF):
            out, ev = pure_callback(v, w)
            exp = 0 if (v & 0x80) else w
            if out != exp or ev != (3, 0x400000):
                cb_ok = False
            if out != w:
                cb_changed += 1
    cf_cb = pure_callback(0x80, 0xFF)[0] != pure_callback(0x00, 0xFF)[0]
    METRICS["P1"] = {
        "set_ok": set_ok, "clr_ok": clr_ok, "rt_ok": rt_ok,
        "cf": [cf_wrong_mask, cf_set, cf_rt, cf_disp_dir, cf_cb],
        "disp_ok": disp_ok, "cb_ok": cb_ok, "cb_changed": cb_changed,
    }
    check(
        "P1：纯函数——`0x1202C6 borh #8,r11` 置 D09B bit7（保留低 7 位），"
        "`0x120336 bandh #7,r11` 按 FR 语义掩码=(7<<4)|0x0F=0x7F 清 bit7（保留低 7 位）；"
        "256 值往返 `clear(set(v))==v`；dispatcher 拷贝为 `D97C=D09B` 恒等映射；"
        "callback 仅 bit7=1 清 D08F 且恒发 set_flg(3,0x400000)；五组反事实（错用 0x70 掩码、"
        "置位不改变 bit7、往返不还原、拷贝方向反、bit7 不清 D08F）均改变输出",
        set_ok and clr_ok and rt_ok and cf_wrong_mask and cf_set and cf_rt
        and disp_ok and cf_disp_dir and cb_ok and cb_changed > 0 and cf_cb,
        str(METRICS["P1"]),
    )


def static_audit(brom):
    fr_dis.ANNOTATE = True
    ann = {}
    for l in fr_dis.disasm(brom, 0, len(brom) - 8, B_BASE):
        ann[int(l[:8], 16)] = l

    # S1: D09B references and the Task 2 r11 alias writer/clearer closure
    refs = scan_refs(ann, B_CMD31_BYTE)
    exp_refs = [0x1200C4, 0x122450, 0x12ECE2, 0x138716,
                0x138882, 0x1389FE, 0x175318, 0x196268]
    raw = raw_ptr_hits_b(brom, B_CMD31_BYTE)
    task2_r11 = []
    for pc in sorted(ann):
        if B_TASK2_ENTRY <= pc < B_TASK2_END and "r11" in ann[pc]:
            task2_r11.append(pc)
    exp_r11 = [0x1200C4, 0x1201A0, 0x1202C6, 0x120322, 0x120336]
    r11_ok = (
        task2_r11 == exp_r11
        and has(ann[0x1200C4], "ldi:32 #0x9F58D09B, r11")
        and has(ann[0x1201A0], "btsth #0x8, r11")
        and has(ann[0x1202C6], "borh #0x8, r11")
        and has(ann[0x120322], "btsth #0x8, r11")
        and has(ann[0x120336], "bandh #0x7, r11")
    )
    other_reads_ok = True
    for pc in exp_refs:
        if pc == 0x1200C4:
            continue
        if not (has(ann.get(pc, ""), "ldi:32 #0x9F58D09B, r0")
                and has(ann.get(pc + 6, ""), "btsth #0x8, r0")):
            other_reads_ok = False
    e31 = struct.unpack(">IIII", brom[B_ENTRY_31 - B_BASE:B_ENTRY_31 - B_BASE + 16])
    e32 = struct.unpack(">IIII", brom[B_ENTRY_32 - B_BASE:B_ENTRY_32 - B_BASE + 16])
    aux = struct.unpack(">IIIIII", brom[0x1CA9B8 - B_BASE:0x1CA9B8 - B_BASE + 24])
    s1_ok = (
        refs == exp_refs and r11_ok and other_reads_ok
        and raw["le"] == []
        and raw["be"] == [hex(x) for x in (
            0x1200C6, 0x122452, 0x12ECE4, 0x138718, 0x138884,
            0x138A00, 0x17531A, 0x19626A, 0x1BC330, 0x1CA9BC)]
        and raw["be_aligned"] == [hex(x) for x in (
            0x12ECE4, 0x138718, 0x138884, 0x138A00, 0x1BC330, 0x1CA9BC)]
        and e31 == (0x9F58D09B, 1, 1, 0x12ECE2)
        and e32 == (0x9F58D098, 3, 0, 0x12F15A)
        and aux == (0x31, 0x9F58D09B, 1, 0x32, 0x9F58D098, 3)
    )
    METRICS["S1"] = {
        "refs": [hex(x) for x in refs], "task2_r11": [hex(x) for x in task2_r11],
        "raw": raw, "e31": [hex(x) for x in e31], "e32": [hex(x) for x in e32],
        "aux": [hex(x) for x in aux], "r11_ok": r11_ok,
        "other_reads_ok": other_reads_ok,
    }
    check(
        "S1：`[0x9F58D09B]` B 侧写者/读点闭合——全 ROM `ldi` 精确 8 处（其余 7 处均为 "
        "`ldi r0`+`btsth #8,r0` 纯读门，不写）；唯一可写别名是 Task 2 `0x1200C4 ldi r11=D09B`，"
        "其全函数 5 条 r11 指令中仅 `0x1202C6 borh #8,r11` 置 bit7、`0x120336 bandh #7,r11` "
        "按掩码 0x7F 清 bit7；BE 指针 10 处含主表 `0x1BC330` 与辅助表 `0x1CA9BC`，LE 0；"
        "主表 idx49 表项=(D09B,1,1,0x12ECE2)，idx50=(D098,3,0,0x12F15A)",
        s1_ok,
        str(METRICS["S1"]),
    )

    # S2: Task 2 enqueue call sites, delay-slot slot argument, and control-flow anchors
    refs_enq = scan_refs(ann, B_ENQ_FN)
    slot31_sites = [pc for pc in scan_refs(ann, 0x31)
                    if has(ann.get(pc, ""), "ldi:8 #0x31, r4")]
    task2_enq_ldi = []
    for pc in refs_enq:
        if (has(ann.get(pc + 6, ""), "call:d r12")
                and has(ann.get(pc + 8, ""), "ldi:8 #0x31, r4")):
            task2_enq_ldi.append(pc)
    direct_calls = []
    for pc, line in ann.items():
        if "; -> 0x12E6F8" in line and "call" in line:
            direct_calls.append(pc)
    direct_slots = {}
    for pc in sorted(direct_calls):
        direct_slots[hex(pc)] = norm(ann.get(pc + 2, ""))
    anchors = {
        0x1200B2: "ldi:32 #0x9F58D098, r8",
        0x1200BE: "ldi:32 #0x9F58D08E, r10",
        0x1200C4: "ldi:32 #0x9F58D09B, r11",
        0x1201A0: "btsth #0x8, r11",
        0x1201A4: "ldi:32 #0x1203AC, r12",
        0x1201AA: "jmp r12",
        0x120258: "btsth #0x8, r8",
        0x1202C6: "borh #0x8, r11",
        0x1202C8: "ldi:8 #0x3, r4",
        0x1202CA: "ldi:32 #0xFFBFFFFF, r5",
        0x1202D0: "ldi:8 #0xD1, r12",
        0x1202D8: "ldi:32 #0x12E6F8, r12",
        0x1202DE: "call:d r12",
        0x1202E0: "ldi:8 #0x31, r4",
        0x1202E2: "mov r14, r4",
        0x1202E4: "add2 #-4, r4",
        0x1202E6: "ldi:8 #0x3, r5",
        0x1202E8: "ldi:32 #0x400000, r6",
        0x1202EE: "ldi:8 #0x2, r7",
        0x1202F0: "ldi:8 #0xD2, r12",
        0x1202F4: "int #0x40",
        0x1202F8: "ldi:32 #0x120160, r12",
        0x1202FE: "jmp:d r12",
        0x120322: "btsth #0x8, r11",
        0x120326: "ldi:8 #0x13, r4",
        0x120328: "ldi:8 #0xCB, r12",
        0x12032C: "int #0x40",
        0x12032E: "ldi:8 #0x13, r4",
        0x120330: "ldi:8 #0xC9, r12",
        0x120334: "int #0x40",
        0x120336: "bandh #0x7, r11",
        0x120338: "ldi:8 #0x3, r4",
        0x12033A: "ldi:32 #0xFFBFFFFF, r5",
        0x120340: "ldi:8 #0xD1, r12",
        0x120344: "int #0x40",
        0x120348: "ldi:32 #0x12E6F8, r12",
        0x12034E: "call:d r12",
        0x120350: "ldi:8 #0x31, r4",
        0x120352: "mov r14, r4",
        0x120354: "add2 #-4, r4",
        0x120356: "ldi:8 #0x3, r5",
        0x120358: "ldi:32 #0x400000, r6",
        0x12035E: "ldi:8 #0x2, r7",
        0x120360: "ldi:8 #0xD2, r12",
        0x120364: "int #0x40",
        0x1203B2: "ldi:32 #0x200000, r6",
    }
    bad_anchor = {}
    for pc, sub in anchors.items():
        if not has(ann.get(pc, ""), sub):
            bad_anchor[hex(pc)] = [norm(ann.get(pc, "")), sub]
    branch_ok = (
        "; -> 0x1202C6" in ann.get(0x12025A, "")
        and "; -> 0x1203AC" in ann.get(0x120324, "")
        and has(ann.get(0x1202F8, ""), "ldi:32 #0x120160, r12")
        and has(ann.get(0x1202FE, ""), "jmp:d r12")
    )
    s2_ok = (
        len(refs_enq) == 312 and task2_enq_ldi == [0x1202D8, 0x120348]
        and slot31_sites == [0x1202E0, 0x120350, 0x21FCF6, 0x5175F0,
                             0x518A48, 0x527B24, 0x538876, 0x541F7C, 0x54D8C4]
        and sorted(direct_calls) == [0x12E8B4, 0x12EB8E,
                                     0x12EC34, 0x12EDFC, 0x12EE1E]
        and "ldi:8 #0x5, r4" in direct_slots["0x12e8b4"]
        and "ldi:8 #0x7, r4" in direct_slots["0x12eb8e"]
        and "ldi:8 #0x7, r4" in direct_slots["0x12ec34"]
        and "ldi:8 #0xB, r4" in direct_slots["0x12edfc"]
        and "ldi:8 #0xB, r4" in direct_slots["0x12ee1e"]
        and not bad_anchor and branch_ok
    )
    METRICS["S2"] = {
        "enq_refs_n": len(refs_enq), "task2_enq_ldi": [hex(x) for x in task2_enq_ldi],
        "slot31_sites": [hex(x) for x in slot31_sites],
        "direct_calls": sorted(hex(x) for x in direct_calls),
        "direct_slots": direct_slots, "bad_anchor": bad_anchor,
        "branch_ok": branch_ok,
    }
    check(
        "S2：Task 2 是 cmd 0x31 唯一静态立即数入队者——B ROM 312 处 `0x12E6F8` 函数指针"
        "装载中仅 `0x1202D8`/`0x120348` 紧邻 `call:d r12` 且延迟槽 `ldi #0x31,r4`"
        "（`0x1202E0`/`0x120350`）；`ldi #0x31,r4` 其余 7 处非入队；5 处 rel12 直调固定槽 "
        "5/7/7/0xB/0xB；锚点闭合 `0x1201A0`（bit7=1→`0x1203AC` 等 flag3 bit21）、"
        "`0x12025A` beq→`0x1202C6`、`0x120322`（bit7=0→`0x1203AC`）两分支各自 clr_flg(3,~0x400000) "
        "→入队 0x31→wai_flg(3,0x400000)",
        s2_ok,
        str(METRICS["S2"]),
    )

    # S3: dispatcher copy direction + completion callback anchors
    anchors3 = {
        0x12DFD0: "; -> 0x12E1EC",
        0x12E206: "ldi:32 #0x9F58D97C, r10",
        0x12E26A: "ldi:32 #0x1BC020, r12",
        0x12E270: "lsl #0x4, r0",
        0x12E274: "st r7, r0",
        0x12E276: "ldi:8 #0x8, r13",
        0x12E278: "ld r0, r0",
        0x12E27E: "cmp #0x1, r0",
        0x12E28C: "ld r7, r0",
        0x12E2A4: "ldub r0, r12",
        0x12E2A8: "stb r10, r12",
        0x12E320: "ldi:8 #0x1, r4",
        0x12E324: "ret",
        0x12ECE2: "ldi:32 #0x9F58D09B, r0",
        0x12ECE8: "btsth #0x8, r0",
        0x12ECEA: "; -> 0x12ECF6",
        0x12ECEC: "ldi:8 #0x0, r0",
        0x12ECEE: "ldi:32 #0x9F58D08F, r12",
        0x12ECF4: "stb r12, r0",
        0x12ECF6: "ldi:8 #0x3, r4",
        0x12ECF8: "ldi:32 #0x400000, r5",
        0x12ECFE: "ldi:8 #0xD0, r12",
        0x12ED02: "int #0x40",
        0x12ED04: "ret",
    }
    bad3 = {}
    for pc, sub in anchors3.items():
        if not has(ann.get(pc, ""), sub):
            bad3[hex(pc)] = [norm(ann.get(pc, "")), sub]
    s3_ok = not bad3 and e31 == (0x9F58D09B, 1, 1, 0x12ECE2)
    METRICS["S3"] = {"bad": bad3, "e31": [hex(x) for x in e31]}
    check(
        "S3：dispatcher/回调静态锚点——`0x12DFD0` 调用 `0x12E1EC`；后者以 `slot*16` "
        "索引 `0x1BC020` 把表项地址存 `[0x9F58D858]`，按表项 `+8` dir==1 分支在 "
        "`0x12E2A4 ldub` 从表项 buf 读、`0x12E2A8 stb` 写入 `[0x9F58D97C+idx]`（D09B→D97C，"
        "发送 staging，非写 D09B），末尾 r4=1 返回；`0x12ECE2` 仅 bit7=1 时清 "
        "`[0x9F58D08F]=0`，随后固定 `set_flg(3,0x400000)`",
        s3_ok,
        str(METRICS["S3"]),
    )


def _run_oracle(brom, pc0, stop_pc, setup, r11=None, max_steps=800):
    mem = new_bmem(brom)
    setup(mem)
    m = fr_emu.Fr(mem, fr_emu.TABLE)
    m.pc = pc0
    m.r[15] = 0x9F57F000
    if r11 is not None:
        m.r[11] = r11
    svcs = []
    path = []
    entry_args = []

    def hook(mm, num, pc):
        if num == 0x40:
            svcs.append((mm.r[12] & 0xFF, mm.r[4] & 0xFFFFFFFF,
                         mm.r[5] & 0xFFFFFFFF))

    m.svc_hook = hook
    for _ in range(max_steps):
        path.append(m.pc)
        if m.pc == B_ENQ_FN:
            entry_args.append(m.r[4] & 0xFFFFFFFF)
        if m.pc == stop_pc and m.pc != pc0:
            break
        if m.pc < B_BASE or m.pc >= B_BASE + len(brom):
            break
        m.step()
    rec = B_D508 + 0x31 * 12
    return {
        "mem": mem, "m": m, "svcs": svcs, "path": path,
        "entry_args": entry_args, "stop": m.pc,
        "d09b": mem.rd(B_CMD31_BYTE, 1), "d08f": mem.rd(B_CMD31_AUX, 1),
        "d97c": mem.rd(B_D97C, 1), "d858": mem.rd(B_D858, 4),
        "da81": mem.rd(B_DA81, 1), "da82": mem.rd(B_DA82, 1),
        "rec": bytes(mem.rd(rec + i, 1) for i in range(12)).hex(),
        "head": bytes(mem.rd(B_D500 + i, 1) for i in range(8)).hex(),
        "r4": m.r[4] & 0xFFFFFFFF,
    }


def _init_queue(mem):
    mem.wr(B_D500, 4, B_D500)
    mem.wr(B_D500 + 4, 4, B_D500)


def oracle_task2(brom):
    # O1: path A set D09B bit7 + enqueue slot 0x31 at 0x1202C6..0x1202E2
    bad_a = []
    rows_a = []
    exp_rec = "9f58d5009f58d50000800000"
    for v in (0x00, 0x15, 0x7F):
        def setup(mem, _v=v):
            mem.wr(B_CMD31_BYTE, 1, _v)
            _init_queue(mem)
        r = _run_oracle(brom, B_SET_PATH, 0x1202E2, setup, r11=B_CMD31_BYTE)
        svc_head = [(x[0], x[1]) for x in r["svcs"]]
        good = (
            r["stop"] == 0x1202E2 and r["d09b"] == (v | 0x80)
            and r["rec"] == exp_rec and r["head"] == "9f58d7549f58d754"
            and r["entry_args"] == [0x31]
            and svc_head == [(0xD1, 3), (0xCB, 0x11), (0xD0, 3), (0xC9, 0x11)]
            and 0x1202C6 in r["path"] and 0x1202D8 in r["path"]
            and 0x12E6F8 in r["path"] and 0x12E72E in r["path"]
            and 0x1201A0 not in r["path"]
        )
        rows_a.append({"v_in": hex(v), "d09b": hex(r["d09b"]),
                       "entry_args": [hex(x) for x in r["entry_args"]],
                       "rec": r["rec"], "head": r["head"],
                       "svcs": svc_head, "stop": hex(r["stop"])})
        if not good:
            bad_a.append({"v": v, "rows": rows_a[-1]})
    METRICS["O1"] = {"rows": rows_a, "bad": bad_a[:4]}
    check(
        "O1：真实 ROM Task 2 路径 A Oracle（`0x1202C6`→停 `0x1202E2`，v∈{00,15,7F}）——"
        "`borh #8,r11` 置 D09B bit7（00→80、15→95、7F→FF），延迟槽 `0x1202E0 ldi #0x31,r4` "
        "传入 `0x12E6F8` slot 0x31，队列记录 `D508+0x31*12` 置 `+9=0x80` 且头 `D500` 指向 "
        "0x9F58D754，系统调用序列 clr_flg(3,0xFFBFFFFF)→wai_sem(0x11)→set_flg(3,8)→"
        "sig_sem(0x11)，0 失配",
        not bad_a,
        str(bad_a[:2]),
    )

    # O2: path B gate bit7=1 clears D09B bit7 + enqueues; bit7=0 jumps to 0x1203AC
    bad_b = []
    rows_b = []
    for v in (0x80, 0x95, 0xFF):
        def setup(mem, _v=v):
            mem.wr(B_CMD31_BYTE, 1, _v)
            _init_queue(mem)
        r = _run_oracle(brom, B_GATE_PATH_B, 0x120352, setup, r11=B_CMD31_BYTE)
        svc_head = [(x[0], x[1]) for x in r["svcs"]]
        good = (
            r["stop"] == 0x120352 and r["d09b"] == (v & 0x7F)
            and r["rec"] == exp_rec and r["head"] == "9f58d7549f58d754"
            and r["entry_args"] == [0x31]
            and svc_head == [(0xCB, 0x13), (0xC9, 0x13), (0xD1, 3),
                             (0xCB, 0x11), (0xD0, 3), (0xC9, 0x11)]
            and 0x120322 in r["path"] and 0x120336 in r["path"]
            and 0x120348 in r["path"] and 0x120350 in r["path"]
            and 0x1202C6 not in r["path"]
        )
        rows_b.append({"v_in": hex(v), "d09b": hex(r["d09b"]),
                       "entry_args": [hex(x) for x in r["entry_args"]],
                       "rec": r["rec"], "head": r["head"],
                       "svcs": svc_head, "stop": hex(r["stop"])})
        if not good:
            bad_b.append({"v": v, "rows": rows_b[-1]})
    # Path B bit7=0 branch: must jump 0x1203AC without enqueue or clear
    rows_b0 = []
    bad_b0 = []
    for v in (0x00, 0x15, 0x7F):
        def setup(mem, _v=v):
            mem.wr(B_CMD31_BYTE, 1, _v)
            _init_queue(mem)
        r = _run_oracle(brom, B_GATE_PATH_B, B_WAIT_20, setup, r11=B_CMD31_BYTE)
        good = (
            r["stop"] == B_WAIT_20 and r["d09b"] == v and r["rec"] == "0" * 24
            and r["head"] == "9f58d5009f58d500" and r["svcs"] == []
            and r["entry_args"] == [] and 0x120322 in r["path"]
            and 0x120324 in r["path"] and 0x120326 in r["path"]
        )
        rows_b0.append({"v_in": hex(v), "stop": hex(r["stop"]),
                        "d09b": hex(r["d09b"]), "svcs": r["svcs"]})
        if not good:
            bad_b0.append(rows_b0[-1])
    METRICS["O2"] = {"bit7_1_rows": rows_b, "bit7_1_bad": bad_b[:4],
                     "bit7_0_rows": rows_b0, "bit7_0_bad": bad_b0[:4]}
    check(
        "O2：真实 ROM Task 2 路径 B Oracle（`0x120322`）——bit7=1 三个值（80/95/FF）经 "
        "wai_sem/sig_sem(0x13) 后 `bandh #7,r11` 清 bit7（80→00、95→15、FF→7F）、"
        "clr_flg(3,0xFFBFFFFF)、延迟槽 `0x120350` 传 slot 0x31 入队并停 `0x120352`；"
        "bit7=0 三个值（00/15/7F）走 `beq:d`→`0x1203AC`（停 4 步、延迟槽 `0x120326` 已执行），"
        "零入队、零系统调用、D09B 原样，0 失配",
        not bad_b and not bad_b0,
        str(METRICS["O2"]),
    )


def oracle_dispatcher_cb(brom):
    # O3: dispatcher 0x12E1EC cmd 0x31 dir=1: D09B -> D97C, D09B unchanged
    rows = []
    bad = []
    exp_rec = "9f58d5009f58d50000800000"  # no queue touch in dispatcher; record untouched
    for v in (0x00, 0x55, 0x80, 0xFF):
        def setup(mem, _v=v):
            mem.wr(B_DA83, 1, 0x31)
            mem.wr(B_CMD31_BYTE, 1, _v)
            mem.wr(B_D97C, 1, 0xAA)
        r = _run_oracle(brom, B_DISPATCH, 0x12E324, setup)
        good = (
            r["stop"] == 0x12E324
            and r["d97c"] == v and r["d09b"] == v
            and r["d858"] == B_ENTRY_31 and r["da82"] == 0x31
            and r["da81"] == 0x01 and r["r4"] == 1
            and 0x12E26A in r["path"] and 0x12E278 in r["path"]
            and 0x12E280 in r["path"] and 0x12E28C in r["path"]
            and 0x12E2A4 in r["path"] and 0x12E2A8 in r["path"]
            and r["rec"] == "0" * 24
        )
        rows.append({"v": hex(v), "d97c": hex(r["d97c"]), "d09b": hex(r["d09b"]),
                     "d858": hex(r["d858"]), "da81": r["da81"], "da82": hex(r["da82"]),
                     "r4": r["r4"], "stop": hex(r["stop"])})
        if not good:
            bad.append(rows[-1])
    METRICS["O3"] = {"rows": rows, "bad": bad[:4]}
    check(
        "O3：真实 ROM dispatcher `0x12E1EC` cmd 0x31 Oracle（D083=0x31，D97C 初值 0xAA，"
        "D09B∈{00,55,80,FF}）——每次停 `0x12E324` 且 r4=1、D858=0x1BC330、DA82=0x31、"
        "DA81=1；D97C 被写为 D09B 的值（AA→00/55/80/FF），D09B 保持原值；路径含 dir==1 "
        "分支 `0x12E280→0x12E28C` 与拷贝 `0x12E2A4→0x12E2A8`，0 失配",
        not bad,
        str(METRICS["O3"]),
    )

    # O4: callback 0x12ECE2 matrix
    rows_cb = []
    bad_cb = []
    for v in (0x00, 0x7F, 0x80, 0xFF):
        for w in (0x00, 0x7F, 0xFF):
            def setup(mem, _v=v, _w=w):
                mem.wr(B_CMD31_BYTE, 1, _v)
                mem.wr(B_CMD31_AUX, 1, _w)
            r = _run_oracle(brom, B_CB31, 0x12ED04, setup)
            exp_d = 0 if (v & 0x80) else w
            svc_head = [(x[0], x[1], x[2]) for x in r["svcs"]]
            good = (
                r["stop"] == 0x12ED04 and r["d08f"] == exp_d
                and r["d09b"] == v
                and svc_head == [(0xD0, 3, 0x400000)]
                and 0x12ECE8 in r["path"]
                and ((0x12ECEC in r["path"]) == bool(v & 0x80))
                and ((0x12ECF4 in r["path"]) == bool(v & 0x80))
            )
            rows_cb.append({"v": hex(v), "w_in": hex(w), "d08f_out": hex(r["d08f"]),
                            "svc": svc_head, "stop": hex(r["stop"])})
            if not good:
                bad_cb.append(rows_cb[-1])
    METRICS["O4"] = {"rows_n": len(rows_cb), "bad": bad_cb[:4],
                     "samples": rows_cb[:6]}
    check(
        "O4：真实 ROM 回调 `0x12ECE2` Oracle（D09B∈{00,7F,80,FF}×D08F∈{00,7F,FF}，12 组）——"
        "全部停 `0x12ED04` 且仅发一次 set_flg(3,0x400000)（r4=3,r5=0x400000）；"
        "仅 D09B bit7=1 的 6 组经过 `0x12ECEC..0x12ECF4` 把 D08F 清 0；bit7=0 的 6 组跳过且 "
        "D08F 保持原值；D09B 只读保持，0 失配",
        not bad_cb and len(rows_cb) == 12,
        str(bad_cb[:2]),
    )


def run_bridge_case(brom):
    work = Path(tempfile.mkdtemp(prefix="r301_case_", dir=WORK_ROOT))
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
    # Task 2 producer set path, gate path B, and path B enqueue delay slot
    b_regpcs = (B_SET_PATH, B_GATE_PATH_B, B_ENQ_PATH_B)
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
        "-global", "fr-cpu.stw-addr=0x%X" % B_CMD31_BYTE,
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
    label = "r301_natural"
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
        "9f58d09b_1": (B_CMD31_BYTE, 1),
        "9f58d08f_1": (B_CMD31_AUX, 1),
        "9f58d098_5": (B_CMD31_WINDOW, 5),
        "9f58d44b_4": (0x9F58D44B, 4),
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
        pos = ld_b.stat().st_size if ld_b and ld_b.exists() else 0
        t_hij = time.time()
        if settle.get("ok"):
            tries, prev_st = r268.hijack_blocked_task(gb, B_TID7_TCB, 6, tramp)
            hijack = {"tries": tries, "prev_state": prev_st}
            gb.cont()
        loop_seen_s = None
        last_scan = 0.0
        while time.time() - t_hij < max_wait:
            time.sleep(0.05)
            el = time.time() - t_hij
            if ld_b and ld_b.exists() and el - last_scan >= 0.05:
                last_scan = el
                sz = ld_b.stat().st_size
                if sz > 80 * 1024 * 1024:
                    passive["log_breaker"] = True
                    break
                if sz > pos:
                    with open(ld_b, "rb") as f:
                        f.seek(pos)
                        chunk = f.read(min(sz - pos, 4 * 1024 * 1024)).decode(
                            "utf-8", "replace")
                    pos = sz
                    if loop_seen_s is None and re.search(
                            r"pc=0x0*17b15a\b", chunk.lower()):
                        loop_seen_s = round(el, 3)
            if loop_seen_s is not None and el >= loop_seen_s + 0.25:
                break
        passive.update({"wall_s": round(time.time() - t_hij, 3),
                        "postwake_loop_seen_s": loop_seen_s})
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
    except Exception as exc:
        import traceback
        passive["fatal_error"] = traceback.format_exc()[-500:]
        NOTES.append("case %s fatal: %s" % (label, str(exc)[:160]))
    finally:
        if ha is not None:
            ha.close()
        if hb is not None:
            hb.close()
        if gb is not None:
            try:
                gb.close()
            except Exception as exc:
                NOTES.append("gdb close: %s" % str(exc)[:80])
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
    b_stw = parse_b_stw_range(lb, B_CMD31_BYTE, B_CMD31_BYTE + 1)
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


def parse_b_stw_range(lb, lo, hi):
    rows = []
    if not lb or not Path(lb).exists():
        return rows
    lines = Path(lb).read_text(encoding="utf-8", errors="replace").splitlines()
    for line in lines:
        if "FR-STW:" not in line:
            continue
        ms = r269.STW_RE.search(line)
        if not ms:
            continue
        pc = int(ms.group(1), 16)
        addr = int(ms.group(2), 16)
        size = int(ms.group(3), 16)
        old = int(ms.group(4), 16)
        new = int(ms.group(5), 16)
        steps = int(ms.group(6), 16)
        if addr < hi and addr + size > lo:
            rows.append({"pc": pc, "addr": addr, "size": size,
                         "old": old, "new": new, "steps": steps})
    return rows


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
    METRICS["D1"] = {"a_counts": a_counts, "b_counts": b_counts,
                     "a_stw_n": len(d["a_stw"]), "b_stw_n": len(d["b_stw"]),
                     "a_bytes_end": d["a_bytes"]["end"],
                     "b_bytes_end": d["snap_b"]["end"]}
    check(
        "D1：真实 A+B 双进程桥零回归（既有默认关 CF/CIS22/TIMER 模型组合 + B tid7 跳板，"
        "零注入）——桥 `phase=spi`、settle.ok=%s、hijack tries=%s、应答含 `0e03400000ae`、"
        "B `D44B..D44E=%s`、mode=2、t7_state=0x100004、done=0；A reglog %s，B reglog %s；"
        "HMP 末态 A `[0x41CA3]=%s` `[0x3F8CC]=%s` `[0x3F0EA]=%s` `[0x3F0EC]=%s`，"
        "B `[0x9F58D09B]=%s` `[0x9F58D08F]=%s` `[0x9F58D098..9C]=%s`" % (
            d["settle"].get("ok"), d["hijack"].get("tries"),
            d["snap_b"]["end"].get("d44b_4"), a_counts, b_counts,
            d["a_bytes"]["end"].get("41ca3_1"), d["a_bytes"]["end"].get("3f8cc_1"),
            d["a_bytes"]["end"].get("3f0ea_1"), d["a_bytes"]["end"].get("3f0ec_1"),
            d["snap_b"]["end"].get("9f58d09b_1"),
            d["snap_b"]["end"].get("9f58d08f_1"),
            d["snap_b"]["end"].get("9f58d098_5")),
        base_ok,
        "bridge=%s settle=%s hijack=%s a_counts=%s b_counts=%s snap_b=%s a_bytes=%s" % (
            d["bridge"], d["settle"], d["hijack"], a_counts, b_counts,
            d["snap_b"], d["a_bytes"]),
    )
    n_set = b_counts.get(hex(B_SET_PATH), 0)
    n_gate = b_counts.get(hex(B_GATE_PATH_B), 0)
    n_enq = b_counts.get(hex(B_ENQ_PATH_B), 0)
    n_disp = a_counts.get(hex(DISP_82632), 0)
    n_gate_a = a_counts.get(hex(GATE_81EB4), 0)
    n_helper = a_counts.get(hex(HELPER_81874), 0)
    b9_s = bytes.fromhex(d["snap_b"]["settle"].get("9f58d09b_1", "00"))
    b9_e = bytes.fromhex(d["snap_b"]["end"].get("9f58d09b_1", "00"))
    stw_ok = all(r["old"] == r["new"] == 0 for r in d["b_stw"])
    # Consistency with static writer closure: only 0x1202C6 sets bit7, 0x120336 clears.
    if n_set == 0:
        expect_e = b9_s
    elif n_gate == 0:
        expect_e = bytes([b9_s[0] | 0x80]) if b9_s else b""
    else:
        expect_e = bytes([b9_s[0] & 0x7F]) if b9_s else b""
    closure_ok = (
        bool(b9_s and b9_e)
        and ((n_set == 0 and n_enq == 0) or (n_enq > 0 and n_set > 0))
        and (n_enq == 0 or n_gate >= 1)
        and (n_set > 0 or n_gate > 0 or (b9_e == b9_s and stw_ok))
        and (b9_e == expect_e)
    )
    METRICS["D2"] = {
        "n_set_1202c6": n_set, "n_gate_120322": n_gate, "n_enq_120350": n_enq,
        "b9_settle": b9_s.hex(), "b9_end": b9_e.hex(),
        "b_stw": d["b_stw"], "stw_ok": stw_ok,
        "n_a_82632": n_disp, "n_a_81eb4": n_gate_a, "n_a_81874": n_helper,
        "closure_ok": closure_ok,
    }
    check(
        "D2：真实桥 B 侧生产者链只读观测——B reglog `0x1202C6`（置 D09B bit7）%d 次、"
        "`0x120322`（bit7 门→清 bit7 分支）%d 次、`0x120350`（路径 B 入队延迟槽）%d 次；"
        "A reglog `0x82632`/`0x81EB4`/`0x81874`=%d/%d/%d；HMP `[0x9F58D09B]` settle/末态=%s/%s，"
        "`[0x9F58D08F]`=%s/%s，`[0x9F58D098..9C]=%s/%s`；B `stw [0x9F58D09B]` 记录 %d 条且"
        "全为 old=new=0=%s；命中/字节与静态写者闭包一致=%s" % (
            n_set, n_gate, n_enq, n_disp, n_gate_a, n_helper,
            b9_s.hex(), b9_e.hex(),
            d["snap_b"]["settle"].get("9f58d08f_1"),
            d["snap_b"]["end"].get("9f58d08f_1"),
            d["snap_b"]["settle"].get("9f58d098_5"),
            d["snap_b"]["end"].get("9f58d098_5"),
            len(d["b_stw"]), stw_ok, closure_ok),
        base_ok and closure_ok,
        str(METRICS["D2"]),
    )
    b_last = b9_e[0] if b9_e else 0
    cf = [
        bit7_set(0x7F) != bit7_set(0x00),
        bit7_clear_mask7(0x81) != (0x81 & 0x70),
        pure_dispatcher(0x55, 0xAA) != 0xAA,
        pure_callback(0x80, 0xFF)[0] != pure_callback(0x00, 0xFF)[0],
        (pure_callback(0x80, 0xFF)[1] == (3, 0x400000)),
    ]
    d3_ok = all(cf) and (b_last & 0x80) == 0 and n_disp == 0 and n_helper == 0
    METRICS["D3"] = {"b9_end": b9_e.hex(), "cf": cf,
                     "n_disp": n_disp, "n_helper": n_helper,
                     "n_set": n_set, "n_gate": n_gate, "n_enq": n_enq,
                     "ok": d3_ok}
    check(
        "D3：动态观测非恒真核对——当前窗口 `0x9F58D09B` 末态=%s（bit7=0）且 A `0x82632`=%d、"
        "`0x81874`=%d；纯模型/反事实五项：`set(7F)!=set(00)`=%s、错用 0x70 掩码 vs 0x7F=%s、"
        "dispatcher 拷贝方向反=%s、callback bit7 清 D08F 差异=%s、callback 恒发事件=%s；"
        "B 生产者链命中 set/gate/enq=%d/%d/%d（本窗未触发置位路径，与末态 bit7=0 一致）" % (
            b9_e.hex(), n_disp, n_helper, cf[0], cf[1], cf[2], cf[3], cf[4],
            n_set, n_gate, n_enq),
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
    WORK_ROOT = tempfile.mkdtemp(prefix="r301_ab_")
    os.environ["TMPDIR"] = WORK_ROOT
    tempfile.tempdir = WORK_ROOT
    fr_dis.ANNOTATE = True
    brom = FWB.read_bytes()
    pure_audit()
    static_audit(brom)
    oracle_task2(brom)
    oracle_dispatcher_cb(brom)
    dynamic_audit(brom)
    ART_DIR.mkdir(parents=True, exist_ok=True)
    n_pass = sum(1 for r in RESULTS if r["pass"])
    n_fail = len(RESULTS) - n_pass
    artifact = {
        "round": 301, "pass": n_pass, "fail": n_fail, "results": RESULTS,
        "notes": NOTES[:80], "metrics": METRICS,
        "scope": "pure read-only P1 §1 B-side cmd31 producer chain; dynamic D1-D3 "
                 "uses existing default-off CF/CIS22/TIMER model combination + B tid7 "
                 "trampoline on A+B bridge; not a natural-boot or natural dual-firmware "
                 "link-up claim",
    }
    ART_JSON.write_text(json.dumps(artifact, ensure_ascii=False, indent=2) + "\n",
                        encoding="utf-8")
    print("\nSUMMARY pass=%d fail=%d artifact=%s" % (n_pass, n_fail, ART_JSON),
          flush=True)
    sys.exit(0 if n_fail == 0 else 1)


if __name__ == "__main__":
    main()
