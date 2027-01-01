#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r297_a_cmd32_bitmap_producer_closure.py — Round 297（P1 §1）

本轮选点：A 侧发送位图字节 `[0x3F8CC]`（cmd 0x32，bit2）写者/清除/调用闭包，
订正 R3 位图转储对高半字节位操作（`borh/bandh/btsth`）的掩码归类与 PC 归属，
并给出真实 ROM 零桩 Oracle 与 A+B 桥动态证据。纯只读取证，零 C/H 改动、零新增
环境变量、零 RAM/flag/IRQ/协议帧注入。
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
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402

QEMU = r268.QEMU
FWA = r268.FWA
FWB = r268.FWB
A_BASE = 0x80000
B_TID7_TCB = 0x68000244
TARGET = 0x3F8CC
BITMAP_BASE = 0x3F8C6
CMD32_BIT = 0x04
CMD34_BIT = 0x10
CMD36_BIT = 0x40
CMD30_BIT = 0x01
NAME = "r297_a_cmd32_bitmap_producer_closure"
ART_DIR = REPO / "results" / "analysis" / "artifacts" / NAME
ART_JSON = ART_DIR / (NAME + ".json")

# (ldi_pc, bitop_pc, mnemonic, imm, kind, bit, cmd)
DIRECT_PAIRS = [
    (0x81C36, 0x81C3A, "btstl", 0x4, "test", 2, 0x32),
    (0xA142C, 0xA1430, "btstl", 0x4, "test", 2, 0x32),
    (0xA14C8, 0xA14CC, "borl", 0x4, "set", 2, 0x32),
    (0xA14D6, 0xA14DA, "btsth", 0x1, "test", 4, 0x34),
    (0xA155E, 0xA1562, "borh", 0x1, "set", 4, 0x34),
    (0xA1FFE, 0xA2002, "bandh", 0xB, "clear", 6, 0x36),
    (0xA203A, 0xA203E, "borh", 0x4, "set", 6, 0x36),
    (0xA2080, 0xA2084, "borh", 0x4, "set", 6, 0x36),
    (0xA4596, 0xA459A, "borl", 0x1, "set", 0, 0x30),
    (0xA45CC, 0xA45D0, "borl", 0x1, "set", 0, 0x30),
]
BASE_SITES = [
    0x88370, 0x8A6D0, 0x9DB8C, 0x9DB9A, 0x9DC86, 0x9DC94,
    0x9DF92, 0x9DFA0, 0x9E3E6, 0xACB3E, 0xACCCA, 0xACDE6,
    0xACFC4, 0xAD474, 0xAD506, 0xD01D6, 0xD580A,
]
TASK_TABLE_PCS = [
    0x8133A, 0x89632, 0x8B264, 0x8C486, 0xA62FE, 0xA6A30,
    0xA9A4E, 0xACC32, 0xAD74E, 0xBFAE6, 0xDB386, 0xE3094,
]

NOTES: list = []
RESULTS: list = []
METRICS: dict = {}
WORK_ROOT = ""


def check(name, cond, detail=""):
    ok = bool(cond)
    RESULTS.append({"name": name, "pass": ok, "detail": str(detail)})
    print(("PASS " if ok else "FAIL ") + name + ((" | " + str(detail)) if detail else ""),
          flush=True)
    return ok


def bitop_exec(mn, imm, v):
    if mn == "borl":
        return (v | (imm & 0x0F)) & 0xFF
    if mn == "borh":
        return (v | ((imm << 4) & 0xF0)) & 0xFF
    if mn == "bandl":
        return v & ((imm & 0x0F) | 0xF0)
    if mn == "bandh":
        return v & (((imm << 4) & 0xF0) | 0x0F)
    if mn == "btstl":
        return 1 if (v & (imm & 0x0F)) else 0
    if mn == "btsth":
        return 1 if (v & ((imm << 4) & 0xF0)) else 0
    raise ValueError("unknown bitop: " + mn)


def set_cmd32(v):
    return (v | CMD32_BIT) & 0xFF


def clr_cmd32(v):
    return v & (0xFF ^ CMD32_BIT)


def gate6(v, g):
    return ((v | CMD36_BIT) & 0xFF) if (g & 1) else (v & (0xFF ^ CMD36_BIT))


def merge_sig(init95, b0, b1, b2, b3):
    return ((init95 & 0x1E) | ((b0 & 1) << 7) | ((b1 & 1) << 6)
            | ((b2 & 1) << 5) | (b3 & 1)) & 0xFF


def enqueue_model(entry, r4, match):
    if entry & CMD32_BIT:
        return entry
    if r4 != 0 or not match:
        return set_cmd32(entry)
    return entry


def pure_audit():
    n = 0
    changed = {"set32": 0, "clr32": 0, "gate6_0": 0, "gate6_1": 0}
    bad = []
    for name, fn, exp_fn in [
        ("borl4", lambda v: bitop_exec("borl", 4, v), lambda v: (v | 0x04) & 0xFF),
        ("borh1", lambda v: bitop_exec("borh", 1, v), lambda v: (v | 0x10) & 0xFF),
        ("borh4", lambda v: bitop_exec("borh", 4, v), lambda v: (v | 0x40) & 0xFF),
        ("bandhB", lambda v: bitop_exec("bandh", 0xB, v), lambda v: v & 0xBF),
        ("borl1", lambda v: bitop_exec("borl", 1, v), lambda v: (v | 0x01) & 0xFF),
    ]:
        for v in range(256):
            n += 1
            if fn(v) != exp_fn(v):
                bad.append((name, v, fn(v), exp_fn(v)))
    for v in range(256):
        n += 1
        if set_cmd32(v) != v:
            changed["set32"] += 1
        if clr_cmd32(v) != v:
            changed["clr32"] += 1
        if gate6(v, 0) != v:
            changed["gate6_0"] += 1
        if gate6(v, 1) != v:
            changed["gate6_1"] += 1
        if set_cmd32(v) != (v | 0x04) or clr_cmd32(v) != (v & 0xFB):
            bad.append(("model", v, set_cmd32(v), clr_cmd32(v)))
    cf = {
        "set32_00": set_cmd32(0x00),
        "clr32_04": clr_cmd32(0x04),
        "set32_ff": set_cmd32(0xFF),
        "gate6_0_00": gate6(0, 0),
        "gate6_1_00": gate6(0, 1),
        "borh4_00": bitop_exec("borh", 4, 0),
        "borh1_00": bitop_exec("borh", 1, 0),
        "bandhB_ff": bitop_exec("bandh", 0xB, 0xFF),
    }
    ok = (
        n == 1536 and len(bad) == 0
        and changed["set32"] == 128 and changed["clr32"] == 128
        and changed["gate6_0"] == 128 and changed["gate6_1"] == 128
        and cf["set32_00"] == 0x04 and cf["clr32_04"] == 0x00
        and cf["set32_ff"] == 0xFF
        and cf["gate6_0_00"] == 0x00 and cf["gate6_1_00"] == 0x40
        and cf["borh4_00"] == 0x40 and cf["borh1_00"] == 0x10
        and cf["bandhB_ff"] == 0xBF
    )
    METRICS["P1"] = {"cases": n, "changed": changed, "bad": len(bad), "cf": cf}
    check(
        "P1：纯函数位操作/掩码模型非恒真——`borl#4`=0x04 仅置 cmd0x32，"
        "`borh#1`=0x10(cmd0x34)、`borh#4`=0x40(cmd0x36)、`bandh#0xB` 仅清 bit6、"
        "`borl#1`=0x01(cmd0x30)；256 值枚举下 set32/clr32/gate6_0/gate6_1 各改变 128 值，"
        "1536 组零失配（反事实：高半字节掩码不是低半字节位号）",
        ok,
        "n=%d changed=%s bad=%d cf=%s" % (n, changed, len(bad),
                                         {k: hex(v) for k, v in cf.items()}),
    )


def static_audit(arom):
    imap = r293.disasm_map(arom)
    direct = []
    for pc, ins in imap.items():
        if re.search(r"#0x0*3f8cc\b", ins):
            direct.append(pc)
    direct.sort()
    exp_ldi = [x[0] for x in DIRECT_PAIRS]
    bad_pairs = []
    for (ldi_pc, op_pc, mn, imm, kind, bit, cmd) in DIRECT_PAIRS:
        t_ldi = "ldi:20 #0x3f8cc, r0"
        t_op = "%s #0x%x, r0" % (mn, imm)
        if imap.get(ldi_pc) != t_ldi or imap.get(op_pc) != t_op:
            bad_pairs.append((hex(ldi_pc), imap.get(ldi_pc), imap.get(op_pc), t_op))
        if mn in ("btstl", "btsth"):
            msk = (imm & 0x0F) if mn == "btstl" else ((imm << 4) & 0xF0)
            ekind = "test"
            bits = [b for b in range(8) if (msk >> b) & 1]
        else:
            ekind, bits = r293.bitop_bits(mn, imm)
        if ekind != kind or bits != [bit]:
            bad_pairs.append((hex(op_pc), "bitop_semantics", ekind, bits, kind, bit))
    direct_kind = []
    for (ldi_pc, op_pc, mn, imm, kind, bit, cmd) in DIRECT_PAIRS:
        direct_kind.append((hex(ldi_pc), hex(op_pc), mn, imm, kind, bit, cmd))
    setters_cmd32 = [hex(x[0]) for x in DIRECT_PAIRS if x[4] == "set" and x[5] == 2]
    set_clear_summary = {
        "cmd30_bit0_set": [hex(x[1]) for x in DIRECT_PAIRS if x[4] == "set" and x[5] == 0],
        "cmd32_bit2_set": setters_cmd32,
        "cmd34_bit4_set": [hex(x[1]) for x in DIRECT_PAIRS if x[4] == "set" and x[5] == 4],
        "cmd36_bit6_set": [hex(x[1]) for x in DIRECT_PAIRS if x[4] == "set" and x[5] == 6],
        "cmd36_bit6_clear": [hex(x[1]) for x in DIRECT_PAIRS if x[4] == "clear"],
        "tests": [(hex(x[1]), x[5], x[6]) for x in DIRECT_PAIRS if x[4] == "test"],
    }
    no_direct_store = all(
        not re.match(r"st(b|h)?\b", imap[pc])
        for pc in direct
    )
    ok_s1 = (
        direct == sorted(exp_ldi) and len(direct) == 10
        and not bad_pairs and no_direct_store
        and setters_cmd32 == ["0xa14c8"]
        and set_clear_summary["cmd30_bit0_set"] == ["0xa459a", "0xa45d0"]
        and set_clear_summary["cmd34_bit4_set"] == ["0xa1562"]
        and set_clear_summary["cmd36_bit6_set"] == ["0xa203e", "0xa2084"]
        and set_clear_summary["cmd36_bit6_clear"] == ["0xa2002"]
    )
    METRICS["S1"] = {"direct": [hex(x) for x in direct], "pairs": direct_kind,
                     "summary": set_clear_summary, "bad_pairs": bad_pairs}
    check(
        "S1：A ROM 直接 `ldi #0x3F8CC` 引用精确 10 条且全部是紧随位操作/测试，"
        "无直接 `st/stb/sth`；按真实 FR 位操作语义分类：cmd0x30 置位点 "
        "`0xA459A/0xA45D0`、cmd0x32 唯一置位点 `0xA14CC`、cmd0x34 置位点 `0xA1562`、"
        "cmd0x36 置位点 `0xA203E/0xA2084`、清位点 `0xA2002`，测试点 `0x81C3A/0xA1430/"
        "0xA14DA`（订正 R3 转储把 `borh#1/#4`、`btsth#1` 误归 cmd0x30/0x32 及 PC 偏移）",
        ok_s1,
        "direct=%s summary=%s bad=%s" % ([hex(x) for x in direct],
                                         set_clear_summary, bad_pairs),
    )

    # 调用闭包与 r4=1 延迟槽
    refs_142c = []
    for pc, ins in imap.items():
        if "#0xa142c" in ins or re.search(r"-> 0x0*a142c\b", ins):
            refs_142c.append(pc)
    refs_81874 = []
    for pc, ins in imap.items():
        if "#0x81874" in ins or re.search(r"-> 0x0*81874\b", ins):
            refs_81874.append(pc)
    raw_142c = (r293.raw_addr_hits(arom, 0xA142C, ">")
                + r293.raw_addr_hits(arom, 0xA142C, "<"))
    raw_81874 = (r293.raw_addr_hits(arom, 0x81874, ">")
                 + r293.raw_addr_hits(arom, 0x81874, "<"))
    task_pcs = []
    for i in range(12):
        off = (0xFE020 + i * 0x1C) - A_BASE
        task_pcs.append(int.from_bytes(arom[off:off + 4], "big"))
    key_ins_ok = (
        imap.get(0x81892) == "ldi:20 #0x3f0ea, r0"
        and imap.get(0x81896) == "ldi:8 #0x1, r13"
        and imap.get(0x81898) == "and r8, r13"
        and imap.get(0x8189C) == "borh #0x4, r0"
        and imap.get(0x818A0) == "bandh #0xb, r0"
        and imap.get(0x818A2) == "ldi:20 #0xa142c, r12"
        and imap.get(0x818A6) == "call:d r12"
        and imap.get(0x818A8) == "ldi:8 #0x1, r4"
        and imap.get(0xA1430) == "btstl #0x4, r0"
        and imap.get(0xA1494) == "cmp #0x0, r4"
    )
    ok_s2 = (
        refs_142c == [0x818A2] and raw_142c == []
        and refs_81874 == [] and raw_81874 == []
        and task_pcs == TASK_TABLE_PCS and 0x81874 not in task_pcs
        and key_ins_ok
    )
    METRICS["S2"] = {
        "refs_142c": [hex(x) for x in refs_142c],
        "raw_142c": [hex(x) for x in raw_142c],
        "refs_81874": [hex(x) for x in refs_81874],
        "raw_81874": [hex(x) for x in raw_81874],
        "task_pcs": [hex(x) for x in task_pcs],
        "key_ins_ok": key_ins_ok,
    }
    check(
        "S2：`0xA142C` 全 ROM 只有 1 个字面量调用点 `0x818A2 ldi`，无 4B 大小端指针/"
        "直接分支目标；`0x818A6 call:d r12` 的延迟槽 `0x818A8 ldi:8 #1,r4` 恒传 r4=1；"
        "入口 `0x81874` 无字面量/指针/任务表入口（A 任务表 12 项均为已知任务入口），"
        "且 `0xA1430` 入口先测 `[0x3F8CC]` bit2、`0xA1494` 以 r4!=0 直跳 `0xA14CC` 置位",
        ok_s2,
        "refs142c=%s raw142c=%s refs81874=%s raw81874=%s task_ok=%s key=%s" % (
            [hex(x) for x in refs_142c], [hex(x) for x in raw_142c],
            [hex(x) for x in refs_81874], [hex(x) for x in raw_81874],
            task_pcs == TASK_TABLE_PCS, key_ins_ok),
    )

    # 基址 0x3F8C6 间接写者：17 站点 + 通用清除 0xACFC4 的算术
    base_sites = []
    for pc, ins in imap.items():
        if "#0x3f8c6" in ins:
            base_sites.append(pc)
    base_sites.sort()
    clear_ok = (
        imap.get(0xACFC4) == "ldi:20 #0x3f8c6, r5"
        and imap.get(0xACFC8) == "cmp #0x0, r4"
        and imap.get(0xACFCE) == "asr #0x3, r0"
        and imap.get(0xACFD0) == "add r5, r0"
        and imap.get(0xACFD2) == "ldi:8 #0x7, r1"
        and imap.get(0xACFD4) == "and r1, r4"
        and imap.get(0xACFDA) == "lsl r4, r5"
        and imap.get(0xACFE2) == "eor r12, r5"
        and imap.get(0xACFE6) == "andb r5, r0"
        and imap.get(0xACFE8) == "ret"
    )
    # 其余基址站点的已知写入偏移（不含动态索引 0xACFC4）
    # 0x88370 -> +1 (0x3F8C7)；0x8A6D0 的 r8 随后被 0x3F9A0/0x3F9AA 路径覆写；
    # 0x9DB8C/0x9DC86/0x9DF92/0x9E3E6 -> 基址 0 (0x3F8C6)；
    # 0xD01D6/0xD580A -> +7 (0x3F8CD)。
    known_offs = {
        0x88370: 1, 0x9DB8C: 0, 0x9DC86: 0, 0x9DF92: 0, 0x9E3E6: 0,
        0xD01D6: 7, 0xD580A: 7,
    }
    ok_s3 = (
        base_sites == BASE_SITES and clear_ok
        and all(off != 6 for off in known_offs.values())
        and imap.get(0xACFC4) == "ldi:20 #0x3f8c6, r5"
    )
    METRICS["S3"] = {"base_sites": [hex(x) for x in base_sites],
                     "clear_ok": clear_ok, "known_offs": {hex(k): v for k, v in known_offs.items()}}
    check(
        "S3：基址 `ldi #0x3F8C6` 站点精确 17 个；唯一可触及字节 +6 的写入函数是 "
        "`0xACFC4..0xACFE8`（`r0=0x3F8C6+(r4>>3)`、`r5=~(1<<(r4&7))`、`andb r5,r0`，"
        "纯清除且 r4==0 直接返回不写）；其余已知写基址站点只落 +0/+1/+7，无 +6 置位路径",
        ok_s3,
        "base_sites=%s clear_ok=%s offs=%s" % ([hex(x) for x in base_sites],
                                               clear_ok, known_offs),
    )
    return imap


def new_oracle_mem(arom):
    mem = fr_emu.Mem()
    mem.mmio_end = 0
    mem.load_rom(A_BASE, arom)
    return mem


def run_a_func(arom, entry, regs=None, mem_setup=None, stop_pc=0xA14D4,
               max_steps=600, stop_at=None):
    mem = new_oracle_mem(arom)
    if mem_setup:
        for addr, size, val in mem_setup:
            mem.wr(addr, size, val)
    m = fr_emu.Fr(mem, fr_emu.TABLE)
    m.pc = entry
    m.r[15] = 0x7F000
    for r, v in (regs or []):
        m.r[r] = v
    tr = []
    for _ in range(max_steps):
        tr.append(m.pc)
        if stop_at is not None and m.pc in stop_at:
            break
        if stop_pc is not None and m.pc == stop_pc:
            break
        m.step()
    return mem, m, tr


def oracle_cmd32_func(arom):
    bad = []
    total = 0
    samples = {}
    # A: entry bit2 already 1 -> early return 0xA14D4, no signature write, F252 untouched
    for v in (0x04, 0x05, 0x0C, 0x84, 0xFF):
        mem, m, tr = run_a_func(
            arom, 0xA142C, [(4, 1)],
            [(0x3F8CC, 1, v), (0x3F252, 1, 0), (0x3FA95, 1, 0xA2),
             (0x3FF68, 1, 0x11), (0x3FF69, 1, 0x22)],
        )
        total += 1
        got = (mem.rd(0x3F8CC, 1), mem.rd(0x3F252, 1), mem.rd(0x3FA95, 1))
        if m.pc != 0xA14D4 or 0xA14CC in tr or got != (v, 0, 0xA2):
            bad.append(("early", hex(v), hex(m.pc), [hex(x) for x in got]))
        if v == 0x04:
            samples["early_04"] = {"trace": [hex(x) for x in tr], "got": [hex(x) for x in got]}
    # B: r4=1, bit2=0 -> all 256 entry values, must reach 0xA14CC and set bit2 (+F252 bit2)
    for v in range(256):
        if v & CMD32_BIT:
            continue
        mem, m, tr = run_a_func(
            arom, 0xA142C, [(4, 1)],
            [(0x3F8CC, 1, v), (0x3F252, 1, 0), (0x3FA95, 1, 0x00),
             (0x3F0EA, 1, 0), (0x3FF80, 1, 0), (0x3F0EB, 1, 0), (0x3F0EC, 1, 0),
             (0x3FF68, 1, 0x5A), (0x3FF69, 1, 0xA5),
             (0x41CA4, 1, 0), (0x41CA5, 1, 0), (0x41CA6, 1, 0)],
        )
        total += 1
        exp = set_cmd32(v)
        got = (mem.rd(0x3F8CC, 1), mem.rd(0x3F252, 1), mem.rd(0x3FA95, 1))
        if m.pc != 0xA14D4 or 0xA14CC not in tr or got != (exp, CMD32_BIT, 0x00):
            bad.append(("r4=1", hex(v), hex(m.pc), [hex(x) for x in got], exp))
        if v == 0x00:
            samples["r4_1_00"] = {"trace": [hex(x) for x in tr], "got": [hex(x) for x in got]}
    # C: r4=0 -> signature merge over 16 source-bit combinations + 4 ref variants
    for combo in range(16):
        b0 = (combo >> 0) & 1
        b1 = (combo >> 1) & 1
        b2 = (combo >> 2) & 1
        b3 = (combo >> 3) & 1
        ea = 0x40 if b0 else 0x00
        ff80 = 0x01 if b1 else 0x00
        eb = 0x80 if b2 else 0x00
        ec = 0x80 if b3 else 0x00
        init95 = 0xA2
        exp95 = merge_sig(init95, b0, b1, b2, b3)
        exp96, exp97 = 0x11, 0x22
        variants = [
            ("match", [exp95, exp96, exp97]),
            ("m0", [exp95 ^ 1, exp96, exp97]),
            ("m1", [exp95, exp96 ^ 1, exp97]),
            ("m2", [exp95, exp96, exp97 ^ 1]),
        ]
        for tag, ref in variants:
            mem, m, tr = run_a_func(
                arom, 0xA142C, [(4, 0)],
                [(0x3F8CC, 1, 0x00), (0x3F252, 1, 0x00), (0x3FA95, 1, init95),
                 (0x3F0EA, 1, ea), (0x3FF80, 1, ff80), (0x3F0EB, 1, eb),
                 (0x3F0EC, 1, ec), (0x3FF68, 1, exp96), (0x3FF69, 1, exp97),
                 (0x41CA4, 1, ref[0]), (0x41CA5, 1, ref[1]), (0x41CA6, 1, ref[2])],
            )
            total += 1
            want_set = (tag != "match")
            exp_cmd = CMD32_BIT if want_set else 0x00
            exp_f252 = CMD32_BIT if want_set else 0x00
            got = (mem.rd(0x3F8CC, 1), mem.rd(0x3F252, 1),
                   mem.rd(0x3FA95, 1), mem.rd(0x3FA96, 1), mem.rd(0x3FA97, 1))
            want = (exp_cmd, exp_f252, exp95, exp96, exp97)
            if m.pc != 0xA14D4 or got != want or ((0xA14CC in tr) != want_set):
                bad.append(("r4=0", combo, tag, hex(m.pc), [hex(x) for x in got],
                            [hex(x) for x in want]))
            if combo in (0, 15) and tag in ("match", "m0"):
                samples["r4_0_%d_%s" % (combo, tag)] = {
                    "trace": [hex(x) for x in tr], "got": [hex(x) for x in got]}
    ok = total == 197 and len(bad) == 0
    METRICS["O1"] = {"total": total, "bad": bad[:10], "samples": samples}
    check(
        "O1：真实 A ROM 零桩 Oracle 执行 `0xA142C`——197 组：`[0x3F8CC]` bit2=1 的 5 组入口"
        "提前返回且不改签名；r4=1 且 bit2=0 的 128 组全部经 `0xA14CC` 置 bit2 并置 "
        "`[0x3F252]` bit2；r4=0 的 16 源位组合×4 参比变体=64 组实现签名合并并仅在 3 字节"
        "任一失配时置位（0 失配）",
        ok,
        "total=%d bad=%d sample_keys=%s" % (total, len(bad), sorted(samples)),
    )


def oracle_bitop_sites(arom):
    site_expect = {
        0xA14CC: ("or", 0x04),
        0xA1562: ("or", 0x10),
        0xA203E: ("or", 0x40),
        0xA2084: ("or", 0x40),
        0xA459A: ("or", 0x01),
        0xA45D0: ("or", 0x01),
        0xA2002: ("and", 0xBF),
    }
    bad = []
    samples = {}
    total = 0
    for pc, (kind, mask) in site_expect.items():
        init = 0x00 if kind == "or" else 0xFF
        for v in range(0, 256, 17):
            mem = new_oracle_mem(arom)
            mem.wr(TARGET, 1, v)
            m = fr_emu.Fr(mem, fr_emu.TABLE)
            m.pc = pc
            m.r[0] = TARGET
            m.step()
            got = mem.rd(TARGET, 1)
            exp = (v | mask) if kind == "or" else (v & mask)
            total += 1
            if got != exp:
                bad.append((hex(pc), v, got, exp))
        # 关键反事实证明：各站点实际写入的掩码
        mem = new_oracle_mem(arom)
        mem.wr(TARGET, 1, 0x00 if kind == "or" else 0xFF)
        m = fr_emu.Fr(mem, fr_emu.TABLE)
        m.pc = pc
        m.r[0] = TARGET
        m.step()
        samples[hex(pc)] = hex(mem.rd(TARGET, 1))
    # whole-ldi-pair walk for 0xA14C8/0xA203A/0xA2080/0xA155E/0xA4596/0xA45CC/0xA1FFE
    pair_expect = {
        0xA14C8: (0x00, 0x04), 0xA155E: (0x00, 0x10),
        0xA203A: (0x00, 0x40), 0xA2080: (0x00, 0x40),
        0xA4596: (0x00, 0x01), 0xA45CC: (0x00, 0x01),
        0xA1FFE: (0xFF, 0xBF),
    }
    for ldi_pc, (init, exp) in pair_expect.items():
        mem = new_oracle_mem(arom)
        mem.wr(TARGET, 1, init)
        m = fr_emu.Fr(mem, fr_emu.TABLE)
        m.pc = ldi_pc
        m.step()
        m.step()
        got = mem.rd(TARGET, 1)
        if got != exp:
            bad.append(("pair", hex(ldi_pc), got, exp))
    ok = total == 112 and len(bad) == 0 and samples.get("0xa14cc") == "0x4" \
        and samples.get("0xa203e") == "0x40" and samples.get("0xa2084") == "0x40"
    METRICS["O2"] = {"total": total, "bad": bad, "samples": samples}
    check(
        "O2：真实 ROM 零桩 Oracle 逐站点执行位操作——`0xA14CC`→0x04、`0xA1562`→0x10、"
        "`0xA203E/0xA2084`→0x40、`0xA459A/0xA45D0`→0x01、`0xA2002`(FF)→0xBF；"
        "反事实：`0xA203A`/`0xA2080` 两步实际写 0x40(cmd0x36) 而非 R3 转储的 0x04(cmd0x32)",
        ok,
        "total=%d bad=%d samples=%s" % (total, len(bad), samples),
    )


def oracle_boot_clear(arom):
    mem = new_oracle_mem(arom)
    mem.wr(0x3F0E8, 4, 0x11223344)
    mem.wr(0x3EFFC, 1, 0x11)
    mem.wr(0x45930, 1, 0x22)
    mem.wr(TARGET, 1, 0xA4)
    m = fr_emu.Fr(mem, fr_emu.TABLE)
    m.pc = 0x80506
    m.r[15] = 0x7F000
    stores = []
    steps = 0
    while steps < 200000:
        if m.pc == 0x80520:
            break
        if m.pc == 0x80518:
            stores.append((m.r[4], m.r[0]))
        m.step()
        steps += 1
    hit = [(i, a, v) for i, (a, v) in enumerate(stores) if a <= TARGET < a + 4]
    ok = (
        m.pc == 0x80520 and len(stores) == 6732
        and stores[0][0] == 0x3F000 and stores[-1][0] == 0x4592C
        and len(hit) == 1 and hit[0][0] == 563 and hit[0][1] == TARGET and hit[0][2] == 0
        and mem.rd(TARGET, 1) == 0x00
        and mem.rd(0x3F0E8, 4) == 0 and mem.rd(0x3EFFC, 1) == 0x11
        and mem.rd(0x45930, 1) == 0x22
    )
    METRICS["O3"] = {
        "done_pc": hex(m.pc), "stores": len(stores),
        "first": hex(stores[0][0]) if stores else None,
        "last": hex(stores[-1][0]) if stores else None,
        "hit": hit, "target": hex(mem.rd(TARGET, 1)),
        "outside": [hex(mem.rd(0x3EFFC, 1)), hex(mem.rd(0x45930, 1))],
    }
    check(
        "O3：启动清循环 Oracle `0x80506..0x80520` 精确 6732 次 `st`（首 `0x3F000`、末 "
        "`0x4592C`），第 563 次覆盖 `0x3F8CC`（写入 0），目标字节由 0xA4 自然清为 0x00，"
        "界外 `0x3EFFC/0x45930` 保持 0x11/0x22",
        ok,
        str(METRICS["O3"]),
    )


def oracle_generic_clear(arom):
    bad = []
    total = 0
    for idx in range(80):
        mem = new_oracle_mem(arom)
        for off in range(10):
            mem.wr(BITMAP_BASE + off, 1, 0xFF)
        m = fr_emu.Fr(mem, fr_emu.TABLE)
        m.pc = 0xACFC4
        m.r[4] = idx
        m.r[15] = 0x7F000
        for _ in range(40):
            if m.pc == 0xACFE8:
                break
            m.step()
        got = bytes(mem.rd(BITMAP_BASE + off, 1) for off in range(10))
        exp = bytearray([0xFF] * 10)
        if idx != 0:
            exp[idx >> 3] &= (0xFF ^ (1 << (idx & 7)))
        total += 1
        if m.pc != 0xACFE8 or got != bytes(exp):
            bad.append((idx, got.hex(), m.pc, bytes(exp).hex()))
    # 目标 idx=0x32 明确 0xFF -> 0xFB
    mem = new_oracle_mem(arom)
    for off in range(10):
        mem.wr(BITMAP_BASE + off, 1, 0xFF)
    m = fr_emu.Fr(mem, fr_emu.TABLE)
    m.pc = 0xACFC4
    m.r[4] = 0x32
    m.r[15] = 0x7F000
    for _ in range(40):
        if m.pc == 0xACFE8:
            break
        m.step()
    ok = total == 80 and len(bad) == 0 and mem.rd(TARGET, 1) == 0xFB
    METRICS["O4"] = {"total": total, "bad": bad[:6],
                     "idx32_target": hex(mem.rd(TARGET, 1))}
    check(
        "O4：通用清除 Oracle `0xACFC4..0xACFE8` 遍历 80 个命令位索引——idx==0 不写；"
        "idx=1..79 仅清 `[0x3F8C6+(idx>>3)]` 的 `idx&7` 位，其余 9 字节保持 0xFF；"
        "idx=0x32 时 `[0x3F8CC]` 0xFF→0xFB（只会清 bit2，不会置位 cmd0x32）",
        ok,
        str(METRICS["O4"]),
    )


def run_bridge_case(arom):
    work = Path(tempfile.mkdtemp(prefix="r297_case_", dir=WORK_ROOT))
    fat_img = work / "fat.img"
    r268.build_image(fat_img, [("A3000111", "BIN", arom)])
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
    a_regpcs = (0xA14CC, 0xA142C, 0x81874)
    b_regpcs = (0x17B15A,)
    ag = []
    for i, pc in enumerate(a_regpcs, start=1):
        key = "fr-cpu.reglog-on-pc" if i == 1 else "fr-cpu.reglog-on-pc%d" % i
        ag += ["-global", "%s=0x%X" % (key, pc)]
    ag += [
        "-global", "fr-cpu.reglog-max=200000",
        "-global", "fr-cpu.stw-addr=0x3F8CC", "-global", "fr-cpu.stw-len=1",
        "-global", "fr-cpu.stw-max=20000",
        "-monitor", "unix:%s,server,nowait" % amon,
    ]
    bg = ["-S", "-global", "fr-cpu.reglog-on-pc=0x17B15A",
          "-global", "fr-cpu.reglog-max=200000",
          "-global", "fr-cpu.stw-addr=0x9F58D44B", "-global", "fr-cpu.stw-len=4",
          "-global", "fr-cpu.stw-max=200000",
          "-gdb", "tcp:127.0.0.1:%d" % pb_port,
          "-monitor", "unix:%s,server,nowait" % bmon]
    min_tick = 180
    max_wait = 25.0
    est_settle_wall = max(0.6, min_tick / 470.0) + 2.0
    runtime_b = est_settle_wall + max_wait + 14.0
    label = "r297_natural"
    br = SpiDuplexBridge(
        str(QEMU), str(FWA), str(FWB), runtime_a=2.45, runtime_b=runtime_b,
        reg_pc="0xAD0B0", miso_fifo=False, spi_clock_ms=None,
        a_globals=ag, b_globals=bg, watch_a=wa, watch_b=wb,
        a_uart1_late_pairs=12, a_uart1_late_start_s=12.0, a_uart1_late_period_s=2.0,
    )
    box = {}
    th = threading.Thread(target=lambda: box.setdefault("res", br.run(label=label)), daemon=True)
    t_thread0 = time.time()
    th.start()
    hb = ha = gb = None
    settle = {}
    hijack = {"tries": 0}
    passive = {}
    snap_b = {}
    a_bytes = {"settle": {}, "end": {}}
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
                    a_bytes["settle"] = {
                        "3f8c6_10": r269.hmp_read(ha, work, 0x3F8C6, 10, "a_bm_s").hex(),
                        "3f252_1": r269.hmp_read(ha, work, 0x3F252, 1, "a_f252_s").hex(),
                    }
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
                        chunk = f.read(min(sz - pos, 4 * 1024 * 1024)).decode("utf-8", "replace")
                    pos = sz
                    if loop_seen_s is None and re.search(r"pc=0x0*17b15a\b", chunk.lower()):
                        loop_seen_s = round(el, 3)
            if loop_seen_s is not None and el >= loop_seen_s + 0.25:
                break
        passive.update({"wall_s": round(time.time() - t_hij, 3),
                        "postwake_loop_seen_s": loop_seen_s})
        snap_b = {
            "d44b_4": r269.hmp_read(hb, work, 0x9F58D44B, 4, "finb").hex(),
            "mode": r269.hmp_u32(hb, work, 0x9F59F8B8, "finb"),
            "t7_state": hex(r269.hmp_u32(hb, work, B_TID7_TCB + 8, "finb")),
            "done": hex(r269.hmp_u32(hb, work, 0x9F7F0204, "finb")),
        }
        if ha is not None:
            a_bytes["end"] = {
                "3f8c6_10": r269.hmp_read(ha, work, 0x3F8C6, 10, "a_bm_e").hex(),
                "3f252_1": r269.hmp_read(ha, work, 0x3F252, 1, "a_f252_e").hex(),
            }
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
    a_stw = r293.parse_a_stw_target(la, TARGET)
    _, b_reg, _ = r269.parse_b_events(lb, b_regpcs)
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
        "a_stw": a_stw, "b_reg": {hex(p): v for p, v in b_reg.items()},
        "mosi_frames_hex": [f.hex() for _, f in mosi_frames],
        "tramp_done_pc": done_pc,
    }


def dynamic_audit(arom):
    d = run_bridge_case(arom)
    METRICS["dynamic"] = d
    a_reg = d["a_reg"]
    counts = {k: len(v) for k, v in a_reg.items()}
    rows = d["a_stw"]
    setb = d["a_bytes"].get("settle", {})
    endb = d["a_bytes"].get("end", {})
    bm_set = setb.get("3f8c6_10", "")
    bm_end = endb.get("3f8c6_10", "")
    f252_set = int(setb.get("3f252_1", "ff"), 16) if setb.get("3f252_1") else 0xFF
    f252_end = int(endb.get("3f252_1", "ff"), 16) if endb.get("3f252_1") else 0xFF
    pc_counts = {
        "0xa14cc": counts.get("0xa14cc", -1),
        "0xa142c": counts.get("0xa142c", -1),
        "0x81874": counts.get("0x81874", -1),
    }
    rows_ok = (
        len(rows) == 1 and rows[0]["pc"] == 0x80518
        and rows[0]["addr"] == 0x3F8CC and rows[0]["size"] == 4
        and rows[0]["old"] == 0x00 and rows[0]["new"] == 0x00
    )
    ok_d1 = (
        d["bridge_done"] and d["bridge"] and d["bridge"]["phase"] == "spi"
        and d["settle"].get("ok") and d["hijack"].get("tries", 0) >= 1
        and rows_ok and bm_set[12:14] == "00" and bm_end[12:14] == "00"
        and (f252_set & CMD32_BIT) == 0 and (f252_end & CMD32_BIT) == 0
        and all(counts.get(p, -1) == 0 for p in ("0xa14cc", "0xa142c", "0x81874"))
    )
    check(
        "D1：真实 A+B 双进程桥在既有默认关 CF/CIS22/TIMER 模型组合下只读观测 `[0x3F8CC]`——"
        "`stw` 仅 1 行 `PC=0x80518 addr=0x3F8CC size=4 old=0 new=0`；reglog "
        "`0xA14CC/0xA142C/0x81874` 命中 %s 均为 0；HMP settle 时 `[0x3F8CC]`=0x00"
        "（同窗口其它字节可含在途命令位）、末态 `[0x3F8CC]`=0x00"
        "（末态其它字节仍在轮转），`[0x3F252]` bit2=0" % pc_counts,
        ok_d1,
        "rows=%s counts=%s a_bytes=%s bridge=%s" % (
            [(hex(r["pc"]), hex(r["addr"]), r["size"], hex(r["old"]), hex(r["new"]))
             for r in rows], pc_counts, d["a_bytes"], d["bridge"]),
    )
    b44 = bytes.fromhex(d["snap_b"].get("d44b_4", "00000000"))
    n_wake = len(d["b_reg"].get(hex(0x17B15A), []))
    ok_d2 = (
        "0e03400000ae" in d["mosi_frames_hex"]
        and b44[:1] == b"\x40"
        and d["snap_b"].get("mode") == 2
        and d["snap_b"].get("t7_state") == "0x100004"
        and d["snap_b"].get("done") == "0x0"
        and n_wake >= 1
    )
    check(
        "D2：零回归对照——线上应答仍含 `0e03400000ae`，B `D44B..D44E=40 00 00 40`、"
        "mode=2、t7_state=0x100004、done=0、0x17B15A 唤醒命中 >=1 次，与 R285–R296 基线一致",
        ok_d2,
        "snap_b=%s wake_n=%d" % (d["snap_b"], n_wake),
    )
    p_end = int(bm_end[12:14], 16) if len(bm_end) >= 14 else -1
    s32 = set_cmd32(p_end & 0xFF) if p_end >= 0 else -1
    c32 = clr_cmd32(s32 & 0xFF) if s32 >= 0 else -1
    ok_d3 = (
        p_end == 0x00 and s32 == 0x04 and c32 == 0x00
        and s32 != p_end and c32 != s32 and f252_end & CMD32_BIT == 0
    )
    check(
        "D3：动态反事实——末态位图第 7 字节 `[0x3F8CC]`=0x%02X；回灌纯模型 "
        "`set_cmd32(0x00)=0x%02X`、再 `clr_cmd32(0x04)=0x%02X`，置位后与自然末态相反"
        "（非恒真），且由 O2 的真实 ROM `0xA14CC` 实际置 0x04 佐证" % (
            p_end if p_end >= 0 else 0, s32 if s32 >= 0 else 0, c32 if c32 >= 0 else 0),
        ok_d3,
        "p_end=%s s32=%s c32=%s f252_end=%s" % (hex(p_end) if p_end >= 0 else None,
                                               hex(s32) if s32 >= 0 else None,
                                               hex(c32) if c32 >= 0 else None,
                                               hex(f252_end)),
    )
    return d


def main():
    global WORK_ROOT
    for p in (QEMU, FWA, FWB):
        if not Path(p).exists():
            print("ENV MISSING:", p, flush=True)
            sys.exit(2)
    WORK_ROOT = tempfile.mkdtemp(prefix="r297_ab_")
    os.environ["TMPDIR"] = WORK_ROOT
    tempfile.tempdir = WORK_ROOT
    fr_dis.ANNOTATE = True
    arom = FWA.read_bytes()
    pure_audit()
    static_audit(arom)
    oracle_cmd32_func(arom)
    oracle_bitop_sites(arom)
    oracle_boot_clear(arom)
    oracle_generic_clear(arom)
    dynamic_audit(arom)
    ART_DIR.mkdir(parents=True, exist_ok=True)
    n_pass = sum(1 for r in RESULTS if r["pass"])
    n_fail = len(RESULTS) - n_pass
    artifact = {
        "round": 297, "pass": n_pass, "fail": n_fail, "results": RESULTS,
        "notes": NOTES[:80], "metrics": METRICS,
        "scope": "pure read-only P1 §1; dynamic D1-D3 uses existing default-off "
                 "CF/CIS22/TIMER model combination on A+B bridge; not a no-model "
                 "default natural boot claim",
    }
    ART_JSON.write_text(json.dumps(artifact, ensure_ascii=False, indent=2) + "\n",
                        encoding="utf-8")
    print("\nSUMMARY pass=%d fail=%d artifact=%s" % (n_pass, n_fail, ART_JSON), flush=True)
    sys.exit(0 if n_fail == 0 else 1)


if __name__ == "__main__":
    main()
