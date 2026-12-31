#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r278_455d0_bit7_natural_chain.py — Round 278（P1 §1）

承接 R277 未决项「`[0x455D0]` bit7 等上游门如何在自然启动中置位」，
本轮纯只读闭合 `[0x455D0]` bit7 的全部静态写者与自然可达性：

1. `[0x455D0]` 全 ROM 直接引用 8 条；指针 def-use 得 8 个 RMW 写者：
   - bit7 置位仅 2 处：`0x8293A borh #8,r10` 与 `0x82960 borh #0xC,r10`，
     均在函数 `0x827BA`（唯一调用点 `0x81554`）内；
   - 写前者前 `0x82802 bandh #3,r10` 清 bits6/7；`0x8291A borh #4,r10` 置 bit6；
   - `0x82C9C bandh #7`（hi==1）、`0x82CB2 bandh #0xB`（hi==2）与
     `0x86032 bandh #7`（hi==1）、`0x8603E bandh #0xB`（hi==2）只清位；
   - `0x82A4C`/`0x82BE4`/`0x84E60`/`0x84E70` 为只读；无 full-byte 写者。
2. 两个 bit7 置位门（`0x8291E..0x8293C` 与 `0x8293E..0x82962`）由
   `[0x3F7B6]` bits5/6、`[0x3F7B8]` bits4/5、`[0x3F7C0]` bits7/3 与
   `[0x40042]` bit7 决定；`[0x3F7B6]` 由流缓冲拷贝 `0x9970A/0x9978A`
   从 `[0x3FDF8]` 原样映射（R134 已证流缓冲自然全零）。
3. 零桩真实 ROM Oracle：`0x8291E..0x82962`（512 组全交叉）、
   `0x82802` 清 bits6/7、`0x86018..0x8604E`（48 组）、`0x82C82..0x82CB6`
   清位门（128 组）与纯函数模型全部 0 失配。
4. 3 次真实 A+B 双进程桥只读观测（`reglog` + `stw [0x455D0]`）：验证
   `0x827BA` 启动仅执行 1 次、`0x82802` 清 bits6/7 1 次且 `old=new=0`；
   `0x8293A/0x82960` 0 命中；`0x84E60` 81 次均走 bit7=0 分支 `0x84E6C`
   0 命中；`0x82C06`/`0x82C82`/`0x82C9C` 0 命中；全部 `stw` 行 bit7=0。

边界：零 C/H 改动、零新增环境变量、零 RAM/flag/IRQ/协议帧注入；只读取证
不宣称自然双固件联动打通，P1 §1 仍 `[OPEN]`。
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(REPO / "emu"))

import fr_dis  # noqa: E402
import fr_emu  # noqa: E402
import probe_r277_40042_bit7_455d4_bit1_natural_chain as r277  # noqa: E402

QEMU = r277.QEMU
FWA = r277.FWA
FWB = r277.FWB
A_BASE = r277.A_BASE

NAME = "r278_455d0_bit7_natural_chain"
ART_DIR = REPO / "results" / "analysis" / "artifacts" / NAME
ART_JSON = ART_DIR / (NAME + ".json")

NOTES: list = []
RESULTS: list = []
METRICS: dict = {}
WORK_ROOT = ""

EXPECT_REFS_455D0 = {
    0x827C6, 0x82A4C, 0x82BE4, 0x82C98, 0x82CAE,
    0x84E60, 0x84E70, 0x86028,
}
EXPECT_WRITES_455D0 = {
    (0x82802, "bandh #0x3, r10"),
    (0x8291A, "borh #0x4, r10"),
    (0x8293A, "borh #0x8, r10"),
    (0x82960, "borh #0xc, r10"),
    (0x82C9C, "bandh #0x7, r0"),
    (0x82CB2, "bandh #0xb, r0"),
    (0x86032, "bandh #0x7, r7"),
    (0x8603E, "bandh #0xb, r7"),
}


def check(name, cond, detail=""):
    ok = bool(cond)
    RESULTS.append({"name": name, "pass": ok, "detail": str(detail)})
    print(("PASS " if ok else "FAIL ") + name + ((" | " + str(detail)) if detail else ""), flush=True)
    return ok


def ins_map_all(rom):
    return r277.ins_map_all(rom)


def has(imap, pc, *needles):
    line = " ".join(imap.get(pc, "").lower().split())
    return bool(line) and all(" ".join(n.lower().split()) in line for n in needles)


def disasm_text(rom, lo, hi):
    return [" ".join(x.lower().split()) for x in fr_dis.disasm(rom, lo - A_BASE, hi - A_BASE, A_BASE)]


# ---------------------------------------------------------------------------
# 纯函数模型
# ---------------------------------------------------------------------------
def model_8291e(f7b6, f7b8, f7c0, b42, initd0):
    """0x8291E..0x82962：两个 bit7 置位块（bit7 only；bits6+7）。"""
    o = initd0 & 0xFF
    if f7b6 & 0x20:
        if (f7c0 & 0x88) or not (b42 & 0x80):
            o |= 0x80
    if (f7b6 & 0x40) and ((f7b8 & 0x30) == 0x20) and (f7b6 & 0x20) and (f7c0 & 0x80):
        o |= 0xC0
    return o


def model_82802(initd0):
    return initd0 & 0x3F


def model_86018(cc, initd0):
    d = initd0 & 0xFF
    hi = (cc & 0xFF) >> 6
    if hi == 1:
        d &= 0x7F
    elif hi == 2:
        d &= 0xBF
    return d, ((cc & 0xCF) | 0x10)


# ---------------------------------------------------------------------------
# 零桩真实 ROM Oracle
# ---------------------------------------------------------------------------
def oracle_8291e(arom, f7b6, f7b8, f7c0, b42, initd0):
    mem = fr_emu.Mem()
    mem.load_rom(A_BASE, arom)
    mem.wr(0x3F7B6, 1, f7b6 & 0xFF)
    mem.wr(0x3F7B8, 1, f7b8 & 0xFF)
    mem.wr(0x3F7C0, 1, f7c0 & 0xFF)
    mem.wr(0x40042, 1, b42 & 0xFF)
    mem.wr(0x455D0, 1, initd0 & 0xFF)
    m = fr_emu.Fr(mem, fr_emu.TABLE)
    m.pc = 0x8291E
    m.r[8] = 0x3F7B5
    m.r[9] = 0x40042
    m.r[10] = 0x455D0
    m.r[13] = 0
    m.r[15] = 0x60000
    m.dr[1] = 0x00F00000
    m.delay = None
    steps = 0
    stop = None
    while steps < 160:
        if m.pc in (0x82962, 0x82964):
            stop = m.pc
            break
        m.step()
        steps += 1
    return {"stop": stop, "done": stop is not None, "steps": steps,
            "out": mem.rd(0x455D0, 1)}


def oracle_82802(arom, initd0):
    mem = fr_emu.Mem()
    mem.load_rom(A_BASE, arom)
    mem.wr(0x455D0, 1, initd0 & 0xFF)
    m = fr_emu.Fr(mem, fr_emu.TABLE)
    m.pc = 0x82802
    m.r[10] = 0x455D0
    m.r[13] = 0
    m.r[15] = 0x60000
    m.dr[1] = 0x00F00000
    m.delay = None
    m.step()
    return {"pc": m.pc, "out": mem.rd(0x455D0, 1)}


def oracle_86018(arom, cc, initd0):
    mem = fr_emu.Mem()
    mem.load_rom(A_BASE, arom)
    mem.wr(0x455CC, 1, cc & 0xFF)
    mem.wr(0x455D0, 1, initd0 & 0xFF)
    m = fr_emu.Fr(mem, fr_emu.TABLE)
    m.pc = 0x86018
    m.r[13] = 0
    m.r[15] = 0x60000
    m.dr[1] = 0x00F00000
    m.delay = None
    steps = 0
    stop = None
    while steps < 120:
        if m.pc == 0x8604E:
            stop = m.pc
            break
        m.step()
        steps += 1
    return {"stop": stop, "done": stop is not None, "steps": steps,
            "outd0": mem.rd(0x455D0, 1), "outcc": mem.rd(0x455CC, 1)}


# ---------------------------------------------------------------------------
# 静态与 Oracle
# ---------------------------------------------------------------------------
def static_and_oracle_audit(arom):
    imap = ins_map_all(arom)
    refs = r277.scan_immediate_refs(arom, 0x455D0)
    ref_pcs = {pc for pc, _ in refs}
    drefs = r277.scan_ptr_defuse(imap, 0x455D0)
    writes = []
    full_stores = []
    for x in drefs:
        for p, b in x["writes"]:
            writes.append((p, b))
            if b.split(None, 1)[0].split(":")[0] in ("stb", "sth", "st"):
                full_stores.append((p, b))
    write_set = set(writes)

    ok_s1 = (
        len(refs) == 8 and ref_pcs == EXPECT_REFS_455D0
        and write_set == EXPECT_WRITES_455D0
        and not full_stores
        and len(drefs) == 8
    )
    check(
        "S1：`[0x455D0]` 8 条直接引用与 8 个 RMW 写者精确锚定，无 full-byte 写者",
        ok_s1,
        "refs=%d writes=%s full_stores=%s" % (
            len(refs),
            sorted((hex(p), b) for p, b in writes),
            [(hex(p), b) for p, b in full_stores],
        ),
    )

    ok_s2 = (
        has(imap, 0x827BA, "stm1 {r12,r13,r14,r15}")
        and has(imap, 0x827BE, "ldi:20 #0x3f7b5, r8")
        and has(imap, 0x827C2, "ldi:20 #0x40042, r9")
        and has(imap, 0x827C6, "ldi:20 #0x455d0, r10")
        and has(imap, 0x827CE, "ldi:20 #0x40008, r0")
        and has(imap, 0x827D2, "btstl #0x8, r0")
        and has(imap, 0x82802, "bandh #0x3, r10")
        and has(imap, 0x8291A, "borh #0x4, r10")
        and has(imap, 0x8291E, "mov r8, r0")
        and has(imap, 0x82940, "btsth #0x4, r0")
        and has(imap, 0x8292A, "btsth #0x8, r0")
        and has(imap, 0x82932, "btstl #0x8, r0")
        and has(imap, 0x82936, "btsth #0x8, r9")
        and has(imap, 0x8293A, "borh #0x8, r10")
        and has(imap, 0x82944, "ldi:8 #0x3, r13")
        and has(imap, 0x82946, "ldub r8, r0")
        and has(imap, 0x82948, "lsl2 #0xa, r0")
        and has(imap, 0x8294A, "lsr2 #0xe, r0")
        and has(imap, 0x8294C, "cmp #0x2, r0")
        and has(imap, 0x82954, "btsth #0x2, r0")
        and has(imap, 0x8295C, "btsth #0x8, r0")
        and has(imap, 0x82960, "borh #0xc, r10")
        and has(imap, 0x82962, "mov r8, r0")
        and has(imap, 0x82964, "add #0x1, r0")
    )
    callers = r277.scan_immediate_refs(arom, 0x827BA)
    ok_s2 = ok_s2 and len(callers) == 1 and callers[0][0] == 0x81554
    check(
        "S2：`[0x455D0]` bit7 两个置位点 `0x8293A/0x82960` 及其门/唯一调用点 `0x81554` 锚定",
        ok_s2,
        "callers=%s" % [(hex(p), b) for p, b in callers],
    )

    src_refs = r277.scan_immediate_refs(arom, 0x3FDF6)
    src_pcs = {pc for pc, _ in src_refs}
    ok_s3 = (
        has(imap, 0x996F6, "ldi:20 #0x3fdf6, r5")
        and has(imap, 0x996FE, "ldi:20 #0x3f7b5, r4")
        and has(imap, 0x99704, "ldi:8 #0x2, r13")
        and has(imap, 0x99706, "ldub r5, r0")
        and has(imap, 0x99708, "ldi:8 #0x1, r13")
        and has(imap, 0x9970A, "stb r4, r0")
        and has(imap, 0x9970C, "ldi:8 #0x3, r13")
        and has(imap, 0x9970E, "ldub r5, r0")
        and has(imap, 0x99710, "ldi:8 #0x2, r13")
        and has(imap, 0x99712, "stb r4, r0")
        and has(imap, 0x99776, "ldi:20 #0x3fdf6, r5")
        and has(imap, 0x99784, "ldi:8 #0x2, r13")
        and has(imap, 0x99786, "ldub r5, r0")
        and has(imap, 0x99788, "ldi:8 #0x1, r13")
        and has(imap, 0x9978A, "stb r4, r0")
        and has(imap, 0x9978C, "ldi:8 #0x3, r13")
        and has(imap, 0x9978E, "ldub r5, r0")
        and has(imap, 0x99790, "ldi:8 #0x2, r13")
        and has(imap, 0x99792, "stb r4, r0")
    )
    check(
        "S3：流缓冲拷贝 `0x9970A/0x9978A` 将 `[0x3FDF8]` 原样映射到 `[0x3F7B6]`（bits5/6 上游），"
        "`0x99712/0x99792` 映射 `[0x3FDF9]`→`[0x3F7B7]`",
        ok_s3 and len(src_refs) == 6 and {0x996F6, 0x99776} <= src_pcs,
        "src_refs=%d pcs=%s" % (len(src_refs), sorted(hex(p) for p in src_pcs)),
    )

    ok_s4 = (
        has(imap, 0x84E60, "ldi:20 #0x455d0, r0")
        and has(imap, 0x84E64, "btsth #0x8, r0")
        and has(imap, 0x84E66, "beq")
        and has(imap, 0x84E68, "ldi:20 #0x455d5, r0")
        and has(imap, 0x84E6C, "bandl #0xd, r0")
        and has(imap, 0x84E6E, "borl #0x2, r10")
        and has(imap, 0x84E70, "ldi:20 #0x455d0, r0")
        and has(imap, 0x86020, "ldi:20 #0x455cc, r6")
        and has(imap, 0x86028, "ldi:20 #0x455d0, r7")
        and has(imap, 0x8602C, "lsr #0x6, r0")
        and has(imap, 0x8602E, "cmp #0x1, r0")
        and has(imap, 0x86032, "bandh #0x7, r7")
        and has(imap, 0x86038, "lsr #0x6, r0")
        and has(imap, 0x8603A, "cmp #0x2, r0")
        and has(imap, 0x8603E, "bandh #0xb, r7")
    )
    check(
        "S4：`[0x84E60]` 读 bit7 门与 `0x86018` 清 bit7/bit6 门静态锚定",
        ok_s4,
        "",
    )

    # O1: 512 组全交叉（bit5, bit6, f7b8 高半字节, f7c0 bits7/3, [0x40042] bit7；覆盖 bits4/5 全 4 态）
    mismatches = []
    n_set7 = 0
    n_set6 = 0
    n = 0
    for b5 in (0, 0x20):
        for b6 in (0, 0x40):
            f7b6 = b5 | b6
            for hi in range(16):
                f7b8 = hi << 4
                for f7c0_bits in (0x00, 0x08, 0x80, 0x88):
                    for b42 in (0x01, 0x81):
                        o = oracle_8291e(arom, f7b6, f7b8, f7c0_bits, b42, 0x0A)
                        mm = model_8291e(f7b6, f7b8, f7c0_bits, b42, 0x0A)
                        n += 1
                        if not o["done"] or o["out"] != mm:
                            mismatches.append({
                                "f7b6": hex(f7b6), "f7b8": hex(f7b8),
                                "f7c0": hex(f7c0_bits), "b42": hex(b42),
                                "oracle": (hex(o["out"]) if o["done"] else "not_done"),
                                "model": hex(mm),
                            })
                            if len(mismatches) > 8:
                                break
                        if o["done"] and (o["out"] & 0x80):
                            n_set7 += 1
                        if o["done"] and (o["out"] & 0x40):
                            n_set6 += 1
                    if len(mismatches) > 8:
                        break
                if len(mismatches) > 8:
                    break
            if len(mismatches) > 8:
                break
        if len(mismatches) > 8:
            break
    check(
        "O1：`0x8291E..0x82962` 512 组全交叉 Oracle 与纯函数模型 0 失配",
        n == 512 and not mismatches and n_set7 > 0 and n_set6 > 0,
        "n=%d set7=%d set6=%d mismatches=%s" % (n, n_set7, n_set6, mismatches[:3]),
    )

    # O2: 0x82802 清 bits6/7
    vals = [0x00, 0x40, 0x80, 0xC0, 0x35, 0x7F, 0xAA, 0xFF]
    om2 = []
    for v in vals:
        o = oracle_82802(arom, v)
        if o["pc"] != 0x82804 or o["out"] != model_82802(v):
            om2.append((hex(v), hex(o["out"]), hex(model_82802(v)), hex(o["pc"])))
    check(
        "O2：`0x82802 bandh #3` 清 bits6/7 保持低 6 位，8 组 Oracle 0 失配",
        not om2,
        "mismatches=%s" % om2,
    )

    # O3: 0x86018..0x8604E 48 组
    om3 = []
    n3 = 0
    for cc in (0x00, 0x10, 0x40, 0x50, 0x80, 0x90, 0xC0, 0xD0):
        for d0 in (0x00, 0x40, 0x80, 0xC0, 0x15, 0x6A):
            o = oracle_86018(arom, cc, d0)
            md, mc = model_86018(cc, d0)
            n3 += 1
            if not o["done"] or o["outd0"] != md or o["outcc"] != mc:
                om3.append((hex(cc), hex(d0), hex(o["outd0"]), hex(md),
                            hex(o["outcc"]), hex(mc)))
    check(
        "O3：`0x86018..0x8604E` 48 组 Oracle 与 hi==1/2 清位模型 0 失配",
        n3 == 48 and not om3,
        "n=%d mismatches=%s" % (n3, om3[:3]),
    )

    # O4: R277 0x82C82..0x82CB6 扩展 128 组（含 0x82C9C/0x82CB2 清位）
    om4 = []
    n4 = 0
    for v10 in (0x00, 0x40):
        for cc in (0x00, 0x40, 0x80, 0xC0):
            for b42 in (0x01, 0x83, 0x81, 0x80):
                for d0 in (0x00, 0x40, 0x80, 0xC0):
                    o = r277.oracle_82c82(arom, v10, cc, b42, d0)
                    e42, ed0 = r277.model_82c82(v10, cc, b42, d0)
                    n4 += 1
                    if (not o["done"] or o["out42"] != e42 or o["outd0"] != ed0):
                        om4.append((hex(v10), hex(cc), hex(b42), hex(d0),
                                    o["stop"], hex(o["out42"]), hex(e42),
                                    hex(o["outd0"]), hex(ed0)))
    check(
        "O4：`0x82C82..0x82CB6` 128 组 Oracle 复验 `0x82C9C/0x82CB2` 只清位且 0 失配",
        n4 == 128 and not om4,
        "n=%d mismatches=%s" % (n4, om4[:3]),
    )

    METRICS["static_oracle"] = {
        "refs_455d0": [hex(p) for p, _ in refs],
        "writes_455d0": sorted((hex(p), b) for p, b in writes),
        "callers_827ba": [(hex(p), b) for p, b in callers],
        "o1_n": n, "o1_set7": n_set7, "o1_set6": n_set6,
        "o2_n": len(vals), "o2_mismatch": len(om2),
        "o3_n": n3, "o3_mismatch": len(om3),
        "o4_n": n4, "o4_mismatch": len(om4),
    }


# ---------------------------------------------------------------------------
# 真实 A+B 桥只读观测
# ---------------------------------------------------------------------------
def run_case(arom, tag, regpcs, stw_addr, stw_len, targets):
    global WORK_ROOT
    r277.WORK_ROOT = WORK_ROOT
    c = r277.run_bridge_case(arom, "r278" + tag, regpcs, stw_addr, stw_len, targets)
    return c


def parse_counts(c):
    return {pc: len(v) for pc, v in c["a_reg"].items()}


def dynamic_audit(arom):
    # C1: 0x827BA 启动执行 + 两个 bit7 setter + stw [0x455D0]
    c1 = run_case(arom, "c1", (0x827BA, 0x8293A, 0x82960),
                  0x455D0, 1, (0x455D0,))
    cnt1 = parse_counts(c1)
    rows1 = c1["a_stw"]
    pcs1 = Counter(r["pc"] for r in rows1)
    ok_d1 = (
        r277.bridge_ok(c1)
        and cnt1.get("0x827ba", 0) == 1
        and cnt1.get("0x8293a", 0) == 0
        and cnt1.get("0x82960", 0) == 0
        and len(rows1) >= 2
        and pcs1.get(0x82802, 0) == 1
        and all(r["pc"] in (0x80518, 0x82802) for r in rows1)
        and all((r["old"] & 0x80) == 0 and (r["new"] & 0x80) == 0 for r in rows1)
        and all(r["old"] == r["new"] == 0 for r in rows1 if r["pc"] == 0x82802)
    )
    check(
        "D1：真实 A+B 桥 C1 中 `0x827BA` 仅执行 1 次、`0x82802` 清 bits6/7 且 old=new=0，"
        "`0x8293A/0x82960` 均 0 命中，`stw [0x455D0]` 全行 bit7=0",
        ok_d1,
        "counts=%s stw=%d pcs=%s" % (
            cnt1, len(rows1),
            sorted((hex(r["pc"]), r["old"], r["new"]) for r in rows1),
        ),
    )

    # C2: 0x84E60 bit7 读门 + 0x84E6C 分支 + 0x8602C 入口
    c2 = run_case(arom, "c2", (0x84E60, 0x84E6C, 0x8602C),
                  0x455D0, 1, (0x455D0,))
    cnt2 = parse_counts(c2)
    rows2 = c2["a_stw"]
    ok_d2 = (
        r277.bridge_ok(c2)
        and cnt2.get("0x84e60", 0) >= 1
        and cnt2.get("0x84e6c", 0) == 0
        and cnt2.get("0x8602c", 0) == 0
        and len(rows2) >= 2
        and all(r["pc"] in (0x80518, 0x82802) for r in rows2)
        and all((r["old"] & 0x80) == 0 and (r["new"] & 0x80) == 0 for r in rows2)
    )
    check(
        "D2：真实 A+B 桥 C2 中 `0x84E60` bit7 读门命中但 `0x84E6C` 0 命中（始终走 bit7=0 分支），"
        "`0x8602C` 0 命中，`stw [0x455D0]` 全行 bit7=0",
        ok_d2,
        "counts=%s stw=%d" % (cnt2, len(rows2)),
    )

    # C3: 0x82C06/0x82C82/0x82C9C 清位路径未进入
    c3 = run_case(arom, "c3", (0x82C06, 0x82C82, 0x82C9C),
                  0x455D0, 1, (0x455D0,))
    cnt3 = parse_counts(c3)
    rows3 = c3["a_stw"]
    ok_d3 = (
        r277.bridge_ok(c3)
        and cnt3.get("0x82c06", 0) == 0
        and cnt3.get("0x82c82", 0) == 0
        and cnt3.get("0x82c9c", 0) == 0
        and len(rows3) >= 2
        and all(r["pc"] in (0x80518, 0x82802) for r in rows3)
        and all((r["old"] & 0x80) == 0 and (r["new"] & 0x80) == 0 for r in rows3)
    )
    check(
        "D3：真实 A+B 桥 C3 中 `0x82C06/0x82C82/0x82C9C` 全 0 命中，"
        "`stw [0x455D0]` 仅启动清零与 `0x82802` 两行且 bit7=0",
        ok_d3,
        "counts=%s stw=%d" % (cnt3, len(rows3)),
    )

    # D4: 三桥末态/帧一致
    bridges = (c1, c2, c3)
    ok_d4 = all(
        r277.bridge_ok(c)
        and c["snap_b"].get("mode") == 2
        and c["snap_b"].get("done") == "0x0"
        and len(c["b_reg"].get("0x17b15a", [])) == 1
        for c in bridges
    )
    check(
        "D4：三次真实 A+B 桥均复现 `phase=spi`、`0d0140b1`/`0e03400000ae`、B `mode=2`、"
        "唤醒 1 次、末态 `done=0`",
        ok_d4,
        "b_count=%s" % [c["bridge"]["b_count"] for c in bridges],
    )

    # D5: 纯函数反事实（不写真实 RAM）
    nat_d0 = model_8291e(0x00, 0x00, 0x00, 0x01, 0x00)
    only_b5 = model_8291e(0x20, 0x00, 0x00, 0x01, 0x00)
    only_b6 = model_8291e(0x40, 0x20, 0x80, 0x81, 0x00)
    both_bits = model_8291e(0x60, 0x20, 0x80, 0x81, 0x00)
    b7_false = model_8291e(0x00, 0x00, 0x80, 0x81, 0x00)

    def d4_setter(d0, initd4=0x00, initd5=0x40):
        d4 = initd4
        d5 = initd5
        if d0 & 0x80:
            d5 &= 0xFD
            d4 |= 0x02
        return d4, d5

    nat_d4, _ = d4_setter(nat_d0)
    cf_d4, _ = d4_setter(only_b5)
    cf_both_d4, _ = d4_setter(both_bits)
    ok_d5 = (
        nat_d0 == 0x00
        and only_b5 == 0x80
        and only_b6 == 0x00
        and both_bits == 0xC0
        and b7_false == 0x00
        and nat_d4 == 0x00
        and cf_d4 == 0x02
        and cf_both_d4 == 0x02
    )
    check(
        "D5：反事实非恒真——自然输入 bit7=0；仅 `[0x3F7B6]` bit5 打开即置 bit7 并令 `0x84E6E` 置 "
        "`[0x455D4]` bit1；`0x82960` 需 bit6+bit5+`[0x3F7B8]` bit5=1/bit4=0+`[0x3F7C0]` bit7 同开",
        ok_d5,
        "nat=%#x only_b5=%#x only_b6_req=%#x both=%#x b7_only=%#x d4=%#x/%#x/%#x" % (
            nat_d0, only_b5, only_b6, both_bits, b7_false, nat_d4, cf_d4, cf_both_d4,
        ),
    )

    METRICS["dynamic"] = {
        "c1": {"counts": cnt1, "stw_n": len(rows1),
               "stw_pcs": [(hex(r["pc"]), r["old"], r["new"]) for r in rows1],
               "bridge": c1["bridge"], "snap_b": c1["snap_b"],
               "b_reg_17b15a_n": len(c1["b_reg"].get("0x17b15a", [])),
               "miso_frames_hex": c1["miso_frames_hex"],
               "mosi_frames_hex": c1["mosi_frames_hex"]},
        "c2": {"counts": cnt2, "stw_n": len(rows2),
               "bridge": c2["bridge"], "snap_b": c2["snap_b"]},
        "c3": {"counts": cnt3, "stw_n": len(rows3),
               "bridge": c3["bridge"], "snap_b": c3["snap_b"]},
    }


def main():
    global WORK_ROOT
    for p in (QEMU, FWA, FWB):
        if not Path(p).exists():
            print("ENV MISSING:", p, flush=True)
            sys.exit(2)
    WORK_ROOT = tempfile.mkdtemp(prefix="r278_ab_")
    os.environ["TMPDIR"] = WORK_ROOT
    tempfile.tempdir = WORK_ROOT
    fr_dis.ANNOTATE = True
    arom = FWA.read_bytes()
    static_and_oracle_audit(arom)
    dynamic_audit(arom)
    ART_DIR.mkdir(parents=True, exist_ok=True)
    n_pass = sum(1 for r in RESULTS if r["pass"])
    n_fail = len(RESULTS) - n_pass
    artifact = {
        "round": 278, "pass": n_pass, "fail": n_fail, "results": RESULTS,
        "notes": NOTES[:80], "metrics": METRICS,
    }
    ART_JSON.write_text(json.dumps(artifact, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("\nSUMMARY pass=%d fail=%d artifact=%s" % (n_pass, n_fail, ART_JSON), flush=True)
    sys.exit(0 if n_fail == 0 else 1)


if __name__ == "__main__":
    main()
