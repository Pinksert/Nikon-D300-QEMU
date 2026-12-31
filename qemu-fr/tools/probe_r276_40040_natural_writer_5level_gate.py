#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r276_40040_natural_writer_5level_gate.py — Round 276（P1 §1）

承接 R275 留下的「`[0x4003F]` 自然值 `>2` 的来源（`[0x40040]` 写者）」：

1. `[0x40040]` 全 ROM 直接引用仅 8 处，唯一直接写者是函数 `0x8324E`
   （`0x83250 ldi #0x40040,r4`），经 6 个 `stb r4,r0` 站点写 0..5 五级阈值；
   `0x83522` 仅读 `[0x40040]` 拷贝到 `[0x4003F]`，`0x87686` 在 `0x87708`
   把 `[0x40040]` 拷贝到 `[0x4003F]`（R275 KNOWN_ISSUES 末句把方向写反，本轮更正）。
2. `0x8324E` 仅两个静态调用者：`0x82E04` 与 `0x831F8` 的 `0x83208`；
   后者由 `0x83204 btstl #2,r8` 测 `[0x40042]` bit1 门控，且 `0x831F8`
   在 `0x84900` 尾部 `0x84F24 call r12` 无条件汇合调用。输入为
   `[0x3F41C]`，阈值表 `[0xF42B8..0xF42BC]=80,60,40,20,0`（`[0xF42B7]=0`）。
3. `[0x40042]` bit1 的写点是 helper `0x82F2E` 的 `0x82FF0 borl #2,r4`，
   条件为 `[0x455D4]` bit1=1 且 `[0x40042]` bit7=1；否则 `0x82FF4 bandl #0xD,r4`
   清 bit1。位操作语义按 QEMU `trans_borl/trans_bandl/trans_borh/trans_bandh`：
   `borl/bandl` 掩码为低 4 位，`borh/bandh` 掩码左移 4 位（`btsth #1` 测 bit4）。
4. 真实 A+B 双进程桥只读观测（C1/C2）：`[0x40040]` 全程写 0、`0x8324E`
   与 `0x83208` 0 命中；`[0x40042]` 全程 bit1=0、`0x82FF0`/`0x83208`/`0x87708`
   均 0 命中；两桥复现 R273–R275 末态。

边界：零 C/H 改动、零新增环境变量、零 RAM/flag/IRQ/协议帧注入；真实 A+B 桥
沿用 R274/R275 的默认关模型配置、外部 CF 镜像、`D300_CF_CIS22=1`、
`SpiDuplexBridge` 纯透传（`miso_fifo=False`）与 B tid7 纯函数入口跳板（显式替身）。
P1 §1 仍 `[OPEN]`。
"""
from __future__ import annotations

import importlib.util
import json
import os
import re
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
import probe_r274_4003e_4003f_natural_writer as r274  # noqa: E402
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402

QEMU = r268.QEMU
FWA = r268.FWA
FWB = r268.FWB
A_BASE = 0x80000
B_TID7_TCB = 0x68000244

ART_DIR = REPO / "results" / "analysis" / "artifacts" / "r276_40040_natural_writer_5level_gate"
ART_JSON = ART_DIR / "r276_40040_natural_writer_5level_gate.json"

NOTES: list = []
RESULTS: list = []
METRICS: dict = {}
WORK_ROOT = ""


def check(name, cond, detail=""):
    ok = bool(cond)
    RESULTS.append({"name": name, "pass": ok, "detail": str(detail)})
    print(("PASS " if ok else "FAIL ") + name + ((" | " + str(detail)) if detail else ""), flush=True)
    return ok


def dis_map(rom, base, lo, hi):
    out = {}
    for line in fr_dis.disasm(rom, lo - base, hi - base, base):
        parts = line.split()
        if parts:
            try:
                out[int(parts[0], 16)] = line
            except ValueError:
                continue
    return out


def has(d, pc, *needles):
    line = " ".join(d.get(pc, "").lower().split())
    return bool(line) and all(" ".join(n.lower().split()) in line for n in needles)


# ---------------------------------------------------------------------------
# 纯函数边界
# ---------------------------------------------------------------------------
THRESH = (80, 60, 40, 20, 0)


def model_8324e(score, old, f7e=0, f7c0=0):
    """0x8324E：旧值=5 时按 [0x4557E]/[0x3F7C0] 决定保留，否则 0..5 阈值分档。"""
    old &= 0xFF
    score &= 0xFF
    f7e &= 0xFF
    f7c0 &= 0xFF
    if old == 5:
        recalc = bool((f7e & 0x80) and (f7c0 & 0x88)) or ((f7e & 0x48) == 0x48)
        if not recalc:
            return 5
    if score >= THRESH[0]:
        return 0
    if score >= THRESH[1]:
        return 1
    if score >= THRESH[2]:
        return 2
    if score >= THRESH[3]:
        return 3
    if score > 0:
        return 4
    return 5


def model_82fe8(d4, init42):
    """0x82FE8..0x82FF6：[0x40042].bit1 = [0x455D4].bit1 && [0x40042].bit7。"""
    out = init42 & 0xFF
    if (d4 & 0x02) and (out & 0x80):
        return out | 0x02
    return out & 0xFD


def model_876be(v42, v582, b7, v440=0x33, e0=0x5A, f0=0xAA):
    """0x876BE..0x8770E：拷贝 [0x40040] 到 [0x4003F] 需 [0x45582].bit4 与 bit0/1/2 门。"""
    v42 &= 0xFF
    v582 &= 0xFF
    b7 &= 0xFF
    if not (v582 & 0x10):
        return (e0, f0, "end")
    if (v42 & 0x03) == 0x03:
        if b7 & 0x02:
            return (0x01, v440 & 0xFF, "copy")
        return (e0, f0, "no_copy")
    if (v42 & 0x03) == 0x01:
        if b7 & 0x02:
            return (0x03, f0, "e3")
        return (e0, f0, "no_copy")
    if (v42 & 0x03) == 0:
        return (e0, f0, "end")
    return (e0, f0, "no_copy")


def gate_880ac(v3e, v3f):
    return 0x04 if ((v3e & 0xFF) != 5 and (v3f & 0xFF) > 2) else 0x00


# ---------------------------------------------------------------------------
# 零桩真实 ROM Oracle
# ---------------------------------------------------------------------------
def oracle_8324e(arom, score, old=0, f7e=0, f7c0=0, s777=0, init440=None):
    mem = fr_emu.Mem()
    mem.load_rom(A_BASE, arom)
    mem.wr(0x3F41C, 1, score & 0xFF)
    mem.wr(0x3F777, 1, s777 & 0xFF)
    mem.wr(0x4557E, 1, f7e & 0xFF)
    mem.wr(0x3F7C0, 1, f7c0 & 0xFF)
    mem.wr(0x40040, 1, old & 0xFF if init440 is None else init440 & 0xFF)
    m = fr_emu.Fr(mem, fr_emu.TABLE)
    m.pc = 0x8324E
    m.r[15] = 0x60000
    m.dr[1] = 0x00F00000
    m.delay = None
    steps = 0
    done = False
    while steps < 400:
        if m.pc == 0x832FA:
            done = True
            break
        m.step()
        steps += 1
    return {"out": mem.rd(0x40040, 1), "done": done, "steps": steps}


def oracle_82fe8(arom, d4, init42):
    mem = fr_emu.Mem()
    mem.load_rom(A_BASE, arom)
    mem.wr(0x455D4, 1, d4 & 0xFF)
    mem.wr(0x40042, 1, init42 & 0xFF)
    m = fr_emu.Fr(mem, fr_emu.TABLE)
    m.pc = 0x82FE8
    m.r[4] = 0x40042
    m.r[5] = 0x455D4
    m.r[15] = 0x60000
    m.dr[1] = 0x00F00000
    m.delay = None
    steps = 0
    done = False
    while steps < 30:
        if m.pc == 0x82FF6:
            done = True
            break
        m.step()
        steps += 1
    return {"out42": mem.rd(0x40042, 1), "done": done, "steps": steps}


def oracle_876be(arom, v42, v582, b7, v440=0x33):
    mem = fr_emu.Mem()
    mem.load_rom(A_BASE, arom)
    mem.wr(0x4003E, 1, 0x5A)
    mem.wr(0x4003F, 1, 0xAA)
    mem.wr(0x40040, 1, v440 & 0xFF)
    mem.wr(0x40042, 1, v42 & 0xFF)
    mem.wr(0x45582, 1, v582 & 0xFF)
    mem.wr(0x3F7B7, 1, b7 & 0xFF)
    mem.wr(0x4557F, 1, 0)
    mem.wr(0x3F40B, 1, 0)
    mem.wr(0x3F7B5, 1, 0)
    m = fr_emu.Fr(mem, fr_emu.TABLE)
    m.pc = 0x876BE
    for k, v in {5: 0x40042, 6: 0x3F411, 7: 0x45582, 2: 0x4003E,
                 1: 0x3F7B5, 11: 0x4557F, 3: 0x3F40B}.items():
        m.r[k] = v
    m.r[15] = 0x60000
    m.dr[1] = 0x00F00000
    m.delay = None
    steps = 0
    stop = None
    while steps < 120:
        if m.pc in (0x8770A, 0x8770E, 0x87732):
            stop = m.pc
            break
        m.step()
        steps += 1
    cls = {0x8770A: "copy", 0x87732: "end", 0x8770E: "no_copy"}.get(stop, "none")
    if stop == 0x87732 and mem.rd(0x4003E, 1) == 0x03:
        cls = "e3"
    return {"out3e": mem.rd(0x4003E, 1), "out3f": mem.rd(0x4003F, 1),
            "class": cls, "stop": stop, "done": stop is not None, "steps": steps}


# ---------------------------------------------------------------------------
# 静态与 Oracle 审计
# ---------------------------------------------------------------------------
def scan_immediate_refs(arom, value):
    out = []
    needle = "#0x%x" % value
    for line in fr_dis.disasm(arom, 0, len(arom) - 16, A_BASE):
        parts = line.split(None, 2)
        if len(parts) < 3:
            continue
        try:
            pc = int(parts[0], 16)
        except ValueError:
            continue
        body = " ".join(parts[2].lower().split())
        if needle in body:
            out.append((pc, body))
    return out


def scan_call_sites(arom, target_hex):
    ins = []
    sites = []
    pat = re.compile(r"->\s*0x0*%s\b" % target_hex, re.I)
    for line in fr_dis.disasm(arom, 0, len(arom) - 16, A_BASE):
        parts = line.split(None, 2)
        if len(parts) < 3:
            continue
        try:
            pc = int(parts[0], 16)
        except ValueError:
            continue
        body = parts[2].strip()
        ins.append((pc, body))
        if body.lower().startswith("call") and pat.search(body):
            sites.append(pc)
    return sorted(sites), len(ins)


def static_and_oracle_audit(arom):
    refs40 = scan_immediate_refs(arom, 0x40040)
    ref_pcs = [pc for pc, _ in refs40]
    expected_refs = [0x83250, 0x83536, 0x876FC, 0x8BD58, 0x8C2B6, 0x8C350, 0x9801A, 0x9DD24]
    d_w = dis_map(arom, A_BASE, 0x8324E, 0x83326)
    d_830 = dis_map(arom, A_BASE, 0x831F8, 0x8324E)
    d_835 = dis_map(arom, A_BASE, 0x83522, 0x83800)
    d_876 = dis_map(arom, A_BASE, 0x87686, 0x87734)
    stores = [pc for pc, line in d_w.items()
              if "stb" in line and "r4, r0" in " ".join(line.lower().split())]
    val_anchors = (
        has(d_w, 0x832AC, "ldi", "#0x0", "r0") and has(d_w, 0x832B0, "stb", "r4", "r0")
        and has(d_w, 0x832C0, "stb", "r4", "r0") and has(d_w, 0x832D0, "stb", "r4", "r0")
        and has(d_w, 0x832E0, "stb", "r4", "r0") and has(d_w, 0x832F4, "stb", "r4", "r0")
        and has(d_w, 0x832F8, "stb", "r4", "r0")
        and has(d_w, 0x832BC, "#0x1", "r0") and has(d_w, 0x832CC, "#0x2", "r0")
        and has(d_w, 0x832DC, "#0x3", "r0") and has(d_w, 0x832F0, "#0x4", "r0")
        and has(d_w, 0x832F6, "#0x5", "r0")
        and has(d_w, 0x832A2, "#0xf42b8", "r12")
        and has(d_w, 0x832E2, "#0xf42bc", "r12")
    )
    a_s1 = (
        ref_pcs == expected_refs
        and stores == [0x832B0, 0x832C0, 0x832D0, 0x832E0, 0x832F4, 0x832F8]
        and has(d_w, 0x83250, "#0x40040", "r4")
        and has(d_w, 0x83280, "ldub", "r4", "r0")
        and has(d_w, 0x83282, "ldub", "r8", "r5")
        and has(d_w, 0x832FA, "ldub", "r4", "r0")
        and val_anchors
        and has(d_835, 0x83536, "#0x40040", "r4")
        and has(d_835, 0x83624, "ldub", "r4", "r0")
        and has(d_835, 0x83626, "stb", "r10", "r0")
        and has(d_876, 0x876FC, "#0x40040", "r12")
        and has(d_876, 0x87702, "ldub", "r12", "r0")
        and has(d_876, 0x87704, "#0x4003f", "r12")
        and has(d_876, 0x87708, "stb", "r12", "r0")
    )
    table_bytes = list(arom[0xF42B7 - A_BASE:0xF42BD - A_BASE])
    METRICS["s1"] = {
        "refs_0x40040": [hex(x) for x in ref_pcs],
        "store_sites_8324E": [hex(x) for x in stores],
        "annotated_store_sites": sorted(hex(x) for x in stores),
        "table_f42b7_f42bc": table_bytes,
        "anchors": a_s1,
    }
    check(
        "静态 S1：全 ROM 直接引用 `#0x40040` 恰 8 处（%s）；唯一直接写者是 `0x8324E` 的 6 个 "
        "`stb r4,r0` 站点（`0x832B0/2C0/2D0/2E0/2F4/2F8`，值 0..5），阈值表 "
        "`[0xF42B8..0xF42BC]=80,60,40,20,0`、`[0xF42B7]=0`；`0x83522`/`0x87686` 仅读取 "
        "`[0x40040]`（后者 `0x87708` 写入 `[0x4003F]`，更正 R275「写 `[0x40040]`」的笔误）",
        a_s1 and table_bytes == [0x00, 0x50, 0x3C, 0x28, 0x14, 0x00],
        "refs=%s stores=%s table=%s anchor=%s" % (
            [hex(x) for x in ref_pcs], [hex(x) for x in stores],
            [hex(x) for x in table_bytes], a_s1),
    )

    callers_4e, n_ins = scan_call_sites(arom, "8324e")
    a_s2 = (
        callers_4e == [0x82E04, 0x83208]
        and has(d_830, 0x831F8, "stm1")
        and has(d_830, 0x831FC, "#0x40042", "r8")
        and has(d_830, 0x83204, "btstl", "#0x2", "r8")
        and has(d_830, 0x83206, "beq")
        and has(d_830, 0x83208, "0x08324e")
        and has(d_830, 0x8320A, "btstl", "#0x4", "r8")
        and has(d_830, 0x8320E, "0x083326")
        and has(d_w, 0x83260, "#0x3f773", "r5")
        and has(d_w, 0x83268, "ldub", "r5", "r0")
        and has(d_w, 0x8327E, "#0x8", "r13")
        and has(d_w, 0x83280, "ldub", "r4", "r0")
        and has(d_w, 0x83282, "ldub", "r8", "r5")
        and has(d_w, 0x83288, "btsth", "#0x8", "r7")
        and has(d_w, 0x8329A, "btsth", "#0x4", "r7")
    )
    d_849 = dis_map(arom, A_BASE, 0x84900, 0x84F3C)
    a_s2 = a_s2 and has(d_849, 0x84F20, "#0x831f8", "r12") and has(d_849, 0x84F24, "call", "r12")
    METRICS["s2"] = {"callers_8324E": [hex(x) for x in callers_4e],
                     "a_decoded": n_ins, "anchors": a_s2}
    check(
        "静态 S2：全 ROM 仅两个 `call ... -> 0x8324E` 站点 `0x82E04/0x83208`；"
        "`0x83208` 位于 `0x831F8` 内，前置 `0x83204 btstl #2,r8` 测 `[0x40042]` bit1，"
        "且 `0x831F8` 由 `0x84900` 尾部 `0x84F24 call r12` 无条件调用；函数输入 "
        "`[0x3F41C]`（`0x83282`）与状态 `[0x3F777]`（`0x83268`）",
        a_s2, "callers=%s anchor=%s" % ([hex(x) for x in callers_4e], a_s2),
    )

    d_82f = dis_map(arom, A_BASE, 0x82F2E, 0x83002)
    refs42 = scan_immediate_refs(arom, 0x40042)
    a_s3 = (
        has(d_82f, 0x82F2E, "#0x40042", "r4")
        and has(d_82f, 0x82F32, "#0x455d4", "r5")
        and has(d_82f, 0x82FE8, "btstl", "#0x2", "r5")
        and has(d_82f, 0x82FEA, "beq")
        and has(d_82f, 0x82FEC, "btsth", "#0x8", "r4")
        and has(d_82f, 0x82FEE, "beq")
        and has(d_82f, 0x82FF0, "borl", "#0x2", "r4")
        and has(d_82f, 0x82FF4, "bandl", "#0xd", "r4")
    )
    METRICS["s3"] = {"refs_0x40042_count": len(refs42), "anchors": a_s3}
    check(
        "静态 S3：`[0x40042]` bit1 由 helper `0x82F2E` 的 `0x82FF0 borl #2,r4` 置位、"
        "`0x82FF4 bandl #0xD,r4` 清位；门为 `0x82FE8 btstl #2,r5`（`[0x455D4]` bit1）"
        "与 `0x82FEC btsth #8,r4`（`[0x40042]` bit7，高位掩码 0x80），即 bit1 = "
        "`[0x455D4].bit1 && [0x40042].bit7`；全 ROM 直接引用 `#0x40042` 的 36 条站点中"
        "仅此处置 bit1",
        a_s3 and len(refs42) == 36,
        "refs42=%d anchor=%s" % (len(refs42), a_s3),
    )

    a_s4 = (
        has(d_876, 0x87686, "#0x40042", "r5")
        and has(d_876, 0x8768A, "#0x3f411", "r6")
        and has(d_876, 0x8768E, "#0x45582", "r7")
        and has(d_876, 0x876BE, "btsth", "#0x1", "r7")
        and has(d_876, 0x876C0, "beq")
        and has(d_876, 0x876C2, "btstl", "#0x2", "r5")
        and has(d_876, 0x876C6, "btstl", "#0x1", "r5")
        and has(d_876, 0x876CE, "btstl", "#0x2", "r5")
        and has(d_876, 0x876D2, "btstl", "#0x1", "r5")
        and has(d_876, 0x876D6, "mov", "r1", "r0")
        and has(d_876, 0x876DA, "btstl", "#0x2", "r0")
        and has(d_876, 0x876EA, "btstl", "#0x2", "r5")
        and has(d_876, 0x876EE, "btstl", "#0x1", "r5")
        and has(d_876, 0x876F2, "mov", "r1", "r0")
        and has(d_876, 0x876F6, "btstl", "#0x2", "r0")
        and has(d_876, 0x876FA, "#0x1", "r0")
        and has(d_876, 0x876FC, "#0x40040", "r12")
        and has(d_876, 0x87700, "stb", "r2", "r0")
        and has(d_876, 0x87702, "ldub", "r12", "r0")
        and has(d_876, 0x87704, "#0x4003f", "r12")
        and has(d_876, 0x87708, "stb", "r12", "r0")
    )
    METRICS["s4"] = {"anchors": a_s4,
                     "note": "btsth #1 tests bit4 (0x10), not bit8; 0x87650 is a distinct function"}
    check(
        "静态 S4：`0x87686` 拷贝路径需要三重门同时为真——`0x876BE btsth #1,r7` 测 "
        "`[0x45582]` **bit4**（QEMU 语义 `btsth #1` 掩码 0x10）；`0x876C2/CE/EA btstl #2,r5` "
        "与 `0x876C6/D2/EE btstl #1,r5` 要求 `[0x40042]` bit1=1 且 bit0=1；`0x876DA/F6 "
        "btstl #2,r0`（r1+2=`0x3F7B7`）要求 bit1=1。满足才由 `0x87708 stb` 将 `[0x40040]` "
        "写入 `[0x4003F]` 并把 `[0x4003E]=1`；`0x87650` 是另一独立函数",
        a_s4, "anchor=%s" % a_s4,
    )

    # O1: score sweep 0..255 + old=5 keep/recalc gate vectors
    o1 = []
    for s in range(256):
        r = oracle_8324e(arom, s, old=0)
        exp = model_8324e(s, 0)
        r.update({"score": s, "old": 0, "f7e": 0, "f7c0": 0, "expected": exp,
                  "pass": bool(r["done"] and r["out"] == exp)})
        o1.append(r)
    for old, f7e, f7c0 in [(5, a, b) for a in (0x00, 0x08, 0x40, 0x48, 0x80, 0x88, 0xC0, 0xC8)
                           for b in (0x00, 0x08, 0x80, 0x88)]:
        for s in (10, 90):
            r = oracle_8324e(arom, s, old=old, f7e=f7e, f7c0=f7c0)
            exp = model_8324e(s, old, f7e, f7c0)
            r.update({"score": s, "old": old, "f7e": f7e, "f7c0": f7c0, "expected": exp,
                      "pass": bool(r["done"] and r["out"] == exp)})
            o1.append(r)
    vals = sorted(set(r["out"] for r in o1[:256]))
    METRICS["o1_8324e"] = {
        "vectors": len(o1), "mismatches": sum(1 for r in o1 if not r["pass"]),
        "score_outputs": vals,
        "score_summary": {str(x): sorted(set(r["out"] for r in o1[:256] if r["score"] == x))[0]
                          for x in (0, 1, 19, 20, 39, 40, 59, 60, 79, 80, 255)},
        "old5_vectors": sum(1 for r in o1 if r["old"] == 5),
    }
    check(
        "零桩 Oracle O1：真实 ROM 从 `0x8324E` 执行到 `0x832FA`，256 组 score 全扫描 + 64 组 "
        "old=5/`[0x4557E]`/`[0x3F7C0]` 组合共 %d 组与 `model_8324e` 0 失配；输出覆盖 0..5，"
        "分档 `>=80→0, >=60→1, >=40→2, >=20→3, >0→4, ==0→5`，旧值 5 可按门保留" % len(o1),
        len(o1) > 0 and all(r["pass"] for r in o1) and vals == [0, 1, 2, 3, 4, 5],
        "vectors=%d mismatches=%d outputs=%s summary=%s" % (
            len(o1), sum(1 for r in o1 if not r["pass"]), vals,
            METRICS["o1_8324e"]["score_summary"]),
    )

    # O2: 0x876BE copy gate vectors
    o2 = []
    for v42, v582, b7 in [(0, 0x10, 2), (3, 0x10, 2), (3, 0x00, 2), (3, 0x10, 0),
                          (1, 0x10, 2), (2, 0x10, 2), (0, 0x10, 0)]:
        r = oracle_876be(arom, v42, v582, b7)
        e3e, e3f, ecls = model_876be(v42, v582, b7)
        r.update({"v42": v42, "v582": v582, "b7": b7,
                  "expected": [e3e, e3f, ecls],
                  "pass": bool(r["done"] and r["out3e"] == e3e
                               and r["out3f"] == e3f and r["class"] == ecls)})
        o2.append(r)
    METRICS["o2_876be"] = o2
    check(
        "零桩 Oracle O2：真实 ROM 从 `0x876BE` 到 `0x8770A/0x8770E/0x87732`，7 组门组合与 "
        "`model_876be` 0 失配：仅 `[0x45582]` bit4=1、`[0x40042]` bit0=bit1=1、`[0x3F7B7]` bit1=1 "
        "时走 `0x87708` 拷贝（`[0x4003E]=1, [0x4003F]=[0x40040]`）；`[0x40042]=0x01` 只会写 "
        "`[0x4003E]=3` 不拷贝；缺任一门均不写 `[0x4003F]`",
        all(r["pass"] for r in o2),
        "vectors=%d mismatches=%d sample=%s" % (
            len(o2), sum(1 for r in o2 if not r["pass"]),
            [(r["v42"], r["v582"], r["b7"], r["class"], hex(r["out3e"]), hex(r["out3f"]))
             for r in o2[:4]]),
    )

    # O3: 0x82FE8 bit1 setter/clr
    o3 = []
    for d4 in (0, 2, 0x82, 0xFF):
        for init in (0x00, 0x80, 0x02, 0x82, 0xA5, 0xFF):
            r = oracle_82fe8(arom, d4, init)
            exp = model_82fe8(d4, init)
            r.update({"d4": d4, "init42": init, "expected": exp,
                      "pass": bool(r["done"] and r["out42"] == exp)})
            o3.append(r)
    METRICS["o3_82fe8"] = o3
    check(
        "零桩 Oracle O3：真实 ROM 从 `0x82FE8` 到 `0x82FF6`，24 组 `([0x455D4] bit1, "
        "`[0x40042]` 初值)` 与 `model_82fe8` 0 失配——仅两者同时 bit1=1 与 bit7=1 时置 "
        "`[0x40042]` bit1，否则清 bit1 且其余位保留",
        all(r["pass"] for r in o3),
        "vectors=%d mismatches=%d sample=%s" % (
            len(o3), sum(1 for r in o3 if not r["pass"]),
            [(hex(r["d4"]), hex(r["init42"]), hex(r["out42"])) for r in o3[:6]]),
    )


# ---------------------------------------------------------------------------
# 真实 A+B 双进程桥只读动态（沿用 R275）
# ---------------------------------------------------------------------------
def run_bridge_case(arom, tag, a_regpcs, stw_addr, stw_len, stw_targets):
    work = Path(tempfile.mkdtemp(prefix="r276_case_", dir=WORK_ROOT))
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
    b_regpcs = (0x17B15A,)
    ag = []
    for i, pc in enumerate(a_regpcs, start=1):
        key = "fr-cpu.reglog-on-pc" if i == 1 else "fr-cpu.reglog-on-pc%d" % i
        ag += ["-global", "%s=0x%X" % (key, pc)]
    ag += [
        "-global", "fr-cpu.reglog-max=200000",
        "-global", "fr-cpu.stw-addr=0x%X" % stw_addr,
        "-global", "fr-cpu.stw-len=%d" % stw_len,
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
    label = "r276_%s" % tag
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
    hb = None
    gb = None
    settle = {}
    hijack = {"tries": 0}
    passive = {}
    snap_b = {}
    try:
        t0 = time.time()
        while not os.path.exists(bmon) and time.time() - t0 < 15:
            time.sleep(0.05)
        time.sleep(0.2)
        hb = r269.Hmp(bmon)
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
    except Exception as exc:
        passive["fatal_error"] = str(exc)[:160]
        NOTES.append("case %s fatal: %s" % (label, str(exc)[:160]))
    finally:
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
    a_reg = parse_a_reg_full(la, a_regpcs)
    a_stw = parse_a_stw(la, stw_targets)
    _, b_reg, b_stws = r269.parse_b_events(lb, b_regpcs)
    spi = res.get("spi_xfers") or []
    miso_b = bytes(x["miso"] for x in spi)
    mosi_b = bytes(x["mosi"] for x in spi)
    miso_frames = r269.find_frames(miso_b)
    mosi_frames = r269.find_frames(mosi_b)
    return {
        "bridge_done": bool(res),
        "bridge": {"phase": res.get("phase"), "b_count": res.get("b_count"),
                   "spi_xfers_n": len(spi), "error": res.get("error")} if res else None,
        "settle": settle, "hijack": hijack, "passive": passive,
        "snap_b": snap_b, "a_reg": {hex(p): v for p, v in a_reg.items()},
        "a_stw": a_stw, "b_reg": {hex(p): v for p, v in b_reg.items()},
        "b_stws": b_stws, "miso_frames_hex": [f.hex() for _, f in miso_frames],
        "mosi_frames_hex": [f.hex() for _, f in mosi_frames],
        "tramp_done_pc": done_pc,
    }


def parse_a_reg_full(la, pcs):
    out = {pc: [] for pc in pcs}
    if not la or not os.path.exists(la):
        return out
    with open(la, encoding="utf-8", errors="replace") as f:
        for ln in f:
            if "FR: REG" not in ln:
                continue
            m = re.search(r"pc=0x([0-9A-Fa-f]+)", ln)
            if not m:
                continue
            pc = int(m.group(1), 16)
            if pc not in out:
                continue
            kv = {}
            for k in ("r0", "r4", "r12"):
                mm = re.search(k + r"=0x([0-9A-Fa-f]+)", ln)
                if mm:
                    kv[k] = int(mm.group(1), 16)
            ms = re.search(r"steps=(\d+)", ln)
            if ms:
                kv["steps"] = int(ms.group(1))
            out[pc].append(kv)
    return out


def parse_a_stw(la, targets):
    rows = []
    if not la or not os.path.exists(la):
        return rows
    with open(la, encoding="utf-8", errors="replace") as f:
        for ln in f:
            if "FR-STW:" not in ln:
                continue
            ms = r269.STW_RE.search(ln)
            if not ms:
                continue
            pc = int(ms.group(1), 16)
            addr = int(ms.group(2), 16)
            size = int(ms.group(3))
            old = int(ms.group(4), 16)
            new = int(ms.group(5), 16)
            steps = int(ms.group(6))
            for tgt in targets:
                if addr <= tgt < addr + size:
                    shift = 8 * (addr + size - 1 - tgt)
                    rows.append({
                        "pc": pc, "target": tgt, "addr": addr, "size": size,
                        "old": (old >> shift) & 0xFF, "new": (new >> shift) & 0xFF,
                        "steps": steps,
                    })
    return rows


def dynamic_audit(arom):
    met = {}
    # C1: [0x40040] writes + 0x8324E/0x83208/0x87686 counts
    c1 = run_bridge_case(arom, "c1_40040", (0x8324E, 0x83208, 0x87686),
                         0x40040, 1, (0x40040,))
    ar1 = c1["a_reg"]
    c1_8324e = len(ar1.get(hex(0x8324E), []))
    c1_83208 = len(ar1.get(hex(0x83208), []))
    c1_87686 = len(ar1.get(hex(0x87686), []))
    rows1 = c1["a_stw"]
    nb1 = [r for r in rows1 if r["pc"] != 0x80518]
    ok_c1 = (
        c1["bridge_done"] and c1["bridge"] and c1["bridge"]["phase"] == "spi"
        and c1["settle"].get("ok") and c1["hijack"].get("tries", 0) >= 1
        and "0d0140b1" in c1["miso_frames_hex"] and "0e03400000ae" in c1["mosi_frames_hex"]
        and c1_8324e == 0 and c1_83208 == 0
        and all(r["new"] == 0 for r in rows1)
    )
    check(
        "动态 D1：真实 A+B 桥 C1 中 `0x8324E` 与门控调用点 `0x83208` 均 0 命中；"
        "`stw [0x40040]` 全部 %d 行（非启动 %d 行）`new=0`，自然 `[0x40040]` 恒 0；"
        "`0x87686` 入口观测 %d 次" % (len(rows1), len(nb1), c1_87686),
        ok_c1,
        "counts={0x8324e:%d,0x83208:%d,0x87686:%d} stw=%d nonboot=%d pcs=%s vals=%s" % (
            c1_8324e, c1_83208, c1_87686, len(rows1), len(nb1),
            sorted(set(hex(r["pc"]) for r in rows1)),
            sorted(set((r["old"], r["new"]) for r in rows1))),
    )
    met["c1"] = {
        "bridge": c1["bridge"], "settle": c1["settle"], "hijack": c1["hijack"],
        "passive": c1["passive"], "snap_b": c1["snap_b"],
        "a_reg_counts": {k: len(v) for k, v in ar1.items()},
        "a_stw_count": len(rows1), "a_stw": rows1[:600],
        "miso_frames_hex": c1["miso_frames_hex"], "mosi_frames_hex": c1["mosi_frames_hex"],
        "b_reg_counts": {k: len(v) for k, v in c1["b_reg"].items()}, "b_stws": c1["b_stws"],
    }

    # C2: [0x40042] writes + 0x82FF0/0x83208/0x87708 counts
    c2 = run_bridge_case(arom, "c2_40042", (0x82FF0, 0x83208, 0x87708),
                         0x40042, 1, (0x40042,))
    ar2 = c2["a_reg"]
    c2_82ff0 = len(ar2.get(hex(0x82FF0), []))
    c2_83208 = len(ar2.get(hex(0x83208), []))
    c2_87708 = len(ar2.get(hex(0x87708), []))
    rows2 = c2["a_stw"]
    nb2 = [r for r in rows2 if r["pc"] != 0x80518]
    ok_c2 = (
        c2["bridge_done"] and c2["bridge"] and c2["bridge"]["phase"] == "spi"
        and c2["settle"].get("ok") and c2["hijack"].get("tries", 0) >= 1
        and "0d0140b1" in c2["miso_frames_hex"] and "0e03400000ae" in c2["mosi_frames_hex"]
        and c2_82ff0 == 0 and c2_83208 == 0 and c2_87708 == 0
        and bool(rows2) and all((r["new"] & 0x02) == 0 for r in rows2)
        and any(r["pc"] == 0x82FFA and (r["new"] & 0x01) == 1 for r in rows2)
    )
    check(
        "动态 D2：真实 A+B 桥 C2 中 `0x82FF0`（置 `[0x40042]` bit1）、`0x83208`、"
        "`0x87708`（拷贝 `[0x40040]`→`[0x4003F]`）均 0 命中；`stw [0x40042]` 共 %d 行"
        "（非启动 %d 行）全部 `new & 0x02 == 0`（自然 bit1 恒 0），并复现 R275 的 "
        "`0x82FFA` 置 bit0 行" % (len(rows2), len(nb2)),
        ok_c2,
        "counts={0x82ff0:%d,0x83208:%d,0x87708:%d} stw=%d nonboot=%d bit1_set_rows=%d pcs=%s" % (
            c2_82ff0, c2_83208, c2_87708, len(rows2), len(nb2),
            sum(1 for r in rows2 if r["new"] & 0x02),
            sorted(set(hex(r["pc"]) for r in rows2))),
    )
    met["c2"] = {
        "bridge": c2["bridge"], "settle": c2["settle"], "hijack": c2["hijack"],
        "passive": c2["passive"], "snap_b": c2["snap_b"],
        "a_reg_counts": {k: len(v) for k, v in ar2.items()},
        "a_stw_count": len(rows2),
        "a_stw_pc_summary": sorted(set((hex(r["pc"]), r["old"], r["new"]) for r in rows2)),
        "a_stw": rows2[:600],
        "miso_frames_hex": c2["miso_frames_hex"], "mosi_frames_hex": c2["mosi_frames_hex"],
        "b_reg_counts": {k: len(v) for k, v in c2["b_reg"].items()}, "b_stws": c2["b_stws"],
    }
    METRICS["dynamic"] = met

    snaps = []
    for tag, c in (("c1", c1), ("c2", c2)):
        b44 = bytes.fromhex(c["snap_b"].get("d44b_4", "00000000"))
        n_wake = len(c["b_reg"].get(hex(0x17B15A), []))
        snaps.append({
            "case": tag, "phase": (c["bridge"] or {}).get("phase"),
            "b_count": (c["bridge"] or {}).get("b_count"),
            "frames_ok": "0d0140b1" in c["miso_frames_hex"] and "0e03400000ae" in c["mosi_frames_hex"],
            "b44_0": b44[0] if b44 else None,
            "mode": c["snap_b"].get("mode"), "t7_state": c["snap_b"].get("t7_state"),
            "wake_n": n_wake,
        })
    ok_d3 = all(x["phase"] == "spi" and x["frames_ok"] and x["b44_0"] == 0x40
                and x["mode"] == 2 and x["t7_state"] == "0x100004" and x["wake_n"] >= 1
                for x in snaps)
    check(
        "动态 D3：C1/C2 两次真实 A+B 桥均复现 R273–R275 末态（`phase=spi`、"
        "`0d0140b1`/`0e03400000ae`、B `D44B` 首字节 0x40、`mode=2`、唤醒 `0x17B15A` 且末态 "
        "`STATE_WAITING(0x100004)`）——本轮只读观测未改变自然语义",
        ok_d3, "snaps=%s" % snaps,
    )

    # D4: pure counterfactual chain
    nat_out = model_8324e(0, 0)
    v440_nat = 0
    hyp_val = model_8324e(20, 0)
    copy_nat = model_876be(0x01, 0x10, 0x00, v440=hyp_val)   # natural: bit1=0, 3F7B7.bit1=0
    copy_open = model_876be(0x03, 0x10, 0x02, v440=hyp_val)  # hypothetical open gates
    nat_gate = gate_880ac(5, 0)
    hyp_gate = gate_880ac(0, copy_open[1]) if copy_open[2] == "copy" else 0
    ok_d4 = (
        nat_out == 5 and v440_nat == 0 and hyp_val == 3
        and copy_nat[2] == "no_copy" and copy_nat[1] == 0xAA
        and copy_open[2] == "copy" and copy_open[1] == 3
        and nat_gate == 0 and hyp_gate == 0x04
        and r274.apply_9eaf2(0x40, 0) == 0x40
        and r274.b_exit_class(0x40) == "wait_loop"
        and r274.apply_9eaf2(0x40, hyp_gate) == 0x44
        and r274.b_exit_class(0x44) == "success_bit2"
    )
    check(
        "反事实 D4（纯函数，不写真实 RAM）：自然 `[0x40040]=0`、`[0x40042]=0x01`、"
        "`[0x3F7B7]=0` 时 `0x8324E` 不被调（若调 score=0 则 O1 输出 5，非恒为自然 0）、"
        "`0x87686` 不拷贝 `[0x4003F]` 保持 0 → `gate_880ac(5,0)=0` → `0x40`/wait_loop；"
        "即使假设 score=20 得 `[0x40040]=3` 且三重门全开使 `[0x4003F]=3`，也仅得 `0x04` → "
        "`0x44`/success_bit2——自然关闭与门反事实翻转均非恒真",
        ok_d4,
        "nat_out=%d v440_nat=%d hyp_val=%d copy_nat=%s copy_open=%s gates=%d/%d" % (
            nat_out, v440_nat, hyp_val, copy_nat, copy_open, nat_gate, hyp_gate),
    )


def main():
    global WORK_ROOT
    for p in (QEMU, FWA, FWB):
        if not Path(p).exists():
            print("ENV MISSING:", p, flush=True)
            sys.exit(2)
    WORK_ROOT = tempfile.mkdtemp(prefix="r276_ab_")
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
        "round": 276, "pass": n_pass, "fail": n_fail, "results": RESULTS,
        "notes": NOTES[:80], "metrics": METRICS,
    }
    ART_JSON.write_text(json.dumps(artifact, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("\nSUMMARY pass=%d fail=%d artifact=%s" % (n_pass, n_fail, ART_JSON), flush=True)
    sys.exit(0 if n_fail == 0 else 1)


if __name__ == "__main__":
    main()
