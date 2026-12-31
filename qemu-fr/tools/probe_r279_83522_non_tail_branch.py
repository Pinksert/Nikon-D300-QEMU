#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r279_83522_non_tail_branch.py — Round 279（P1 §1）

承接 R278 下一步「`0x83522` 非尾部分支拷贝 `[0x40040]`→`[0x4003F]` 的其它门」，
本轮纯只读闭合 `0x83522` 内 `[0x4003F]`/`[0x4003E]` 全部写者的路径分类与提前返回口：

1. `0x83522`（返回口令 `0x8378A`/`0x8378E`）内 `stb r10,r0` 写 `[0x4003F]` 恰 13 站：
   - 提前返回口 4 处：`0x8355E`（`[0x40008]` bit3=1 特例写 0）、`0x835CA`
     （`[0x3F81D]` bit0=1 写 5）、`0x835DC`（`[0x3F413]`!=0 写 5）、
     `0x8360A`（`[0x40042] & 0x1F == 0` 写 5），均经 `ldi #0x8378A`+`jmp`
     绕过尾部 `0x836D6`；
   - 主树 8 处：`0x83626/0x83642/0x8364E/0x83674/0x8367C/0x8369A/0x836A2/0x836BE`，
     全部分支目标收敛到 `[0x8360C,0x836D6]`，必经尾部 `0x836D6 call 0x83790`；
   - 尾部 `0x836E0` 在 `[0x40042]` bit0=1 时写 0 覆盖此前主树写入。
   `stb r11,r0` 写 `[0x4003E]` 恰 2 站：`0x83554`（特例写 5）与 `0x836E8`
   （bit0=1 写 5；bit0=0 写 `[0x455D7]`）。
2. 零桩真实 ROM Oracle：`0x835BE` 门（4 组）、`0x835CC` 门（4 组）、
   `0x835EE` 掩码门（256 组）、`0x836DA` 尾部（36 组）、整函数 `0x83522`
   特例/门向量（7 组）与 bit0 支配随机扫描（400 组）全部 0 失配；
   bit0=1 组主树非尾写入实际命中后被尾部覆盖为 `(0x4003E,0x4003F)=(5,0)`，
   bit0=0 组 `[0x4003F]` 保留最后一次主树写入且 `[0x4003E]=[0x455D7]`，非恒真。
3. 两次真实 A+B 双进程桥只读观测（每桥 3 个 reglog PC + `stw [0x4003E]` len2）：
   自然 `0x83522` 每次执行都走 `0x835BE`→`0x835CC`→`0x835EE`→`0x8360C`，
   4 个提前返回口写站点与 8 个主树非尾写站点均 0 命中；`stw` 的 size=1 行只有
   `0x836E0`（`[0x4003F]` old=new=0）与 `0x836E8`（`[0x4003E]` new=5），
   另有启动 size=4 `0x80518 old=new=0`。

边界：零 C/H 改动、零新增环境变量、零 RAM/flag/IRQ/协议帧注入；只读取证
不宣称自然双固件联动打通，P1 §1 仍 `[OPEN]`。
"""
from __future__ import annotations

import json
import os
import random
import re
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

NAME = "r279_83522_non_tail_branch"
ART_DIR = REPO / "results" / "analysis" / "artifacts" / NAME
ART_JSON = ART_DIR / (NAME + ".json")

NOTES: list = []
RESULTS: list = []
METRICS: dict = {}
WORK_ROOT = ""

EXPECT_STB_R10 = {
    0x8355E, 0x835CA, 0x835DC, 0x8360A,
    0x83626, 0x83642, 0x8364E, 0x83674,
    0x8367C, 0x8369A, 0x836A2, 0x836BE, 0x836E0,
}
EXPECT_STB_R11 = {0x83554, 0x836E8}
EARLY_WRITE_PCS = {0x8355E, 0x835CA, 0x835DC, 0x8360A}
MAIN_TREE_WRITE_PCS = {
    0x83626, 0x83642, 0x8364E, 0x83674,
    0x8367C, 0x8369A, 0x836A2, 0x836BE,
}
TAIL_WRITE_PCS = {0x836E0, 0x836E8}
ALL_WRITE_PCS = EXPECT_STB_R10 | EXPECT_STB_R11
EXPECT_EPILOGUE_LDI = {0x83580, 0x835C4, 0x835E6, 0x83604}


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


def reg_count(c, pc):
    return len(c["a_reg"].get(hex(pc), []))


# ---------------------------------------------------------------------------
# 纯函数模型
# ---------------------------------------------------------------------------
def model_gate_3f81d(v81d, initf=2):
    return (0x8378A, 5) if (v81d & 1) else (0x835CC, initf)


def model_gate_3f413(v413, initf=2):
    if v413 & 0xFF:
        return 0x8378A, 5, 100, 100
    return 0x835EE, initf, 0, 0


def model_gate_mask(b42, initf=2):
    if (b42 & 0x1F) == 0:
        return 0x8378A, 5
    return 0x8360C, initf


def model_tail(b42, d7, inite, initf):
    if b42 & 1:
        return 0, 5
    return initf, d7 & 0xFF


# ---------------------------------------------------------------------------
# 零桩真实 ROM Oracle
# ---------------------------------------------------------------------------
def make_emu(arom, seed, regs=None, pc=0x83522):
    mem = fr_emu.Mem()
    mem.load_rom(A_BASE, arom)
    for a, v in seed.items():
        mem.wr(a, 1, v & 0xFF)
    m = fr_emu.Fr(mem, fr_emu.TABLE)
    m.pc = pc
    m.r[13] = 0
    m.r[15] = 0x60000
    m.dr[1] = 0
    m.delay = None
    if regs:
        for r, v in regs.items():
            m.r[r] = v
    return m, mem


def oracle_slice(arom, pc, seed, regs, stops, watch, max_steps=1000):
    m, mem = make_emu(arom, seed, regs, pc)
    stops = tuple(stops)
    watch = tuple(watch)
    hits = []
    steps = 0
    stop = None
    while steps < max_steps:
        if m.pc in stops:
            stop = m.pc
            break
        cur = m.pc
        m.step()
        steps += 1
        if cur in ALL_WRITE_PCS:
            tgt = 0x4003E if cur in (0x83554, 0x836E8) else 0x4003F
            hits.append((cur, mem.rd(tgt, 1)))
    return {
        "stop": stop, "done": stop is not None, "steps": steps,
        "hits": hits,
        "out": {hex(a): mem.rd(a, 1) for a in watch},
    }


def oracle_gate_3f81d(arom, v81d):
    r = oracle_slice(
        arom, 0x835BE, {0x3F81D: v81d, 0x4003F: 2},
        {0: 0x3F81D, 10: 0x4003F}, (0x835CC, 0x8378A), (0x4003F,),
    )
    return r["stop"], r["out"]["0x4003f"]


def oracle_gate_3f413(arom, v413):
    r = oracle_slice(
        arom, 0x835CC, {0x3F413: v413, 0x4003F: 2, 0x3F414: 0},
        {10: 0x4003F}, (0x835EE, 0x8378A), (0x4003F, 0x3F460, 0x3F4AE),
    )
    return r["stop"], r["out"]["0x4003f"], r["out"]["0x3f460"], r["out"]["0x3f4ae"]


def oracle_gate_mask(arom, b42):
    r = oracle_slice(
        arom, 0x835EE, {0x40042: b42, 0x4003F: 2},
        {8: 0x40042, 10: 0x4003F}, (0x8360C, 0x8378A), (0x4003F,),
    )
    return r["stop"], r["out"]["0x4003f"]


def oracle_tail(arom, b42, d7, inite, initf):
    r = oracle_slice(
        arom, 0x836DA,
        {0x40042: b42, 0x455D7: d7, 0x4003E: inite, 0x4003F: initf},
        {8: 0x40042, 9: 0x455D7, 10: 0x4003F, 11: 0x4003E},
        (0x836EA,), (0x4003E, 0x4003F),
    )
    return r["out"]["0x4003f"], r["out"]["0x4003e"]


def oracle_full(arom, seed):
    return oracle_slice(
        arom, 0x83522, seed, {}, (0x8378A,),
        (0x4003E, 0x4003F, 0x3F460, 0x3F4AE, 0x3F412, 0x455D7),
    )


# ---------------------------------------------------------------------------
# 静态与 Oracle
# ---------------------------------------------------------------------------
def static_and_oracle_audit(arom):
    imap = ins_map_all(arom)
    stb10 = {pc for pc, b in imap.items()
             if 0x83522 <= pc < 0x83790 and "stb r10" in b}
    stb11 = {pc for pc, b in imap.items()
             if 0x83522 <= pc < 0x83790 and "stb r11" in b}
    ep_ldi = {pc for pc, b in imap.items()
              if 0x83522 <= pc < 0x83790 and "ldi:20 #0x8378a, r12" in b}

    ok_s1 = (
        stb10 == EXPECT_STB_R10
        and stb11 == EXPECT_STB_R11
        and ep_ldi == EXPECT_EPILOGUE_LDI
        and has(imap, 0x83522, "stm1 {r12,r13,r14,r15}")
        and has(imap, 0x83524, "st dr1")
        and has(imap, 0x83526, "ldi:20 #0x40042, r8")
        and has(imap, 0x8352e, "ldi:20 #0x4003f, r10")
        and has(imap, 0x83532, "ldi:20 #0x4003e, r11")
        and has(imap, 0x83546, "ldi:20 #0x40008, r0")
        and has(imap, 0x8354a, "btstl #0x8, r0")
        and has(imap, 0x83554, "stb r11, r0")
        and has(imap, 0x8355e, "stb r10, r0")
        and has(imap, 0x83580, "ldi:20 #0x8378a, r12")
        and has(imap, 0x83584, "jmp r12")
        and has(imap, 0x835c8, "jmp:d r12")
        and has(imap, 0x835ea, "jmp:d r12")
        and has(imap, 0x83608, "jmp:d r12")
        and has(imap, 0x836d6, "call:d")
        and has(imap, 0x836d8, "stb r9, r0")
        and has(imap, 0x836da, "btstl #0x1, r8")
        and has(imap, 0x836dc, "beq cc=2")
        and has(imap, 0x836de, "ldi:8 #0x0, r0")
        and has(imap, 0x836e0, "stb r10, r0")
        and has(imap, 0x836e4, "ldi:8 #0x5, r0")
        and has(imap, 0x836e6, "ldub r9, r0")
        and has(imap, 0x836e8, "stb r11, r0")
    )
    check(
        "S1：`0x83522` 写者全集锚定（`stb r10` 13 站、`stb r11` 2 站、提前口 `ldi #0x8378A` 4 站）"
        "且尾部 `0x836D6/0x836DA/0x836E0/0x836E8` 语义锚定",
        ok_s1,
        "stb10=%s stb11=%s ep=%s" % (
            sorted(hex(x) for x in stb10),
            sorted(hex(x) for x in stb11),
            sorted(hex(x) for x in ep_ldi),
        ),
    )

    ok_s2 = (
        has(imap, 0x835ba, "ldi:20 #0x3f81d, r0")
        and has(imap, 0x835be, "btstl #0x1, r0")
        and has(imap, 0x835c0, "beq cc=2")
        and has(imap, 0x835c2, "ldi:8 #0x5, r0")
        and has(imap, 0x835c4, "ldi:20 #0x8378a, r12")
        and has(imap, 0x835ca, "stb r10, r0")
        and has(imap, 0x835cc, "ldi:20 #0x3f413, r12")
        and has(imap, 0x835d0, "ldub r12, r0")
        and has(imap, 0x835d2, "cmp #0x0, r0")
        and has(imap, 0x835d4, "beq cc=2")
        and has(imap, 0x835da, "ldi:8 #0x5, r0")
        and has(imap, 0x835dc, "stb r10, r0")
        and has(imap, 0x835e0, "ldi:8 #0x4c, r13")
        and has(imap, 0x835e2, "stb r8, r0")
        and has(imap, 0x835e4, "ldi:8 #0x9a, r13")
        and has(imap, 0x835ec, "stb r8, r0")
        and has(imap, 0x835ee, "btstl #0x1, r8")
        and has(imap, 0x835f0, "bne cc=3")
        and has(imap, 0x835f2, "btstl #0x2, r8")
        and has(imap, 0x835f4, "bne cc=3")
        and has(imap, 0x835f6, "btstl #0x4, r8")
        and has(imap, 0x835f8, "bne cc=3")
        and has(imap, 0x835fa, "btstl #0x8, r8")
        and has(imap, 0x835fc, "bne cc=3")
        and has(imap, 0x835fe, "btsth #0x1, r8")
        and has(imap, 0x83600, "bne cc=3")
        and has(imap, 0x83602, "ldi:8 #0x5, r0")
        and has(imap, 0x83604, "ldi:20 #0x8378a, r12")
        and has(imap, 0x8360a, "stb r10, r0")
    )
    check(
        "S2：三个提前返回口门锚定——`0x835BE` 测 `[0x3F81D]` bit0、`0x835CC` 测 `[0x3F413]!=0`、"
        "`0x835EE` 测 `[0x40042]` bits0..4 全 0（`btstl #1/#2/#4/#8` + `btsth #1`）",
        ok_s2,
        "gates=0x835BE/0x835CC/0x835EE",
    )

    main_lines = disasm_text(rom=arom, lo=0x8360C, hi=0x836D6)
    targets = []
    for line in main_lines:
        m = re.search(r"-> 0x([0-9a-f]+)", line)
        if m:
            targets.append(int(m.group(1), 16))
    bad_targets = [t for t in targets if not (0x8360C <= t <= 0x836D6)]
    no_ep = all("jmp" not in ln and "#0x8378a" not in ln for ln in main_lines)
    high_pcs = {
        pc for pc, b in imap.items()
        if 0x8360C <= pc < 0x83790 and ("ldi:20 #0x8378a, r12" in b or "jmp" in b)
    }
    ok_s3 = bool(targets) and not bad_targets and no_ep and not high_pcs
    check(
        "S3：主树 `0x8360C..0x836D6` 全部分支目标收敛在 `[0x8360C,0x836D6]` 内，无提前 `jmp`/`#0x8378A`，"
        "主树 8 个非尾写者必经尾部 `0x836D6`",
        ok_s3,
        "targets=%d bad=%s main_high_pcs=%s" % (
            len(targets), [hex(t) for t in bad_targets],
            sorted(hex(x) for x in high_pcs),
        ),
    )

    # O1：0x835BE 门 [0x3F81D] bit0（4 组）
    om1 = []
    for v in (0x00, 0x01, 0xFE, 0xFF):
        got = oracle_gate_3f81d(arom, v)
        exp = model_gate_3f81d(v)
        if got != exp:
            om1.append({"v": hex(v), "got": [hex(got[0]), got[1]], "exp": [hex(exp[0]), exp[1]]})
    check(
        "O1：`0x835BE` 门零桩 Oracle 4 组 0 失配（仅 `[0x3F81D]` bit0=1 走 `0x835CA` 写 `[0x4003F]=5` 并提前返回）",
        not om1,
        "mismatches=%s" % om1[:2],
    )

    # O2：0x835CC 门 [0x3F413]!=0（4 组）
    om2 = []
    for v in (0x00, 0x01, 0x02, 0xFF):
        got = oracle_gate_3f413(arom, v)
        exp = model_gate_3f413(v)
        if got != exp:
            om2.append({"v": hex(v), "got": [hex(got[0]), got[1], got[2], got[3]],
                        "exp": [hex(exp[0]), exp[1], exp[2], exp[3]]})
    check(
        "O2：`0x835CC` 门零桩 Oracle 4 组 0 失配（`[0x3F413]!=0` 走 `0x835DC` 写 5 并置 `[0x3F460]=[0x3F4AE]=100` 后提前返回）",
        not om2,
        "mismatches=%s" % om2[:2],
    )

    # O3：0x835EE 掩码门（32 低 5 位 * 8 高 3 位 = 256 组）
    om3 = []
    n3 = 0
    for low in range(32):
        for hi in range(8):
            v = low | (hi << 5)
            n3 += 1
            got = oracle_gate_mask(arom, v)
            exp = model_gate_mask(v)
            if got != exp:
                om3.append({"v": hex(v), "got": [hex(got[0]), got[1]],
                            "exp": [hex(exp[0]), exp[1]]})
    check(
        "O3：`0x835EE` 掩码门零桩 Oracle 256 组（`[0x40042]` 低 5 位全 0 -> `0x8360A` 写 5 提前返回；否则进 `0x8360C`）0 失配",
        n3 == 256 and not om3,
        "n=%d mismatches=%s" % (n3, om3[:2]),
    )

    # O4：0x836DA 尾部切片（2 bit0 * 6 d7 * 3 initf = 36 组）
    om4 = []
    n4 = 0
    for bit0 in (0, 1):
        for d7 in range(6):
            for initf in (0, 2, 5):
                n4 += 1
                got = oracle_tail(arom, bit0, d7, 4, initf)
                exp = model_tail(bit0, d7, 4, initf)
                if got != exp:
                    om4.append({"b42": bit0, "d7": d7, "initf": initf,
                                "got": list(got), "exp": list(exp)})
    check(
        "O4：`0x836DA` 尾部零桩 Oracle 36 组 0 失配（bit0=1 -> `(0x4003F,0x4003E)=(0,5)` 覆盖；"
        "bit0=0 -> `[0x4003F]` 保持、`[0x4003E]=[0x455D7]`）",
        n4 == 36 and not om4,
        "n=%d mismatches=%s" % (n4, om4[:2]),
    )

    # O5：整函数 0x83522 提前口/特例/主树向量（7 组）
    vecs = [
        ("special_b3", {0x40008: 8, 0x4003F: 2},
         {"0x4003e": 5, "0x4003f": 0, "0x3f460": 100, "0x3f4ae": 100, "0x3f412": 0x80},
         {0x83554, 0x8355E}, {0x835CA, 0x835DC, 0x8360A, 0x836E0, 0x836E8}),
        ("gate_3f81d_bit0", {0x40008: 0, 0x4003F: 2, 0x3F81D: 1},
         {"0x4003e": 0, "0x4003f": 5, "0x3f460": 0, "0x3f4ae": 0},
         {0x835CA}, {0x8355E, 0x835DC, 0x8360A, 0x836E0, 0x836E8}),
        ("gate_3f81d_only_bit0", {0x40008: 0, 0x4003F: 2, 0x3F81D: 0xFE},
         {"0x4003e": 0, "0x4003f": 5, "0x3f460": 0, "0x3f4ae": 0},
         {0x8360A}, {0x835CA, 0x835DC, 0x8355E, 0x836E0, 0x836E8}),
        ("gate_3f413_nonzero", {0x40008: 0, 0x4003F: 2, 0x3F413: 1},
         {"0x4003e": 0, "0x4003f": 5, "0x3f460": 100, "0x3f4ae": 100},
         {0x835DC}, {0x835CA, 0x8355E, 0x8360A, 0x836E0, 0x836E8}),
        ("gate_mask0_high_bits", {0x40008: 0, 0x4003F: 2, 0x40042: 0xE0},
         {"0x4003e": 0, "0x4003f": 5, "0x3f460": 0, "0x3f4ae": 0},
         {0x8360A}, {0x835CA, 0x835DC, 0x8355E, 0x836E0, 0x836E8}),
        ("tail_bit0_mask17", {0x40008: 0, 0x4003F: 2, 0x40042: 0x1F},
         {"0x4003e": 5, "0x4003f": 0},
         {0x836E0, 0x836E8}, {0x835CA, 0x835DC, 0x8360A}),
        ("natural_bit0", {0x40008: 0, 0x4003F: 2, 0x4003E: 4, 0x40042: 1},
         {"0x4003e": 5, "0x4003f": 0},
         {0x836E0, 0x836E8}, {0x835CA, 0x835DC, 0x8360A}),
    ]
    om5 = []
    for tag, seed, exp_out, req_hits, forb_hits in vecs:
        r = oracle_full(arom, seed)
        hit_set = {pc for pc, _ in r["hits"]}
        exp_stop = 0x8378A
        bad_out = any(r["out"].get(k) != v for k, v in exp_out.items())
        if r["stop"] != exp_stop or bad_out or not req_hits <= hit_set or hit_set & forb_hits:
            om5.append({"tag": tag, "stop": r["stop"], "out": r["out"],
                        "hits": sorted(hex(x) for x in hit_set)})
    check(
        "O5：整函数 `0x83522` 7 组门/特例向量 0 失配（`[0x40008]` bit3 特例、三个提前返回口、"
        "主树 bit0=1 尾部覆盖与自然输入）",
        len(vecs) == 7 and not om5,
        "n=%d mismatches=%s" % (len(vecs), om5[:2]),
    )

    # O6：bit0 支配随机扫描（200 odd + 200 even）
    def gen_seed(rng, odd):
        seed = {0x40008: 0, 0x3F81D: 0, 0x3F413: 0}
        if odd:
            low = (rng.randrange(0, 8) << 1) | 1
        else:
            low = (rng.randrange(0, 8) << 1) or 2
        seed[0x40042] = (rng.randrange(0, 8) << 5) | low
        seed[0x40040] = rng.randrange(0, 6)
        seed[0x40041] = rng.randrange(0, 6)
        seed[0x45582] = rng.randrange(0, 256)
        seed[0x3F93A] = rng.randrange(0, 256)
        seed[0x455D4] = rng.randrange(0, 256)
        seed[0x45584] = rng.randrange(0, 256)
        seed[0x3F411] = rng.randrange(0, 256)
        seed[0x3F7B5] = rng.randrange(0, 256)
        seed[0x3F4C5] = rng.randrange(0, 256)
        seed[0x455D7] = rng.randrange(0, 6)
        seed[0x4003E] = rng.randrange(0, 6)
        seed[0x4003F] = rng.randrange(0, 6)
        return seed

    rng = random.Random(279)
    odd_bad = []
    odd_cov = set()
    odd_pre_hits = 0
    odd_n = 200
    for i in range(odd_n):
        seed = gen_seed(rng, True)
        r = oracle_full(arom, seed)
        f = r["out"]["0x4003f"]
        e = r["out"]["0x4003e"]
        hits = r["hits"]
        odd_cov |= {pc for pc, _ in hits}
        odd_pre_hits += sum(1 for pc, _ in hits if pc not in TAIL_WRITE_PCS)
        if r["stop"] != 0x8378A or (f, e) != (0, 5):
            odd_bad.append({"i": i, "stop": r["stop"], "f": f, "e": e})

    even_bad = []
    even_cov = set()
    even_fs = []
    even_pre_hits = 0
    even_n = 200
    for i in range(even_n):
        seed = gen_seed(rng, False)
        r = oracle_full(arom, seed)
        f = r["out"]["0x4003f"]
        e = r["out"]["0x4003e"]
        hits = r["hits"]
        even_cov |= {pc for pc, _ in hits}
        pre = [v for pc, v in hits if pc not in TAIL_WRITE_PCS]
        even_pre_hits += len(pre)
        exp_f = pre[-1] if pre else seed[0x4003F]
        exp_e = r["out"]["0x455d7"]
        even_fs.append(f)
        if r["stop"] != 0x8378A or f != exp_f or e != exp_e:
            even_bad.append({"i": i, "stop": r["stop"], "f": f, "e": e,
                             "exp_f": exp_f, "exp_e": exp_e})

    ok_o6 = (
        odd_n == 200 and even_n == 200
        and not odd_bad and not even_bad
        and odd_pre_hits > 0 and even_pre_hits > 0
        and len(odd_cov & MAIN_TREE_WRITE_PCS) >= 5
        and even_cov & MAIN_TREE_WRITE_PCS == MAIN_TREE_WRITE_PCS
        and TAIL_WRITE_PCS <= odd_cov and 0x836E8 in even_cov and 0x836E0 not in even_cov
        and any(v not in (0, 5) for v in even_fs)
    )
    check(
        "O6：整函数随机扫描 400 组 0 失配（200 组 bit0=1 均被尾部覆盖为 `(0x4003E,0x4003F)=(5,0)` 且扫描命中主树非尾写；"
        "200 组 bit0=0 保留末次主树写入并置 `[0x4003E]=[0x455D7]`，覆盖全部 8 个主树非尾写站点）",
        ok_o6,
        "odd_bad=%d even_bad=%d odd_cov=%s even_cov=%s odd_pre=%d even_pre=%d even_fs=%s" % (
            len(odd_bad), len(even_bad),
            sorted(hex(x) for x in odd_cov), sorted(hex(x) for x in even_cov),
            odd_pre_hits, even_pre_hits, sorted(set(even_fs)),
        ),
    )

    METRICS["static_oracle"] = {
        "stb_r10": sorted(hex(x) for x in stb10),
        "stb_r11": sorted(hex(x) for x in stb11),
        "epilogue_ldi": sorted(hex(x) for x in ep_ldi),
        "main_tree_targets_n": len(targets),
        "o1_n": 4, "o1_mismatch": len(om1),
        "o2_n": 4, "o2_mismatch": len(om2),
        "o3_n": n3, "o3_mismatch": len(om3),
        "o4_n": n4, "o4_mismatch": len(om4),
        "o5_n": len(vecs), "o5_mismatch": len(om5),
        "o6_n": odd_n + even_n, "o6_odd_bad": len(odd_bad), "o6_even_bad": len(even_bad),
        "o6_odd_cov": sorted(hex(x) for x in odd_cov),
        "o6_even_cov": sorted(hex(x) for x in even_cov),
        "o6_odd_pre_hits": odd_pre_hits, "o6_even_pre_hits": even_pre_hits,
        "o6_even_finals": sorted(set(even_fs)),
    }


# ---------------------------------------------------------------------------
# 真实 A+B 桥只读观测
# ---------------------------------------------------------------------------
def run_case(arom, tag, regpcs, stw_addr, stw_len, targets):
    global WORK_ROOT
    r277.WORK_ROOT = WORK_ROOT
    return r277.run_bridge_case(arom, "r279" + tag, regpcs, stw_addr, stw_len, targets)


def parse_counts(c):
    return {
        (int(pc, 16) if isinstance(pc, str) else pc): len(v)
        for pc, v in c["a_reg"].items()
    }


def tail_rows_ok(rows, n_expected):
    size1 = [r for r in rows if r["size"] == 1]
    size4 = [r for r in rows if r["size"] != 1]
    pcs = Counter(r["pc"] for r in size1)
    ok_size1 = (
        bool(size1)
        and all(r["pc"] in TAIL_WRITE_PCS for r in size1)
        and all(r["pc"] not in ALL_WRITE_PCS or r["pc"] in TAIL_WRITE_PCS for r in size1)
        and all(
            (r["pc"] == 0x836E0 and r["target"] == 0x4003F
             and r["old"] == 0 and r["new"] == 0)
            or (r["pc"] == 0x836E8 and r["target"] == 0x4003E
                and r["new"] == 5)
            for r in size1
        )
    )
    ok_size4 = all(
        r["pc"] == 0x80518 and r["old"] == 0 and r["new"] == 0
        for r in size4
    )
    n_f = pcs.get(0x836E0, 0)
    n_e = pcs.get(0x836E8, 0)
    ok_count = n_f == n_e and n_f >= 1 and n_expected >= n_f and (n_expected - n_f) <= 1
    return ok_size1 and ok_size4 and ok_count, {
        "size1_pcs": {hex(k): v for k, v in pcs.items()},
        "size4_n": len(size4),
        "n_f": n_f, "n_e": n_e,
    }


def dynamic_audit(arom):
    # C1：入口 0x83522 + 两个提前门 0x835BE/0x835CC + stw [0x4003E] len2
    c1 = run_case(
        arom, "c1", (0x83522, 0x835BE, 0x835CC),
        0x4003E, 2, (0x4003E, 0x4003F),
    )
    cnt1 = parse_counts(c1)
    n_entry = cnt1.get(0x83522, 0)
    n_be = cnt1.get(0x835BE, 0)
    n_cc = cnt1.get(0x835CC, 0)
    ok_t1, meta1 = tail_rows_ok(c1["a_stw"], n_entry)
    ok_d1 = (
        r277.bridge_ok(c1)
        and n_entry >= 1 and n_be == n_entry and n_cc == n_entry
        and c1["snap_b"].get("mode") == 2
        and len(c1["b_reg"].get("0x17b15a", [])) == 1
        and ok_t1
    )
    check(
        "D1：真实 A+B 桥 C1 中 `0x83522`/`0x835BE`/`0x835CC` 均自然命中 %d 次（`[0x3F81D]` bit0=0）；"
        "`stw` size=1 行仅 `0x836E0`（`[0x4003F]` old=new=0）与 `0x836E8`（`[0x4003E]` new=5），"
        "四个提前口写站点与主树 8 个非尾写站点均 0 行；桥末态 `phase=spi`、B `mode=2`、`0x17B15A` 唤醒 1 次" % n_entry,
        ok_d1,
        "counts=%s stw=%d meta=%s bridge=%s" % (
            {hex(k): v for k, v in cnt1.items()}, len(c1["a_stw"]), meta1, c1["bridge"],
        ),
    )

    # C2：门 0x835EE + 主树入口 0x8360C + 主树非尾写站点 0x83626 + stw
    c2 = run_case(
        arom, "c2", (0x835EE, 0x8360C, 0x83626),
        0x4003E, 2, (0x4003E, 0x4003F),
    )
    cnt2 = parse_counts(c2)
    n_ee = cnt2.get(0x835EE, 0)
    n_60c = cnt2.get(0x8360C, 0)
    n_626 = cnt2.get(0x83626, 0)
    ok_t2, meta2 = tail_rows_ok(c2["a_stw"], n_ee)
    ok_d2 = (
        r277.bridge_ok(c2)
        and n_ee >= 1 and n_60c == n_ee and n_626 == 0
        and c2["snap_b"].get("mode") == 2
        and len(c2["b_reg"].get("0x17b15a", [])) == 1
        and ok_t2
    )
    check(
        "D2：真实 A+B 桥 C2 中 `0x835EE` 与 `0x8360C` 均自然命中 %d 次（`[0x40042] & 0x1F != 0`，"
        "进入主树而非 `0x8360A` 提前口）；主树非尾写站点 `0x83626` 0 命中，`stw` size=1 行仍仅尾部两站"
        % n_ee,
        ok_d2,
        "counts=%s stw=%d meta=%s bridge=%s" % (
            {hex(k): v for k, v in cnt2.items()}, len(c2["a_stw"]), meta2, c2["bridge"],
        ),
    )

    METRICS["dynamic"] = {
        "c1": {
            "counts": {hex(k): v for k, v in cnt1.items()},
            "stw_n": len(c1["a_stw"]),
            "stw_pcs": {hex(k): v for k, v in Counter(r["pc"] for r in c1["a_stw"]).items()},
            "tail_meta": meta1,
            "bridge": c1["bridge"], "snap_b": c1["snap_b"],
            "b_17b15a_n": len(c1["b_reg"].get("0x17b15a", [])),
        },
        "c2": {
            "counts": {hex(k): v for k, v in cnt2.items()},
            "stw_n": len(c2["a_stw"]),
            "stw_pcs": {hex(k): v for k, v in Counter(r["pc"] for r in c2["a_stw"]).items()},
            "tail_meta": meta2,
            "bridge": c2["bridge"], "snap_b": c2["snap_b"],
            "b_17b15a_n": len(c2["b_reg"].get("0x17b15a", [])),
        },
    }


def main():
    global WORK_ROOT
    for p in (QEMU, FWA, FWB):
        if not Path(p).exists():
            print("ENV MISSING:", p, flush=True)
            sys.exit(2)
    WORK_ROOT = tempfile.mkdtemp(prefix="r279_ab_")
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
        "round": 279, "pass": n_pass, "fail": n_fail, "results": RESULTS,
        "notes": NOTES[:80], "metrics": METRICS,
    }
    ART_JSON.write_text(json.dumps(artifact, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("\nSUMMARY pass=%d fail=%d artifact=%s" % (n_pass, n_fail, ART_JSON), flush=True)
    sys.exit(0 if n_fail == 0 else 1)


if __name__ == "__main__":
    main()
