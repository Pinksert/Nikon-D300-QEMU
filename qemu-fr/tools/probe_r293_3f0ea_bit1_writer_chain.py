#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r293_3f0ea_bit1_writer_chain.py — Round 293（P1 §1）

本轮选点：`[0x3F0EA]` bit1 writer1 下游门——承接 R292（`[0x40042]` bit1 主树首门）
之后，补齐 writer1 `0xADF80 btstl #0x2,r0` 所读 `[0x3F0EA]` bit1 的写者/读门全集、
启动初值、真实 ROM Oracle 与 A+B 桥动态证据。纯只读取证，零 C/H 改动、零新增环境
变量、零 RAM/flag/IRQ/协议帧注入。

1. 静态：A ROM `#0x3F0EA` 直接引用 52 条且全部为 `ldi #0x3F0EA,rX`；raw 4B 指针
   big/little-endian 均 0。对同页 `0x3F000..0x3F0FF` 全部 426 个常量起点做函数内
   常量传播，得 62 个有效访问站点 = 19 个位写者 + 43 个位测试，无 full-byte
   store/load。bit1 置位点仅 `0x81BC6`/`0x822F8`（均 `borl #0x2`），清位点仅
   `0x8257E`（`bandl #0xd`），位测试 21 处（含 writer1 门 `0xADF80 btstl #0x2,r0`）。
2. `0x81BC6` 由 `[r14-4]` bit4 决定：bit4=1 走 `0x81BC2 ldi #0x3F0EA,r0` +
   `borl #0x2,r0` 置位，bit4=0 跳过；`0x822F8` 位于 task 入口 `0x822F2`，无条件
   `ldi #0x3F0EA,r0` + `borl #0x2,r0` 置位。`0x8257E` 为 cmd1 处理入口清 bit1。
3. 启动清零 `0x80518` 覆盖 `[0x3F0EA]` 所在字 `0x3F0E8`（索引 58），真实 ROM
   Oracle 后目标与整字归 0 且区外哨兵保持。
4. 真实 ROM 零桩 Oracle：setter1 门片段 `0x81BB8..0x81BD6` 按局部 bit4×256
   字节（512 组）bit4=1 置 bit1、bit4=0 保持不变；setter2 片段
   `0x822F2..0x822FA` 256 组恒置 bit1；清位点 `0x8257E` 256 组恒清 bit1，0 失配。
5. 纯函数模型：`setter1(v,gate)=v|2 if gate else v`、`setter2(v)=v|2`、
   `clear(v)=v&0xFD`；覆盖置位门/清位组合，反事实显示非恒真。
6. 真实 A+B 双进程桥只读：`stw [0x3F0EA]` 记录全部写者；reglog 记录
   `0x81BC6/0x822F8/0xADF80`；A HMP settle/末态读 `[0x3F0EA]` 与 `[0x3F0E8]`；
   复核 B 末态与线上应答零回归；D3 以末态值回灌纯函数与反事实。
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
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(REPO / "emu"))

import fr_dis  # noqa: E402
import fr_emu  # noqa: E402
import probe_r268_cmd0d_fs_crc_producer_chain as r268  # noqa: E402
import probe_r269_cmd0d_live_ab_bridge_handoff as r269  # noqa: E402
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402

QEMU = r268.QEMU
FWA = r268.FWA
FWB = r268.FWB
A_BASE = 0x80000
B_TID7_TCB = 0x68000244
TARGET = 0x3F0EA
SETTER1 = 0x81BC6
SETTER2 = 0x822F8
SETTERS = {SETTER1, SETTER2}
CLEARS = {
    0x8257E: ("r8", 0x0D),
}
TESTS_BIT1 = {
    0x81604, 0x81626, 0x816DA, 0x81C0E, 0x81CF6, 0x81E40, 0x81EBE,
    0x8B560, 0x8C87E, 0x8F19E, 0x8F1D8, 0x8F340, 0x92F06, 0x93D64,
    0x93FAC, 0x9882C, 0x9AE46, 0x9BCDA, 0xA15C4, 0xA61F0, 0xADF80,
}
READS = set()

NAME = "r293_3f0ea_bit1_writer_chain"
ART_DIR = REPO / "results" / "analysis" / "artifacts" / NAME
ART_JSON = ART_DIR / (NAME + ".json")

NOTES: list = []
RESULTS: list = []
METRICS: dict = {}
WORK_ROOT = ""


def check(name, cond, detail=""):
    ok = bool(cond)
    RESULTS.append({"name": name, "pass": ok, "detail": str(detail)})
    print(("PASS " if ok else "FAIL ") + name + ((" | " + str(detail)) if detail else ""), flush=True)
    return ok


def disasm_map(arom):
    out = {}
    for line in fr_dis.disasm(arom, 0, len(arom) - 16, A_BASE):
        parts = line.split(None, 2)
        if len(parts) < 3:
            continue
        try:
            pc = int(parts[0], 16)
        except ValueError:
            continue
        out[pc] = " ".join(parts[2].lower().split()).split(";")[0].strip()
    return out


def bitop_bits(mn, imm):
    if mn == "borl":
        return ("set", [b for b in range(8) if (imm >> b) & 1])
    if mn == "borh":
        m = (imm << 4) & 0xFF
        return ("set", [b for b in range(8) if (m >> b) & 1])
    if mn == "bandl":
        m = imm | 0xF0
        return ("clear", [b for b in range(8) if not ((m >> b) & 1)])
    if mn == "bandh":
        m = ((imm << 4) | 0x0F) & 0xFF
        return ("clear", [b for b in range(8) if not ((m >> b) & 1)])
    raise ValueError("not bitop: " + mn)


def raw_addr_hits(arom, addr, endian):
    b = struct.pack(endian + "I", addr)
    hits, pos = [], 0
    while True:
        i = arom.find(b, pos)
        if i < 0:
            return hits
        hits.append(A_BASE + i)
        pos = i + 1


def scan_effective_accesses(imap):
    pcs = sorted(imap)
    pos = {p: i for i, p in enumerate(pcs)}
    starts = []
    for pc in pcs:
        m = re.match(r"ldi(?::\d+)? #(0x[0-9a-f]+), (r\d+)$", imap[pc])
        if m and 0x3F000 <= int(m.group(1), 16) <= 0x3F0FF:
            starts.append(pc)
    hits = defaultdict(list)
    for startpc in starts:
        m = re.match(r"ldi(?::\d+)? #(0x[0-9a-f]+), (r\d+)$", imap[startpc])
        const = {m.group(2): int(m.group(1), 16)}
        i = pos[startpc] + 1
        steps = 0
        while i < len(pcs) and steps < 800 and pcs[i] < startpc + 0x600:
            p = pcs[i]
            ins = imap[p]
            mn = ins.split(None, 1)[0].split(":")[0]
            toks = [t.strip() for t in ins.split(None, 1)[1].split(",")] if " " in ins else []
            kind = None
            size = 0
            addr = None
            if mn in ("st", "stb", "sth") and len(toks) == 2 and toks[0] in const:
                size = {"stb": 1, "sth": 2, "st": 4}[mn]
                addr = const[toks[0]]
                if addr <= TARGET < addr + size:
                    kind = "store"
            elif mn in ("ld", "ldub", "lduh") and len(toks) == 2 and toks[0] in const:
                size = {"ldub": 1, "lduh": 2, "ld": 4}[mn]
                addr = const[toks[0]]
                if addr <= TARGET < addr + size:
                    kind = "read"
            elif mn in ("borl", "borh", "bandl", "bandh", "beorl", "beorh") and len(toks) == 2 \
                    and const.get(toks[1]) == TARGET:
                kind = "bit"
            elif mn in ("btstl", "btsth") and len(toks) == 2 and const.get(toks[1]) == TARGET:
                kind = "test"
            if kind:
                hits[p].append({"kind": kind, "ins": ins, "base": startpc,
                                "addr": addr, "size": size})
            if mn.startswith("ldi") and len(toks) == 2 and toks[0].startswith("#"):
                try:
                    const[toks[1]] = int(toks[0][1:], 16)
                except ValueError:
                    const.pop(toks[1], None)
            elif mn == "mov" and len(toks) == 2:
                if toks[0] in const:
                    const[toks[1]] = const[toks[0]]
                else:
                    const.pop(toks[1], None)
            elif mn in ("add", "add2") and len(toks) == 2 and toks[0].startswith("#") and toks[1] in const:
                try:
                    const[toks[1]] += int(toks[0][1:], 16)
                except ValueError:
                    pass
            elif mn in ("ld", "ldub", "lduh") and len(toks) == 2:
                const.pop(toks[1], None)
            elif mn in ("call", "call:d"):
                for rr in ("r0", "r1", "r2", "r3", "r4", "r5"):
                    const.pop(rr, None)
            if mn in ("ret", "ret:d", "leave"):
                break
            i += 1
            steps += 1
    return starts, hits


def is_ins(imap, pc, text):
    return imap.get(pc) == text


def new_oracle_mem(arom, mmio_end=0):
    mem = fr_emu.Mem()
    mem.mmio_end = mmio_end
    mem.load_rom(A_BASE, arom)
    return mem


def oracle_boot_clear(arom):
    mem = new_oracle_mem(arom)
    mem.wr(0x3F0E8, 4, 0x11223344)
    mem.wr(0x3EFFC, 1, 0x11)
    mem.wr(0x45930, 1, 0x22)
    m = fr_emu.Fr(mem, fr_emu.TABLE)
    m.pc = 0x80506
    m.r[15] = 0x7F000
    stores = []
    steps = 0
    while steps < 100000:
        if m.pc == 0x80520:
            break
        if m.pc == 0x80518:
            stores.append((m.r[4], m.r[0]))
        m.step()
        steps += 1
    hit = [(i, a, v) for i, (a, v) in enumerate(stores) if a <= TARGET < a + 4]
    return {
        "done": m.pc == 0x80520, "steps": steps, "stores": len(stores),
        "first": stores[0][0] if stores else -1,
        "last": stores[-1][0] if stores else -1,
        "hit": hit, "target": mem.rd(TARGET, 1),
        "word": mem.rd(0x3F0E8, 4),
        "outside": mem.rd(0x3EFFC, 1),
        "upper": mem.rd(0x45930, 1),
    }


def setter1_model(v, gate):
    return ((v | 0x02) & 0xFF) if gate else (v & 0xFF)


def setter2_model(v):
    return (v | 0x02) & 0xFF


def clear_model(v):
    return v & 0xFD


def oracle_setters(arom):
    bad, samples = [], {}
    total = 0
    mem = new_oracle_mem(arom)
    for gate in (0, 1):
        for v in range(256):
            mem.wr(0x3F0E8, 4, 0x11220033 | ((v & 0xFF) << 8))
            mem.wr(0x70000, 4, 0x10 if gate else 0)
            m = fr_emu.Fr(mem, fr_emu.TABLE)
            m.pc = 0x81BB8
            m.r[15] = 0x7F000
            m.r[14] = 0x70004
            path = []
            for _ in range(30):
                path.append(m.pc)
                if m.pc in (0x81BD4, 0x81BD6):
                    break
                m.step()
            got = mem.rd(TARGET, 1)
            exp = setter1_model(v, gate)
            total += 1
            if m.pc not in (0x81BD4, 0x81BD6) or got != exp:
                bad.append({"fn": "S1", "gate": gate, "in": v, "pc": hex(m.pc),
                            "got": got, "exp": exp, "path": [hex(x) for x in path]})
            if v in (0x00, 0x01, 0x02, 0x81, 0x82, 0xFE, 0xFF):
                samples["S1:g%d:%02x" % (gate, v)] = {"got": got, "exp": exp,
                                                       "path": [hex(x) for x in path]}
    for v in range(256):
        mem.wr(TARGET, 1, v & 0xFF)
        m = fr_emu.Fr(mem, fr_emu.TABLE)
        m.pc = 0x822F2
        m.r[15] = 0x7F000
        path = []
        for _ in range(20):
            path.append(m.pc)
            if m.pc == 0x822FA:
                break
            m.step()
        got = mem.rd(TARGET, 1)
        exp = setter2_model(v)
        total += 1
        if m.pc != 0x822FA or got != exp:
            bad.append({"fn": "S2", "in": v, "pc": hex(m.pc),
                        "got": got, "exp": exp, "path": [hex(x) for x in path]})
        if v in (0x00, 0x01, 0x02, 0x81, 0x82, 0xFE, 0xFF):
            samples["S2:%02x" % v] = {"got": got, "exp": exp,
                                       "path": [hex(x) for x in path]}
    return total, bad, samples


def oracle_clears(arom):
    bad, samples = [], {}
    total = 0
    mem = new_oracle_mem(arom)
    for site, (reg, imm) in CLEARS.items():
        rn = int(reg[1:])
        mask = (imm | 0xF0) & 0xFF
        for v in range(256):
            mem.wr(TARGET, 1, v & 0xFF)
            m = fr_emu.Fr(mem, fr_emu.TABLE)
            m.pc = site
            m.r[15] = 0x7F000
            m.r[rn] = TARGET
            m.step()
            got = mem.rd(TARGET, 1)
            exp = v & mask
            total += 1
            if got != exp or (got & 0x02) != 0:
                bad.append({"site": hex(site), "in": v, "got": got, "exp": exp})
            if v in (0x00, 0x02, 0x03, 0x06, 0x80, 0x82, 0xFE, 0xFF):
                samples["%s:%02x" % (hex(site), v)] = got
    return total, bad, samples


def pure_audit():
    n = changed = 0
    distinct = set()
    for gate in (0, 1):
        for v in range(256):
            out = setter1_model(v, gate)
            n += 1
            if out != v:
                changed += 1
            distinct.add(("S1", gate, v, out))
    for v in range(256):
        out = setter2_model(v)
        n += 1
        if out != v:
            changed += 1
        distinct.add(("S2", v, out))
    for v in range(256):
        out = clear_model(v)
        n += 1
        if out != v:
            changed += 1
        distinct.add(("CLR", v, out))
    cf = {
        "s1_off_00": setter1_model(0x00, 0),
        "s1_on_00": setter1_model(0x00, 1),
        "s1_off_03": setter1_model(0x03, 0),
        "s2_00": setter2_model(0x00),
        "clr_03": clear_model(0x03),
        "s1_on_after_clr": setter1_model(clear_model(0x03), 1),
        "s1_off_after_clr": setter1_model(clear_model(0x03), 0),
        "s2_after_clr": setter2_model(clear_model(0x03)),
    }
    ok = (
        n == 1024 and changed == 384 and len(distinct) == n
        and cf["s1_off_00"] == 0x00 and cf["s1_on_00"] == 0x02
        and cf["s1_off_03"] == 0x03 and cf["s2_00"] == 0x02
        and cf["clr_03"] == 0x01 and cf["s1_on_after_clr"] == 0x03
        and cf["s1_off_after_clr"] == 0x01 and cf["s2_after_clr"] == 0x03
    )
    METRICS["P1"] = {"cases": n, "changed": changed, "distinct": len(distinct),
                     "cf": cf}
    check(
        "P1：纯函数 `setter1(v,gate)=v|2 if gate else v`、`setter2(v)=v|2`、"
        "`clear(v)=v&~2` 非恒真——1024 组中 384 组改变 bit1；反事实 gate=0 不置位、"
        "gate=1 置位、setter2 无条件置位、clear 后仅 gate=1/setter2 可再置位",
        ok,
        "n=%d changed=%d distinct=%d cf=%s" % (n, changed, len(distinct),
                                                {k: hex(v) for k, v in cf.items()}),
    )


def static_oracle_audit(arom):
    imap = disasm_map(arom)
    fr_dis.ANNOTATE = True
    starts, hits = scan_effective_accesses(imap)
    uniq = {p: v[0] for p, v in hits.items()}
    kinds = Counter(v["kind"] for v in uniq.values())
    all_direct = sorted(pc for pc, t in imap.items() if "#0x3f0ea" in t)
    direct_ldi = sorted(pc for pc, t in imap.items()
                        if re.match(r"ldi(?::\d+)? #0x3f0ea, r\d+$", t))
    raw_be = raw_addr_hits(arom, TARGET, ">")
    raw_le = raw_addr_hits(arom, TARGET, "<")
    aligned_le = [x for x in raw_le if x % 4 == 0]
    aligned_be = [x for x in raw_be if x % 4 == 0]
    s1_ok = (
        len(starts) == 426 and len(all_direct) == 52
        and all_direct == direct_ldi
        and not raw_be and not raw_le and not aligned_le and not aligned_be
    )
    METRICS["S1"] = {
        "page_starts": len(starts), "all_direct": len(all_direct),
        "direct_ldi": len(direct_ldi), "raw_be": raw_be, "raw_le": raw_le,
        "aligned_le": aligned_le, "aligned_be": aligned_be,
    }
    check(
        "S1：A ROM `#0x3F0EA` 直接引用 52 条且全部为 `ldi #0x3F0EA,rX`；同页 "
        "`0x3F000..0x3F0FF` 常量起点 426 条；big/little-endian raw 4B 指针均 0",
        s1_ok,
        "page_starts=%d all_direct=%d direct_ldi=%d raw_be=%s raw_le=%s" % (
            len(starts), len(all_direct), len(direct_ldi), raw_be, raw_le),
    )

    set1, clr1, tests1, reads = set(), set(), set(), set()
    other_bits1 = []
    for p, h in uniq.items():
        ins = h["ins"]
        mn = ins.split(None, 1)[0]
        toks = [t.strip() for t in ins.split(None, 1)[1].split(",")]
        if h["kind"] == "bit":
            imm = int(toks[0][1:], 16)
            act, bs = bitop_bits(mn, imm)
            if 1 in bs:
                (set1 if act == "set" else clr1).add(p)
            else:
                other_bits1.append(p)
        elif h["kind"] == "test":
            imm = int(toks[0][1:], 16)
            mask = imm if mn == "btstl" else ((imm << 4) & 0xFF)
            if mask & 0x02:
                tests1.add(p)
        elif h["kind"] == "read":
            reads.add(p)
    s2_ok = (
        len(uniq) == 62 and kinds["bit"] == 19 and kinds["test"] == 43
        and kinds.get("store", 0) == 0 and kinds.get("read", 0) == 0
        and set1 == SETTERS and clr1 == set(CLEARS)
        and tests1 == TESTS_BIT1 and reads == READS
        and len(other_bits1) == 16
    )
    METRICS["S2"] = {
        "sites": len(uniq), "kinds": dict(kinds),
        "set1": sorted(hex(x) for x in set1), "clr1": sorted(hex(x) for x in clr1),
        "tests1_n": len(tests1), "tests1": sorted(hex(x) for x in tests1),
        "reads": sorted(hex(x) for x in reads),
        "other_bits1_n": len(other_bits1),
    }
    check(
        "S2：同页常量传播得 62 个有效访问站点 = 19 位写者 + 43 位测试，无 full-byte "
        "store/load；bit1 置位点仅 `0x81BC6`/`0x822F8`（`borl #0x2`），清位点仅 "
        "`0x8257E`（`bandl #0xd`），位测试 21 处（含 writer1 门 `0xADF80 btstl #2,r0`），"
        "其余 16 个位写者不触及 bit1",
        s2_ok,
        "sites=%d kinds=%s set1=%s clr1=%s tests=%d reads=%s other=%d" % (
            len(uniq), dict(kinds), sorted(hex(x) for x in set1),
            sorted(hex(x) for x in clr1), len(tests1),
            sorted(hex(x) for x in reads), len(other_bits1)),
    )

    exp_ins = {
        0x81BB8: "ld #-4, r0", 0x81BBA: "ldi:8 #0x10, r1",
        0x81BBC: "and r1, r0", 0x81BBE: "cmp r1, r0",
        0x81BC0: "bne cc=3, *8", 0x81BC2: "ldi:20 #0x3f0ea, r0",
        0x81BC6: "borl #0x2, r0", 0x81BC8: "bra cc=0, *12",
        0x81BCA: "ld #-4, r0",
        0x822F2: "ldi:20 #0x3f0ea, r0", 0x822F6: "st dr1",
        0x822F8: "borl #0x2, r0",
        0x82574: "ldi:20 #0x3f0ea, r8", 0x82578: "ldi:20 #0x3f5d4, r10",
        0x8257E: "bandl #0xd, r8",
        0xADF7C: "ldi:20 #0x3f0ea, r0", 0xADF80: "btstl #0x2, r0",
        0xADF82: "bne:d cc=3, *54",
    }
    bad_ins = {hex(k): [imap.get(k), v] for k, v in exp_ins.items() if imap.get(k) != v}
    s3_ok = not bad_ins
    METRICS["S3"] = {"bad_ins": bad_ins, "exp_n": len(exp_ins)}
    check(
        "S3：写者/读门锚定——setter1 `0x81BC6` 由 `[r14-4]` bit4 决定（bit4=1 置位、0 跳过），"
        "setter2 `0x822F8` 位于无条件 task 入口 `0x822F2`，清除点 `0x8257E bandl #0xd`，"
        "writer1 门 `0xADF7C ldi #0x3F0EA,r0` + `0xADF80 btstl #2,r0`",
        s3_ok,
        "bad=%s" % bad_ins,
    )

    boot = oracle_boot_clear(arom)
    METRICS["O1"] = boot
    check(
        "O1：真实 A ROM 启动清零 Oracle（`0x80506..0x80520`）——%d 字 store（首 `0x%X` 末 `0x%X`），"
        "覆盖 `[0x3F0EA]` 所在字 `0x3F0E8` 索引 %s，目标与整字归 0 且区外哨兵保持" % (
            boot["stores"], boot["first"], boot["last"],
            boot["hit"][0][0] if boot["hit"] else None),
        boot["done"] and boot["stores"] == 6732
        and len(boot["hit"]) == 1 and boot["hit"][0][0] == 58
        and boot["target"] == 0 and boot["word"] == 0
        and boot["outside"] == 0x11 and boot["upper"] == 0x22,
        "done=%s steps=%d stores=%d first=%x last=%x hit=%s target=%02x word=%08x out=%02x upper=%02x" % (
            boot["done"], boot["steps"], boot["stores"], boot["first"], boot["last"],
            boot["hit"], boot["target"], boot["word"], boot["outside"], boot["upper"]),
    )

    n_set, bad_set, rows_set = oracle_setters(arom)
    METRICS["O2"] = {"n": n_set, "bad": bad_set[:4], "rows": rows_set}
    check(
        "O2：真实 ROM 零桩执行 setter1 门片段 `0x81BB8..0x81BD6`（局部 bit4×256 字节 = 512 组）"
        "与 setter2 片段 `0x822F2..0x822FA`（256 组）共 %d 组——setter1 仅 bit4=1 置 bit1，"
        "setter2 恒置 bit1；0 失配" % n_set,
        not bad_set and n_set == 768,
        "n=%d bad=%d samples=%s" % (n_set, len(bad_set), rows_set),
    )

    n_clr, bad_clr, rows_clr = oracle_clears(arom)
    METRICS["O3"] = {"n": n_clr, "bad": bad_clr[:4], "rows": rows_clr}
    check(
        "O3：真实 ROM 零桩执行唯一 bit1 清位点 `0x8257E bandl #0xd,r8` 256 字节——清 bit1 "
        "并保持其余位、目标 bit1 恒 0，0 失配",
        not bad_clr and n_clr == 256,
        "n=%d bad=%d samples=%s" % (n_clr, len(bad_clr), rows_clr),
    )
    return imap, uniq


def parse_a_reg_full(la, pcs):
    out = {p: [] for p in pcs}
    if not la or not os.path.exists(la):
        return out
    with open(la, encoding="utf-8", errors="replace") as f:
        for ln in f:
            m = r269.REG_RE.search(ln)
            if not m:
                continue
            pc = int(m.group(1), 16)
            if pc in out:
                kv = {int(k): int(v, 16) for k, v in r269.KV_RE.findall(m.group(2))}
                out[pc].append({"steps": int(m.group(3)), "r0": kv.get(0, -1),
                                "r4": kv.get(4, -1), "r5": kv.get(5, -1),
                                "r7": kv.get(7, -1)})
    return out


def parse_a_stw_target(la, tgt=TARGET):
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
            if addr <= tgt < addr + size:
                shift = 8 * (tgt - addr)
                rows.append({"pc": pc, "addr": addr, "size": size,
                             "old": (old >> shift) & 0xFF,
                             "new": (new >> shift) & 0xFF, "steps": steps})
    return rows


def open_hmp(path, tries=50):
    last = None
    for _ in range(tries):
        if os.path.exists(path):
            try:
                return r269.Hmp(path)
            except (ConnectionRefusedError, FileNotFoundError) as exc:
                last = exc
        time.sleep(0.1)
    if last is not None:
        raise last
    raise RuntimeError("monitor socket not ready: " + path)


def run_bridge_case(arom):
    work = Path(tempfile.mkdtemp(prefix="r293_case_", dir=WORK_ROOT))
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
    a_regpcs = (SETTER1, SETTER2, 0xADF80)
    b_regpcs = (0x17B15A,)
    ag = []
    for i, pc in enumerate(a_regpcs, start=1):
        key = "fr-cpu.reglog-on-pc" if i == 1 else "fr-cpu.reglog-on-pc%d" % i
        ag += ["-global", "%s=0x%X" % (key, pc)]
    ag += [
        "-global", "fr-cpu.reglog-max=200000",
        "-global", "fr-cpu.stw-addr=0x3F0EA", "-global", "fr-cpu.stw-len=1",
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
    label = "r293_natural"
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
        hb = open_hmp(bmon)
        ha = open_hmp(amon)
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
                        "3f0ea_1": r269.hmp_read(ha, work, 0x3F0EA, 1, "a_3f0ea_s").hex(),
                        "3f0e8_4": r269.hmp_read(ha, work, 0x3F0E8, 4, "a_3f0e8_s").hex(),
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
                "3f0ea_1": r269.hmp_read(ha, work, 0x3F0EA, 1, "a_3f0ea_e").hex(),
                "3f0e8_4": r269.hmp_read(ha, work, 0x3F0E8, 4, "a_3f0e8_e").hex(),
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
    a_reg = parse_a_reg_full(la, a_regpcs)
    a_stw = parse_a_stw_target(la, TARGET)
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


def dynamic_audit(arom, imap, uniq):
    d = run_bridge_case(arom)
    METRICS["dynamic"] = d
    a_reg = d["a_reg"]
    counts = {k: len(v) for k, v in a_reg.items()}
    rows = d["a_stw"]
    setb = d["a_bytes"].get("settle", {})
    endb = d["a_bytes"].get("end", {})
    p_end = int(endb.get("3f0ea_1", "ff"), 16) if endb.get("3f0ea_1") else None
    p_set = int(setb.get("3f0ea_1", "ff"), 16) if setb.get("3f0ea_1") else None
    w_end = endb.get("3f0e8_4")
    w_set = setb.get("3f0e8_4")
    writer_pcs = set(uniq) | {0x80518}
    rows_pc_ok = all(r["pc"] in writer_pcs for r in rows)
    last_new_bit1 = (rows[-1]["new"] & 0x02) if rows else None
    rows_oldnew_ok = (
        all((r["new"] & 0x02) == 0x02 for r in rows if r["pc"] in (SETTER1, SETTER2))
        and all((r["new"] & 0x02) == 0 for r in rows if r["pc"] == 0x8257E)
        and all(((r["old"] ^ r["new"]) & 0x02) == 0
                for r in rows if r["pc"] not in (SETTER1, SETTER2, 0x8257E))
    )
    ok_d1 = (
        d["bridge_done"] and d["bridge"] and d["bridge"]["phase"] == "spi"
        and d["settle"].get("ok") and d["hijack"].get("tries", 0) >= 1
        and len(rows) == 5 and rows_pc_ok and rows_oldnew_ok
        and p_set == 0x00 and p_end == 0x30
        and counts.get(hex(SETTER1), 0) == 0
        and counts.get(hex(SETTER2), 0) == 0
        and counts.get(hex(0xADF80), 0) == 0
        and last_new_bit1 is not None and (p_end & 0x02) == last_new_bit1 == 0
    )
    check(
        "D1：真实 A+B 双进程桥只读 `stw [0x3F0EA]`——桥 phase=spi、settle.ok、tid7 跳板命中；"
        "写者日志 %d 行全部 PC∈静态 62 访问站点+启动 0x80518，末行 bit1=0x%X 与 A HMP "
        "末态 `[0x3F0EA]`=`0x%02X` 一致；reglog `%s` 命中 %s" % (
            len(rows), last_new_bit1 if last_new_bit1 is not None else 0xFF,
            p_end if p_end is not None else 0xFF,
            "0x81BC6/0x822F8/0xADF80", counts),
        ok_d1,
        "rows=%d PCs=%s counts=%s a_bytes=%s bridge=%s" % (
            len(rows), sorted({hex(r["pc"]) for r in rows})[:16], counts,
            d["a_bytes"], d["bridge"]),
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
        "D2：零回归对照——线上应答仍含 `0e03400000ae`，B `D44B..D44E=40 00 00 40`、mode=2、"
        "t7_state=0x100004、done=0、0x17B15A 唤醒命中 >=1 次，与 R285–R292 基线一致",
        ok_d2,
        "snap_b=%s wake_n=%d frames_tail=%s" % (
            d["snap_b"], n_wake,
            d["mosi_frames_hex"][-2:][0] if len(d["mosi_frames_hex"]) >= 2 else None),
    )

    if p_end is not None:
        s1_off = setter1_model(p_end, 0)
        s1_on = setter1_model(p_end, 1)
        s2 = setter2_model(p_end)
        clr = clear_model(p_end)
        clr_s1_on = setter1_model(clr, 1)
        clr_s1_off = setter1_model(clr, 0)
        clr_s2 = setter2_model(clr)
    else:
        s1_off = s1_on = s2 = clr = clr_s1_on = clr_s1_off = clr_s2 = -1
    ok_d3 = (
        p_end is not None and w_end is not None and w_set is not None
        and s1_off == p_end and (s1_on & 0x02) == 0x02
        and s1_on == (p_end | 0x02) and s2 == (p_end | 0x02)
        and clr == (p_end & 0xFD) and (clr & 0x02) == 0
        and clr_s1_on == (p_end | 0x02) and (clr_s1_on & 0x02) == 0x02
        and clr_s1_off == (p_end & 0xFD) and (clr_s1_off & 0x02) == 0
        and clr_s2 == (p_end | 0x02) and (clr_s2 & 0x02) == 0x02
        and (s1_off & 0x02) != (s1_on & 0x02)
    )
    check(
        "D3：动态反事实（纯函数）——A HMP settle/末态 `[0x3F0EA]=0x%02X/0x%02X`（字 "
        "`0x%08X/0x%08X`）；末态回灌：gate=0 保持、gate=1/setter2 置位、clear 清位后 "
        "gate=0 保持清位、gate=1/setter2 再置位，置位与清位结果 bit1 相反非恒真" % (
            p_set if p_set is not None else 0, p_end if p_end is not None else 0,
            int(w_set, 16) if w_set else 0, int(w_end, 16) if w_end else 0),
        ok_d3,
        "p_end=%s s1_off=%s s1_on=%s s2=%s clr=%s clr_s1_on=%s clr_s1_off=%s clr_s2=%s" % (
            hex(p_end) if p_end is not None else None,
            hex(s1_off) if s1_off >= 0 else None,
            hex(s1_on) if s1_on >= 0 else None,
            hex(s2) if s2 >= 0 else None,
            hex(clr) if clr >= 0 else None,
            hex(clr_s1_on) if clr_s1_on >= 0 else None,
            hex(clr_s1_off) if clr_s1_off >= 0 else None,
            hex(clr_s2) if clr_s2 >= 0 else None),
    )
    return d


def main():
    global WORK_ROOT
    for p in (QEMU, FWA, FWB):
        if not Path(p).exists():
            print("ENV MISSING:", p, flush=True)
            sys.exit(2)
    WORK_ROOT = tempfile.mkdtemp(prefix="r293_ab_")
    os.environ["TMPDIR"] = WORK_ROOT
    tempfile.tempdir = WORK_ROOT
    fr_dis.ANNOTATE = True
    arom = FWA.read_bytes()
    _, uniq = static_oracle_audit(arom)
    pure_audit()
    imap = disasm_map(arom)
    dynamic_audit(arom, imap, uniq)
    ART_DIR.mkdir(parents=True, exist_ok=True)
    n_pass = sum(1 for r in RESULTS if r["pass"])
    n_fail = len(RESULTS) - n_pass
    artifact = {
        "round": 293, "pass": n_pass, "fail": n_fail, "results": RESULTS,
        "notes": NOTES[:80], "metrics": METRICS,
    }
    ART_JSON.write_text(json.dumps(artifact, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("\nSUMMARY pass=%d fail=%d artifact=%s" % (n_pass, n_fail, ART_JSON), flush=True)
    sys.exit(0 if n_fail == 0 else 1)


if __name__ == "__main__":
    main()
