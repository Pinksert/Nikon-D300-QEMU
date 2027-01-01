#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r292_40042_bit1_writer_chain.py — Round 292（P1 §1）

本轮选点：`[0x40042]` bit1 主树首门——补齐 R277（bit7 与 `[0x455D4]` bit1 链）
之后的 bit1 写者/读门全集与真实 ROM Oracle。纯只读取证，零 C/H 改动、零新增环境
变量、零 RAM/flag/IRQ/协议帧注入。

1. 静态：A ROM `#0x40042` 直接引用 36 条且全部为 `ldi #0x40042,rX`；无对齐 raw
   4B 指针（仅 little-endian 未对齐数据巧合 0xE3E3D）。同函数常量传播得 183 个
   有效访问站点 = 73 位写者 + 105 位测试 + 5 读取，无 full-byte store。bit1 置位点
   仅 `0x82FF0`/`0x831E2`（均 `borl #0x2`），清位点 8 处，位测试 31 处（含主树门
   `0x83204 btstl #0x2,r8`）。
2. 两个置位点位于 `0x82F2E..0x83000`（r4=`[0x40042]`, r5=`[0x455D4]`）与
   `0x83002..0x831F6`（r8=`[0x40042]`, r10=`[0x455D4]`）：`btstl #2` 测 D4 bit1，
   `btsth #8` 测 bit7；仅 D4 bit1=1 且 bit7=1 时 `borl #2` 置 bit1，否则
   `bandl #0xd` 清 bit1。
3. 启动清零 `0x80518` 覆盖 `[0x40042]` 所在字 `0x40040`（索引 1040），真实 ROM
   Oracle 后 bit1=0 且区外哨兵保持。
4. 真实 ROM 零桩 Oracle：两个置位门各 2×256=512 组（共 1024 组）仅 `d4=1 &
   bit7=1` 置 bit1、其余清 bit1，0 失配；8 个清位点各 256 组（共 2048 组）bit1
   恒清 0 且其余位按半字节掩码保留，0 失配。
5. 纯函数模型：`bit1_next(v,d4)= (v|2) if d4 and bit7 else (v&~2)`；512 组中
   256 组改变，自然 `d4=0` 时 bit1 恒 0，反事实 `d4=1,v bit7=1` 置位、`bit7=0`
   清位非恒真。
6. 真实 A+B 双进程桥只读：`stw [0x40042]` 记录所有写者；reglog 记录
   `0x82FF0/0x831E2/0x83204`；A HMP settle/末态读 `[0x40042]` 与
   `[0x455D4..0x455D5]`；复核 B 末态与线上应答零回归；D3 以末态值回灌纯函数与反事实。

严格只读：零 C/H 改动、零新增环境变量、零 RAM/flag/IRQ/协议帧注入；真实桥沿用
R285–R291 配置与 B tid7 纯函数入口跳板（显式替身），不宣称自然双固件联动打通。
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
TARGET = 0x40042
D4 = 0x455D4
SETTER1 = 0x82FF0
SETTER2 = 0x831E2
SETTERS = {SETTER1, SETTER2}
CLEARS = {
    0x82696: ("r8", 0x01),
    0x82FF4: ("r4", 0x0D),
    0x831E6: ("r8", 0x0D),
    0x83558: ("r8", 0x01),
    0x83D26: ("r8", 0x0D),
    0x84962: ("r8", 0x0D),
    0x84FCE: ("r7", 0x0D),
    0x86DC0: ("r7", 0x0D),
}
TESTS_BIT1 = {
    0x82762, 0x8278E, 0x82AB0, 0x82E96, 0x82EB6, 0x82EF8, 0x83204,
    0x83228, 0x839A8, 0x839D2, 0x839E0, 0x83BB6, 0x83C34, 0x83E10,
    0x83EC0, 0x83F3E, 0x840F2, 0x8413C, 0x84394, 0x84BF6, 0x84C06,
    0x84C66, 0x84CD0, 0x84EBA, 0x85040, 0x85090, 0x85B80, 0x876C2,
    0x876CE, 0x876EA, 0x8BDB6,
}
READS = {0x8274A, 0x83A62, 0x9814C, 0x9DDBE, 0xA7514}

NAME = "r292_40042_bit1_writer_chain"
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
    starts = [pc for pc in pcs
              if re.match(r"ldi(?::\d+)? #0x40042, r\d+$", imap[pc])]
    hits = defaultdict(list)
    for startpc in starts:
        m = re.match(r"ldi(?::\d+)? #(0x[0-9a-f]+), (r\d+)$", imap[startpc])
        const = {m.group(2): int(m.group(1), 16)}
        i = pos[startpc] + 1
        steps = 0
        while i < len(pcs) and steps < 1500 and pcs[i] < startpc + 0x900:
            p = pcs[i]
            ins = imap[p]
            mn = ins.split(None, 1)[0].split(":")[0]
            toks = [t.strip() for t in ins.split(None, 1)[1].split(",")] if " " in ins else []
            kind = None
            if mn in ("st", "stb", "sth") and len(toks) == 2 and const.get(toks[0]) == TARGET:
                kind = "store"
            elif mn in ("borl", "borh", "bandl", "bandh", "beorl", "beorh") and len(toks) == 2 \
                    and const.get(toks[1]) == TARGET:
                kind = "bit"
            elif mn in ("btstl", "btsth") and len(toks) == 2 and const.get(toks[1]) == TARGET:
                kind = "test"
            elif mn in ("ld", "ldub", "lduh") and len(toks) == 2 and const.get(toks[0]) == TARGET:
                kind = "read"
            if kind:
                hits[p].append({"kind": kind, "ins": ins, "base": startpc})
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
    mem.wr(TARGET, 1, 0xAB)
    mem.wr(0x40040, 1, 0xCD)
    mem.wr(0x40043, 1, 0xEF)
    mem.wr(0x3EFFC, 1, 0x11)
    mem.wr(0x3F000, 1, 0xEF)
    mem.wr(0x4592C, 1, 0x22)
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
        "word": mem.rd(0x40040, 1),
        "outside": mem.rd(0x3EFFC, 1),
    }


def setter_model(v, d4bit):
    if d4bit and (v & 0x80):
        return (v | 0x02) & 0xFF
    return v & 0xFD


def oracle_setters(arom):
    bad, samples = [], {}
    total = 0
    mem = new_oracle_mem(arom)
    jobs = [("F1", 0x82FE8, 0x82FF6, 5, 4), ("F2", 0x831DA, 0x831E8, 10, 8)]
    for tag, start, stop, d4reg, treg in jobs:
        for d4b in (0, 1):
            for v in range(256):
                mem.wr(TARGET, 1, v & 0xFF)
                mem.wr(D4, 1, d4b << 1)
                m = fr_emu.Fr(mem, fr_emu.TABLE)
                m.pc = start
                m.r[15] = 0x7F000
                m.r[d4reg] = D4
                m.r[treg] = TARGET
                path = []
                for _ in range(20):
                    path.append(m.pc)
                    if m.pc == stop:
                        break
                    m.step()
                got = mem.rd(TARGET, 1)
                exp = setter_model(v, d4b)
                total += 1
                if m.pc != stop or got != exp:
                    bad.append({"fn": tag, "d4": d4b, "in": v, "pc": hex(m.pc),
                                "got": got, "exp": exp, "path": [hex(x) for x in path]})
                if v in (0x00, 0x01, 0x03, 0x80, 0x81, 0x83, 0xFF):
                    key = "%s:d4=%d:%02x" % (tag, d4b, v)
                    samples[key] = {"got": got, "exp": exp, "path": [hex(x) for x in path]}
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
    for d4b in (0, 1):
        for v in range(256):
            out = setter_model(v, d4b)
            n += 1
            if out != v:
                changed += 1
            distinct.add((d4b, v, out))
    nat0 = setter_model(0x01, 0)
    nat1 = setter_model(0x00, 0)
    cf_set = setter_model(0x81, 1)
    cf_clr = setter_model(0x03, 1)
    cf_no7 = setter_model(0x03, 0)
    cf_keep = setter_model(0x83, 1)
    ok = (
        n == 512 and changed == 256 and len(distinct) == n
        and nat0 == 0x01 and nat1 == 0x00
        and cf_set == 0x83 and cf_clr == 0x01 and cf_no7 == 0x01 and cf_keep == 0x83
    )
    METRICS["P1"] = {"cases": n, "changed": changed, "distinct": len(distinct),
                     "nat_01": nat0, "nat_00": nat1, "cf_set": cf_set,
                     "cf_clr": cf_clr, "cf_no7": cf_no7, "cf_keep": cf_keep}
    check(
        "P1：纯函数 `bit1_next(v,d4)` 非恒真——512 组中 256 组改变 bit1；自然 `d4=0` "
        "时 bit1 恒 0（0x01/0x00 保持）；反事实 `d4=1,v=0x81`→`0x83` 置位、`d4=1,v=0x03`→"
        "`0x01` 清位、`d4=0,v=0x03`→`0x01` 仍清位、`0x83` 保持",
        ok,
        "n=%d changed=%d distinct=%d nat0=%02X nat1=%02X cf_set=%02X cf_clr=%02X cf_no7=%02X cf_keep=%02X" % (
            n, changed, len(distinct), nat0, nat1, cf_set, cf_clr, cf_no7, cf_keep),
    )


def static_oracle_audit(arom):
    imap = disasm_map(arom)
    fr_dis.ANNOTATE = True
    starts, hits = scan_effective_accesses(imap)
    uniq = {p: v[0] for p, v in hits.items()}
    kinds = Counter(v["kind"] for v in uniq.values())
    all_direct = sorted(pc for pc, t in imap.items() if "#0x40042" in t)
    raw_be = raw_addr_hits(arom, TARGET, ">")
    raw_le = raw_addr_hits(arom, TARGET, "<")
    aligned_le = [x for x in raw_le if x % 4 == 0]
    aligned_be = [x for x in raw_be if x % 4 == 0]
    s1_ok = (
        len(starts) == 36 and all_direct == sorted(starts)
        and not raw_be and not aligned_le and not aligned_be
        and raw_le == [0xE3E3D]
    )
    METRICS["S1"] = {
        "starts": len(starts), "all_direct": len(all_direct), "raw_be": raw_be,
        "raw_le": raw_le, "aligned_le": aligned_le, "aligned_be": aligned_be,
    }
    check(
        "S1：A ROM `#0x40042` 直接引用——36 条且全部为 `ldi #0x40042,rX`；无对齐 raw 4B "
        "指针（big-endian 0；little-endian 仅未对齐数据巧合 `0xE3E3D` 一处，非 4 字节对齐）",
        s1_ok,
        "starts=%d all_direct=%d raw_be=%s raw_le=%s aligned_le=%s" % (
            len(starts), len(all_direct), [hex(x) for x in raw_be],
            [hex(x) for x in raw_le], [hex(x) for x in aligned_le]),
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
        len(uniq) == 183 and kinds["bit"] == 73 and kinds["test"] == 105
        and kinds["read"] == 5 and kinds.get("store", 0) == 0
        and set1 == SETTERS and clr1 == set(CLEARS)
        and tests1 == TESTS_BIT1 and reads == READS
        and len(other_bits1) == 63
    )
    METRICS["S2"] = {
        "sites": len(uniq), "kinds": dict(kinds),
        "set1": sorted(hex(x) for x in set1), "clr1": sorted(hex(x) for x in clr1),
        "tests1_n": len(tests1), "reads": sorted(hex(x) for x in reads),
        "other_bits1_n": len(other_bits1),
    }
    check(
        "S2：同函数常量传播得 183 个有效访问站点 = 73 位写者 + 105 位测试 + 5 读取，"
        "无 full-byte store；bit1 置位点仅 `0x82FF0`/`0x831E2`（`borl #0x2`），清位点 8 处，"
        "位测试 31 处（含 `0x83204 btstl #0x2,r8` 主树门），其余 63 个位写者不触及 bit1",
        s2_ok,
        "sites=%d kinds=%s set1=%s clr1=%s tests=%d reads=%s other=%d" % (
            len(uniq), dict(kinds), sorted(hex(x) for x in set1),
            sorted(hex(x) for x in clr1), len(tests1),
            sorted(hex(x) for x in reads), len(other_bits1)),
    )

    exp_ins = {
        0x82F2E: "ldi:20 #0x40042, r4", 0x82F32: "ldi:20 #0x455d4, r5",
        0x82FE8: "btstl #0x2, r5", 0x82FEA: "beq cc=2, *8",
        0x82FEC: "btsth #0x8, r4", 0x82FEE: "beq cc=2, *4",
        0x82FF0: "borl #0x2, r4", 0x82FF2: "bra cc=0, *2",
        0x82FF4: "bandl #0xd, r4",
        0x83004: "ldi:20 #0x455d4, r10", 0x83010: "ldi:20 #0x40042, r8",
        0x831DA: "btstl #0x2, r10", 0x831DC: "beq cc=2, *8",
        0x831DE: "btsth #0x8, r8", 0x831E0: "beq cc=2, *4",
        0x831E2: "borl #0x2, r8", 0x831E4: "bra cc=0, *2",
        0x831E6: "bandl #0xd, r8",
    }
    bad_ins = {hex(k): [imap.get(k), v] for k, v in exp_ins.items() if imap.get(k) != v}
    s3_ok = not bad_ins
    METRICS["S3"] = {"bad_ins": bad_ins, "exp_n": len(exp_ins)}
    check(
        "S3：两个 bit1 置位点门锚定——`0x82FF0`/`0x831E2` 均位于函数尾段，`btstl #2` 读取 "
        "`[0x455D4]` bit1、`btsth #8` 读取 `[0x40042]` bit7；仅 D4 bit1=1 且 bit7=1 走 "
        "`borl #2`，否则走 `bandl #0xd` 清 bit1",
        s3_ok,
        "bad=%s" % bad_ins,
    )

    boot = oracle_boot_clear(arom)
    METRICS["O1"] = boot
    check(
        "O1：真实 A ROM 启动清零 Oracle（`0x80506..0x80520`）——%d 字 store（首 `0x%X` 末 `0x%X`），"
        "覆盖 `[0x40042]` 所在字 `0x40040` 索引 %s，目标归 0 且区外哨兵 `0x3EFFC=0x11` 保持" % (
            boot["stores"], boot["first"], boot["last"],
            boot["hit"][0][0] if boot["hit"] else None),
        boot["done"] and boot["stores"] == 6732
        and len(boot["hit"]) == 1 and boot["hit"][0][0] == 1040
        and boot["target"] == 0 and boot["outside"] == 0x11,
        "done=%s steps=%d stores=%d first=%x last=%x hit=%s target=%02x word=%02x out=%02x" % (
            boot["done"], boot["steps"], boot["stores"], boot["first"], boot["last"],
            boot["hit"], boot["target"], boot["word"], boot["outside"]),
    )

    n_set, bad_set, rows_set = oracle_setters(arom)
    METRICS["O2"] = {"n": n_set, "bad": bad_set[:4], "rows": rows_set}
    check(
        "O2：真实 ROM 零桩执行两个 bit1 置位门片段 `0x82FE8..0x82FF6` / `0x831DA..0x831E8`，"
        "各 D4 bit1 × 256 字节共 %d 组——D4 bit1=1 且 bit7=1 的 256 组置 bit1，"
        "其余 768 组清 bit1；0 失配" % n_set,
        not bad_set and n_set == 1024,
        "n=%d bad=%d samples=%s" % (n_set, len(bad_set), rows_set),
    )

    n_clr, bad_clr, rows_clr = oracle_clears(arom)
    METRICS["O3"] = {"n": n_clr, "bad": bad_clr[:4], "rows": rows_clr}
    check(
        "O3：真实 ROM 零桩执行 8 个 bit1 清位点各 256 字节共 %d 组——`bandl #0xd` 清 bit1 "
        "并保持其余位、`bandl #0x1` 清 bits1..3，目标 bit1 恒 0，0 失配" % n_clr,
        not bad_clr and n_clr == 2048,
        "n=%d bad=%d samples_head=%s" % (n_clr, len(bad_clr), dict(list(rows_clr.items())[:8])),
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
    work = Path(tempfile.mkdtemp(prefix="r292_case_", dir=WORK_ROOT))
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
    a_regpcs = (SETTER1, SETTER2, 0x83204)
    b_regpcs = (0x17B15A,)
    ag = []
    for i, pc in enumerate(a_regpcs, start=1):
        key = "fr-cpu.reglog-on-pc" if i == 1 else "fr-cpu.reglog-on-pc%d" % i
        ag += ["-global", "%s=0x%X" % (key, pc)]
    ag += [
        "-global", "fr-cpu.reglog-max=200000",
        "-global", "fr-cpu.stw-addr=0x40042", "-global", "fr-cpu.stw-len=1",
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
    label = "r292_natural"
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
                        "40042_1": r269.hmp_read(ha, work, 0x40042, 1, "a_40042_s").hex(),
                        "455d4_2": r269.hmp_read(ha, work, 0x455D4, 2, "a_455d4_s").hex(),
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
                "40042_1": r269.hmp_read(ha, work, 0x40042, 1, "a_40042_e").hex(),
                "455d4_2": r269.hmp_read(ha, work, 0x455D4, 2, "a_455d4_e").hex(),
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
    p_end = int(endb.get("40042_1", "ff"), 16) if endb.get("40042_1") else None
    p_set = int(setb.get("40042_1", "ff"), 16) if setb.get("40042_1") else None
    d4_end = int(endb.get("455d4_2", "ffff")[:2], 16) if endb.get("455d4_2") else None
    d4_set = int(setb.get("455d4_2", "ffff")[:2], 16) if setb.get("455d4_2") else None
    writer_pcs = set(uniq) | {0x80518}
    rows_new_ok = all((r["old"] & 0x02) == 0 and (r["new"] & 0x02) == 0 for r in rows)
    rows_pc_ok = all(r["pc"] in writer_pcs for r in rows)
    ok_d1 = (
        d["bridge_done"] and d["bridge"] and d["bridge"]["phase"] == "spi"
        and d["settle"].get("ok") and d["hijack"].get("tries", 0) >= 1
        and counts.get(hex(SETTER1), 0) == 0 and counts.get(hex(SETTER2), 0) == 0
        and len(rows) >= 1 and rows_new_ok and rows_pc_ok
        and p_end is not None and p_set is not None
        and (p_end & 0x02) == 0 and (p_set & 0x02) == 0
        and d4_end is not None and d4_set is not None
        and (d4_end & 0x02) == 0 and (d4_set & 0x02) == 0
    )
    check(
        "D1：真实 A+B 双进程桥只读 `stw [0x40042]`——桥 phase=spi、settle.ok、tid7 跳板命中；"
        "写者日志 %d 行全部 PC∈静态 183 访问站点+启动 0x80518 且 old/new bit1=0；"
        "reglog `0x82FF0/0x831E2/0x83204` 命中 %s（两个 setter 0 命中）；A HMP settle/末态 "
        "`[0x40042]`=`0x%02X`/`0x%02X`、`[0x455D4]`=`0x%02X`/`0x%02X`（bit1 均 0）" % (
            len(rows), counts,
            p_set if p_set is not None else 0xFF, p_end if p_end is not None else 0xFF,
            d4_set if d4_set is not None else 0xFF, d4_end if d4_end is not None else 0xFF),
        ok_d1,
        "rows=%d PCs=%s counts=%s a_bytes=%s bridge=%s" % (
            len(rows), sorted({hex(r["pc"]) for r in rows})[:12], counts,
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
        "t7_state=0x100004、done=0、0x17B15A 唤醒命中 >=1 次，与 R285–R291 基线一致",
        ok_d2,
        "snap_b=%s wake_n=%d frames_tail=%s" % (
            d["snap_b"], n_wake,
            d["mosi_frames_hex"][-2:][0] if len(d["mosi_frames_hex"]) >= 2 else None),
    )

    if p_end is not None and d4_end is not None:
        d4b = 1 if (d4_end & 0x02) else 0
        nat = setter_model(p_end, d4b)
        cf_set_in = (p_end & 0x7D) | 0x80
        cf_set = setter_model(cf_set_in, 1)
        cf_clr_in = (p_end | 0x02) & 0x7F
        cf_clr = setter_model(cf_clr_in, 1)
        cf_gate_in = p_end | 0x02
        cf_gate = setter_model(cf_gate_in, 0)
    else:
        nat = cf_set = cf_clr = cf_gate = -1
        cf_set_in = cf_clr_in = cf_gate_in = -1
    ok_d3 = (
        p_end is not None and d4_end is not None
        and nat == p_end and (p_end & 0x02) == 0 and (d4_end & 0x02) == 0
        and cf_set == ((cf_set_in | 0x02) & 0xFF) and (cf_set & 0x02) == 0x02
        and cf_clr == (cf_clr_in & 0xFD) and (cf_clr & 0x02) == 0
        and cf_gate == (cf_gate_in & 0xFD) and (cf_gate & 0x02) == 0
    )
    check(
        "D3：动态反事实（纯函数）——末态 `[0x40042]=0x%02X`、`[0x455D4]=0x%02X`（D4 bit1=0）"
        "回灌自然结果保持 `0x%02X`；反事实 D4 bit1=1 时 `v=0x%02X`→`0x%02X` 置 bit1、"
        "`v=0x%02X`→`0x%02X` 清 bit1；D4 bit1=0 时 `v=0x%02X`→`0x%02X` 仍清 bit1" % (
            p_end if p_end is not None else 0, d4_end if d4_end is not None else 0,
            nat if nat >= 0 else 0, cf_set_in if cf_set_in >= 0 else 0,
            cf_set if cf_set >= 0 else 0, cf_clr_in if cf_clr_in >= 0 else 0,
            cf_clr if cf_clr >= 0 else 0, cf_gate_in if cf_gate_in >= 0 else 0,
            cf_gate if cf_gate >= 0 else 0),
        ok_d3,
        "p_end=%s d4_end=%s nat=%s cf_set %s->%s cf_clr %s->%s cf_gate %s->%s" % (
            hex(p_end) if p_end is not None else None,
            hex(d4_end) if d4_end is not None else None,
            hex(nat) if nat >= 0 else None,
            hex(cf_set_in) if cf_set_in >= 0 else None, hex(cf_set) if cf_set >= 0 else None,
            hex(cf_clr_in) if cf_clr_in >= 0 else None, hex(cf_clr) if cf_clr >= 0 else None,
            hex(cf_gate_in) if cf_gate_in >= 0 else None, hex(cf_gate) if cf_gate >= 0 else None),
    )
    return d


def main():
    global WORK_ROOT
    for p in (QEMU, FWA, FWB):
        if not Path(p).exists():
            print("ENV MISSING:", p, flush=True)
            sys.exit(2)
    WORK_ROOT = tempfile.mkdtemp(prefix="r292_ab_")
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
        "round": 292, "pass": n_pass, "fail": n_fail, "results": RESULTS,
        "notes": NOTES[:80], "metrics": METRICS,
    }
    ART_JSON.write_text(json.dumps(artifact, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("\nSUMMARY pass=%d fail=%d artifact=%s" % (n_pass, n_fail, ART_JSON), flush=True)
    sys.exit(0 if n_fail == 0 else 1)


if __name__ == "__main__":
    main()
