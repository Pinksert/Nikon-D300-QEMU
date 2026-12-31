#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r290_455cc_hi2_natural_source.py — Round 290（P1 §1）

本轮选点：`[0x455CC]>>6` 高两位的自然值与写者全集（R277/R278 中该字节高两位直接门控
`[0x40042]` bits7/6 置位与 `[0x455D0]` bits7/6 清位，R289 下一步保留项）。纯只读取证，
零 C/H 改动、零新增环境变量、零 RAM/flag/IRQ/协议帧注入。

1. 静态：A ROM `#0x455CC` 直接引用 52 条，全部为 `ldi:20 #0x455CC,rX`，无 raw 4 字节
   指针（大小端均 0）；同函数常量传播得 123 个有效访问站点 = 11 full-byte store +
   20 位写者 + 15 位测试 + 77 读取。bits6/7 写者：
   - 置位：`0x82BD4 borh #0xC,r0` 置 bits6/7；`0x82BAA` full store `(v&0x3F)|0x40`
     （bit6=1/bit7=0）；`0x82BC6` full store `(v&0x3F)|0x80`（bit7=1/bit6=0）。
   - 清位：`0x8424A/0x842CA/0x854EC/0x85524/0x85556 bandh #0x3,rX` 清 bits6/7。
   - 其余 9 full store 均为 `(v&0xCF)|{0x10,0x20}`，保留 bits6/7；其余 15 个位写者
     只改 bits2..5，无 bits6/7 置位/清位；15 个位测试只测 bit2/bit3 或 bits4/5 组合，
     无直接 bits6/7 测试（高两位由 `lsb>>6` 分派读取）。
2. 启动清零：`0x80506..0x80520` 的 `0x80518 st r4,r0` 写 `[0x3F000,0x4592C]` 6732 字，
   覆盖 `[0x455CC]` 索引 6515；真实 ROM Oracle 后 `[0x455CC]=0x00` 且区外哨兵保持。
3. 零桩真实 ROM Oracle：
   - `0x82B98..0x82BB2` 对全部 256 字节：`(v&0x3F)|0x40`；`0x82BB4..0x82BCE`：
     `(v&0x3F)|0x80`；`0x82BD0..0x82BDC`：`v|0xC0`；0 失配。
   - 5 个 `bandh #0x3` 清位点各对 256 字节共 1280 组：`v&0x3F`；0 失配。
   - 保留型 full store 块 `0x86040..0x8604C` 对 256 字节：`(v&0xCF)|0x10`，
     bits6/7 保持；0 失配。
4. 纯函数与反事实：自然启动零值 `hi=0` 不走 `hi==1/2` 分派；反事实置 bit6（`0x40`）
   翻 `hi==1`、置 bit7（`0x80`）翻 `hi==2`、`|0xC0` 得 `hi==3`，`clear_both` 清回 0；
   设置/清位均改变 192/256 输入，非恒真。
5. 真实 A+B 双进程桥只读：`stw [0x455CC]` 记录所有写者；reglog（3 槽上限）记录
   `0x82BD4/0x8424A/0x82C8C`；A 侧 HMP 在 settle/末态读 `[0x455CC]`；
   复核 B 末态与线上应答零回归；D3 以末态值回灌高两位分派与反事实。

严格只读：零 C/H 改动、零新增环境变量、零 RAM/flag/IRQ/协议帧注入；真实桥沿用
R285–R289 配置与 B tid7 纯函数入口跳板（显式替身），不宣称自然双固件联动打通。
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
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402

QEMU = r268.QEMU
FWA = r268.FWA
FWB = r268.FWB
A_BASE = 0x80000
B_TID7_TCB = 0x68000244
TARGET = 0x455CC
SET_BIT6_FUNC = 0x82B98
SET_BIT7_FUNC = 0x82BB4
SET_BOTH_FUNC = 0x82BD0

NAME = "r290_455cc_hi2_natural_source"
ART_DIR = REPO / "results" / "analysis" / "artifacts" / NAME
ART_JSON = ART_DIR / (NAME + ".json")

NOTES: list = []
RESULTS: list = []
METRICS: dict = {}
WORK_ROOT = ""

EXPECTED_STORES = {
    0x82BAA: "bit6", 0x82BC6: "bit7",
    0x8604C: "preserve", 0x86194: "preserve", 0x861E4: "preserve",
    0x8622A: "preserve", 0x86270: "preserve", 0x862BC: "preserve",
    0x8648E: "preserve", 0x864D4: "preserve", 0x865E4: "preserve",
}
EXPECTED_BIT_WRITERS = {
    0x82BD4: "set_hi", 0x8424A: "clear_hi", 0x842CA: "clear_hi",
    0x84606: "low", 0x846D8: "low", 0x847E2: "low", 0x8494E: "low",
    0x849B0: "low", 0x84B3C: "low", 0x8522C: "low", 0x85292: "low",
    0x854EC: "clear_hi", 0x85524: "clear_hi", 0x85556: "clear_hi",
    0x86686: "low", 0x86852: "low", 0x86916: "low", 0x86ACA: "low",
    0x86B7A: "low", 0x86BD2: "low",
}
EXPECTED_TESTS = {
    0x83E82: 0x08, 0x842F8: 0x08, 0x844F0: 0x08, 0x8452C: 0x08,
    0x84572: 0x08, 0x84946: 0x30, 0x849A8: 0x30, 0x84B34: 0x30,
    0x84F0E: 0x08, 0x84F16: 0x04, 0x85146: 0x08, 0x851F4: 0x08,
    0x851F8: 0x04, 0x85274: 0x08, 0x8528E: 0x08,
}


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


def scan_effective_accesses(imap):
    pcs = sorted(imap)
    pos = {p: i for i, p in enumerate(pcs)}
    starts = [pc for pc in pcs
              if re.match(r"ldi(?::\d+)? #0x455cc, r\d+$", imap[pc])]
    hits = {}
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
                hits.setdefault(p, []).append({"kind": kind, "ins": ins, "base": hex(startpc)})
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


def boot_clear_model(start=0x3F000, end=0x4592C, target=TARGET, step=4):
    stores = list(range(start, end + 1, step))
    hit = None
    word = target & ~3
    if word in stores:
        hit = stores.index(word)
    return {"count": len(stores), "word": word, "hit": hit,
            "first": stores[0], "last": stores[-1]}


def oracle_boot_clear(arom, mem):
    mem.load_rom(A_BASE, arom)
    for a, v in {TARGET: 0xAB, 0x455CD: 0xCD, 0x3F000: 0xEF,
                 0x4592C: 0x22, 0x3EFFC: 0x11}.items():
        mem.wr(a, 1, v)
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
    hit = [(i, a, v) for i, (a, v) in enumerate(stores)
           if a <= TARGET < a + 4]
    return {
        "done": m.pc == 0x80520, "steps": steps, "stores": len(stores),
        "first": stores[0][0] if stores else -1, "last": stores[-1][0] if stores else -1,
        "hit": hit, "target": mem.rd(TARGET, 1),
        "outside": mem.rd(0x3EFFC, 1),
    }


def model_bit6(v):
    return ((v & 0x3F) | 0x40) & 0xFF


def model_bit7(v):
    return ((v & 0x3F) | 0x80) & 0xFF


def model_both(v):
    return (v | 0xC0) & 0xFF


def model_clear(v):
    return v & 0x3F


def model_preserve10(v):
    return ((v & 0xCF) | 0x10) & 0xFF


def hi2(v):
    return (v >> 6) & 0x03


def oracle_set6(arom, mem):
    bad, samples = [], {}
    for v in range(256):
        mem.wr(TARGET, 1, v & 0xFF)
        m = fr_emu.Fr(mem, fr_emu.TABLE)
        m.pc = SET_BIT6_FUNC
        m.r[15] = 0x7F000
        path = []
        for _ in range(30):
            pc = m.pc
            path.append(pc)
            if pc == 0x82BB2:
                break
            m.step()
        if (mem.rd(TARGET, 1) != model_bit6(v) or m.pc != 0x82BB2
                or 0x82BAA not in path):
            bad.append({"in": v, "target": mem.rd(TARGET, 1),
                        "pc": hex(m.pc), "path": [hex(x) for x in path]})
        if v in (0, 0x3F, 0x40, 0x80, 0xC0, 0xFF):
            samples[hex(v)] = {"target": mem.rd(TARGET, 1),
                               "path": [hex(x) for x in path[-3:]]}
    return bad, samples


def oracle_set7(arom, mem):
    bad, samples = [], {}
    for v in range(256):
        mem.wr(TARGET, 1, v & 0xFF)
        m = fr_emu.Fr(mem, fr_emu.TABLE)
        m.pc = SET_BIT7_FUNC
        m.r[15] = 0x7F000
        path = []
        for _ in range(30):
            pc = m.pc
            path.append(pc)
            if pc == 0x82BCE:
                break
            m.step()
        if (mem.rd(TARGET, 1) != model_bit7(v) or m.pc != 0x82BCE
                or 0x82BC6 not in path):
            bad.append({"in": v, "target": mem.rd(TARGET, 1),
                        "pc": hex(m.pc), "path": [hex(x) for x in path]})
        if v in (0, 0x3F, 0x40, 0x80, 0xC0, 0xFF):
            samples[hex(v)] = {"target": mem.rd(TARGET, 1),
                               "path": [hex(x) for x in path[-3:]]}
    return bad, samples


def oracle_setboth(arom, mem):
    bad, samples = [], {}
    for v in range(256):
        mem.wr(TARGET, 1, v & 0xFF)
        m = fr_emu.Fr(mem, fr_emu.TABLE)
        m.pc = SET_BOTH_FUNC
        m.r[15] = 0x7F000
        path = []
        for _ in range(30):
            pc = m.pc
            path.append(pc)
            if pc == 0x82BDC:
                break
            m.step()
        if (mem.rd(TARGET, 1) != model_both(v) or m.pc != 0x82BDC
                or 0x82BD4 not in path):
            bad.append({"in": v, "target": mem.rd(TARGET, 1),
                        "pc": hex(m.pc), "path": [hex(x) for x in path]})
        if v in (0, 0x3F, 0x40, 0x80, 0xC0, 0xFF):
            samples[hex(v)] = {"target": mem.rd(TARGET, 1),
                               "path": [hex(x) for x in path[-3:]]}
    return bad, samples


def oracle_clears(arom, mem):
    sites = [(0x8424A, 0), (0x842CA, 8), (0x854EC, 9), (0x85524, 9), (0x85556, 9)]
    bad = []
    n = 0
    samples = {}
    for site, reg in sites:
        for v in range(256):
            mem.wr(TARGET, 1, v & 0xFF)
            m = fr_emu.Fr(mem, fr_emu.TABLE)
            m.pc = site
            m.r[15] = 0x7F000
            m.r[reg] = TARGET
            m.step()
            n += 1
            if mem.rd(TARGET, 1) != model_clear(v):
                bad.append({"site": hex(site), "in": v, "out": mem.rd(TARGET, 1)})
            if v in (0, 0x3F, 0xC0, 0xFF):
                samples["%s:%s" % (hex(site), hex(v))] = mem.rd(TARGET, 1)
    return n, bad, samples


def oracle_preserve(arom, mem):
    bad, samples = [], {}
    for v in range(256):
        mem.wr(TARGET, 1, v & 0xFF)
        m = fr_emu.Fr(mem, fr_emu.TABLE)
        m.pc = 0x86040
        m.r[15] = 0x7F000
        m.r[6] = TARGET
        path = []
        for _ in range(30):
            pc = m.pc
            path.append(pc)
            if pc == 0x8604E:
                break
            m.step()
        if mem.rd(TARGET, 1) != model_preserve10(v) or m.pc != 0x8604E or 0x8604C not in path:
            bad.append({"in": v, "out": mem.rd(TARGET, 1),
                        "pc": hex(m.pc), "path": [hex(x) for x in path]})
        if v in (0, 0x3F, 0x40, 0x80, 0xC0, 0xFF):
            samples[hex(v)] = {"out": mem.rd(TARGET, 1),
                               "path": [hex(x) for x in path[-4:]]}
    return bad, samples


def static_oracle_audit(arom):
    imap = disasm_map(arom)
    exact_refs = [pc for pc in sorted(imap) if "0x455cc" in imap[pc]]
    raw4_le = [i for i in range(len(arom) - 3)
               if arom[i:i + 4] == struct.pack("<I", TARGET)]
    raw4_be = [i for i in range(len(arom) - 3)
               if arom[i:i + 4] == struct.pack(">I", TARGET)]
    starts, hits = scan_effective_accesses(imap)
    stores = {}
    bitw = {}
    tests = {}
    reads = []
    for pc, rows in hits.items():
        row = rows[0]
        ins, kind = row["ins"], row["kind"]
        mn = ins.split(None, 1)[0].split(":")[0]
        toks = [t.strip() for t in ins.split(None, 1)[1].split(",")] if " " in ins else []
        if kind == "store":
            stores[pc] = ins
        elif kind == "read":
            reads.append(pc)
        elif kind == "bit":
            op, bits = bitop_bits(mn, int(toks[0][1:], 16))
            if any(b in (6, 7) for b in bits):
                bitw[pc] = ("set" if op == "set" else "clear", bits)
            else:
                bitw[pc] = ("low", bits)
        elif kind == "test":
            mask = int(toks[0][1:], 16)
            if mn == "btsth":
                mask <<= 4
            tests[pc] = mask
    store_cls = {}
    for pc, ins in stores.items():
        if pc == 0x82BAA:
            store_cls[pc] = "bit6"
        elif pc == 0x82BC6:
            store_cls[pc] = "bit7"
        else:
            store_cls[pc] = "preserve"
    bitw_cls = {}
    for pc, (op, bits) in bitw.items():
        if set(bits) == {6, 7}:
            bitw_cls[pc] = "set_hi" if op == "set" else "clear_hi"
        else:
            bitw_cls[pc] = "low"
    high_bit_tests = sorted(pc for pc, mask in tests.items() if mask & 0xC0)
    func_ptrs = {}
    for fn in (SET_BIT6_FUNC, SET_BIT7_FUNC, SET_BOTH_FUNC):
        ldi_refs = [pc for pc in sorted(imap) if ("0x%x" % fn) in imap[pc]]
        raw = [i for i in range(len(arom) - 3)
               if arom[i:i + 4] in (struct.pack("<I", fn), struct.pack(">I", fn))]
        func_ptrs[hex(fn)] = {"ldi_refs": len(ldi_refs), "raw": len(raw),
                              "pc_range": [hex(min(ldi_refs)) if ldi_refs else None,
                                           hex(max(ldi_refs)) if ldi_refs else None]}
    ok_s1 = (
        len(exact_refs) == 52 and not raw4_le and not raw4_be
        and len(starts) == 52
        and all(imap[pc].startswith("ldi:20 #0x455cc, ") for pc in starts)
        and len(hits) == 123 and len(stores) == 11 and len(bitw) == 20
        and len(tests) == 15 and len(reads) == 77
        and store_cls == EXPECTED_STORES
        and bitw_cls == EXPECTED_BIT_WRITERS
        and tests == EXPECTED_TESTS
        and not high_bit_tests
        and all(v["raw"] == 0 and v["ldi_refs"] >= 1 for v in func_ptrs.values())
    )
    METRICS["static"] = {
        "direct_refs": len(exact_refs), "ldi_ref_bases": len(starts),
        "raw4_le": len(raw4_le), "raw4_be": len(raw4_be),
        "op_sites": len(hits), "stores": {hex(k): v for k, v in sorted(store_cls.items())},
        "bit_writers": {hex(k): v for k, v in sorted(bitw_cls.items())},
        "tests": {hex(k): hex(v) for k, v in sorted(tests.items())},
        "reads": len(reads), "high_bit_tests": [hex(p) for p in high_bit_tests],
        "func_ptrs": func_ptrs,
    }
    check(
        "S1：A ROM `#0x455CC` 直接引用恰 52 条且全为 `ldi:20 #0x455CC,rX`，无 raw 4 字节指针；"
        "同函数常量传播得 123 个有效访问站点 = 11 full store + 20 位写者 + 15 位测试 + 77 读取；"
        "bits6/7 写者为 `0x82BAA`(bit6=1/bit7=0)、`0x82BC6`(bit7=1/bit6=0)、`0x82BD4 borh #0xC` "
        "置位与 5 处 `bandh #0x3` 清位（`0x8424A/0x842CA/0x854EC/0x85524/0x85556`），"
        "其余 9 full store 保留 bits6/7、其余 15 位写者只改 bits2..5、15 测试均不测 bits6/7；"
        "三个 setter 入口均无 raw 指针",
        ok_s1,
        "refs=%d starts=%d sites=%d stores=%d bitw=%d tests=%d reads=%d high_tests=%s" % (
            len(exact_refs), len(starts), len(hits), len(stores), len(bitw),
            len(tests), len(reads), high_bit_tests),
    )

    mem = fr_emu.Mem()
    mem.load_rom(A_BASE, arom)
    bm = boot_clear_model()
    om = oracle_boot_clear(arom, mem)
    gate_ins = {
        "0x82b9c": imap.get(0x82B9C, ""), "0x82baa": imap.get(0x82BAA, ""),
        "0x82bb8": imap.get(0x82BB8, ""), "0x82bc6": imap.get(0x82BC6, ""),
        "0x82bd4": imap.get(0x82BD4, ""),
        "0x8424a": imap.get(0x8424A, ""), "0x842ca": imap.get(0x842CA, ""),
        "0x854ec": imap.get(0x854EC, ""), "0x85524": imap.get(0x85524, ""),
        "0x85556": imap.get(0x85556, ""),
    }
    ok_s2 = (
        bm["count"] == 6732 and bm["first"] == 0x3F000 and bm["last"] == 0x4592C
        and bm["word"] == TARGET and bm["hit"] == 6515
        and om["done"] and om["stores"] == 6732
        and om["first"] == 0x3F000 and om["last"] == 0x4592C
        and om["hit"] == [(6515, TARGET, 0)]
        and om["target"] == 0 and om["outside"] == 0x11
        and gate_ins["0x82bd4"] == "borh #0xc, r0"
        and gate_ins["0x8424a"] == "bandh #0x3, r0"
        and gate_ins["0x842ca"] == "bandh #0x3, r8"
        and gate_ins["0x854ec"] == "bandh #0x3, r9"
        and gate_ins["0x85524"] == "bandh #0x3, r9"
        and gate_ins["0x85556"] == "bandh #0x3, r9"
    )
    METRICS["static_gate"] = {
        "boot_model": {k: (hex(v) if isinstance(v, int) else v) for k, v in bm.items()},
        "boot_oracle": om, "gate_ins": gate_ins,
    }
    check(
        "S2：启动清零循环 `0x80506..0x80520` 的 `0x80518 st r4,r0` 写 `[0x3F000,0x4592C]` "
        "6732 字，覆盖 `[0x455CC]` 索引 6515；真实 ROM Oracle 后 `[0x455CC]=0x00`、"
        "区外哨兵 `0x3EFFC=0x11` 保持；bits6/7 写者指令文本与集合一致",
        ok_s2,
        "boot_hit=%s oracle_hit=%s target=%s outside=%s gate=%s" % (
            bm["hit"], om["hit"], om["target"], hex(om["outside"]), gate_ins),
    )

    bad1, samples1 = oracle_set6(arom, mem)
    METRICS["oracle_set6"] = {"n": 256, "bad": bad1[:4], "samples": samples1}
    check(
        "O1：真实 ROM 零桩执行 `0x82B98..0x82BB2` full store helper 对 256 字节："
        "`(v & 0x3F) | 0x40`（bit6=1/bit7=0），经 `0x82BAA stb`，0 失配",
        not bad1,
        "bad=%d samples=%s" % (len(bad1), samples1),
    )

    bad2, samples2 = oracle_set7(arom, mem)
    METRICS["oracle_set7"] = {"n": 256, "bad": bad2[:4], "samples": samples2}
    check(
        "O2：真实 ROM 零桩执行 `0x82BB4..0x82BCE` full store helper 对 256 字节："
        "`(v & 0x3F) | 0x80`（bit7=1/bit6=0），经 `0x82BC6 stb`，0 失配",
        not bad2,
        "bad=%d samples=%s" % (len(bad2), samples2),
    )

    bad3, samples3 = oracle_setboth(arom, mem)
    METRICS["oracle_setboth"] = {"n": 256, "bad": bad3[:4], "samples": samples3}
    check(
        "O3：真实 ROM 零桩执行 `0x82BD0..0x82BDC` 置双高位 helper 对 256 字节："
        "`v | 0xC0`（bits6/7 均置 1），路径含 `0x82BD4 borh #0xC`，0 失配",
        not bad3,
        "bad=%d samples=%s" % (len(bad3), samples3),
    )

    n4, bad4, samples4 = oracle_clears(arom, mem)
    METRICS["oracle_clears"] = {"n": n4, "bad": bad4[:4], "samples": samples4}
    check(
        "O4：真实 ROM 零桩执行 5 个 `bandh #0x3` 清位点（r0/r8/r9 指针指向 `0x455CC`）"
        "各对 256 字节共 1280 组：`v & 0x3F`（bits6/7 清 0），0 失配",
        not bad4 and n4 == 1280,
        "n=%d bad=%d" % (n4, len(bad4)),
    )

    bad5, samples5 = oracle_preserve(arom, mem)
    METRICS["oracle_preserve"] = {"n": 256, "bad": bad5[:4], "samples": samples5}
    check(
        "O5：真实 ROM 零桩执行保留型 full store 块 `0x86040..0x8604C` 对 256 字节："
        "`(v & 0xCF) | 0x10` 且 bits6/7 原样保留，0 失配",
        not bad5,
        "bad=%d samples=%s" % (len(bad5), samples5),
    )

    natural_v = 0
    hi_hist = {h: sum(1 for v in range(256) if hi2(v) == h) for h in range(4)}
    change_set6 = sum(1 for v in range(256) if model_bit6(v) != v)
    change_set7 = sum(1 for v in range(256) if model_bit7(v) != v)
    change_both = sum(1 for v in range(256) if model_both(v) != v)
    change_clear = sum(1 for v in range(256) if model_clear(v) != v)
    change_preserve_hi = sum(1 for v in range(256) if hi2(model_preserve10(v)) != hi2(v))
    p1_ok = (
        hi2(natural_v) == 0
        and not (hi2(natural_v) == 1) and not (hi2(natural_v) == 2)
        and hi2(model_bit6(natural_v)) == 1
        and hi2(model_bit7(natural_v)) == 2
        and hi2(model_both(natural_v)) == 3
        and model_clear(model_both(natural_v)) == 0
        and model_preserve10(0xC0) == 0xD0 and hi2(model_preserve10(0xC0)) == 3
        and hi_hist == {0: 64, 1: 64, 2: 64, 3: 64}
        and change_set6 == 192 and change_set7 == 192 and change_both == 192
        and change_clear == 192 and change_preserve_hi == 0
    )
    METRICS["pure"] = {
        "natural_target": natural_v, "natural_hi": hi2(natural_v),
        "cf_bit6": model_bit6(natural_v), "cf_bit7": model_bit7(natural_v),
        "cf_both": model_both(natural_v), "cf_clear": model_clear(model_both(natural_v)),
        "cf_preserve10_0xc0": model_preserve10(0xC0),
        "hi_hist": hi_hist, "change_set6": change_set6, "change_set7": change_set7,
        "change_both": change_both, "change_clear": change_clear,
        "change_preserve_hi": change_preserve_hi,
    }
    check(
        "P1：纯函数非恒真——自然启动零值 `[0x455CC]=0x00` 高两位 `hi=0` 不走 `hi==1/2` 分派；"
        "反事实 `|0x40` 翻 `hi=1`、`|0x80` 翻 `hi=2`、`|0xC0` 得 `hi=3`、`&0x3F` 清回 0，"
        "保留型 store 在 `0xC0` 上保持 `hi=3`；256 值高两位四桶各 64，"
        "set6/set7/setboth/clear 各改变 192/256 输入，非恒真",
        p1_ok,
        "nat=%02x hi=%d cf=%02x/%02x/%02x->%02x preserveC0=%02x hist=%s changes=%s" % (
            natural_v, hi2(natural_v), model_bit6(natural_v), model_bit7(natural_v),
            model_both(natural_v), model_clear(model_both(natural_v)),
            model_preserve10(0xC0), hi_hist,
            [change_set6, change_set7, change_both, change_clear]),
    )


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
    work = Path(tempfile.mkdtemp(prefix="r290_case_", dir=WORK_ROOT))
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
    a_regpcs = (0x82BD4, 0x8424A, 0x82C8C)
    b_regpcs = (0x17B15A,)
    ag = []
    for i, pc in enumerate(a_regpcs, start=1):
        key = "fr-cpu.reglog-on-pc" if i == 1 else "fr-cpu.reglog-on-pc%d" % i
        ag += ["-global", "%s=0x%X" % (key, pc)]
    ag += [
        "-global", "fr-cpu.reglog-max=200000",
        "-global", "fr-cpu.stw-addr=0x455CC", "-global", "fr-cpu.stw-len=1",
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
    label = "r290_natural"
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
                        "455cc_1": r269.hmp_read(ha, work, 0x455CC, 1, "a_455cc_s").hex(),
                        "455c8_8": r269.hmp_read(ha, work, 0x455C8, 8, "a_455c8_s").hex(),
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
                "455cc_1": r269.hmp_read(ha, work, 0x455CC, 1, "a_455cc_e").hex(),
                "455c8_8": r269.hmp_read(ha, work, 0x455C8, 8, "a_455c8_e").hex(),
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


def dynamic_audit(arom):
    d = run_bridge_case(arom)
    METRICS["dynamic"] = d
    a_reg = d["a_reg"]
    counts = {k: len(v) for k, v in a_reg.items()}
    rows = d["a_stw"]
    endb = d["a_bytes"].get("end", {})
    setb = d["a_bytes"].get("settle", {})
    end_cc = int(endb.get("455cc_1", "ff"), 16) if endb.get("455cc_1") else None
    set_cc = int(setb.get("455cc_1", "ff"), 16) if setb.get("455cc_1") else None
    b44 = bytes.fromhex(d["snap_b"].get("d44b_4", "00000000"))
    n_wake = len(d["b_reg"].get(hex(0x17B15A), []))
    writer_pcs = set(EXPECTED_STORES) | set(EXPECTED_BIT_WRITERS) | {0x80518}
    rows_new_ok = all((r["new"] & 0xC0) == 0 for r in rows)
    rows_pc_ok = all(r["pc"] in writer_pcs for r in rows)
    ok_d1 = (
        d["bridge_done"] and d["bridge"] and d["bridge"]["phase"] == "spi"
        and d["settle"].get("ok") and d["hijack"].get("tries", 0) >= 1
        and len(rows) >= 1 and rows_new_ok and rows_pc_ok
        and end_cc is not None and set_cc is not None
        and (end_cc & 0xC0) == 0 and (set_cc & 0xC0) == 0
    )
    check(
        "D1：真实 A+B 双进程桥只读 `stw [0x455CC]`——桥 phase=spi、settle.ok、tid7 跳板命中；"
        "写者日志 %d 行全部 PC∈11 store/20 bit writer/启动 0x80518 且 new bits6/7=0；"
        "reglog `0x82BD4/0x8424A/0x82C8C` 命中 %s；A HMP settle/末态 "
        "`[0x455CC]`=`0x%02X`/`0x%02X`（高两位均为 0）" % (
            len(rows), counts,
            set_cc if set_cc is not None else 0xFF,
            end_cc if end_cc is not None else 0xFF),
        ok_d1,
        "rows=%d PCs=%s counts=%s a_bytes=%s bridge=%s" % (
            len(rows), sorted({hex(r["pc"]) for r in rows}), counts,
            d["a_bytes"], d["bridge"]),
    )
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
        "t7_state=0x100004、done=0、0x17B15A 唤醒命中 >=1 次，与 R285–R289 基线一致",
        ok_d2,
        "snap_b=%s wake_n=%d frames_tail=%s" % (
            d["snap_b"], n_wake, d["mosi_frames_hex"][-2:][0] if len(d["mosi_frames_hex"]) >= 2 else None),
    )
    fv = end_cc if end_cc is not None else 0
    nat_hi = hi2(fv)
    cf_hi6 = hi2(fv | 0x40)
    cf_hi7 = hi2(fv | 0x80)
    cf_both = hi2(fv | 0xC0)
    cf_clear = hi2(model_clear(fv | 0xC0))
    ok_d3 = (
        nat_hi == 0 and cf_hi6 == 1 and cf_hi7 == 2 and cf_both == 3 and cf_clear == 0
        and not (nat_hi == 1) and not (nat_hi == 2)
        and hi2(model_preserve10(fv)) == nat_hi
    )
    check(
        "D3：动态反事实（纯函数）——以桥末态 `[0x455CC]=0x%02X` 回灌：自然高两位 `hi=%d` "
        "不走 `hi==1/2` 分派；反事实 `|0x40` 得 `hi=%d`、`|0x80` 得 `hi=%d`、`|0xC0` 得 "
        "`hi=%d`、清位块得 `hi=%d`；保留型 store 保持自然高两位，门非恒真" % (
            fv, nat_hi, cf_hi6, cf_hi7, cf_both, cf_clear),
        ok_d3,
        "end_cc=%02x set_cc=%02x nat_hi=%d cf=%d/%d/%d clear_hi=%d rows=%d" % (
            fv, set_cc or 0, nat_hi, cf_hi6, cf_hi7, cf_both, cf_clear, len(rows)),
    )
    return d


def main():
    global WORK_ROOT
    for p in (QEMU, FWA, FWB):
        if not Path(p).exists():
            print("ENV MISSING:", p, flush=True)
            sys.exit(2)
    WORK_ROOT = tempfile.mkdtemp(prefix="r290_ab_")
    os.environ["TMPDIR"] = WORK_ROOT
    tempfile.tempdir = WORK_ROOT
    fr_dis.ANNOTATE = True
    arom = FWA.read_bytes()
    static_oracle_audit(arom)
    dynamic_audit(arom)
    ART_DIR.mkdir(parents=True, exist_ok=True)
    n_pass = sum(1 for r in RESULTS if r["pass"])
    n_fail = len(RESULTS) - n_pass
    artifact = {
        "round": 290, "pass": n_pass, "fail": n_fail, "results": RESULTS,
        "notes": NOTES[:80], "metrics": METRICS,
    }
    ART_JSON.write_text(json.dumps(artifact, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("\nSUMMARY pass=%d fail=%d artifact=%s" % (n_pass, n_fail, ART_JSON), flush=True)
    sys.exit(0 if n_fail == 0 else 1)


if __name__ == "__main__":
    main()
