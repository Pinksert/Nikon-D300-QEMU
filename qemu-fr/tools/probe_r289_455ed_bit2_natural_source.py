#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r289_455ed_bit2_natural_source.py — Round 289（P1 §1）

本轮选点：`[0x455ED]` bit2 自然上游门（`0x83D00..0x83D06` 在 bit2=1 时才进入清位/清
`[0x40042]` 段）。纯只读取证，零 C/H 改动、零新增环境变量、零 RAM/flag/IRQ/协议帧注入。

1. 静态：A ROM 无 `ldi #0x455ED` 直接装载、无 raw 4 字节指针；以 `ldi
   #0x455E0..0x455F4` 为基址做同函数常量传播，得到 26 个有效访问站点：
   10 个位测试 + 16 个位写者（8 个 setter 与 8 个 clear，恰好每 bit 一位
   setter/clear，无 full-byte store）。其中 bit2 setter 唯一：`0x84FCC
   borl #0x4,r0`，所在函数 `0x84F3A` 的唯一直接调用点 `0x84E98
   call op5=0,*160`（next 0x84E9A + 160 = 0x84F3A），无立即数引用/raw 指针。
2. setter 门：`0x84FC0 btstl #0x2,r5`（r5=`[0x455D5]` bit1）与
   `0x84FC4 btstl #0x2,r4`（r4=`[0x455D4]` bit1）：仅 D5 bit1=1 且 D4 bit1=0
   时在 `0x84FCC` 置 bit2，并在 `0x84FCE` 清 `[0x40042]` bit1。
3. 读/清门：`0x83D00..0x83D0C`：`[0x455ED]` bit2=1 时经 `0x83D0C
   bandl #0xb,r0` 清 bit2，随后同步 `[0x455D5]` bit1 并清 `[0x455D4]` bit1、
   `[0x40042]` bit1/bit7；bit2=0 时 `0x83D06 beq:d *70` 跳到 `0x83D4E` 跳过。
4. 启动清零：`0x80506..0x80520` 的 `0x80518 st r4,r0` 写
   `[0x3F000,0x4592C]` 6732 字，覆盖 `[0x455EC]`（含 `[0x455ED]`）字索引 6523；
   真实 ROM Oracle 后 `[0x455ED]=0x00` 且区外哨兵 `0x3EFFC=0x11` 保持。
5. 零桩真实 ROM Oracle：
   - `0x83D00..0x83D0C` 对 `[0x455ED]` 全 256 字节：bit2=0 的 128 值跳
     `0x83D4E` 保持原值，bit2=1 的 128 值执行 `0x83D0C` 清 bit2（结果按
     `v & ~4`），0 失配。
   - `0x84FC0..0x84FCE` 对 `[0x455D5]` bit1 × `[0x455D4]` bit1 四种组合 ×
     `[0x455ED]` 全 256 字节共 1024 组：仅 D5 bit1=1/D4 bit1=0 组合置 bit2
     并清 `[0x40042]` bit1，其余三组保持原值与 `[0x40042]`，0 失配。
6. 纯函数与反事实：自然置 bit2=0 走 `skip`，反事实 `|4` 走 `clear` 改变
   128/256 个输入；setter 门 4 种 D 组合中仅 1 组打开（256/1024），置位后
   目标值 `v|4` 且清 `[0x40042]` bit1，非恒真。
7. 真实 A+B 双进程桥只读：`stw [0x455ED]` 记录所有写者；reglog 记录读/清门
   `0x83D04`、setter 函数入口 `0x84F3A`、bit2 setter `0x84FCC`；A 侧 HMP 在
   settle/末态读 `[0x455EC..0x455EF]`、`[0x455D4..0x455D5]`、`[0x40042]`；
   复核 B 末态与线上应答零回归。

严格只读：零 C/H 改动、零新增环境变量、零 RAM/flag/IRQ/协议帧注入；真实桥
沿用 R285–R288 配置与 B tid7 纯函数入口跳板（显式替身），不宣称自然双固件
联动打通。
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
TARGET = 0x455ED
SETTER_FUNC = 0x84F3A
CALLER_SITE = 0x84E98

NAME = "r289_455ed_bit2_natural_source"
ART_DIR = REPO / "results" / "analysis" / "artifacts" / NAME
ART_JSON = ART_DIR / (NAME + ".json")

NOTES: list = []
RESULTS: list = []
METRICS: dict = {}
WORK_ROOT = ""

EXPECTED_SETTERS = {
    0x84FBC: 0, 0x84F56: 1, 0x84FCC: 2, 0x84F64: 3,
    0x84FE2: 4, 0x84F7E: 5, 0x84FF8: 6, 0x84F98: 7,
}
EXPECTED_CLEARS = {
    0x83BA2: 0, 0x83EAC: 1, 0x83D0C: 2, 0x84014: 3,
    0x83D66: 4, 0x840BA: 5, 0x83D60: 6, 0x8413A: 7,
}
EXPECTED_TESTS = {
    0x83B94: 0, 0x83E9E: 1, 0x83D04: 2, 0x83AA8: 3,
    0x83D50: 4, 0x83AAE: 5, 0x83D58: 6, 0x8400C: 3,
    0x840B2: 5, 0x84132: 7,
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
    """以 0x455E0..0x455F4 的 ldi 常量为基址做同函数常量传播，找 [0x455ED] 有效访问。"""
    pcs = sorted(imap)
    pos = {p: i for i, p in enumerate(pcs)}
    bases = [pc for pc in pcs
             if re.match(r"ldi(?::\d+)? #0x455e[0-9a-f], r\d+$", imap[pc])]
    hits = {}
    for startpc in bases:
        m = re.match(r"ldi(?::\d+)? #(0x[0-9a-f]+), (r\d+)$", imap[startpc])
        const = {m.group(2): int(m.group(1), 16)}
        i = pos[startpc] + 1
        steps = 0
        while i < len(pcs) and steps < 1400 and pcs[i] < startpc + 0x900:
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
    return bases, hits


def op5_call_targets(imap, target):
    pcs = sorted(imap)
    out = []
    for idx, pc in enumerate(pcs):
        m = re.search(r"call op5=0, \*(-?\d+)", imap[pc])
        if not m:
            continue
        nxt = pcs[idx + 1] if idx + 1 < len(pcs) else pc + 2
        if nxt + int(m.group(1)) == target:
            out.append({"pc": pc, "ins": imap[pc], "next": nxt})
    return out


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
    for a, v in {TARGET: 0xAB, 0x455EC: 0xCD, 0x3F000: 0xEF,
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


def reader_path_model(v):
    return "clear" if (v & 0x04) else "skip"


def clear_model(v):
    return (v & ~0x04) & 0xFF if (v & 0x04) else (v & 0xFF)


def setter_gate_open(d5, d4):
    return bool((d5 & 0x02) and not (d4 & 0x02))


def setter_model(v, d5, d4):
    return (v | 0x04) if setter_gate_open(d5, d4) else v


def oracle_reader(arom, mem, v):
    mem.load_rom(A_BASE, arom)
    mem.wr(TARGET, 1, v & 0xFF)
    mem.wr(0x455D4, 1, 0)
    mem.wr(0x455D5, 1, 0)
    mem.wr(0x40042, 1, 0x03)
    m = fr_emu.Fr(mem, fr_emu.TABLE)
    m.pc = 0x83D00
    m.r[15] = 0x7F000
    m.r[9] = 0x455EC
    path = []
    cleared = False
    skipped = False
    for _ in range(60):
        pc = m.pc
        path.append(pc)
        if pc == 0x83D4E:
            skipped = True
            break
        m.step()
        if pc == 0x83D0C:
            cleared = True
            break
    return {
        "path": path, "cleared": cleared, "skipped": skipped,
        "target": mem.rd(TARGET, 1), "d5": mem.rd(0x455D5, 1),
        "d4": mem.rd(0x455D4, 1), "p42": mem.rd(0x40042, 1),
    }


def oracle_setter(arom, mem, v, d5, d4):
    mem.load_rom(A_BASE, arom)
    mem.wr(TARGET, 1, v & 0xFF)
    mem.wr(0x455D4, 1, d4)
    mem.wr(0x455D5, 1, d5)
    mem.wr(0x40042, 1, 0x03)
    m = fr_emu.Fr(mem, fr_emu.TABLE)
    m.pc = 0x84FC0
    m.r[15] = 0x7F000
    m.r[4] = 0x455D4
    m.r[5] = 0x455D5
    m.r[6] = 0x455EC
    m.r[7] = 0x40042
    path = []
    for _ in range(30):
        pc = m.pc
        path.append(pc)
        if pc >= 0x84FD0 and pc < 0x84F40:
            break
        if pc == 0x84FD0:
            break
        m.step()
        if pc == 0x84FD0:
            break
    return {
        "path": path, "target": mem.rd(TARGET, 1),
        "p42": mem.rd(0x40042, 1),
    }


def static_oracle_audit(arom):
    imap = disasm_map(arom)
    exact_refs = [pc for pc in sorted(imap) if "0x455ed" in imap[pc]]
    raw4_le = [i for i in range(len(arom) - 3)
               if arom[i:i + 4] == struct.pack("<I", TARGET)]
    raw4_be = [i for i in range(len(arom) - 3)
               if arom[i:i + 4] == struct.pack(">I", TARGET)]
    bases, hits = scan_effective_accesses(imap)
    setters = {}
    clears = {}
    tests = {}
    stores = []
    reads = []
    for pc, rows in hits.items():
        for row in rows:
            ins, kind = row["ins"], row["kind"]
            mn = ins.split(None, 1)[0].split(":")[0]
            toks = [t.strip() for t in ins.split(None, 1)[1].split(",")] if " " in ins else []
            if kind == "store":
                stores.append(pc)
            elif kind == "read":
                reads.append(pc)
            elif kind == "bit":
                op, bits = bitop_bits(mn, int(toks[0][1:], 16))
                if len(bits) != 1:
                    raise ValueError("unexpected multi-bit op %s at %#x" % (ins, pc))
                if op == "set":
                    setters[pc] = bits[0]
                else:
                    clears[pc] = bits[0]
            elif kind == "test":
                mask = int(toks[0][1:], 16)
                if mn == "btsth":
                    mask <<= 4
                bit = mask.bit_length() - 1
                tests[pc] = bit
    call_sites = op5_call_targets(imap, SETTER_FUNC)
    ldi_func_refs = [pc for pc in sorted(imap) if "0x84f3a" in imap[pc]]
    raw_func = [i for i in range(len(arom) - 3)
                if arom[i:i + 4] == struct.pack("<I", SETTER_FUNC)
                or arom[i:i + 4] == struct.pack(">I", SETTER_FUNC)]
    exact_ok = (
        not exact_refs and not raw4_le and not raw4_be
        and not stores and not reads
        and len(bases) == 44
        and setters == EXPECTED_SETTERS and clears == EXPECTED_CLEARS
        and tests == EXPECTED_TESTS
        and len(hits) == 26
        and len(setters) == 8 and len(clears) == 8
        and sorted(setters.values()) == list(range(8))
        and sorted(clears.values()) == list(range(8))
        and len(call_sites) == 1 and call_sites[0]["pc"] == CALLER_SITE
        and call_sites[0]["ins"] == "call op5=0, *160"
        and not ldi_func_refs and not raw_func
    )
    METRICS["static"] = {
        "base_ldis": len(bases), "exact_ldi_refs": [hex(p) for p in exact_refs],
        "raw4_le": len(raw4_le), "raw4_be": len(raw4_be),
        "op_sites": len(hits), "stores": stores, "reads": reads,
        "setters": {hex(k): v for k, v in sorted(setters.items())},
        "clears": {hex(k): v for k, v in sorted(clears.items())},
        "tests": {hex(k): v for k, v in sorted(tests.items())},
        "call_sites": call_sites, "ldi_func_refs": [hex(p) for p in ldi_func_refs],
        "raw_func_ptrs": len(raw_func),
    }
    check(
        "S1：A ROM 无 `ldi #0x455ED` 直接引用/无 raw 4 字节指针；以 `0x455E0..0x455F4` "
        "基址同函数常量传播得 26 个有效访问站点 = 10 个位测试 + 16 个位写者"
        "（8 setter/8 clear，每 bit 恰一置一清，无 full-byte store/直接读）；"
        "bit2 setter 唯一 `0x84FCC borl #4,r0`，函数 `0x84F3A` 唯一直接调用点 "
        "`0x84E98 call op5=0,*160`（next+160=`0x84F3A`），无立即数引用/raw 指针",
        exact_ok,
        "sites=%d setters=%s clears=%s tests=%s calls=%s" % (
            len(hits), {hex(k): v for k, v in sorted(setters.items())},
            {hex(k): v for k, v in sorted(clears.items())}, len(tests), call_sites),
    )

    mem = fr_emu.Mem()
    mem.load_rom(A_BASE, arom)
    bm = boot_clear_model()
    om = oracle_boot_clear(arom, mem)
    gate_ins = {
        "0x83d04": imap.get(0x83D04, ""),
        "0x83d06": imap.get(0x83D06, ""),
        "0x83d0c": imap.get(0x83D0C, ""),
        "0x84fc0": imap.get(0x84FC0, ""),
        "0x84fc2": imap.get(0x84FC2, ""),
        "0x84fc4": imap.get(0x84FC4, ""),
        "0x84fc6": imap.get(0x84FC6, ""),
        "0x84fc8": imap.get(0x84FC8, ""),
        "0x84fcc": imap.get(0x84FCC, ""),
        "0x84fce": imap.get(0x84FCE, ""),
    }
    ok_s2 = (
        bm["count"] == 6732 and bm["first"] == 0x3F000 and bm["last"] == 0x4592C
        and bm["word"] == 0x455EC and bm["hit"] == 6523
        and om["done"] and om["stores"] == 6732
        and om["first"] == 0x3F000 and om["last"] == 0x4592C
        and om["hit"] == [(6523, 0x455EC, 0)]
        and om["target"] == 0 and om["outside"] == 0x11
        and gate_ins["0x83d04"] == "btstl #0x4, r0"
        and gate_ins["0x83d0c"] == "bandl #0xb, r0"
        and gate_ins["0x84fc0"] == "btstl #0x2, r5"
        and gate_ins["0x84fc4"] == "btstl #0x2, r4"
        and gate_ins["0x84fcc"] == "borl #0x4, r0"
        and gate_ins["0x84fce"] == "bandl #0xd, r7"
    )
    METRICS["static_gate"] = {
        "boot_model": {k: (hex(v) if isinstance(v, int) else v) for k, v in bm.items()},
        "boot_oracle": om, "gate_ins": gate_ins,
    }
    check(
        "S2：启动清零循环 `0x80506..0x80520` 的 `0x80518 st r4,r0` 写 `[0x3F000,0x4592C]` "
        "6732 字，覆盖含 `[0x455ED]` 的字 `0x455EC`（索引 6523，值 0）；真实 ROM Oracle 后 "
        "`[0x455ED]=0x00`、区外哨兵 `0x3EFFC=0x11` 保持；bit2 读/清门 `0x83D04 btstl #4`→"
        "`0x83D0C bandl #0xb` 与 setter 门 `0x84FC0 btstl #2,r5` / `0x84FC4 btstl #2,r4`→"
        "`0x84FCC borl #4,r0` / `0x84FCE bandl #0xd,r7` 指令文本一致",
        ok_s2,
        "boot_hit=%s oracle_hit=%s target=%s outside=%s gate=%s" % (
            bm["hit"], om["hit"], om["target"], hex(om["outside"]), gate_ins),
    )

    # O1: reader gate 0x83D00..0x83D0C across all 256 bytes
    bad1 = []
    samples1 = {}
    for v in range(256):
        o = oracle_reader(arom, mem, v)
        exp_clear = bool(v & 0x04)
        exp_target = clear_model(v)
        ok = (
            o["cleared"] == exp_clear and o["skipped"] == (not exp_clear)
            and o["target"] == exp_target
            and o["d5"] == 0 and o["d4"] == 0 and o["p42"] == 0x03
        )
        if not ok:
            bad1.append({"in": v, "exp_clear": exp_clear, "exp_target": exp_target,
                         "got": {k: o[k] for k in ("cleared", "skipped", "target", "d5", "d4", "p42")},
                         "path": [hex(x) for x in o["path"][-6:]]})
        if v in (0, 4, 0xFB, 0xFF):
            samples1[hex(v)] = {
                "cleared": o["cleared"], "skipped": o["skipped"],
                "target": o["target"], "path": [hex(x) for x in o["path"][-5:]],
            }
    METRICS["oracle_reader"] = {"n": 256, "bad": bad1[:4], "samples": samples1}
    check(
        "O1：真实 ROM 零桩执行 `0x83D00..0x83D0C` 读/清门对 `[0x455ED]` 全 256 字节："
        "bit2=0 的 128 值经 `0x83D06 beq:d` 跳 `0x83D4E` 且目标保持不变；"
        "bit2=1 的 128 值执行 `0x83D0C bandl #0xb` 清 bit2 后目标为 `v & ~4`；"
        "`[0x455D5]`/`[0x455D4]`/`[0x40042]` 保持 0/0/0x03（0x83D0C 清位后未改 D5/D4），0 失配",
        not bad1,
        "bad=%d samples=%s" % (len(bad1), samples1),
    )

    # O2: setter gate 0x84FC0..0x84FCE across 4 D combos x 256 bytes
    bad2 = []
    samples2 = {}
    n_open = 0
    for d5 in (0, 0x02):
        for d4 in (0, 0x02):
            for v in range(256):
                o = oracle_setter(arom, mem, v, d5, d4)
                op = setter_gate_open(d5, d4)
                exp_target = setter_model(v, d5, d4)
                exp_p42 = 0x01 if op else 0x03
                if op:
                    n_open += 1
                ok = (
                    o["target"] == exp_target and o["p42"] == exp_p42
                    and ((0x84FCC in o["path"]) == op)
                )
                if not ok:
                    bad2.append({"d5": d5, "d4": d4, "in": v, "op": op,
                                 "exp_target": exp_target, "exp_p42": exp_p42,
                                 "got": o, "path": [hex(x) for x in o["path"]]})
                if v in (0, 0xFA, 0xFF) and d5 in (0, 0x02) and d4 in (0, 0x02):
                    samples2["d5=%02x,d4=%02x,in=%02x" % (d5, d4, v)] = {
                        "target": o["target"], "p42": o["p42"],
                        "path": [hex(x) for x in o["path"][-4:]],
                    }
    METRICS["oracle_setter"] = {
        "n": 4 * 256, "gate_open": n_open, "bad": bad2[:4], "samples": samples2,
    }
    check(
        "O2：真实 ROM 零桩执行 `0x84FC0..0x84FCE` bit2 setter 门，"
        "`[0x455D5]` bit1 × `[0x455D4]` bit1 四种组合 × `[0x455ED]` 全 256 字节共 1024 组："
        "仅 D5 bit1=1/D4 bit1=0 的 256 组进入 `0x84FCC` 置 bit2（结果 `v|4`）并经 "
        "`0x84FCE` 清 `[0x40042]` bit1（0x03→0x01）；其余 768 组目标与 `[0x40042]` 均不变，"
        "0 失配",
        not bad2 and n_open == 256 and len(samples2) == 12,
        "bad=%d open=%d samples=%s" % (len(bad2), n_open, samples2),
    )

    # P1 pure model and counterfactuals
    natural_v = 0
    nat_after_set = setter_model(natural_v, 0, 0)
    nat_path = reader_path_model(nat_after_set)
    cf_read_path = reader_path_model(natural_v | 0x04)
    cf_set = setter_model(natural_v, 0x02, 0)
    cf_set_after_read = clear_model(cf_set)
    cf_d4_blocked = setter_model(natural_v, 0x02, 0x02)
    reader_flips = sum(1 for v in range(256)
                       if reader_path_model(v) != reader_path_model(natural_v))
    setter_open_combos = sum(1 for d5 in (0, 0x02) for d4 in (0, 0x02)
                             if setter_gate_open(d5, d4))
    setter_changes = sum(1 for d5 in (0, 0x02) for d4 in (0, 0x02)
                         for v in range(256)
                         if setter_model(v, d5, d4) != v)
    p1_ok = (
        nat_after_set == 0 and nat_path == "skip"
        and cf_read_path == "clear"
        and cf_set == 0x04 and cf_set_after_read == 0
        and cf_d4_blocked == 0
        and reader_flips == 128 and setter_open_combos == 1 and setter_changes == 128
    )
    METRICS["pure"] = {
        "natural_target": natural_v, "natural_after_setter": nat_after_set,
        "natural_reader_path": nat_path, "cf_read_path": cf_read_path,
        "cf_setter_d5bit1": cf_set, "cf_setter_then_clear": cf_set_after_read,
        "cf_blocked_by_d4bit1": cf_d4_blocked,
        "reader_path_flips": reader_flips, "setter_changes": setter_changes,
    }
    check(
        "P1：纯函数非恒真——自然启动清零后 `[0x455ED]` bit2=0 且 D4/D5 bit1=0，"
        "setter 门关（值 0）、读门走 `skip`；反事实 `v|4` 翻 `clear` 分支（改变 128/256 输入），"
        "反事实 D5 bit1=1/D4 bit1=0 令 setter 置 bit2=`0x04` 再被 `clear` 清回 0，"
        "而 D4 bit1=1 阻挡置位；4 种 D 组合中仅 1 组打开（改变 128/1024 组输入）",
        p1_ok,
        "nat=%d->%s path=%s cf_path=%s cf_set=%s->%s blocked=%s flips=%d changes=%d open=%d/4" % (
            nat_after_set, nat_after_set, nat_path, cf_read_path, hex(cf_set),
            cf_set_after_read, cf_d4_blocked, reader_flips, setter_changes,
            setter_open_combos),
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


def run_bridge_case(arom):
    work = Path(tempfile.mkdtemp(prefix="r289_case_", dir=WORK_ROOT))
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
    a_regpcs = (0x83D04, 0x84F3A, 0x84FCC)
    b_regpcs = (0x17B15A,)
    ag = []
    for i, pc in enumerate(a_regpcs, start=1):
        key = "fr-cpu.reglog-on-pc" if i == 1 else "fr-cpu.reglog-on-pc%d" % i
        ag += ["-global", "%s=0x%X" % (key, pc)]
    ag += [
        "-global", "fr-cpu.reglog-max=200000",
        "-global", "fr-cpu.stw-addr=0x455ED", "-global", "fr-cpu.stw-len=1",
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
    label = "r289_natural"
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
        hb = r269.Hmp(bmon)
        if os.path.exists(amon):
            ha = r269.Hmp(amon)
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
                        "455ec_4": r269.hmp_read(ha, work, 0x455EC, 4, "a_455ec_s").hex(),
                        "455d4_2": r269.hmp_read(ha, work, 0x455D4, 2, "a_455d4_s").hex(),
                        "455ed_1": r269.hmp_read(ha, work, 0x455ED, 1, "a_455ed_s").hex(),
                        "40042_1": r269.hmp_read(ha, work, 0x40042, 1, "a_40042_s").hex(),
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
                "455ec_4": r269.hmp_read(ha, work, 0x455EC, 4, "a_455ec_e").hex(),
                "455d4_2": r269.hmp_read(ha, work, 0x455D4, 2, "a_455d4_e").hex(),
                "455ed_1": r269.hmp_read(ha, work, 0x455ED, 1, "a_455ed_e").hex(),
                "40042_1": r269.hmp_read(ha, work, 0x40042, 1, "a_40042_e").hex(),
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
    end_ed = int(endb.get("455ed_1", "ff"), 16) if endb.get("455ed_1") else None
    set_ed = int(setb.get("455ed_1", "ff"), 16) if setb.get("455ed_1") else None
    end_ec = bytes.fromhex(endb.get("455ec_4", "")) if endb.get("455ec_4") else b""
    set_ec = bytes.fromhex(setb.get("455ec_4", "")) if setb.get("455ec_4") else b""
    end_d4 = bytes.fromhex(endb.get("455d4_2", "")) if endb.get("455d4_2") else b""
    set_d4 = bytes.fromhex(setb.get("455d4_2", "")) if setb.get("455d4_2") else b""
    end_p42 = int(endb.get("40042_1", "ff"), 16) if endb.get("40042_1") else None
    b44 = bytes.fromhex(d["snap_b"].get("d44b_4", "00000000"))
    n_wake = len(d["b_reg"].get(hex(0x17B15A), []))
    writer_pcs = set(EXPECTED_SETTERS) | set(EXPECTED_CLEARS) | {0x80518}
    rows_new_ok = all((r["new"] & 0x04) == 0 for r in rows)
    rows_pc_ok = all(r["pc"] in writer_pcs for r in rows)
    gate_nat = bool(end_d4) and setter_gate_open(end_d4[1] if len(end_d4) > 1 else 0,
                                                 end_d4[0] if end_d4 else 0)
    gate_nat_settle = bool(set_d4) and setter_gate_open(
        set_d4[1] if len(set_d4) > 1 else 0, set_d4[0] if set_d4 else 0)
    ok_d1 = (
        d["bridge_done"] and d["bridge"] and d["bridge"]["phase"] == "spi"
        and d["settle"].get("ok") and d["hijack"].get("tries", 0) >= 1
        and len(rows) >= 1 and rows_new_ok and rows_pc_ok
        and len(end_ec) == 4 and len(set_ec) == 4
        and end_ec[1] == end_ed and set_ec[1] == set_ed
        and end_ed is not None and set_ed is not None
        and (end_ed & 0x04) == 0 and (set_ed & 0x04) == 0
        and not gate_nat and not gate_nat_settle
    )
    check(
        "D1：真实 A+B 双进程桥只读 `stw [0x455ED]`——桥 phase=spi、settle.ok、tid7 跳板命中；"
        "写者日志 %d 行全部 PC∈8 setter/8 clear/启动 0x80518 且 new bit2=0；"
        "reglog `0x83D04/0x84F3A/0x84FCC` 命中 %s；A HMP settle/末态 "
        "`[0x455ED]`=`0x%02X`/`0x%02X`（bit2=0），`[0x455D4..5]` settle=`%s` 末态=`%s` "
        "（bit1 门关），`[0x40042]` 末态=`0x%02X`" % (
            len(rows), counts,
            set_ed if set_ed is not None else 0xFF,
            end_ed if end_ed is not None else 0xFF,
            setb.get("455d4_2"), endb.get("455d4_2"),
            end_p42 if end_p42 is not None else -1),
        ok_d1,
        "rows=%d PCs=%s counts=%s a_bytes=%s gate=%s/%s bridge=%s" % (
            len(rows), sorted({hex(r["pc"]) for r in rows}), counts,
            d["a_bytes"], gate_nat_settle, gate_nat, d["bridge"]),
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
        "t7_state=0x100004、done=0、0x17B15A 唤醒命中 >=1 次，与 R285–R288 基线一致",
        ok_d2,
        "snap_b=%s wake_n=%d frames_tail=%s" % (
            d["snap_b"], n_wake, d["mosi_frames_hex"][-2:][0] if len(d["mosi_frames_hex"]) >= 2 else None),
    )
    fv = end_ed if end_ed is not None else 0
    d5v = end_d4[1] if len(end_d4) > 1 else 0
    d4v = end_d4[0] if end_d4 else 0
    nat_path = reader_path_model(fv)
    cf_path = reader_path_model(fv | 0x04)
    nat_after_set = setter_model(fv, d5v, d4v)
    cf_set_d5 = setter_model(fv, d5v | 0x02, d4v & ~0x02)
    cf_cleared = clear_model(fv | 0x04)
    ok_d3 = (
        fv == 0 and (set_ed or 0) == 0 and rows_new_ok
        and nat_path == "skip" and cf_path == "clear" and cf_cleared == fv
        and nat_after_set == fv and cf_set_d5 == (fv | 0x04)
        and ((d5v | 0x02) & 0x02) and not ((d4v & ~0x02) & 0x02)
    )
    check(
        "D3：动态反事实（纯函数）——以桥末态 `[0x455ED]=0x%02X`/`[0x455D4..5]=%02X/%02X` "
        "回灌：自然 bit2=0 走读门 `skip`，自然 D 组合（D5 bit1=%d、D4 bit1=%d）setter 门关"
        "（值保持 `0x%02X`）；反事实 `[0x455ED]|4` 翻 `clear` 清回 `0x%02X`，"
        "反事实 D5 bit1=1/D4 bit1=0 翻 setter 置 bit2=`0x%02X`，门非恒真" % (
            fv, d5v, d4v, (d5v >> 1) & 1, (d4v >> 1) & 1, nat_after_set,
            cf_cleared, cf_set_d5),
        ok_d3,
        "end_ed=%02x set_ed=%02x d4/d5=%02x/%02x nat_path=%s cf_path=%s nat_set=%02x cf_set=%02x rows=%d" % (
            fv, set_ed or 0, d4v, d5v, nat_path, cf_path, nat_after_set, cf_set_d5, len(rows)),
    )
    return d


def main():
    global WORK_ROOT
    for p in (QEMU, FWA, FWB):
        if not Path(p).exists():
            print("ENV MISSING:", p, flush=True)
            sys.exit(2)
    WORK_ROOT = tempfile.mkdtemp(prefix="r289_ab_")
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
        "round": 289, "pass": n_pass, "fail": n_fail, "results": RESULTS,
        "notes": NOTES[:80], "metrics": METRICS,
    }
    ART_JSON.write_text(json.dumps(artifact, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("\nSUMMARY pass=%d fail=%d artifact=%s" % (n_pass, n_fail, ART_JSON), flush=True)
    sys.exit(0 if n_fail == 0 else 1)


if __name__ == "__main__":
    main()
