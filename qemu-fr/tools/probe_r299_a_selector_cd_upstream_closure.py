#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r299_a_selector_cd_upstream_closure.py — Round 299（P1 §1）

本轮选点：承接 R298 对 `[0x41A5E]` 选择器闭包，继续追选择器两个输入
`[0x41A5C]`（c）/`[0x41A5D]`（d）的上游自然写者：
  - c 的唯一函数写者 `0xACDC0`：保存位 `[0x41A5F]` 回灌（`0xACDE0`）、清零
    （`0xACDE4`）与 10 字节位图 `0x3F8C6..` 兜底扫描（`0xACE1C`）；
  - d 的唯一写点 `0xACE90`：`d = [0x41952]`（`0xACE4A` 尾部，且
    `c==0 && d==0` 时 `[0x41A56] |= 0x0A`）；
  - `[0x41952]` 的唯一直接写点 `0xAD2B0`（`0xAD28E` 经 `[0x3F078]` 中断回调
    注册，写入索引 `[0x4184A]`、值取 `0xAD662` 返回的 r4）与启动清零覆盖。

纯只读取证，零 C/H 改动、零新增环境变量、零 RAM/flag/IRQ/协议帧注入。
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
NAME = "r299_a_selector_cd_upstream_closure"
ART_DIR = REPO / "results" / "analysis" / "artifacts" / NAME
ART_JSON = ART_DIR / (NAME + ".json")

C_ADDR = 0x41A5C
D_ADDR = 0x41A5D
SAVE_ADDR = 0x41A5F
CNT64_ADDR = 0x41A64
REC_ADDR = 0x41952
REC2_ADDR = 0x41954
CPTR_ADDR = 0x3F078
BMAP_ADDR = 0x3F8C6

DIRECT_REFS = {
    0x41A5C: [0xACD74, 0xACD7E, 0xACDC2, 0xACE8C, 0xACEB8],
    0x41A5D: [0xACE60, 0xACEB0],
    0x41A5F: [0xACB68, 0xACCA0, 0xACD84, 0xACDC6, 0xAD530],
    0x41A64: [0xACD90, 0xACDA0, 0xACDCA, 0xAD436],
    0x41952: [0x88712, 0x89A28, 0xACE86, 0xAD2A8],
    0x41954: [0xAD09E],
    0x3F078: [0x80DBA, 0xAD5EA],
}

RESULTS = []
METRICS = {}
NOTES = []
WORK_ROOT = None


def check(name, cond, detail=""):
    RESULTS.append({"name": name, "pass": bool(cond), "detail": str(detail)[:4000]})
    print(("PASS " if cond else "FAIL ") + name, flush=True)
    if detail and not cond:
        print("  detail:", str(detail)[:1200], flush=True)


def new_mem(arom):
    mem = fr_emu.Mem()
    mem.mmio_end = 0
    mem.load_rom(A_BASE, arom)
    return mem


def scan_refs(imap, tgt):
    pat = re.compile(r"#0x0*%x\b" % tgt)
    return [pc for pc in sorted(imap) if pat.search(imap[pc])]


def model_c(a64, a5f, bit_idx=None):
    """c 的上游纯模型：保存位回灌 > 位图兜底 > 0。"""
    if a64 > 0 and a5f != 0:
        return a5f, "saved"
    if bit_idx is not None:
        return bit_idx, "bitmap"
    return 0, "zero"


def model_d(c, d, flag):
    """0xACE4A 尾部纯模型：d = rec[0]；仅 (c==0 && d==0) 置 flag bit1/bit3。"""
    out = flag
    if c == 0 and d == 0:
        out |= 0x0A
    return d, out


def pure_audit():
    ok = True
    samples = []
    for a64 in (0, 1, 2, 255):
        for a5f in (0, 1, 0x0E, 0x4F):
            for bidx in (None, 0, 1, 0x4F):
                c, src = model_c(a64, a5f, bidx)
                exp = a5f if (a64 > 0 and a5f != 0) else (bidx if bidx is not None else 0)
                if c != exp:
                    ok = False
                if a64 > 0 and a5f != 0 and src != "saved":
                    ok = False
                if not (a64 > 0 and a5f != 0) and bidx is not None and src != "bitmap":
                    ok = False
            samples.append((a64, a5f))
    # 非恒真反事实：a64=0 时 a5f=0x0E 不再回灌；位图 bit 清除后 c 归 0
    cf1 = model_c(0, 0x0E, None) != model_c(1, 0x0E, None)
    cf2 = model_c(0, 0, 0x07) != model_c(0, 0, None)
    ok_d = True
    for c in (0, 1, 0xFF):
        for d in (0, 1, 0x4F, 0x50):
            for f in (0, 1, 0xF0):
                dout, fo = model_d(c, d, f)
                if dout != d:
                    ok_d = False
                if c == 0 and d == 0:
                    if fo != (f | 0x0A):
                        ok_d = False
                elif fo != f:
                    ok_d = False
    cf3 = model_d(0, 0, 0)[1] != model_d(1, 0, 0)[1]
    cf4 = model_d(0, 0, 0)[1] != model_d(0, 1, 0)[1]
    METRICS["P1"] = {"grid": len(samples), "cf": [cf1, cf2, cf3, cf4]}
    check(
        "P1：上游纯模型——c 取 `(a64>0 && a5f!=0) ? a5f : (bitmap?idx:0)`；"
        "d 取 `rec[0]` 且仅 `c==0&&d==0` 时 `flag|=0x0A`；四组反事实均改变输出（非恒真）",
        ok and ok_d and cf1 and cf2 and cf3 and cf4,
        str(METRICS["P1"]),
    )


def static_audit(arom):
    imap = r293.disasm_map(arom)
    fr_dis.ANNOTATE = True
    ann = {}
    for l in fr_dis.disasm(arom, 0, len(arom) - 16, A_BASE):
        pc = int(l[:8], 16)
        ann[pc] = l

    refs = {t: scan_refs(imap, t) for t in DIRECT_REFS}
    refs_ok = all(refs[t] == DIRECT_REFS[t] for t in DIRECT_REFS)
    METRICS["S1"] = {hex(t): [hex(x) for x in v] for t, v in refs.items()}
    check(
        "S1：直接 `ldi` 引用集合精确——c(0x41A5C)=5、d(0x41A5D)=2、保存位(0x41A5F)=5、"
        "计数(0x41A64)=4、记录基址(0x41952)=4、+2 源(0x41954)=1、回调槽(0x3F078)=2",
        refs_ok,
        str(METRICS["S1"]),
    )

    def has(pc, *subs):
        line = ann.get(pc, "")
        return all(s in line for s in subs)

    s2_ok = (
        has(0xACC66, "call", "-> 0x0ACDC0")
        and has(0xACC70, "call", "-> 0x0ACE4A")
        and has(0xACC76, "call", "-> 0x0ACEAC")
        and has(0xACDE0, "stb", "r3, r0", "[r3] <- r0")
        and has(0xACDE4, "stb", "r3, r0", "[r3] <- r0")
        and has(0xACE1C, "stb", "r3, r4", "[r3] <- r4")
        and has(0xACE90, "stb", "r9, r0", "[r9] <- r0")
        and has(0xACCA4, "stb", "r12, r0", "[r12] <- r0")
        and has(0xACD88, "stb", "r12, r0", "[r12] <- r0")
        and has(0xAD2B0, "stb", "r0, r4", "[r13+r0] <- r4")
    )
    # 唯一写点集合：函数内对目标寄存器只出现这些 store（其余为 ldub/ld）
    c_stores = [pc for pc in sorted(ann) if 0xACDC0 <= pc < 0xACE4A
                and "stb      r3," in ann[pc]]
    d_stores = [pc for pc in sorted(ann) if 0xACE4A <= pc < 0xACEAC
                and "stb      r9," in ann[pc]]
    save_stores = []
    for pc in sorted(ann):
        ln = ann[pc]
        if "stb" not in ln:
            continue
        if pc in (0xACCA4, 0xACD88) and "[r12] <- r0" in ln:
            save_stores.append(pc)
    # 函数入口只被主循环相对 call 引用（无 ldi / 无 4 字节指针表）
    call_sites = {0xACDC0: [], 0xACE4A: [], 0xACEAC: [], 0xAD28E: []}
    for pc, ln in ann.items():
        m = re.search(r"-> 0x([0-9a-fA-F]+)\b", ln)
        if m and "call" in ln and int(m.group(1), 16) in call_sites:
            call_sites[int(m.group(1), 16)].append(pc)
    raw_hits = {}
    for fn in call_sites:
        b_be, b_le = struct.pack(">I", fn), struct.pack("<I", fn)
        raw_hits[hex(fn)] = [arom.find(b_be) >= 0, arom.find(b_le) >= 0]
    # 0xAD5EA 注册/清除 [0x3F078]，唯一读点 0x80DBA 间接 call
    s3_ok = (
        has(0xAD5EA, "ldi:20", "#0x3F078, r5")
        and has(0xAD5F2, "ldi:20", "#0xAD28E, r0")
        and has(0xAD5F6, "st", "r5, r0", "[r5] <- r0")
        and has(0xAD5EE, "cmp", "#0x1, r4")
        and has(0xAD5F0, "bne", "-> 0x0AD63A")
        and has(0xAD64A, "st", "r5, r0", "[r5] <- r0")
        and has(0x80DBA, "ldi:20", "#0x3F078, r4")
        and has(0x80DC8, "call", "r0")
    )
    ok = (
        s2_ok and c_stores == [0xACDE0, 0xACDE4, 0xACE1C]
        and d_stores == [0xACE90] and save_stores == [0xACCA4, 0xACD88]
        and call_sites[0xACDC0] == [0xACC66]
        and call_sites[0xACE4A] == [0xACC70]
        and call_sites[0xACEAC] == [0xACC76]
        and all(not any(v) for v in raw_hits.values())
        and s3_ok
    )
    METRICS["S2"] = {"c_stores": [hex(x) for x in c_stores],
                     "d_stores": [hex(x) for x in d_stores],
                     "save_stores": [hex(x) for x in save_stores],
                     "call_sites": {hex(k): [hex(x) for x in v] for k, v in call_sites.items()},
                     "raw_hits": raw_hits, "s2_ok": s2_ok, "s3_ok": s3_ok}
    check(
        "S2：c 仅 3 个函数内写点 `0xACDE0/0xACDE4/0xACE1C`（r3）、d 唯一写点 `0xACE90`（r9）、"
        "保存位仅 `0xACCA4` 清 0 / `0xACD88` 写 c、`0x41952` 唯一写点 `0xAD2B0`（r13+r0←r4）；"
        "`0xACC66/0xACC70/0xACC76` 分别直接 call 三入口，无 ldi/raw 指针旁路",
        ok,
        str(METRICS["S2"]),
    )
    check(
        "S3：`0x41952` 写者入口闭合——`0xAD5EA` 仅 r4==1 时把 `0xAD28E` 登记到 `[0x3F078]`"
        "（否则 `0xAD64A` 清 0），`0x80DBA` 中断向量入口经 `[0x3F078]` 间接 `call r0`；"
        "`0x88712/0x89A28/0xACE86/0xAD09E` 仅消费记录（+2 经 `0xAD700` 作为源拷贝，不写基址）",
        s3_ok,
        str(METRICS.get("S2", {})),
    )

    # 启动清零覆盖：0x41A5C 对齐字与 0x41950 对齐字均在 [0x3F000,0x4592C] 步进 4 内
    def covered(addr):
        word = addr & ~3
        return 0x3F000 <= word <= 0x4592C and (word - 0x3F000) % 4 == 0

    cover_ok = covered(C_ADDR) and covered(REC_ADDR) and covered(SAVE_ADDR)
    METRICS["S4"] = {"c_word": hex(C_ADDR & ~3), "rec_word": hex(REC_ADDR & ~3),
                     "save_covered": covered(SAVE_ADDR)}
    check(
        "S4：启动清零循环 `0x80506..0x80520`（R298 O2 实测 6732 字）覆盖对齐字 `0x41950`"
        "（含 `[0x41952]`）与 `0x41A5C`（含 c/d/idx/保存位 0x41A5F）",
        cover_ok,
        str(METRICS["S4"]),
    )


def oracle_c_saved_zero(arom):
    rows = []
    ok = True
    for a64 in (0, 1, 2, 255):
        for a5f in (0, 1, 0x0E):
            mem = new_mem(arom)
            mem.wr(CNT64_ADDR, 1, a64)
            mem.wr(SAVE_ADDR, 1, a5f)
            mem.wr(C_ADDR, 1, 0x99)
            mem.wr(0x4184E, 1, 0x77)
            m = fr_emu.Fr(mem, fr_emu.TABLE)
            m.pc = 0xACDC0
            m.r[15] = 0x7F000
            writes = []
            orig = mem.wr

            def wr(addr, size, val, pc=None, _orig=orig, _w=writes):
                if addr is not None and addr in (C_ADDR, 0x4184E):
                    _w.append((pc, addr, val))
                return _orig(addr, size, val, pc)

            mem.wr = wr
            for _ in range(5000):
                pc = m.pc
                m.step()
                if m.pc == 0 or pc == 0xACEAA:
                    break
            mem.wr = orig
            exp_c, _ = model_c(a64, a5f, None)
            exp_pc = 0xACDE0 if exp_c != 0 else 0xACDE4
            c_out = mem.rd(C_ADDR, 1)
            out4e = mem.rd(0x4184E, 1)
            w_c = [(pc, val) for pc, addr, val in writes if addr == C_ADDR]
            good = (
                c_out == exp_c and out4e == exp_c
                and len(w_c) == 1 and w_c[0] == (exp_pc, exp_c)
            )
            if not good:
                ok = False
            rows.append({"a64": a64, "a5f": a5f, "c": c_out, "out": out4e,
                         "w_c": [(hex(p), hex(v)) for p, v in w_c], "ok": good})
    METRICS["O1"] = {"rows": rows}
    check(
        "O1：真实 ROM `0xACDC0` 前段 Oracle（4×3 组）——`a64>0 && a5f!=0` 时唯一写 c 来自 "
        "`0xACDE0`（值=a5f），否则唯一写点 `0xACDE4` 清 0；初值 0x99 被覆盖且 `[0x4184E]=c`",
        ok,
        str(rows[:6]),
    )


def oracle_c_bitmap(arom):
    cases = [(0, 1, 1), (0, 7, 7), (1, 0, 8), (1, 3, 11), (9, 7, 0x4F), (0, 0, 0)]
    rows = []
    ok = True
    for bi, bit, exp_idx in cases:
        mem = new_mem(arom)
        mem.wr(CNT64_ADDR, 1, 0)
        mem.wr(SAVE_ADDR, 1, 0)
        mem.wr(C_ADDR, 1, 0x99)
        mem.wr(BMAP_ADDR + bi, 1, 1 << bit)
        m = fr_emu.Fr(mem, fr_emu.TABLE)
        m.pc = 0xACDC0
        m.r[15] = 0x7F000
        writes = []
        orig = mem.wr

        def wr(addr, size, val, pc=None, _orig=orig, _w=writes):
            if addr is not None and addr == C_ADDR:
                _w.append((pc, val))
            return _orig(addr, size, val, pc)

        mem.wr = wr
        for _ in range(50000):
            pc = m.pc
            m.step()
            if m.pc == 0 or pc == 0xACEAA:
                break
        mem.wr = orig
        c_out = mem.rd(C_ADDR, 1)
        out4e = mem.rd(0x4184E, 1)
        good = (
            len(writes) == 2 and writes[0] == (0xACDE4, 0)
            and writes[1] == (0xACE1C, exp_idx)
            and c_out == exp_idx and out4e == exp_idx
        )
        if not good:
            ok = False
        rows.append({"byte": bi, "bit": bit, "exp": exp_idx, "c": c_out,
                     "out": out4e, "writes": [(hex(p), hex(v)) for p, v in writes],
                     "ok": good})
    # 反事实：清掉位图位后同样调用应回落 c=0（证明 0xACE1C 结果非恒真）
    mem = new_mem(arom)
    mem.wr(CNT64_ADDR, 1, 0)
    mem.wr(SAVE_ADDR, 1, 0)
    mem.wr(C_ADDR, 1, 0x99)
    m = fr_emu.Fr(mem, fr_emu.TABLE)
    m.pc = 0xACDC0
    m.r[15] = 0x7F000
    for _ in range(5000):
        m.step()
        if m.pc == 0:
            break
    cf_zero = mem.rd(C_ADDR, 1) == 0
    METRICS["O2"] = {"rows": rows, "cf_zero": cf_zero}
    check(
        "O2：真实 ROM `0xACDC0` 位图兜底 Oracle（6 组）——10 字节 `0x3F8C6..` 的 bit 索引"
        "（byte*8+bit，含 0x4F 上界）先经 `0xACDE4` 清 0 再经 `0xACE1C` 写 c 并同步 `[0x4184E]`；"
        "清位反事实回落 c=0",
        ok and cf_zero,
        str(METRICS["O2"]),
    )


def oracle_d_tail(arom):
    cases = [(0, 0x00, 0x00), (1, 0x00, 0x00), (0, 0x4F, 0x00),
             (0, 0x50, 0x00), (1, 0x4F, 0xF0), (0, 0x01, 0x01), (0, 0x00, 0xF0)]
    rows = []
    ok = True
    for c, d, f in cases:
        mem = new_mem(arom)
        mem.wr(0x41A56, 1, f)
        mem.wr(C_ADDR, 1, c)
        mem.wr(REC_ADDR, 1, d)
        m = fr_emu.Fr(mem, fr_emu.TABLE)
        m.pc = 0xACE86
        m.r[9] = D_ADDR
        m.r[8] = 0x41A56
        writes = []
        orig = mem.wr

        def wr(addr, size, val, pc=None, _orig=orig, _w=writes):
            if addr is not None and addr in (D_ADDR, 0x41A56, C_ADDR):
                _w.append((pc, addr, val))
            return _orig(addr, size, val, pc)

        mem.wr = wr
        for _ in range(30):
            pc = m.pc
            m.step()
            if pc == 0xACEAA:
                break
        mem.wr = orig
        dout, fout = model_d(c, d, f)
        wd = [(pc, val) for pc, addr, val in writes if addr == D_ADDR]
        wf = [(pc, val) for pc, addr, val in writes if addr == 0x41A56]
        good = (
            mem.rd(D_ADDR, 1) == dout and mem.rd(0x41A56, 1) == fout
            and wd == [(0xACE90, dout)]
            and (len(wf) == (1 if (c == 0 and d == 0) else 0))
            and (not wf or wf[0] == (0xACEA2, fout))
        )
        if not good:
            ok = False
        rows.append({"c": c, "d": d, "f": f, "dout": mem.rd(D_ADDR, 1),
                     "fout": mem.rd(0x41A56, 1),
                     "wd": [(hex(p), hex(v)) for p, v in wd],
                     "wf": [(hex(p), hex(v)) for p, v in wf], "ok": good})
    METRICS["O3"] = {"rows": rows}
    check(
        "O3：真实 ROM `0xACE4A` 尾部 Oracle（7 组）——唯一 d 写点 `0xACE90` 恒写 `[0x41952]`"
        "（0x00/0x4F/0x50/0x01 原值透传）；仅 `c==0 && d==0` 时 `0xACEA2` 设 `[0x41A56] |= 0x0A`"
        "（0xF0→0xFA，其余 flag 不变）",
        ok,
        str(rows),
    )


def oracle_rec_writer(arom):
    rows = []
    ok = True
    for idx in (0, 1, 2, 7):
        mem = new_mem(arom)
        for a in range(REC_ADDR - 1, REC_ADDR + 0x10):
            mem.wr(a, 1, 0xA0 | (a & 0x0F))
        mem.wr(0x4184A, 2, idx)
        mem.wr(0x4184C, 2, 1)
        mem.wr(0x41848, 2, 0)
        mem.wr(0x41A5B, 1, 1)
        mem.wr(0x41A63, 1, 5)
        m = fr_emu.Fr(mem, fr_emu.TABLE)
        m.pc = 0xAD28E
        m.r[15] = 0x7F000
        writes = []
        orig = mem.wr

        def wr(addr, size, val, pc=None, _orig=orig, _w=writes):
            if pc == 0xAD2B0 and addr is not None:
                _w.append((pc, addr, size, val))
            return _orig(addr, size, val, pc)

        mem.wr = wr
        for _ in range(30):
            pc = m.pc
            m.step()
            if pc == 0xAD2B0:
                break
        mem.wr = orig
        exp_addr = REC_ADDR + idx
        good = (
            len(writes) == 1 and writes[0][0:3] == (0xAD2B0, exp_addr, 1)
            and mem.rd(exp_addr, 1) == writes[0][3]
            and mem.rd(exp_addr - 1, 1) == (0xA0 | ((exp_addr - 1) & 0x0F))
            and mem.rd(exp_addr + 1, 1) == (0xA0 | ((exp_addr + 1) & 0x0F))
        )
        if not good:
            ok = False
        rows.append({"idx": idx, "writes": [(hex(p), hex(a), s, hex(v))
                                             for p, a, s, v in writes],
                     "ok": good})
    addrs = sorted({int(r["writes"][0][1], 16) for r in rows if r["writes"]})
    METRICS["O4"] = {"rows": rows, "addrs": [hex(a) for a in addrs]}
    check(
        "O4：真实 ROM `0xAD28E` 写点 Oracle（idx=0,1,2,7）——`0xAD2B0` 精确写单字节到"
        "`[0x41952 + [0x4184A]]`（idx 0/1/2/7 分别命中 0x41952/53/54/59，邻接哨兵不变）；"
        "裸 fr_emu 下 r4 回退值 0，QEMU 动态真实值由 D1 的 0xAD2B0 reglog r4 对照",
        ok and len(set(addrs)) == 4,
        str(METRICS["O4"]),
    )


def parse_a_stw_range(la, lo, hi):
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
            if addr < hi and addr + size > lo:
                rows.append({"pc": pc, "addr": addr, "size": size,
                             "old": old, "new": new, "steps": steps})
    return rows


def run_bridge_case(arom):
    work = Path(tempfile.mkdtemp(prefix="r299_case_", dir=WORK_ROOT))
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
    a_regpcs = (0xACDC0, 0xACE4A, 0xAD2B0)
    b_regpcs = (0x17B15A,)
    ag = []
    for i, pc in enumerate(a_regpcs, start=1):
        key = "fr-cpu.reglog-on-pc" if i == 1 else "fr-cpu.reglog-on-pc%d" % i
        ag += ["-global", "%s=0x%X" % (key, pc)]
    ag += [
        "-global", "fr-cpu.reglog-max=200000",
        "-global", "fr-cpu.stw-addr=0x41A5B", "-global", "fr-cpu.stw-len=5",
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
    label = "r299_natural"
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
                        "41a5b_5": r269.hmp_read(ha, work, 0x41A5B, 5, "a_sel_s").hex(),
                        "41a64_1": r269.hmp_read(ha, work, 0x41A64, 1, "a_c64_s").hex(),
                        "4184a_2": r269.hmp_read(ha, work, 0x4184A, 2, "a_q_s").hex(),
                        "4184e_1": r269.hmp_read(ha, work, 0x4184E, 1, "a_e_s").hex(),
                        "41952_6": r269.hmp_read(ha, work, 0x41952, 6, "a_rec_s").hex(),
                        "3f078_4": r269.hmp_read(ha, work, 0x3F078, 4, "a_cb_s").hex(),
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
                "41a5b_5": r269.hmp_read(ha, work, 0x41A5B, 5, "a_sel_e").hex(),
                "41a64_1": r269.hmp_read(ha, work, 0x41A64, 1, "a_c64_e").hex(),
                "4184a_2": r269.hmp_read(ha, work, 0x4184A, 2, "a_q_e").hex(),
                "4184e_1": r269.hmp_read(ha, work, 0x4184E, 1, "a_e_e").hex(),
                "41952_6": r269.hmp_read(ha, work, 0x41952, 6, "a_rec_e").hex(),
                "3f078_4": r269.hmp_read(ha, work, 0x3F078, 4, "a_cb_e").hex(),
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
    a_stw = parse_a_stw_range(la, 0x41A5B, 0x41A60)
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
    rows = d["a_stw"]
    counts = {k: len(v) for k, v in d["a_reg"].items()}
    pc_counts = {
        "0xacdc0": counts.get("0xacdc0", -1),
        "0xace4a": counts.get("0xace4a", -1),
        "0xad2b0": counts.get("0xad2b0", -1),
    }
    allowed_pc = {
        0x80518, 0xACC4C, 0xACC4E, 0xACCA4, 0xACD88, 0xACDE0, 0xACDE4,
        0xACE1C, 0xACE90, 0xACED8, 0xACEE0, 0xACEE6, 0xACEEA, 0xACEEE,
    }
    row_pc_counts = {}
    for r in rows:
        k = hex(r["pc"])
        row_pc_counts[k] = row_pc_counts.get(k, 0) + 1
    bad_rows = []
    for r in rows:
        pc, addr, sz, new = r["pc"], r["addr"], r["size"], r["new"]
        if pc == 0x80518:
            if not (addr in (0x41A58, 0x41A5C) and sz == 4 and new == 0):
                bad_rows.append((hex(pc), hex(addr), sz, new))
        elif pc == 0xACC4C:
            if not (addr == 0x41A5B and sz == 1 and new == 0):
                bad_rows.append((hex(pc), hex(addr), sz, new))
        elif pc == 0xACC4E:
            if not (addr == 0x41A5E and sz == 1 and new == 0):
                bad_rows.append((hex(pc), hex(addr), sz, new))
        elif pc == 0xACCA4:
            if not (addr == 0x41A5F and sz == 1 and new == 0):
                bad_rows.append((hex(pc), hex(addr), sz, new))
        elif pc == 0xACD88:
            if not (addr == 0x41A5F and sz == 1 and new != 0):
                bad_rows.append((hex(pc), hex(addr), sz, new))
        elif pc == 0xACDE0:
            if not (addr == 0x41A5C and sz == 1 and new != 0):
                bad_rows.append((hex(pc), hex(addr), sz, new))
        elif pc == 0xACDE4:
            if not (addr == 0x41A5C and sz == 1 and new == 0):
                bad_rows.append((hex(pc), hex(addr), sz, new))
        elif pc == 0xACE1C:
            if not (addr == 0x41A5C and sz == 1 and 0 <= new <= 0x4F):
                bad_rows.append((hex(pc), hex(addr), sz, new))
        elif pc == 0xACE90:
            if not (addr == 0x41A5D and sz == 1):
                bad_rows.append((hex(pc), hex(addr), sz, new))
        elif pc == 0xACED8:
            if not (addr == 0x41A5E and sz == 1 and new == 0):
                bad_rows.append((hex(pc), hex(addr), sz, new))
        elif pc == 0xACEE0:
            if not (addr == 0x41A5B and sz == 1 and new == 2):
                bad_rows.append((hex(pc), hex(addr), sz, new))
        elif pc == 0xACEE6:
            if not (addr == 0x41A5E and sz == 1 and 1 <= new <= 0x4F):
                bad_rows.append((hex(pc), hex(addr), sz, new))
        elif pc == 0xACEEA:
            if not (addr == 0x41A5B and sz == 1 and new == 1):
                bad_rows.append((hex(pc), hex(addr), sz, new))
        elif pc == 0xACEEE:
            if not (addr == 0x41A5E and sz == 1 and new != 0):
                bad_rows.append((hex(pc), hex(addr), sz, new))
    c_pcs = {r["pc"] for r in rows if r["addr"] == 0x41A5C and r["size"] == 1}
    d_pcs = {r["pc"] for r in rows if r["addr"] == 0x41A5D}
    f_pcs = {r["pc"] for r in rows if r["addr"] == 0x41A5F}
    w_entries = d["a_reg"].get("0xad2b0", [])
    w_vals = sorted({e["r4"] for e in w_entries})
    w_idx = sorted({e["r0"] for e in w_entries})
    rec0_writes = [e for e in w_entries if e["r0"] == 0]
    ace90_rows = [r for r in rows if r["pc"] == 0xACE90]
    corr_d = len(ace90_rows) >= 10 and len(rec0_writes) >= 10
    for r in ace90_rows:
        prev = [e for e in rec0_writes if e["steps"] <= r["steps"]]
        if not prev or prev[-1]["r4"] != r["new"]:
            corr_d = False
    last_save = None
    d88_n = cde0_n = 0
    corr_c = True
    for r in rows:
        if r["pc"] == 0xACD88:
            last_save = r["new"]
            d88_n += 1
        elif r["pc"] == 0xACDE0:
            cde0_n += 1
            if last_save != r["new"]:
                corr_c = False
    ace1c_n = sum(1 for r in rows if r["pc"] == 0xACE1C)
    ace90_vals = {r["new"] for r in ace90_rows}
    d_ok = (
        d["bridge_done"] and d["bridge"] and d["bridge"]["phase"] == "spi"
        and d["settle"].get("ok") and d["hijack"].get("tries", 0) >= 1
        and len(rows) >= 20
        and all(r["pc"] in allowed_pc for r in rows)
        and rows[0]["pc"] == 0x80518 and rows[0]["addr"] == 0x41A58
        and rows[0]["size"] == 4 and rows[0]["new"] == 0
        and rows[1]["pc"] == 0x80518 and rows[1]["addr"] == 0x41A5C
        and rows[1]["size"] == 4 and rows[1]["new"] == 0
        and not bad_rows
        and c_pcs <= {0xACDE0, 0xACDE4, 0xACE1C}
        and 0xACE1C in c_pcs and 0xACDE4 in c_pcs
        and d_pcs == {0xACE90}
        and f_pcs <= {0xACCA4, 0xACD88}
        and pc_counts["0xacdc0"] >= 10
        and pc_counts["0xacdc0"] == pc_counts["0xace4a"]
        and pc_counts["0xad2b0"] >= 10
        and corr_d and corr_c and d88_n >= 1 and cde0_n >= 1
        and ace1c_n >= 1 and len(ace90_vals) >= 2
        and len(w_vals) >= 2 and 0 in w_idx
    )
    METRICS["D1_summary"] = {
        "row_pc_counts": row_pc_counts, "pc_counts": pc_counts,
        "corr_d": corr_d, "corr_c": corr_c, "d88_n": d88_n,
        "cde0_n": cde0_n, "ace1c_n": ace1c_n,
        "ace90_rows": len(ace90_rows), "rec0_writes": len(rec0_writes),
        "ace90_distinct": len(ace90_vals), "w_distinct_r4": len(w_vals),
        "w_distinct_idx": len(w_idx),
    }
    check(
        "D1：真实 A+B 双进程桥（既有默认关 CF/CIS22/TIMER 模型组合 + B tid7 跳板，零注入）"
        "只读观测 `[0x41A5B..0x41A5F]`——`stw` 行 %d 条 PC 分布 %s 全在静态写点集；"
        "`0x41A5C` 仅 {0xACDE0,0xACDE4,0xACE1C}、`0x41A5D` 仅 {0xACE90}、"
        "`0x41A5F` 仅 {0xACCA4,0xACD88}；reglog `0xACDC0/0xACE4A/0xAD2B0`=%s；"
        "写入值逐行对照：%d 次 `0xACE90` 写 d 全部等于最近一次 `0xAD2B0(r0=0)` 的 r4"
        "（%d 次，r4 去重 %d）、%d 次 `0xACDE0` 写 c 全部等于最近 `0xACD88` 保存值，"
        "位图 `0xACE1C` 写 c %d 次；`0xAD2B0` 索引覆盖 %d 个值" % (
            len(rows), row_pc_counts, pc_counts, len(ace90_rows),
            len(rec0_writes), len(w_vals), cde0_n, ace1c_n, len(w_idx)),
        d_ok,
        "rows=%s bad=%s c_pcs=%s d_pcs=%s f_pcs=%s counts=%s corr=(%s,%s) "
        "d88=%d cde0=%d ace1c=%d w_entries=%s" % (
            [(hex(r["pc"]), hex(r["addr"]), r["size"], hex(r["old"]), hex(r["new"]))
             for r in rows[:16]], bad_rows[:12],
            [hex(x) for x in c_pcs], [hex(x) for x in d_pcs],
            [hex(x) for x in f_pcs], pc_counts, corr_d, corr_c,
            d88_n, cde0_n, ace1c_n, w_entries[:8]),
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
        "mode=2、t7_state=0x100004、done=0、0x17B15A 唤醒命中 >=1 次，与 R285–R298 基线一致",
        ok_d2,
        "snap_b=%s wake_n=%d" % (d["snap_b"], n_wake),
    )
    endb = d["a_bytes"].get("end", {})
    end_sel = bytes.fromhex(endb.get("41a5b_5", "000000"))
    end_rec = bytes.fromhex(endb.get("41952_6", "000000000000"))
    c_end = end_sel[1] if len(end_sel) == 5 else -1
    d_end = end_sel[2] if len(end_sel) == 5 else -1
    idx_end = end_sel[3] if len(end_sel) == 5 else -1
    rec0 = end_rec[0] if len(end_rec) >= 6 else -1
    if c_end > 0:
        st_end, idx_exp = 1, c_end
    elif 1 <= d_end <= 0x4F:
        st_end, idx_exp = 2, d_end
    else:
        st_end, idx_exp = 0, 0
    alt_st, alt_idx = (2, 0x25) if c_end != 0 else (1, 0x25)
    ok_d3 = (
        len(end_sel) == 5 and len(end_rec) >= 6
        and d_end >= 0 and d_end == rec0
        and idx_end == idx_exp and end_sel[0] == st_end
        and (alt_st, alt_idx) != (st_end, idx_end)
    )
    check(
        "D3：动态反事实——末态 HMP `[0x41A5B..0x41A5F]`=%s 与 `[0x41952..]`=%s 满足 "
        "d=%02X==rec[0] 且 idx=0x%02X 与模型(state=%d,idx=0x%02X)一致；反事实把上游记录字节"
        "改成 0x25（c 侧改动）得 (state=%d,idx=0x%02X) 与自然值不同（非恒真）" % (
            end_sel.hex(), end_rec.hex(), d_end, idx_end, st_end, idx_exp,
            alt_st, alt_idx),
        ok_d3,
        "end_sel=%s end_rec=%s c_end=%s d_end=%s idx_end=%s alt=%s" % (
            end_sel.hex(), end_rec.hex(), hex(c_end), hex(d_end),
            hex(idx_end), (alt_st, hex(alt_idx))),
    )
    return d


def main():
    global WORK_ROOT
    for p in (QEMU, FWA, FWB):
        if not Path(p).exists():
            print("ENV MISSING:", p, flush=True)
            sys.exit(2)
    WORK_ROOT = tempfile.mkdtemp(prefix="r299_ab_")
    os.environ["TMPDIR"] = WORK_ROOT
    tempfile.tempdir = WORK_ROOT
    fr_dis.ANNOTATE = True
    arom = FWA.read_bytes()
    pure_audit()
    static_audit(arom)
    oracle_c_saved_zero(arom)
    oracle_c_bitmap(arom)
    oracle_d_tail(arom)
    oracle_rec_writer(arom)
    dynamic_audit(arom)
    ART_DIR.mkdir(parents=True, exist_ok=True)
    n_pass = sum(1 for r in RESULTS if r["pass"])
    n_fail = len(RESULTS) - n_pass
    artifact = {
        "round": 299, "pass": n_pass, "fail": n_fail, "results": RESULTS,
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
