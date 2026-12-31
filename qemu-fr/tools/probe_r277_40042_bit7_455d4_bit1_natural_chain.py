#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r277_40042_bit7_455d4_bit1_natural_chain.py — Round 277（P1 §1）

承接 R276「`[0x40042]` bit7 与 `[0x455D4]` bit1 如何自然置位」两个未决点，
本轮以纯只读静态审计 + 零桩真实 ROM Oracle + 真实 A+B 桥只读观测闭合：

1. `[0x40042]`（全 ROM 直接引用 36 条）bit7 置位点仅 2 处：
   - `0x82C96 borh #8,r0`（函数 `0x82C06`）：`0x82C82` 测 `[0x40010]` bit6=1 且
     `[0x455CC]>>6==1` 时置 bit7，并清 `[0x455D0]` bit7；
   - `0x82E02 borh #8,r0`（函数 `0x82DC0` 尾部）：`[0x455CC]>>6==1` 且
     `[0x3F413]` bit7=0、bit3=0 时置 bit7（hi==2 时置 bit6 需 bit6/bit2=0）。
   bit7 清除点 4 处：`0x83D28`（`[0x455ED]` bit2=1）、`0x84964`（`[0x3F7B6]`
   bit5=0）、`0x867EA`（`[0x455CC]>>6==1`）、`0x86DC2`（`[0x455C1]>=2`）；
   `0x8286A` 位于 `0x8285E btsth #8,r9; 0x82860 bne` 之后，仅 bit7=0 进入，
   对 bit7 为自门控空操作；无 full-byte 写者。
2. `[0x455D4]` bit1（18 条直接引用）由 3 个指针写者函数完成：
   - `0x82F2E` 头部 `0x82F54/0x82F58`：直接按 `[0x3F7B6]` bit5 置/清 bit1；
   - `0x83002` 的 `0x830CE/0x830D2`：`[0x455CE]>8` 时按 `[0x3F7B6]` bit5 置/清；
   - `0x84900` 的 `0x84976` 清 bit1，`0x84CE6`（`[0x3F7B6]` bit5=1、
     `[0x40042]` bit1=0、`[0x455C6]>0x20`）与 `0x84E6E`（`[0x455D0]` bit7=1）
     置 bit1；6 个 full-store 站点均以 `0xF3` 掩码保留 bit1（仅改 bits2/3）。
3. 9 组零桩真实 ROM Oracle（`0x82C82/0x82DEE/0x83D00/0x8492E/0x830BC/
   0x84CC8/0x84E60/0x867E0/0x86DB8`）与纯函数模型 0 失配。
4. 3 次真实 A+B 双进程桥只读观测（C1 观测 bit7 置位点 + `0x84964` 清位；
   C2 观测其余 3 个 bit7 清位入口；C3 观测 `[0x455D4]` bit1 写入与全部 PC）：
   不写 RAM/flag/IRQ/帧，沿用 R274–R276 默认关模型配置、外部 CF 镜像、
   `D300_CF_CIS22=1`、纯透传 `SpiDuplexBridge` 与 B tid7 纯函数入口跳板（显式替身）。

边界：零 C/H 改动、零新增环境变量；只读观测不宣称自然双固件联动打通。P1 §1 仍 `[OPEN]`。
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

NAME = "r277_40042_bit7_455d4_bit1_natural_chain"
ART_DIR = REPO / "results" / "analysis" / "artifacts" / NAME
ART_JSON = ART_DIR / (NAME + ".json")

NOTES: list = []
RESULTS: list = []
METRICS: dict = {}
WORK_ROOT = ""

ALLOWED_455D4_PCS = {
    0x82F46, 0x82F4A, 0x82F54, 0x82F58, 0x82F62, 0x82F82,
    0x83062, 0x83066, 0x830CE, 0x830D2, 0x830E4, 0x8312E, 0x8317C,
    0x8492C, 0x84976, 0x84A54, 0x84B16, 0x84B96, 0x84BCA,
    0x84CA8, 0x84CE6, 0x84D3C, 0x84DAC, 0x84DEA, 0x84E40, 0x84E6E, 0x84E8A,
}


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


def ins_map_all(rom):
    out = {}
    for line in fr_dis.disasm(rom, 0, len(rom) - 16, A_BASE):
        parts = line.split(None, 2)
        if len(parts) < 3:
            continue
        try:
            pc = int(parts[0], 16)
        except ValueError:
            continue
        body = " ".join(parts[2].lower().split()).split(";")[0].strip()
        out[pc] = body
    return out


def has(d, pc, *needles):
    line = " ".join(d.get(pc, "").lower().split())
    return bool(line) and all(" ".join(n.lower().split()) in line for n in needles)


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


WRITES_DEST = ("ldi", "mov", "add", "add2", "sub", "sub2", "and", "or", "xor",
               "lsl", "lsl2", "lsr", "lsr2", "asr", "asr2", "extsb", "extub",
               "ld", "ldub", "lduh", "ldm0", "ldm1")
RMW_OPS = ("borl", "bandl", "borh", "bandh", "beorl", "beorh")


def _writes_reg(body, reg):
    parts = body.split(None, 1)
    if not parts:
        return False
    mn = parts[0].split(":")[0]
    ops = parts[1] if len(parts) > 1 else ""
    if mn in ("ldm0", "ldm1"):
        return re.search(r"(?<![a-z0-9])%s(?![a-z0-9])" % re.escape(reg), ops) is not None
    if mn in WRITES_DEST:
        toks = [t.strip() for t in ops.split(",")]
        if toks and toks[-1] == reg:
            return True
    return False


def scan_ptr_defuse(imap, ptr):
    refs = []
    for pc in sorted(imap):
        b = imap[pc]
        m = re.match(r"ldi(?::\d+)? #0x%x, (r\d+)$" % ptr, b)
        if not m:
            continue
        reg = m.group(1)
        found = []
        p = pc + 2
        stop = None
        while p < pc + 0x800:
            if p not in imap:
                p += 2
                continue
            ins = imap[p]
            mn = ins.split(None, 1)[0].split(":")[0]
            if p != pc and _writes_reg(ins, reg):
                stop = (p, ins)
                break
            if mn in RMW_OPS and ins.endswith(", " + reg):
                found.append((p, ins))
            if mn in ("stb", "sth", "st") and ins.split(None, 1)[1].startswith(reg + ","):
                found.append((p, ins))
            if mn in ("ret", "ret:d", "leave"):
                stop = (p, ins)
                break
            p += 2
        refs.append({"ref_pc": pc, "reg": reg, "stop": stop, "writes": found})
    return refs


def _imm_hex(body):
    m = re.search(r"#0x([0-9a-f]+)", body)
    return int(m.group(1), 16) if m else None


def bit7_effect(body):
    parts = body.split(None, 1)
    mn = parts[0].split(":")[0]
    if mn == "borh":
        u = _imm_hex(body)
        return "set" if (u is not None and (u & 0x8)) else None
    if mn == "bandh":
        u = _imm_hex(body)
        return "clear" if (u is not None and not (u & 0x8)) else None
    if mn in ("stb", "sth", "st"):
        return "store"
    return None


def bit1_effect(body):
    parts = body.split(None, 1)
    mn = parts[0].split(":")[0]
    if mn == "borl":
        u = _imm_hex(body)
        return "set" if (u is not None and (u & 0x2)) else None
    if mn == "bandl":
        u = _imm_hex(body)
        return "clear" if (u is not None and not (u & 0x2)) else None
    if mn in ("stb", "sth", "st"):
        return "store"
    return None


# ---------------------------------------------------------------------------
# 纯函数边界
# ---------------------------------------------------------------------------
def model_82c82(v10, cc, init42, initd0):
    """0x82C82..0x82CD0：[0x40010] bit6 门 + [0x455CC]>>6 分派。"""
    o42 = init42 & 0xFF
    od0 = initd0 & 0xFF
    if (v10 & 0x40):
        hi = (cc & 0xFF) >> 6
        if hi == 1:
            o42 |= 0x80
            od0 &= 0x7F
        elif hi == 2:
            o42 |= 0x40
            od0 &= 0xBF
    return o42, od0


def model_82dee(cc, f3, init42):
    """0x82DEE..0x82E20：尾部 bit7/bit6 置位门。"""
    o = init42 & 0xFF
    hi = (cc & 0xFF) >> 6
    f3 &= 0xFF
    if hi == 1 and (f3 & 0x88) == 0:
        o |= 0x80
    elif hi == 2 and (f3 & 0x44) == 0:
        o |= 0x40
    return o


def model_83d00(ed, m):
    out = dict(m)
    if ed & 0x04:
        out[0x40042] = (out[0x40042] & 0x7D) & 0xFF
        out[0x3F413] = out[0x3F413] & 0x7F
        out[0x45573] = out[0x45573] & 0x7F
        out[0x455C1] = 0
        out[0x4558C] = 0
        out[0x4003E] = 5
        out[0x4003F] = 0
    return out


def model_8492e(f7b6, m):
    out = dict(m)
    if (f7b6 & 0x20) == 0:
        out[0x40042] = out[0x40042] & 0x7D
        out[0x3F413] = out[0x3F413] & 0x77
        out[0x45573] = out[0x45573] & 0x7B
        out[0x455C1] = 0
        out[0x4558C] = 0
        out[0x455D4] = out[0x455D4] & 0xFD
    return out


def model_830bc(vce, f7b6, initd4):
    v = vce & 0xFF
    o = initd4 & 0xFF
    if v > 8:
        if f7b6 & 0x20:
            o |= 0x02
        else:
            o &= 0xFD
    return o


def model_84cc8(f7b6, b42, cnt, initd4):
    o = initd4 & 0xFF
    c = cnt & 0xFF
    b42 &= 0xFF
    f7b6 &= 0xFF
    if (f7b6 & 0x20) and not (b42 & 0x02):
        if c > 0x20:
            o |= 0x02
            c = 0
        else:
            c = (c + 1) & 0xFF
    else:
        c = 0
    return o, c


def model_84e60(d0, initd4, initd5):
    o = initd4 & 0xFF
    d5 = initd5 & 0xFF
    if d0 & 0x80:
        d5 &= 0xFD
        o |= 0x02
    return o, d5


def model_867e0(cc, init42, init413):
    o = init42 & 0xFF
    x = init413 & 0xFF
    hi = (cc & 0xFF) >> 6
    if hi == 1:
        o &= 0x7F
        x |= 0x08
    elif hi == 2:
        o &= 0xBF
        x |= 0x04
    return o, x


def model_86db8(c1, init42, init573):
    o = init42 & 0xFF
    p = init573 & 0xFF
    if (c1 & 0xFF) >= 2:
        o &= 0x7D
        p &= 0x7F
    return o, p


def model_82f2e_bit1(f7b6, initd4):
    o = initd4 & 0xFF
    if f7b6 & 0x20:
        return o | 0x02
    return o & 0xFD


def model_82fe8_bit1(d4, init42):
    o = init42 & 0xFF
    if (d4 & 0x02) and (o & 0x80):
        return o | 0x02
    return o & 0xFD


def gate_83208(init42):
    return bool(init42 & 0x02)


# ---------------------------------------------------------------------------
# 零桩真实 ROM Oracle
# ---------------------------------------------------------------------------
def _memcopy(addr, mem):
    return {a: mem.rd(a, 1) for a in addr}


def oracle_82c82(arom, v10, cc, init42, initd0):
    mem = fr_emu.Mem()
    mem.load_rom(A_BASE, arom)
    mem.wr(0x40010, 1, v10 & 0xFF)
    mem.wr(0x455CC, 1, cc & 0xFF)
    mem.wr(0x40042, 1, init42 & 0xFF)
    mem.wr(0x455D0, 1, initd0 & 0xFF)
    m = fr_emu.Fr(mem, fr_emu.TABLE)
    m.pc = 0x82C82
    m.r[9] = 0x455CC
    m.r[10] = 0x45584
    m.r[15] = 0x60000
    m.dr[1] = 0x00F00000
    m.delay = None
    steps = 0
    stop = None
    while steps < 80:
        if m.pc in (0x82CB6, 0x82CD0):
            stop = m.pc
            break
        m.step()
        steps += 1
    return {"stop": stop, "done": stop is not None, "steps": steps,
            "out42": mem.rd(0x40042, 1), "outd0": mem.rd(0x455D0, 1)}


def oracle_82dee(arom, cc, f3, init42):
    mem = fr_emu.Mem()
    mem.load_rom(A_BASE, arom)
    mem.wr(0x455CC, 1, cc & 0xFF)
    mem.wr(0x3F413, 1, f3 & 0xFF)
    mem.wr(0x40042, 1, init42 & 0xFF)
    m = fr_emu.Fr(mem, fr_emu.TABLE)
    m.pc = 0x82DEE
    m.r[8] = 0x3F413
    m.r[9] = 0x455CC
    m.r[15] = 0x60000
    m.dr[1] = 0x00F00000
    m.delay = None
    steps = 0
    stop = None
    while steps < 80:
        if m.pc in (0x82E04, 0x82E20):
            stop = m.pc
            break
        m.step()
        steps += 1
    return {"stop": stop, "done": stop is not None, "steps": steps,
            "out42": mem.rd(0x40042, 1)}


ADDRO_83D = (0x40042, 0x3F413, 0x45573, 0x455C1, 0x4558C, 0x4003E, 0x4003F)


def oracle_83d00(arom, ed, init_map):
    mem = fr_emu.Mem()
    mem.load_rom(A_BASE, arom)
    mem.wr(0x455ED, 1, ed & 0xFF)
    for a, v in init_map.items():
        mem.wr(a, 1, v & 0xFF)
    m = fr_emu.Fr(mem, fr_emu.TABLE)
    m.pc = 0x83D00
    m.r[8] = 0x40042
    m.r[9] = 0x455EC
    m.r[10] = 0x4003E
    m.r[15] = 0x60000
    m.dr[1] = 0x00F00000
    m.delay = None
    steps = 0
    stop = None
    while steps < 120:
        if m.pc == 0x83D4E:
            stop = m.pc
            break
        m.step()
        steps += 1
    return {"stop": stop, "done": stop is not None, "steps": steps,
            "out": _memcopy(ADDRO_83D, mem)}


ADDRO_849 = (0x40042, 0x3F413, 0x45573, 0x455C1, 0x4558C, 0x455D4)


def oracle_8492e(arom, f7b6, init_map):
    mem = fr_emu.Mem()
    mem.load_rom(A_BASE, arom)
    mem.wr(0x455CC, 1, 0)
    mem.wr(0x3F7B6, 1, f7b6 & 0xFF)
    for a, v in init_map.items():
        mem.wr(a, 1, v & 0xFF)
    m = fr_emu.Fr(mem, fr_emu.TABLE)
    m.pc = 0x8492E
    m.r[6] = 0x45573
    m.r[8] = 0x40042
    m.r[9] = 0x3F7B5
    m.r[10] = 0x455D4
    m.r[15] = 0x60000
    m.dr[1] = 0x00F00000
    m.delay = None
    steps = 0
    stop = None
    while steps < 160:
        if m.pc == 0x84978:
            stop = m.pc
            break
        m.step()
        steps += 1
    return {"stop": stop, "done": stop is not None, "steps": steps,
            "out": _memcopy(ADDRO_849, mem)}


def oracle_830bc(arom, vce, f7b6, initd4):
    mem = fr_emu.Mem()
    mem.load_rom(A_BASE, arom)
    mem.wr(0x455CE, 1, vce & 0xFF)
    mem.wr(0x3F7B6, 1, f7b6 & 0xFF)
    mem.wr(0x455D4, 1, initd4 & 0xFF)
    m = fr_emu.Fr(mem, fr_emu.TABLE)
    m.pc = 0x830BC
    m.r[9] = 0x3F7B5
    m.r[10] = 0x455D4
    m.r[15] = 0x60000
    m.dr[1] = 0x00F00000
    m.delay = None
    steps = 0
    stop = None
    while steps < 80:
        if m.pc == 0x830D6:
            stop = m.pc
            break
        m.step()
        steps += 1
    return {"stop": stop, "done": stop is not None, "steps": steps,
            "outd4": mem.rd(0x455D4, 1)}


def oracle_84cc8(arom, f7b6, b42, cnt, initd4):
    mem = fr_emu.Mem()
    mem.load_rom(A_BASE, arom)
    mem.wr(0x3F7B6, 1, f7b6 & 0xFF)
    mem.wr(0x40042, 1, b42 & 0xFF)
    mem.wr(0x455C6, 1, cnt & 0xFF)
    mem.wr(0x455D4, 1, initd4 & 0xFF)
    m = fr_emu.Fr(mem, fr_emu.TABLE)
    m.pc = 0x84CC8
    m.r[8] = 0x40042
    m.r[9] = 0x3F7B5
    m.r[10] = 0x455D4
    m.r[15] = 0x60000
    m.dr[1] = 0x00F00000
    m.delay = None
    steps = 0
    stop = None
    while steps < 120:
        if m.pc == 0x84D06:
            stop = m.pc
            break
        m.step()
        steps += 1
    return {"stop": stop, "done": stop is not None, "steps": steps,
            "outd4": mem.rd(0x455D4, 1), "outc6": mem.rd(0x455C6, 1)}


def oracle_84e60(arom, d0, initd4, initd5):
    mem = fr_emu.Mem()
    mem.load_rom(A_BASE, arom)
    mem.wr(0x455D0, 1, d0 & 0xFF)
    mem.wr(0x455D4, 1, initd4 & 0xFF)
    mem.wr(0x455D5, 1, initd5 & 0xFF)
    mem.wr(0x455CC, 1, 0)
    m = fr_emu.Fr(mem, fr_emu.TABLE)
    m.pc = 0x84E60
    m.r[10] = 0x455D4
    m.r[15] = 0x60000
    m.dr[1] = 0x00F00000
    m.delay = None
    steps = 0
    stop = None
    while steps < 80:
        if m.pc == 0x84E70:
            stop = m.pc
            break
        m.step()
        steps += 1
    return {"stop": stop, "done": stop is not None, "steps": steps,
            "outd4": mem.rd(0x455D4, 1), "outd5": mem.rd(0x455D5, 1)}


def oracle_867e0(arom, cc, init42, init413):
    mem = fr_emu.Mem()
    mem.load_rom(A_BASE, arom)
    mem.wr(0x455CC, 1, cc & 0xFF)
    mem.wr(0x40042, 1, init42 & 0xFF)
    mem.wr(0x3F413, 1, init413 & 0xFF)
    m = fr_emu.Fr(mem, fr_emu.TABLE)
    m.pc = 0x867E0
    m.r[6] = 0x455CC
    m.r[7] = 0x3F413
    m.r[8] = 0x40042
    m.r[15] = 0x60000
    m.dr[1] = 0x00F00000
    m.delay = None
    steps = 0
    stop = None
    while steps < 80:
        if m.pc == 0x867FA:
            stop = m.pc
            break
        m.step()
        steps += 1
    return {"stop": stop, "done": stop is not None, "steps": steps,
            "out42": mem.rd(0x40042, 1), "out413": mem.rd(0x3F413, 1)}


def oracle_86db8(arom, c1, init42, init573):
    mem = fr_emu.Mem()
    mem.load_rom(A_BASE, arom)
    mem.wr(0x455C1, 1, c1 & 0xFF)
    mem.wr(0x40042, 1, init42 & 0xFF)
    mem.wr(0x45573, 1, init573 & 0xFF)
    m = fr_emu.Fr(mem, fr_emu.TABLE)
    m.pc = 0x86DB8
    m.r[6] = 0x455C1
    m.r[7] = 0x40042
    m.r[10] = 0x45573
    m.r[15] = 0x60000
    m.dr[1] = 0x00F00000
    m.delay = None
    steps = 0
    stop = None
    while steps < 120:
        if m.pc in (0x86DC4, 0x86E18):
            stop = m.pc
            break
        m.step()
        steps += 1
    return {"stop": stop, "done": stop is not None, "steps": steps,
            "out42": mem.rd(0x40042, 1), "out573": mem.rd(0x45573, 1)}


# ---------------------------------------------------------------------------
# 静态与 Oracle 审计
# ---------------------------------------------------------------------------
def static_and_oracle_audit(arom):
    imap = ins_map_all(arom)
    refs42 = scan_immediate_refs(arom, 0x40042)
    refs_d4 = scan_immediate_refs(arom, 0x455D4)
    refs42_ldi = scan_ptr_defuse(imap, 0x40042)
    refs_d4_ldi = scan_ptr_defuse(imap, 0x455D4)

    w42 = []
    for r in refs42_ldi:
        for pc, body in r["writes"]:
            eff = bit7_effect(body)
            if eff:
                w42.append((pc, eff, body))
    set42 = sorted(pc for pc, eff, _ in w42 if eff == "set")
    clr42 = sorted(pc for pc, eff, _ in w42 if eff == "clear")
    sto42 = sorted(pc for pc, eff, _ in w42 if eff == "store")

    gate_anchors = (
        has(imap, 0x82C06, "stm1")
        and has(imap, 0x82C10, "#0x455cc", "r9")
        and has(imap, 0x82C82, "#0x40010", "r0")
        and has(imap, 0x82C86, "btsth", "#0x4", "r0")
        and has(imap, 0x82C8A, "ldub", "r9", "r0")
        and has(imap, 0x82C8C, "lsr", "#0x6")
        and has(imap, 0x82C8E, "cmp", "#0x1")
        and has(imap, 0x82C92, "#0x40042", "r0")
        and has(imap, 0x82C96, "borh", "#0x8", "r0")
        and has(imap, 0x82C98, "#0x455d0", "r0")
        and has(imap, 0x82C9C, "bandh", "#0x7", "r0")
        and has(imap, 0x82CAC, "borh", "#0x4", "r0")
        and has(imap, 0x82CB2, "bandh", "#0xb", "r0")
        and has(imap, 0x82DEE, "ldub", "r9", "r0")
        and has(imap, 0x82DF0, "lsr", "#0x6")
        and has(imap, 0x82DF2, "cmp", "#0x1")
        and has(imap, 0x82DF6, "btsth", "#0x8", "r8")
        and has(imap, 0x82DFA, "btstl", "#0x8", "r8")
        and has(imap, 0x82DFE, "#0x40042", "r0")
        and has(imap, 0x82E02, "borh", "#0x8", "r0")
        and has(imap, 0x82E1C, "borh", "#0x4", "r0")
        and has(imap, 0x8285E, "btsth", "#0x8", "r9")
        and has(imap, 0x82860, "bne")
        and has(imap, 0x8286A, "bandh", "#0x7", "r9")
    )
    a_s1 = (
        len(refs42) == 36
        and set42 == [0x82C96, 0x82E02]
        and clr42 == [0x8286A, 0x83D28, 0x84964, 0x867EA, 0x86DC2]
        and sto42 == []
        and gate_anchors
    )
    METRICS["s1"] = {
        "refs_0x40042_count": len(refs42),
        "ldi_refs_0x40042": len(refs42_ldi),
        "bit7_set_sites": [hex(x) for x in set42],
        "bit7_clear_sites": [hex(x) for x in clr42],
        "bit7_full_store_sites": [hex(x) for x in sto42],
        "bit7_write_instructions": [{"pc": hex(pc), "effect": eff, "body": body}
                                    for pc, eff, body in w42],
        "anchors": gate_anchors,
    }
    check(
        "静态 S1：全 ROM 直接引用 `#0x40042` 共 %d 条；指针 def-use 扫描得 bit7 置位点仅 "
        "`0x82C96/0x82E02`（两处 `borh #8`），bit7 清除点 `0x83D28/0x84964/0x867EA/0x86DC2`"
        "加自门控空操作 `0x8286A`（`0x8285E btsth #8,r9; 0x82860 bne` 仅 bit7=0 进入），"
        "无 full-byte 写者；`0x82C96` 门为 `[0x40010]` bit6=1 且 `[0x455CC]>>6==1`，"
        "`0x82E02` 门为 `[0x455CC]>>6==1` 且 `[0x3F413]` bit7/bit3=0（hi==2 镜像 bit6/bit2）"
        % len(refs42),
        a_s1,
        "refs=%d ldi_refs=%d set=%s clear=%s store=%s anchors=%s" % (
            len(refs42), len(refs42_ldi), [hex(x) for x in set42],
            [hex(x) for x in clr42], [hex(x) for x in sto42], gate_anchors),
    )

    wd4 = []
    for r in refs_d4_ldi:
        for pc, body in r["writes"]:
            eff = bit1_effect(body)
            if eff:
                wd4.append((pc, eff, body))
    setd4 = sorted(pc for pc, eff, _ in wd4 if eff == "set")
    clrd4 = sorted(pc for pc, eff, _ in wd4 if eff == "clear")
    stod4 = sorted(pc for pc, eff, _ in wd4 if eff == "store")
    d4_anchors = (
        has(imap, 0x82F2E, "#0x40042", "r4")
        and has(imap, 0x82F32, "#0x455d4", "r5")
        and has(imap, 0x82F40, "add", "#0x2")
        and has(imap, 0x82F42, "btstl", "#0x2")
        and has(imap, 0x82F46, "borl", "#0x1", "r5")
        and has(imap, 0x82F4A, "bandl", "#0xe", "r5")
        and has(imap, 0x82F4E, "add", "#0x1")
        and has(imap, 0x82F50, "btsth", "#0x2")
        and has(imap, 0x82F54, "borl", "#0x2", "r5")
        and has(imap, 0x82F58, "bandl", "#0xd", "r5")
        and has(imap, 0x82F78, "#0xf3", "r2")
        and has(imap, 0x82F82, "stb", "r5", "r0")
        and has(imap, 0x83004, "#0x455d4", "r10")
        and has(imap, 0x830BC, "#0x455ce", "r12")
        and has(imap, 0x830C0, "ldub", "r12", "r0")
        and has(imap, 0x830C2, "cmp", "#0x8")
        and has(imap, 0x830C4, "ble")
        and has(imap, 0x830CA, "btsth", "#0x2")
        and has(imap, 0x830CE, "borl", "#0x2", "r10")
        and has(imap, 0x830D2, "bandl", "#0xd", "r10")
        and has(imap, 0x83144, "#0xf3", "r3")
        and has(imap, 0x83172, "#0xf3", "r2")
        and has(imap, 0x8317C, "stb", "r10", "r0")
        and has(imap, 0x8490E, "#0x455d4", "r10")
        and has(imap, 0x84922, "mov", "r9", "r0")
        and has(imap, 0x84924, "add", "#0x2")
        and has(imap, 0x8492E, "mov", "r9", "r0")
        and has(imap, 0x84930, "add", "#0x1")
        and has(imap, 0x84932, "btsth", "#0x2")
        and has(imap, 0x84934, "bne")
        and has(imap, 0x84962, "bandl", "#0xd", "r8")
        and has(imap, 0x84964, "bandh", "#0x7", "r8")
        and has(imap, 0x84976, "bandl", "#0xd", "r10")
        and has(imap, 0x84CC8, "mov", "r9", "r0")
        and has(imap, 0x84CCA, "add", "#0x1")
        and has(imap, 0x84CCC, "btsth", "#0x2")
        and has(imap, 0x84CD0, "btstl", "#0x2")
        and has(imap, 0x84CD4, "#0x455c6", "r12")
        and has(imap, 0x84CDC, "cmp", "r1", "r0")
        and has(imap, 0x84CDE, "ble")
        and has(imap, 0x84CE6, "borl", "#0x2", "r10")
        and has(imap, 0x84C9E, "#0xf3", "r1")
        and has(imap, 0x84CA8, "stb", "r10", "r0")
        and has(imap, 0x84D32, "#0xf3", "r1")
        and has(imap, 0x84D3C, "stb", "r10", "r0")
        and has(imap, 0x84E36, "#0xf3", "r1")
        and has(imap, 0x84E40, "stb", "r10", "r0")
        and has(imap, 0x84E60, "#0x455d0", "r0")
        and has(imap, 0x84E64, "btsth", "#0x8", "r0")
        and has(imap, 0x84E6C, "bandl", "#0xd", "r0")
        and has(imap, 0x84E6E, "borl", "#0x2", "r10")
        and has(imap, 0x84E80, "#0xf3", "r1")
        and has(imap, 0x84E8A, "stb", "r10", "r0")
    )
    all_w4_pcs = set(pc for r in refs_d4_ldi for pc, _ in r["writes"])
    a_s2 = (
        len(refs_d4) == 18
        and setd4 == [0x82F54, 0x830CE, 0x84CE6, 0x84E6E]
        and clrd4 == [0x82F58, 0x830D2, 0x84976]
        and stod4 == [0x82F82, 0x8317C, 0x84CA8, 0x84D3C, 0x84E40, 0x84E8A]
        and all_w4_pcs == set(ALLOWED_455D4_PCS)
        and d4_anchors
    )
    METRICS["s2"] = {
        "refs_0x455d4_count": len(refs_d4),
        "ldi_refs_0x455d4": len(refs_d4_ldi),
        "bit1_set_sites": [hex(x) for x in setd4],
        "bit1_clear_sites": [hex(x) for x in clrd4],
        "full_store_sites": [hex(x) for x in stod4],
        "bit1_write_instructions": [{"pc": hex(pc), "effect": "set" if pc in setd4 else
                                     ("clear" if pc in clrd4 else "store"), "body": body}
                                    for pc, eff, body in wd4],
        "anchors": d4_anchors,
    }
    check(
        "静态 S2：全 ROM 直接引用 `#0x455D4` 共 %d 条；指针 def-use 扫描得 bit1 置位点 4 处 "
        "`0x82F54/0x830CE/0x84CE6/0x84E6E`、清位点 3 处 `0x82F58/0x830D2/0x84976`；"
        "full-store 6 处 `0x82F82/0x8317C/0x84CA8/0x84D3C/0x84E40/0x84E8A` 均以 `0xF3` "
        "掩码保留 bit1；`0x82F2E` 头部直接按 `[0x3F7B6]` bit5 置/清 bit1"
        % len(refs_d4),
        a_s2,
        "refs=%d ldi_refs=%d set=%s clear=%s stores=%s anchors=%s" % (
            len(refs_d4), len(refs_d4_ldi), [hex(x) for x in setd4],
            [hex(x) for x in clrd4], [hex(x) for x in stod4], d4_anchors),
    )

    clr_anchors = (
        has(imap, 0x83B7E, "#0x40042", "r8")
        and has(imap, 0x83B82, "#0x455ec", "r9")
        and has(imap, 0x83D00, "mov", "r9", "r0")
        and has(imap, 0x83D02, "add", "#0x1")
        and has(imap, 0x83D04, "btstl", "#0x4", "r0")
        and has(imap, 0x83D26, "bandl", "#0xd", "r8")
        and has(imap, 0x83D28, "bandh", "#0x7", "r8")
        and has(imap, 0x8490A, "#0x3f7b5", "r9")
        and has(imap, 0x8492E, "mov", "r9", "r0")
        and has(imap, 0x84930, "add", "#0x1")
        and has(imap, 0x84932, "btsth", "#0x2", "r0")
        and has(imap, 0x84934, "bne")
        and has(imap, 0x84962, "bandl", "#0xd", "r8")
        and has(imap, 0x84964, "bandh", "#0x7", "r8")
        and has(imap, 0x8673E, "#0x40042", "r8")
        and has(imap, 0x86742, "#0x455cc", "r6")
        and has(imap, 0x867E0, "ldub", "r6", "r0")
        and has(imap, 0x867E2, "lsr", "#0x6")
        and has(imap, 0x867E4, "cmp", "#0x1")
        and has(imap, 0x867E8, "borl", "#0x8", "r7")
        and has(imap, 0x867EA, "bandh", "#0x7", "r8")
        and has(imap, 0x86D96, "#0x455c1", "r6")
        and has(imap, 0x86D9A, "#0x40042", "r7")
        and has(imap, 0x86DA2, "#0x45573", "r10")
        and has(imap, 0x86DB8, "ldub", "r6", "r0")
        and has(imap, 0x86DBA, "cmp", "#0x2")
        and has(imap, 0x86DBC, "blt")
        and has(imap, 0x86DBE, "bandh", "#0x7", "r10")
        and has(imap, 0x86DC0, "bandl", "#0xd", "r7")
        and has(imap, 0x86DC2, "bandh", "#0x7", "r7")
    )
    METRICS["s3"] = {"anchors": clr_anchors}
    check(
        "静态 S3：4 个 bit7 清位点条件均已锚定——`0x83D28` 测 `[0x455ED]` bit2"
        "（`0x83D00 mov r9,r0; add #1; btstl #4`，r9=`0x455EC`）、`0x84964` 测 "
        "`[0x3F7B6]` bit5=0（`0x84932 btsth #2,r0; 0x84934 bne`）、`0x867EA` 测 "
        "`[0x455CC]>>6==1`、`0x86DC2` 测 `[0x455C1]>=2`（`0x86DBA cmp #2; 0x86DBC blt`）；"
        "四者均同时清 `[0x40042]` bit1 与相关状态字节",
        clr_anchors, "anchors=%s" % clr_anchors,
    )

    # O1: 82C82 bit7 setter #1
    o1 = []
    for v10 in (0x00, 0x40, 0xBF, 0xFF):
        for cc in (0x00, 0x40, 0x41, 0x80, 0xC0, 0xFF):
            for init42 in (0x00, 0x40, 0x80, 0xC1):
                for initd0 in (0xFF, 0x00):
                    r = oracle_82c82(arom, v10, cc, init42, initd0)
                    e42, ed0 = model_82c82(v10, cc, init42, initd0)
                    r.update({"v10": v10, "cc": cc, "init42": init42, "initd0": initd0,
                              "expected": [e42, ed0],
                              "pass": bool(r["done"] and r["out42"] == e42
                                           and r["outd0"] == ed0)})
                    o1.append(r)
    METRICS["o1_82c82"] = {"vectors": len(o1),
                           "mismatches": sum(1 for r in o1 if not r["pass"]),
                           "set_bit7_vectors": sum(1 for r in o1 if r["pass"]
                                                   and (r["out42"] & 0x80)
                                                   and not (r["init42"] & 0x80)),
                           "set_bit6_vectors": sum(1 for r in o1 if r["pass"]
                                                   and (r["out42"] & 0x40)
                                                   and not (r["init42"] & 0x40))}
    check(
        "零桩 Oracle O1：真实 ROM `0x82C82→0x82CB6/0x82CD0` 共 %d 组与 `model_82c82` 0 失配——"
        "仅 `[0x40010]` bit6=1 且 `[0x455CC]>>6==1` 置 `[0x40042]` bit7 并清 `[0x455D0]` "
        "bit7；hi==2 置 bit6 并清 `[0x455D0]` bit6；其余路径不改两字节（含已置 bit7/bit6 保留）"
        % len(o1),
        len(o1) > 0 and all(r["pass"] for r in o1),
        "vectors=%d mismatch=%d bit7_set=%d bit6_set=%d" % (
            len(o1), sum(1 for r in o1 if not r["pass"]),
            METRICS["o1_82c82"]["set_bit7_vectors"],
            METRICS["o1_82c82"]["set_bit6_vectors"]),
    )

    # O2: 82DEE bit7 setter #2
    o2 = []
    for cc in (0x00, 0x40, 0x41, 0x80, 0xC0, 0xFF):
        for f3 in (0x00, 0x80, 0x08, 0x88, 0x40, 0x04, 0x44, 0xC0, 0xFF):
            for init42 in (0x00, 0x40, 0x80, 0xC0, 0x01):
                r = oracle_82dee(arom, cc, f3, init42)
                exp = model_82dee(cc, f3, init42)
                r.update({"cc": cc, "f3": f3, "init42": init42, "expected": exp,
                          "pass": bool(r["done"] and r["out42"] == exp)})
                o2.append(r)
    METRICS["o2_82dee"] = {"vectors": len(o2),
                           "mismatches": sum(1 for r in o2 if not r["pass"]),
                           "set_bit7_vectors": sum(1 for r in o2 if r["pass"]
                                                   and (r["out42"] & 0x80)
                                                   and not (r["init42"] & 0x80)),
                           "set_bit6_vectors": sum(1 for r in o2 if r["pass"]
                                                   and (r["out42"] & 0x40)
                                                   and not (r["init42"] & 0x40))}
    check(
        "零桩 Oracle O2：真实 ROM `0x82DEE→0x82E04/0x82E20` 共 %d 组与 `model_82dee` 0 失配——"
        "`[0x455CC]>>6==1` 且 `[0x3F413]` bit7=0、bit3=0 时置 `[0x40042]` bit7；hi==2 且 "
        "bit6=0、bit2=0 时置 bit6；其余不改 `[0x40042]`" % len(o2),
        len(o2) > 0 and all(r["pass"] for r in o2),
        "vectors=%d mismatch=%d bit7_set=%d bit6_set=%d" % (
            len(o2), sum(1 for r in o2 if not r["pass"]),
            METRICS["o2_82dee"]["set_bit7_vectors"],
            METRICS["o2_82dee"]["set_bit6_vectors"]),
    )

    # O3: 83D00 clear gate
    o3 = []
    base3 = {0x40042: 0x83, 0x3F413: 0x80, 0x45573: 0x80,
             0x455C1: 0xAA, 0x4558C: 0x55, 0x4003E: 0x00, 0x4003F: 0xEE}
    for ed in (0x00, 0x01, 0x03, 0x04, 0xFC, 0xFF):
        for m0 in (base3, {**base3, 0x40042: 0x02, 0x3F413: 0x08,
                           0x45573: 0x04, 0x4003E: 0x05, 0x4003F: 0x00}):
            r = oracle_83d00(arom, ed, m0)
            exp = model_83d00(ed, m0)
            r.update({"ed": ed, "init": {hex(k): v for k, v in m0.items()},
                      "expected": {hex(k): v for k, v in exp.items()},
                      "pass": bool(r["done"] and r["out"] == exp)})
            o3.append(r)
    METRICS["o3_83d00"] = {"vectors": len(o3),
                           "mismatches": sum(1 for r in o3 if not r["pass"]),
                           "cleared_vectors": sum(1 for r in o3 if r["pass"]
                                                  and not (r["out"][0x40042] & 0x80)
                                                  and (r["init"][hex(0x40042)] & 0x80))}
    check(
        "零桩 Oracle O3：真实 ROM `0x83D00→0x83D4E` 共 %d 组与 `model_83d00` 0 失配——"
        "仅 `[0x455ED]` bit2=1 时清 `[0x40042]` bit1/bit7、清 `[0x3F413]` bit7、"
        "清 `[0x45573]` bit7，并写 `[0x455C1]=0`、`[0x4558C]=0`、`[0x4003E]=5`、"
        "`[0x4003F]=0`；bit2=0 时所有字节保持" % len(o3),
        len(o3) > 0 and all(r["pass"] for r in o3),
        "vectors=%d mismatch=%d cleared=%d" % (
            len(o3), sum(1 for r in o3 if not r["pass"]),
            METRICS["o3_83d00"]["cleared_vectors"]),
    )

    # O4: 8492E clear gate
    o4 = []
    base4 = {0x40042: 0x83, 0x3F413: 0x88, 0x45573: 0x84,
             0x455C1: 0xAA, 0x4558C: 0x55, 0x455D4: 0x03}
    for f7 in (0x00, 0xDF, 0x20, 0xFF):
        for m0 in (base4, {**base4, 0x40042: 0x02, 0x455D4: 0xFD},
                   {**base4, 0x40042: 0x01, 0x455D4: 0x03}):
            r = oracle_8492e(arom, f7, m0)
            exp = model_8492e(f7, m0)
            r.update({"f7b6": f7, "init": {hex(k): v for k, v in m0.items()},
                      "expected": {hex(k): v for k, v in exp.items()},
                      "pass": bool(r["done"] and r["out"] == exp)})
            o4.append(r)
    METRICS["o4_8492e"] = {"vectors": len(o4),
                           "mismatches": sum(1 for r in o4 if not r["pass"]),
                           "cleared_vectors": sum(1 for r in o4 if r["pass"]
                                                  and not (r["out"][0x40042] & 0x80)
                                                  and (r["init"][hex(0x40042)] & 0x80))}
    check(
        "零桩 Oracle O4：真实 ROM `0x8492E→0x84978` 共 %d 组与 `model_8492e` 0 失配——"
        "仅 `[0x3F7B6]` bit5=0 时清 `[0x40042]` bit1/bit7、清 `[0x3F413]` bit3/bit7、"
        "清 `[0x45573]` bit2/bit7、写 `[0x455C1]=0`/`[0x4558C]=0` 并清 `[0x455D4]` bit1；"
        "bit5=1 时全部保持（`[0x455CC]=0` 避开 84936..84956 的 `int #0x40` 分支）" % len(o4),
        len(o4) > 0 and all(r["pass"] for r in o4),
        "vectors=%d mismatch=%d cleared=%d" % (
            len(o4), sum(1 for r in o4 if not r["pass"]),
            METRICS["o4_8492e"]["cleared_vectors"]),
    )

    # O5: 830BC bit1 writer
    o5 = []
    for vce in (0x00, 0x07, 0x08, 0x09, 0x7F, 0x80, 0xFF):
        for f7 in (0x00, 0x20, 0xDF, 0xFF):
            for initd4 in (0x00, 0x02, 0xFD, 0xFF):
                r = oracle_830bc(arom, vce, f7, initd4)
                exp = model_830bc(vce, f7, initd4)
                r.update({"vce": vce, "f7b6": f7, "initd4": initd4, "expected": exp,
                          "pass": bool(r["done"] and r["outd4"] == exp)})
                o5.append(r)
    METRICS["o5_830bc"] = {"vectors": len(o5),
                           "mismatches": sum(1 for r in o5 if not r["pass"]),
                           "set_vectors": sum(1 for r in o5 if r["pass"]
                                              and (r["outd4"] & 0x02)
                                              and not (r["initd4"] & 0x02)),
                           "clear_vectors": sum(1 for r in o5 if r["pass"]
                                                and not (r["outd4"] & 0x02)
                                                and (r["initd4"] & 0x02))}
    check(
        "零桩 Oracle O5：真实 ROM `0x830BC→0x830D6` 共 %d 组与 `model_830bc` 0 失配——"
        "`[0x455CE] > 8` 时按 `[0x3F7B6]` bit5 置/清 `[0x455D4]` bit1，"
        "`[0x455CE] <= 8` 时 bit1 保持不变" % len(o5),
        len(o5) > 0 and all(r["pass"] for r in o5),
        "vectors=%d mismatch=%d set=%d clear=%d" % (
            len(o5), sum(1 for r in o5 if not r["pass"]),
            METRICS["o5_830bc"]["set_vectors"],
            METRICS["o5_830bc"]["clear_vectors"]),
    )

    # O6: 84CC8 bit1 writer
    o6 = []
    for f7 in (0x00, 0x20, 0xDF, 0xFF):
        for b42 in (0x00, 0x02, 0x03):
            for cnt in (0x00, 0x20, 0x21, 0xFF):
                for initd4 in (0x00, 0x02, 0xFD):
                    r = oracle_84cc8(arom, f7, b42, cnt, initd4)
                    ed4, ec6 = model_84cc8(f7, b42, cnt, initd4)
                    r.update({"f7b6": f7, "b42": b42, "cnt": cnt, "initd4": initd4,
                              "expected": [ed4, ec6],
                              "pass": bool(r["done"] and r["outd4"] == ed4
                                           and r["outc6"] == ec6)})
                    o6.append(r)
    METRICS["o6_84cc8"] = {"vectors": len(o6),
                           "mismatches": sum(1 for r in o6 if not r["pass"]),
                           "set_vectors": sum(1 for r in o6 if r["pass"]
                                              and (r["outd4"] & 0x02)
                                              and not (r["initd4"] & 0x02))}
    check(
        "零桩 Oracle O6：真实 ROM `0x84CC8→0x84D06` 共 %d 组与 `model_84cc8` 0 失配——"
        "仅 `[0x3F7B6]` bit5=1、`[0x40042]` bit1=0 且 `[0x455C6] > 0x20` 时置 "
        "`[0x455D4]` bit1 并把计数器清 0；`[0x455C6] <= 0x20` 时只自增计数器；"
        "bit5=0 或 `[0x40042]` bit1=1 时清计数器且不改 bit1" % len(o6),
        len(o6) > 0 and all(r["pass"] for r in o6),
        "vectors=%d mismatch=%d set=%d" % (
            len(o6), sum(1 for r in o6 if not r["pass"]),
            METRICS["o6_84cc8"]["set_vectors"]),
    )

    # O7: 84E60 bit1 writer
    o7 = []
    for d0 in (0x00, 0x40, 0x80, 0xC0, 0xFF):
        for initd4 in (0x00, 0x02, 0xFD):
            for initd5 in (0x00, 0xFD, 0xFF):
                r = oracle_84e60(arom, d0, initd4, initd5)
                ed4, ed5 = model_84e60(d0, initd4, initd5)
                r.update({"d0": d0, "initd4": initd4, "initd5": initd5,
                          "expected": [ed4, ed5],
                          "pass": bool(r["done"] and r["outd4"] == ed4
                                       and r["outd5"] == ed5)})
                o7.append(r)
    METRICS["o7_84e60"] = {"vectors": len(o7),
                           "mismatches": sum(1 for r in o7 if not r["pass"]),
                           "set_vectors": sum(1 for r in o7 if r["pass"]
                                              and (r["outd4"] & 0x02)
                                              and not (r["initd4"] & 0x02))}
    check(
        "零桩 Oracle O7：真实 ROM `0x84E60→0x84E70` 共 %d 组与 `model_84e60` 0 失配——"
        "仅 `[0x455D0]` bit7=1 时置 `[0x455D4]` bit1 并清 `[0x455D5]` bit1；"
        "bit7=0 时两字节保持" % len(o7),
        len(o7) > 0 and all(r["pass"] for r in o7),
        "vectors=%d mismatch=%d set=%d" % (
            len(o7), sum(1 for r in o7 if not r["pass"]),
            METRICS["o7_84e60"]["set_vectors"]),
    )

    # O8: 867E0 clear gate
    o8 = []
    for cc in (0x00, 0x40, 0x80, 0xC0, 0xFF):
        for init42 in (0x01, 0x83, 0xC3):
            for init413 in (0x00, 0xF0):
                r = oracle_867e0(arom, cc, init42, init413)
                e42, e413 = model_867e0(cc, init42, init413)
                r.update({"cc": cc, "init42": init42, "init413": init413,
                          "expected": [e42, e413],
                          "pass": bool(r["done"] and r["out42"] == e42
                                       and r["out413"] == e413)})
                o8.append(r)
    METRICS["o8_867e0"] = {"vectors": len(o8),
                           "mismatches": sum(1 for r in o8 if not r["pass"]),
                           "clear7_vectors": sum(1 for r in o8 if r["pass"]
                                                 and not (r["out42"] & 0x80)
                                                 and (r["init42"] & 0x80))}
    check(
        "零桩 Oracle O8：真实 ROM `0x867E0→0x867FA` 共 %d 组与 `model_867e0` 0 失配——"
        "`[0x455CC]>>6==1` 时清 `[0x40042]` bit7（并置 `[r7]` bit3，Oracle 置 r7=`0x3F413`），"
        "hi==2 时清 bit6（并置 bit2），其余保持" % len(o8),
        len(o8) > 0 and all(r["pass"] for r in o8),
        "vectors=%d mismatch=%d clear7=%d" % (
            len(o8), sum(1 for r in o8 if not r["pass"]),
            METRICS["o8_867e0"]["clear7_vectors"]),
    )

    # O9: 86DB8 clear gate
    o9 = []
    for c1 in (0x00, 0x01, 0x02, 0x03, 0x80, 0xFF):
        for init42 in (0x02, 0x81, 0x83):
            for init573 in (0x7F, 0x80):
                r = oracle_86db8(arom, c1, init42, init573)
                e42, e573 = model_86db8(c1, init42, init573)
                r.update({"c1": c1, "init42": init42, "init573": init573,
                          "expected": [e42, e573],
                          "pass": bool(r["done"] and r["out42"] == e42
                                       and r["out573"] == e573)})
                o9.append(r)
    METRICS["o9_86db8"] = {"vectors": len(o9),
                           "mismatches": sum(1 for r in o9 if not r["pass"]),
                           "clear_vectors": sum(1 for r in o9 if r["pass"]
                                                and not (r["out42"] & 0x80)
                                                and (r["init42"] & 0x80))}
    check(
        "零桩 Oracle O9：真实 ROM `0x86DB8→0x86DC4/0x86E18` 共 %d 组与 `model_86db8` 0 失配——"
        "仅 `[0x455C1] >= 2` 时清 `[0x40042]` bit1/bit7 并清 `[0x45573]` bit7；"
        "<2 时全部保持" % len(o9),
        len(o9) > 0 and all(r["pass"] for r in o9),
        "vectors=%d mismatch=%d clear=%d" % (
            len(o9), sum(1 for r in o9 if not r["pass"]),
            METRICS["o9_86db8"]["clear_vectors"]),
    )


# ---------------------------------------------------------------------------
# 真实 A+B 双进程桥只读动态（沿用 R276）
# ---------------------------------------------------------------------------
def run_bridge_case(arom, tag, a_regpcs, stw_addr, stw_len, stw_targets):
    work = Path(tempfile.mkdtemp(prefix="r277_case_", dir=WORK_ROOT))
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
    label = "r277_%s" % tag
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
            for k in ("r0", "r4", "r5", "r10", "r12"):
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


def bridge_ok(c):
    return (
        c["bridge_done"] and c["bridge"] and c["bridge"]["phase"] == "spi"
        and c["settle"].get("ok") and c["hijack"].get("tries", 0) >= 1
        and "0d0140b1" in c["miso_frames_hex"]
        and "0e03400000ae" in c["mosi_frames_hex"]
    )


def dynamic_audit(arom):
    met = {}
    # C1: bit7 setters + 0x84964 clear + stw [0x40042]
    c1 = run_bridge_case(arom, "c1_bit7", (0x82C96, 0x82E02, 0x84964),
                         0x40042, 1, (0x40042,))
    ar1 = c1["a_reg"]
    c1_2c96 = len(ar1.get(hex(0x82C96), []))
    c1_2e02 = len(ar1.get(hex(0x82E02), []))
    c1_84964 = len(ar1.get(hex(0x84964), []))
    rows1 = c1["a_stw"]
    rows1_84964 = sum(1 for r in rows1 if r["pc"] == 0x84964)
    ok_c1 = (
        bridge_ok(c1)
        and c1_2c96 == 0 and c1_2e02 == 0 and c1_84964 >= 1
        and c1_84964 == rows1_84964
        and bool(rows1)
        and all((r["old"] & 0x80) == 0 and (r["new"] & 0x80) == 0 for r in rows1)
        and all(r["pc"] not in (0x82C96, 0x82E02) for r in rows1)
    )
    check(
        "动态 D1：真实 A+B 桥 C1 中 `[0x40042]` bit7 两个置位点 `0x82C96/0x82E02` 均 0 命中；"
        "清位点 `0x84964` 命中 %d 次且与 `stw [0x40042]` 的 `pc=0x84964` 行数 %d 相等；"
        "`stw [0x40042]` 共 %d 行全部 `old/new` bit7=0（自然 bit7 恒 0），无置位点写行"
        % (c1_84964, rows1_84964, len(rows1)),
        ok_c1,
        "counts={0x82c96:%d,0x82e02:%d,0x84964:%d} stw=%d rows84964=%d pcs=%s" % (
            c1_2c96, c1_2e02, c1_84964, len(rows1), rows1_84964,
            sorted(set(hex(r["pc"]) for r in rows1))),
    )
    met["c1"] = {
        "bridge": c1["bridge"], "settle": c1["settle"], "hijack": c1["hijack"],
        "passive": c1["passive"], "snap_b": c1["snap_b"],
        "a_reg_counts": {k: len(v) for k, v in ar1.items()},
        "a_stw_count": len(rows1),
        "a_stw_pc_summary": sorted(set((hex(r["pc"]), r["old"], r["new"]) for r in rows1)),
        "a_stw": rows1[:600],
        "miso_frames_hex": c1["miso_frames_hex"],
        "mosi_frames_hex": c1["mosi_frames_hex"],
        "b_reg_counts": {k: len(v) for k, v in c1["b_reg"].items()},
        "b_stws": c1["b_stws"],
    }

    # C2: remaining bit7 clear entry sites + stw [0x40042]
    c2 = run_bridge_case(arom, "c2_bit7_clr", (0x867EA, 0x86DC2, 0x83D28),
                         0x40042, 1, (0x40042,))
    ar2 = c2["a_reg"]
    c2_867ea = len(ar2.get(hex(0x867EA), []))
    c2_86dc2 = len(ar2.get(hex(0x86DC2), []))
    c2_83d28 = len(ar2.get(hex(0x83D28), []))
    rows2 = c2["a_stw"]
    ok_c2 = (
        bridge_ok(c2)
        and c2_867ea == 0 and c2_86dc2 == 0 and c2_83d28 == 0
        and bool(rows2)
        and all((r["old"] & 0x80) == 0 and (r["new"] & 0x80) == 0 for r in rows2)
        and any(r["pc"] == 0x84964 for r in rows2)
    )
    check(
        "动态 D2：真实 A+B 桥 C2 中其余 3 个 bit7 清位入口 `0x867EA/0x86DC2/0x83D28` 均 0 "
        "命中（自然路径另有 `0x84964` 清位行）；`stw [0x40042]` 共 %d 行全部 old/new bit7=0"
        % len(rows2),
        ok_c2,
        "counts={0x867ea:%d,0x86dc2:%d,0x83d28:%d} stw=%d pcs84964=%d" % (
            c2_867ea, c2_86dc2, c2_83d28, len(rows2),
            sum(1 for r in rows2 if r["pc"] == 0x84964)),
    )
    met["c2"] = {
        "bridge": c2["bridge"], "settle": c2["settle"], "hijack": c2["hijack"],
        "passive": c2["passive"], "snap_b": c2["snap_b"],
        "a_reg_counts": {k: len(v) for k, v in ar2.items()},
        "a_stw_count": len(rows2),
        "a_stw_pc_summary": sorted(set((hex(r["pc"]), r["old"], r["new"]) for r in rows2)),
        "a_stw": rows2[:600],
        "miso_frames_hex": c2["miso_frames_hex"],
        "mosi_frames_hex": c2["mosi_frames_hex"],
        "b_reg_counts": {k: len(v) for k, v in c2["b_reg"].items()},
        "b_stws": c2["b_stws"],
    }

    # C3: [0x455D4] bit1 writers + stw [0x455D4]
    c3 = run_bridge_case(arom, "c3_bit1", (0x82F54, 0x830CE, 0x84CE6),
                         0x455D4, 1, (0x455D4,))
    ar3 = c3["a_reg"]
    c3_2f54 = len(ar3.get(hex(0x82F54), []))
    c3_30ce = len(ar3.get(hex(0x830CE), []))
    c3_4ce6 = len(ar3.get(hex(0x84CE6), []))
    rows3 = c3["a_stw"]
    set_pcs = {0x82F54, 0x830CE, 0x84CE6, 0x84E6E}
    clr_pcs = {0x82F58, 0x830D2, 0x84976}
    trans_ok = True
    bad_rows = []
    allowed_dyn = ALLOWED_455D4_PCS | {0x80518}
    for r in rows3:
        if r["pc"] not in allowed_dyn:
            trans_ok = False
            bad_rows.append(("pc", r))
            continue
        old_b1 = bool(r["old"] & 0x02)
        new_b1 = bool(r["new"] & 0x02)
        if old_b1 == new_b1:
            continue
        if new_b1 and r["pc"] not in set_pcs:
            trans_ok = False
            bad_rows.append(("set", r))
        if (not new_b1) and r["pc"] not in clr_pcs:
            trans_ok = False
            bad_rows.append(("clr", r))
    n3_2f54 = sum(1 for r in rows3 if r["pc"] == 0x82F54)
    n3_30ce = sum(1 for r in rows3 if r["pc"] == 0x830CE)
    n3_4ce6 = sum(1 for r in rows3 if r["pc"] == 0x84CE6)
    n3_4e6e = sum(1 for r in rows3 if r["pc"] == 0x84E6E)
    n3_84976 = sum(1 for r in rows3 if r["pc"] == 0x84976)
    ok_c3 = (
        bridge_ok(c3)
        and bool(rows3)
        and trans_ok
        and all(r["old"] == 0 and r["new"] == 0 for r in rows3)
        and c3_2f54 == n3_2f54
        and c3_30ce == n3_30ce
        and c3_4ce6 == n3_4ce6
        and any(r["pc"] in clr_pcs for r in rows3)
    )
    check(
        "动态 D3：真实 A+B 桥 C3 中 `stw [0x455D4]` 共 %d 行全部 PC 落在静态写者集合且 "
        "`old=new=0`（自然 `[0x455D4]` bit1/bit0 恒 0）；bit1 置位只由 "
        "`0x82F54/0x830CE/0x84CE6/0x84E6E`、清位只由 `0x82F58/0x830D2/0x84976`；"
        "reglog `0x82F54=%d`（行 %d）、`0x830CE=%d`（行 %d）、`0x84CE6=%d`（行 %d），"
        "`0x84E6E` 行 %d、`0x84976` 清位行 %d"
        % (len(rows3), c3_2f54, n3_2f54, c3_30ce, n3_30ce, c3_4ce6, n3_4ce6,
           n3_4e6e, n3_84976),
        ok_c3,
        "rows=%d trans_ok=%s counts={0x82f54:%d,0x830ce:%d,0x84ce6:%d} "
        "rows={0x82f54:%d,0x830ce:%d,0x84ce6:%d,0x84e6e:%d,0x84976:%d} pcs=%s" % (
            len(rows3), trans_ok, c3_2f54, c3_30ce, c3_4ce6,
            n3_2f54, n3_30ce, n3_4ce6, n3_4e6e, n3_84976,
            sorted(set(hex(r["pc"]) for r in rows3))),
    )
    met["c3"] = {
        "bridge": c3["bridge"], "settle": c3["settle"], "hijack": c3["hijack"],
        "passive": c3["passive"], "snap_b": c3["snap_b"],
        "a_reg_counts": {k: len(v) for k, v in ar3.items()},
        "a_stw_count": len(rows3),
        "a_stw_pc_summary": sorted(set((hex(r["pc"]), r["old"], r["new"]) for r in rows3)),
        "a_stw": rows3[:600],
        "miso_frames_hex": c3["miso_frames_hex"],
        "mosi_frames_hex": c3["mosi_frames_hex"],
        "b_reg_counts": {k: len(v) for k, v in c3["b_reg"].items()},
        "b_stws": c3["b_stws"],
    }
    METRICS["dynamic"] = met

    snaps = []
    for tag, c in (("c1", c1), ("c2", c2), ("c3", c3)):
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
    ok_d4 = all(x["phase"] == "spi" and x["frames_ok"] and x["b44_0"] == 0x40
                and x["mode"] == 2 and x["t7_state"] == "0x100004" and x["wake_n"] >= 1
                for x in snaps)
    check(
        "动态 D4：C1/C2/C3 三次真实 A+B 桥均复现 R273–R276 末态（`phase=spi`、"
        "`0d0140b1`/`0e03400000ae`、B `D44B` 首字节 0x40、`mode=2`、唤醒 `0x17B15A` 且末态 "
        "`STATE_WAITING(0x100004)`）——本轮只读观测未改变自然语义",
        ok_d4, "snaps=%s" % snaps,
    )

    # D5: pure counterfactual chain (non-tautology)
    nat_d4 = model_82f2e_bit1(0x00, 0x00)
    nat42 = model_82c82(0x00, 0x00, 0x01, 0xFF)[0]
    nat_b1 = model_82fe8_bit1(nat_d4, nat42)
    hyp_b7_only = model_82c82(0x40, 0x40, 0x01, 0xFF)[0]
    hyp_b1_b7only = model_82fe8_bit1(nat_d4, hyp_b7_only)
    hyp_d4_only = model_82f2e_bit1(0x20, 0x00)
    hyp_b1_d4only = model_82fe8_bit1(hyp_d4_only, nat42)
    both42 = model_82c82(0x40, 0x40, 0x01, 0xFF)[0]
    both_d4 = model_82f2e_bit1(0x20, 0x00)
    both_b1 = model_82fe8_bit1(both_d4, both42)
    cnt_gate_le = model_84cc8(0x20, 0x00, 0x20, 0x00)
    cnt_gate_gt = model_84cc8(0x20, 0x00, 0x21, 0x00)
    cnt_gate_locked = model_84cc8(0x20, 0x02, 0xFF, 0x00)
    le_anchor = model_83d00(0x00, {0x40042: 0x83, 0x3F413: 0x80, 0x45573: 0x80,
                                   0x455C1: 0xAA, 0x4558C: 0x55, 0x4003E: 0, 0x4003F: 0xEE})
    ed_anchor = model_83d00(0x04, {0x40042: 0x83, 0x3F413: 0x80, 0x45573: 0x80,
                                   0x455C1: 0xAA, 0x4558C: 0x55, 0x4003E: 0, 0x4003F: 0xEE})
    ok_d5 = (
        nat_d4 == 0 and nat42 == 0x01 and nat_b1 == 0x01 and not gate_83208(nat_b1)
        and hyp_b7_only == 0x81 and hyp_b1_b7only == 0x81 and not gate_83208(hyp_b1_b7only)
        and hyp_d4_only == 2 and hyp_b1_d4only == 0x01 and not gate_83208(hyp_b1_d4only)
        and both42 == 0x81 and both_d4 == 2 and both_b1 == 0x83 and gate_83208(both_b1)
        and cnt_gate_le == (0, 0x21) and cnt_gate_gt == (2, 0)
        and cnt_gate_locked == (0, 0)
        and le_anchor[0x40042] == 0x83 and ed_anchor[0x40042] == 0x01
    )
    check(
        "反事实 D5（纯函数，不写真实 RAM）：自然 `[0x3F7B6]` bit5=0、`[0x40010]` bit6=0、"
        "`[0x455CC]=0` 时 `[0x40042]` bit7=0、`[0x455D4]` bit1=0 → 0x82FE8 输出 bit1=0、"
        "`0x83208` 门关；只开 bit7 置位门（`[0x40010]` bit6=1、`[0x455CC]>>6==1`）得 "
        "`[0x40042]=0x81` 但 `[0x455D4]` bit1=0 仍 bit1=0；只开 `[0x3F7B6]` bit5=1 得 "
        "`[0x455D4]` bit1=1 但 bit7=0 仍 bit1=0；两者同时打开才得 `0x83` 并开 `0x83208` 门；"
        "`0x84CC8` 阈值仅 `[0x455C6]>0x20` 且 `[0x40042]` bit1=0 时置 bit1，"
        "`0x83D00` 仅 `[0x455ED]` bit2=1 清 bit7——各门均非恒真",
        ok_d5,
        "nat=%02x/%d/%02x gate=%s b7only=%02x/%02x/%s d4only=%02x/%02x/%s "
        "both=%02x/%d/%02x/%s cnt=%s/%s/%s d3=%02x/%02x" % (
            nat42, nat_d4, nat_b1, gate_83208(nat_b1),
            hyp_b7_only, hyp_b1_b7only, gate_83208(hyp_b1_b7only),
            hyp_d4_only, hyp_b1_d4only, gate_83208(hyp_b1_d4only),
            both42, both_d4, both_b1, gate_83208(both_b1),
            cnt_gate_le, cnt_gate_gt, cnt_gate_locked,
            le_anchor[0x40042], ed_anchor[0x40042]),
    )


def main():
    global WORK_ROOT
    for p in (QEMU, FWA, FWB):
        if not Path(p).exists():
            print("ENV MISSING:", p, flush=True)
            sys.exit(2)
    WORK_ROOT = tempfile.mkdtemp(prefix="r277_ab_")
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
        "round": 277, "pass": n_pass, "fail": n_fail, "results": RESULTS,
        "notes": NOTES[:80], "metrics": METRICS,
    }
    ART_JSON.write_text(json.dumps(artifact, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("\nSUMMARY pass=%d fail=%d artifact=%s" % (n_pass, n_fail, ART_JSON), flush=True)
    sys.exit(0 if n_fail == 0 else 1)


if __name__ == "__main__":
    main()
