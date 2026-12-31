#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r286_0007_bit1_natural_value.py — Round 286（P1 §1）

闭合 `[0x7]` bit1 自然值子缺口：
1. 静态：A ROM 中 `ldi #0x7, rX` 共 303 处；同一基本块内（不跨任何分支/调用/中断/返回）
   只有 3 处把常量 7 当内存地址读：`0xA7554→0xA7556 btstl #0x8`（bit3）、
   `0xA8AD2→0xA8AD6 btstl #0x2`（bit1）、`0xA8B54→0xA8B58 btstl #0x2`（bit1）。
   同块内无任何 `st/sth/stb` 或 `borl/bandl/beorl/...` 以常量 7 为地址写 `[0x7]`。
2. 跨块边界澄清：线性扫描会把 `0x8E982 ldi #0x7,r4` 误配到 `0x8E99E st r4,r0`；
   但 `0x8E97A beq → 0x8E992` 路径的 r4 来自函数入口 `0x8E95C ldi #0x3FF90,r4`，
   `0x8E99E` 写的是 `[0x3FF90]`；带 r4=7 的 `0x8E982` 路径经 `int #0x40` 后
   `0x8E990 bra` 跳走，不进入该块。`0xCCA92 ldi #0x7,r4` 后续在分支后经
   `0xCCAB8 mov r4,r13` 把 7 当 r13 索引基址，属间接访存边界，由动态 `stw [0x7]` 覆盖。
3. 零桩真实 ROM Oracle：三处读点在 [0x7]=0..255 全字节下，bit1/bit3=0 走 beq 目标、
   =1 走 fallthrough，与纯函数 0 失配。
4. 真实 A+B 双进程桥只读动态：`stw [0x7]` 记录全部命中（若为 0 次则证明运行期无写者；
   若命中则只允许 old==new 的恒等回写），并以 HMP `pmemsave` 读 A 侧 0x0..0x1F 末态，
   核对 `[0x7]` 实际值、bit1 与读点分派；同时复核 B 末态与线上应答零回归。
纯只读取证，零 C/H 改动、零新增环境变量、零 RAM/flag/IRQ/协议帧注入。
"""
from __future__ import annotations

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
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402

QEMU = r268.QEMU
FWA = r268.FWA
FWB = r268.FWB
A_BASE = 0x80000
B_TID7_TCB = 0x68000244

ART_DIR = REPO / "results" / "analysis" / "artifacts" / "r286_0007_bit1_natural_value"
ART_JSON = ART_DIR / "r286_0007_bit1_natural_value.json"

NOTES: list = []
RESULTS: list = []
METRICS: dict = {}
WORK_ROOT = ""

WRITES_DEST = ("ldi", "mov", "add", "add2", "sub", "sub2", "and", "or", "xor",
               "lsl", "lsl2", "lsr", "lsr2", "asr", "asr2", "extsb", "extub",
               "ld", "ldub", "lduh", "ldm0", "ldm1")
CTRL = ("bra", "beq", "bne", "bge", "blt", "bgt", "ble", "bhi", "bls",
        "bnc", "bc", "call", "jmp", "ret", "int", "leave")


def check(name, cond, detail=""):
    ok = bool(cond)
    RESULTS.append({"name": name, "pass": ok, "detail": str(detail)})
    print(("PASS " if ok else "FAIL ") + name + ((" | " + str(detail)) if detail else ""), flush=True)
    return ok


def body_map(arom):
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


def scan_same_block_ldi7(imap):
    """扫描 `ldi #0x7,rX` 后同基本块（遇到控制流即停）使用 rX 作地址的访存。"""
    total = 0
    ptr = []
    for pc in sorted(imap):
        b = imap[pc]
        m = re.match(r"ldi(?::\d+)? #0x7, (r\d+)$", b)
        if not m:
            continue
        total += 1
        reg = m.group(1)
        reads, writes, blk_end = [], [], None
        p = pc + 2
        while p < pc + 0x100:
            if p not in imap:
                p += 2
                continue
            ins = imap[p]
            mn = ins.split(None, 1)[0].split(":")[0]
            ops = ins.split(None, 1)[1] if " " in ins else ""
            toks = [t.strip() for t in ops.split(",")] if ops else []
            if mn in CTRL:
                blk_end = (p, ins)
                break
            if mn in ("borl", "bandl", "borh", "bandh", "beorl", "beorh", "btstl", "btsth") \
                    and toks and toks[-1] == reg:
                reads.append((p, ins))
            if mn in ("stb", "sth", "st") and toks and toks[0] == reg:
                writes.append((p, ins))
            if mn in ("ldub", "lduh", "ld") and toks and toks[0] == reg:
                reads.append((p, ins))
            if p != pc and _writes_reg(ins, reg):
                break
            p += 2
        if reads or writes:
            ptr.append({"ldi_pc": pc, "body": b, "reg": reg, "reads": reads,
                        "writes": writes, "block_end": blk_end})
    return total, ptr


# ---------------------------------------------------------------------------
# 纯函数边界
# ---------------------------------------------------------------------------
def beq_reader_model(v, mask, target, fallthrough):
    """btstl #mask 后接 beq（Z=1 跳 target）：bit=0 跳 target，bit=1 走 fallthrough。"""
    return target if ((v & 0xFF) & mask) == 0 else fallthrough


def bne_reader_model(v, mask, target, fallthrough):
    """btstl #mask 后接 bne（Z=0 跳 target）：bit=1 跳 target，bit=0 走 fallthrough。"""
    return target if ((v & 0xFF) & mask) != 0 else fallthrough


def identity_writer_model(v, hits=0):
    """`st [addr] <- [addr]` 恒等回写：任意次命中都不改变目标字节。"""
    for _ in range(hits):
        v = v & 0xFF
    return v & 0xFF


def provenance_model(initial, writer_hits=0, setter=False):
    v = identity_writer_model(initial, writer_hits)
    if setter:
        v |= 0x02
    return v, bool(v & 0x02)


def reader_a8ad2_model(v):
    return beq_reader_model(v, 0x02, 0xA8B2A, 0xA8ADA)


def reader_a8b54_model(v):
    return beq_reader_model(v, 0x02, 0xA8B76, 0xA8B5C)


def reader_a7554_model(v):
    return bne_reader_model(v, 0x08, 0xA755E, 0xA755C)


# ---------------------------------------------------------------------------
# 零桩真实 ROM Oracle
# ---------------------------------------------------------------------------
def _reader_oracle(arom, start, steps):
    def run(v):
        mem = fr_emu.Mem()
        mem.load_rom(A_BASE, arom)
        # QEMU A 机上 0x0.. 低地址是 RAM；fr_emu 默认 0x0..0xFFF 是 MMIO 桩，
        # 此处把 mmio_end 置 0，让 [0x7] 作为普通低 RAM 字节可读写。
        mem.mmio_end = 0
        mem.wr(0x7, 1, v & 0xFF)
        m = fr_emu.Fr(mem, fr_emu.TABLE)
        m.pc = start
        m.r[15] = 0x7F000
        for _ in range(steps):
            m.step()
        return {"pc": m.pc, "z": m.z, "n": m.n, "mem7": mem.rd(0x7, 1)}
    return run


def scan_dmov7(arom):
    """线性反汇编扫描直接寻址 `dmov* #7`，按 opcode base 区分写/读 [0x7]。"""
    out = []
    for line in fr_dis.disasm(arom, 0, len(arom) - 16, A_BASE):
        parts = line.split()
        if len(parts) < 3 or not parts[2].startswith("dmov"):
            continue
        if not re.search(r"#7$", line.strip()):
            continue
        pc = int(parts[0], 16)
        d = fr_emu.TABLE.decode(arom, pc - A_BASE)
        base = d[1] if d else -1
        role = {
            0x1A00: "r13_to_dir_writer",
            0x1E00: "r13pi_to_dir_writer",
            0x0A00: "dir_to_r13_reader",
            0x0E00: "dir_to_r13pi_reader",
        }.get(base, "unknown")
        out.append({"pc": pc, "body": " ".join(parts[2:]).lower(), "base": base, "role": role})
    return out


# ---------------------------------------------------------------------------
# 静态与零桩 Oracle
# ---------------------------------------------------------------------------
def static_and_oracle_audit(arom):
    imap = body_map(arom)
    total, ptr = scan_same_block_ldi7(imap)
    dmov7 = scan_dmov7(arom)
    dmov_ok = (
        len(dmov7) == 12
        and [x["pc"] for x in dmov7 if x["role"] == "r13_to_dir_writer"] == [0x80116, 0xF812C]
        and [x["pc"] for x in dmov7 if x["role"] == "r13pi_to_dir_writer"] == [0xE69A6, 0xFCF0C]
        and len([x for x in dmov7 if x["role"] == "dir_to_r13_reader"]) == 7
        and len([x for x in dmov7 if x["role"] == "dir_to_r13pi_reader"]) == 1
        and all(x["role"] != "unknown" for x in dmov7)
    )
    boot7_ok = (
        imap.get(0x80112) == "ldi:8 #0x0, r0"
        and imap.get(0x80114) == "mov r0, r13"
        and imap.get(0x80116) == "dmovb #7"
        and imap.get(0xF8128) == "ldi:8 #0x0, r0"
        and imap.get(0xF812A) == "mov r0, r13"
        and imap.get(0xF812C) == "dmovb #7"
    )
    ptr_ok = (
        total == 303
        and len(ptr) == 3
        and ptr[0]["ldi_pc"] == 0xA7554 and ptr[0]["reads"] == [(0xA7556, "btstl #0x8, r4")]
        and not ptr[0]["writes"]
        and ptr[1]["ldi_pc"] == 0xA8AD2 and ptr[1]["reads"] == [(0xA8AD6, "btstl #0x2, r0")]
        and not ptr[1]["writes"]
        and ptr[2]["ldi_pc"] == 0xA8B54 and ptr[2]["reads"] == [(0xA8B58, "btstl #0x2, r0")]
        and not ptr[2]["writes"]
        and dmov_ok and boot7_ok
    )
    METRICS["static_scan"] = {
        "ldi7_total": total, "ptr_uses": ptr,
        "dmov7": dmov7,
        "dmov7_writers": [hex(x["pc"]) for x in dmov7 if "writer" in x["role"]],
        "dmov7_readers": [hex(x["pc"]) for x in dmov7 if "reader" in x["role"]],
        "expected_readers": ["0xA7554/0xA7556 bit3", "0xA8AD2/0xA8AD6 bit1", "0xA8B54/0xA8B58 bit1"],
    }
    check(
        "S1：A ROM 静态写/读面闭合——`ldi #0x7,rX` 303 处中同基本块仅 3 处读 `[0x7]`"
        "（`0xA7554→0xA7556 btstl #0x8` bit3、`0xA8AD2→0xA8AD6`/`0xA8B54→0xA8B58 btstl #0x2` bit1），"
        "无同块直接写/RMW；`dmov* #7` 12 处=4 写（`0x1A00` R13→@7：`0x80116/0xF812C`；"
        "`0x1E00` [R13]→@7：`0xE69A6/0xFCF0C`）+8 读（`0x0A00` @7→R13 7 处、`0x0E00` @7→[R13] 1 处）；"
        "两处启动直写均前接 `ldi #0,r0; mov r0,r13`，写入值恒为 0",
        ptr_ok,
        "total=%d ptr=%s dmov_w=%s dmov_r=%s boot7=%s" % (
            total, [(hex(x["ldi_pc"]), x["reg"], x["reads"], x["writes"]) for x in ptr],
            METRICS["static_scan"]["dmov7_writers"], METRICS["static_scan"]["dmov7_readers"], boot7_ok),
    )

    # 跨块边界澄清 + 读点指令锚点
    an = {
        "8e95c": imap.get(0x8E95C) == "ldi:20 #0x3ff90, r4",
        "8e978": imap.get(0x8E978) == "btstl #0x8, r6",
        "8e97a": imap.get(0x8E97A, "").startswith("beq cc=2, *22"),
        "8e982": imap.get(0x8E982) == "ldi:8 #0x7, r4",
        "8e98c": imap.get(0x8E98C) == "int #0x40",
        "8e990": imap.get(0x8E990, "").startswith("bra cc=0, *54"),
        "8e992": imap.get(0x8E992) == "ldi:8 #0x6, r13",
        "8e996": imap.get(0x8E996) == "ld r4, r1",
        "8e99a": imap.get(0x8E99A) == "ld r4, r0",
        "8e99e": imap.get(0x8E99E) == "st r4, r0",
        "a7554": imap.get(0xA7554) == "ldi:8 #0x7, r4" and imap.get(0xA7556) == "btstl #0x8, r4",
        "a7558": imap.get(0xA7558, "").startswith("bne:d cc=3, *4"),
        "a8ad2": imap.get(0xA8AD2) == "ldi:20 #0x7, r0" and imap.get(0xA8AD6) == "btstl #0x2, r0",
        "a8ad8": imap.get(0xA8AD8, "").startswith("beq cc=2, *80"),
        "a8b54": imap.get(0xA8B54) == "ldi:20 #0x7, r0" and imap.get(0xA8B58) == "btstl #0x2, r0",
        "a8b5a": imap.get(0xA8B5A, "").startswith("beq cc=2, *26"),
        "cca92": imap.get(0xCCA92) == "ldi:8 #0x7, r4",
        "ccab8": imap.get(0xCCAB8) == "mov r4, r13",
    }
    # beq/bne 目标地址按 fr_dis 的 pc+2+rel 口径（R43 实测口径）
    tgt_a8ad2 = 0xA8AD8 + 2 + 80
    tgt_a8b54 = 0xA8B5A + 2 + 26
    tgt_a755e = 0xA7558 + 2 + 4
    ok2 = all(an.values()) and tgt_a8ad2 == 0xA8B2A and tgt_a8b54 == 0xA8B76 and tgt_a755e == 0xA755E
    METRICS["static_anchors"] = {"anchors": an, "targets": {
        "a8ad2_beq": hex(tgt_a8ad2), "a8b54_beq": hex(tgt_a8b54), "a7554_bne": hex(tgt_a755e)}}
    check(
        "S2：读点与分支锚点闭合——`0xA8AD8 beq cc=2,*80→0xA8B2A`、`0xA8B5A beq cc=2,*26→0xA8B76`、"
        "`0xA7558 bne:d cc=3,*4→0xA755E`；`0x8E982` 的 r4=7 路径经 `0x8E98C int #0x40` 后"
        "`0x8E990 bra *54` 跳走，而到达 `0x8E996 ld r4,r1`/`0x8E99E st r4,r0` 的 `0x8E992` 路径"
        "r4 来自 `0x8E95C ldi #0x3FF90,r4`，故 `0x8E99E` 写 `[0x3FF90]` 而非 `[0x7]`；"
        "`0xCCA92` 的 r4=7 在分支后经 `0xCCAB8 mov r4,r13` 用作 r13 索引基址，属动态覆盖边界",
        ok2, "anchors=%s targets=%s" % (an, METRICS["static_anchors"]["targets"]),
    )

    # O1/O2/O3 三读点全 256 字节 Oracle
    bad1, bad2, bad3 = [], [], []
    o1f = _reader_oracle(arom, 0xA8AD2, 3)
    o2f = _reader_oracle(arom, 0xA8B54, 3)
    o3f = _reader_oracle(arom, 0xA7554, 4)
    for v in range(256):
        g1, g2, g3 = o1f(v)["pc"], o2f(v)["pc"], o3f(v)["pc"]
        if g1 != reader_a8ad2_model(v):
            bad1.append({"in": v, "exp": hex(reader_a8ad2_model(v)), "got": hex(g1)})
        if g2 != reader_a8b54_model(v):
            bad2.append({"in": v, "exp": hex(reader_a8b54_model(v)), "got": hex(g2)})
        if g3 != reader_a7554_model(v):
            bad3.append({"in": v, "exp": hex(reader_a7554_model(v)), "got": hex(g3)})
    o1_ok = not bad1 and o1f(0x00)["pc"] == 0xA8B2A and o1f(0x02)["pc"] == 0xA8ADA
    o2_ok = not bad2 and o2f(0x00)["pc"] == 0xA8B76 and o2f(0x02)["pc"] == 0xA8B5C
    o3_ok = not bad3 and o3f(0x00)["pc"] == 0xA755C and o3f(0x08)["pc"] == 0xA755E
    METRICS["oracle_readers"] = {
        "a8ad2": {"n": 256, "bad": bad1[:8], "samples": {hex(v): hex(o1f(v)["pc"]) for v in (0x00, 0x02, 0x08, 0x31, 0xFF)}},
        "a8b54": {"n": 256, "bad": bad2[:8], "samples": {hex(v): hex(o2f(v)["pc"]) for v in (0x00, 0x02, 0x08, 0x31, 0xFF)}},
        "a7554": {"n": 256, "bad": bad3[:8], "samples": {hex(v): hex(o3f(v)["pc"]) for v in (0x00, 0x02, 0x08, 0x31, 0xFF)}},
    }
    check(
        "O1：真实 ROM 零桩执行 `0xA8AD2..0xA8AD8` 全 256 字节输入：`btstl #0x2` 恰在 bit1=0 时"
        "经 `beq` 跳到 `0xA8B2A`、bit1=1 时落 `0xA8ADA`（`0x00→0xA8B2A`、`0x02→0xA8ADA`）；0 失配",
        o1_ok, "bad=%d samples=%s" % (len(bad1), METRICS["oracle_readers"]["a8ad2"]["samples"]),
    )
    check(
        "O2：真实 ROM 零桩执行 `0xA8B54..0xA8B5A` 全 256 字节输入：`btstl #0x2` 恰在 bit1=0 时"
        "经 `beq` 跳到 `0xA8B76`、bit1=1 时落 `0xA8B5C`（`0x00→0xA8B76`、`0x02→0xA8B5C`）；0 失配",
        o2_ok, "bad=%d samples=%s" % (len(bad2), METRICS["oracle_readers"]["a8b54"]["samples"]),
    )
    check(
        "O3：真实 ROM 零桩执行 `0xA7554..0xA7558`（含延迟槽）全 256 字节输入：`btstl #0x8` 恰在 bit3=1 时"
        "经 `bne:d` 跳到 `0xA755E`、bit3=0 时落 `0xA755C`（`0x00→0xA755C`、`0x08→0xA755E`）；0 失配",
        o3_ok, "bad=%d samples=%s" % (len(bad3), METRICS["oracle_readers"]["a7554"]["samples"]),
    )

    # P1 纯函数非恒真与反事实
    natural = provenance_model(0x00, writer_hits=0, setter=False)
    cf_writer_many = provenance_model(0x00, writer_hits=37, setter=False)
    cf_seed_bit1 = provenance_model(0x00, writer_hits=0, setter=True)
    diff_alt_mask = sum(1 for v in range(256) if reader_a8ad2_model(v) != beq_reader_model(v, 0x04, 0xA8B2A, 0xA8ADA))
    # 写者恒等性：任意初值经任意次恒等回写仍保持原字节，且仅当 setter=True 时 bit1 变化
    writer_preserve = all(identity_writer_model(v, n) == v for v in range(256) for n in (0, 1, 7))
    p1_ok = (
        natural == (0x00, False)
        and cf_writer_many == (0x00, False)
        and cf_seed_bit1 == (0x02, True)
        and reader_a8ad2_model(natural[0]) == 0xA8B2A
        and reader_a8ad2_model(cf_seed_bit1[0]) == 0xA8ADA
        and reader_a8b54_model(natural[0]) == 0xA8B76
        and reader_a8b54_model(cf_seed_bit1[0]) == 0xA8B5C
        and reader_a7554_model(natural[0]) == 0xA755C
        and reader_a7554_model(natural[0] | 0x08) == 0xA755E
        and writer_preserve and diff_alt_mask == 128
    )
    METRICS["pure"] = {
        "natural": natural, "cf_writer_many": cf_writer_many, "cf_seed_bit1": cf_seed_bit1,
        "writer_preserve_256x3": writer_preserve, "alt_mask_bit2_diff": diff_alt_mask,
    }
    check(
        "P1：纯函数边界非恒真——零初值+任意次恒等回写得 `0x00`（bit1=0），两个 bit1 读点均走 "
        "beq 目标 `0xA8B2A`/`0xA8B76`，bit3 读点落 `0xA755C`；反事实只置 bit1 得 `0x02` 时两 bit1 "
        "读点翻到 `0xA8ADA`/`0xA8B5C`，置 bit3 得 `0x08` 时 bit3 读点翻到 `0xA755E`；若把 bit1 "
        "掩码换成 `0x04` 则 128 组输入分派改变",
        p1_ok, "natural=%s cf_seed=%s writer_preserve=%s alt_mask_diff=%d" % (
            natural, cf_seed_bit1, writer_preserve, diff_alt_mask),
    )


# ---------------------------------------------------------------------------
# 真实 A+B 双进程桥接只读动态
# ---------------------------------------------------------------------------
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
                                "r4": kv.get(4, -1), "r8": kv.get(8, -1)})
    return out


def parse_a_stw_target(la, tgt=0x7):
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
    work = Path(tempfile.mkdtemp(prefix="r286_case_", dir=WORK_ROOT))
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
    a_regpcs = (0x8E982, 0xA8AD6, 0xA8B58)
    b_regpcs = (0x17B15A,)
    ag = []
    for i, pc in enumerate(a_regpcs, start=1):
        key = "fr-cpu.reglog-on-pc" if i == 1 else "fr-cpu.reglog-on-pc%d" % i
        ag += ["-global", "%s=0x%X" % (key, pc)]
    ag += [
        "-global", "fr-cpu.reglog-max=200000",
        "-global", "fr-cpu.stw-addr=0x7", "-global", "fr-cpu.stw-len=1",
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
    label = "r286_natural"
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
    ha = None
    gb = None
    settle = {}
    hijack = {"tries": 0}
    passive = {}
    snap_b = {}
    a_low = {}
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
                    low = r269.hmp_read(ha, work, 0x0, 0x20, "a_low_s")
                    a_low["settle"] = low.hex()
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
            low2 = r269.hmp_read(ha, work, 0x0, 0x20, "a_low_end")
            a_low["end"] = low2.hex()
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
    a_stw = parse_a_stw_target(la, 0x7)
    _, b_reg, _ = r269.parse_b_events(lb, b_regpcs)
    spi = res.get("spi_xfers") or []
    mosi_b = bytes(x["mosi"] for x in spi)
    mosi_frames = r269.find_frames(mosi_b)
    return {
        "bridge_done": bool(res),
        "bridge": {"phase": res.get("phase"), "b_count": res.get("b_count"),
                   "spi_xfers_n": len(spi), "error": res.get("error")} if res else None,
        "settle": settle, "hijack": hijack, "passive": passive,
        "snap_b": snap_b, "a_low": a_low, "a_reg": {hex(p): v for p, v in a_reg.items()},
        "a_stw": a_stw, "b_reg": {hex(p): v for p, v in b_reg.items()},
        "mosi_frames_hex": [f.hex() for _, f in mosi_frames],
        "tramp_done_pc": done_pc,
    }


def dynamic_audit(arom):
    d = run_bridge_case(arom)
    METRICS["dynamic"] = d
    ar = d["a_reg"]
    rows = d["a_stw"]
    low_end = bytes.fromhex(d["a_low"].get("end", "")) if d["a_low"].get("end") else b""
    final_byte = low_end[7] if len(low_end) > 7 else None
    counts = {k: len(v) for k, v in ar.items()}
    b44 = bytes.fromhex(d["snap_b"].get("d44b_4", "00000000"))
    n_wake = len(d["b_reg"].get(hex(0x17B15A), []))
    all_identity = all(r["old"] == r["new"] for r in rows)
    rows_pc_ok = bool(rows) and all(r["pc"] == 0x80116 and r["old"] == 0 and r["new"] == 0 for r in rows)
    uniq_rows = {(r["pc"], r["steps"], r["addr"], r["size"], r["old"], r["new"]) for r in rows}
    ok_d1 = (
        d["bridge_done"] and d["bridge"] and d["bridge"]["phase"] == "spi"
        and d["settle"].get("ok") and d["hijack"].get("tries", 0) >= 1
        and all_identity and rows_pc_ok and len(uniq_rows) == 1
        and len(low_end) == 0x20
        and final_byte is not None and (final_byte & 0x02) == 0
    )
    check(
        "D1：真实 A+B 双进程桥只读 `stw [0x7]`——桥 phase=spi、settle.ok、tid7 跳板命中；"
        "命中日志全部为 `pc=0x80116`（启动 `dmovb #7`）`old=new=0`（同一步重复打印去重后 1 条），"
        "无其他写者；A 侧 HMP 读 0x0..0x1F 末态 `[0x7]=0x%02X` bit1=0" % (
            final_byte if final_byte is not None else 0xFF),
        ok_d1,
        "stw_rows=%s counts=%s a_low_end=%s bridge=%s" % (
            rows[:8], counts, d["a_low"].get("end"), d["bridge"]),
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
        "t7_state=0x100004、done=0、0x17B15A 唤醒命中 >=1 次，与 R273/R274/R285 基线一致",
        ok_d2,
        "snap_b=%s wake_n=%d frames=%s" % (
            d["snap_b"], n_wake, d["mosi_frames_hex"][-2:][0] if len(d["mosi_frames_hex"]) >= 2 else None),
    )
    # D3 末值回灌读点模型 + 反事实
    fv = final_byte if final_byte is not None else 0
    rev1 = reader_a8ad2_model(fv)
    rev2 = reader_a8b54_model(fv)
    rev3 = reader_a7554_model(fv)
    cf1 = reader_a8ad2_model(fv | 0x02)
    cf2 = reader_a8b54_model(fv | 0x02)
    cf3 = reader_a7554_model(fv | 0x08)
    ok_d3 = (
        final_byte == 0x00 and all_identity
        and rev1 == 0xA8B2A and rev2 == 0xA8B76 and rev3 == 0xA755C
        and cf1 == 0xA8ADA and cf2 == 0xA8B5C and cf3 == 0xA755E
    )
    check(
        "D3：动态反事实（纯函数）——以桥末态 `[0x7]=0x%02X` 回灌三读点得 `0xA8B2A`/`0xA8B76`/"
        "`0xA755C`（bit1=0、bit3=0 路径）；只置 bit1 的 `0x%02X` 得 `0xA8ADA`/`0xA8B5C`，"
        "只置 bit3 的 `0x%02X` 得 `0xA755E`，读点非恒真" % (fv, fv | 0x02, fv | 0x08),
        ok_d3, "a_low_end=%s rev=(%s,%s,%s) cf=(%s,%s,%s) stw_rows=%d" % (
            d["a_low"].get("end"), hex(rev1), hex(rev2), hex(rev3),
            hex(cf1), hex(cf2), hex(cf3), len(rows)),
    )
    return d


def main():
    global WORK_ROOT
    for p in (QEMU, FWA, FWB):
        if not Path(p).exists():
            print("ENV MISSING:", p, flush=True)
            sys.exit(2)
    WORK_ROOT = tempfile.mkdtemp(prefix="r286_ab_")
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
        "round": 286, "pass": n_pass, "fail": n_fail, "results": RESULTS,
        "notes": NOTES[:80], "metrics": METRICS,
    }
    ART_JSON.write_text(json.dumps(artifact, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("\nSUMMARY pass=%d fail=%d artifact=%s" % (n_pass, n_fail, ART_JSON), flush=True)
    sys.exit(0 if n_fail == 0 else 1)


if __name__ == "__main__":
    main()
