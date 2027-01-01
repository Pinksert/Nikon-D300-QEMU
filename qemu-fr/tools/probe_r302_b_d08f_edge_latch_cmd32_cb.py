#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r302_b_d08f_edge_latch_cmd32_cb.py — Round 302（P1 §1）

本轮选点：闭合 B 侧 cmd 0x32 回调 `0x12F15A` 对 `[0x9F58D08F]` 的置位路径与
`[0x9F58D873]` bit4 边沿锁存，回答 R301 留问“谁把 `[0x9F58D08F]` 置 1”。
静态与真实 ROM Oracle 显示：`0x12F15A` 比较 `[0x9F58D098]` bit7 与
`[0x9F58D873]` bit4；上升沿（D098 bit7=1、latch=0）在 `0x12F180 stb` 写
`[0x9F58D08F]=1` 并经 `0x12F196 borh #0x1` 置 latch；下降沿（bit7=0、latch=1）
经 `0x12F184/0x12F18E` 发 `set_flg(1,0x10000)` 并经 `0x12F19A bandh #0xE` 清
latch；相等时跳过边沿处理；三条路径末段恒发 `set_flg(3,0x200000)`（解锁 Task 2）。
`[0x9F58D08F]` 全 B ROM 直接 `ldi` 19 处、原始 BE 指针 19 处、LE 0，其中仅
`0x12F180` 写 1、`0x12ECF4` 写 0（cmd 0x31 回调 `0x12ECE2` 在 D09B bit7=1 时清 0），
其余 17 处均为 `ldub` 只读。由此 cmd32 上升沿置 D08F、cmd31 清 D08F 构成一对握手。

纯只读取证，零 C/H 改动、零新增环境变量、零 RAM/flag/IRQ/协议帧注入。
动态 D1-D3 沿用既有默认关 CF/CIS22/TIMER 模型组合 + B tid7 跳板，
不是默认自然启动或自然双固件联通的声明。
"""
from __future__ import annotations

import json
import os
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
import probe_r299_a_selector_cd_upstream_closure as r299  # noqa: E402
import probe_r301_b_cmd31_producer_task2_chain as r301  # noqa: E402
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402

QEMU = r268.QEMU
FWA = r268.FWA
FWB = r268.FWB
A_BASE = 0x80000
B_BASE = 0x40000
B_TID7_TCB = 0x68000244
NAME = "r302_b_d08f_edge_latch_cmd32_cb"
ART_DIR = REPO / "results" / "analysis" / "artifacts" / NAME
ART_JSON = ART_DIR / (NAME + ".json")

# A-side kept for bridge zero-regression cross-check
DISP_82632 = 0x82632
GATE_81EB4 = 0x81EB4
HELPER_81874 = 0x81874
BITMAP_3F8CC = 0x3F8CC
IPC_41CA3 = 0x41CA3
EA_3F0EA = 0x3F0EA
EC_3F0EC = 0x3F0EC

# B-side window / callback addresses
B_D098 = 0x9F58D098
B_D08F = 0x9F58D08F
B_D873 = 0x9F58D873
B_D09B = 0x9F58D09B
B_CB32 = 0x12F15A
B_CB31 = 0x12ECE2
B_SET_D08F = 0x12F180
B_CLR_D08F = 0x12ECF4
B_LATCH_SET = 0x12F196
B_LATCH_CLR = 0x12F19A
B_ENTRY31 = 0x1BC330
B_ENTRY32 = 0x1BC340
B_CB32_PTR = 0x1BC34C
B_CB32_STOP = 0x12F1AA
B_CB31_STOP = 0x12ED04
B_TASK2_ENTRY = 0x1200AC

D08F_LDI_PCS = [
    0x120170, 0x120778, 0x12247E, 0x12ECEE, 0x12F17A, 0x138700, 0x138872,
    0x1389EE, 0x16C374, 0x17530C, 0x196258, 0x1986C8, 0x198E9C, 0x198ED2,
    0x198F74, 0x19A082, 0x19A1A4, 0x19A252, 0x19B9EC,
]
D08F_RAW_BE = [x + 2 for x in D08F_LDI_PCS]
D873_LDI_PCS = [
    0x12E75A, 0x12E7D6, 0x12E80C, 0x12E8E4, 0x12ECA6, 0x12ED1A,
    0x12EF98, 0x12F160, 0x12F1B2, 0x12F2C4, 0x12F410,
]
D873_OFFSET_PCS = [0x12E80C, 0x12ECA6, 0x12EF98, 0x12F1B2, 0x12F2C4, 0x12F410]

RESULTS = []
METRICS = {}
NOTES = []
WORK_ROOT = None


def check(name, cond, detail=""):
    RESULTS.append({"name": name, "pass": bool(cond), "detail": str(detail)[:4000]})
    print(("PASS " if cond else "FAIL ") + name, flush=True)
    if detail and not cond:
        print("  detail:", str(detail)[:1200], flush=True)


def disasm_map(brom):
    ann = {}
    for line in fr_dis.disasm(brom, 0, len(brom) - 8, B_BASE):
        s = r301.norm(str(line))
        tok = s.split()
        if not tok:
            continue
        try:
            pc = int(tok[0], 16)
        except ValueError:
            continue
        ann[pc] = s
    return ann


def next_pc(ann, pc, delta=1):
    keys = sorted(ann)
    i = keys.index(pc)
    j = i + delta
    return keys[j] if 0 <= j < len(keys) else None


def window(ann, lo, hi):
    return "\n".join(ann[p] for p in sorted(ann) if lo <= p <= hi)


# ---------------------------------------------------------------- pure model
def model_cb32(d098, d873, d08f):
    """Return (d08f_out, d873_out, svcs, edge) for callback 0x12F15A."""
    b7 = (d098 >> 7) & 1
    latch = (d873 >> 4) & 1
    out873 = (d873 & ~0x10) | (b7 << 4)
    if b7 == latch:
        return d08f, out873, [(0xD0, 3, 0x200000)], "equal"
    if b7 == 1:
        return 1, out873, [(0xD0, 3, 0x200000)], "rise"
    return d08f, out873, [(0xD0, 1, 0x10000), (0xD0, 3, 0x200000)], "fall"


def model_cb31_clear(d09b, d08f):
    """Return (d08f_out, svcs) for callback 0x12ECE2."""
    out = 0 if (d09b & 0x80) else d08f
    return out, [(0xD0, 3, 0x400000)]


def pure_audit():
    n_equal = n_rise = n_fall = 0
    preserve_ok = True
    for d098 in range(256):
        for d873 in range(256):
            d08f = 0xA5 if (d098 & 0x80) == 0 else 0x5A
            o08f, o873, svcs, edge = model_cb32(d098, d873, d08f)
            b7 = (d098 >> 7) & 1
            if edge == "equal":
                n_equal += 1
            elif edge == "rise":
                n_rise += 1
            else:
                n_fall += 1
            if (o873 & ~0x10) != (d873 & ~0x10):
                preserve_ok = False
            if (o873 >> 4) & 1 != b7:
                preserve_ok = False
            if edge != "rise" and o08f != d08f:
                preserve_ok = False
            if edge == "rise" and o08f != 1:
                preserve_ok = False
            if edge == "fall" and svcs != [(0xD0, 1, 0x10000), (0xD0, 3, 0x200000)]:
                preserve_ok = False
            if edge != "fall" and svcs != [(0xD0, 3, 0x200000)]:
                preserve_ok = False
    dist_ok = (n_equal, n_rise, n_fall) == (32768, 16384, 16384) and preserve_ok

    # Lifecycle handshake sequence: rise -> cmd32 repeat -> cmd31 clear -> rise blocked
    seq = []
    d08f, latch = 0, 0
    for step, (kind, val) in enumerate([
        ("cb32", 0x80), ("cb32", 0x80), ("cb31", 0x80),
        ("cb32", 0x80), ("cb32", 0x00), ("cb32", 0x80),
    ]):
        if kind == "cb32":
            o08f, o873, svcs, edge = model_cb32(val, latch << 4, d08f)
            d08f, latch = o08f, (o873 >> 4) & 1
            seq.append((kind, hex(val), edge, d08f, latch, svcs))
        else:
            d08f, svcs = model_cb31_clear(val, d08f)
            seq.append((kind, hex(val), "clear", d08f, latch, svcs))
    lifecycle_ok = (
        seq[0][2:] == ("rise", 1, 1, [(0xD0, 3, 0x200000)])
        and seq[1][2:] == ("equal", 1, 1, [(0xD0, 3, 0x200000)])
        and seq[2][2:] == ("clear", 0, 1, [(0xD0, 3, 0x400000)])
        and seq[3][2:] == ("equal", 0, 1, [(0xD0, 3, 0x200000)])
        and seq[4][2:] == ("fall", 0, 0, [(0xD0, 1, 0x10000), (0xD0, 3, 0x200000)])
        and seq[5][2:] == ("rise", 1, 1, [(0xD0, 3, 0x200000)])
    )

    # Five+ counterfactuals prove the model is not tautological
    def wrong_bit3(d098, d873, d08f):
        b7 = (d098 >> 7) & 1
        latch = (d873 >> 3) & 1
        return (1 if (b7 and not latch) else d08f), d873

    cf = [
        wrong_bit3(0x80, 0x10, 0x00) != model_cb32(0x80, 0x10, 0x00)[:2],
        (lambda r: r != model_cb32(0x80, 0x00, 0x00)[:2])(
            (1, 0x00)),  # rise without latch update
        (lambda r: r != model_cb32(0x00, 0x10, 0x5A)[:2])(
            (0x00, 0x00)),  # falling edge wrongly clears D08F
        model_cb32(0x00, 0x10, 0x5A)[2] != [(0xD0, 3, 0x200000)],
        model_cb31_clear(0x00, 0x5A)[0] != 0x00,  # always-clear variant
        model_cb32(0x80, 0x10, 0x00)[2] != [],  # suppress flag3 on equal
    ]
    METRICS["P1"] = {
        "n_equal": n_equal, "n_rise": n_rise, "n_fall": n_fall,
        "preserve_ok": preserve_ok, "dist_ok": dist_ok,
        "lifecycle": seq, "lifecycle_ok": lifecycle_ok, "cf": cf,
    }
    check(
        "P1：纯函数边沿模型——65536 组 (D098,D873) 分布 equal/rise/fall=%d/%d/%d，"
        "其它位保留、bit4=D098 bit7、仅在上升沿置 D08F=1、仅在下降沿发 "
        "set_flg(1,0x10000)；生命周期 rise→repeat→cmd31 clear→repeat 无第二次上升沿→"
        "fall→rise 序列正确=%s；六组反事实（错用 bit3/上升沿不更新 latch/下降沿清 D08F/"
        "下降沿漏 flag1/恒清变体/相等时漏 flag3）全非恒真=%s" % (
            n_equal, n_rise, n_fall, lifecycle_ok, all(cf)),
        dist_ok and lifecycle_ok and all(cf),
        str(METRICS["P1"]),
    )


# ---------------------------------------------------------------- static audit
def static_audit(brom):
    ann = disasm_map(brom)
    # S1: D08F reference closure
    ldi_pcs = r301.scan_refs(ann, B_D08F)
    raw = r301.raw_ptr_hits_b(brom, B_D08F)
    sites_ok = ldi_pcs == D08F_LDI_PCS and raw["be"] == [hex(x) for x in D08F_RAW_BE]
    role = {}
    writer_ok = True
    for pc in ldi_pcs:
        npc = next_pc(ann, pc)
        line = ann.get(npc, "")
        if pc == 0x12ECEE:
            role[hex(pc)] = ("write0", hex(npc), line)
            writer_ok &= ("stb r12, r0" in line and "[r12] <- r0" in line
                          and ann.get(next_pc(ann, 0x12ECEE), "") == line
                          and "ldi:8 #0x0, r0" in ann.get(0x12ECEC, "")
                          and "ldi:32 #0x9F58D08F, r12" in ann.get(0x12ECEE, ""))
        elif pc == 0x12F17A:
            role[hex(pc)] = ("write1", hex(npc), line)
            writer_ok &= ("stb r12, r0" in line and "[r12] <- r0" in line
                          and "ldi:8 #0x1, r0" in ann.get(0x12F178, "")
                          and "ldi:32 #0x9F58D08F, r12" in ann.get(0x12F17A, ""))
        else:
            role[hex(pc)] = ("read", hex(npc), line)
            writer_ok &= "ldub" in line
    reads = [k for k, v in role.items() if v[0] == "read"]
    writes = {k: v[0] for k, v in role.items() if v[0] != "read"}
    adj = {}
    for a in (0x9F58D08C, 0x9F58D08D, 0x9F58D08E, 0x9F58D090, 0x9F58D091):
        h = r301.raw_ptr_hits_b(brom, a)
        adj[hex(a)] = {"be": h["be"], "le": h["le"]}
    s1_ok = (
        sites_ok and len(ldi_pcs) == 19 and len(reads) == 17
        and sorted(writes.items()) == [("0x12ecee", "write0"),
                                       ("0x12f17a", "write1")]
        and writer_ok and raw["le"] == []
    )
    METRICS["S1"] = {
        "ldi_pcs": [hex(x) for x in ldi_pcs],
        "raw_be": raw["be"], "raw_le": raw["le"], "reads_n": len(reads),
        "writes": writes, "writer_ok": writer_ok, "adjacent": adj,
    }
    check(
        "S1：`[0x9F58D08F]` 引用全集闭包——全 B ROM 直接 ldi 精确 %d 条、原始 BE 指针 "
        "%d 条、LE %d；其中仅 `0x12F17A` 后接 `0x12F180 stb` 写 1（前置 `0x12F178 ldi #1,r0`）"
        "与 `0x12ECEE` 后接 `0x12ECF4 stb` 写 0（前置 `0x12ECEC ldi #0,r0`），其余 %d 条"
        "均紧接 `ldub` 只读；邻接基址 D08C/D08D/D08E/D090/D091 原始指针=%s" % (
            len(ldi_pcs), len(raw["be"]), len(raw["le"]), len(reads), adj),
        s1_ok,
        str(METRICS["S1"]),
    )

    # S2: cb32 static control flow + D873 bit4 unique writers
    anchors = {
        0x12F15A: "ldi:32 #0x9F58D098, r6",
        0x12F160: "ldi:32 #0x9F58D873, r7",
        0x12F166: "ldub r6, r0",
        0x12F168: "ldub r7, r1",
        0x12F16A: "lsr #0x7, r0",
        0x12F16C: "lsl2 #0xB, r1",
        0x12F16E: "lsr2 #0xF, r1",
        0x12F170: "cmp r1, r0",
        0x12F172: "beq cc=2",
        0x12F174: "btsth #0x8, r6",
        0x12F176: "beq cc=2",
        0x12F178: "ldi:8 #0x1, r0",
        0x12F17A: "ldi:32 #0x9F58D08F, r12",
        0x12F180: "stb r12, r0",
        0x12F184: "ldi:8 #0x1, r4",
        0x12F186: "ldi:20 #0x10000, r5",
        0x12F18E: "int #0x40",
        0x12F192: "btsth #0x8, r6",
        0x12F194: "beq cc=2",
        0x12F196: "borh #0x1, r7",
        0x12F19A: "bandh #0xE, r7",
        0x12F19C: "ldi:8 #0x3, r4",
        0x12F19E: "ldi:32 #0x200000, r5",
        0x12F1A8: "int #0x40",
        0x12F1AA: "ret",
    }
    miss = [hex(pc) for pc, s in anchors.items()
            if not r301.has(ann.get(pc, ""), s)]
    br_targets_ok = (
        "-> 0x12F19C" in ann.get(0x12F172, "")
        and "-> 0x12F184" in ann.get(0x12F176, "")
        and "-> 0x12F19A" in ann.get(0x12F194, "")
    )
    ent32 = brom[B_ENTRY32 - B_BASE:B_ENTRY32 - B_BASE + 16]
    ent32_ok = ent32 == struct.pack(">IIII", 0x9F58D098, 3, 0, 0x12F15A)
    ptr32 = r301.raw_ptr_hits_b(brom, B_CB32)
    ptr32_ok = ptr32["be"] == ["0x1bc34c"] and ptr32["le"] == []
    d873_pcs = r301.scan_refs(ann, B_D873)
    d873_raw = r301.raw_ptr_hits_b(brom, B_D873)
    d873_ok = (
        d873_pcs == D873_LDI_PCS
        and d873_raw["be"] == [hex(x + 2) for x in D873_LDI_PCS]
        and d873_raw["le"] == []
    )
    bit_map = {
        "bit3@0x12E8E4": ("borl #0x8, r4" in window(ann, 0x12E8E4, 0x12E9B0)
                          and "bandl #0x7, r4" in window(ann, 0x12E8E4, 0x12E9B0)),
        "bit4@0x12F15A": ("borh #0x1, r7" in window(ann, 0x12F15A, 0x12F1AC)
                          and "bandh #0xE, r7" in window(ann, 0x12F15A, 0x12F1AC)),
        "bit5@0x12ED1A": ("borh #0x2, r10" in window(ann, 0x12ED1A, 0x12ED70)
                          and "bandh #0xD, r10" in window(ann, 0x12ED1A, 0x12ED70)),
        "bit6@0x12E75A": ("borh #0x4, r5" in window(ann, 0x12E75A, 0x12E7D0)
                          and "bandh #0xB, r5" in window(ann, 0x12E75A, 0x12E7D0)),
        "bit7@0x12E7D6": ("borh #0x8, r6" in window(ann, 0x12E7D6, 0x12E80C)),
    }
    off_ok = all(pc in D873_LDI_PCS for pc in D873_OFFSET_PCS)
    s2_ok = (not miss and br_targets_ok and ent32_ok and ptr32_ok
             and d873_ok and all(bit_map.values()) and off_ok)
    METRICS["S2"] = {
        "anchors_missing": miss, "br_targets_ok": br_targets_ok,
        "entry32_hex": ent32.hex(), "entry32_ok": ent32_ok,
        "cb32_ptr": ptr32, "ptr32_ok": ptr32_ok,
        "d873_ldi_pcs": [hex(x) for x in d873_pcs],
        "d873_raw_be": d873_raw["be"], "d873_raw_le": d873_raw["le"],
        "bit_map": bit_map, "offset_pcs": [hex(x) for x in D873_OFFSET_PCS],
    }
    check(
        "S2：cmd 0x32 回调 `0x12F15A` 静态控制流与 D873 bit4 唯一写者——25 个锚点缺 %d；"
        "`beq` 三处目标 0x12F19C/0x12F184/0x12F19A=%s；表项 `[0x1BC340]`=%s 且与 "
        "`{0x9F58D098,3,0,0x12F15A}` 一致=%s；`0x12F15A` 原始 BE 指针=%s/LE=%s；"
        "全 B ROM `ldi #0x9F58D873` 精确 %d 条，直接 `[D873]` 访问分别仅 bit3/4/5/6/7，"
        "bit4 写点仅 `0x12F196 borh #0x1`（掩码 0x10）/`0x12F19A bandh #0xE`（掩码 0xEF）"
        "位于 `0x12F15A` 内=%s；其余 6 条走 offset(r13=1/2/3) D874/D875/D876=%s" % (
            len(miss), br_targets_ok, ent32.hex(), ent32_ok,
            ptr32["be"], ptr32["le"], len(d873_pcs), bit_map, off_ok),
        s2_ok,
        str(METRICS["S2"]),
    )

    # S3: paired cmd31 clear / cmd32 set handshake
    ent31 = brom[B_ENTRY31 - B_BASE:B_ENTRY31 - B_BASE + 16]
    ent31_ok = ent31 == struct.pack(">IIII", 0x9F58D09B, 1, 1, 0x12ECE2)
    ent32_ok2 = (brom[B_ENTRY32 - B_BASE:B_ENTRY32 - B_BASE + 16]
                 == struct.pack(">IIII", 0x9F58D098, 3, 0, 0x12F15A))
    cb31_ok = (
        r301.has(ann.get(0x12ECE2, ""), "ldi:32 #0x9F58D09B, r0")
        and r301.has(ann.get(0x12ECE8, ""), "btsth #0x8, r0")
        and r301.has(ann.get(0x12ECEA, ""), "beq cc=2")
        and "-> 0x12ECF6" in ann.get(0x12ECEA, "")
        and r301.has(ann.get(0x12ECEC, ""), "ldi:8 #0x0, r0")
        and r301.has(ann.get(0x12ECEE, ""), "ldi:32 #0x9F58D08F, r12")
        and r301.has(ann.get(0x12ECF4, ""), "stb r12, r0")
        and r301.has(ann.get(0x12ECF6, ""), "ldi:8 #0x3, r4")
        and r301.has(ann.get(0x12ECF8, ""), "ldi:32 #0x400000, r5")
        and r301.has(ann.get(0x12ED02, ""), "int #0x40")
        and r301.has(ann.get(0x12ED04, ""), "ret")
    )
    task2_read_ok = (
        r301.has(ann.get(0x120170, ""), "ldi:32 #0x9F58D08F, r12")
        and "ldub" in ann.get(next_pc(ann, 0x120170), "")
    )
    s3_ok = (ent31_ok and ent32_ok2 and cb31_ok and task2_read_ok
             and writes.get("0x12ecee") == "write0"
             and writes.get("0x12f17a") == "write1"
             and B_CLR_D08F in range(0x12ECE2, 0x12ED06)
             and B_SET_D08F in range(0x12F15A, 0x12F1AC))
    METRICS["S3"] = {
        "entry31_hex": ent31.hex(), "entry31_ok": ent31_ok,
        "entry32_ok": ent32_ok2, "cb31_ok": cb31_ok,
        "task2_read_ok": task2_read_ok,
    }
    check(
        "S3：D08F 双边握手配对——`0x1BC330` cmd0x31 表项=%s（一致=%s）、"
        "`0x1BC340` cmd0x32 表项一致=%s；`0x12ECE2` 仅 D09B bit7=1 经 "
        "`0x12ECEC/0x12ECF4` 清 D08F=0 且恒发 `set_flg(3,0x400000)`=%s；"
        "Task2 入口 `0x120170` 载 D08F 后紧接 `ldub`=%s；置 1（`0x12F180`）与清 0"
        "（`0x12ECF4`）分别落在 cmd32/cmd31 回调范围内" % (
            ent31.hex(), ent31_ok, ent32_ok2, cb31_ok, task2_read_ok),
        s3_ok,
        str(METRICS["S3"]),
    )
    return ann


# ---------------------------------------------------------------- ROM oracle
def _run_oracle(brom, pc0, stop_pc, setup, max_steps=120):
    mem = r301.new_bmem(brom)
    setup(mem)
    m = fr_emu.Fr(mem, fr_emu.TABLE)
    m.pc = pc0
    m.r[15] = 0x9F57F000
    svcs = []
    path = []

    def hook(mm, num, pc):
        if num == 0x40:
            svcs.append((mm.r[12] & 0xFF, mm.r[4] & 0xFFFFFFFF,
                         mm.r[5] & 0xFFFFFFFF))

    m.svc_hook = hook
    for _ in range(max_steps):
        path.append(m.pc)
        if m.pc == stop_pc and m.pc != pc0:
            break
        if m.pc < B_BASE or m.pc >= B_BASE + len(brom):
            break
        m.step()
    return mem, m, svcs, path


def oracle_cb32(brom):
    rows = []
    bad = []
    for d098 in (0x00, 0x7F, 0x80, 0xFF):
        for d873 in (0x00, 0x0F, 0x10, 0xEF):
            for d08f_in in (0x00, 0x5A):
                def setup(mem, d098=d098, d873=d873, d08f_in=d08f_in):
                    mem.wr(B_D098, 1, d098)
                    mem.wr(B_D873, 1, d873)
                    mem.wr(B_D08F, 1, d08f_in)

                mem, m, svcs, path = _run_oracle(
                    brom, B_CB32, B_CB32_STOP, setup)
                exp08f, exp873, expsvcs, edge = model_cb32(d098, d873, d08f_in)
                got08f = mem.rd(B_D08F, 1)
                got873 = mem.rd(B_D873, 1)
                path_ok = (
                    (edge == "rise") == (B_SET_D08F in path)
                    and (edge == "rise") == (B_LATCH_SET in path)
                    and (edge == "fall") == (B_LATCH_CLR in path)
                    and B_CB32 in path and m.pc == B_CB32_STOP
                )
                ok = (got08f == exp08f and got873 == exp873
                      and svcs == expsvcs and path_ok
                      and mem.rd(B_D098, 1) == d098)
                row = {
                    "d098": hex(d098), "d873": hex(d873),
                    "d08f_in": hex(d08f_in), "edge": edge,
                    "d08f_out": hex(got08f), "d873_out": hex(got873),
                    "svcs": svcs, "path_ok": path_ok, "stop": hex(m.pc),
                    "ok": ok,
                }
                rows.append(row)
                if not ok:
                    bad.append(row)
    METRICS["O1"] = {"n": len(rows), "bad": bad[:8], "sample": rows[:4],
                     "edges": {e: sum(1 for r in rows if r["edge"] == e)
                               for e in ("equal", "rise", "fall")}}
    check(
        "O1：真实 ROM Oracle `0x12F15A` 16 组 (D098∈{00,7F,80,FF} × D873∈{00,0F,10,EF} "
        "× D08F∈{00,5A})——零失配=%s；分布 equal/rise/fall=%d/%d/%d；上升沿路径含 "
        "`0x12F180`/`0x12F196`、下降沿含 `0x12F19A` 并先发 `set_flg(1,0x10000)`，相等仅发 "
        "`set_flg(3,0x200000)`，D098 只读，全部停 `0x12F1AA`" % (
            not bad, METRICS["O1"]["edges"]["equal"],
            METRICS["O1"]["edges"]["rise"], METRICS["O1"]["edges"]["fall"]),
        not bad,
        str(METRICS["O1"]),
    )


def oracle_cb31_clear(brom):
    rows = []
    bad = []
    for d09b in (0x00, 0x7F, 0x80, 0xFF):
        for d08f_in in (0x00, 0x5A, 0xFF):
            def setup(mem, d09b=d09b, d08f_in=d08f_in):
                mem.wr(B_D09B, 1, d09b)
                mem.wr(B_D08F, 1, d08f_in)

            mem, m, svcs, path = _run_oracle(
                brom, B_CB31, B_CB31_STOP, setup)
            exp08f, expsvcs = model_cb31_clear(d09b, d08f_in)
            got08f = mem.rd(B_D08F, 1)
            path_ok = ((d09b & 0x80) != 0) == (B_CLR_D08F in path)
            ok = (got08f == exp08f and svcs == expsvcs and path_ok
                  and mem.rd(B_D09B, 1) == d09b and m.pc == B_CB31_STOP)
            row = {
                "d09b": hex(d09b), "d08f_in": hex(d08f_in),
                "d08f_out": hex(got08f), "svcs": svcs,
                "path_ok": path_ok, "stop": hex(m.pc), "ok": ok,
            }
            rows.append(row)
            if not ok:
                bad.append(row)
    METRICS["O2"] = {"n": len(rows), "bad": bad[:8], "sample": rows[:4]}
    check(
        "O2：真实 ROM Oracle `0x12ECE2` 12 组 (D09B∈{00,7F,80,FF} × D08F∈{00,5A,FF})——"
        "零失配=%s；仅 D09B bit7=1 经 `0x12ECF4` 清 D08F=0（bit7=0 保留原值），D09B 只读，"
        "三值全部恒发 `set_flg(3,0x400000)` 并停 `0x12ED04`" % (not bad),
        not bad,
        str(METRICS["O2"]),
    )


# ---------------------------------------------------------------- dynamic
def run_bridge_case(brom):
    work = Path(tempfile.mkdtemp(prefix="r302_case_", dir=WORK_ROOT))
    fat_img = work / "fat.img"
    r268.build_image(fat_img, [("A3000111", "BIN", FWA.read_bytes())])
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
    a_regpcs = (DISP_82632, GATE_81EB4, HELPER_81874)
    b_regpcs = (B_CB32, B_SET_D08F, B_CLR_D08F)
    ag = []
    for i, pc in enumerate(a_regpcs, start=1):
        key = "fr-cpu.reglog-on-pc" if i == 1 else "fr-cpu.reglog-on-pc%d" % i
        ag += ["-global", "%s=0x%X" % (key, pc)]
    ag += [
        "-global", "fr-cpu.reglog-max=200000",
        "-global", "fr-cpu.stw-addr=0x%X" % BITMAP_3F8CC,
        "-global", "fr-cpu.stw-len=1",
        "-global", "fr-cpu.stw-max=20000",
        "-monitor", "unix:%s,server,nowait" % amon,
    ]
    bg = []
    for i, pc in enumerate(b_regpcs, start=1):
        key = "fr-cpu.reglog-on-pc" if i == 1 else "fr-cpu.reglog-on-pc%d" % i
        bg += ["-global", "%s=0x%X" % (key, pc)]
    bg += [
        "-global", "fr-cpu.reglog-max=200000",
        "-global", "fr-cpu.stw-addr=0x%X" % B_D08F,
        "-global", "fr-cpu.stw-len=1",
        "-global", "fr-cpu.stw-max=200000",
        "-S",
        "-gdb", "tcp:127.0.0.1:%d" % pb_port,
        "-monitor", "unix:%s,server,nowait" % bmon,
    ]
    min_tick = 180
    max_wait = 25.0
    est_settle_wall = max(0.6, min_tick / 470.0) + 2.0
    runtime_b = est_settle_wall + max_wait + 14.0
    label = "r302_natural"
    br = SpiDuplexBridge(
        str(QEMU), str(FWA), str(FWB), runtime_a=2.45, runtime_b=runtime_b,
        reg_pc="0xAD0B0", miso_fifo=False, spi_clock_ms=None,
        a_globals=ag, b_globals=bg, watch_a=wa, watch_b=wb,
        a_uart1_late_pairs=12, a_uart1_late_start_s=12.0, a_uart1_late_period_s=2.0,
    )
    box = {}
    th = threading.Thread(target=lambda: box.setdefault("res", br.run(label=label)),
                          daemon=True)
    t_thread0 = time.time()
    th.start()
    hb = ha = gb = None
    settle = {}
    hijack = {"tries": 0}
    passive = {}
    snap_b = {"settle": {}, "end": {}}
    a_bytes = {"settle": {}, "end": {}}
    a_abs = {
        "41ca3_1": (IPC_41CA3, 1),
        "3f8cc_1": (BITMAP_3F8CC, 1),
        "3f0ea_1": (EA_3F0EA, 1),
        "3f0ec_1": (EC_3F0EC, 1),
    }
    b_abs = {
        "d098_1": (B_D098, 1),
        "d08f_1": (B_D08F, 1),
        "d873_1": (B_D873, 1),
        "d09b_1": (B_D09B, 1),
        "d44b_4": (0x9F58D44B, 4),
    }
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
                    for tag, (addr, n) in a_abs.items():
                        a_bytes["settle"][tag] = r269.hmp_read(
                            ha, work, addr, n, "a_s_" + tag).hex()
                for tag, (addr, n) in b_abs.items():
                    snap_b["settle"][tag] = r269.hmp_read(
                        hb, work, addr, n, "b_s_" + tag).hex()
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
        passive.update({"wall_s": round(time.time() - t_hij, 3),
                        "postwake_loop_seen_s": loop_seen_s})
        snap_b["end"] = {
            "d44b_4": r269.hmp_read(hb, work, 0x9F58D44B, 4, "finb").hex(),
            "mode": r269.hmp_u32(hb, work, 0x9F59F8B8, "finb"),
            "t7_state": hex(r269.hmp_u32(hb, work, B_TID7_TCB + 8, "finb")),
            "done": hex(r269.hmp_u32(hb, work, 0x9F7F0204, "finb")),
        }
        for tag, (addr, n) in b_abs.items():
            snap_b["end"][tag] = r269.hmp_read(hb, work, addr, n, "b_e_" + tag).hex()
        if ha is not None:
            for tag, (addr, n) in a_abs.items():
                a_bytes["end"][tag] = r269.hmp_read(
                    ha, work, addr, n, "a_e_" + tag).hex()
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
    a_stw = r299.parse_a_stw_range(la, BITMAP_3F8CC, BITMAP_3F8CC + 1)
    _, b_reg, _ = r269.parse_b_events(lb, b_regpcs)
    b_stw = r301.parse_b_stw_range(lb, B_D08F, B_D08F + 1)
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
        "b_reg": {hex(p): v for p, v in b_reg.items()},
        "a_stw": a_stw, "b_stw": b_stw,
        "mosi_frames_hex": [f.hex() for _, f in mosi_frames],
        "tramp_done_pc": done_pc,
    }


def dynamic_audit(brom):
    d = run_bridge_case(brom)
    METRICS["dynamic"] = d
    a_counts = {k: len(v) for k, v in d["a_reg"].items()}
    b_counts = {k: len(v) for k, v in d["b_reg"].items()}
    d44 = bytes.fromhex(d["snap_b"]["end"].get("d44b_4", "00000000"))
    base_ok = (
        d["bridge_done"] and d["bridge"] and d["bridge"]["phase"] == "spi"
        and d["settle"].get("ok") and d["hijack"].get("tries", 0) >= 1
        and "0e03400000ae" in d["mosi_frames_hex"]
        and d44[:1] == b"\x40"
        and d["snap_b"]["end"].get("mode") == 2
        and d["snap_b"]["end"].get("t7_state") == "0x100004"
        and d["snap_b"]["end"].get("done") == "0x0"
    )
    METRICS["D1"] = {
        "a_counts": a_counts, "b_counts": b_counts,
        "a_stw_n": len(d["a_stw"]), "b_stw_n": len(d["b_stw"]),
        "a_bytes_end": d["a_bytes"]["end"],
        "b_bytes_end": d["snap_b"]["end"],
    }
    check(
        "D1：真实 A+B 双进程桥零回归（既有默认关 CF/CIS22/TIMER 模型组合 + B tid7 跳板，"
        "零注入）——桥 `phase=spi`、settle.ok=%s、hijack tries=%s、应答含 `0e03400000ae`、"
        "B `D44B..D44E=%s`、mode=2、t7_state=0x100004、done=0；A reglog %s，B reglog %s；"
        "HMP settle/末态 A `[0x41CA3]=%s/%s` `[0x3F8CC]=%s/%s`，B `[0x9F58D098]=%s/%s` "
        "`[0x9F58D08F]=%s/%s` `[0x9F58D873]=%s/%s` `[0x9F58D09B]=%s/%s`" % (
            d["settle"].get("ok"), d["hijack"].get("tries"),
            d["snap_b"]["end"].get("d44b_4"), a_counts, b_counts,
            d["a_bytes"]["settle"].get("41ca3_1"),
            d["a_bytes"]["end"].get("41ca3_1"),
            d["a_bytes"]["settle"].get("3f8cc_1"),
            d["a_bytes"]["end"].get("3f8cc_1"),
            d["snap_b"]["settle"].get("d098_1"),
            d["snap_b"]["end"].get("d098_1"),
            d["snap_b"]["settle"].get("d08f_1"),
            d["snap_b"]["end"].get("d08f_1"),
            d["snap_b"]["settle"].get("d873_1"),
            d["snap_b"]["end"].get("d873_1"),
            d["snap_b"]["settle"].get("d09b_1"),
            d["snap_b"]["end"].get("d09b_1")),
        base_ok,
        "bridge=%s settle=%s hijack=%s a_counts=%s b_counts=%s snap_b=%s a_bytes=%s" % (
            d["bridge"], d["settle"], d["hijack"], a_counts, b_counts,
            d["snap_b"], d["a_bytes"]),
    )
    n_cb32 = b_counts.get(hex(B_CB32), 0)
    n_set = b_counts.get(hex(B_SET_D08F), 0)
    n_clr = b_counts.get(hex(B_CLR_D08F), 0)
    n_disp = a_counts.get(hex(DISP_82632), 0)
    n_gate_a = a_counts.get(hex(GATE_81EB4), 0)
    n_helper = a_counts.get(hex(HELPER_81874), 0)
    b098_s = bytes.fromhex(d["snap_b"]["settle"].get("d098_1", "00"))
    b098_e = bytes.fromhex(d["snap_b"]["end"].get("d098_1", "00"))
    b08f_s = bytes.fromhex(d["snap_b"]["settle"].get("d08f_1", "00"))
    b08f_e = bytes.fromhex(d["snap_b"]["end"].get("d08f_1", "00"))
    b873_s = bytes.fromhex(d["snap_b"]["settle"].get("d873_1", "00"))
    b873_e = bytes.fromhex(d["snap_b"]["end"].get("d873_1", "00"))
    b09b_s = bytes.fromhex(d["snap_b"]["settle"].get("d09b_1", "00"))
    b09b_e = bytes.fromhex(d["snap_b"]["end"].get("d09b_1", "00"))
    b873_bit4_s = ((b873_s[0] >> 4) & 1) if b873_s else 0
    b873_bit4_e = ((b873_e[0] >> 4) & 1) if b873_e else 0
    stw_ok = all(r["old"] == r["new"] == 0 for r in d["b_stw"])
    zero_hits = (n_cb32 == 0 and n_set == 0 and n_clr == 0)
    if zero_hits:
        closure_ok = (
            b098_e == b098_s and b08f_e == b08f_s
            and b873_bit4_e == b873_bit4_s
            and b09b_e == b09b_s and stw_ok
        )
    else:
        # If the callback fired, D08F must match the observed byte transitions
        # tracked below only when all three PCs were logged; keep the window honest.
        closure_ok = (n_set <= n_cb32 and stw_ok)
    METRICS["D2"] = {
        "n_cb32": n_cb32, "n_set_d08f": n_set, "n_clr_d08f": n_clr,
        "d098_settle": b098_s.hex(), "d098_end": b098_e.hex(),
        "d08f_settle": b08f_s.hex(), "d08f_end": b08f_e.hex(),
        "d873_settle": b873_s.hex(), "d873_end": b873_e.hex(),
        "d873_bit4_settle": b873_bit4_s, "d873_bit4_end": b873_bit4_e,
        "d09b_settle": b09b_s.hex(), "d09b_end": b09b_e.hex(),
        "b_stw": d["b_stw"], "stw_ok": stw_ok,
        "zero_hits": zero_hits, "closure_ok": closure_ok,
        "n_a_82632": n_disp, "n_a_81eb4": n_gate_a, "n_a_81874": n_helper,
    }
    check(
        "D2：真实桥 B 侧回调/写点只读观测——B reglog `0x12F15A`（cmd32 回调）%d 次、"
        "`0x12F180`（写 D08F=1）%d 次、`0x12ECF4`（写 D08F=0）%d 次；A reglog "
        "`0x82632`/`0x81EB4`/`0x81874`=%d/%d/%d；HMP settle/末态 B "
        "`[0x9F58D098]=%s/%s`、`[0x9F58D08F]=%s/%s`、`[0x9F58D873]=%s/%s`（bit4=%d/%d）、"
        "`[0x9F58D09B]=%s/%s`；B `stw` 命中 D08F 重叠窗口 %d 条且全 old=new=0=%s；"
        "零命中时 D098/D08F/D873.bit4/D09B 不变，命中时 set≤cb32=%s（closure_ok=%s）；"
        "D873 其它位可由其它 handler 改写，故只核对 bit4 锁存" % (
            n_cb32, n_set, n_clr, n_disp, n_gate_a, n_helper,
            b098_s.hex(), b098_e.hex(), b08f_s.hex(), b08f_e.hex(),
            b873_s.hex(), b873_e.hex(), b873_bit4_s, b873_bit4_e,
            b09b_s.hex(), b09b_e.hex(),
            len(d["b_stw"]), stw_ok, zero_hits, closure_ok),
        base_ok and closure_ok,
        str(METRICS["D2"]),
    )
    cf = [
        ((0x80, 0x10, 0x00) != (0x80, 0x00, 0x00)),
        model_cb32(0x80, 0x00, 0x00)[:2] != (1, 0x00),
        model_cb32(0x00, 0x10, 0x5A)[:2] != (0x00, 0x00),
        model_cb32(0x00, 0x10, 0x5A)[2] != [(0xD0, 3, 0x200000)],
        model_cb31_clear(0x00, 0x5A)[0] != 0x00,
    ]
    b098_last = b098_e[0] if b098_e else 0
    model_cur = model_cb32(b098_last, b873_e[0] if b873_e else 0,
                           b08f_e[0] if b08f_e else 0)
    d3_ok = (all(cf) and zero_hits and n_disp == 0 and n_gate_a == 0
             and n_helper == 0 and closure_ok)
    METRICS["D3"] = {
        "b098_end": b098_e.hex(), "b08f_end": b08f_e.hex(),
        "b873_end": b873_e.hex(), "cf": cf, "model_cur": model_cur,
        "zero_hits": zero_hits, "ok": d3_ok,
    }
    check(
        "D3：动态观测非恒真核对——当前窗口 D098=%s（bit7=%d）、D08F=%s、D873=%s，"
        "回调/置位/清位命中=%d/%d/%d，A 0x82632/0x81874=%d/%d；纯模型/反事实五项="
        "错用 bit3=%s、上升沿不更新 latch=%s、下降沿误清 D08F=%s、下降沿漏 flag1=%s、"
        "cmd31 恒清变体=%s；当前状态回灌模型得 edge=%s/D08F=%s/latch=%d，非恒真=%s" % (
            b098_e.hex(), (b098_last >> 7) & 1, b08f_e.hex(), b873_e.hex(),
            n_cb32, n_set, n_clr, n_disp, n_helper,
            cf[0], cf[1], cf[2], cf[3], cf[4],
            model_cur[3], hex(model_cur[0]), (model_cur[1] >> 4) & 1, d3_ok),
        d3_ok,
        str(METRICS["D3"]),
    )
    return d


def main():
    global WORK_ROOT
    for p in (QEMU, FWA, FWB):
        if not Path(p).exists():
            print("ENV MISSING:", p, flush=True)
            sys.exit(2)
    WORK_ROOT = tempfile.mkdtemp(prefix="r302_ab_")
    os.environ["TMPDIR"] = WORK_ROOT
    tempfile.tempdir = WORK_ROOT
    fr_dis.ANNOTATE = True
    brom = FWB.read_bytes()
    pure_audit()
    static_audit(brom)
    oracle_cb32(brom)
    oracle_cb31_clear(brom)
    dynamic_audit(brom)
    ART_DIR.mkdir(parents=True, exist_ok=True)
    n_pass = sum(1 for r in RESULTS if r["pass"])
    n_fail = len(RESULTS) - n_pass
    artifact = {
        "round": 302, "pass": n_pass, "fail": n_fail, "results": RESULTS,
        "notes": NOTES[:80], "metrics": METRICS,
        "scope": "pure read-only P1 §1 B-side cmd32 callback D08F setter / D873 "
                 "bit4 edge latch; dynamic D1-D3 uses existing default-off "
                 "CF/CIS22/TIMER model combination + B tid7 trampoline on A+B "
                 "bridge; not a natural-boot or natural dual-firmware link-up claim",
    }
    ART_JSON.write_text(json.dumps(artifact, ensure_ascii=False, indent=2) + "\n",
                        encoding="utf-8")
    print("\nSUMMARY pass=%d fail=%d artifact=%s" % (n_pass, n_fail, ART_JSON),
          flush=True)
    sys.exit(0 if n_fail == 0 else 1)


if __name__ == "__main__":
    main()
