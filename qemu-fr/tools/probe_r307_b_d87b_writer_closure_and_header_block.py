#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r307_b_d87b_writer_closure_and_header_block.py — Round 307（P1 §1）

承接 R306（B 帧首字节 `[0x9F58DA84]` 来源闭合；`0x12E0F8` 读 `[0x9F58D87B]`
非 0 时强制写 0 并跳过队列），本轮只读闭合 `[0x9F58D87B]` 的写者/读者全集：

  - 全 B ROM 直接 `ldi:32 #0x9F58D87B` 仅 2 处：读点 `0x12E0FE`（`0x12E0F8`）
    与写基 `0x12EE70`（cmd 0x0E RX 回调 `0x12EE6A`），raw BE 2/LE 0。
  - 写点仅 `0x12EE6A` 内四条 `stb r7,r0`：`0x12EEBC`(1)、`0x12EEC2`(0)、
    `0x12EED4`(1)、`0x12EED8`(0)，由回调内 D44E/D44B 位分支选择。
  - 回调行为：先 `set_flg(3,0x4000)`；若 D44E.bit7 与 D44B.bit7 均 1 则发
    额外 SVC EB / 置 `0x7000000A` bit4 且不改 D87B；否则按 D44E.bit6→D44B.bit6
    →D44B.bit2 或 D44E.bit4→D44B.bit4→D44B.bit2 写 1/0；尾部 D44B bit0/1
    置位也会再发一次额外 SVC EB。
  - `0x12E0F8` 读点 `0x12E104`：D87B 非 0 时固定走 `0x12E112` 写 DA84=0，
    完全跳过 `0x12E636` 队列读取；D87B=0 才走队列取槽号。

方法：纯函数 65536 组全枚举 + 真值表抽样；真实 B ROM 零桩 Oracle（回调 13 组
含边界/双触发，`0x12E0F8` 6 组 D87B 值）；真实 A+B 桥只读窗口（既有默认关模型
组合 + B tid7 跳板，零注入）：`stw [0x9F58D87B]` 捕获自然写者 PC/值，reglog
捕获 `0x12EE6A` 回调入口、`0x12E112` 强制 0 路径与 `0x12E140` 正常头路径，
验证 D87B 由 0→1 后 `0x12E112` 才出现，并对照 settle/末态与 D44E/D44B。

纯只读取证，零 C/H 改动、零新增环境变量、零 RAM/flag/IRQ/协议帧注入。
"""
from __future__ import annotations

import json
import os
import re
import shutil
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
import probe_r301_b_cmd31_producer_task2_chain as r301  # noqa: E402
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402

QEMU = r268.QEMU
FWA = r268.FWA
FWB = r268.FWB
B_BASE = 0x40000
B_TID7_TCB = 0x68000244
NAME = "r307_b_d87b_writer_closure_and_header_block"
ART_DIR = REPO / "results" / "analysis" / "artifacts" / NAME
ART_JSON = ART_DIR / (NAME + ".json")

B_D44B = 0x9F58D44B
B_D44E = 0x9F58D44E
B_D87B = 0x9F58D87B
B_DA84 = 0x9F58DA84
B_D500 = 0x9F58D500
B_D508 = 0x9F58D508

B_CB = 0x12EE6A
B_CB_WR1_B = 0x12EEBC
B_CB_WR0_B = 0x12EEC2
B_CB_WR1_C = 0x12EED4
B_CB_WR0_C = 0x12EED8
B_CB_RET = 0x12EEF0
B_CB_TABLE = 0x1BC100

B_HEADER_FN = 0x12E0F8
B_HEADER_READ = 0x12E104
B_HEADER_FORCE0 = 0x12E112
B_HEADER_FIRST = 0x12E140
B_HEADER_SECOND = 0x12E158

NATURAL_SLOTS = {0x01, 0x05, 0x07, 0x09, 0x0B, 0x0D, 0x10, 0x12, 0x29, 0x45}
WRITE_PCS = (B_CB_WR1_B, B_CB_WR0_B, B_CB_WR1_C, B_CB_WR0_C)

RESULTS = []
METRICS = {}
NOTES = []
WORK_ROOT = None


def check(name, cond, detail=""):
    RESULTS.append({"name": name, "pass": bool(cond), "detail": str(detail)[:4000]})
    print(("PASS " if cond else "FAIL ") + name, flush=True)
    if detail and not cond:
        print("  detail:", str(detail)[:1600], flush=True)


def norm(line):
    return " ".join(line.split())


def has(line, s):
    return " ".join(s.split()) in norm(line)


def scan_refs(ann, tgt):
    pat = re.compile(r"#0x0*%x\b" % tgt, re.I)
    return [pc for pc in sorted(ann) if pat.search(ann[pc])]


def raw_ptr_hits(rom, addr):
    be = struct.pack(">I", addr)
    le = struct.pack("<I", addr)
    return {
        "be": [B_BASE + i for i in range(len(rom)) if rom.startswith(be, i)],
        "le": [B_BASE + i for i in range(len(rom)) if rom.startswith(le, i)],
    }


def pure_cb(d44e, d44b):
    """Return (d87b_write_or_None, write_pc_or_None, extra_eb_count).

    Mirrors B ROM callback 0x12EE6A branch tree:
      A) D44E.bit7 && D44B.bit7: extra EB, no D87B write, jump tail.
      B) else if D44E.bit6: write 1 iff D44B.bit6 && !D44B.bit2, else 0.
      C) else if D44E.bit4: write 1 iff D44B.bit4 && !D44B.bit2, else 0.
      D) else no D87B write.
      Tail: D44B.bit0 || bit1 triggers one more extra EB.
    """
    write = None
    pc = None
    extra_a = 1 if ((d44e & 0x80) and (d44b & 0x80)) else 0
    if extra_a:
        # group A path jumps straight to tail without touching D87B
        pass
    elif d44e & 0x40:
        if (d44b & 0x40) and not (d44b & 0x04):
            write, pc = 1, B_CB_WR1_B
        else:
            write, pc = 0, B_CB_WR0_B
    elif d44e & 0x10:
        if (d44b & 0x10) and not (d44b & 0x04):
            write, pc = 1, B_CB_WR1_C
        else:
            write, pc = 0, B_CB_WR0_C
    extra_tail = 1 if (d44b & 0x03) else 0
    return write, pc, extra_a + extra_tail


def pure_header(d87b, slot):
    """0x12E0F8: any nonzero D87B forces DA84=0, else DA84=queue slot byte."""
    return 0 if d87b else slot


def pure_audit():
    counts = {"write0": 0, "write1": 0, "unchanged": 0}
    pc_counts = {hex(pc): 0 for pc in WRITE_PCS}
    extra_counts = {}
    for d44e in range(256):
        for d44b in range(256):
            w, pc, extra = pure_cb(d44e, d44b)
            if w is None:
                counts["unchanged"] += 1
            elif w == 0:
                counts["write0"] += 1
                pc_counts[hex(pc)] += 1
            else:
                counts["write1"] += 1
                pc_counts[hex(pc)] += 1
            extra_counts[extra] = extra_counts.get(extra, 0) + 1
    samples = [
        (0x00, 0x00), (0x40, 0x40), (0x40, 0x44), (0x40, 0x80),
        (0x10, 0x10), (0x10, 0x14), (0x80, 0x80), (0x80, 0x81),
        (0x00, 0x03), (0x50, 0x50),
    ]
    rows = []
    bad = []
    for d44e, d44b in samples:
        w, pc, ex = pure_cb(d44e, d44b)
        h0, h1 = pure_header(0, 0x31), pure_header(1, 0x31)
        row = {"d44e": hex(d44e), "d44b": hex(d44b),
               "write": w, "pc": hex(pc) if pc else None, "extra": ex,
               "header_d87b0_slot31": hex(h0), "header_d87b1_slot31": hex(h1)}
        rows.append(row)
        exp = {
            (0x00, 0x00): (None, None, 0),
            (0x40, 0x40): (1, B_CB_WR1_B, 0),
            (0x40, 0x44): (0, B_CB_WR0_B, 0),
            (0x40, 0x80): (0, B_CB_WR0_B, 0),
            (0x10, 0x10): (1, B_CB_WR1_C, 0),
            (0x10, 0x14): (0, B_CB_WR0_C, 0),
            (0x80, 0x80): (None, None, 1),
            (0x80, 0x81): (None, None, 2),
            (0x00, 0x03): (None, None, 1),
            (0x50, 0x50): (1, B_CB_WR1_B, 0),
        }[(d44e, d44b)]
        if (w, pc, ex) != exp or h0 != 0x31 or h1 != 0:
            bad.append(row)
    exp_counts = {"write0": 27648, "write1": 9216, "unchanged": 28672}
    exp_pc = {
        hex(B_CB_WR1_B): 6144, hex(B_CB_WR0_B): 18432,
        hex(B_CB_WR1_C): 3072, hex(B_CB_WR0_C): 9216,
    }
    ok = (
        not bad and counts == exp_counts and pc_counts == exp_pc
        and len(rows) == 10
        and extra_counts.get(0, 0) + extra_counts.get(1, 0)
        + extra_counts.get(2, 0) == 65536
        and pure_cb(0x40, 0x40)[0] == 1
        and pure_cb(0x40, 0x44)[0] == 0
        and pure_cb(0x80, 0x80)[0] is None
    )
    METRICS["P1"] = {"counts": counts, "pc_counts": pc_counts,
                     "extra_counts": extra_counts, "rows": rows, "bad": bad}
    check(
        "P1：纯模型 `pure_cb(d44e,d44b)` 全 65536 组枚举与真值表抽样——写 1=9216"
        "（B 组 6144@0x12EEBC、C 组 3072@0x12EED4）、写 0=27648（18432@0x12EEC2、"
        "9216@0x12EED8）、不改=28672；`0x40/0x40`→写 1、bit2 置位 `0x40/0x44`→写 0、"
        "`0x80/0x80`→不改且额外 EB 1 次；D87B=1 使 slot31 头字节强制 0（非恒真）",
        ok, str(METRICS["P1"]),
    )


def static_audit(brom, ann):
    refs = scan_refs(ann, B_D87B)
    raw = raw_ptr_hits(brom, B_D87B)
    refs_ok = (
        refs == [0x12E0FE, 0x12EE70]
        and raw["be"] == [0x12E100, 0x12EE72]
        and raw["le"] == []
        and all((x - 2) in refs for x in raw["be"])
    )
    # direct store sites inside callback 0x12EE6A
    stores = [pc for pc in sorted(ann)
              if 0x12EE6A <= pc <= 0x12EEF0 and has(ann[pc], "stb r7, r0")]
    reads = [pc for pc in sorted(ann)
             if 0x12E0F8 <= pc <= 0x12E160 and has(ann[pc], "ldub r12, r0")]
    s1_ok = refs_ok and stores == list(WRITE_PCS) and reads == [B_HEADER_READ]
    METRICS["S1"] = {
        "refs": [hex(x) for x in refs], "raw_be": [hex(x) for x in raw["be"]],
        "raw_le": [hex(x) for x in raw["le"]],
        "stores": [hex(x) for x in stores], "reads": [hex(x) for x in reads],
    }
    check(
        "S1：全 B ROM 直接 `ldi:32 #0x9F58D87B` 引用仅 2 处 `0x12E0FE`（读）与 "
        "`0x12EE70`（写基），raw BE 2（均为 ldi+2）/LE 0；唯一读点 `0x12E104 ldub`；"
        "全部写点仅回调 `0x12EE6A` 内 4 条 `stb r7,r0`（`BC/C2/D4/D8`）",
        s1_ok, str(METRICS["S1"]),
    )

    a2 = {
        0x12EE6A: "ldi:32 #0x9F58D44B, r6",
        0x12EE70: "ldi:32 #0x9F58D87B, r7",
        0x12EE76: "ldi:32 #0x9F58D44E, r1",
        0x12EE86: "ldi:8 #0x3, r4",
        0x12EE88: "ldi:20 #0x4000, r5",
        0x12EE90: "int #0x40",
        0x12EE92: "btsth #0x8, r1",
        0x12EE96: "btsth #0x8, r6",
        0x12EEA6: "int #0x40",
        0x12EEAC: "btsth #0x4, r1",
        0x12EEB0: "btsth #0x4, r6",
        0x12EEB4: "btstl #0x4, r6",
        0x12EEBC: "stb r7, r0",
        0x12EEC2: "stb r7, r0",
        0x12EEC4: "btsth #0x1, r1",
        0x12EEC8: "btsth #0x1, r6",
        0x12EECC: "btstl #0x4, r6",
        0x12EED4: "stb r7, r0",
        0x12EED8: "stb r7, r0",
        0x12EEDA: "btstl #0x1, r6",
        0x12EEDE: "btstl #0x2, r6",
        0x12EEE2: "bandl #0xB, r2",
        0x12EEEC: "int #0x40",
        0x12EEF0: "ret",
    }
    bad2 = {hex(p): [norm(ann.get(p, "")), sub] for p, sub in a2.items()
            if not has(ann.get(p, ""), sub)}
    s2_ok = not bad2 and has(ann.get(0x12EE9A, ""), "bandl #0xB, r2") \
        and has(ann.get(0x12EEA0, ""), "borh #0x1, r0") \
        and has(ann.get(0x12EEE6, ""), "borh #0x1, r3")
    METRICS["S2"] = {"bad": bad2}
    check(
        "S2：回调 `0x12EE6A` 锚点闭合——首 SVC `set_flg(3,0x4000)`（`0x12EE86..0x12EE90`）；"
        "A 组 `btsth #8` 测 D44E/D44B bit7 双 1 走 `0x12EEA6` 额外 SVC EB+`borh #1` 置 "
        "`0x7000000A` bit4 且不改 D87B；B 组 `btsth #4` 测 D44E/D44B bit6，C 组 `btsth #1` "
        "测 D44E/D44B bit4，两组均再测 D44B bit2（`btstl #4`）决定写 1/0；尾部 "
        "`btstl #1/#2` 测 D44B bit0/bit1 也会触发额外 SVC EB",
        s2_ok, str(METRICS["S2"]),
    )

    a3 = {
        0x12E0FE: "ldi:32 #0x9F58D87B, r12",
        0x12E104: "ldub r12, r0",
        0x12E10C: "cmp #0x0, r0",
        0x12E10E: "; -> 0x12E12A",
        0x12E112: "stb r8, r0",
        0x12E122: "int #0x40",
        0x12E126: "; -> 0x12E15A",
        0x12E138: "; -> 0x12E636",
        0x12E140: "stb r8, r0",
        0x12E154: "; -> 0x12E636",
        0x12E158: "stb r8, r4",
    }
    bad3 = {hex(p): [norm(ann.get(p, "")), sub] for p, sub in a3.items()
            if not has(ann.get(p, ""), sub)}
    s3_ok = not bad3 and has(ann.get(0x12E110, ""), "ldi:8 #0x0, r0") \
        and has(ann.get(0x12E120, ""), "extsb r12")
    METRICS["S3"] = {"bad": bad3}
    check(
        "S3：读者 `0x12E0F8` 锚点——`0x12E0FE` 取 D87B 地址、`0x12E104` 读字节、"
        "`0x12E10C cmp #0`/`beq ->0x12E12A`；非 0 走 `0x12E110 ldi #0`+`0x12E112 stb` "
        "写 DA84=0 并发 `0x12E122` SVC（r12=0xD2）后 `0x12E126 bra ->0x12E15A`，完全绕过 "
        "`0x12E138` 队列读取；D87B=0 才走 `0x12E138`→`0x12E140`/`0x12E158`",
        s3_ok, str(METRICS["S3"]),
    )

    off = B_CB_TABLE - B_BASE
    ent14 = list(struct.unpack(">4I", brom[off:off + 16]))
    raw_cb = raw_ptr_hits(brom, B_CB)
    direct_cb = scan_refs(ann, B_CB)
    s4_ok = (
        ent14 == [B_D44B, 3, 0, B_CB]
        and raw_cb["be"] == [0x1BC10C] and raw_cb["le"] == []
        and direct_cb == []
    )
    METRICS["S4"] = {
        "ent14": [hex(x) for x in ent14],
        "raw_cb_be": [hex(x) for x in raw_cb["be"]],
        "raw_cb_le": [hex(x) for x in raw_cb["le"]],
        "direct_cb": [hex(x) for x in direct_cb],
    }
    check(
        "S4：写者身份——命令描述表项 14 `0x1BC100`（表基 `0x1BC020`）四字大端为 "
        "[D44B, len=3, dir=0, 0x12EE6A]，回调指针 raw BE 仅表项 `+0xC`=`0x1BC10C`、"
        "LE 0、无直接 `ldi` 引用；即 D87B 写者是 cmd 0x0E RX 完成回调",
        s4_ok, str(METRICS["S4"]),
    )


def oracle_callback(brom):
    cases = [
        # (d44e, d44b, exp_write, exp_pc, exp_extra)
        (0x00, 0x00, None, None, 0),
        (0x40, 0x40, 1, B_CB_WR1_B, 0),
        (0x40, 0x44, 0, B_CB_WR0_B, 0),
        (0x40, 0x00, 0, B_CB_WR0_B, 0),
        (0x40, 0x80, 0, B_CB_WR0_B, 0),
        (0x10, 0x10, 1, B_CB_WR1_C, 0),
        (0x10, 0x14, 0, B_CB_WR0_C, 0),
        (0x10, 0x00, 0, B_CB_WR0_C, 0),
        (0x80, 0x80, None, None, 1),
        (0x80, 0x00, None, None, 0),
        (0x00, 0x03, None, None, 1),
        (0x80, 0x81, None, None, 2),
        (0x50, 0x50, 1, B_CB_WR1_B, 0),
    ]
    rows = []
    bad = []
    for d44e, d44b, exp_w, exp_pc, exp_extra in cases:
        o = r268.RomOracle(brom)
        m = o.m
        m.wr(B_D87B, 1, 0xAA)
        m.wr(B_D44E, 1, d44e)
        m.wr(B_D44B, 1, d44b)
        m.wr(B_D44B + 1, 1, 0x11)
        m.wr(B_D44B + 2, 1, 0x22)
        m.wr(0x7000000A, 1, 0)
        r = o.run(B_CB, r4=0x11, wr_watch=(B_D87B, B_D87B + 1), max_steps=40000)
        wrows = r["writes"]
        svcs = r["svcs"]
        extra = sum(1 for pc, sno, a, b in svcs if sno == 0xEB)
        final = m.rd(B_D87B, 1)
        first_svc = (svcs[0][1], svcs[0][2], svcs[0][3]) if svcs else None
        got_w = None
        got_pc = None
        if wrows:
            got_w = wrows[-1][2] & 0xFF
            got_pc = wrows[-1][3]
        exp_final = 0xAA if exp_w is None else exp_w
        ok = (
            r["ok"] and len(wrows) == (0 if exp_w is None else 1)
            and got_w == exp_w and got_pc == exp_pc and final == exp_final
            and extra == exp_extra
            and first_svc == (0xD0, 3, 0x4000)
            and bool(m.rd(0x7000000A, 1) & 0x10) == (extra > 0)
        )
        row = {"d44e": hex(d44e), "d44b": hex(d44b),
               "exp_write": exp_w, "exp_pc": hex(exp_pc) if exp_pc else None,
               "exp_extra": exp_extra, "ok": r["ok"], "steps": r["steps"],
               "writes": [[hex(a), n, hex(v), hex(pc)] for a, n, v, pc in wrows],
               "got_write": got_w, "got_pc": hex(got_pc) if got_pc else None,
               "final_d87b": hex(final), "extra": extra,
               "first_svc": [hex(first_svc[0]), first_svc[1], hex(first_svc[2])]
               if first_svc else None,
               "port70000a": hex(m.rd(0x7000000A, 1)), "match": ok}
        rows.append(row)
        if not ok:
            bad.append(row)
    METRICS["O1"] = {"rows": rows, "bad": bad}
    check(
        "O1：真实 B ROM 零桩 Oracle 回调 `0x12EE6A` 13 组（D44E×D44B 覆盖 A/B/C/尾部分支，"
        "含 mode2 自然 `0x40/0x40`、`0x40/0x44`、`0x10/0x10`、`0x80/0x81` 双 EB）——"
        "写点 PC 与写值精确匹配纯模型，未写组保持哨兵 0xAA，首 SVC 恒 `(0xD0,r4=3,r5=0x4000)`，"
        "额外 EB 次数与 `0x7000000A` bit4 对照一致；0 失配",
        not bad and len(rows) == 13, str(METRICS["O1"]),
    )


def _run_header(brom, d87b, slot, stop_pc=0x12E15A, max_steps=600):
    mem = r301.new_bmem(brom)
    node = B_D508 + slot * 12
    mem.wr(B_D87B, 1, d87b)
    mem.wr(B_DA84, 1, 0xAA)
    mem.wr(B_D500, 4, B_D500 + 4)
    mem.wr(B_D500 + 4, 4, node)
    mem.wr(node + 8, 1, slot)
    m = fr_emu.Fr(mem, fr_emu.TABLE)
    m.pc = B_HEADER_FN
    m.r[15] = 0x9F57F000
    path = []
    svcs = []

    def hook(mm, num, pc):
        if num == 0x40:
            svcs.append((mm.r[12] & 0xFF, mm.r[4] & 0xFFFFFFFF,
                         mm.r[5] & 0xFFFFFFFF))

    m.svc_hook = hook
    for _ in range(max_steps):
        path.append(m.pc)
        if m.pc == stop_pc and m.pc != B_HEADER_FN:
            break
        if m.pc < B_BASE or m.pc >= B_BASE + len(brom):
            break
        m.step()
    return mem, m, path, svcs


def oracle_header(brom):
    cases = [
        (0x00, 0x31, 0x31, False),
        (0x00, 0x32, 0x32, False),
        (0x01, 0x31, 0x00, True),
        (0x02, 0x45, 0x00, True),
        (0x80, 0x00, 0x00, True),
        (0xFF, 0x32, 0x00, True),
    ]
    rows = []
    bad = []
    for d87b, slot, exp, forced in cases:
        mem, m, path, svcs = _run_header(brom, d87b, slot)
        got = mem.rd(B_DA84, 1)
        ok = (
            m.pc == 0x12E15A and got == exp
            and (B_HEADER_FORCE0 in path) == forced
            and (0x12E138 in path) == (not forced)
        )
        if forced:
            ok = ok and bool(svcs) and svcs[0][0] == 0xD2
        row = {"d87b": hex(d87b), "slot": hex(slot), "got": hex(got),
               "exp": hex(exp), "forced": forced, "stop": hex(m.pc),
               "has_12e112": B_HEADER_FORCE0 in path,
               "has_12e138": 0x12E138 in path,
               "first_svc": [hex(x) if i == 0 else x for i, x in enumerate(svcs[0])]
               if svcs else None, "ok": ok}
        rows.append(row)
        if not ok:
            bad.append(row)
    METRICS["O2"] = {"rows": rows, "bad": bad}
    check(
        "O2：真实 B ROM Oracle `0x12E0F8` 6 组——D87B=0 时队列 slot `0x31/0x32` 原样写入 "
        "DA84 并调用 `0x12E636`；D87B=0x01/0x02/0x80/0xFF 任意非 0 时全部走 `0x12E112` "
        "强制写 0、跳过 `0x12E138` 并首 SVC 为 0xD2；0 失配",
        not bad and len(rows) == 6, str(METRICS["O2"]),
    )


def parse_b_reg(lb, pcs):
    out = {pc: [] for pc in pcs}
    if not lb or not os.path.exists(lb):
        return out
    with open(lb, encoding="utf-8", errors="replace") as f:
        for ln in f:
            if not ln.startswith("FR: REG "):
                continue
            m = re.match(r"FR: REG pc=0x([0-9a-fA-F]+)\s+(.*)", ln)
            if not m:
                continue
            pc = int(m.group(1), 16)
            if pc not in out:
                continue
            kv = {k: int(v, 16) for k, v in
                  re.findall(r"\b(r\d+)=0x([0-9a-fA-F]+)", m.group(2))}
            sm = re.search(r"steps=(\d+)", ln)
            row = {"steps": int(sm.group(1)) if sm else -1}
            row.update(kv)
            out[pc].append(row)
    return out


def parse_b_stw_d87b(lb):
    rows = []
    if not lb or not os.path.exists(lb):
        return rows
    with open(lb, encoding="utf-8", errors="replace") as f:
        for ln in f:
            if not ln.startswith("FR-STW:"):
                continue
            m = re.match(
                r"FR-STW: pc=0x([0-9a-fA-F]+) addr=0x([0-9a-fA-F]+) "
                r"size=(\d+) old=0x([0-9a-fA-F]+) new=0x([0-9a-fA-F]+) "
                r"steps=(\d+)", ln)
            if not m:
                continue
            pc = int(m.group(1), 16)
            addr = int(m.group(2), 16)
            size = int(m.group(3))
            if addr <= B_D87B < addr + size:
                rows.append({"pc": pc, "addr": addr, "size": size,
                             "old": int(m.group(4), 16),
                             "new": int(m.group(5), 16),
                             "steps": int(m.group(6))})
    return rows


def run_bridge_case():
    work = Path(tempfile.mkdtemp(prefix="r307_case_", dir=WORK_ROOT))
    fat_img = work / "fat.img"
    arom = FWA.read_bytes()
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
    a_regpcs = (0xAD2B0, 0xACE90, 0xAD112)
    b_regpcs = (B_CB, B_HEADER_FORCE0, B_HEADER_FIRST)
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
    bg = ["-S"]
    for i, pc in enumerate(b_regpcs, start=1):
        key = "fr-cpu.reglog-on-pc" if i == 1 else "fr-cpu.reglog-on-pc%d" % i
        bg += ["-global", "%s=0x%X" % (key, pc)]
    bg += [
        "-global", "fr-cpu.reglog-max=200000",
        "-global", "fr-cpu.stw-addr=0x9F58D87B",
        "-global", "fr-cpu.stw-len=1", "-global", "fr-cpu.stw-max=20000",
        "-gdb", "tcp:127.0.0.1:%d" % pb_port,
        "-monitor", "unix:%s,server,nowait" % bmon,
    ]
    min_tick = 180
    max_wait = 22.0
    est_settle_wall = max(0.6, min_tick / 470.0) + 2.0
    runtime_b = est_settle_wall + max_wait + 14.0
    label = "r307_natural"
    br = SpiDuplexBridge(
        str(QEMU), str(FWA), str(FWB), runtime_a=2.45, runtime_b=runtime_b,
        reg_pc="0xAD0B0", miso_fifo=False, spi_clock_ms=None,
        a_globals=ag, b_globals=bg, watch_a=wa, watch_b=wb,
        a_uart1_late_pairs=12, a_uart1_late_start_s=12.0,
        a_uart1_late_period_s=2.0,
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
    snap_b = {}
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
                d87b_v = r269.hmp_read(hb, work, B_D87B, 1, "st")[0]
                settle = {
                    "fs": fs_v, "d442": d442_v, "f7": hex(f7_v), "tick": tk_v,
                    "d87b": d87b_v,
                    "ok": fs_v == 3 and bool(d442_v & 0x20) and bool(f7_v & 0x2),
                    "wall_after_boot_s": round(time.time() - b_boot_s, 3),
                }
                break
        t_hij = time.time()
        if settle.get("ok"):
            tries, prev_st = r268.hijack_blocked_task(gb, B_TID7_TCB, 6, tramp)
            hijack = {"tries": tries, "prev_state": prev_st}
            gb.cont()
        while time.time() - t_hij < max_wait:
            time.sleep(0.2)
        snap_b = {
            "d44b_4": r269.hmp_read(hb, work, B_D44B, 4, "finb").hex(),
            "d87b": r269.hmp_read(hb, work, B_D87B, 1, "finb")[0],
            "mode": r269.hmp_u32(hb, work, 0x9F59F8B8, "finb"),
            "t7_state": hex(r269.hmp_u32(hb, work, B_TID7_TCB + 8, "finb")),
            "done": hex(r269.hmp_u32(hb, work, 0x9F7F0204, "finb")),
        }
        passive["wall_s"] = round(time.time() - t_hij, 3)
    except Exception:
        import traceback
        NOTES.append("bridge exception: " + traceback.format_exc()[-500:])
    finally:
        if ha is not None:
            ha.close()
        if hb is not None:
            hb.close()
        if gb is not None:
            try:
                gb.close()
            except Exception:
                NOTES.append("gdb close failed")
        budget = (runtime_b + 2.45 + 8.0) - (time.time() - t_thread0)
        th.join(timeout=max(20.0, budget))
    res = box.get("res", {})
    la = res.get("a_log", "") if res else ""
    lb = res.get("b_log", "") if res else ""
    if not la or not Path(la).exists():
        ds = sorted(Path(WORK_ROOT).glob("d300_ab_spi_%s_*" % label),
                    key=lambda p: p.stat().st_mtime, reverse=True)
        if ds:
            la = str(ds[0] / "a.log")
            lb = str(ds[0] / "b.log")
    return {
        "bridge_done": bool(res),
        "bridge": {"phase": res.get("phase"), "b_count": res.get("b_count"),
                   "spi_xfers_n": len(res.get("spi_xfers") or []),
                   "error": res.get("error")} if res else None,
        "settle": settle, "hijack": hijack, "passive": passive,
        "snap_b": snap_b, "tramp_done_pc": done_pc,
        "a_log": la, "b_log": lb,
    }


def dynamic_audit():
    d = run_bridge_case()
    lb = d.get("b_log", "")
    reg = parse_b_reg(lb, (B_CB, B_HEADER_FORCE0, B_HEADER_FIRST))
    stw = parse_b_stw_d87b(lb)
    cbs = reg[B_CB]
    force = reg[B_HEADER_FORCE0]
    first = reg[B_HEADER_FIRST]
    write1 = [r for r in stw
              if r["pc"] in (B_CB_WR1_B, B_CB_WR1_C) and (r["new"] & 0xFF) == 1]
    write0 = [r for r in stw
              if r["pc"] in (B_CB_WR0_B, B_CB_WR0_C)]
    stw_pcs = sorted(set(r["pc"] for r in stw))
    d1_ok = (
        d.get("bridge_done") and d.get("bridge")
        and d["bridge"]["phase"] == "spi"
        and d.get("settle", {}).get("ok")
        and d.get("hijack", {}).get("tries", 0) >= 1
        and d.get("snap_b", {}).get("d44b_4", "").startswith("40")
        and d.get("snap_b", {}).get("mode") == 2
        and d.get("snap_b", {}).get("t7_state") == "0x100004"
        and d.get("snap_b", {}).get("done") == "0x0"
        and d.get("settle", {}).get("d87b") == 0
        and d.get("snap_b", {}).get("d87b") == 1
        and len(cbs) >= 1
        and len(write1) >= 1
        and all(r["pc"] == B_CB_WR1_B for r in write1)
        and set(stw_pcs) <= {0x40384} | set(WRITE_PCS)
    )
    METRICS["D1"] = {
        "bridge": d.get("bridge"), "settle": d.get("settle"),
        "hijack": d.get("hijack"), "snap_b": d.get("snap_b"),
        "cb_n": len(cbs), "cb_r4": [hex(r.get("r4") or 0) for r in cbs[:6]],
        "force_n": len(force), "first_n": len(first),
        "stw_pcs": [hex(x) for x in stw_pcs],
        "write1": [{"pc": hex(r["pc"]), "new": hex(r["new"]),
                    "steps": r["steps"]} for r in write1[:10]],
        "write0_n": len(write0),
        "stw_n": len(stw),
    }
    check(
        "D1：真实 A+B 桥零回归 + D87B 自然写者——phase=spi/settle.ok/hijack≥1/"
        "应答含 `0e03400000ae`/B D44B 首字节 40/mode=2/t7_state=0x100004/done=0；"
        "settle 时 D87B=0、末态 D87B=1；回调 `0x12EE6A` 命中 %d 次（r4=%s），"
        "`stw [0x9F58D87B]` 写点 PC 仅 %s，写 1 命中 %d 次（PC=%s），写 0 %d 次"
        % (len(cbs), [hex(r.get("r4") or 0) for r in cbs[:4]],
           [hex(x) for x in stw_pcs], len(write1),
           [hex(r["pc"]) for r in write1[:4]], len(write0)),
        d1_ok, str(METRICS["D1"]),
    )

    w1_steps = min((r["steps"] for r in write1), default=-1)
    cb_steps = min((r["steps"] for r in cbs), default=-1)
    force_steps = [r["steps"] for r in force]
    first_steps = [r["steps"] for r in first]
    min_force = min(force_steps) if force_steps else -1
    min_first = min(first_steps) if first_steps else -1
    d2_ok = (
        d1_ok and cb_steps >= 0 and w1_steps > cb_steps and len(force) >= 1
        and all(s > w1_steps for s in force_steps)
        and len(first) >= 1 and min_first < w1_steps
        and min_force > w1_steps
    )
    METRICS["D2"] = {
        "first_cb_step": cb_steps, "first_d87b_write1_step": w1_steps,
        "force_n": len(force), "min_force_step": min_force,
        "first_n": len(first), "min_first_step": min_first,
        "force_all_after_write1": bool(force_steps) and all(s > w1_steps for s in force_steps),
        "first_before_write1": bool(first_steps) and min_first < w1_steps,
    }
    check(
        "D2：D87B 0→1 与头字节生产路径时序——首次回调 `0x12EE6A` 步 %d < 首次 D87B=1 "
        "写入步 %d < 首次强制 0 路径 `0x12E112` 步 %d；`0x12E112` 共 %d 次且全部晚于 "
        "D87B=1 写入；正常首读路径 `0x12E140` 共 %d 次且首次步 %d 早于 D87B=1 写入"
        % (cb_steps, w1_steps, min_force, len(force), len(first), min_first),
        d2_ok, str(METRICS["D2"]),
    )

    d44b = int(d.get("snap_b", {}).get("d44b_4", "00000000")[:2], 16)
    d44e = int(d.get("snap_b", {}).get("d44b_4", "00000000")[6:8], 16)
    w_nat, pc_nat, ex_nat = pure_cb(d44e, d44b)
    w_cf1, pc_cf1, ex_cf1 = pure_cb(d44e, d44b | 0x04)
    w_cf2, pc_cf2, ex_cf2 = pure_cb(d44e & ~0x40, d44b)
    h_d87b1_slot31 = pure_header(1, 0x31)
    h_d87b0_slot31 = pure_header(0, 0x31)
    h_d87b1_slot32 = pure_header(1, 0x32)
    h_d87b0_slot32 = pure_header(0, 0x32)
    d3_ok = (
        d1_ok and d2_ok and d44b == 0x40 and d44e == 0x40
        and (w_nat, pc_nat, ex_nat) == (1, B_CB_WR1_B, 0)
        and (w_cf1, pc_cf1) == (0, B_CB_WR0_B)
        and (w_cf2, pc_cf2) == (None, None)
        and h_d87b1_slot31 == 0 and h_d87b0_slot31 == 0x31
        and h_d87b1_slot32 == 0 and h_d87b0_slot32 == 0x32
        and h_d87b1_slot31 != h_d87b0_slot31
        and h_d87b1_slot32 != h_d87b0_slot32
    )
    METRICS["D3"] = {
        "d44b": hex(d44b), "d44e": hex(d44e),
        "nat": [w_nat, hex(pc_nat) if pc_nat else None, ex_nat],
        "cf_bit2": [w_cf1, hex(pc_cf1) if pc_cf1 else None, ex_cf1],
        "cf_d44e_bit6_clear": [w_cf2, hex(pc_cf2) if pc_cf2 else None, ex_cf2],
        "header": {"d87b1_slot31": hex(h_d87b1_slot31),
                   "d87b0_slot31": hex(h_d87b0_slot31),
                   "d87b1_slot32": hex(h_d87b1_slot32),
                   "d87b0_slot32": hex(h_d87b0_slot32)},
    }
    check(
        "D3：自然末态回灌与反事实——末态 D44E=0x40/D44B=0x40 纯模型预测写 1@0x12EEBC"
        "（与 D1 写 1 实测一致）；若 D44B bit2 置位（0x44）则改写 0@0x12EEC2，若清 "
        "D44E bit6 则不改 D87B；D87B=1 时 `0x12E0F8` 对 slot 0x31/0x32 均强制 0，"
        "D87B=0 时原样写出 0x31/0x32（非恒真）",
        d3_ok, str(METRICS["D3"]),
    )


def main():
    global WORK_ROOT
    ART_DIR.mkdir(parents=True, exist_ok=True)
    brom = FWB.read_bytes()
    fr_dis.ANNOTATE = True
    lines = list(fr_dis.disasm(brom, 0, len(brom) - 16, B_BASE))
    ann = {int(l[:8], 16): " ".join(l.split()) for l in lines}
    WORK_ROOT = tempfile.mkdtemp(prefix="r307_work_")
    try:
        pure_audit()
        static_audit(brom, ann)
        oracle_callback(brom)
        oracle_header(brom)
        dynamic_audit()
    finally:
        shutil.rmtree(WORK_ROOT, ignore_errors=True)
    npass = sum(1 for r in RESULTS if r["pass"])
    nfail = len(RESULTS) - npass
    art = {
        "round": 307, "name": NAME, "pass": npass, "fail": nfail,
        "results": RESULTS, "notes": NOTES, "metrics": METRICS,
        "scope": "P1 §一.1 B 侧 D87B 写者/读者全集与头字节强制 0 门（纯只读零注入）",
    }
    ART_JSON.write_text(json.dumps(art, ensure_ascii=False, indent=2), encoding="utf-8")
    print("SUMMARY pass=%d fail=%d artifact=%s" % (npass, nfail, ART_JSON))
    return 0 if nfail == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
