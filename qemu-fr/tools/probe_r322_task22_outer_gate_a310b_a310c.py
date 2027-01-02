#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 322（P1 §1.2，承接 R4/R18/R23/R47/R270）：B 侧 Task 22 外层门控
`0x196222 → 0x199258` 与 `u8[0x9F5A106B]` 写者全景复扫（纯只读）。

核心发现（B3000112.bin，B_BASE=0x40000，大端，文件偏移 = VA - 0x40000）：
  1. `0x196222` 的真实调用目标是 `0x199258`（`0x196224 ldi:32 #0x199258,r12`
     + `0x19622A call r12`），不是 R4 旧报告写的 `0x198E18`（窗口内无该引用）；
     `r4 != 0` 时 `0x196230` 相对调用 `0x1961E0`。
  2. `0x199258` 是双字节非零与门：`r4 = (u8[0x9F5A310B] != 0) && (u8[0x9F5A310C] != 0)`。
     `0x199262 beq → 0x19926E ldi #0,r4`；`0x19926A bne:d → 0x199270` 的延迟槽
     `0x19926C ldi #1,r4` 在 `A310C==0` 落穿到 `0x19926E ldi #0,r4`，因此读取
     `u8[0x9F5A310B + 1]`（A310C）对返回值有真实贡献，不是冗余读。
  3. A310B/A310C 写点图：A310B 唯一置 1 `0x19930A`（在 `0x199272`）、唯一清 0
     `0x1993B6`（在 `0x199312`）；A310C 唯一置 1 `0x1993E2`（`0x1993BE` 中
     `call:d 0x199272` 的延迟槽）、唯一清 0 `0x1993FE`（`0x1993EA` 中）。
     `0x199258` 只有两个调用点：`0x196224`（Task7 旁路门）与 `0x196318`（消费端，
     非零调 `0x1993EA` 清 A310C，否则 `sys_clr_flg(0x0C,0x20000000)`）。
  4. A106B 写者复扫：`ldi:32 #0x9F5A106B` 共 36 处；直接 `stb` 写点 3 处
     (`0x170818→0`, `0x170838→1`, `0x198038→0`)；`ldi:20 #0x36B` 共 43 处，
     紧随其后的 `stb [r13+r10]` 写点 2 处：`0x1644CA`（值 2/1：先判
     `u16[0x9F5B4A98]==0x90F0`，是则 `bra:d` 延迟槽 `0x1644B4 ldi #2,r0` 写 2，
     否则 `0x1644C4 ldi #1,r0` 写 1）与 `0x170A52`（函数尾部 `ldi #0,r0` 写 0）；
     修正 R47“`0x1644CA` 是唯一 `D00+0x36B` store”的漏计。
  5. 相邻 `0x196236` 完整阻塞判定（7 个条件，任一成立返回 r4=1）：在用户列出的
     5 条之外还包含 `u8[0x9F58D078]` 的 `(>>5 != 5) && (u8 & 0x10)` 与
     `u16[0x9F5A31F8] != 0`；该函数在 Task7 主循环 `0x1756DC` 被调用，r4!=0 则
     跳过启动器链。
  6. 动态自然 B 6 s × 3 路（既有 `D300_DISPATCH/EXPEED_PORTS/SER50_IRQ/DUAL60`
     组合，无 C/H/新增 env/注入）：正控 `0x198038`≥1 与 `0x170A52`≥1；门控
     `0x199258/0x196222/0x1961E0/0x196318/0x199272/0x199312` 全部 0；watch 中
     `A310B/A310C` 仅开机 `0x40384` 写 0、`A106B` 仅 `0x40384/0x198038/0x170A52`
     同值写 0、`u16[0x9F5B4A98]` 仅开机 `0x403E4` 写 0，无 0x90F0、无 1/2。
     结论：P1 §一.2 仍 `[OPEN]`，Task 7 仍停在 `0x175270 twai_flg(12,…)`，本轮不
     宣称 Task22 被自然启动，也不宣称 A↔B 打通。

运行：
    python3 -u qemu-fr/tools/probe_r322_task22_outer_gate_a310b_a310c.py
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
for extra in (REPO / "emu", REPO / "qemu-fr" / "tools"):
    if str(extra) not in sys.path:
        sys.path.insert(0, str(extra))

import fr_dis  # noqa: E402

FW = REPO / "data" / "B3000112.bin"
BASE = 0x40000
QEMU = os.environ.get("D300_QEMU",
                      str(Path.home() / "qemu" / "build-fr" / "qemu-system-fr"))
ART = (REPO / "results" / "analysis" / "artifacts" /
       "r322_task22_outer_gate_a310b_a310c")
OUT = ART / "r322_task22_outer_gate_a310b_a310c.json"
RUNTIME = 6.0
NATURAL_ENV = {
    "D300_DISPATCH": "1", "D300_EXPEED_PORTS": "1", "D300_SER50_IRQ": "1",
    "D300_DUAL60_DEV": "1", "D300_DUAL60_STATUS": "0x8C",
}
WATCH_ADDRS = (0x9F5A106B, 0x9F5A310B, 0x9F5A310C, 0x9F5B4A98, 0x9F5B4A99)
A106B = 0x9F5A106B
A310B = 0x9F5A310B
A310C = 0x9F5A310C
MAGIC_PTR = 0x9F5B4A98

REG_RE = re.compile(
    r"FR: REG pc=0x([0-9a-fA-F]+) ps=0x([0-9a-fA-F]+)(.*?)第\s*(\d+)\s*次\s*steps=(\d+)")
REG_ITEM_RE = re.compile(r"r(\d+)=0x([0-9a-fA-F]+)")
WATCH_RE = re.compile(
    r"^W step=(\d+) addr=0x([0-9a-fA-F]+) size=(\d+) old=([0-9a-fA-F]+) "
    r"new=([0-9a-fA-F]+)(?: \(同值\))? pc=0x([0-9a-fA-F]+)")


class Reporter:
    def __init__(self):
        self.checks = []
        self.info = []

    def check(self, name, ok, detail=""):
        ok = bool(ok)
        self.checks.append({"name": name, "ok": ok, "detail": str(detail)[:8000]})
        print("[%s] %s%s" % ("PASS" if ok else "FAIL", name,
                            (" :: " + str(detail)[:500]) if not ok else ""),
              flush=True)
        return ok

    def note(self, key, detail):
        self.info.append({"key": key, "detail": str(detail)[:4000]})


def _lines(lo, hi):
    fr_dis.ANNOTATE = True
    return [" ".join(x.lower().split())
            for x in fr_dis.disasm_addr(FW.read_bytes(), lo, hi, BASE)]


def _has(lines, pc, sub):
    pre = "%08x" % pc
    sub = " ".join(sub.lower().split())
    return any(x.startswith(pre) and sub in x for x in lines)


def _raw_hits_ldi32(fw, target):
    """返回 `ldi:32 #target` 的指令起始 VA 列表（立即数位于指令 +2）。"""
    pat = target.to_bytes(4, "big")
    out = []
    i = 0
    while True:
        j = fw.find(pat, i)
        if j < 0:
            break
        pc = BASE + j - 2
        if pc >= BASE and fw[pc - BASE] == 0x9F:
            out.append(pc)
        i = j + 1
    return out


def _raw_hits_36b(fw):
    pat = bytes.fromhex("9b0d036b")
    out, i = [], 0
    while True:
        j = fw.find(pat, i)
        if j < 0:
            break
        out.append(BASE + j)
        i = j + 1
    return out


def gate_199258(a310b, a310c):
    """0x199258: A310B 非零且 A310C 非零才返回 1（延迟槽语义）。"""
    if a310b == 0:
        return 0
    return 1 if a310c != 0 else 0


def gate_196236(io107, d098, d08f, d09b, dea9, d078, a31f8):
    """0x196236: 任一阻塞条件成立返回 1（7 条件完整版）。"""
    if io107 & 0x40:
        return 1
    if d098 & 0x80:
        return 1
    if d08f != 0:
        return 1
    if d09b & 0x80:
        return 1
    if not (dea9 & 0x02):
        return 1
    if ((d078 >> 5) != 5) and (d078 & 0x10):
        return 1
    if a31f8 != 0:
        return 1
    return 0


def writer_1644ca(magic_word):
    """0x1644CA: u16[0x9F5B4A98]==0x90F0 → 写 2，否则写 1。"""
    return 2 if magic_word == 0x90F0 else 1


def static_checks(rep, out):
    print("== 静态：0x199258 门控、A310B/A310C 写点、A106B 写者复扫 ==",
          flush=True)
    fw = FW.read_bytes()
    st = {}
    for lo, hi, key in [
        (0x199258, 0x199274, "f199258"),
        (0x196222, 0x196236, "f196222"),
        (0x1961e0, 0x196222, "f1961e0"),
        (0x196236, 0x1962a4, "f196236"),
        (0x196318, 0x196340, "f196318"),
        (0x199272, 0x199312, "f199272"),
        (0x199312, 0x1993bc, "f199312"),
        (0x1993be, 0x199426, "f1993be"),
        (0x1993ea, 0x199426, "f1993ea"),
        (0x19900e, 0x1990a8, "f19900e"),
        (0x1756d8, 0x17571c, "f17570a"),
        (0x1641b0, 0x164260, "f1641b0"),
        (0x164468, 0x1644d0, "f164468"),
        (0x1707d0, 0x17085c, "f1707d0"),
        (0x170a3c, 0x170a64, "f170a3c"),
        (0x198004, 0x198054, "f198004"),
    ]:
        st[key] = _lines(lo, hi)
    out["static"] = st

    # S1: 0x199258 dual-byte AND + callers
    f = st["f199258"]
    s1_ins = (
        _has(f, 0x199258, "ldi:32 #0x9f5a310b, r4")
        and _has(f, 0x19925e, "ldub r4, r0 ; r0 <- [r4]")
        and _has(f, 0x199260, "cmp #0x0, r0")
        and _has(f, 0x199262, "beq cc=2, *10 ; -> 0x19926e")
        and _has(f, 0x199264, "ldi:8 #0x1, r13")
        and _has(f, 0x199266, "ldub r4, r0 ; r0 <- [r13+r4]")
        and _has(f, 0x199268, "cmp #0x0, r0")
        and _has(f, 0x19926a, "bne:d cc=3, *4 ; -> 0x199270")
        and _has(f, 0x19926c, "ldi:8 #0x1, r4")
        and _has(f, 0x19926e, "ldi:8 #0x0, r4")
        and _has(f, 0x199270, "ret")
    )
    s1_truth = ([gate_199258(a, b) for a, b in
                 ((0, 0), (1, 0), (0, 1), (1, 1), (2, 2), (0xFF, 0x80))]
                == [0, 0, 0, 1, 1, 1])
    f222 = st["f196222"]
    s1_call222 = (
        _has(f222, 0x196224, "ldi:32 #0x199258, r12")
        and _has(f222, 0x19622a, "call r12")
        and _has(f222, 0x19622c, "cmp #0x0, r4")
        and _has(f222, 0x19622e, "beq cc=2, *2 ; -> 0x196232")
        and _has(f222, 0x196230, "call op5=0, *-82 ; -> 0x1961e0")
        and not any("198e18" in x for x in f222)
    )
    f318 = st["f196318"]
    s1_call318 = (
        _has(f318, 0x196318, "ldi:32 #0x199258, r12")
        and _has(f318, 0x19631e, "call r12")
        and _has(f318, 0x196324, "ldi:32 #0x1993ea, r12")
        and _has(f318, 0x19632e, "ldi:8 #0xc, r4")
        and _has(f318, 0x196330, "ldi:32 #0x20000000, r5")
    )
    s1_callers = len(_raw_hits_ldi32(fw, 0x199258))
    f1e0 = st["f1961e0"]
    s1_launcher = (
        _has(f1e0, 0x1961e0, "ldi:32 #0x9f5a0284, r4")
        and _has(f1e0, 0x1961e8, "borh #0x8, r4")
        and _has(f1e0, 0x1961ea, "bandl #0xd, r4")
        and _has(f1e0, 0x1961ec, "call op5=0, *380 ; -> 0x19636a")
        and _has(f1e0, 0x1961ee, "ldi:32 #0x9f5a106b, r12")
        and _has(f1e0, 0x1961f6, "cmp #0x2, r0")
        and _has(f1e0, 0x1961f8, "bne cc=3, *10 ; -> 0x196204")
        and _has(f1e0, 0x1961fa, "ldi:32 #0x9f58debe, r0")
        and _has(f1e0, 0x196200, "borl #0x8, r0")
        and _has(f1e0, 0x196202, "bra cc=0, *18 ; -> 0x196216")
        and _has(f1e0, 0x196204, "ldi:32 #0x242b96, r12")
        and _has(f1e0, 0x19620c, "ldi:32 #0x242b8a, r12")
        and _has(f1e0, 0x196212, "call:d r12")
        and _has(f1e0, 0x196214, "ldi:8 #0x6, r4")
        and _has(f1e0, 0x196216, "ldi:8 #0xdb, r12")
        and _has(f1e0, 0x196218, "ldi:8 #0x5, r4")
        and _has(f1e0, 0x19621c, "int #0x40")
    )
    rep.check("静态 S1：0x199258 为 (A310B!=0 && A310C!=0) 双字节与门（含 bne:d 延迟槽；"
              "0x196224/0x196318 两个调用点；0x196222→0x199258→0x1961E0，无 0x198E18）",
              s1_ins and s1_truth and s1_call222 and s1_call318 and s1_callers == 2
              and s1_launcher,
              {"ins": s1_ins, "truth": s1_truth, "call222": s1_call222,
               "call318": s1_call318, "callers": s1_callers,
               "launcher": s1_launcher})

    # S2: A310B/A310C writers/clearers
    f272, f312, f3be, f3ea = (st["f199272"], st["f199312"],
                              st["f1993be"], st["f1993ea"])
    s2_set_b = (_has(f272, 0x199308, "ldi:8 #0x1, r0")
                and _has(f272, 0x19930a, "stb r8, r0 ; [r8] <- r0"))
    s2_clr_b = (_has(f312, 0x1993b2, "ldi:8 #0x3, r13")
                and _has(f312, 0x1993b4, "stb r9, r0 ; [r13+r9] <- r0")
                and _has(f312, 0x1993b6, "stb r9, r0 ; [r9] <- r0"))
    s2_set_c = (_has(f3be, 0x1993c2, "ldi:32 #0x9f5a310b, r8")
                and _has(f3be, 0x1993e0, "call:d op5=1, *-368 ; -> 0x199272")
                and _has(f3be, 0x1993e2, "stb r8, r0 ; [r13+r8] <- r0"))
    s2_clr_c = (_has(f3ea, 0x1993f2, "ldi:8 #0x1, r13")
                and _has(f3ea, 0x1993f4, "ldub r4, r0 ; r0 <- [r13+r4]")
                and _has(f3ea, 0x1993fe, "stb r4, r0 ; [r13+r4] <- r0"))
    refs310b = _raw_hits_ldi32(fw, 0x9F5A310B)
    s2_refs = (len(refs310b) == 11 and
               {0x19829E, 0x19867A, 0x199246, 0x199258, 0x199282,
                0x199328, 0x1993C2, 0x1993EA, 0x19960E, 0x1998E0,
                0x19B996}.issubset(set(refs310b)))
    rep.check("静态 S2：A310B/A310C 写点图：置 A310B 唯一 0x19930A=1、清 A310B 唯一 "
              "0x1993B6=0；置 A310C 唯一 0x1993E2=1、清 A310C 唯一 0x1993FE=0；"
              "全镜像 ldi:32 #0x9F5A310B 恰 11 处",
              s2_set_b and s2_clr_b and s2_set_c and s2_clr_c and s2_refs,
              {"set_b": s2_set_b, "clr_b": s2_clr_b, "set_c": s2_set_c,
               "clr_c": s2_clr_c, "refs": len(refs310b), "pcs": refs310b})

    # S3: state machine preconditions and callers
    s3_272 = (
        _has(f272, 0x19927a, "ldi:20 #0x3f1, r13")
        and _has(f272, 0x199280, "ldub r9, r0 ; r0 <- [r13+r9]")
        and _has(f272, 0x199288, "cmp #0x0, r0")
        and _has(f272, 0x19928a, "bne cc=3, *128 ; -> 0x19930c")
        and _has(f272, 0x19928c, "ldi:20 #0x369, r13")
        and _has(f272, 0x199290, "ldub r9, r0 ; r0 <- [r13+r9]")
        and _has(f272, 0x199292, "cmp #0x0, r0")
        and _has(f272, 0x199294, "beq cc=2, *118 ; -> 0x19930c")
        and _has(f272, 0x199296, "ldub r8, r0 ; r0 <- [r8]")
        and _has(f272, 0x199298, "cmp #0x0, r0")
        and _has(f272, 0x19929a, "bne cc=3, *112 ; -> 0x19930c")
        and _has(f272, 0x19929c, "ldi:32 #0x19b818, r12")
    )
    s3_callers = (
        _has(_lines(0x198290, 0x1982d0), 0x1982bc, "ldi:32 #0x199272, r12")
        and any("00199050" in x and "-> 0x199272" in x
                for x in st["f19900e"])
        and any("001993e0" in x and "-> 0x199272" in x
                for x in st["f1993be"])
        and any("00199076" in x and "-> 0x199312" in x
                for x in st["f19900e"])
        and _has(_lines(0x2460b0, 0x2460e0), 0x2460d4, "ldi:32 #0x1993be, r12")
        and _has(_lines(0x242d00, 0x242d40), 0x242d18, "ldi:32 #0x1993ea, r12")
        and _has(_lines(0x2460e0, 0x246110), 0x246100, "ldi:32 #0x1993ea, r12")
        and any("001996aa" in x and "-> 0x1993ea" in x
                for x in _lines(0x199680, 0x1996c0))
    )
    rep.check("静态 S3：0x199272 置 A310B 前置 D00+0x3F1==0、D00+0x369!=0、A310B==0；"
              "0x199272 三个调用点（0x1982BC/0x199050/0x1993E0），0x199312 由 0x199076 调用，"
              "0x1993BE 由 0x2460D4 调用，0x1993EA 四个调用点",
              s3_272 and s3_callers,
              {"f272": s3_272, "callers": s3_callers})

    # S4: 0x196236 complete 7-condition gate
    f236 = st["f196236"]
    s4_ins = (
        _has(f236, 0x196236, "ldi:32 #0x9f58d078, r4")
        and _has(f236, 0x196242, "btsth #0x4, r0")
        and _has(f236, 0x19624a, "ldi:32 #0x9f58d098, r0")
        and _has(f236, 0x196250, "btsth #0x8, r0")
        and _has(f236, 0x196258, "ldi:32 #0x9f58d08f, r12")
        and _has(f236, 0x196268, "ldi:32 #0x9f58d09b, r0")
        and _has(f236, 0x19626e, "btsth #0x8, r0")
        and _has(f236, 0x196276, "ldi:32 #0x9f58dea9, r0")
        and _has(f236, 0x19627c, "btstl #0x2, r0")
        and _has(f236, 0x196284, "ldub r4, r0 ; r0 <- [r4]")
        and _has(f236, 0x196286, "lsr #0x5, r0")
        and _has(f236, 0x196288, "cmp #0x5, r0")
        and _has(f236, 0x19628c, "btsth #0x1, r4")
        and _has(f236, 0x196294, "ldi:32 #0x9f5a31f8, r12")
        and _has(f236, 0x19629a, "lduh r12, r0 ; r0 <- [r12]")
        and _has(f236, 0x19629e, "bgt:d cc=13, *4 ; -> 0x1962a4")
    )
    base0 = dict(io107=0, d098=0, d08f=0, d09b=0, dea9=0x02,
                 d078=0, a31f8=0)
    t0 = gate_196236(**base0)
    t_cases = [
        gate_196236(**dict(base0, io107=0x40)),
        gate_196236(**dict(base0, d098=0x80)),
        gate_196236(**dict(base0, d08f=1)),
        gate_196236(**dict(base0, d09b=0x80)),
        gate_196236(**dict(base0, dea9=0x00)),
        gate_196236(**dict(base0, d078=0x10)),
        gate_196236(**dict(base0, a31f8=1)),
        gate_196236(**dict(base0, d078=0xB0)),
    ]
    s4_truth = (t0 == 0 and t_cases == [1, 1, 1, 1, 1, 1, 1, 0])
    rep.check("静态 S4：0x196236 完整 7 条件阻塞判定（用户 5 条 + D078 `(>>5!=5)&&bit4` "
              "+ u16[0x9F5A31F8]!=0）；纯函数逐条件真值表 0/1 正确",
              s4_ins and s4_truth,
              {"ins": s4_ins, "base": t0, "cases": t_cases})

    # S5: A106B writers rescan
    refs106b = _raw_hits_ldi32(fw, 0x9F5A106B)
    hits36b = _raw_hits_36b(fw)
    stores36b = [pc + 4 for pc in hits36b
                 if fw[pc - BASE + 4:pc - BASE + 6] == bytes.fromhex("12a0")]
    f468, f7d0, f800, fa3c = (st["f164468"], st["f1707d0"],
                              st["f198004"], st["f170a3c"])
    s5_direct = (
        _has(f7d0, 0x170812, "ldi:32 #0x9f5a106b, r12")
        and _has(f7d0, 0x170818, "stb r12, r0 ; [r12] <- r0")
        and _has(f7d0, 0x170832, "ldi:32 #0x9f5a106b, r12")
        and _has(f7d0, 0x170838, "stb r12, r0 ; [r12] <- r0")
        and _has(f800, 0x198030, "ldi:32 #0x9f5a106b, r12")
        and _has(f800, 0x198038, "stb r12, r0 ; [r12] <- r0")
    )
    s5_indirect = (
        len(refs106b) == 36 and len(hits36b) == 43
        and set(stores36b) == {0x1644CA, 0x170A52}
        and _has(f468, 0x1644a0, "lduh r9, r0 ; r0 <- [r9]")
        and _has(f468, 0x1644a2, "ldi:20 #0x90f0, r1")
        and _has(f468, 0x1644a6, "cmp r1, r0")
        and _has(f468, 0x1644a8, "bne cc=3, *12 ; -> 0x1644b6")
        and _has(f468, 0x1644aa, "ldi:32 #0x199426, r12")
        and _has(f468, 0x1644b2, "bra:d cc=0, *18 ; -> 0x1644c6")
        and _has(f468, 0x1644b4, "ldi:8 #0x2, r0")
        and _has(f468, 0x1644c4, "ldi:8 #0x1, r0")
        and _has(f468, 0x1644c6, "ldi:20 #0x36b, r13")
        and _has(f468, 0x1644ca, "stb r10, r0 ; [r13+r10] <- r0")
        and _has(fa3c, 0x170a4c, "ldi:8 #0x0, r0")
        and _has(fa3c, 0x170a4e, "ldi:20 #0x36b, r13")
        and _has(fa3c, 0x170a52, "stb r10, r0 ; [r13+r10] <- r0")
    )
    s5_writer = ([writer_1644ca(m) for m in (0x90F0, 0x90F1, 0x1002, 0)]
                 == [2, 1, 1, 1])
    rep.check("静态 S5：u8[0x9F5A106B] 写者复扫：ldi:32 引用 36 处（直接写点 3："
              "0x170818→0/0x170838→1/0x198038→0）；ldi:20 #0x36B 43 处（间接写点 2："
              "0x1644CA→2/1、0x170A52→0；修正 R47 唯一 store 漏计），无其它写 2 点",
              s5_direct and s5_indirect and s5_writer,
              {"refs106b": len(refs106b), "refs36b": len(hits36b),
               "stores36b": [hex(x) for x in stores36b],
               "direct": s5_direct, "indirect": s5_indirect,
               "writer": s5_writer})

    # S6: Task7 two entry points to 0x1961E0
    f175 = st["f17570a"]
    s6 = (
        _has(f175, 0x1756dc, "ldi:32 #0x196236, r12")
        and _has(f175, 0x1756e2, "call:d r12")
        and _has(f175, 0x1756e6, "cmp #0x0, r4")
        and _has(f175, 0x1756e8, "beq cc=2, *8 ; -> 0x1756f2")
        and _has(f175, 0x1756ea, "ldi:32 #0x17525a, r12")
        and _has(f175, 0x1756f0, "jmp r12")
        and _has(f175, 0x17570a, "ldi:32 #0x196222, r12")
        and _has(f175, 0x175710, "call r12")
        and _has(f175, 0x175712, "bra cc=0, *8 ; -> 0x17571c")
        and _has(f175, 0x175714, "ldi:32 #0x1961e0, r12")
        and _has(f175, 0x17571a, "call r12")
    )
    rep.check("静态 S6：Task7 0x1756FE 后双入口：r4==0 走 0x17570A→0x196222→"
              "0x199258→0x1961E0；r4!=0 直接 0x175714→0x1961E0",
              s6, {"lines": f175})
    out["static_summary"] = {
        "a106b_ldi32_refs": len(refs106b),
        "a106b_36b_refs": len(hits36b),
        "a106b_36b_store_pcs": [hex(x) for x in stores36b],
        "a310b_ldi32_refs": len(refs310b),
        "a310b_ref_pcs": [hex(x) for x in refs310b],
    }


def parse_reg_log(path, pcs):
    counts = {p: 0 for p in pcs}
    samples = {p: [] for p in pcs}
    if not os.path.exists(path):
        return counts, samples
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            m = REG_RE.search(line)
            if not m:
                continue
            pc = int(m.group(1), 16)
            if pc not in counts:
                continue
            counts[pc] += 1
            if len(samples[pc]) < 3:
                samples[pc].append({
                    "steps": int(m.group(5)),
                    "regs": {int(k): int(v, 16)
                             for k, v in REG_ITEM_RE.findall(m.group(3))},
                })
    return counts, samples


def parse_watch(path):
    rows = []
    if not os.path.exists(path):
        return rows
    for ln in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
        m = WATCH_RE.match(ln.strip())
        if m:
            rows.append({"step": int(m.group(1)), "addr": int(m.group(2), 16),
                         "size": int(m.group(3)), "old": int(m.group(4), 16),
                         "new": int(m.group(5), 16), "pc": int(m.group(6), 16)})
    return rows


def _summarize_watch(rows):
    by_addr = {}
    for r in rows:
        by_addr.setdefault(r["addr"], []).append(r)
    out = {}
    for a in WATCH_ADDRS:
        ev = by_addr.get(a, [])
        pcs = {}
        for e in ev:
            k = hex(e["pc"])
            pcs[k] = pcs.get(k, 0) + 1
        out[hex(a)] = {
            "n": len(ev),
            "old_values": sorted({e["old"] for e in ev}),
            "new_values": sorted({e["new"] for e in ev}),
            "pcs": pcs,
        }
    return out


def _run_one(label, pcs):
    td = tempfile.mkdtemp(prefix="r322_%s_" % label)
    log = os.path.join(td, "q.log")
    wlog = os.path.join(td, "w.log")
    env = {k: v for k, v in os.environ.items() if not k.startswith("D300_")}
    env.update(NATURAL_ENV)
    env.update({
        "D300_WATCH": ",".join("0x%X" % a for a in WATCH_ADDRS),
        "D300_WATCH_LEN": "1", "D300_WATCH_LOG": wlog,
    })
    args = [QEMU, "-M", "d300-b", "-bios", str(FW),
            "-display", "none", "-serial", "none", "-D", log, "-d", "unimp",
            "-global", "fr-cpu.tick-every=10000"]
    for i, pc in enumerate(pcs):
        key = "fr-cpu.reglog-on-pc" + ("" if i == 0 else str(i + 1))
        args += ["-global", "%s=0x%X" % (key, pc)]
    args += ["-global", "fr-cpu.reglog-max=64"]
    p = None
    err = None
    try:
        p = subprocess.Popen(args, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL, env=env, cwd=td)
        time.sleep(RUNTIME)
    except OSError as exc:
        err = str(exc)
    finally:
        if p:
            p.terminate()
            try:
                p.wait(timeout=8)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait(timeout=8)
    counts, samples = parse_reg_log(log, pcs)
    watch = parse_watch(wlog)
    summary = _summarize_watch(watch)
    ev_keep = [{"step": e["step"], "addr": hex(e["addr"]),
                "old": e["old"], "new": e["new"], "pc": hex(e["pc"])}
               for e in watch]
    shutil.rmtree(td, ignore_errors=True)
    return {"label": label, "error": err,
            "runtime_s": RUNTIME,
            "pcs": [hex(x) for x in pcs],
            "pc_counts": {hex(k): v for k, v in counts.items()},
            "pc_samples": {hex(k): v for k, v in samples.items()},
            "watch_summary": summary,
            "watch_events": ev_keep,
            "watch_total": len(watch)}


def dynamic_checks(rep, out):
    print("== 动态：B 自然 6 s × 3 路（只读 reglog + watch） ==", flush=True)
    env_ok = os.path.exists(QEMU) and FW.exists()
    if not env_ok:
        rep.check("动态环境：qemu-system-fr 与 data/B3000112.bin 存在", env_ok,
                  {"qemu": QEMU, "fw": str(FW)})
        return
    cases = [
        ("D1_gate258", [0x198038, 0x199258, 0x196222]),
        ("D2_gate_launcher", [0x170A52, 0x1961E0, 0x196318]),
        ("D3_state_writers", [0x198038, 0x199272, 0x199312]),
    ]
    results = {}
    with ThreadPoolExecutor(max_workers=3) as ex:
        futs = {name: ex.submit(_run_one, name, pcs) for name, pcs in cases}
        for name, fut in futs.items():
            results[name] = fut.result()
    out["dynamic"] = results
    for name, r in results.items():
        rep.note(name, {"pc_counts": r["pc_counts"],
                        "watch_summary": r["watch_summary"],
                        "watch_total": r["watch_total"]})

    d1, d2, d3 = (results["D1_gate258"], results["D2_gate_launcher"],
                  results["D3_state_writers"])
    d1_ok = (d1["error"] is None and d1["pc_counts"].get("0x198038", 0) >= 1
             and d1["pc_counts"].get("0x199258", 0) == 0
             and d1["pc_counts"].get("0x196222", 0) == 0)
    rep.check("动态 D1（自然 6 s）：正控 0x198038>=1（reglog 生效），门控 "
              "0x199258=0、0x196222=0", d1_ok, {"pc_counts": d1["pc_counts"]})
    d2_ok = (d2["error"] is None and d2["pc_counts"].get("0x170a52", 0) >= 1
             and d2["pc_counts"].get("0x1961e0", 0) == 0
             and d2["pc_counts"].get("0x196318", 0) == 0)
    rep.check("动态 D2（自然 6 s）：正控 0x170A52>=1，0x1961E0=0、0x196318=0",
              d2_ok, {"pc_counts": d2["pc_counts"]})
    d3_ok = (d3["error"] is None and d3["pc_counts"].get("0x198038", 0) >= 1
             and d3["pc_counts"].get("0x199272", 0) == 0
             and d3["pc_counts"].get("0x199312", 0) == 0)
    rep.check("动态 D3（自然 6 s）：正控 0x198038>=1，状态机写者函数 "
              "0x199272=0、0x199312=0", d3_ok, {"pc_counts": d3["pc_counts"]})

    # watch aggregation across all three natural runs
    all_rows = []
    for r in results.values():
        all_rows.extend(r["watch_events"])
    by_addr = {}
    for e in all_rows:
        by_addr.setdefault(e["addr"], []).append(e)
    def ev(addr_hex):
        return by_addr.get(addr_hex, [])
    a106b_ev = ev(hex(A106B))
    a310b_ev = ev(hex(A310B))
    a310c_ev = ev(hex(A310C))
    m_lo = ev(hex(MAGIC_PTR))
    m_hi = ev(hex(MAGIC_PTR + 1))
    d4_ok = (
        all(e["new"] == 0 for e in a106b_ev)
        and set(e["pc"] for e in a106b_ev) <= {"0x40384", "0x198038", "0x170a52"}
        and len(a106b_ev) > 0
        and all(e["new"] == 0 for e in a310b_ev + a310c_ev)
        and set(e["pc"] for e in a310b_ev + a310c_ev) <= {"0x40384"}
        and all(e["new"] == 0 for e in m_lo + m_hi)
        and len(a106b_ev) >= 1
    )
    rep.check("动态 D4（watch 聚合）：A106B 全部写新值 0（仅 0x40384/0x198038/0x170A52）；"
              "A310B/A310C 仅开机 0x40384 写 0；u16[0x9F5B4A98] 仅开机写 0，无 0x90F0/无 1/2",
              d4_ok, {"A106B": _summarize_watch_rows(a106b_ev),
                      "A310B": _summarize_watch_rows(a310b_ev),
                      "A310C": _summarize_watch_rows(a310c_ev),
                      "magic_lo": _summarize_watch_rows(m_lo),
                      "magic_hi": _summarize_watch_rows(m_hi)})


def _summarize_watch_rows(ev):
    pcs = {}
    for e in ev:
        pcv = e["pc"] if isinstance(e["pc"], int) else int(e["pc"], 16)
        k = hex(pcv)
        pcs[k] = pcs.get(k, 0) + 1
    return {"n": len(ev),
            "new_values": sorted({e["new"] for e in ev}),
            "old_values": sorted({e["old"] for e in ev}),
            "pcs": pcs}


def main():
    rep = Reporter()
    out = {"round": 322, "scope": "B Task22 outer gate 0x196222->0x199258, A310B/A310C, "
                                "A106B writer rescan, 0x196236 full predicate (read-only)"}
    static_checks(rep, out)
    dynamic_checks(rep, out)
    out["checks"] = rep.checks
    out["info"] = rep.info
    out["summary"] = {
        "total": len(rep.checks),
        "passed": sum(1 for c in rep.checks if c["ok"]),
        "failed": sum(1 for c in rep.checks if not c["ok"]),
    }
    ART.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
    print("SUMMARY: %d PASS / %d FAIL -> %s" %
          (out["summary"]["passed"], out["summary"]["failed"], OUT), flush=True)
    return 0 if out["summary"]["failed"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
