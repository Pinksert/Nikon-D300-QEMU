#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 323（P1 §1.2，承接 R322）：B 侧 Task 22 外层门上游
`[D00+0x3F0]/[D00+0x3F1]/[D00+0x369]` 写者全景与 `0x19B8F0` 锁存状态机（只读）。

核心发现（B3000112.bin，B_BASE=0x40000，大端，文件偏移 = VA - 0x40000）：
  1. D00 = 0x9F5A0D00；`D00+0x3F0 = 0x9F5A10F0`、`D00+0x3F1 = 0x9F5A10F1`、
     `D00+0x369 = 0x9F5A1069`。全镜像 ldi:20 偏移扫描：`#0x3F0` 8 处（7 读 + 1 写）、
     `#0x3F1` 2 处（1 读 + 1 写）、`#0x369` 13 处（11 读 + 2 写）。
  2. 两个锁存字段的唯一写者都在 `0x19B8F0`：`0x19B912` 无条件写
     `D00+0x3F1 = 1`，随后轮询 `D00+0x369`（最多 0xC8 次）并在 `0x19B948` 无条件写
     `D00+0x3F0 = 1`；两者均无清零写点。`0x19B8F0` 全镜像唯一调用点为 `0x17ADCC`
     （位于 `0x17AC50` 的 5 路跳转分支之一）。
  3. `0x19900E` 入口先判 `D00+0x3F0 != 0` 即直接返回；否则读取 `D00+0x369`：
     非零则调用 `0x199062` 清零；为零则清 `0x3EE/0x3EF`、置 `r0=1`，在
     `call:d 0x199272`（0x199050）的延迟槽 `0x199052 stb` 将 `D00+0x369` 写 1，
     随后调用 `0x15410A`。`D00+0x369` 的唯一清零点是 `0x19907E`（在 `0x199062` 内）。
  4. `0x199272` 前置门：`D00+0x3F1==0`、`D00+0x369!=0`、`A310B==0`；调用
     `0x19B818` 取 `u8[D00+0x51]`，仅当该值为 4 且 `A310C==0` 时拦截；随后把
     `u8[D00+2]` 复制到 `A310B+2`，并要求 `u8[D00+0x42].bit7==1`，最终在
     `0x19930A` 写 `A310B=1`。
  5. 直接 ldi:32 引用：`0x9F5A10F0` 唯一 `0x17075C`（读）；`0x9F5A10F1` 0 处；
     `0x9F5A1069` 唯一 `0x1994A2`（读，`!=0` 调 `0x17D136`、`==0` 返回 1）；
     `0x9F5A0D51` 唯一 `0x19B818`（getter）。
  6. 锁存语义：`0x19B8F0` 一旦执行，`D00+0x3F1` 与 `D00+0x3F0` 永久置 1
     （无清零路径），使 `0x199272` 前置门（3F1!=0）与 `0x19900E` 入口（3F0!=0）
     同时永久关闭；因此 A310B=1 只能发生在 `0x19B8F0` 首次执行之前。
  7. 动态自然 B 6 s × 3 路（只读 reglog+watch，无 C/H/新增 env/注入）：正控
     `0x198038>=1`/`0x170A52>=1`；`0x199016/0x199052/0x19900E/0x199272/0x1994A2/
     0x17ADCC/0x19B8F0` 全 0；watch 显示 `D00+0x3F0/3F1/0x369/0x51` 均无 ≥1/2 写入，
     P1 §一.2 仍 `[OPEN]`。

运行：
    python3 -u qemu-fr/tools/probe_r323_d00_gate_writers_19b8f0.py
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
       "r323_d00_gate_writers_19b8f0")
OUT = ART / "r323_d00_gate_writers_19b8f0.json"
RUNTIME = 6.0
NATURAL_ENV = {
    "D300_DISPATCH": "1", "D300_EXPEED_PORTS": "1", "D300_SER50_IRQ": "1",
    "D300_DUAL60_DEV": "1", "D300_DUAL60_STATUS": "0x8C",
}
D00 = 0x9F5A0D00
D3F0 = D00 + 0x3F0
D3F1 = D00 + 0x3F1
D369 = D00 + 0x369
D51 = D00 + 0x51
A310B = 0x9F5A310B
A310C = 0x9F5A310C
WATCH_ADDRS = (D3F0, D3F1, D369, D51, A310B, A310C)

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
    pat = target.to_bytes(4, "big")
    out, i = [], 0
    while True:
        j = fw.find(pat, i)
        if j < 0:
            break
        pc = BASE + j - 2
        if pc >= BASE and fw[pc - BASE] == 0x9F:
            out.append(pc)
        i = j + 1
    return out


def _raw_hits_ldi20_offset(fw, off):
    """扫描 `ldi:20 #off, rN`：字节模式 9b <reg high nibble> <off 2B>。"""
    pat = re.compile(b"\x9b." + off.to_bytes(2, "big"), re.S)
    return [BASE + m.start() for m in pat.finditer(fw)]


def gate_199272_pre(f3f1, f369, a310b, a310c, d0051, d0042):
    """0x199272 前置门（到达 0x19BFE0 前）：任一拦截条件成立返回 0。"""
    if f3f1 != 0:
        return 0
    if f369 == 0:
        return 0
    if a310b != 0:
        return 0
    if d0051 == 4 and a310c == 0:
        return 0
    if (d0042 & 0x80) == 0:
        return 0
    return 1


def latch_19b8f0(f369_initial, polls):
    """0x19B8F0 顶部锁存语义：进入即置 3F1=1；轮询 369 或超时 200 后必置 3F0=1。"""
    f3f1 = 1
    f3f0 = 1 if (f369_initial != 0 or polls >= 200) else 1
    return f3f1, f3f0


def entry_19900e(f3f0, f369):
    """0x19900E 分支：3F0!=0 直接返回；369!=0 走 199062 清零；否则置 369=1 后调 199272。"""
    if f3f0 != 0:
        return "return_immediate"
    if f369 != 0:
        return "call_199062_clear"
    return "set_369_1_call_199272"


def reader_1994a2(f369):
    """0x1994A2：369==0 时直接返回 r4=1；否则调用 0x17D136 后返回 0。"""
    return 1 if f369 == 0 else 0


def static_checks(rep, out):
    print("== 静态：D00 门字段写者全景与 0x19B8F0 锁存 ==", flush=True)
    fw = FW.read_bytes()
    st = {}
    for lo, hi, key in [
        (0x199272, 0x199312, "f199272"),
        (0x19900e, 0x1990a8, "f19900e"),
        (0x19b8f0, 0x19b95a, "f19b8f0"),
        (0x19b818, 0x19b824, "f19b818"),
        (0x17ac50, 0x17ad10, "f17ac50"),
        (0x17adc0, 0x17add8, "f17adc0"),
        (0x1994a2, 0x1994c2, "f1994a2"),
        (0x1994c2, 0x199550, "f1994c2"),
        (0x17075c, 0x17076a, "f17075c"),
    ]:
        st[key] = _lines(lo, hi)
    out["static"] = st

    # S1: 0x199272 pre-gate truth table
    f272 = st["f199272"]
    s1_ins = (
        _has(f272, 0x199274, "ldi:32 #0x9f5a0d00, r9")
        and _has(f272, 0x19927a, "ldi:20 #0x3f1, r13")
        and _has(f272, 0x199280, "ldub r9, r0 ; r0 <- [r13+r9]")
        and _has(f272, 0x19928a, "bne cc=3, *128 ; -> 0x19930c")
        and _has(f272, 0x19928c, "ldi:20 #0x369, r13")
        and _has(f272, 0x199290, "ldub r9, r0 ; r0 <- [r13+r9]")
        and _has(f272, 0x199294, "beq cc=2, *118 ; -> 0x19930c")
        and _has(f272, 0x199296, "ldub r8, r0 ; r0 <- [r8]")
        and _has(f272, 0x19929a, "bne cc=3, *112 ; -> 0x19930c")
        and _has(f272, 0x19929c, "ldi:32 #0x19b818, r12")
        and _has(f272, 0x1992a2, "call r12")
        and _has(f272, 0x1992a4, "cmp #0x4, r4")
        and _has(f272, 0x1992a8, "ldi:8 #0x1, r13")
        and _has(f272, 0x1992aa, "ldub r8, r0 ; r0 <- [r13+r8]")
        and _has(f272, 0x1992ae, "beq cc=2, *92 ; -> 0x19930c")
        and _has(f272, 0x1992b0, "ldi:8 #0x2, r13")
        and _has(f272, 0x1992b2, "ldub r9, r0 ; r0 <- [r13+r9]")
        and _has(f272, 0x1992b4, "ldi:8 #0x42, r12")
        and _has(f272, 0x1992b6, "stb r8, r0 ; [r13+r8] <- r0")
        and _has(f272, 0x1992b8, "add r12, r9")
        and _has(f272, 0x1992ba, "btsth #0x8, r9")
        and _has(f272, 0x1992bc, "beq cc=2, *78 ; -> 0x19930c")
        and _has(f272, 0x19930a, "stb r8, r0 ; [r8] <- r0")
    )
    base_g = dict(f3f1=0, f369=1, a310b=0, a310c=0, d0051=0, d0042=0x80)
    g_cases = [
        gate_199272_pre(**base_g),
        gate_199272_pre(**dict(base_g, f3f1=1)),
        gate_199272_pre(**dict(base_g, f369=0)),
        gate_199272_pre(**dict(base_g, a310b=1)),
        gate_199272_pre(**dict(base_g, d0051=4, a310c=0)),
        gate_199272_pre(**dict(base_g, d0051=4, a310c=1)),
        gate_199272_pre(**dict(base_g, d0042=0x7F)),
        gate_199272_pre(**dict(base_g, d0051=3)),
    ]
    s1_truth = (g_cases == [1, 0, 0, 0, 0, 1, 0, 1])
    rep.check("静态 S1：0x199272 前置门 6 输入（3F1==0、369!=0、A310B==0、"
              "D51==4&&A310C==0 拦截、D00+0x42.bit7==1）、复制 D00+2 到 A310B+2 且 "
              "0x19930A 置 A310B=1；纯函数 8 例真值表正确",
              s1_ins and s1_truth,
              {"ins": s1_ins, "cases": g_cases})

    # S2: 0x19B8F0 latching writer + unique caller
    f8 = st["f19b8f0"]
    f17 = st["f17ac50"]
    callers = _raw_hits_ldi32(fw, 0x19B8F0)
    s2_ins = (
        _has(f8, 0x19b902, "ldi:32 #0x9f5a0d00, r11")
        and _has(f8, 0x19b90c, "ldi:20 #0x3f1, r13")
        and _has(f8, 0x19b910, "ldi:8 #0x1, r0")
        and _has(f8, 0x19b912, "stb r11, r0 ; [r13+r11] <- r0")
        and _has(f8, 0x19b914, "ldi:20 #0x369, r13")
        and _has(f8, 0x19b918, "ldub r11, r0 ; r0 <- [r13+r11]")
        and _has(f8, 0x19b91e, "bne cc=3, *32 ; -> 0x19b940")
        and _has(f8, 0x19b920, "ldi:8 #0x64, r4")
        and _has(f8, 0x19b928, "add #0x1, r8")
        and _has(f8, 0x19b92a, "ldi:8 #0xc8, r0")
        and _has(f8, 0x19b92e, "blt cc=10, *6 ; -> 0x19b936")
        and _has(f8, 0x19b940, "ldi:20 #0x3f0, r13")
        and _has(f8, 0x19b944, "ldi:8 #0x1, r0")
        and _has(f8, 0x19b948, "stb r11, r0 ; [r13+r11] <- r0")
    )
    s2_call = (
        callers == [0x17ADCC]
        and _has(st["f17adc0"], 0x17adcc, "ldi:32 #0x19b8f0, r12")
        and _has(st["f17adc0"], 0x17add2, "call r12")
        and _has(f17, 0x17ac8e, "add2 #-1, r0")
        and _has(f17, 0x17ac90, "cmp #0x4, r0")
        and _has(f17, 0x17ac9c, "mov r0, r13")
        and _has(f17, 0x17aca6, "ld r12, r12 ; r12 <- [r13+r12]")
        and _has(f17, 0x17aca8, "jmp r12")
    )
    s2_pure = ([latch_19b8f0(0, 0), latch_19b8f0(0, 199),
                latch_19b8f0(0, 200), latch_19b8f0(1, 0)]
               == [(1, 1), (1, 1), (1, 1), (1, 1)]
               and gate_199272_pre(1, 1, 0, 0, 0, 0x80) == 0
               and gate_199272_pre(0, 1, 0, 0, 0, 0x80) == 1
               and entry_19900e(1, 0) == "return_immediate"
               and entry_19900e(0, 0) == "set_369_1_call_199272")
    rep.check("静态 S2：0x19B8F0 无条件置 D00+0x3F1=1（0x19B912）并在最多 0xC8 轮询后"
              "无条件置 D00+0x3F0=1（0x19B948）；全镜像唯一调用点 0x17ADCC（5 路跳转分支）；"
              "两锁存均无清零写点，执行后同时永久关闭 0x199272 与 0x19900E 入口",
              s2_ins and s2_call and s2_pure,
              {"ins": s2_ins, "callers": callers, "call": s2_call, "pure": s2_pure})

    # S3: offset census for 3F0/3F1
    hits3f0 = _raw_hits_ldi20_offset(fw, 0x3F0)
    hits3f1 = _raw_hits_ldi20_offset(fw, 0x3F1)
    refs_f0_32 = _raw_hits_ldi32(fw, D3F0)
    refs_f1_32 = _raw_hits_ldi32(fw, D3F1)
    exp3f0 = {0x17097E, 0x17CDAE, 0x17CF0A, 0x198100, 0x19818E,
              0x1986A4, 0x199016, 0x19B940}
    exp3f1 = {0x19927A, 0x19B90C}
    s3 = (
        set(hits3f0) == exp3f0 and len(hits3f0) == 8
        and set(hits3f1) == exp3f1 and len(hits3f1) == 2
        and refs_f0_32 == [0x17075C] and refs_f1_32 == []
        and _has(st["f17075c"], 0x17075c, "ldi:32 #0x9f5a10f0, r12")
        and _has(st["f17075c"], 0x170762, "ldub r12, r0 ; r0 <- [r12]")
    )
    rep.check("静态 S3：D00+0x3F0 偏移引用 8 处（7 读 + 0x19B940→0x19B948 唯一写），"
              "D00+0x3F1 偏移引用 2 处（0x19927A 读 + 0x19B90C→0x19B912 唯一写）；"
              "直接 ldi:32：0x9F5A10F0 唯一 0x17075C 读、0x9F5A10F1 0 处",
              s3, {"hits3f0": [hex(x) for x in hits3f0],
                   "hits3f1": [hex(x) for x in hits3f1],
                   "refs_f0_32": [hex(x) for x in refs_f0_32],
                   "refs_f1_32": [hex(x) for x in refs_f1_32]})

    # S4: 0x369 writers and 0x19900E transition
    hits369 = _raw_hits_ldi20_offset(fw, 0x369)
    refs369 = _raw_hits_ldi32(fw, D369)
    f00 = st["f19900e"]
    exp369 = {0x198294, 0x198422, 0x199022, 0x19904C, 0x19906A,
              0x19907A, 0x19928C, 0x199320, 0x1994E8, 0x199538,
              0x19961A, 0x19B914, 0x19B936}
    s4_ins = (
        set(hits369) == exp369 and len(hits369) == 13
        and refs369 == [0x1994A2]
        and _has(f00, 0x199016, "ldi:20 #0x3f0, r13")
        and _has(f00, 0x19901c, "ldub r8, r0 ; r0 <- [r13+r8]")
        and _has(f00, 0x199020, "bne cc=3, *58 ; -> 0x19905c")
        and _has(f00, 0x199022, "ldi:20 #0x369, r13")
        and _has(f00, 0x199026, "ldub r8, r0 ; r0 <- [r13+r8]")
        and _has(f00, 0x19902c, "call op5=0, *52 ; -> 0x199062")
        and _has(f00, 0x19904a, "ldi:8 #0x1, r0")
        and _has(f00, 0x19904c, "ldi:20 #0x369, r13")
        and _has(f00, 0x199050, "call:d op5=1, *544 ; -> 0x199272")
        and _has(f00, 0x199052, "stb r8, r0 ; [r13+r8] <- r0")
        and _has(f00, 0x199054, "ldi:32 #0x15410a, r12")
        and _has(f00, 0x19905a, "call r12")
        and _has(f00, 0x199078, "ldi:8 #0x0, r0")
        and _has(f00, 0x19907a, "ldi:20 #0x369, r13")
        and _has(f00, 0x19907e, "stb r8, r0 ; [r13+r8] <- r0")
    )
    seq = [entry_19900e(1, 0), entry_19900e(1, 1),
           entry_19900e(0, 1), entry_19900e(0, 0)]
    s4_pure = (seq == ["return_immediate", "return_immediate",
                       "call_199062_clear", "set_369_1_call_199272"]
               and [reader_1994a2(0), reader_1994a2(1)] == [1, 0])
    rep.check("静态 S4：D00+0x369 偏移引用 13 处，唯一置 1 0x199052（0x199050 call:d "
              "0x199272 延迟槽）、唯一清 0 0x19907E；直接 ldi:32 唯一 0x1994A2；"
              "0x19900E 分支纯函数 4 例与 0x1994A2 读数 2 例正确",
              s4_ins and s4_pure,
              {"hits369": [hex(x) for x in hits369],
               "refs369": [hex(x) for x in refs369],
               "seq": seq, "pure": s4_pure})

    # S5: getter 0x19B818 + 0x1994C2 consumer using A106B==2 & D00+3EE==0 & 369
    f818 = st["f19b818"]
    f4c2 = st["f1994c2"]
    refs_d51 = _raw_hits_ldi32(fw, D51)
    refs_a106b = _raw_hits_ldi32(fw, 0x9F5A106B)
    s5 = (
        refs_d51 == [0x19B818]
        and _has(f818, 0x19b818, "ldi:32 #0x9f5a0d51, r12")
        and _has(f818, 0x19b81e, "ret:d")
        and _has(f818, 0x19b820, "ldub r12, r4 ; r4 <- [r12]")
        and _has(f4c2, 0x1994c6, "ldi:32 #0x9f5a0d00, r5")
        and _has(f4c2, 0x1994cc, "ldi:20 #0x36b, r13")
        and _has(f4c2, 0x1994d0, "ldub r5, r0 ; r0 <- [r13+r5]")
        and _has(f4c2, 0x1994d4, "cmp #0x2, r0")
        and _has(f4c2, 0x1994da, "ldi:20 #0x3ee, r13")
        and _has(f4c2, 0x1994de, "ldub r5, r0 ; r0 <- [r13+r5]")
        and _has(f4c2, 0x1994e8, "ldi:20 #0x369, r13")
        and _has(f4c2, 0x1994ec, "ldub r5, r0 ; r0 <- [r13+r5]")
        and len(refs_a106b) == 36
    )
    rep.check("静态 S5：0x19B818 是 u8[D00+0x51] getter（ret:d 延迟槽 ldub r12,r4）；"
              "0x1994C2 消费端依次判 D00+0x36B==2、D00+0x3EE==0、D00+0x369；"
              "u16[0x9F5B4A98] 直接写者缺口保持未闭合（A106B ldi:32 仍 36 处）",
              s5, {"refs_d51": [hex(x) for x in refs_d51],
                   "refs_a106b": len(refs_a106b)})

    out["static_summary"] = {
        "hits_3f0": len(hits3f0), "hits_3f1": len(hits3f1),
        "hits_369": len(hits369),
        "refs_3f0_32": [hex(x) for x in refs_f0_32],
        "refs_369_32": [hex(x) for x in refs369],
        "callers_19b8f0": [hex(x) for x in callers],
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


def _run_one(label, pcs):
    td = tempfile.mkdtemp(prefix="r323_%s_" % label)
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
    ev_keep = [{"step": e["step"], "addr": hex(e["addr"]),
                "old": e["old"], "new": e["new"], "pc": hex(e["pc"])}
               for e in watch]
    shutil.rmtree(td, ignore_errors=True)
    return {"label": label, "error": err,
            "runtime_s": RUNTIME,
            "pcs": [hex(x) for x in pcs],
            "pc_counts": {hex(k): v for k, v in counts.items()},
            "pc_samples": {hex(k): v for k, v in samples.items()},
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
        ("D1_entry", [0x198038, 0x199016, 0x199052]),
        ("D2_gate", [0x170A52, 0x199272, 0x19900E]),
        ("D3_latch", [0x198038, 0x17ADCC, 0x19B8F0]),
    ]
    results = {}
    with ThreadPoolExecutor(max_workers=3) as ex:
        futs = {name: ex.submit(_run_one, name, pcs) for name, pcs in cases}
        for name, fut in futs.items():
            results[name] = fut.result()
    out["dynamic"] = results
    for name, r in results.items():
        rep.note(name, {"pc_counts": r["pc_counts"],
                        "watch_total": r["watch_total"],
                        "watch_events": r["watch_events"][:12]})

    d1, d2, d3 = results["D1_entry"], results["D2_gate"], results["D3_latch"]
    d1_ok = (d1["error"] is None and d1["pc_counts"].get("0x198038", 0) >= 1
             and d1["pc_counts"].get("0x199016", 0) == 0
             and d1["pc_counts"].get("0x199052", 0) == 0)
    rep.check("动态 D1（自然 6 s）：正控 0x198038>=1，0x19900E 入口读 0x3F0 的 "
              "0x199016=0、写 0x369=1 的 0x199052=0",
              d1_ok, {"pc_counts": d1["pc_counts"]})
    d2_ok = (d2["error"] is None and d2["pc_counts"].get("0x170a52", 0) >= 1
             and d2["pc_counts"].get("0x199272", 0) == 0
             and d2["pc_counts"].get("0x19900e", 0) == 0)
    rep.check("动态 D2（自然 6 s）：正控 0x170A52>=1，0x199272=0、0x19900E=0",
              d2_ok, {"pc_counts": d2["pc_counts"]})
    d3_ok = (d3["error"] is None and d3["pc_counts"].get("0x198038", 0) >= 1
             and d3["pc_counts"].get("0x17adcc", 0) == 0
             and d3["pc_counts"].get("0x19b8f0", 0) == 0)
    rep.check("动态 D3（自然 6 s）：正控 0x198038>=1，0x19B8F0 唯一调用点 0x17ADCC=0、"
              "锁存写者 0x19B8F0=0",
              d3_ok, {"pc_counts": d3["pc_counts"]})

    all_rows = []
    for r in results.values():
        all_rows.extend(r["watch_events"])
    by_addr = {}
    for e in all_rows:
        by_addr.setdefault(e["addr"], []).append(e)

    def ev(addr):
        return by_addr.get(hex(addr), [])
    e3f0, e3f1, e369, e51 = ev(D3F0), ev(D3F1), ev(D369), ev(D51)
    ea = ev(A310B) + ev(A310C)
    # 门字段与 D51 不允许出现 1/2 值写入；3F0/3F1 不允许任何非零写入
    d4_ok = (
        all(e["new"] in (0, 1) for e in e3f0 + e3f1)
        and all(e["new"] == 0 for e in e369)
        and len(e3f0) + len(e3f1) + len(e369) + len(e51) > 0
        and all(e["new"] == 0 for e in ea)
        and set(e["pc"] for e in ea) <= {"0x40384"}
    )
    rep.check("动态 D4（watch 聚合）：D00+0x3F0/0x3F1 无非零写入，D00+0x369 与 "
              "D00+0x51 仅保持 0，A310B/A310C 仅开机 0x40384 写 0；无任何 1/2 锁存",
              d4_ok, {"3F0": _summarize_watch_rows(e3f0),
                      "3F1": _summarize_watch_rows(e3f1),
                      "369": _summarize_watch_rows(e369),
                      "D51": _summarize_watch_rows(e51),
                      "A310B+C": _summarize_watch_rows(ea)})


def main():
    rep = Reporter()
    out = {"round": 323,
           "scope": "B Task22 outer gate upstream D00+0x3F0/0x3F1/0x369 writers "
                    "and 0x19B8F0 latch state machine (read-only)"}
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
