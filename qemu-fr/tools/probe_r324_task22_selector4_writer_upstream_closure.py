#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 324（P1 §一.2，承接 R323）：B 侧 Task 22 外层分支选择器
`u32[0x9F59F8B8]` 的写者全景、`0x17AC50` 5 路分派与 `_WT4????.BIN` 上游闭包（只读）。

核心发现（B3000112.bin，B_BASE=0x40000，大端，文件偏移 = VA - 0x40000）：
  1. `0x17AC50` 读取 `u32[0x9F59F8B8]`，执行 `r0 = sel - 1; cmp #4; bc`
     后经表 `0x1CAD94` 四路跳转：sel=1→0x17ACAA、2→0x17AD06、
     3→0x17AD58、4→0x17ADA0；sel=0 与 sel>=5 落默认 `0x17ADEC`。
  2. `0x9F59F8B8` 全镜像直接 `ldi:32` 引用恰 9 处：3 处读
     （0x17A868 getter、0x17A91E 4 路表、0x17AC80 主分派），6 处写：
     0x17A61A/0x17A6C2 初始化 0；0x17B852→1、0x17B8AC→2、
     0x17B964→3、0x17BA4C→4。值 4 的唯一写者是 0x17BA4C，位于
     `0x17B970` 尾部。
  3. 值 1–4 的包装函数各只被一个 `0x17A60E`/`0x17A6B6` 文件处理函数
     调用：
       * 0x17A60E 依次用 0x1CAD74 `B300????.BIN`、0x1CAD64 `A300????.BIN`、
         0x1CAD54 `S???????.BIN` 调 0x17BA58 通配匹配，命中后分别经
         0x17B52E→0x17B71A、0x17B59E→0x17B85E、0x17B60C→0x17B8B8 置 1/2/3；
       * 0x17A6B6 用 0x1CAD44 `_WT4????.BIN` 匹配，命中后经
         0x17B67A（前置 D00+0x36B==2、D00+0x3EE==0、u32[D00+0x14]>=0x1000000）
         →0x17B970 置 4。
  4. `0x17AC50` 唯一两个调用点为 0x21CBC6（call 0x21CBCC）与 0x248E06
     （call 0x248E0C）；0x17A60E/0x17A6B6 的唯一调用点为 0x21C1F4/0x248504。
  5. 只有 sel=4 的 `0x17ADA0` 分支才会走到 `0x17ADCC` 调用 `0x19B8F0`；
     sel=1/2/3 分支不含该调用。
  6. 自然 B 6 s × 4 路（既有自然组合，只读 reglog+watch，无 C/H/新增 env/注入）：
     正控 0x198038/0x170A52>=1；主分派读 0x17AC86、文件处理入口
     0x17A6B6、包装函数 0x17B52E/0x17B59E/0x17B60C/0x17B67A 及
     值 4 写者 0x17BA4C 全 0；`u32[0x9F59F8B8]` 无非零写入。
     P1 §一.2 仍 `[OPEN]`，不宣称自然启动 Task 22 或 A↔B 打通。

运行：
    python3 -u qemu-fr/tools/probe_r324_task22_selector4_writer_upstream_closure.py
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
       "r324_task22_selector4_writer_upstream_closure")
OUT = ART / "r324_task22_selector4_writer_upstream_closure.json"
RUNTIME = 6.0
NATURAL_ENV = {
    "D300_DISPATCH": "1", "D300_EXPEED_PORTS": "1", "D300_SER50_IRQ": "1",
    "D300_DUAL60_DEV": "1", "D300_DUAL60_STATUS": "0x8C",
}
SELECTOR = 0x9F59F8B8
FILE_ID = 0x9F59F90A
D00 = 0x9F5A0D00
D36B = D00 + 0x36B
D3EE = D00 + 0x3EE
DISPATCH = 0x17AC50
DEFAULT = 0x17ADEC
TABLE = 0x1CAD94
TABLE_TARGETS = (0x17ACAA, 0x17AD06, 0x17AD58, 0x17ADA0)
WRAPPER4 = 0x17B67A
SETTER4 = 0x17B970
WATCH_ADDRS = ((SELECTOR, 4), (FILE_ID, 4), (D36B, 1), (D3EE, 1))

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
        if j >= 2 and fw[j - 2] == 0x9F:
            out.append(BASE + j - 2)
        i = j + 1
    return out


def wildcard_match(pattern, name):
    """0x17BA58 的 12 字节 ASCII 通配比较：'?'(0x3F) 匹配任意单字节。"""
    if len(pattern) != len(name):
        return False
    for p, c in zip(pattern.encode("ascii"), name.encode("ascii")):
        if p != 0x3F and p != c:
            return False
    return True


def selector_for_name(name):
    """0x17A60E / 0x17A6B6 按通配模式映射的文件选择器类别（未命中返回 0）。"""
    if wildcard_match("B300????.BIN", name):
        return 1
    if wildcard_match("A300????.BIN", name):
        return 2
    if wildcard_match("S???????.BIN", name):
        return 3
    if wildcard_match("_WT4????.BIN", name):
        return 4
    return 0


def dispatch_case(sel):
    """0x17AC50: sel-1 无符号 < 4 查表，否则 0x17ADEC。"""
    if 1 <= sel <= 4:
        return TABLE_TARGETS[sel - 1]
    return DEFAULT


def wrapper4_pre(d0036b, d003ee, value):
    """0x17B67A: D00+0x36B==2、D00+0x3EE==0、u32[D00+0x14]>=0x1000000。"""
    return d0036b == 2 and d003ee == 0 and value >= 0x1000000


def static_checks(rep, out):
    print("== 静态：选择器 0x9F59F8B8 写者与 0x17AC50 分派上游 ==", flush=True)
    fw = FW.read_bytes()
    all_lines = _lines(BASE, BASE + len(fw))
    st = {}
    for lo, hi, key in [
        (0x17ac50, 0x17ad00, "f17ac50"),
        (0x17ad00, 0x17ae00, "f17ad00"),
        (0x17a60e, 0x17a718, "f17a60e"),
        (0x17a868, 0x17a876, "f17a868"),
        (0x17a91e, 0x17a944, "f17a91e"),
        (0x17b52e, 0x17b67a, "f17b52e"),
        (0x17b67a, 0x17b718, "f17b67a"),
        (0x17b71a, 0x17b85e, "f17b71a"),
        (0x17b85e, 0x17b8b8, "f17b85e"),
        (0x17b8b8, 0x17b970, "f17b8b8"),
        (0x17b970, 0x17ba58, "f17b970"),
        (0x17ba58, 0x17baee, "f17ba58"),
        (0x21cbb0, 0x21cbd4, "f21cbb0"),
        (0x248df0, 0x248e14, "f248df0"),
    ]:
        st[key] = _lines(lo, hi)
    out["static"] = st

    # S1: 0x17AC50 dispatcher + table + pure dispatch_case
    fd = st["f17ac50"]
    tbl = [int.from_bytes(fw[TABLE - BASE + 4 * i:TABLE - BASE + 4 * i + 4], "big")
           for i in range(4)]
    s1_ins = (
        _has(fd, 0x17ac80, "ldi:32 #0x9f59f8b8, r12")
        and _has(fd, 0x17ac86, "ld r12, r0 ; r0 <- [r12]")
        and _has(fd, 0x17ac88, "ldi:32 #0x9f58d098, r9")
        and _has(fd, 0x17ac8e, "add2 #-1, r0")
        and _has(fd, 0x17ac90, "cmp #0x4, r0")
        and _has(fd, 0x17ac92, "bc cc=4, *8 ; -> 0x17ac9c")
        and _has(fd, 0x17ac94, "ldi:32 #0x17adec, r12")
        and _has(fd, 0x17ac9a, "jmp:d r12")
        and _has(fd, 0x17ac9c, "mov r0, r13")
        and _has(fd, 0x17ac9e, "ldi:32 #0x1cad94, r12")
        and _has(fd, 0x17aca4, "lsl #0x2, r13")
        and _has(fd, 0x17aca6, "ld r12, r12 ; r12 <- [r13+r12]")
        and _has(fd, 0x17aca8, "jmp r12")
    )
    seq = [dispatch_case(x) for x in (0, 1, 2, 3, 4, 5)]
    s1_pure = (tuple(tbl) == TABLE_TARGETS
               and seq == [DEFAULT, 0x17ACAA, 0x17AD06, 0x17AD58, 0x17ADA0, DEFAULT])
    rep.check("静态 S1：0x17AC50 读 u32[0x9F59F8B8]，sel-1<4 时查 0x1CAD94 四路表"
              "（sel=1→0x17ACAA、2→0x17AD06、3→0x17AD58、4→0x17ADA0），"
              "sel=0/≥5 落默认 0x17ADEC；纯函数 6 例正确",
              s1_ins and s1_pure, {"ins": s1_ins, "tbl": [hex(x) for x in tbl],
                                   "seq": [hex(x) for x in seq]})

    # S2: selector reference census and writers
    refs = _raw_hits_ldi32(fw, SELECTOR)
    exp_refs = {0x17A614, 0x17A6BC, 0x17A868, 0x17A91E, 0x17AC80,
                0x17B84C, 0x17B8A6, 0x17B95E, 0x17BA2A}
    s2_ins = (
        set(refs) == exp_refs and len(refs) == 9
        and _has(st["f17a60e"], 0x17a612, "ldi:8 #0x0, r0")
        and _has(st["f17a60e"], 0x17a614, "ldi:32 #0x9f59f8b8, r12")
        and _has(st["f17a60e"], 0x17a61a, "st r12, r0 ; [r12] <- r0")
        and _has(st["f17a60e"], 0x17a6ba, "ldi:8 #0x0, r0")
        and _has(st["f17a60e"], 0x17a6bc, "ldi:32 #0x9f59f8b8, r12")
        and _has(st["f17a60e"], 0x17a6c2, "st r12, r0 ; [r12] <- r0")
        and _has(st["f17b71a"], 0x17b84a, "ldi:8 #0x1, r0")
        and _has(st["f17b71a"], 0x17b84c, "ldi:32 #0x9f59f8b8, r12")
        and _has(st["f17b71a"], 0x17b852, "st r12, r0 ; [r12] <- r0")
        and _has(st["f17b85e"], 0x17b8a4, "ldi:8 #0x2, r0")
        and _has(st["f17b85e"], 0x17b8a6, "ldi:32 #0x9f59f8b8, r12")
        and _has(st["f17b85e"], 0x17b8ac, "st r12, r0 ; [r12] <- r0")
        and _has(st["f17b8b8"], 0x17b95c, "ldi:8 #0x3, r0")
        and _has(st["f17b8b8"], 0x17b95e, "ldi:32 #0x9f59f8b8, r12")
        and _has(st["f17b8b8"], 0x17b964, "st r12, r0 ; [r12] <- r0")
        and _has(st["f17b970"], 0x17ba4a, "ldi:8 #0x4, r0")
        and _has(st["f17b970"], 0x17ba4c, "st r12, r0 ; [r12] <- r0")
    )
    writers = {0x17A61A: 0, 0x17A6C2: 0, 0x17B852: 1, 0x17B8AC: 2,
               0x17B964: 3, 0x17BA4C: 4}
    readers = {0x17A868, 0x17A91E, 0x17AC80}
    s2_pure = (set(refs) == exp_refs
               and sorted(writers.values()) == [0, 0, 1, 2, 3, 4]
               and dispatch_case(4) == 0x17ADA0)
    rep.check("静态 S2：u32[0x9F59F8B8] 直接 ldi:32 引用恰 9 处（3 读：0x17A868/"
              "0x17A91E/0x17AC80；6 写：0x17A61A/0x17A6C2 初始化 0、0x17B852→1、"
              "0x17B8AC→2、0x17B964→3、0x17BA4C→4），值 4 唯一写者 0x17BA4C",
              s2_ins and s2_pure,
              {"refs": [hex(x) for x in refs], "ins": s2_ins, "pure": s2_pure})

    # S3: filename handlers + wrappers + pure wildcard matcher
    f60 = st["f17a60e"]
    patterns_ok = (
        fw[0x1CAD74 - BASE:0x1CAD84 - BASE].startswith(b"B300????.BIN\x00")
        and fw[0x1CAD64 - BASE:0x1CAD74 - BASE].startswith(b"A300????.BIN\x00")
        and fw[0x1CAD54 - BASE:0x1CAD64 - BASE].startswith(b"S???????.BIN\x00")
        and fw[0x1CAD44 - BASE:0x1CAD54 - BASE].startswith(b"_WT4????.BIN\x00")
        and fw[0x1CAD10 - BASE:0x1CAD14 - BASE] == bytes([0x41, 0x3a, 0x5c, 0x00])
        and fw[0x1CAD14 - BASE:0x1CAD1C - BASE] == b"WT-4\x00\x00\x00\x00"
    )
    s3_ins = (
        patterns_ok
        and _has(f60, 0x17a632, "ldi:32 #0x1cad74, r4")
        and _has(f60, 0x17a63e, "ldi:32 #0x17ba58, r12")
        and _has(f60, 0x17a64c, "ldi:32 #0x17b52e, r12")
        and _has(f60, 0x17a65a, "ldi:32 #0x1cad64, r4")
        and _has(f60, 0x17a660, "ldi:32 #0x17ba58, r12")
        and _has(f60, 0x17a66e, "ldi:32 #0x17b59e, r12")
        and _has(f60, 0x17a67c, "ldi:32 #0x1cad54, r4")
        and _has(f60, 0x17a682, "ldi:32 #0x17ba58, r12")
        and _has(f60, 0x17a690, "ldi:32 #0x17b60c, r12")
        and _has(f60, 0x17a6da, "ldi:32 #0x1cad44, r4")
        and _has(f60, 0x17a6e6, "ldi:32 #0x17ba58, r12")
        and _has(f60, 0x17a6f4, "ldi:32 #0x17b67a, r12")
        and _has(st["f17ba58"], 0x17baac, "ldi:8 #0x3f, r0")
        and _has(st["f17ba58"], 0x17baae, "cmp r0, r5")
        and _has(st["f17b52e"], 0x17b534, "ldi:32 #0x9f59f90a, r5")
        and _has(st["f17b52e"], 0x17b53e, "ldi:32 #0x700000, r1")
        and _has(st["f17b52e"], 0x17b584, "call:d op5=1, *404 ; -> 0x17b71a")
        and _has(st["f17b52e"], 0x17b5a4, "ldi:32 #0x9f59f90a, r5")
        and _has(st["f17b52e"], 0x17b5ae, "ldi:20 #0x80002, r1")
        and _has(st["f17b52e"], 0x17b5f2, "call:d op5=1, *618 ; -> 0x17b85e")
        and _has(st["f17b52e"], 0x17b612, "ldi:32 #0x9f59f90a, r5")
        and _has(st["f17b52e"], 0x17b61c, "ldi:20 #0x40000, r1")
        and _has(st["f17b52e"], 0x17b660, "call:d op5=1, *598 ; -> 0x17b8b8")
        and _has(st["f17b67a"], 0x17b682, "ldi:32 #0x9f5a0d00, r11")
        and _has(st["f17b67a"], 0x17b688, "ldi:20 #0x36b, r13")
        and _has(st["f17b67a"], 0x17b694, "cmp #0x2, r0")
        and _has(st["f17b67a"], 0x17b69c, "ldi:20 #0x3ee, r13")
        and _has(st["f17b67a"], 0x17b6a2, "cmp #0x0, r0")
        and _has(st["f17b67a"], 0x17b6ae, "ldi:32 #0x1000000, r1")
        and _has(st["f17b67a"], 0x17b6b4, "cmp r1, r0")
        and _has(st["f17b67a"], 0x17b6b6, "bls cc=14, *4 ; -> 0x17b6bc")
        and _has(st["f17b67a"], 0x17b6f2, "call:d op5=1, *636 ; -> 0x17b970")
    )
    names = ["B3000111.BIN", "A3000111.BIN", "S3000111.BIN",
             "_WT40111.BIN", "B300011.BIN", "X3000111.BIN", ""]
    got = [selector_for_name(n) for n in names]
    s3_pure = (got == [1, 2, 3, 4, 0, 0, 0]
               and wildcard_match("B3000111.BIN", "B3000111.BIN")
               and not wildcard_match("B3002???.BIN", "B3000111.BIN")
               and wildcard_match("????????.BIN", "X1234567.BIN"))
    rep.check("静态 S3：0x17A60E 用 B300????.BIN/A300????.BIN/S???????.BIN 经 "
              "0x17BA58 '?' 通配匹配后分别调包装 0x17B52E/0x17B59E/0x17B60C；"
              "0x17A6B6 用 _WT4????.BIN 经 0x17B67A（D00+0x36B==2、D00+0x3EE==0、"
              "u32[D00+0x14]>=0x1000000）调 0x17B970；纯函数 7 例与反事实正确",
              s3_ins and s3_pure,
              {"ins": s3_ins, "names": names, "got": got, "pure": s3_pure})

    # S4: only case sel=4 reaches 0x19B8F0; wrapper4 gate truth table
    f4 = st["f17ad00"]
    s4_ins = (
        _has(f4, 0x17ada0, "call op5=0, *-1558 ; -> 0x17a78c")
        and _has(f4, 0x17ada4, "beq cc=2, *70 ; -> 0x17adec")
        and _has(f4, 0x17ada8, "call:d op5=1, *90 ; -> 0x17ae04")
        and _has(f4, 0x17adba, "ldi:32 #0x125a42, r12")
        and _has(f4, 0x17adc0, "call r12")
        and _has(f4, 0x17adc4, "bne cc=3, *38 ; -> 0x17adec")
        and _has(f4, 0x17adc6, "call op5=0, *186 ; -> 0x17ae82")
        and _has(f4, 0x17adca, "beq cc=2, *32 ; -> 0x17adec")
        and _has(f4, 0x17adcc, "ldi:32 #0x19b8f0, r12")
        and _has(f4, 0x17add2, "call r12")
        and _raw_hits_ldi32(fw, 0x19B8F0) == [0x17ADCC]
        and _raw_hits_ldi32(fw, 0x17B67A) == [0x17A6F4]
        and _raw_hits_ldi32(fw, 0x17B52E) == [0x17A64C]
        and _raw_hits_ldi32(fw, 0x17B59E) == [0x17A66E]
        and _raw_hits_ldi32(fw, 0x17B60C) == [0x17A690]
    )
    w4 = [wrapper4_pre(2, 0, 0x1000000), wrapper4_pre(2, 0, 0xFFFFFF),
          wrapper4_pre(1, 0, 0x1000000), wrapper4_pre(2, 1, 0x1000000),
          wrapper4_pre(2, 0, 0x1000001)]
    s4_pure = (w4 == [True, False, False, False, True]
               and dispatch_case(4) == 0x17ADA0
               and dispatch_case(3) == 0x17AD58)
    rep.check("静态 S4：0x19B8F0 唯一 ldi:32 引用仍 0x17ADCC，仅 sel=4 的 0x17ADA0 "
              "分支经 0x17A78C→0x17AE04→0x125A42→0x17AE82 各道 r4 非零门后到达；"
              "0x17B67A 包装门纯函数 5 例正确且反事实非恒真",
              s4_ins and s4_pure,
              {"ins": s4_ins, "w4": w4, "pure": s4_pure})

    # S5: upstream callers
    refs_disp = _raw_hits_ldi32(fw, DISPATCH)
    refs_handler1 = _raw_hits_ldi32(fw, 0x17A60E)
    refs_handler2 = _raw_hits_ldi32(fw, 0x17A6B6)
    s5 = (
        refs_disp == [0x21CBC6, 0x248E06]
        and refs_handler1 == [0x21C1F4]
        and refs_handler2 == [0x248504]
        and _has(st["f21cbb0"], 0x21cbc6, "ldi:32 #0x17ac50, r12")
        and _has(st["f21cbb0"], 0x21cbcc, "call r12")
        and _has(st["f248df0"], 0x248e06, "ldi:32 #0x17ac50, r12")
        and _has(st["f248df0"], 0x248e0c, "call r12")
    )
    rep.check("静态 S5：0x17AC50 唯一两个调用点 0x21CBC6(/call 0x21CBCC) 与 "
              "0x248E06(/call 0x248E0C)；文件处理入口 0x17A60E/0x17A6B6 唯一"
              "调用点 0x21C1F4/0x248504",
              s5, {"disp": [hex(x) for x in refs_disp],
                   "h1": [hex(x) for x in refs_handler1],
                   "h2": [hex(x) for x in refs_handler2]})

    out["static_summary"] = {
        "selector_ldi32_refs": [hex(x) for x in refs],
        "table": [hex(x) for x in tbl],
        "dispatch_callers": [hex(x) for x in refs_disp],
        "handler_callers": {"0x17a60e": [hex(x) for x in refs_handler1],
                            "0x17a6b6": [hex(x) for x in refs_handler2]},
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


def _run_one(label, pcs):
    td = tempfile.mkdtemp(prefix="r324_%s_" % label)
    log = os.path.join(td, "q.log")
    wlog = os.path.join(td, "w.log")
    env = {k: v for k, v in os.environ.items() if not k.startswith("D300_")}
    env.update(NATURAL_ENV)
    env.update({
        "D300_WATCH": ",".join("0x%X" % a for a, _ in WATCH_ADDRS),
        "D300_WATCH_LEN": ",".join(str(n) for _, n in WATCH_ADDRS),
        "D300_WATCH_LOG": wlog,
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
    print("== 动态：B 自然 6 s × 4 路（只读 reglog + watch） ==", flush=True)
    env_ok = os.path.exists(QEMU) and FW.exists()
    if not env_ok:
        rep.check("动态环境：qemu-system-fr 与 data/B3000112.bin 存在", env_ok,
                  {"qemu": QEMU, "fw": str(FW)})
        return
    cases = [
        ("D1_dispatch", [0x198038, 0x17AC86, 0x17BA4C]),
        ("D2_handler2_wrapper4", [0x170A52, 0x17A6B6, 0x17B67A]),
        ("D3_wrapper12", [0x198038, 0x17B52E, 0x17B59E]),
        ("D4_wrapper3_setter4", [0x170A52, 0x17B60C, 0x17B970]),
    ]
    results = {}
    with ThreadPoolExecutor(max_workers=4) as ex:
        futs = {name: ex.submit(_run_one, name, pcs) for name, pcs in cases}
        for name, fut in futs.items():
            results[name] = fut.result()
    out["dynamic"] = results
    for name, r in results.items():
        rep.note(name, {"pc_counts": r["pc_counts"],
                        "watch_total": r["watch_total"],
                        "watch_events": r["watch_events"][:12]})

    d1, d2, d3, d4 = (results["D1_dispatch"],
                      results["D2_handler2_wrapper4"],
                      results["D3_wrapper12"],
                      results["D4_wrapper3_setter4"])
    d1_ok = (d1["error"] is None and d1["pc_counts"].get("0x198038", 0) >= 1
             and d1["pc_counts"].get("0x17ac86", 0) == 0
             and d1["pc_counts"].get("0x17ba4c", 0) == 0)
    rep.check("动态 D1（自然 6 s）：正控 0x198038>=1，0x17AC50 选择器读 0x17AC86=0、"
              "值 4 写者 0x17BA4C=0", d1_ok, {"pc_counts": d1["pc_counts"]})
    d2_ok = (d2["error"] is None and d2["pc_counts"].get("0x170a52", 0) >= 1
             and d2["pc_counts"].get("0x17a6b6", 0) == 0
             and d2["pc_counts"].get("0x17b67a", 0) == 0)
    rep.check("动态 D2（自然 6 s）：正控 0x170A52>=1，_WT4 文件处理入口 0x17A6B6=0、"
              "包装器 0x17B67A=0", d2_ok, {"pc_counts": d2["pc_counts"]})
    d3_ok = (d3["error"] is None and d3["pc_counts"].get("0x198038", 0) >= 1
             and d3["pc_counts"].get("0x17b52e", 0) == 0
             and d3["pc_counts"].get("0x17b59e", 0) == 0)
    rep.check("动态 D3（自然 6 s）：正控 0x198038>=1，B300/A300 包装器 "
              "0x17B52E=0、0x17B59E=0", d3_ok, {"pc_counts": d3["pc_counts"]})
    d4_ok = (d4["error"] is None and d4["pc_counts"].get("0x170a52", 0) >= 1
             and d4["pc_counts"].get("0x17b60c", 0) == 0
             and d4["pc_counts"].get("0x17b970", 0) == 0)
    rep.check("动态 D4（自然 6 s）：正控 0x170A52>=1，S 文件包装器 0x17B60C=0、"
              "值 4 写者 0x17B970=0", d4_ok, {"pc_counts": d4["pc_counts"]})

    all_rows = []
    for r in results.values():
        all_rows.extend(r["watch_events"])
    by_addr = {}
    for e in all_rows:
        by_addr.setdefault(e["addr"], []).append(e)

    def ev(addr):
        return by_addr.get(hex(addr), [])
    esel = ev(SELECTOR)
    efid = ev(FILE_ID)
    e36b = ev(D36B)
    e3ee = ev(D3EE)
    d5_ok = (
        len(esel) > 0
        and all(e["new"] == 0 for e in esel)
        and set(e["pc"] for e in esel) <= {"0x40384"}
        and all(e["new"] == 0 for e in e36b)
        and all(e["new"] == 0 for e in e3ee)
    )
    rep.check("动态 D5（watch 聚合）：u32[0x9F59F8B8] 仅开机 0x40384 写 0，"
              "无 1/2/3/4 写入，连初始化函数 0x17A61A/0x17A6C2 亦未自然到达；"
              "D00+0x36B/0x3EE 仅同值写 0",
              d5_ok, {"selector": [{"pc": e["pc"], "old": e["old"], "new": e["new"]}
                                   for e in esel[:12]],
                      "selector_n": len(esel), "file_id_n": len(efid),
                      "d36b": [{"pc": e["pc"], "old": e["old"], "new": e["new"]}
                               for e in e36b[:8]],
                      "d3ee": [{"pc": e["pc"], "old": e["old"], "new": e["new"]}
                               for e in e3ee[:8]]})


def main():
    rep = Reporter()
    out = {"round": 324,
           "scope": "B Task22 dispatcher selector 0x9F59F8B8 writers and "
                    "_WT4????.BIN handler upstream closure (read-only)"}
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
