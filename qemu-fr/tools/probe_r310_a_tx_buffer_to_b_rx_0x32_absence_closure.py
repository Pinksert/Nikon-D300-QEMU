#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r310_a_tx_buffer_to_b_rx_0x32_absence_closure.py — Round 310（P1 §1）

本轮选点：承接 Round 309 的 B 侧入口闭包，补齐 A→B 方向字节流上游——
A UART3 TX 响应缓冲 `[0x4184E..]` → TDR 写原语 → 桥 → B CTR5C 0x61
接收字节流，并解释自然窗口内 B `DA83` 入口为何没有 0x32。

静态闭包：
- A UART3 TDR 写原语 `0xAD64E` 完成 0x90 状态轮询后经 `0xAD658 dmovh #150`
  写直接页 0x96/0x97；全 A ROM 直接 call 仅 5 处：`0xACE7E`（Task 8
  首字节 `buffer[0]`）、`0xAD258/0xAD284`（延迟槽 `ldub r9,r4` 发
  `buffer[idx]`，idx=[0x41846] 增量）与 `0xAD25E/0xAD274`（延迟槽
  `ldi #0,r4` 发 0 填充）。
- 响应缓冲 `0x4184E` 直接字面量 `ldi #0x4184E` 仅 4 处：`0xACE40`
  （写 `buffer[0]`=`[0x41A5C]`，写点 `0xACE44`）、`0xACE76`（Task 8 读
  `buffer[0]` 送到 `0xACE7E`）、`0xACEF8`（构建器 `0xACEF2` 基址，写
  `buffer[1]`=`desc[0]` 或 cmd0x20 时 `[0x3F5CD]`，写点 `0xACF2A`；
  尾部校验写在 `0xACF8C`）、`0xACFAC`（校验和读基址）。尾部载荷由
  通用拷贝 `0xAD700` 的 `0xAD716 stb r0,r1` 写入；启动区 `0x80518 st`
  把 BSS 清零。全 A ROM 无 0x4184E 的 32 位 BE/LE 指针字面量。
- 80 项描述符表 `0xE6908 + 12*cmd`：desc[0]（长度/第二字节来源）
  取值集合不含 0x32；desc[1]==0x32 仅 cmd=0x45 一项，但构建器只读
  desc+0/desc+4/desc+8，从不读 desc+1，故该 0x32 不进入响应缓冲。

动态 D1-D3（沿用既有默认关 CF/CIS22/TIMER 模型组合 + B tid7 跳板，
零注入，纯只读）：
- D1 零回归并验证 A UART3 TX 字节序列与 B CTR5C RX 字节序列逐字节相等；
  A TX 全部来自 `0xAD658`。
- D2 A 缓冲写点闭包核对（STW 实时观察 + HMP 末态重放一致）。
- D3 B handler1 `0x12F77A` 锁存字节为 A TX/B RX 序列的有序子序列，
  且 A TX、B RX、DA83 入口三处 0x32 计数均为 0；5 项动态/模型反事实
  非恒真。

本探针为纯只读取证，零 C/H 改动、零新增环境变量、零 RAM/flag/IRQ/
协议帧注入；D1-D3 不是默认自然启动或自然双固件联通的声明。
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
import probe_r268_cmd0d_fs_crc_producer_chain as r268  # noqa: E402
import probe_r269_cmd0d_live_ab_bridge_handoff as r269  # noqa: E402
import probe_r293_3f0ea_bit1_writer_chain as r293  # noqa: E402
import probe_r299_a_selector_cd_upstream_closure as r299  # noqa: E402
import probe_r301_b_cmd31_producer_task2_chain as r301  # noqa: E402
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402

QEMU = r268.QEMU
FWA = r268.FWA
FWB = r268.FWB
B_TID7_TCB = 0x68000244
NAME = "r310_a_tx_buffer_to_b_rx_0x32_absence_closure"
ART_DIR = REPO / "results" / "analysis" / "artifacts" / NAME
ART_JSON = ART_DIR / (NAME + ".json")

A_BASE = 0x80000
A_PUTC = 0xAD64E
A_PUTC_DMOV = 0xAD658
A_TX_CALLS = [0xACE7E, 0xAD258, 0xAD25E, 0xAD274, 0xAD284]
A_BUF = 0x4184E
A_BUF_N = 32
A_BUF0_WR = 0xACE44
A_BUF1_WR = 0xACF2A
A_BUF_CHK_WR = 0xACF8C
A_BUF_COPY_WR = 0xAD716
A_BUF_START_ZERO = 0x80518
A_BUILDER = 0xACEF2
A_TASK8_CALL = 0xACE7E
A_DESC_TBL = 0xE6908
A_DESC_N = 0x50
A_DESC_STRIDE = 12
A_SPECIAL_20 = 0x3F5CD

B_DA83 = 0x9F58DA83
B_DA84 = 0x9F58DA84
B_DA86 = 0x9F58DA86
B_D858 = 0x9F58D858
B_RX_H1 = 0x12F77A
B_RX_H1_WRITE = 0x12F780
B_DISP_READ = 0x12E21A
B_DISP_INDEX = 0x12E270

A_TX_RE = re.compile(
    r"FR-A-UART\[0x00090\]: tx 0x([0-9a-fA-F]{2}) \(pc=0x([0-9a-fA-F]+)\)")
B_RX_RE = re.compile(r"D300-CTR5C: IPC RX byte=0x([0-9a-fA-F]{2})")

ALLOWED_BUF_WRITERS = {
    A_BUF_START_ZERO, A_BUF0_WR, A_BUF1_WR,
    A_BUF_CHK_WR, A_BUF_COPY_WR,
}
ACTIVE_BUF_WRITERS = {
    A_BUF0_WR, A_BUF1_WR, A_BUF_CHK_WR, A_BUF_COPY_WR,
}

RESULTS = []
METRICS = {}
NOTES = []
WORK_ROOT = None


def check(name, cond, detail=""):
    RESULTS.append({"name": name, "pass": bool(cond),
                    "detail": str(detail)[:4000]})
    print(("PASS " if cond else "FAIL ") + name, flush=True)
    if detail and not cond:
        print("  detail:", str(detail)[:1200], flush=True)


def disasm_a_map(arom):
    ann = {}
    for line in fr_dis.disasm(arom, 0, len(arom) - 8, A_BASE):
        s = str(line).strip().lower()
        tok = s.split()
        if not tok:
            continue
        try:
            pc = int(tok[0], 16)
        except ValueError:
            continue
        ann[pc] = s
    return ann


def range_lines(arom, lo, hi):
    out = {}
    for line in fr_dis.disasm_addr(arom, lo, hi, A_BASE):
        s = str(line).strip().lower()
        tok = s.split()
        if not tok:
            continue
        try:
            pc = int(tok[0], 16)
        except ValueError:
            continue
        out[pc] = s
    return out


def has(ann, pc, needle):
    return needle.lower() in ann.get(pc, "")


def direct_calls_a(arom, target):
    hits = []
    pat = re.compile(r"\bcall(?::d)?\b.*\b0x0*%x\b" % target)
    for off in range(0, len(arom) - 2, 2):
        w = (arom[off] << 8) | arom[off + 1]
        if (w & 0xF000) != 0xD000:
            continue
        va = A_BASE + off
        ls = fr_dis.disasm_addr(arom, va, va + 4, A_BASE)
        if ls and pat.search(str(ls[0]).strip().lower()):
            hits.append(va)
    return sorted(hits)


def raw_ptr_sites(arom, val):
    hits = []
    for name, pat in (("BE", struct.pack(">I", val)),
                      ("LE", struct.pack("<I", val))):
        s = 0
        while True:
            i = arom.find(pat, s)
            if i < 0:
                break
            hits.append((name, A_BASE + i))
            s = i + 1
    return hits


def desc_entries(arom):
    out = []
    for cmd in range(A_DESC_N):
        off = A_DESC_TBL - A_BASE + cmd * A_DESC_STRIDE
        out.append(bytes(arom[off:off + A_DESC_STRIDE]))
    return out


# ---------------------------------------------------------------- pure model
def model_tx_source(pc, buf, idx):
    """Model the 5 direct call sites of TDR putc 0xAD64E (delay-slot data)."""
    if pc == 0xACE7E:
        return buf[0]
    if pc in (0xAD258, 0xAD284):
        return buf[idx % len(buf)]
    if pc in (0xAD25E, 0xAD274):
        return 0
    return None


def model_resp_head(cmd, desc0, special_3f5cd=None):
    """Model 0xACEF2 head: buffer[0]=selector, buffer[1]=desc[0] or special."""
    b0 = cmd & 0xFF
    if b0 == 0x20:
        b1 = 0 if special_3f5cd is None else (special_3f5cd & 0xFF)
    else:
        b1 = desc0 & 0xFF
    return (b0, b1)


def pure_audit():
    buf = [(0x40 + i) & 0xFF for i in range(A_BUF_N)]
    rows = []
    bad = []
    for pc in A_TX_CALLS:
        for idx in range(16):
            got = model_tx_source(pc, buf, idx)
            if pc == 0xACE7E:
                exp = buf[0]
            elif pc in (0xAD258, 0xAD284):
                exp = buf[idx]
            else:
                exp = 0
            rows.append({"pc": hex(pc), "idx": idx, "got": got, "exp": exp})
            if got != exp:
                bad.append(rows[-1])
    cf_src = [
        model_tx_source(0xAD258, buf, 3) != model_tx_source(0xAD25E, buf, 3),
        model_tx_source(0xAD284, buf, 4) != model_tx_source(0xAD274, buf, 4),
        model_tx_source(0xAD258, buf, 5) != model_tx_source(0xAD258, buf, 6),
        model_tx_source(0xAD258, buf, 0) != model_tx_source(0xDEAD, buf, 0),
    ]
    p1_ok = len(rows) == 80 and not bad and all(cf_src)
    METRICS["P1"] = {"n": len(rows), "bad": bad, "cf": cf_src, "ok": p1_ok}
    check(
        "P1：A UART3 TDR 5 个直接调用点字节来源纯模型——`0xACE7E`→buffer[0]、"
        "`0xAD258/0xAD284`→buffer[idx]、`0xAD25E/0xAD274`→0；5×16=80 组"
        "全一致（%d bad），4 项反事实（buffer/0 混淆、idx 差异、未知 PC）"
        "全非恒真=%s" % (len(bad), all(cf_src)),
        p1_ok, str(METRICS["P1"]),
    )

    entries = desc_entries(FWA.read_bytes())
    heads_ok = True
    heads_bad = []
    for cmd, e in enumerate(entries):
        got = model_resp_head(cmd, e[0], 0x00)
        exp = (cmd, 0x00 if cmd == 0x20 else e[0])
        if got != exp:
            heads_ok = False
            heads_bad.append({"cmd": hex(cmd), "got": got, "exp": exp})
    lens = [e[0] for e in entries]
    b1_32 = [hex(c) for c, e in enumerate(entries) if e[1] == 0x32]
    cf_head = [
        model_resp_head(0x45, 0x00) == (0x45, 0x00)
        and model_resp_head(0x45, 0x32) != model_resp_head(0x45, 0x00),
        model_resp_head(0x20, 0x01, 0x32)[1] == 0x32,
        model_resp_head(0x20, 0x01, 0x00)[1] != model_resp_head(0x20, 0x01, 0x32)[1],
        (0x32 not in lens) and ((0x32 in lens) is False),
    ]
    p2_ok = heads_ok and len(entries) == 80 and 0x32 not in lens
    METRICS["P2"] = {
        "n_entries": len(entries), "desc0_unique": sorted(set(lens)),
        "desc0_max": max(lens), "desc0_has_0x32": 0x32 in lens,
        "desc1_0x32_cmds": b1_32, "special_desc0_cmd20": entries[0x20][0],
        "bad": heads_bad, "cf": cf_head, "ok": p2_ok,
    }
    check(
        "P2：A 响应头纯模型与 80 项描述符表——cmd≠0x20 时 buffer[1]=desc[0]，"
        "cmd=0x20 时取运行时 `[0x3F5CD]`；80 项 desc[0] 取值 %s（max=0x%X）"
        "无 0x32=%s；desc[1]==0x32 仅 %s；4 项反事实（desc0=0x32 变异、"
        "cmd20 特例、表变异、无 0x32）全非恒真" % (
            [hex(x) for x in sorted(set(lens))], max(lens),
            0x32 not in lens, b1_32),
        p2_ok and all(cf_head), str(METRICS["P2"]),
    )


# ---------------------------------------------------------------- static
def static_audit(arom, ann):
    # S1: TDR putc primitive and its 5 direct callers / delay-slot source.
    putc_anchors = [
        has(ann, 0xAD64E, "ldi:20") and has(ann, 0xAD64E, "#0x90, r0"),
        has(ann, 0xAD652, "btstl") and has(ann, 0xAD652, "#0x2"),
        has(ann, 0xAD654, "beq") and has(ann, 0xAD654, "0x0ad64e"),
        has(ann, 0xAD656, "mov") and has(ann, 0xAD656, "r4, r13"),
        has(ann, 0xAD658, "dmovh") and has(ann, 0xAD658, "#150"),
        has(ann, 0xAD65A, "ldi:20") and has(ann, 0xAD65A, "#0x92"),
        has(ann, 0xAD65E, "borh"),
        has(ann, 0xAD660, "ret"),
    ]
    calls = direct_calls_a(arom, A_PUTC)
    src_anchors = [
        has(ann, 0xACE3E, "ldub") and has(ann, 0xACE40, "#0x4184e"),
        has(ann, 0xACE44, "stb") and has(ann, 0xACE44, "r12, r0"),
        has(ann, 0xACE76, "#0x4184e") and has(ann, 0xACE7C, "ldub")
        and has(ann, 0xACE7C, "r12, r4") and has(ann, 0xACE7E, "call")
        and has(ann, 0xACE7E, "0x0ad64e"),
        has(ann, 0xAD21A, "#0x4184e") and has(ann, 0xAD258, "call:d")
        and has(ann, 0xAD258, "0x0ad64e") and has(ann, 0xAD25A, "ldub")
        and has(ann, 0xAD25A, "r9, r4"),
        has(ann, 0xAD25E, "call:d") and has(ann, 0xAD25E, "0x0ad64e")
        and has(ann, 0xAD260, "ldi:8") and has(ann, 0xAD260, "#0x0, r4"),
        has(ann, 0xAD274, "call:d") and has(ann, 0xAD274, "0x0ad64e")
        and has(ann, 0xAD276, "ldi:8") and has(ann, 0xAD276, "#0x0, r4"),
        has(ann, 0xAD284, "call:d") and has(ann, 0xAD284, "0x0ad64e")
        and has(ann, 0xAD286, "ldub") and has(ann, 0xAD286, "r9, r4"),
    ]
    refs_putc = raw_ptr_sites(arom, A_PUTC)
    s1_ok = (all(putc_anchors) and calls == A_TX_CALLS
             and all(src_anchors) and not refs_putc)
    METRICS["S1"] = {
        "putc_anchors": putc_anchors, "direct_calls": [hex(x) for x in calls],
        "src_anchors": src_anchors, "raw_ptr_refs": refs_putc, "ok": s1_ok,
    }
    check(
        "S1：A UART3 TDR 原语 `0xAD64E`（`0xAD658 dmovh #150` 写 0x96/0x97）"
        "与直接调用闭包——全 A ROM 直接 call 仅 5 处=%s；Task 8 首字节 "
        "`0xACE7C ldub r12,r4 → 0xACE7E call`、feeder 两路 buffer[idx] "
        "（`0xAD258/0xAD284` 延迟槽 `ldub r9,r4`）与两路 0 填充 "
        "（`0xAD25E/0xAD274` 延迟槽 `ldi #0,r4`）锚点全中=%s；无 32 位指针"
        "引用=%s" % ([hex(x) for x in calls], all(src_anchors),
                     not refs_putc),
        s1_ok, str(METRICS["S1"]),
    )

    # S2: response buffer literal sites and store closure.
    ldi_buf = sorted(pc for pc, s in ann.items()
                     if "#0x4184e" in s and "ldi:20" in s)
    store_anchors = [
        has(ann, 0x80518, "st") and has(ann, 0x80518, "r4, r0"),
        has(ann, 0xACE44, "stb") and has(ann, 0xACE44, "r12, r0"),
        has(ann, 0xACF28, "ldi:8") and has(ann, 0xACF28, "#0x1, r13"),
        has(ann, 0xACF2A, "stb") and has(ann, 0xACF2A, "r10, r0"),
        has(ann, 0xACF8C, "stb") and has(ann, 0xACF8C, "r10, r4"),
        has(ann, 0xAD716, "stb") and has(ann, 0xAD716, "r0, r1"),
    ]
    builder_refs = direct_calls_a(arom, A_BUILDER)
    builder_raw = raw_ptr_sites(arom, A_BUILDER)
    refs_buf = raw_ptr_sites(arom, A_BUF)
    s2_ok = (ldi_buf == [0xACE40, 0xACE76, 0xACEF8, 0xACFAC, 0xAD21A]
             and all(store_anchors) and not refs_buf
             and builder_refs == [0xACC80] and not builder_raw)
    METRICS["S2"] = {
        "ldi_buf_sites": [hex(x) for x in ldi_buf],
        "store_anchors": store_anchors, "raw_ptr_buf": refs_buf,
        "builder_direct_calls": [hex(x) for x in builder_refs],
        "builder_raw_ptrs": builder_raw, "ok": s2_ok,
    }
    check(
        "S2：A 响应缓冲 `0x4184E` 写点闭包——字面量 `ldi #0x4184E` 仅 5 处=%s"
        "（含 feeder 基址 `0xAD21A`）；写点锚点 `0x80518` 启动清零、`0xACE44` "
        "buffer[0]、`0xACF2A` buffer[1]（`0xACF28 ldi #1,r13`）、`0xACF8C` "
        "校验尾字节、`0xAD716` 拷贝载荷全中=%s；无 0x4184E 的 32 位 BE/LE "
        "指针=%s；构建器入口 `0xACEF2` 直接 call=%s（Task 8 在 `0xACC72 "
        "btstl #0x8,r8` 条件后 `0xACC80 call 0xACEF2`，因此动态 builder 次数"
        "可少于 Task 8 首字节次数）、原始指针=%s" % (
            [hex(x) for x in ldi_buf], all(store_anchors),
            not refs_buf, [hex(x) for x in builder_refs], builder_raw),
        s2_ok, str(METRICS["S2"]),
    )

    # S3: descriptor table + builder field reads.
    entries = desc_entries(arom)
    lens = [e[0] for e in entries]
    b1_32 = [hex(c) for c, e in enumerate(entries) if e[1] == 0x32]
    build_anchors = [
        has(ann, 0xACEF8, "#0x4184e") and has(ann, 0xACEF8, "r10"),
        has(ann, 0xACF00, "#0xe6908") and has(ann, 0xACF00, "r11"),
        has(ann, 0xACF04, "#0x41a5e") and has(ann, 0xACF04, "r9"),
        has(ann, 0xACF08, "#0x3f5cd") and has(ann, 0xACF08, "r4"),
        has(ann, 0xACF0E, "#0x20") and has(ann, 0xACF10, "cmp"),
        has(ann, 0xACF12, "beq") and has(ann, 0xACF12, "0x0acf22"),
        has(ann, 0xACF16, "#0xc") and has(ann, 0xACF1C, "ldub"),
        has(ann, 0xACF1C, "r11, r0"),
        has(ann, 0xACF20, "stb") and has(ann, 0xACF22, "ldub"),
        has(ann, 0xACF24, "stb") and has(ann, 0xACF2A, "stb"),
        has(ann, 0xACF2A, "r10, r0"),
        has(ann, 0xACF3A, "r10, r4") and has(ann, 0xACF3E, "#0x3f4c8"),
        has(ann, 0xACF42, "call:d") and has(ann, 0xACF42, "0x0ad700"),
        has(ann, 0xACF54, "#0x4") and has(ann, 0xACF56, "ld")
        and has(ann, 0xACF56, "r4, r5"),
        has(ann, 0xACF60, "#0x8") and has(ann, 0xACF64, "call:d")
        and has(ann, 0xACF64, "0x0ad700"),
        has(ann, 0xACF76, "#0x8") and has(ann, 0xACF78, "ld")
        and has(ann, 0xACF78, "r11, r5"),
        has(ann, 0xACF7A, "call:d") and has(ann, 0xACF7A, "0x0ad700"),
        has(ann, 0xACF86, "#-4") and has(ann, 0xACF8C, "stb")
        and has(ann, 0xACF8C, "r10, r4"),
        has(ann, 0xACF90, "#0x3") and has(ann, 0xACF92, "sth")
        and has(ann, 0xACFA0, "#0x4184e") is False,
        has(ann, 0xACFA0, "#0x41a61") and has(ann, 0xACFAC, "#0x4184e"),
    ]
    # builder reads desc at +0 (0xACF1C), +4 (0xACF56), +8 (0xACF78); desc+1
    # is never referenced by any builder load instruction.
    desc_offsets = [0xACF1C, 0xACF56, 0xACF78]
    desc1_load = any(
        ("r11, r0" in ann.get(pc, "") or "r4, r5" in ann.get(pc, "")
         or "r11, r5" in ann.get(pc, ""))
        and re.search(r"#0x1\b", ann.get(pc + 2, ""))
        for pc in desc_offsets
    )
    s3_ok = (len(entries) == 80 and len(entries[0]) == 12
             and 0x32 not in lens and max(lens) == 0x78
             and b1_32 == ["0x45"] and all(build_anchors)
             and not desc1_load)
    METRICS["S3"] = {
        "n_entries": len(entries), "desc0_unique": sorted(set(lens)),
        "desc0_max": max(lens), "desc0_has0x32": 0x32 in lens,
        "desc1_0x32_cmds": b1_32, "builder_anchors": build_anchors,
        "desc1_load": desc1_load, "ok": s3_ok,
    }
    check(
        "S3：A 描述符表 `0xE6908` 80×12 与构建器字段读取——desc[0] 长度集合 "
        "无 0x32（max=0x%X，共 %d 种）、desc[1]==0x32 仅 %s；构建器 "
        "`0xACEF2` 只读 desc+0（`0xACF1C ldub r11,r0`）、desc+4"
        "（`0xACF56 ld r4,r5`）、desc+8（`0xACF78 ld r11,r5`），不读 desc+1"
        "=%s；cmd=0x20 特例读 `[0x3F5CD]`；17 项锚点全中=%s" % (
            max(lens), len(set(lens)), b1_32, not desc1_load,
            all(build_anchors)),
        s3_ok, str(METRICS["S3"]),
    )


# ---------------------------------------------------------------- dynamic
def run_bridge_case():
    work = Path(tempfile.mkdtemp(prefix="r310_case_", dir=WORK_ROOT))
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
    a_regpcs = (A_BUF0_WR, A_BUILDER, A_TASK8_CALL)
    b_regpcs = (B_RX_H1, B_DISP_READ, B_DISP_INDEX)
    ag = []
    for i, pc in enumerate(a_regpcs, start=1):
        key = "fr-cpu.reglog-on-pc" if i == 1 else "fr-cpu.reglog-on-pc%d" % i
        ag += ["-global", "%s=0x%X" % (key, pc)]
    ag += [
        "-global", "fr-cpu.reglog-max=200000",
        "-global", "fr-cpu.stw-addr=0x%X" % A_BUF,
        "-global", "fr-cpu.stw-len=%d" % A_BUF_N,
        "-global", "fr-cpu.stw-max=200000",
        "-monitor", "unix:%s,server,nowait" % amon,
    ]
    bg = []
    for i, pc in enumerate(b_regpcs, start=1):
        key = "fr-cpu.reglog-on-pc" if i == 1 else "fr-cpu.reglog-on-pc%d" % i
        bg += ["-global", "%s=0x%X" % (key, pc)]
    bg += [
        "-global", "fr-cpu.reglog-max=200000",
        "-global", "fr-cpu.stw-addr=0x%X" % B_DA83,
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
    label = "r310_natural"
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
    snap_b = {"settle": {}, "end": {}}
    a_bytes = {"settle": {}, "end": {}}
    a_abs = {
        "buf_32": (A_BUF, A_BUF_N),
        "len_2": (0x41844, 2),
        "idx_2": (0x41846, 2),
        "len41a61_1": (0x41A61, 1),
    }
    b_abs = {
        "d098_3": (0x9F58D098, 3),
        "d858_4": (B_D858, 4),
        "da82_1": (0x9F58DA82, 1),
        "da83_1": (B_DA83, 1),
        "da84_1": (B_DA84, 1),
        "da86_1": (B_DA86, 1),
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
                    "ok": fs_v == 3 and bool(d442_v & 0x20)
                          and bool(f7_v & 0x2),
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
        t_hij = time.time()
        if settle.get("ok"):
            tries, prev_st = r268.hijack_blocked_task(gb, B_TID7_TCB, 6, tramp)
            hijack = {"tries": tries, "prev_state": prev_st}
            gb.cont()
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
        passive.update({"wall_s": round(time.time() - t_hij, 3)})
        snap_b["end"] = {
            "d44b_4": r269.hmp_read(hb, work, 0x9F58D44B, 4, "finb").hex(),
            "mode": r269.hmp_u32(hb, work, 0x9F59F8B8, "finb"),
            "t7_state": hex(r269.hmp_u32(hb, work, B_TID7_TCB + 8, "finb")),
            "done": hex(r269.hmp_u32(hb, work, 0x9F7F0204, "finb")),
        }
        for tag, (addr, n) in b_abs.items():
            snap_b["end"][tag] = r269.hmp_read(
                hb, work, addr, n, "b_e_" + tag).hex()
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
    a_tx = []
    if la and os.path.exists(la):
        with open(la, encoding="utf-8", errors="replace") as f:
            for ln in f:
                m = A_TX_RE.search(ln)
                if m:
                    a_tx.append((int(m.group(1), 16),
                                 int(m.group(2), 16)))
    b_rx = []
    if lb and os.path.exists(lb):
        with open(lb, encoding="utf-8", errors="replace") as f:
            for ln in f:
                m = B_RX_RE.search(ln)
                if m:
                    b_rx.append(int(m.group(1), 16))
    a_reg = r293.parse_a_reg_full(la, a_regpcs)
    a_stw = r299.parse_a_stw_range(la, A_BUF, A_BUF + A_BUF_N)
    _, b_reg, _ = r269.parse_b_events(lb, b_regpcs)
    b_stw = r301.parse_b_stw_range(lb, B_DA83, B_DA83 + 1)
    spi = res.get("spi_xfers") or []
    mosi_b = bytes(x["mosi"] for x in spi)
    mosi_frames = r269.find_frames(mosi_b)
    return {
        "bridge_done": bool(res),
        "bridge": {"phase": res.get("phase"), "b_count": res.get("b_count"),
                   "spi_xfers_n": len(spi), "error": res.get("error")}
                  if res else None,
        "settle": settle, "hijack": hijack, "passive": passive,
        "snap_b": snap_b, "a_bytes": a_bytes,
        "a_reg": {hex(p): v for p, v in a_reg.items()},
        "b_reg": {hex(p): v for p, v in b_reg.items()},
        "a_stw": a_stw, "b_stw": b_stw,
        "a_tx": a_tx, "b_rx": b_rx,
        "mosi_frames_hex": [f.hex() for _, f in mosi_frames],
        "tramp_done_pc": done_pc,
    }


def replay_buf(rows, base=A_BUF, n=A_BUF_N):
    buf = bytearray(n)
    written = set()
    for r in rows:
        addr, size, new = r["addr"], r["size"], r["new"]
        if addr < base or addr + size > base + n:
            continue
        off = addr - base
        for i in range(size):
            buf[off + i] = (new >> (8 * i)) & 0xFF
            written.add(off + i)
    return bytes(buf), written


def is_subseq(needle, hay):
    pos = []
    j = 0
    for x in needle:
        while j < len(hay) and hay[j] != x:
            j += 1
        if j >= len(hay):
            return False, pos
        pos.append(j)
        j += 1
    return True, pos


def dynamic_audit():
    d = run_bridge_case()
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
    tx_vals = [v for v, _ in d["a_tx"]]
    tx_pcs = sorted(set(pc for _, pc in d["a_tx"]))
    rx_vals = d["b_rx"]
    tx_rx_eq = (len(tx_vals) == len(rx_vals) and len(tx_vals) >= 400
                and tx_vals == rx_vals)
    tx_pc_ok = bool(tx_pcs) and tx_pcs == [A_PUTC_DMOV]
    d1_ok = base_ok and tx_rx_eq and tx_pc_ok
    METRICS["D1"] = {
        "a_counts": a_counts, "b_counts": b_counts,
        "a_stw_n": len(d["a_stw"]), "b_stw_n": len(d["b_stw"]),
        "tx_n": len(tx_vals), "rx_n": len(rx_vals),
        "tx_rx_eq": tx_rx_eq, "tx_pcs": [hex(x) for x in tx_pcs],
        "tx_0x32_n": tx_vals.count(0x32), "tx_0x31_n": tx_vals.count(0x31),
        "rx_0x32_n": rx_vals.count(0x32),
        "tx_head": [hex(x) for x in tx_vals[:20]],
        "tx_tail": [hex(x) for x in tx_vals[-20:]],
        "b_bytes_end": d["snap_b"]["end"],
        "a_bytes_end": d["a_bytes"]["end"],
    }
    check(
        "D1：真实 A+B 双进程桥零回归且 A→B 字节流守恒——桥 phase=spi、"
        "settle.ok=%s、hijack tries=%s、应答含 `0e03400000ae`、D44B=%s、"
        "mode=2、t7=0x100004、done=0；A UART3 TX %d 字节与 B CTR5C RX %d "
        "字节逐字节相等=%s（全部 PC=%s）；TX 0x32/0x31 计数=%d/%d，RX 0x32 "
        "计数=%d" % (
            d["settle"].get("ok"), d["hijack"].get("tries"),
            d["snap_b"]["end"].get("d44b_4"), len(tx_vals), len(rx_vals),
            tx_rx_eq, [hex(x) for x in tx_pcs], tx_vals.count(0x32),
            tx_vals.count(0x31), rx_vals.count(0x32)),
        d1_ok, str(METRICS["D1"]),
    )

    stws = d["a_stw"]
    wr_pcs = sorted(set(r["pc"] for r in stws))
    startup = [r for r in stws if r["pc"] == A_BUF_START_ZERO]
    body = [r for r in stws if r["pc"] != A_BUF_START_ZERO]
    active_pcs = set(r["pc"] for r in body)
    by_pc = {pc: [r for r in body if r["pc"] == pc]
             for pc in ACTIVE_BUF_WRITERS}
    n0 = len(by_pc[A_BUF0_WR])
    n1 = len(by_pc[A_BUF1_WR])
    nchk = len(by_pc[A_BUF_CHK_WR])
    ncpy = len(by_pc[A_BUF_COPY_WR])
    buf0_vals = [r["new"] & 0xFF for r in by_pc[A_BUF0_WR]]
    chunk_addrs_ok = (
        all(r["addr"] == A_BUF and r["size"] == 1 for r in by_pc[A_BUF0_WR])
        and all(r["addr"] == A_BUF + 1 and r["size"] == 1
                for r in by_pc[A_BUF1_WR])
        and all(A_BUF + 2 <= r["addr"] < A_BUF + A_BUF_N
                and r["size"] == 1 for r in by_pc[A_BUF_CHK_WR])
        and all(A_BUF + 2 <= r["addr"] < A_BUF + A_BUF_N
                and r["size"] == 1 for r in by_pc[A_BUF_COPY_WR])
    )
    startup_ok = (
        bool(startup) and all(r["old"] == 0 and r["new"] == 0
                              and r["addr"] % 4 == 0 and r["size"] == 4
                              for r in startup)
    )
    rep, written = replay_buf(stws)
    end_buf_hex = d["a_bytes"]["end"].get("buf_32", "")
    replay_ok = bool(end_buf_hex) and rep.hex() == end_buf_hex
    n_stw0 = n0
    n_buf0_reg = len(d["a_reg"].get(hex(A_BUF0_WR), []))
    n_task8_reg = len(d["a_reg"].get(hex(A_TASK8_CALL), []))
    n_builder_reg = len(d["a_reg"].get(hex(A_BUILDER), []))
    reg_ok = (n_buf0_reg == n_stw0 and n_task8_reg == n_stw0
              and n_builder_reg == n1 and n_builder_reg > 0)
    tail_ok = True
    try:
        len44 = int.from_bytes(bytes.fromhex(d["a_bytes"]["end"]["len_2"]),
                               "big")
        len61 = int.from_bytes(
            bytes.fromhex(d["a_bytes"]["end"]["len41a61_1"]), "big")
        tail_ok = (len44 == len61 + 3)
    except Exception:
        tail_ok = False
    buf0_range_ok = bool(buf0_vals) and all(v <= 0x4F for v in buf0_vals)
    d2_ok = (
        bool(stws) and set(wr_pcs) <= ALLOWED_BUF_WRITERS
        and active_pcs == ACTIVE_BUF_WRITERS
        and n0 > 0 and n1 > 0 and nchk > 0 and ncpy > 0
        and chunk_addrs_ok and startup_ok and replay_ok and reg_ok
        and tail_ok and buf0_range_ok
    )
    METRICS["D2"] = {
        "writer_pcs": [hex(x) for x in wr_pcs],
        "allowed": sorted(hex(x) for x in ALLOWED_BUF_WRITERS),
        "counts": {"buf0": n0, "buf1": n1, "chk": nchk, "copy": ncpy,
                   "startup": len(startup)},
        "reg_counts": {"buf0": n_buf0_reg, "task8_call": n_task8_reg,
                       "builder": n_builder_reg},
        "chunk_addrs_ok": chunk_addrs_ok, "startup_ok": startup_ok,
        "replay_ok": replay_ok, "written_n": len(written),
        "end_buf_hex": end_buf_hex, "replay_hex": rep.hex(),
        "tail_ok": tail_ok, "buf0_range_ok": buf0_range_ok,
        "buf0_distinct": len(set(buf0_vals)), "ok": d2_ok,
    }
    check(
        "D2：A 响应缓冲 `0x4184E` 实时写点闭包——STW 共 %d 条，写者 PC=%s "
        "均在允许集合内=%s；buffer[0] `0xACE44`=%d 条、buffer[1] "
        "`0xACF2A`=%d 条、校验 `0xACF8C`=%d 条、载荷拷贝 `0xAD716`=%d 条、"
        "启动清零 `0x80518`=%d 条；地址/尺寸/启动零写全合规=%s；reglog "
        "`0xACE44`=%d=`0xACE44` STW、`0xACE7E`=%d、`0xACEF2`=%d=`0xACF2A` "
        "STW；STW 重放末态与 HMP `buf_32` 完全一致=%s；[0x41844]=[0x41A61]+3"
        "=%s；buffer[0] 写值全部 ≤0x4F（%d 种）=%s" % (
            len(stws), [hex(x) for x in wr_pcs],
            set(wr_pcs) <= ALLOWED_BUF_WRITERS,
            n0, n1, nchk, ncpy, len(startup),
            chunk_addrs_ok and startup_ok, n_buf0_reg, n_task8_reg,
            n_builder_reg, replay_ok, tail_ok, len(set(buf0_vals)),
            buf0_range_ok),
        d2_ok, str(METRICS["D2"]),
    )

    h1_rows = d["b_reg"].get(hex(B_RX_H1), [])
    h1_bytes = [r.get("r4", -1) & 0xFF for r in h1_rows]
    da_stw = d["b_stw"]
    da_writer = [r for r in da_stw if r["pc"] == B_RX_H1_WRITE]
    da_other = [r for r in da_stw if r["pc"] != B_RX_H1_WRITE]
    da_vals = [r["new"] & 0xFF for r in da_writer]
    da_eq = bool(da_vals) and da_vals == h1_bytes
    sub_ok, sub_pos = is_subseq(h1_bytes, rx_vals)
    h1_no32 = 0x32 not in h1_bytes
    tx_no32 = 0x32 not in tx_vals
    rx_no32 = 0x32 not in rx_vals
    h1_in_tx = bool(h1_bytes) and set(h1_bytes) <= set(tx_vals)
    h1_in_buf0 = bool(h1_bytes) and set(h1_bytes) <= set(buf0_vals)
    init_zero_ok = all(r["old"] == 0 and r["new"] == 0 for r in da_other)
    # Non-tautology checks.
    mut_tx = list(tx_vals)
    if mut_tx:
        mut_tx[0] = 0x32
    mut_h1 = list(h1_bytes)
    if mut_h1:
        mut_h1[0] = 0x32
    cf_dyn = [
        (0x32 not in tx_vals) != (0x32 not in mut_tx),
        (tx_vals == rx_vals) != (mut_tx == rx_vals),
        (0x32 not in h1_bytes) != (0x32 not in ([0x32] + h1_bytes)),
        bool(h1_bytes) and ((set(h1_bytes) <= set(tx_vals))
                            != (set(mut_h1) <= set(tx_vals))),
        bool(h1_bytes) and (is_subseq([0x32] + h1_bytes, rx_vals)[0]
                            is False),
    ]
    d3_ok = (
        bool(h1_bytes) and da_eq and sub_ok and h1_no32 and tx_no32
        and rx_no32 and h1_in_tx and h1_in_buf0 and init_zero_ok
        and all(cf_dyn)
    )
    METRICS["D3"] = {
        "h1_n": len(h1_bytes), "da_writer_n": len(da_writer),
        "da_other": len(da_other), "da_eq_h1": da_eq,
        "h1_subseq_rx": sub_ok, "sub_pos": sub_pos[:30],
        "h1_no32": h1_no32, "tx_no32": tx_no32, "rx_no32": rx_no32,
        "h1_in_tx_set": h1_in_tx, "h1_in_buf0_set": h1_in_buf0,
        "h1_distinct": len(set(h1_bytes)), "h1_bytes": h1_bytes,
        "init_zero_ok": init_zero_ok, "cf_dyn": cf_dyn, "ok": d3_ok,
    }
    check(
        "D3：B handler1 `0x12F77A` 锁存与 A TX/B RX 关联及 0x32 缺席——"
        "handler1 %d 次、DA83 写者 `0x12F780` %d 条值序列完全一致=%s"
        "（另有 %d 条非写者启动清零=%s）；handler1 字节是 B CTR5C RX 序列的"
        "有序子序列=%s；handler1 字节集 ⊆ A TX 字节集=%s、⊆ A buffer[0] "
        "写值集=%s；A TX/B RX/handler1 三处 0x32 计数均为 0=%s/%s/%s；"
        "5 项反事实（TX 改 0x32 破坏守恒/破坏 0x32 缺席、handler 插入 0x32 "
        "破坏缺席与子序列、非恒真）全成立=%s" % (
            len(h1_bytes), len(da_writer), da_eq, len(da_other),
            init_zero_ok, sub_ok, h1_in_tx, h1_in_buf0, tx_no32, rx_no32,
            h1_no32, all(cf_dyn)),
        d3_ok, str(METRICS["D3"]),
    )
    return d


def main():
    global WORK_ROOT
    for p in (QEMU, FWA, FWB):
        if not Path(p).exists():
            print("ENV MISSING:", p, flush=True)
            sys.exit(2)
    WORK_ROOT = tempfile.mkdtemp(prefix="r310_ab_")
    os.environ["TMPDIR"] = WORK_ROOT
    tempfile.tempdir = WORK_ROOT
    fr_dis.ANNOTATE = True
    arom = FWA.read_bytes()
    ann = disasm_a_map(arom)
    pure_audit()
    static_audit(arom, ann)
    dynamic_audit()
    ART_DIR.mkdir(parents=True, exist_ok=True)
    n_pass = sum(1 for r in RESULTS if r["pass"])
    n_fail = len(RESULTS) - n_pass
    artifact = {
        "round": 310, "pass": n_pass, "fail": n_fail, "results": RESULTS,
        "notes": NOTES[:80], "metrics": METRICS,
        "scope": "pure read-only P1 §1 A→B byte-stream upstream closure: "
                 "A UART3 TX response buffer 0x4184E -> TDR putc 0xAD64E "
                 "-> bridge -> B CTR5C 0x61 RX, explaining zero 0x32 in "
                 "natural window; dynamic D1-D3 uses existing default-off "
                 "CF/CIS22/TIMER model combination + B tid7 trampoline on "
                 "A+B bridge; not a natural-boot or natural dual-firmware "
                 "link-up claim",
    }
    ART_JSON.write_text(json.dumps(artifact, ensure_ascii=False, indent=2)
                        + "\n", encoding="utf-8")
    print("\nSUMMARY pass=%d fail=%d artifact=%s" % (n_pass, n_fail, ART_JSON),
          flush=True)
    sys.exit(0 if n_fail == 0 else 1)


if __name__ == "__main__":
    main()
