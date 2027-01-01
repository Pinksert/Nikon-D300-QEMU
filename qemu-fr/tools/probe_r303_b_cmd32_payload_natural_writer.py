#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r303_b_cmd32_payload_natural_writer.py — Round 303（P1 §1）

本轮选点：闭合 B 侧 cmd 0x32 3 字节窗口 `[0x9F58D098..0x9F58D09A]` 的自然写入者，
回答 R302 留问“谁把 `[0x9F58D098]` 写成非零/驱动 bit7 边沿”。

静态与真实 ROM Oracle 显示：主表项 `0x1BC340={0x9F58D098,3,0,0x12F15A}` 的 dir=0
接收分支位于 `0x12E412` 后的 `0x12E434..0x12E45A`：从 `[0x9F58D858]` 取当前表项，
按表项 len（=3）与 `[0x9F58DA80]` 入站长度取较小值，逐字节把 `[0x9F58D87C]` 拷入
表项 buf（`0x9F58D098`），短帧不覆盖尾字节、超长帧截断到 3 字节且不改源缓冲。
协议主循环 `0x12DFB2` 依次在 `0x12DFF0` 调用 `0x12E412`（payload→entry buf），
再在 `0x12DFFE` 调用 `0x12E674`（`[entry+0xC]=0x12F15A` 条件回调），因此 cmd32
写 D098 后同一轮即可触发 R302 的边沿锁存回调。`0x12E412` 唯一调用点即 `0x12DFF0`。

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
import probe_r302_b_d08f_edge_latch_cmd32_cb as r302  # noqa: E402
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402

QEMU = r268.QEMU
FWA = r268.FWA
FWB = r268.FWB
B_BASE = 0x40000
B_TID7_TCB = 0x68000244
NAME = "r303_b_cmd32_payload_natural_writer"
ART_DIR = REPO / "results" / "analysis" / "artifacts" / NAME
ART_JSON = ART_DIR / (NAME + ".json")

A_BASE = 0x80000
DISP_82632 = 0x82632
GATE_81EB4 = 0x81EB4
HELPER_81874 = 0x81874
BITMAP_3F8CC = 0x3F8CC
IPC_41CA3 = 0x41CA3
EA_3F0EA = 0x3F0EA
EC_3F0EC = 0x3F0EC

B_D098 = 0x9F58D098
B_D87C = 0x9F58D87C
B_D858 = 0x9F58D858
B_DA80 = 0x9F58DA80
B_DA82 = 0x9F58DA82
B_D08F = 0x9F58D08F
B_D873 = 0x9F58D873
B_D09B = 0x9F58D09B
B_ENTRY32 = 0x1BC340
B_CB32 = 0x12F15A
B_RX_WRITER = 0x12E412
B_RX_COPY_LOOP = 0x12E44A
B_RX_RET = 0x12E48A
B_PROTO_LOOP = 0x12DFB2
B_CALL_RX = 0x12DFF0
B_CALL_DISPATCH = 0x12DFFE
B_DISPATCH = 0x12E674
B_TASK2_ENTRY = 0x1200AC

D098_LDI_PCS = [
    0x1200B2, 0x1203CE, 0x1222B2, 0x12244A, 0x12F15A, 0x1386EC, 0x138864,
    0x1389E0, 0x15D416, 0x16C358, 0x17AC88, 0x19624A, 0x19EA36, 0x218346,
]
D098_RAW_EXTRA = [0x1BC340, 0x1CA9C8, 0x218348]
D87C_LDI_PCS = [0x12E312, 0x12E424, 0x12FBE0, 0x12FD10]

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


def wb(mem, addr, data):
    for i, b in enumerate(data):
        mem.wr(addr + i, 1, b)


def rb(mem, addr, n):
    return bytes(mem.rd(addr + i, 1) for i in range(n))


# ---------------------------------------------------------------- pure model
def model_rx_copy(entry_buf, entry_len, payload, n_in, initial):
    """Model 0x12E434..0x12E45A dir=0 copy into entry_buf.

    payload/incoming bytes live in a large-enough source buffer; initial is a
    mutable bytearray representing the entry buffer contents.
    """
    out = bytearray(initial)
    n = min(max(0, n_in), max(0, entry_len))
    for i in range(n):
        out[i] = payload[i]
    return bytes(out), n


def pure_audit():
    # Exhaustive small-space distribution: entry len 0..5, n_in 0..7, payload/initial fixed.
    payload = bytes([0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88])
    dist = {}
    preserve_ok = True
    for elen in range(0, 6):
        for n_in in range(0, 8):
            initial = bytes([0xAA, 0xBB, 0xCC, 0xDD, 0xEE])
            out, n = model_rx_copy(0x9F58D098, elen, payload, n_in, initial)
            dist[(elen, n_in)] = n
            expect_n = min(elen, n_in)
            if n != expect_n:
                preserve_ok = False
            if out[:n] != payload[:n]:
                preserve_ok = False
            if out[n:] != initial[n:]:
                preserve_ok = False
    # 56 combos with exact clamp and untouched tail.
    combos_ok = preserve_ok and all(dist[(e, n)] == min(e, n)
                                   for e in range(6) for n in range(8))

    # Command 0x32 fixed 3-byte window lifecycle: full/short/overlong frames.
    seq = []
    buf = bytes([0xAA, 0xBB, 0xCC])
    for n_in, p in [(1, b"\x80\x00\x00"), (2, b"\x00\x40\x00"),
                    (3, b"\x00\x00\xC3"), (7, b"\x80\xFF\x01\x99\x88\x77\x66")]:
        buf, n = model_rx_copy(B_D098, 3, p, n_in, buf)
        seq.append((n_in, n, buf.hex()))
    lifecycle_ok = (
        seq == [(1, 1, "80bbcc"), (2, 2, "0040cc"), (3, 3, "0000c3"),
                (7, 3, "80ff01")]
    )

    # Counterfactuals prove non-tautology: wrong endian/copy order, no clamp,
    # always overwrite, off-by-one, and wrong max length all differ.
    initial = bytes([0xAA, 0xBB, 0xCC])
    p = bytes([0x11, 0x22, 0x33, 0x44])
    cf = [
        model_rx_copy(B_D098, 3, p, 2, initial)[0] != bytes([0x22, 0x11, 0xCC]),
        model_rx_copy(B_D098, 3, p, 7, initial)[0] != bytes([0x11, 0x22, 0x33, 0x44]),
        model_rx_copy(B_D098, 3, p, 1, initial)[0] != bytes([0xAA, 0xAA, 0xAA]),
        model_rx_copy(B_D098, 3, p, 2, initial)[0] != bytes([0x11, 0x22, 0x33]),
        model_rx_copy(B_D098, 4, p, 4, initial + b"\xDD")[0]
        != bytes([0x11, 0x22, 0x33, 0xDD]),
        model_rx_copy(B_D098, 3, p, 0, initial)[0] != bytes([0x00, 0x00, 0x00]),
    ]
    METRICS["P1"] = {
        "combos": 56, "combos_ok": combos_ok, "seq": seq,
        "lifecycle_ok": lifecycle_ok, "cf": cf,
    }
    check(
        "P1：纯函数 cmd32 接收拷贝模型——entry_len∈0..5 × n_in∈0..7 共 56 组，"
        "拷贝字节数=min(entry_len,n_in)、前缀等于 payload、尾字节保持初值=%s；"
        "固定 3 字节窗口序列 short/full/overlong→%s（尾部不被短帧清零、超长帧截到 3）；"
        "六组反事实（交换字节序/不截断/恒覆盖初值/漏尾字节/错 len=4/零长仍写）全非恒真=%s" % (
            combos_ok, seq, all(cf)),
        combos_ok and lifecycle_ok and all(cf),
        str(METRICS["P1"]),
    )


# ---------------------------------------------------------------- static audit
def static_audit(brom, ann):
    # S1: writer dispatch and copy loop anchors
    anchors = {
        0x12E412: "ldi:32 #0x9F58DA80, r4",
        0x12E418: "ldi:32 #0x9F58D858, r5",
        0x12E41E: "ld r5, r0",
        0x12E424: "ldi:32 #0x9F58D87C, r6",
        0x12E42A: "cmp #0x0, r0",
        0x12E42C: "beq cc=2",
        0x12E434: "ld r5, r0",
        0x12E43A: "ldub r4, r1",
        0x12E43C: "cmp r0, r1",
        0x12E43E: "bls:d cc=14",
        0x12E44A: "ldub r4, r1",
        0x12E44C: "ld r0, r0",
        0x12E452: "mov r1, r13",
        0x12E454: "add2 #-1, r13",
        0x12E456: "ldub r6, r12",
        0x12E45A: "stb r0, r12",
        0x12E48A: "ret:d",
    }
    miss = [hex(pc) for pc, s in anchors.items() if not r301.has(ann.get(pc, ""), s)]
    br_ok = (
        "-> 0x12E434" in ann.get(0x12E42C, "")
        and "-> 0x12E44A" in ann.get(0x12E43E, "")
        and "-> 0x12E48A" in ann.get(0x12E45C, "")
    )
    calls = [l for l in ann.values() if "-> 0x12E412" in l]
    call_rx_ok = calls == ["0012DFF0 da10 call:d op5=1, *1056 ; -> 0x12E412"]
    entry = brom[B_ENTRY32 - B_BASE:B_ENTRY32 - B_BASE + 16]
    entry_ok = entry == struct.pack(">IIII", 0x9F58D098, 3, 0, B_CB32)
    d098_pcs = r301.scan_refs(ann, B_D098)
    raw = r301.raw_ptr_hits_b(brom, B_D098)
    raw_ok = (raw["be"] == sorted(set([hex(x + 2) for x in D098_LDI_PCS]
                                      + [hex(x) for x in D098_RAW_EXTRA]))
              and raw["le"] == [])
    d099 = r301.scan_refs(ann, 0x9F58D099)
    d09a = r301.scan_refs(ann, 0x9F58D09A)
    d099_raw = r301.raw_ptr_hits_b(brom, 0x9F58D099)
    d09a_raw = r301.raw_ptr_hits_b(brom, 0x9F58D09A)
    # Only 0x12E45A in callback? No: D098 window written by 0x12E412 (computed pointer)
    s1_ok = (not miss and br_ok and call_rx_ok and entry_ok and raw_ok
             and d099 == [] and d09a == [] and d099_raw["be"] == []
             and d099_raw["le"] == [] and d09a_raw["be"] == []
             and d09a_raw["le"] == [])
    METRICS["S1"] = {
        "anchors_missing": miss, "br_ok": br_ok, "calls_12e412": calls,
        "entry32_hex": entry.hex(), "entry_ok": entry_ok,
        "d098_ldi_pcs": [hex(x) for x in d098_pcs],
        "d098_raw_be": raw["be"], "d098_raw_le": raw["le"],
        "d099_ldi": d099, "d099_raw": d099_raw,
        "d09a_ldi": d09a, "d09a_raw": d09a_raw,
    }
    check(
        "S1：cmd32 表项与 D098 写者闭包——18 个 `0x12E412` 锚点缺 %d、分支目标 "
        "0x12E434/0x12E44A/0x12E48A=%s；全 B ROM 对 `0x12E412` 的唯一直接调用="
        "`0x12DFF0`=%s；`0x1BC340`=%s（{D098,3,0,0x12F15A}=%s）；"
        "全 B ROM `ldi #D098`=%d 条、原始 BE 指针=%d（含入口/辅助表 %s）、LE=%d，"
        "而 D099/D09A 直接 ldi/原始指针均 0（%d/%d，BE/LE=%s/%s）——证 3 字节窗口只经"
        "基址 D098 的通用拷贝写入" % (
            len(miss), br_ok, call_rx_ok, entry.hex(), entry_ok,
            len(d098_pcs), len(raw["be"]), [hex(x) for x in D098_RAW_EXTRA],
            len(raw["le"]), len(d099) + len(d09a),
            len(d099_raw["be"]) + len(d09a_raw["be"]) + len(d099_raw["le"]) + len(d09a_raw["le"]),
            d099_raw["be"], d09a_raw["be"]),
        s1_ok,
        str(METRICS["S1"]),
    )

    # S2: protocol loop linkage writer -> callback dispatch
    chain = {
        0x12DFAE: "st r8",
        0x12DFB2: "enter #4",
        0x12DFD0: "call op5=0",
        0x12DFF0: "call:d op5=1",
        0x12DFFE: "call op5=0, *1652",
        0x12E674: "stm1 {r13,r14,r15}",
        0x12E6E0: "cmp #0x0, r10",
        0x12E6E2: "beq cc=2",
        0x12E6E4: "ldi:32 #0x9F58D858, r12",
        0x12E6EA: "ld r12, r0",
        0x12E6EC: "ldi:8 #0xC, r13",
        0x12E6EE: "ld r0, r0",
        0x12E6F0: "call r0",
        0x12E6F6: "ret",
    }
    miss2 = [hex(pc) for pc, s in chain.items() if not r301.has(ann.get(pc, ""), s)]
    chain_ok = (
        not miss2
        and "-> 0x12DFBA" in ann.get(0x12DFAE, "") or ann.get(0x12DFAE, "") != ""
    )
    # Direct call target checks from annotations
    t_ok = (
        "-> 0x12E412" in ann.get(0x12DFF0, "")
        and "-> 0x12E674" in ann.get(0x12DFFE, "")
        and ann.get(0x12E6EE, "") is not None
        and ann.get(0x12E6F0, "").strip().endswith("call r0")
    )
    # D87C producer references (4 static sites)
    d87c_pcs = r301.scan_refs(ann, B_D87C)
    d87c_raw = r301.raw_ptr_hits_b(brom, B_D87C)
    d87c_ok = (d87c_pcs == D87C_LDI_PCS
               and d87c_raw["be"] == [hex(x + 2) for x in D87C_LDI_PCS]
               and d87c_raw["le"] == [])
    s2_ok = not miss2 and t_ok and d87c_ok
    METRICS["S2"] = {
        "anchors_missing": miss2, "t_ok": t_ok, "d87c_ldi_pcs": [hex(x) for x in d87c_pcs],
        "d87c_raw": d87c_raw, "d87c_ok": d87c_ok,
        "call_rx_disasm": ann.get(0x12DFF0), "call_dispatch_disasm": ann.get(0x12DFFE),
        "callback_call_disasm": ann.get(0x12E6F0),
    }
    check(
        "S2：协议主循环写后即回调链——`0x12DFAE → 0x12DFF0 call 0x12E412（RX 拷贝）"
        "→ 0x12DFFE call 0x12E674（取值+0xC 回调）→ 0x12E6F0 call r0` 锚点 14 个缺 %d；"
        "直接目标 `0x12E412`=%s、`0x12E674`=%s、末尾 `call r0`=%s；"
        "接收源缓冲 D87C 全 B ROM 直接 ldi=%d 条（%s），原始 BE=%s/LE=%s=%s" % (
            len(miss2), ann.get(0x12DFF0), ann.get(0x12DFFE),
            ann.get(0x12E6F0), len(d87c_pcs), [hex(x) for x in d87c_pcs],
            d87c_raw["be"], d87c_raw["le"], d87c_ok),
        s2_ok,
        str(METRICS["S2"]),
    )

    # S3: D098 consumer points bit7/bit6 overview (Task 2 writer-side consumers)
    cons = {
        0x1201F4: ("btsth #0x8, r8", "bit7"),
        0x120258: ("btsth #0x8, r8", "bit7"),
        0x120302: ("btsth #0x8, r8", "bit7"),
        0x12043E: ("btsth #0x4, r8", "bit6"),
    }
    c_ok = {}
    for pc, (needle, tag) in cons.items():
        line = ann.get(pc, "")
        c_ok[tag + "@" + hex(pc)] = r301.has(line, needle)
    bit6_window = window(ann, 0x1203CC, 0x12046C)
    bit6_ok = (
        r301.has(bit6_window, "001203CE 9f889f58d098 ldi:32 #0x9F58D098, r8")
        and r301.has(bit6_window, "0012043E 8948 btsth #0x4, r8")
        and r301.has(bit6_window, "00120440 e305 bne cc=3, *10 ; -> 0x12044C")
        and r301.has(bit6_window, "00120442 9f8c0019edb0 ldi:32 #0x19EDB0, r12")
        and r301.has(bit6_window, "00120448 971c call r12")
        and r301.has(bit6_window, "0012044C 8b84 mov r8, r4")
        and r301.has(bit6_window, "0012044E 9f8c0019ed26 ldi:32 #0x19ED26, r12")
        and r301.has(bit6_window, "00120454 9f1c call:d r12")
        and r301.has(bit6_window, "00120456 a414 add #0x1, r4")
    )
    # Call targets at two branch arms
    b6_targets_ok = (
        "-> 0x120458" in ann.get(0x12044A, "")
        and r301.has(window(ann, 0x12043C, 0x12044C),
                     "ldi:32 #0x19EDB0, r12")
        and r301.has(window(ann, 0x12043C, 0x12044C), "call r12")
        and r301.has(window(ann, 0x12044C, 0x12045C),
                     "ldi:32 #0x19ED26, r12")
        and r301.has(window(ann, 0x12044C, 0x12045C), "call:d r12")
    )
    s3_ok = all(c_ok.values()) and bit6_ok and b6_targets_ok
    METRICS["S3"] = {
        "consumer_anchors": c_ok, "bit6_window": bit6_window,
        "bit6_ok": bit6_ok, "b6_targets_ok": b6_targets_ok,
    }
    check(
        "S3：Task 2 侧 D098 双位消费只读锚点——入口/中段共 3 处 `btsth #0x8`（bit7）=%s；"
        "末段 `0x1203CE` 载 D098 后 `0x12043E btsth #0x4`（bit6）=0 走无参 "
        "`0x19EDB0`、bit6=1 走 `mov r8,r4; call 0x19ED26` 传 D098 指针=%s；"
        "仅静态引用锚点，不将外设发送链表述为已动态验证" % (
            all(v for k, v in c_ok.items() if "bit7" in k),
            bit6_ok and b6_targets_ok),
        s3_ok,
        str(METRICS["S3"]),
    )
    return ann


# ---------------------------------------------------------------- ROM oracle
def _run_oracle(brom, pc0, stop_pc, setup, max_steps=220):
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


def oracle_rx_copy(brom):
    rows = []
    bad = []
    # (n_in, payload, initial) vectors incl. 0, short, full, overlong, FF
    vectors = [
        (0, b"\x11\x22\x33\x44\x55\x66\x77\x88", b"\xAA\xBB\xCC"),
        (1, b"\x80\x22\x33\x44\x55\x66\x77\x88", b"\xAA\xBB\xCC"),
        (2, b"\x00\x40\x33\x44\x55\x66\x77\x88", b"\xAA\xBB\xCC"),
        (3, b"\x80\xFF\x01\x44\x55\x66\x77\x88", b"\xAA\xBB\xCC"),
        (4, b"\x7F\x40\xC3\x99\x55\x66\x77\x88", b"\xAA\xBB\xCC"),
        (7, b"\x00\x80\x55\xAA\x12\x34\x56\x78", b"\xAA\xBB\xCC"),
        (255, b"\x80\x00\x00\x11\x22\x33\x44\x55", b"\x11\x22\x33"),
    ]
    for n_in, payload, initial in vectors:
        def setup(mem, n_in=n_in, payload=payload, initial=initial):
            mem.wr(B_D858, 4, B_ENTRY32)
            wb(mem, B_D098, initial)
            wb(mem, B_D87C, payload)
            mem.wr(B_DA80, 1, n_in)

        mem, m, svcs, path = _run_oracle(
            brom, B_RX_WRITER, B_RX_RET, setup)
        exp, exp_n = model_rx_copy(B_D098, 3, payload, n_in, initial)
        got = rb(mem, B_D098, 3)
        got_src = rb(mem, B_D87C, 8)
        step_ok = (
            B_RX_COPY_LOOP in path
            and B_RX_WRITER in path
            and m.pc == B_RX_RET
            and svcs == []
            and got_src == payload
            and got == exp
        )
        row = {
            "n_in": n_in, "initial": initial.hex(), "payload": payload.hex(),
            "got": got.hex(), "exp": exp.hex(), "copied": exp_n,
            "src_unchanged": got_src == payload, "svcs_n": len(svcs),
            "path_has_loop": B_RX_COPY_LOOP in path,
            "stop": hex(m.pc), "path_len": len(path), "ok": step_ok,
        }
        rows.append(row)
        if not step_ok:
            bad.append(row)
    METRICS["O1"] = {"n": len(rows), "bad": bad[:6], "rows": rows}
    check(
        "O1：真实 ROM Oracle `0x12E412` 7 组入站长度（0/1/2/3/4/7/255）——零失配=%s；"
        "D098 精确等于纯模型（3 字节表项截断、短帧保留尾字节），D87C 源 8 字节未被修改，"
        "全部经过 `0x12E44A` 拷贝循环、停 `0x12E48A` 且零 SVC；样本 %s" % (
            not bad, [(r["n_in"], r["got"]) for r in rows]),
        not bad,
        str(METRICS["O1"]),
    )

    # O2: RAM fake entry proves dynamic entry ptr/len/dir dispatch, plus direction guard.
    rows2 = []
    bad2 = []
    FAKE = 0x9F58E100
    FAKE_BUF = 0x9F58E200
    cases = [
        # (label, dir, len, n_in, expected_write)
        ("dir0_len3", 0, 3, 3, True),
        ("dir0_len5_n2", 0, 5, 2, True),
        ("dir0_len2_n4_clamp", 0, 2, 4, True),
        ("dir1_skip", 1, 3, 3, False),
        ("dir3_skip", 3, 3, 3, False),
    ]
    for label, d, elen, n_in, expect_write in cases:
        def setup(mem, d=d, elen=elen, n_in=n_in):
            # Fake RAM entry pointer installed in D858; struct big-endian
            mem.wr(FAKE, 4, FAKE_BUF)
            mem.wr(FAKE + 4, 4, elen)
            mem.wr(FAKE + 8, 4, d)
            mem.wr(FAKE + 12, 4, 0x121212)
            mem.wr(B_D858, 4, FAKE)
            wb(mem, FAKE_BUF, b"\xAA\xBB\xCC\xDD\xEE")
            wb(mem, B_D87C, b"\x11\x22\x33\x44\x55\x66\x77\x88")
            mem.wr(B_DA80, 1, n_in)

        mem, m, svcs, path = _run_oracle(
            brom, B_RX_WRITER, B_RX_RET, setup)
        got = rb(mem, FAKE_BUF, 5)
        if d == 0:
            exp, _ = model_rx_copy(FAKE_BUF, elen, b"\x11\x22\x33\x44\x55\x66\x77\x88",
                                   n_in, b"\xAA\xBB\xCC\xDD\xEE")
        else:
            exp = b"\xAA\xBB\xCC\xDD\xEE"
        row = {"label": label, "dir": d, "len": elen, "n_in": n_in,
               "got": got.hex(), "exp": exp.hex(),
               "expect_write": expect_write,
               "stop": hex(m.pc), "svcs_n": len(svcs),
               "loop": B_RX_COPY_LOOP in path}
        ok = (got == exp and m.pc == B_RX_RET and svcs == []
              and (B_RX_COPY_LOOP in path) == expect_write)
        row["ok"] = ok
        rows2.append(row)
        if not ok:
            bad2.append(row)
    METRICS["O2"] = {"n": len(rows2), "bad": bad2[:6], "rows": rows2}
    check(
        "O2：真实 ROM Oracle `0x12E412` 动态表项/方向反事实——RAM 伪表项 %d 五组："
        "dir0 len3→拷3、len5+n2→拷2且保留尾3字节、len2+n4→截断拷2，dir1/dir3 均不改 buf=%s；"
        "证代码按 `[entry+0]=bufptr / +4=len / +8=dir` 动态执行且长度上限不是硬编码 3；"
        "五组全停 `0x12E48A` 零 SVC（%d bad）" % (FAKE, not bad2, len(bad2)),
        not bad2,
        str(METRICS["O2"]),
    )
    return rows, rows2


# ---------------------------------------------------------------- dynamic
def run_bridge_case(brom):
    work = Path(tempfile.mkdtemp(prefix="r303_case_", dir=WORK_ROOT))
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
    b_regpcs = (B_RX_WRITER, B_DISPATCH, B_CB32)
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
        "-global", "fr-cpu.stw-addr=0x%X" % B_D098,
        "-global", "fr-cpu.stw-len=3",
        "-global", "fr-cpu.stw-max=200000",
        "-S",
        "-gdb", "tcp:127.0.0.1:%d" % pb_port,
        "-monitor", "unix:%s,server,nowait" % bmon,
    ]
    min_tick = 180
    max_wait = 25.0
    est_settle_wall = max(0.6, min_tick / 470.0) + 2.0
    runtime_b = est_settle_wall + max_wait + 14.0
    label = "r303_natural"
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
        "d098_3": (B_D098, 3),
        "d87c_4": (B_D87C, 4),
        "d858_4": (B_D858, 4),
        "da80_1": (B_DA80, 1),
        "da82_1": (B_DA82, 1),
        "d08f_1": (B_D08F, 1),
        "d873_1": (B_D873, 1),
        "d09b_1": (B_D09B, 1),
        "d44b_4": (0x9F58D44B, 4),
        "desc32_12": (0x9F58D760, 12),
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
    b_stw = r301.parse_b_stw_range(lb, B_D098, B_D098 + 3)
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
        "HMP settle/末态 B `[D098..D09A]=%s/%s` `[D87C..D87F]=%s/%s` `[D858]=%s/%s` "
        "`[DA80]=%s/%s` `[DA82]=%s/%s` `[D08F]=%s/%s` `[D873]=%s/%s` `[D09B]=%s/%s` "
        "cmd32 描述符 `[D760..D76B]=%s/%s`" % (
            d["settle"].get("ok"), d["hijack"].get("tries"),
            d["snap_b"]["end"].get("d44b_4"), a_counts, b_counts,
            d["snap_b"]["settle"].get("d098_3"), d["snap_b"]["end"].get("d098_3"),
            d["snap_b"]["settle"].get("d87c_4"), d["snap_b"]["end"].get("d87c_4"),
            d["snap_b"]["settle"].get("d858_4"), d["snap_b"]["end"].get("d858_4"),
            d["snap_b"]["settle"].get("da80_1"), d["snap_b"]["end"].get("da80_1"),
            d["snap_b"]["settle"].get("da82_1"), d["snap_b"]["end"].get("da82_1"),
            d["snap_b"]["settle"].get("d08f_1"), d["snap_b"]["end"].get("d08f_1"),
            d["snap_b"]["settle"].get("d873_1"), d["snap_b"]["end"].get("d873_1"),
            d["snap_b"]["settle"].get("d09b_1"), d["snap_b"]["end"].get("d09b_1"),
            d["snap_b"]["settle"].get("desc32_12"), d["snap_b"]["end"].get("desc32_12")),
        base_ok,
        "bridge=%s settle=%s hijack=%s a_counts=%s b_counts=%s snap_b=%s a_bytes=%s" % (
            d["bridge"], d["settle"], d["hijack"], a_counts, b_counts,
            d["snap_b"], d["a_bytes"]),
    )
    n_wr = b_counts.get(hex(B_RX_WRITER), 0)
    n_disp = b_counts.get(hex(B_DISPATCH), 0)
    n_cb = b_counts.get(hex(B_CB32), 0)
    n_a_disp = a_counts.get(hex(DISP_82632), 0)
    n_a_gate = a_counts.get(hex(GATE_81EB4), 0)
    n_a_helper = a_counts.get(hex(HELPER_81874), 0)
    b098_s = bytes.fromhex(d["snap_b"]["settle"].get("d098_3", "000000"))
    b098_e = bytes.fromhex(d["snap_b"]["end"].get("d098_3", "000000"))
    stw_ok = all(r["old"] == r["new"] == 0 for r in d["b_stw"])
    d858_s = bytes.fromhex(d["snap_b"]["settle"].get("d858_4", "00000000"))
    d858_e = bytes.fromhex(d["snap_b"]["end"].get("d858_4", "00000000"))
    d858_sv = int.from_bytes(d858_s, "big") if len(d858_s) == 4 else -1
    d858_ev = int.from_bytes(d858_e, "big") if len(d858_e) == 4 else -1
    active = (n_wr >= 1 and n_disp >= 1 and n_wr >= n_disp)
    cmd32_selected = (d858_sv == B_ENTRY32 or d858_ev == B_ENTRY32)
    if n_cb == 0:
        closure_ok = (active and not cmd32_selected and b098_e == b098_s
                      and stw_ok)
    else:
        closure_ok = (active and n_wr >= n_cb and n_disp >= n_cb
                      and n_cb > 0)
    METRICS["D2"] = {
        "n_rx_writer": n_wr, "n_dispatch": n_disp, "n_cb32": n_cb,
        "n_a_82632": n_a_disp, "n_a_81eb4": n_a_gate, "n_a_81874": n_a_helper,
        "d098_settle": b098_s.hex(), "d098_end": b098_e.hex(),
        "d858_settle": hex(d858_sv), "d858_end": hex(d858_ev),
        "active": active, "cmd32_selected": cmd32_selected,
        "b_stw": d["b_stw"], "stw_ok": stw_ok, "closure_ok": closure_ok,
    }
    check(
        "D2：真实桥 B 侧 cmd32 写者/派发/回调只读观测——B reglog `0x12E412`（D098 接收拷贝）"
        "%d 次、`0x12E674`（表项回调派发）%d 次、`0x12F15A`（cmd32 回调）%d 次；"
        "A reglog `0x82632`/`0x81EB4`/`0x81874`=%d/%d/%d；HMP settle/末态 "
        "`[D098..D09A]=%s/%s`、`[D858]` 选中的表项指针=%s/%s（cmd32 入口 0x1BC340 "
        "被选中=%s）；B `stw` 命中 D098 重叠窗口 %d 条且全 old=new=0=%s；"
        "写者/派发已活跃且回调 0 时仅当未选中 cmd32 入口、D098 不变且 stw 全 0=%s" % (
            n_wr, n_disp, n_cb, n_a_disp, n_a_gate, n_a_helper,
            b098_s.hex(), b098_e.hex(), hex(d858_sv), hex(d858_ev),
            cmd32_selected, len(d["b_stw"]), stw_ok, closure_ok),
        base_ok and closure_ok,
        str(METRICS["D2"]),
    )
    cf = [
        model_rx_copy(B_D098, 3, b"\x80\x40\xC3\xFF", 3, b"\xAA\xBB\xCC")[0]
        != b"\xAA\xBB\xCC",
        model_rx_copy(B_D098, 3, b"\x80\x40\xC3\xFF", 2, b"\xAA\xBB\xCC")[0]
        != bytes([0x80, 0x40, 0x00]),
        model_rx_copy(B_D098, 3, b"\x80\x40\xC3\xFF", 4, b"\xAA\xBB\xCC")[0]
        != bytes([0x80, 0x40, 0xC3, 0xFF]),
        model_rx_copy(B_D098, 3, b"\x80\x40\xC3\xFF", 0, b"\xAA\xBB\xCC")[0]
        != b"\x00\x00\x00",
        model_rx_copy(B_D098, 3, b"\x80\x40\xC3\xFF", 3, b"\xAA\xBB\xCC")[0]
        != b"\x00\x00\x00",
    ]
    b098_last = b098_e[0] if b098_e else 0
    model_cur = model_rx_copy(B_D098, 3, b098_e, 3, b098_s)
    d3_ok = (all(cf) and active and n_cb == 0 and not cmd32_selected
             and b098_e == b098_s and n_a_disp == 0
             and n_a_gate == 0 and n_a_helper == 0 and closure_ok)
    METRICS["D3"] = {
        "b098_settle": b098_s.hex(), "b098_end": b098_e.hex(),
        "d87c_end": d["snap_b"]["end"].get("d87c_4"),
        "d858_settle": hex(d858_sv), "d858_end": hex(d858_ev),
        "cf": cf, "active": active, "model_cur": model_cur[0].hex(),
        "model_n": model_cur[1], "ok": d3_ok,
    }
    check(
        "D3：动态观测非恒真核对——当前窗口 D098=%s（与 settle %s %s）、D87C=%s、"
        "D858=%s→%s，写者/派发/回调命中=%d/%d/%d，A 0x82632/0x81874=%d/%d；"
        "五项反事实（恒等不变=%s、短帧清尾=%s、不截断=%s、零长清空=%s、全零变体=%s）"
        "全非恒真=%s；写者/派发活跃但 cmd32 未选中，D098 不变且回调 0=%s" % (
            b098_e.hex(), b098_s.hex(),
            "相同" if b098_e == b098_s else "不同",
            d["snap_b"]["end"].get("d87c_4"), hex(d858_sv), hex(d858_ev),
            n_wr, n_disp, n_cb, n_a_disp, n_a_helper,
            cf[0], cf[1], cf[2], cf[3], cf[4], all(cf), d3_ok),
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
    WORK_ROOT = tempfile.mkdtemp(prefix="r303_ab_")
    os.environ["TMPDIR"] = WORK_ROOT
    tempfile.tempdir = WORK_ROOT
    fr_dis.ANNOTATE = True
    brom = FWB.read_bytes()
    ann = disasm_map(brom)
    pure_audit()
    static_audit(brom, ann)
    oracle_rx_copy(brom)
    dynamic_audit(brom)
    ART_DIR.mkdir(parents=True, exist_ok=True)
    n_pass = sum(1 for r in RESULTS if r["pass"])
    n_fail = len(RESULTS) - n_pass
    artifact = {
        "round": 303, "pass": n_pass, "fail": n_fail, "results": RESULTS,
        "notes": NOTES[:80], "metrics": METRICS,
        "scope": "pure read-only P1 §1 B-side cmd32 3-byte window natural writer "
                 "0x12E412 and main-loop writer->callback linkage; dynamic D1-D3 "
                 "uses existing default-off CF/CIS22/TIMER model combination + "
                 "B tid7 trampoline on A+B bridge; not a natural-boot or natural "
                 "dual-firmware link-up claim",
    }
    ART_JSON.write_text(json.dumps(artifact, ensure_ascii=False, indent=2) + "\n",
                        encoding="utf-8")
    print("\nSUMMARY pass=%d fail=%d artifact=%s" % (n_pass, n_fail, ART_JSON),
          flush=True)
    sys.exit(0 if n_fail == 0 else 1)


if __name__ == "__main__":
    main()
