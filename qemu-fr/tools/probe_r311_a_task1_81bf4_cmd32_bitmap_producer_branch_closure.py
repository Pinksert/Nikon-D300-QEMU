#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r311_a_task1_81bf4_cmd32_bitmap_producer_branch_closure.py — R311（P1 §1）

承接 R310 留问“自然窗口为何不产生 cmd0x32 选择器 / A 响应缓冲无 0x32”，
本轮闭合 A 侧 Task 1 门到 `[0x3F8CC]` bit2（cmd0x32 位图位）生产分支：

1. Task 1 `0x81366 btstl #4,[0x3F0EB]` 在参数 r8=0 时是进入 `0x81A2C`
   （r8=1）与后续 `0x81388 call 0x81B2A` 的入口门；bit2 清零时走
   `0x818C4/0x8199A/0x819EA` 并于 `0x813D6` 退出。
2. `0x81B2A → 0x81B4A call 0x81BF4`：`0x81BF4` 先判 `[0x3F0EA]` bit1/bit3
   （任一置位旁路到 `0x81C58`），否则到 `0x81C36` 检查 `[0x3F8CC]` bit2。
   清位时顺序执行 `0x81C52 call:d 0x81874`，延迟槽 `0x81C54 ldi #1,r4`；
   已置位时 `0x81C3C bne:d` 跳回 `0x81C18` 并跳过 `0x81874`。
3. `0x81874(1)` 调 `0x81858(1,0x19,0x82320)`、按 arg&1 置/清 `[0x3F0EA]`
   bit6，并经 `0x818A2 ldi #0xA142C,r12; 0x818A6 call:d r12` 调用
   `0xA142C`，延迟槽 `0x818A8 ldi #1,r4` 把 r4=1 固定传入。
4. `0xA142C(r4=1)` 在 `[0x3F8CC]` bit2 为 0 时跳过 `[0x41CA4..6]`
   比较，经 `0xA14CC borl #4,[0x3F8CC]` 无条件置 bit2 并由 `0xA14D0`
   置 `[0x3F252]` bit2；该位图位最终供 cmd0x32 回调 `0x82650` 使用
   （回调清 `[0x3F40D]` bit2 并发 `set_flg(9,0x20)`）。

验证组成：
- P1–P3：Task 1 门路由、`0x81BF4` 生产分支（穷举 256×256 输入）、
  `0x81874`/`0xA142C` 参数与门控纯模型，均带反事实。
- S1–S3：全 A ROM 关键锚点、直接调用与位图位读写点静态闭包。
- O1–O2：真实 A ROM 在 `fr_emu` Oracle 中执行 `0x81BF4`（8 组 EA×gate）
  与 `0x81874`（arg 0/1 × gate 0/4，另单独停 `0xA142C` 核 r4=1），
  检验路径、写点、SVC 参数与末态字节。
- D1–D2：真实 QEMU A+B 桥默认关模型组合 + B tid7 跳板只读窗口：D1 采样
  Task 1 门 `0x81366/0x813D6/0x81A2C` 与 `[0x3F0EB]`；D2 采样生产分支
  `0x81C36/0x81C52/0x82650` 与 `[0x3F8CC]`，验证默认窗口均零命中且位图
  位保持 0（不是自然打通声明）。

纯只读取证：零 C/H 改动、零新增环境变量、零 RAM/flag/IRQ/协议帧注入。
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
import probe_r299_a_selector_cd_upstream_closure as r299  # noqa: E402
import probe_r310_a_tx_buffer_to_b_rx_0x32_absence_closure as r310  # noqa: E402
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402

QEMU = r268.QEMU
FWA = r268.FWA
FWB = r268.FWB
B_TID7_TCB = 0x68000244
BASE = 0x80000
NAME = "r311_a_task1_81bf4_cmd32_bitmap_producer_branch_closure"
ART_DIR = REPO / "results" / "analysis" / "artifacts" / NAME
ART_JSON = ART_DIR / (NAME + ".json")

TASK1_ENTRY = 0x8133A
TASK1_GATE = 0x81366
TASK1_EXIT = 0x813D6
TASK1_ALT_CALL = 0x81A2C
TASK1_CALL_B2A = 0x81B2A
BF4_ENTRY = 0x81BF4
BF4_GATE = 0x81C36
BF4_CALL = 0x81C52
HELPER = 0x81874
A142C = 0xA142C
SETTER = 0xA14CC
CMD32_CB = 0x82650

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
    for line in fr_dis.disasm(arom, 0, len(arom) - 8, BASE):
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
    for line in fr_dis.disasm_addr(arom, lo, hi, BASE):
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


def branch_target(arom, pc):
    ins = fr_dis.TABLE.decode(arom, pc - BASE)
    return fr_dis.target_of(pc, ins[2])


def direct_calls_a(arom, target):
    hits = []
    pat = re.compile(r"\bcall(?::d)?\b.*\b0x0*%x\b" % target)
    for off in range(0, len(arom) - 2, 2):
        w = (arom[off] << 8) | arom[off + 1]
        if (w & 0xF000) != 0xD000:
            continue
        va = BASE + off
        ls = fr_dis.disasm_addr(arom, va, va + 4, BASE)
        if ls and pat.search(str(ls[0]).strip().lower()):
            hits.append(va)
    return sorted(hits)


def raw_ptr_sites(arom, val):
    hits = []
    for kind, pat in (("BE", struct.pack(">I", val)),
                      ("LE", struct.pack("<I", val))):
        s = 0
        while True:
            i = arom.find(pat, s)
            if i < 0:
                break
            if kind == "BE":
                hits.append((kind, BASE + i))
            else:
                hits.append((kind, BASE + i))
            s = i + 1
    return hits


# ------------------------------------------------------------------ pure
def task1_gate_route(eb_byte, r8_arg, mask=0x04):
    """Model Task 1 `0x81366 btstl #4,[0x3F0EB]` at arg=0.

    r8_arg != 0 takes the earlier `0x8135C bne -> 0x81378` path directly;
    only arg==0 reaches `0x81366`.  Clear bit -> 0x818C4/0x8199A/0x819EA
    then 0x813D6 exit; set bit -> 0x81A2C (delay r8=1) then 0x81388.
    """
    if r8_arg != 0:
        return "arg_nonzero_to_81378"
    if eb_byte & mask:
        return "gate_set_81A2C_then_81388_81B2A_81BF4"
    return "gate_clear_818C4_8199A_819EA_exit_813D6"


def producer_branch_model(ea_byte, bitmap_byte, ea_mask=0x0A,
                          bitmap_mask=0x04):
    """Model `0x81BF4` gate behavior around `0x81C0E/12/16/36/3C`.

    EA bit1/bit3 set -> 0x81C58 bypass (no bitmap test, no 0x81874).
    EA clear & bitmap bit2 set -> `0x81C3C bne:d -> 0x81C18`.
    EA clear & bitmap bit2 clear -> fallthrough 0x81C52 -> 0x81874(1)
    -> 0xA142C(r4=1) sets bitmap bit2.
    """
    if ea_byte & ea_mask:
        return "bypass_81C58_bitmap_%02x" % bitmap_byte
    if bitmap_byte & bitmap_mask:
        return "already_set_to_81C18_bitmap_%02x" % bitmap_byte
    return "producer_81C52_81874_sets_%02x" % (bitmap_byte | 0x04)


def a142c_model(bitmap_byte, r4, payload, ref, f252_byte=0):
    """Model `0xA142C` final store decision (path to 0xA14D4).

    Returns (bitmap_after, f252_after, took_early_0xA14D6,
             wrote_setter_0xA14CC).
    """
    if bitmap_byte & 0x04:
        return bitmap_byte, f252_byte, True, False
    if r4 != 0 or payload != ref:
        return bitmap_byte | 0x04, f252_byte | 0x04, False, True
    return bitmap_byte, f252_byte, False, False


def helper_model(arg, gate_byte, payload, ref, a142c_arg_override=None):
    """Model `0x81874(arg)` syscall/EA effects and A142C call.

    Delay slot 0x818A8 ldi #1,r4 executes before the call target, so
    A142C always receives r4=1; arg&1 only selects EA bit6 set/clear.
    """
    ea_after = 0x70 if (arg & 1) else 0x30
    a142c_r4 = 1 if a142c_arg_override is None else a142c_arg_override
    bitmap_after, f252_after, early, wrote = a142c_model(
        gate_byte, a142c_r4, payload, ref)
    return {
        "syscalls": [(0xD1, 9, 0xFFFFFF9F), (0xD2, 9, 0x60)],
        "ea_after": ea_after,
        "f40d_after": 0x0C,
        "a142c_r4": a142c_r4,
        "bitmap_after": bitmap_after,
        "f252_after": f252_after,
        "early": early,
        "wrote_0xA14CC": wrote,
    }


def pure_audit():
    n = 0
    bad = []
    for eb in range(256):
        for arg in (0, 1):
            n += 1
            r = task1_gate_route(eb, arg)
            exp = ("arg_nonzero_to_81378" if arg
                   else ("gate_set_81A2C_then_81388_81B2A_81BF4"
                         if eb & 0x04 else
                         "gate_clear_818C4_8199A_819EA_exit_813D6"))
            if r != exp:
                bad.append((eb, arg, r))
    cf1 = [
        task1_gate_route(0x04, 0, 0x04) != task1_gate_route(0x04, 0, 0x08),
        task1_gate_route(0x04, 0) != task1_gate_route(0x04, 1),
        task1_gate_route(0x00, 0) == "gate_clear_818C4_8199A_819EA_exit_813D6",
        task1_gate_route(0x00, 0) != task1_gate_route(0x04, 0),
    ]
    p1_ok = (n == 512 and not bad and all(cf1))
    METRICS["P1"] = {"n": n, "bad": bad[:5], "cf": cf1, "ok": p1_ok}
    check(
        "P1：Task 1 门 `0x81366 btstl #4,[0x3F0EB]` 路由纯模型——"
        "512 组 (eb,arg) 全一致（0 bad）；arg=0 时 bit2 清零 128 组走 "
        "`0x818C4/0x8199A/0x819EA→0x813D6`，置位 128 组走 `0x81A2C(r8=1)"
        "→0x81388→0x81B2A→0x81BF4`；4 项反事实（错掩码 0x08、arg=1、"
        "清零路径、置位≠清零）全成立=%s" % all(cf1),
        p1_ok, str(METRICS["P1"]),
    )

    n2 = 0
    bad2 = []
    cnt = {"bypass": 0, "already": 0, "producer": 0}
    for ea in range(256):
        for bm in range(256):
            n2 += 1
            r = producer_branch_model(ea, bm)
            if ea & 0x0A:
                cnt["bypass"] += 1
                exp = "bypass_81C58_bitmap_%02x" % bm
            elif bm & 0x04:
                cnt["already"] += 1
                exp = "already_set_to_81C18_bitmap_%02x" % bm
            else:
                cnt["producer"] += 1
                exp = "producer_81C52_81874_sets_%02x" % (bm | 4)
            if r != exp:
                bad2.append((ea, bm, r, exp))
    cf2 = [
        producer_branch_model(0x30, 0) != producer_branch_model(0x30, 4),
        producer_branch_model(0x32, 0) != producer_branch_model(0x30, 0),
        producer_branch_model(0x30, 0) != producer_branch_model(0x30, 8),
        producer_branch_model(0x38, 0) != producer_branch_model(0x30, 0),
        producer_branch_model(0x32, 0, ea_mask=0x08)
        != producer_branch_model(0x32, 0),
    ]
    p2_ok = (n2 == 65536 and not bad2
             and cnt == {"bypass": 49152, "already": 8192,
                         "producer": 8192}
             and all(cf2))
    METRICS["P2"] = {"n": n2, "bad": bad2[:5], "counts": cnt,
                     "cf": cf2, "ok": p2_ok}
    check(
        "P2：`0x81BF4` 生产分支纯模型——穷举 256×256=65536 组 (EA,bitmap)："
        "旁路 0x81C58=%d、已置位回 0x81C18=%d、清零落入 0x81C52→0x81874"
        "并置 bit2=%d（合计=%d，0 bad）；5 项反事实（bit2 清/置、EA bit1、"
        "bitmap bit3 错掩码、旁路等价）全非恒真=%s" % (
            cnt["bypass"], cnt["already"], cnt["producer"],
            cnt["bypass"] + cnt["already"] + cnt["producer"], all(cf2)),
        p2_ok, str(METRICS["P2"]),
    )

    # P3: helper arg forwarding and A142C gate/payload/r4 behavior.
    payload = (0x00, 0x11, 0x22)
    ref_eq = (0x00, 0x11, 0x22)
    ref_diff = (0x01, 0x11, 0x22)
    rows = []
    for arg in (0, 1):
        for gate in (0, 4):
            for rf in (ref_eq, ref_diff):
                rows.append((arg, gate, rf, helper_model(arg, gate, payload, rf)))
    p3_bad = []
    for arg, gate, rf, h in rows:
        exp_ea = 0x70 if arg else 0x30
        if h["ea_after"] != exp_ea or h["a142c_r4"] != 1:
            p3_bad.append((arg, gate, rf, h))
        if gate == 4:
            if not h["early"] or h["wrote_0xA14CC"] or h["bitmap_after"] != 4:
                p3_bad.append((arg, gate, rf, h))
        else:
            if not h["wrote_0xA14CC"] or h["bitmap_after"] != 4:
                p3_bad.append((arg, gate, rf, h))
    # Counterfactual: if delay-slot r4=1 were not forwarded, arg=0 with equal
    # ref would skip 0xA14CC; real behavior still sets bit2.
    cf_nodelay = helper_model(0, 0, payload, ref_eq, a142c_arg_override=0)
    cf_wrong_gate = a142c_model(4, 1, payload, ref_eq)
    cf3 = [
        rows[0][3]["bitmap_after"] == 4
        and cf_nodelay["bitmap_after"] == 0
        and cf_nodelay["wrote_0xA14CC"] is False,
        a142c_model(0, 0, payload, ref_eq)[2] is False
        and a142c_model(0, 0, payload, ref_diff)[3] is True,
        cf_wrong_gate[2] is True and cf_wrong_gate[3] is False,
        helper_model(0, 0, payload, ref_eq)["ea_after"] !=
        helper_model(1, 0, payload, ref_eq)["ea_after"],
    ]
    p3_ok = len(rows) == 8 and not p3_bad and all(cf3)
    METRICS["P3"] = {"rows": len(rows), "bad": p3_bad[:5],
                     "cf": cf3, "ok": p3_ok}
    check(
        "P3：`0x81874(arg)`→`0xA142C` 参数/门控纯模型——arg×gate×payload"
        "=8 组全一致：延迟槽 `0x818A8 ldi #1,r4` 恒传 r4=1（与 arg 无关），"
        "arg&1 只决定 `[0x3F0EA]` bit6 0x30/0x70；gate bit2 已置位时早退 "
        "`0xA14D6` 不写 `0xA14CC`/`[0x3F252]`；gate=0 且 r4=1 恒置 "
        "`[0x3F8CC]`/`[0x3F252]` bit2；4 项反事实（漏传延迟槽 r4=1 在 "
        "arg=0/等载荷时退化为不置位、r4=0 等/异载荷分叉、已置位早退、"
        "EA bit6 两分支）全非恒真=%s" % all(cf3),
        p3_ok, str(METRICS["P3"]),
    )


# ----------------------------------------------------------------- static
def static_audit(arom, ann):
    # S1: Task 1 gate anchors and branch targets.
    a1 = {
        0x81342: "#0x3f0ea, r9",
        0x81362: "mov",
        0x81364: "#0x1, r0",
        0x81366: "btstl",
        0x81368: "bne",
        0x8136A: "call",
        0x8136C: "call",
        0x8136E: "call:d",
        0x81370: "#0x0, r4",
        0x81372: "bra",
        0x81374: "call:d",
        0x81376: "#0x1, r8",
        0x81378: "cmp",
        0x8137A: "bne",
        0x81388: "call",
    }
    anc1 = [has(ann, pc, needle) for pc, needle in a1.items()]
    anc1 += [
        has(ann, 0x81366, "#0x4, r0"),
        branch_target(arom, 0x81368) == 0x81374,
        branch_target(arom, 0x8136A) == 0x818C4,
        branch_target(arom, 0x8136C) == 0x8199A,
        branch_target(arom, 0x8136E) == 0x819EA,
        branch_target(arom, 0x81372) == 0x81378,
        branch_target(arom, 0x81374) == 0x81A2C,
        branch_target(arom, 0x8137A) == 0x813D6,
        branch_target(arom, 0x81388) == 0x81B2A,
        branch_target(arom, 0x8138E) == 0x81388,
        direct_calls_a(arom, TASK1_CALL_B2A) == [0x81388]
        or 0x81388 in direct_calls_a(arom, TASK1_CALL_B2A),
        len(raw_ptr_sites(arom, 0x3F0EB)) == 0,
    ]
    s1_ok = all(anc1)
    METRICS["S1"] = {"anchors": anc1, "ok": s1_ok,
                     "b2a_calls": [hex(x) for x in
                                   direct_calls_a(arom, TASK1_CALL_B2A)]}
    check(
        "S1：Task 1 门静态锚点——`0x81342 ldi #0x3F0EA,r9`、`0x81362 mov "
        "r9,r0`、`0x81364 add #1,r0`（得 0x3F0EB）、`0x81366 btstl #4,r0`"
        "（测 bit2 0x04）、`0x81368 bne→0x81374`、`0x81374 call:d→0x81A2C`"
        "（延迟槽 `0x81376 ldi #1,r8`）、清零路径 `0x8136A→0x818C4 / "
        "0x8136C→0x8199A / 0x8136E→0x819EA / 0x81372 bra→0x81378 / "
        "0x8137A bne→0x813D6`、`0x81388 call→0x81B2A` 且 `0x8138E beq→"
        "0x81388`；%d 项锚点/分支目标全中=%s；无 0x3F0EB 32 位指针字面量=%s"
        % (len(anc1), all(anc1), len(raw_ptr_sites(arom, 0x3F0EB)) == 0),
        s1_ok, str(METRICS["S1"]),
    )

    # S2: 0x81BF4 EA/bitmap gate and 0x81C52 call to 0x81874.
    a2 = {
        0x81BFA: "#0x3f0ea, r8",
        0x81BFE: "#0x3f7b5, r9",
        0x81C0E: "btstl",
        0x81C12: "btstl",
        0x81C16: "bra",
        0x81C36: "#0x3f8cc, r0",
        0x81C3A: "btstl",
        0x81C3C: "bne:d",
        0x81C3E: "#0x1, r4",
        0x81C40: "#0x6ddd, r5",
        0x81C44: "call",
        0x81C46: "#0x9, r4",
        0x81C48: "#0xf7, r5",
        0x81C4C: "#0xd1, r12",
        0x81C50: "int",
        0x81C52: "call:d",
        0x81C54: "#0x1, r4",
        0x81C56: "bra",
        0x81C58: "#0x1, r4",
        0x81C5A: "call:d",
    }
    anc2 = [has(ann, pc, needle) for pc, needle in a2.items()]
    anc2 += [
        has(ann, 0x81C0E, "#0x2, r8"),
        has(ann, 0x81C12, "#0x8, r8"),
        has(ann, 0x81C3A, "#0x4, r0"),
        branch_target(arom, 0x81C10) == 0x81C58,
        branch_target(arom, 0x81C14) == 0x81C58,
        branch_target(arom, 0x81C16) == 0x81C36,
        branch_target(arom, 0x81C3C) == 0x81C18,
        branch_target(arom, 0x81C44) == 0x81BDE,
        branch_target(arom, 0x81C52) == 0x81874,
        branch_target(arom, 0x81C56) == 0x81C5E,
        branch_target(arom, 0x81C5A) == 0x81BDE,
        direct_calls_a(arom, HELPER) == [0x81C52, 0x81EDE]
        or (0x81C52 in direct_calls_a(arom, HELPER)),
    ]
    s2_ok = all(anc2)
    METRICS["S2"] = {"anchors": anc2, "ok": s2_ok,
                     "helper_calls": [hex(x) for x in
                                      direct_calls_a(arom, HELPER)]}
    check(
        "S2：`0x81BF4` EA/位图门静态锚点——`0x81C0E btstl #2,r8`（EA bit1）"
        "与 `0x81C12 btstl #8,r8`（EA bit3）任一命中 `bne→0x81C58`；否则 "
        "`0x81C16 bra→0x81C36`：`ldi #0x3F8CC,r0`、`btstl #4,r0`（bit2）、"
        "`bne:d→0x81C18`（延迟槽 `ldi #1,r4`）；清零落入 `0x81C3E ldi "
        "#1,r4`/`0x81C40 ldi #0x6DDD,r5`/`0x81C44 call→0x81BDE`/清 flag9 "
        "0xF7（D1 id9）后 `0x81C52 call:d→0x81874`，延迟槽 `0x81C54 ldi "
        "#1,r4`；`0x81C56 bra→0x81C5E`；%d 项锚点/目标全中=%s；`0x81874` "
        "直接调用点=%s" % (
            len(anc2), all(anc2),
            [hex(x) for x in direct_calls_a(arom, HELPER)]),
        s2_ok, str(METRICS["S2"]),
    )

    # S3: helper delay-slot forwarding, A142C setter, cmd32 callback link.
    a3 = {
        0x8187A: "mov",
        0x8187C: "#0x9, r4",
        0x8187E: "#0x9f, r5",
        0x81882: "#0xd1, r12",
        0x81886: "int",
        0x81888: "#0x1, r4",
        0x8188A: "#0x19, r5",
        0x8188C: "#0x82320, r6",
        0x81890: "call",
        0x81892: "#0x3f0ea, r0",
        0x81896: "#0x1, r13",
        0x81898: "and",
        0x8189A: "beq",
        0x8189C: "borh",
        0x818A0: "bandh",
        0x818A2: "#0xa142c, r12",
        0x818A6: "call:d",
        0x818A8: "#0x1, r4",
        0x818B0: "#0x9, r5",
        0x818B2: "#0x60, r6",
        0x818B4: "#0x2, r7",
        0x818B8: "int",
        0x818C0: "ret",
        0xA1430: "btstl",
        0xA1494: "cmp",
        0xA1496: "bne",
        0xA14C8: "#0x3f8cc, r0",
        0xA14CC: "borl",
        0xA14CE: "#0x3f252, r0",
        0xA14D2: "borl",
        0xA14D4: "ret",
        0x82650: "st",
        0x82652: "#0x0, r4",
        0x82656: "#0x81858, r12",
        0x8265A: "call:d",
        0x8265E: "#0xd0, r12",
        0x82660: "#0x9, r4",
        0x82662: "#0x20, r5",
        0x82666: "int",
        0x8266A: "ret",
    }
    anc3 = [has(ann, pc, needle) for pc, needle in a3.items()]
    anc3 += [
        has(ann, 0x8189C, "#0x4, r0"),
        has(ann, 0x818A0, "#0xb, r0"),
        has(ann, 0xA1430, "#0x4, r0"),
        has(ann, 0xA1496, "cc=3"),
        has(ann, 0xA14CC, "#0x4, r0"),
        has(ann, 0xA14D2, "#0x4, r0"),
        has(ann, 0x82662, "#0x20, r5"),
        branch_target(arom, 0x81890) == 0x81858,
        branch_target(arom, 0x8189A) == 0x818A0,
        branch_target(arom, 0x8189E) == 0x818A2,
        has(ann, 0x818A6, "call:d"),
        branch_target(arom, 0xA1496) == 0xA14C8,
        arom[0xE6908 + 0x32 * 12 + 3 - BASE] == 6,
        has(ann, 0xAD176, "#0x82650"),
        len(raw_ptr_sites(arom, SETTER)) == 0,
    ]
    s3_ok = all(anc3)
    METRICS["S3"] = {"anchors": anc3, "ok": s3_ok,
                     "cmd32_k": arom[0xE6908 + 0x32 * 12 + 3 - BASE],
                     "cb_calls": [hex(x) for x in
                                  direct_calls_a(arom, CMD32_CB)]}
    check(
        "S3：`0x81874`→`0xA142C`→`0xA14CC` 与 cmd0x32 回调静态锚点——"
        "`0x81888 ldi #1,r4; 0x81890 call→0x81858`；`0x81896 r13=1; and "
        "r8,r13; beq→0x818A0` 分叉，置位 `borh #4`/清零 `bandh #0xB` 作用于 "
        "`0x3F0EA` bit6；`0x818A2 ldi #0xA142C,r12; 0x818A6 call:d r12` 延迟槽 "
        "`0x818A8 ldi #1,r4`；`0xA1430 btstl #4,[0x3F8CC]`、`0xA1494 cmp #0,r4; "
        "0xA1496 bne→0xA14C8`、`0xA14CC borl #4,[0x3F8CC]`、`0xA14D2 borl "
        "#4,[0x3F252]`；cmd0x32 描述符 `0xE6908+0x32*12` 的 k=%d，"
        "`0x82650` 回调 `0x8265A call→0x81858(0,...)` 并 `D0 id9 mask 0x20`；"
        "%d 项锚点/目标全中=%s" % (
            arom[0xE6908 + 0x32 * 12 + 3 - BASE], len(anc3), all(anc3)),
        s3_ok, str(METRICS["S3"]),
    )


# ----------------------------------------------------------------- oracle
def oracle_setup(arom, ea=0x30, gate=0, payload95=0x00, ref=(0, 0, 0),
                 f40d=0, f252=0, ff68=0x11, ff69=0x22):
    mem = fr_emu.Mem()
    mem.mmio_end = 0
    mem.load_rom(BASE, arom)
    vals = {
        0x3F8CC: gate, 0x3F252: f252, 0x3F0EA: ea,
        0x3FF80: 0, 0x3F0EB: 0, 0x3F0EC: 0,
        0x3FF68: ff68, 0x3FF69: ff69,
        0x3FA95: payload95,
        0x41CA4: ref[0], 0x41CA5: ref[1], 0x41CA6: ref[2],
        0x3F40D: f40d,
    }
    for addr, val in vals.items():
        mem.wr(addr, 1, val & 0xFF)
    m = fr_emu.Fr(mem, fr_emu.TABLE)
    m.r[13] = 0x7F000
    m.r[14] = 0
    m.r[15] = 0x7F000
    path = []
    svcs = []

    def hook(mm, num, pc):
        if num == 0x40:
            svcs.append((pc, mm.r[12] & 0xFF, mm.r[4] & 0xFFFFFFFF,
                         mm.r[5] & 0xFFFFFFFF, mm.r[6] & 0xFFFFFFFF,
                         mm.r[7] & 0xFFFFFFFF))

    m.svc_hook = hook
    return mem, m, path, svcs


def oracle_run(start, stop, r4=0, **kw):
    arom = kw.pop("arom")
    mem, m, path, svcs = oracle_setup(arom, **kw)
    m.pc = start
    m.r[4] = r4
    for _ in range(4000):
        path.append(m.pc)
        if m.pc == stop:
            break
        if m.pc < BASE or m.pc >= BASE + len(arom):
            break
        m.step()
    return mem, m, path, svcs


def oracle_audit(arom):
    # O1: full 0x81BF4 with four EA values x two gate states = 8 cases.
    cases = []
    bad = []
    for ea in (0x30, 0x32, 0x38, 0x3A):
        for gate in (0, 4):
            bypass = bool(ea & 0x0A)
            stop = 0x81C5E if (bypass or gate == 0) else 0x81C18
            mem, m, path, svcs = oracle_run(
                BF4_ENTRY, stop, r4=0, arom=arom, ea=ea, gate=gate)
            bm = mem.rd(0x3F8CC, 1)
            f252 = mem.rd(0x3F252, 1)
            ea_out = mem.rd(0x3F0EA, 1)
            f40d = mem.rd(0x3F40D, 1)
            row = {"ea": hex(ea), "gate": gate, "stop": hex(m.pc),
                   "n": len(path), "bitmap": hex(bm),
                   "f252": hex(f252), "ea_out": hex(ea_out),
                   "f40d": hex(f40d), "svc_n": len(svcs)}
            ok = m.pc == stop
            if bypass:
                ok = ok and all(x in path for x in
                                (0x81C58, 0x81C5A, 0x81BDE))
                ok = ok and not any(x in path for x in
                                    (0x81C36, 0x81C3A, 0x81C52, HELPER,
                                     A142C, SETTER))
                ok = ok and bm == gate and f252 == 0
                ok = ok and ea_out == ea and f40d == 0x08
                ok = ok and len(svcs) == 1
            elif gate == 4:
                ok = ok and all(x in path for x in
                                (0x81C36, 0x81C3A, 0x81C3C, 0x81C3E,
                                 0x81C18))
                ok = ok and not any(x in path for x in
                                    (0x81C52, HELPER, A142C, SETTER,
                                     0x81C58))
                ok = ok and bm == 4 and f252 == 0
                ok = ok and ea_out == ea and f40d == 0
                ok = ok and len(svcs) == 1
            else:
                ok = ok and all(x in path for x in
                                (0x81C36, 0x81C3A, 0x81C3C, 0x81C52,
                                 HELPER, 0x818A8, A142C, SETTER,
                                 0x81C56))
                ok = ok and not any(x in path for x in
                                    (0x81C58, 0x81C18))
                ok = ok and path.index(0x818A8) < path.index(A142C)
                ok = ok and bm == 4 and f252 == 4
                ok = ok and ea_out == (ea | 0x40) and f40d == 0x0C
                ok = ok and len(svcs) == 4
                ok = ok and [
                    (x[0], x[1], x[2], x[3] & 0xFF) for x in svcs[:3]
                ] == [(0x81C0C, 0xD1, 9, 0xEC),
                      (0x81C50, 0xD1, 9, 0xF7),
                      (0x81886, 0xD1, 9, 0x9F)]
                ok = ok and svcs[3][0] == 0x818B8
                ok = ok and svcs[3][1] == 0xD2
                ok = ok and svcs[3][3] == 9 and svcs[3][4] == 0x60
            # first syscall is always the entry clr_flg(9,0xEC) at 0x81C0C
            ok = ok and bool(svcs) and svcs[0][0] == 0x81C0C
            ok = ok and svcs[0][1] == 0xD1 and svcs[0][2] == 9
            ok = ok and (svcs[0][3] & 0xFF) == 0xEC
            row["ok"] = ok
            cases.append(row)
            if not ok:
                bad.append(row)
    # Exhaustive cross-check: oracle stop/bitmap/EA outcomes match model.
    model_bad = []
    for ea in (0x30, 0x32, 0x38, 0x3A):
        for gate in (0, 4):
            row = next(c for c in cases
                       if c["ea"] == hex(ea) and c["gate"] == gate)
            exp_key = producer_branch_model(ea, gate).split("_")[0]
            if ea & 0x0A:
                exp = ("bypass", gate, 0, ea)
            elif gate == 4:
                exp = ("already", 4, 0, ea)
            else:
                exp = ("producer", 4, 4, ea | 0x40)
            got = (exp_key, int(row["bitmap"], 16),
                   int(row["f252"], 16), int(row["ea_out"], 16))
            if got != exp:
                model_bad.append((row, exp, got))
    o1_ok = len(cases) == 8 and not bad and not model_bad
    METRICS["O1"] = {"cases": cases, "bad": bad[:2],
                     "model_bad": model_bad[:2], "ok": o1_ok}
    check(
        "O1：真实 A ROM Oracle `0x81BF4` 8 组（EA∈{0x30,0x32,0x38,0x3A}"
        "×gate∈{0,4}）——旁路 6 组停 0x81C5E、只写 EA bit6/清 f40d=0x08 且 "
        "bitmap 保持；EA 清零+gate 已置位 1 组停 0x81C18、路径含 0x81C3E "
        "但不含 0x81C52/0x81874/0xA142C/0xA14CC；EA 清零+gate=0 1 组停 "
        "0x81C5E、路径含 0x81C52→0x81874→0x818A8→0xA142C→0xA14CC 且延迟槽"
        "位于 0xA142C 前、末态 bitmap=4/f252=4/EA|0x40/f40d=0x0C、SVC 依次 "
        "含 D1 id9 0xEC（0x81C0C）→D1 id9 0xF7（0x81C50）→D1 id9 0x9F"
        "（0x81886）→D2 id9 0x60（0x818B8）；0 失配=%s，与纯模型 8/8 一致=%s"
        % (not bad, not model_bad),
        o1_ok, str(METRICS["O1"])[:2000],
    )

    # O2: direct 0x81874(arg, gate) and stop at 0xA142C to read r4.
    payload_eq = (0x00, 0x11, 0x22)
    o2_bad = []
    o2_rows = []
    for start_stop in (0x818C0, A142C):
        for arg in (0, 1):
            for gate in (0, 4):
                if start_stop == A142C and gate == 4:
                    # 0x81874 still calls 0xA142C; stop at entry to read r4.
                    pass
                mem, m, path, svcs = oracle_run(
                    HELPER, start_stop, r4=arg, arom=arom, ea=0x30,
                    gate=gate, payload95=0x00, ref=payload_eq,
                    ff68=0x11, ff69=0x22)
                row = {"stop": hex(start_stop), "arg": arg, "gate": gate,
                       "pc": hex(m.pc), "n": len(path), "r4_at_stop": m.r[4],
                       "bitmap": hex(mem.rd(0x3F8CC, 1)),
                       "f252": hex(mem.rd(0x3F252, 1)),
                       "ea": hex(mem.rd(0x3F0EA, 1)),
                       "f40d": hex(mem.rd(0x3F40D, 1)),
                       "has_818a8": 0x818A8 in path,
                       "has_a142c": A142C in path,
                       "has_setter": SETTER in path,
                       "n_svc": len(svcs)}
                ok = m.pc == start_stop
                if start_stop == A142C:
                    ok = ok and path[-2:] == [0x818A8, A142C]
                    ok = ok and m.r[4] == 1
                    if arg == 1:
                        ok = ok and 0x8189C in path and 0x818A0 not in path
                    else:
                        ok = ok and 0x8189C not in path and 0x818A0 in path
                    row["ok"] = ok
                    o2_rows.append(row)
                    if not ok:
                        o2_bad.append(row)
                    continue
                ok = ok and 0x818A8 in path and A142C in path
                ok = ok and mem.rd(0x3F40D, 1) == 0x04
                ok = ok and mem.rd(0x3F0EA, 1) == (0x70 if arg else 0x30)
                if gate == 0:
                    ok = ok and SETTER in path
                    ok = ok and mem.rd(0x3F8CC, 1) == 4
                    ok = ok and mem.rd(0x3F252, 1) == 4
                else:
                    ok = ok and SETTER not in path
                    ok = ok and mem.rd(0x3F8CC, 1) == 4
                    ok = ok and mem.rd(0x3F252, 1) == 0
                ok = ok and len(svcs) == 2 and svcs[0][1] == 0xD1
                ok = ok and (svcs[0][2] == 9 and
                             (svcs[0][3] & 0xFF) == 0x9F)
                ok = ok and svcs[1][1] == 0xD2 and svcs[1][3] == 9
                ok = ok and svcs[1][4] == 0x60
                row["ok"] = ok
                o2_rows.append(row)
                if not ok:
                    o2_bad.append(row)
    cf_o2 = (
        helper_model(0, 0, payload_eq, payload_eq)["wrote_0xA14CC"]
        is True
        and helper_model(0, 0, payload_eq, payload_eq,
                         a142c_arg_override=0)["wrote_0xA14CC"] is False
        and next(r for r in o2_rows
                 if r["stop"] == hex(A142C) and r["arg"] == 0)["r4_at_stop"] == 1
    )
    o2_ok = len(o2_rows) == 8 and not o2_bad and cf_o2
    METRICS["O2"] = {"rows": o2_rows, "bad": o2_bad[:2], "cf": cf_o2,
                     "ok": o2_ok}
    check(
        "O2：真实 A ROM Oracle `0x81874` 8 次——(a) 停 `0x818C0` 4 组："
        "arg∈{0,1}×gate∈{0,4} 全含 0x818A8/0xA142C，EA bit6 按 arg 置位"
        "（0x70/0x30）、f40d=0x04，gate=0 含 0xA14CC 且 bitmap=4/f252=4，"
        "gate=4 不含 0xA14CC 且 bitmap=4/f252=0；SVC 恰为 D1 id9 0x9F 与 "
        "D2 id9 0x60；(b) 停 `0xA142C` 4 组（arg×gate）：到达前一步恒为 "
        "`0x818A8` 延迟槽且 r4=1，arg=1 路径含 `0x8189C borh` 不含 "
        "`0x818A0 bandh`，arg=0 反之；0 失配=%s；反事实：漏传延迟槽 r4=1 "
        "时 arg=0/等载荷不置 bit2 而真实 Oracle r4=1=%s" % (
            not o2_bad, cf_o2),
        o2_ok, str(METRICS["O2"])[:2000],
    )


# ----------------------------------------------------------------- dynamic
def run_probe_case(label, a_pcs, watch_abs, stw_addr, stw_len=1):
    work = Path(tempfile.mkdtemp(prefix="r311_%s_" % label, dir=WORK_ROOT))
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
    b_regpcs = (r310.B_RX_H1, r310.B_DISP_READ, r310.B_DISP_INDEX)
    ag = []
    for i, pc in enumerate(a_pcs, start=1):
        key = "fr-cpu.reglog-on-pc" if i == 1 else "fr-cpu.reglog-on-pc%d" % i
        ag += ["-global", "%s=0x%X" % (key, pc)]
    ag += [
        "-global", "fr-cpu.reglog-max=200000",
        "-global", "fr-cpu.stw-addr=0x%X" % stw_addr,
        "-global", "fr-cpu.stw-len=%d" % stw_len,
        "-global", "fr-cpu.stw-max=200000",
        "-monitor", "unix:%s,server,nowait" % amon,
    ]
    bg = []
    for i, pc in enumerate(b_regpcs, start=1):
        key = "fr-cpu.reglog-on-pc" if i == 1 else "fr-cpu.reglog-on-pc%d" % i
        bg += ["-global", "%s=0x%X" % (key, pc)]
    bg += [
        "-global", "fr-cpu.reglog-max=200000",
        "-global", "fr-cpu.stw-addr=0x%X" % r310.B_DA83,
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
    snap = {"settle": {}, "end": {}}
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
                    "ok": fs_v == 3 and bool(d442_v & 0x20)
                          and bool(f7_v & 0x2),
                    "wall_after_boot_s": round(time.time() - b_boot_s, 3),
                }
                if ha is not None:
                    for tag, (addr, n) in watch_abs.items():
                        a_bytes["settle"][tag] = r269.hmp_read(
                            ha, work, addr, n, "a_s_" + tag).hex()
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
                if ld_b.stat().st_size > 80 * 1024 * 1024:
                    passive["log_breaker"] = True
                    break
        passive.update({"wall_s": round(time.time() - t_hij, 3)})
        snap["end"] = {
            "d44b_4": r269.hmp_read(hb, work, 0x9F58D44B, 4, "finb").hex(),
            "mode": r269.hmp_u32(hb, work, 0x9F59F8B8, "finb"),
            "t7_state": hex(r269.hmp_u32(hb, work, B_TID7_TCB + 8, "finb")),
            "done": hex(r269.hmp_u32(hb, work, 0x9F7F0204, "finb")),
        }
        if ha is not None:
            for tag, (addr, n) in watch_abs.items():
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
                m = r310.A_TX_RE.search(ln)
                if m:
                    a_tx.append((int(m.group(1), 16),
                                 int(m.group(2), 16)))
    b_rx = []
    if lb and os.path.exists(lb):
        with open(lb, encoding="utf-8", errors="replace") as f:
            for ln in f:
                m = r310.B_RX_RE.search(ln)
                if m:
                    b_rx.append(int(m.group(1), 16))
    a_reg = r293.parse_a_reg_full(la, a_pcs)
    a_stw = r299.parse_a_stw_range(la, stw_addr, stw_addr + stw_len)
    spi = res.get("spi_xfers") or []
    return {
        "bridge_done": bool(res),
        "bridge": {"phase": res.get("phase"), "b_count": res.get("b_count"),
                   "spi_xfers_n": len(spi), "error": res.get("error")}
                  if res else None,
        "settle": settle, "hijack": hijack, "passive": passive,
        "snap_end": snap["end"], "a_bytes": a_bytes,
        "a_reg": {hex(p): v for p, v in a_reg.items()},
        "a_stw": a_stw, "a_tx_n": len(a_tx), "b_rx_n": len(b_rx),
        "a_tx_pcs": sorted(set(hex(pc) for _, pc in a_tx))[:8],
        "a_tx32": sum(1 for v, _ in a_tx if v == 0x32),
        "b_rx32": b_rx.count(0x32),
        "la": la, "lb": lb,
    }


def dynamic_audit():
    # D1: Task 1 gate default path.
    d1 = run_probe_case(
        "r311_task1_gate", (TASK1_GATE, TASK1_EXIT, TASK1_ALT_CALL),
        {"eb": (0x3F0EB, 1), "ea": (0x3F0EA, 1)}, 0x3F0EB, 1)
    counts1 = {hex(p): len(d1["a_reg"].get(hex(p), []))
               for p in (TASK1_GATE, TASK1_EXIT, TASK1_ALT_CALL)}
    eb_s = int(d1["a_bytes"].get("settle", {}).get("eb", "00"), 16)
    eb_e = int(d1["a_bytes"].get("end", {}).get("eb", "00"), 16)
    cf1 = (
        task1_gate_route(eb_s, 0) != task1_gate_route(eb_s | 0x04, 0)
        and task1_gate_route(0x00, 0) != task1_gate_route(0x00, 1)
    )
    d1_ok = (
        d1["bridge_done"]
        and d1["bridge"] and d1["bridge"]["phase"] == "spi"
        and d1["settle"].get("ok") is True
        and counts1[hex(TASK1_GATE)] >= 1
        and counts1[hex(TASK1_EXIT)] >= 1
        and counts1[hex(TASK1_ALT_CALL)] == 0
        and (eb_s & 0x04) == 0 and (eb_e & 0x04) == 0
        and d1["a_tx_n"] > 0 and d1["b_rx_n"] > 0
        and cf1
    )
    METRICS["D1"] = {
        "counts": counts1, "eb_settle": hex(eb_s), "eb_end": hex(eb_e),
        "ea_settle": d1["a_bytes"].get("settle", {}).get("ea"),
        "ea_end": d1["a_bytes"].get("end", {}).get("ea"),
        "bridge": d1["bridge"], "settle": d1["settle"],
        "hijack": d1["hijack"], "a_tx_n": d1["a_tx_n"],
        "b_rx_n": d1["b_rx_n"], "a_stw_n": len(d1["a_stw"]),
        "cf": cf1, "ok": d1_ok,
    }
    check(
        "D1：真实 QEMU A+B 桥默认只读窗口（既有默认关 CF/CIS22/TIMER 模型+"
        "B tid7 跳板）采样 Task 1 门——`0x81366`=%d 次、`0x813D6`=%d 次、"
        "`0x81A2C`=%d 次（清零分支命中并退出、替代路径未达）；HMP "
        "`[0x3F0EB]` settle=%s/end=%s 的 bit2=0=%s/%s；桥 phase=%s、"
        "settle.ok=%s、A TX %d 字节/B RX %d 字节、A STW 0x3F0EB=%d 条；"
        "反事实错掩码/arg=1 路由不同=%s" % (
            counts1[hex(TASK1_GATE)], counts1[hex(TASK1_EXIT)],
            counts1[hex(TASK1_ALT_CALL)], hex(eb_s), hex(eb_e),
            (eb_s & 4) == 0, (eb_e & 4) == 0,
            (d1["bridge"] or {}).get("phase"), d1["settle"].get("ok"),
            d1["a_tx_n"], d1["b_rx_n"], len(d1["a_stw"]), cf1),
        d1_ok, str(METRICS["D1"]),
    )

    # D2: producer path default absence and bitmap bit2 zero.
    d2 = run_probe_case(
        "r311_producer", (BF4_GATE, BF4_CALL, CMD32_CB),
        {"bitmap": (0x3F8CC, 1)}, 0x3F8CC, 1)
    counts2 = {hex(p): len(d2["a_reg"].get(hex(p), []))
               for p in (BF4_GATE, BF4_CALL, CMD32_CB)}
    bm_s = int(d2["a_bytes"].get("settle", {}).get("bitmap", "00"), 16)
    bm_e = int(d2["a_bytes"].get("end", {}).get("bitmap", "00"), 16)
    cf2 = (
        producer_branch_model(0x30, 0) != producer_branch_model(0x30, 4)
        and a142c_model(0, 1, (0, 0, 0), (0, 0, 0))[0] == 4
        and a142c_model(0, 0, (0, 0, 0), (0, 0, 0))[0] == 0
    )
    d2_ok = (
        d2["bridge_done"]
        and d2["bridge"] and d2["bridge"]["phase"] == "spi"
        and d2["settle"].get("ok") is True
        and all(counts2[hex(p)] == 0
                for p in (BF4_GATE, BF4_CALL, CMD32_CB))
        and bm_s == 0 and bm_e == 0
        and d2["a_tx_n"] > 0 and d2["b_rx_n"] > 0
        and all(row["old"] == 0 and row["new"] == 0
                for row in d2["a_stw"])
        and cf2
    )
    METRICS["D2"] = {
        "counts": counts2, "bitmap_settle": hex(bm_s),
        "bitmap_end": hex(bm_e), "bridge": d2["bridge"],
        "settle": d2["settle"], "hijack": d2["hijack"],
        "a_tx_n": d2["a_tx_n"], "b_rx_n": d2["b_rx_n"],
        "a_stw_n": len(d2["a_stw"]), "a_stw": d2["a_stw"][:8],
        "cf": cf2, "ok": d2_ok,
    }
    check(
        "D2：真实 QEMU 同窗口采样 cmd0x32 位图生产者入口——`0x81C36`=%d 次、"
        "`0x81C52`=%d 次、`0x82650`=%d 次；HMP `[0x3F8CC]` settle=%s/"
        "end=%s 的 bit2 均 0=%s/%s；STW 0x3F8CC 命中 %d 条（全 old=new=0 "
        "启动零写）；桥 phase=%s、settle.ok=%s、A TX %d/B RX %d；反事实同一 "
        "EA=0x30/bitmap=0 若达 0x81C52 纯模型会置 bit2=4 与实际 0 不同且 "
        "A142C r4=1 vs r4=0 分化=%s"
        % (counts2[hex(BF4_GATE)], counts2[hex(BF4_CALL)],
           counts2[hex(CMD32_CB)], hex(bm_s), hex(bm_e),
           (bm_s & 4) == 0, (bm_e & 4) == 0,
           len(d2["a_stw"]), (d2["bridge"] or {}).get("phase"),
           d2["settle"].get("ok"), d2["a_tx_n"], d2["b_rx_n"], cf2),
        d2_ok, str(METRICS["D2"]),
    )


def main():
    global WORK_ROOT
    for p in (QEMU, FWA, FWB):
        if not Path(p).exists():
            print("ENV MISSING:", p, flush=True)
            sys.exit(2)
    WORK_ROOT = tempfile.mkdtemp(prefix="r311_ab_")
    os.environ["TMPDIR"] = WORK_ROOT
    tempfile.tempdir = WORK_ROOT
    fr_dis.ANNOTATE = True
    arom = FWA.read_bytes()
    ann = disasm_a_map(arom)
    pure_audit()
    static_audit(arom, ann)
    oracle_audit(arom)
    dynamic_audit()
    ART_DIR.mkdir(parents=True, exist_ok=True)
    n_pass = sum(1 for r in RESULTS if r["pass"])
    n_fail = len(RESULTS) - n_pass
    artifact = {
        "round": 311, "pass": n_pass, "fail": n_fail, "results": RESULTS,
        "notes": NOTES[:80], "metrics": METRICS,
        "scope": "pure read-only P1 §1 closure of the A-side Task 1 gate "
                 "0x81366 -> 0x81B2A/0x81BF4 -> 0x81C36 -> 0x81C52 -> "
                 "0x81874(1) -> 0xA142C(r4=1) -> 0xA14CC [0x3F8CC] bit2 "
                 "cmd0x32 bitmap producer branch; real-QEMU D1-D2 use the "
                 "existing default-off CF/CIS22/TIMER model combination + "
                 "B tid7 trampoline on the A+B bridge, not a natural-boot or "
                 "natural dual-firmware link-up claim",
    }
    ART_JSON.write_text(json.dumps(artifact, ensure_ascii=False, indent=2)
                        + "\n", encoding="utf-8")
    print("\nSUMMARY pass=%d fail=%d artifact=%s" % (n_pass, n_fail, ART_JSON),
          flush=True)
    sys.exit(0 if n_fail == 0 else 1)


if __name__ == "__main__":
    main()
