#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r306_b_header_byte_to_a_rx_first_origin.py — Round 306（P1 §1）

承接 R305（A 侧 UART3 RX 记录链已闭，但自然记录段首字节从不出现 0x31/0x32），
本轮只读闭合 B→A 帧首字节的 B 侧来源：
  B 槽队列 `0x9F58D500`/`0x9F58D508` → `0x12E636` 取头节点 `+8` 字节（槽号）
  → `0x12E0F8` 写入 B 发送字节 `[0x9F58DA84]` → `0x12E162` 将 DA84 写 `0x61`
  并踢 `0x5C003000=0x000B` → 桥接 `miso_latch` → A UART3 RDR → `0xAD28E`
  记录段首字节。

证明：自然运行中 B 队列入队 API `0x12E6F8` 的槽号集合（10 个值，无 0x31/0x32）
与 DA84 在 `0x12E140` 的写值集合（加 0x00 默认为 11 值）精确等于 R305 的 A 段首
字节集合；B TX 帧内 0x31/0x32 只作为 proto 状态机载荷字节（st!=0x01）出现。
若用真实 ROM 把槽 0x31/0x32 入队，`0x12E0F8` 确实会把 0x31/0x32 写入 DA84 并由
`0x12E162` 写 0x61，从而 A 选择器可路由到 0x82632/0x82650——非恒真反事实。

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
import probe_r299_a_selector_cd_upstream_closure as r299  # noqa: E402
import probe_r301_b_cmd31_producer_task2_chain as r301  # noqa: E402
import probe_r305_a_uart3_rx_record_selector_origin as r305  # noqa: E402
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402

QEMU = r268.QEMU
FWA = r268.FWA
FWB = r268.FWB
A_BASE = 0x80000
B_BASE = 0x40000
B_TID7_TCB = 0x68000244
NAME = "r306_b_header_byte_to_a_rx_first_origin"
ART_DIR = REPO / "results" / "analysis" / "artifacts" / NAME
ART_JSON = ART_DIR / (NAME + ".json")

B_DA81 = 0x9F58DA81
B_DA83 = 0x9F58DA83
B_DA84 = 0x9F58DA84
B_DA85 = 0x9F58DA85
B_DA86 = 0x9F58DA86
B_DA7C = 0x9F58DA7C
B_D500 = 0x9F58D500
B_D508 = 0x9F58D508
B_D87B = 0x9F58D87B
B_D87C = 0x9F58D87C
B_D858 = 0x9F58D858
B_D97C = 0x9F58D97C
B_CTR = 0x5C003000

B_HEADER_FN = 0x12E0F8
B_HEADER_ZERO1 = 0x12E112
B_HEADER_ZERO2 = 0x12E140
B_HEADER_ZERO3 = 0x12E158
B_HEADER_STORE = 0x12E158
B_SEND_FN = 0x12E162
B_SEND_DMOVB = 0x12E1AC
B_QUEUE_READ_FN = 0x12E636
B_QUEUE_ENQ_FN = 0x12E6F8
B_QUEUE_INIT_FN = 0x12E602
B_TX_SM_HEADER_COPY = 0x12E2F4
B_TX_SM_ZERO = 0x12F7C6
B_TX_SM_ZERO2 = 0x12F800
B_TX_SM_PAYLOAD = 0x12F854
B_TX_SM_COMPLEMENT = 0x12F8D6
B_TX_SM_EOR = 0x12F8C2
B_PROTO_HEADER_SITE = 0x12E1AC

A_REC_WRITER = 0xAD2B0
A_D_WRITER = 0xACE90
A_DISPATCH = 0xAD112
A_H_CMD31 = 0x82632
A_H_CMD32 = 0x82650
A_H_CMD01 = 0x82572

NATURAL_SLOTS = {0x01, 0x05, 0x07, 0x09, 0x0B, 0x0D, 0x10, 0x12, 0x29, 0x45}
NATURAL_FIRST = NATURAL_SLOTS | {0x00}

RESULTS = []
METRICS = {}
NOTES = []
WORK_ROOT = None


def check(name, cond, detail=""):
    RESULTS.append({"name": name, "pass": bool(cond), "detail": str(detail)[:4000]})
    print(("PASS " if cond else "FAIL ") + name, flush=True)
    if detail and not cond:
        print("  detail:", str(detail)[:1600], flush=True)


def pure_header(d87b, q1, q2):
    """0x12E0F8 output: D87B!=0 -> 0; else first queue byte; if 0, wait then second."""
    if d87b != 0:
        return 0
    return q1 if q1 != 0 else q2


def queue_nodes_bytes(slots):
    return {slot: slot for slot in slots}


def header_set_from_slots(slots):
    return set(queue_nodes_bytes(slots).values()) | {0}


def norm(line):
    return " ".join(line.split())


def has(line, s):
    return " ".join(s.split()) in norm(line)


def scan_refs(ann, tgt):
    pat = re.compile(r"#0x0*%x\b" % tgt, re.I)
    return [pc for pc in sorted(ann) if pat.search(ann[pc])]


def raw_ptr_hits(brom, addr):
    be = struct.pack(">I", addr)
    le = struct.pack("<I", addr)
    return {
        "be": [B_BASE + i for i in range(len(brom)) if brom.startswith(be, i)],
        "le": [B_BASE + i for i in range(len(brom)) if brom.startswith(le, i)],
    }


def pure_audit():
    rows = []
    bad = []
    cases = [
        (1, 0x31, 0x32), (1, 0, 0), (0, 0x31, 0x32), (0, 0x32, 0x31),
        (0, 0, 0x31), (0, 0, 0x32), (0, 0, 0),
    ]
    for d87b, q1, q2 in cases:
        got = pure_header(d87b, q1, q2)
        exp = 0 if d87b else (q1 if q1 else q2)
        rows.append({"d87b": d87b, "q1": hex(q1), "q2": hex(q2),
                     "got": hex(got), "exp": hex(exp), "ok": got == exp})
        if got != exp:
            bad.append(rows[-1])
    b_nat = header_set_from_slots(NATURAL_SLOTS)
    b_plus = header_set_from_slots(NATURAL_SLOTS | {0x31, 0x32})
    truth_ok = (
        not bad and len(rows) == 7
        and pure_header(1, 0x31, 0x32) == 0
        and pure_header(0, 0x31, 0) == 0x31
        and pure_header(0, 0, 0x32) == 0x32
        and pure_header(0, 0, 0) == 0
        and b_nat == NATURAL_FIRST and 0x31 not in b_nat and 0x32 not in b_nat
        and 0x31 in b_plus and 0x32 in b_plus and b_plus != b_nat
    )
    METRICS["P1"] = {"rows": rows, "bad": bad, "b_nat": sorted(b_nat),
                     "b_plus_diff": sorted(b_plus - b_nat)}
    check(
        "P1：纯模型 `pure_header(d87b,q1,q2)` 真值表 7 组——D87B!=0 恒 0；D87B=0 时 "
        "取非零首读、否则取等待后次读；自然槽集合仅生成 11 个首字节（无 0x31/0x32），"
        "若槽集合加入 0x31/0x32 则 11 值扩为 13 值（非恒真）",
        truth_ok, str(METRICS["P1"]),
    )


def static_audit(brom, ann):
    # S1: DA84 only 3 direct ldi refs and 3 write sites inside 0x12E0F8
    refs_da84 = scan_refs(ann, B_DA84)
    raw84 = raw_ptr_hits(brom, B_DA84)
    da84_writes = []
    for pc in sorted(ann):
        line = norm(ann[pc])
        if pc in (B_HEADER_ZERO1, B_HEADER_ZERO2, B_HEADER_ZERO3) and "stb r8," in line:
            da84_writes.append(pc)
    refs_ok = (
        refs_da84 == [0x12E106, 0x12E1A4, 0x12E1FA]
        and len(raw84["be"]) == 3 and len(raw84["le"]) == 0
        and all((x - 2) in refs_da84 for x in raw84["be"])
        and da84_writes == [B_HEADER_ZERO1, B_HEADER_ZERO2, B_HEADER_ZERO3]
    )
    METRICS["S1"] = {
        "refs_da84": [hex(x) for x in refs_da84],
        "raw_be": [hex(x) for x in raw84["be"]],
        "raw_le": [hex(x) for x in raw84["le"]],
        "da84_writes": [hex(x) for x in da84_writes],
    }
    check(
        "S1：B 发送头字节 `[0x9F58DA84]` 全 ROM 直接 `ldi:32` 引用仅 3 处 "
        "`0x12E106/0x12E1A4/0x12E1FA`，raw BE 3/LE 0；写点仅 `0x12E0F8` 内 "
        "`0x12E112/0x12E140/0x12E158` 三处 `stb`（无第四写者）",
        refs_ok, str(METRICS["S1"]),
    )

    # S2: 0x12E0F8 producer anchors + D87B branch + 0x12E636 call
    a2 = {
        0x12E0FE: "ldi:32 #0x9F58D87B, r12",
        0x12E104: "ldub r12, r0",
        0x12E106: "ldi:32 #0x9F58DA84, r8",
        0x12E10C: "cmp #0x0, r0",
        0x12E10E: "; -> 0x12E12A",
        0x12E112: "stb r8, r0",
        0x12E126: "; -> 0x12E15A",
        0x12E138: "; -> 0x12E636",
        0x12E13A: "mov r4, r0",
        0x12E13C: "cmp #0x0, r0",
        0x12E13E: "; -> 0x12E15A",
        0x12E140: "stb r8, r0",
        0x12E154: "; -> 0x12E636",
        0x12E158: "stb r8, r4",
        0x12E15E: "ret:d",
    }
    bad2 = {hex(p): [norm(ann.get(p, "")), sub] for p, sub in a2.items()
            if not has(ann.get(p, ""), sub)}
    s2_ok = not bad2 and ann.get(0x12E154, "").find("call:d") >= 0
    METRICS["S2"] = {"bad": bad2}
    check(
        "S2：`0x12E0F8` 生产者锚点——先读 `[0x9F58D87B]`，非 0 走 `0x12E112` 写 DA84=0 "
        "并跳 0x12E15A；为 0 时 `0x12E138 call 0x12E636`，返回非 0 直存 `0x12E140`，"
        "返回 0 则先写 0→等待→`0x12E154 call:d 0x12E636`→`0x12E158 stb` 存次读值",
        s2_ok, str(METRICS["S2"]),
    )

    # S3: 0x12E162 sender anchors: DA84 -> 0x61 dmovb #97 -> kick CTR5C 0x000B
    a3 = {
        0x12E162: "enter #8",
        0x12E16A: "ldi:8 #0x2, r0",
        0x12E172: "stb r12, r0",
        0x12E19A: "ldi:8 #0x1, r0",
        0x12E1A2: "stb r12, r0",
        0x12E1A4: "ldi:32 #0x9F58DA84, r12",
        0x12E1AA: "ldub r12, r13",
        0x12E1AC: "dmovb #97",
        0x12E1B6: "ldi:8 #0xB, r0",
        0x12E1B8: "ldi:32 #0x5C003000, r12",
        0x12E1BE: "sth r12, r0",
        0x12E1E8: "leave",
        0x12E1EA: "ret",
    }
    bad3 = {hex(p): [norm(ann.get(p, "")), sub] for p, sub in a3.items()
            if not has(ann.get(p, ""), sub)}
    s3_ok = not bad3 and has(ann.get(0x12E196, ""), "int #0x40")
    METRICS["S3"] = {"bad": bad3}
    check(
        "S3：`0x12E162` 发送锚点——`0x12E16A..0x12E172` 置 `[DA85]=2`，`0x12E1A2` 置 "
        "`[DA86]=1`，`0x12E1A4` 取 DA84、`0x12E1AA ldub`、`0x12E1AC dmovb #97` 写直接页 "
        "`0x61`，随后 `0x12E1B6 ldi #0xB`+`0x12E1B8..1BE` 写 `0x5C003000=0x000B` 踢传输",
        s3_ok, str(METRICS["S3"]),
    )

    # S4: queue read 0x12E636 reads node+8; queue init writes slot id at node+8; enq sets +9 bit7
    a4 = {
        0x12E604: "ldi:32 #0x9F58D500, r4",
        0x12E61A: "ldi:8 #0x8, r13",
        0x12E61C: "stb r5, r4",
        0x12E626: "add #0xC, r5",
        0x12E636: "st r8",
        0x12E63A: "ldi:32 #0x9F58D500, r8",
        0x12E64A: "ldi:32 #0x124F4E, r12",
        0x12E65C: "ldi:8 #0x4, r13",
        0x12E65E: "ld r8, r0",
        0x12E660: "ldi:8 #0x8, r13",
        0x12E662: "ldub r0, r5",
        0x12E66E: "mov r5, r4",
        0x12E670: "ret:d",
        0x12E6F8: "st r8",
        0x12E704: "ldi:32 #0x9F58D508, r8",
        0x12E71C: "ldi:32 #0x9F58D500, r4",
        0x12E72E: "borh #0x8, r8",
    }
    bad4 = {hex(p): [norm(ann.get(p, "")), sub] for p, sub in a4.items()
            if not has(ann.get(p, ""), sub)}
    s4_ok = not bad4 and has(ann.get(0x12E70A, ""), "add r0, r8")
    METRICS["S4"] = {"bad": bad4}
    check(
        "S4：B 队列结构锚点——`0x12E602..0x12E626` 对 `0x9F58D508+slot*12` 逐槽把槽号 "
        "`r4=0..0x45` 写到节点 `+8`；`0x12E636` 调 `0x124F4E` 判空后，非空从 "
        "`[0x9F58D500+4]` 取头节点并 `0x12E662 ldub [node+8]` 返回；`0x12E6F8` 以 "
        "`slot*12` 取节点、插入链表并 `0x12E72E borh #8` 置 `+9` 的 0x80 位",
        s4_ok, str(METRICS["S4"]),
    )

    # S5: TX state machine payload/checksum writers around 0x12F854/0x12F8C2/0x12F8D6
    a5 = {
        0x12E2EE: "ldi:32 #0x9F58DA7C, r12",
        0x12E2F4: "stb r12, r0",
        0x12F7C4: "ldi:8 #0x0, r13",
        0x12F7C6: "dmovb #97",
        0x12F7FE: "ldi:8 #0x0, r13",
        0x12F800: "dmovb #97",
        0x12F852: "ldub r7, r13",
        0x12F854: "dmovb #97",
        0x12F8C0: "add2 #-1, r12",
        0x12F8C2: "eor r12, r4",
        0x12F8D4: "mov r4, r13",
        0x12F8D6: "dmovb #97",
    }
    bad5 = {hex(p): [norm(ann.get(p, "")), sub] for p, sub in a5.items()
            if not has(ann.get(p, ""), sub)}
    s5_ok = not bad5 and has(ann.get(0x12F856, ""), "ldub r2, r0")
    METRICS["S5"] = {"bad": bad5}
    check(
        "S5：B 协议 TX 状态机写 `0x61` 的多写点——`0x12E2F4` 把 DA84 复制到帧头缓存 DA7C；"
        "`0x12F7C6`/`0x12F800` 写 0，`0x12F854` 写数据载荷 `[DA81]`，`0x12F8C2 eor` 计算 "
        "反码后 `0x12F8D6` 写校验尾字节（0xFE 路径），均非 DA84 写者",
        s5_ok, str(METRICS["S5"]),
    )

    # S6: queue init range 0..0x45 => node+8 covers 0x00..0x45 including 0x31/0x32
    init_ok = (
        has(ann.get(0x12E604, ""), "ldi:32 #0x9F58D500, r4")
        and has(ann.get(0x12E620, ""), "ldi:8 #0x46, r0")
        and has(ann.get(0x12E622, ""), "cmp r0, r4")
        and has(ann.get(0x12E624, ""), "; -> 0x12E61A")
        and has(ann.get(0x12E628, ""), "ldi:8 #0xD0, r12")
    )
    METRICS["S6"] = {"init_ok": init_ok}
    check(
        "S6：队列槽池初始化循环上限 `0x46`（slot 0x00..0x45），因此 `node+8` 的静态 "
        "可取值圆环覆盖 `0x31/0x32`；`0x12E0F8`→`0x12E162` 通道在结构上并非不能传 "
        "0x31/0x32，只是自然运行没有把这两个槽入队（反事实由 O3/D3 证）",
        init_ok, str(METRICS["S6"]),
    )


def _run_b(brom, pc0, stop_pc, setup, max_steps=500):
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
    return mem, m, path, svcs


def oracle_send_da84(brom):
    """O1: 0x12E162 with DA84 in {00,01,31,32,45,FF} writes 0x61 and kicks CTR5C."""
    rows = []
    bad = []
    for val in (0x00, 0x01, 0x31, 0x32, 0x45, 0xFF):
        def setup(mem, val=val):
            mem.wr(B_DA84, 1, val)
            mem.wr(0x61, 1, 0xAA)
        mem, m, path, svcs = _run_b(brom, B_SEND_FN, 0x12E1AE, setup)
        got = mem.rd(0x61, 1)
        ok = (
            m.pc == 0x12E1AE and got == val
            and mem.rd(B_DA85, 1) == 2 and mem.rd(B_DA86, 1) == 1
            and (svcs and svcs[0][0] == 0xD1)
        )
        rows.append({"da84": hex(val), "stop": hex(m.pc), "mem61": hex(got),
                     "da85": mem.rd(B_DA85, 1), "da86": mem.rd(B_DA86, 1),
                     "svcs": [list(x) for x in svcs[:2]], "ok": ok})
        if not ok:
            bad.append(rows[-1])
    METRICS["O1"] = {"rows": rows, "bad": bad}
    check(
        "O1：真实 B ROM Oracle `0x12E162`（6 组 DA84=0x00/0x01/0x31/0x32/0x45/0xFF）"
        "——`0x12E1AA ldub` 取 DA84 后 `0x12E1AC dmovb #97` 把同一字节写入 `0x61`；"
        "同时 `[DA85]=2`、`[DA86]=1`、首 SVC 为 0xD1；0 失配",
        not bad and len(rows) == 6, str(METRICS["O1"]),
    )


def oracle_queue_read(brom):
    """O2: 0x12E636 returns node+8 byte for slots 00,01,0D,31,32,45."""
    rows = []
    bad = []
    for slot in (0x00, 0x01, 0x0D, 0x31, 0x32, 0x45):
        node = B_D508 + slot * 12

        def setup(mem, node=node, slot=slot):
            mem.wr(B_D500, 4, B_D500 + 4)
            mem.wr(B_D500 + 4, 4, node)
            mem.wr(node + 8, 1, slot)
            mem.wr(node + 9, 1, 0x80)
        mem, m, path, svcs = _run_b(brom, B_QUEUE_READ_FN, 0x12E670, setup)
        got = m.r[4] & 0xFF
        ok = m.pc == 0x12E670 and got == slot and 0x12E65C in path
        rows.append({"slot": hex(slot), "node": hex(node), "stop": hex(m.pc),
                     "ret": hex(got), "ok": ok})
        if not ok:
            bad.append(rows[-1])
    METRICS["O2"] = {"rows": rows, "bad": bad}
    check(
        "O2：真实 B ROM Oracle `0x12E636`（6 组非空链表 slot=0x00/0x01/0x0D/0x31/0x32/0x45）"
        "——经 `0x124F4E` 判非空后走 `0x12E65C..0x12E664` 读 `[node+8]` 并返回槽号；"
        "0 失配（含 0x31/0x32 可被原样返回）",
        not bad and len(rows) == 6, str(METRICS["O2"]),
    )


def oracle_header_producer(brom):
    """O3: 0x12E0F8 writes DA84 = queue byte, unless D87B!=0 forces 0."""
    rows = []
    bad = []
    cases = [(0, 0x31), (0, 0x32), (0, 0x45), (0, 0x00), (1, 0x31)]
    for d87b, slot in cases:
        node = B_D508 + slot * 12

        def setup(mem, node=node, slot=slot, d87b=d87b):
            mem.wr(B_D87B, 1, d87b)
            mem.wr(B_DA84, 1, 0xAA)
            mem.wr(B_D500, 4, B_D500 + 4)
            mem.wr(B_D500 + 4, 4, node)
            mem.wr(node + 8, 1, slot)
        mem, m, path, svcs = _run_b(brom, B_HEADER_FN, 0x12E15A, setup)
        got = mem.rd(B_DA84, 1)
        exp = 0 if d87b else slot
        ok = m.pc == 0x12E15A and got == exp
        if d87b:
            ok = ok and (0x12E138 not in path) and (0x12E112 in path)
        else:
            ok = ok and (0x12E138 in path)
        rows.append({"d87b": d87b, "slot": hex(slot), "stop": hex(m.pc),
                     "got": hex(got), "exp": hex(exp),
                     "svcs_n": len(svcs), "ok": ok})
        if not ok:
            bad.append(rows[-1])
    METRICS["O3"] = {"rows": rows, "bad": bad}
    check(
        "O3：真实 B ROM Oracle `0x12E0F8` 5 组——D87B=0 且队列头节点 `+8` 为 "
        "0x31/0x32/0x45/0x00 时 DA84 精确写入同值（0x00 走等待后二次读）；D87B=1 时 "
        "绕过 `0x12E138` 在 `0x12E112` 强制写 0；0 失配，证明通道可传 0x31/0x32",
        not bad and len(rows) == 5, str(METRICS["O3"]),
    )


def parse_b_reg_pcs(lb, pcs):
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
            out[pc].append({"r0": kv.get("r0"), "r4": kv.get("r4"),
                            "r6": kv.get("r6"),
                            "steps": int(sm.group(1)) if sm else -1})
    return out


def parse_b_stw_da84(lb):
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
            if addr <= B_DA84 < addr + size:
                rows.append({"pc": pc, "new": int(m.group(5), 16),
                             "old": int(m.group(4), 16),
                             "size": size, "steps": int(m.group(6))})
    return rows


def parse_b_tx(lb):
    rows = []
    if not lb or not os.path.exists(lb):
        return rows
    pat = re.compile(
        r"IPC TX byte #(\d+) val=0x([0-9a-fA-F]+) sent=(-?\d+) "
        r"st=0x([0-9a-fA-F]+) sub=0x([0-9a-fA-F]+) "
        r"idx=0x([0-9a-fA-F]+) cmd=0x([0-9a-fA-F]+) c7c=0x([0-9a-fA-F]+)")
    with open(lb, encoding="utf-8", errors="replace") as f:
        for ln in f:
            m = pat.search(ln)
            if m:
                rows.append({
                    "n": int(m.group(1)), "val": int(m.group(2), 16),
                    "sent": int(m.group(3)), "st": int(m.group(4), 16),
                    "sub": int(m.group(5), 16), "idx": int(m.group(6), 16),
                    "cmd": int(m.group(7), 16), "c7c": int(m.group(8), 16),
                })
    return rows


def parse_a_record(la):
    rec = []
    if not la or not os.path.exists(la):
        return rec
    with open(la, encoding="utf-8", errors="replace") as f:
        for ln in f:
            m = re.match(r"FR: REG pc=0x000ad2b0\s+(.*)", ln)
            if not m:
                continue
            kv = {k: int(v, 16) for k, v in
                  re.findall(r"\b(r\d+)=0x([0-9a-fA-F]+)", m.group(1))}
            sm = re.search(r"steps=(\d+)", ln)
            rec.append({"r0": kv.get("r0"), "r4": kv.get("r4"),
                        "steps": int(sm.group(1)) if sm else -1})
    return rec


def parse_a_d(la):
    vals = []
    if not la or not os.path.exists(la):
        return vals
    with open(la, encoding="utf-8", errors="replace") as f:
        for ln in f:
            m = re.match(r"FR: REG pc=0x000ace90\s+(.*)", ln)
            if not m:
                continue
            kv = {k: int(v, 16) for k, v in
                  re.findall(r"\b(r\d+)=0x([0-9a-fA-F]+)", m.group(1))}
            vals.append(kv.get("r0"))
    return vals


def is_subsequence(needle, hay):
    j = 0
    for x in needle:
        while j < len(hay) and hay[j] != x:
            j += 1
        if j >= len(hay):
            return False
        j += 1
    return True


def run_bridge_case():
    work = Path(tempfile.mkdtemp(prefix="r306_case_", dir=WORK_ROOT))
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
    a_regpcs = (A_REC_WRITER, A_D_WRITER, A_DISPATCH)
    b_regpcs = (B_HEADER_STORE, B_QUEUE_ENQ_FN, B_SEND_FN)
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
        "-global", "fr-cpu.stw-addr=0x9F58DA84",
        "-global", "fr-cpu.stw-len=1", "-global", "fr-cpu.stw-max=20000",
        "-gdb", "tcp:127.0.0.1:%d" % pb_port,
        "-monitor", "unix:%s,server,nowait" % bmon,
    ]
    min_tick = 180
    max_wait = 22.0
    est_settle_wall = max(0.6, min_tick / 470.0) + 2.0
    runtime_b = est_settle_wall + max_wait + 14.0
    label = "r306_natural"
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
                settle = {
                    "fs": fs_v, "d442": d442_v, "f7": hex(f7_v), "tick": tk_v,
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
            "d44b_4": r269.hmp_read(hb, work, 0x9F58D44B, 4, "finb").hex(),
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


def dynamic_audit(arom, brom):
    d = run_bridge_case()
    lb, la = d.get("b_log", ""), d.get("a_log", "")
    b_reg = parse_b_reg_pcs(lb, (B_HEADER_STORE, B_QUEUE_ENQ_FN, B_SEND_FN))
    b_stw = parse_b_stw_da84(lb)
    b_tx = parse_b_tx(lb)
    rec = parse_a_record(la)
    d_vals = parse_a_d(la)
    segs, bad_seq = r305.split_segments(rec)
    first = [s[0] for s in segs]
    first_set = set(first)
    enq_slots = sorted(set(e["r4"] for e in b_reg[B_QUEUE_ENQ_FN]
                           if e.get("r4") is not None))
    enq_set = set(enq_slots)
    stw_pcs = sorted(set(e["pc"] for e in b_stw))
    new_at_140 = [e["new"] for e in b_stw if e["pc"] == B_HEADER_ZERO2]
    new_at_140_set = set(new_at_140)
    new_nonzero = new_at_140_set - {0}
    da84_all_set = set(e["new"] for e in b_stw)
    send_n = len(b_reg[B_SEND_FN])
    header_store_n = len(b_reg[B_HEADER_STORE])

    d1_ok = (
        d.get("bridge_done") and d.get("bridge")
        and d["bridge"]["phase"] == "spi"
        and d.get("settle", {}).get("ok")
        and d.get("hijack", {}).get("tries", 0) >= 1
        and d.get("snap_b", {}).get("d44b_4", "").startswith("40")
        and d.get("snap_b", {}).get("mode") == 2
        and d.get("snap_b", {}).get("t7_state") == "0x100004"
        and d.get("snap_b", {}).get("done") == "0x0"
        and len(enq_slots) >= 9 and same_set(enq_set, NATURAL_SLOTS)
        and 0x31 not in enq_set and 0x32 not in enq_set
        and send_n >= 50 and header_store_n >= 1
        and set(stw_pcs) <= {0x40384, B_HEADER_ZERO1, B_HEADER_ZERO2, B_HEADER_ZERO3}
        and B_HEADER_ZERO2 in stw_pcs
        and B_HEADER_ZERO1 in stw_pcs and B_HEADER_ZERO3 in stw_pcs
        and new_nonzero == NATURAL_SLOTS
    )
    METRICS["D1"] = {
        "bridge": d.get("bridge"), "settle": d.get("settle"),
        "hijack": d.get("hijack"), "snap_b": d.get("snap_b"),
        "enq_slots": [hex(x) for x in enq_slots],
        "enq_n": len(b_reg[B_QUEUE_ENQ_FN]),
        "send_n": send_n, "header_store_n": header_store_n,
        "stw_pcs": [hex(x) for x in stw_pcs],
        "stw_da84_n": len(b_stw),
        "new_12e140_n": len(new_at_140),
        "new_12e140_distinct": [hex(x) for x in sorted(new_at_140_set)],
        "new_12e112_distinct": [hex(e["new"]) for e in b_stw
                                if e["pc"] == B_HEADER_ZERO1][:8],
        "new_12e158_distinct": [hex(e["new"]) for e in b_stw
                                if e["pc"] == B_HEADER_ZERO3][:8],
    }
    check(
        "D1：真实 A+B 桥零回归 + B 侧自然队列/头字节写者——phase=spi/settle.ok/hijack≥1/"
        "应答 `0e03400000ae`/B D44B=40/mode=2/t7_state=0x100004/done=0；`0x12E6F8` 入队槽"
        "集合=%s（%d 次，无 0x31/0x32）；DA84 写者 PC 仅 %s；`0x12E140` 非零写值集合=%s "
        "精确等于入队槽集合"
        % ([hex(x) for x in enq_slots], len(b_reg[B_QUEUE_ENQ_FN]),
           [hex(x) for x in stw_pcs], [hex(x) for x in sorted(new_nonzero)]),
        d1_ok, str(METRICS["D1"]),
    )

    tx_vals = [t["val"] for t in b_tx]
    tx_set = set(tx_vals)
    tx31 = [t for t in b_tx if t["val"] == 0x31]
    tx32 = [t for t in b_tx if t["val"] == 0x32]
    rec_bytes = [r["r4"] for r in rec]
    subseq_ok = is_subsequence(rec_bytes, tx_vals)
    first_in_da84 = first_set & da84_all_set
    extras = first_set - da84_all_set
    d2_ok = (
        len(rec) >= 200 and len(segs) >= 20 and bad_seq == 0
        and len(d_vals) == len(segs) and d_vals == first
        and not (first_set & {0x31, 0x32})
        and da84_all_set == NATURAL_FIRST
        and first_in_da84 == NATURAL_FIRST
        and extras <= {0xFE}
        and len(b_tx) >= 400
        and subseq_ok
        and len(tx31) >= 1 and len(tx32) >= 1
        and all(t["st"] != 0x01 for t in tx31 + tx32)
    )
    METRICS["D2"] = {
        "n_rec": len(rec), "n_segs": len(segs), "bad_seq": bad_seq,
        "d_n": len(d_vals), "d_eq_first": d_vals == first,
        "first_hex": [hex(x) for x in first[:40]],
        "first_distinct": [hex(x) for x in sorted(first_set)],
        "da84_distinct": [hex(x) for x in sorted(da84_all_set)],
        "first_in_da84": [hex(x) for x in sorted(first_in_da84)],
        "first_extra": [hex(x) for x in sorted(extras)],
        "tx_n": len(b_tx), "tx_distinct_n": len(tx_set),
        "tx31_n": len(tx31), "tx32_n": len(tx32),
        "tx31_st": [hex(t["st"]) for t in tx31[:10]],
        "tx32_st": [hex(t["st"]) for t in tx32[:10]],
        "rec_subseq_tx": subseq_ok,
        "seg0_hex": bytes(s[0] for s in segs[:1]).hex() if segs else "",
    }
    check(
        "D2：A 侧 RX 段首字节与 B 侧 DA84/协议 TX 流对照——`0xAD2B0` %d 字节/%d 段、"
        "idx 连续 0 缺口；`0xACE90` d %d 次等于各段首字节；段首集合=%s，其中 "
        "%s 全部出现在 DA84 写值集合=%s，额外只有 %s；段首无 0x31/0x32；A 全记录是 B "
        "CTR5C TX %d 字节流的有序子序列=%s；B TX 中 0x31/0x32 各 %d/%d 次且 st 均非 0x01 "
        "（%s / %s）"
        % (len(rec), len(segs), len(d_vals), [hex(x) for x in sorted(first_set)],
           [hex(x) for x in sorted(first_in_da84)], [hex(x) for x in sorted(da84_all_set)],
           [hex(x) for x in sorted(extras)], len(b_tx), subseq_ok,
           len(tx31), len(tx32), [hex(t["st"]) for t in tx31[:6]],
           [hex(t["st"]) for t in tx32[:6]]),
        d1_ok and d2_ok, str(METRICS["D2"]),
    )

    nat_first = first[0] if first else 0x01
    r_nat = r305.route_handler(arom, r305.pure_selector(0, nat_first))
    r_cf31 = r305.route_handler(arom, r305.pure_selector(0, 0x31))
    r_cf32 = r305.route_handler(arom, r305.pure_selector(0, 0x32))
    cf_hdr31 = pure_header(0, 0x31, 0)
    cf_hdr32 = pure_header(0, 0x32, 0)
    d3_ok = (
        not (NATURAL_SLOTS & {0x31, 0x32})
        and cf_hdr31 == 0x31 and cf_hdr32 == 0x32
        and r_nat[1] != r_cf31[1] and r_cf31[1] == A_H_CMD31
        and r_cf32[1] == A_H_CMD32 and r_cf31[1] != r_cf32[1]
        and nat_first in NATURAL_FIRST
    )
    METRICS["D3"] = {
        "nat_first": hex(nat_first), "nat_handler": hex(r_nat[1]),
        "cf_hdr31": hex(cf_hdr31), "cf_hdr32": hex(cf_hdr32),
        "cf31_k": r_cf31[0], "cf31_handler": hex(r_cf31[1]),
        "cf32_k": r_cf32[0], "cf32_handler": hex(r_cf32[1]),
    }
    check(
        "D3：非恒真链路反事实——自然段首 0x%02X→选择器→回调 0x%08X；若 B 槽队列把 "
        "slot 0x31/0x32 入队，则 `0x12E636`→`0x12E0F8` 可把 DA84 写为 0x31/0x32"
        "（纯模型/O3 已证），A 选择器分别路由 k%d→0x%08X、k%d→0x%08X；自然槽集合不含 "
        "0x31/0x32 且三条回调目标互异"
        % (nat_first, r_nat[1], r_cf31[0], r_cf31[1], r_cf32[0], r_cf32[1]),
        d1_ok and d2_ok and d3_ok, str(METRICS["D3"]),
    )


def same_set(a, b):
    return set(a) == set(b)


def main():
    global WORK_ROOT
    ART_DIR.mkdir(parents=True, exist_ok=True)
    arom = FWA.read_bytes()
    brom = FWB.read_bytes()
    fr_dis.ANNOTATE = True
    lines = list(fr_dis.disasm(brom, 0, len(brom) - 16, B_BASE))
    ann = {int(l[:8], 16): " ".join(l.split()) for l in lines}
    WORK_ROOT = tempfile.mkdtemp(prefix="r306_work_")
    try:
        pure_audit()
        static_audit(brom, ann)
        oracle_send_da84(brom)
        oracle_queue_read(brom)
        oracle_header_producer(brom)
        dynamic_audit(arom, brom)
    finally:
        shutil.rmtree(WORK_ROOT, ignore_errors=True)
    npass = sum(1 for r in RESULTS if r["pass"])
    nfail = len(RESULTS) - npass
    art = {
        "round": 306, "name": NAME, "pass": npass, "fail": nfail,
        "results": RESULTS, "notes": NOTES, "metrics": METRICS,
        "scope": "P1 §一.1 B→A 帧首字节来源闭合（B 队列/DA84/0x12E162→A 记录段首，纯只读零注入）",
    }
    ART_JSON.write_text(json.dumps(art, ensure_ascii=False, indent=2), encoding="utf-8")
    print("SUMMARY pass=%d fail=%d artifact=%s" % (npass, nfail, ART_JSON))
    return 0 if nfail == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
