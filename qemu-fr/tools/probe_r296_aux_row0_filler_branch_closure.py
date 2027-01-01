#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r296_aux_row0_filler_branch_closure.py — Round 296（P1 §一.3）

闭合 R39 报告遗留项 3：B 段辅助 DMA 行表填充函数并非 R39 截断到的
`0x1A3C6A..0x1A3CA2`，真实函数为 `0x1A3C6C..0x1A3CBA`，按三个守卫分支
分别写 `(0x30,0x20)` / `(0xC5,0xC4)` / `(0xCA,0xC8)`，并在第三分支把
`u16[row+0x28]=1`。本轮同时闭合唯一调用点（`0x1A2218`，位于 `0x1A1E80`
大行处理函数内）、参数传递（调用延迟槽 `0x1A2220 mov r9,r4`）、行号公式
`0x8400+r4*0x50` 与自然 QEMU 下实际执行路径/时序（仅 row 0 快速分支）。
纯只读取证：零 C/H 改动、零新增环境变量、零 RAM/flag/IRQ/帧注入。
动态采用默认 B-only 对照 + 既有默认关 CF 器件模型组合
（`D300_CF=1`、`D300_CF_CIS22=1`、空白 FAT32、`D300_TIMER_TICK=1`），
不把该模型组合表述为无模型默认自然打通。
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(REPO / "emu"))

import fr_dis  # noqa: E402
import fr_emu  # noqa: E402
from fr_emu import TABLE  # noqa: E402
import probe_r269_cmd0d_live_ab_bridge_handoff as r269  # noqa: E402
import probe_natural_fat32 as pnf  # noqa: E402

QEMU = os.environ.get("QEMU", str(Path.home() / "qemu" / "build-fr" / "qemu-system-fr"))
FWA = str(REPO / "data" / "A3000111.bin")
FWB = str(REPO / "data" / "B3000111.bin")
B_BASE = 0x40000

ROW_BASE = 0x8400
ROW_STRIDE = 0x50

FUNC_START = 0x1A3C6C
FUNC_RETD = 0x1A3CB6
FUNC_DELAY = 0x1A3CB8
CALLER_ENTRY = 0x1A1E80
CALLSITE = 0x1A2218
CALL_INSN = 0x1A221E
CALL_DELAY = 0x1A2220
BOOT_PC = 0x40384

# Function internal anchor PCs.
BYTE41_LOAD = 0x1A3C7C
STATE_LOAD = 0x1A3C84
BR_BYTE41 = 0x1A3C80
BR_STATE = 0x1A3C88
FAST_S1 = 0x1A3C8E
FAST_S2 = 0x1A3C96
C5_S1 = 0x1A3C9A
C5_S2 = 0x1A3CA2
CA_S1 = 0x1A3CA8
CA_S2 = 0x1A3CAE
STATE_SET = 0x1A3CB4
FAST_BRA = 0x1A3C94
C5_BRA = 0x1A3CA0
BR_FAST_TGT = 0x1A3CB6
BR_C5_TGT = 0x1A3CB6
BR_CA_TGT = 0x1A3CA4
BR_STATE_TGT = 0x1A3C98

NATURAL_ENV = {
    "D300_DISPATCH": "1",
    "D300_EXPEED_PORTS": "1",
    "D300_SER50_IRQ": "1",
    "D300_DUAL60_DEV": "1",
    "D300_DUAL60_STATUS": "0x8C",
}

REG_RE = re.compile(r"FR: REG pc=0x([0-9a-fA-F]+) ps=0x([0-9a-fA-F]+)(.*?)第\s*(\d+)\s*次\s*steps=(\d+)")
REG_ITEM_RE = re.compile(r"r(\d+)=0x([0-9a-fA-F]+)")
STW_RE = re.compile(
    r"FR-STW: pc=0x([0-9a-fA-F]+) addr=0x([0-9a-fA-F]+) size=(\d+) "
    r"old=0x([0-9a-fA-F]+) new=0x([0-9a-fA-F]+) steps=(\d+)"
)

RESULTS = []
METRICS = {}


def check(name, cond, detail=""):
    ok = bool(cond)
    RESULTS.append({"name": name, "pass": ok, "detail": str(detail)})
    print(("PASS " if ok else "FAIL ") + name + ((" | " + str(detail)) if detail else ""), flush=True)
    return ok


def decode(data, pc):
    txt = fr_dis.disasm_addr(data, pc, pc + 8, B_BASE)
    line = txt[0] if txt else ""
    parts = line.split(None, 2)
    insn = " ".join(parts[2].split()) if len(parts) == 3 else ""
    return insn.split(";")[0].strip()


def br_target(pc, disp):
    return (pc + 2 + disp) & 0xFFFFFFFF


def pure_branch(b41, state):
    """Filler branch model: returns (kind, byte25, byte26, set_state)."""
    if b41 != 0:
        return ("ca_c8", 0xCA, 0xC8, True)
    if state != 1:
        return ("c5_c4", 0xC5, 0xC4, False)
    return ("fast_30_20", 0x30, 0x20, False)


def row_base(row):
    return (ROW_BASE + row * ROW_STRIDE) & 0xFFFFFFFF


def pure_audit():
    cases = 0
    kinds = {"fast_30_20": 0, "c5_c4": 0, "ca_c8": 0}
    bad = []
    for b41 in (0, 1, 2, 0x41, 0x80, 0xFF):
        for state in (0, 1, 2, 0x1234, 0xFFFF):
            cases += 1
            kind, b25, b26, set_state = pure_branch(b41, state)
            kinds[kind] += 1
            if kind == "ca_c8":
                exp = (True, 0xCA, 0xC8, True)
            elif kind == "c5_c4":
                exp = (False, 0xC5, 0xC4, False)
            else:
                exp = (False, 0x30, 0x20, False)
            if (b41 != 0, b25, b26, set_state) != exp:
                bad.append((b41, state, kind, b25, b26, set_state))
    rows = [row_base(i) for i in range(16)]
    row_ok = (
        rows[0] == 0x8400 and rows[1] == 0x8450
        and all(rows[i + 1] - rows[i] == 0x50 for i in range(15))
        and len(set(rows)) == 16
    )
    ok = (not bad and cases == 30
          and kinds == {"fast_30_20": 1, "c5_c4": 4, "ca_c8": 25}
          and row_ok)
    METRICS["P1"] = {"cases": cases, "kinds": kinds, "bad": bad[:4],
                     "row0": hex(rows[0]), "row1": hex(rows[1])}
    check(
        "P1：填充分支纯函数 30 组输入非恒真——`byte[row+0x41]!=0` 25 组走 `(0xCA,0xC8,setstate)`，"
        "`=0` 且 `u16[row+0x28]!=1` 4 组走 `(0xC5,0xC4)`，`byte==0 && u16==1` 恰 1 组走 "
        "`(0x30,0x20)`；行公式 `row=0x8400+r*0x50` 16 行步长 0x50 且 row0=0x8400/row1=0x8450",
        ok, "cases=%d kinds=%s row_ok=%s bad=%s" % (cases, kinds, row_ok, bad[:3]),
    )


def static_audit(brom):
    anchors = {
        0x1A3C6C: "ldi:8 #0x50, r0",
        0x1A3C6E: "mul r0, r4",
        0x1A3C70: "mov dr5, r0",
        0x1A3C72: "ldi:32 #0x8400, r4",
        0x1A3C78: "add r0, r4",
        0x1A3C7A: "ldi:8 #0x41, r13",
        0x1A3C7C: "ldub r4, r0",
        0x1A3C7E: "cmp #0x0, r0",
        0x1A3C80: "bne:d cc=3, *34",
        0x1A3C82: "ldi:8 #0x28, r13",
        0x1A3C84: "lduh r4, r0",
        0x1A3C86: "cmp #0x1, r0",
        0x1A3C88: "bne:d cc=3, *14",
        0x1A3C8A: "ldi:8 #0x25, r13",
        0x1A3C8C: "ldi:8 #0x30, r0",
        0x1A3C8E: "stb r4, r0",
        0x1A3C90: "ldi:8 #0x20, r0",
        0x1A3C92: "ldi:8 #0x26, r13",
        0x1A3C94: "bra:d cc=0, *32",
        0x1A3C96: "stb r4, r0",
        0x1A3C98: "ldi:8 #0xC5, r0",
        0x1A3C9A: "stb r4, r0",
        0x1A3C9C: "ldi:8 #0xC4, r0",
        0x1A3C9E: "ldi:8 #0x26, r13",
        0x1A3CA0: "bra:d cc=0, *20",
        0x1A3CA2: "stb r4, r0",
        0x1A3CA4: "ldi:8 #0x25, r13",
        0x1A3CA6: "ldi:8 #0xCA, r0",
        0x1A3CA8: "stb r4, r0",
        0x1A3CAA: "ldi:8 #0xC8, r0",
        0x1A3CAC: "ldi:8 #0x26, r13",
        0x1A3CAE: "stb r4, r0",
        0x1A3CB0: "ldi:8 #0x1, r0",
        0x1A3CB2: "ldi:8 #0x28, r13",
        0x1A3CB4: "sth r4, r0",
        0x1A3CB6: "ret:d",
        0x1A3CB8: "ldi:8 #0x0, r4",
    }
    bad_anchor = {hex(pc): [decode(brom, pc), exp] for pc, exp in anchors.items()
                  if decode(brom, pc) != exp}
    tgts = {
        "br_byte41": br_target(BR_BYTE41, 34),
        "br_state": br_target(BR_STATE, 14),
        "bra_fast": br_target(FAST_BRA, 32),
        "bra_c5": br_target(C5_BRA, 20),
    }
    s1_ok = (
        not bad_anchor
        and tgts["br_byte41"] == BR_CA_TGT
        and tgts["br_state"] == BR_STATE_TGT
        and tgts["bra_fast"] == BR_FAST_TGT
        and tgts["bra_c5"] == BR_C5_TGT
    )
    METRICS["S1"] = {"anchors": len(anchors), "bad_anchors": bad_anchor,
                     "targets": {k: hex(v) for k, v in tgts.items()}}
    check(
        "S1：R39 截断块订正——真实函数为 `0x1A3C6C..0x1A3CBA`（37 条锚点全匹配），"
        "含 4 条分支：`0x1A3C80 bne *34→0x1A3CA4`、`0x1A3C88 bne *14→0x1A3C98`、"
        "`0x1A3C94 bra *32→0x1A3CB6`、`0x1A3CA0 bra *20→0x1A3CB6`；尾部还有 R39 "
        "未列出的 `0x1A3CA4..0x1A3CB4` 第三分支与 `sth u16[row+0x28]=1`",
        s1_ok, "bad=%s targets=%s" % (bad_anchor, tgts),
    )

    stores = {
        "fast_30_20": (FAST_S1, FAST_S2, 0x30, 0x20, False),
        "c5_c4": (C5_S1, C5_S2, 0xC5, 0xC4, False),
        "ca_c8": (CA_S1, CA_S2, 0xCA, 0xC8, True),
    }
    exp_store_ins = {
        FAST_S1: "stb r4, r0", FAST_S2: "stb r4, r0",
        C5_S1: "stb r4, r0", C5_S2: "stb r4, r0",
        CA_S1: "stb r4, r0", CA_S2: "stb r4, r0",
        STATE_SET: "sth r4, r0",
    }
    got_store = {}
    store_bad = []
    for tag, (p1, p2, v1, v2, setst) in stores.items():
        i1 = decode(brom, p1)
        i2 = decode(brom, p2)
        if i1 != exp_store_ins[p1] or i2 != exp_store_ins[p2]:
            store_bad.append((tag, i1, i2))
        v1_pc = p1 - 2 if tag != "c5_c4" else p1 - 2
        v2 = None
        if tag == "fast_30_20":
            v1_txt = decode(brom, 0x1A3C8C)
            v2_txt = decode(brom, 0x1A3C90)
        elif tag == "c5_c4":
            v1_txt = decode(brom, 0x1A3C98)
            v2_txt = decode(brom, 0x1A3C9C)
        else:
            v1_txt = decode(brom, 0x1A3CA6)
            v2_txt = decode(brom, 0x1A3CAA)
        got_store[tag] = {
            "p1": hex(p1), "i1": i1, "v1_insn": v1_txt,
            "p2": hex(p2), "i2": i2, "v2_insn": v2_txt,
            "state_set_at": hex(STATE_SET) if setst else None,
        }
    state_ok = (
        decode(brom, 0x1A3CB0) == "ldi:8 #0x1, r0"
        and decode(brom, 0x1A3CB2) == "ldi:8 #0x28, r13"
        and decode(brom, STATE_SET) == "sth r4, r0"
    )
    s2_ok = (
        not store_bad and state_ok
        and got_store["fast_30_20"]["v1_insn"] == "ldi:8 #0x30, r0"
        and got_store["fast_30_20"]["v2_insn"] == "ldi:8 #0x20, r0"
        and got_store["c5_c4"]["v1_insn"] == "ldi:8 #0xC5, r0"
        and got_store["c5_c4"]["v2_insn"] == "ldi:8 #0xC4, r0"
        and got_store["ca_c8"]["v1_insn"] == "ldi:8 #0xCA, r0"
        and got_store["ca_c8"]["v2_insn"] == "ldi:8 #0xC8, r0"
    )
    METRICS["S2"] = {"stores": got_store, "bad": store_bad, "state_ok": state_ok}
    check(
        "S2：三分支写入矩阵静态闭合——快速 `(0x30,0x20)`@`0x1A3C8E/0x1A3C96`（后者为 "
        "`0x1A3C94 bra:d` 延迟槽）、state!=1 `(0xC5,0xC4)`@`0x1A3C9A/0x1A3CA2`（后者为 "
        "`0x1A3CA0 bra:d` 延迟槽）、byte41!=0 `(0xCA,0xC8)`@`0x1A3CA8/0x1A3CAE` 并落 "
        "`u16[row+0x28]=1`@`0x1A3CB4`；六条字节写均为 `stb`、状态写为 `sth`",
        s2_ok, "bad=%s state_ok=%s" % (store_bad, state_ok),
    )

    # Scan B ROM for immediate loads / direct calls to FUNC_START.
    ldi_hits = []
    call_hits = []
    for off in range(0, len(brom) - 6, 2):
        if brom[off] != 0x9F:
            continue
        d = TABLE.decode(brom, off)
        if d is None:
            continue
        mn, bs, v, size, _w = d
        pc = B_BASE + off
        if mn == "ldi:32" and v.get("i32") == FUNC_START:
            ldi_hits.append(pc)
        if mn.startswith("call"):
            tgt = fr_dis.target_of(pc, v)
            if tgt == FUNC_START:
                call_hits.append(pc)
    caller_anchors = {
        0x1A21E8: "cmp #0x0, r10",
        0x1A21EA: "bne cc=3, *56",
        0x1A21F8: "mov r4, r10",
        0x1A21FA: "cmp #0x0, r10",
        0x1A21FC: "bne cc=3, *38",
        0x1A21FE: "ldi:8 #0x41, r13",
        0x1A2200: "ldub r8, r0",
        0x1A2202: "cmp #0x0, r0",
        0x1A2204: "bne cc=3, *14",
        0x1A2212: "mov r4, r10",
        0x1A2214: "cmp #0x0, r10",
        0x1A2216: "bne cc=3, *12",
        0x1A2218: "ldi:32 #0x1A3C6C, r12",
        0x1A221E: "call:d r12",
        0x1A2220: "mov r9, r4",
        0x1A2222: "mov r4, r10",
    }
    bad_caller = {hex(pc): [decode(brom, pc), exp] for pc, exp in caller_anchors.items()
                  if decode(brom, pc) != exp}
    seq_targets = {
        "bne_1A21EA": br_target(0x1A21EA, 56),
        "bne_1A21FC": br_target(0x1A21FC, 38),
        "bne_1A2204": br_target(0x1A2204, 14),
        "bne_1A2216": br_target(0x1A2216, 12),
    }
    s3_ok = (
        ldi_hits == [CALLSITE] and call_hits == []
        and not bad_caller
        and seq_targets == {
            "bne_1A21EA": 0x1A2224, "bne_1A21FC": 0x1A2224,
            "bne_1A2204": 0x1A2214, "bne_1A2216": 0x1A2224,
        }
    )
    METRICS["S3"] = {"ldi32_hits": [hex(x) for x in ldi_hits],
                     "direct_call_hits": [hex(x) for x in call_hits],
                     "bad_anchors": bad_caller,
                     "targets": {k: hex(v) for k, v in seq_targets.items()}}
    check(
        "S3：唯一调用点与参数传递闭合——全 B ROM 仅 `0x1A2218 ldi:32 #0x1A3C6C,r12` "
        "1 处引用、直接相对 call 0 处；调用位于 `0x1A1E80` 函数内，前有两道返回码门 "
        "`0x1A21E8/0x1A21FA/0x1A2214 cmp r10,#0`（非 0 均跳 `0x1A2224`）；调用延迟槽 "
        "`0x1A2220 mov r9,r4` 把 row 参数经 r9→r4 传入填充函数",
        s3_ok, "ldi=%s call=%s bad=%s tgts=%s" % (
            [hex(x) for x in ldi_hits], [hex(x) for x in call_hits],
            bad_caller, {k: hex(v) for k, v in seq_targets.items()}),
    )


def oracle_audit(brom):
    mem = fr_emu.Mem()
    mem.mmio_end = 0
    mem.load_rom(B_BASE, brom)
    cases = []
    row = 0
    for state in (1,):
        for _ in range(4):
            cases.append((row, 0, state, "fast_30_20"))
            row += 1
    for state in (0, 2, 3, 0x7FFF, 0xFFFF, 0x1234):
        cases.append((row, 0, state, "c5_c4"))
        row += 1
    for b41, state in ((1, 0), (2, 1), (0x41, 0x1234), (0x80, 0xFFFF), (0xFF, 2), (0x10, 1)):
        cases.append((row, b41, state, "ca_c8"))
        row += 1

    bad = []
    counts = {"fast_30_20": 0, "c5_c4": 0, "ca_c8": 0}
    for r, b41, state, exp_kind in cases:
        base = row_base(r)
        mem.wr(base + 0x41, 1, b41)
        mem.wr(base + 0x28, 2, state)
        mem.wr(base + 0x25, 1, 0xAA)
        mem.wr(base + 0x26, 1, 0xBB)
        mem.wr(base + 0x24, 1, 0x5A)
        mem.wr(base + 0x27, 1, 0xA5)
        before_writes = len(mem.all_writes)
        m = fr_emu.Fr(mem, fr_emu.TABLE)
        m.pc = FUNC_START
        m.r[4] = r
        path = []
        for _ in range(120):
            path.append(m.pc)
            if m.pc == FUNC_RETD:
                break
            m.step()
        kind, e25, e26, setst = pure_branch(b41, state)
        exp_state = 1 if setst else (state & 0xFFFF)
        got = {
            "b25": mem.rd(base + 0x25, 1),
            "b26": mem.rd(base + 0x26, 1),
            "state": mem.rd(base + 0x28, 2),
            "b24": mem.rd(base + 0x24, 1),
            "b27": mem.rd(base + 0x27, 1),
        }
        writes = mem.all_writes[before_writes:]
        expected_writes = [
            (base + 0x25, 1, e25),
            (base + 0x26, 1, e26),
        ]
        if setst:
            expected_writes.append((base + 0x28, 2, 1))
        got_writes = [(a, n, v) for (a, n, v, _pc) in writes]
        if (got["b25"] != e25 or got["b26"] != e26 or got["state"] != exp_state
                or got["b24"] != 0x5A or got["b27"] != 0xA5
                or kind != exp_kind or got_writes != expected_writes
                or m.pc != FUNC_RETD):
            bad.append({"row": r, "b41": b41, "state": state, "kind": kind,
                        "got": got, "writes": got_writes, "pc": hex(m.pc)})
        else:
            counts[kind] += 1
    ok = (not bad and len(cases) == 16
          and counts == {"fast_30_20": 4, "c5_c4": 6, "ca_c8": 6})
    METRICS["O1"] = {"cases": len(cases), "counts": counts, "bad": bad[:4]}
    check(
        "O1：真实 B ROM 零桩 Oracle（`0x1A3C6C..0x1A3CB6`）16 组跨 3 分支 × 行号 0..15——"
        "快速 4 组写 `(0x30,0x20)` 不动 state、state!=1 6 组写 `(0xC5,0xC4)` 不动 state、"
        "byte41!=0 6 组写 `(0xCA,0xC8)` 且 `sth u16[row+0x28]=1`；全部写位于行内偏移 "
        "0x25/0x26(+0x28)，邻字节 0x24/0x27 保持哨兵，0 失配",
        ok, "cases=%d counts=%s bad=%s" % (len(cases), counts, bad[:3]),
    )


def open_hmp(path, tries=80):
    last = None
    for _ in range(tries):
        if os.path.exists(path):
            try:
                return r269.Hmp(path)
            except (ConnectionRefusedError, FileNotFoundError) as exc:
                last = exc
        time.sleep(0.05)
    if last is not None:
        raise last
    raise RuntimeError("monitor socket not ready: " + path)


def parse_log(lines):
    regs, stws = [], []
    for line in lines:
        m = REG_RE.search(line)
        if m:
            regs.append({
                "pc": int(m.group(1), 16),
                "ps": int(m.group(2), 16),
                "regs": {int(k): int(v, 16) for k, v in REG_ITEM_RE.findall(m.group(3))},
                "nth": int(m.group(4)), "steps": int(m.group(5)),
            })
            continue
        m = STW_RE.search(line)
        if m:
            stws.append({"pc": int(m.group(1), 16), "addr": int(m.group(2), 16),
                         "size": int(m.group(3)), "old": int(m.group(4), 16),
                         "new": int(m.group(5), 16), "steps": int(m.group(6))})
    return regs, stws


def run_case(pcs, mon=False, runtime=8.0, env_overrides=None):
    td = tempfile.mkdtemp(prefix="r296_")
    log = os.path.join(td, "q.log")
    sock = os.path.join(td, "mon.sock")
    env = dict(os.environ)
    env.update(NATURAL_ENV)
    if env_overrides:
        env.update({k: str(v) for k, v in env_overrides.items()})
    args = [QEMU, "-M", "d300-b", "-bios", FWB, "-display", "none", "-serial", "none",
            "-D", log, "-d", "unimp", "-global", "fr-cpu.tick-every=10000"]
    for i, pc in enumerate(pcs):
        key = "fr-cpu.reglog-on-pc" + ("" if i == 0 else str(i + 1))
        args += ["-global", "%s=0x%X" % (key, pc)]
    args += ["-global", "fr-cpu.reglog-max=64",
             "-global", "fr-cpu.stw-addr=0x8420",
             "-global", "fr-cpu.stw-len=0x30",
             "-global", "fr-cpu.stw-max=400000"]
    if mon:
        args += ["-monitor", "unix:%s,server,nowait" % sock]
    p = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         env=env, cwd=td)
    mem = None
    h = None
    try:
        if mon:
            h = open_hmp(sock)
        time.sleep(runtime)
        if mon:
            mem = r269.hmp_read(h, td, 0x8420, 0x100, "row0")
    finally:
        p.terminate()
        try:
            p.wait(timeout=8)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait(timeout=8)
        if h is not None:
            h.close()
        lines = []
        if os.path.exists(log):
            with open(log, encoding="utf-8", errors="replace") as f:
                lines = f.readlines()
        shutil.rmtree(td, ignore_errors=True)
    regs, stws = parse_log(lines)
    return {"regs": regs, "stws": stws, "mem": mem}


def group_by_pc(regs):
    out = {}
    for r in regs:
        out.setdefault(r["pc"], []).append(r)
    return out


def eff_writes(stws):
    return [r for r in stws if r["addr"] >= 0x8420 and r["addr"] < 0x8450
            and r["old"] != r["new"]]


def dynamic_audit():
    env_ready = os.path.exists(QEMU) and os.path.exists(FWB)
    if not env_ready:
        check("D：环境缺失", env_ready, "QEMU/FWB missing")
        return
    # D0: plain B-only baseline (no CF/CIS22 model) — expected not to reach aux row chain.
    d0 = run_case([BOOT_PC, CALLER_ENTRY, FUNC_START], mon=False, runtime=8.0)
    g0 = group_by_pc(d0["regs"])
    hits0 = {hex(pc): len(g0.get(pc, [])) for pc in (BOOT_PC, CALLER_ENTRY, FUNC_START)}
    w0 = [(hex(r["pc"]), hex(r["addr"]), r["old"], r["new"]) for r in d0["stws"]
          if r["pc"] in (FAST_S1, FAST_S2) or r["addr"] in (0x8425, 0x8426)]
    ok0 = (
        len(g0.get(BOOT_PC, [])) >= 1
        and len(g0.get(CALLER_ENTRY, [])) == 0
        and len(g0.get(FUNC_START, [])) == 0
        and not w0
    )
    METRICS["D0"] = {"hits": hits0, "fast_writes": w0[:8]}
    check(
        "D0：默认 B-only 基线 8 s（无 CF/CIS22 器件模型）——boot 正对照命中，"
        "`0x1A1E80` 与 `0x1A3C6C` 均 0 次，row0 0x8425/0x8426 无 0x30/0x20 写；"
        "证明后续正例命中依赖显式器件模型组合而非恒真监控",
        ok0, "hits=%s writes=%s" % (hits0, w0[:4]),
    )

    cf_td = tempfile.mkdtemp(prefix="r296_cf_")
    img = os.path.join(cf_td, "fat32.img")
    try:
        pnf.build_fat32_image(img, pnf.GEOM4)
        cf_env = {
            "D300_CF": "1", "D300_CF_IMG": img, "D300_CF_RW": "1",
            "D300_CF_CIS22": "1",
            "D300_TIMER_TICK": "1", "D300_TIMER_MS": "2", "D300_TIMER_MAX": "2000",
        }
        # A: boot positive control + caller entry + callsite.
        a = run_case([BOOT_PC, CALLER_ENTRY, CALLSITE], mon=False,
                     runtime=8.0, env_overrides=cf_env)
        ga = group_by_pc(a["regs"])
        wa = eff_writes(a["stws"])
        hits_a = {hex(pc): len(ga.get(pc, [])) for pc in (BOOT_PC, CALLER_ENTRY, CALLSITE)}
        steps_a = {hex(pc): [x["steps"] for x in ga.get(pc, [])]
                   for pc in (BOOT_PC, CALLER_ENTRY, CALLSITE)}
        w_a = [(hex(r["pc"]), hex(r["addr"]), r["old"], r["new"], r["steps"])
               for r in wa if r["pc"] in (FAST_S1, FAST_S2)]
        state_w = [(r["pc"], r["addr"], r["old"], r["new"], r["steps"]) for r in a["stws"]
                   if r["addr"] <= 0x8428 < r["addr"] + r["size"] and r["old"] != r["new"]]
        ok_a = (
            len(ga.get(BOOT_PC, [])) >= 1
            and len(ga.get(CALLER_ENTRY, [])) == 1
            and len(ga.get(CALLSITE, [])) == 1
            and ga[CALLER_ENTRY][0]["steps"] < ga[CALLSITE][0]["steps"]
            and any(r["pc"] == FAST_S1 and r["addr"] == 0x8425 and r["new"] == 0x30
                    and r["old"] == 0 for r in wa)
            and any(r["pc"] == FAST_S2 and r["addr"] == 0x8426 and r["new"] == 0x20
                    and r["old"] == 0 for r in wa)
            and any(r["addr"] == 0x8428 and r["size"] == 2 and r["new"] == 1
                    for r in a["stws"])
        )
        METRICS["D1"] = {"hits": hits_a, "steps": steps_a, "fast_writes": w_a,
                         "state_write": state_w, "stw_eff_n": len(wa)}
        check(
            "D1：既有 CF 器件模型组合（`D300_CF=1`+`D300_CF_CIS22=1`+空白 FAT32+"
            "`D300_TIMER_TICK=1`，零 RAM/flag/IRQ/帧注入）8 s——boot 正对照命中，"
            "`0x1A1E80` 入口 1 次且早于唯一 `0x1A2218` 调用点；同组 `stw` 实测 "
            "u16[0x8428] 自然置 1 及 `PC=0x1A3C8E addr=0x8425 0→0x30`、"
            "`PC=0x1A3C96 addr=0x8426 0→0x20`",
            ok_a, "hits=%s steps=%s writes=%s state=%s" % (
                hits_a, steps_a, w_a,
                [(hex(x[0]), hex(x[1]), x[2], x[3], x[4]) for x in state_w]),
        )

        # B: filler entry + both fast stores.
        b = run_case([FUNC_START, FAST_S1, FAST_S2], mon=False,
                     runtime=8.0, env_overrides=cf_env)
        gb = group_by_pc(b["regs"])
        wb = eff_writes(b["stws"])
        hits_b = {hex(pc): len(gb.get(pc, [])) for pc in (FUNC_START, FAST_S1, FAST_S2)}
        steps_b = {hex(pc): [x["steps"] for x in gb.get(pc, [])]
                   for pc in (FUNC_START, FAST_S1, FAST_S2)}
        arg_b = gb.get(FUNC_START, [{}])[0].get("regs", {}).get(4)
        w_b = [(hex(r["pc"]), hex(r["addr"]), r["old"], r["new"], r["steps"])
               for r in wb if r["pc"] in (FAST_S1, FAST_S2)]
        ok_b = (
            len(gb.get(FUNC_START, [])) == 1
            and len(gb.get(FAST_S1, [])) == 1
            and arg_b == 0
            and gb[FUNC_START][0]["steps"] < gb[FAST_S1][0]["steps"]
            and any(r["pc"] == FAST_S1 and r["addr"] == 0x8425 and r["new"] == 0x30 for r in wb)
            and any(r["pc"] == FAST_S2 and r["addr"] == 0x8426 and r["new"] == 0x20 for r in wb)
            and any(r["pc"] == FAST_S1 for r in wb)
            and any(r["pc"] == FAST_S2 for r in wb)
            and min(r["steps"] for r in wb if r["pc"] == FAST_S1)
            < min(r["steps"] for r in wb if r["pc"] == FAST_S2)
            and not any(r["pc"] in (C5_S1, C5_S2, CA_S1, CA_S2, STATE_SET) for r in wb)
        )
        METRICS["D2"] = {"hits": hits_b, "steps": steps_b, "r4": arg_b,
                         "fast_writes": w_b}
        check(
            "D2：填充函数实际走快速分支——`0x1A3C6C` 入口 1 次且入口参数 `r4=0`（row 0），"
            "`0x1A3C8E` 命中 1 次且早于入口延迟槽写；`stw` 依序记录 "
            "`PC=0x1A3C8E addr=0x8425 new=0x30`→`PC=0x1A3C96 addr=0x8426 new=0x20`"
            "（`0x1A3C96` 为 `0x1A3C94 bra:d` 延迟槽，reglog 不单独命中但 stw 实证执行）；"
            "C5/CA 写点与 state 写点 `0x1A3C9A/0x1A3CA2/0x1A3CA8/0x1A3CAE/0x1A3CB4` 0 次",
            ok_b, "hits=%s steps=%s r4=%s writes=%s" % (hits_b, steps_b, arg_b, w_b),
        )

        # C: state guard load + negative branches + final memory.
        c = run_case([STATE_LOAD, BR_STATE_TGT, BR_CA_TGT], mon=True,
                     runtime=8.0, env_overrides=cf_env)
        gc = group_by_pc(c["regs"])
        wc = eff_writes(c["stws"])
        hits_c = {hex(pc): len(gc.get(pc, [])) for pc in (STATE_LOAD, BR_STATE_TGT, BR_CA_TGT)}
        mem = c["mem"]
        if mem is not None:
            m25, m26 = mem[0x05], mem[0x06]
            state0 = (mem[0x08] << 8) | mem[0x09]
            b41 = mem[0x21]
            b23 = mem[0x03]
            r1_25, r1_26 = mem[0x55], mem[0x56]
        else:
            m25 = m26 = state0 = b41 = b23 = r1_25 = r1_26 = -1
        bad_w = [hex(r["pc"]) for r in wc
                 if r["pc"] in (C5_S1, C5_S2, CA_S1, CA_S2, STATE_SET)]
        ok_c = (
            len(gc.get(STATE_LOAD, [])) == 1
            and len(gc.get(BR_STATE_TGT, [])) == 0
            and len(gc.get(BR_CA_TGT, [])) == 0
            and not bad_w
            and mem is not None
            and m25 == 0x30 and m26 == 0x20 and state0 == 1
            and b41 == 0 and b23 == 0x98
            and r1_25 == 0 and r1_26 == 0
        )
        METRICS["D3"] = {
            "hits": hits_c,
            "row0": {"b23": hex(b23), "b25": hex(m25), "b26": hex(m26),
                     "u16_28": hex(state0), "b41": hex(b41)},
            "row1": {"b25": hex(r1_25), "b26": hex(r1_26)},
            "bad_branch_writes": bad_w,
            "eff_writes": len(wc),
        }
        check(
            "D3：守卫读点与终态闭环——`0x1A3C84 lduh row+0x28` 命中 1 次，负分支 "
            "`0x1A3C98`/`0x1A3CA4` 均 0 次，C5/CA/state 写点 0 次；HMP `pmemsave` 终态 "
            "row0 `[0x8423]=0x98、[0x8425]=0x30、[0x8426]=0x20、u16[0x8428]=1、"
            "[0x8441]=0`，row1 0x25/0x26 仍为 0（未触碰非 0 行）",
            ok_c, "hits=%s row0=%s row1=%s bad_w=%s mem=%s" % (
                hits_c, METRICS["D3"]["row0"], METRICS["D3"]["row1"], bad_w, mem is not None),
        )
    finally:
        shutil.rmtree(cf_td, ignore_errors=True)


def main():
    brom = Path(FWB).read_bytes() if os.path.exists(FWB) else b""
    if not brom:
        print("SKIP/ENV-MISSING firmware not found", flush=True)
        return 2
    pure_audit()
    static_audit(brom)
    oracle_audit(brom)
    dynamic_audit()
    art_dir = REPO / "results" / "analysis" / "artifacts" / "r296_aux_row0_filler_branch_closure"
    art_json = art_dir / "r296_aux_row0_filler_branch_closure.json"
    art_dir.mkdir(parents=True, exist_ok=True)
    out = {
        "round": 296,
        "known_issues": "§一.3 P1 (aux DMA row-table filler branch closure; R39 residual item 3)",
        "p1_status": "OPEN",
        "scope": "pure function + read-only B ROM decode + zero-stub real-ROM Oracle + B-only QEMU reglog/stw/HMP "
                 "(default baseline plus existing default-off CF/CIS22 + blank FAT32 + TIMER_TICK device combo); "
                 "no C/H change; no new env; no RAM/flag/IRQ/frame injection",
        "metrics": METRICS,
        "checks": RESULTS,
        "summary": {
            "pass": sum(1 for x in RESULTS if x["pass"]),
            "fail": sum(1 for x in RESULTS if not x["pass"]),
            "total": len(RESULTS),
        },
    }
    art_json.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("SUMMARY pass=%d fail=%d total=%d" % (
        out["summary"]["pass"], out["summary"]["fail"], out["summary"]["total"]), flush=True)
    return 0 if out["summary"]["fail"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
