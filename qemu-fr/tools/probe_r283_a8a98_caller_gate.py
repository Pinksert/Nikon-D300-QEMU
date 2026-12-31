#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r283_a8a98_caller_gate.py — Round 283（P1 §1）

承接 R282 下一步「`0xA8A98` 调用者/进入门（D1 0 命中）」：

1. 静态调用图：`0xA8A98` 无立即数引用、无直接分支目标，全 ROM 唯一控制转移
   调用点是 `0xA89EE` 内的 `0xA8A06 call op5=0, *144`（`0xA8A08+?` 目标
   `0xA8A06+2+144=0xA8A98`）。`0xA89EE` 自身仅由 `0xA6CC0/0xA6D9C` 两处
   `ldi #0xA89EE,r12` 后的 `call r12` 调用。
2. 调用门：`0xA8A02 btstl #0x1,r8` 测 `[0x4561D]` bit0（r8=`0x4561D`，
   `#0x1` 为 one-hot 掩码）；`0xA8A04 beq *4` 目标 `0xA8A0A`，bit0=0 时
   跳过 `0xA8A06 call` 与 `0xA8A08 bandl #0xE,r8`；bit0=1 时落入调用，
   返回后 `0xA8A08 bandl #0xE`（低半字节掩码 0b1110，高半字节保持）
   清 bit0、保留 bits1..7，即一次性边沿消费。随后 `0xA8A0A btstl #0x8,r8`
   测 `[0x4561D]` bit3。
3. 上游调用门 `[0x45627]`：18 处直接引用/18 处 def-use、12 个 `stb r12,r0`
   写站点；其中 10 个站点前驱 `ldi:8 #0x0,r0` 恒写 0，`0xA6DA8` 是从栈槽
   `-1` 恢复 `0xA6D80` 保存的原 `[0x45627]`（save/restore 恒等），仅
   `0xA7F3A` 从 `[0x4562C]` 拷贝。自然桥中该拷贝产生 `0x40→0x28→0x27`，
   但 `0xA7D12/0xA82E2` 入口在 `0xA7C16` 的另一分支：`0xA7C30..0xA7C3E`
   先读栈槽 `-1`（`0xA7C2E stb #-1,r4` 保存的 r4 低字节），非 0 时 `0xA7C3E
   jmp 0xA7D62` 跳过 `0xA7C40..0xA7D12`；自然 r4=0x41834 低字节 0x34 非 0，
   故 `0xA7D12` 仍 0 命中（修正 R281 仅归因于 `[0x45627]` 未命中四值门的说法）。
4. 零桩真实 ROM Oracle：调用门 256 组（bit0=0 到 `0xA8A0A`、bit0=1 到
   `0xA8A98`）；`0xA8A08..0xA8A0A` 256 组验证 `[0x4561D] &= 0x0E`；
   `0xA7F30..0xA7F3C` 256 组验证 `[0x45627]=[0x4562C]`；
   `0xA6DA2..0xA6DAA` 256 组验证栈槽恢复恒等。纯函数调用门 256 组带
   反事实（换门掩码/换清位掩码各改变 128 组），非恒真。
5. 两座真实 A+B 双进程桥只读观测（R274–R282 同配置，B tid7 纯函数跳板）：
   - D1：`0xA8A02` 命中、`0xA8A06/0xA8A08` 0 命中；`stw [0x4561D]` 全部行
     old/new bit0=0、PC 落在 42 个静态写站∪启动 `0x80518`，无
     `0xA8386/0xA83F8` 置位行。
   - D2：`0xA7C16/0xA7D64` 命中、`0xA7D12` 0 命中；`0xA7D64` 读到的
     `[0x45627]` 值含四值门值但走 `0xA7D62` 旁路；`stw [0x45627]` 行 PC
     落在 12 个静态写站∪启动 `0x80518`（含 `0xA7F3A` 产生
     `0x40→0x28→0x27` 的拷贝行），末态复现 R274–R282 桥契约。

边界：零 C/H 改动、零新增环境变量、零 RAM/flag/IRQ/协议帧注入；只读取证
不宣称自然双固件联动打通，P1 §1 仍 `[OPEN]`。
"""
from __future__ import annotations

import json
import os
import re
import sys
import tempfile
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(REPO / "emu"))

import probe_r281_4561d_bit0_writer_chain as r281  # noqa: E402

r277 = r281.r277
QEMU = r281.QEMU
FWA = r281.FWA
FWB = r281.FWB
A_BASE = r281.A_BASE

NAME = "r283_a8a98_caller_gate"
ART_DIR = REPO / "results" / "analysis" / "artifacts" / NAME
ART_JSON = ART_DIR / (NAME + ".json")

RESULTS: list = []
NOTES: list = []
METRICS: dict = {}
WORK_ROOT = ""

ENTRY_0xA89EE = 0xA89EE
CALLEE_0xA8A98 = 0xA8A98
CALL_SITE = 0xA8A06
GATE_PC = 0xA8A02
SKIP_PC = 0xA8A0A
CLEAR_PC = 0xA8A08
CALL_TARGET_OFFSET = 144
ENTRY_REFS = {0xA6CC0: 0xA6CC4, 0xA6D9C: 0xA6DA0}
GATE_BYTE = 0x4561D
GATE_BYTE_2 = 0x45627
SOURCE_2C = 0x4562C
GATE_VALUES = {0x22, 0x25, 0x27, 0x28}

EXPECT_45627_REFS_N = 18
EXPECT_45627_WRITERS = {
    0xA6AC6, 0xA6B88, 0xA6BFC, 0xA6C5E, 0xA6D66, 0xA6DA8,
    0xA7F3A, 0xA8A92, 0xA8B0C, 0xA8B98, 0xA8C2C, 0xA90D6,
}
EXPECT_45627_NOWRITE = {0xA6D78, 0xA7C1C, 0xA805C, 0xA846A, 0xA8DF6, 0xA94B8}
ZERO_WRITERS = {
    0xA6AC6: 0xA6AC0, 0xA6B88: 0xA6B82, 0xA6BFC: 0xA6BF6,
    0xA6C5E: 0xA6C58, 0xA6D66: 0xA6D60, 0xA8A92: 0xA8A90,
    0xA8B0C: 0xA8B06, 0xA8B98: 0xA8B92, 0xA8C2C: 0xA8C2A,
    0xA90D6: 0xA90D4,
}


def check(name, cond, detail=""):
    ok = bool(cond)
    RESULTS.append({"name": name, "pass": ok, "detail": str(detail)})
    print(("PASS " if ok else "FAIL ") + name + ((" | " + str(detail)) if detail else ""), flush=True)
    return ok


def has(imap, pc, *needles):
    line = " ".join(imap.get(pc, "").lower().split())
    return bool(line) and all(" ".join(n.lower().split()) in line for n in needles)


def scan_xfer_targets(imap, target):
    out = []
    pat = re.compile(r"(call|bra|beq|bne|blt|bge|ble|bgt)\b[^,]*,\s*\*(-?\d+)", re.I)
    for pc, line in sorted(imap.items()):
        m = pat.search(line)
        if not m:
            continue
        off = int(m.group(2))
        if pc + 2 + off == target:
            out.append((pc, line))
    return out


def model_caller(old, gate_mask=0x01, clear_mask=0xFE):
    called = 1 if (old & gate_mask) else 0
    if called:
        return called, old & clear_mask
    return called, old


def fr_mem():
    import fr_emu
    return fr_emu.Mem()


def oracle_gate(arom, old):
    import fr_emu
    mem = fr_mem()
    mem.load_rom(A_BASE, arom)
    mem.wr(GATE_BYTE, 1, old & 0xFF)
    m = fr_emu.Fr(mem, fr_emu.TABLE)
    m.pc = GATE_PC
    m.r[13] = 0
    m.r[15] = 0x60000
    m.r[8] = GATE_BYTE
    m.delay = None
    stops = (SKIP_PC, CALLEE_0xA8A98)
    steps = 0
    while steps < 16 and m.pc not in stops:
        m.step()
        steps += 1
    return {"pc": m.pc, "done": m.pc in stops, "steps": steps,
            "val": mem.rd(GATE_BYTE, 1)}


def oracle_slice(arom, pc, seed, regs, stop_pc, watch, max_steps=32):
    import fr_emu
    mem = fr_mem()
    mem.load_rom(A_BASE, arom)
    for a, v in seed.items():
        mem.wr(a, 1, v & 0xFF)
    m = fr_emu.Fr(mem, fr_emu.TABLE)
    m.pc = pc
    m.r[13] = 0
    m.r[15] = 0x60000
    m.delay = None
    for r, v in regs.items():
        m.r[r] = v
    steps = 0
    while steps < max_steps and m.pc != stop_pc:
        m.step()
        steps += 1
    return {"stop": m.pc, "done": m.pc == stop_pc, "steps": steps,
            "val": mem.rd(watch, 1)}


def static_and_oracle_audit(arom):
    imap = r281.ins_map_all(arom)
    refs_callee = r277.scan_immediate_refs(arom, CALLEE_0xA8A98)
    xfer_callee = scan_xfer_targets(imap, CALLEE_0xA8A98)
    refs_entry = r277.scan_immediate_refs(arom, ENTRY_0xA89EE)
    entry_pcs = {pc for pc, _ in refs_entry}
    xfer_entry = scan_xfer_targets(imap, ENTRY_0xA89EE)
    call_ok = (
        all(has(imap, callpc, "call r12") for callpc in ENTRY_REFS.values())
        and all(has(imap, ldi_pc, "ldi:20 #0xa89ee, r12")
                for ldi_pc in ENTRY_REFS)
    )
    s1 = (
        len(refs_callee) == 0 and len(xfer_callee) == 1
        and xfer_callee[0][0] == CALL_SITE
        and CALL_SITE + 2 + CALL_TARGET_OFFSET == CALLEE_0xA8A98
        and has(imap, CALL_SITE, "call op5=0, *144")
        and entry_pcs == set(ENTRY_REFS) and len(xfer_entry) == 0 and call_ok
    )
    check("S1：`0xA8A98` 无立即数引用、无直接分支目标，全 ROM 唯一控制转移调用点是 "
          "`0xA8A06 call op5=0, *144`（`0xA8A06+2+144=0xA8A98`）；`0xA89EE` 仅有 "
          "`0xA6CC0/0xA6D9C` 两处 `ldi #0xA89EE,r12`，紧随 `0xA6CC4/0xA6DA0 call r12`，"
          "无其它直接分支入口",
          s1, "callee_refs=%d callee_xfer=%s entry_refs=%s entry_xfer=%d" % (
              len(refs_callee), [(hex(p), t) for p, t in xfer_callee],
              sorted(hex(x) for x in entry_pcs), len(xfer_entry)))

    s2 = (
        has(imap, 0xA89F2, "ldi:20 #0x4561d, r8")
        and has(imap, GATE_PC, "btstl #0x1, r8")
        and has(imap, 0xA8A04, "beq cc=2, *4")
        and (0xA8A04 + 2 + 4 == SKIP_PC)
        and has(imap, CALL_SITE, "call op5=0, *144")
        and (CALL_SITE + 2 + CALL_TARGET_OFFSET == CALLEE_0xA8A98)
        and has(imap, CLEAR_PC, "bandl #0xe, r8")
        and has(imap, SKIP_PC, "btstl #0x8, r8")
    )
    check("S2：`0xA8A02 btstl #0x1,r8` 测 `[0x4561D]` bit0；`0xA8A04 beq *4` 目标 "
          "`0xA8A0A` 使 bit0=0 跳过 `0xA8A06 call` 与 `0xA8A08 bandl #0xE`；bit0=1 "
          "落入 `0xA8A98` 调用，返回后 `0xA8A08` 按低半字节掩码 `0b1110` 只清 "
          "`[0x4561D]` bit0、保留 bits1..7，随后 `0xA8A0A btstl #0x8,r8` 测 bit3",
          s2)

    refs2 = r277.scan_immediate_refs(arom, GATE_BYTE_2)
    defuse2 = r277.scan_ptr_defuse(imap, GATE_BYTE_2)
    sites2 = [(pc, text) for d in defuse2 for pc, text in d["writes"]]
    site_pcs2 = {pc for pc, _ in sites2}
    nowrite2 = {d["ref_pc"] for d in defuse2 if not d["writes"]}
    zero_ok = all(
        has(imap, ldi_pc, "ldi:8 #0x0, r0") and has(imap, st_pc, "stb r12, r0")
        for st_pc, ldi_pc in ZERO_WRITERS.items()
    )
    restore_ok = (
        has(imap, 0xA6D78, "ldi:20 #0x45627, r12")
        and has(imap, 0xA6D7C, "ldub r12, r0")
        and has(imap, 0xA6D80, "stb #-1, r0")
        and has(imap, 0xA6DA2, "ldub #-1, r0")
        and has(imap, 0xA6DA4, "ldi:20 #0x45627, r12")
        and has(imap, 0xA6DA8, "stb r12, r0")
    )
    copy_ok = (
        has(imap, 0xA7F30, "ldi:20 #0x4562c, r12")
        and has(imap, 0xA7F34, "ldub r12, r0")
        and has(imap, 0xA7F36, "ldi:20 #0x45627, r12")
        and has(imap, 0xA7F3A, "stb r12, r0")
    )
    s3 = (
        len(refs2) == EXPECT_45627_REFS_N
        and len(defuse2) == EXPECT_45627_REFS_N
        and len(sites2) == len(EXPECT_45627_WRITERS)
        and site_pcs2 == EXPECT_45627_WRITERS
        and nowrite2 == EXPECT_45627_NOWRITE
        and all(has(imap, pc, "stb r12, r0") for pc in site_pcs2)
        and zero_ok and restore_ok and copy_ok
    )
    check("S3：上游 `[0x45627]` 直接引用 18 处、def-use 18 处、写站点 12 个全部 "
          "`stb r12,r0`：10 站（`0xA6AC6/0xA6B88/0xA6BFC/0xA6C5E/0xA6D66/0xA8A92/"
          "0xA8B0C/0xA8B98/0xA8C2C/0xA90D6`）由前驱 `ldi:8 #0x0,r0` 恒写 0；"
          "`0xA6D78/0xA6D80` 把旧值存栈 `-1`、`0xA6DA2/0xA6DA8` 恒等恢复；"
          "`0xA7F30..0xA7F3A` 从 `[0x4562C]` 拷贝；6 处仅读无写",
          s3, "refs=%d sites=%d nowrite=%s zero_ok=%s restore=%s copy=%s" % (
              len(refs2), len(sites2),
              sorted(hex(x) for x in nowrite2), zero_ok, restore_ok, copy_ok))

    s4 = (
        has(imap, 0xA7C2E, "stb #-1, r4")
        and has(imap, 0xA7C30, "ldub #-1, r0")
        and has(imap, 0xA7C36, "cmp #0x0, r0")
        and has(imap, 0xA7C38, "beq cc=2, *6")
        and (0xA7C38 + 2 + 6 == 0xA7C40)
        and has(imap, 0xA7C3A, "ldi:20 #0xa7d62, r12")
        and has(imap, 0xA7C3E, "jmp r12")
        and has(imap, 0xA7C40, "bandh #0xe, r11")
        and has(imap, 0xA7C46, "ldub r8, r0")
        and has(imap, 0xA7C48, "ldi:8 #0x22, r1")
        and has(imap, 0xA7CF2, "ldub r8, r0")
        and has(imap, 0xA7D12, "bandh #0xe, r9")
        and has(imap, 0xA7D14, "call op5=0, *1484")
        and (0xA7D14 + 2 + 1484 == 0xA82E2)
        and has(imap, 0xA7D62, "ldub r8, r0")
        and has(imap, 0xA7D64, "ldi:8 #0xda, r1")
    )
    check("S4：`0xA7C16` 进入后 `0xA7C2E stb #-1,r4` 把 r4 低字节存栈，"
          "`0xA7C30 ldub #-1,r0` 读取后 `0xA7C38 beq *6→0xA7C40`；非 0 时 "
          "`0xA7C3A ldi #0xA7D62,r12` + `0xA7C3E jmp r12` 直接走旁路，跳过 "
          "`0xA7C46 ldub [0x45627]`、`0xA7C48..0xA7D10` 四值比较与 `0xA7D14 call 0xA82E2`；"
          "旁路 `0xA7D62` 同样读 `[0x45627]` 并进入另一套分派",
          s4)

    # O1: 调用门 256 初值
    bad_o1 = []
    for old in range(256):
        r = oracle_gate(arom, old)
        exp_called, exp_after = model_caller(old)
        exp_pc = CALLEE_0xA8A98 if exp_called else SKIP_PC
        if not r["done"] or r["pc"] != exp_pc:
            bad_o1.append((hex(old), hex(r["pc"]), hex(exp_pc)))
    check("O1：真实 ROM 入口门 `0xA8A02..0xA8A0A` 对 `[0x4561D]` 全部 256 初值："
          "bit0=0 经 `0xA8A04 beq` 直接到 `0xA8A0A`（不调用），bit0=1 落到 "
          "`0xA8A98` 调用入口；0 失配",
          len(bad_o1) == 0, "n=256 bad=%s" % bad_o1[:3])

    # O2: 清位片 0xA8A08..0xA8A0A
    bad_o2 = []
    for old in range(256):
        r = oracle_slice(arom, CLEAR_PC, {GATE_BYTE: old}, {8: GATE_BYTE},
                         SKIP_PC, GATE_BYTE)
        exp = old & 0xFE
        if not r["done"] or r["val"] != exp:
            bad_o2.append((hex(old), hex(r["val"]), hex(exp), hex(r["stop"])))
    check("O2：真实 ROM `0xA8A08 bandl #0xE,r8` 对 `[0x4561D]` 全部 256 初值："
          "按低半字节掩码 0b1110 只清 bit0、保留 bits1..7（`old & 0xFE`）；0 失配",
          len(bad_o2) == 0, "n=256 bad=%s" % bad_o2[:2])

    # O3: 拷贝片 0xA7F30..0xA7F3C
    bad_o3 = []
    for v in range(256):
        r = oracle_slice(arom, 0xA7F30, {SOURCE_2C: v, GATE_BYTE_2: 0xA5}, {},
                         0xA7F3C, GATE_BYTE_2)
        if not r["done"] or r["val"] != v:
            bad_o3.append((hex(v), hex(r["val"]), hex(r["stop"])))
    check("O3：真实 ROM `0xA7F30..0xA7F3A` 对 `[0x4562C]` 全部 256 初值："
          "原样拷贝到 `[0x45627]`；0 失配",
          len(bad_o3) == 0, "n=256 bad=%s" % bad_o3[:2])

    # O4: 栈槽恢复片 0xA6DA2..0xA6DAA（`ldub #-1`/`stb #-1` 以 r14 为帧基址）
    bad_o4 = []
    for v in range(256):
        r = oracle_slice(arom, 0xA6DA2, {0x5FFFF: v, GATE_BYTE_2: 0xA5}, {14: 0x60000},
                         0xA6DAA, GATE_BYTE_2)
        if not r["done"] or r["val"] != v:
            bad_o4.append((hex(v), hex(r["val"]), hex(r["stop"])))
    check("O4：真实 ROM `0xA6DA2..0xA6DA8` 对帧槽 `r14-1` 全部 256 初值："
          "`ldub #-1,r0` 后原样恢复 `[0x45627]`（save/restore 恒等）；0 失配",
          len(bad_o4) == 0, "n=256 bad=%s" % bad_o4[:2])

    # P1: 纯函数调用门 256 组 + 反事实
    p_ok = True
    for old in range(256):
        called, after = model_caller(old)
        p_ok &= (called == (1 if old & 1 else 0))
        p_ok &= (after == (old & 0xFE if called else old))
    cf_gate = sum(1 for old in range(256)
                  if model_caller(old, gate_mask=0x02) != model_caller(old, gate_mask=0x01))
    cf_clear = sum(1 for old in range(256)
                   if model_caller(old, clear_mask=0xFF) != model_caller(old, clear_mask=0xFE))
    check("P1：调用门纯函数遍历 `[0x4561D]` 256 初值：bit0=1 的 128 组调用并只清 bit0 "
          "为 `old & 0xFE`、bit0=0 的 128 组不调用且原样保留；反事实改门掩码为 bit1 "
          "改变 %d 组、改清位掩码为 0xFF 改变 %d 组，模型非恒真" % (cf_gate, cf_clear),
          p_ok and cf_gate == 128 and cf_clear == 128,
          "cf_gate=%d cf_clear=%d" % (cf_gate, cf_clear))

    METRICS["static"] = {
        "callee_refs_n": len(refs_callee),
        "callee_xfer": [hex(pc) for pc, _ in xfer_callee],
        "entry_refs": sorted(hex(x) for x in entry_pcs),
        "entry_calls": {hex(k): hex(v) for k, v in ENTRY_REFS.items()},
        "refs_45627_n": len(refs2), "writers_45627_n": len(sites2),
        "nowrite_45627": sorted(hex(x) for x in nowrite2),
        "zero_writers_n": len(ZERO_WRITERS),
        "oracle_o1_n": 256, "oracle_o1_bad": len(bad_o1),
        "oracle_o2_bad": len(bad_o2), "oracle_o3_bad": len(bad_o3),
        "oracle_o4_bad": len(bad_o4),
        "cf_gate": cf_gate, "cf_clear": cf_clear,
    }


def run_case(arom, tag, regpcs, stw_addr, stw_len, targets):
    global WORK_ROOT
    r277.WORK_ROOT = WORK_ROOT
    return r277.run_bridge_case(arom, "r283" + tag, regpcs, stw_addr, stw_len, targets)


def parse_counts(c):
    return {(int(pc, 16) if isinstance(pc, str) else pc): len(v)
            for pc, v in c["a_reg"].items()}


def bridge_summary_ok(c):
    return (
        r277.bridge_ok(c)
        and c["snap_b"].get("mode") == 2
        and c["snap_b"].get("t7_state") == "0x100004"
        and c["snap_b"].get("done") == "0x0"
        and c["snap_b"].get("d44b_4") == "40000040"
        and len(c["b_reg"].get("0x17b15a", [])) == 1
    )


def dynamic_audit(arom):
    imap = r281.ins_map_all(arom)
    writers1 = {pc for d in r277.scan_ptr_defuse(imap, GATE_BYTE)
                for pc, _ in d["writes"]}
    c1 = run_case(arom, "d1", (0xA8A02, CALL_SITE, CLEAR_PC),
                  GATE_BYTE, 1, (GATE_BYTE,))
    cnt1 = parse_counts(c1)
    rows1 = c1["a_stw"]
    allowed1 = writers1 | {0x80518}
    ok_d1 = (
        bridge_summary_ok(c1)
        and cnt1.get(0xA8A02, 0) >= 1
        and cnt1.get(CALL_SITE, 0) == 0
        and cnt1.get(CLEAR_PC, 0) == 0
        and bool(rows1)
        and all((r["old"] & 0x01) == 0 and (r["new"] & 0x01) == 0 for r in rows1)
        and all(r["pc"] in allowed1 for r in rows1)
        and not any(r["pc"] in (0xA8386, 0xA83F8) for r in rows1)
    )
    check("D1：真实 A+B 桥 D1 中 `0xA8A02` 命中 %d 次，但调用点 `0xA8A06` 与清位点 "
          "`0xA8A08` 均 0 命中（自然 `[0x4561D]` bit0=0 走 `beq→0xA8A0A` 跳过）；"
          "`stw [0x4561D]` 共 %d 行全部 old/new bit0=0、PC 落在 42 个静态写站∪"
          "启动 `0x80518`，无 `0xA8386/0xA83F8` 置位行；桥末态复现" % (
              cnt1.get(0xA8A02, 0), len(rows1)),
          ok_d1, "counts=%s rows=%d pcs=%s bridge=%s" % (
              {hex(k): v for k, v in cnt1.items()}, len(rows1),
              {hex(k): v for k, v in sorted(Counter(r["pc"] for r in rows1).items())},
              c1["bridge"]))

    writers2 = {pc for d in r277.scan_ptr_defuse(imap, GATE_BYTE_2)
                for pc, _ in d["writes"]}
    c2 = run_case(arom, "d2", (0xA7C16, 0xA7D64, 0xA7D12),
                  GATE_BYTE_2, 1, (GATE_BYTE_2,))
    cnt2 = parse_counts(c2)
    rows2 = c2["a_stw"]
    ev2 = c2["a_reg"].get("0xa7d64", [])
    r0vals = [ev["r0"] for ev in ev2 if "r0" in ev]
    allowed2 = writers2 | {0x80518}
    ok_d2 = (
        bridge_summary_ok(c2)
        and cnt2.get(0xA7C16, 0) >= 1
        and cnt2.get(0xA7D64, 0) == cnt2.get(0xA7C16, 0)
        and cnt2.get(0xA7D12, 0) == 0
        and bool(r0vals) and any(v in GATE_VALUES for v in r0vals)
        and bool(rows2)
        and all(r["pc"] in allowed2 for r in rows2)
        and any(r["pc"] == 0xA7F3A for r in rows2)
    )
    check("D2：真实 A+B 桥 D2 中 `0xA7C16/0xA7D64` 各命中 %d/%d 次、`0xA7D12` "
          "却 0 命中；`0xA7D64` 读到的 `[0x45627]` r0 值 %s 含四值门值，但自然 "
          "`0xA7C30..0xA7C3E` 因 r4 低字节 0x34≠0 已跳到 `0xA7D62` 旁路，"
          "不进入 `0xA7C40..0xA7D14` 的 `0xA82E2` 调用路径；`stw [0x45627]` 共 %d "
          "行 PC 落在 12 个静态写站∪启动 `0x80518`（含 `0xA7F3A` 的 0x40→0x28→0x27 拷贝行）；"
          "桥末态同 D1" % (
              cnt2.get(0xA7C16, 0), cnt2.get(0xA7D64, 0),
              sorted(hex(v) for v in set(r0vals)), len(rows2)),
          ok_d2, "counts=%s r0=%s rows=%d pcs=%s bridge=%s" % (
              {hex(k): v for k, v in cnt2.items()},
              [hex(v) for v in r0vals], len(rows2),
              {hex(k): v for k, v in sorted(Counter(r["pc"] for r in rows2).items())},
              c2["bridge"]))

    METRICS["dynamic"] = {
        "d1": {
            "counts": {hex(k): v for k, v in cnt1.items()}, "stw_n": len(rows1),
            "stw_pcs": {hex(k): v for k, v in sorted(Counter(r["pc"] for r in rows1).items())},
            "bridge": c1["bridge"], "snap_b": c1["snap_b"],
            "b_17b15a_n": len(c1["b_reg"].get("0x17b15a", [])),
        },
        "d2": {
            "counts": {hex(k): v for k, v in cnt2.items()},
            "r0_45627": sorted(set(r0vals)), "stw_n": len(rows2),
            "stw_pcs": {hex(k): v for k, v in sorted(Counter(r["pc"] for r in rows2).items())},
            "bridge": c2["bridge"], "snap_b": c2["snap_b"],
            "b_17b15a_n": len(c2["b_reg"].get("0x17b15a", [])),
        },
    }


def main():
    global WORK_ROOT
    for p in (QEMU, FWA, FWB):
        if not Path(p).exists():
            print("ENV MISSING:", p, flush=True)
            sys.exit(2)
    WORK_ROOT = tempfile.mkdtemp(prefix="r283_ab_")
    os.environ["TMPDIR"] = WORK_ROOT
    tempfile.tempdir = WORK_ROOT
    r277.WORK_ROOT = WORK_ROOT
    import fr_dis
    fr_dis.ANNOTATE = True
    arom = FWA.read_bytes()
    static_and_oracle_audit(arom)
    dynamic_audit(arom)
    ART_DIR.mkdir(parents=True, exist_ok=True)
    n_pass = sum(1 for r in RESULTS if r["pass"])
    n_fail = len(RESULTS) - n_pass
    artifact = {
        "round": 283, "pass": n_pass, "fail": n_fail, "results": RESULTS,
        "notes": NOTES[:80], "metrics": METRICS,
    }
    ART_JSON.write_text(json.dumps(artifact, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("SUMMARY pass=%d fail=%d artifact=%s" % (n_pass, n_fail, ART_JSON), flush=True)
    print("WORK_ROOT=%s" % WORK_ROOT, flush=True)
    return 0 if n_fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
