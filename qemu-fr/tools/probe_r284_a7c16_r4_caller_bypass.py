#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r284_a7c16_r4_caller_bypass.py — Round 284（P1 §1）

承接 R283 下一步「`0xA7C16` 入参 r4/调用者」：

1. `0xA7C16` 在 A ROM 全 ROM 仅 3 处立即数引用（`0xA6C08/0xA6C68/0xA6D72`
   各 `ldi:20 #0xA7C16,r12`，紧随 `0xA6C0C/0xA6C6C/0xA6D76 call r12`），
   无直接分支目标，无 32/24 位原始指针表项。
2. 三个调用点前均紧邻 `ldi #0xA7BBC,r12` + `call r12`
   （`0xA6C02/0xA6C06`、`0xA6C62/0xA6C66`、`0xA6D6C/0xA6D70`），
   中间无分支入口、无 r4 写者。`0xA7BBC` 入口 `0xA7BBC ldi:20 #0x41834,r4`，
   其后至 `0xA7C16` 无任何 r4 写者，函数以 `0xA7C12 ret:d` 返回，故三个
   `0xA7C16` 调用点到达时 r4 恒等于 `0x41834`。
3. `0xA7C16` 入口 `0xA7C2E stb #-1,r4` 把 r4 低字节存入帧槽，`0xA7C30
   ldub #-1,r0`/`0xA7C36 cmp #0x0,r0`/`0xA7C38 beq *6→0xA7C40` 仅在
   r4 低字节为 0 时进入 `0xA7C40..0xA7D60`；否则 `0xA7C3A ldi #0xA7D62,r12`
   + `0xA7C3E jmp r12` 直接旁路到 `0xA7D62`。自然 r4=`0x41834` 低字节
   `0x34`≠0，故 `0xA7C40..0xA7D60` 在固件调用路径上不可达。
4. `0xA7D12 bandh #0xE,r9` 与 `0xA7D14 call op5=0,*1484→0xA82E2` 位于该
   不可达区间；`0xA82E2` 全 ROM 唯一控制转移入口就是 `0xA7D14`（无立即数
   引用、无原始指针表项）。因此 `0xA82E2` 内 `[0x4561D]` bit0 的两个
   setter（`0xA8386/0xA83F8 borl #1`）在 firmware 直接调用图中没有可达路径，
   解释了 R283 D1 中 `[0x4561D]` bit0 恒 0 与 `0xA8A06` 0 命中。
5. 零桩真实 ROM Oracle：
   - `0xA7BBC` 对 `[0x45669]`（0..3）× `[0x3F81C]`（0..15）× `[0x3F7E3]`
     （6 个边界值）共 384 组返回后 r4 恒 `0x41834`。
   - `0xA7C2E..0xA7C3E` 对 r4 低字节 0..255 全部 256 组：仅 0 进
     `0xA7C40`，其余 255 组进 `0xA7D62`，0 失配。
   - 组合 Oracle：`0xA7BBC` 的 384 组输出 r4 送入 `0xA7C2E..0xA7C3E`
     全部走 `0xA7D62`；反事实 r4=`0x41800` 才走 `0xA7C40`。
6. 两座真实 A+B 双进程桥只读观测（R274–R283 同配置，B tid7 纯函数跳板）：
   - D1：`0xA7BBC` 3 次、`0xA7C16` 2 次且两次事件 r4 均为 `0x41834`，
     `0xA7D14` 0 次；`stw [0x41834]` 行 PC 仅启动 `0x80518` 与
     `0xA7BBC` 内 `0xA7C0E`，无 `0xA7C40..0xA7D60` 写行。
   - D2：`0xA7C16` 2 次、旁路 `0xA7D62` 2 次、`0xA7C40` 0 次，两次
     `0xA7C16` 事件 r4 均 `0x41834`；桥契约同 R283。

边界：零 C/H 改动、零新增环境变量、零 RAM/flag/IRQ/协议帧注入；只读取证，
不宣称自然双固件联动打通，P1 §1 仍 `[OPEN]`。
"""
from __future__ import annotations

import json
import os
import re
import struct
import sys
import tempfile
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(REPO / "emu"))

import probe_r281_4561d_bit0_writer_chain as r281  # noqa: E402
import probe_r277_40042_bit7_455d4_bit1_natural_chain as r277  # noqa: E402

QEMU = r281.QEMU
FWA = r281.FWA
FWB = r281.FWB
A_BASE = r281.A_BASE

NAME = "r284_a7c16_r4_caller_bypass"
ART_DIR = REPO / "results" / "analysis" / "artifacts" / NAME
ART_JSON = ART_DIR / (NAME + ".json")

RESULTS: list = []
NOTES: list = []
METRICS: dict = {}
WORK_ROOT = ""

TARGET_0xA7C16 = 0xA7C16
HELPER_0xA7BBC = 0xA7BBC
SITES = (0xA6C08, 0xA6C68, 0xA6D72)
SITE_CALLS = {0xA6C08: 0xA6C0C, 0xA6C68: 0xA6C6C, 0xA6D72: 0xA6D76}
SITE_HELPER_LDI = {0xA6C08: 0xA6C02, 0xA6C68: 0xA6C62, 0xA6D72: 0xA6D6C}
SITE_HELPER_CALL = {0xA6C08: 0xA6C06, 0xA6C68: 0xA6C66, 0xA6D72: 0xA6D70}
HELPER_R4 = 0x41834
GATE_STORE = 0xA7C2E
GATE_READ = 0xA7C30
GATE_CMP = 0xA7C36
GATE_BEQ = 0xA7C38
GATE_LDI_BYPASS = 0xA7C3A
GATE_JMP = 0xA7C3E
REGION_LO = 0xA7C40
REGION_HI = 0xA7D62
BYPASS_PC = 0xA7D62
CALL_0xA82E2 = 0xA7D14
CALLEE_0xA82E2 = 0xA82E2
CALL_OFFSET = 1484
SETTER_0xA8386 = 0xA8386
SETTER_0xA83F8 = 0xA83F8
WATCH_41834 = 0x41834
ALLOWED_STW_PC = {0x80518, 0xA7BD4, 0xA7BFA, 0xA7C0E}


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


def scan_raw_ptr(arom, value):
    b4 = struct.pack("<I", value)
    b3 = b4[:3]
    out4 = [A_BASE + i for i in range(len(arom) - 3) if arom[i:i + 4] == b4]
    out3 = [A_BASE + i for i in range(len(arom) - 2) if arom[i:i + 3] == b3]
    return out4, out3


def model_gate(low, cmp_val=0x00):
    return REGION_LO if (low & 0xFF) == cmp_val else BYPASS_PC


def oracle_7bbc(arom, mem, g, c, e):
    import fr_emu
    mem.wr(0x45669, 1, g & 0xFF)
    mem.wr(0x3F81C, 1, c & 0xFF)
    mem.wr(0x3F7E3, 1, e & 0xFF)
    mem.wr(WATCH_41834, 4, 0)
    m = fr_emu.Fr(mem, fr_emu.TABLE)
    m.pc = HELPER_0xA7BBC
    m.r[4] = 0xDEADBEEF
    m.r[5] = 0x11111111
    m.r[6] = 0
    m.r[7] = 0
    m.r[13] = 0
    m.r[15] = 0x60000
    m.dr[1] = 0x60000
    m.delay = None
    steps = 0
    while steps < 128 and m.pc != 0x60000:
        m.step()
        steps += 1
    return {"pc": m.pc, "r4": m.r[4], "steps": steps,
            "done": m.pc == 0x60000}


def oracle_gate(arom, mem, r4):
    import fr_emu
    mem.wr(0x5FFFF, 1, 0xA5)
    m = fr_emu.Fr(mem, fr_emu.TABLE)
    m.pc = GATE_STORE
    m.r[4] = r4 & 0xFFFFFFFF
    m.r[14] = 0x60000
    m.r[15] = 0x60000
    m.delay = None
    steps = 0
    while steps < 16 and m.pc not in (REGION_LO, BYPASS_PC):
        m.step()
        steps += 1
    return {"pc": m.pc, "slot": mem.rd(0x5FFFF, 1), "steps": steps,
            "done": m.pc in (REGION_LO, BYPASS_PC)}


def static_and_oracle_audit(arom):
    imap = r281.ins_map_all(arom)
    refs = r277.scan_immediate_refs(arom, TARGET_0xA7C16)
    ref_pcs = {pc for pc, _ in refs}
    xfer = scan_xfer_targets(imap, TARGET_0xA7C16)
    raw4, raw3 = scan_raw_ptr(arom, TARGET_0xA7C16)
    call_ok = all(
        has(imap, pc, "ldi:20 #0xa7c16, r12")
        and has(imap, SITE_CALLS[pc], "call r12")
        for pc in SITES
    )
    s1 = (
        ref_pcs == set(SITES) and len(refs) == 3
        and call_ok and len(xfer) == 0 and len(raw4) == 0 and len(raw3) == 0
    )
    check("S1：`0xA7C16` 在 A ROM 仅 3 处立即数引用（`0xA6C08/0xA6C68/0xA6D72` "
          "各 `ldi:20 #0xA7C16,r12`，紧随 `0xA6C0C/0xA6C6C/0xA6D76 call r12`），"
          "无直接分支目标，无 32/24 位原始指针表项",
          s1, "refs=%s xfer=%d raw4=%d raw3=%d" % (
              sorted(hex(x) for x in ref_pcs), len(xfer), len(raw4), len(raw3)))

    pre_ok = True
    gap_writers = []
    gap_xfer = []
    for site in SITES:
        ldi = SITE_HELPER_LDI[site]
        call = SITE_HELPER_CALL[site]
        pre_ok &= has(imap, ldi, "ldi:20 #0xa7bbc, r12") and has(imap, call, "call r12")
        for pc in sorted(imap):
            if ldi <= pc < site and r277._writes_reg(imap[pc], "r4"):
                gap_writers.append(pc)
        gap_xfer += [(site, pc) for pc, _ in scan_xfer_targets(imap, site)]
        gap_xfer += [(SITE_CALLS[site], pc) for pc, _ in scan_xfer_targets(imap, SITE_CALLS[site])]
    s2 = (
        pre_ok and len(gap_writers) == 0 and len(gap_xfer) == 0
        and all(has(imap, SITE_HELPER_LDI[s], "ldi:20 #0xa7bbc, r12") for s in SITES)
    )
    check("S2：三个 `0xA7C16` 调用点前均紧邻 `ldi #0xA7BBC,r12` + `call r12`"
          "（`0xA6C02/0xA6C06`、`0xA6C62/0xA6C66`、`0xA6D6C/0xA6D70`），"
          "前置调用到 `0xA7C16` 调用之间无分支入口、无 r4 写者",
          s2, "pre_ok=%s gap_writers=%s gap_xfer=%s" % (
              pre_ok, [hex(x) for x in gap_writers], gap_xfer))

    r4_writers = [pc for pc in sorted(imap)
                  if HELPER_0xA7BBC <= pc < TARGET_0xA7C16
                  and r277._writes_reg(imap[pc], "r4")]
    helper_ok = (
        has(imap, HELPER_0xA7BBC, "ldi:20 #0x41834, r4")
        and r4_writers == [HELPER_0xA7BBC]
        and has(imap, 0xA7C12, "ret:d")
        and has(imap, 0xA7C14, "sth r5, r0")
    )
    check("S3：`0xA7BBC` 入口 `0xA7BBC ldi:20 #0x41834,r4` 设置 r4；其后至 "
          "`0xA7C16` 之间仅 `0xA7BBC` 自身写 r4，无第二个 r4 写者；"
          "函数以 `0xA7C12 ret:d` 返回，故三个调用点到达 `0xA7C16` 时 "
          "r4 恒为 `0x41834`",
          helper_ok, "r4_writers=%s" % [hex(x) for x in r4_writers])

    s4a = (
        has(imap, GATE_STORE, "stb #-1, r4")
        and has(imap, GATE_READ, "ldub #-1, r0")
        and has(imap, GATE_CMP, "cmp #0x0, r0")
        and has(imap, GATE_BEQ, "beq cc=2, *6")
        and (GATE_BEQ + 2 + 6 == REGION_LO)
        and has(imap, GATE_LDI_BYPASS, "ldi:20 #0xa7d62, r12")
        and has(imap, GATE_JMP, "jmp r12")
        and has(imap, 0xA7C40, "bandh #0xe, r11")
    )
    ext_edges = []
    for pc, line in sorted(imap.items()):
        m = re.search(r",\s*\*(-?\d+)\s*(?:;|$)", line)
        if m and not (REGION_LO <= pc < REGION_HI):
            tgt = pc + 2 + int(m.group(1))
            if REGION_LO <= tgt < REGION_HI:
                ext_edges.append((pc, tgt))
    prev_ok = has(imap, 0xA7C3E, "jmp r12")
    s4 = (
        s4a and len(ext_edges) == 1 and ext_edges[0] == (GATE_BEQ, REGION_LO)
        and prev_ok
    )
    check("S4：`0xA7C16` 入口 `0xA7C2E stb #-1,r4`/`0xA7C30 ldub #-1,r0`/"
          "`0xA7C36 cmp #0x0,r0`/`0xA7C38 beq *6→0xA7C40` 仅在 r4 低字节为 0 "
          "进入 `0xA7C40..0xA7D60`；否则 `0xA7C3A ldi #0xA7D62,r12` + "
          "`0xA7C3E jmp r12` 旁路到 `0xA7D62`。区间 `[0xA7C40,0xA7D62)` 的"
          "外部控制转移入口仅 `0xA7C38` 的 beq，前一条 `0xA7C3E` 是无条件 jmp，"
          "无顺序落空入口",
          s4, "s4a=%s ext_edges=%s prev_jmp=%s" % (
              s4a, [(hex(a), hex(b)) for a, b in ext_edges], prev_ok))

    refs_82e2 = r277.scan_immediate_refs(arom, CALLEE_0xA82E2)
    xfer_82e2 = scan_xfer_targets(imap, CALLEE_0xA82E2)
    raw4_82, raw3_82 = scan_raw_ptr(arom, CALLEE_0xA82E2)
    s5 = (
        has(imap, 0xA7D12, "bandh #0xe, r9")
        and has(imap, CALL_0xA82E2, "call op5=0, *1484")
        and (CALL_0xA82E2 + 2 + CALL_OFFSET == CALLEE_0xA82E2)
        and REGION_LO <= CALL_0xA82E2 < REGION_HI
        and len(xfer_82e2) == 1 and xfer_82e2[0][0] == CALL_0xA82E2
        and len(refs_82e2) == 0 and len(raw4_82) == 0 and len(raw3_82) == 0
        and has(imap, SETTER_0xA8386, "borl #0x1")
        and has(imap, SETTER_0xA83F8, "borl #0x1")
    )
    check("S5：`0xA7D12 bandh #0xE,r9` 与 `0xA7D14 call op5=0,*1484→0xA82E2` "
          "位于 `[0xA7C40,0xA7D62)` 不可达区间；`0xA82E2` 全 ROM 唯一控制转移"
          "入口为 `0xA7D14`（无立即数引用、无 32/24 位原始指针表项），其内 "
          "`[0x4561D]` bit0 两个 setter `0xA8386/0xA83F8 borl #1` 在固件直接"
          "调用图中无其他可达路径",
          s5, "xfer_82e2=%s refs=%d raw4=%d raw3=%d" % (
              [(hex(p), t.strip()) for p, t in xfer_82e2],
              len(refs_82e2), len(raw4_82), len(raw3_82)))

    import fr_emu
    mem = fr_emu.Mem()
    mem.load_rom(A_BASE, arom)
    bad_o1 = []
    combo_n = 0
    for g in range(4):
        for c in range(16):
            for e in (0x00, 0x21, 0x22, 0x23, 0x40, 0xFF):
                combo_n += 1
                r = oracle_7bbc(arom, mem, g, c, e)
                if not r["done"] or r["r4"] != HELPER_R4:
                    bad_o1.append((g, c, hex(e), hex(r["pc"]), hex(r["r4"])))
    check("O1：真实 ROM `0xA7BBC` 在 `[0x45669]`(0..3)×`[0x3F81C]`(0..15)×"
          "`[0x3F7E3]`(0x00/0x21/0x22/0x23/0x40/0xFF) 共 %d 组返回后，"
          "r4 恒为 `0x41834`、无组卡死；0 失配" % combo_n,
          len(bad_o1) == 0, "n=%d bad=%s" % (combo_n, bad_o1[:3]))

    bad_o2 = []
    for low in range(256):
        r = oracle_gate(arom, mem, 0x41800 | low)
        exp = REGION_LO if low == 0 else BYPASS_PC
        if not r["done"] or r["pc"] != exp or r["slot"] != low:
            bad_o2.append((hex(low), hex(r["pc"]), hex(exp), hex(r["slot"])))
    check("O2：真实 ROM 门片 `0xA7C2E..0xA7C3E` 对 r4 低字节 0..255 全部 "
          "256 组：仅低字节 0 进入 `0xA7C40`，其余 255 组进入旁路 `0xA7D62`；"
          "帧槽 `r14-1` 保存 r4 低字节；0 失配",
          len(bad_o2) == 0, "n=256 bad=%s" % bad_o2[:3])

    bad_o3 = []
    for g in range(4):
        for c in range(16):
            for e in (0x00, 0x22, 0xFF):
                r = oracle_7bbc(arom, mem, g, c, e)
                q = oracle_gate(arom, mem, r["r4"])
                if q["pc"] != BYPASS_PC:
                    bad_o3.append((g, c, hex(e), hex(q["pc"])))
    q_cf = oracle_gate(arom, mem, 0x41800)
    check("O3：组合 Oracle——`0xA7BBC` 共 %d 组输出 r4 直接送入 `0xA7C2E.."
          "0xA7C3E` 全部走 `0xA7D62` 旁路；反事实 r4=`0x41800` 时走 "
          "`0xA7C40`（%s），非恒真" % (4 * 16 * 3, hex(q_cf["pc"])),
          len(bad_o3) == 0 and q_cf["pc"] == REGION_LO,
          "bad=%s cf=%s" % (bad_o3[:3], hex(q_cf["pc"])))

    p_then = 0
    p_bypass = 0
    for low in range(256):
        tgt = model_gate(low)
        if tgt == REGION_LO:
            p_then += 1
        elif tgt == BYPASS_PC:
            p_bypass += 1
    cf_cmp = sum(1 for low in range(256)
                 if model_gate(low, cmp_val=0x34) != model_gate(low))
    cf_ptr = sum(1 for low in range(256)
                 if model_gate(low, cmp_val=0x00) != model_gate((low ^ 0x34) & 0xFF))
    check("P1：门片纯函数遍历 r4 低字节 256 组：1 组进入 `0xA7C40`、255 组走 "
          "`0xA7D62` 旁路；反事实把比较常量改为 `0x34` 改变 %d 组的结果、"
          "把调用者指针低字节异或 `0x34` 改变 %d 组（自然 `0x41834`→旁路，"
          "`0x41800`→进入），模型非恒真" % (cf_cmp, cf_ptr),
          p_then == 1 and p_bypass == 255 and cf_cmp == 2 and cf_ptr == 2,
          "then=%d bypass=%d cf_cmp=%d cf_ptr=%d" % (p_then, p_bypass, cf_cmp, cf_ptr))

    METRICS["static"] = {
        "refs_0xa7c16": sorted(hex(x) for x in ref_pcs),
        "xfer_0xa7c16": [(hex(p), t.strip()) for p, t in xfer],
        "raw4": [hex(x) for x in raw4], "raw3": [hex(x) for x in raw3],
        "helper_r4_writers": [hex(x) for x in r4_writers],
        "region_external_edges": [(hex(a), hex(b)) for a, b in ext_edges],
        "xfer_0xa82e2": [(hex(p), t.strip()) for p, t in xfer_82e2],
        "oracle_7bbc_n": combo_n, "oracle_7bbc_bad": len(bad_o1),
        "oracle_gate_bad": len(bad_o2), "oracle_combo_bad": len(bad_o3),
        "oracle_cf_gate_pc": hex(q_cf["pc"]),
        "cf_cmp": cf_cmp, "cf_ptr": cf_ptr,
    }


def run_case(arom, tag, regpcs, stw_addr, stw_len, targets):
    global WORK_ROOT
    r277.WORK_ROOT = WORK_ROOT
    return r277.run_bridge_case(arom, "r284" + tag, regpcs, stw_addr, stw_len, targets)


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


def event_r4_values(c, pc):
    ev = c["a_reg"].get(hex(pc), [])
    return [e.get("r4") for e in ev]


def dynamic_audit(arom):
    c1 = run_case(arom, "d1", (HELPER_0xA7BBC, TARGET_0xA7C16, CALL_0xA82E2),
                  WATCH_41834, 4, (WATCH_41834,))
    cnt1 = parse_counts(c1)
    ev1 = event_r4_values(c1, TARGET_0xA7C16)
    ev1_bbc = event_r4_values(c1, HELPER_0xA7BBC)
    rows1 = c1["a_stw"]
    ok_d1 = (
        bridge_summary_ok(c1)
        and cnt1.get(HELPER_0xA7BBC, 0) >= cnt1.get(TARGET_0xA7C16, 0) >= 1
        and cnt1.get(CALL_0xA82E2, 0) == 0
        and bool(ev1) and all(v == HELPER_R4 for v in ev1)
        and len(ev1) == len(c1["a_reg"].get(hex(TARGET_0xA7C16), []))
        and bool(rows1)
        and all(r["pc"] in ALLOWED_STW_PC for r in rows1)
        and any(r["pc"] == 0xA7C0E for r in rows1)
    )
    check("D1：真实 A+B 桥 D1 中 `0xA7BBC` 命中 %d 次、`0xA7C16` 命中 %d 次且"
          "两次事件 r4 均 `0x41834`、`0xA7D14` 0 命中；`stw [0x41834]` 共 %d 行"
          "PC 仅启动 `0x80518` 与 `0xA7BBC` 内写站（含 `0xA7C0E`），无 "
          "`0xA7C40..0xA7D60` 写行；桥末态复现" % (
              cnt1.get(HELPER_0xA7BBC, 0), cnt1.get(TARGET_0xA7C16, 0), len(rows1)),
          ok_d1, "counts=%s r4_7c16=%s r4_7bbc=%s rows=%d pcs=%s bridge=%s" % (
              {hex(k): v for k, v in cnt1.items()},
              [hex(v) for v in ev1], [hex(v) for v in ev1_bbc if v is not None],
              len(rows1),
              {hex(k): v for k, v in sorted(Counter(r["pc"] for r in rows1).items())},
              c1["bridge"]))

    c2 = run_case(arom, "d2", (TARGET_0xA7C16, BYPASS_PC, REGION_LO),
                  WATCH_41834, 4, (WATCH_41834,))
    cnt2 = parse_counts(c2)
    ev2 = event_r4_values(c2, TARGET_0xA7C16)
    rows2 = c2["a_stw"]
    ok_d2 = (
        bridge_summary_ok(c2)
        and cnt2.get(TARGET_0xA7C16, 0) >= 1
        and cnt2.get(BYPASS_PC, 0) == cnt2.get(TARGET_0xA7C16, 0)
        and cnt2.get(REGION_LO, 0) == 0
        and bool(ev2) and all(v == HELPER_R4 for v in ev2)
        and len(ev2) == len(c2["a_reg"].get(hex(TARGET_0xA7C16), []))
        and bool(rows2)
        and all(r["pc"] in ALLOWED_STW_PC for r in rows2)
    )
    check("D2：真实 A+B 桥 D2 中 `0xA7C16` 命中 %d 次、旁路目标 `0xA7D62` "
          "命中 %d 次（与调用次数相等）、被跳过的 `0xA7C40` 0 命中；两次 "
          "`0xA7C16` 事件 r4 均 `0x41834`；桥末态复现" % (
              cnt2.get(TARGET_0xA7C16, 0), cnt2.get(BYPASS_PC, 0)),
          ok_d2, "counts=%s r4_7c16=%s rows=%d bridge=%s" % (
              {hex(k): v for k, v in cnt2.items()},
              [hex(v) for v in ev2], len(rows2), c2["bridge"]))

    METRICS["dynamic"] = {
        "d1": {
            "counts": {hex(k): v for k, v in cnt1.items()},
            "r4_7c16": sorted(set(ev1)),
            "r4_7bbc": sorted(set(v for v in ev1_bbc if v is not None)),
            "stw_n": len(rows1),
            "stw_pcs": {hex(k): v for k, v in sorted(Counter(r["pc"] for r in rows1).items())},
            "bridge": c1["bridge"], "snap_b": c1["snap_b"],
            "b_17b15a_n": len(c1["b_reg"].get("0x17b15a", [])),
        },
        "d2": {
            "counts": {hex(k): v for k, v in cnt2.items()},
            "r4_7c16": sorted(set(ev2)),
            "stw_n": len(rows2),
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
    WORK_ROOT = tempfile.mkdtemp(prefix="r284_ab_")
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
        "round": 284, "pass": n_pass, "fail": n_fail, "results": RESULTS,
        "notes": NOTES[:80], "metrics": METRICS,
    }
    ART_JSON.write_text(json.dumps(artifact, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("SUMMARY pass=%d fail=%d artifact=%s" % (n_pass, n_fail, ART_JSON), flush=True)
    print("WORK_ROOT=%s" % WORK_ROOT, flush=True)
    return 0 if n_fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
