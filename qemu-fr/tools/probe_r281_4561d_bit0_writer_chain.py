#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r281_4561d_bit0_writer_chain.py — Round 281（P1 §1）

承接 R280 下一步「`[0x4561D]` bit0 的自然写者」，本轮纯只读闭合该位的
写者全集、置位/清位路径及唯一门控字节 `[0x3F7D3]` bit2 的静态与动态状态：

1. 静态：`[0x4561D]` 直接引用 24 处，其中 42 个写指令站点（21 个 def-use 引用）。
   只有 `0xA8386/0xA83F8` 两处 `borl #1` 可置 bit0；`0xA6ED4 bandl #0`
   与 `0xA838A/0xA83FC/0xA8A08 bandl #0xE` 四处可清 bit0；其余 36 站均为
   `bandh/borh` 或保留 bit0 的 `bandl #0x7/#0x9/#0xB/#0xD`。
2. 路径：两处置位点都位于 `0xA82E2` 内，且都要求 `[0x3F81D]` bit0=0；
   随后由 `0xA8382/0xA83F4 btstl #4,r9`（r9=`0x3F7D3`，`#4` 为 bit2 one-hot）选择：
   `[0x3F7D3]` bit2=1 → `borl #1,r8` 置位，bit2=0 → `bandl #0xE,r8` 清零。
   `0xA82E2` 只被 `0xA7D14 call` 调用，调用前 `0xA7CF2..0xA7D10` 要求
   `[0x45627]` 属于 `{0x22,0x25,0x27,0x28}`；`0xA82E2` 入口还要求
   `[0x4562B]` 不属于 {1,2,3}。
3. `[0x3F7D3]` 直接引用 21 处，直接 def-use 均无写指令；`0xA6E1E` 初始化
   用 56 项指针表 `0xE67F8`（第 9 项 `0xE681C` = `0x3F7D3`）经 `0xA6E6E
   stb r0,r1` 写零，运行期无自然置位者。
4. 零桩真实 ROM Oracle：两个共享置位块 `0xA837A..0xA8396` 与
   `0xA83EC..0xA8408` 对 `[0x3F81D]` bit0 × `[0x3F7D3]` bit2 × 初值交叉扫描；
   纯函数模型覆盖全部 42 个写站点 × 256 初值，并带反事实非恒真校验。
5. 两次真实 A+B 双进程桥只读观测（每桥 3 个 reglog PC + `stw`）：
   - D1：`0xA82E2=0`、调用点 `0xA7D12=0`、调用链入口 `0xA7C16>=1`；
     `stw [0x4561D]` 全部 old/new bit0=0 且无 `0xA8386/0xA83F8` 置位行；
   - D2：`0xA8386/0xA83F8/0xA8A08` 均 0 命中；`stw [0x3F7D3]` 仅见启动
     `0x80518` 与初始化 `0xA6E6E` 两行 old=new=0，无自然置位写。

边界：零 C/H 改动、零新增环境变量、零 RAM/flag/IRQ/协议帧注入；只读取证
不宣称自然双固件联动打通，P1 §1 仍 `[OPEN]`。
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(REPO / "emu"))

import probe_r277_40042_bit7_455d4_bit1_natural_chain as r277  # noqa: E402
import probe_r280_3f81d_bit0_writer_chain as r280  # noqa: E402

QEMU = r277.QEMU
FWA = r277.FWA
FWB = r277.FWB
A_BASE = r277.A_BASE

NAME = "r281_4561d_bit0_writer_chain"
ART_DIR = REPO / "results" / "analysis" / "artifacts" / NAME
ART_JSON = ART_DIR / (NAME + ".json")

NOTES: list = []
RESULTS: list = []
METRICS: dict = {}
WORK_ROOT = ""

EXPECT_REFS_N = 24
EXPECT_SITE_PCS = {
    0xA6C32, 0xA6ED4, 0xA6FF6, 0xA70FC, 0xA714A, 0xA7164,
    0xA7290, 0xA729E, 0xA73E8, 0xA829C, 0xA82C4,
    0xA836A, 0xA836E, 0xA8386, 0xA838A, 0xA839A, 0xA839E,
    0xA83AE, 0xA83B2, 0xA83F8, 0xA83FC, 0xA840C, 0xA8410,
    0xA8436, 0xA8A08, 0xA8A4C, 0xA8A56,
    0xA8D3A, 0xA8D52, 0xA8D6A, 0xA8DB6, 0xA8DD8,
    0xA8E68, 0xA8EA0, 0xA8EC8, 0xA8ECC, 0xA9018, 0xA9106,
    0xA913E, 0xA920A, 0xA92A4, 0xA9840,
}
BIT0_SETTERS = {0xA8386, 0xA83F8}
BIT0_CLEARERS = {0xA6ED4, 0xA838A, 0xA83FC, 0xA8A08}
CALL_SITE = 0xA7D14
CALL_MARKER = 0xA7D12
ENTRY_0xA82E2 = 0xA82E2
ENTRY_0xA7C16 = 0xA7C16


def check(name, cond, detail=""):
    ok = bool(cond)
    RESULTS.append({"name": name, "pass": ok, "detail": str(detail)})
    print(("PASS " if ok else "FAIL ") + name + ((" | " + str(detail)) if detail else ""), flush=True)
    return ok


def ins_map_all(rom):
    return r277.ins_map_all(rom)


def has(imap, pc, *needles):
    line = " ".join(imap.get(pc, "").lower().split())
    return bool(line) and all(" ".join(n.lower().split()) in line for n in needles)


def parse_rmw(body):
    parts = body.split(None, 1)
    if len(parts) != 2:
        return None, None
    mn = parts[0].split(":")[0]
    if mn not in ("bandl", "bandh", "borl", "borh"):
        return None, None
    toks = [t.strip() for t in parts[1].split(",")]
    try:
        imm = int(toks[0].lstrip("#"), 16) if toks[0].lower().startswith("#0x") else int(toks[0].lstrip("#"))
    except (ValueError, IndexError):
        return None, None
    return mn, imm


def apply_bitop(op, imm, old):
    if op == "bandl":
        return old & ((imm | 0xF0) & 0xFF)
    if op == "bandh":
        return old & (((imm << 4) | 0x0F) & 0xFF)
    if op == "borl":
        return old | imm
    if op == "borh":
        return old | ((imm << 4) & 0xFF)
    raise ValueError(op)


def model_shared_block(guard_bit0, bit2_7d3, old1d, old829):
    """0xA837A..0xA8392 与 0xA83EC..0xA8406 的共同 bit0 语义。"""
    if guard_bit0 & 1:
        return old1d, old829
    nb = 1 if (bit2_7d3 & 4) else 0
    return (old1d & 0xFE) | nb, (old829 & 0xFE) | nb


def model_call_gate(v45627):
    return v45627 in (0x22, 0x25, 0x27, 0x28)


# ---------------------------------------------------------------------------
# 零桩真实 ROM Oracle
# ---------------------------------------------------------------------------
def oracle_slice(arom, pc, seed, regs, stops, watch, max_steps=120):
    mem = fr_emu_mem()
    return oracle_slice_with_mem(mem, arom, pc, seed, regs, stops, watch, max_steps)


def fr_emu_mem():
    import fr_emu
    return fr_emu.Mem()


def oracle_slice_with_mem(mem, arom, pc, seed, regs, stops, watch, max_steps=120):
    import fr_emu
    mem.load_rom(A_BASE, arom)
    for a, v in seed.items():
        mem.wr(a, 1, v & 0xFF)
    m = fr_emu.Fr(mem, fr_emu.TABLE)
    m.pc = pc
    m.r[13] = 0
    m.r[15] = 0x60000
    m.delay = None
    for r, v in (regs or {}).items():
        m.r[r] = v
    stops = tuple(stops)
    watch = tuple(watch)
    steps = 0
    stop = None
    while steps < max_steps:
        if m.pc in stops:
            stop = m.pc
            break
        m.step()
        steps += 1
    return {
        "stop": stop, "done": stop is not None, "steps": steps,
        "out": {hex(a): mem.rd(a, 1) for a in watch},
    }


def oracle_block(arom, start_pc, guard_bit0, v7d3, old1d, old829):
    seed = {0x3F81D: guard_bit0, 0x3F7D3: v7d3, 0x4561D: old1d, 0x3F829: old829}
    regs = {8: 0x4561D, 9: 0x3F7D3, 10: 0x3F81C, 11: 0x3F829}
    if start_pc == 0xA837A:
        stops = (0xA8396, 0xA83AA)
    else:
        stops = (0xA8408, 0xA843A)
    return oracle_slice_with_mem(
        fr_emu_mem(), arom, start_pc, seed, regs, stops, (0x4561D, 0x3F829),
    )


# ---------------------------------------------------------------------------
# 静态、纯函数与 Oracle 审计
# ---------------------------------------------------------------------------
def static_and_oracle_audit(arom):
    imap = ins_map_all(arom)
    refs = r277.scan_immediate_refs(arom, 0x4561D)
    ref_pcs = {pc for pc, _ in refs}
    defuse = r277.scan_ptr_defuse(imap, 0x4561D)
    sites = []
    for d in defuse:
        for pc, text in d["writes"]:
            sites.append((pc, text))
    site_pcs = {pc for pc, _ in sites}
    nowrite_pcs = {d["ref_pc"] for d in defuse if not d["writes"]}
    ok_s1 = (
        len(refs) == EXPECT_REFS_N
        and len(defuse) == EXPECT_REFS_N
        and len(sites) == len(EXPECT_SITE_PCS)
        and site_pcs == EXPECT_SITE_PCS
        and nowrite_pcs == {0xA7350, 0xA8BBE, 0xA9402}
    )
    check("S1：`[0x4561D]` 直接引用恰 24 处、写指令恰 42 站（21 个 def-use 引用），"
          "站点全集与预期一致；余 3 处（`0xA7350/0xA8BBE/0xA9402`）无写",
          ok_s1, "refs=%d defuse=%d sites=%d nowrite=%s" % (
              len(refs), len(defuse), len(sites), sorted(hex(x) for x in nowrite_pcs)))

    classes = Counter()
    parsed = {}
    bad_parse = []
    for pc, text in sites:
        op, imm = parse_rmw(text)
        if op is None:
            bad_parse.append((hex(pc), text))
            continue
        parsed[pc] = (op, imm)
        classes[op] += 1
    ok_s2 = (
        not bad_parse
        and set(parsed) == EXPECT_SITE_PCS
        and classes == Counter({"bandh": 13, "bandl": 15, "borl": 7, "borh": 7})
        and all(has(imap, pc, "borl #0x1") for pc in BIT0_SETTERS)
        and all(has(imap, pc, "bandl #0x0") or has(imap, pc, "bandl #0xe")
                for pc in BIT0_CLEARERS)
    )
    check("S2：42 个写站点全部为可解析 RMW（`bandh` 13、`bandl` 15、`borl` 7、`borh` 7）；"
          "`0xA8386/0xA83F8` 为 `borl #1`，`0xA6ED4` 为 `bandl #0`、"
          "`0xA838A/0xA83FC/0xA8A08` 为 `bandl #0xE`",
          ok_s2, "classes=%s bad=%s" % (dict(classes), bad_parse[:3]))

    set_ok = True
    clear_ok = True
    preserve_ok = True
    for pc, (op, imm) in parsed.items():
        for old in range(256):
            new = apply_bitop(op, imm, old)
            if pc in BIT0_SETTERS:
                set_ok &= ((new & 1) == 1)
            elif pc in BIT0_CLEARERS:
                clear_ok &= ((new & 1) == 0)
            else:
                preserve_ok &= ((new & 1) == (old & 1))
    cf_set = sum(1 for old in range(256) if apply_bitop("borl", 1, old) & 1)
    cf_clr = sum(1 for old in range(256) if (apply_bitop("bandl", 0, old) & 1) == 0)
    cf_keep = sum(1 for old in range(256) if (apply_bitop("borl", 2, old) & 1) == (old & 1))
    check("P1：纯函数模型遍历 42 站点 × 256 初值（10,752 组）：2 个 `borl #1` 恒置 bit0=1、"
          "4 个清位站点恒清 bit0=0、其余 36 站恒保持 old bit0；反事实 `borl #1` 对 256 初值置 256、"
          "`bandl #0` 清 256、`borl #2` 保 bit0 256，证明分类模型非恒真",
          set_ok and clear_ok and preserve_ok and cf_set == 256 and cf_clr == 256 and cf_keep == 256,
          "set=%s clear=%s preserve=%s cf=%s/%s/%s" % (
              set_ok, clear_ok, preserve_ok, cf_set, cf_clr, cf_keep))

    ok_s3 = (
        has(imap, 0xA82E2, "stm1 {r12,r13,r14,r15}")
        and has(imap, 0xA82FC, "ldub r5, r0")
        and has(imap, 0xA82FE, "ldi:20 #0x45624, r4")
        and has(imap, 0xA8302, "cmp #0x0, r0")
        and has(imap, 0xA8304, "beq")
        and has(imap, 0xA8308, "cmp #0x3, r0")
        and has(imap, 0xA830A, "bgt")
        and has(imap, 0xA830C, "ldi:20 #0xa8448, r12")
        and has(imap, 0xA8310, "jmp r12")
        and has(imap, 0xA835E, "ldub r12, r1")
        and has(imap, 0xA8360, "cmp r1, r0")
        and has(imap, 0xA8362, "beq")
        and has(imap, 0xA837A, "ldi:20 #0x3f81d, r0")
        and has(imap, 0xA837E, "btstl #0x1, r0")
        and has(imap, 0xA8380, "bne")
        and has(imap, 0xA8382, "btstl #0x4, r9")
        and has(imap, 0xA8386, "borl #0x1, r8")
        and has(imap, 0xA838A, "bandl #0xe, r8")
        and has(imap, 0xA838C, "btstl #0x1, r8")
        and has(imap, 0xA83EC, "ldi:20 #0x3f81d, r0")
        and has(imap, 0xA83F0, "btstl #0x1, r0")
        and has(imap, 0xA83F2, "bne")
        and has(imap, 0xA83F4, "btstl #0x4, r9")
        and has(imap, 0xA83F8, "borl #0x1, r8")
        and has(imap, 0xA83FC, "bandl #0xe, r8")
        and has(imap, 0xA83FE, "btstl #0x1, r8")
    )
    check("S3：`0xA82E2` 入口 `[0x4562B]` 1..3 早退门、等值分支 `0xA8362`、"
          "两处置位块均以 `[0x3F81D]` bit0=0 为前置且以 `[0x3F7D3]` bit2（`#4` one-hot）"
          "经 `0xA8382/0xA83F4` 选置/清 bit0",
          ok_s3)

    ok_call = (
        has(imap, 0xA7C16, "stm1 {r12,r13,r14,r15}")
        and has(imap, 0xA7C1C, "ldi:20 #0x45627, r8")
        and has(imap, 0xA7CF2, "ldub r8, r0")
        and has(imap, 0xA7CF4, "ldi:8 #0x22, r1")
        and has(imap, 0xA7CF6, "cmp r1, r0")
        and has(imap, 0xA7CF8, "beq")
        and has(imap, 0xA7CFA, "ldub r8, r0")
        and has(imap, 0xA7CFC, "ldi:8 #0x25, r1")
        and has(imap, 0xA7D02, "ldub r8, r0")
        and has(imap, 0xA7D04, "ldi:8 #0x27, r1")
        and has(imap, 0xA7D0A, "ldub r8, r0")
        and has(imap, 0xA7D0C, "ldi:8 #0x28, r1")
        and has(imap, 0xA7D10, "bne")
        and has(imap, 0xA7D12, "bandh #0xe, r9")
        and has(imap, 0xA7D14, "call op5=0, *1484")
        and (0xA7D16 + 1484 == 0xA82E2)
    )
    check("S4：`0xA82E2` 唯一调用点 `0xA7D14`（`call op5=0, *1484`，`0xA7D16+1484=0xA82E2`）"
          "由 `0xA7CF2..0xA7D10` 以 `[0x45627]` ∈ "
          "`{0x22,0x25,0x27,0x28}` 为门，位于 `0xA7C16` 函数内",
          ok_call)

    refs7d3 = r277.scan_immediate_refs(arom, 0x3F7D3)
    defuse7d3 = r277.scan_ptr_defuse(imap, 0x3F7D3)
    writes7d3 = [w for d in defuse7d3 for w in d["writes"]]
    table_vals = []
    tb = 0xE67F8 - A_BASE
    for i in range(0x38):
        table_vals.append(int.from_bytes(arom[tb + i * 4:tb + i * 4 + 4], "big"))
    ok_7d3 = (
        len(refs7d3) == 21
        and len(defuse7d3) == 21
        and not writes7d3
        and len(table_vals) == 0x38
        and len(set(table_vals)) == 0x38
        and table_vals[9] == 0x3F7D3
        and has(imap, 0xA6E5A, "ldi:20 #0x3f81c, r12")
        and has(imap, 0xA6E62, "mov r4, r0")
        and has(imap, 0xA6E64, "ldi:20 #0xe67f8, r13")
        and has(imap, 0xA6E68, "lsl #0x2, r0")
        and has(imap, 0xA6E6A, "ld r0, r0")
        and has(imap, 0xA6E6C, "ldi:8 #0x0, r1")
        and has(imap, 0xA6E6E, "stb r0, r1")
        and has(imap, 0xA6E74, "ldi:8 #0x38, r0")
        and has(imap, 0xA6E78, "blt")
    )
    check("S5：`[0x3F7D3]` 直接引用 21 处均无直接写指令；初始化 56 项指针表 `0xE67F8` "
          "第 9 项 `0xE681C=0x3F7D3`，`0xA6E62..0xA6E78` 循环经 `0xA6E6E stb r0,r1`（r1=0）清零",
          ok_7d3, "refs=%d defuse=%d writes=%s table_n=%d idx9=%s" % (
              len(refs7d3), len(defuse7d3), writes7d3[:3], len(table_vals), hex(table_vals[9])))

    # Oracle O1/O2：两块共享置位/清位块
    bad1 = []
    n1 = 0
    for guard in (0, 1):
        for v7d3 in (0, 4):
            for old1d in (0x00, 0x80, 0xFF, 0x01):
                for old829 in (0x00, 0x5A, 0xFF):
                    exp1d, exp829 = model_shared_block(guard, v7d3, old1d, old829)
                    r = oracle_block(arom, 0xA837A, guard, v7d3 | 0x40, old1d, old829)
                    n1 += 1
                    got1d = r["out"]["0x4561d"]
                    got829 = r["out"]["0x3f829"]
                    if not r["done"] or (got1d, got829) != (exp1d, exp829):
                        bad1.append((guard, v7d3, hex(old1d), hex(old829),
                                     (got1d, got829), (exp1d, exp829), hex(r["stop"] or 0)))
    check("O1：共享块 `0xA837A..0xA8396` 真实 ROM Oracle 对 `[0x3F81D]` bit0 × `[0x3F7D3]` bit2 × "
          "4 组 `[0x4561D]` × 3 组 `[0x3F829]` 共 48 组：guard bit0=1 原样返回，guard=0 时 bit0 被写成 "
          "bit2 值且 `[0x3F829]` bit0 同步；0 失配",
          len(bad1) == 0, "n=%d bad=%s" % (n1, bad1[:3]))

    bad2 = []
    n2 = 0
    for guard in (0, 1):
        for v7d3 in (0, 4):
            for old1d in (0x00, 0x80, 0xFF, 0x01):
                for old829 in (0x00, 0x5A, 0xFF):
                    exp1d, exp829 = model_shared_block(guard, v7d3, old1d, old829)
                    r = oracle_block(arom, 0xA83EC, guard, v7d3 | 0x40, old1d, old829)
                    n2 += 1
                    got1d = r["out"]["0x4561d"]
                    got829 = r["out"]["0x3f829"]
                    if not r["done"] or (got1d, got829) != (exp1d, exp829):
                        bad2.append((guard, v7d3, hex(old1d), hex(old829),
                                     (got1d, got829), (exp1d, exp829), hex(r["stop"] or 0)))
    check("O2：共享块 `0xA83EC..0xA8406` 真实 ROM Oracle 对同 48 组输入：guard bit0=1 原样返回，"
          "guard=0 时 bit0 被写成 `[0x3F7D3]` bit2 值且 `[0x3F829]` bit0 同步；0 失配",
          len(bad2) == 0, "n=%d bad=%s" % (n2, bad2[:3]))

    # 纯函数门模型：调用门 256 值 + 非恒真反例
    call_hits = [v for v in range(256) if model_call_gate(v)]
    ok_gate = (
        call_hits == [0x22, 0x25, 0x27, 0x28]
        and not model_call_gate(0x21)
        and not model_call_gate(0x29)
        and not model_call_gate(0xDA)
        and model_shared_block(0, 0, 0, 0) == (0, 0)
        and model_shared_block(0, 4, 0, 0) == (1, 1)
        and model_shared_block(1, 4, 0, 0) == (0, 0)
    )
    check("M1：`0x45627` 调用门纯函数对 0..255 仅 `{0x22,0x25,0x27,0x28}` 为真（4 值），"
          "`0x21/0x29/0xDA` 反例为假；共享块模型在 guard=1 时即使 bit2=1 也不置位，"
          "guard=0 且 bit2=1 才置位，非恒真",
          ok_gate, "hits=%s cf=%s" % ([hex(v) for v in call_hits], (
              model_shared_block(0, 4, 0, 0), model_shared_block(1, 4, 0, 0))))

    METRICS["static"] = {
        "refs_n": len(refs), "defuse_n": len(defuse), "write_sites_n": len(sites),
        "site_classes": dict(classes), "bit0_setters": sorted(hex(x) for x in BIT0_SETTERS),
        "bit0_clearers": sorted(hex(x) for x in BIT0_CLEARERS),
        "nowrite_refs": sorted(hex(x) for x in nowrite_pcs),
        "refs_3f7d3_n": len(refs7d3), "writes_3f7d3_direct": len(writes7d3),
        "init_table_entries": len(table_vals), "init_table_idx9": hex(table_vals[9]),
        "oracle_o1_n": n1, "oracle_o1_bad": len(bad1),
        "oracle_o2_n": n2, "oracle_o2_bad": len(bad2),
        "call_gate_hits": [hex(v) for v in call_hits],
    }


# ---------------------------------------------------------------------------
# 真实 A+B 桥只读观测
# ---------------------------------------------------------------------------
def run_case(arom, tag, regpcs, stw_addr, stw_len, targets):
    global WORK_ROOT
    r277.WORK_ROOT = WORK_ROOT
    return r277.run_bridge_case(arom, "r281" + tag, regpcs, stw_addr, stw_len, targets)


def parse_counts(c):
    return {
        (int(pc, 16) if isinstance(pc, str) else pc): len(v)
        for pc, v in c["a_reg"].items()
    }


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
    # D1：入口/调用点/调用链入口 + stw [0x4561D]
    c1 = run_case(
        arom, "d1", (ENTRY_0xA82E2, ENTRY_0xA7C16, CALL_MARKER),
        0x4561D, 1, (0x4561D,),
    )
    cnt1 = parse_counts(c1)
    n_e2 = cnt1.get(ENTRY_0xA82E2, 0)
    n_c16 = cnt1.get(ENTRY_0xA7C16, 0)
    n_mark = cnt1.get(CALL_MARKER, 0)
    rows1 = c1["a_stw"]
    setter_rows1 = [r for r in rows1 if r["pc"] in BIT0_SETTERS]
    clear_row_ok = any(r["pc"] == 0xA6ED4 and r["old"] == 0 and r["new"] == 0 for r in rows1)
    all_bit0_zero1 = all((r["old"] & 1) == 0 and (r["new"] & 1) == 0 for r in rows1)
    ok_d1 = (
        bridge_summary_ok(c1)
        and n_e2 == 0 and n_mark == 0 and n_c16 >= 1
        and bool(rows1) and all_bit0_zero1 and not setter_rows1
        and clear_row_ok
    )
    check("D1：真实 A+B 桥 D1 中 `0xA82E2`=0 次、调用点 `0xA7D12`=0 次、调用链入口 `0xA7C16`≥1 次；"
          "`stw [0x4561D]` 全部行 old/new bit0=0、无 `0xA8386/0xA83F8` 置位行，"
          "含 `0xA6ED4 bandl #0` old=new=0；桥末态 `phase=spi`、B `mode=2`、`D44B=40000040`、"
          "`0x17B15A` 唤醒 1 次",
          ok_d1, "counts=%s rows_n=%d pcs=%s setter=%s bridge=%s" % (
              {hex(k): v for k, v in cnt1.items()}, len(rows1),
              {hex(k): v for k, v in Counter(r["pc"] for r in rows1).items()},
              setter_rows1[:2], c1["bridge"]))

    # D2：两处置位点 + 清位点 + stw [0x3F7D3]
    c2 = run_case(
        arom, "d2", (0xA8386, 0xA83F8, 0xA8A08),
        0x3F7D3, 1, (0x3F7D3,),
    )
    cnt2 = parse_counts(c2)
    n_386 = cnt2.get(0xA8386, 0)
    n_3f8 = cnt2.get(0xA83F8, 0)
    n_a08 = cnt2.get(0xA8A08, 0)
    rows2 = c2["a_stw"]
    pcs2 = {r["pc"] for r in rows2}
    all_zero2 = all(r["old"] == 0 and r["new"] == 0 for r in rows2)
    ok_d2 = (
        bridge_summary_ok(c2)
        and n_386 == 0 and n_3f8 == 0 and n_a08 == 0
        and len(rows2) >= 2 and all_zero2
        and pcs2 <= {0x80518, 0xA6E6E}
        and 0x80518 in pcs2 and 0xA6E6E in pcs2
    )
    check("D2：真实 A+B 桥 D2 中两处置位点 `0xA8386/0xA83F8` 与清位点 `0xA8A08` 均 0 命中；"
          "`stw [0x3F7D3]` 仅见启动 `0x80518`（4B）与初始化 `0xA6E6E`（1B）两行 old=new=0，"
          "无自然置位写；桥末态同 D1",
          ok_d2, "counts=%s rows_n=%d pcs=%s rows=%s bridge=%s" % (
              {hex(k): v for k, v in cnt2.items()}, len(rows2),
              sorted(hex(x) for x in pcs2), rows2[:4], c2["bridge"]))

    METRICS["dynamic"] = {
        "d1": {
            "counts": {hex(k): v for k, v in cnt1.items()},
            "stw_n": len(rows1),
            "stw_pcs": {hex(k): v for k, v in sorted(Counter(r["pc"] for r in rows1).items())},
            "bit0_all_zero": all_bit0_zero1,
            "bridge": c1["bridge"], "snap_b": c1["snap_b"],
            "b_17b15a_n": len(c1["b_reg"].get("0x17b15a", [])),
        },
        "d2": {
            "counts": {hex(k): v for k, v in cnt2.items()},
            "stw_n": len(rows2), "stw_pcs": sorted(hex(x) for x in pcs2),
            "rows": rows2[:8],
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
    WORK_ROOT = tempfile.mkdtemp(prefix="r281_ab_")
    os.environ["TMPDIR"] = WORK_ROOT
    tempfile.tempdir = WORK_ROOT
    fr_dis_annotate()
    arom = FWA.read_bytes()
    static_and_oracle_audit(arom)
    dynamic_audit(arom)
    ART_DIR.mkdir(parents=True, exist_ok=True)
    n_pass = sum(1 for r in RESULTS if r["pass"])
    n_fail = len(RESULTS) - n_pass
    artifact = {
        "round": 281, "pass": n_pass, "fail": n_fail, "results": RESULTS,
        "notes": NOTES[:80], "metrics": METRICS,
    }
    ART_JSON.write_text(json.dumps(artifact, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("SUMMARY pass=%d fail=%d artifact=%s" % (n_pass, n_fail, ART_JSON), flush=True)
    print("WORK_ROOT=%s" % WORK_ROOT, flush=True)
    return 0 if n_fail == 0 else 1


def fr_dis_annotate():
    import fr_dis
    fr_dis.ANNOTATE = True


if __name__ == "__main__":
    sys.exit(main())
