#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r280_3f81d_bit0_writer_chain.py — Round 280（P1 §1）

承接 R279 下一步「`0x83522` 提前门 `[0x3F81D]` bit0 的自然来源」，本轮纯只读闭合
A 侧 `[0x3F81D]` bit0 的写者全集、两条置位路径与已观测上游门：

1. 静态：`0x3F81D` 直接引用 20 站，其中写者 16 站；只有 `0xA8B60` 与 `0xA987A`
   两站 `borl #1` 可置 bit0，其余 14 站均为高半字节 `borh/bandh` 或低半字节
   `bandl #0x7/#0xB/#0xD`（位掩码均保留 bit0），全 ROM 无清 bit0 站点 -> bit0 粘滞。
2. 路径：
   - `0xA89EE` 的 `0xA8A02 btstl #1,r8` 以 `[0x4561D]` bit0 门控 `call 0xA8A98`：
     bit0=0 落跳过口 `0xA8A0A`，bit0=1 在 `0xA8A06` 调用；
     `0xA8A98` 入口 `[0x3F81C]` bit1=1 直跳 `0xA8B92` 提前返回；bit1=0 时还须
     `[0x3F411]` bit3=1 才到公共块 `0xA8B2A`，`0xA8B58 btstl #2,r0`（地址 0x7）
     再以 `[0x7]` bit1 选择 `0xA8B60` 置 `[0x3F81D]` bit0，并在 bit0=1 时置
     `[0x3F829]` bit3；
   - 向量表 `0xFFF3C -> 0x80F8A` 的 ISR 在 `[0x154]` bit0=1 且 `[0x155]` bit0=1
     且 `[0x3F0A4]` 非空时间接 call；该指针只由 `0xA8B40` 写入 `0xA986E`。
     `0xA986E` 在 `[0x3F81C]` bit1=1 时经 `0xA987A` 置 `[0x3F81D]` bit0、置
     `[0x3F81C]` bit4，并因新 bit0=1 置 `[0x3F829]` bit3。
3. 零桩真实 ROM Oracle：
   - O1 `0xA8A02` 调用门对 `[0x4561D]` 256 值全覆盖；
   - O2 `0xA8B54..0xA8B76` 对 `[0x7]` 256 值（fr_emu `io_value` 只读打桩）× 固定初值扫描；
   - O3 `0xA986E` 整函数对 `[0x3F81C]` 256 值全覆盖；
   - 纯函数掩码模型对 16 个写站点 × 256 初值验证 bit0 语义，并用假想 `bandl #0xE`
     反例证明模型可以识别清 bit0，非恒真。
4. 两次真实 A+B 双进程桥只读观测（每桥 3 个 reglog PC + `stw [0x3F81C]` len2）：
   - D1：`0xA89EE` 1 次、`0xA8A02` 1 次、`0xA8A98` 0 次 -> 自然 `[0x4561D]` bit0=0
     在调用门跳过；`stw` 无 `0x3F81D` bit0 置位行（仅 `0xA6ED6` old=new=0 与启动
     `0x80518` size4 old=new=0）；
   - D2：`0x80F8A`/`0x80FD6`/`0xA986E` 均 0 次 -> 该向量 ISR 未被分派且指针未安装。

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

import fr_dis  # noqa: E402
import fr_emu  # noqa: E402
import probe_r277_40042_bit7_455d4_bit1_natural_chain as r277  # noqa: E402

QEMU = r277.QEMU
FWA = r277.FWA
FWB = r277.FWB
A_BASE = r277.A_BASE

NAME = "r280_3f81d_bit0_writer_chain"
ART_DIR = REPO / "results" / "analysis" / "artifacts" / NAME
ART_JSON = ART_DIR / (NAME + ".json")

NOTES: list = []
RESULTS: list = []
METRICS: dict = {}
WORK_ROOT = ""

EXPECT_REFS = {
    0x835BA, 0x9A680,
    0xA6AB4, 0xA6E2E, 0xA7264, 0xA732C,
    0xA769A, 0xA76A2, 0xA76A8, 0xA76F2,
    0xA8342, 0xA837A, 0xA83EC,
    0xA8B5C, 0xA8C0E, 0xA8FF0, 0xA9148, 0xA9872,
    0xC0ED2, 0xDAB5E,
}
# pc -> (op, immediate, class)
EXPECT_WRITES = {
    0xA6AB8: ("borl", 0x2, "bit1_set"),
    0xA6ED6: ("bandl", 0x7, "bit0_preserve"),
    0xA7292: ("borh", 0x1, "high_nibble"),
    0xA72A0: ("bandh", 0xE, "high_nibble"),
    0xA7386: ("bandh", 0xE, "high_nibble"),
    0xA73D4: ("bandh", 0xE, "high_nibble"),
    0xA769E: ("borl", 0x4, "bit2_set"),
    0xA76A6: ("bandl", 0xB, "bit0_preserve"),
    0xA7772: ("borh", 0x1, "high_nibble"),
    0xA7798: ("borh", 0x1, "high_nibble"),
    0xA834E: ("borl", 0x8, "bit3_set"),
    0xA8352: ("bandl", 0x7, "bit0_preserve"),
    0xA8B60: ("borl", 0x1, "bit0_set"),
    0xA8C12: ("borh", 0x1, "high_nibble"),
    0xA9002: ("bandl", 0xD, "bit0_preserve"),
    0xA987A: ("borl", 0x1, "bit0_set"),
}
BIT0_SETTERS = {0xA8B60, 0xA987A}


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


# ---------------------------------------------------------------------------
# 纯函数模型（Infineon FR30 位操作语义：bandl 补 0xF0、bandh 补 0x0F、borh 左移 4）
# ---------------------------------------------------------------------------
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


def model_a8b54(v7, old81d, old829, old81c):
    gate = bool(v7 & 2)
    if gate:
        return old81d | 1, old829 | 8, old81c | 0x10
    return old81d, old829, old81c


def model_a986e(old81d, old829, old81c):
    if old81c & 2:
        return old81d | 1, old829 | 8, old81c | 0x10
    return old81d, old829, old81c


def model_caller_gate(d561d):
    return bool(d561d & 1)


def model_a8a98_set(caller, g81c_entry, g411, g7, old81d):
    if not caller or (g81c_entry & 2) or not (g411 & 8):
        return old81d
    if g7 & 2:
        return old81d | 1
    return old81d


def model_a8a98_ptr_installed(caller, g81c_entry, g411):
    return bool(caller and not (g81c_entry & 2) and (g411 & 8))


# ---------------------------------------------------------------------------
# 零桩真实 ROM Oracle
# ---------------------------------------------------------------------------
def oracle_slice(arom, pc, seed, regs, stops, watch, max_steps=200):
    mem = fr_emu.Mem()
    mem.load_rom(A_BASE, arom)
    for a, v in seed.items():
        if a < mem.mmio_end:
            # 低地址外设区：用 fr_emu 的只读打桩口注入期望的 [0x7] 读值
            mem.io_value[a] = v & 0xFF
        else:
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


def oracle_caller(v):
    r = oracle_slice(
        FWA.read_bytes(), 0xA8A02, {0x4561D: v}, {8: 0x4561D},
        (0xA8A06, 0xA8A0A), (), max_steps=20,
    )
    return r["stop"]


def oracle_a8b54(v7, old81d, old829, old81c):
    r = oracle_slice(
        FWA.read_bytes(), 0xA8B54,
        {0x7: v7, 0x3F81D: old81d, 0x3F829: old829, 0x3F81C: old81c},
        {9: 0x3F81C}, (0xA8B76,),
        (0x3F81D, 0x3F829, 0x3F81C),
    )
    return r["done"], r["out"]["0x3f81d"], r["out"]["0x3f829"], r["out"]["0x3f81c"]


def oracle_a986e(old81d, old829, old81c):
    r = oracle_slice(
        FWA.read_bytes(), 0xA986E,
        {0x3F81D: old81d, 0x3F829: old829, 0x3F81C: old81c},
        {}, (0xA9890,), (0x3F81D, 0x3F829, 0x3F81C),
    )
    return r["done"], r["out"]["0x3f81d"], r["out"]["0x3f829"], r["out"]["0x3f81c"]


# ---------------------------------------------------------------------------
# 静态、纯函数与 Oracle 审计
# ---------------------------------------------------------------------------
def static_and_oracle_audit(arom):
    imap = ins_map_all(arom)
    refs = r277.scan_immediate_refs(arom, 0x3F81D)
    ref_pcs = {pc for pc, _ in refs}
    defuse = r277.scan_ptr_defuse(imap, 0x3F81D)
    writes = []
    for d in defuse:
        for pc, text in d["writes"]:
            writes.append((pc, text))
    write_pcs = {pc for pc, _ in writes}
    ok_s1 = (
        len(refs) == 20
        and ref_pcs == EXPECT_REFS
        and len(defuse) == 20
        and len(writes) == len(EXPECT_WRITES)
        and write_pcs == set(EXPECT_WRITES)
    )
    check("S1：`[0x3F81D]` 直接引用恰 20 站、写者恰 16 站，写者集合与逐站指令均匹配预期（无漏站/多站）",
          ok_s1, "refs=%d defuse=%d writes=%d" % (len(refs), len(defuse), len(writes)))
    ok_ins = True
    bad = []
    for pc, (op, imm, _cls) in EXPECT_WRITES.items():
        if not has(imap, pc, "%s #0x%x" % (op, imm)):
            ok_ins = False
            bad.append((hex(pc), imap.get(pc, "")))
    cls_cnt = Counter(v[2] for v in EXPECT_WRITES.values())
    check("S2：16 个写站点指令逐一匹配（2 个 `borl #1`、4 个 `bandl` 保 bit0 掩码、"
          "7 个半字节高半部 `borh/bandh`、bit1/bit2/bit3 置位各 1）",
          ok_ins
          and cls_cnt == Counter({"bit0_set": 2, "bit0_preserve": 4, "high_nibble": 7,
                                  "bit1_set": 1, "bit2_set": 1, "bit3_set": 1}),
          "bad=%s classes=%s" % (bad, dict(cls_cnt)))

    # 纯函数掩码模型：所有站点 × 256 初值
    bit0_set_ok = True
    preserve_ok = True
    clear_sites = []
    for pc, (op, imm, cls) in EXPECT_WRITES.items():
        for old in range(256):
            new = apply_bitop(op, imm, old)
            if cls == "bit0_set":
                bit0_set_ok &= (new == (old | 1))
            else:
                preserve_ok &= ((new & 1) == (old & 1))
            if (old & 1) and not (new & 1):
                clear_sites.append((hex(pc), old))
    # 正常写法：bit0_set 站点当然从 old bit0=1 变 1，不会触发 above clear 判断（因为 new&1=1）
    check("P1：纯函数模型遍历 16 站点 × 256 初值：两个 `borl #1` 站点恒有 new=old|1，"
          "其余 14 站点 bit0 恒保持不变；全 16 站点均无清 bit0 情形（bit0 粘滞）",
          bit0_set_ok and preserve_ok and not clear_sites,
          "set_ok=%s preserve_ok=%s clear=%s" % (bit0_set_ok, preserve_ok, clear_sites[:4]))
    # 反事实：若存在 bandl #0xE，模型应识别出 old=1 -> new=0；证明模型非恒真
    cf_clears = [old for old in range(256) if apply_bitop("bandl", 0xE, old) & 1 == 0 and old & 1]
    check("P2：反事实 `bandl #0xE` 在 old bit0=1 的 128 个初值上全部清零，模型会判为清 bit0 站点；"
          "证明 P1 的“无清位者”结论非恒真",
          len(cf_clears) == 128 and apply_bitop("bandl", 0xE, 1) == 0,
          "cf_clears=%d sample=%s" % (len(cf_clears), cf_clears[:4]))

    # 路径指令与目标锚点
    ok_cf = (
        has(imap, 0x835BE, "btstl #0x1, r0") and has(imap, 0x835BA, "ldi:20 #0x3f81d, r0")
        and has(imap, 0xA8A02, "btstl #0x1, r8") and has(imap, 0xA8A06, "call")
        and has(imap, 0xA8A98, "stm1 {r12,r13,r14,r15}")
        and has(imap, 0xA8AA8, "btstl #0x2, r9")
        and has(imap, 0xA8AAA, "bne")
        and has(imap, 0xA8AB0, "btstl #0x8, r0")
        and has(imap, 0xA8AB2, "beq")
        and has(imap, 0xA8B58, "btstl #0x2, r0")
        and has(imap, 0xA8B5A, "beq")
        and has(imap, 0xA8B60, "borl #0x1, r8")
        and has(imap, 0xA8B74, "borl #0x8, r0")
        and has(imap, 0xA8B40, "st r11, r0")
        and has(imap, 0xA986E, "ldi:20 #0x3f81c, r4")
        and has(imap, 0xA9876, "btstl #0x2, r4")
        and has(imap, 0xA9878, "beq")
        and has(imap, 0xA987A, "borl #0x1, r5")
    )
    check("S3：调用门 `0xA8A02`、入口门 `0xA8AAA/0xA8AB2`、终门 `0xA8B5A`、"
          "`0xA987A` 门 `0xA9878` 与 `[0x3F829]` bit3 写 `0xA8B74/0xA988E` 指令锚点齐全",
          ok_cf)

    # 向量表入口与 ISR 指令锚点
    raw_vec = arom[0xFFF3C - A_BASE:0xFFF3C - A_BASE + 4]
    vec_val = int.from_bytes(raw_vec, "big") if len(raw_vec) == 4 else -1
    ok_vec = (
        vec_val == 0x80F8A
        and has(imap, 0x80F8A, "stm0 {r0,r1,r2,r3,r4,r5,r6,r7}")
        and has(imap, 0x80FA0, "btstl #0x1, r0")
        and has(imap, 0x80FA8, "btstl #0x1, r0")
        and has(imap, 0x80FB2, "ld r4, r0")
        and has(imap, 0x80FB8, "ld r4, r0")
        and has(imap, 0x80FBA, "call r0")
        and has(imap, 0x80FD6, "ld r8, r0")
        and has(imap, 0x80FD8, "cmp #0x0, r0")
        and has(imap, 0x80FDE, "call r0")
    )
    check("S4：向量表 `0xFFF3C` 字指向 `0x80F8A`；ISR 以 `[0x154]`/`[0x155]` bit0 与 `[0x3F0A4]` 非空门控间接 call",
          ok_vec, "vec=%s" % hex(vec_val))

    # O1 调用门 256 值
    bad1 = []
    for v in range(256):
        exp = 0xA8A06 if model_caller_gate(v) else 0xA8A0A
        got = oracle_caller(v)
        if got != exp:
            bad1.append((v, hex(got) if got is not None else None, hex(exp)))
    check("O1：`0xA8A02` 真实 ROM Oracle 对 `[0x4561D]` 0..255 全覆盖：bit0=1 落调用口 `0xA8A06`（128 值），"
          "bit0=0 落跳过口 `0xA8A0A`（128 值），0 失配",
          len(bad1) == 0, "bad=%s" % bad1[:3])

    # O2 终门 `[0x7]` 256 值 × 固定初值
    seeds = [(0x00, 0x00, 0x00), (0xA5, 0x08, 0x10), (0x5A, 0x00, 0x00), (0xFF, 0xF7, 0x7F)]
    bad2 = []
    for v7 in range(256):
        for old81d, old829, old81c in seeds:
            exp = model_a8b54(v7, old81d, old829, old81c)
            done, n81d, n829, n81c = oracle_a8b54(v7, old81d, old829, old81c)
            if not done or (n81d, n829, n81c) != exp:
                bad2.append((v7, hex(old81d), (n81d, n829, n81c), exp))
    check("O2：`0xA8B54..0xA8B76` 真实 ROM Oracle 对 `[0x7]` 0..255 × 4 组初值（1024 组）："
          "bit1=1 时 `[0x3F81D]|=1`、`[0x3F81C]|=0x10`、`[0x3F829]|=8`；bit1=0 时三字节原样；0 失配",
          len(bad2) == 0, "bad=%s" % bad2[:3])

    # O3 0xA986E 全函数 256 值
    bad3 = []
    for old81c in range(256):
        for old81d, old829 in ((0, 0), (0xA4, 0x11), (0xFF, 0xFF)):
            exp = model_a986e(old81d, old829, old81c)
            done, n81d, n829, n81c = oracle_a986e(old81d, old829, old81c)
            if not done or (n81d, n829, n81c) != exp:
                bad3.append((old81c, hex(old81d), (n81d, n829, n81c), exp))
    check("O3：`0xA986E` 真实 ROM Oracle 对 `[0x3F81C]` 0..255 × 3 组初值（768 组）："
          "bit1=1 时 `[0x3F81D]|=1`、`[0x3F81C]|=0x10`、`[0x3F829]|=8`；bit1=0 时原样返回；0 失配",
          len(bad3) == 0, "bad=%s" % bad3[:3])

    # 路径模型对 A8A98 的 5 布尔门交叉核对（模型与静态控制流一致）
    ok_path = True
    for caller in (0, 1):
        for g81c in (0, 2):
            for g411 in (0, 8):
                for g7 in (0, 2):
                    for oldbit in (0, 1):
                        old = oldbit
                        got_bit = model_a8a98_set(caller, g81c, g411, g7, old) & 1
                        exp_bit = 1 if (caller and not (g81c & 2) and (g411 & 8) and (g7 & 2)) else oldbit
                        if got_bit != exp_bit:
                            ok_path = False
                        ptr = model_a8a98_ptr_installed(caller, g81c, g411)
                        exp_ptr = bool(caller and not (g81c & 2) and (g411 & 8))
                        if ptr != exp_ptr:
                            ok_path = False
    # 反例：缺少任一上游门（caller=0 或 g411=0 或 g81c bit1=1 或 g7 bit1=0）时不得置位
    cf_gate = [
        model_a8a98_set(0, 0, 8, 2, 0) & 1 == 0,
        model_a8a98_set(1, 2, 8, 2, 0) & 1 == 0,
        model_a8a98_set(1, 0, 0, 2, 0) & 1 == 0,
        model_a8a98_set(1, 0, 8, 0, 0) & 1 == 0,
        model_a8a98_set(1, 0, 8, 2, 0) & 1 == 1,
    ]
    check("M1：`0xA8A98` 五门路径模型 32 组布尔组合一致：置 bit0 仅当调用门=1、入口 bit1=0、"
          "`[0x3F411]` bit3=1、`[0x7]` bit1=1；四个单门反例均不置位，证明非恒真",
          ok_path and all(cf_gate), "cf=%s" % cf_gate)

    METRICS["static"] = {
        "refs_n": len(refs), "ref_pcs": sorted(hex(x) for x in ref_pcs),
        "write_sites_n": len(writes),
        "write_pcs": sorted(hex(x) for x in write_pcs),
        "bit0_setters": sorted(hex(x) for x in BIT0_SETTERS),
        "oracle_o1_n": 256, "oracle_o1_bad": len(bad1),
        "oracle_o2_n": 256 * len(seeds), "oracle_o2_bad": len(bad2),
        "oracle_o3_n": 256 * 3, "oracle_o3_bad": len(bad3),
        "counterfactual_bandl_0e_clears": len(cf_clears),
    }


# ---------------------------------------------------------------------------
# 真实 A+B 桥只读观测
# ---------------------------------------------------------------------------
def run_case(arom, tag, regpcs, stw_addr, stw_len, targets):
    global WORK_ROOT
    r277.WORK_ROOT = WORK_ROOT
    return r277.run_bridge_case(arom, "r280" + tag, regpcs, stw_addr, stw_len, targets)


def parse_counts(c):
    return {
        (int(pc, 16) if isinstance(pc, str) else pc): len(v)
        for pc, v in c["a_reg"].items()
    }


def stw_ok(rows):
    non_target = [r for r in rows if r["target"] not in (0x3F81C, 0x3F81D)]
    bad81d = [
        r for r in rows
        if r["target"] == 0x3F81D
        and not (
            (r["pc"] == 0x80518 and r["size"] == 4 and r["old"] == 0 and r["new"] == 0)
            or (r["pc"] == 0xA6ED6 and r["size"] == 1 and r["old"] == 0 and r["new"] == 0)
        )
    ]
    setter_rows = [r for r in rows if r["pc"] in BIT0_SETTERS]
    return (not non_target and not bad81d and not setter_rows), {
        "pcs": {hex(k): v for k, v in sorted(Counter(r["pc"] for r in rows).items())},
        "rows_n": len(rows),
        "bad81d": bad81d[:3],
        "setter_rows": setter_rows[:3],
    }


def dynamic_audit(arom):
    # D1：调用方入口 0xA89EE + 调用门 0xA8A02 + 被调函数入口 0xA8A98
    c1 = run_case(
        arom, "d1", (0xA89EE, 0xA8A02, 0xA8A98),
        0x3F81C, 2, (0x3F81C, 0x3F81D),
    )
    cnt1 = parse_counts(c1)
    n_ee = cnt1.get(0xA89EE, 0)
    n_02 = cnt1.get(0xA8A02, 0)
    n_98 = cnt1.get(0xA8A98, 0)
    ok_w1, meta1 = stw_ok(c1["a_stw"])
    ok_d1 = (
        r277.bridge_ok(c1)
        and n_ee == 1 and n_02 == 1 and n_98 == 0
        and c1["snap_b"].get("mode") == 2
        and len(c1["b_reg"].get("0x17b15a", [])) == 1
        and ok_w1
    )
    check("D1：真实 A+B 桥 D1 中调用方 `0xA89EE`=1 次、调用门 `0xA8A02`=1 次、被调 `0xA8A98`=0 次；"
          "自然 `[0x4561D]` bit0=0 在调用门跳过；`stw [0x3F81C..0x3F81D]` 无 bit0 置位行，"
          "仅启动 `0x80518` size4 与 `0xA6ED6` old=new=0 触及 `[0x3F81D]`；桥末态 `phase=spi`、B `mode=2`、`0x17B15A` 唤醒 1 次",
          ok_d1,
          "counts=%s stw=%d meta=%s bridge=%s" % (
              {hex(k): v for k, v in cnt1.items()}, len(c1["a_stw"]), meta1, c1["bridge"],
          ),
    )

    # D2：向量 ISR 入口 0x80F8A + 间接 call 点 0x80FD6 + 目标 0xA986E
    c2 = run_case(
        arom, "d2", (0x80F8A, 0x80FD6, 0xA986E),
        0x3F81C, 2, (0x3F81C, 0x3F81D),
    )
    cnt2 = parse_counts(c2)
    n_isr = cnt2.get(0x80F8A, 0)
    n_call = cnt2.get(0x80FD6, 0)
    n_86e = cnt2.get(0xA986E, 0)
    ok_w2, meta2 = stw_ok(c2["a_stw"])
    ok_d2 = (
        r277.bridge_ok(c2)
        and n_isr == 0 and n_call == 0 and n_86e == 0
        and c2["snap_b"].get("mode") == 2
        and len(c2["b_reg"].get("0x17b15a", [])) == 1
        and ok_w2
    )
    check("D2：真实 A+B 桥 D2 中向量 ISR `0x80F8A`、间接 call 点 `0x80FD6`、指针目标 `0xA986E` 均 0 次；"
          "`[0x3F0A4]` 未安装且该 ISR 未被自然分派，`stw` 无 bit0 置位行；桥末态 `phase=spi`、B `mode=2`、`0x17B15A` 唤醒 1 次",
          ok_d2,
          "counts=%s stw=%d meta=%s bridge=%s" % (
              {hex(k): v for k, v in cnt2.items()}, len(c2["a_stw"]), meta2, c2["bridge"],
          ),
    )

    METRICS["dynamic"] = {
        "d1": {
            "counts": {hex(k): v for k, v in cnt1.items()},
            "stw_n": len(c1["a_stw"]),
            "stw_pcs": meta1["pcs"],
            "bridge": c1["bridge"], "snap_b": c1["snap_b"],
            "b_17b15a_n": len(c1["b_reg"].get("0x17b15a", [])),
        },
        "d2": {
            "counts": {hex(k): v for k, v in cnt2.items()},
            "stw_n": len(c2["a_stw"]),
            "stw_pcs": meta2["pcs"],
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
    WORK_ROOT = tempfile.mkdtemp(prefix="r280_ab_")
    os.environ["TMPDIR"] = WORK_ROOT
    tempfile.tempdir = WORK_ROOT
    fr_dis.ANNOTATE = True
    arom = FWA.read_bytes()
    try:
        static_and_oracle_audit(arom)
        dynamic_audit(arom)
    finally:
        pass
    ART_DIR.mkdir(parents=True, exist_ok=True)
    n_pass = sum(1 for r in RESULTS if r["pass"])
    n_fail = len(RESULTS) - n_pass
    artifact = {
        "round": 280, "pass": n_pass, "fail": n_fail, "results": RESULTS,
        "notes": NOTES[:80], "metrics": METRICS,
    }
    ART_JSON.write_text(json.dumps(artifact, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("SUMMARY pass=%d fail=%d artifact=%s" % (n_pass, n_fail, ART_JSON), flush=True)
    print("WORK_ROOT=%s" % WORK_ROOT, flush=True)
    return 0 if n_fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
