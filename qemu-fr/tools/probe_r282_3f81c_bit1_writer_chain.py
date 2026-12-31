#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r282_3f81c_bit1_writer_chain.py — Round 282（P1 §1）

承接 R281 下一步「`[0x3F81C]` bit1 的自然写者」，本轮纯只读闭合该位的
写者全集、置位/清位路径、入口门链与上游 `[0x3F411]` bit3 门：

1. 静态：`[0x3F81C]` 直接引用 60 处、写指令 27 站。仅 `0xA8AC8/0xA8B52`
   两处 `borl #2` 可置 bit1；`0xA8ADC/0xA8B8C/0xA8F18` 三处 `bandl #0xD`
   可清 bit1；`0xA6E5E stb` 为初始化整字节清零；其余 21 站保持 old bit1。
2. 路径：两处置位点均在 `0xA8A98` 内。入口 `0xA8AA8 btstl #2,r9` 测
   `[0x3F81C]` bit1：bit1=1 早退到 `0xA8B92`（不改写）；bit1=0 时
   `0xA8AB0 btstl #8,r0` 测 `[0x3F411]` bit3：bit3=0 跳到 `0xA8B90`
   调用 `0xA8F10`（其 `0xA8F18 bandl #0xD` 清 bit1）；bit3=1 时比较
   `[0x41832]` u16 与 2：等于 2 跳到 `0xA8B2A` 跳过 `0xA8AC8`，不等于 2
   则清 `[0x155]` bit1、写 `[0x3F0A4]=0`，在 `0xA8AC8` 置 `[0x3F81C]`
   bit1=1；此后检查 `[0x7]` bit1，若 1 则 `0xA8ADC` 先清 bit1。
   `0xA8B2A..0xA8B52` 路径再次在 `0xA8B52` 置 bit1，最终
   `0xA8B86 call 0xA7F10` 后按返回值 r4 非零时 `0xA8B8C` 清 bit1。
3. 上游门：`[0x3F411]` 直接引用 57 处、def-use 写站 45 站；bit3 直接位操作置位点仅
   `0x826B4/0x83576/0x8380E`（`borl #8`），清位点仅 `0x82EF0/0x83812`（`bandl #7`）；
   另有 1 处 def-use 过近似 store `0x836D8 stb r9,r0`，到达该点的路径上 r9=0x455D7
   （`0x8352A` 载入，载入 0x3F411 的分支在 `0x83584 jmp` 提前离开），实际写
   `[0x455D7]`，不计入 bit3 实际写者；其余 39 站保持 bit3，动态 PC 白名单排除 0x836D8。
4. 零桩真实 ROM Oracle：入口门链 `0xA8AA8..0xA8B92` 对 bit1 × bit3 ×
   `[0x41832]` 16 组（`[0x155]` 位于 emu 低地址 MMIO 区，仅静态核其清零）；
   `0xA8B50..0xA8B54` 256 组；`0xA8F14..0xA8F22` 256 组；`0xA8ADC`/`0xA8B8C`
   各 256 组。纯函数模型覆盖 27 个写站点 × 256 初值并带反事实非恒真校验。
5. 两次真实 A+B 桥只读观测：
   - D1：`0xA8A98` 入口、`0xA8AC8/0xA8B52` 置位点；`stw [0x3F81C]`
     全部行 old/new bit1=0、无置位行，含 `0xA6E5E` 初始化清零行；
   - D2：自然命中 `0x8380E` 83 次，首次把 `[0x3F411]` bit3 从 0 置 1
     （old 0x13→new 0x1B），之后重命中保持 1；`0x83576/0x83812` 均 0 命中，
     无 bit3 1→0 清位行；`stw [0x3F411]` 共 316 行，PC 落在实际写者∪启动
     `0x80518`（含静态 def-use 漏掉但运行期实写的 `0x8270C bandl #0xD,r5`）。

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

import probe_r281_4561d_bit0_writer_chain as r281  # noqa: E402

QEMU = r281.QEMU
FWA = r281.FWA
FWB = r281.FWB
A_BASE = r281.A_BASE

NAME = "r282_3f81c_bit1_writer_chain"
ART_DIR = REPO / "results" / "analysis" / "artifacts" / NAME
ART_JSON = ART_DIR / (NAME + ".json")

NOTES: list = []
RESULTS: list = []
METRICS: dict = {}
WORK_ROOT = ""

EXPECT_REFS_N = 60
EXPECT_SITE_PCS = {
    0xA6E5E,
    0xA7F2E, 0xA8016,
    0xA8324, 0xA8328, 0xA8336, 0xA8422, 0xA8442, 0xA8446,
    0xA8AC8, 0xA8ADC, 0xA8B50, 0xA8B52, 0xA8B62, 0xA8B8C,
    0xA8D40, 0xA8D58, 0xA8D70, 0xA8DBC, 0xA8DDE,
    0xA8F18, 0xA8F1A, 0xA91E6, 0xA9278, 0xA96E6, 0xA987C,
    0xC10A0,
}
BIT1_SETTERS = {0xA8AC8, 0xA8B52}
BIT1_CLEARERS = {0xA8ADC, 0xA8B8C, 0xA8F18}
BIT1_STORE = {0xA6E5E}
EXPECT_411_REFS_N = 57
EXPECT_411_SITES_N = 45
EXPECT_411_SETTERS = {0x826B4, 0x83576, 0x8380E}
EXPECT_411_CLEARERS = {0x82EF0, 0x83812}
EXPECT_411_SITE_PCS = {
    0x826B4, 0x826B6, 0x82E88, 0x82EA6, 0x82EAE, 0x82EC8, 0x82ED2,
    0x82EF0, 0x83576, 0x83578, 0x836D8, 0x837AC, 0x837C6, 0x837D0,
    0x837F0, 0x837FC, 0x8380E, 0x83812, 0x839B4, 0x839DE, 0x84C1A,
    0x84C48, 0x84C50, 0x84C56, 0x84C6E, 0x84C7A, 0x85154, 0x853F4,
    0x85428, 0x8589E, 0x858D8, 0x858DE, 0x85B88, 0x85BA6, 0x85BCE,
    0x85D16, 0x85D2C, 0x85D2E, 0x85D6C, 0x85D82, 0x85DF6, 0x876CA,
    0x876DE, 0x876E6, 0x87718,
}


def check(name, cond, detail=""):
    ok = bool(cond)
    RESULTS.append({"name": name, "pass": ok, "detail": str(detail)})
    print(("PASS " if ok else "FAIL ") + name + ((" | " + str(detail)) if detail else ""), flush=True)
    return ok


def has(imap, pc, *needles):
    line = " ".join(imap.get(pc, "").lower().split())
    return bool(line) and all(" ".join(n.lower().split()) in line for n in needles)


def classify_bits(body, bit_mask):
    """返回（类别, op, imm, mask）；类别为 set/clear/preserve/store。"""
    parts = body.split(None, 1)
    mn = parts[0].split(":")[0]
    if mn in ("stb", "sth", "st"):
        return "store", mn, None, None
    if mn not in ("bandl", "bandh", "borl", "borh"):
        return None, mn, None, None
    toks = [t.strip() for t in parts[1].split(",")]
    imm = int(toks[0].lstrip("#"), 16) if toks[0].lower().startswith("#0x") else int(toks[0].lstrip("#"))
    if mn == "bandl":
        mask = (imm | 0xF0) & 0xFF
    elif mn == "bandh":
        mask = ((imm << 4) | 0x0F) & 0xFF
    elif mn == "borl":
        mask = imm & 0xFF
    else:
        mask = (imm << 4) & 0xFF
    if mn in ("bandl", "bandh"):
        new = bit_mask & mask
        if new == bit_mask:
            return "preserve", mn, imm, mask
        return "clear", mn, imm, mask
    if (mask & bit_mask) == 0:
        return "preserve", mn, imm, mask
    return "set", mn, imm, mask


def apply_body(body, old):
    parts = body.split(None, 1)
    mn = parts[0].split(":")[0]
    if mn in ("stb", "sth", "st"):
        return 0
    _, _, _, mask = classify_bits(body, 0x02)
    return (old & mask) if mn in ("bandl", "bandh") else (old | mask)


def model_8aa8(bit1, bit3, u16v, old81c, old3f0a4):
    if bit1:
        return 0xA8B92, old81c, old3f0a4
    if not bit3:
        return 0xA8B90, old81c, old3f0a4
    if u16v == 2:
        return 0xA8B2A, old81c, old3f0a4
    return 0xA8AD0, old81c | 0x02, 0


def oracle_8aa8(arom, bit1, bit3, u16v):
    import fr_emu
    mem = fr_emu.Mem()
    mem.load_rom(A_BASE, arom)
    seed = {
        0x3F81C: 0xA4 | (0x02 if bit1 else 0),
        0x3F411: 0x40 | (0x08 if bit3 else 0),
        0x41832: (u16v >> 8) & 0xFF, 0x41833: u16v & 0xFF,
        0x3F0A4: 0x6E,
    }
    for a, v in seed.items():
        mem.wr(a, 1, v & 0xFF)
    m = fr_emu.Fr(mem, fr_emu.TABLE)
    m.pc = 0xA8AA8
    m.r[13] = 0
    m.r[15] = 0x60000
    m.delay = None
    m.r[9] = 0x3F81C
    m.r[10] = 2
    m.r[11] = 0x3F0A4
    m.r[4] = 0x187
    stops = (0xA8AD0, 0xA8B2A, 0xA8B90, 0xA8B92)
    steps = 0
    while steps < 120 and m.pc not in stops:
        m.step()
        steps += 1
    return {
        "stop": m.pc, "done": m.pc in stops, "steps": steps,
        "81c": mem.rd(0x3F81C, 1), "3f0a4": mem.rd(0x3F0A4, 1),
    }


def oracle_slice(arom, start_pc, seed, regs, stop_pc):
    import fr_emu
    mem = fr_emu.Mem()
    mem.load_rom(A_BASE, arom)
    for a, v in seed.items():
        mem.wr(a, 1, v & 0xFF)
    m = fr_emu.Fr(mem, fr_emu.TABLE)
    m.pc = start_pc
    m.r[13] = 0
    m.r[15] = 0x60000
    m.delay = None
    for r, v in regs.items():
        m.r[r] = v
    steps = 0
    while steps < 64 and m.pc != stop_pc:
        m.step()
        steps += 1
    return {"stop": m.pc, "done": m.pc == stop_pc, "steps": steps,
            "val": mem.rd(regs.get("watch", 0x3F81C), 1)}


def run_slice(arom, start_pc, seed, regs, stop_pc, watch):
    import fr_emu
    mem = fr_emu.Mem()
    mem.load_rom(A_BASE, arom)
    for a, v in seed.items():
        mem.wr(a, 1, v & 0xFF)
    m = fr_emu.Fr(mem, fr_emu.TABLE)
    m.pc = start_pc
    m.r[13] = 0
    m.r[15] = 0x60000
    m.delay = None
    for r, v in regs.items():
        m.r[r] = v
    steps = 0
    while steps < 64 and m.pc != stop_pc:
        m.step()
        steps += 1
    return {"stop": m.pc, "done": m.pc == stop_pc, "steps": steps,
            "val": mem.rd(watch, 1)}


def static_and_oracle_audit(arom):
    imap = r281.ins_map_all(arom)
    refs = r281.r277.scan_immediate_refs(arom, 0x3F81C)
    defuse = r281.r277.scan_ptr_defuse(imap, 0x3F81C)
    sites = [(pc, text) for d in defuse for pc, text in d["writes"]]
    site_pcs = {pc for pc, _ in sites}
    nowrite = [d["ref_pc"] for d in defuse if not d["writes"]]
    ok_s1 = (
        len(refs) == EXPECT_REFS_N and len(defuse) == EXPECT_REFS_N
        and len(sites) == 27 and len(site_pcs) == 27
        and site_pcs == EXPECT_SITE_PCS and len(nowrite) == 45
    )
    check("S1：`[0x3F81C]` 直接引用恰 60 处、def-use 60 处、写指令恰 27 站（站点全集与预期一致），"
          "其余 45 处无写", ok_s1,
          "refs=%d defuse=%d sites=%d unique=%d nowrite=%d" % (
              len(refs), len(defuse), len(sites), len(site_pcs), len(nowrite)))

    classes = Counter()
    parsed = {}
    bad = []
    for pc, text in sites:
        cls, mn, imm, mask = classify_bits(text, 0x02)
        if cls is None:
            bad.append((hex(pc), text))
            continue
        classes[cls] += 1
        parsed[pc] = (cls, mn, imm, mask, text)
    ok_s2 = (
        not bad and set(parsed) == EXPECT_SITE_PCS
        and classes == Counter({"set": 2, "clear": 3, "store": 1, "preserve": 21})
        and {pc for pc, v in parsed.items() if v[0] == "set"} == BIT1_SETTERS
        and {pc for pc, v in parsed.items() if v[0] == "clear"} == BIT1_CLEARERS
        and {pc for pc, v in parsed.items() if v[0] == "store"} == BIT1_STORE
        and all(has(imap, pc, "borl #0x2") for pc in BIT1_SETTERS)
        and all(has(imap, pc, "bandl #0xd") for pc in BIT1_CLEARERS)
    )
    check("S2：27 个写站点分类为 set 2（`0xA8AC8/0xA8B52 borl #2`）、clear 3"
          "（`0xA8ADC/0xA8B8C/0xA8F18 bandl #0xD`）、store 1（`0xA6E5E stb` 初始化清零）、"
          "preserve 21；无不可解析站点",
          ok_s2, "classes=%s bad=%s" % (dict(classes), bad[:3]))

    p_ok = True
    for pc, text in sites:
        for old in range(256):
            new = apply_body(text, old)
            if pc in BIT1_SETTERS:
                p_ok &= ((new & 0x02) == 0x02)
            elif pc in BIT1_CLEARERS or pc in BIT1_STORE:
                p_ok &= ((new & 0x02) == 0)
            else:
                p_ok &= ((new & 0x02) == (old & 0x02))
    cf_bad = []
    for name, body in (("borl2", "borl #0x2, r9"), ("bandld", "bandl #0xd, r9"),
                       ("borl4", "borl #0x4, r9"), ("bandle", "bandl #0xe, r9")):
        changed = sum(1 for old in range(256)
                      if (apply_body(body, old) & 0x02) != (old & 0x02))
        cf_bad.append((name, changed))
    cf_map = dict(cf_bad)
    check("P1：纯函数遍历 27 站点 × 256 初值（6,912 组）：2 个 setter 恒置 bit1=1、"
          "3 个 clearer 与 1 个初始化 store 恒清 bit1=0、21 个 preserve 保持 old bit1；"
          "反事实 `borl #2`/`bandl #0xD` 各改变 128 个初值，误用 `borl #4`/`bandl #0xE` 均 0 改变，非恒真",
          p_ok and cf_map.get("borl2") == 128 and cf_map.get("bandld") == 128
          and cf_map.get("borl4") == 0 and cf_map.get("bandle") == 0,
          "class_ok=%s cf=%s" % (p_ok, cf_map))

    ok_s3 = (
        has(imap, 0xA8A98, "stm1 {r12,r13,r14,r15}")
        and has(imap, 0xA8AA8, "btstl #0x2, r9")
        and has(imap, 0xA8AAA, "bne cc=3, *230")
        and (0xA8AAA + 2 + 230 == 0xA8B92)
        and has(imap, 0xA8AAC, "ldi:20 #0x3f411, r0")
        and has(imap, 0xA8AB0, "btstl #0x8, r0")
        and has(imap, 0xA8AB2, "beq cc=2, *220")
        and (0xA8AB2 + 2 + 220 == 0xA8B90)
        and has(imap, 0xA8AB4, "ldi:20 #0x41832, r12")
        and has(imap, 0xA8AB8, "lduh r12, r0")
        and has(imap, 0xA8ABA, "cmp #0x2, r0")
        and has(imap, 0xA8ABC, "beq cc=2, *108")
        and (0xA8ABC + 2 + 108 == 0xA8B2A)
        and has(imap, 0xA8ABE, "ldi:20 #0x155, r0")
        and has(imap, 0xA8AC2, "bandl #0xd, r0")
        and has(imap, 0xA8AC4, "ldi:8 #0x0, r0")
        and has(imap, 0xA8AC6, "st r11, r0")
        and has(imap, 0xA8AC8, "borl #0x2, r9")
        and has(imap, 0xA8AD2, "ldi:20 #0x7, r0")
        and has(imap, 0xA8AD6, "btstl #0x2, r0")
        and has(imap, 0xA8AD8, "beq cc=2, *80")
        and (0xA8AD8 + 2 + 80 == 0xA8B2A)
        and has(imap, 0xA8ADA, "bandh #0xe, r10")
        and has(imap, 0xA8ADC, "bandl #0xd, r9")
        and has(imap, 0xA8B2A, "ldi:20 #0x4561c, r0")
        and has(imap, 0xA8B2E, "borl #0x1, r0")
        and has(imap, 0xA8B3C, "ldi:20 #0xa986e, r0")
        and has(imap, 0xA8B40, "st r11, r0")
        and has(imap, 0xA8B50, "bandh #0xe, r9")
        and has(imap, 0xA8B52, "borl #0x2, r9")
        and has(imap, 0xA8B54, "ldi:20 #0x7, r0")
        and has(imap, 0xA8B58, "btstl #0x2, r0")
        and has(imap, 0xA8B5A, "beq cc=2, *26")
        and has(imap, 0xA8B5C, "ldi:20 #0x3f81d, r8")
        and has(imap, 0xA8B60, "borl #0x1, r8")
        and has(imap, 0xA8B62, "borh #0x1, r9")
        and has(imap, 0xA8B76, "ldi:20 #0xa719a, r12")
        and has(imap, 0xA8B82, "ldi:20 #0xa7f10, r12")
        and has(imap, 0xA8B86, "call r12")
        and has(imap, 0xA8B88, "cmp #0x0, r4")
        and has(imap, 0xA8B8A, "beq cc=2, *6")
        and has(imap, 0xA8B8C, "bandl #0xd, r9")
        and has(imap, 0xA8B90, "call op5=0, *894")
        and (0xA8B92 + 894 == 0xA8F10)
        and has(imap, 0xA8F14, "ldi:20 #0x3f81c, r4")
        and has(imap, 0xA8F18, "bandl #0xd, r4")
        and has(imap, 0xA8F1A, "bandh #0xe, r4")
    )
    check("S3：`0xA8A98` 入口 `0xA8AA8 btstl #2,r9` 测 `[0x3F81C]` bit1，bit1=1 经 "
          "`0xA8AAA bne` 早退到 `0xA8B92`（→不写）；bit1=0 时 `0xA8AB0 btstl #8,r0` 测 "
          "`[0x3F411]` bit3，0 经 `0xA8AB2 beq` 跳到 `0xA8B90 call 0xA8F10`（其 `0xA8F18` "
          "清 bit1）；bit3=1 时 `0xA8ABA cmp #2` 判 `[0x41832]`，等于 2 经 `0xA8ABC beq` "
          "跳到 `0xA8B2A` 跳过 `0xA8AC8`，否则清 `[0x155]` bit1、`0xA8AC6 st r11,r0` 清 "
          "`[0x3F0A4]` 并在 `0xA8AC8 borl #2,r9` 置 bit1；`0xA8AD6 btstl #2,[0x7]` 为 1 时 "
          "`0xA8ADC` 先清 bit1；`0xA8B50` 保留 bit1 后 `0xA8B52` 再置 bit1，`0xA8B86 call "
          "0xA7F10` 后 r4 非零由 `0xA8B8C` 清 bit1",
          ok_s3)

    refs411 = r281.r277.scan_immediate_refs(arom, 0x3F411)
    defuse411 = r281.r277.scan_ptr_defuse(imap, 0x3F411)
    sites411 = [(pc, text) for d in defuse411 for pc, text in d["writes"]]
    pcs411 = {pc for pc, _ in sites411}
    cls411 = Counter()
    set411 = set()
    clr411 = set()
    store411 = set()
    bad411 = []
    for pc, text in sites411:
        cls, mn, imm, mask = classify_bits(text, 0x08)
        if cls is None:
            bad411.append((hex(pc), text))
            continue
        cls411[cls] += 1
        if cls == "set":
            set411.add(pc)
        elif cls == "clear":
            clr411.add(pc)
        elif cls == "store":
            store411.add(pc)
    ok_s4 = (
        len(refs411) == EXPECT_411_REFS_N and len(defuse411) == EXPECT_411_REFS_N
        and len(sites411) == EXPECT_411_SITES_N and len(pcs411) == EXPECT_411_SITES_N
        and pcs411 == EXPECT_411_SITE_PCS and not bad411
        and cls411 == Counter({"set": 3, "clear": 2, "store": 1, "preserve": 39})
        and store411 == {0x836D8}
        and set411 == EXPECT_411_SETTERS and clr411 == EXPECT_411_CLEARERS
        and all(has(imap, pc, "borl #0x8") for pc in EXPECT_411_SETTERS)
        and all(has(imap, pc, "bandl #0x7") for pc in EXPECT_411_CLEARERS)
    )
    check("S4：上游 `[0x3F411]` 直接引用 57 处、写指令 45 站；bit3 直接位操作置位点仅 "
          "`0x826B4/0x83576/0x8380E`（`borl #8`）、清位点仅 `0x82EF0/0x83812`（`bandl #7`），"
          "另有 1 处 def-use 过近似 store `0x836D8 stb r9,r0`（到达路径 r9=0x455D7，"
          "实际写 `[0x455D7]`，非 0x3F411 写者），其余 39 站保持 bit3",
          ok_s4, "refs=%d sites=%d classes=%s set=%s clr=%s store=%s bad=%s" % (
              len(refs411), len(sites411), dict(cls411),
              sorted(hex(x) for x in set411), sorted(hex(x) for x in clr411),
              sorted(hex(x) for x in store411), bad411[:3]))

    # O1：入口门链 16 组（[0x155] 位于 emu 低地址 MMIO 区，写入被桩丢弃，仅静态核其清零）
    bad1 = []
    n1 = 0
    for bit1 in (0, 1):
        for bit3 in (0, 1):
            for u16v in (0, 2, 3, 0xFFFF):
                old81c = 0xA4 | (0x02 if bit1 else 0)
                estop, e81c, e3f0a4 = model_8aa8(bit1, bit3, u16v, old81c, 0x6E)
                r = oracle_8aa8(arom, bit1, bit3, u16v)
                n1 += 1
                if (not r["done"] or r["stop"] != estop
                        or r["81c"] != e81c or r["3f0a4"] != e3f0a4):
                    bad1.append((bit1, bit3, hex(u16v),
                                 hex(r["stop"]), hex(r["81c"]), hex(r["3f0a4"]),
                                 hex(estop), hex(e81c), hex(e3f0a4)))
    check("O1：真实 ROM 入口段 `0xA8AA8..0xA8B92` 对 `[0x3F81C]` bit1 × `[0x3F411]` bit3 × "
          "`[0x41832]` ∈ {0,2,3,0xFFFF} 共 16 组：bit1=1 早退 `0xA8B92` 不改写；"
          "bit1=0 & bit3=0 跳 `0xA8B90`；bit3=1 & u16==2 跳 `0xA8B2A`；仅 bit3=1 & u16!=2 "
          "落到 `0xA8AD0` 前置位并清 `[0x3F0A4]`（`[0x155]` 为 emu 低地址 MMIO，静态断言 "
          "`0xA8AC2 bandl #0xD` 清 bit1）；0 失配",
          len(bad1) == 0, "n=%d bad=%s" % (n1, bad1[:2]))

    # O2：0xA8B50..0xA8B54 置位并保持既位
    bad2 = []
    for old in range(256):
        r = run_slice(arom, 0xA8B50, {0x3F81C: old}, {9: 0x3F81C}, 0xA8B54, 0x3F81C)
        exp = (old & 0xEF) | 0x02
        if not r["done"] or r["val"] != exp:
            bad2.append((hex(old), hex(r["val"]), hex(exp), hex(r["stop"])))
    check("O2：真实 ROM `0xA8B50 bandh #0xE,r9` + `0xA8B52 borl #2,r9` 对 `[0x3F81C]` "
          "全部 256 初值：清 bit4、置 bit1，其余位保持；0 失配",
          len(bad2) == 0, "n=256 bad=%s" % bad2[:2])

    # O3：0xA8F14..0xA8F22 清 bit1 与 bit4
    bad3 = []
    for old in range(256):
        r = run_slice(arom, 0xA8F14, {0x3F81C: old}, {4: 0x3F81C}, 0xA8F22, 0x3F81C)
        exp = old & 0xED
        if not r["done"] or r["val"] != exp:
            bad3.append((hex(old), hex(r["val"]), hex(exp), hex(r["stop"])))
    check("O3：真实 ROM `0xA8F14..0xA8F22` 对 `[0x3F81C]` 256 初值：`0xA8F18 bandl #0xD` "
          "清 bit1、`0xA8F1A bandh #0xE` 清 bit4，其余位保持；0 失配",
          len(bad3) == 0, "n=256 bad=%s" % bad3[:2])

    # O4：0xA8ADC / 0xA8B8C 清 bit1
    bad4 = []
    for start, stop in ((0xA8ADC, 0xA8ADE), (0xA8B8C, 0xA8B8E)):
        for old in range(256):
            r = run_slice(arom, start, {0x3F81C: old}, {9: 0x3F81C}, stop, 0x3F81C)
            exp = old & 0xFD
            if not r["done"] or r["val"] != exp:
                bad4.append((hex(start), hex(old), hex(r["val"]), hex(exp), hex(r["stop"])))
    check("O4：真实 ROM `0xA8ADC bandl #0xD,r9` 与 `0xA8B8C bandl #0xD,r9` 两处各对 "
          "256 初值清 bit1 并保留其余位（共 512 组）；0 失配",
          len(bad4) == 0, "n=512 bad=%s" % bad4[:2])

    # M1：入口门模型 16 组合 + 反例
    m_ok = True
    for bit1 in (0, 1):
        for bit3 in (0, 1):
            for u16v in (0, 2, 3, 0xFFFF):
                stop, v81c, v3f = model_8aa8(
                    bit1, bit3, u16v, 0xA4 | (0x02 if bit1 else 0), 0x6E)
                m_ok &= stop in (0xA8AD0, 0xA8B2A, 0xA8B90, 0xA8B92)
                if bit1:
                    m_ok &= (stop == 0xA8B92 and v81c == 0xA6 and v3f == 0x6E)
                elif not bit3:
                    m_ok &= (stop == 0xA8B90 and v81c == 0xA4)
                elif u16v == 2:
                    m_ok &= (stop == 0xA8B2A and v81c == 0xA4)
                else:
                    m_ok &= (stop == 0xA8AD0 and v81c == 0xA6 and v3f == 0)
    m_cf = (
        model_8aa8(0, 0, 3, 0xA4, 0x6E)[0] == 0xA8B90
        and model_8aa8(0, 1, 2, 0xA4, 0x6E)[0] == 0xA8B2A
        and model_8aa8(0, 1, 3, 0xA4, 0x6E)[0] == 0xA8AD0
        and model_8aa8(1, 1, 3, 0xA6, 0x6E)[0] == 0xA8B92
    )
    check("M1：入口门纯函数对 bit1 × bit3 × `[0x41832]` 16 组合给出与真实 ROM 一致的四出口"
          "（`0xA8B92`/`0xA8B90`/`0xA8B2A`/`0xA8AD0`）；反例仅 bit3=1 & u16!=2 置位，"
          "bit3=0 或 u16=2 或 bit1=1 均不置位，非恒真",
          m_ok and m_cf)

    METRICS["static"] = {
        "refs_n": len(refs), "defuse_n": len(defuse), "sites_n": len(sites),
        "nowrite_n": len(nowrite), "classes": dict(classes),
        "setters": sorted(hex(x) for x in BIT1_SETTERS),
        "clearers": sorted(hex(x) for x in BIT1_CLEARERS),
        "store": sorted(hex(x) for x in BIT1_STORE),
        "refs_411_n": len(refs411), "sites_411_n": len(sites411),
        "classes_411": dict(cls411),
        "oracle_o1_n": n1, "oracle_o1_bad": len(bad1),
        "oracle_o2_bad": len(bad2), "oracle_o3_bad": len(bad3),
        "oracle_o4_bad": len(bad4),
    }


def run_case(arom, tag, regpcs, stw_addr, stw_len, targets):
    global WORK_ROOT
    r281.r277.WORK_ROOT = WORK_ROOT
    return r281.r277.run_bridge_case(arom, "r282" + tag, regpcs, stw_addr, stw_len, targets)


def parse_counts(c):
    return {(int(pc, 16) if isinstance(pc, str) else pc): len(v)
            for pc, v in c["a_reg"].items()}


def bridge_summary_ok(c):
    return (
        r281.r277.bridge_ok(c)
        and c["snap_b"].get("mode") == 2
        and c["snap_b"].get("t7_state") == "0x100004"
        and c["snap_b"].get("done") == "0x0"
        and c["snap_b"].get("d44b_4") == "40000040"
        and len(c["b_reg"].get("0x17b15a", [])) == 1
    )


def dynamic_audit(arom):
    c1 = run_case(arom, "d1", (0xA8A98, 0xA8AC8, 0xA8B52),
                  0x3F81C, 1, (0x3F81C,))
    cnt1 = parse_counts(c1)
    rows1 = c1["a_stw"]
    pcs1 = {r["pc"] for r in rows1}
    setter_rows1 = [r for r in rows1 if r["pc"] in BIT1_SETTERS]
    allowed1 = EXPECT_SITE_PCS | {0x80518}
    ok_d1 = (
        bridge_summary_ok(c1)
        and cnt1.get(0xA8AC8, 0) == 0 and cnt1.get(0xA8B52, 0) == 0
        and bool(rows1) and all((r["old"] & 0x02) == 0 and (r["new"] & 0x02) == 0 for r in rows1)
        and not setter_rows1 and pcs1 <= allowed1
        and any(r["pc"] == 0xA6E5E and r["old"] == 0 and r["new"] == 0 for r in rows1)
    )
    check("D1：真实 A+B 桥 D1 中 `[0x3F81C]` bit1 两处置位点 `0xA8AC8/0xA8B52` 均 0 命中；"
          "`stw [0x3F81C]` 共 %d 行全部 old/new bit1=0、PC 落在静态写者集合∪启动 `0x80518`，"
          "含 `0xA6E5E` 初始化 old=new=0 行；桥末态 `phase=spi`、B `mode=2`、`D44B=40000040`、"
          "`0x17B15A` 唤醒 1 次" % len(rows1),
          ok_d1, "counts=%s rows=%d pcs=%s setter=%s bridge=%s" % (
              {hex(k): v for k, v in cnt1.items()}, len(rows1),
              {hex(k): v for k, v in Counter(r["pc"] for r in rows1).items()},
              setter_rows1[:2], c1["bridge"]))

    c2 = run_case(arom, "d2", (0x83576, 0x8380E, 0x83812),
                  0x3F411, 1, (0x3F411,))
    cnt2 = parse_counts(c2)
    rows2 = c2["a_stw"]
    pcs2 = {r["pc"] for r in rows2}
    setter_rows2 = [r for r in rows2 if r["pc"] in EXPECT_411_SETTERS]
    set_rows2 = [r for r in rows2
                 if (r["old"] & 0x08) == 0 and (r["new"] & 0x08) == 0x08]
    clr_rows2 = [r for r in rows2
                 if (r["old"] & 0x08) == 0x08 and (r["new"] & 0x08) == 0]
    keep_rows2 = [r for r in rows2
                  if (r["old"] & 0x08) == (r["new"] & 0x08)]
    allowed2 = (EXPECT_411_SITE_PCS - {0x836D8}) | {0x80518, 0x8270C}
    ok_d2 = (
        bridge_summary_ok(c2)
        and cnt2.get(0x83576, 0) == 0 and cnt2.get(0x8380E, 0) >= 1
        and cnt2.get(0x83812, 0) == 0 and 0x826B4 not in pcs2
        and bool(rows2) and len(set_rows2) == 1 and not clr_rows2
        and len(keep_rows2) == len(rows2) - len(set_rows2)
        and set_rows2[0]["pc"] == 0x8380E
        and pcs2 <= allowed2
    )
    check("D2：真实 A+B 桥 D2 中 `[0x3F411]` bit3 自然写者 `0x8380E` 命中 %d 次，"
          "首次把 bit3 从 0 置 1（old 0x%02X→new 0x%02X），其余 %d 行保持 bit3；"
          "`0x83576/0x83812/0x826B4` 均 0 命中、无 1→0 清位行；"
          "`stw [0x3F411]` 共 %d 行，PC 落在实际写者∪启动 `0x80518`∪运行期补漏 "
          "`0x8270C`（静态 def-use 未收录）；桥末态同 D1" % (
              cnt2.get(0x8380E, 0),
              set_rows2[0]["old"] if set_rows2 else -1,
              set_rows2[0]["new"] if set_rows2 else -1,
              len(keep_rows2), len(rows2)),
          ok_d2, "counts=%s rows=%d sets=%d clr=%d pcs=%s bridge=%s" % (
              {hex(k): v for k, v in cnt2.items()}, len(rows2),
              len(set_rows2), len(clr_rows2),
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
            "counts": {hex(k): v for k, v in cnt2.items()}, "stw_n": len(rows2),
            "stw_pcs": {hex(k): v for k, v in sorted(Counter(r["pc"] for r in rows2).items())},
            "bit3_set_rows": len(set_rows2), "bit3_clr_rows": len(clr_rows2),
            "bit3_first_set": (
                {"pc": hex(set_rows2[0]["pc"]), "old": set_rows2[0]["old"],
                 "new": set_rows2[0]["new"]} if set_rows2 else None),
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
    WORK_ROOT = tempfile.mkdtemp(prefix="r282_ab_")
    os.environ["TMPDIR"] = WORK_ROOT
    tempfile.tempdir = WORK_ROOT
    import fr_dis
    fr_dis.ANNOTATE = True
    arom = FWA.read_bytes()
    static_and_oracle_audit(arom)
    dynamic_audit(arom)
    ART_DIR.mkdir(parents=True, exist_ok=True)
    n_pass = sum(1 for r in RESULTS if r["pass"])
    n_fail = len(RESULTS) - n_pass
    artifact = {
        "round": 282, "pass": n_pass, "fail": n_fail, "results": RESULTS,
        "notes": NOTES[:80], "metrics": METRICS,
    }
    ART_JSON.write_text(json.dumps(artifact, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("SUMMARY pass=%d fail=%d artifact=%s" % (n_pass, n_fail, ART_JSON), flush=True)
    print("WORK_ROOT=%s" % WORK_ROOT, flush=True)
    return 0 if n_fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
