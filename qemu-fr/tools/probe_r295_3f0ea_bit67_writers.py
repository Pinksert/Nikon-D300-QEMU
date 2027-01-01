#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r295_3f0ea_bit67_writers.py — Round 295（P1 §1）

本轮选点：`[0x3F0EA]` bit6/bit7 写者/清位/读门全集与自然零值——承接 R293
（bit1 writer1 下游门）与 R294（bit4/bit5 双边握手），闭合该字节高两位的
置位/清位/测试站点、bit6 条件门片、真实 ROM 零桩 Oracle、纯函数顺序模型与
真实 A+B 桥动态证据（自然末态 `0x30`，bit6/7=0/0）。纯只读取证，零 C/H
改动、零新增环境变量、零 RAM/flag/IRQ/协议帧注入。
"""
from __future__ import annotations

import json
import os
import re
import sys
import tempfile
import threading
import time
from collections import Counter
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
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402

QEMU = r268.QEMU
FWA = r268.FWA
FWB = r268.FWB
A_BASE = 0x80000
B_TID7_TCB = 0x68000244
TARGET = 0x3F0EA
GATE6 = 0x81892
GATE6_END = 0x818A2
TEST6_START, TEST6_END = 0xA1434, 0xA1446
SET6, CLR6 = 0x8189C, 0x818A0
SET7S = (0x81AD4, 0x82374)
CLR7S = (0x81F44, 0x81FF0)
TEST6 = 0xA143C
TEST7S = (0x8BEBA, 0x9F9F0, 0xA48F2, 0xA73A8, 0xA7716, 0xA8A2A)
NAME = "r295_3f0ea_bit67_writers"
ART_DIR = REPO / "results" / "analysis" / "artifacts" / NAME
ART_JSON = ART_DIR / (NAME + ".json")

NOTES: list = []
RESULTS: list = []
METRICS: dict = {}
WORK_ROOT = ""


def check(name, cond, detail=""):
    ok = bool(cond)
    RESULTS.append({"name": name, "pass": ok, "detail": str(detail)})
    print(("PASS " if ok else "FAIL ") + name + ((" | " + str(detail)) if detail else ""), flush=True)
    return ok


def set6(v):
    return (v | 0x40) & 0xFF


def clr6(v):
    return v & 0xBF


def set7(v):
    return (v | 0x80) & 0xFF


def clr7(v):
    return v & 0x7F


def gate6(v, g):
    return set6(v) if (g & 1) else clr6(v)


def pure_audit():
    bad = []
    changed = {"set6": 0, "clr6": 0, "set7": 0, "clr7": 0}
    ops = {"set6": set6, "clr6": clr6, "set7": set7, "clr7": clr7}
    cases = 0
    for name, fn in ops.items():
        for v in range(256):
            cases += 1
            got = fn(v)
            if got != v:
                changed[name] += 1
            if (got & 0x3F) != (v & 0x3F):
                bad.append((name, v, got))
    gate_changed = 0
    for g in (0, 1):
        for v in range(256):
            cases += 1
            got = gate6(v, g)
            if got != v:
                gate_changed += 1
            exp = (v | 0x40) if g else (v & 0xBF)
            if got != exp or (got & 0x3F) != (v & 0x3F):
                bad.append(("gate6", g, v, got))
    cf = {
        "natural": 0x30,
        "nat_bits67": (0x30 >> 6) & 3,
        "set6_30": set6(0x30), "set7_30": set7(0x30),
        "set6_set7_30": set6(set7(0x30)),
        "clr6_f0": clr6(0xF0), "clr7_f0": clr7(0xF0),
        "gate6_30_g0": gate6(0x30, 0), "gate6_30_g1": gate6(0x30, 1),
        "gate6_70_g0": gate6(0x70, 0), "gate6_70_g1": gate6(0x70, 1),
        "gate6_b0_g0": gate6(0xB0, 0), "gate6_b0_g1": gate6(0xB0, 1),
        "idempotent6": set6(set6(0x30)) == set6(0x30) == 0x70,
        "idempotent7": set7(set7(0x30)) == set7(0x30) == 0xB0,
    }
    ok = (
        not bad and cases == 1536
        and changed == {"set6": 128, "clr6": 128, "set7": 128, "clr7": 128}
        and gate_changed == 256
        and cf["nat_bits67"] == 0
        and cf["set6_30"] == 0x70 and cf["set7_30"] == 0xB0
        and cf["set6_set7_30"] == 0xF0
        and cf["clr6_f0"] == 0xB0 and cf["clr7_f0"] == 0x70
        and cf["gate6_30_g0"] == 0x30 and cf["gate6_30_g1"] == 0x70
        and cf["gate6_70_g0"] == 0x30 and cf["gate6_70_g1"] == 0x70
        and cf["gate6_b0_g0"] == 0xB0 and cf["gate6_b0_g1"] == 0xF0
        and cf["idempotent6"] and cf["idempotent7"]
    )
    METRICS["P1"] = {"cases": cases, "changed": changed, "gate_changed": gate_changed,
                     "bad": bad[:4], "cf": cf}
    check(
        "P1：纯函数 `set6(v)=v|0x40`/`clr6(v)=v&0xBF`/`set7(v)=v|0x80`/`clr7(v)=v&0x7F` "
        "与条件门 `gate6(v,g)` 非恒真——1024 组单步各 128 组改变、512 组 gate 中 256 组改变、"
        "全部保留 bits0..5；自然 `0x30` 高两位=0，反事实 set6=0x70/set7=0xB0/双置=0xF0、"
        "clr6(0xF0)=0xB0/clr7(0xF0)=0x70，`gate6(0x30,1)=0x70`/`gate6(0x70,0)=0x30`/"
        "`gate6(0xB0,0)=0xB0`/`gate6(0xB0,1)=0xF0`",
        ok,
        "cases=%d changed=%s gate_changed=%d cf=%s bad=%s" % (
            cases, changed, gate_changed,
            {k: (hex(v) if isinstance(v, int) else v) for k, v in cf.items()}, bad[:3]),
    )


def static_audit(arom):
    imap = r293.disasm_map(arom)
    fr_dis.ANNOTATE = True
    starts, hits = r293.scan_effective_accesses(imap)
    uniq = {p: v[0] for p, v in hits.items()}
    kinds = Counter(v["kind"] for v in uniq.values())
    set6s, clr6s, set7s, clr7s = set(), set(), set(), set()
    tests6, tests7, other_bits = set(), set(), []
    for p, h in uniq.items():
        ins = h["ins"]
        mn = ins.split(None, 1)[0]
        toks = [t.strip() for t in ins.split(None, 1)[1].split(",")]
        if h["kind"] == "bit":
            imm = int(toks[0][1:], 16)
            act, bs = r293.bitop_bits(mn, imm)
            if act == "set":
                if 6 in bs:
                    set6s.add(p)
                if 7 in bs:
                    set7s.add(p)
            else:
                if 6 in bs:
                    clr6s.add(p)
                if 7 in bs:
                    clr7s.add(p)
            if 6 not in bs and 7 not in bs:
                other_bits.append(p)
        elif h["kind"] == "test":
            imm = int(toks[0][1:], 16)
            mask = imm if mn == "btstl" else ((imm << 4) & 0xFF)
            if mask & 0x40:
                tests6.add(p)
            if mask & 0x80:
                tests7.add(p)
    s1_ok = (
        len(starts) == 426 and len(uniq) == 62 and kinds["bit"] == 19
        and kinds["test"] == 43 and kinds.get("store", 0) == 0
        and kinds.get("read", 0) == 0
        and set6s == {SET6} and clr6s == {CLR6}
        and set7s == set(SET7S) and clr7s == set(CLR7S)
        and tests6 == {TEST6} and tests7 == set(TEST7S)
        and len(other_bits) == 13
    )
    METRICS["S1"] = {
        "starts": len(starts), "sites": len(uniq), "kinds": dict(kinds),
        "set6": sorted(hex(x) for x in set6s), "clr6": sorted(hex(x) for x in clr6s),
        "set7": sorted(hex(x) for x in set7s), "clr7": sorted(hex(x) for x in clr7s),
        "tests6": sorted(hex(x) for x in tests6), "tests7": sorted(hex(x) for x in tests7),
        "other_bit_writers": len(other_bits),
    }
    check(
        "S1：bit6/bit7 写者与测试全集——同页 426 起点/62 站点（19 位写者 + 43 位测试，"
        "无 full-byte store/load）；bit6 置位仅 `0x8189C`、清位仅 `0x818A0`；bit7 置位仅 "
        "`0x81AD4`/`0x82374`、清位仅 `0x81F44`/`0x81FF0`；bit6 测试仅 `0xA143C`，bit7 测试 "
        "6 处 `0x8BEBA/0x9F9F0/0xA48F2/0xA73A8/0xA7716/0xA8A2A`；其余 13 个位写者均不触 "
        "bit6/bit7",
        s1_ok,
        "starts=%d sites=%d kinds=%s set6=%s clr6=%s set7=%s clr7=%s tests6=%s tests7=%s other=%d" % (
            len(starts), len(uniq), dict(kinds), sorted(hex(x) for x in set6s),
            sorted(hex(x) for x in clr6s), sorted(hex(x) for x in set7s),
            sorted(hex(x) for x in clr7s), sorted(hex(x) for x in tests6),
            sorted(hex(x) for x in tests7), len(other_bits)),
    )

    exp_anchor = {
        0x81892: "ldi:20 #0x3f0ea, r0", 0x81896: "ldi:8 #0x1, r13",
        0x81898: "and r8, r13", 0x8189a: "beq cc=2, *4",
        0x8189c: "borh #0x4, r0", 0x8189e: "bra cc=0, *2",
        0x818a0: "bandh #0xb, r0", 0x818a2: "ldi:20 #0xa142c, r12",
        0x818a6: "call:d r12",
        0xa1434: "ldi:20 #0x3fa95, r0", 0xa1438: "ldi:20 #0x3f0ea, r1",
        0xa143c: "btsth #0x4, r1", 0xa143e: "beq cc=2, *4",
        0xa1440: "borh #0x8, r0", 0xa1442: "bra cc=0, *2",
        0xa1444: "bandh #0x7, r0",
        0x81a32: "ldi:20 #0x3f0ea, r9", 0x81a36: "ldi:20 #0x45571, r10",
        0x81a98: "btsth #0x8, r10", 0x81ac6: "borh #0x8, r10",
        0x81ad4: "borh #0x8, r9", 0x81ad6: "add #0x1, r9",
        0x81ad8: "bandl #0xe, r9",
        0x81f40: "ldi:20 #0x3f0ea, r8", 0x81f44: "bandh #0x7, r8",
        0x81f46: "btstl #0x1, r8", 0x81f48: "beq cc=2, *134",
        0x81fe6: "ldi:20 #0x3f0ea, r4", 0x81fea: "mov r4, r0",
        0x81fec: "add #0x1, r0", 0x81fee: "bandl #0xb, r0",
        0x81ff0: "bandh #0x7, r4", 0x81ff2: "ldi:20 #0x3f410, r12",
        0x8233a: "ldi:20 #0x3f0ea, r8", 0x8233e: "ldi:20 #0x3f40c, r9",
        0x8234a: "btstl #0x4, r8", 0x8236e: "mov r8, r0",
        0x82370: "add #0x1, r0", 0x82372: "borh #0x8, r0",
        0x82374: "borh #0x8, r8", 0x82376: "add #0x1, r8",
        0x82378: "bandl #0xe, r8", 0x8237a: "bandl #0xd, r9",
    }
    bad_anchor = {hex(k): [imap.get(k), v] for k, v in exp_anchor.items()
                  if imap.get(k) != v}
    METRICS["S2"] = {"bad_anchors": bad_anchor, "exp_n": len(exp_anchor)}
    check(
        "S2：bit6 条件门与 bit7 四写者门片锚定——`0x81892..0x818A0` 置 `[0x3F0EA]` 指针后按 "
        "`r8&1` 分支：1 走 `0x8189C borh #4,r0`，0 走 `0x818A0 bandh #0xb,r0`，随后 "
        "`0x818A2` 调 `0xA142C`；`0xA143C btsth #4,r1` 按 bit6 更新 `[0x3FA95]` bit7；bit7 "
        "写者为 `0x81AD4`（`0x81A98` 测 `[0x45571]` bit7 后 `0x81AC6` 置位）/`0x82374`，"
        "清位为 `0x81F44`/`0x81FF0`（`bandh #7`）",
        not bad_anchor,
        "bad=%s" % bad_anchor,
    )

    boot = r293.oracle_boot_clear(arom)
    METRICS["O1"] = boot
    check(
        "O1：真实 A ROM 启动清零 Oracle（`0x80506..0x80520`）——%d 字 store 覆盖字 "
        "`0x3F0E8` 索引 %s，目标字节与整字归 0（bit6/bit7 初值 0/0），区外哨兵保持" % (
            boot["stores"], boot["hit"][0][0] if boot["hit"] else None),
        boot["done"] and boot["stores"] == 6732 and boot["hit"]
        and boot["hit"][0][0] == 58 and boot["target"] == 0 and boot["word"] == 0
        and boot["outside"] == 0x11 and boot["upper"] == 0x22,
        "done=%s steps=%d stores=%d hit=%s target=%02x word=%08x out=%02x upper=%02x" % (
            boot["done"], boot["steps"], boot["stores"], boot["hit"],
            boot["target"], boot["word"], boot["outside"], boot["upper"]),
    )

    o2_bad, path_counts = [], Counter()
    mem = r293.new_oracle_mem(arom)
    total = 0
    for g in (0, 1):
        for v in range(256):
            mem.wr(TARGET, 1, v)
            m = fr_emu.Fr(mem, fr_emu.TABLE)
            m.pc = GATE6
            m.r[14] = 0x7F004
            m.r[8] = g
            path = []
            for _ in range(20):
                path.append(m.pc)
                if m.pc == GATE6_END:
                    break
                m.step()
            total += 1
            exp = gate6(v, g)
            if mem.rd(TARGET, 1) != exp or m.pc != GATE6_END:
                o2_bad.append({"kind": "gate6", "g": g, "v": v, "pc": hex(m.pc),
                               "got": mem.rd(TARGET, 1), "exp": exp})
            path_counts[("gate6", len(path), path[4] if len(path) > 4 else None)] += 1
    writer_specs = (
        ("set6", SET6, 0, 0x8189E, set6),
        ("clr6", CLR6, 0, 0x818A2, clr6),
        ("set7a", 0x81AD4, 9, 0x81AD6, set7),
        ("set7b", 0x82374, 8, 0x82376, set7),
        ("clr7a", 0x81F44, 8, 0x81F46, clr7),
        ("clr7b", 0x81FF0, 4, 0x81FF2, clr7),
    )
    wcount = {}
    for tag, pc, rn, nxt, fn in writer_specs:
        wcount[tag] = 0
        for v in range(256):
            mem.wr(TARGET, 1, v)
            m = fr_emu.Fr(mem, fr_emu.TABLE)
            m.pc = pc
            m.r[rn] = TARGET
            m.step()
            total += 1
            exp = fn(v)
            if mem.rd(TARGET, 1) != exp or m.pc != nxt:
                o2_bad.append({"kind": tag, "v": v, "pc": hex(m.pc),
                               "got": mem.rd(TARGET, 1), "exp": exp})
            else:
                wcount[tag] += 1
    METRICS["O2"] = {"n": total, "bad": o2_bad[:4], "writers": wcount,
                     "paths": {"|".join(str(y) for y in k): v for k, v in path_counts.items()}}
    check(
        "O2：真实 ROM 零桩 Oracle（bit6 门 + 六写者）——`0x81892` 条件门 512 组（`r8&1=1` 得 "
        "`v|0x40`、`=0` 得 `v&0xBF`，路径分别经 `0x8189C`/`0x818A0`）；`0x8189C/0x818A0/"
        "`0x81AD4`/`0x82374`/`0x81F44`/`0x81FF0` 六写者各 256 字节单步共 1536 组，"
        "得 `v|0x40`/`v&0xBF`/`v|0x80`/`v|0x80`/`v&0x7F`/`v&0x7F`，0 失配",
        not o2_bad and total == 2048 and len(wcount) == 6
        and all(v == 256 for v in wcount.values()),
        "n=%d bad=%s wcount=%s paths=%s" % (total, o2_bad[:3], wcount,
                                            dict(path_counts)),
    )

    o3_bad = []
    o3_total = 0
    bit6_test_changed = 0
    for init in (0x55, 0xD5):
        for v in range(256):
            mem.wr(TARGET, 1, v)
            mem.wr(0x3FA95, 1, init)
            m = fr_emu.Fr(mem, fr_emu.TABLE)
            m.pc = TEST6_START
            path = []
            for _ in range(20):
                path.append(m.pc)
                if m.pc == TEST6_END:
                    break
                m.step()
            got = mem.rd(0x3FA95, 1)
            exp = (init | 0x80) if (v & 0x40) else (init & 0x7F)
            o3_total += 1
            if got != exp or m.pc != TEST6_END:
                o3_bad.append({"kind": "test6", "init": init, "v": v,
                               "pc": hex(m.pc), "got": got, "exp": exp})
            if got != init:
                bit6_test_changed += 1
    test6_pc_counts = {}
    test7_specs = (
        (0x8BEBA, 0, 0x8BF06, 0x8BEBE),
        (0x9F9F0, 1, 0x9F9F8, 0x9F9F4),
        (0xA48F2, 0, 0xA48F6, 0xA48FA),
        (0xA73A8, 0, 0xA73AC, 0xA73B2),
        (0xA7716, 0, 0xA771A, 0xA772C),
        (0xA8A2A, 0, 0xA8A2E, 0xA8A42),
    )
    test7_counts = {}
    for pc, rn, exp0, exp1 in test7_specs:
        cnt = {0: 0, 1: 0}
        for v in range(256):
            mem.wr(TARGET, 1, v)
            m = fr_emu.Fr(mem, fr_emu.TABLE)
            m.pc = pc
            m.r[rn] = TARGET
            m.step()
            m.step()
            bit7 = 1 if (v & 0x80) else 0
            o3_total += 1
            exp_pc = exp1 if bit7 else exp0
            if m.pc != exp_pc or mem.rd(TARGET, 1) != v:
                o3_bad.append({"kind": "test7", "pc": hex(pc), "v": v,
                               "next": hex(m.pc), "exp_next": hex(exp_pc),
                               "mem": mem.rd(TARGET, 1)})
            else:
                cnt[bit7] += 1
        test7_counts[hex(pc)] = cnt
    METRICS["O3"] = {"n": o3_total, "bad": o3_bad[:4],
                     "bit6_test_changed": bit6_test_changed,
                     "test7_counts": test7_counts}
    check(
        "O3：真实 ROM 读门 Oracle——bit6 读门 `0xA1434..0xA1446` 512 组（两种初始 "
        "`[0x3FA95]=0x55/0xD5` × 256 字节）按 bit6=1 置 bit7、bit6=0 清 bit7，"
        "实际变化 %d 组；bit7 六读门 `0x8BEBA/0x9F9F0/0xA48F2/0xA73A8/0xA7716/0xA8A2A` "
        "各 256 字节按 bit7 分到两支（各 128/128）且测试不改内存，0 失配" % bit6_test_changed,
        not o3_bad and o3_total == 2048 and bit6_test_changed == 256
        and all(v == {0: 128, 1: 128} for v in test7_counts.values()),
        "n=%d bad=%s bit6_changed=%d test7=%s" % (
            o3_total, o3_bad[:3], bit6_test_changed, test7_counts),
    )
    return imap, uniq


def run_bridge_case(arom):
    work = Path(tempfile.mkdtemp(prefix="r295_case_", dir=WORK_ROOT))
    fat_img = work / "fat.img"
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
    a_regpcs = (0x8189C, 0x81AD4, 0x82374)
    b_regpcs = (0x17B15A,)
    ag = []
    for i, pc in enumerate(a_regpcs, start=1):
        key = "fr-cpu.reglog-on-pc" if i == 1 else "fr-cpu.reglog-on-pc%d" % i
        ag += ["-global", "%s=0x%X" % (key, pc)]
    ag += [
        "-global", "fr-cpu.reglog-max=200000",
        "-global", "fr-cpu.stw-addr=0x3F0EA", "-global", "fr-cpu.stw-len=1",
        "-global", "fr-cpu.stw-max=20000",
        "-monitor", "unix:%s,server,nowait" % amon,
    ]
    bg = ["-S", "-global", "fr-cpu.reglog-on-pc=0x17B15A",
          "-global", "fr-cpu.reglog-max=200000",
          "-global", "fr-cpu.stw-addr=0x9F58D44B", "-global", "fr-cpu.stw-len=4",
          "-global", "fr-cpu.stw-max=200000",
          "-gdb", "tcp:127.0.0.1:%d" % pb_port,
          "-monitor", "unix:%s,server,nowait" % bmon]
    min_tick = 180
    max_wait = 25.0
    est_settle_wall = max(0.6, min_tick / 470.0) + 2.0
    runtime_b = est_settle_wall + max_wait + 14.0
    label = "r295_natural"
    br = SpiDuplexBridge(
        str(QEMU), str(FWA), str(FWB), runtime_a=2.45, runtime_b=runtime_b,
        reg_pc="0xAD0B0", miso_fifo=False, spi_clock_ms=None,
        a_globals=ag, b_globals=bg, watch_a=wa, watch_b=wb,
        a_uart1_late_pairs=12, a_uart1_late_start_s=12.0, a_uart1_late_period_s=2.0,
    )
    box = {}
    th = threading.Thread(target=lambda: box.setdefault("res", br.run(label=label)), daemon=True)
    t_thread0 = time.time()
    th.start()
    hb = ha = gb = None
    settle = {}
    hijack = {"tries": 0}
    passive = {}
    snap_b = {}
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
                    "ok": fs_v == 3 and bool(d442_v & 0x20) and bool(f7_v & 0x2),
                    "wall_after_boot_s": round(time.time() - b_boot_s, 3),
                }
                if ha is not None:
                    a_bytes["settle"] = {
                        "3f0ea_1": r269.hmp_read(ha, work, 0x3F0EA, 1, "a_3f0ea_s").hex(),
                        "3f0e8_4": r269.hmp_read(ha, work, 0x3F0E8, 4, "a_3f0e8_s").hex(),
                    }
                break
        ld_b = None
        for _ in range(60):
            ds = sorted(Path(WORK_ROOT).glob("d300_ab_spi_%s_*" % label),
                        key=lambda p: p.stat().st_mtime, reverse=True)
            if ds and (Path(ds[0]) / "b.log").exists():
                ld_b = Path(ds[0]) / "b.log"
                break
            time.sleep(0.05)
        pos = ld_b.stat().st_size if ld_b and ld_b.exists() else 0
        t_hij = time.time()
        if settle.get("ok"):
            tries, prev_st = r268.hijack_blocked_task(gb, B_TID7_TCB, 6, tramp)
            hijack = {"tries": tries, "prev_state": prev_st}
            gb.cont()
        loop_seen_s = None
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
                if sz > pos:
                    with open(ld_b, "rb") as f:
                        f.seek(pos)
                        chunk = f.read(min(sz - pos, 4 * 1024 * 1024)).decode("utf-8", "replace")
                    pos = sz
                    if loop_seen_s is None and re.search(r"pc=0x0*17b15a\b", chunk.lower()):
                        loop_seen_s = round(el, 3)
            if loop_seen_s is not None and el >= loop_seen_s + 0.25:
                break
        passive.update({"wall_s": round(time.time() - t_hij, 3),
                        "postwake_loop_seen_s": loop_seen_s})
        snap_b = {
            "d44b_4": r269.hmp_read(hb, work, 0x9F58D44B, 4, "finb").hex(),
            "mode": r269.hmp_u32(hb, work, 0x9F59F8B8, "finb"),
            "t7_state": hex(r269.hmp_u32(hb, work, B_TID7_TCB + 8, "finb")),
            "done": hex(r269.hmp_u32(hb, work, 0x9F7F0204, "finb")),
        }
        if ha is not None:
            a_bytes["end"] = {
                "3f0ea_1": r269.hmp_read(ha, work, 0x3F0EA, 1, "a_3f0ea_e").hex(),
                "3f0e8_4": r269.hmp_read(ha, work, 0x3F0E8, 4, "a_3f0e8_e").hex(),
            }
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
    a_stw = r293.parse_a_stw_target(la, TARGET)
    _, b_reg, _ = r269.parse_b_events(lb, b_regpcs)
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
        "a_stw": a_stw, "b_reg": {hex(p): v for p, v in b_reg.items()},
        "mosi_frames_hex": [f.hex() for _, f in mosi_frames],
        "tramp_done_pc": done_pc,
    }


def dynamic_audit(arom, imap, uniq):
    d = run_bridge_case(arom)
    METRICS["dynamic"] = d
    a_reg = d["a_reg"]
    counts = {k: len(v) for k, v in a_reg.items()}
    rows = d["a_stw"]
    setb = d["a_bytes"].get("settle", {})
    endb = d["a_bytes"].get("end", {})
    p_end = int(endb.get("3f0ea_1", "30"), 16) if endb.get("3f0ea_1") else None
    p_set = int(setb.get("3f0ea_1", "00"), 16) if setb.get("3f0ea_1") else None
    w_end = endb.get("3f0e8_4")
    w_set = setb.get("3f0e8_4")
    expected_pcs = [0x80518, 0x8257E, 0x825C6, 0x825E0, 0x82600]
    seq_pcs = [r["pc"] for r in rows]
    hi_ok = all((r["old"] & 0xC0) == 0 and (r["new"] & 0xC0) == 0 for r in rows)
    reg_zero = all(counts.get(hex(p), 0) == 0 for p in (0x8189C, 0x81AD4, 0x82374))
    ok_d1 = (
        d["bridge_done"] and d["bridge"] and d["bridge"]["phase"] == "spi"
        and d["settle"].get("ok") and d["hijack"].get("tries", 0) >= 1
        and len(rows) == 5 and seq_pcs == expected_pcs and hi_ok
        and p_set == 0x00 and p_end == 0x30
        and ((p_set or 0) & 0xC0) == 0 and ((p_end or 0) & 0xC0) == 0
        and reg_zero
    )
    check(
        "D1：真实 A+B 桥只读 `stw [0x3F0EA]` 精确 5 行顺序 `%s`——全部 old/new 高两位 "
        "`0xC0` 为 0，HMP settle/末态 `[0x3F0EA]=0x%02X/0x%02X`（bit6/7=0/0）；reglog "
        "`0x8189C/0x81AD4/0x82374` 命中计数 %s 均为 0" % (
            [hex(x) for x in seq_pcs], p_set if p_set is not None else 0,
            p_end if p_end is not None else 0, counts),
        ok_d1,
        "rows=%s a_bytes=%s counts=%s bridge=%s" % (
            [(hex(r["pc"]), hex(r["old"]), hex(r["new"])) for r in rows],
            d["a_bytes"], counts, d["bridge"]),
    )
    b44 = bytes.fromhex(d["snap_b"].get("d44b_4", "00000000"))
    n_wake = len(d["b_reg"].get(hex(0x17B15A), []))
    ok_d2 = (
        "0e03400000ae" in d["mosi_frames_hex"]
        and b44[:1] == b"\x40"
        and d["snap_b"].get("mode") == 2
        and d["snap_b"].get("t7_state") == "0x100004"
        and d["snap_b"].get("done") == "0x0"
        and n_wake >= 1
    )
    check(
        "D2：零回归对照——线上应答仍含 `0e03400000ae`，B `D44B..D44E=40 00 00 40`、"
        "mode=2、t7_state=0x100004、done=0、0x17B15A 唤醒命中 >=1 次",
        ok_d2,
        "snap_b=%s wake_n=%d" % (d["snap_b"], n_wake),
    )
    if p_end is not None:
        n6 = set6(p_end); n7 = set7(p_end)
        n67 = set6(set7(p_end))
        c6 = clr6(p_end); c7 = clr7(p_end)
    else:
        n6 = n7 = n67 = c6 = c7 = -1
    ok_d3 = (
        p_end == 0x30 and w_end is not None and w_set is not None
        and n6 == 0x70 and n7 == 0xB0 and n67 == 0xF0
        and c6 == 0x30 and c7 == 0x30
        and (p_end & 0xC0) == 0 and ((p_set or 0) & 0xC0) == 0
    )
    check(
        "D3：动态反事实——A settle/末态 `[0x3F0EA]=0x00/0x30`、字 "
        "`0x%08X/0x%08X`；从末态 `0x30` 回灌 `set6=0x70`/`set7=0xB0`/双置 `0xF0`，"
        "`clr6/clr7` 保持 `0x30`，高两位自然为 0 非恒真" % (
            int(w_set, 16) if w_set else 0, int(w_end, 16) if w_end else 0),
        ok_d3,
        "p_set=%s p_end=%s n6=%s n7=%s n67=%s c6=%s c7=%s" % (
            hex(p_set) if p_set is not None else None,
            hex(p_end) if p_end is not None else None,
            hex(n6) if n6 >= 0 else None, hex(n7) if n7 >= 0 else None,
            hex(n67) if n67 >= 0 else None, hex(c6) if c6 >= 0 else None,
            hex(c7) if c7 >= 0 else None),
    )
    return d


def main():
    global WORK_ROOT
    for p in (QEMU, FWA, FWB):
        if not Path(p).exists():
            print("ENV MISSING:", p, flush=True)
            sys.exit(2)
    WORK_ROOT = tempfile.mkdtemp(prefix="r295_ab_")
    os.environ["TMPDIR"] = WORK_ROOT
    tempfile.tempdir = WORK_ROOT
    fr_dis.ANNOTATE = True
    arom = FWA.read_bytes()
    _, uniq = static_audit(arom)
    pure_audit()
    imap = r293.disasm_map(arom)
    dynamic_audit(arom, imap, uniq)
    ART_DIR.mkdir(parents=True, exist_ok=True)
    n_pass = sum(1 for r in RESULTS if r["pass"])
    n_fail = len(RESULTS) - n_pass
    artifact = {
        "round": 295, "pass": n_pass, "fail": n_fail, "results": RESULTS,
        "notes": NOTES[:80], "metrics": METRICS,
    }
    ART_JSON.write_text(json.dumps(artifact, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("\nSUMMARY pass=%d fail=%d artifact=%s" % (n_pass, n_fail, ART_JSON), flush=True)
    sys.exit(0 if n_fail == 0 else 1)


if __name__ == "__main__":
    main()
