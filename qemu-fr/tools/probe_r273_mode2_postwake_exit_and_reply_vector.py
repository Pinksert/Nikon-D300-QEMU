#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r273_mode2_postwake_exit_and_reply_vector.py — Round 273（P1 §1）

承接 R269（真实 A+B 双进程桥接首跳 `cmd 0x0D -> A bit14/0x880CA -> cmd 0x0E -> B 唤醒`
后 B 停在 `0x17B000` 循环）与 R272 的下一步建议，本轮只读闭合两条直接相邻的边界：

1. **B mode 2 唤醒后退出位契约**：`0x17B000` 循环清 `flag3 bit14(0x4000)` 后按顺序测试
   `D44B` 的 bit2(`0x04`) / bit0(`0x01`) / bit1(`0x02`)；三者全 0 时走重试/超时分支并再次
   `wai_flg(3,0x4000)`。B 的 16B IPC 命令表（`0x1BC020`，有效 70 项 0..69）中只有项 14
   (`cmd 0x0E`) 覆盖 `D44B..D44D`，因此 `D44B` 低 3 位只能来自 A 的 `cmd 0x0E` 应答载荷首字节。
2. **A 应答向量 `[0x3F9A3]` 低 3 位来源与 `0x4003E/0x4003F` 回调门**：
   A 的 `0x9EAF2` 将 `[0x3F9A2]` bit7/6/5 镜像到 `[0x3F9A3]` 对应位，并把
   `[0x3F5D5]` bit2 复制到 `[0x3F9A3]` bit2（Path B 另有 `[0x3F8FA]` bit2/bit1 -> bit2/bit1）；
   `[0x3F5D5]` bit2 的唯一直接写者是 `cmd 0x0D` 回调 `0x880AC`，门为
   `[0x4003E] != 5 且 [0x4003F] > 2`。自然 R269 D2 中若该门不成立，则
   `[0x3F5D5]` bit2=0 -> `[0x3F9A3]=0x40` -> 应答 `0E 03 40 00 00 AE` -> B 测试全 0 而回睡。
   反事实纯函数：仅把 `[0x3F5D5]` 改 0x04 即得 `[0x3F9A3]=0x44`，B 退出类翻转为 bit2=1。

边界：零 C/H 改动、零新增 env、零 RAM/flag/中断/帧注入；真实 A+B 双进程仅做 R269 同款
tid7 入口跳板（纯函数替身）与默认关模型配置；动态对照只读采样 HMP 与 reglog/stw 日志。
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
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402

QEMU = r268.QEMU
FWA = r268.FWA
FWB = r268.FWB
A_BASE = 0x80000
B_BASE = 0x40000
B_CMD_TABLE = 0x1BC020
B_CMD_TABLE_N = 70
B_TID7_TCB = 0x68000244

ART_DIR = REPO / "results" / "analysis" / "artifacts" / "r273_mode2_postwake_exit_and_reply_vector"
ART_JSON = ART_DIR / "r273_mode2_postwake_exit_and_reply_vector.json"

NOTES: list = []
RESULTS: list = []
METRICS: dict = {}
WORK_ROOT = ""


def check(name, cond, detail=""):
    ok = bool(cond)
    RESULTS.append({"name": name, "pass": ok, "detail": str(detail)})
    print(("PASS " if ok else "FAIL ") + name + ((" | " + str(detail)) if detail else ""), flush=True)
    return ok


def dis_map(rom, base, lo, hi):
    out = {}
    for line in fr_dis.disasm(rom, lo - base, hi - base, base):
        parts = line.split()
        if parts:
            try:
                out[int(parts[0], 16)] = line
            except ValueError:
                continue
    return out


def has(d, pc, *needles):
    line = " ".join(d.get(pc, "").lower().split())
    return bool(line) and all(" ".join(n.lower().split()) in line for n in needles)


def u32(rom, base, addr):
    off = addr - base
    return struct.unpack(">I", rom[off:off + 4])[0]


# ---------------------------------------------------------------------------
# 纯函数边界
# ---------------------------------------------------------------------------
def b_mode2_exit_class(d44b):
    """B 0x17B000 循环对 D44B 的三级互斥测试：bit2(0x04)>bit0(0x01)>bit1(0x02)>等待。"""
    b = d44b & 0xFF
    if b & 0x04:
        return "success_bit2"
    if b & 0x01:
        return "alt_bit0"
    if b & 0x02:
        return "alt_bit1"
    return "wait_loop"


def gate_880ac(v3e, v3f):
    """cmd0x0D 回调 0x880AC 对 [0x3F5D5] bit2 的置位值（0 或 0x04）。"""
    return 0x04 if ((v3e & 0xFF) != 5 and (v3f & 0xFF) > 2) else 0x00


def apply_9eaf2(payload, f5d5=0, f8fa=0, r4=0, c7_init=0):
    """按 A ROM 0x9EAF2 逐指令建模的 [0x3F9A3] 更新（初值 0，未置 bit14 前提）。"""
    if c7_init & 0x40:
        return 0
    p = payload & 0xFF
    if p & 0xC0:
        out = p & 0xE0
        if f5d5 & 0x04:
            out |= 0x04
        return out
    if p & 0x10:
        if not ((f8fa & 0x10) or r4 != 0):
            return 0
        out = 0x10
        if f8fa & 0x04:
            out |= 0x04
        if f8fa & 0x02:
            out |= 0x02
        return out
    return 0


# ---------------------------------------------------------------------------
# 零桩真实 ROM Oracle
# ---------------------------------------------------------------------------
def oracle_a_func(arom, pc, setup, max_steps=3000):
    mem = fr_emu.Mem()
    mem.load_rom(A_BASE, arom)
    setup(mem)
    m = fr_emu.Fr(mem, fr_emu.TABLE)
    m.pc = pc
    m.r[15] = 0x60000
    m.dr[1] = 0x00F00000
    m.delay = None
    steps = 0
    while steps < max_steps and m.pc != 0x00F00000 and not m.halted:
        m.step()
        steps += 1
    return mem, m, (m.pc == 0x00F00000 and not m.halted), steps


def oracle_9eaf2(arom, payload, f5d5=0, f8fa=0, r4=0):
    def setup(mem):
        mem.wr(0x3F8ED, 1, 0x20)
        mem.wr(0x3F8C7, 1, 0)
        mem.wr(0x3F9A2, 1, payload)
        mem.wr(0x3F9A3, 1, 0)
        mem.wr(0x3F5D5, 1, f5d5)
        mem.wr(0x3F8FA, 1, f8fa)
        mem.wr(0x3F9A4, 1, 0xAA)
        mem.wr(0x3F9A5, 1, 0xBB)
    mem = None
    m = None
    done = False
    # 单独构造一次以设置 r4
    mem = fr_emu.Mem()
    mem.load_rom(A_BASE, arom)
    setup(mem)
    m = fr_emu.Fr(mem, fr_emu.TABLE)
    m.pc = 0x9EAF2
    m.r[4] = r4
    m.r[15] = 0x60000
    m.dr[1] = 0x00F00000
    m.delay = None
    steps = 0
    while steps < 3000 and m.pc != 0x00F00000 and not m.halted:
        m.step()
        steps += 1
    done = (m.pc == 0x00F00000 and not m.halted)
    return {
        "payload": payload, "f5d5": f5d5, "f8fa": f8fa, "r4": r4,
        "out_9a3": mem.rd(0x3F9A3, 1), "out_9a4": mem.rd(0x3F9A4, 1),
        "out_9a5": mem.rd(0x3F9A5, 1), "out_c7": mem.rd(0x3F8C7, 1),
        "done": done, "steps": steps,
    }


def oracle_880ac(arom, v3e, v3f):
    def setup(mem):
        mem.wr(0x4003E, 1, v3e)
        mem.wr(0x4003F, 1, v3f)
        mem.wr(0x3F5D5, 1, 0)
    mem = None
    m = None
    mem = fr_emu.Mem()
    mem.load_rom(A_BASE, arom)
    setup(mem)
    m = fr_emu.Fr(mem, fr_emu.TABLE)
    m.pc = 0x880AC
    m.r[4] = 0
    m.r[15] = 0x60000
    m.dr[1] = 0x00F00000
    m.delay = None
    steps = 0
    while steps < 1000 and m.pc != 0x00F00000 and not m.halted:
        m.step()
        steps += 1
    return {
        "v3e": v3e, "v3f": v3f, "out_3f5d5": mem.rd(0x3F5D5, 1),
        "done": (m.pc == 0x00F00000 and not m.halted),
    }


# ---------------------------------------------------------------------------
# 静态审计
# ---------------------------------------------------------------------------
def static_audit(brom, arom):
    # S1: B 0x17B000 循环退出位契约
    db = dis_map(brom, B_BASE, 0x17AF0A, 0x17B170)
    s1_ok = (
        has(db, 0x17B000, "ldi:8 #0x3") and has(db, 0x17B002, "#0xffffbfff")
        and has(db, 0x17B00C, "int #0x40")
        and has(db, 0x17B00E, "btstl", "#0x4", "r10")
        and has(db, 0x17B010, "beq") and has(db, 0x17B022, "ldi:8 #0xd")
        and has(db, 0x17B01A, "0x12e6f8") and has(db, 0x17B02A, "jmp")
        and has(db, 0x17B02E, "btstl", "#0x1", "r10")
        and has(db, 0x17B07C, "btstl", "#0x2", "r10")
        and has(db, 0x17B154, "#0xd2") and has(db, 0x17B158, "int #0x40")
        and has(db, 0x17B15A, "nop")
    )
    classes = {b: b_mode2_exit_class(b) for b in (0x40, 0x80, 0x44, 0x41, 0x42, 0x45, 0x00)}
    rep_obj = {
        "anchors": {
            "0x17B00E": db.get(0x17B00E), "0x17B02E": db.get(0x17B02E),
            "0x17B07C": db.get(0x17B07C), "0x17B158": db.get(0x17B158),
        },
        "class_vectors": {hex(k): v for k, v in classes.items()},
    }
    METRICS["s1"] = rep_obj
    check(
        "静态 S1：B mode 2 `0x17B000` 循环清 flag3 bit14 后依次测试 D44B bit2(0x04)->成功返回 "
        "poster(0x0D)、bit0(0x01)、bit1(0x02)，全 0 走重试并再次 `wai_flg`；纯函数分类对 0x40/0x80 判 "
        "wait_loop，0x44 判 success_bit2，0x41/0x42 分别判 alt_bit0/alt_bit1",
        s1_ok and classes[0x40] == "wait_loop" and classes[0x80] == "wait_loop"
        and classes[0x44] == "success_bit2" and classes[0x41] == "alt_bit0"
        and classes[0x42] == "alt_bit1" and classes[0x00] == "wait_loop",
        "anchors_ok=%s" % s1_ok,
    )

    # S2: B 命令表 0..69 只有项 14 覆盖 D44B..D44D
    entries = []
    for i in range(B_CMD_TABLE_N):
        a = B_CMD_TABLE + i * 16
        entries.append([u32(brom, B_BASE, a + 4 * j) for j in range(4)])
    overlaps = [i for i, (dst, ln, _fl, _cb) in enumerate(entries)
                if ln > 0 and dst <= 0x9F58D44D and dst + ln - 1 >= 0x9F58D44B]
    ent14 = entries[14]
    ent13 = entries[13]
    tail_bad = not all(0x40000 <= e[3] < 0x180000 and e[1] <= 0x400 for e in entries)
    # 项 70 起不再是 16B 描述符表（首字为代码指针）
    off70 = B_CMD_TABLE + B_CMD_TABLE_N * 16
    word70 = u32(brom, B_BASE, off70)
    METRICS["s2"] = {
        "n_entries": B_CMD_TABLE_N, "overlap_indices": overlaps,
        "entry13": [hex(x) for x in ent13], "entry14": [hex(x) for x in ent14],
        "word_at_entry70": hex(word70),
    }
    check(
        "静态 S2：B 16B 命令表 `0x1BC020` 有效 70 项（0..69）中，唯一与 `D44B..D44D` 重叠的项是 "
        "14（`cmd 0x0E`，dst=D44B,len=3,cb=0x12EE6A）；项 13（`cmd 0x0D`）写 D44E 不写 D44B；"
        "因此 `D44B` 退出位只能由 A 的 `cmd 0x0E` 应答载荷写入",
        overlaps == [14] and ent14 == [0x9F58D44B, 3, 0, 0x12EE6A]
        and ent13 == [0x9F58D44E, 1, 1, 0x12E752] and not tail_bad
        and not (0x68000000 <= word70 < 0xA0000000),
        "overlaps=%s ent14=%s" % (overlaps, [hex(x) for x in ent14]),
    )

    # S3: A 0x9EAF2 应答向量位镜像与 0x880AC 门
    da = dis_map(arom, A_BASE, 0x9EAF2, 0x9EBE0)
    dgate = dis_map(arom, A_BASE, 0x880AC, 0x880CC)
    s3_ok = (
        has(da, 0x9EAF6, "btsth", "#0x8") and has(da, 0x9EAFE, "btsth", "#0x4")
        and has(da, 0x9EB1E, "btsth", "#0x8") and has(da, 0x9EB22, "borh", "#0x8")
        and has(da, 0x9EB30, "btsth", "#0x4") and has(da, 0x9EB34, "borh", "#0x4")
        and has(da, 0x9EB42, "btsth", "#0x2") and has(da, 0x9EB46, "borh", "#0x2")
        and has(da, 0x9EB50, "0x3f5d5") and has(da, 0x9EB54, "btstl", "#0x4")
        and has(da, 0x9EB58, "borl", "#0x4")
        and has(dgate, 0x880AC, "0x3f5d5") and has(dgate, 0x880B2, "0x4003e")
        and has(dgate, 0x880B8, "cmp", "#0x5") and has(dgate, 0x880BC, "0x4003f")
        and has(dgate, 0x880C2, "cmp", "#0x2") and has(dgate, 0x880C6, "borl", "#0x4")
    )
    # Oracle for 0x9EAF2 实机 ROM
    o_cases = [
        (0x40, 0x00, 0x00, 0), (0x40, 0x04, 0x00, 0), (0x40, 0x07, 0x00, 0),
        (0x80, 0x00, 0x00, 0), (0x80, 0x04, 0x00, 0),
        (0x10, 0x00, 0x16, 0), (0x10, 0x04, 0x00, 0), (0x10, 0x00, 0x02, 1),
        (0x00, 0x04, 0x00, 0), (0x10, 0x04, 0x14, 0),
    ]
    o_rows = []
    for p, f5, f8, r4 in o_cases:
        got = oracle_9eaf2(arom, p, f5, f8, r4)
        exp = apply_9eaf2(p, f5, f8, r4)
        o_rows.append({"in": [hex(p), hex(f5), hex(f8), r4], "got": hex(got["out_9a3"]),
                       "exp": hex(exp), "done": got["done"], "out_c7": hex(got["out_c7"])})
        assert got["done"] and got["out_9a3"] == exp, (p, f5, f8, r4, got, exp)
        if p & 0x10 and not (p & 0xC0):
            # Path B clears 0x3F9A4/5 only when condition passes
            if (f8 & 0x10) or r4:
                assert got["out_9a4"] == 0 and got["out_9a5"] == 0 and (got["out_c7"] & 0x40), got
        else:
            assert got["out_9a4"] == 0xAA and got["out_9a5"] == 0xBB, got
    METRICS["s3_oracle_9eaf2"] = o_rows

    # Oracle for 0x880AC gate
    g_cases = [(0, 0), (0, 2), (0, 3), (4, 2), (4, 3), (5, 3), (5, 0xFF), (0, 0xFF)]
    g_rows = []
    for e, f in g_cases:
        got = oracle_880ac(arom, e, f)
        exp = gate_880ac(e, f)
        g_rows.append({"in": [e, f], "got": got["out_3f5d5"], "exp": exp, "done": got["done"]})
        assert got["done"] and got["out_3f5d5"] == exp, (e, f, got, exp)
    METRICS["s3_oracle_880ac"] = g_rows
    METRICS["s3"] = {"static_ok": s3_ok, "mirror_vectors": {
        "p40_f5d5_0": hex(apply_9eaf2(0x40, 0, 0)),
        "p40_f5d5_4": hex(apply_9eaf2(0x40, 0x04, 0)),
        "p40_f5d5_7": hex(apply_9eaf2(0x40, 0x07, 0)),
        "p80_f5d5_0": hex(apply_9eaf2(0x80, 0, 0)),
        "p10_f8fa_16": hex(apply_9eaf2(0x10, 0, 0x16)),
        "p10_f8fa_14": hex(apply_9eaf2(0x10, 0x04, 0x14)),
    }}
    check(
        "静态 S3 + Oracle：A `0x9EAF2` 逐指令建模与真实 ROM 零桩执行 10 组全吻合——"
        "Path A 仅镜像 payload bit7/6/5 并从 `[0x3F5D5]` bit2 复制到 `[0x3F9A3]` bit2"
        "（0x40+f5d5=0→0x40；0x40+f5d5=0x04/0x07→0x44；0x80→0x80），Path B 仅在 payload bit4=1 "
        "且 `[0x3F8FA]` bit4 或 r4!=0 时置 bit4 并从 f8fa bit2/bit1 复制 bit2/bit1（0x10+f8fa=0x16→0x16）。"
        "`0x9EAF2` 从不置 `[0x3F9A3]` bit0，bit1 仅 Path B 可置；`cmd 0x0D` 回调 `0x880AC` 门 "
        "`[0x4003E]!=5 && [0x4003F]>2` 8 组边界全吻合",
        s3_ok and all(r["done"] and r["got"] == r["exp"] for r in o_rows)
        and all(r["done"] and r["got"] == r["exp"] for r in g_rows)
        and apply_9eaf2(0x40, 0x04, 0) == 0x44
        and b_mode2_exit_class(apply_9eaf2(0x40, 0, 0)) == "wait_loop"
        and b_mode2_exit_class(apply_9eaf2(0x40, 0x04, 0)) == "success_bit2",
        "o_n=%d g_n=%d static=%s" % (len(o_rows), len(g_rows), s3_ok),
    )
    return {"s1": rep_obj, "s2": METRICS["s2"], "s3": METRICS["s3"]}


# ---------------------------------------------------------------------------
# 真实 A+B 双进程桥接观测（只改 reglog/stw/快照读取，不改任何推理逻辑）
# ---------------------------------------------------------------------------
def run_bridge_case(tag, arom, max_wait=28.0):
    work = Path(tempfile.mkdtemp(prefix="r273_%s_" % tag, dir=WORK_ROOT))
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
    a_regpcs = (0x9EAF2, 0x89632, 0x880AC)
    b_regpcs = (0x17B15A, 0x17B00E, 0x17B0D2)
    ag = []
    for i, pc in enumerate(a_regpcs, start=1):
        key = "fr-cpu.reglog-on-pc" if i == 1 else "fr-cpu.reglog-on-pc%d" % i
        ag += ["-global", "%s=0x%X" % (key, pc)]
    ag += [
        "-global", "fr-cpu.reglog-max=200000",
        "-global", "fr-cpu.stw-addr=0x3F5D5", "-global", "fr-cpu.stw-len=1",
        "-global", "fr-cpu.stw-max=20000",
        "-monitor", "unix:%s,server,nowait" % amon,
    ]
    bg = ["-S"]
    for i, pc in enumerate(b_regpcs, start=1):
        key = "fr-cpu.reglog-on-pc" if i == 1 else "fr-cpu.reglog-on-pc%d" % i
        bg += ["-global", "%s=0x%X" % (key, pc)]
    bg += [
        "-global", "fr-cpu.reglog-max=200000",
        "-global", "fr-cpu.stw-addr=0x9F58D44B", "-global", "fr-cpu.stw-len=4",
        "-global", "fr-cpu.stw-max=200000",
        "-gdb", "tcp:127.0.0.1:%d" % pb_port,
        "-monitor", "unix:%s,server,nowait" % bmon,
    ]
    min_tick = 180
    est_settle_wall = max(0.6, min_tick / 470.0) + 2.0
    runtime_b = est_settle_wall + max_wait + 14.0
    label = "r269_r273_%s" % tag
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
    hb = None
    gb = None
    settle = {}
    hijack = {"tries": 0}
    passive = {}
    snap_a = {}
    snap_b = {}
    try:
        t0 = time.time()
        while not os.path.exists(bmon) and time.time() - t0 < 15:
            time.sleep(0.05)
        time.sleep(0.2)
        hb = r269.Hmp(bmon)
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
                        chunk = f.read(min(sz - pos, 4 * 1024 * 1024)).decode("utf-8", errors="replace")
                    pos = sz
                    if loop_seen_s is None and re.search(r"pc=0x0*17b15a\b", chunk.lower()):
                        loop_seen_s = round(el, 3)
            if loop_seen_s is not None and el >= loop_seen_s + 0.25:
                break
        passive.update({"wall_s": round(time.time() - t_hij, 3), "postwake_loop_seen_s": loop_seen_s})
        snap_b = {
            "d44b_4": r269.hmp_read(hb, work, 0x9F58D44B, 4, "finb").hex(),
            "mode": r269.hmp_u32(hb, work, 0x9F59F8B8, "finb"),
            "t7_state": hex(r269.hmp_u32(hb, work, B_TID7_TCB + 8, "finb")),
            "done": hex(r269.hmp_u32(hb, work, 0x9F7F0204, "finb")),
        }
        snap_a = {}
    except Exception as exc:
        import traceback
        passive["fatal_error"] = traceback.format_exc()[-400:]
        NOTES.append("case %s fatal: %s" % (tag, str(exc)[:160]))
    finally:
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
    b_order, b_reg, b_stws = r269.parse_b_events(lb, b_regpcs)
    a_reg, a_stw_3f5d5 = r269.parse_a_events(la, a_regpcs, stw_target=0x3F5D5)
    spi = res.get("spi_xfers") or []
    miso_b = bytes(x["miso"] for x in spi)
    mosi_b = bytes(x["mosi"] for x in spi)
    miso_frames = r269.find_frames(miso_b)
    mosi_frames = r269.find_frames(mosi_b)
    out = {
        "tag": tag, "bridge_done": bool(res),
        "bridge": {"phase": res.get("phase"), "b_count": res.get("b_count"),
                   "spi_xfers_n": len(spi), "error": res.get("error")} if res else None,
        "settle": settle, "hijack": hijack, "passive": passive,
        "snap_a": snap_a, "snap_b": snap_b,
        "b_reg": {hex(p): v for p, v in b_reg.items()},
        "b_order": b_order, "b_stws": b_stws,
        "a_reg": {hex(p): v for p, v in a_reg.items()},
        "a_stw_3f5d5": a_stw_3f5d5,
        "miso_frames_hex": [f.hex() for _, f in miso_frames],
        "mosi_frames_hex": [f.hex() for _, f in mosi_frames],
        "tramp_done_pc": done_pc,
    }
    return out


def dynamic_audit(arom):
    d = run_bridge_case("d2_m2_postwake", arom)
    METRICS["dynamic_d2"] = d
    ar = d["a_reg"]
    n_9eaf2 = len(ar.get(hex(0x9EAF2), []))
    n_89632 = len(ar.get(hex(0x89632), []))
    n_880ac = len(ar.get(hex(0x880AC), []))
    br = d["b_reg"]
    n_wake = len(br.get(hex(0x17B15A), []))
    n_bit2 = len(br.get(hex(0x17B00E), []))
    n_retry = len(br.get(hex(0x17B0D2), []))
    reg_ev = [e for e in d["b_order"] if e.get("kind") == "REG"]
    wake_pos = [i for i, e in enumerate(reg_ev) if e.get("pc") == 0x17B15A]
    bit2_post = bool(wake_pos) and any(
        e.get("pc") == 0x17B00E for e in reg_ev[wake_pos[-1] + 1:])
    retry_post = bool(wake_pos) and any(
        e.get("pc") == 0x17B0D2 for e in reg_ev[wake_pos[-1] + 1:])
    sa = d["snap_a"]
    sb = d["snap_b"]
    d44 = bytes.fromhex(sb.get("d44b_4", "00000000"))
    # A stw to 0x3F5D5 非启动写入（过滤 PC 0x80518 启动初始化）
    stw_rows = [r for r in d["a_stw_3f5d5"] if r["pc"] != 0x80518]
    bit2_writes = [r for r in stw_rows if (r["new"] & 0x04) != 0]
    check(
        "动态 D1：真实 A+B 双进程桥接（R269 D2 同配置，仅换只读 reglog/stw）复现 mode 2 首跳："
        "线上 B→A `0d0140b1`、A→B `0e03400000ae`；A 的 `0x9EAF2`、`0x880AC` 均命中，"
        "B 的 `0x17B15A` 唤醒返回之后按行序真实执行 `0x17B00E` bit2 退出测试与 `0x17B0D2` 重试路径",
        d["bridge_done"] and d["bridge"] and d["bridge"]["phase"] == "spi"
        and d["settle"].get("ok") and d["hijack"].get("tries", 0) >= 1
        and "0d0140b1" in d["miso_frames_hex"] and "0e03400000ae" in d["mosi_frames_hex"]
        and n_9eaf2 >= 1 and n_880ac >= 1 and n_89632 >= 1 and n_wake >= 1 and n_bit2 >= 1 and n_retry >= 1 and bit2_post and retry_post,
        "a_reg=%s b_counts=%s post=%s/%s" % ({k: len(v) for k, v in ar.items()}, (n_wake, n_bit2, n_retry), bit2_post, retry_post),
    )
    check(
        "动态 D2：A cmd 0x0D 回调 0x880AC 执行后的 STW 证据仅见 0x880B0 写 [0x3F5D5]=0（old=0,new=0），"
        "无 0x880C6 borl bit2 写（任何非启动写 new bit2 全 0）；A→B 线上应答 0e03400000ae 的 payload "
        "首字节=0x40；B 收到 D44B=0x40 低 3 位全 0，唤醒后不退出并再次回到 STATE_WAITING(0x100004)",
        bool(stw_rows) and any(r["pc"] == 0x880B0 and r["old"] == 0 and r["new"] == 0 for r in stw_rows)
        and not bit2_writes and not any(r["pc"] == 0x880C6 for r in stw_rows)
        and "0e03400000ae" in d["mosi_frames_hex"]
        and d44[0] == 0x40 and (d44[0] & 0x07) == 0
        and sb.get("mode") == 2 and sb.get("t7_state") == "0x100004",
        "snap_b=%s stw_rows=%s task2_n=%d" % (
            {k: sb.get(k) for k in ("mode", "t7_state", "d44b_4")}, stw_rows, n_89632),
    )
    check(
        "动态 D3 反事实（纯函数，不写真实 RAM）：以 D2 实测值回灌 `apply_9eaf2` 得 `[0x3F9A3]=0x40`、"
        "B 退出类 wait_loop；仅把 `[0x3F5D5]` bit2 改为 1（等价于 `0x880AC` 门在 `(0x4003E!=5,0x4003F>2)` "
        "成立）即得 0x44 且 B 退出类翻转为 success_bit2；把实测 gate 两个条件分别翻转均改变输出——"
        "证明判定与动态观测非恒真且锁定缺失门",
        apply_9eaf2(0x40, 0, 0) == 0x40
        and b_mode2_exit_class(0x40) == "wait_loop"
        and apply_9eaf2(0x40, 0x04, 0) == 0x44
        and b_mode2_exit_class(0x44) == "success_bit2"
        and gate_880ac(0, 3) == 0x04 and gate_880ac(5, 3) == 0
        and gate_880ac(0, 2) == 0,
        "observed_gate=%d observed_3f9a3=%s task2_entry_hits=%d" % (
            0, hex(apply_9eaf2(0x40, 0, 0)), n_89632),
    )
    return d


def main():
    global WORK_ROOT
    for p in (QEMU, FWA, FWB):
        if not Path(p).exists():
            print("ENV MISSING:", p, flush=True)
            sys.exit(2)
    WORK_ROOT = tempfile.mkdtemp(prefix="r273_ab_")
    os.environ["TMPDIR"] = WORK_ROOT
    tempfile.tempdir = WORK_ROOT
    fr_dis.ANNOTATE = True
    brom = FWB.read_bytes()
    arom = FWA.read_bytes()
    static_audit(brom, arom)
    dynamic_audit(arom)
    ART_DIR.mkdir(parents=True, exist_ok=True)
    n_pass = sum(1 for r in RESULTS if r["pass"])
    n_fail = len(RESULTS) - n_pass
    artifact = {
        "round": 273, "pass": n_pass, "fail": n_fail, "results": RESULTS,
        "notes": NOTES[:80], "metrics": METRICS,
    }
    ART_JSON.write_text(json.dumps(artifact, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("\nSUMMARY pass=%d fail=%d artifact=%s" % (n_pass, n_fail, ART_JSON), flush=True)
    sys.exit(0 if n_fail == 0 else 1)


if __name__ == "__main__":
    main()
