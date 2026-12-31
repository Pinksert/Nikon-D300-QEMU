#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r274_4003e_4003f_natural_writer.py — Round 274（P1 §1）

承接 R273：A 的 `cmd 0x0D` 回调 `0x880AC` 只在
`[0x4003E] != 5 && [0x4003F] > 2` 时执行 `[0x3F5D5] bit2 = 1`；R273 真实 A+B 桥
只观察到 `stw 0x3F5D5` 的 `0x880B0 old=0 -> new=0` 与无 `0x880C6` 写，未采到门读取的
两个自然值，也未定位自然写者。本轮只读闭合：

1. **静态写者归因**：A `0x83522` 函数入口把 `0x4003F -> r10`、`0x4003E -> r11`
   与 `0x455D7 -> r9`；`0x836DA btstl #1,r8` 实际测试 `[r8]` bit0：bit0=1 时
   `0x836E0` 先写 `[0x4003F]=0`，`0x836E2 bra:d` 的延迟槽 `0x836E4 ldi #5,r0`
   再让 `0x836E8` 写 `[0x4003E]=5`；bit0=0 时改走 `0x836E6 ldub r9,r0`，把
   `[0x455D7]` 写入 `[0x4003E]`。同时纠正 R16 近邻立即数启发式漏掉的寄存器间接写者：
   `0x82692/0x83D42/0x876E2/0x87700` 写 `0x4003E`，`0x826A0/0x83D4A/0x87708`
   写 `0x4003F`（`0x87708` 复制 `[0x40040]`）；故 `[0x4003E]` 并非无写者。
2. **零桩真实 ROM Oracle**：对 `0x836DA..0x836EA` 6 组 `([r8] bit0, [0x455D7])`
   与逐指令模型 0 失配，证明 bit0=1 路径固定写 `[0x4003F]=0, [0x4003E]=5`，
   bit0=0 路径跳过 `0x836E0` 并把 `[0x455D7]` 写入 `[0x4003E]`；对 `0x880AC`
   5 组 `(e,f)` 与 `gate_880ac` 0 失配，其中 `(5,0)` 与 `(5,3)` 都因第一条件
   `e==5` 直接失败、不读 `[0x4003F]`。
3. **真实 A+B 双进程桥只读动态**：沿用 R273 D2 的 `SpiDuplexBridge`/默认关模型配置与
   tid7 纯函数入口跳板（显式替身），A `reglog` 只在 `0x880AC/0x880B8/0x880C2`、
   `stw` 只监视 `[0x4003E,0x40040)`；B 只读 `0x17B15A` 与 `D44B` 末态快照。
   预期 `0x880B8` 读到 `r0=5`（`[0x4003E]=5`），`0x880C2` 0 次（短路到第二条件失败），
   且 `stw` 抓到 `0x836E0` 反复写 `0x4003F=0`、`0x836E8` 反复写 `0x4003E=5`。

边界：零 C/H 改动、零新增环境变量、零 RAM/flag/IRQ/协议帧注入；动态桥的 tid7 纯函数
入口跳板、外部 CF 镜像与 `D300_CF_CIS22=1` 仍是显式替身；P1 §1 仍保持 `[OPEN]`。
"""
from __future__ import annotations

import json
import os
import re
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
B_TID7_TCB = 0x68000244

ART_DIR = REPO / "results" / "analysis" / "artifacts" / "r274_4003e_4003f_natural_writer"
ART_JSON = ART_DIR / "r274_4003e_4003f_natural_writer.json"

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


# ---------------------------------------------------------------------------
# 纯函数边界
# ---------------------------------------------------------------------------
def gate_880ac(v3e, v3f):
    """cmd0x0D 回调 0x880AC：仅当 [0x4003E]!=5 且 [0x4003F]>2 时返回 bit2=0x04。"""
    return 0x04 if ((v3e & 0xFF) != 5 and (v3f & 0xFF) > 2) else 0x00


def apply_9eaf2(payload, f5d5=0, f8fa=0, r4=0):
    """R273 已核 0x9EAF2 逐指令模型（仅用于反事实纯函数对照）。"""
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


def b_exit_class(d44b):
    b = d44b & 0xFF
    if b & 0x04:
        return "success_bit2"
    if b & 0x01:
        return "alt_bit0"
    if b & 0x02:
        return "alt_bit1"
    return "wait_loop"


def writer_836dc_model(mem_r8, mem455d7):
    """0x836DA btstl #1,r8 测试 [r8] bit0：1 走 0x836E0/延迟槽 0x836E4 ldi5；
    0 走 0x836E6 ldub [0x455D7]；两者最终都在 0x836E8 写 0x4003E。"""
    if mem_r8 & 0x01:
        return [(0x836E0, 0x4003F, 0), (0x836E8, 0x4003E, 5)]
    return [(0x836E8, 0x4003E, mem455d7 & 0xFF)]


# ---------------------------------------------------------------------------
# 零桩真实 ROM Oracle
# ---------------------------------------------------------------------------
def oracle_writer_836dc(arom, mem_r8, mem455d7):
    mem = fr_emu.Mem()
    mem.load_rom(A_BASE, arom)
    mem.wr(0x4003E, 1, 0x5A)
    mem.wr(0x4003F, 1, 0xAA)
    mem.wr(0x455D7, 1, mem455d7 & 0xFF)
    mem.wr(0x45600, 1, mem_r8 & 0xFF)
    m = fr_emu.Fr(mem, fr_emu.TABLE)
    m.pc = 0x836DA
    m.r[8] = 0x45600
    m.r[9] = 0x455D7
    m.r[10] = 0x4003F
    m.r[11] = 0x4003E
    m.r[0] = 0
    m.r[15] = 0x60000
    m.dr[1] = 0x00F00000
    m.delay = None
    steps = 0
    done = False
    while steps < 40:
        if m.pc == 0x836EA:
            done = True
            break
        m.step()
        steps += 1
    return {
        "mem_r8": mem_r8 & 0xFF, "mem455d7": mem455d7 & 0xFF,
        "out_3e": mem.rd(0x4003E, 1), "out_3f": mem.rd(0x4003F, 1),
        "done": done, "steps": steps,
    }


def oracle_880ac(arom, v3e, v3f):
    mem = fr_emu.Mem()
    mem.load_rom(A_BASE, arom)
    mem.wr(0x4003E, 1, v3e & 0xFF)
    mem.wr(0x4003F, 1, v3f & 0xFF)
    mem.wr(0x3F5D5, 1, 0)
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
        "v3e": v3e & 0xFF, "v3f": v3f & 0xFF,
        "out_3f5d5": mem.rd(0x3F5D5, 1),
        "done": (m.pc == 0x00F00000 and not m.halted), "steps": steps,
    }


# ---------------------------------------------------------------------------
# 静态与 Oracle 审计
# ---------------------------------------------------------------------------
def static_and_oracle_audit(arom):
    # S1：自然写者 0x83522 的寄存器锚点与 0x836DC..0x836EA 写路径；
    # 同时核对R16 漏掉的寄存器间接写者。
    d_writer = dis_map(arom, A_BASE, 0x83522, 0x836F0)
    d_p826 = dis_map(arom, A_BASE, 0x82670, 0x826A8)
    d_p83d = dis_map(arom, A_BASE, 0x83D34, 0x83D50)
    d_p876 = dis_map(arom, A_BASE, 0x87686, 0x87710)
    anchors_nat = (
        has(d_writer, 0x83522, "stm1")
        and has(d_writer, 0x8352A, "#0x455d7", "r9")
        and has(d_writer, 0x8352E, "#0x4003f", "r10")
        and has(d_writer, 0x83532, "#0x4003e", "r11")
        and has(d_writer, 0x83536, "#0x40040", "r4")
        and has(d_writer, 0x83546, "#0x40008", "r0")
        and has(d_writer, 0x836DA, "btstl", "#0x1", "r8")
        and has(d_writer, 0x836DC, "beq")
        and has(d_writer, 0x836DE, "#0x0", "r0")
        and has(d_writer, 0x836E0, "stb", "r10", "r0")
        and has(d_writer, 0x836E4, "#0x5", "r0")
        and has(d_writer, 0x836E6, "ldub", "r9", "r0")
        and has(d_writer, 0x836E8, "stb", "r11", "r0")
    )
    anchors_indirect = (
        has(d_p826, 0x82678, "#0x4003e", "r9")
        and has(d_p826, 0x82690, "#0x5", "r0")
        and has(d_p826, 0x82692, "stb", "r9", "r0")
        and has(d_p826, 0x8269C, "#0x4003f", "r12")
        and has(d_p826, 0x826A0, "stb", "r12", "r0")
        and has(d_p83d, 0x83D40, "#0x5", "r0")
        and has(d_p83d, 0x83D42, "stb", "r10", "r0")
        and has(d_p83d, 0x83D46, "#0x4003f", "r12")
        and has(d_p83d, 0x83D4A, "stb", "r12", "r0")
        and has(d_p876, 0x87692, "#0x4003e", "r2")
        and has(d_p876, 0x876E0, "#0x3", "r0")
        and has(d_p876, 0x876E2, "stb", "r2", "r0")
        and has(d_p876, 0x876FA, "#0x1", "r0")
        and has(d_p876, 0x87700, "stb", "r2", "r0")
        and has(d_p876, 0x87702, "ldub", "r12", "r0")
        and has(d_p876, 0x87704, "#0x4003f", "r12")
        and has(d_p876, 0x87708, "stb", "r12", "r0")
    )
    METRICS["s1_static"] = {
        "natural_writer_0x83522_anchors_ok": anchors_nat,
        "indirect_writer_anchors_ok": anchors_indirect,
        "natural_anchors": {hex(p): d_writer.get(p) for p in
                            (0x8352A, 0x8352E, 0x83532, 0x836DA, 0x836DC,
                             0x836DE, 0x836E0, 0x836E4, 0x836E6, 0x836E8)},
        "indirect_anchors": {
            "0x82678": d_p826.get(0x82678), "0x82692": d_p826.get(0x82692),
            "0x826A0": d_p826.get(0x826A0), "0x83D42": d_p83d.get(0x83D42),
            "0x83D4A": d_p83d.get(0x83D4A), "0x876E2": d_p876.get(0x876E2),
            "0x87700": d_p876.get(0x87700), "0x87708": d_p876.get(0x87708),
        },
        "writer_inventory": [
            {"func": 0x83522, "write_4003E": [0x836E8], "write_4003F": [0x836E0],
             "note": "真实动态命中；[r8] bit0=1 路径固定写 [0x4003F]=0 与 [0x4003E]=5；"
                     "bit0=0 路径经 0x836E6 ldub 把 [0x455D7] 写入 0x4003E"},
            {"func": 0x8266C, "write_4003E": [0x82692], "write_4003F": [0x826A0],
             "note": "R16 仅列 0x8269C(4003F)，漏 0x82692 为近邻 9 条指令的 0x4003E 写者"},
            {"func": 0x83B7C, "write_4003E": [0x83D42], "write_4003F": [0x83D4A],
             "note": "写 0x4003E=5/0x4003F=0；R16 仅列 0x83D46"},
            {"func": 0x87686, "write_4003E": [0x876E2, 0x87700],
             "write_4003F": [0x87708],
             "note": "0x4003E 写 3 或 1；0x4003F 复制 [0x40040]；R16 仅列 0x87704"},
        ],
    }
    check(
        "静态 S1：A `0x83522` 自然写者把 `0x4003F/0x4003E/0x455D7` 装入 `r10/r11/r9`；"
        "`0x836DA btstl #1,r8` 测试 `[r8]` bit0：bit0=1 时 `0x836E0 stb r10` 写 `[0x4003F]=0`，"
        "`0x836E2 bra:d` 延迟槽 `0x836E4 ldi #5,r0` 后 `0x836E8 stb r11` 写 `[0x4003E]=5`；"
        "bit0=0 时走 `0x836E6 ldub r9,r0` 把 `[0x455D7]` 写入 `[0x4003E]`；同时核对 R16 漏掉的"
        "寄存器间接写者 `0x82692/0x826A0`、`0x83D42/0x83D4A`、`0x876E2/0x87700/0x87708`",
        anchors_nat and anchors_indirect,
        "natural_ok=%s indirect_ok=%s" % (anchors_nat, anchors_indirect),
    )

    # S2：真实 ROM 零桩 Oracle（0x836DA..0x836EA）6 组向量
    vecs = [(1, 5), (1, 0), (1, 3), (0, 5), (0, 0), (0, 3)]
    rows = []
    ok = True
    for mr8, val in vecs:
        r = oracle_writer_836dc(arom, mr8, val)
        exp = writer_836dc_model(mr8, val)
        if mr8 & 0x01:
            exp_3f = 0
            exp_3e = 5
        else:
            exp_3f = 0xAA
            exp_3e = val & 0xFF
        good = r["done"] and r["out_3f"] == exp_3f and r["out_3e"] == exp_3e
        ok = ok and good
        rows.append({"mem_r8": mr8, "mem455d7": val, "expected_writes": exp,
                     "out_3e": r["out_3e"], "out_3f": r["out_3f"],
                     "steps": r["steps"], "done": r["done"], "pass": good})
    METRICS["s2_oracle_writer"] = {"vectors": rows, "all_pass": ok}
    check(
        "静态/Oracle S2：真实 ROM 零桩执行 `0x836DA..0x836EA` 6 组 `([r8] bit0,[0x455D7])` 与"
        "逐指令模型 0 失配——bit0=1 路径固定写 `[0x4003F]=0, [0x4003E]=5`（延迟槽 `0x836E4 ldi #5`）；"
        "bit0=0 路径跳过 `0x836E0`，经 `0x836E6 ldub` 把 `[0x455D7]` 写入 `[0x4003E]` 且不改 `0x4003F`",
        ok and all(r["done"] for r in rows),
        "vectors=%d all_pass=%s sample=%s" % (len(rows), ok, rows[:2]),
    )

    # S3：0x880AC 门真实 ROM Oracle 5 组向量
    gate_vecs = [(5, 0), (5, 3), (0, 3), (0, 2), (4, 3)]
    grows = []
    gok = True
    for e, f in gate_vecs:
        r = oracle_880ac(arom, e, f)
        exp = gate_880ac(e, f)
        good = r["done"] and r["out_3f5d5"] == exp
        gok = gok and good
        grows.append({"e": e, "f": f, "expected": exp, "out_3f5d5": r["out_3f5d5"],
                      "done": r["done"], "steps": r["steps"], "pass": good})
    METRICS["s3_oracle_gate"] = {"vectors": grows, "all_pass": gok}
    check(
        "静态/Oracle S3：真实 ROM 零桩执行 `0x880AC` 5 组 `(e,f)` 与 `gate_880ac` 0 失配；"
        "`(5,0)` 与 `(5,3)` 均因第一条件 `e==5` 失败不置 `[0x3F5D5] bit2`，仅 `e!=5 && f>2` "
        "如 `(0,3)` 才得 0x04——故 `e=5` 会短路第二条件读取",
        gok and all(r["done"] for r in grows),
        "gate_vectors=%s" % grows,
    )


# ---------------------------------------------------------------------------
# 真实 A+B 双进程桥接只读动态
# ---------------------------------------------------------------------------
def parse_a_reg_full(la, pcs):
    out = {p: [] for p in pcs}
    if not la or not os.path.exists(la):
        return out
    with open(la, encoding="utf-8", errors="replace") as f:
        for ln in f:
            m = r269.REG_RE.search(ln)
            if not m:
                continue
            pc = int(m.group(1), 16)
            if pc in out:
                kv = {int(k): int(v, 16) for k, v in r269.KV_RE.findall(m.group(2))}
                out[pc].append({
                    "steps": int(m.group(3)), "r0": kv.get(0, -1),
                    "r4": kv.get(4, -1), "r12": kv.get(12, -1),
                })
    return out


def parse_a_stw_bytes(la, targets=(0x4003E, 0x4003F)):
    rows = []
    if not la or not os.path.exists(la):
        return rows
    with open(la, encoding="utf-8", errors="replace") as f:
        for ln in f:
            if "FR-STW:" not in ln:
                continue
            ms = r269.STW_RE.search(ln)
            if not ms:
                continue
            pc = int(ms.group(1), 16)
            addr = int(ms.group(2), 16)
            size = int(ms.group(3))
            old = int(ms.group(4), 16)
            new = int(ms.group(5), 16)
            steps = int(ms.group(6))
            for tgt in targets:
                if addr <= tgt < addr + size:
                    shift = 8 * (addr + size - 1 - tgt)
                    rows.append({
                        "pc": pc, "target": tgt, "addr": addr, "size": size,
                        "old": (old >> shift) & 0xFF, "new": (new >> shift) & 0xFF,
                        "steps": steps,
                    })
    return rows


def run_bridge_case(arom):
    work = Path(tempfile.mkdtemp(prefix="r274_case_", dir=WORK_ROOT))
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
    a_regpcs = (0x880AC, 0x880B8, 0x880C2)
    b_regpcs = (0x17B15A,)
    ag = []
    for i, pc in enumerate(a_regpcs, start=1):
        key = "fr-cpu.reglog-on-pc" if i == 1 else "fr-cpu.reglog-on-pc%d" % i
        ag += ["-global", "%s=0x%X" % (key, pc)]
    ag += [
        "-global", "fr-cpu.reglog-max=200000",
        "-global", "fr-cpu.stw-addr=0x4003E", "-global", "fr-cpu.stw-len=2",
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
    label = "r274_natural"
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
    except Exception as exc:
        import traceback
        passive["fatal_error"] = traceback.format_exc()[-500:]
        NOTES.append("case %s fatal: %s" % (label, str(exc)[:160]))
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
    a_reg = parse_a_reg_full(la, a_regpcs)
    a_stw = parse_a_stw_bytes(la)
    _, b_reg, b_stws = r269.parse_b_events(lb, b_regpcs)
    spi = res.get("spi_xfers") or []
    miso_b = bytes(x["miso"] for x in spi)
    mosi_b = bytes(x["mosi"] for x in spi)
    miso_frames = r269.find_frames(miso_b)
    mosi_frames = r269.find_frames(mosi_b)
    return {
        "bridge_done": bool(res),
        "bridge": {"phase": res.get("phase"), "b_count": res.get("b_count"),
                   "spi_xfers_n": len(spi), "error": res.get("error")} if res else None,
        "settle": settle, "hijack": hijack, "passive": passive,
        "snap_b": snap_b, "a_reg": {hex(p): v for p, v in a_reg.items()},
        "a_stw": a_stw, "b_reg": {hex(p): v for p, v in b_reg.items()},
        "b_stws": b_stws, "miso_frames_hex": [f.hex() for _, f in miso_frames],
        "mosi_frames_hex": [f.hex() for _, f in mosi_frames],
        "tramp_done_pc": done_pc,
    }


def dynamic_audit(arom):
    d = run_bridge_case(arom)
    METRICS["dynamic"] = d
    ar = d["a_reg"]
    h_ac = ar.get(hex(0x880AC), [])
    h_b8 = ar.get(hex(0x880B8), [])
    h_c2 = ar.get(hex(0x880C2), [])
    gate_step = h_b8[0]["steps"] if h_b8 else -1
    nonboot = [r for r in d["a_stw"] if r["pc"] != 0x80518]
    w_3e = [r for r in nonboot if r["target"] == 0x4003E]
    w_3f = [r for r in nonboot if r["target"] == 0x4003F]
    last_before = [r for r in nonboot if r["steps"] < gate_step]
    last_before = last_before[-1] if last_before else {}
    b44 = bytes.fromhex(d["snap_b"].get("d44b_4", "00000000"))
    n_wake = len(d["b_reg"].get(hex(0x17B15A), []))

    check(
        "动态 D1：真实 A+B 双进程桥接复现 mode 2 首跳（`0d0140b1` / `0e03400000ae`）；"
        "A `0x880AC` 回调入口命中、`0x880B8` 读到 `r0=5`（`[0x4003E]=5`），且 `0x880C2` "
        "命中 0 次——`e==5` 使第一条件短路，根本不读取 `[0x4003F]`",
        d["bridge_done"] and d["bridge"] and d["bridge"]["phase"] == "spi"
        and d["settle"].get("ok") and d["hijack"].get("tries", 0) >= 1
        and "0d0140b1" in d["miso_frames_hex"] and "0e03400000ae" in d["mosi_frames_hex"]
        and len(h_ac) >= 1 and len(h_b8) >= 1 and len(h_c2) == 0
        and h_b8[-1]["r0"] == 5,
        "a_reg_counts=%s r0_at_880b8=%s h_880c2=%d" % (
            {k: len(v) for k, v in ar.items()}, h_b8[-1]["r0"] if h_b8 else None, len(h_c2)),
    )

    ok_w3e = bool(w_3e) and all(r["pc"] == 0x836E8 and r["new"] == 5 for r in w_3e)
    ok_w3f = bool(w_3f) and all(r["pc"] == 0x836E0 and r["new"] == 0 for r in w_3f)
    same_pairs = len(w_3e) == len(w_3f) and len(w_3e) >= 5
    pcs_set = sorted(set(r["pc"] for r in nonboot))
    check(
        "动态 D2：A `stw [0x4003E,0x40040)` 抓到运行期自然写者全部为 `0x836E0/0x836E8`："
        "`0x836E0` 反复写 `[0x4003F]=0`、`0x836E8` 反复写 `[0x4003E]=5`（成对且 `>=5` 次）；"
        "门读取前最后一次写入为 `0x836E8` 写 `0x4003E=5`，故 `0x880B8` 读到的自然值必为 5",
        ok_w3e and ok_w3f and same_pairs
        and last_before.get("pc") == 0x836E8 and last_before.get("target") == 0x4003E
        and last_before.get("new") == 5 and set(pcs_set) <= {0x836E0, 0x836E8},
        "writers=%d pairs=%d/%d pcs=%s last_before_gate=%s" % (
            len(nonboot), len(w_3e), len(w_3f), [hex(x) for x in pcs_set], last_before),
    )

    check(
        "动态 D3：门因 `[0x4003E]=5` 短路后 `[0x3F5D5] bit2` 保持 0，应答仍为 `0e03400000ae`"
        "（payload 首字节 0x40）；B D44B 首字节 0x40、mode=2、唤醒 0x17B15A 命中且末态"
        "回 `STATE_WAITING(0x100004)`，与 R273 结论一致",
        "0e03400000ae" in d["mosi_frames_hex"] and b44[0] == 0x40
        and d["snap_b"].get("mode") == 2 and n_wake >= 1
        and d["snap_b"].get("t7_state") == "0x100004",
        "snap_b=%s wake_n=%d b_stws=%d" % (
            {k: d["snap_b"].get(k) for k in ("mode", "t7_state", "d44b_4")},
            n_wake, len(d["b_stws"])),
    )

    obs_e = h_b8[-1]["r0"] if h_b8 else -1
    obs_f = 0  # 动态 STW 全部写 0x4003F=0；且 0x880C2 未读取
    check(
        "动态 D4 反事实（纯函数，不写真实 RAM）：实测自然值 `(e=5,f=0)` 回灌 `gate_880ac` 得 0 "
        "-> `apply_9eaf2(0x40,0)` 得 0x40 -> B 退出类 wait_loop；仅把 e/f 翻到 `(0,3)`（门成立）"
        "即得 `[0x3F5D5] bit2=0x04` -> `[0x3F9A3]=0x44` -> B success_bit2；`(5,3)` 仍 0、"
        "`(0,2)` 仍 0——非恒真，且说明第一条件 `e==5` 是当前阻断点",
        obs_e == 5 and obs_f == 0
        and gate_880ac(obs_e, obs_f) == 0
        and apply_9eaf2(0x40, 0) == 0x40 and b_exit_class(0x40) == "wait_loop"
        and gate_880ac(0, 3) == 0x04 and apply_9eaf2(0x40, 0x04) == 0x44
        and b_exit_class(0x44) == "success_bit2"
        and gate_880ac(5, 3) == 0 and gate_880ac(0, 2) == 0,
        "observed_e=%d observed_f=%d" % (obs_e, obs_f),
    )
    return d


def main():
    global WORK_ROOT
    for p in (QEMU, FWA, FWB):
        if not Path(p).exists():
            print("ENV MISSING:", p, flush=True)
            sys.exit(2)
    WORK_ROOT = tempfile.mkdtemp(prefix="r274_ab_")
    os.environ["TMPDIR"] = WORK_ROOT
    tempfile.tempdir = WORK_ROOT
    fr_dis.ANNOTATE = True
    arom = FWA.read_bytes()
    static_and_oracle_audit(arom)
    dynamic_audit(arom)
    ART_DIR.mkdir(parents=True, exist_ok=True)
    n_pass = sum(1 for r in RESULTS if r["pass"])
    n_fail = len(RESULTS) - n_pass
    artifact = {
        "round": 274, "pass": n_pass, "fail": n_fail, "results": RESULTS,
        "notes": NOTES[:80], "metrics": METRICS,
    }
    ART_JSON.write_text(json.dumps(artifact, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("\nSUMMARY pass=%d fail=%d artifact=%s" % (n_pass, n_fail, ART_JSON), flush=True)
    sys.exit(0 if n_fail == 0 else 1)


if __name__ == "__main__":
    main()
