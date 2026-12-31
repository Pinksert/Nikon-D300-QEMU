#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r288_40010_bit6_natural_value.py — Round 288（P1 §1）

承接 R277/R287 留下的 `[0x40010]` bit6 上游门（`0x82C82` 读 `[0x40010]` bit6，
置 `[0x40042]` bit7 的首道条件），本轮纯只读取证闭合 `[0x40010]` 的直接引用、
位读门与自然启动零值：

1. 静态：A ROM `#0x40010` 直接引用仅 3 站，全是 `ldi:20 #0x40010,r0` 后接
   `btstl #0x1`（bit0，`0x814F0`）、`btsth #0x4`（bit6，`0x82C86`）、
   `btstl #0x8`（bit3，`0x8E27C`）读门；无直接写者、无 raw 4 字节指针
   `10 00 04 00`。`0x8E282 borh #0x8,r0` 看似别名写者，但前一条 `0x8E280
   ld r4,r0` 已把 r0 覆盖为内存数据，非 `[0x40010]` 写者；按基址
   `0x40000..0x4003F` 常量传播直线窗口扫描亦无候选写者。
2. 启动清零：`0x80506..0x80520` 的 `0x80518 st r4,r0` 以步长 4 写
   `[0x3F000,0x4592C]` 共 6732 字，覆盖 `[0x40010]` 的字即 `0x40010`
   本身，索引 1028（第 1029 次写，值 0）；真实 ROM Oracle 后
   `[0x40010]=0x00`，区外哨兵 `0x3EFFC=0x11` 保持。
3. 零桩真实 ROM Oracle：
   - `0x82C82..0x82C88` bit6 读门全 256 字节：bit6=0 走 `0x82CB6`（跳过
     `[0x40042]` bit7 置位段），bit6=1 走 `0x82C8A`（继续比较 `[r9]>>6`），
     0 失配。
   - `0x814EC..0x814F2` bit0 门全 256 字节：bit0=0 → `0x8150C`，
     bit0=1 → `0x814F4`；`0x8E278..0x8E27E` bit3 门全 256 字节：
     bit3=0 → `0x8E284`，bit3=1 → `0x8E280`，0 失配。
4. 纯函数与反事实：自然值 0 使三个读门均走零分支；反事实 bit6=0x40 翻到
   `0x82C8A`、bit0=0x01 翻到 `0x814F4`、bit3=0x08 翻到 `0x8E280`，非恒真。
5. 真实 A+B 双进程桥只读：`stw [0x40010]` 记录写者，A 侧 HMP 读
   `0x40010..0x40017` 核对 settle/末态字节为 0；代表读门 PC 用 reglog 记录
   命中次数；复核 B 末态与线上应答零回归。

纯只读取证，零 C/H 改动、零新增环境变量、零 RAM/flag/IRQ/协议帧注入。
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
B_TID7_TCB = 0x68000244
TARGET = 0x40010

NAME = "r288_40010_bit6_natural_value"
ART_DIR = REPO / "results" / "analysis" / "artifacts" / NAME
ART_JSON = ART_DIR / (NAME + ".json")

NOTES: list = []
RESULTS: list = []
METRICS: dict = {}
WORK_ROOT = ""

EXPECTED_REFS = 3


def check(name, cond, detail=""):
    ok = bool(cond)
    RESULTS.append({"name": name, "pass": ok, "detail": str(detail)})
    print(("PASS " if ok else "FAIL ") + name + ((" | " + str(detail)) if detail else ""), flush=True)
    return ok


def disasm_map(arom):
    out = {}
    for line in fr_dis.disasm(arom, 0, len(arom) - 16, A_BASE):
        parts = line.split(None, 2)
        if len(parts) < 3:
            continue
        try:
            pc = int(parts[0], 16)
        except ValueError:
            continue
        out[pc] = " ".join(parts[2].lower().split()).split(";")[0].strip()
    return out


def gate_bit0_model(v):
    return 0x814F4 if (v & 0x01) else 0x8150C


def gate_bit6_model(v):
    return 0x82C8A if (v & 0x40) else 0x82CB6


def gate_bit3_model(v):
    return 0x8E280 if (v & 0x08) else 0x8E284


def base_alias_writers(imap):
    """仅在基址 0x40000..0x4003F 常量传播直线窗口内找目标写者候选。"""
    pcs = sorted(imap)
    pos = {pc: i for i, pc in enumerate(pcs)}
    writers = set()
    for pc in pcs:
        m = re.match(r"ldi(?::\d+)? #(0x[0-9a-f]+), (r\d+)$", imap[pc])
        if not m:
            continue
        val = int(m.group(1), 16)
        if not (0x40000 <= val <= 0x4003F):
            continue
        const = {m.group(2): val}
        i = pos[pc] + 1
        steps = 0
        while i < len(pcs) and steps < 64 and pcs[i] < pc + 0x100:
            p = pcs[i]
            ins = imap[p]
            mn = ins.split(None, 1)[0].split(":")[0]
            toks = [t.strip() for t in ins.split(None, 1)[1].split(",")] if " " in ins else []
            if mn in ("st", "stb", "sth") and len(toks) == 2:
                if const.get(toks[0]) == TARGET:
                    writers.add(p)
            elif mn in ("borl", "borh", "bandl", "bandh", "beorl", "beorh") and len(toks) == 2:
                if const.get(toks[1]) == TARGET:
                    writers.add(p)
            elif mn.startswith("ldi") and len(toks) == 2 and toks[0].startswith("#"):
                try:
                    const[toks[1]] = int(toks[0][1:], 16)
                except ValueError:
                    const.pop(toks[1], None)
            elif mn == "mov" and len(toks) == 2:
                if toks[0] in const:
                    const[toks[1]] = const[toks[0]]
                else:
                    const.pop(toks[1], None)
            elif mn == "add" and len(toks) == 2 and toks[0].startswith("#"):
                try:
                    if toks[1] in const:
                        const[toks[1]] += int(toks[0][1:], 16)
                except ValueError:
                    pass
            elif mn in ("ld", "ldub", "lduh", "ldw", "ldl") and len(toks) == 2:
                const.pop(toks[1], None)
            elif mn in ("btstl", "btsth", "btst", "cmp", "nop") or mn.startswith("b"):
                pass
            elif mn in ("call", "call:d", "jmp", "int", "ret", "leave"):
                break
            else:
                break
            i += 1
            steps += 1
    return writers


def boot_clear_model(start=0x3F000, end=0x4592C, target=TARGET, step=4):
    stores = list(range(start, end + 1, step))
    hit = None
    word = target & ~3
    if word in stores:
        hit = stores.index(word)
    return {"count": len(stores), "word": word, "hit": hit,
            "first": stores[0], "last": stores[-1]}


def oracle_boot_clear(arom, mem):
    mem.load_rom(A_BASE, arom)
    for a, v in {TARGET: 0xAB, 0x3F000: 0xCD, 0x45928: 0xEF,
                 0x4592C: 0x22, 0x3EFFC: 0x11}.items():
        mem.wr(a, 1, v)
    m = fr_emu.Fr(mem, fr_emu.TABLE)
    m.pc = 0x80506
    m.r[15] = 0x7F000
    stores = []
    steps = 0
    while steps < 100000:
        if m.pc == 0x80520:
            break
        if m.pc == 0x80518:
            stores.append((m.r[4], m.r[0]))
        m.step()
        steps += 1
    hit = [(i, a, v) for i, (a, v) in enumerate(stores) if a == TARGET]
    return {
        "done": m.pc == 0x80520, "steps": steps, "stores": len(stores),
        "first": stores[0][0] if stores else -1, "last": stores[-1][0] if stores else -1,
        "hit_40010": hit, "target": mem.rd(TARGET, 1),
        "outside": mem.rd(0x3EFFC, 1),
    }


def oracle_gate(arom, mem, start, v, setup_r4=False):
    mem.load_rom(A_BASE, arom)
    mem.wr(TARGET, 1, v & 0xFF)
    m = fr_emu.Fr(mem, fr_emu.TABLE)
    m.pc = start
    m.r[15] = 0x7F000
    if setup_r4:
        m.r[4] = 0x3FF8C
    for _ in range(3):
        m.step()
    return m.pc


def static_oracle_audit(arom):
    imap = disasm_map(arom)
    refs = [pc for pc in sorted(imap) if "0x40010" in imap[pc]]
    load_refs = [pc for pc in refs if re.match(r"ldi(?::\d+)? #0x40010, r\d+$", imap[pc])]
    reads = []
    for pc in (0x814F0, 0x82C86, 0x8E27C):
        reads.append((pc, imap.get(pc, "")))
    raw4_hits = [i for i in range(len(arom) - 3)
                 if arom[i:i + 4] == struct.pack("<I", TARGET)]
    alias_writers = base_alias_writers(imap)
    clean_read_only = (
        len(refs) == EXPECTED_REFS and len(load_refs) == EXPECTED_REFS
        and reads[0][1] == "btstl #0x1, r0"
        and reads[1][1] == "btsth #0x4, r0"
        and reads[2][1] == "btstl #0x8, r0"
        and not raw4_hits and not alias_writers
        and imap.get(0x8E280) == "ld r4, r0"
        and imap.get(0x8E282) == "borh #0x8, r0"
    )
    METRICS["static"] = {
        "refs": [hex(p) for p in refs], "load_refs": [hex(p) for p in load_refs],
        "reads": {hex(p): ins for p, ins in reads},
        "raw4_pointer_hits": len(raw4_hits),
        "base_alias_writers": [hex(p) for p in sorted(alias_writers)],
        "false_alias": {"0x8e280": imap.get(0x8E280), "0x8e282": imap.get(0x8E282)},
    }
    check(
        "S1：A ROM `#0x40010` 直接引用 3 站且全为 `ldi:20 #0x40010,r0` 后接读门"
        "（`0x814F0 btstl #1` bit0、`0x82C86 btsth #4` bit6、`0x8E27C btstl #8` bit3）；"
        "无直接写者、无 raw 4 字节指针、基址 `0x40000..0x4003F` 直线常量传播 0 候选写者；"
        "`0x8E282` 看似别名但前一条 `0x8E280 ld r4,r0` 已覆盖 r0",
        clean_read_only, "refs=%s reads=%s raw4=%d alias_writers=%s" % (
            [hex(p) for p in refs], reads, len(raw4_hits),
            [hex(p) for p in sorted(alias_writers)]),
    )

    mem = fr_emu.Mem()
    mem.load_rom(A_BASE, arom)
    bm = boot_clear_model()
    om = oracle_boot_clear(arom, mem)
    ok_s2 = (
        bm["count"] == 6732 and bm["first"] == 0x3F000 and bm["last"] == 0x4592C
        and bm["word"] == 0x40010 and bm["hit"] == 1028
        and om["done"] and om["stores"] == 6732 and om["first"] == 0x3F000
        and om["last"] == 0x4592C and om["hit_40010"] == [(1028, 0x40010, 0)]
        and om["target"] == 0 and om["outside"] == 0x11
    )
    METRICS["oracle_boot"] = {
        "model": {k: (hex(v) if isinstance(v, int) else v) for k, v in bm.items()},
        "oracle": om,
    }
    check(
        "S2：启动清零循环 `0x80506..0x80520` 以 `0x80518 st r4,r0` 写 `[0x3F000,0x4592C]` 6732 字；"
        "覆盖 `[0x40010]` 的字就是 `0x40010`（索引 1028，第 1029 次写，值 0）；"
        "真实 ROM Oracle 后 `[0x40010]=0x00`、区外哨兵 `0x3EFFC=0x11` 保持",
        ok_s2, "model_hit=%s oracle=%s" % (
            bm["hit"], {k: (hex(v) if isinstance(v, int) else v) for k, v in om.items()}),
    )

    # O1: bit6 gate at 0x82C82..0x82C88
    bad6 = []
    samples6 = {}
    for v in range(256):
        got = oracle_gate(arom, mem, 0x82C82, v)
        exp = gate_bit6_model(v)
        if got != exp:
            bad6.append({"in": v, "exp": hex(exp), "got": hex(got)})
        if v in (0, 0x40, 0x41, 0x80, 0xFF):
            samples6[hex(v)] = hex(got)
    METRICS["oracle_gate_bit6"] = {"n": 256, "bad": bad6[:4], "samples": samples6}
    check(
        "O1：真实 ROM 零桩执行 `0x82C82..0x82C88`（`ldi #0x40010`/`btsth #4`/`beq`）"
        "对 `[0x40010]` 全 256 字节：bit6=0 的 128 个值走 `0x82CB6`（跳过 `[0x40042]` bit7 置位段），"
        "bit6=1 的 128 个值走 `0x82C8A`（继续比较 `[r9]>>6`），0 失配",
        not bad6 and samples6["0x0"] == "0x82cb6" and samples6["0x40"] == "0x82c8a"
        and samples6["0x41"] == "0x82c8a",
        "bad=%d samples=%s" % (len(bad6), samples6),
    )

    # O2: bit0 gate 0x814EC + bit3 gate 0x8E278
    bad0 = []
    bad3 = []
    samples0 = {}
    samples3 = {}
    for v in range(256):
        got0 = oracle_gate(arom, mem, 0x814EC, v)
        exp0 = gate_bit0_model(v)
        if got0 != exp0:
            bad0.append({"in": v, "exp": hex(exp0), "got": hex(got0)})
        if v in (0, 1, 0x40, 0xFF):
            samples0[hex(v)] = hex(got0)
        got3 = oracle_gate(arom, mem, 0x8E278, v, setup_r4=True)
        exp3 = gate_bit3_model(v)
        if got3 != exp3:
            bad3.append({"in": v, "exp": hex(exp3), "got": hex(got3)})
        if v in (0, 8, 0x40, 0xFF):
            samples3[hex(v)] = hex(got3)
    METRICS["oracle_gate_bit0_bit3"] = {
        "bit0": {"n": 256, "bad": bad0[:4], "samples": samples0},
        "bit3": {"n": 256, "bad": bad3[:4], "samples": samples3},
    }
    check(
        "O2：真实 ROM 零桩执行 `0x814EC..0x814F2` bit0 门与 `0x8E278..0x8E27E` bit3 门，"
        "各全 256 字节：bit0=0→`0x8150C` / bit0=1→`0x814F4`，bit3=0→`0x8E284` / bit3=1→`0x8E280`，"
        "两组 512 组均 0 失配",
        not bad0 and not bad3 and samples0["0x0"] == "0x8150c" and samples0["0x1"] == "0x814f4"
        and samples3["0x0"] == "0x8e284" and samples3["0x8"] == "0x8e280",
        "bit0_bad=%d bit3_bad=%d s0=%s s3=%s" % (
            len(bad0), len(bad3), samples0, samples3),
    )

    # P1 pure function and counterfactuals
    natural = 0
    g0 = gate_bit0_model(natural)
    g6 = gate_bit6_model(natural)
    g3 = gate_bit3_model(natural)
    cf0 = gate_bit0_model(natural | 0x01)
    cf6 = gate_bit6_model(natural | 0x40)
    cf3 = gate_bit3_model(natural | 0x08)
    flip_counts = {
        "bit0": sum(1 for v in range(256) if gate_bit0_model(v) != g0),
        "bit6": sum(1 for v in range(256) if gate_bit6_model(v) != g6),
        "bit3": sum(1 for v in range(256) if gate_bit3_model(v) != g3),
    }
    p1_ok = (
        natural == 0
        and g0 == 0x8150C and g6 == 0x82CB6 and g3 == 0x8E284
        and cf0 == 0x814F4 and cf6 == 0x82C8A and cf3 == 0x8E280
        and flip_counts == {"bit0": 128, "bit6": 128, "bit3": 128}
    )
    METRICS["pure"] = {
        "natural": natural, "zero_paths": [hex(g0), hex(g6), hex(g3)],
        "cf_paths": {"bit0": hex(cf0), "bit6": hex(cf6), "bit3": hex(cf3)},
        "flip_counts": flip_counts,
    }
    check(
        "P1：纯函数非恒真——自然启动清零后 `[0x40010]=0x00`，三个读门均走零分支"
        "（`0x8150C`/`0x82CB6`/`0x8E284`）；反事实 bit0=0x01 翻 `0x814F4`、"
        "bit6=0x40 翻 `0x82C8A`、bit3=0x08 翻 `0x8E280`，各翻 128/256 个输入",
        p1_ok, "paths=%s/%s/%s cf=%s/%s/%s flips=%s" % (
            hex(g0), hex(g6), hex(g3), hex(cf0), hex(cf6), hex(cf3), flip_counts),
    )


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
                out[pc].append({"steps": int(m.group(3)), "r0": kv.get(0, -1),
                                "r4": kv.get(4, -1), "r8": kv.get(8, -1)})
    return out


def parse_a_stw_target(la, tgt=TARGET):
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
            if addr <= tgt < addr + size:
                shift = 8 * (tgt - addr)
                rows.append({"pc": pc, "addr": addr, "size": size,
                             "old": (old >> shift) & 0xFF,
                             "new": (new >> shift) & 0xFF, "steps": steps})
    return rows


def run_bridge_case(arom):
    work = Path(tempfile.mkdtemp(prefix="r288_case_", dir=WORK_ROOT))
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
    a_regpcs = (0x814F0, 0x82C86, 0x8E27C)
    b_regpcs = (0x17B15A,)
    ag = []
    for i, pc in enumerate(a_regpcs, start=1):
        key = "fr-cpu.reglog-on-pc" if i == 1 else "fr-cpu.reglog-on-pc%d" % i
        ag += ["-global", "%s=0x%X" % (key, pc)]
    ag += [
        "-global", "fr-cpu.reglog-max=200000",
        "-global", "fr-cpu.stw-addr=0x40010", "-global", "fr-cpu.stw-len=1",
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
    label = "r288_natural"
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
    a_40010 = {}
    try:
        t0 = time.time()
        while not os.path.exists(bmon) and time.time() - t0 < 15:
            time.sleep(0.05)
        time.sleep(0.2)
        hb = r269.Hmp(bmon)
        if os.path.exists(amon):
            ha = r269.Hmp(amon)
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
                    a_40010["settle"] = r269.hmp_read(ha, work, 0x40010, 8, "a_40010_s").hex()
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
            a_40010["end"] = r269.hmp_read(ha, work, 0x40010, 8, "a_40010_end").hex()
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
    a_reg = parse_a_reg_full(la, a_regpcs)
    a_stw = parse_a_stw_target(la, TARGET)
    _, b_reg, _ = r269.parse_b_events(lb, b_regpcs)
    spi = res.get("spi_xfers") or []
    mosi_b = bytes(x["mosi"] for x in spi)
    mosi_frames = r269.find_frames(mosi_b)
    return {
        "bridge_done": bool(res),
        "bridge": {"phase": res.get("phase"), "b_count": res.get("b_count"),
                   "spi_xfers_n": len(spi), "error": res.get("error")} if res else None,
        "settle": settle, "hijack": hijack, "passive": passive,
        "snap_b": snap_b, "a_40010": a_40010,
        "a_reg": {hex(p): v for p, v in a_reg.items()},
        "a_stw": a_stw, "b_reg": {hex(p): v for p, v in b_reg.items()},
        "mosi_frames_hex": [f.hex() for _, f in mosi_frames],
        "tramp_done_pc": done_pc,
    }


def dynamic_audit(arom):
    d = run_bridge_case(arom)
    METRICS["dynamic"] = d
    counts = {k: len(v) for k, v in d["a_reg"].items()}
    rows = d["a_stw"]
    end_bytes = bytes.fromhex(d["a_40010"].get("end", "")) if d["a_40010"].get("end") else b""
    settle_bytes = bytes.fromhex(d["a_40010"].get("settle", "")) if d["a_40010"].get("settle") else b""
    final_byte = end_bytes[0] if len(end_bytes) >= 1 else None
    settle_byte = settle_bytes[0] if len(settle_bytes) >= 1 else None
    b44 = bytes.fromhex(d["snap_b"].get("d44b_4", "00000000"))
    n_wake = len(d["b_reg"].get(hex(0x17B15A), []))
    rows_ok = all(r["old"] == 0 and r["new"] == 0 for r in rows)
    only_boot_pc = all(r["pc"] == 0x80518 for r in rows)
    ok_d1 = (
        d["bridge_done"] and d["bridge"] and d["bridge"]["phase"] == "spi"
        and d["settle"].get("ok") and d["hijack"].get("tries", 0) >= 1
        and rows_ok and only_boot_pc and len(rows) >= 1
        and len(end_bytes) == 8 and final_byte == 0
        and settle_byte == 0
    )
    check(
        "D1：真实 A+B 双进程桥只读 `stw [0x40010]`——桥 phase=spi、settle.ok、tid7 跳板命中；"
        "写者日志 %d 行且全部 pc=0x80518、old=new=0；读门 `0x814F0/0x82C86/0x8E27C` 命中 %s；"
        "A HMP 读 `0x40010..0x40017` 的 `[0x40010]` settle=`0x%02X` 末态=`0x%02X`" % (
            len(rows), counts, settle_byte if settle_byte is not None else 0xFF,
            final_byte if final_byte is not None else 0xFF),
        ok_d1,
        "stw_rows=%d first=%s counts=%s settle_bytes=%s end_bytes=%s bridge=%s" % (
            len(rows), rows[:4], counts, d["a_40010"].get("settle"),
            d["a_40010"].get("end"), d["bridge"]),
    )
    ok_d2 = (
        "0e03400000ae" in d["mosi_frames_hex"]
        and b44[:1] == b"\x40"
        and d["snap_b"].get("mode") == 2
        and d["snap_b"].get("t7_state") == "0x100004"
        and d["snap_b"].get("done") == "0x0"
        and n_wake >= 1
    )
    check(
        "D2：零回归对照——线上应答仍含 `0e03400000ae`，B `D44B..D44E=40 00 00 40`、mode=2、"
        "t7_state=0x100004、done=0、0x17B15A 唤醒命中 >=1 次，与 R273/R274/R286/R287 基线一致",
        ok_d2,
        "snap_b=%s wake_n=%d frames=%s" % (
            d["snap_b"], n_wake, d["mosi_frames_hex"][-2:][0] if len(d["mosi_frames_hex"]) >= 2 else None),
    )
    fv = final_byte if final_byte is not None else 0
    rev0 = gate_bit0_model(fv), gate_bit6_model(fv), gate_bit3_model(fv)
    cf0 = gate_bit0_model(fv | 0x01)
    cf6 = gate_bit6_model(fv | 0x40)
    cf3 = gate_bit3_model(fv | 0x08)
    ok_d3 = (
        final_byte == 0x00 and settle_byte == 0x00 and rows_ok
        and rev0 == (0x8150C, 0x82CB6, 0x8E284)
        and cf0 == 0x814F4 and cf6 == 0x82C8A and cf3 == 0x8E280
    )
    check(
        "D3：动态反事实（纯函数）——以桥末态 `[0x40010]=0x%02X` 回灌三个读门得零路径"
        "（`0x8150C`/`0x82CB6`/`0x8E284`）；反事实 bit0=`0x%02X`→`0x814F4`、"
        "bit6=`0x%02X`→`0x82C8A`、bit3=`0x%02X`→`0x8E280`，读门非恒真" % (
            fv, fv | 0x01, fv | 0x40, fv | 0x08),
        ok_d3, "settle_byte=%02x end_byte=%02x rev=%s cf=%s/%s/%s rows=%d" % (
            settle_byte if settle_byte is not None else 0xFF,
            fv, tuple(hex(x) for x in rev0), hex(cf0), hex(cf6), hex(cf3), len(rows)),
    )
    return d


def main():
    global WORK_ROOT
    for p in (QEMU, FWA, FWB):
        if not Path(p).exists():
            print("ENV MISSING:", p, flush=True)
            sys.exit(2)
    WORK_ROOT = tempfile.mkdtemp(prefix="r288_ab_")
    os.environ["TMPDIR"] = WORK_ROOT
    tempfile.tempdir = WORK_ROOT
    fr_dis.ANNOTATE = True
    arom = FWA.read_bytes()
    static_oracle_audit(arom)
    dynamic_audit(arom)
    ART_DIR.mkdir(parents=True, exist_ok=True)
    n_pass = sum(1 for r in RESULTS if r["pass"])
    n_fail = len(RESULTS) - n_pass
    artifact = {
        "round": 288, "pass": n_pass, "fail": n_fail, "results": RESULTS,
        "notes": NOTES[:80], "metrics": METRICS,
    }
    ART_JSON.write_text(json.dumps(artifact, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("\nSUMMARY pass=%d fail=%d artifact=%s" % (n_pass, n_fail, ART_JSON), flush=True)
    sys.exit(0 if n_fail == 0 else 1)


if __name__ == "__main__":
    main()
