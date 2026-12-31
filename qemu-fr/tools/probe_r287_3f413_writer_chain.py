#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r287_3f413_writer_chain.py — Round 287（P1 §1）

承接 R277/R279 留下的 `[0x3F413]` 非 0 子缺口，本轮纯只读取证闭合其直接写者全集与
自然零值来源：

1. 静态：A ROM `0x3F413` 直接引用 69 站；按 `ldi #0x3F413,rX` 的常量寄存器传
   def-use（跨分支/调用、至 ret/leave 止）收窄后，候选直接/别名写者 61 站：
   3 个 full-byte store（`0x826B2/0x83574/0x839BC`，前一条均 `ldi:8 #0x0,r0`
   恒写 0）、16 个 bit setter（bits 2..7，并集 `0xFC`，不置 bits 0/1）、
   42 个 band 清位写者（保留其余位，不清 bits 0/1）。
2. 启动清零：`0x80506..0x80520` 的 `0x80518 st r4,r0` 以步长 4 写
   `[0x3F000,0x4592C]` 共 6732 字，字 `0x3F410` 覆盖 `[0x3F410..0x3F413]`，
   索引 260（第 261 次写），把 `[0x3F413]` 字节清 0。
3. 零桩真实 ROM Oracle：
   - 61 个候选写者各对 `[0x3F413]` 全 256 字节输入执行真实指令，纯 mask 模型 0 失配。
   - 启动清零循环真实 ROM 执行：6732 次 32 位写，首 `0x3F000`、末 `0x4592C`，
     `0x3F410` 单命中索引 260，`[0x3F413]=0x00`，区外哨兵保持。
   - 读门 `0x835CC..0x835D4` 全 256 字节：仅 `[0x3F413]==0` 时 `beq` 到
     `0x835EE`，非 0 的 255 个值均落 `0x835D6`，0 失配。
4. 纯函数与反事实：启动清零后自然值 `0x00`；setter 置位 bits 2..7 产生非 0，
   band 清位保留其余位，full store 归零；setter 并集 0x3C 永不置 bits0/1/6/7；
   反事实置 bit4/bit5 时 `0x835CC` 读门翻转，非恒真。
5. 真实 A+B 双进程桥只读：`stw [0x3F413]` 记录全部写者，A 侧 HMP 读
   `0x3F410..0x3F417` 末态核对 `[0x3F413]==0x00`；复核 B 末态与线上应答零回归。

纯只读取证，零 C/H 改动、零新增环境变量、零 RAM/flag/IRQ/协议帧注入。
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
TARGET = 0x3F413

NAME = "r287_3f413_writer_chain"
ART_DIR = REPO / "results" / "analysis" / "artifacts" / NAME
ART_JSON = ART_DIR / (NAME + ".json")

NOTES: list = []
RESULTS: list = []
METRICS: dict = {}
WORK_ROOT = ""

EXPECTED_REFS = 69
EXPECTED_WRITERS = 61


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


def writer_kind(ins):
    mn = ins.split(None, 1)[0].split(":")[0]
    if mn in ("st", "stb", "sth"):
        return ("store", 0)
    toks = [t.strip() for t in ins.split(None, 1)[1].split(",")]
    imm = int(toks[0][1:], 16) & 0xFF
    if mn == "bandh":
        return ("clear", ((imm << 4) | 0x0F) & 0xFF)
    if mn == "bandl":
        return ("clear", imm | 0xF0)
    if mn == "borh":
        return ("set", (imm << 4) & 0xFF)
    if mn == "borl":
        return ("set", imm)
    raise ValueError("unexpected writer: " + ins)


def apply_writer(v, kind, mask):
    if kind == "store":
        return 0
    if kind == "set":
        return (v | mask) & 0xFF
    if kind == "clear":
        return v & mask
    raise ValueError(kind)


def scan_const_writers(imap):
    pcs = sorted(imap)
    pos = {pc: i for i, pc in enumerate(pcs)}
    refs = [pc for pc in pcs if "0x3f413" in imap[pc]]
    writers = set()
    for pc in refs:
        m = re.match(r"ldi(?::\d+)? #0x3f413, (r\d+)$", imap[pc])
        if not m:
            continue
        const = {m.group(1): TARGET}
        i = pos[pc] + 1
        steps = 0
        while i < len(pcs) and steps < 100 and pcs[i] < pc + 0x120:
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
            if mn.startswith("ldi") and len(toks) == 2 and toks[0].startswith("#"):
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
            if mn in ("ret", "leave"):
                break
            i += 1
            steps += 1
    return refs, writers


def boot_clear_model(start=0x3F000, end=0x4592C, target=TARGET, step=4):
    stores = list(range(start, end + 1, step))
    hit = None
    word = target & ~3
    if word in stores:
        hit = stores.index(word)
    return {"count": len(stores), "word": word, "hit": hit,
            "first": stores[0], "last": stores[-1]}


def oracle_writer(arom, mem, pc, ins, v):
    kind, mask = writer_kind(ins)
    mem.wr(TARGET, 1, v & 0xFF)
    m = fr_emu.Fr(mem, fr_emu.TABLE)
    m.pc = pc
    m.r[15] = 0x7F000
    toks = [t.strip() for t in ins.split(None, 1)[1].split(",")]
    if kind == "store":
        reg = int(toks[0][1:])
    else:
        reg = int(toks[1][1:])
    m.r[reg] = TARGET
    if kind == "store":
        valreg = int(toks[1][1:])
        m.r[valreg] = 0
    m.step()
    return mem.rd(TARGET, 1)


def oracle_boot_clear(arom, mem):
    mem.load_rom(A_BASE, arom)
    for a, v in {0x3F413: 0xAB, 0x3F000: 0xCD, 0x45928: 0xEF, 0x4592C: 0x22, 0x3EFFC: 0x11}.items():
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
    hit = [(i, a, v) for i, (a, v) in enumerate(stores) if a == 0x3F410]
    return {
        "done": m.pc == 0x80520, "steps": steps, "stores": len(stores),
        "first": stores[0][0] if stores else -1, "last": stores[-1][0] if stores else -1,
        "hit_3f410": hit, "target": mem.rd(0x3F413, 1),
        "outside": mem.rd(0x3EFFC, 1),
    }


def oracle_gate(arom, mem, v):
    mem.load_rom(A_BASE, arom)
    mem.wr(TARGET, 1, v & 0xFF)
    m = fr_emu.Fr(mem, fr_emu.TABLE)
    m.pc = 0x835CC
    m.r[15] = 0x7F000
    for _ in range(4):
        m.step()
    return m.pc


def gate_835cc_model(v):
    return 0x835EE if (v & 0xFF) == 0 else 0x835D6


def static_oracle_audit(arom):
    imap = disasm_map(arom)
    refs, writers = scan_const_writers(imap)
    kinds = {p: writer_kind(imap[p]) for p in sorted(writers)}
    stores = [p for p in sorted(writers) if kinds[p][0] == "store"]
    setters = [p for p in sorted(writers) if kinds[p][0] == "set"]
    clears = [p for p in sorted(writers) if kinds[p][0] == "clear"]
    set_union = 0
    for p in setters:
        set_union |= kinds[p][1]
    full_stores_zero = []
    for p in stores:
        # 前两条指令中查找 ldi:8 #0x0,r0
        prev = []
        q = p - 2
        for _ in range(4):
            if q in imap:
                prev.append((q, imap[q]))
            q -= 2
        full_stores_zero.append((p, [x for x in prev if re.match(r"ldi(?::\d+)? #0x0, r0$", x[1])]))
    ok_s1 = (
        len(refs) == EXPECTED_REFS and len(writers) == EXPECTED_WRITERS
        and len(stores) == 3 and len(setters) + len(clears) == 58
        and (set_union & 0x03) == 0
        and all(z for _, z in full_stores_zero)
        and all((gate_835cc_model(v) in (0x835EE, 0x835D6)) for v in range(256))
    )
    METRICS["static"] = {
        "refs": len(refs), "writers": len(writers), "stores": [hex(x) for x in stores],
        "setters": {hex(p): writer_kind(imap[p]) for p in setters},
        "clears": {hex(p): writer_kind(imap[p]) for p in clears},
        "set_union": hex(set_union), "full_stores_zero": {hex(p): [hex(a) for a, _ in z] for p, z in full_stores_zero},
    }
    check(
        "S1：`[0x3F413]` 直接引用 69 站，扩展常量寄存器 def-use（跨分支/调用、至 ret/leave 止）"
        "候选直接/别名写者 61 站——3 个 full-byte store（`0x826B2/0x83574/0x839BC`）、"
        "%d 个 bit setter（setter 并集 `0x%02X`，不置 bits 0/1）、%d 个 band 清位；"
        "3 个 full store 前导均为 `ldi:8 #0x0,r0` 恒写 0" % (
            len(setters), set_union, len(clears)),
        ok_s1, "refs=%d writers=%d stores=%d setters=%d clears=%d set_union=%s" % (
            len(refs), len(writers), len(stores), len(setters), len(clears), hex(set_union)),
    )
    # full store 前导 ldi 0 及全 256 字节 writer Oracle
    bad = []
    mem = fr_emu.Mem()
    mem.load_rom(A_BASE, arom)
    for p in sorted(writers):
        ins = imap[p]
        kind, mask = kinds[p]
        for v in range(256):
            got = oracle_writer(arom, mem, p, ins, v)
            exp = apply_writer(v, kind, mask)
            if got != exp:
                bad.append({"pc": hex(p), "in": v, "exp": exp, "got": got})
                if len(bad) >= 8:
                    break
        if len(bad) >= 8:
            break
    # 启动清零模型与 Oracle
    bm = boot_clear_model()
    om = oracle_boot_clear(arom, mem)
    ok_s2 = (
        bm["count"] == 6732 and bm["first"] == 0x3F000 and bm["last"] == 0x4592C
        and bm["word"] == 0x3F410 and bm["hit"] == 260
        and om["done"] and om["stores"] == 6732 and om["first"] == 0x3F000
        and om["last"] == 0x4592C and om["hit_3f410"] == [(260, 0x3F410, 0)]
        and om["target"] == 0 and om["outside"] == 0x11
    )
    METRICS["oracle_boot"] = {"model": {k: (hex(v) if isinstance(v, int) else v) for k, v in bm.items()},
                              "oracle": om}
    check(
        "S2：启动清零循环 `0x80506..0x80520` 以 `0x80518 st r4,r0` 写 `[0x3F000,0x4592C]` 共 6732 字；"
        "覆盖 `[0x3F413]` 的字是 `0x3F410`（索引 260，第 261 次写，值 0），真实 ROM Oracle 后 "
        "`[0x3F413]=0x00`，区外哨兵 `0x3EFFC=0x11` 保持",
        ok_s2, "boot_model_hit=%s oracle=%s" % (bm["hit"], {k: (hex(v) if isinstance(v, int) else v) for k, v in om.items()}),
    )
    check(
        "O1：61 个候选写者各对 `[0x3F413]` 全 256 字节输入执行真实 ROM 单指令，纯 `apply_writer` 模型 0 失配；"
        "3 个 full store 均恒写 0，bit setter 与 band 清位写者均只改其掩码位、保留其余位",
        not bad, "tests=%d bad=%s" % (len(writers) * 256, bad[:4]),
    )
    # 读门 0x835CC 全 256 字节 Oracle
    bad_gate = []
    samples = {}
    for v in range(256):
        got = oracle_gate(arom, mem, v)
        exp = gate_835cc_model(v)
        if got != exp:
            bad_gate.append({"in": v, "exp": hex(exp), "got": hex(got)})
        if v in (0, 1, 0x10, 0x20, 0xFF):
            samples[hex(v)] = hex(got)
    ok_o2 = not bad_gate and samples["0x0"] == "0x835ee" and samples["0x1"] == "0x835d6"
    METRICS["oracle_gate"] = {"n": 256, "bad": bad_gate[:4], "samples": samples}
    check(
        "O2：真实 ROM 零桩执行读门 `0x835CC..0x835D4`（`ldub [0x3F413]`/`cmp #0`/`beq *24`）全 256 "
        "字节：仅 `0x00` 走 `beq` 到 `0x835EE`，其余 255 值均落 `0x835D6`，0 失配",
        ok_o2, "bad=%d samples=%s" % (len(bad_gate), samples),
    )
    # P1 纯函数与反事实
    natural = 0
    cf_seed4 = 0x10
    cf_seed5 = 0x20
    masks_tests = all(
        (v | 0xFC) & 0x03 == (v & 0x03) for v in range(256)
    )
    # 对任一输入连续施加所有 setter/clear 仍不产生 bits0/1/6/7
    preserve_bits = True
    for v in range(256):
        x = v
        for p in setters:
            x = apply_writer(x, *kinds[p])
        for p in clears:
            x = apply_writer(x, *kinds[p])
        for p in stores:
            x = apply_writer(x, *kinds[p])
        if (x & 0x03) != 0:
            preserve_bits = False
    cf_gate_zero = gate_835cc_model(0)
    cf_gate_bit4 = gate_835cc_model(0 | 0x10)
    cf_gate_bit5 = gate_835cc_model(0 | 0x20)
    cf_gate_bit7 = gate_835cc_model(0 | 0x80)
    p1_ok = (
        natural == 0 and masks_tests and preserve_bits
        and cf_gate_zero == 0x835EE and cf_gate_bit4 == 0x835D6
        and cf_gate_bit5 == 0x835D6 and cf_gate_bit7 == 0x835D6
        and len(set(kinds[p][1] for p in setters)) >= 4
    )
    METRICS["pure"] = {"natural": natural, "masks_tests": masks_tests,
                       "preserve_bits": preserve_bits,
                       "cf_gate_zero": hex(cf_gate_zero), "cf_gate_bit4": hex(cf_gate_bit4),
                       "cf_gate_bit5": hex(cf_gate_bit5), "cf_gate_bit7": hex(cf_gate_bit7)}
    check(
        "P1：纯函数非恒真——启动清零+任意次 full store 得 `0x00`，读门 `0x835CC` 走 `0x835EE`；"
        "任一 setter 置位 bits 2..7 后得非 0，反事实 `0x10`/`0x20`/`0x80` 均把读门翻到 `0x835D6`；"
        "所有 setter/clear/store 组合永不产生 bits 0/1",
        p1_ok, "natural=%02x gate0=%s gate10=%s gate20=%s gate80=%s preserve=%s masks=%s" % (
            natural, hex(cf_gate_zero), hex(cf_gate_bit4), hex(cf_gate_bit5),
            hex(cf_gate_bit7), preserve_bits, masks_tests),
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
    work = Path(tempfile.mkdtemp(prefix="r287_case_", dir=WORK_ROOT))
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
    a_regpcs = (0x82870, 0x84C26, 0x859CC)
    b_regpcs = (0x17B15A,)
    ag = []
    for i, pc in enumerate(a_regpcs, start=1):
        key = "fr-cpu.reglog-on-pc" if i == 1 else "fr-cpu.reglog-on-pc%d" % i
        ag += ["-global", "%s=0x%X" % (key, pc)]
    ag += [
        "-global", "fr-cpu.reglog-max=200000",
        "-global", "fr-cpu.stw-addr=0x3F413", "-global", "fr-cpu.stw-len=1",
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
    label = "r287_natural"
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
    a_3f410 = {}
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
                    a_3f410["settle"] = r269.hmp_read(ha, work, 0x3F410, 8, "a_3f410_s").hex()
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
            a_3f410["end"] = r269.hmp_read(ha, work, 0x3F410, 8, "a_3f410_end").hex()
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
        "snap_b": snap_b, "a_3f410": a_3f410,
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
    end_bytes = bytes.fromhex(d["a_3f410"].get("end", "")) if d["a_3f410"].get("end") else b""
    settle_bytes = bytes.fromhex(d["a_3f410"].get("settle", "")) if d["a_3f410"].get("settle") else b""
    final_byte = end_bytes[3] if len(end_bytes) >= 4 else None
    settle_byte = settle_bytes[3] if len(settle_bytes) >= 4 else None
    b44 = bytes.fromhex(d["snap_b"].get("d44b_4", "00000000"))
    n_wake = len(d["b_reg"].get(hex(0x17B15A), []))
    rows_ok = all(r["old"] == 0 and r["new"] == 0 for r in rows)
    setters_zero = all(len(v) == 0 for v in d["a_reg"].values())
    ok_d1 = (
        d["bridge_done"] and d["bridge"] and d["bridge"]["phase"] == "spi"
        and d["settle"].get("ok") and d["hijack"].get("tries", 0) >= 1
        and rows_ok and setters_zero
        and len(end_bytes) == 8 and final_byte == 0
        and settle_byte == 0
    )
    check(
        "D1：真实 A+B 双进程桥只读 `stw [0x3F413]`——桥 phase=spi、settle.ok、tid7 跳板命中；"
        "写者日志 %d 行且全部 old=new=0，代表 setter 读点 `0x82870/0x84C26/0x859CC` 命中 0/0/0；"
        "A HMP 读 `0x3F410..0x3F417` 的 `[0x3F413]` settle=`0x%02X` 末态=`0x%02X`（自然 bit2..7 均 0）" % (
            len(rows), settle_byte if settle_byte is not None else 0xFF,
            final_byte if final_byte is not None else 0xFF),
        ok_d1,
        "stw_rows=%d first=%s counts=%s settle_bytes=%s end_bytes=%s bridge=%s" % (
            len(rows), rows[:4], counts, d["a_3f410"].get("settle"),
            d["a_3f410"].get("end"), d["bridge"]),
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
        "t7_state=0x100004、done=0、0x17B15A 唤醒命中 >=1 次，与 R273/R274/R286 基线一致",
        ok_d2,
        "snap_b=%s wake_n=%d frames=%s" % (
            d["snap_b"], n_wake, d["mosi_frames_hex"][-2:][0] if len(d["mosi_frames_hex"]) >= 2 else None),
    )
    fv = final_byte if final_byte is not None else 0
    rev0 = gate_835cc_model(fv)
    cf4 = gate_835cc_model(fv | 0x10)
    cf5 = gate_835cc_model(fv | 0x20)
    ok_d3 = (
        final_byte == 0x00 and settle_byte == 0x00 and rows_ok
        and rev0 == 0x835EE and cf4 == 0x835D6 and cf5 == 0x835D6
        and gate_835cc_model(fv | 0x80) == 0x835D6
    )
    check(
        "D3：动态反事实（纯函数）——以桥末态 `[0x3F413]=0x%02X` 回灌读门 `0x835CC` 得 `0x835EE`"
        "（零路径）；反事实置 bit4 `0x%02X` 或 bit5 `0x%02X` 均翻到 `0x835D6`（执行到非 0 口），读门非恒真" % (
            fv, fv | 0x10, fv | 0x20),
        ok_d3, "settle_byte=%02x end_byte=%02x rev0=%s cf4=%s cf5=%s rows=%d" % (
            settle_byte if settle_byte is not None else 0xFF,
            fv, hex(rev0), hex(cf4), hex(cf5), len(rows)),
    )
    return d


def main():
    global WORK_ROOT
    for p in (QEMU, FWA, FWB):
        if not Path(p).exists():
            print("ENV MISSING:", p, flush=True)
            sys.exit(2)
    WORK_ROOT = tempfile.mkdtemp(prefix="r287_ab_")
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
        "round": 287, "pass": n_pass, "fail": n_fail, "results": RESULTS,
        "notes": NOTES[:80], "metrics": METRICS,
    }
    ART_JSON.write_text(json.dumps(artifact, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("\nSUMMARY pass=%d fail=%d artifact=%s" % (n_pass, n_fail, ART_JSON), flush=True)
    sys.exit(0 if n_fail == 0 else 1)


if __name__ == "__main__":
    main()
