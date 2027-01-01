#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r294_3f0ea_bit45_handshake.py — Round 294（P1 §1）

本轮选点：`[0x3F0EA]` bit4/bit5 双边握手——承接 R293（bit1 writer1 下游门写者全集）
之后，闭合 bit4/bit5 的唯一置位点、互测点、无清位点、handler 表注册链、真实 ROM
零桩握手 Oracle、纯函数顺序模型与真实 A+B 桥动态证据（自然末态 `0x30`）。纯只读
取证，零 C/H 改动、零新增环境变量、零 RAM/flag/IRQ/协议帧注入。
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
ENTRY4, SET4, TEST4 = 0x825DC, 0x825E0, 0x8260A
ENTRY5, SET5, TEST5 = 0x825FC, 0x82600, 0x825EA
RET4, SIG4 = 0x825FA, 0x825F8
RET5, SIG5, RET5B = 0x8261A, 0x82618, 0x8261A
NAME = "r294_3f0ea_bit45_handshake"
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


def oracle_handshake(arom):
    mem = r293.new_oracle_mem(arom)
    bad, samples = [], {}
    total = signals = 0
    vec = Counter()
    shadows = []
    for tag, pc, retp, sigp, shadow, mask, peer in (
        ("H4", ENTRY4, RET4, SIG4, 0x3F164, 0x10, 0x20),
        ("H5", ENTRY5, RET5, SIG5, 0x3F168, 0x20, 0x10),
    ):
        for v in range(256):
            mem.wr(TARGET, 1, v)
            mem.wr(shadow, 1, 0xA5)
            m = fr_emu.Fr(mem, fr_emu.TABLE)
            m.pc = pc
            m.r[15] = 0x7F000
            path = []
            for _ in range(40):
                path.append(m.pc)
                if m.pc in (retp, sigp):
                    break
                m.step()
            got = mem.rd(TARGET, 1)
            exp = (v | mask) & 0xFF
            sig = m.pc == sigp
            exp_sig = bool(v & peer)
            shadow_ok = mem.rd(shadow, 1) == 0
            total += 1
            if sig:
                signals += 1
                vec[(tag, m.r[4], m.r[5])] += 1
            if got != exp or sig != exp_sig or not shadow_ok or m.pc not in (retp, sigp):
                bad.append({"fn": tag, "in": v, "pc": hex(m.pc), "got": got,
                            "exp": exp, "sig": sig, "exp_sig": exp_sig,
                            "shadow": mem.rd(shadow, 1),
                            "path": [hex(x) for x in path]})
            if v in (0x00, 0x10, 0x20, 0x30):
                samples["%s:%02x" % (tag, v)] = {
                    "got": got, "sig": sig, "shadow": mem.rd(shadow, 1),
                    "path": [hex(x) for x in path],
                }
                if sig:
                    samples["%s:%02x:vec" % (tag, v)] = [m.r[4], m.r[5]]
    return total, signals, bad, samples, dict(vec)


def set4(v):
    return (v | 0x10) & 0xFF


def set5(v):
    return (v | 0x20) & 0xFF


def sig4(v):
    return bool(v & 0x20)


def sig5(v):
    return bool(v & 0x10)


def pure_audit():
    changed4 = changed5 = cases = signal_n = 0
    bad = []
    for v in range(256):
        cases += 1
        a = set4(v)
        if a != v:
            changed4 += 1
        if sig4(v) != bool(v & 0x20):
            bad.append(("sig4", v))
        cases += 1
        b = set5(v)
        if b != v:
            changed5 += 1
        if sig5(v) != bool(v & 0x10):
            bad.append(("sig5", v))
    for v in range(256):
        for order in ("45", "54"):
            if order == "45":
                mid = set4(v)
                s1 = sig4(v)
                out = set5(mid)
                s2 = sig5(mid)
            else:
                mid = set5(v)
                s1 = sig5(v)
                out = set4(mid)
                s2 = sig4(mid)
            cases += 1
            if s2:
                signal_n += 1
            if out != (v | 0x30) or not s2 or s1 != bool(v & (0x20 if order == "45" else 0x10)):
                bad.append((order, v, mid, out, s1, s2))
    cf = {
        "reset": 0x00,
        "single4": set4(0x00),
        "single5": set5(0x00),
        "order45_mid": set4(0x00), "order45_end": set5(set4(0x00)),
        "order45_sig1": sig4(0x00), "order45_sig2": sig5(set4(0x00)),
        "order54_mid": set5(0x00), "order54_end": set4(set5(0x00)),
        "order54_sig1": sig5(0x00), "order54_sig2": sig4(set5(0x00)),
        "both_set_idempotent": set5(set4(0x30)) == set4(set5(0x30)) == 0x30,
        "wrong_peer_no_signal": (not sig4(0x10)) and (not sig5(0x20)),
    }
    ok = (
        not bad and cases == 1024 and changed4 == 128 and changed5 == 128
        and signal_n == 512 and cf["single4"] == 0x10 and cf["single5"] == 0x20
        and cf["order45_mid"] == 0x10 and cf["order45_end"] == 0x30
        and cf["order54_mid"] == 0x20 and cf["order54_end"] == 0x30
        and cf["order45_sig1"] is False and cf["order45_sig2"] is True
        and cf["order54_sig1"] is False and cf["order54_sig2"] is True
        and cf["both_set_idempotent"] and cf["wrong_peer_no_signal"]
    )
    METRICS["P1"] = {"cases": cases, "changed4": changed4, "changed5": changed5,
                     "signals": signal_n, "bad": bad[:4], "cf": cf}
    check(
        "P1：纯函数 `set4(v)=v|0x10`/`set5(v)=v|0x20` 与互测 `sig4=bool(v&0x20)`/"
        "`sig5=bool(v&0x10)` 非恒真——512 单步中 128+128 组改变目标位；1024 组顺序组合"
        "（45/54 两序 ×256）均得 `v|0x30`、第二步必互测成功、第一步仅对端已置位才成功；"
        "单步 0→0x10/0x20、45 序 0→0x10→0x30、54 序 0→0x20→0x30、0x30 幂等",
        ok,
        "cases=%d changed4=%d changed5=%d signals=%d cf=%s bad=%s" % (
            cases, changed4, changed5, signal_n,
            {k: (hex(v) if isinstance(v, int) else v) for k, v in cf.items()}, bad[:3]),
    )


def static_audit(arom):
    imap = r293.disasm_map(arom)
    fr_dis.ANNOTATE = True
    starts, hits = r293.scan_effective_accesses(imap)
    uniq = {p: v[0] for p, v in hits.items()}
    kinds = Counter(v["kind"] for v in uniq.values())
    set4s, set5s, clr4s, clr5s = set(), set(), set(), set()
    tests4, tests5, other_bits = set(), set(), []
    for p, h in uniq.items():
        ins = h["ins"]
        mn = ins.split(None, 1)[0]
        toks = [t.strip() for t in ins.split(None, 1)[1].split(",")]
        if h["kind"] == "bit":
            imm = int(toks[0][1:], 16)
            act, bs = r293.bitop_bits(mn, imm)
            if act == "set":
                if 4 in bs:
                    set4s.add(p)
                if 5 in bs:
                    set5s.add(p)
            else:
                if 4 in bs:
                    clr4s.add(p)
                if 5 in bs:
                    clr5s.add(p)
            if 4 not in bs and 5 not in bs:
                other_bits.append(p)
        elif h["kind"] == "test":
            imm = int(toks[0][1:], 16)
            mask = imm if mn == "btstl" else ((imm << 4) & 0xFF)
            if mask & 0x10:
                tests4.add(p)
            if mask & 0x20:
                tests5.add(p)
    s1_ok = (
        len(starts) == 426 and len(uniq) == 62 and kinds["bit"] == 19
        and kinds["test"] == 43 and kinds.get("store", 0) == 0
        and kinds.get("read", 0) == 0
        and set4s == {SET4} and set5s == {SET5}
        and not clr4s and not clr5s
        and tests4 == {TEST4} and tests5 == {TEST5}
        and len(other_bits) == 17
    )
    METRICS["S1"] = {
        "starts": len(starts), "sites": len(uniq), "kinds": dict(kinds),
        "set4": sorted(hex(x) for x in set4s), "set5": sorted(hex(x) for x in set5s),
        "clr4": sorted(hex(x) for x in clr4s), "clr5": sorted(hex(x) for x in clr5s),
        "tests4": sorted(hex(x) for x in tests4), "tests5": sorted(hex(x) for x in tests5),
        "other_bit_writers": len(other_bits),
    }
    check(
        "S1：bit4/bit5 写者与测试全集——同页 426 起点/62 站点（19 位写者 + 43 位测试，"
        "无 full-byte store/load）；bit4 置位仅 `0x825E0`、bit5 置位仅 `0x82600`；"
        "二者均无任何清位写者；bit4 测试仅 `0x8260A`、bit5 测试仅 `0x825EA`，其余 17 个"
        "位写者均不触及 bit4/bit5",
        s1_ok,
        "starts=%d sites=%d kinds=%s set4=%s set5=%s clr4=%s clr5=%s tests4=%s tests5=%s other=%d" % (
            len(starts), len(uniq), dict(kinds), sorted(hex(x) for x in set4s),
            sorted(hex(x) for x in set5s), sorted(hex(x) for x in clr4s),
            sorted(hex(x) for x in clr5s), sorted(hex(x) for x in tests4),
            sorted(hex(x) for x in tests5), len(other_bits)),
    )

    exp_reg = {
        0xAD14E: "ldi:20 #0x82572, r0", 0xAD152: "ldi:8 #0x4, r13",
        0xAD154: "st r4, r0", 0xAD156: "ldi:20 #0x825dc, r0",
        0xAD15A: "ldi:8 #0x8, r13", 0xAD15C: "st r4, r0",
        0xAD15E: "ldi:20 #0x825fc, r0", 0xAD162: "ldi:8 #0xc, r13",
        0xAD164: "st r4, r0", 0xAD166: "ldi:20 #0x8261c, r0",
        0xAD16A: "ldi:8 #0x10, r13", 0xAD16C: "st r4, r0",
    }
    exp_disp = {
        0xAD112: "ldi:20 #0x41a5e, r12", 0xAD118: "ldub r12, r0",
        0xAD11A: "ldi:8 #0xc, r1", 0xAD11C: "mul r1, r0",
        0xAD11E: "ldi:20 #0xe6908, r4", 0xAD122: "mov dr5, r0",
        0xAD124: "add r0, r4", 0xAD126: "ldi:8 #0x3, r13",
        0xAD128: "ldub r4, r13", 0xAD12A: "ldi:20 #0x3f15c, r5",
        0xAD12E: "lsl #0x2, r13", 0xAD130: "ld r5, r0",
        0xAD132: "cmp #0x0, r0", 0xAD134: "beq cc=2, *10",
        0xAD13C: "ld r5, r0", 0xAD13E: "call r0",
    }
    bad_anchor = {hex(k): [imap.get(k), v] for k, v in {**exp_reg, **exp_disp}.items()
                  if imap.get(k) != v}
    METRICS["S2"] = {"bad_anchors": bad_anchor, "exp_n": len(exp_reg) + len(exp_disp)}
    check(
        "S2：handler 表注册与分派锚定——`0xAD144..0xAD16C` 在 `[0x3F15C]` 依次登记 "
        "`0x82572(bit4 表索引4)`/`0x825DC(idx8)`/`0x825FC(idx12)`/`0x8261C(idx16)`；"
        "`0xAD112..0xAD13E` 以 `[0x41A5E]`×12 取 `0xE6908+3` 索引查 `[0x3F15C+idx*4]` "
        "并 `call r0`（同 R290/R293 cmd 0x32 分派链）",
        not bad_anchor,
        "bad=%s" % bad_anchor,
    )

    exp_gate = {
        0x825DC: "ldi:20 #0x3f0ea, r4", 0x825E0: "borh #0x1, r4",
        0x825E2: "ldi:8 #0x0, r0", 0x825E4: "ldi:20 #0x3f164, r12",
        0x825EA: "btsth #0x2, r4", 0x825EC: "beq cc=2, *12",
        0x825EE: "ldi:8 #0x9, r4", 0x825F0: "ldi:20 #0x1000, r5",
        0x825F8: "int #0x40", 0x825FA: "ret",
        0x825FC: "ldi:20 #0x3f0ea, r4", 0x82600: "borh #0x2, r4",
        0x82604: "ldi:20 #0x3f168, r12", 0x8260A: "btsth #0x1, r4",
        0x8260C: "beq cc=2, *12", 0x82618: "int #0x40", 0x8261A: "ret",
    }
    bad_gate = {hex(k): [imap.get(k), v] for k, v in exp_gate.items() if imap.get(k) != v}
    METRICS["S3"] = {"bad_gate": bad_gate, "exp_n": len(exp_gate)}
    check(
        "S3：握手门片锚定——`0x825DC` 置 bit4 后测 peer bit5（`0x825EA btsth #2`），"
        "未置位则 `0x825EC` 直接 `ret`，已置位则 `0x825EE..0x825F8 int #0x40` 携带 "
        "`r4=9,r5=0x1000`；`0x825FC` 置 bit5 后测 peer bit4（`0x8260A btsth #1`），"
        "已置位则 `0x82618 int #0x40`；两分支分别清零 `[0x3F164]`/`[0x3F168]`",
        not bad_gate,
        "bad=%s" % bad_gate,
    )

    boot = r293.oracle_boot_clear(arom)
    METRICS["O1"] = boot
    check(
        "O1：真实 A ROM 启动清零 Oracle（`0x80506..0x80520`）——%d 字 store 覆盖字 "
        "`0x3F0E8` 索引 %s，目标字节与整字归 0（bit4/bit5 初值 0/0），区外哨兵保持" % (
            boot["stores"], boot["hit"][0][0] if boot["hit"] else None),
        boot["done"] and boot["stores"] == 6732 and boot["hit"]
        and boot["hit"][0][0] == 58 and boot["target"] == 0 and boot["word"] == 0
        and boot["outside"] == 0x11 and boot["upper"] == 0x22,
        "done=%s steps=%d stores=%d hit=%s target=%02x word=%08x out=%02x upper=%02x" % (
            boot["done"], boot["steps"], boot["stores"], boot["hit"],
            boot["target"], boot["word"], boot["outside"], boot["upper"]),
    )
    n, sig_n, bad, samples, vec = oracle_handshake(arom)
    METRICS["O2"] = {"n": n, "signals": sig_n, "bad": bad[:4], "samples": samples,
                     "vec": {str(k): v for k, v in vec.items()}}
    vec_ok = (
        vec == {("H4", 9, 0x1000): 128, ("H5", 9, 0x1000): 128}
    )
    check(
        "O2：真实 ROM 零桩握手 Oracle——`0x825DC` 入口 256 字节 + `0x825FC` 入口 256 字节 "
        "共 %d 组：H4 恒得 `v|0x10`、仅输入 bit5=1 时在 `0x825F8 int #0x40` 命中（128 组）；"
        "H5 恒得 `v|0x20`、仅输入 bit4=1 时在 `0x82618 int #0x40` 命中（128 组）；"
        "`[0x3F164]`/`[0x3F168]` 恒清零，0 失配" % n,
        not bad and n == 512 and sig_n == 256 and vec_ok,
        "n=%d signals=%d vec=%s bad=%s samples=%s" % (n, sig_n, vec, len(bad), samples),
    )
    return imap, uniq


def run_bridge_case(arom):
    work = Path(tempfile.mkdtemp(prefix="r294_case_", dir=WORK_ROOT))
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
    a_regpcs = (ENTRY4, TEST5, TEST4)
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
    label = "r294_natural"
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
    expected_pcs = [0x80518, 0x8257E, 0x825C6, SET4, SET5]
    seq_pcs = [r["pc"] for r in rows]
    row4 = next((r for r in rows if r["pc"] == SET4), None)
    row5 = next((r for r in rows if r["pc"] == SET5), None)
    ok_d1 = (
        d["bridge_done"] and d["bridge"] and d["bridge"]["phase"] == "spi"
        and d["settle"].get("ok") and d["hijack"].get("tries", 0) >= 1
        and len(rows) == 5 and seq_pcs == expected_pcs
        and row4 is not None and (row4["old"] & 0x30) == 0
        and (row4["new"] & 0x30) == 0x10
        and row5 is not None and (row5["old"] & 0x30) == 0x10
        and (row5["new"] & 0x30) == 0x30
        and p_set == 0x00 and p_end == 0x30
        and counts.get(hex(ENTRY4), 0) >= 1
        and counts.get(hex(TEST5), 0) >= 1
        and counts.get(hex(TEST4), 0) >= 1
        and all(x["r4"] == TARGET for p in (TEST5, TEST4)
                for x in a_reg.get(hex(p), []))
    )
    check(
        "D1：真实 A+B 桥只读 `stw [0x3F0EA]` 精确 5 行顺序 `%s`——`0x825E0` 使 bit4/5 "
        "`00→10`、`0x82600` 使 `10→30`（自然双边握手完成，末态 `0x30`）；HMP settle/末态 "
        "`[0x3F0EA]=0x%02X/0x%02X`；reglog 命中 `0x825DC/0x825EA/0x8260A` 计数 %s 且 "
        "测试点 `r4=0x3F0EA`" % (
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
        a1 = set4(0x00); s1 = sig4(0x00)
        a2 = set5(a1); s2 = sig5(a1)
        b1 = set5(0x00); t1 = sig5(0x00)
        b2 = set4(b1); t2 = sig4(b1)
        both = set5(set4(0x30))
    else:
        a1 = a2 = b1 = b2 = both = -1
        s1 = s2 = t1 = t2 = True
    ok_d3 = (
        p_end == 0x30 and w_end is not None and w_set is not None
        and a1 == 0x10 and a2 == 0x30 and b1 == 0x20 and b2 == 0x30
        and both == 0x30 and s1 is False and s2 is True
        and t1 is False and t2 is True
        and (p_end & 0xF0) == 0x30
        and ((p_set or 0) & 0xF0) == 0
    )
    check(
        "D3：动态反事实与汇合——A settle/末态 `[0x3F0EA]=0x00/0x30`、字 "
        "`0x%08X/0x%08X`；从清零态重放 45 序 `00→10(sig=%s)→30(sig=%s)`、54 序 "
        "`00→20(sig=%s)→30(sig=%s)`，同汇合末态 `0x30`、二次握手续作幂等，置位方向与互测"
        "先后相反非恒真" % (
            int(w_set, 16) if w_set else 0, int(w_end, 16) if w_end else 0,
            s1, s2, t1, t2),
        ok_d3,
        "p_set=%s p_end=%s a1=%s a2=%s b1=%s b2=%s s1=%s s2=%s t1=%s t2=%s both=%s" % (
            hex(p_set) if p_set is not None else None,
            hex(p_end) if p_end is not None else None,
            hex(a1) if a1 >= 0 else None, hex(a2) if a2 >= 0 else None,
            hex(b1) if b1 >= 0 else None, hex(b2) if b2 >= 0 else None,
            s1, s2, t1, t2, hex(both) if both >= 0 else None),
    )
    return d


def main():
    global WORK_ROOT
    for p in (QEMU, FWA, FWB):
        if not Path(p).exists():
            print("ENV MISSING:", p, flush=True)
            sys.exit(2)
    WORK_ROOT = tempfile.mkdtemp(prefix="r294_ab_")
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
        "round": 294, "pass": n_pass, "fail": n_fail, "results": RESULTS,
        "notes": NOTES[:80], "metrics": METRICS,
    }
    ART_JSON.write_text(json.dumps(artifact, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("\nSUMMARY pass=%d fail=%d artifact=%s" % (n_pass, n_fail, ART_JSON), flush=True)
    sys.exit(0 if n_fail == 0 else 1)


if __name__ == "__main__":
    main()
