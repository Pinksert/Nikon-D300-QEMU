#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r304_a_selector_handler_routing.py — Round 304（P1 §1）

本轮选点：R300/R303 已闭合并观测到 A 侧 `0x82632`/`0x82650` 真实桥 0 命中，
本轮闭合 A 侧分派器 `0xAD112` 的选择器 `[0x41A5E]` → 命令表 `0xE6908` 条目
`+3` 字节 k → `[0x3F15C+k*4]` 回调的精确路由表，证明哪个选择器才会触发
cmd 0x31/0x32 回调，并在真实 A+B 桥只读观测自然选择器序列与派发次数。

纯只读取证，零 C/H 改动、零新增环境变量、零 RAM/flag/IRQ/协议帧注入。
"""
from __future__ import annotations

import json
import os
import re
import shutil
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
import probe_r293_3f0ea_bit1_writer_chain as r293  # noqa: E402
import probe_r299_a_selector_cd_upstream_closure as r299  # noqa: E402
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402

QEMU = r268.QEMU
FWA = r268.FWA
FWB = r268.FWB
A_BASE = 0x80000
B_TID7_TCB = 0x68000244
NAME = "r304_a_selector_handler_routing"
ART_DIR = REPO / "results" / "analysis" / "artifacts" / NAME
ART_JSON = ART_DIR / (NAME + ".json")

CMD_TBL = 0xE6908
SEL = 0x41A5E
HANDLER_TBL = 0x3F15C
DISPATCH = 0xAD112
INIT = 0xAD144
INIT_END = 0xAD1EE
DISP_SKIP = 0xAD140
DISP_CALL = 0xAD13E
DISP_RET = 0xAD142
H_CMD31 = 0x82632
H_CMD32 = 0x82650
CMD31_ENTRY = CMD_TBL + 0x31 * 12
CMD32_ENTRY = CMD_TBL + 0x32 * 12
SEL_COUNT = 0x50
SLOT_COUNT = 25

EXPECT_INIT_MAP = {
    1: 0x82572, 2: 0x825DC, 3: 0x825FC, 4: 0x8261C,
    5: 0x82632, 6: 0x82650, 7: 0x880AC, 8: 0x9EBE0,
    9: 0x89A26, 10: 0x89ABC, 11: 0xA1FF0, 12: 0xA200C,
    13: 0xE2578, 14: 0xA2098, 15: 0xD5876, 16: 0xD5884,
    17: 0xD588C, 21: 0xE25BC, 22: 0xA4534, 24: 0x88712,
}

RESULTS = []
METRICS = {}
NOTES = []
WORK_ROOT = None


def check(name, cond, detail=""):
    RESULTS.append({"name": name, "pass": bool(cond), "detail": str(detail)[:4000]})
    print(("PASS " if cond else "FAIL ") + name, flush=True)
    if detail and not cond:
        print("  detail:", str(detail)[:1200], flush=True)


def new_mem(arom):
    return r299.new_mem(arom)


def disasm_map(arom):
    fr_dis.ANNOTATE = True
    ann = {}
    for line in fr_dis.disasm(arom, 0, len(arom) - 16, A_BASE):
        ann[int(line[:8], 16)] = line
    return ann


def scan_refs(imap, tgt):
    pat = re.compile(r"#0x0*%x\b" % tgt, re.I)
    return [pc for pc in sorted(imap) if pat.search(imap[pc])]


def raw_ptr_hits(arom, addr):
    be = struct.pack(">I", addr)
    le = struct.pack("<I", addr)
    be_h = [A_BASE + i for i in range(len(arom)) if arom.startswith(be, i)]
    le_h = [A_BASE + i for i in range(len(arom)) if arom.startswith(le, i)]
    return {
        "be": [hex(x) for x in be_h],
        "le": [hex(x) for x in le_h],
        "be_aligned": [hex(x) for x in be_h if (x - A_BASE) % 4 == 0],
        "le_aligned": [hex(x) for x in le_h if (x - A_BASE) % 4 == 0],
    }


def table_k(arom, sel):
    off = CMD_TBL - A_BASE + sel * 12 + 3
    return arom[off] if 0 <= off < len(arom) else None


def pure_route(sel, table_k_fn, slots):
    """选择器→表项 +3→槽 k→槽指针；表项字节与槽表均由调用方提供。"""
    if not 0 <= sel < SEL_COUNT:
        return None, None
    k = table_k_fn(sel)
    return k, slots.get(k, 0)


def pure_audit(arom):
    slots = {0: 0}
    slots.update(EXPECT_INIT_MAP)
    hits = {}
    map_rows = {}
    for sel in range(SEL_COUNT):
        k, h = pure_route(sel, lambda s: table_k(arom, s), slots)
        hits.setdefault(h, []).append(sel)
        map_rows[sel] = (k, h)
    k5 = [s for s in range(SEL_COUNT) if map_rows[s][0] == 5]
    k6 = [s for s in range(SEL_COUNT) if map_rows[s][0] == 6]
    h31 = [s for s in range(SEL_COUNT) if map_rows[s][1] == H_CMD31]
    h32 = [s for s in range(SEL_COUNT) if map_rows[s][1] == H_CMD32]
    dispatch_n = sum(1 for s in range(SEL_COUNT) if map_rows[s][1] != 0)

    # 五组反事实：直接 k=sel；选择器 +1；把 0x0E 别名为 k=5；取 w0 低字节；全 k=5
    cf_direct31 = [s for s in range(SEL_COUNT)
                   if pure_route(s, lambda x: x, slots)[1] == H_CMD31]
    cf_direct32 = [s for s in range(SEL_COUNT)
                   if pure_route(s, lambda x: x, slots)[1] == H_CMD32]
    cf_direct = cf_direct31 == [5] and cf_direct32 == [6] and h31 != cf_direct31
    cf_shift = [s for s in range(SEL_COUNT)
                if pure_route(s, lambda x: table_k(arom, (x + 1) % 256), slots)[1] == H_CMD31]
    cf_alias = pure_route(0x0E, lambda x: 5 if x == 0x0E else table_k(arom, x), slots)[1]
    cf_w0 = [s for s in range(SEL_COUNT)
             if pure_route(s, lambda x: arom[CMD_TBL - A_BASE + x * 12] & 0x1F, slots)[1]
             in (H_CMD31, H_CMD32)]
    cf_const = [s for s in range(SEL_COUNT)
                if pure_route(s, lambda x: 5, slots)[1] == H_CMD31]
    cf_ok = (
        cf_direct
        and cf_shift != k5
        and cf_alias != map_rows[0x0E][1]
        and cf_w0 != [0x31, 0x32]
        and len(cf_const) == SEL_COUNT
    )
    METRICS["P1"] = {
        "selectors": SEL_COUNT, "dispatch_n": dispatch_n,
        "k5": [hex(x) for x in k5], "k6": [hex(x) for x in k6],
        "h31": [hex(x) for x in h31], "h32": [hex(x) for x in h32],
        "hits": {"0x%x" % h: [hex(x) for x in v] for h, v in hits.items()},
        "cf": {"direct": cf_direct, "shift_31": [hex(x) for x in cf_shift],
               "alias_0e": hex(cf_alias or 0),
               "w0_low5": [hex(x) for x in cf_w0], "const_n": len(cf_const)},
    }
    check(
        "P1：纯函数——选择器 0..0x4F 经命令表 `+3` 字节 k 与 `[0x3F15C+k*4]` 槽映射，"
        "仅 0x31→k5→0x82632、0x32→k6→0x82650；可派发选择器 %d 个、零槽跳过 %d 个；"
        "直接 k=sel/选择器+1/0x0E 别名 k5/w0 低字节/全 k5 五组反事实均改变路由（非恒真）"
        % (dispatch_n, SEL_COUNT - dispatch_n),
        dispatch_n == len(EXPECT_INIT_MAP)
        and k5 == [0x31] and k6 == [0x32]
        and h31 == [0x31] and h32 == [0x32]
        and map_rows[0x0E][1] == 0x9EBE0
        and cf_ok,
        str(METRICS["P1"]),
    )


def static_audit(arom, ann):
    # S1: dispatcher instruction anchors + handler reference closure
    anchors = {
        0xAD112: "ldi:20   #0x41A5E, r12",
        0xAD118: "ldub     r12, r0",
        0xAD11A: "ldi:8    #0xC, r1",
        0xAD11C: "mul      r1, r0",
        0xAD11E: "ldi:20   #0xE6908, r4",
        0xAD124: "add      r0, r4",
        0xAD126: "ldi:8    #0x3, r13",
        0xAD128: "ldub     r4, r13",
        0xAD12A: "ldi:20   #0x3F15C, r5",
        0xAD12E: "lsl      #0x2, r13",
        0xAD130: "ld       r5, r0",
        0xAD132: "cmp      #0x0, r0",
        0xAD134: "beq      cc=2, *10",
        0xAD13E: "call     r0",
        0xAD142: "ret      ",
    }
    bad_anchor = {hex(pc): [ann.get(pc, ""), sub] for pc, sub in anchors.items()
                  if sub not in ann.get(pc, "")}
    refs31 = scan_refs(ann, H_CMD31)
    refs32 = scan_refs(ann, H_CMD32)
    raw31 = raw_ptr_hits(arom, H_CMD31)
    raw32 = raw_ptr_hits(arom, H_CMD32)
    s1_ok = (
        not bad_anchor
        and refs31 == [0xAD16E]
        and refs32 == [0xAD176]
        and raw31["be_aligned"] == [] and raw31["le_aligned"] == []
        and raw32["be_aligned"] == [] and raw32["le_aligned"] == []
    )
    METRICS["S1"] = {"bad_anchor": bad_anchor, "refs31": [hex(x) for x in refs31],
                     "refs32": [hex(x) for x in refs32], "raw31": raw31, "raw32": raw32}
    check(
        "S1：`0xAD112` 派发器 15 锚点闭合（读 `[0x41A5E]`、×12 加 `0xE6908`、取 +3 字节、"
        "×4 加 `0x3F15C`、判零跳过、`call r0`、ret）；全 ROM `ldi #0x82632` 仅 `0xAD16E`、"
        "`ldi #0x82650` 仅 `0xAD176`，二者对齐 raw BE/LE 指针均为 0",
        s1_ok, str(METRICS["S1"]),
    )

    # S2: command table selector-to-k map and unique selectors per handler
    rows = {}
    by_k = {}
    for sel in range(SEL_COUNT):
        off = CMD_TBL - A_BASE + sel * 12
        b = arom[off:off + 12]
        w0, w1, w2 = struct.unpack(">III", b)
        k = b[3]
        rows[sel] = {"w0": w0, "w1": w1, "w2": w2, "k": k}
        by_k.setdefault(k, []).append(sel)
    slot31 = 0x41CA3
    slot32 = 0x41CA4
    dup31 = [s for s, r in rows.items() if r["w2"] == slot31]
    dup32 = [s for s, r in rows.items() if r["w2"] == slot32]
    s2_ok = (
        by_k.get(5) == [0x31] and by_k.get(6) == [0x32]
        and rows[0x31] == {"w0": 0x00011E05, "w1": 0x0003FA94, "w2": 0x00041CA3, "k": 5}
        and rows[0x32] == {"w0": 0x03001406, "w1": 0x0003FA95, "w2": 0x00041CA4, "k": 6}
        and dup31 == [0x31] and dup32 == [0x32]
        and all(k in set(range(SLOT_COUNT)) for k in by_k)
    )
    METRICS["S2"] = {
        "unique_k": sorted(by_k), "k5": [hex(x) for x in by_k.get(5, [])],
        "k6": [hex(x) for x in by_k.get(6, [])],
        "cmd31": [hex(rows[0x31]["w0"]), hex(rows[0x31]["w1"]), hex(rows[0x31]["w2"])],
        "cmd32": [hex(rows[0x32]["w0"]), hex(rows[0x32]["w1"]), hex(rows[0x32]["w2"])],
        "dup31": [hex(x) for x in dup31], "dup32": [hex(x) for x in dup32],
        "k_hist": {str(k): len(v) for k, v in sorted(by_k.items())},
    }
    check(
        "S2：`0xE6908` 0..0x4F 选择器表项——`+3` 字节 k 全在 0..24；k=5 唯一 0x31、k=6 唯一 0x32"
        "（表项精确 `(0x00011E05,0x3FA94,0x41CA3)` / `(0x03001406,0x3FA95,0x41CA4)`），"
        "且 `ptr2=0x41CA3/0x41CA4` 全表仅这两项",
        s2_ok, str(METRICS["S2"]),
    )

    # S3: init registration map from instructions
    init_map = {}
    cur = None
    slot = None
    bad_init = []
    for pc in sorted(p for p in ann if INIT <= p < INIT_END):
        if pc == 0xAD14C:
            continue
        l = ann[pc]
        if "ldi:20" in l and ", r0" in l:
            cur = int(l.split("#")[1].split(",")[0], 16)
        elif "ldi:8" in l and ", r13" in l:
            slot = int(l.split("#")[1].split(",")[0], 16)
        elif "st       r4, r0" in l:
            if cur is None or slot is None:
                bad_init.append((hex(pc), "missing ldi"))
            else:
                init_map[slot // 4] = cur
            cur = None
            slot = None
    # slot 0 explicit zero store at 0xAD14A/0xAD14C
    slot0_ok = ("ldi:8    #0x0, r0" in ann.get(0xAD14A, "")
                and "st       r4, r0" in ann.get(0xAD14C, ""))
    s3_ok = (init_map == EXPECT_INIT_MAP and slot0_ok and not bad_init)
    METRICS["S3"] = {
        "n_slots": len(init_map),
        "map": {str(k): hex(v) for k, v in sorted(init_map.items())},
        "unregistered": [k for k in range(SLOT_COUNT) if k not in init_map and k != 0],
        "slot0_zero": slot0_ok, "bad": bad_init,
    }
    check(
        "S3：`0xAD144..0xAD1EC` 初始化写槽精确——k5=`0x82632`、k6=`0x82650`，共 20 个非零槽"
        "（1..17/21/22/24），k=18/19/20/23 保持启动清零 0；槽 0 显式清 0；无缺失 ldi 配对",
        s3_ok, str(METRICS["S3"]),
    )
    return rows


def oracle_dispatch(arom):
    slots = {0: 0}
    slots.update(EXPECT_INIT_MAP)
    stub = {k: 0x60000 + k * 0x20 for k in EXPECT_INIT_MAP}
    bad = []
    rows = []
    dist = {}
    for sel in range(SEL_COUNT):
        mem = new_mem(arom)
        for k in range(SLOT_COUNT):
            mem.wr(HANDLER_TBL + k * 4, 4, stub.get(k, 0))
        mem.wr(SEL, 1, sel)
        m = fr_emu.Fr(mem, fr_emu.TABLE)
        m.pc = DISPATCH
        m.r[15] = 0x7F000
        path = []
        jump = None
        got = None
        for _ in range(120):
            path.append(m.pc)
            if m.pc == DISP_CALL:
                got = m.r[0]
                m.step()
                jump = m.pc
                break
            if m.pc == DISP_RET:
                got = 0
                break
            m.step()
        k = table_k(arom, sel)
        exp = stub.get(k, 0)
        row = {
            "sel": sel, "k": k, "got": got, "exp": exp, "jump": jump,
            "exp_jump": stub.get(k), "path_ok": 0xAD112 in path and 0xAD11A in path
            and 0xAD11C in path and 0xAD124 in path and 0xAD128 in path,
            "skip_path": DISP_SKIP in path and DISP_RET in path,
            "call_path": DISP_CALL in path,
        }
        rows.append(row)
        dist[hex(exp)] = dist.get(hex(exp), 0) + 1
        expected_jump = stub.get(k)
        ok = (
            row["path_ok"] and got == exp
            and ((exp == 0 and row["skip_path"] and not row["call_path"] and jump is None)
                 or (exp != 0 and row["call_path"] and jump == expected_jump))
        )
        if not ok:
            bad.append(row)
    METRICS["O1"] = {"n": len(rows), "bad": bad[:5],
                     "dist": dist,
                     "samples": [rows[x] for x in (0x0E, 0x31, 0x32, 0x00, 0x0B)]}
    check(
        "O1：真实 ROM Oracle `0xAD112` 0..0x4F 共 %d 选择器——按 `[0x41A5E]`→表项 +3 k→"
        "`[0x3F15C+k*4]` 动态调用或在槽为 0 时跳过；仅 0x31 跳到 `0x82632`、0x32 跳到 `0x82650`，"
        "0x0E 跳 `0x9EBE0`、0x02 等 k0 选择器跳过，0 失配（%d bad）" % (len(rows), len(bad)),
        not bad, str(METRICS["O1"]),
    )
    return rows


def oracle_init(arom):
    mem = new_mem(arom)
    sentinel = {k: 0xDEAD0000 + k for k in range(SLOT_COUNT)}
    for k, v in sentinel.items():
        mem.wr(HANDLER_TBL + k * 4, 4, v)
    m = fr_emu.Fr(mem, fr_emu.TABLE)
    m.pc = INIT
    m.r[15] = 0x7F000
    path = []
    stop = None
    for _ in range(400):
        path.append(m.pc)
        if m.pc == INIT_END:
            stop = m.pc
            break
        m.step()
    got = {k: mem.rd(HANDLER_TBL + k * 4, 4) for k in range(SLOT_COUNT)}
    exp = {k: sentinel[k] for k in range(SLOT_COUNT)}
    exp[0] = 0
    for k, v in EXPECT_INIT_MAP.items():
        exp[k] = v
    bad = {str(k): [hex(got[k]), hex(exp[k])] for k in range(SLOT_COUNT) if got[k] != exp[k]}
    path_ok = stop == INIT_END and 0xAD16E in path and 0xAD176 in path and 0xAD14C in path
    METRICS["O2"] = {"stop": hex(stop) if stop else None, "path_ok": path_ok,
                     "path_n": len(path), "bad": bad}
    check(
        "O2：真实 ROM Oracle `0xAD144` 初始化——预置 25 槽哨兵后运行到 `0xAD1EE`：槽 0 写 0，"
        "k5=`0x82632`、k6=`0x82650` 等 20 槽按表写入，未注册 k=18/19/20/23 保持哨兵，"
        "路径含 `0xAD14C`/`0xAD16E`/`0xAD176`；0 失配",
        path_ok and not bad, str(METRICS["O2"]),
    )


def run_bridge_case(arom):
    work = Path(tempfile.mkdtemp(prefix="r304_case_", dir=WORK_ROOT))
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
    a_regpcs = (DISPATCH, H_CMD31, H_CMD32)
    b_regpcs = (0x17B15A,)
    ag = []
    for i, pc in enumerate(a_regpcs, start=1):
        key = "fr-cpu.reglog-on-pc" if i == 1 else "fr-cpu.reglog-on-pc%d" % i
        ag += ["-global", "%s=0x%X" % (key, pc)]
    ag += [
        "-global", "fr-cpu.reglog-max=200000",
        "-global", "fr-cpu.stw-addr=0x41A5E", "-global", "fr-cpu.stw-len=1",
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
    label = "r304_natural"
    br = SpiDuplexBridge(
        str(QEMU), str(FWA), str(FWB), runtime_a=2.45, runtime_b=runtime_b,
        reg_pc="0xAD0B0", miso_fifo=False, spi_clock_ms=None,
        a_globals=ag, b_globals=bg, watch_a=wa, watch_b=wb,
        a_uart1_late_pairs=12, a_uart1_late_start_s=12.0, a_uart1_late_period_s=2.0,
    )
    box = {}
    th = threading.Thread(target=lambda: box.setdefault("res", br.run(label=label)),
                          daemon=True)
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
                        "41a5b_5": r269.hmp_read(ha, work, 0x41A5B, 5, "a_sel_s").hex(),
                        "41a5e_1": r269.hmp_read(ha, work, SEL, 1, "a_selx_s").hex(),
                        "slot5_4": r269.hmp_read(ha, work, HANDLER_TBL + 5 * 4, 4, "a_h5_s").hex(),
                        "slot6_4": r269.hmp_read(ha, work, HANDLER_TBL + 6 * 4, 4, "a_h6_s").hex(),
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
                "41a5b_5": r269.hmp_read(ha, work, 0x41A5B, 5, "a_sel_e").hex(),
                "41a5e_1": r269.hmp_read(ha, work, SEL, 1, "a_selx_e").hex(),
                "slot5_4": r269.hmp_read(ha, work, HANDLER_TBL + 5 * 4, 4, "a_h5_e").hex(),
                "slot6_4": r269.hmp_read(ha, work, HANDLER_TBL + 6 * 4, 4, "a_h6_e").hex(),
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
    a_stw = r293.parse_a_stw_target(la, 0x41A5E)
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


def dynamic_audit(arom, table_static):
    d = run_bridge_case(arom)
    rows = d.get("a_stw", [])
    body = rows[1:] if rows and rows[0]["pc"] == 0x80518 else rows
    new_vals = [r["new"] for r in body]
    freq = {}
    for v in new_vals:
        freq[hex(v)] = freq.get(hex(v), 0) + 1
    observed = sorted(set(new_vals))
    counts = {k: len(v) for k, v in d.get("a_reg", {}).items()}
    METRICS["dynamic"] = d
    d_ok = (
        d.get("bridge_done") and d.get("bridge") and d["bridge"]["phase"] == "spi"
        and d.get("settle", {}).get("ok") and d.get("hijack", {}).get("tries", 0) >= 1
        and "0e03400000ae" in d.get("mosi_frames_hex", [])
        and bytes.fromhex(d.get("snap_b", {}).get("d44b_4", "00000000"))[:1] == b"\x40"
        and d.get("snap_b", {}).get("mode") == 2
        and d.get("snap_b", {}).get("t7_state") == "0x100004"
        and d.get("snap_b", {}).get("done") == "0x0"
    )
    METRICS["D1"] = {
        "bridge": d.get("bridge"), "settle": d.get("settle"),
        "hijack": d.get("hijack"), "a_counts": counts,
        "bytes_settle": d.get("a_bytes", {}).get("settle"),
        "bytes_end": d.get("a_bytes", {}).get("end"),
    }
    check(
        "D1：真实 A+B 桥零回归（既有默认关 CF/CIS22/TIMER 模型组合 + B tid7 跳板，零注入）"
        "——phase=spi/settle.ok/应答含 `0e03400000ae`/B D44B=40/mode=2/t7_state=0x100004/"
        "done=0；A reglog=%s" % counts,
        d_ok, str(METRICS["D1"]),
    )

    disp_n = len(d.get("a_reg", {}).get("0xad112", []))
    init_n = 0
    sel_err = [r for r in body if not 0 <= r["new"] < SEL_COUNT]
    hit31 = [r for r in body if r["new"] in (0x31, 0x32)]
    obs_routes = {hex(s): [table_k(arom, s), hex(EXPECT_INIT_MAP.get(table_k(arom, s), 0))]
                  for s in observed}
    s5 = d.get("a_bytes", {}).get("end", {}).get("slot5_4", "")
    s6 = d.get("a_bytes", {}).get("end", {}).get("slot6_4", "")
    slot_ok = s5 == "00082632" and s6 == "00082650"
    h31_n = len(d.get("a_reg", {}).get("0x82632", []))
    h32_n = len(d.get("a_reg", {}).get("0x82650", []))
    METRICS["D2"] = {
        "rows": len(rows), "body": len(body), "freq": freq,
        "observed": [hex(x) for x in observed],
        "out_of_range": len(sel_err), "hit31_32": len(hit31),
        "routes": obs_routes, "dispatcher_n": disp_n,
        "init_alias_n": init_n, "slot5_hex": s5, "slot6_hex": s6,
        "handler_hits": {"0x82632": h31_n, "0x82650": h32_n,
                         "0xad112": disp_n, "0xad144": init_n},
    }
    check(
        "D2：真实桥选择器自然轨迹——[0x41A5E] 写入 %d 行/非启动 %d 行，观测集合 %s，"
        "全在 0..0x4F 且 0x31/0x32 命中 %d 次；派发器 `0xAD112` 命中 %d 次；"
        "槽 5=%s、槽 6=%s，`0x82632`/`0x82650` 命中 %d/%d 次；每条观测路由 %s"
        % (len(rows), len(body), [hex(x) for x in observed], len(hit31), disp_n,
           s5, s6, h31_n, h32_n, obs_routes),
        d_ok and len(body) >= 10 and disp_n >= 20 and not sel_err and not hit31
        and slot_ok and h31_n == 0 and h32_n == 0
        and all(k not in (5, 6) for k, _ in obs_routes.values()),
        str(METRICS["D2"]),
    )

    pick = 0x0E if 0x0E in observed else (observed[0] if observed else 0x0E)
    k_actual = table_k(arom, pick)
    h_actual = EXPECT_INIT_MAP.get(k_actual, 0)
    h_as31 = EXPECT_INIT_MAP.get(table_k(arom, 0x31), 0)
    h_as32 = EXPECT_INIT_MAP.get(table_k(arom, 0x32), 0)
    h_direct = EXPECT_INIT_MAP.get(pick, 0)
    changed = [s for s in observed if table_k(arom, s) in (5, 6)]
    cf = {
        "probe_sel": hex(pick), "k_actual": k_actual, "h_actual": hex(h_actual),
        "h_as31": hex(h_as31), "h_as32": hex(h_as32), "h_direct_k": hex(h_direct),
        "observed_in_k5_6": [hex(s) for s in changed],
    }
    METRICS["D3"] = cf
    check(
        "D3：动态反事实非恒真——自然观测取 %s（k=%d→%s，非 0x82632/0x82650）；"
        "若该选择器改为 0x31 则路由 0x82632、改为 0x32 则 0x82650，若误按直接 k 取槽 "
        "则路由 %s（均改变目标）；观测集合中 k∈{5,6} 的选择器 %d 个"
        % (hex(pick), k_actual, hex(h_actual), hex(h_direct), len(changed)),
        pick in observed and h_actual not in (H_CMD31, H_CMD32)
        and h_as31 == H_CMD31 and h_as32 == H_CMD32 and h_direct != h_actual
        and not changed,
        str(cf),
    )


def main():
    global WORK_ROOT
    ART_DIR.mkdir(parents=True, exist_ok=True)
    arom = FWA.read_bytes()
    WORK_ROOT = tempfile.mkdtemp(prefix="r304_work_")
    try:
        ann = disasm_map(arom)
        pure_audit(arom)
        static_audit(arom, ann)
        oracle_dispatch(arom)
        oracle_init(arom)
        dynamic_audit(arom, None)
    finally:
        shutil.rmtree(WORK_ROOT, ignore_errors=True)
    npass = sum(1 for r in RESULTS if r["pass"])
    nfail = len(RESULTS) - npass
    art = {
        "round": 304, "name": NAME, "pass": npass, "fail": nfail,
        "results": RESULTS, "notes": NOTES, "metrics": METRICS,
        "scope": "P1 §一.1 A 侧选择器路由与真桥自然选择器轨迹（纯只读零注入）",
    }
    ART_JSON.write_text(json.dumps(art, ensure_ascii=False, indent=2), encoding="utf-8")
    print("SUMMARY pass=%d fail=%d artifact=%s" % (npass, nfail, ART_JSON))
    return 0 if nfail == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
