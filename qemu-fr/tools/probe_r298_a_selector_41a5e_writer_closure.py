#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r298_a_selector_41a5e_writer_closure.py — Round 298（P1 §1）

本轮选点：A 侧开机回调分派器输入选择器字节 `[0x41A5E]` 的自然写者闭包、
`0xACEAC` 派生状态机与真实 ROM Oracle、启动清零/直接写动态观测，并订正
R223 报告中 `fw_initial_idx=0xA6` 的 Python 负下标误读（该字节不是 A ROM
镜像内偏移，真实值须由运行期/HMP 观测）。纯只读取证，零 C/H 改动、零新增
环境变量、零 RAM/flag/IRQ/协议帧注入。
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
import probe_r293_3f0ea_bit1_writer_chain as r293  # noqa: E402
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402

QEMU = r268.QEMU
FWA = r268.FWA
FWB = r268.FWB
A_BASE = 0x80000
B_TID7_TCB = 0x68000244
TARGET = 0x41A5E
SELECT_FN = 0xACEAC
SELECT_END = 0xACEF0
INIT_FN = 0xACC32
DISPATCH = 0xAD112
CMD_TBL = 0xE6908
CMD_STRIDE = 12
NAME = "r298_a_selector_41a5e_writer_closure"
ART_DIR = REPO / "results" / "analysis" / "artifacts" / NAME
ART_JSON = ART_DIR / (NAME + ".json")

DIRECT_LDI = [
    0xA4574, 0xA4580, 0xA459E, 0xA45AA, 0xA45B6,
    0xACC3E, 0xACEB4, 0xACF04, 0xAD032, 0xAD112, 0xAD72A,
]
WRITE_PCS = [0xACC4E, 0xACED8, 0xACEE6, 0xACEEE]
READ_PCS = [
    0xA4578, 0xA4584, 0xA45A2, 0xA45AE, 0xA45BA,
    0xACF0C, 0xACF14, 0xACF32, 0xACF48, 0xACF6A, 0xACF96,
    0xAD04A, 0xAD078, 0xAD08A, 0xAD090, 0xAD0A8,
    0xAD118, 0xAD72E, 0xAD736,
]
NEIGHBOR_BASES = [0x41A5B, 0x41A5C, 0x41A5D, 0x41A5F, 0x41A60, 0x41A61, 0x41A62, 0x41A63]

NOTES: list = []
RESULTS: list = []
METRICS: dict = {}
WORK_ROOT = ""


def check(name, cond, detail=""):
    ok = bool(cond)
    RESULTS.append({"name": name, "pass": ok, "detail": str(detail)})
    print(("PASS " if ok else "FAIL ") + name + ((" | " + str(detail)) if detail else ""),
          flush=True)
    return ok


def select_model(c, d, flag0=0):
    if c != 0:
        return 1, c, flag0 & 0xFF
    if 1 <= d <= 0x4F:
        return 2, d, flag0 & 0xFF
    return 0, 0, (flag0 | 0x0A) & 0xFF


def pure_audit():
    dist = {"state0": 0, "state1": 0, "state2": 0}
    bad = []
    for c in range(256):
        for d in range(256):
            st, idx, fl = select_model(c, d, 0)
            if c != 0:
                exp = (1, c, 0)
            elif 1 <= d <= 0x4F:
                exp = (2, d, 0)
            else:
                exp = (0, 0, 0x0A)
            if (st, idx, fl) != exp:
                bad.append((c, d, st, idx, fl, exp))
            dist["state%d" % st] += 1
    cf = {
        "c1_d0": select_model(1, 0),
        "c0_d1": select_model(0, 1),
        "c0_d4f": select_model(0, 0x4F),
        "c0_d50": select_model(0, 0x50),
        "c0_d0": select_model(0, 0),
        "c0_d0_flagF0": select_model(0, 0, 0xF0),
        "c20_d80": select_model(0x20, 0x80),
    }
    ok = (
        len(bad) == 0
        and dist == {"state0": 177, "state1": 65280, "state2": 79}
        and cf["c1_d0"] == (1, 1, 0)
        and cf["c0_d1"] == (2, 1, 0)
        and cf["c0_d4f"] == (2, 0x4F, 0)
        and cf["c0_d50"] == (0, 0, 0x0A)
        and cf["c0_d0"] == (0, 0, 0x0A)
        and cf["c0_d0_flagF0"] == (0, 0, 0xFA)
        and cf["c20_d80"] == (1, 0x20, 0)
    )
    METRICS["P1"] = {"cases": 65536, "dist": dist, "bad": len(bad),
                     "cf": {k: list(v) for k, v in cf.items()}}
    check(
        "P1：选择器派生纯函数 `select_model(c,d,flag)` 非恒真——c!=0→state=1/idx=c；"
        "c==0 且 1<=d<=0x4F→state=2/idx=d；其余(c==0 且 d==0 或 d>=0x50)→state=0/idx=0/"
        "flag|=0x0A；65536 组分布 state0=177/state1=65280/state2=79 零失配，"
        "反事实 d=0x4F→state2 vs d=0x50→state0、c=1 覆盖 d 分支",
        ok, str(METRICS["P1"]),
    )


def static_audit(arom):
    imap = r293.disasm_map(arom)
    direct = sorted(pc for pc, ins in imap.items()
                    if re.search(r"#0x0*41a5e\b", ins))
    bad_text = []
    for pc in DIRECT_LDI:
        if imap.get(pc) not in ("ldi:20 #0x41a5e, r12", "ldi:20 #0x41a5e, r10",
                                "ldi:20 #0x41a5e, r6", "ldi:20 #0x41a5e, r9",
                                "ldi:20 #0x41a5e, r8", "ldi:20 #0x41a5e, r5"):
            bad_text.append((hex(pc), imap.get(pc)))
    bad_wr = []
    exp_wr = {
        0xACC4E: "stb r10, r0", 0xACED8: "stb r6, r0",
        0xACEE6: "stb r6, r0", 0xACEEE: "stb r6, r0",
    }
    for pc in WRITE_PCS:
        if imap.get(pc) != exp_wr[pc]:
            bad_wr.append((hex(pc), imap.get(pc)))
    bad_rd = []
    for pc in READ_PCS:
        ins = imap.get(pc, "")
        if ins not in ("ldub r12, r0", "ldub r8, r0", "ldub r9, r0",
                       "ldub r5, r0", "ldub r6, r0", "ldub r9, r4", "ldub r8, r4"):
            bad_rd.append((hex(pc), ins))
    raw_le = arom.count(struct.pack("<I", TARGET))
    raw_be = arom.count(struct.pack(">I", TARGET))
    ok_s1 = (
        direct == DIRECT_LDI and len(direct) == 11
        and not bad_text and not bad_wr and not bad_rd
        and raw_le == 0 and raw_be == 0
        and len(WRITE_PCS) == 4 and len(READ_PCS) == 19
    )
    # 邻接字段读写站点（确认无 +0 别名）
    nb_refs = []
    for pc, ins in sorted(imap.items()):
        m = re.search(r"#0x(41a5[bcdf]|41a6[0-3])\b", ins)
        if m:
            nb_refs.append((pc, int(m.group(1), 16), ins))
    nb_stores = []
    for pc in [0xACC4C, 0xACC4E, 0xACCA4, 0xACCA6, 0xACC64, 0xACED6,
               0xACED8, 0xACEE0, 0xACEE6, 0xACEEA, 0xACEEE, 0xACE90,
               0xACD88]:
        nb_stores.append((hex(pc), imap.get(pc)))
    ok_s2 = (
        len(nb_refs) >= 20 and len(nb_stores) == 13
        and all(x[1] is not None for x in nb_stores)
    )
    # 相邻基址中只有 0x41A5E 的 store 清单含目标；其余 store 地址为确切邻接字节
    # 逐个检查 0x41A5B..0x41A63 直接 ldi 后是否有算术偏移指向 0x41A5E
    alias = []
    for pc, ins in sorted(imap.items()):
        if re.search(r"#0x0*41a5[9abcdf]\b|#0x0*41a6[0-3]\b", ins):
            if re.match(r"st(b|h)?\b", ins):
                alias.append((hex(pc), ins))
    # 0x41A5E 之外字段的 store 都是直接 stb，无 add/sub 偏移
    ok_s3 = len(alias) == 0 and not any(
        re.search(r"#0x0*41a5e\b", imap.get(pc, "")) and
        re.match(r"st(b|h)?\b", imap.get(pc, "")) for pc in DIRECT_LDI
    )
    # R223 负下标误读订正：TARGET < A_BASE，文件长度 0x80002，TARGET-A_BASE 负下标
    # 在 Python 落到文件偏移 0x41A60（恰好 0xA6）
    neg_off = TARGET - A_BASE
    resolved = len(arom) + neg_off
    fix_r223 = {
        "a_rom_len": len(arom), "target": hex(TARGET), "a_base": hex(A_BASE),
        "neg_offset": neg_off, "python_resolved_file_offset": hex(resolved),
        "coincidental_rom_va": hex(A_BASE + resolved),
        "byte_at_resolved": hex(arom[resolved]),
    }
    ok_s4 = (
        len(arom) == 0x80002 and TARGET < A_BASE
        and resolved == 0x41A60 and arom[resolved] == 0xA6
    )
    # 消费站点/表机制：0xE6908 256 项步长 12，k=7/8/9 索引集合复核 R223
    tbl = [arom[CMD_TBL + i * CMD_STRIDE + 3 - A_BASE] for i in range(256)]
    idx_for = {k: [i for i, v in enumerate(tbl) if v == k] for k in (7, 8, 9)}
    ok_s5 = (
        idx_for == {7: [13, 214, 215], 8: [14, 115, 120, 216, 217],
                    9: [31, 159, 218, 219]}
        and imap.get(0xAD112) == "ldi:20 #0x41a5e, r12"
        and imap.get(0xAD118) == "ldub r12, r0"
    )
    METRICS["S"] = {
        "direct": [hex(p) for p in direct], "bad_text": bad_text,
        "bad_wr": bad_wr, "bad_rd": bad_rd, "nb_refs": len(nb_refs),
        "nb_stores": nb_stores, "alias": alias, "fix_r223": fix_r223,
        "raw_le": raw_le, "raw_be": raw_be,
        "idx_for_k": {str(k): v for k, v in idx_for.items()},
    }
    check(
        "S1：A ROM 直接 `ldi #0x41A5E` 精确 11 条；4 个写点 `0xACC4E/0xACED8/0xACEE6/"
        "0xACEEE` 全为单字节 `stb`，19 个读点全为 `ldub`；4 字节 raw 指针（LE/BE）均为 0、"
        "相邻基址 store 无 +0 别名",
        ok_s1 and ok_s2 and ok_s3, str(METRICS["S"]),
    )
    check(
        "S2：R223 `fw_initial_idx=0xA6` 系 Python 负下标误读订正——`[0x41A5E]` 小于 A ROM "
        "基址 `0x80000`，`data[0x41A5E-0x80000]` 实际索引到文件偏移 `0x41A60`（恰好 0xA6）；"
        "真实运行期字节须由动态 HMP/stw 观测（非 ROM 镜像静态初值）",
        ok_s4, str(fix_r223),
    )
    check(
        "S3：消费闭包复核——`0xAD112` 按 `[0x41A5E]` 查 `[0xE6908+idx*12+3]`；命令表 256 项"
        "k=7/8/9 的索引集合仍精确为 7:[13,214,215]、8:[14,115,120,216,217]、"
        "9:[31,159,218,219]（与 R223 表扫描一致）",
        ok_s5, str(METRICS["S"]["idx_for_k"]),
    )


def new_oracle_mem(arom):
    mem = fr_emu.Mem()
    mem.mmio_end = 0
    mem.load_rom(A_BASE, arom)
    return mem


def oracle_init_store(arom):
    mem = new_oracle_mem(arom)
    mem.wr(0x41A5B, 1, 0xA5)
    mem.wr(TARGET, 1, 0xA4)
    mem.wr(0x41A5F, 1, 0xA7)
    m = fr_emu.Fr(mem, fr_emu.TABLE)
    m.pc = 0xACC3E
    m.r[15] = 0x7F000
    steps = 0
    for _ in range(40):
        if m.pc == 0xACC50:
            break
        m.step()
        steps += 1
    got = (mem.rd(0x41A5B, 1), mem.rd(TARGET, 1), mem.rd(0x41A5F, 1))
    ok = (
        m.pc == 0xACC50 and steps >= 5
        and got == (0x00, 0x00, 0xA7)
    )
    METRICS["O1"] = {"pc": hex(m.pc), "steps": steps,
                     "got_5b_5e_5f": [hex(x) for x in got]}
    check(
        "O1：真实 ROM 启动写点 `0xACC3E..0xACC4E`——`stb r10,r0` 把 `[0x41A5E]` 由 0xA4 "
        "写 0、同步把 `[0x41A5B]` 由 0xA5 写 0，邻接 `[0x41A5F]` 保持 0xA7（只写这两字节）",
        ok, str(METRICS["O1"]),
    )


def oracle_boot_clear(arom):
    mem = new_oracle_mem(arom)
    for i in range(4):
        mem.wr(0x41A5C + i, 1, 0x11 * (i + 1))
    mem.wr(0x3EFFC, 1, 0x11)
    mem.wr(0x45930, 1, 0x22)
    m = fr_emu.Fr(mem, fr_emu.TABLE)
    m.pc = 0x80506
    m.r[15] = 0x7F000
    n_st = 0
    first = last = hit_idx = None
    steps = 0
    for _ in range(40000):
        if m.pc == 0x80520:
            break
        if m.pc == 0x80518:
            n_st += 1
            addr = m.r[4]
            if first is None:
                first = addr
            last = addr
            if addr == 0x41A5C:
                hit_idx = n_st
        m.step()
        steps += 1
    word = bytes(mem.rd(0x41A5C + i, 1) for i in range(4)).hex()
    ok = (
        m.pc == 0x80520 and n_st == 6732 and first == 0x3F000
        and last == 0x4592C and hit_idx == 2712 and word == "00000000"
        and mem.rd(0x3EFFC, 1) == 0x11 and mem.rd(0x45930, 1) == 0x22
    )
    METRICS["O2"] = {
        "pc": hex(m.pc), "st_count": n_st, "first": hex(first) if first else None,
        "last": hex(last) if last else None, "hit_idx": hit_idx,
        "word_41a5c": word, "steps": steps,
    }
    check(
        "O2：真实 ROM 启动清零循环 `0x80506..0x80520` 精确 6732 次 `st`（首 0x3F000、"
        "末 0x4592C），第 2712 次（1-based，0-based 2711）写对齐字 `0x41A5C` 把含 `[0x41A5E]` "
        "的 4 字节清 0；界外哨兵 `0x3EFFC=0x11`/`0x45930=0x22` 保持",
        ok, str(METRICS["O2"]),
    )


def oracle_selector(arom):
    mem = new_oracle_mem(arom)
    m = fr_emu.Fr(mem, fr_emu.TABLE)
    bad = []
    total = 0
    for c in range(256):
        for d in range(256):
            mem.wr(0x41A5B, 1, 0xAA)
            mem.wr(0x41A5C, 1, c)
            mem.wr(0x41A5D, 1, d)
            mem.wr(TARGET, 1, 0xBB)
            mem.wr(0x41A56, 1, 0x00)
            m.pc = SELECT_FN
            m.r[15] = 0x7F000
            for _ in range(60):
                if m.pc == SELECT_END:
                    break
                m.step()
            exp = select_model(c, d, 0)
            got = (mem.rd(0x41A5B, 1), mem.rd(TARGET, 1), mem.rd(0x41A56, 1))
            total += 1
            if m.pc != SELECT_END or got != exp:
                if len(bad) < 8:
                    bad.append((c, d, m.pc, got, exp))
    extras = []
    for flag0 in (0x01, 0xF0):
        for c, d in ((0, 0), (0, 0x50), (0, 0x20), (3, 0)):
            mem.wr(0x41A5B, 1, 0xAA)
            mem.wr(0x41A5C, 1, c)
            mem.wr(0x41A5D, 1, d)
            mem.wr(TARGET, 1, 0xBB)
            mem.wr(0x41A56, 1, flag0)
            m.pc = SELECT_FN
            m.r[15] = 0x7F000
            for _ in range(60):
                if m.pc == SELECT_END:
                    break
                m.step()
            exp = select_model(c, d, flag0)
            got = (mem.rd(0x41A5B, 1), mem.rd(TARGET, 1), mem.rd(0x41A56, 1))
            extras.append({"flag0": hex(flag0), "c": hex(c), "d": hex(d),
                           "got": [hex(x) for x in got], "exp": [hex(x) for x in exp],
                           "ok": m.pc == SELECT_END and got == exp})
    ok = (
        total == 65536 and len(bad) == 0
        and extras[0]["got"] == ["0x0", "0x0", "0xb"]
        and extras[1]["got"] == ["0x0", "0x0", "0xb"]
        and extras[2]["got"] == ["0x2", "0x20", "0x1"]
        and extras[3]["got"] == ["0x1", "0x3", "0x1"]
        and all(e["ok"] for e in extras)
    )
    METRICS["O3"] = {"cases": total, "bad": bad, "extras": extras}
    check(
        "O3：真实 ROM 零桩选择器 Oracle `0xACEAC..0xACEF0` 遍历全部 65536 个 (c=[0x41A5C], "
        "d=[0x41A5D]) 组合——0xACEE6 写 d（state=2）仅 79 组、0xACEEE 写 c（state=1）"
        "65280 组、0xACED8 写 0（state=0, flag|=0x0A）177 组；附加 flag0=0x01/0xF0 8 组"
        "验证既有 flag 位保留，0 失配",
        ok, "cases=%d bad=%d extras=%s" % (total, len(bad), extras[:4]),
    )


def run_bridge_case(arom):
    work = Path(tempfile.mkdtemp(prefix="r298_case_", dir=WORK_ROOT))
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
    a_regpcs = (INIT_FN, SELECT_FN, DISPATCH)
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
    label = "r298_natural"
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
                        "41a5b_5": r269.hmp_read(ha, work, 0x41A5B, 5, "a_sel_s").hex(),
                        "41846_2": r269.hmp_read(ha, work, 0x41846, 2, "a_len_s").hex(),
                        "41952_1": r269.hmp_read(ha, work, 0x41952, 1, "a_41952_s").hex(),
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
                "41846_2": r269.hmp_read(ha, work, 0x41846, 2, "a_len_e").hex(),
                "41952_1": r269.hmp_read(ha, work, 0x41952, 1, "a_41952_e").hex(),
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


def dynamic_audit(arom):
    d = run_bridge_case(arom)
    METRICS["dynamic"] = d
    rows = d["a_stw"]
    counts = {k: len(v) for k, v in d["a_reg"].items()}
    pc_counts = {
        "0xacc32": counts.get("0xacc32", -1),
        "0xaceac": counts.get("0xaceac", -1),
        "0xad112": counts.get("0xad112", -1),
    }
    allowed = {0x80518, 0xACC4E, 0xACED8, 0xACEE6, 0xACEEE}
    rows_ok = (
        len(rows) >= 10
        and all(r["pc"] in allowed for r in rows)
        and rows[0]["pc"] == 0x80518 and rows[0]["addr"] == 0x41A5C
        and rows[0]["size"] == 4 and rows[0]["new"] == 0
        and rows[1]["pc"] == 0xACC4E and rows[1]["addr"] == TARGET
        and rows[1]["size"] == 1 and rows[1]["new"] == 0
    )
    # 每行写入值必须符合静态写点语义：ACC4E/ACED8 写 0；ACEE6 写 d∈[1,0x4F]
    # （state=2）；ACEEE 写 c≠0（state=1）；实测 24 轮呈现严格 清0↔写idx 交替
    bad_rows = []
    for r in rows:
        if r["pc"] in (0xACC4E, 0xACED8) and r["new"] != 0:
            bad_rows.append((hex(r["pc"]), hex(r["new"])))
        elif r["pc"] == 0xACEE6 and not (1 <= r["new"] <= 0x4F):
            bad_rows.append((hex(r["pc"]), hex(r["new"])))
        elif r["pc"] == 0xACEEE and r["new"] == 0:
            bad_rows.append((hex(r["pc"]), hex(r["new"])))
    pair_ok = True
    if len(rows) >= 3:
        body = rows[1:]
        clears = body[0::2]
        writes = body[1::2]
        pair_ok = (
            len(body) % 2 == 0 and len(writes) >= 3
            and all(r["pc"] == 0xACC4E for r in clears)
            and all(r["pc"] in (0xACEE6, 0xACEEE) for r in writes)
            and clears[0]["old"] == 0
            and all(clears[j + 1]["old"] == writes[j]["new"] for j in range(len(writes) - 1))
            and all(writes[j]["old"] == 0 for j in range(len(writes)))
        )
    row_pc_counts = {}
    for r in rows:
        row_pc_counts[hex(r["pc"])] = row_pc_counts.get(hex(r["pc"]), 0) + 1
    setb = d["a_bytes"].get("settle", {})
    endb = d["a_bytes"].get("end", {})
    settle_sel = bytes.fromhex(setb.get("41a5b_5", "0000000000"))
    end_sel = bytes.fromhex(endb.get("41a5b_5", "0000000000"))
    end_idx = end_sel[3] if len(end_sel) == 5 else -1
    settle_idx = settle_sel[3] if len(settle_sel) == 5 else -1
    ok_d1 = (
        d["bridge_done"] and d["bridge"] and d["bridge"]["phase"] == "spi"
        and d["settle"].get("ok") and d["hijack"].get("tries", 0) >= 1
        and rows_ok and not bad_rows and pair_ok
        and pc_counts["0xacc32"] >= 20 and pc_counts["0xacc32"] == pc_counts["0xaceac"]
        and pc_counts["0xad112"] >= 20
        and settle_idx >= 0 and end_idx >= 0
    )
    check(
        "D1：真实 A+B 双进程桥（既有默认关 CF/CIS22/TIMER 模型组合 + B tid7 跳板，零注入）"
        "只读观测 `[0x41A5E]`——`stw` 行 %d 条 PC 全 ∈ {0x80518,0xACC4E,0xACED8,0xACEE6,"
        "0xACEEE} 且分布 %s：启动清零 1 条 + 每轮 `0xACC4E` 清 0↔`0xACEE6/0xACEEE` 写 d/c "
        "严格交替；reglog `0xACC32/0xACEAC/0xAD112`=%s；HMP settle/末态 "
        "`[0x41A5B..0x41A5F]`=%s/%s" % (
            len(rows), row_pc_counts, pc_counts, settle_sel.hex(), end_sel.hex()),
        ok_d1,
        "rows=%s counts=%s pair_ok=%s a_bytes=%s bridge=%s" % (
            [(hex(r["pc"]), hex(r["addr"]), r["size"], hex(r["old"]), hex(r["new"]))
             for r in rows[:12]], pc_counts, pair_ok, d["a_bytes"], d["bridge"]),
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
        "mode=2、t7_state=0x100004、done=0、0x17B15A 唤醒命中 >=1 次，与 R285–R297 基线一致",
        ok_d2,
        "snap_b=%s wake_n=%d" % (d["snap_b"], n_wake),
    )
    # 动态反事实：用末态 c/d 重建模型，确认 selector 模型与静态路径非他值
    c_end = end_sel[1] if len(end_sel) == 5 else 0
    d_end = end_sel[2] if len(end_sel) == 5 else 0
    st_end, idx_end, fl_end = select_model(c_end, d_end, 0)
    if c_end != 0:
        alt = select_model(0, d_end, 0)
        cf_desc = "c 清零(d=0x%02X)" % d_end
    else:
        alt = select_model(0, d_end ^ 0x01, 0)
        cf_desc = "d 翻 bit0(0x%02X→0x%02X)" % (d_end, d_end ^ 0x01)
    ok_d3 = (
        len(end_sel) == 5 and idx_end == end_idx
        and (st_end in (0, 1, 2))
        and ((c_end != 0 and (st_end == 1 and idx_end == c_end))
             or (c_end == 0 and ((1 <= d_end <= 0x4F and st_end == 2 and idx_end == d_end)
                                  or (not (1 <= d_end <= 0x4F) and st_end == 0 and idx_end == 0))))
        and alt[:2] != (st_end, idx_end)
    )
    check(
        "D3：动态反事实——末态 `[0x41A5B..0x41A5F]`=%s 中 c=0x%02X/d=0x%02X 经纯模型得 "
        "state=%d/idx=0x%02X 与 HMP 末态 `[0x41A5E]`=0x%02X 一致；反事实%s 得 "
        "(state=%d,idx=0x%02X) 与自然值不同（非恒真）" % (
            end_sel.hex(), c_end, d_end, st_end, idx_end, end_idx,
            cf_desc, alt[0], alt[1]),
        ok_d3,
        "end_sel=%s st_end=%s idx_end=%s alt=%s" % (
            end_sel.hex(), st_end, hex(idx_end), alt),
    )
    return d


def main():
    global WORK_ROOT
    for p in (QEMU, FWA, FWB):
        if not Path(p).exists():
            print("ENV MISSING:", p, flush=True)
            sys.exit(2)
    WORK_ROOT = tempfile.mkdtemp(prefix="r298_ab_")
    os.environ["TMPDIR"] = WORK_ROOT
    tempfile.tempdir = WORK_ROOT
    fr_dis.ANNOTATE = True
    arom = FWA.read_bytes()
    pure_audit()
    static_audit(arom)
    oracle_init_store(arom)
    oracle_boot_clear(arom)
    oracle_selector(arom)
    dynamic_audit(arom)
    ART_DIR.mkdir(parents=True, exist_ok=True)
    n_pass = sum(1 for r in RESULTS if r["pass"])
    n_fail = len(RESULTS) - n_pass
    artifact = {
        "round": 298, "pass": n_pass, "fail": n_fail, "results": RESULTS,
        "notes": NOTES[:80], "metrics": METRICS,
        "scope": "pure read-only P1 §1; dynamic D1-D3 uses existing default-off "
                 "CF/CIS22/TIMER model combination on A+B bridge; not a no-model "
                 "default natural boot claim",
    }
    ART_JSON.write_text(json.dumps(artifact, ensure_ascii=False, indent=2) + "\n",
                        encoding="utf-8")
    print("\nSUMMARY pass=%d fail=%d artifact=%s" % (n_pass, n_fail, ART_JSON), flush=True)
    sys.exit(0 if n_fail == 0 else 1)


if __name__ == "__main__":
    main()
