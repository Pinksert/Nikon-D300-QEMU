#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r305_a_uart3_rx_record_selector_origin.py — Round 305（P1 §1）

本轮承接 R304（A 侧派发器路由闭合，但真实桥自然选择器流 0x31/0x32 零命中），
只读闭合选择器输入源头的 UART3 RX 记录缓冲链：
  B→A UART3 RDR [0x97] → `0xAD28E` 把每字节写入 `[0x41952+idx]`（idx=[0x4184A]，
  每轮由 `0xACE58` 清零、每字节由 `0xAD35C` 递增）→ `0xACE86` 固定读取记录偏移 0
  到 d=[0x41A5D] → `0xACEAC` 选择 c 非零取 c、否则 d 在 1..0x4F 取 d 写入选择器
  `[0x41A5E]`。证明自然记录流中 0x31/0x32 只出现在非零偏移（载荷字节），首字节
  从不为二者，故 d 与选择器均取不到 0x31/0x32。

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
NAME = "r305_a_uart3_rx_record_selector_origin"
ART_DIR = REPO / "results" / "analysis" / "artifacts" / NAME
ART_JSON = ART_DIR / (NAME + ".json")

UART_SSR = 0x90
UART_RDR_WORD = 0x96          # 0x96..0x97, low byte [0x97] is RDR
REC_BUF = 0x41952
REC_IDX = 0x4184A
REC_LEN = 0x41844
REC_COUNT = 0x41848
STATE = 0x41A5B
C_VAR = 0x41A5C
D_VAR = 0x41A5D
SEL = 0x41A5E
SAVED = 0x41A5F
CB_SLOT = 0x3F078
RX_ISR = 0xAD28E
REG_SETUP = 0xAD5EA
D_READER = 0xACE86
D_WRITER = 0xACE90
SEL_SM = 0xACEAC
REC_WRITER_PC = 0xAD2B0
D_WRITER_PC = 0xACE90
DISPATCH = 0xAD112
CMD_TBL = 0xE6908
SEL_COUNT = 0x50
H_CMD31 = 0x82632
H_CMD32 = 0x82650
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
    return {"be": [hex(x) for x in be_h], "le": [hex(x) for x in le_h],
            "be_aligned": [hex(x) for x in be_h if (x - A_BASE) % 4 == 0],
            "le_aligned": [hex(x) for x in le_h if (x - A_BASE) % 4 == 0]}


def table_k(arom, sel):
    off = CMD_TBL - A_BASE + sel * 12 + 3
    return arom[off] if 0 <= off < len(arom) else None


def pure_selector(c, d):
    """0xACEAC 选择器状态机纯模型：c 非零取 c，否则 d 在 1..0x4F 取 d，否则 0。"""
    if c != 0:
        return c
    if 1 <= d <= 0x4F:
        return d
    return 0


def route_handler(arom, sel):
    if not 0 <= sel < SEL_COUNT:
        return None, 0
    k = table_k(arom, sel)
    return k, EXPECT_INIT_MAP.get(k, 0)


def split_segments(rec):
    """把 0xAD2B0 逐字节写入按 idx=0 切分为事务记录段。"""
    segs = []
    cur = None
    bad = 0
    for e in rec:
        idx, b = e["r0"], e["r4"]
        if idx == 0:
            if cur is not None:
                segs.append(cur)
            cur = [b]
        else:
            if cur is None or idx != len(cur):
                bad += 1
            if cur is None:
                cur = [None] * (idx + 1)
                cur[idx] = b
            else:
                while len(cur) <= idx:
                    cur.append(None)
                cur[idx] = b
    if cur is not None:
        segs.append(cur)
    return segs, bad


def pure_audit(arom):
    # 纯模型：自然记录段里 0x31/0x32 只可能在非零偏移；改首字节才改变选择器与回调
    segs_ok = True
    for start in (0x00, 0x01, 0x0D, 0x45):
        s = pure_selector(0, start)
        segs_ok = segs_ok and s == start
    inv = [pure_selector(0, x) for x in (0, 0x50, 0xFF)]
    c_bias = pure_selector(0x45, 0x31) == 0x45
    cf31 = route_handler(arom, pure_selector(0, 0x31))
    cf32 = route_handler(arom, pure_selector(0, 0x32))
    cf_move = cf32
    nat1 = route_handler(arom, pure_selector(0, 0x01))
    cf_ok = (
        segs_ok and inv == [0, 0, 0] and c_bias
        and nat1 == (1, 0x82572)
        and cf31 == (5, H_CMD31) and cf32 == (6, H_CMD32)
        and cf_move == (6, H_CMD32)
        and nat1[1] != cf31[1] and cf31[1] != cf32[1]
    )
    METRICS["P1"] = {
        "pure_selector": {hex(x): pure_selector(0, x) for x in (0, 1, 0x31, 0x32, 0x4F, 0x50, 0xFF)},
        "c_bias_45_31": pure_selector(0x45, 0x31),
        "nat1": [nat1[0], hex(nat1[1])], "cf31": [cf31[0], hex(cf31[1])],
        "cf32": [cf32[0], hex(cf32[1])], "cf_move32": [cf_move[0], hex(cf_move[1])],
    }
    check(
        "P1：纯函数——`pure_selector(c,d)` 复现 `0xACEAC`（c 非零优先，否则 d∈1..0x4F，"
        "d=0/>=0x50 取 0）；自然首字节 0x01→选择器 1→回调 0x82572，若首字节为 0x31/0x32 "
        "则选择器 0x31→k5→0x82632 / 0x32→k6→0x82650，c=0x45 时 d=0x31 被 c 覆盖；反事实均改变目标",
        cf_ok, str(METRICS["P1"]),
    )


def static_audit(arom, ann):
    # S1: 记录索引/计数/长度变量的直接引用与写者
    refs4a = scan_refs(ann, REC_IDX)
    refs4c = scan_refs(ann, 0x4184C)
    refs4e = scan_refs(ann, 0x4184E)
    raw4a = raw_ptr_hits(arom, REC_IDX)
    reset_ok = (
        "ldi:20   #0x4184A, r12" in ann.get(0xACE58, "")
        and "ldi:8    #0x0, r0" in ann.get(0xACE5C, "")
        and "sth      r12, r0" in ann.get(0xACE5E, "")
    )
    incr_ok = (
        "ldi:20   #0x4184A, r8" in ann.get(0xAD29C, "")
        and "lduh     r8, r0" in ann.get(0xAD35C, "")
        and "add      #0x1, r0" in ann.get(0xAD35E, "")
        and "sth      r8, r0" in ann.get(0xAD360, "")
    )
    s1_ok = (
        refs4a == [0xACE58, 0xAD03A, 0xAD264, 0xAD29C]
        and refs4c == [0xACE50, 0xACFFC, 0xAD294]
        and refs4e == [0xACE40, 0xACE76, 0xACEF8, 0xACFAC, 0xAD21A]
        and raw4a["be"] == [] and raw4a["le"] == []
        and reset_ok and incr_ok
    )
    METRICS["S1"] = {
        "refs4a": [hex(x) for x in refs4a], "refs4c": [hex(x) for x in refs4c],
        "refs4e": [hex(x) for x in refs4e], "raw4a": raw4a,
        "reset_ok": reset_ok, "incr_ok": incr_ok,
    }
    check(
        "S1：`[0x4184A]` 直接引用仅 4 处（0xACE58/0xAD03A/0xAD264/0xAD29C），对齐 raw BE/LE 指针 0；"
        "唯一复位 `0xACE58/0xACE5C/0xACE5E`（写 0）与唯一递增 `0xAD35C/0xAD35E/0xAD360`（+1 写回）"
        "锚点闭合；`[0x4184C]` 3 处、`[0x4184E]` 5 处",
        s1_ok, str(METRICS["S1"]),
    )

    # S2: RX ISR 记录写入 + 字节源 0xAD662
    isr_anchors = {
        0xAD2A0: "lduh     r8, r0",
        0xAD2A2: "-> 0x0AD662",
        0xAD2A8: "ldi:20   #0x41952, r13",
        0xAD2AC: "ldi:20   #0x41A5B, r12",
        0xAD2B0: "stb      r0, r4",
    }
    bad_isr = {hex(p): [ann.get(p, ""), sub] for p, sub in isr_anchors.items()
               if sub not in ann.get(p, "")}
    src_anchors = {
        0xAD662: "ldi:20   #0x41A56, r4",
        0xAD666: "ldi:20   #0x90, r0",
        0xAD66A: "btstl    #0x8, r0",
        0xAD66C: "beq      cc=2, *6",
        0xAD674: "dmovh    #150",
        0xAD676: "mov      r13, r4",
        0xAD678: "ret:d",
        0xAD67A: "extub    r4",
    }
    bad_src = {hex(p): [ann.get(p, ""), sub] for p, sub in src_anchors.items()
               if sub not in ann.get(p, "")}
    s2_ok = not bad_isr and not bad_src
    METRICS["S2"] = {"bad_isr": bad_isr, "bad_src": bad_src}
    check(
        "S2：`0xAD28E` RX ISR 锚点闭合——idx=`[0x4184A]`→`call 0xAD662`→`stb r0,r4` 写入 "
        "`[0x41952+idx]`；`0xAD662` 测 `[0x90]` bit3、`dmovh #150` 取 `[0x96..97]`、ret 延迟槽 "
        "`extub r4` 返回 `[0x97]` UART3 RDR 低字节；0 锚点缺失",
        s2_ok, str(METRICS["S2"]),
    )

    # S3: 回调注册上游 0xAD5EA 及三处直接调用
    reg_anchors = {
        0xAD5EA: "ldi:20   #0x3F078, r5",
        0xAD5EE: "cmp      #0x1, r4",
        0xAD5F0: "bne      cc=3, *72",
        0xAD5F2: "ldi:20   #0xAD28E, r0",
        0xAD5F6: "st       r5, r0",
        0xAD63A: "ldi:20   #0x92, r0",
        0xAD648: "ldi:8    #0x0, r0",
        0xAD64A: "st       r5, r0",
    }
    bad_reg = {hex(p): [ann.get(p, ""), sub] for p, sub in reg_anchors.items()
               if sub not in ann.get(p, "")}
    call_sites = {
        "0xACC68_install": ("ldi:20   #0xAD5EA, r12" in ann.get(0xACC68, "")
                            and "call:d   r12" in ann.get(0xACC6C, "")
                            and "ldi:8    #0x1, r4" in ann.get(0xACC6E, "")),
        "0xACC84_clear": ("ldi:20   #0xAD5EA, r12" in ann.get(0xACC84, "")
                          and "call:d   r12" in ann.get(0xACC88, "")
                          and "ldi:8    #0x2, r4" in ann.get(0xACC8A, "")),
        "0xAD1EE_install": ("-> 0x0AD5EA" in ann.get(0xAD1EE, "")
                            and "ldi:8    #0x1, r4" in ann.get(0xAD1F0, "")),
    }
    slot_refs = scan_refs(ann, CB_SLOT)
    s3_ok = (not bad_reg and all(call_sites.values())
             and slot_refs == [0x80DBA, 0xAD5EA])
    METRICS["S3"] = {"bad_reg": bad_reg, "call_sites": call_sites,
                     "slot_refs": [hex(x) for x in slot_refs]}
    check(
        "S3：`0xAD5EA` 仅 r4==1 安装 `[0x3F078]=0xAD28E`、否则清 0；直接调用仅 3 处——"
        "`0xACC68`(r4=1 安装)、`0xACC84`(r4=2 清除)、`0xAD1EE`(r4=1 安装)；`[0x3F078]` "
        "直接引用仅 `0xAD5EA` 与回调分发 `0x80DBA`",
        s3_ok, str(METRICS["S3"]),
    )

    # S4: 固定偏移读取 d + 选择器状态机锚点
    sm_anchors = {
        0xACE86: "ldi:20   #0x41952, r12",
        0xACE8A: "ldub     r12, r0",
        0xACE8C: "ldi:20   #0x41A5C, r12",
        0xACE90: "stb      r9, r0",
        0xACEAC: "ldi:20   #0x41A5B, r4",
        0xACEB0: "ldi:20   #0x41A5D, r5",
        0xACEB4: "ldi:20   #0x41A5E, r6",
        0xACEB8: "ldi:20   #0x41A5C, r2",
        0xACEC2: "cmp      #0x0, r0",
        0xACEC4: "bne      cc=3, *34",
        0xACEC6: "ldub     r5, r0",
        0xACECE: "ldi:8    #0x4F, r1",
        0xACEE8: "ldi:8    #0x1, r0",
        0xACEEE: "stb      r6, r0",
        0xACEF0: "ret",
    }
    bad_sm = {hex(p): [ann.get(p, ""), sub] for p, sub in sm_anchors.items()
              if sub not in ann.get(p, "")}
    s4_ok = (not bad_sm and "ldi:20   #0x41952, r12" in ann.get(D_READER, ""))
    METRICS["S4"] = {"bad_sm": bad_sm}
    check(
        "S4：`0xACE86` 固定读取 `[0x41952]` 偏移 0（不加 idx）写入 d=`[0x41A5D]`；"
        "`0xACEAC` 状态机——c=`[0x41A5C]` 非零→`[0x41A5E]=c`（状态 1），否则 d=`[0x41A5D]` "
        "在 1..0x4F→`[0x41A5E]=d`（状态 2），d=0 或 >0x4F→选择器 0（状态 0）；锚点全中",
        s4_ok, str(METRICS["S4"]),
    )


def oracle_byte_source(arom):
    """O1: 0xAD662 真 ROM——ssr bit3 0/1 × RDR 值 0x31/0x32/0x01/0xFF，返回 [0x97] 低字节。"""
    rows = []
    bad = []
    for ssr in (0x00, 0x08):
        for val in (0x31, 0x32, 0x01, 0xFF):
            mem = new_mem(arom)
            mem.wr(UART_SSR, 1, ssr)
            mem.wr(UART_RDR_WORD, 2, (0x5A << 8) | val)
            m = fr_emu.Fr(mem, fr_emu.TABLE)
            m.pc = 0xAD662
            m.r[15] = 0x70000
            m.r[4] = 0xAAAAAAAA
            path = []
            for _ in range(20):
                path.append(m.pc)
                if m.pc == 0xAD678:
                    m.step()
                    path.append(m.pc)
                    m.step()
                    break
                m.step()
            ok = (
                m.r[4] == val
                and 0xAD676 in path and 0xAD67A in path
                and ((ssr & 0x08) != 0) == (0xAD66E in path)
            )
            rows.append({"ssr": ssr, "rdr": val, "ret": m.r[4], "ok": ok})
            if not ok:
                bad.append(rows[-1])
    METRICS["O1"] = {"rows": len(rows), "bad": bad}
    check(
        "O1：真实 ROM Oracle `0xAD662`（8 组：[0x90] bit3 0/8 × [0x97] 0x31/0x32/0x01/0xFF）——"
        "无论 bit3 如何最终 `mov r13,r4` 返回 `[0x97]` 低字节；bit3=1 时路径额外含 `0xAD66E`，"
        "bit3=0 时不含；0 失配",
        not bad and len(rows) == 8, str(METRICS["O1"]),
    )


def oracle_record_write(arom):
    """O2: 0xAD28E 运行到 0xAD2B0——按 idx 写入 [0x41952+idx]，仅 idx=0 写入首字节。"""
    rows = []
    bad = []
    for idx in (0, 1, 2, 0x31, 0x32, 0x4F):
        for val in (0x31, 0x32, 0x5A):
            mem = new_mem(arom)
            mem.wr(REC_IDX, 2, idx)
            mem.wr(REC_COUNT, 2, 1)
            mem.wr(UART_SSR, 1, 0x00)
            mem.wr(UART_RDR_WORD, 2, (0x5A << 8) | val)
            m = fr_emu.Fr(mem, fr_emu.TABLE)
            m.pc = RX_ISR
            m.r[15] = 0x7F000
            hit = False
            for _ in range(200):
                if m.pc == REC_WRITER_PC:
                    hit = True
                    m.step()
                    break
                m.step()
            got0 = mem.rd(REC_BUF, 1)
            goti = mem.rd(REC_BUF + idx, 1)
            exp0 = val if idx == 0 else 0
            ok = hit and got0 == exp0 and goti == val
            rows.append({"idx": idx, "val": val, "hit": hit, "buf0": got0,
                         "bufi": goti, "ok": ok})
            if not ok:
                bad.append(rows[-1])
    METRICS["O2"] = {"rows": len(rows), "bad": bad,
                     "samples": [r for r in rows if r["idx"] in (0, 1) and r["val"] == 0x31]}
    check(
        "O2：真实 ROM Oracle `0xAD28E` 运行到 `0xAD2B0`（6 索引 × 3 字节=18 组）——"
        "RDR 字节精确写入 `[0x41952+idx]`；idx=0x31/0x32 时字节落在记录偏移 0x31/0x32，"
        "记录首字节 `[0x41952]` 仍为 0；仅 idx=0 才写入首字节；0 失配",
        not bad and len(rows) == 18, str(METRICS["O2"]),
    )


def oracle_idx_ops(arom):
    """O3: idx 递增 0xAD35C..0xAD362 与复位 0xACE58..0xACE60 真 ROM 小片。"""
    bad = []
    for n in (0, 1, 2, 0x31, 0x32, 0x4F, 0xFF, 0x7FFE):
        mem = new_mem(arom)
        mem.wr(REC_IDX, 2, n)
        m = fr_emu.Fr(mem, fr_emu.TABLE)
        m.pc = 0xAD35C
        m.r[8] = REC_IDX
        for _ in range(10):
            if m.pc == 0xAD362:
                break
            m.step()
        got = mem.rd(REC_IDX, 2)
        if not (m.pc == 0xAD362 and got == (n + 1) & 0xFFFF):
            bad.append({"n": n, "pc": hex(m.pc), "got": got})
    for n in (1, 0x31, 0x1234, 0xFFFF):
        mem = new_mem(arom)
        mem.wr(REC_IDX, 2, n)
        m = fr_emu.Fr(mem, fr_emu.TABLE)
        m.pc = 0xACE58
        for _ in range(5):
            if m.pc == 0xACE60:
                break
            m.step()
        got = mem.rd(REC_IDX, 2)
        if not (m.pc == 0xACE60 and got == 0):
            bad.append({"reset_n": n, "pc": hex(m.pc), "got": got})
    METRICS["O3"] = {"bad": bad}
    check(
        "O3：真实 ROM Oracle 索引小片——`0xAD35C..0xAD362` 对 idx∈{0,1,2,0x31,0x32,0x4F,0xFF,0x7FFE} "
        "精确 +1（含 16 位回绕）；`0xACE58..0xACE60` 对 idx∈{1,0x31,0x1234,0xFFFF} 精确清 0；0 失配",
        not bad, str(METRICS["O3"]),
    )


def oracle_selector_sm(arom):
    """O4: 0xACEAC 真 ROM 切片遍历 c×d 网格。"""
    cs = (0x00, 0x01, 0x31, 0x32, 0x4F, 0x50, 0xFF)
    ds = (0x00, 0x01, 0x31, 0x32, 0x4F, 0x50, 0xFF)
    bad = []
    for c in cs:
        for d in ds:
            mem = new_mem(arom)
            mem.wr(C_VAR, 1, c)
            mem.wr(D_VAR, 1, d)
            mem.wr(STATE, 1, 0xEE)
            mem.wr(SEL, 1, 0xEE)
            mem.wr(SAVED, 1, 0)
            m = fr_emu.Fr(mem, fr_emu.TABLE)
            m.pc = SEL_SM
            hit = False
            for _ in range(200):
                if m.pc == 0xACEF0:
                    hit = True
                    break
                m.step()
            got_sel = mem.rd(SEL, 1)
            got_st = mem.rd(STATE, 1)
            exp_sel = pure_selector(c, d)
            exp_st = 1 if c != 0 else (2 if 1 <= d <= 0x4F else 0)
            if not (hit and got_sel == exp_sel and got_st == exp_st):
                bad.append({"c": hex(c), "d": hex(d), "hit": hit,
                            "sel": hex(got_sel), "st": hex(got_st),
                            "exp": hex(exp_sel), "expst": exp_st})
    METRICS["O4"] = {"rows": len(cs) * len(ds), "bad": bad[:10]}
    check(
        "O4：真实 ROM Oracle `0xACEAC` 选择器状态机（c×d 7×7=49 组，含 c=0x31/0x32/d=0x31/0x32/边界 0x4F/0x50）"
        "——写 `[0x41A5B]` 状态 1/2/0 与 `[0x41A5E]` 选择器 c/d/0 全匹配纯模型；0 失配",
        not bad, str(METRICS["O4"]),
    )


def run_bridge_case(arom):
    work = Path(tempfile.mkdtemp(prefix="r305_case_", dir=WORK_ROOT))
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
    a_regpcs = (REC_WRITER_PC, D_WRITER_PC, DISPATCH)
    b_regpcs = (0x17B15A,)
    ag = []
    for i, pc in enumerate(a_regpcs, start=1):
        key = "fr-cpu.reglog-on-pc" if i == 1 else "fr-cpu.reglog-on-pc%d" % i
        ag += ["-global", "%s=0x%X" % (key, pc)]
    ag += [
        "-global", "fr-cpu.reglog-max=200000",
        "-global", "fr-cpu.stw-addr=0x41A5B", "-global", "fr-cpu.stw-len=5",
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
    label = "r305_natural"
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
    a_stw = r299.parse_a_stw_range(la, 0x41A5B, 0x41A600)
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

    rec = d.get("a_reg", {}).get("0xad2b0", [])
    dd = d.get("a_reg", {}).get("0xace90", [])
    disp = d.get("a_reg", {}).get("0xad112", [])
    segs, bad_seq = split_segments(rec)
    first = [s[0] for s in segs]
    d_vals = [e["r0"] for e in dd]
    idx0 = set(first)
    hit_pos = [(i, j, x) for i, s in enumerate(segs)
               for j, x in enumerate(s) if x in (0x31, 0x32)]
    hit_idx0 = [x for x in first if x in (0x31, 0x32)]
    d2_ok = (
        len(rec) >= 200 and len(segs) >= 20 and bad_seq == 0
        and len(dd) == len(segs) and first == d_vals
        and not hit_idx0 and len(hit_pos) >= 1
        and all(j > 0 for _, j, _ in hit_pos)
        and all(x is not None for s in segs for x in s)
    )
    METRICS["D2"] = {
        "n_rec": len(rec), "n_segs": len(segs), "bad_seq": bad_seq,
        "lengths": [len(s) for s in segs],
        "first_hex": [hex(x) for x in first],
        "idx0_distinct": [hex(x) for x in sorted(idx0)],
        "d_writes": len(dd), "d_equals_first": first == d_vals,
        "hit31_32_pos": [[hex(i), j, hex(x)] for i, j, x in hit_pos],
        "hit_idx0": [hex(x) for x in hit_idx0],
        "seg0_hex": bytes(x for x in segs[0]).hex() if segs else "",
        "seg32_hex": bytes(x for x in segs[14]).hex()[:60] if len(segs) > 14 else "",
    }
    check(
        "D2：真实桥 UART3 RX 记录自然轨迹——`0xAD2B0` 写 %d 字节/%d 段，段内 idx 连续 0 缺口；"
        "`0xACE90` d 写入 %d 次且与各段首字节序列完全一致；首字节集合 %s 无 0x31/0x32；"
        "0x31/0x32 共 %d 处全部位于非零偏移 %s；首段 %s，含 0x32 段 %s"
        % (len(rec), len(segs), len(dd), [hex(x) for x in sorted(idx0)],
           len(hit_pos), [[hex(i), j, hex(x)] for i, j, x in hit_pos],
           bytes(segs[0]).hex() if segs else "", METRICS["D2"]["seg32_hex"]),
        d_ok and d2_ok, str(METRICS["D2"]),
    )

    rows = d.get("a_stw", [])
    obs_sel = set(r["new"] for r in rows if r["addr"] == SEL)
    c_vals = set(r["new"] for r in rows if r["addr"] == C_VAR and r["new"] != 0)
    d_set = set(d_vals)
    union = c_vals | d_set
    overlap = c_vals & d_set
    sel_31_32 = [x for x in obs_sel if x in (0x31, 0x32)]
    c_31_32 = [x for x in c_vals if x in (0x31, 0x32)]
    d_31_32 = [x for x in d_set if x in (0x31, 0x32)]
    nat_seg0 = segs[0] if segs else [0]
    cf_inject_first = pure_selector(0, 0x31)
    cf_move_32 = pure_selector(0, 0x32)
    r_cf31 = route_handler(arom, cf_inject_first)
    r_cf32 = route_handler(arom, cf_move_32)
    r_nat = route_handler(arom, pure_selector(0, nat_seg0[0]))
    idx31_32_pos = [(i, j) for i, s in enumerate(segs)
                    for j, x in enumerate(s) if x in (0x31, 0x32)]
    cf_ok = (
        len(obs_sel) >= 20 and obs_sel == union and not overlap
        and not sel_31_32 and not c_31_32 and not d_31_32
        and not any(j == 0 for _, j in idx31_32_pos)
        and r_nat[1] != r_cf31[1] and r_cf31[1] == H_CMD31
        and r_cf32[1] == H_CMD32 and r_cf31[1] != r_cf32[1]
    )
    METRICS["D3"] = {
        "obs_sel_n": len(obs_sel), "obs_sel": [hex(x) for x in sorted(obs_sel)],
        "c_n": len(c_vals), "c_vals": [hex(x) for x in sorted(c_vals)],
        "d_n": len(d_set), "d_vals": [hex(x) for x in sorted(d_set)],
        "union_equal": obs_sel == union, "overlap": [hex(x) for x in sorted(overlap)],
        "sel31_32": sel_31_32, "c31_32": c_31_32, "d31_32": d_31_32,
        "cf": {"nat_sel": nat_seg0[0], "nat_h": hex(r_nat[1]),
               "cf31_sel": cf_inject_first, "cf31_k": r_cf31[0], "cf31_h": hex(r_cf31[1]),
               "cf32_sel": cf_move_32, "cf32_k": r_cf32[0], "cf32_h": hex(r_cf32[1])},
        "dispatch_n": len(disp),
    }
    check(
        "D3：真实桥选择器来源分解与反事实——`[0x41A5E]` 观测 %d 个值精确等于 c 非零集合(%d)"
        "∪ d 集合(%d)（交集 %d、相等=%s），c/d/选择器均无 0x31/0x32；自然首段首字节 0x%02X→"
        "选择器→回调 %s；若首字节改 0x31→k%d→0x82632、若把偏移 1 的 0x32 移到首字节→"
        "k%d→0x82650（均改变目标、非恒真）；派发器命中 %d 次"
        % (len(obs_sel), len(c_vals), len(d_set), len(overlap), obs_sel == union,
           nat_seg0[0], hex(r_nat[1]), r_cf31[0], r_cf32[0], len(disp)),
        d_ok and cf_ok, str(METRICS["D3"]),
    )


def main():
    global WORK_ROOT
    ART_DIR.mkdir(parents=True, exist_ok=True)
    arom = FWA.read_bytes()
    WORK_ROOT = tempfile.mkdtemp(prefix="r305_work_")
    try:
        ann = disasm_map(arom)
        pure_audit(arom)
        static_audit(arom, ann)
        oracle_byte_source(arom)
        oracle_record_write(arom)
        oracle_idx_ops(arom)
        oracle_selector_sm(arom)
        dynamic_audit(arom)
    finally:
        shutil.rmtree(WORK_ROOT, ignore_errors=True)
    npass = sum(1 for r in RESULTS if r["pass"])
    nfail = len(RESULTS) - npass
    art = {
        "round": 305, "name": NAME, "pass": npass, "fail": nfail,
        "results": RESULTS, "notes": NOTES, "metrics": METRICS,
        "scope": "P1 §一.1 A 侧 UART3 RX 记录缓冲到选择器的来源闭合（纯只读零注入）",
    }
    ART_JSON.write_text(json.dumps(art, ensure_ascii=False, indent=2), encoding="utf-8")
    print("SUMMARY pass=%d fail=%d artifact=%s" % (npass, nfail, ART_JSON))
    return 0 if nfail == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
