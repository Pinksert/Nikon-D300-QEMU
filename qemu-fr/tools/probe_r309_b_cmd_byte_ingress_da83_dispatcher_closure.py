#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r309_b_cmd_byte_ingress_da83_dispatcher_closure.py — Round 309（P1 §1）

本轮选点：闭合 B 侧命令字节从 SER50 接收中断进入 `[0x9F58DA83]`，再经
dispatcher `0x12E1EC` 选中主表 `0x1BC020` 表项（cmd 0x32 → `0x1BC340`）的入口链。

静态与真实 ROM Oracle 显示：
- 全 B ROM `ldi #0x9F58DA83` 仅 3 处：`0x12E20C`（dispatcher 读）、
  `0x12E364`（协议状态机读）、`0x12F77A`（唯一写者基址）；唯一写点为
  RX 状态机 1 号处理器 `0x12F77A → 0x12F780 stb [DA83]←r4`，随后
  `0x12F78A` 清 `[DA86]=0` 并 `SVC 0xD0(r4=3,r5=0x10)`。
- 接收 ISR `0x12FDB4` 读 `DMOVB #96`（直接页 0x60）并以 `&0xE0==0` 作门；
  通过后读 `DMOVB #97`（直接页 0x61）为 `r4`，以 `[DA86]<<2` 索引 16 项表
  `0x1BC490`（表项 1=`0x12F77A`）调用处理器。TX 入口 `0x12E162` 在
  `0x12E19A..0x12E1A2` 把 `[DA86]` 置 1，故 B 发出帧后的下一接收字节由
  写者处理器锁存进 `DA83`。
- dispatcher `0x12E1EC`：`DA83∈1..0x45` 直接令 `DA82=DA83`；`DA83==0`
  且 `DA84!=0` 时回退 `DA82=DA84`（无上界检查）；`DA83==0 && DA84==0`
  或 `DA83>=0x46` 时 `DA82=0`、r4=0、不改 `D858`。有效路径以
  `0x1BC020 + DA82*16` 选表并写 `[D858]`；`DA83=0x32` → `DA82=0x32` →
  `0x1BC340={0x9F58D098,3,0,0x12F15A}`。

纯只读取证，零 C/H 改动、零新增环境变量、零 RAM/flag/IRQ/协议帧注入。
动态 D1-D3 沿用既有默认关 CF/CIS22/TIMER 模型组合 + B tid7 跳板，
不是默认自然启动或自然双固件联通的声明。
"""
from __future__ import annotations

import json
import os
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
import probe_r301_b_cmd31_producer_task2_chain as r301  # noqa: E402
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402

QEMU = r268.QEMU
FWA = r268.FWA
FWB = r268.FWB
B_BASE = 0x40000
B_TID7_TCB = 0x68000244
NAME = "r309_b_cmd_byte_ingress_da83_dispatcher_closure"
ART_DIR = REPO / "results" / "analysis" / "artifacts" / NAME
ART_JSON = ART_DIR / (NAME + ".json")

A_BASE = 0x80000
DISP_82632 = 0x82632
GATE_81EB4 = 0x81EB4
HELPER_81874 = 0x81874
BITMAP_3F8CC = 0x3F8CC
IPC_41CA3 = 0x41CA3
EA_3F0EA = 0x3F0EA
EC_3F0EC = 0x3F0EC

B_D098 = 0x9F58D098
B_D87C = 0x9F58D87C
B_D858 = 0x9F58D858
B_DA80 = 0x9F58DA80
B_DA81 = 0x9F58DA81
B_DA82 = 0x9F58DA82
B_DA83 = 0x9F58DA83
B_DA84 = 0x9F58DA84
B_DA85 = 0x9F58DA85
B_DA86 = 0x9F58DA86
B_D08F = 0x9F58D08F
B_D873 = 0x9F58D873
B_D09B = 0x9F58D09B
B_TBL = 0x1BC020
B_RX_TBL = 0x1BC490
B_ENTRY32 = 0x1BC340
B_CB32 = 0x12F15A
B_TX_FRAME = 0x12E162
B_RX_ISR = 0x12FDB4
B_RX_ISR_RET = 0x12FE10
B_RX_H1 = 0x12F77A
B_RX_H1_WRITE = 0x12F780
B_RX_H1_RET = 0x12F796
B_DISPATCH = 0x12E1EC
B_DISP_READ = 0x12E21A
B_DISP_INDEX = 0x12E270
B_DISP_RET = 0x12E324
B_PROTO_STATE = 0x12E326

HANDLER_TABLE = [
    0x12F778, 0x12F77A, 0x12F798, 0x12F7DC,
    0x12F82C, 0x12F888, 0x12F8EC, 0x12F952,
    0x12F968, 0x12F9C0, 0x12FA1C, 0x12FA3E,
    0x12FA90, 0x12FAEA, 0x12FB22, 0x12FB76,
]
DA83_LDI_PCS = [0x12E20C, 0x12E364, 0x12F77A]

RESULTS = []
METRICS = {}
NOTES = []
WORK_ROOT = None


def check(name, cond, detail=""):
    RESULTS.append({"name": name, "pass": bool(cond), "detail": str(detail)[:4000]})
    print(("PASS " if cond else "FAIL ") + name, flush=True)
    if detail and not cond:
        print("  detail:", str(detail)[:1200], flush=True)


def disasm_map(brom):
    ann = {}
    for line in fr_dis.disasm(brom, 0, len(brom) - 8, B_BASE):
        s = r301.norm(str(line))
        tok = s.split()
        if not tok:
            continue
        try:
            pc = int(tok[0], 16)
        except ValueError:
            continue
        ann[pc] = s
    return ann


def new_bmem(brom):
    mem = fr_emu.Mem()
    mem.mmio_end = 0
    mem.load_rom(B_BASE, brom)
    return mem


def rb(mem, addr, n):
    return bytes(mem.rd(addr + i, 1) for i in range(n))


def wb(mem, addr, data):
    for i, b in enumerate(data):
        mem.wr(addr + i, 1, b)


# ---------------------------------------------------------------- pure model
def model_route(da83, da84, d858_init=0xDEADBEEF):
    """Model B dispatcher 0x12E1EC slot gate and table entry selection."""
    return _route_variant(da83, da84, d858_init, bound=0x45, stride=16,
                          fallback=True, preserve_d858=True, copy_da82=True)


def _route_variant(da83, da84, d858_init=0xDEADBEEF, bound=0x45,
                   stride=16, fallback=True, preserve_d858=True,
                   copy_da82=True):
    if da83 == 0:
        if (not fallback) or da84 == 0:
            return {"ok": False, "idx": 0, "da82": 0,
                    "d858": d858_init if preserve_d858 else B_TBL,
                    "ret": 0, "svcs": 0}
        idx = da84
    elif da83 <= bound:
        idx = da83
    else:
        return {"ok": False, "idx": 0, "da82": 0,
                "d858": d858_init if preserve_d858 else B_TBL,
                "ret": 0, "svcs": 0}
    return {"ok": True, "idx": idx, "da82": idx if copy_da82 else 0,
            "d858": B_TBL + idx * stride, "ret": 1, "svcs": 2}


def model_rx_gate(status):
    """ISR 0x12FDD0..0x12FDD8 status gate: accept iff (status & 0xE0) == 0."""
    return (status & 0xE0) == 0


def model_rx_state1(status, byte, da83_old, da86_old):
    """Model ISR + handler-table state 1 latch."""
    if not model_rx_gate(status):
        return {"da83": da83_old, "da86": da86_old,
                "handler": None, "svc": (0x20,), "latched": False}
    if da86_old == 1:
        return {"da83": byte, "da86": 0, "handler": B_RX_H1,
                "svc": (0x10,), "latched": True}
    if da86_old == 0:
        return {"da83": da83_old, "da86": 0, "handler": 0x12F778,
                "svc": (), "latched": False}
    return {"da83": da83_old, "da86": da86_old,
            "handler": HANDLER_TABLE[da86_old] if da86_old < 16 else None,
            "svc": (), "latched": False}


def pure_audit():
    # Dispatcher gate exhaustive over DA83 x DA84 (65536 pairs).
    dist = {}
    ok_count = 0
    idx32_count = 0
    entry32_count = 0
    for a in range(256):
        for b in range(256):
            r = model_route(a, b)
            key = (r["ok"], r["idx"] if r["ok"] else None)
            dist[key] = dist.get(key, 0) + 1
            if r["ok"]:
                ok_count += 1
            if r["ok"] and r["idx"] == 0x32:
                idx32_count += 1
                if r["d858"] == B_ENTRY32:
                    entry32_count += 1
    exp_ok = 0x45 * 256 + 255
    exp_invalid = 65536 - exp_ok
    counts_ok = ok_count == exp_ok and (65536 - ok_count) == exp_invalid
    idx32_ok = idx32_count == 257 and entry32_count == 257
    edge = {
        "00_00": model_route(0x00, 0x00),
        "00_32": model_route(0x00, 0x32),
        "00_46": model_route(0x00, 0x46),
        "01_00": model_route(0x01, 0x00),
        "32_00": model_route(0x32, 0x00),
        "45_00": model_route(0x45, 0x00),
        "46_00": model_route(0x46, 0x00),
        "46_32": model_route(0x46, 0x32),
        "FF_32": model_route(0xFF, 0x32),
    }
    edge_ok = (
        edge["00_00"]["ok"] is False and edge["00_00"]["da82"] == 0
        and edge["00_00"]["d858"] == 0xDEADBEEF
        and edge["00_32"]["ok"] is True and edge["00_32"]["idx"] == 0x32
        and edge["00_32"]["d858"] == B_ENTRY32
        and edge["00_46"]["ok"] is True and edge["00_46"]["idx"] == 0x46
        and edge["00_46"]["d858"] == 0x1BC480
        and edge["01_00"]["ok"] is True and edge["01_00"]["idx"] == 1
        and edge["32_00"]["ok"] is True and edge["32_00"]["d858"] == B_ENTRY32
        and edge["45_00"]["ok"] is True and edge["45_00"]["idx"] == 0x45
        and edge["45_00"]["d858"] == 0x1BC470
        and edge["46_00"]["ok"] is False
        and edge["46_32"]["ok"] is False
        and edge["FF_32"]["ok"] is False
    )
    base_r = model_route(0x00, 0x32)
    cf_route = [
        # Bound-inclusive variant accepts 0x46 where ROM rejects it.
        _route_variant(0x46, 0, bound=0x46)["ok"] != model_route(0x46, 0)["ok"],
        # No-fallback variant differs for DA83=0/DA84=0x32.
        _route_variant(0x00, 0x32, fallback=False)["ok"]
        != base_r["ok"],
        # Stride 8 vs 16 differs for cmd32 entry address.
        _route_variant(0x32, 0, stride=8)["d858"] != model_route(0x32, 0)["d858"],
        # Not copying DA82 differs for valid cmd32.
        _route_variant(0x32, 0, copy_da82=False)["da82"]
        != model_route(0x32, 0)["da82"],
        # Clobbering D858 on invalid path differs.
        _route_variant(0x46, 0, preserve_d858=False)["d858"]
        != model_route(0x46, 0)["d858"],
        # Wrong SVC count check (valid path must be 2).
        model_route(0x32, 0)["svcs"] == 2,
        # Wrong fallback entry address for DA84=0x46.
        _route_variant(0x00, 0x46, stride=8)["d858"]
        != model_route(0x00, 0x46)["d858"],
    ]

    # RX ISR status gate exhaustive over 256 status bytes.
    accept = [s for s in range(256) if model_rx_gate(s)]
    gate_ok = accept == list(range(0x20)) and len(accept) == 32
    # Handler state 1 latches all 256 bytes and clears DA86.
    latch_ok = True
    for byte in range(256):
        r = model_rx_state1(0x00, byte, 0xAA, 1)
        if not (r["latched"] and r["da83"] == byte and r["da86"] == 0
                and r["handler"] == B_RX_H1 and r["svc"] == (0x10,)):
            latch_ok = False
    low_status_pass = all(
        model_rx_state1(s, 0x32, 0xAA, 1)["da83"] == 0x32
        for s in (0x00, 0x01, 0x1F)
    )
    reject_statuses = (0x20, 0x40, 0x80, 0xE0, 0xFF)
    high_status_reject = all(
        model_rx_state1(s, 0x32, 0xAA, 1)
        == {"da83": 0xAA, "da86": 1, "handler": None,
            "svc": (0x20,), "latched": False}
        for s in reject_statuses
    )
    state0_ok = (
        model_rx_state1(0x00, 0x32, 0xAA, 0)["latched"] is False
        and model_rx_state1(0x00, 0x32, 0xAA, 0)["da83"] == 0xAA
        and model_rx_state1(0x00, 0x32, 0xAA, 0)["handler"] == 0x12F778
    )
    def alt_state1(status, byte, da83_old, da86_old, latch=True,
                   clear=True, mask=0xE0):
        if (status & mask) != 0:
            return {"da83": da83_old, "da86": da86_old, "latched": False}
        if da86_old != 1:
            return {"da83": da83_old, "da86": da86_old, "latched": False}
        return {"da83": byte if latch else da83_old,
                "da86": 0 if clear else 1, "latched": latch}

    def mrx(status, byte, da83_old=0xAA, da86_old=1):
        r = model_rx_state1(status, byte, da83_old, da86_old)
        return {"da83": r["da83"], "da86": r["da86"],
                "latched": r["latched"]}

    cf_rx = [
        alt_state1(0x20, 0x32, 0xAA, 1, mask=0x1F) != mrx(0x20, 0x32),
        alt_state1(0x01, 0x32, 0xAA, 1, mask=0x1F) != mrx(0x01, 0x32),
        alt_state1(0x00, 0x32, 0xAA, 1, latch=False) != mrx(0x00, 0x32),
        alt_state1(0x00, 0x32, 0xAA, 1, clear=False) != mrx(0x00, 0x32),
        model_rx_state1(0x00, 0x32, 0xAA, 0)["handler"]
        != model_rx_state1(0x00, 0x32, 0xAA, 1)["handler"],
        alt_state1(0x20, 0x32, 0xAA, 1, mask=0x00) != mrx(0x20, 0x32),
        alt_state1(0x1F, 0x32, 0xAA, 1, mask=0x1F) != mrx(0x1F, 0x32),
    ]
    METRICS["P1"] = {
        "ok_count": ok_count, "invalid_count": 65536 - ok_count,
        "exact32_count": idx32_count, "entry32_count": entry32_count,
        "distinct_ok_idx": len([k for k in dist if k[0]]),
        "edge": edge, "accept_status_n": len(accept),
        "low_status_pass": low_status_pass,
        "high_status_reject": high_status_reject,
        "state0_ok": state0_ok, "cf_route": cf_route, "cf_rx": cf_rx,
    }
    check(
        "P1：纯函数 dispatcher 路由模型——65536 组 (DA83,DA84) 有效=%d/期望=%d、"
        "无效=%d；idx==0x32 共 %d 组（DA83=0x32 全部 256 + DA83=0/DA84=0x32 1 组），"
        "全部落表项 `0x1BC340`=%d；边界 00/00、00/32、00/46、01/00、32/00、45/00、46/xx、"
        "FF/32 全吻合=%s" % (
            ok_count, exp_ok, 65536 - ok_count, idx32_count, entry32_count,
            counts_ok and idx32_ok and edge_ok),
        counts_ok and idx32_ok and edge_ok,
        str(METRICS["P1"]),
    )
    check(
        "P1b：纯函数 RX 状态门与状态 1 锁存模型——256 个 status 中 `&0xE0==0` 通过=%d "
        "（精确 32 个 0x00..0x1F=%s），低 5 位非零的 0x01/0x1F 仍通过=%s，"
        "高 3 位非零的 0x20/40/80/E0/FF 全拒=%s；状态 1 对 0..255 全部 256 字节均锁存 "
        "DA83=byte 且清 DA86=%s；状态 0 不锁存=%s；7 项反事实全非恒真=%s" % (
            len(accept), gate_ok, low_status_pass, high_status_reject,
            latch_ok, state0_ok, all(cf_rx)),
        gate_ok and latch_ok and low_status_pass
        and high_status_reject and state0_ok and all(cf_rx),
        str(METRICS["P1"]),
    )


# ---------------------------------------------------------------- static audit
def static_audit(brom, ann):
    # S1: DA83 literal/reference closure and unique writer handler anchors.
    ldi = r301.scan_refs(ann, B_DA83)
    raw = r301.raw_ptr_hits_b(brom, B_DA83)
    raw_ok = (raw["be"] == [hex(x + 2) for x in DA83_LDI_PCS]
              and raw["le"] == [])
    h1 = {
        0x12F77A: "ldi:32 #0x9F58DA83, r12",
        0x12F780: "stb r12, r4",
        0x12F782: "ldi:8 #0x0, r0",
        0x12F784: "ldi:32 #0x9F58DA86, r12",
        0x12F78A: "stb r12, r0",
        0x12F78C: "ldi:8 #0x3, r4",
        0x12F78E: "ldi:8 #0x10, r5",
        0x12F790: "ldi:8 #0xD0, r12",
        0x12F794: "int #0x40",
        0x12F796: "ret",
    }
    miss_h1 = [hex(pc) for pc, sub in h1.items()
               if not r301.has(ann.get(pc, ""), sub)]
    writer_pc_ok = (
        "stb" in ann.get(0x12F780, "")
        and ann.get(0x12F780, "").endswith("; [r12] <- r4")
    )
    readers = [pc for pc in DA83_LDI_PCS if pc != 0x12F77A]
    reader_next = {hex(pc): ann.get(pc + 6, "") for pc in readers}
    readers_ok = all("ldub" in v for v in reader_next.values())
    s1_ok = (ldi == DA83_LDI_PCS and raw_ok and not miss_h1
             and writer_pc_ok and readers_ok)
    METRICS["S1"] = {
        "da83_ldi": [hex(x) for x in ldi], "raw": raw,
        "miss_h1": miss_h1, "writer_pc_ok": writer_pc_ok,
        "reader_next": reader_next,
    }
    check(
        "S1：B 侧 DA83 写者闭包——全 B ROM `ldi #0x9F58DA83`=%d 条且集合=%s"
        "（仅 dispatcher 读 0x12E20C、协议状态机读 0x12E364、写者基址 0x12F77A），"
        "原始 BE 指针=%s、LE=%s；两读点下一条均为 `ldub`=%s；唯一写点 "
        "`0x12F780 stb [DA83]←r4`=%s；10 个 handler1 锚点缺=%s（随后 `0x12F78A` "
        "清 DA86=0、`0x12F794 SVC D0(r4=3,r5=0x10)`、`0x12F796 ret`）" % (
            len(ldi), [hex(x) for x in ldi], raw["be"], raw["le"],
            readers_ok, writer_pc_ok, miss_h1),
        s1_ok,
        str(METRICS["S1"]),
    )

    # S2: RX ISR status gate + 16-entry handler table + TX arms state 1.
    isr = {
        0x12FDD0: "dmovb #96",
        0x12FDD2: "mov r13, r0",
        0x12FDD4: "ldi:8 #0xE0, r1",
        0x12FDD6: "and r1, r0",
        0x12FDD8: "; -> 0x12FDEE",
        0x12FDDA: "ldi:20 #0x62, r0",
        0x12FDE0: "ldi:8 #0x3, r4",
        0x12FDE2: "ldi:8 #0x20, r5",
        0x12FDE4: "ldi:8 #0xD0, r12",
        0x12FDE8: "int #0x40",
        0x12FDEC: "; -> 0x12FE06",
        0x12FDEE: "dmovb #97",
        0x12FDF0: "mov r13, r4",
        0x12FDF2: "ldi:32 #0x9F58DA86, r12",
        0x12FDF8: "ldub r12, r0",
        0x12FDFA: "lsl #0x2, r0",
        0x12FDFC: "ldi:32 #0x1BC490, r13",
        0x12FE02: "ld r0, r0",
        0x12FE04: "call r0",
        0x12FE10: "reti",
    }
    miss_isr = [hex(pc) for pc, sub in isr.items()
                if not r301.has(ann.get(pc, ""), sub)]
    tbl = []
    for i in range(16):
        a = B_RX_TBL + i * 4
        tbl.append(struct.unpack(">I", brom[a - B_BASE:a - B_BASE + 4])[0])
    tbl_ok = (tbl == HANDLER_TABLE and tbl[1] == B_RX_H1
              and all(B_BASE <= v < B_BASE + len(brom) for v in tbl)
              and len(set(tbl)) == 16)
    tx = {
        0x12E162: "enter #8",
        0x12E19A: "ldi:8 #0x1, r0",
        0x12E19C: "ldi:32 #0x9F58DA86, r12",
        0x12E1A2: "stb r12, r0",
        0x12E1A4: "ldi:32 #0x9F58DA84, r12",
        0x12E1AA: "ldub r12, r13",
        0x12E1AC: "dmovb #97",
    }
    miss_tx = [hex(pc) for pc, sub in tx.items()
               if not r301.has(ann.get(pc, ""), sub)]
    h1_in_tbl = ann.get(B_RX_H1, "").startswith("0012F77A")
    s2_ok = (not miss_isr and tbl_ok and not miss_tx and h1_in_tbl)
    METRICS["S2"] = {
        "miss_isr": miss_isr, "handler_table": [hex(v) for v in tbl],
        "tbl_ok": tbl_ok, "miss_tx": miss_tx,
    }
    check(
        "S2：RX ISR 入口链——ISR 锚点 20 个缺=%d（status 门 `dmovb #96 &0xE0`、"
        "失败 `SVC D0 r5=0x20`、成功 `dmovb #97 → r4`、`[DA86]<<2` 索引 "
        "`0x1BC490`、`0x12FE04 call r0`）；表 16 项全等预期=%s 且表项 1=`0x12F77A`；"
        "TX `0x12E162` 锚点缺=%d（`0x12E19A..0x12E1A2` 置 DA86=1，`0x12E1AC` 写 0x61）" % (
            len(miss_isr), tbl_ok, len(miss_tx)),
        s2_ok,
        str(METRICS["S2"]),
    )

    # S3: dispatcher gate/branch/table anchors and 0x32 descriptor.
    disp = {
        0x12E20C: "ldi:32 #0x9F58DA83, r3",
        0x12E212: "ldub r3, r0",
        0x12E21A: "cmp #0x0, r0",
        0x12E21C: "; -> 0x12E232",
        0x12E21E: "ldub r3, r0",
        0x12E220: "ldi:8 #0x46, r1",
        0x12E222: "cmp r1, r0",
        0x12E224: "blt cc=10, *8 ; -> 0x12E22E",
        0x12E228: "stb r5, r0",
        0x12E22A: "; -> 0x12E322",
        0x12E22C: "ldi:8 #0x0, r4",
        0x12E22E: "; -> 0x12E242",
        0x12E232: "ldub r9, r0",
        0x12E234: "cmp #0x0, r0",
        0x12E236: "bne cc=3, *8 ; -> 0x12E240",
        0x12E238: "ldi:8 #0x0, r0",
        0x12E23A: "stb r5, r0",
        0x12E23C: "; -> 0x12E322",
        0x12E240: "ldub r9, r0",
        0x12E242: "stb r5, r0",
        0x12E26A: "ldi:32 #0x1BC020, r12",
        0x12E270: "lsl #0x4, r0",
        0x12E272: "add r12, r0",
        0x12E274: "st r7, r0",
        0x12E320: "ldi:8 #0x1, r4",
        0x12E324: "ret",
        0x12E364: "ldi:32 #0x9F58DA83, r12",
        0x12E36A: "ldub r12, r0",
        0x12E36C: "cmp #0x0, r0",
        0x12E36E: "; -> 0x12E37A",
        0x12E370: "ldi:8 #0x2, r0",
        0x12E372: "stb r7, r0",
        0x12E37A: "ldi:8 #0x8, r0",
        0x12E37C: "stb r7, r0",
    }
    miss_disp = [hex(pc) for pc, sub in disp.items()
                 if not r301.has(ann.get(pc, ""), sub)]
    e32 = brom[B_ENTRY32 - B_BASE:B_ENTRY32 - B_BASE + 16]
    e32_ok = e32 == struct.pack(">IIII", B_D098, 3, 0, B_CB32)
    s3_ok = not miss_disp and e32_ok
    METRICS["S3"] = {
        "miss_disp": miss_disp, "entry32_hex": e32.hex(),
        "entry32_addr": hex(B_TBL + 0x32 * 16),
    }
    check(
        "S3：dispatcher 门与协议状态机锚点——36 个锚点缺=%d（DA83==0→DA84 回退、"
        "非零 `<0x46`→DA83、`>=0x46` 清 DA82 并早退、`0x1BC020 + idx*16` 存 D858、"
        "协议状态机 `0x12E364 ldub DA83` 非零置 DA86=2、零置 DA86=8）；"
        "`0x1BC340` 16 字节=%s 精确等于 {D098,3,0,0x12F15A}=%s" % (
            len(miss_disp), e32.hex(), e32_ok),
        s3_ok,
        str(METRICS["S3"]),
    )


# ---------------------------------------------------------------- ROM oracle
def _run_oracle(brom, pc0, stop_pc, setup, r4=None, max_steps=1600):
    mem = new_bmem(brom)
    setup(mem)
    m = fr_emu.Fr(mem, fr_emu.TABLE)
    m.pc = pc0
    m.r[15] = 0x9F57F000
    if r4 is not None:
        m.r[4] = r4 & 0xFFFFFFFF
    svcs = []
    path = []

    def hook(mm, num, pc):
        if num == 0x40:
            svcs.append((mm.r[12] & 0xFF, mm.r[4] & 0xFFFFFFFF,
                         mm.r[5] & 0xFFFFFFFF))

    m.svc_hook = hook
    for _ in range(max_steps):
        path.append(m.pc)
        if m.pc == stop_pc and m.pc != pc0:
            break
        if m.pc < B_BASE or m.pc >= B_BASE + len(brom):
            break
        m.step()
    return mem, m, svcs, path


def oracle_handler_and_isr(brom):
    # O1: handler1 direct latch across 11 bytes, including 0x32 boundaries.
    bytes_ = [0x00, 0x01, 0x02, 0x0E, 0x1F, 0x31, 0x32, 0x45, 0x46, 0x80, 0xFF]
    rows1 = []
    bad1 = []
    for b in bytes_:
        def setup(mem):
            mem.wr(B_DA83, 1, 0xAA)
            mem.wr(B_DA86, 1, 1)

        mem, m, svcs, path = _run_oracle(
            brom, B_RX_H1, B_RX_H1_RET, setup, r4=b)
        row = {
            "byte": b, "stop": hex(m.pc), "da83": mem.rd(B_DA83, 1),
            "da86": mem.rd(B_DA86, 1),
            "svcs": [(hex(x[0]), x[1], hex(x[2])) for x in svcs],
            "write_hit": B_RX_H1_WRITE in path,
        }
        ok = (m.pc == B_RX_H1_RET and row["da83"] == b
              and row["da86"] == 0 and row["write_hit"]
              and svcs == [(0xD0, 3, 0x10)])
        row["ok"] = ok
        rows1.append(row)
        if not ok:
            bad1.append(row)
    distinct_conf = (
        rows1[6]["da83"] == 0x32 and rows1[5]["da83"] == 0x31
        and rows1[6]["da83"] != rows1[5]["da83"]
    )
    METRICS["O1"] = {"n": len(rows1), "bad": bad1, "rows": rows1,
                     "distinct_32_31": distinct_conf}
    check(
        "O1：真实 ROM handler1 `0x12F77A` Oracle——11 个字节集合（含 0x00/0x31/0x32/"
        "0x45/0x46/0xFF）均停 `0x12F796`、DA83=输入 byte、DA86 清 0、路径命中 "
        "`0x12F780`、唯一 SVC `(0xD0,3,0x10)`；%d bad；0x32 与 0x31 输出不同=%s" % (
            len(bad1), distinct_conf),
        not bad1 and distinct_conf,
        str(METRICS["O1"]),
    )

    # O2: full RX ISR dispatch on status/data direct-page pair.
    rows2 = []
    bad2 = []
    for byte in bytes_:
        def setup(mem, _b=byte):
            mem.wr(B_DA83, 1, 0xAA)
            mem.wr(B_DA86, 1, 1)
            mem.wr(0x60, 1, 0x00)
            mem.wr(0x61, 1, _b)

        mem, m, svcs, path = _run_oracle(
            brom, B_RX_ISR, B_RX_ISR_RET, setup)
        row = {
            "byte": byte, "stop": hex(m.pc), "da83": mem.rd(B_DA83, 1),
            "da86": mem.rd(B_DA86, 1),
            "svcs": [(hex(x[0]), x[1], hex(x[2])) for x in svcs],
            "h1_entry": B_RX_H1 in path, "h1_write": B_RX_H1_WRITE in path,
        }
        ok = (m.pc == B_RX_ISR_RET and row["da83"] == byte
              and row["da86"] == 0 and row["h1_entry"]
              and row["h1_write"] and svcs == [(0xD0, 3, 0x10)])
        row["ok"] = ok
        rows2.append(row)
        if not ok:
            bad2.append(row)
    # status low bits pass and high bits reject (state=1, data=0x32).
    status_rows = []
    bad_status = []
    for status, expect_latch in (
        (0x00, True), (0x01, True), (0x1F, True),
        (0x20, False), (0x40, False), (0x80, False),
        (0xE0, False), (0xFF, False),
    ):
        def setup(mem, _s=status):
            mem.wr(B_DA83, 1, 0xAA)
            mem.wr(B_DA86, 1, 1)
            mem.wr(0x60, 1, _s)
            mem.wr(0x61, 1, 0x32)

        mem, m, svcs, path = _run_oracle(
            brom, B_RX_ISR, B_RX_ISR_RET, setup)
        row = {
            "status": status, "expect_latch": expect_latch,
            "stop": hex(m.pc), "da83": mem.rd(B_DA83, 1),
            "da86": mem.rd(B_DA86, 1),
            "svcs": [(hex(x[0]), x[1], hex(x[2])) for x in svcs],
            "h1_entry": B_RX_H1 in path,
        }
        if expect_latch:
            ok = (m.pc == B_RX_ISR_RET and row["da83"] == 0x32
                  and row["da86"] == 0 and row["h1_entry"]
                  and svcs == [(0xD0, 3, 0x10)])
        else:
            ok = (m.pc == B_RX_ISR_RET and row["da83"] == 0xAA
                  and row["da86"] == 1 and not row["h1_entry"]
                  and svcs == [(0xD0, 3, 0x20)])
        row["ok"] = ok
        status_rows.append(row)
        if not ok:
            bad_status.append(row)
    # state 0 does not latch and does not clear DA86.
    def setup0(mem):
        mem.wr(B_DA83, 1, 0xAA)
        mem.wr(B_DA86, 1, 0)
        mem.wr(0x60, 1, 0x00)
        mem.wr(0x61, 1, 0x32)

    mem0, m0, svcs0, path0 = _run_oracle(
        brom, B_RX_ISR, B_RX_ISR_RET, setup0)
    state0 = {
        "stop": hex(m0.pc), "da83": mem0.rd(B_DA83, 1),
        "da86": mem0.rd(B_DA86, 1),
        "svcs": [(hex(x[0]), x[1], hex(x[2])) for x in svcs0],
        "h0_entry": 0x12F778 in path0, "h1_entry": B_RX_H1 in path0,
    }
    state0_ok = (
        m0.pc == B_RX_ISR_RET and state0["da83"] == 0xAA
        and state0["da86"] == 0 and state0["h0_entry"]
        and not state0["h1_entry"] and svcs0 == []
    )
    METRICS["O2"] = {
        "n": len(rows2), "bad": bad2, "status_rows": status_rows,
        "bad_status": bad_status, "state0": state0,
    }
    check(
        "O2：真实 ROM RX ISR `0x12FDB4` Oracle——11 个字节（[0x60]=0、[0x61]=byte、"
        "DA86=1）全停 `0x12FE10`、DA83=byte、DA86=0、路径命中 `0x12F77A`/`0x12F780`、"
        "SVC `(0xD0,3,0x10)`（%d bad）；status 0x00/01/1F 通过锁存、"
        "0x20/40/80/E0/FF 全拒并置 SVC `(0xD0,3,0x20)`、DA83 保持 0xAA（%d bad）；"
        "DA86=0 走表项 0 `0x12F778` 不锁存、不清 DA86、零 SVC=%s" % (
            len(bad2), len(bad_status), state0_ok),
        not bad2 and not bad_status and state0_ok,
        str(METRICS["O2"]),
    )


def oracle_dispatcher(brom):
    # O3: dispatcher gate matrix (11 cases including all boundaries).
    cases = [
        (0x00, 0x00), (0x00, 0x01), (0x00, 0x32), (0x00, 0x45),
        (0x00, 0x46), (0x01, 0x00), (0x0E, 0x00), (0x32, 0x00),
        (0x32, 0x01), (0x45, 0x00), (0x46, 0x00), (0x46, 0x32),
        (0xFF, 0x32),
    ]
    rows = []
    bad = []
    for a, b in cases:
        def setup(mem, _a=a, _b=b):
            mem.wr(B_DA83, 1, _a)
            mem.wr(B_DA84, 1, _b)
            mem.wr(B_DA82, 1, 0xAA)
            mem.wr(B_D858, 4, 0xDEADBEEF)

        mem, m, svcs, path = _run_oracle(
            brom, B_DISPATCH, B_DISP_RET, setup)
        exp = model_route(a, b)
        got = {
            "da83": a, "da84": b, "stop": hex(m.pc),
            "r4": m.r[4] & 0xFFFFFFFF,
            "da82": mem.rd(B_DA82, 1),
            "d858": mem.rd(B_D858, 4),
            "svcs": [(x[0], x[1]) for x in svcs],
        }
        exp_svcs = [(0xCB, 17), (0xC9, 17)] if exp["ok"] else []
        ok = (
            m.pc == B_DISP_RET and got["r4"] == exp["ret"]
            and got["da82"] == exp["da82"] and got["d858"] == exp["d858"]
            and got["svcs"] == exp_svcs
        )
        got["ok"] = ok
        rows.append(got)
        if not ok:
            bad.append(got)
    # protocol state after cmd32 dispatch: D858=0x1BC340 dir=0 -> DA86=2.
    def setup_ps(mem):
        mem.wr(B_D858, 4, B_ENTRY32)
        mem.wr(B_DA83, 1, 0x32)
        mem.wr(B_DA82, 1, 0x32)
        mem.wr(B_DA86, 1, 0xAA)
        mem.wr(B_DA81, 1, 0x00)
        mem.wr(0x9F58DA7C, 1, 0x00)
        mem.wr(0x61, 1, 0x00)

    mem, m, svcs, path = _run_oracle(
        brom, B_PROTO_STATE, 0x12E3D2, setup_ps)
    proto = {
        "stop": hex(m.pc), "da86": mem.rd(B_DA86, 1),
        "svcs": [(hex(x[0]), x[1], hex(x[2])) for x in svcs],
    }
    proto_ok = (
        m.pc == 0x12E3D2 and proto["da86"] == 2
        and any(x[0] == 0xD1 and x[1] == 3 and (x[2] & 0xFF) == 0x8F
                for x in svcs)
    )
    METRICS["O3"] = {
        "n": len(rows), "bad": bad, "rows": rows,
        "proto_after_cmd32": proto,
    }
    check(
        "O3：真实 ROM dispatcher `0x12E1EC` Oracle——13 组边界（DA83=00/01/0E/32/45/46/FF，"
        "DA84=00/01/32/45/46）全停 `0x12E324`，r4/DA82/D858/SVC 与纯模型逐组一致 "
        "（%d bad）；有效组固定 SVC `(CB,11,r4=0x11)` + `(C9,11,r4=0x11)` 共 2 次，"
        "无效组 0 次；DA83=0x32 选 `D858=0x1BC340`、DA83=0/DA84=0x32 亦选 `0x1BC340`；"
        "随后协议状态机 `0x12E326` 对 `(D858=0x1BC340, DA83=0x32)` 置 DA86=2=%s" % (
            len(bad), proto_ok),
        not bad and proto_ok,
        str(METRICS["O3"]),
    )


# ---------------------------------------------------------------- dynamic
def run_bridge_case(brom):
    work = Path(tempfile.mkdtemp(prefix="r309_case_", dir=WORK_ROOT))
    fat_img = work / "fat.img"
    r268.build_image(fat_img, [("A3000111", "BIN", FWA.read_bytes())])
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
    a_regpcs = (DISP_82632, GATE_81EB4, HELPER_81874)
    b_regpcs = (B_RX_H1, B_DISP_READ, B_DISP_INDEX)
    ag = []
    for i, pc in enumerate(a_regpcs, start=1):
        key = "fr-cpu.reglog-on-pc" if i == 1 else "fr-cpu.reglog-on-pc%d" % i
        ag += ["-global", "%s=0x%X" % (key, pc)]
    ag += [
        "-global", "fr-cpu.reglog-max=200000",
        "-global", "fr-cpu.stw-addr=0x%X" % BITMAP_3F8CC,
        "-global", "fr-cpu.stw-len=1",
        "-global", "fr-cpu.stw-max=20000",
        "-monitor", "unix:%s,server,nowait" % amon,
    ]
    bg = []
    for i, pc in enumerate(b_regpcs, start=1):
        key = "fr-cpu.reglog-on-pc" if i == 1 else "fr-cpu.reglog-on-pc%d" % i
        bg += ["-global", "%s=0x%X" % (key, pc)]
    bg += [
        "-global", "fr-cpu.reglog-max=200000",
        "-global", "fr-cpu.stw-addr=0x%X" % B_DA83,
        "-global", "fr-cpu.stw-len=1",
        "-global", "fr-cpu.stw-max=200000",
        "-S",
        "-gdb", "tcp:127.0.0.1:%d" % pb_port,
        "-monitor", "unix:%s,server,nowait" % bmon,
    ]
    min_tick = 180
    max_wait = 25.0
    est_settle_wall = max(0.6, min_tick / 470.0) + 2.0
    runtime_b = est_settle_wall + max_wait + 14.0
    label = "r309_natural"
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
    snap_b = {"settle": {}, "end": {}}
    a_bytes = {"settle": {}, "end": {}}
    a_abs = {
        "41ca3_1": (IPC_41CA3, 1),
        "3f8cc_1": (BITMAP_3F8CC, 1),
        "3f0ea_1": (EA_3F0EA, 1),
        "3f0ec_1": (EC_3F0EC, 1),
    }
    b_abs = {
        "d098_3": (B_D098, 3),
        "d87c_4": (B_D87C, 4),
        "d858_4": (B_D858, 4),
        "da80_1": (B_DA80, 1),
        "da82_1": (B_DA82, 1),
        "da83_1": (B_DA83, 1),
        "da84_1": (B_DA84, 1),
        "da85_1": (B_DA85, 1),
        "da86_1": (B_DA86, 1),
        "d08f_1": (B_D08F, 1),
        "d873_1": (B_D873, 1),
        "d09b_1": (B_D09B, 1),
        "d44b_4": (0x9F58D44B, 4),
        "desc32_12": (0x9F58D760, 12),
    }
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
                    for tag, (addr, n) in a_abs.items():
                        a_bytes["settle"][tag] = r269.hmp_read(
                            ha, work, addr, n, "a_s_" + tag).hex()
                for tag, (addr, n) in b_abs.items():
                    snap_b["settle"][tag] = r269.hmp_read(
                        hb, work, addr, n, "b_s_" + tag).hex()
                break
        ld_b = None
        for _ in range(60):
            ds = sorted(Path(WORK_ROOT).glob("d300_ab_spi_%s_*" % label),
                        key=lambda p: p.stat().st_mtime, reverse=True)
            if ds and (Path(ds[0]) / "b.log").exists():
                ld_b = Path(ds[0]) / "b.log"
                break
            time.sleep(0.05)
        t_hij = time.time()
        if settle.get("ok"):
            tries, prev_st = r268.hijack_blocked_task(gb, B_TID7_TCB, 6, tramp)
            hijack = {"tries": tries, "prev_state": prev_st}
            gb.cont()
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
        passive.update({"wall_s": round(time.time() - t_hij, 3)})
        snap_b["end"] = {
            "d44b_4": r269.hmp_read(hb, work, 0x9F58D44B, 4, "finb").hex(),
            "mode": r269.hmp_u32(hb, work, 0x9F59F8B8, "finb"),
            "t7_state": hex(r269.hmp_u32(hb, work, B_TID7_TCB + 8, "finb")),
            "done": hex(r269.hmp_u32(hb, work, 0x9F7F0204, "finb")),
        }
        for tag, (addr, n) in b_abs.items():
            snap_b["end"][tag] = r269.hmp_read(hb, work, addr, n, "b_e_" + tag).hex()
        if ha is not None:
            for tag, (addr, n) in a_abs.items():
                a_bytes["end"][tag] = r269.hmp_read(
                    ha, work, addr, n, "a_e_" + tag).hex()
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
    a_stw = r299.parse_a_stw_range(la, BITMAP_3F8CC, BITMAP_3F8CC + 1)
    _, b_reg, _ = r269.parse_b_events(lb, b_regpcs)
    b_stw = r301.parse_b_stw_range(lb, B_DA83, B_DA83 + 1)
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
        "b_reg": {hex(p): v for p, v in b_reg.items()},
        "a_stw": a_stw, "b_stw": b_stw,
        "mosi_frames_hex": [f.hex() for _, f in mosi_frames],
        "tramp_done_pc": done_pc,
    }


def dynamic_audit(brom):
    d = run_bridge_case(brom)
    METRICS["dynamic"] = d
    a_counts = {k: len(v) for k, v in d["a_reg"].items()}
    b_counts = {k: len(v) for k, v in d["b_reg"].items()}
    d44 = bytes.fromhex(d["snap_b"]["end"].get("d44b_4", "00000000"))
    base_ok = (
        d["bridge_done"] and d["bridge"] and d["bridge"]["phase"] == "spi"
        and d["settle"].get("ok") and d["hijack"].get("tries", 0) >= 1
        and "0e03400000ae" in d["mosi_frames_hex"]
        and d44[:1] == b"\x40"
        and d["snap_b"]["end"].get("mode") == 2
        and d["snap_b"]["end"].get("t7_state") == "0x100004"
        and d["snap_b"]["end"].get("done") == "0x0"
    )
    METRICS["D1"] = {
        "a_counts": a_counts, "b_counts": b_counts,
        "a_stw_n": len(d["a_stw"]), "b_stw_n": len(d["b_stw"]),
        "a_bytes_end": d["a_bytes"]["end"],
        "b_bytes_end": d["snap_b"]["end"],
    }
    check(
        "D1：真实 A+B 双进程桥零回归（既有默认关 CF/CIS22/TIMER 模型组合 + B tid7 跳板，"
        "零注入）——桥 `phase=spi`、settle.ok=%s、hijack tries=%s、应答含 `0e03400000ae`、"
        "B `D44B..D44E=%s`、mode=2、t7_state=0x100004、done=0；A reglog %s，B reglog %s；"
        "HMP settle/末态 B `[DA83]=%s/%s` `[DA82]=%s/%s` `[DA84]=%s/%s` "
        "`[DA86]=%s/%s` `[D858]=%s/%s` `[D098..D09A]=%s/%s`" % (
            d["settle"].get("ok"), d["hijack"].get("tries"),
            d["snap_b"]["end"].get("d44b_4"), a_counts, b_counts,
            d["snap_b"]["settle"].get("da83_1"), d["snap_b"]["end"].get("da83_1"),
            d["snap_b"]["settle"].get("da82_1"), d["snap_b"]["end"].get("da82_1"),
            d["snap_b"]["settle"].get("da84_1"), d["snap_b"]["end"].get("da84_1"),
            d["snap_b"]["settle"].get("da86_1"), d["snap_b"]["end"].get("da86_1"),
            d["snap_b"]["settle"].get("d858_4"), d["snap_b"]["end"].get("d858_4"),
            d["snap_b"]["settle"].get("d098_3"), d["snap_b"]["end"].get("d098_3")),
        base_ok,
        "bridge=%s settle=%s hijack=%s a_counts=%s b_counts=%s snap_b=%s a_bytes=%s" % (
            d["bridge"], d["settle"], d["hijack"], a_counts, b_counts,
            d["snap_b"], d["a_bytes"]),
    )

    h1_rows = d["b_reg"].get(hex(B_RX_H1), [])
    rd_rows = d["b_reg"].get(hex(B_DISP_READ), [])
    idx_rows = d["b_reg"].get(hex(B_DISP_INDEX), [])
    stws = d["b_stw"]
    n_h1 = len(h1_rows)
    n_rd = len(rd_rows)
    n_idx = len(idx_rows)
    h1_bytes = [r.get("r4", -1) & 0xFF for r in h1_rows]
    rd_bytes = [r.get("r0", -1) & 0xFF for r in rd_rows]
    raw_offsets = [r.get("r0", -1) for r in idx_rows]
    offset_mult16_ok = all(v >= 0 and (v % 16) == 0 for v in raw_offsets)
    idx_vals = [v >> 4 for v in raw_offsets] if offset_mult16_ok else []
    writer_stws = [r for r in stws if r["pc"] == B_RX_H1_WRITE]
    other_stws = [r for r in stws if r["pc"] != B_RX_H1_WRITE]
    init_zero_ok = all(r["old"] == 0 and r["new"] == 0
                       for r in other_stws)
    stw_news = [r["new"] & 0xFF for r in writer_stws]
    writer_stw_ok = all(
        r["pc"] == B_RX_H1_WRITE and r["addr"] == B_DA83 and r["size"] == 1
        for r in writer_stws
    ) and len(writer_stws) == n_h1
    final_da83 = int(d["snap_b"]["end"].get("da83_1", "00"), 16)
    final_da82 = int(d["snap_b"]["end"].get("da82_1", "00"), 16)
    final_da86 = int(d["snap_b"]["end"].get("da86_1", "00"), 16)
    final_d858 = int(d["snap_b"]["end"].get("d858_4", "00000000"), 16)
    settle_d858 = int(d["snap_b"]["settle"].get("d858_4", "00000000"), 16)
    stw_seq_match = (h1_bytes == stw_news) if n_h1 > 0 else False
    final_link_ok = (n_h1 > 0 and len(stw_news) > 0
                     and final_da83 == stw_news[-1])
    wr_active = n_h1 >= 1 and writer_stw_ok and init_zero_ok
    # Dispatcher read/index linkage: nonzero DA83 must pass through unchanged as
    # selected index in order; zero DA83 uses DA84 fallback (not separately
    # logged) and may contribute zero or one index event.
    nonzero_rd = [v for v in rd_bytes if v != 0]
    n_zero_rd = sum(1 for v in rd_bytes if v == 0)

    def is_subsequence(small, big):
        it = iter(big)
        return all(any(x == y for y in it) for x in small)

    rd_idx_subseq_ok = (
        len(rd_bytes) == n_rd and offset_mult16_ok
        and len(nonzero_rd) >= 1
        and all(1 <= v <= 0x45 for v in nonzero_rd)
        and len(idx_vals) >= len(nonzero_rd)
        and len(idx_vals) - len(nonzero_rd) <= n_zero_rd
        and is_subsequence(nonzero_rd, idx_vals)
        and all(0 <= b <= 0xFF for b in idx_vals)
    )
    nonzero_rd_mapped = sum(1 for v in nonzero_rd if v in idx_vals)
    last_off = raw_offsets[-1] if raw_offsets else -1
    last_idx = idx_vals[-1] if idx_vals else -1
    d858_end_link = (last_off >= 0 and final_d858 == B_TBL + last_off)
    settle_d858_link = settle_d858 in [B_TBL + v for v in raw_offsets]
    cmd32_seen = (0x32 in rd_bytes or 0x32 in idx_vals
                  or final_d858 == B_ENTRY32 or settle_d858 == B_ENTRY32)
    closure_ok = (wr_active and stw_seq_match and final_link_ok
                  and rd_idx_subseq_ok and d858_end_link and settle_d858_link)
    METRICS["D2"] = {
        "n_handler1": n_h1, "n_disp_read_da83": n_rd,
        "n_disp_index": n_idx, "n_stw_da83_total": len(stws),
        "n_stw_writer": len(writer_stws), "n_stw_other": len(other_stws),
        "other_stw_pcs": sorted(set(hex(r["pc"]) for r in other_stws)),
        "init_zero_ok": init_zero_ok,
        "handler1_bytes": h1_bytes, "da83_read_bytes": rd_bytes,
        "dispatch_offsets": raw_offsets, "dispatch_indices": idx_vals,
        "stw_new": stw_news, "stw_writer_pcs": sorted(
            set(hex(r["pc"]) for r in writer_stws)),
        "writer_stw_ok": writer_stw_ok, "stw_seq_match": stw_seq_match,
        "final_da83": final_da83, "final_da82": final_da82,
        "final_da86": final_da86, "final_d858": hex(final_d858),
        "settle_d858": hex(settle_d858), "settle_d858_link": settle_d858_link,
        "n_zero_rd": n_zero_rd, "nonzero_rd": nonzero_rd,
        "n_nonzero_rd": len(nonzero_rd),
        "nonzero_rd_mapped": nonzero_rd_mapped,
        "extra_idx_events": len(idx_vals) - len(nonzero_rd),
        "rd_idx_subseq_ok": rd_idx_subseq_ok,
        "offset_mult16_ok": offset_mult16_ok,
        "d858_end_link": d858_end_link, "cmd32_seen": cmd32_seen,
        "wr_active": wr_active, "closure_ok": closure_ok,
    }
    check(
        "D2：真实桥 B 侧 DA83 入口与 dispatcher 动态闭合——handler1 `0x12F77A` 命中 %d 次"
        "（r4 字节序列=%s），DA83 STW 共 %d 条：写者 PC=%s 共 %d 条全为 `0x12F780` "
        "且值序列与 handler1 r4 完全一致=%s，另有 %d 条非写者启动清零 old=new=0=%s；"
        "末态 DA83=%s 等于末次写值=%s；dispatcher 读 DA83 命中 %d 次，表偏移 `0x12E270`"
        "命中 %d 次（全为 16 倍数=%s，索引=%s）；非零 DA83 共 %d 项且按序为索引序列子序列="
        "%s（非零在索引中命中 %d 项，零 DA83 回退 %d 次产生额外索引 %d 项）；"
        "末态 D858=%s=0x1BC020+末偏移=%s，settle D858=%s 来自观测偏移集合=%s；"
        "末态 DA82=%s/DA86=%s；当前窗口选中 cmd32 入口=%s" % (
            n_h1, h1_bytes, len(stws),
            sorted(set(hex(r["pc"]) for r in writer_stws)),
            len(writer_stws), stw_seq_match,
            len(other_stws), init_zero_ok, hex(final_da83), final_link_ok,
            n_rd, n_idx, offset_mult16_ok, idx_vals,
            len(nonzero_rd), rd_idx_subseq_ok, nonzero_rd_mapped,
            n_zero_rd, len(idx_vals) - len(nonzero_rd),
            hex(final_d858), d858_end_link, hex(settle_d858),
            settle_d858_link, hex(final_da82), hex(final_da86), cmd32_seen),
        base_ok and closure_ok,
        str(METRICS["D2"]),
    )

    # D3: non-tautology and model replay of observed dynamic stream.
    replay_ok = all(
        model_rx_state1(0x00, b, 0xAA, 1)["da83"] == b
        and model_rx_state1(0x00, b, 0xAA, 1)["da86"] == 0
        for b in stw_news
    )
    cf_dyn = [
        # Changing a byte must change the model's latched DA83.
        (model_rx_state1(0x00, 0x32, 0xAA, 1)["da83"]
         != model_rx_state1(0x00, 0x31, 0xAA, 1)["da83"]),
        # Status rejection must not latch 0x32.
        model_rx_state1(0x20, 0x32, 0xAA, 1)["da83"] != 0x32,
        # State 0 must not latch 0x32.
        model_rx_state1(0x00, 0x32, 0xAA, 0)["da83"] != 0x32,
        # Wrong table stride would not match 0x1BC340.
        (B_TBL + 0x32 * 8) != B_ENTRY32,
        # Wrong index would not match final D858.
        (last_idx >= 0 and (B_TBL + (last_idx + 1) * 16) != final_d858),
    ]
    d3_ok = (
        len(writer_stws) >= 1 and replay_ok and all(cf_dyn)
        and init_zero_ok
    )
    METRICS["D3"] = {
        "n_writer_stw": len(writer_stws), "n_other_stw": len(other_stws),
        "replay_ok": replay_ok, "cf_dyn": cf_dyn,
        "distinct_bytes": len(set(stw_news)),
        "first_last": [hex(stw_news[0]), hex(stw_news[-1])] if stw_news else [],
        "ok": d3_ok,
    }
    check(
        "D3：动态观测非恒真核对——%d 条 `0x12F780` 写值（首/末=%s/%s，去重 %d 种，"
        "另 %d 条非写者启动清零）全部与纯模型状态 1 锁存一致=%s；5 项反事实"
        "（改字节/状态门拒/状态 0 不锁/错表步长/错索引）全非恒真=%s；"
        "当前窗口选中 cmd32 入口=%s，RX→DA83→dispatcher 入口机制闭合=%s" % (
            len(writer_stws),
            hex(stw_news[0]) if stw_news else "-",
            hex(stw_news[-1]) if stw_news else "-",
            len(set(stw_news)), len(other_stws), replay_ok,
            all(cf_dyn), cmd32_seen, d3_ok),
        d3_ok,
        str(METRICS["D3"]),
    )
    return d


def main():
    global WORK_ROOT
    for p in (QEMU, FWA, FWB):
        if not Path(p).exists():
            print("ENV MISSING:", p, flush=True)
            sys.exit(2)
    WORK_ROOT = tempfile.mkdtemp(prefix="r309_ab_")
    os.environ["TMPDIR"] = WORK_ROOT
    tempfile.tempdir = WORK_ROOT
    fr_dis.ANNOTATE = True
    brom = FWB.read_bytes()
    ann = disasm_map(brom)
    pure_audit()
    static_audit(brom, ann)
    oracle_handler_and_isr(brom)
    oracle_dispatcher(brom)
    dynamic_audit(brom)
    ART_DIR.mkdir(parents=True, exist_ok=True)
    n_pass = sum(1 for r in RESULTS if r["pass"])
    n_fail = len(RESULTS) - n_pass
    artifact = {
        "round": 309, "pass": n_pass, "fail": n_fail, "results": RESULTS,
        "notes": NOTES[:80], "metrics": METRICS,
        "scope": "pure read-only P1 §1 B-side SER50 RX command-byte ingress "
                 "DA83 writer 0x12F780 and dispatcher 0x12E1EC -> entry 0x1BC340 "
                 "closure; dynamic D1-D3 uses existing default-off CF/CIS22/TIMER "
                 "model combination + B tid7 trampoline on A+B bridge; not a "
                 "natural-boot or natural dual-firmware link-up claim",
    }
    ART_JSON.write_text(json.dumps(artifact, ensure_ascii=False, indent=2) + "\n",
                        encoding="utf-8")
    print("\nSUMMARY pass=%d fail=%d artifact=%s" % (n_pass, n_fail, ART_JSON),
          flush=True)
    sys.exit(0 if n_fail == 0 else 1)


if __name__ == "__main__":
    main()
