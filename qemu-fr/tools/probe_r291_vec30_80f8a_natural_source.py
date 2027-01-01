#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r291_vec30_80f8a_natural_source.py — Round 291（P1 §1）

本轮选点：A 侧向量 0x30（向量槽 `0xFFF3C` → ISR `0x80F8A`）的自然 IRQ 来源与
回调槽 `[0x3F0A4]` 生命周期（R280/R282/R283 保留的最后一个 P1 §1 未闭上游）。
纯只读取证，零 C/H 改动、零新增环境变量、零 RAM/flag/IRQ/协议帧注入。

1. S1 向量身份：A 侧 TBR=0xFFC00，`vctadr = TBR + (255-0x30)*4 = 0xFFF3C`，
   4B 大端字 = `0x00080F8A`；`0x80F8A` 无 `ldi` 直接引用，raw 指针仅向量槽一处；
   stub 依序检查 `[0x154]`/`[0x155]` bits0/1，清 pending 位后取
   `[0x3F0A0]`（bit0）/`[0x3F0A4]`（bit1）间接 `call`，空槽回退 `0x81336`。
2. S2 ICR 武装与 pending/enable 初值：ICR `[0x460]`（=0x430+vec）仅两处
   `0x802DC`/`0xF82F2` 由 `0x1A` 写入（level 26）；启动块 `0x8035C..0x80368`
   与 `0xF8372..0xF837E` 把 `[0x154]`/`[0x155]` 清零；直接 `ldi` 引用分别
   7/10 处，无隐藏直写者。
3. S3/S4 槽静态生命周期：`0x3F0A0` 仅 stub 读取 `0x80F94`，无 raw 指针/写者，
   自然恒 0；`0x3F0A4` 有 6 处 `ldi`（stub 读 + Task6 五处），无 raw 指针。
   5 个清零点 `0xA6B7A/0xA7E72/0xA8AC6/0xA9186/0xA96B0` 写 0，唯一安装点
   `0xA8B40` 写 `0xA986E`（`ldi #0xA986E` 仅 `0xA8B3C` 一处）；均位于 Task6
   `[0xA6A30,0xA9A4E)`。安装受 `0xA8AA8`（`[0x3F81C]` bit1）/`0xA8AB0`
   （`[0x3F411]` bit3）门控，R282/R283 已证自然 0。
4. O1 启动清零真实 ROM Oracle：`0x80506..0x80520` 6732 字写覆盖索引 40/41，
   两槽归 0 且区外哨兵保持；O2 stub 零桩 Oracle 覆盖自然/bit0 回退/bit1 回调/
   双 pending/使能为 0 反事实；O3 回调 `0xA986E` 512 组 Oracle 0 失配。
5. S5 QEMU IRQ 源审计：全 qemu-fr `.c` 去注释后 35 个 `fr_request_irq` 调用，
   所有默认向量域（含设备默认/诊断 helper 默认关闭）均不含 0x30；当前桥环境
   无 `*_VEC` 覆盖到 0x30。
6. P1/D1–D3：纯函数 dispatch 非恒真；真实 A+B 只读桥（R285–R290 同配置 +
   B tid7 纯函数入口跳板，显式替身）reglog ISR `0x80F8A`/安装点 `0xA8B40`/
   回调 `0xA986E` 全 0，HMP settle/末态 `[0x3F0A0..0x3F0A7]=0`；B 末态零回归；
   D3 以末态 pending/enable/槽值回灌纯函数反事实。

严格只读：零 C/H 改动、零新增环境变量、零 RAM/flag/IRQ/协议帧注入；不宣称
自然双固件联动打通。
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
TBR = 0xFFC00
VEC = 0x30
VEC_SLOT = TBR + (255 - VEC) * 4
STUB = 0x80F8A
SLOT0 = 0x3F0A0
SLOT4 = 0x3F0A4
CB = 0xA986E
FALLBACK = 0x81336
ICR_VEC30 = 0x460
B_TID7_TCB = 0x68000244

NAME = "r291_vec30_80f8a_natural_source"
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


def rom_u32be(arom, addr):
    return struct.unpack_from(">I", arom, addr - A_BASE)[0]


def raw_addr_hits(arom, val, endian):
    b = struct.pack(endian + "I", val)
    out = []
    pos = 0
    while True:
        i = arom.find(b, pos)
        if i < 0:
            break
        out.append(A_BASE + i)
        pos = i + 1
    return out


def u32_hex(v):
    return "0x%08X" % (v & 0xFFFFFFFF)


def is_ins(imap, pc, prefix):
    return imap.get(pc, "").startswith(prefix)


def new_oracle_mem(arom, mmio_end=0x1000):
    mem = fr_emu.Mem()
    mem.mmio_end = mmio_end
    mem.load_rom(A_BASE, arom)
    return mem


def oracle_boot_clear(arom):
    mem = new_oracle_mem(arom)
    mem.wr(SLOT0, 4, 0xAABBCCDD)
    mem.wr(SLOT4, 4, 0x11223344)
    mem.wr(0x3EFFC, 1, 0x11)
    mem.wr(0x3F000, 1, 0xEF)
    mem.wr(0x4592C, 1, 0x22)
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
    hit0 = [(i, a, v) for i, (a, v) in enumerate(stores) if a <= SLOT0 < a + 4]
    hit4 = [(i, a, v) for i, (a, v) in enumerate(stores) if a <= SLOT4 < a + 4]
    return {
        "done": m.pc == 0x80520, "steps": steps, "stores": len(stores),
        "first": stores[0][0] if stores else -1,
        "last": stores[-1][0] if stores else -1,
        "hit0": hit0, "hit4": hit4,
        "slot0": int.from_bytes(bytes(mem.rd(SLOT0 + i, 1) for i in range(4)), "big"),
        "slot4": int.from_bytes(bytes(mem.rd(SLOT4 + i, 1) for i in range(4)), "big"),
        "outside": mem.rd(0x3EFFC, 1),
    }


def oracle_stub_dispatch(arom):
    cases = [
        ("natural", 0x00, 0x00, 0, 0, [], 0x00),
        ("bit0_fallback", 0x01, 0x01, 0, 0, [(0x80FBE, FALLBACK)], 0x00),
        ("bit1_callback", 0x02, 0x02, 0, CB, [(0x80FDE, CB)], 0x00),
        ("both_slots", 0x03, 0x03, 0x812346, CB,
         [(0x80FBA, 0x812346), (0x80FDE, CB)], 0x00),
        ("disabled_cf", 0x03, 0x00, 0x812346, CB, [], 0x03),
    ]
    bad, rows = [], {}
    for tag, p154, p155, slot0, slot4, exp_calls, exp154 in cases:
        mem = new_oracle_mem(arom, mmio_end=0)
        mem.wr(0x154, 1, p154)
        mem.wr(0x155, 1, p155)
        mem.wr(SLOT0, 4, slot0)
        mem.wr(SLOT4, 4, slot4)
        m = fr_emu.Fr(mem, fr_emu.TABLE)
        m.pc = STUB
        m.r[15] = 0x7F000
        calls = []
        m.call_hook = lambda cpu, tgt, pc, _c=calls: (_c.append((pc, tgt)) or True)
        for _ in range(120):
            if m.pc == 0x80FEE:
                break
            m.step()
        got154 = mem.rd(0x154, 1)
        got155 = mem.rd(0x155, 1)
        ok = (m.pc == 0x80FEE and calls == exp_calls and got154 == exp154
              and got155 == p155)
        rows[tag] = {
            "pc": hex(m.pc), "calls": [[hex(a), hex(b)] for a, b in calls],
            "154": hex(got154), "155": hex(got155), "ok": ok,
        }
        if not ok:
            bad.append(rows[tag] | {"tag": tag})
    return len(cases), bad, rows


def cb_model(v, d):
    if v & 0x02:
        return (v | 0x10) & 0xFF, d | 0x01, 0x08
    return v, d, 0


def oracle_callback(arom):
    bad, rows = [], {}
    total = 0
    mem = new_oracle_mem(arom)
    jobs = [(v, 0) for v in range(256)] + [(2, d) for d in range(256)]
    for v, d in jobs:
        mem.wr(0x3F81C, 1, v)
        mem.wr(0x3F81D, 1, d)
        mem.wr(0x3F829, 1, 0)
        m = fr_emu.Fr(mem, fr_emu.TABLE)
        m.pc = CB
        m.r[15] = 0x7F000
        for _ in range(80):
            if m.pc == 0xA9890:
                break
            m.step()
        e_c, e_d, e_9 = cb_model(v, d)
        got = (mem.rd(0x3F81C, 1), mem.rd(0x3F81D, 1), mem.rd(0x3F829, 1))
        total += 1
        if m.pc != 0xA9890 or got != (e_c, e_d, e_9):
            bad.append({"v": v, "d": d, "pc": hex(m.pc), "got": got, "exp": (e_c, e_d, e_9)})
        if (v, d) in ((0, 0), (2, 0), (0xFF, 0), (2, 0xFE), (2, 0xFF)):
            rows["%02x:%02x" % (v, d)] = {
                "got": [hex(x) for x in got], "exp": [hex(x) for x in (e_c, e_d, e_9)],
            }
    return total, bad, rows


def qemu_irq_source_audit():
    def strip_comments(t):
        t = re.sub(r"/\*.*?\*/", "", t, flags=re.S)
        t = re.sub(r"//[^\n]*", "", t)
        return t

    calls = []
    for p in sorted((REPO / "qemu-fr").rglob("*.c")):
        txt = strip_comments(p.read_text(encoding="utf-8", errors="replace"))
        for m in re.finditer(r"fr_request_irq\s*\(([^;]*?)\)\s*;", txt, flags=re.S):
            args = " ".join(m.group(1).split())
            if "CPUArchState" in args or "{" in args:
                continue
            calls.append((str(p.relative_to(REPO)).replace("\\", "/"), args))
    allowed_args = {
        "cpu_env(cs), 0x20u, ctr5c_sock.vec20_lvl",
        "cpu_env(cs), ctr5c_sock.irq_vec, ctr5c_sock.irq_lvl",
        "d->env, 0x1D, 0x10",
        "d->env, 0x1E, 0x10",
        "d->env, 0x21, 0x10",
        "d->env, 0x25, 0x17",
        "d->env, d->vec, d->level",
        "env, 0x18, 0x12",
        "env, 0x1B, 0x12",
        "env, fr_evt2_n_vecs ? fr_evt2_vecs[fr_evt2_idx % fr_evt2_n_vecs] : env->evt2_vec, 0x12",
        "g_cf_ser50->env, 0x3Cu + (unsigned)s->ch, 0x08u",
        "g_cf_ser50->env, vec, s->tick_lvl",
        "s->env, 0x10u + ch, 0x1Au",
        "s->env, D300_DIM_VEC, level",
        "s->env, DISP_VEC, DISP_LEVEL",
        "s->env, SER50_EDGE_VEC_1E, s->edge_lvl",
        "s->env, SER50_EDGE_VEC_1F, s->edge_lvl",
        "s->env, s->dma_vec, s->dma_level",
        "s->env, s->irq_vec, s->irq_level",
        "s->env, s->vec, s->level",
        "s->env, s->vec37, s->level",
        "s->env, s->vec38, s->level",
        "t->env, t->vec, t->lvl",
        "u->env, u->rx_vec, u->rx_lvl",
        "u->env, u->tx_vec, u->tx_lvl",
    }
    got_args = {a for _, a in calls}
    unknown = sorted(got_args - allowed_args)
    missing = sorted(allowed_args - got_args)
    literals_bad = [c for c in calls if "0x30" in c[1].lower()]

    def read(rel):
        return (REPO / rel).read_text(encoding="utf-8", errors="replace")

    def line_has(rel, *needles):
        for ln in read(rel).splitlines():
            if all(n in ln for n in needles):
                return True
        return False

    snippets = [
        ("qemu-fr/hw/fr/nikon_d300.c", "d->vec = (vs && vs[0]) ? (uint8_t)(strtoul(vs, NULL, 0) & 0xFFu) : 0x3Eu;"),
        ("qemu-fr/hw/fr/nikon_d300.c", "uart1->rx_vec = 0x23u;"),
        ("qemu-fr/hw/fr/nikon_d300.c", "uart0->rx_vec = 0x1Bu;"),
        ("qemu-fr/hw/fr/nikon_d300.c", "uart3->rx_vec = 0x24u;"),
        ("qemu-fr/hw/fr/nikon_d300.c", "uart3->tx_vec = (vs && vs[0]) ? (uint8_t)strtoul(vs, NULL, 0) : 0x13u;"),
        ("qemu-fr/hw/fr/nikon_d300.c", "t->vec = (vs && vs[0]) ? (unsigned)strtoul(vs, NULL, 0) : 0x18u;"),
        ("qemu-fr/hw/fr/nikon_d300.c", "t->vec = (vs && vs[0]) ? (unsigned)strtoul(vs, NULL, 0) : 0x3fu;"),
        ("qemu-fr/hw/fr/d300_a_rlt50.c", "s->vec = (vs && vs[0]) ? (uint8_t)strtoul(vs, NULL, 0) : 0x19u;"),
        ("qemu-fr/hw/fr/d300_cf.c", "s->tick_vec = (vec_s && vec_s[0]) ? (unsigned)strtoul(vec_s, NULL, 0) : 0x18u;"),
        ("qemu-fr/hw/fr/d300_cf.c", "d300_cf_one(machine, base_a, 0, img_path, rw, status);"),
        ("qemu-fr/hw/fr/d300_cf.c", "d300_cf_one(machine, base_b, 1, NULL, false, 0x80);"),
        ("qemu-fr/hw/fr/d300_dev5c.c", "s->vec = env_u8(\"D300_DEV5C_VEC\", 0x33);"),
        ("qemu-fr/hw/fr/d300_ctr5c.c", "ctr5c_sock.irq_vec = ctr5c_sock.byte_mode ? IPC_VEC_RX_SM : 0;"),
        ("qemu-fr/hw/fr/d300_clk_misc.c", "s->vec37 = 0x37;"),
        ("qemu-fr/hw/fr/d300_clk_misc.c", "s->vec38 = 0x38;"),
        ("qemu-fr/hw/fr/d300_lcd_dispdone.c", "s->vec = osd_env_u8(\"D300_DISP_DONE_VEC\", 0x25);"),
        ("qemu-fr/hw/fr/d300_lcd_dispdone.c", "s->dma_vec = osd_env_u8(\"D300_DISP_DMA_VEC\", 0x27);"),
        ("qemu-fr/hw/fr/d300_ser50.c", "s->irq_vec = ser50_env_u8(\"D300_SER50_VEC\", SER50_EVT_VEC);"),
        ("qemu-fr/hw/fr/d300_extint.c", "for (ch = 0; ch < 8u; ch++)"),
        ("qemu-fr/hw/fr/d300_b_tick48.c", "s->vec = 0x18;"),
        ("qemu-fr/target/fr/cpu.c", "DEFINE_PROP_UINT64(\"tick-every\", FRCPU, env.tick_every, 0)"),
        ("qemu-fr/target/fr/cpu.c", "DEFINE_PROP_UINT64(\"evt-every\", FRCPU, env.evt_every, 0)"),
        ("qemu-fr/target/fr/cpu.c", "DEFINE_PROP_UINT64(\"evt2-every\", FRCPU, env.evt2_every, 0)"),
        ("qemu-fr/target/fr/cpu.c", "DEFINE_PROP_UINT32(\"evt2-vec\", FRCPU, env.evt2_vec, 0x29)"),
    ]
    miss_sn = [s for s in snippets if s[1] not in read(s[0])]
    defs_ok = (
        line_has("qemu-fr/hw/fr/d300_dim.h", "#define D300_DIM_VEC", "0x3FU")
        and line_has("qemu-fr/hw/fr/d300_ctr5c.c", "#define IPC_VEC_RX_SM", "0x1Bu")
        and line_has("qemu-fr/hw/fr/d300_ser50_internal.h", "#define SER50_EVT_VEC", "0x2C")
        and line_has("qemu-fr/hw/fr/d300_ser50_internal.h", "#define SER50_EDGE_VEC_1E", "0x1E")
        and line_has("qemu-fr/hw/fr/d300_ser50_internal.h", "#define SER50_EDGE_VEC_1F", "0x1F")
        and line_has("qemu-fr/hw/fr/d300_disp.c", "#define DISP_VEC", "0x3F")
    )
    domains = [
        {0x3E}, {0x23}, {0x1B}, {0x24}, {0x13}, {0x18}, {0x3F}, {0x19},
        {0x3C, 0x3D}, {0x33}, {0x00, 0x1B}, {0x20}, {0x37}, {0x38},
        {0x25}, {0x27}, {0x2C}, {0x1E}, {0x1F}, set(range(0x10, 0x18)),
        {0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17},
        {0x1D}, {0x1E}, {0x21}, {0x25}, {0x1B}, {0x18}, {0x29},
    ]
    vec30_in_domains = [sorted(d) for d in domains if 0x30 in d]
    return {
        "call_count": len(calls),
        "unknown_args": unknown, "missing_args": missing,
        "literal_0x30_calls": literals_bad,
        "snip_missing": miss_sn, "defs_ok": defs_ok,
        "vec30_in_domains": vec30_in_domains,
        "calls": [{"file": f, "args": a} for f, a in calls],
    }


def static_oracle_audit(arom):
    imap = disasm_map(arom)
    fr_dis.ANNOTATE = True
    vec_word = rom_u32be(arom, VEC_SLOT)
    raw_le = raw_addr_hits(arom, STUB, "<")
    raw_be = raw_addr_hits(arom, STUB, ">")
    ldi_stub = sorted(pc for pc, t in imap.items() if "#0x80f8a" in t)
    expected_ins = {
        0x80F94: "ldi:20 #0x3f0a0, r4",
        0x80F98: "ldi:20 #0x3f0a4, r8",
        0x80F9C: "ldi:20 #0x154, r0",
        0x80FA0: "btstl #0x1, r0",
        0x80FA4: "ldi:20 #0x155, r0",
        0x80FA8: "btstl #0x1, r0",
        0x80FB0: "bandl #0xe, r0",
        0x80FB2: "ld r4, r0",
        0x80FBA: "call r0",
        0x80FBE: "call op5=0, *886",
        0x80FC4: "btstl #0x2, r0",
        0x80FCC: "btstl #0x2, r0",
        0x80FD4: "bandl #0xd, r0",
        0x80FD6: "ld r8, r0",
        0x80FDE: "call r0",
        0x80FE2: "call op5=0, *850",
        0x80FEE: "reti",
    }
    bad_ins = {hex(k): [imap.get(k), v] for k, v in expected_ins.items() if imap.get(k) != v}
    s1_ok = (
        VEC_SLOT == 0xFFF3C and vec_word == STUB and raw_be == [VEC_SLOT]
        and raw_le == [] and ldi_stub == [] and not bad_ins
    )
    METRICS["S1"] = {
        "vec": VEC, "vec_slot": hex(VEC_SLOT), "word": u32_hex(vec_word),
        "raw_be": [hex(x) for x in raw_be], "raw_le": [hex(x) for x in raw_le],
        "ldi_stub": [hex(x) for x in ldi_stub], "bad_ins": bad_ins,
    }
    check(
        "S1：A 侧向量 0x30 身份——`TBR=0xFFC00`、`vctadr=0xFFF3C` 4B 大端字 `0x00080F8A`；"
        "`0x80F8A` 无 `ldi` 直接引用、raw 指针仅 `0xFFF3C` 一处；stub 检查 `[0x154]`/`[0x155]` "
        "bits0/1、清 pending、取 `[0x3F0A0]/[0x3F0A4]` 间接 call、空槽回退 `0x81336` 并 `reti`",
        s1_ok,
        "slot=%s word=%s raw_be=%s raw_le=%s ldi=%s bad_ins=%s" % (
            hex(VEC_SLOT), u32_hex(vec_word), [hex(x) for x in raw_be],
            [hex(x) for x in raw_le], [hex(x) for x in ldi_stub], bad_ins),
    )

    ldi460 = sorted(pc for pc, t in imap.items() if "#0x460" in t)
    icr_ctx_ok = (
        ldi460 == [0x802DC, 0xF82F2]
        and is_ins(imap, 0x802DA, "ldi:8 #0x1a, r0")
        and is_ins(imap, 0x802E0, "stb r12, r0")
        and is_ins(imap, 0xF82F0, "ldi:8 #0x1a, r0")
        and is_ins(imap, 0xF82F6, "stb r12, r0")
    )
    ldi154 = sorted(pc for pc, t in imap.items() if "#0x154" in t)
    ldi155 = sorted(pc for pc, t in imap.items() if "#0x155" in t)
    exp154 = [0x80364, 0x80F9C, 0x80FAC, 0x80FC0, 0x80FD0, 0xA8B36, 0xF837A]
    exp155 = [0x8035E, 0x80FA4, 0x80FC8, 0xA6B6E, 0xA7E66, 0xA8ABE, 0xA8B42,
              0xA917A, 0xA96A4, 0xF8374]
    startup_zero_ok = (
        is_ins(imap, 0x8035C, "ldi:8 #0x0, r0") and is_ins(imap, 0x8035E, "ldi:20 #0x155, r12")
        and is_ins(imap, 0x80362, "stb r12, r0") and is_ins(imap, 0x80364, "ldi:20 #0x154, r12")
        and is_ins(imap, 0x80368, "stb r12, r0")
        and is_ins(imap, 0xF8372, "ldi:8 #0x0, r0") and is_ins(imap, 0xF8374, "ldi:20 #0x155, r12")
        and is_ins(imap, 0xF8378, "stb r12, r0") and is_ins(imap, 0xF837A, "ldi:20 #0x154, r12")
        and is_ins(imap, 0xF837E, "stb r12, r0")
    )
    s2_ok = (icr_ctx_ok and ldi154 == exp154 and ldi155 == exp155 and startup_zero_ok)
    METRICS["S2"] = {
        "ldi460": [hex(x) for x in ldi460], "ldi154": [hex(x) for x in ldi154],
        "ldi155": [hex(x) for x in ldi155], "icr_ctx_ok": icr_ctx_ok,
        "startup_zero_ok": startup_zero_ok,
    }
    check(
        "S2：ICR `[0x460]=0x1A`（vec 0x30 level 26）仅两处初始化 `0x802DC`/`0xF82F2` 写入；"
        "启动块 `0x8035C..0x80368`/`0xF8372..0xF837E` 将 `[0x154]`/`[0x155]` 清零；"
        "直接 `ldi` 引用分别 7/10 处且集合与 stub/启动/Task6 清零一致",
        s2_ok,
        "ldi460=%s ldi154=%d ldi155=%d icr_ctx=%s startup_zero=%s" % (
            [hex(x) for x in ldi460], len(ldi154), len(ldi155),
            icr_ctx_ok, startup_zero_ok),
    )

    ldi_slot0 = sorted(pc for pc, t in imap.items() if "#0x3f0a0" in t)
    raw_slot0 = raw_addr_hits(arom, SLOT0, "<") + raw_addr_hits(arom, SLOT0, ">")
    s3_ok = ldi_slot0 == [0x80F94] and raw_slot0 == [] and is_ins(imap, 0x80F94, "ldi:20 #0x3f0a0, r4")
    METRICS["S3"] = {"ldi_slot0": [hex(x) for x in ldi_slot0],
                     "raw_slot0": [hex(x) for x in raw_slot0]}
    check(
        "S3：槽 `[0x3F0A0]`（vec 0x30 bit0 分支）全镜像仅 stub `0x80F94` 一处 `ldi` 读取，"
        "无 raw 4B 指针（大小端 0）、无任何写者 → 自然恒为 0，触发时走回退 `0x81336`",
        s3_ok,
        "ldi=%s raw=%s" % ([hex(x) for x in ldi_slot0], [hex(x) for x in raw_slot0]),
    )

    ldi_slot4 = sorted(pc for pc, t in imap.items() if "#0x3f0a4" in t)
    raw_slot4 = raw_addr_hits(arom, SLOT4, "<") + raw_addr_hits(arom, SLOT4, ">")
    exp_slot4 = [0x80F98, 0xA6B76, 0xA7E6E, 0xA8AA4, 0xA9182, 0xA96AC]
    writers = {
        0xA6B7A: (0xA6B74, "ldi:8 #0x0, r0", 0xA6B76, "ldi:20 #0x3f0a4, r12", "st r12, r0", 0),
        0xA7E72: (0xA7E6C, "ldi:8 #0x0, r0", 0xA7E6E, "ldi:20 #0x3f0a4, r12", "st r12, r0", 0),
        0xA8AC6: (0xA8AC4, "ldi:8 #0x0, r0", 0xA8AA4, "ldi:20 #0x3f0a4, r11", "st r11, r0", 0),
        0xA8B40: (0xA8B3C, "ldi:20 #0xa986e, r0", 0xA8AA4, "ldi:20 #0x3f0a4, r11", "st r11, r0", CB),
        0xA9186: (0xA9180, "ldi:8 #0x0, r0", 0xA9182, "ldi:20 #0x3f0a4, r12", "st r12, r0", 0),
        0xA96B0: (0xA96AA, "ldi:8 #0x0, r0", 0xA96AC, "ldi:20 #0x3f0a4, r12", "st r12, r0", 0),
    }
    writer_bad = {}
    for wpc, (vpc, vins, apc, ains, sins, val) in writers.items():
        if not (imap.get(vpc) == vins and imap.get(apc) == ains and imap.get(wpc) == sins):
            writer_bad[hex(wpc)] = [imap.get(vpc), imap.get(apc), imap.get(wpc)]
    in_task6 = all(0xA6A30 <= pc < 0xA9A4E for pc in writers)
    cb_ldi = sorted(pc for pc, t in imap.items() if "#0xa986e" in t)
    cb_raw = raw_addr_hits(arom, CB, "<") + raw_addr_hits(arom, CB, ">")
    cb_ins = {
        0xA9876: "btstl #0x2, r4",
        0xA9878: "beq cc=2, *22",
        0xA987A: "borl #0x1, r5",
        0xA987C: "borh #0x1, r4",
        0xA9890: "ret",
    }
    cb_bad = {hex(k): [imap.get(k), v] for k, v in cb_ins.items() if imap.get(k) != v}
    gate_ok = (
        is_ins(imap, 0xA8AA8, "btstl #0x2, r9") and is_ins(imap, 0xA8AB0, "btstl #0x8, r0")
    )
    s4_ok = (
        ldi_slot4 == exp_slot4 and raw_slot4 == [] and not writer_bad and in_task6
        and cb_ldi == [0xA8B3C] and cb_raw == [] and not cb_bad and gate_ok
    )
    METRICS["S4"] = {
        "ldi_slot4": [hex(x) for x in ldi_slot4],
        "raw_slot4": [hex(x) for x in raw_slot4],
        "writers": {hex(k): {"pc": hex(k), "value": hex(v[5])} for k, v in writers.items()},
        "writer_bad": writer_bad, "in_task6": in_task6,
        "cb_ldi": [hex(x) for x in cb_ldi], "cb_raw": cb_raw, "cb_bad": cb_bad,
        "gate_ok": gate_ok,
    }
    check(
        "S4：槽 `[0x3F0A4]` 生命周期——6 处 `ldi`（stub 读 + Task6 五处）、无 raw 指针；"
        "5 清零点 `0xA6B7A/0xA7E72/0xA8AC6/0xA9186/0xA96B0` 写 0，唯一安装点 `0xA8B40` "
        "写 `0xA986E`（`ldi #0xA986E` 仅 `0xA8B3C`）；全部位于 Task6 且受 `[0x3F81C]` bit1 / "
        "`[0x3F411]` bit3 门控",
        s4_ok,
        "ldi=%s raw=%s writer_bad=%s task6=%s cb_bad=%s gate=%s" % (
            [hex(x) for x in ldi_slot4], [hex(x) for x in raw_slot4],
            writer_bad, in_task6, cb_bad, gate_ok),
    )

    boot = oracle_boot_clear(arom)
    METRICS["O1"] = boot
    check(
        "O1：真实 A ROM 启动清零 Oracle（`0x80506..0x80520`）——%d 字 store（首 `0x%X` 末 `0x%X`），"
        "覆盖 `[0x3F0A0]` 索引 40 / `[0x3F0A4]` 索引 41，两槽归 0 且区外哨兵保持 `0x11`" % (
            boot["stores"], boot["first"], boot["last"]),
        boot["done"] and boot["stores"] == 6732
        and len(boot["hit0"]) == 1 and boot["hit0"][0][0] == 40
        and len(boot["hit4"]) == 1 and boot["hit4"][0][0] == 41
        and boot["slot0"] == 0 and boot["slot4"] == 0 and boot["outside"] == 0x11,
        "done=%s steps=%d stores=%d hit0=%s hit4=%s slot0=%x slot4=%x out=%x" % (
            boot["done"], boot["steps"], boot["stores"], boot["hit0"], boot["hit4"],
            boot["slot0"], boot["slot4"], boot["outside"]),
    )

    n_stub, bad_stub, rows_stub = oracle_stub_dispatch(arom)
    METRICS["O2"] = {"n": n_stub, "bad": bad_stub, "rows": rows_stub}
    check(
        "O2：真实 ROM 零桩执行 `0x80F8A` stub 5 组——自然（无 pending）0 调用；bit0 空槽回退 "
        "`0x81336` 并清 bit0；bit1 调 `[0x3F0A4]=0xA986E` 并清 bit1；双 pending 依次调槽 0/槽 4；"
        "`[0x155]=0` 反事实不清 pending 不调用，0 失配",
        not bad_stub and n_stub == 5,
        "n=%d bad=%s rows=%s" % (n_stub, bad_stub, rows_stub),
    )

    n_cb, bad_cb, rows_cb = oracle_callback(arom)
    METRICS["O3"] = {"n": n_cb, "bad": bad_cb[:4], "rows": rows_cb}
    check(
        "O3：真实 ROM 零桩执行回调 `0xA986E` 512 组（256 个 `[0x3F81C]` × `[0x3F81D]=0` + "
        "`[0x3F81C]=2` × 256 个 `[0x3F81D]`）——bit1=0 原样返回；bit1=1 置 `[0x3F81D]` bit0、"
        "`[0x3F81C]` bit4 与 `[0x3F829]` bit3，0 失配",
        not bad_cb and n_cb == 512,
        "n=%d bad=%s samples=%s" % (n_cb, len(bad_cb), rows_cb),
    )

    qsrc = qemu_irq_source_audit()
    METRICS["S5"] = qsrc
    check(
        "S5：QEMU IRQ 请求源审计——全 qemu-fr `.c` 去注释后 %d 个 `fr_request_irq` 调用，"
        "参数模式全部在 25 条已核默认分支内、0 处字面量 `0x30`；25 条默认向量域（含 CF ch0/1→"
        "0x3C/0x3D、EXTINT ch0..7→0x10..0x17、诊断 helper 默认关闭）均不含 0x30" % qsrc["call_count"],
        qsrc["call_count"] == 35 and not qsrc["unknown_args"] and not qsrc["missing_args"]
        and not qsrc["literal_0x30_calls"] and not qsrc["snip_missing"]
        and qsrc["defs_ok"] and not qsrc["vec30_in_domains"],
        "calls=%d unknown=%s missing=%s lit30=%d snip_missing=%d defs=%s vec30_dom=%s" % (
            qsrc["call_count"], qsrc["unknown_args"], qsrc["missing_args"],
            len(qsrc["literal_0x30_calls"]), len(qsrc["snip_missing"]),
            qsrc["defs_ok"], qsrc["vec30_in_domains"]),
    )
    return imap


def stub_model(pending, enable, slot0, slot4):
    calls = []
    p = pending & 0xFF
    e = enable & 0xFF
    if (p & 0x01) and (e & 0x01):
        p &= 0xFE
        calls.append(slot0 if slot0 else FALLBACK)
    if (p & 0x02) and (e & 0x02):
        p &= 0xFD
        calls.append(slot4 if slot4 else FALLBACK)
    return p, calls


def pure_audit():
    n_cases = 0
    changed = 0
    distinct = set()
    call_cases = 0
    fallback_cases = 0
    callback_cases = 0
    for pending in range(4):
        for enable in range(4):
            for s0 in (0, 0x812346):
                for s4 in (0, CB):
                    p, calls = stub_model(pending, enable, s0, s4)
                    n_cases += 1
                    if p != pending:
                        changed += 1
                    if calls:
                        call_cases += 1
                    if FALLBACK in calls:
                        fallback_cases += 1
                    if CB in calls:
                        callback_cases += 1
                    distinct.add((pending, enable, s0, s4, p, tuple(calls)))
    nat = stub_model(0, 0, 0, 0)
    cf0 = stub_model(3, 3, 0, 0)
    cf4 = stub_model(3, 3, 0, CB)
    cfb = stub_model(3, 3, 0x812346, CB)
    cf_dis = stub_model(3, 0, 0x812346, CB)
    ok = (
        nat == (0, []) and cf0 == (0, [FALLBACK, FALLBACK])
        and cf4 == (0, [FALLBACK, CB]) and cfb == (0, [0x812346, CB])
        and cf_dis == (3, []) and changed == 28 and call_cases == 28
        and fallback_cases == 15 and callback_cases == 8
        and len(distinct) == n_cases
    )
    METRICS["P1"] = {
        "cases": n_cases, "changed_pending": changed, "call_cases": call_cases,
        "fallback_cases": fallback_cases, "callback_cases": callback_cases,
        "nat": [nat[0], [hex(x) for x in nat[1]]],
        "cf0": [cf0[0], [hex(x) for x in cf0[1]]],
        "cf4": [cf4[0], [hex(x) for x in cf4[1]]],
        "cfb": [cfb[0], [hex(x) for x in cfb[1]]],
        "cf_disabled": [cf_dis[0], [hex(x) for x in cf_dis[1]]],
    }
    check(
        "P1：纯函数 dispatch 非恒真——64 组组合中 28 组改变 pending 且产生调用"
        "（至少一次回退的 15 组、至少一次回调的 8 组，结果 64 组互异）；自然 0/0/空槽 0 调用；反事实双 pending 且"
        "使能=3：空槽→`[0x81336,0x81336]`、仅槽4→`[0x81336,0xA986E]`、双槽→"
        "`[0x812346,0xA986E]`；使能=0 反事实不清 pending 不调用",
        ok,
        "cases=%d changed=%d calls=%d fallback=%d cb=%d distinct=%d nat=%s cf0=%s cf4=%s cfb=%s" % (
            n_cases, changed, call_cases, fallback_cases, callback_cases,
            len(distinct), nat, cf0, cf4, cfb),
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
                                "r4": kv.get(4, -1), "r5": kv.get(5, -1),
                                "r7": kv.get(7, -1)})
    return out


def open_hmp(path, tries=50):
    last = None
    for _ in range(tries):
        if os.path.exists(path):
            try:
                return r269.Hmp(path)
            except (ConnectionRefusedError, FileNotFoundError) as exc:
                last = exc
        time.sleep(0.1)
    if last is not None:
        raise last
    raise RuntimeError("monitor socket not ready: " + path)


def parse_slots(hexstr):
    b = bytes.fromhex(hexstr)
    return {
        "bytes": hexstr,
        "slot0": int.from_bytes(b[0:4], "big"),
        "slot4": int.from_bytes(b[4:8], "big"),
        "slot4_high": int.from_bytes(b[4:8], "big"),
    }


def run_bridge_case(arom):
    work = Path(tempfile.mkdtemp(prefix="r291_case_", dir=WORK_ROOT))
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
    a_regpcs = (0x80F8A, 0xA8B40, 0xA986E)
    b_regpcs = (0x17B15A,)
    ag = []
    for i, pc in enumerate(a_regpcs, start=1):
        key = "fr-cpu.reglog-on-pc" if i == 1 else "fr-cpu.reglog-on-pc%d" % i
        ag += ["-global", "%s=0x%X" % (key, pc)]
    ag += [
        "-global", "fr-cpu.reglog-max=200000",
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
    label = "r291_natural"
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
        hb = open_hmp(bmon)
        ha = open_hmp(amon)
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
                        "3f0a0_8": r269.hmp_read(ha, work, 0x3F0A0, 8, "a_slots_s").hex(),
                        "154_2": r269.hmp_read(ha, work, 0x154, 2, "a_154_s").hex(),
                        "3f81c_2": r269.hmp_read(ha, work, 0x3F81C, 2, "a_3f81c_s").hex(),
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
                "3f0a0_8": r269.hmp_read(ha, work, 0x3F0A0, 8, "a_slots_e").hex(),
                "154_2": r269.hmp_read(ha, work, 0x154, 2, "a_154_e").hex(),
                "3f81c_2": r269.hmp_read(ha, work, 0x3F81C, 2, "a_3f81c_e").hex(),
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
    a_reg = parse_a_reg_full(la, a_regpcs)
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
        "b_reg": {hex(p): v for p, v in b_reg.items()},
        "mosi_frames_hex": [f.hex() for _, f in mosi_frames],
        "tramp_done_pc": done_pc,
        "wb_has_vec30": [k for k, v in wb.items() if "VEC" in k.upper() and str(v).lower() in ("0x30", "48")],
    }


def parse_bytes_hex(rec, key):
    if key not in rec:
        return None
    return bytes.fromhex(rec[key])


def dynamic_audit(arom):
    d = run_bridge_case(arom)
    METRICS["dynamic"] = d
    a_reg = d["a_reg"]
    counts = {k: len(v) for k, v in a_reg.items()}
    setb = d["a_bytes"].get("settle", {})
    endb = d["a_bytes"].get("end", {})
    slots_s = parse_slots(setb["3f0a0_8"]) if "3f0a0_8" in setb else None
    slots_e = parse_slots(endb["3f0a0_8"]) if "3f0a0_8" in endb else None
    bits_e = parse_bytes_hex(endb, "154_2")
    ok_d1 = (
        d["bridge_done"] and d["bridge"] and d["bridge"]["phase"] == "spi"
        and d["settle"].get("ok") and d["hijack"].get("tries", 0) >= 1
        and all(counts.get(k, 0) == 0 for k in (hex(0x80F8A), hex(0xA8B40), hex(0xA986E)))
        and slots_s is not None and slots_s["slot0"] == 0 and slots_s["slot4"] == 0
        and slots_e is not None and slots_e["slot0"] == 0 and slots_e["slot4"] == 0
        and not d.get("wb_has_vec30")
    )
    check(
        "D1：真实 A+B 双进程桥只读——phase=spi、settle.ok、tid7 跳板命中；reglog "
        "`0x80F8A/0xA8B40/0xA986E` 命中 %s；HMP settle/末态 `[0x3F0A0..0x3F0A7]`="
        "`%s`/`%s`（两槽均 0，回调未安装、ISR 未进入）；桥环境无 *_VEC=0x30 覆盖" % (
            counts,
            setb.get("3f0a0_8"), endb.get("3f0a0_8")),
        ok_d1,
        "counts=%s settle_slots=%s end_slots=%s bridge=%s a_bytes=%s hmp154_end=%s 3f81c_end=%s" % (
            counts, slots_s, slots_e, d["bridge"], d["a_bytes"],
            endb.get("154_2"), endb.get("3f81c_2")),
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
        "D2：零回归对照——线上应答仍含 `0e03400000ae`，B `D44B..D44E=40 00 00 40`、mode=2、"
        "t7_state=0x100004、done=0、0x17B15A 唤醒命中 >=1 次，与 R285–R290 基线一致",
        ok_d2,
        "snap_b=%s wake_n=%d frames_tail=%s" % (
            d["snap_b"], n_wake, d["mosi_frames_hex"][-2:][0] if len(d["mosi_frames_hex"]) >= 2 else None),
    )

    p154 = bits_e[0] if bits_e and len(bits_e) >= 2 else -1
    e155 = bits_e[1] if bits_e and len(bits_e) >= 2 else -1
    s0 = slots_e["slot0"] if slots_e else -1
    s4 = slots_e["slot4"] if slots_e else -1
    nat_p, nat_calls = stub_model(p154, e155, s0, s4) if p154 >= 0 and e155 >= 0 and s0 >= 0 and s4 >= 0 else (-1, [-1])
    cf0 = stub_model(p154 | 3, e155 | 3, s0, s4)
    cf4 = stub_model(p154 | 3, e155 | 3, s0, CB)
    cfb = stub_model(p154 | 3, e155 | 3, 0x812346, CB)
    cf_dis = stub_model(p154 | 3, 0, 0x812346, CB)
    ok_d3 = (
        p154 >= 0 and e155 >= 0 and s0 >= 0 and s4 >= 0
        and (p154 & 0x03) == 0 and nat_p == p154 and nat_calls == []
        and cf0 == (p154 & 0xFC, [FALLBACK, FALLBACK])
        and cf4 == (p154 & 0xFC, [FALLBACK, CB])
        and cfb == (p154 & 0xFC, [0x812346, CB])
        and cf_dis == (p154 | 3, [])
    )
    check(
        "D3：动态反事实（纯函数）——末态 `[0x154]`/`[0x155]`=`0x%02X`/`0x%02X`、槽=`0x%X`/`0x%X` "
        "回灌自然 0 调用；反事实 pending|3/enable|3 时空槽→`[0x81336,0x81336]`、仅槽4=0xA986E→"
        "`[0x81336,0xA986E]`、双槽→`[0x812346,0xA986E]`；enable=0 反事实不清 pending 不调用" % (
            p154 if p154 >= 0 else 0, e155 if e155 >= 0 else 0, s0 if s0 >= 0 else 0,
            s4 if s4 >= 0 else 0),
        ok_d3,
        "p154=%s e155=%s s0=%s s4=%s nat=%s cf0=%s cf4=%s cfb=%s cf_dis=%s" % (
            hex(p154) if p154 >= 0 else p154, hex(e155) if e155 >= 0 else e155,
            hex(s0) if s0 >= 0 else s0, hex(s4) if s4 >= 0 else s4,
            nat_calls, cf0, cf4, cfb, cf_dis),
    )
    return d


def main():
    global WORK_ROOT
    for p in (QEMU, FWA, FWB):
        if not Path(p).exists():
            print("ENV MISSING:", p, flush=True)
            sys.exit(2)
    WORK_ROOT = tempfile.mkdtemp(prefix="r291_ab_")
    os.environ["TMPDIR"] = WORK_ROOT
    tempfile.tempdir = WORK_ROOT
    fr_dis.ANNOTATE = True
    arom = FWA.read_bytes()
    static_oracle_audit(arom)
    pure_audit()
    dynamic_audit(arom)
    ART_DIR.mkdir(parents=True, exist_ok=True)
    n_pass = sum(1 for r in RESULTS if r["pass"])
    n_fail = len(RESULTS) - n_pass
    artifact = {
        "round": 291, "pass": n_pass, "fail": n_fail, "results": RESULTS,
        "notes": NOTES[:80], "metrics": METRICS,
    }
    ART_JSON.write_text(json.dumps(artifact, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("\nSUMMARY pass=%d fail=%d artifact=%s" % (n_pass, n_fail, ART_JSON), flush=True)
    sys.exit(0 if n_fail == 0 else 1)


if __name__ == "__main__":
    main()
