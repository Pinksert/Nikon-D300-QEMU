#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r312_a_valid_uart1_frame_task1_producer_branch_closure.py — R312（P1 §1）

承接 R311 留问“默认窗口 Task 1 门 `[0x3F0EB]` bit2=0 导致 `0x81C36/0x81C52/0x82650`
全 0”，本轮静态/纯模型/真实 A ROM Oracle 串联 R259/R260 的外部 UART1 合法加和校验帧
因果链与 R311 的位图生产分支，并在真实双机桥做两组对照：默认 CF/CIS22/TIMER 窗口证明
`0x81366` 到达但生产分支未执行；按 R260 preload-pause 配方送入外部 UART1 all8 合法帧
则复测当前 HEAD 的历史非可复现边界（停在 c01，未进入 Task 1/生产分支）。

验证组成：
- P1：合法加和帧属性（all8=`13×0x08+0x98`、all0=`14×0x00`、翻位失败）。
- P2：四段因果链纯模型 64 组穷举 + 5 项反事实非恒真。
- S1–S3：A ROM 锚点与唯一 writer/调用点静态闭包（`0x8E646/0x8E692/0x8E6AA/0x8E83C/
  0x99776..0x99782`、`0x8155A..0x8156C`、`0x81366..0x81C7C`、`0x81874..0x818C0`、
  `0xA142C..0xA14D4`）。
- O1：真实 A ROM Oracle 从 `0x8155A` 执行 4 组（bit3∈{0,8}×初值∈{0x00,0x68}），检验
  `[0x3F0EB]` bit2 置位/清零与分支路径。
- D1：真实双机桥默认 CF/CIS22/TIMER 观察窗（零外部帧脚本，零 RAM/flag/IRQ 注入）：
  `0x81366=1`、`0x81C36=0`、`0xA14CC=0`，STW `[0x3F8CC]` bit2 从未置位。
- D2：同一桥接底座改用 R260 preload-pause 外部 UART1 all8 合法帧脚本（零 RAM/flag/IRQ
  注入），对照当前 HEAD 是否复现 R260 历史成功；记录实际 phase/b_count/PC/STW 事实，
  不将历史成功当作本轮成功。
- CF：纯模型、ROM Oracle 与 D1/D2 动态组间反事实均非恒真。

纯只读取证：零 C/H 改动、零新增环境变量、零客户机 RAM/flag/IRQ/槽值注入；外部激励仅
通过 UART1 外部 Unix socket 发送固定 14 字节加和合法帧，不宣称自然外设事件源或 A↔B
IPC 自然打通，P1 §1 仍 [OPEN]。
"""
from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(REPO / "emu"))

import fr_dis  # noqa: E402
import fr_emu  # noqa: E402
import probe_r259_checksum_valid_uart1_frames_task1_task6_gate as r259  # noqa: E402
import probe_r260_task1_post_wait_chain_task6_mode4_dispatch as r260  # noqa: E402
import probe_r268_cmd0d_fs_crc_producer_chain as r268  # noqa: E402
import probe_r269_cmd0d_live_ab_bridge_handoff as r269  # noqa: E402
import probe_r293_3f0ea_bit1_writer_chain as r293  # noqa: E402
import probe_r299_a_selector_cd_upstream_closure as r299  # noqa: E402
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402

BASE = 0x80000
QEMU = r268.QEMU
FWA = r268.FWA
FWB = r268.FWB
r255 = r259.r255
p147 = r259.p147

NAME = "r312_a_valid_uart1_frame_task1_producer_branch_closure"
ART_DIR = REPO / "results" / "analysis" / "artifacts" / NAME
ART_JSON = ART_DIR / (NAME + ".json")
R260_ART = (REPO / "results" / "analysis" / "artifacts" /
            "r260_task1_post_wait_chain_task6_mode4_dispatch" /
            "r260_task1_post_wait_chain_task6_mode4_dispatch.json")

RESULTS = []
METRICS = {}
WORK_ROOT = None


def check(name, cond, detail=""):
    RESULTS.append({"name": name, "pass": bool(cond),
                    "detail": str(detail)[:4000]})
    print(("PASS " if cond else "FAIL ") + name, flush=True)
    if detail and not cond:
        print("  detail:", str(detail)[:1200], flush=True)


def range_lines(arom, lo, hi):
    out = {}
    for line in fr_dis.disasm_addr(arom, lo, hi, BASE):
        s = " ".join(str(line).strip().lower().split())
        tok = s.split()
        if not tok:
            continue
        try:
            pc = int(tok[0], 16)
        except ValueError:
            continue
        out[pc] = s
    return out


def has(ann, pc, needle):
    return needle.lower() in ann.get(pc, "")


def raw_ptr_sites(arom, val):
    be = val.to_bytes(4, "big")
    le = val.to_bytes(4, "little")
    out = {"be": 0, "le": 0}
    for i in range(0, len(arom) - 3):
        b = arom[i:i + 4]
        if b == be:
            out["be"] += 1
        if b == le:
            out["le"] += 1
    return out


def make_frame_14(pb):
    return r259.make_valid_frame(14, pb)


def checksum_ok(frame, n=None):
    if n is None:
        n = len(frame)
    return (sum(frame[:n]) & 0xFF) == 0


def chain_model(sum_ok, frame_bit3, sticky7, ea_bits, bitmap0):
    """四段因果链纯模型：校验拷贝→bit3 门→Task1 bit2 门→位图生产分支。"""
    copy_open = bool(sum_ok and not sticky7)
    gate3 = bool(copy_open and frame_bit3)
    eb2 = 1 if gate3 else 0
    if not eb2:
        return {"copy_open": copy_open, "gate3": 0, "eb2": 0,
                "producer": 0, "bitmap_bit2": int(bool(bitmap0 & 4)),
                "f252_bit2": 0}
    if ea_bits & 0x0A:
        return {"copy_open": copy_open, "gate3": 1, "eb2": 1,
                "producer": 0, "bitmap_bit2": int(bool(bitmap0 & 4)),
                "f252_bit2": 0}
    if bitmap0 & 4:
        return {"copy_open": copy_open, "gate3": 1, "eb2": 1,
                "producer": 0, "bitmap_bit2": 1, "f252_bit2": 0}
    return {"copy_open": copy_open, "gate3": 1, "eb2": 1,
            "producer": 1, "bitmap_bit2": 1, "f252_bit2": 1}


def pure_audit():
    aromatic = r259.ROM_A
    f8 = make_frame_14(0x08)
    f0 = make_frame_14(0x00)
    f_bad = bytes([0x08] * 13 + [0x98 ^ 0x01])
    bytes_ok = (
        len(f8) == 14 and len(f0) == 14 and checksum_ok(f8)
        and checksum_ok(f0) and not checksum_ok(f_bad)
        and all(b & 0x08 for b in f8) and all((b & 0x08) == 0 for b in f0)
        and f8 == bytes([0x08] * 13 + [0x98])
        and f0 == bytes([0x00] * 14)
    )
    METRICS["P1"] = {"f8": list(f8), "f0": list(f0),
                     "sum8": sum(f8) & 0xFF, "sum0": sum(f0) & 0xFF,
                     "bad": checksum_ok(f_bad), "ok": bytes_ok,
                     "rom_len": len(aromatic)}
    check("P1：合法加和帧属性——all8=`13×0x08+0x98`（14B，全字节 bit3=1，和 mod 256=0）与 "
          "all0=`14×0x00`（全字节 bit3=0，和 mod 256=0）均校验通过；all8 末字节翻 1 位即失败",
          bytes_ok, METRICS["P1"])

    combos = []
    bad = []
    for sum_ok in (0, 1):
        for f3 in (0, 1):
            for sticky in (0, 1):
                for ea in (0, 2, 8, 0x0A):
                    for bm in (0, 4):
                        o = chain_model(sum_ok, f3, sticky, ea, bm)
                        combos.append((sum_ok, f3, sticky, ea, bm, o))
                        exp_copy = bool(sum_ok and not sticky)
                        exp_gate3 = int(exp_copy and f3)
                        exp_eb2 = exp_gate3
                        exp_prod = int(exp_eb2 and not (ea & 0x0A)
                                       and not (bm & 4))
                        exp_bm = 1 if (bm & 4 or exp_prod) else 0
                        exp_f252 = 1 if exp_prod else 0
                        if (int(o["copy_open"]), o["gate3"], o["eb2"],
                                o["producer"], o["bitmap_bit2"],
                                o["f252_bit2"]) != (int(exp_copy), exp_gate3,
                                                    exp_eb2, exp_prod,
                                                    exp_bm, exp_f252):
                            bad.append((sum_ok, f3, sticky, ea, bm, o))
    prod_n = sum(1 for x in combos if x[5]["producer"])
    cf = (
        chain_model(1, 1, 0, 0, 0) != chain_model(0, 1, 0, 0, 0)
        and chain_model(1, 1, 0, 0, 0) != chain_model(1, 0, 0, 0, 0)
        and chain_model(1, 1, 0, 0, 0) != chain_model(1, 1, 0, 2, 0)
        and chain_model(1, 1, 0, 0, 0) != chain_model(1, 1, 0, 0, 4)
        and chain_model(1, 1, 1, 0, 0)["copy_open"] is False
    )
    ok = len(combos) == 64 and not bad and prod_n == 1 and cf
    METRICS["P2"] = {"total": len(combos), "bad": bad[:3],
                     "producer": prod_n, "cf": cf, "ok": ok}
    check("P2：四段因果链纯模型穷举 64 组（sum_ok×frame_bit3×sticky7×ea∈{0,2,8,0xA}×"
          "bitmap bit2∈{0,4}）0 失配；仅 sum_ok=1∧sticky7=0∧frame_bit3=1∧EA bit1/3=0∧"
          "bitmap bit2=0 的 1 组触发 producer 并置 bitmap/f252 bit2；5 项反事实均非恒真",
          ok, METRICS["P2"])


def static_audit(arom):
    a = range_lines(arom, 0x8E600, 0x8E890)
    b = range_lines(arom, 0x81550, 0x81574)
    c = range_lines(arom, 0x81360, 0x81F00)
    d = range_lines(arom, 0xA142C, 0xA14DC)
    e = range_lines(arom, 0x99760, 0x99790)

    s1 = [
        (0x8E642, "#0x6, r0"), (0x8E646, "btstl #0x4, r0"),
        (0x8E648, "beq"), (0x8E648, "0x08e692"),
        (0x8E692, "borh #0x8, r9"), (0x8E694, "btsth #0x8, r9"),
        (0x8E696, "bne"), (0x8E696, "0x08e6ae"),
        (0x8E6AA, "call:d"), (0x8E6AA, "0x08e83c"),
        (0x8E6AC, "ld r10, r4"),
        (0x8E83C, "#0x3ff94, r6"), (0x8E848, "btsth #0x8, r5"),
        (0x8E84A, "0x08e87c"), (0x8E84C, "btstl #0x4, r5"),
        (0x8E84E, "0x08e87c"), (0x8E862, "ld r6, r1"),
        (0x8E866, "add #0x1, r1"), (0x8E868, "st r6, r1"),
        (0x8E86C, "ldub r1, r1"), (0x8E870, "stb r0, r1"),
        (0x99776, "#0x3fdf6, r5"), (0x9977A, "#0x1, r13"),
        (0x9977C, "ldub r5, r0"), (0x9977E, "#0x3f7b5, r4"),
        (0x99782, "stb r4, r0"),
    ]

    def get_e(pc):
        return e if 0x99700 <= pc < 0x99800 else a

    s1_ok = all(has(get_e(pc), pc, nd) for pc, nd in s1)
    METRICS["S1"] = {"anchors": len(s1),
                     "miss": [(hex(pc), nd) for pc, nd in s1
                              if not has(get_e(pc), pc, nd)]}
    check("S1：A ROM 有效帧拷贝门与位3搬运锚点全中——`0x8E646 btstl #4,[0x6]` 失败经 "
          "`0x8E692 borh #8,r9`/`0x8E694/696 bne→0x8E6AE` 跳过 `0x8E6AA call:d 0x8E83C`；"
          "`0x8E83C` 经 `[0x3FF94]` 逐字节写 0x3FDF6；`0x99776..0x99782` 把 `[0x3FDF6+1]` "
          "复制到 `[0x3F7B5]`",
          s1_ok, METRICS["S1"])

    s2 = [
        (0x8155A, "#0x3f7b5, r0"), (0x8155E, "btstl #0x8, r0"),
        (0x81560, "bne:d"), (0x81560, "0x08156a"),
        (0x81562, "mov r8, r0"), (0x81564, "add #0x1, r0"),
        (0x81566, "bandl #0xb, r0"), (0x81568, "bra"),
        (0x81568, "0x08156e"), (0x8156A, "add #0x1, r0"),
        (0x8156C, "borl #0x4, r0"),
        (0x81366, "btstl #0x4, r0"), (0x81368, "bne"),
        (0x81368, "0x081374"), (0x81374, "call:d"),
        (0x81374, "0x081a2c"), (0x81376, "#0x1, r8"),
        (0x81388, "call"), (0x81388, "0x081b2a"),
    ]

    def s2_get(pc):
        return b if 0x81550 <= pc < 0x81570 else c

    s2_ok = all(has(s2_get(pc), pc, nd) for pc, nd in s2)
    METRICS["S2"] = {"anchors": len(s2),
                     "miss": [(hex(pc), nd) for pc, nd in s2
                              if not has(s2_get(pc), pc, nd)]}
    check("S2：Task 1 bit3 门到 bit2 门锚点全中——`0x8155A ldi 0x3F7B5`/`0x8155E btstl #8`/"
          "`0x81560 bne:d→0x8156A`，延迟槽 `0x81562 mov r8,r0`；bit3=1 走 `0x8156A add #1`/"
          "`0x8156C borl #4` 置 `[0x3F0EB]` bit2；`0x81366 btstl #4`/`0x81368 bne→0x81374`/"
          "`0x81374 call:d→0x81A2C`（延迟槽 r8=1）/`0x81388 call→0x81B2A`",
          s2_ok, METRICS["S2"])

    s3 = [
        (0x81B4A, "call"), (0x81B4A, "0x081bf4"),
        (0x81BFA, "#0x3f0ea, r8"), (0x81BFE, "#0x3f7b5, r9"),
        (0x81C0E, "btstl #0x2, r8"), (0x81C10, "bne"),
        (0x81C12, "btstl #0x8, r8"), (0x81C14, "bne"),
        (0x81C36, "#0x3f8cc, r0"), (0x81C3A, "btstl #0x4, r0"),
        (0x81C3C, "bne:d"), (0x81C3E, "#0x1, r4"),
        (0x81C52, "call:d"), (0x81C52, "0x081874"),
        (0x81C54, "#0x1, r4"), (0x81C56, "bra"),
        (0x81C58, "#0x1, r4"), (0x81C5E, "bandl #0xb, r8"),
        (0x81C64, "call r12"), (0x81C7C, "int #0x40"),
        (0x81874, "st r8"), (0x8187C, "#0x9, r4"),
        (0x8187E, "#0x9f, r5"), (0x81882, "#0xd1, r12"),
        (0x81886, "int #0x40"), (0x81888, "#0x1, r4"),
        (0x8188A, "#0x19, r5"), (0x8188C, "#0x82320, r6"),
        (0x81890, "call"), (0x81896, "#0x1, r13"),
        (0x8189A, "beq"), (0x8189C, "borh #0x4, r0"),
        (0x818A0, "bandh #0xb, r0"), (0x818A2, "#0xa142c, r12"),
        (0x818A6, "call:d"), (0x818A8, "#0x1, r4"),
        (0x818B0, "#0x9, r5"), (0x818B2, "#0x60, r6"),
        (0x818B4, "#0x2, r7"), (0x818B8, "int #0x40"),
    ]
    s3_ok = all(has(c, pc, nd) for pc, nd in s3)
    d_ok = (
        has(d, 0xA142C, "#0x3f8cc, r0")
        and has(d, 0xA1430, "btstl #0x4, r0")
        and has(d, 0xA1494, "cmp #0x0, r4")
        and has(d, 0xA1496, "bne")
        and has(d, 0xA14C8, "#0x3f8cc, r0")
        and has(d, 0xA14CC, "borl #0x4, r0")
        and has(d, 0xA14CE, "#0x3f252, r0")
        and has(d, 0xA14D2, "borl #0x4, r0")
        and has(d, 0xA14D4, "ret")
    )
    calls_81874 = [pc for pc, s in c.items()
                   if "0x081874" in s and ("call" in s or "jmp" in s)]
    calls_a142c = [pc for pc, s in c.items()
                   if "0xa142c" in s and ("call" in s or "ldi" in s)]
    ptr_eb = raw_ptr_sites(arom, 0x3F0EB)
    s3_full = (
        s3_ok and d_ok
        and calls_81874 == [0x81C52, 0x81EDC]
        and calls_a142c == [0x818A2]
    )
    METRICS["S3"] = {"anchors": len(s3), "s3_ok": s3_ok, "d_ok": d_ok,
                     "calls_81874": [hex(x) for x in calls_81874],
                     "calls_a142c": [hex(x) for x in calls_a142c],
                     "raw_ptr_3f0eb": ptr_eb}
    check("S3：生产分支与返回路径静态闭包——`0x81B4A call 0x81BF4`→EA bit1/3 旁路或 "
          "`0x81C36 btstl #4`→清零 `0x81C52 call:d 0x81874`（延迟槽 r4=1）→"
          "`0x8189C/0x818A0` 按 arg 置清 EA bit6→`0x818A2 ldi 0xA142C,r12; 0x818A6 call:d`"
          "（延迟槽 `0x818A8 ldi #1,r4`）→`0xA14CC/0xA14D2` 置 `[0x3F8CC]`/`[0x3F252]` "
          "bit2→返回 `0x81C5E bandl/0x81C64 call r12`→`0x81C7C int #0x40`；`0x81874` 直接调用点"
          "仅 `0x81C52/0x81EDC`，`0x818A2` 为 `0xA142C` 唯一 `ldi` 引用点，`[0x3F0EB]` 无 "
          "32 位 raw 指针",
          s3_full, METRICS["S3"])


def oracle_setup(arom, bit3, eb_init):
    mem = fr_emu.Mem()
    mem.mmio_end = 0
    mem.load_rom(BASE, arom)
    mem.wr(0x3F7B5, 1, bit3)
    mem.wr(0x3F0EB, 1, eb_init)
    m = fr_emu.Fr(mem, fr_emu.TABLE)
    m.r[8] = 0x3F0EA
    m.r[13] = 0x7F000
    m.r[14] = 0
    m.r[15] = 0x7F000
    return mem, m


def oracle_gate_run(arom, bit3, eb_init):
    mem, m = oracle_setup(arom, bit3, eb_init)
    m.pc = 0x8155A
    path = []
    for _ in range(200):
        path.append(m.pc)
        if m.pc == 0x8156E:
            break
        if m.pc < BASE or m.pc >= BASE + len(arom):
            break
        m.step()
    return mem, m, path


def oracle_audit(arom):
    rows = []
    bad = []
    for bit3 in (0x00, 0x08):
        for eb_init in (0x00, 0x68):
            mem, m, path = oracle_gate_run(arom, bit3, eb_init)
            out = mem.rd(0x3F0EB, 1)
            exp = (eb_init | 0x04) if bit3 else (eb_init & 0xFB)
            ok = (m.pc == 0x8156E and out == exp
                  and (0x8156C in path) == bool(bit3)
                  and (0x81566 in path) == (not bit3)
                  and 0x8155A in path and 0x8155E in path)
            row = {"bit3": hex(bit3), "eb_init": hex(eb_init),
                   "pc": hex(m.pc), "out": hex(out), "exp": hex(exp),
                   "has_8156c": 0x8156C in path, "has_81566": 0x81566 in path,
                   "ok": ok}
            rows.append(row)
            if not ok:
                bad.append(row)
    cf = (
        oracle_gate_run(arom, 0x08, 0x68)[0].rd(0x3F0EB, 1) !=
        oracle_gate_run(arom, 0x00, 0x68)[0].rd(0x3F0EB, 1)
        and oracle_gate_run(arom, 0x08, 0x00)[0].rd(0x3F0EB, 1) !=
        oracle_gate_run(arom, 0x00, 0x00)[0].rd(0x3F0EB, 1)
    )
    ok = len(rows) == 4 and not bad and cf
    METRICS["O1"] = {"rows": rows, "bad": bad[:2], "cf": cf, "ok": ok}
    check("O1：真实 A ROM Oracle 从 `0x8155A` 执行 4 组（bit3∈{0,8}×[0x3F0EB]初值∈"
          "{0x00,0x68}）——bit3=0 走 `0x81566 bandl #0xB` 清 bit2（0x00/0x68 保持或清后不变），"
          "bit3=1 走 `0x8156C borl #4` 置 bit2（0x04/0x6C），全停 `0x8156E`；反事实 bit3 "
          "翻转输出不同=%s",
          ok, METRICS["O1"])


def _r311_base_config():
    work = Path(tempfile.mkdtemp(prefix="r312_cf_", dir=WORK_ROOT))
    fat_img = work / "fat.img"
    r268.build_image(fat_img, [("A3000111", "BIN", FWA.read_bytes())])
    wb = {
        "D300_CF": "1", "D300_CF_IMG": str(fat_img), "D300_CF_RW": "1",
        "D300_FW_STAGE": "1", "D300_SER50_IRQ": "1",
        "D300_TIMER_TICK": "1", "D300_TIMER_MS": "2",
        "D300_TIMER_LVL": "0x12", "D300_TIMER_MAX": "200000",
        "D300_FW_DEV": "1", "D300_CTR5C_SPI_GATE_NATURAL": "1",
        "D300_FLASH": "1", "D300_FLASH_IMG": str(work / "flash.img"),
        "D300_EXPEED": "1", "D300_EXPEED_BUS_OTHER": "1",
        "D300_CF_CIS22": "1",
        "D300_FW_PEER": "0", "D300_FW_PEER_LOG": "0", "D300_B_TICK48": "0",
    }
    wa = r269.r262_wa()
    return wa, wb


def _r260_wa_wb():
    wb = dict(p147.ZERO_W_B)
    wb.pop("D300_TIMER_TICK", None)
    wb.pop("D300_CF", None)
    wb["D300_B_TICK48"] = "1"
    wa = dict(p147.ZERO_W_A)
    wa.update({
        "D300_A_D582": "1", "D300_A_DMA208": "1",
        "D300_A_DMA208_DELAY_US": "20000",
        "D300_A_FRT_BE": "1", "D300_A_FRT_BE_LOG": "1",
        "D300_A_FRT_BE_PERIOD_US": "1000",
        "D300_A_SER560": "1", "D300_A_SER560_LOG": "1",
        "D300_A_SER560_DELAY_US": "200",
        "D300_A_EXTINT": "1", "D300_A_EXTINT_DRV": "1",
        "D300_A_EXTINT_DRV_MASK": "0x08",
        "D300_A_EXTINT_DRV_HALF_US": "1000", "D300_A_EXTINT_INT": "0x04",
        "D300_A_EXTINT_HS": "1", "D300_A_UART_RIE_RX": "1",
        "D300_A_UART3_TX_IRQ": "0", "D300_A_TICK2": "0",
        "D300_TIMER2_MAX": "0", "D300_A_FRT_BE_LATCH": "1",
    })
    return wa, wb


def _parse_run(label, mode, pcs, stw_addr, r, la, script_total_bytes):
    lines = (Path(la).read_text(encoding="utf-8", errors="replace").splitlines()
             if la and os.path.exists(la) else [])
    a_reg = r293.parse_a_reg_full(la, pcs)
    a_stw = r299.parse_a_stw_range(la, stw_addr, stw_addr + 1)
    rx80 = sum(1 for l in lines if "FR-A-UART[0x00080]: rx 0x" in l)
    out = {
        "label": label, "mode": mode,
        "phase": r.get("phase"), "error": r.get("error"),
        "b_count": r.get("b_count"),
        "rx80": rx80, "script_total_bytes": script_total_bytes,
        "counts": {hex(pc): len(a_reg.get(pc, [])) for pc in pcs},
        "first_steps": {hex(pc): (a_reg[pc][0]["steps"]
                                 if a_reg.get(pc) else None)
                        for pc in pcs},
        "stw_addr": hex(stw_addr),
        "stw_n": len(a_stw),
        "stw_rows": [{k: (hex(v) if k in ("pc", "addr") else v)
                      for k, v in row.items()} for row in a_stw[:24]],
        "stw_bit2_set_pcs": sorted(set(
            hex(row["pc"]) for row in a_stw
            if (row["old"] & 4) == 0 and (row["new"] & 4) == 4)),
        "stw_any_bit2_set": any((row["new"] & 4) == 4 for row in a_stw),
        "a_stw_raw": a_stw,
    }
    return out


def run_default_cf(label, pcs, stw_addr):
    wa, wb = _r311_base_config()
    ag = []
    for i, pc in enumerate(pcs, start=1):
        key = "fr-cpu.reglog-on-pc" if i == 1 else "fr-cpu.reglog-on-pc%d" % i
        ag += ["-global", "%s=0x%X" % (key, pc)]
    ag += ["-global", "fr-cpu.reglog-max=200000",
           "-global", "fr-cpu.stw-addr=0x%X" % stw_addr,
           "-global", "fr-cpu.stw-len=1",
           "-global", "fr-cpu.stw-max=200000"]
    br = SpiDuplexBridge(
        str(QEMU), str(FWA), str(FWB), runtime_a=2.45, runtime_b=25.0,
        reg_pc="0xAD0B0", miso_fifo=False, spi_clock_ms=None,
        a_globals=ag, watch_a=wa, watch_b=wb,
        a_uart1_late_pairs=12, a_uart1_late_start_s=12.0,
        a_uart1_late_period_s=2.0,
    )
    r = br.run(label=label)
    return _parse_run(label, "default_cf", pcs, stw_addr, r,
                      r.get("a_log", ""), None)


def run_r260_all8(label, pcs, stw_addr):
    wa, wb = _r260_wa_wb()
    script, total = r260.make_early_script(0x08)
    ag = r255._clean_globals(pcs)
    ag += ["-global", "fr-cpu.stw-addr=0x%X" % stw_addr,
           "-global", "fr-cpu.stw-len=1",
           "-global", "fr-cpu.stw-max=400000"]
    br = SpiDuplexBridge(
        str(QEMU), str(FWA), str(FWB), runtime_b=r260.RUNTIME_B,
        reg_pc="0x%X" % pcs[0], a_globals=ag, watch_a=wa, watch_b=wb,
        a_uart1_custom_script=script,
        a_uart1_late_pairs=0, a_uart1_late_start_s=40.0,
        a_uart1_late_period_s=2.0, a_uart1_late_burst=1,
        a_uart1_preload_pause=True,
    )
    r = br.run(label=label)
    return _parse_run(label, "r260_all8", pcs, stw_addr, r,
                      r.get("a_log", ""), total)


def dynamic_audit():
    d1 = run_default_cf("d1_default_cf", (0x81366, 0x81C36, 0xA14CC),
                        0x3F8CC)
    print("  run", d1["label"], "phase=", d1["phase"],
          "b=", d1["b_count"], "cnts=", d1["counts"],
          "stw_n=", d1["stw_n"], "set_pcs=", d1["stw_bit2_set_pcs"],
          flush=True)
    c1 = d1["counts"]
    d1_ok = (
        d1["phase"] == "spi"
        and c1.get(hex(0x81366), 0) >= 1
        and c1.get(hex(0x81C36), 0) == 0
        and c1.get(hex(0xA14CC), 0) == 0
        and d1["stw_any_bit2_set"] is False
        and d1["stw_bit2_set_pcs"] == []
        and d1["stw_n"] >= 1
        and (d1["b_count"] or 0) > 100
    )
    METRICS["D1"] = {k: v for k, v in d1.items() if k != "a_stw_raw"}
    METRICS["D1"]["ok"] = d1_ok
    check("D1：真实双机桥默认 CF/CIS22/TIMER 窗口（无外部帧脚本、零 RAM/flag/IRQ 注入）——"
          "phase=%s、b_count=%s>100；`0x81366`=%s 次≥1（Task 1 到达 bit2 门）、"
          "`0x81C36`=%s 次=0、`0xA14CC`=%s 次=0；STW `[0x3F8CC]` 命中 %d 条但 bit2 从未置位=%s"
          "（set_pcs=%s），证明默认窗口卡在 `[0x3F0EB]` bit2=0 而到不了 R311 生产分支"
          % (d1["phase"], d1["b_count"], c1.get(hex(0x81366)),
             c1.get(hex(0x81C36)), c1.get(hex(0xA14CC)), d1["stw_n"],
             not d1["stw_any_bit2_set"], d1["stw_bit2_set_pcs"]),
          d1_ok, {k: v for k, v in METRICS["D1"].items() if k != "stw_rows"})

    d2 = run_r260_all8("d2_r260_all8", (0x8156C, 0x81374, 0x81C36),
                       0x3F8CC)
    print("  run", d2["label"], "phase=", d2["phase"],
          "b=", d2["b_count"], "rx80=", d2["rx80"],
          "cnts=", d2["counts"], "stw_n=", d2["stw_n"],
          "set_pcs=", d2["stw_bit2_set_pcs"], flush=True)
    c2 = d2["counts"]
    hist = {}
    if R260_ART.exists():
        hd = json.loads(R260_ART.read_text(encoding="utf-8"))
        runs = hd.get("dynamic", {}).get("runs", {})
        for k in ("post_all8_r0", "post_all8_r1"):
            if k in runs:
                hv = runs[k]
                hist[k] = {"phase": hv.get("phase"),
                           "b_count": hv.get("b_count"),
                           "rx80": hv.get("rx80"),
                           "counts": hv.get("counts")}
    d2_ok = (
        d2["rx80"] > 0
        and all(c2.get(hex(p), 0) == 0
                for p in (0x8156C, 0x81374, 0x81C36))
        and d2["stw_any_bit2_set"] is False
        and d2["stw_bit2_set_pcs"] == []
        and d2["phase"] != "spi"
        and (d2["b_count"] or 0) < 20
        and len(hist) == 2
    )
    METRICS["D2"] = {k: v for k, v in d2.items() if k != "a_stw_raw"}
    METRICS["D2"]["historical_r260"] = hist
    METRICS["D2"]["ok"] = d2_ok
    check("D2：当前 HEAD 用 R260 preload-pause 外部 UART1 all8 合法帧脚本复测历史成功配方——"
          "实际 phase=%s、b_count=%s<20、rx80=%d>0（外部帧确已进入 UART 模型）；"
          "`0x8156C`=%s、`0x81374`=%s、`0x81C36`=%s 全 0，STW `[0x3F8CC]` bit2 从未置位；"
          "历史 R260 artifact `post_all8_r0/r1` 记录为 phase=spi b=%s/%s 且三 PC 各 1 次，"
          "当前不可复现，如实登记为边界而非成功"
          % (d2["phase"], d2["b_count"], d2["rx80"], c2.get(hex(0x8156C)),
             c2.get(hex(0x81374)), c2.get(hex(0x81C36)),
             hist.get("post_all8_r0", {}).get("b_count"),
             hist.get("post_all8_r1", {}).get("b_count")),
          d2_ok, {k: v for k, v in METRICS["D2"].items() if k != "stw_rows"})

    cf_pure = METRICS.get("P2", {}).get("cf") is True
    cf_oracle = METRICS.get("O1", {}).get("cf") is True
    cf_dyn = (
        d1["phase"] == "spi" and d1["counts"].get(hex(0x81366), 0) >= 1
        and d2["counts"].get(hex(0x81366), 0) == 0
        and d1["b_count"] != d2["b_count"]
        and d2["rx80"] > 0
    )
    METRICS["CF"] = {"pure": cf_pure, "oracle": cf_oracle, "dynamic": cf_dyn}
    check("CF：反事实非恒真——纯模型 P2 的 sum_ok/frame_bit3/EA/bitmap/sticky 切换、ROM Oracle "
          "O1 的 bit3 翻转均改变输出；动态 D1 默认窗口 `0x81366`=%s≥1 且 b_count=%s "
          "vs D2 外部 all8 窗口 `0x81366`=%s=0 且 phase=%s/b_count=%s/rx80=%s>0，"
          "证明两组对照有区分力"
          % (d1["counts"].get(hex(0x81366)), d1["b_count"],
             d2["counts"].get(hex(0x81366)), d2["phase"], d2["b_count"],
             d2["rx80"]),
          cf_pure and cf_oracle and cf_dyn,
          {"pure": cf_pure, "oracle": cf_oracle, "dynamic": cf_dyn})
    return cf_dyn


def main():
    global WORK_ROOT
    WORK_ROOT = tempfile.mkdtemp(prefix="r312_work_")
    old_tmp = os.environ.get("TMPDIR")
    os.environ["TMPDIR"] = WORK_ROOT
    tempfile.tempdir = WORK_ROOT
    try:
        aromatic = r259.ROM_A
        pure_audit()
        static_audit(aromatic)
        oracle_audit(aromatic)
        dynamic_audit()
        fails = [r for r in RESULTS if not r["pass"]]
        out = {"name": NAME, "pass": len(RESULTS) - len(fails),
               "fail": len(fails), "results": RESULTS, "metrics": {
                   k: v for k, v in METRICS.items() if k != "D1"}}
        for key in ("D1", "D2"):
            if key in METRICS:
                out["metrics"][key] = {k: v for k, v in METRICS[key].items()
                                       if k != "stw_rows"}
        ART_DIR.mkdir(parents=True, exist_ok=True)
        ART_JSON.write_text(json.dumps(out, ensure_ascii=False, indent=2),
                            encoding="utf-8")
        print("RESULT: %d PASS / %d FAIL" %
              (len(RESULTS) - len(fails), len(fails)), flush=True)
        return 1 if fails else 0
    finally:
        if old_tmp is None:
            os.environ.pop("TMPDIR", None)
        else:
            os.environ["TMPDIR"] = old_tmp
        tempfile.tempdir = None
        shutil.rmtree(WORK_ROOT, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
