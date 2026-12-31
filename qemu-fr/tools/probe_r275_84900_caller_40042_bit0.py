#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r275_84900_caller_40042_bit0.py — Round 275（P1 §1）

承接 R274：真实 A+B 桥中 `0x880AC` 门读到 `[0x4003E]=5`（第一条件短路）、
`[0x4003F]=0`；自然写者 `0x83522` 在 `0x836DA btstl #1,r8`（测试 `[r8]=[0x40042]`
bit0）走 bit0=1 路径，成对写 `[0x4003F]=0, [0x4003E]=5`。本轮只读闭合
R274 留下的调用者与 `[0x40042]` bit0 上游：

1. **修正 R274 调用者归因**：全 ROM 直接 `ldi #0x83522,r12` 共 7 处
   （`0x8449A/0x8466C/0x8484E/0x84F2A/0x8544A/0x85E2C/0x85F24`）。真实 A+B 桥
   `reglog` 只命中 `0x84F2A`（83 次），位于函数 `0x84900`（主循环分派
   `0x80864` 调用，条件 `[0x3F40C]` bit1）；`0x8544A`（R274 误认的 `0x8542C`
   包装）与 `0x8ACB2`（表 `0xE3C5C` 第 30 项 handler）均 0 次。
2. **`[0x40042]` bit0 的 boot 置位与门控**：函数 `0x82E2A` 在 `0x82E5A` 调
   helper `0x82F2E`：`0x82FF6 btstl #1,r5` 测 `[0x455D4]` bit0，0 则
   `0x82FFA borl #1,r4` 把 `[0x40042]` bit0 置 1，1 则 `0x82FFE bandl #0xE,r4`
   清 0。真实运行中 `0x82F2E` 恰 1 次，`0x82FFA` 把 `[0x40042]` 0→1；此后一切
   对 `[0x40042]` 的位写（`0x84962/64/BA/BC` 等）均保留 bit0=1，且清位点
   `0x8492A` 0 次。
3. **清位路径上游 `[0x3F7B7]` bit1**：`0x84900` 的 `0x84922 mov r9,r0`（r9=0x3F7B5）
   + `0x84924 add #2,r0` + `0x84926 btstl #2,r0` 测 `[0x3F7B7]` bit1；为 1 才由
   `0x8492A bandl #0xE,r8`（r8=0x40042）清 `[0x40042]` bit0、`0x8492C borl #1,r10`
   （r10=0x455D4）置 `[0x455D4]` bit0。真实运行 `[0x3F7B7]` 仅被 copy 写者
   `0x99712/0x99792` 写 0（`0x9970C/0x9978C ldi #3,r13; ldub r5` 读 `[0x3FDF9]`，
   `ldi #2,r13; stb r4` 写 `[0x3F7B7]`）；`0x3FDF9` 属 R134 已闭合的 `0x3FDF6`
   全零流缓冲，其唯一生产者 `0x8E83C` 被 `mem[0x6]` bit2=0 门关闭。
4. **第二条件仍未满足**：动态 `[0x455D7]` 始终 0（`0x836D8` 反复写 0；`0x8358C`
   写的是 `[0x455D6]=5`），因此若 `[0x40042]` bit0 被清 0，`0x83522` 改走 bit0=0
   只会把 `[0x4003E]` 写成 0，同时不再清 `[0x4003F]`；而 `[0x4003F]` 目前自然值
   仍 0，`0x880AC` 第二条件 `>2` 仍失败。

边界：零 C/H 改动、零新增环境变量、零 RAM/flag/IRQ/协议帧注入；动态桥沿用
R274 的默认关模型配置、外部 CF 镜像、`D300_CF_CIS22=1`、`SpiDuplexBridge`
纯透传（`miso_fifo=False`）与 B tid7 纯函数入口跳板（显式替身）。P1 §1 仍 `[OPEN]`。
"""
from __future__ import annotations

import importlib.util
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

ART_DIR = REPO / "results" / "analysis" / "artifacts" / "r275_84900_caller_40042_bit0"
ART_JSON = ART_DIR / "r275_84900_caller_40042_bit0.json"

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
def model_82ff6(d4, init42):
    """0x82FF6..0x83000：[0x40042].bit0 = NOT [0x455D4].bit0（保留 bit1..7）。"""
    bit = 0 if (d4 & 0x01) else 1
    return ((init42 & 0xFE) | bit) & 0xFF


def model_84926(b7):
    """0x84922..0x8492E：仅当 [0x3F7B7] bit1=1 时清 [0x40042] bit0 并置 [0x455D4] bit0。"""
    if b7 & 0x02:
        return (0x01 & 0x0E, 0x01)
    return (0x01, 0x00)


def gate_880ac(v3e, v3f):
    return 0x04 if ((v3e & 0xFF) != 5 and (v3f & 0xFF) > 2) else 0x00


# ---------------------------------------------------------------------------
# 零桩真实 ROM Oracle
# ---------------------------------------------------------------------------
def oracle_82ff6(arom, d4, init42):
    mem = fr_emu.Mem()
    mem.load_rom(A_BASE, arom)
    mem.wr(0x455D4, 1, d4 & 0xFF)
    mem.wr(0x40042, 1, init42 & 0xFF)
    m = fr_emu.Fr(mem, fr_emu.TABLE)
    m.pc = 0x82FF6
    m.r[4] = 0x40042
    m.r[5] = 0x455D4
    m.r[15] = 0x60000
    m.dr[1] = 0x00F00000
    m.delay = None
    steps = 0
    done = False
    while steps < 30:
        if m.pc == 0x83000:
            done = True
            break
        m.step()
        steps += 1
    return {"d4": d4 & 0xFF, "init42": init42 & 0xFF,
            "out42": mem.rd(0x40042, 1), "done": done, "steps": steps}


def oracle_84926(arom, b7):
    mem = fr_emu.Mem()
    mem.load_rom(A_BASE, arom)
    mem.wr(0x3F7B7, 1, b7 & 0xFF)
    mem.wr(0x40042, 1, 0x01)
    mem.wr(0x455D4, 1, 0x00)
    m = fr_emu.Fr(mem, fr_emu.TABLE)
    m.pc = 0x84922
    m.r[8] = 0x40042
    m.r[9] = 0x3F7B5
    m.r[10] = 0x455D4
    m.r[15] = 0x60000
    m.dr[1] = 0x00F00000
    m.delay = None
    steps = 0
    done = False
    while steps < 20:
        if m.pc == 0x8492E:
            done = True
            break
        m.step()
        steps += 1
    return {"b7": b7 & 0xFF, "out42": mem.rd(0x40042, 1),
            "outd4": mem.rd(0x455D4, 1), "done": done, "steps": steps}


def oracle_writer_bit0zero(arom, mem455d7):
    """R274 同款 0x836DA..0x836EA 零桩执行（此处只取 [r8] bit0=0 分支）。"""
    mem = fr_emu.Mem()
    mem.load_rom(A_BASE, arom)
    mem.wr(0x4003E, 1, 0x5A)
    mem.wr(0x4003F, 1, 0xAA)
    mem.wr(0x455D7, 1, mem455d7 & 0xFF)
    mem.wr(0x45600, 1, 0x00)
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
    return {"out3e": mem.rd(0x4003E, 1), "out3f": mem.rd(0x4003F, 1),
            "done": done, "steps": steps}


# ---------------------------------------------------------------------------
# 静态与 Oracle 审计
# ---------------------------------------------------------------------------
def scan_caller_sites(arom):
    ins = []
    for line in fr_dis.disasm(arom, 0, len(arom) - 16, A_BASE):
        parts = line.split(None, 2)
        if len(parts) < 3:
            continue
        try:
            pc = int(parts[0], 16)
        except ValueError:
            continue
        ins.append((pc, parts[2].strip()))
    sites = []
    for i, (pc, body) in enumerate(ins):
        if body.startswith("ldi") and re.search(r"#0x83522,", body, re.I):
            if i + 1 < len(ins) and ins[i + 1][1].startswith("call"):
                sites.append(ins[i + 1][0])
    return sorted(sites), len(ins)


def static_and_oracle_audit(arom):
    sites, n_ins = scan_caller_sites(arom)
    d_849 = dis_map(arom, A_BASE, 0x84900, 0x84F3C)
    d_835 = dis_map(arom, A_BASE, 0x83522, 0x836F0)
    d_82f = dis_map(arom, A_BASE, 0x82E2A, 0x83002)
    d_997 = dis_map(arom, A_BASE, 0x996F6, 0x997A0)
    a_caller = (
        sites == [0x8449A, 0x8466C, 0x8484E, 0x84F2A, 0x8544A, 0x85E2C, 0x85F24]
        and has(d_849, 0x84900, "stm1")
        and has(d_849, 0x84906, "#0x40042", "r8")
        and has(d_849, 0x8490A, "#0x3f7b5", "r9")
        and has(d_849, 0x8490E, "#0x455d4", "r10")
        and has(d_849, 0x84922, "mov", "r9", "r0")
        and has(d_849, 0x84924, "add", "#0x2", "r0")
        and has(d_849, 0x84926, "btstl", "#0x2", "r0")
        and has(d_849, 0x84928, "beq")
        and has(d_849, 0x8492A, "bandl", "#0xe", "r8")
        and has(d_849, 0x8492C, "borl", "#0x1", "r10")
        and has(d_849, 0x84F1E, "bandl", "#0x7", "r0")
        and has(d_849, 0x84F20, "#0x831f8", "r12")
        and has(d_849, 0x84F26, "#0x83522", "r12")
        and has(d_849, 0x84F2A, "call", "r12")
        and has(d_849, 0x84F2C, "#0x83800", "r12")
        and has(d_849, 0x84F30, "call", "r12")
        and has(d_835, 0x83526, "#0x40042", "r8")
        and has(d_835, 0x8352A, "#0x455d7", "r9")
        and has(d_835, 0x83586, "ldub", "r11", "r0")
        and has(d_835, 0x83588, "#0x455d6", "r12")
        and has(d_835, 0x8358C, "stb", "r12", "r0")
        and has(d_835, 0x836D8, "stb", "r9", "r0")
        and has(d_835, 0x836DA, "btstl", "#0x1", "r8")
        and has(d_835, 0x836DC, "beq")
        and has(d_835, 0x836E0, "stb", "r10", "r0")
        and has(d_835, 0x836E4, "#0x5", "r0")
        and has(d_835, 0x836E6, "ldub", "r9", "r0")
        and has(d_835, 0x836E8, "stb", "r11", "r0")
    )
    a_helper = (
        has(d_82f, 0x82E5A, "0x082f2e")
        and has(d_82f, 0x82F2E, "#0x40042", "r4")
        and has(d_82f, 0x82F32, "#0x455d4", "r5")
        and has(d_82f, 0x82FF6, "btstl", "#0x1", "r5")
        and has(d_82f, 0x82FF8, "bne")
        and has(d_82f, 0x82FFA, "borl", "#0x1", "r4")
        and has(d_82f, 0x82FFE, "bandl", "#0xe", "r4")
    )
    a_copy = (
        has(d_997, 0x996F6, "#0x3fdf6", "r5")
        and has(d_997, 0x996FE, "#0x3f7b5", "r4")
        and has(d_997, 0x9970C, "#0x3", "r13")
        and has(d_997, 0x9970E, "ldub", "r5", "r0")
        and has(d_997, 0x99710, "#0x2", "r13")
        and has(d_997, 0x99712, "stb", "r4", "r0")
        and has(d_997, 0x99776, "#0x3fdf6", "r5")
        and has(d_997, 0x9977E, "#0x3f7b5", "r4")
        and has(d_997, 0x9978C, "#0x3", "r13")
        and has(d_997, 0x9978E, "ldub", "r5", "r0")
        and has(d_997, 0x99790, "#0x2", "r13")
        and has(d_997, 0x99792, "stb", "r4", "r0")
    )
    METRICS["s1_static"] = {
        "a_decoded": n_ins, "caller_sites_83522": [hex(x) for x in sites],
        "actual_caller_0x84F2A": "in function 0x84900 called from 0x80864",
        "not_called_0x8544A": "wrapper 0x8542C (R274 assumption)",
        "not_called_0x8ACB2": "table 0xE3C5C index 30 handler",
        "anchors_caller": a_caller, "anchors_helper": a_helper,
        "anchors_copy": a_copy,
    }
    check(
        "静态 S1：全 ROM 直接调用 `0x83522` 共 7 个站点；实际自然调用者是 `0x84900` 函数内的 "
        "`0x84F2A`（`0x84F26 ldi #0x83522`，主分派 `0x80864` 条件进入），而非 R274 推断的 "
        "`0x8542C`（`0x8544A`）或表项 handler `0x8ACB2`；`0x84900` 尾部在 `0x84926 btstl #2,r0` "
        "为 1 时经 `0x8492A bandl #0xE,r8` 清 `[0x40042]` bit0、`0x8492C borl #1,r10` 置 `[0x455D4]` bit0",
        a_caller,
        "sites=%s anchor=%s/%s" % ([hex(x) for x in sites], a_caller, a_helper),
    )
    check(
        "静态 S2：helper `0x82F2E`（由 `0x82E2A` 在 `0x82E5A` 调用）在 `0x82FF6 btstl #1,r5` 测 "
        "`[0x455D4]` bit0：0→`0x82FFA borl #1,r4` 置 `[0x40042]` bit0，1→`0x82FFE bandl #0xE,r4` 清 bit0",
        a_helper,
        "helper_anchors=%s" % a_helper,
    )
    check(
        "静态 S3：`[0x3F7B7]` 的两个 copy 写者 `0x99712/0x99792` 均先以 `ldi #3,r13; ldub r5` 读 "
        "`[0x3FDF6+3]=[0x3FDF9]`，再以 `ldi #2,r13; stb r4` 写入 `[0x3F7B5+2]=[0x3F7B7]`（不改变来源字节）",
        a_copy,
        "copy_anchors=%s" % a_copy,
    )
    o1 = []
    for d4 in (0, 1, 2, 3):
        for init in (0x00, 0x01, 0xA5):
            r = oracle_82ff6(arom, d4, init)
            exp = model_82ff6(d4, init)
            r["expected"] = exp
            r["pass"] = bool(r["done"] and r["out42"] == exp)
            o1.append(r)
    METRICS["o1_82ff6"] = o1
    check(
        "零桩 Oracle O1：真实 ROM 从 `0x82FF6` 执行到 `0x83000`，12 组 `([0x455D4] bit0, [0x40042] 初值)` "
        "与纯函数 `model_82ff6` 0 失配——`[0x40042]` bit0 等于 `[0x455D4]` bit0 取反，其余位保留",
        all(r["pass"] for r in o1),
        "vectors=%d mismatches=%d sample=%s" % (
            len(o1), sum(1 for r in o1 if not r["pass"]),
            [(hex(r["d4"]), hex(r["init42"]), hex(r["out42"])) for r in o1[:4]]),
    )
    o2 = []
    for b7 in (0, 1, 2, 3, 0xFF):
        r = oracle_84926(arom, b7)
        e42, ed4 = model_84926(b7)
        r["expected42"], r["expectedd4"] = e42, ed4
        r["pass"] = bool(r["done"] and r["out42"] == e42 and r["outd4"] == ed4)
        o2.append(r)
    METRICS["o2_84926"] = o2
    check(
        "零桩 Oracle O2：真实 ROM 从 `0x84922` 执行到 `0x8492E`，5 组 `[0x3F7B7]` 字节与 `model_84926` "
        "0 失配——仅 bit1=1 时 `[0x40042]` 0x01→0x00 且 `[0x455D4]` 0x00→0x01，bit1=0 时二者不变",
        all(r["pass"] for r in o2),
        "vectors=%d mismatches=%d sample=%s" % (
            len(o2), sum(1 for r in o2 if not r["pass"]),
            [(hex(r["b7"]), hex(r["out42"]), hex(r["outd4"])) for r in o2]),
    )
    ow = oracle_writer_bit0zero(arom, 0)
    METRICS["o3_writer_bit0zero"] = ow
    check(
        "零桩 Oracle O3：`0x836DA..0x836EA` 在 `[0x40042]` bit0=0、`[0x455D7]=0` 时把 `[0x4003E]` 写成 0 "
        "且不改 `[0x4003F]`（初值 0xAA）；但自然 `[0x4003F]=0`，`gate_880ac(0,0)=0`——仅清 bit0 仍不满足第二条件 `>2`",
        ow["done"] and ow["out3e"] == 0 and ow["out3f"] == 0xAA and gate_880ac(0, 0) == 0
        and gate_880ac(5, 0) == 0 and gate_880ac(0, 3) == 0x04,
        "writer_bit0zero=%s gate(5,0)=%d gate(0,0)=%d gate(0,3)=%d" % (
            ow, gate_880ac(5, 0), gate_880ac(0, 0), gate_880ac(0, 3)),
    )


# ---------------------------------------------------------------------------
# 真实 A+B 双进程桥只读动态
# ---------------------------------------------------------------------------
def run_bridge_case(arom, tag, a_regpcs, stw_addr, stw_len, stw_targets):
    work = Path(tempfile.mkdtemp(prefix="r275_case_", dir=WORK_ROOT))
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
    b_regpcs = (0x17B15A,)
    ag = []
    for i, pc in enumerate(a_regpcs, start=1):
        key = "fr-cpu.reglog-on-pc" if i == 1 else "fr-cpu.reglog-on-pc%d" % i
        ag += ["-global", "%s=0x%X" % (key, pc)]
    ag += [
        "-global", "fr-cpu.reglog-max=200000",
        "-global", "fr-cpu.stw-addr=0x%X" % stw_addr,
        "-global", "fr-cpu.stw-len=%d" % stw_len,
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
    label = "r275_%s" % tag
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
        passive["fatal_error"] = str(exc)[:160]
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
    a_reg = r274.parse_a_reg_full(la, a_regpcs)
    a_stw = r274.parse_a_stw_bytes(la, stw_targets)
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


def parse_a_reg_full(la, pcs):
    """复用 R274 的 reglog 解析格式（r0/r4/r12，步数）。"""
    out = {pc: [] for pc in pcs}
    want = {("0x%X" % pc): pc for pc in pcs}
    if not la or not os.path.exists(la):
        return out
    with open(la, encoding="utf-8", errors="replace") as f:
        for ln in f:
            if "FR: REG" not in ln:
                continue
            m = re.search(r"pc=0x([0-9A-Fa-f]+)", ln)
            if not m:
                continue
            pc = int(m.group(1), 16)
            if pc not in out:
                continue
            kv = {}
            for k in ("r0", "r4", "r12"):
                mm = re.search(k + r"=0x([0-9A-Fa-f]+)", ln)
                if mm:
                    kv[k] = int(mm.group(1), 16)
            ms = re.search(r"steps=(\d+)", ln)
            if ms:
                kv["steps"] = int(ms.group(1))
            out[pc].append(kv)
    return out


def parse_a_stw(la, targets):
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


def r274_parse_a_reg_full(la, pcs):
    return parse_a_reg_full(la, pcs)


def r269_parse_a_stw(la, targets):
    return parse_a_stw(la, targets)


def dynamic_audit(arom):
    met = {}
    # C1: actual caller attribution + natural writers of [0x40042]
    c1 = run_bridge_case(arom, "c1_caller_40042", (0x84900, 0x84F2A, 0x8544A),
                         0x40042, 1, (0x40042,))
    ar1 = c1["a_reg"]
    c1_84900 = len(ar1.get(hex(0x84900), []))
    c1_84f2a = len(ar1.get(hex(0x84F2A), []))
    c1_8544a = len(ar1.get(hex(0x8544A), []))
    nb1 = [r for r in c1["a_stw"] if r["pc"] != 0x80518]
    set1 = [r for r in nb1 if r["new"] & 0x01]
    first1 = set1[0] if set1 else {}
    ok_c1 = (
        c1["bridge_done"] and c1["bridge"] and c1["bridge"]["phase"] == "spi"
        and c1["settle"].get("ok") and c1["hijack"].get("tries", 0) >= 1
        and "0d0140b1" in c1["miso_frames_hex"] and "0e03400000ae" in c1["mosi_frames_hex"]
        and c1_84900 >= 5 and c1_84f2a == c1_84900 and c1_8544a == 0
        and bool(set1) and first1.get("pc") == 0x82FFA
        and (first1.get("old") & 0x01) == 0 and (first1.get("new") & 0x01) == 1
        and all((r["new"] & 0x01) == 0 for r in nb1 if r["steps"] < first1["steps"])
        and all((r["old"] & 0x01) == 1 and (r["new"] & 0x01) == 1
                for r in nb1 if r["steps"] > first1["steps"])
        and all(r["pc"] != 0x8492A for r in nb1)
    )
    check(
        "动态 D1：真实 A+B 桥 C1 中函数 `0x84900` 与内部 `0x84F2A` 命中相等且 `>=5`，"
        "`0x8544A` 0 次（修正 R274 调用者归因）；`stw [0x40042]` 非启动首次置 bit0 为 `0x82FFA` "
        "0→1（`[0x455D4]` bit0=0），此后全部写保留 bit0=1，`0x8492A` 清位 0 次",
        ok_c1,
        "counts={0x84900:%d,0x84f2a:%d,0x8544a:%d} first_set=%s nonboot=%d pcs=%s" % (
            c1_84900, c1_84f2a, c1_8544a, first1, len(nb1),
            sorted(set(hex(r["pc"]) for r in nb1))),
    )
    met["c1"] = {
        "bridge": c1["bridge"], "settle": c1["settle"], "hijack": c1["hijack"],
        "passive": c1["passive"], "snap_b": c1["snap_b"],
        "a_reg_counts": {k: len(v) for k, v in ar1.items()},
        "a_stw_count": len(c1["a_stw"]), "a_stw": c1["a_stw"][:600],
        "miso_frames_hex": c1["miso_frames_hex"], "mosi_frames_hex": c1["mosi_frames_hex"],
        "b_reg_counts": {k: len(v) for k, v in c1["b_reg"].items()},
        "b_stws": c1["b_stws"],
    }

    # C2: [0x455D4..0x455D7] natural writes + helper/entry counts
    c2 = run_bridge_case(arom, "c2_455d4_d7", (0x82F2E, 0x84900, 0x83522),
                         0x455D4, 4, (0x455D4, 0x455D5, 0x455D6, 0x455D7))
    ar2 = c2["a_reg"]
    c2_82f2e = len(ar2.get(hex(0x82F2E), []))
    c2_84900 = len(ar2.get(hex(0x84900), []))
    c2_83522 = len(ar2.get(hex(0x83522), []))
    rows2 = c2["a_stw"]
    wd4 = [r for r in rows2 if r["target"] == 0x455D4]
    wd7 = [r for r in rows2 if r["target"] == 0x455D7]
    wd6 = [r for r in rows2 if r["target"] == 0x455D6]
    ok_c2 = (
        c2["bridge_done"] and c2["bridge"] and c2["bridge"]["phase"] == "spi"
        and c2["settle"].get("ok") and c2["hijack"].get("tries", 0) >= 1
        and "0d0140b1" in c2["miso_frames_hex"] and "0e03400000ae" in c2["mosi_frames_hex"]
        and c2_82f2e == 1 and c2_84900 >= 5 and c2_83522 >= 5
        and abs(c2_83522 - c2_84900) <= 2
        and bool(wd4) and all((r["old"] & 1) == 0 and (r["new"] & 1) == 0 for r in wd4)
        and bool(wd7) and all(r["new"] == 0 for r in wd7)
        and any(r["pc"] == 0x8358C and r["new"] == 5 for r in wd6)
    )
    check(
        "动态 D2：真实 A+B 桥 C2 中 `0x82F2E` 恰 1 次、`0x84900`/`0x83522` 反复成对调用（`>=5`）；"
        "`stw [0x455D4]` 全程 bit0=0（故 `0x82FFA` 必然把 `[0x40042]` bit0 置 1），"
        "`[0x455D7]` 全程写 0，`[0x455D6]` 由 `0x8358C` 写 5（不是 `[0x455D7]`）",
        ok_c2,
        "counts={0x82f2e:%d,0x84900:%d,0x83522:%d} d4=%d(d4_bit0_all0=%s) d7=%d(all0=%s) d6_pc8358c=%s" % (
            c2_82f2e, c2_84900, c2_83522, len(wd4),
            bool(wd4) and all((r["new"] & 1) == 0 for r in wd4),
            len(wd7), bool(wd7) and all(r["new"] == 0 for r in wd7),
            [(hex(r["pc"]), r["old"], r["new"]) for r in wd6 if r["pc"] == 0x8358C][:2]),
    )
    met["c2"] = {
        "bridge": c2["bridge"], "settle": c2["settle"], "hijack": c2["hijack"],
        "passive": c2["passive"], "snap_b": c2["snap_b"],
        "a_reg_counts": {k: len(v) for k, v in ar2.items()},
        "a_stw_count": len(rows2), "a_stw_summary": {
            hex(t): sorted(set((hex(r["pc"]), r["old"], r["new"]) for r in rows2 if r["target"] == t))
            for t in (0x455D4, 0x455D5, 0x455D6, 0x455D7)},
        "miso_frames_hex": c2["miso_frames_hex"], "mosi_frames_hex": c2["mosi_frames_hex"],
        "b_reg_counts": {k: len(v) for k, v in c2["b_reg"].items()}, "b_stws": c2["b_stws"],
    }

    # C3: [0x3F7B7] natural writes from copy writers; clear branch 0 hits
    c3 = run_bridge_case(arom, "c3_3f7b7_copy", (0x8492A, 0x99712, 0x99792),
                         0x3F7B7, 1, (0x3F7B7,))
    ar3 = c3["a_reg"]
    c3_8492a = len(ar3.get(hex(0x8492A), []))
    c3_99712 = len(ar3.get(hex(0x99712), []))
    c3_99792 = len(ar3.get(hex(0x99792), []))
    rows3 = c3["a_stw"]
    nb3 = [r for r in rows3 if r["pc"] != 0x80518]
    ok_c3 = (
        c3["bridge_done"] and c3["bridge"] and c3["bridge"]["phase"] == "spi"
        and c3["settle"].get("ok") and c3["hijack"].get("tries", 0) >= 1
        and "0d0140b1" in c3["miso_frames_hex"] and "0e03400000ae" in c3["mosi_frames_hex"]
        and c3_8492a == 0 and c3_99712 >= 1 and c3_99792 >= 1
        and bool(nb3) and all(r["new"] == 0 for r in nb3)
        and all(r["pc"] in (0x99712, 0x99792) for r in nb3)
    )
    check(
        "动态 D3：真实 A+B 桥 C3 中 `0x8492A`（`[0x3F7B7]` bit1=1 时的清位分支）0 次；"
        "`stw [0x3F7B7]` 全部来自 copy 写者 `0x99712/0x99792` 且 old=new=0，"
        "证自然 `[0x3F7B7]` bit1 保持 0（源 `[0x3FDF9]` 全零）",
        ok_c3,
        "counts={0x8492a:%d,0x99712:%d,0x99792:%d} stw_nonboot=%d vals=%s" % (
            c3_8492a, c3_99712, c3_99792, len(nb3),
            sorted(set((hex(r["pc"]), r["old"], r["new"]) for r in nb3))),
    )
    met["c3"] = {
        "bridge": c3["bridge"], "settle": c3["settle"], "hijack": c3["hijack"],
        "passive": c3["passive"], "snap_b": c3["snap_b"],
        "a_reg_counts": {k: len(v) for k, v in ar3.items()},
        "a_stw_count": len(rows3), "a_stw": rows3,
        "miso_frames_hex": c3["miso_frames_hex"], "mosi_frames_hex": c3["mosi_frames_hex"],
        "b_reg_counts": {k: len(v) for k, v in c3["b_reg"].items()}, "b_stws": c3["b_stws"],
    }
    METRICS["dynamic"] = met

    # D4: all three bridge runs reproduce the R273/R274 end state
    snaps = []
    for tag, c in (("c1", c1), ("c2", c2), ("c3", c3)):
        b44 = bytes.fromhex(c["snap_b"].get("d44b_4", "00000000"))
        n_wake = len(c["b_reg"].get(hex(0x17B15A), []))
        snaps.append({
            "case": tag, "phase": (c["bridge"] or {}).get("phase"),
            "b_count": (c["bridge"] or {}).get("b_count"),
            "frames_ok": "0d0140b1" in c["miso_frames_hex"] and "0e03400000ae" in c["mosi_frames_hex"],
            "b44_0": b44[0] if b44 else None,
            "mode": c["snap_b"].get("mode"), "t7_state": c["snap_b"].get("t7_state"),
            "wake_n": n_wake,
        })
    ok_c4 = all(x["phase"] == "spi" and x["frames_ok"] and x["b44_0"] == 0x40
                and x["mode"] == 2 and x["t7_state"] == "0x100004" and x["wake_n"] >= 1
                for x in snaps)
    check(
        "动态 D4：C1/C2/C3 三次真实 A+B 桥均复现 R273/R274 末态（`phase=spi`、"
        "`0d0140b1`/`0e03400000ae`、B `D44B` 首字节 0x40、`mode=2`、唤醒 `0x17B15A` 且末态 "
        "`STATE_WAITING(0x100004)`）——本轮只读观测未改变自然语义",
        ok_c4, "snaps=%s" % snaps,
    )

    # D5: causal counterfactual pure-function chain
    bit0_from_d4 = lambda d4: 0 if (d4 & 1) else 1  # noqa: E731
    e_nat, f_nat = 5, 0
    ok_c5 = (
        bit0_from_d4(0) == 1 and bit0_from_d4(1) == 0
        and gate_880ac(e_nat, f_nat) == 0
        and gate_880ac(0, 0) == 0 and gate_880ac(0, 3) == 0x04
        and r274.apply_9eaf2(0x40, 0) == 0x40 and r274.b_exit_class(0x40) == "wait_loop"
        and r274.apply_9eaf2(0x40, 0x04) == 0x44 and r274.b_exit_class(0x44) == "success_bit2"
    )
    check(
        "反事实 D5（纯函数，不写真实 RAM）：自然 `(e=5,f=0)` -> `gate_880ac=0` -> "
        "`apply_9eaf2(0x40,0)=0x40` -> B `wait_loop`；即使按 O1/O2 清 `[0x40042]` bit0 "
        "使 `e=0`，因自然 `f=0` 仍 `gate_880ac(0,0)=0`；只有同时 `(0,3)` 才 `0x04` -> `0x44` "
        "-> `success_bit2`——两级条件均非恒真",
        ok_c5,
        "nat=(%d,%d) gate=%d cleared_e0_gate=%d e0_f3_gate=%d" % (
            e_nat, f_nat, gate_880ac(e_nat, f_nat),
            gate_880ac(0, 0), gate_880ac(0, 3)),
    )


# Load R274 as module only for already-audited pure helpers (gate/apply/exit)
def _load_r274():
    spec = importlib.util.spec_from_file_location(
        "probe_r274_natural_writer", str(HERE / "probe_r274_4003e_4003f_natural_writer.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


r274 = _load_r274()
r274.apply_9eaf2 = r274.apply_9eaf2
r274_apply = r274.apply_9eaf2
r274_exit = r274.b_exit_class


def main():
    global WORK_ROOT
    for p in (QEMU, FWA, FWB):
        if not Path(p).exists():
            print("ENV MISSING:", p, flush=True)
            sys.exit(2)
    WORK_ROOT = tempfile.mkdtemp(prefix="r275_ab_")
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
        "round": 275, "pass": n_pass, "fail": n_fail, "results": RESULTS,
        "notes": NOTES[:80], "metrics": METRICS,
    }
    ART_JSON.write_text(json.dumps(artifact, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("\nSUMMARY pass=%d fail=%d artifact=%s" % (n_pass, n_fail, ART_JSON), flush=True)
    sys.exit(0 if n_fail == 0 else 1)


if __name__ == "__main__":
    main()
