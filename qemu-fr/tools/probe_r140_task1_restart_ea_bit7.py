#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r140_task1_restart_ea_bit7.py — Round 140（P1 §1：复核用户新附件 §9.4
A 侧 Task1 重启链 `[0x3F0EA]` bit7 / `[0x3F40C]` bit1，并纠正位测试、字节目标与上游卡点）

用户新附件 b_cmd09_and_rombase_analysis.md §9.4 提出：
  · `0x82374`/`0x823A8` 置 `[0x3F0EA]|=0x80` 并 `sys_sta_tsk(1,1)` 重启 Task1；
  · 链 `0x8133A → 0x8136C/0x813B4 → 0x8199A(0x819DE 置 [0x3F40C]|=0x02)`
    → `vec=0x2B` 每 64 拍 `0x8083A` → `0x82334`；
  · 称 `0x82346 btstl #8` 测 bit7、`0x8234A btstl #4` 测 bit6；
  · 称 `0x8199A` 内置 `[0x3F0EB]|=0x02`、`[0x3F0EC]|=0x01` 与 `[0x3F40C]|=0x02`；
  · 称上游 `0x8133A → 0x8136C/0x813B4` 未到达（本轮静态+动态进一步定位入口与卡点）。

本轮独立反汇编 + 真实 A/B 双机 38 s 只读观测确认/纠正：
  C1 位测试标签再次误读（复刻 fr_emu 掩码语义）：
     `0x82346 btstl #8,r0` 掩码 0x08 测 `[0x3F7B5].bit3`（不是 bit7）；
     `0x8234A btstl #4,r8` 掩码 0x04 测 `[0x3F0EA].bit2`（不是 bit6）；
     任一非零均 `bne 0x82388`，两条路径最终都经 `0x82374` 或 `0x823A8`
     `borh #8`（掩码 0x80）置 `[0x3F0EA].bit7`，随后清 `[0x3F0EB]` bit0
     （`bandl #0xE`）与 `[0x3F40C]` bit1（`bandl #0xD`），再 `sys_sta_tsk(1,1)`
     （r4=1,r5=1,r12=0xE9=-23,int #0x40）。
  C2 R139 的「`[0x3F0EA]` 无 bit7 置位点」需更正：全镜像 `ldi:20 #0x3F0EA`
     52 处引用中，EA bit7 直接置位点至少 3 处：`0x81AD4`（r9=EA，函数 0x81A2C）、
     `0x82374`、`0x823A8`（r8=EA，函数 0x82334）；另有 `0x82372` 置 `[0x3F0EB].bit7`。
     附件 §9.4 漏了第三条 `0x81AD4`（`0x81374 call:d 0x81A2C` 路径）。
  C3 `0x8199A` 字节目标纠正：`0x8199E ldi #0x3F0EA,r8`；开头先调 `sys_sta_tsk(10,0)`
     （0x819A4..AC）再 `sys_sta_tsk(9,0x101)`（0x819AE..B8）；`0x819C6 btstl #8,r8`
     （EA bit3）为 0 时 `beq 0x819D4` 跳过 `sys_sta_tsk(2,0)`；`0x819D4 mov r8→r0;
     0x819D6 add #1,r0` 得 r0=0x3F0EB，`0x819D8 borl #2,r0` 置 **0x3F0EB bit1**；
     `0x819DA add #1,r8` 得 r8=0x3F0EB，`0x819DC borl #1,r8` 置 **0x3F0EB bit0**；
     `0x819DE ldi #0x3F40C,r0` + `0x819E2 borl #2,r0` 才置 **0x3F40C bit1**。
     附件把 0x819D8/DC 写成 `[0x3F0EC]|=0x01` 不成立（`0x3F0EC` 全镜像只有
     0x81C9E/0x81ED6/0xA146E 三处引用，均不在 0x8199A）。
  C4 上游实际卡点（Round 141 勘误）：`0x8133A` 在零旋钮 38 s 内并非 0 命中，而是早期进入
     **1 次**（r4=0 状态 0）；0x81360 `call 0x81400`（Task1 状态 0 宿主）后 D1 命中
     `0x8157C wai_flg(9,0x400,2)`（>=1，r5=9/r6=0x400/r7=2），因此返回点 `0x81362`
     0 命中（D2），也就永远到不了 `0x81366/0x8136A/0x8136C/0x81374` 及 `0x8199A/0x81A2C`；
     但 Round 141 挂 `0x8157E` 命中 1 次，证明 `0x8157C` wait 已返回，真正永久阻塞点是
     更后面的 `0x81622 wai_flg(4,0x2000,2)`（见 r141 报告）。
  C5 周期门控：`0x80824..0x80830` 每 64 拍门后 `0x80832 ldi #0x3F40C,r0` 确实自然执行
     （D3 命中 >=1）；`0x80836 btstl #2,r0` 测 `[0x3F40C].bit1`，零旋钮 38 s 该位无任何
     置位写（D0 `stw 0x3F40C len1` 仅开机 0x80518 4B 零写与 0x826EC old=0/new=0），
     故 `0x80838 beq 0x80840` 总跳过 `0x8083A ldi #0x82334`，`0x8083A` 0 命中（D4），
     `0x82334/0x82374/0x823A8` 及 `0x81A2C/0x81AD4` 均不可达；`0x82334` 全镜像唯一
     立即数引用就是 `0x8083A`。
  C6 零旋钮 38 s 计数仍属 {231/216/2, 250/236/4} 双稳态集合，仅作观测记录，不作开关
     来源判据；本轮只读取证不改 C/H、不新增环境变量、不伪造事件；未跑全量 gate_all.sh。
"""
import json
import os
import shutil
import sys
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
for extra in (os.path.join(REPO, "emu"), HERE):
    if extra not in sys.path:
        sys.path.insert(0, extra)

import probe_r124_cmd05_payload_chain as p124  # noqa: E402
import probe_r129_step_state_machine as p129  # noqa: E402
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402

QEMU = os.environ.get("QEMU", shutil.which("qemu-system-fr")
                      or str(Path.home() / "qemu" / "build-fr" / "qemu-system-fr"))
FWA = os.path.join(REPO, "data", "A3000111.bin")
FWB = os.path.join(REPO, "data", "B3000111.bin")
A_BASE = 0x80000
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r140_task1_restart_ea_bit7"
JSON_OUT = ART / "r140_task1_restart_ea_bit7.json"

RUNTIME_B = 38.0
ZERO_W_A = {"D300_A_UART3_MODE2_TX_ACK": "1"}
ZERO_W_B = {"D300_CTR5C_SPI_GATE_NATURAL": "1"}
VALID_METRICS = {(231, 216, 2), (250, 236, 4)}


class Reporter:
    def __init__(self):
        self.passed = 0
        self.failed = 0
        self.records = []

    def check(self, name, ok, detail=""):
        ok = bool(ok)
        self.passed += int(ok)
        self.failed += int(not ok)
        d = detail if isinstance(detail, str) else json.dumps(detail, ensure_ascii=False)
        self.records.append({"name": name, "pass": ok, "detail": d[:2600]})
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}" + (f" :: {d[:260]}" if not ok else ""))

    def info(self, name, detail):
        d = detail if isinstance(detail, str) else json.dumps(detail, ensure_ascii=False)
        self.records.append({"name": name, "info": d[:2600]})


# ---------------- 纯函数 ----------------

def bitop_mask(mnem, u4):
    """复刻 emu/fr_emu.py：低半字节 btstl/borl 的 u4 本身就是掩码；
    btsth/borh 左移 4；bandl 补 0xF0；bandh 补 0x0F。"""
    if mnem == "bandh":
        return ((u4 << 4) | 0x0F) & 0xFF
    if mnem == "bandl":
        return (u4 | 0xF0) & 0xFF
    if mnem.endswith("h"):
        return (u4 << 4) & 0xFF
    return u4 & 0xFF


def inc16_addr(addr):
    return (addr + 1) & 0xFFFFFFFF


def task1_restart_route(bits_3f7b5, bits_3f0ea, status_byte):
    """复刻 0x82334..0x823B8：bit3(3F7B5) 或 bit2(3F0EA) 非零走 0x82388 路径，
    否则先调 0x823C2/0x82450；status==0x10 时两条路径都置 EA/EB bit7、清 EB bit0 与
    3F40C bit1，并 sys_sta_tsk(1,1)。"""
    branch_b = bool((bits_3f7b5 & 0x08) or (bits_3f0ea & 0x04))
    path = "0x82388" if branch_b else "0x82334_call_823C2_82450"
    if status_byte == 0x10:
        return {"path": path, "ea_bit7": True, "eb_bit7": True,
                "eb_bit0_clear": True, "p3f40c_bit1_clear": True, "sta_tsk": "1,1"}
    return {"path": path, "ea_bit7": False, "eb_bit7": False,
            "eb_bit0_clear": False, "p3f40c_bit1_clear": False, "sta_tsk": None}


def state0_dispatch_route(eb_bits):
    """复刻 0x81362..0x81374：0x81400 返回后 r0=0x3F0EB，btstl #4 测 bit2；
    非零走 0x81374→0x81A2C（EA bit7），为零走 0x8136A→0x818C4→0x8136C→0x8199A。"""
    if eb_bits & 0x04:
        return "0x81374_to_0x81A2C_ea_bit7"
    return "0x8136A_818C4_0x8199A_3f40c_bit1"


def setter_map_8199a():
    """复刻 0x819D4..0x819E2 的三次 borl 目标与掩码（r8/r0 初值 0x3F0EA）。"""
    ea = 0x3F0EA
    r0 = inc16_addr(ea)       # 0x3F0EB
    t1 = {"addr": r0, "mask": bitop_mask("borl", 2)}
    r8 = inc16_addr(ea)       # 0x3F0EB
    t2 = {"addr": r8, "mask": bitop_mask("borl", 1)}
    t3 = {"addr": 0x3F40C, "mask": bitop_mask("borl", 2)}
    return t1, t2, t3


def svc8(byte_val):
    v = byte_val & 0xFF
    return v - 256 if v >= 128 else v


# ---------------- 静态 ----------------

def static_checks(rep, out, sites, by_pc):
    def S(pc):
        return by_pc.get(pc)

    def tgt(pc):
        s = S(pc)
        if not s:
            return None
        return p129.rel_target(s[0], s[1]["size"], s[2])

    def calls_to(target):
        out = []
        for pc, mn, v, sz in sites:
            if mn.startswith("call") and p129.rel_target(pc, sz, v) == target:
                out.append(pc)
        return out

    def imms_to(target):
        return [pc for pc, mn, v, sz in sites
                if v.get("i20") == target or v.get("i32") == target]

    ok_s0 = len(sites) == 233072
    rep.check("静态 S0：A3000111 线性解码 233072 条", ok_s0, {"sites": len(sites)})
    out["s0_sites"] = len(sites)

    # S1 0x82334 位测试与重启写入
    m_346 = bitop_mask("btstl", S(0x82346)[1].get("u4")) if S(0x82346) else None
    m_34a = bitop_mask("btstl", S(0x8234A)[1].get("u4")) if S(0x8234A) else None
    m_372 = bitop_mask("borh", S(0x82372)[1].get("u4")) if S(0x82372) else None
    m_374 = bitop_mask("borh", S(0x82374)[1].get("u4")) if S(0x82374) else None
    m_378 = bitop_mask("bandl", S(0x82378)[1].get("u4")) if S(0x82378) else None
    m_37a = bitop_mask("bandl", S(0x8237A)[1].get("u4")) if S(0x8237A) else None
    m_3a8 = bitop_mask("borh", S(0x823A8)[1].get("u4")) if S(0x823A8) else None
    m_3ac = bitop_mask("bandl", S(0x823AC)[1].get("u4")) if S(0x823AC) else None
    ok_s1 = (
        S(0x8233A) and S(0x8233A)[1]["mnem"] == "ldi:20"
        and S(0x8233A)[1]["i20"] == 0x3F0EA and S(0x8233A)[1]["ri"] == 8
        and S(0x8233E) and S(0x8233E)[1]["i20"] == 0x3F40C
        and S(0x8233E)[1]["ri"] == 9
        and S(0x82342) and S(0x82342)[1]["i20"] == 0x3F7B5
        and S(0x82342)[1]["ri"] == 0
        and S(0x82346) and S(0x82346)[1]["mnem"] == "btstl"
        and S(0x82346)[1]["u4"] == 8 and S(0x82346)[1]["ri"] == 0
        and m_346 == 0x08
        and S(0x82348) and S(0x82348)[1]["mnem"] == "bne" and tgt(0x82348) == 0x82388
        and S(0x8234A) and S(0x8234A)[1]["mnem"] == "btstl"
        and S(0x8234A)[1]["u4"] == 4 and S(0x8234A)[1]["ri"] == 8
        and m_34a == 0x04
        and S(0x8234C) and S(0x8234C)[1]["mnem"] == "bne" and tgt(0x8234C) == 0x82388
        and S(0x8234E) and tgt(0x8234E) == 0x823C2
        and S(0x82354) and tgt(0x82354) == 0x82450
        and S(0x8235C) and S(0x8235C)[1]["i8"] == 0xEC and svc8(0xEC) == -20
        and S(0x82360) and S(0x82360)[1]["i8"] == 1 and S(0x82360)[1]["ri"] == 5
        and S(0x82366) and S(0x82366)[1]["mnem"] == "ld"
        and S(0x82368) and S(0x82368)[1]["i8"] == 0x10 and S(0x82368)[1]["ri"] == 1
        and S(0x8236C) and S(0x8236C)[1]["mnem"] == "bne" and tgt(0x8236C) == 0x823BA
        and S(0x82372) and S(0x82372)[1]["mnem"] == "borh"
        and S(0x82372)[1]["u4"] == 8 and S(0x82372)[1]["ri"] == 0 and m_372 == 0x80
        and S(0x82374) and S(0x82374)[1]["mnem"] == "borh"
        and S(0x82374)[1]["u4"] == 8 and S(0x82374)[1]["ri"] == 8 and m_374 == 0x80
        and S(0x82378) and S(0x82378)[1]["mnem"] == "bandl"
        and S(0x82378)[1]["u4"] == 14 and S(0x82378)[1]["ri"] == 8 and m_378 == 0xFE
        and S(0x8237A) and S(0x8237A)[1]["mnem"] == "bandl"
        and S(0x8237A)[1]["u4"] == 13 and S(0x8237A)[1]["ri"] == 9 and m_37a == 0xFD
        and S(0x8237C) and S(0x8237C)[1]["i8"] == 1 and S(0x8237C)[1]["ri"] == 4
        and S(0x8237E) and S(0x8237E)[1]["i8"] == 1 and S(0x8237E)[1]["ri"] == 5
        and S(0x82380) and S(0x82380)[1]["i8"] == 0xE9 and svc8(0xE9) == -23
        and S(0x82384) and S(0x82384)[1]["mnem"] == "int" and S(0x82384)[1]["u8"] == 0x40
        and S(0x82388) and tgt(0x82388) == 0x82450
        and S(0x823A6) and S(0x823A6)[1]["mnem"] == "bandh"
        and S(0x823A6)[1]["u4"] == 7 and S(0x823A6)[1]["ri"] == 0
        and bitop_mask("bandh", 7) == 0x7F
        and S(0x823A8) and S(0x823A8)[1]["mnem"] == "borh"
        and S(0x823A8)[1]["u4"] == 8 and S(0x823A8)[1]["ri"] == 8 and m_3a8 == 0x80
        and S(0x823AC) and S(0x823AC)[1]["mnem"] == "bandl"
        and S(0x823AC)[1]["u4"] == 14 and S(0x823AC)[1]["ri"] == 8 and m_3ac == 0xFE
        and S(0x823AE) and S(0x823AE)[1]["u4"] == 13 and S(0x823AE)[1]["ri"] == 9
        and S(0x823B0) and S(0x823B0)[1]["i8"] == 1 and S(0x823B0)[1]["ri"] == 4
        and S(0x823B2) and S(0x823B2)[1]["i8"] == 1 and S(0x823B2)[1]["ri"] == 5
        and S(0x823B4) and S(0x823B4)[1]["i8"] == 0xE9
        and S(0x823B8) and S(0x823B8)[1]["mnem"] == "int"
        and S(0x823B8)[1]["u8"] == 0x40
    )
    rep.check("静态 S1：0x82346 btstl #8 掩码 0x08 测 [0x3F7B5].bit3（非 bit7）；"
              "0x8234A btstl #4 掩码 0x04 测 [0x3F0EA].bit2（非 bit6）；任一非零 bne 0x82388；"
              "两条路径分别经 0x82374 / 0x823A8 borh #8(0x80) 置 EA bit7，清 EB bit0（bandl #0xE）"
              "与 3F40C bit1（bandl #0xD），再 sys_sta_tsk(1,1)(r4=1,r5=1,r12=0xE9)",
              ok_s1, {"m_346": m_346, "m_34a": m_34a, "m_374": m_374,
                      "m_3a8": m_3a8, "m_378": m_378, "m_37a": m_37a})
    out["s1_82334"] = {"mask_82346": m_346, "mask_8234a": m_34a,
                       "mask_82374": m_374, "mask_823a8": m_3a8,
                       "mask_82378": m_378, "mask_8237a": m_37a,
                       "mask_8233ab": m_3ac}

    # S2 0x8199A 序列与字节目标
    t1, t2, t3 = setter_map_8199a()
    ok_s2 = (
        S(0x8199E) and S(0x8199E)[1]["mnem"] == "ldi:20"
        and S(0x8199E)[1]["i20"] == 0x3F0EA and S(0x8199E)[1]["ri"] == 8
        and S(0x819A4) and S(0x819A4)[1]["i8"] == 10 and S(0x819A4)[1]["ri"] == 4
        and S(0x819A6) and S(0x819A6)[1]["i8"] == 0 and S(0x819A6)[1]["ri"] == 5
        and S(0x819A8) and S(0x819AA)[1]["mnem"] == "extsb"
        and S(0x819AC) and S(0x819AC)[1]["mnem"] == "int" and S(0x819AC)[1]["u8"] == 0x40
        and S(0x819AE) and S(0x819AE)[1]["i8"] == 9 and S(0x819AE)[1]["ri"] == 4
        and S(0x819B0) and S(0x819B0)[1]["i20"] == 0x101 and S(0x819B0)[1]["ri"] == 5
        and S(0x819B8) and S(0x819B8)[1]["mnem"] == "int" and S(0x819B8)[1]["u8"] == 0x40
        and S(0x819BA) and S(0x819BA)[1]["i20"] == 0x8C7A8
        and S(0x819C0) and S(0x819C0)[1]["i20"] == 0x8BB70
        and S(0x819C6) and S(0x819C6)[1]["mnem"] == "btstl"
        and S(0x819C6)[1]["u4"] == 8 and S(0x819C6)[1]["ri"] == 8
        and bitop_mask("btstl", 8) == 0x08
        and S(0x819C8) and S(0x819C8)[1]["mnem"] == "beq" and tgt(0x819C8) == 0x819D4
        and S(0x819CA) and S(0x819CA)[1]["i8"] == 2 and S(0x819CA)[1]["ri"] == 4
        and S(0x819CC) and S(0x819CC)[1]["i8"] == 0 and S(0x819CC)[1]["ri"] == 5
        and S(0x819D2) and S(0x819D2)[1]["mnem"] == "int" and S(0x819D2)[1]["u8"] == 0x40
        and S(0x819D4) and S(0x819D4)[1]["mnem"] == "mov"
        and S(0x819D4)[1]["rj"] == 8 and S(0x819D4)[1]["ri"] == 0
        and S(0x819D6) and S(0x819D6)[1]["mnem"] == "add"
        and S(0x819D6)[1]["u4"] == 1 and S(0x819D6)[1]["ri"] == 0
        and S(0x819D8) and S(0x819D8)[1]["mnem"] == "borl"
        and S(0x819D8)[1]["u4"] == 2 and S(0x819D8)[1]["ri"] == 0
        and S(0x819DA) and S(0x819DA)[1]["mnem"] == "add"
        and S(0x819DA)[1]["u4"] == 1 and S(0x819DA)[1]["ri"] == 8
        and S(0x819DC) and S(0x819DC)[1]["mnem"] == "borl"
        and S(0x819DC)[1]["u4"] == 1 and S(0x819DC)[1]["ri"] == 8
        and S(0x819DE) and S(0x819DE)[1]["mnem"] == "ldi:20"
        and S(0x819DE)[1]["i20"] == 0x3F40C and S(0x819DE)[1]["ri"] == 0
        and S(0x819E2) and S(0x819E2)[1]["mnem"] == "borl"
        and S(0x819E2)[1]["u4"] == 2 and S(0x819E2)[1]["ri"] == 0
        and t1["addr"] == 0x3F0EB and t1["mask"] == 0x02
        and t2["addr"] == 0x3F0EB and t2["mask"] == 0x01
        and t3["addr"] == 0x3F40C and t3["mask"] == 0x02
        and t1["addr"] != 0x3F0EC and t2["addr"] != 0x3F0EC
        and imms_to(0x3F0EC) == [0x81C9E, 0x81ED6, 0xA146E]
    )
    rep.check("静态 S2：0x8199A 先 sys_sta_tsk(10,0) 再 sys_sta_tsk(9,0x101)，调 0x8C7A8/0x8BB70；"
              "0x819C6 btstl #8(EA bit3) 为 0 跳 0x819D4 跳过 sta_tsk(2,0)；"
              "0x819D8 borl #2,r0 作用 r0=0x3F0EB bit1、0x819DC borl #1,r8 作用 r8=0x3F0EB bit0；"
              "0x819E2 borl #2,r0 才作用 0x3F40C bit1；0x3F0EC 全镜像只有 3 处无关引用，"
              "附件称 [0x3F0EC]|=0x01 不成立",
              ok_s2, {"t1": t1, "t2": t2, "t3": t3, "refs_3f0ec": imms_to(0x3F0EC)})
    out["s2_8199a"] = {"t1": t1, "t2": t2, "t3": t3,
                       "refs_3f0ec": [hex(x) for x in imms_to(0x3F0EC)],
                       "call_3f0ea": len(imms_to(0x3F0EA))}

    # S3 0x8133A 状态分发 / 0x81A2C 第三 EA bit7 置位点
    m_134a = bitop_mask("borl", S(0x8134A)[1].get("u4")) if S(0x8134A) else None
    m_1366 = bitop_mask("btstl", S(0x81366)[1].get("u4")) if S(0x81366) else None
    m_1ad2 = bitop_mask("bandh", S(0x81AD2)[1].get("u4")) if S(0x81AD2) else None
    m_1ad4 = bitop_mask("borh", S(0x81AD4)[1].get("u4")) if S(0x81AD4) else None
    m_1ad8 = bitop_mask("bandl", S(0x81AD8)[1].get("u4")) if S(0x81AD8) else None
    ok_s3 = (
        S(0x81340) and S(0x81340)[1]["mnem"] == "mov"
        and S(0x81340)[1]["rj"] == 4 and S(0x81340)[1]["ri"] == 8
        and S(0x81342) and S(0x81342)[1]["i20"] == 0x3F0EA
        and S(0x81342)[1]["ri"] == 9
        and S(0x81346) and S(0x81346)[1]["rj"] == 9 and S(0x81346)[1]["ri"] == 0
        and S(0x81348) and S(0x81348)[1]["mnem"] == "add"
        and S(0x81348)[1]["u4"] == 1 and S(0x81348)[1]["ri"] == 0
        and S(0x8134A) and S(0x8134A)[1]["mnem"] == "borl"
        and S(0x8134A)[1]["u4"] == 8 and S(0x8134A)[1]["ri"] == 0 and m_134a == 0x08
        and S(0x8134C) and S(0x8134C)[1]["i8"] == 0x10
        and S(0x81350) and tgt(0x81350) == 0x813E2
        and S(0x8135C) and S(0x8135C)[1]["mnem"] == "cmp"
        and S(0x8135E) and S(0x8135E)[1]["mnem"] == "bne" and tgt(0x8135E) == 0x81378
        and S(0x81360) and tgt(0x81360) == 0x81400
        and S(0x81362) and S(0x81362)[1]["rj"] == 9 and S(0x81362)[1]["ri"] == 0
        and S(0x81364) and S(0x81364)[1]["u4"] == 1 and S(0x81364)[1]["ri"] == 0
        and S(0x81366) and S(0x81366)[1]["mnem"] == "btstl"
        and S(0x81366)[1]["u4"] == 4 and S(0x81366)[1]["ri"] == 0 and m_1366 == 0x04
        and S(0x81368) and S(0x81368)[1]["mnem"] == "bne" and tgt(0x81368) == 0x81374
        and S(0x8136A) and tgt(0x8136A) == 0x818C4
        and S(0x8136C) and tgt(0x8136C) == 0x8199A
        and S(0x8136E) and tgt(0x8136E) == 0x819EA
        and S(0x81374) and tgt(0x81374) == 0x81A2C
        and S(0x8137C) and tgt(0x8137C) == 0x81AE2
        and S(0x81384) and tgt(0x81384) == 0x81B0C
        and S(0x81388) and tgt(0x81388) == 0x81B2A
        and S(0x813B4) and tgt(0x813B4) == 0x8199A
        and S(0x813B6) and tgt(0x813B6) == 0x819EA
        and calls_to(0x8199A) == [0x8136C, 0x813B4]
        and calls_to(0x81A2C) == [0x81374]
        and S(0x81A32) and S(0x81A32)[1]["i20"] == 0x3F0EA
        and S(0x81A32)[1]["ri"] == 9
        and S(0x81A36) and S(0x81A36)[1]["i20"] == 0x45571
        and S(0x81A36)[1]["ri"] == 10
        and S(0x81A98) and S(0x81A98)[1]["mnem"] == "btsth"
        and S(0x81A98)[1]["u4"] == 8 and S(0x81A98)[1]["ri"] == 10
        and bitop_mask("btsth", 8) == 0x80
        and S(0x81AC6) and S(0x81AC6)[1]["mnem"] == "borh"
        and S(0x81AC6)[1]["u4"] == 8 and S(0x81AC6)[1]["ri"] == 10
        and S(0x81ACE) and S(0x81AD0) and S(0x81AD0)[1]["mnem"] == "add"
        and S(0x81AD2) and S(0x81AD2)[1]["mnem"] == "bandh"
        and S(0x81AD2)[1]["u4"] == 7 and S(0x81AD2)[1]["ri"] == 0 and m_1ad2 == 0x7F
        and S(0x81AD4) and S(0x81AD4)[1]["mnem"] == "borh"
        and S(0x81AD4)[1]["u4"] == 8 and S(0x81AD4)[1]["ri"] == 9 and m_1ad4 == 0x80
        and S(0x81AD6) and S(0x81AD8)[1]["mnem"] == "bandl"
        and S(0x81AD8)[1]["u4"] == 14 and S(0x81AD8)[1]["ri"] == 9 and m_1ad8 == 0xFE
        and S(0x81AE0) and S(0x81AE0)[1]["mnem"] == "ret"
    )
    rep.check("静态 S3：0x8133A 入口 mov r4→r8；0x8134A borl #8 实际作用 r0=0x3F0EB（非 EA）；"
              "0x81360 call 0x81400 是状态 0 首个调用；0x81366 btstl #4 测 EB bit2，"
              "非零 bne 0x81374→call:d 0x81A2C（唯一调用者）；为零走 0x818C4→0x8199A→0x819EA；"
              "0x81A2C 经 0x81AD4 borh #8,r9(EA) 置 EA bit7，并清 EB bit7(0x81AD2)/bit0(0x81AD8)；"
              "0x8199A 直接调用者仅 0x8136C/0x813B4",
              ok_s3, {"m_134a": m_134a, "m_1366": m_1366,
                      "m_1ad4": m_1ad4, "callers_8199a": [hex(x) for x in calls_to(0x8199A)]})
    out["s3_8133a"] = {"mask_8134a": m_134a, "mask_81366": m_1366,
                       "mask_81ad4": m_1ad4, "mask_81ad8": m_1ad8,
                       "callers_8199a": [hex(x) for x in calls_to(0x8199A)],
                       "callers_81a2c": [hex(x) for x in calls_to(0x81A2C)]}

    # S4 EA bit7 置位点 + 3F40C 位门
    ea7 = []
    for lpc, wpc, reg in ((0x81A32, 0x81AD4, 9), (0x8233A, 0x82374, 8),
                          (0x8233A, 0x823A8, 8)):
        ls = S(lpc); ws = S(wpc)
        if (ls and ls[1]["mnem"] == "ldi:20" and ls[1]["i20"] == 0x3F0EA
                and ls[1]["ri"] == reg and ws and ws[1]["mnem"] == "borh"
                and ws[1]["u4"] == 8 and ws[1]["ri"] == reg
                and bitop_mask("borh", ws[1]["u4"]) == 0x80):
            ea7.append(wpc)
    # R139 的 9 个直接紧随 ldi 站点仅覆盖低半字节/相邻位，未覆盖上述 3 个 EA bit7 setter
    r139_9 = [(0x81BC6, "borl", 2), (0x81F44, "bandh", 7), (0x8257E, "bandl", 13),
              (0x825AC, "borl", 8), (0x825C6, "bandl", 7), (0x825E0, "borh", 1),
              (0x82600, "borh", 2), (0xDD284, "borl", 4), (0xE2C8E, "borl", 4)]
    r139_masks = []
    r139_set_masks = []
    for wpc, mn, u4 in r139_9:
        ws = S(wpc)
        m = bitop_mask(mn, ws[1]["u4"]) if ws and ws[1]["mnem"] == mn else None
        r139_masks.append(m)
        if m is not None and mn.startswith("bor"):
            r139_set_masks.append(m)
    ok_s4 = (
        ea7 == [0x81AD4, 0x82374, 0x823A8]
        and len(ea7) == 3
        and all(m for m in r139_masks)
        and not any(m & 0x80 for m in r139_set_masks)
        and S(0x80824) and S(0x80824)[1]["mnem"] == "ldi:8"
        and S(0x80824)[1]["i8"] == 31 and S(0x80824)[1]["ri"] == 0
        and S(0x80826) and S(0x80826)[1]["mnem"] == "add"
        and S(0x80826)[1]["rj"] == 8 and S(0x80826)[1]["ri"] == 0
        and S(0x80828) and S(0x80828)[1]["i8"] == 63 and S(0x80828)[1]["ri"] == 1
        and S(0x8082A) and S(0x8082A)[1]["mnem"] == "and"
        and S(0x8082C) and S(0x8082E) and S(0x8082E)[1]["mnem"] == "cmp"
        and S(0x80830) and S(0x80830)[1]["mnem"] == "bne" and tgt(0x80830) == 0x8087A
        and S(0x80832) and S(0x80832)[1]["i20"] == 0x3F40C
        and S(0x80832)[1]["ri"] == 0
        and S(0x80836) and S(0x80836)[1]["mnem"] == "btstl"
        and S(0x80836)[1]["u4"] == 2 and S(0x80836)[1]["ri"] == 0
        and bitop_mask("btstl", 2) == 0x02
        and S(0x80838) and S(0x80838)[1]["mnem"] == "beq" and tgt(0x80838) == 0x80840
        and S(0x8083A) and S(0x8083A)[1]["mnem"] == "ldi:20"
        and S(0x8083A)[1]["i20"] == 0x82334 and S(0x8083A)[1]["ri"] == 12
        and S(0x8083E) and S(0x8083E)[1]["mnem"] == "call"
        and imms_to(0x82334) == [0x8083A]
        and S(0x819DE) and S(0x819DE)[1]["i20"] == 0x3F40C
        and S(0x819E2) and S(0x819E2)[1]["mnem"] == "borl"
        and S(0x819E2)[1]["u4"] == 2 and S(0x819E2)[1]["ri"] == 0
    )
    rep.check("静态 S4：全镜像 ldi:20 #0x3F0EA 的 52 处引用中，EA bit7 直接置位点 3 处："
              "0x81AD4 / 0x82374 / 0x823A8（R139 的 9 个直接紧随站点只看低位，漏掉 3 处 bit7 setter）；"
              "0x82372 置 EB bit7；0x80824..0x80830 每 64 拍门，0x80832 载入 3F40C，"
              "0x80836 btstl #2 测 bit1，0x80838 beq 跳过 0x8083A ldi #0x82334；"
              "0x82334 全镜像唯一立即数引用为 0x8083A；0x819DE/0x819E2 唯一置 3F40C bit1",
              ok_s4, {"ea7": [hex(x) for x in ea7], "imms_82334": [hex(x) for x in imms_to(0x82334)]})
    out["s4_ea_bit7"] = {
        "ea_bit7_setters": [hex(x) for x in ea7],
        "r139_9_site_masks": [hex(m) if m is not None else None for m in r139_masks],
        "imms_82334": [hex(x) for x in imms_to(0x82334)],
        "refs_3f40c": len(imms_to(0x3F40C)),
        "refs_3f0ea": len(imms_to(0x3F0EA)),
    }

    # S5 纯函数非恒真
    r_a = task1_restart_route(0, 0, 0x10)
    r_b1 = task1_restart_route(0x08, 0, 0x10)
    r_b2 = task1_restart_route(0, 0x04, 0x10)
    r_no = task1_restart_route(0, 0, 0x00)
    r_wrongbits = task1_restart_route(0x80, 0x40, 0x10)
    s0_8199a = state0_dispatch_route(0x00)
    s0_81a2c = state0_dispatch_route(0x04)
    s0_bit3 = state0_dispatch_route(0x08)
    ok_s5 = (
        bitop_mask("btstl", 8) == 0x08 and bitop_mask("btsth", 8) == 0x80
        and bitop_mask("btstl", 4) == 0x04 and bitop_mask("borh", 8) == 0x80
        and bitop_mask("bandl", 14) == 0xFE and bitop_mask("bandl", 13) == 0xFD
        and bitop_mask("bandh", 7) == 0x7F and bitop_mask("borl", 2) == 0x02
        and bitop_mask("borl", 1) == 0x01
        and inc16_addr(0x3F0EA) == 0x3F0EB
        and inc16_addr(0x3F0EA) != 0x3F0EC
        and r_a["path"] == "0x82334_call_823C2_82450" and r_a["ea_bit7"]
        and r_b1["path"] == "0x82388" and r_b2["path"] == "0x82388"
        and r_b1["ea_bit7"] and r_b2["ea_bit7"]
        and not r_no["ea_bit7"] and r_no["sta_tsk"] is None
        and r_wrongbits["path"] == "0x82334_call_823C2_82450"
        and s0_8199a == "0x8136A_818C4_0x8199A_3f40c_bit1"
        and s0_81a2c == "0x81374_to_0x81A2C_ea_bit7"
        and s0_bit3 == "0x8136A_818C4_0x8199A_3f40c_bit1"
        and svc8(0xE9) == -23 and svc8(0xEC) == -20 and svc8(0xD2) == -46
        and svc8(0xE9) != 0xE9
    )
    rep.check("纯函数 S5：位掩码证明 btstl #8=0x08 非 bit7、btstl #4=0x04 非 bit6、"
              "borh #8=0x80；task1_restart_route 证明仅 bit3(3F7B5)/bit2(EA) 选路径、"
              "bit7/bit6 不触发 0x82388，且仅 status==0x10 才置 EA/EB bit7 并 sta_tsk(1,1)；"
              "state0_dispatch_route 证明 EB bit2 才转 0x81A2C、bit3 不转；"
              "setter_map 证明 0x819D8/DC 目标 0x3F0EB 非 0x3F0EC；svc8 反例非恒真",
              ok_s5, {"r_a": r_a, "r_b1": r_b1, "r_b2": r_b2,
                      "r_no": r_no, "r_wrongbits": r_wrongbits,
                      "s0": [s0_8199a, s0_81a2c, s0_bit3]})
    out["s5_pure"] = {"restart_cases": {"A_status10": r_a, "B_7b5_bit3": r_b1,
                                        "B_ea_bit2": r_b2, "A_status00": r_no,
                                        "wrong_bits_80_40": r_wrongbits},
                      "state0_cases": {"00": s0_8199a, "04": s0_81a2c, "08": s0_bit3},
                      "setter_map": [t1, t2, t3]}
    out["s0_ref_3f0ea"] = len(imms_to(0x3F0EA))


# ---------------- 动态 ----------------

def _run(label, reg_pc, watch_a=None, watch_b=None, a_globals=None, b_globals=None):
    b = SpiDuplexBridge(QEMU, FWA, FWB, runtime_b=RUNTIME_B, reg_pc=reg_pc,
                             watch_a=watch_a, watch_b=watch_b,
                             a_globals=a_globals, b_globals=b_globals)
    r = b.run(label=label)
    at = open(r["a_log"], errors="replace").read()
    bt = open(r["b_log"], errors="replace").read()
    a_stw, a_regs = [], []
    for line in at.splitlines():
        m = p124.STW_RE.search(line)
        if m:
            a_stw.append({"pc": int(m.group(1), 16), "addr": int(m.group(2), 16),
                          "size": int(m.group(3)), "old": int(m.group(4), 16),
                          "new": int(m.group(5), 16), "steps": int(m.group(6))})
        m = p124.REG_RE.search(line)
        if m:
            a_regs.append({"pc": int(m.group(1), 16), "ps": int(m.group(2), 16),
                           "steps": int(m.group(5)),
                           "regs": {int(k): int(v, 16)
                                    for k, v in p124.REG_KV.findall(m.group(3))}})
    return {"phase": r.get("phase"), "error": r.get("error"),
            "b_count": int(r.get("b_count", 0)), "xfers": len(r.get("spi_xfers", [])),
            "cmd02": len(r.get("cmd02_windows", [])),
            "a_stw": a_stw, "a_regs": a_regs,
            "a_log_lines": len(at.splitlines()), "b_log_lines": len(bt.splitlines())}


def dynamic_checks(rep, out):
    if not os.path.isfile(QEMU) or not os.path.isfile(FWA) or not os.path.isfile(FWB):
        rep.info("skip", "缺 QEMU/固件，动态用例跳过")
        return

    # D0：零旋钮 + reg 0x8133A + stw 3F40C len1
    ag0 = ["-global", "fr-cpu.stw-addr=0x3F40C", "-global", "fr-cpu.stw-len=1",
           "-global", "fr-cpu.stw-max=128"]
    d0 = _run("r140_d0_entry_3f40c", "0x08133A", watch_a=ZERO_W_A, watch_b=ZERO_W_B,
              a_globals=ag0)
    obs0 = [d0["b_count"], d0["xfers"], d0["cmd02"]]
    pcs0 = [w["pc"] for w in d0["a_stw"]]
    bit1_any = any((w["old"] | w["new"]) & 0x02 for w in d0["a_stw"])
    ok0 = (
        d0["error"] is None and d0["phase"] == "spi"
        and tuple(obs0) in VALID_METRICS
        and len(d0["a_regs"]) >= 1
        and all(x["pc"] == 0x8133A for x in d0["a_regs"])
        and all(x["regs"].get(4) == 0 for x in d0["a_regs"])
        and len(d0["a_stw"]) >= 1
        and 0x80518 in pcs0
        and 0x819DE not in pcs0
        and not bit1_any
        and all(w["old"] == 0 and w["new"] == 0 for w in d0["a_stw"]
                if w["pc"] in (0x80518, 0x826EC))
    )
    rep.check("动态 D0（零旋钮新开关 38 s 只读）：A reglog 0x8133A 命中 " + str(len(d0["a_regs"]))
              + " 次，r4=0（状态 0 入口）；[0x3F40C] 写仅开机 0x80518 4B 零写/0x826EC old=0,new=0，"
              "全程无 bit1(0x02) 置位、0x819DE 0 命中；phase=spi 计数观测 "
              + "/".join(map(str, obs0)) + "（双稳态集合）",
              ok0, {"metrics": obs0, "regs_n": len(d0["a_regs"]),
                    "first_r4": d0["a_regs"][0]["regs"].get(4) if d0["a_regs"] else None,
                    "stw": [(hex(w["pc"]), hex(w["old"]), hex(w["new"])) for w in d0["a_stw"]],
                    "bit1_any": bit1_any})
    out["d0"] = {"metrics": obs0, "regs_n": len(d0["a_regs"]),
                 "first_regs": d0["a_regs"][0]["regs"] if d0["a_regs"] else None,
                 "stw": d0["a_stw"], "bit1_any": bit1_any}

    # D1：零旋钮 + reg 0x8157C（Task1 状态0 宿主首个永久等待）
    d1 = _run("r140_d1_8157c_block", "0x08157C", watch_a=ZERO_W_A, watch_b=ZERO_W_B)
    obs1 = [d1["b_count"], d1["xfers"], d1["cmd02"]]
    ok1 = (
        d1["error"] is None and d1["phase"] == "spi"
        and tuple(obs1) in VALID_METRICS
        and len(d1["a_regs"]) >= 1
        and all(x["pc"] == 0x8157C and x["regs"].get(5) == 9
                and x["regs"].get(6) == 0x400 and x["regs"].get(7) == 2
                and x["regs"].get(12) == 0xFFFFFFD2 for x in d1["a_regs"])
    )
    rep.check("动态 D1（零旋钮新开关 38 s 只读）：A reglog 0x8157C 命中 " + str(len(d1["a_regs"]))
              + " 次，r5=9/r6=0x400/r7=2/r12=0xFFFFFFD2（-46=wai_flg）→ 0x81360 调用 0x81400 后"
              "命中状态 0 宿主该 wait；Round 141 已证 0x8157E 返回、真正阻塞在 0x81622；"
              "phase=spi 计数观测 " + "/".join(map(str, obs1)),
              ok1, {"metrics": obs1, "regs_n": len(d1["a_regs"]),
                    "first_regs": d1["a_regs"][0]["regs"] if d1["a_regs"] else None})
    out["d1"] = {"metrics": obs1, "regs_n": len(d1["a_regs"]),
                 "first_regs": d1["a_regs"][0]["regs"] if d1["a_regs"] else None}

    # D2：零旋钮 + reg 0x81362（0x81400 返回点，预期 0）
    d2 = _run("r140_d2_81362_ret", "0x081362", watch_a=ZERO_W_A, watch_b=ZERO_W_B)
    obs2 = [d2["b_count"], d2["xfers"], d2["cmd02"]]
    ok2 = (
        d2["error"] is None and d2["phase"] == "spi"
        and tuple(obs2) in VALID_METRICS
        and len(d2["a_regs"]) == 0
    )
    rep.check("动态 D2（零旋钮新开关 38 s 只读）：A reglog 0x81362 命中 0 次 → 0x81400 "
              "未返回，后续 0x81366/0x8136A/0x8136C/0x81374 与 0x8199A/0x81A2C 全不可达；"
              "phase=spi 计数观测 " + "/".join(map(str, obs2)),
              ok2, {"metrics": obs2, "regs_n": len(d2["a_regs"])})
    out["d2"] = {"metrics": obs2, "regs_n": len(d2["a_regs"])}

    # D3：零旋钮 + reg 0x80832（64 拍门后载入 3F40C 的阳性对照）
    d3 = _run("r140_d3_80832_gate", "0x080832", watch_a=ZERO_W_A, watch_b=ZERO_W_B)
    obs3 = [d3["b_count"], d3["xfers"], d3["cmd02"]]
    ok3 = (
        d3["error"] is None and d3["phase"] == "spi"
        and tuple(obs3) in VALID_METRICS
        and len(d3["a_regs"]) >= 1
        and all(x["pc"] == 0x80832 for x in d3["a_regs"])
    )
    rep.check("动态 D3（零旋钮新开关 38 s 只读，阳性对照）：A reglog 0x80832 命中 "
              + str(len(d3["a_regs"])) + " 次（>0）→ vec=0x2B 每 64 拍门自然到达 3F40C 位测试；"
              "phase=spi 计数观测 " + "/".join(map(str, obs3)),
              ok3, {"metrics": obs3, "regs_n": len(d3["a_regs"])})
    out["d3"] = {"metrics": obs3, "regs_n": len(d3["a_regs"])}

    # D4：零旋钮 + reg 0x8083A（bit1 分支目标，预期 0）
    d4 = _run("r140_d4_8083a_bit1", "0x08083A", watch_a=ZERO_W_A, watch_b=ZERO_W_B)
    obs4 = [d4["b_count"], d4["xfers"], d4["cmd02"]]
    ok4 = (
        d4["error"] is None and d4["phase"] == "spi"
        and tuple(obs4) in VALID_METRICS
        and len(d4["a_regs"]) == 0
    )
    rep.check("动态 D4（零旋钮新开关 38 s 只读）：A reglog 0x8083A 命中 0 次 → "
              "[0x3F40C].bit1 从未置位，0x80838 beq 总跳过 0x82334 调用（唯一立即数引用），"
              "0x82334/0x82374/0x823A8 与 0x81A2C/0x81AD4 不可达；phase=spi 计数观测 "
              + "/".join(map(str, obs4)),
              ok4, {"metrics": obs4, "regs_n": len(d4["a_regs"])})
    out["d4"] = {"metrics": obs4, "regs_n": len(d4["a_regs"])}

    ok_sum = (
        tuple(obs0) in VALID_METRICS and tuple(obs1) in VALID_METRICS
        and tuple(obs2) in VALID_METRICS and tuple(obs3) in VALID_METRICS
        and tuple(obs4) in VALID_METRICS
        and len(d0["a_regs"]) >= 1 and len(d1["a_regs"]) >= 1
        and len(d2["a_regs"]) == 0 and len(d3["a_regs"]) >= 1
        and len(d4["a_regs"]) == 0 and not bit1_any
    )
    rep.check("汇总：D0 入口 0x8133A=" + str(len(d0["a_regs"])) + " 次(r4=0) / D1 0x8157C=1"
              " 次（Round 141 更正：非永久阻塞，真正阻塞 0x81622）/ D2 返回点 0x81362=0 / D3 64拍门 0x80832="
              + str(len(d3["a_regs"])) + " 次 / D4 bit1 分支 0x8083A=0，3F40C 无 bit1 写 → "
              "附件 §9.4 链上游在 0x81400 内被 0x81622 wai_flg(4,0x2000,2) 截断（见 r141）；D1/D3 阳性对照非恒真",
              ok_sum, {"D0": obs0, "D1": obs1, "D2": obs2, "D3": obs3, "D4": obs4,
                       "hits": [len(d0["a_regs"]), len(d1["a_regs"]),
                                len(d2["a_regs"]), len(d3["a_regs"]), len(d4["a_regs"])]})
    out["summary"] = {"D0": obs0, "D1": obs1, "D2": obs2, "D3": obs3, "D4": obs4,
                      "hits": {"8133A": len(d0["a_regs"]), "8157C": len(d1["a_regs"]),
                               "81362": len(d2["a_regs"]), "80832": len(d3["a_regs"]),
                               "8083A": len(d4["a_regs"])},
                      "bit1_3f40c_never_set": not bit1_any}


def main():
    rep = Reporter()
    out = {}
    print("== 静态/纯函数核验 ==")
    fw = Path(FWA).read_bytes()
    sites = p129.load_sites(fw, A_BASE)
    fixed = {}
    for pc, mn, vals, sz in sites:
        info2 = dict(vals)
        info2["mnem"] = mn
        info2["size"] = sz
        fixed[pc] = (pc, info2, vals, sz)
    static_checks(rep, out, sites, fixed)
    print("== 动态核验（真实 A/B 双机 38 s ×5，只读 stw/reglog）==")
    dynamic_checks(rep, out)
    print(f"RESULT: {rep.passed} PASS / {rep.failed} FAIL")
    ART.mkdir(parents=True, exist_ok=True)
    JSON_OUT.write_text(json.dumps({
        "round": 140,
        "source": "user attachment b_cmd09_and_rombase_analysis.md §9.4 + KNOWN_ISSUES.md "
                  "§1 P1; read-only stw/reglog; no C/H change",
        "summary": "Corrected attachment §9.4: 0x82346 btstl #8 tests bit3 of [0x3F7B5] "
                   "(not bit7), 0x8234A btstl #4 tests bit2 of [0x3F0EA] (not bit6); "
                   "both 0x82334 paths set [0x3F0EA].bit7 via 0x82374/0x823A8 borh #8 "
                   "and sys_sta_tsk(1,1); full-image EA bit7 setters include a third "
                   "site 0x81AD4 (0x81A2C via 0x81374); 0x8199A writes 0x3F0EB bit1/bit0 "
                   "and 0x3F40C bit1 (not 0x3F0EC); zero-knob 38s enters 0x8133A once "
                   "(r4=0) hits 0x8157C wai_flg(9,0x400,2) inside 0x81400; Round 141 errata: "
                   "0x8157E hits so the wait returns and the real permanent block is 0x81622 "
                   "wai_flg(4,0x2000,2); 0x81362 return point 0 hits; tick gate 0x80832 hits >0 but 0x8083A "
                   "0 hits and [0x3F40C].bit1 never set.",
        "passed": rep.passed, "failed": rep.failed,
        "checks": rep.records, "data": out,
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0 if rep.failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())