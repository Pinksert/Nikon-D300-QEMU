#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r266_root_menu_selection_and_17a71a_gates.py — Round 266 (P1 §1, 承接 R265 下一步①②).

范围与纪律：
- 零 C/H 模型改动、零新增设备环境变量、零客户机 RAM/IRQ/flag/帧注入。
- 静态只读 data/B3000111.bin（B 基址 0x40000）与任务表/RealOS SVC 表源码。
- 函数级 Oracle 使用 emu/fr_emu.py 在真实 B ROM 指令流上执行，显式桩边界全部列明并记录调用参数：
  (a) UI 重绘/提示音/通知副作用叶子（_UI_REDRAW_STUBS，它们在 Oracle 中会卡在 LCD/DMA 状态忙等，与门逻辑无关）；
  (b) CF FAT 文件大小/打开门 0x17AE04（fs_ok 控制返回值并记录期望大小入参 r4）；
  (c) 固件文件校验 0x125A42（fw_ret 控制返回值并记录 (r4,r5)）；
  (d) tick 读取 0x40492（单调 +600 计数使 0x17AE82 的 500-tick 等待环有限退出）；
  (e) poster 内部外部调用 0x124F5A（与 R262 同约定返回 r4=0）。
  int #0x40 SVC 在执行前拦截记录 (pc, svc_low8, r4, r5)，按 r12 返回码约定写入 r12（默认 0，
  SVC 0x96 = sys_pol_flg 的返回值由 svc96_ret 显式控制）。call:d 桩先正常执行延迟槽指令再写 r4 返回值。
- 真实 QEMU 仅 B-only（-M d300-b）：自然基线只开基线环境 D300_DISPATCH/D300_EVT/D300_DONE，仅用
  HMP pmemsave / xp、fr-cpu.reglog-on-pc 与 fr-cpu.stw-* 做非扰动观测。反事实部分仅切换仓库
  **既有默认关模型** 环境变量（D300_B_TICK48=1；D300_DUAL60_DEV=1 + D300_DUAL60_STATUS=0x8C），
  不 poke RAM、不改 C/H，结论严格限定为默认关模型组合反事实，非自然打通。

本轮实证结论（P1 §1 仍 OPEN）：
1) R265 下一步①闭环：root context P266=0x9F5BCFA0（screen 192、parent=0、21 行、rowtbl=0x9F5BCFC0）
   到 screen 261/267 的两条 word3 选择路径在 187 个静态 UI context 中入边唯一，并经真实 0x207FC0(OK=0x4000000)
   Oracle 逐跳验证。C266/C260 的 row0 与 row1 共用 handler（972/973→0x21C70C、958/959→0x24891A），
   而 handler 门硬编码比较 row1 行地址，故 row0 同样 fail-closed 并回退。
2) R265 下一步②与 0x17AC50 内部多层门：0x207FC0 事件分派契约（OK/Back/光标上下/根回退）闭合；
   0x17AC50 在 mode 匹配后仍有 0x17A71A（mode 1/2/3）或 0x17A78C（mode 4）→ 0x17AE04（CF FS 门）
   → 条件/分支 0x125A42 校验 → 0x17AE82/0x17AF0A 生产。门字节 0x9F5A106B 在 0x17A71A 要求 !=2、
   在 0x17A78C 要求 ==2（互斥）；纯函数门与真实 ROM 1024 向量×2 函数差分 0 失配。
3) 真实 QEMU 自然基线：0x120F44 条件全满足，但 0x17A71A 字节条件败于 0x84A2=0 与 0x9F58D442&0x20==0，
   0x17A78C 败于 0x9F5A106B!=2 与 0x84A2==0。唯一调用 [0x84A2]=1 路径 0x15CB52 的调用点在 Task 21
   （入口 0x15C89A）循环内 0x15C8E6；Task 21 自然阻塞在 0x1A3682 内 sys_dly_tsk(10)（0x1A369C int #0x40
   命中 1 次、其后 0x1A369E 命中 0 次）。
   反事实 A（仅 D300_B_TICK48=1）：dly_tsk 返回（0x1A369E 命中）并到达 0x15CB52，但 0x1A36DA(0)
   因 0x60000100 窗口未映射（读 0）不满足 bits[3:2]==3，走 0x15CD20 由 0x15CDD4 把 0x84A2 写 0。
   反事实 B（叠加 D300_DUAL60_DEV=1 D300_DUAL60_STATUS=0x8C）：真实 0x15CBBA 执行并把 [0x84A2] 写成 1，
   0x9F58D442 推进至 0xC8，但 bit5(0x20) 仍为 0，0x17A71A 字节条件仍只剩该位不满足；UI C/mode 仍 0，
   0x207FC0/0x138C72/0x17AC50 仍全 0 命中。

退出码：0 全 PASS；1 有 FAIL；2 环境缺失。
"""
import itertools
import json
import os
import re
import socket
import struct
import subprocess
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = Path(os.path.dirname(os.path.dirname(HERE)))
sys.path.insert(0, os.path.join(REPO, "emu"))
sys.path.insert(0, HERE)

import fr_dis  # noqa: E402
import fr_emu  # noqa: E402
import task_cover  # noqa: E402
from fr_emu_mem import sx  # noqa: E402

import importlib.util  # noqa: E402
_spec263 = importlib.util.spec_from_file_location(
    "probe_r263_mod", os.path.join(HERE, "probe_r263_ui_action_dispatch_source_and_gate_identity.py"))
_p263 = importlib.util.module_from_spec(_spec263)
_spec263.loader.exec_module(_p263)
scan_contexts = _p263.scan_contexts

QEMU = os.environ.get("QEMU", str(Path.home() / "qemu" / "build-fr" / "qemu-system-fr"))
FWB = str(REPO / "data" / "B3000111.bin")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r266_root_menu_selection_and_17a71a_gates"
JSON_OUT = ART / "r266_root_menu_selection_and_17a71a_gates.json"

B_BASE = 0x40000
BLOB_ROM = 0x26F534
BLOB_RAM = 0x9F5AF7D8
BLOB_LEN = 0x11C48
ACTION_TAB_ROM = 0x26F9B0
SCREEN_TAB_ROM = 0x273628
ACTION_TAB_RAM = 0x9F5AFC54
SCREEN_TAB_RAM = 0x9F5B38CC
BOOT_CLEAR_PC = 0x40384

CTX_GLOBAL = 0x9F5A3118
MODE_BYTE = 0x9F59F8B8
SIZE_B4 = 0x9F59F8B4
CMD0D_BUF = 0x9F58D44E
SLOT13_FLAG = 0x9F58D5AD
ROOT_PTR = 0x9F595ABC
STOP = 0x00F00000

P266 = 0x9F5BCFA0
C266 = 0x9F5BCF60
C1 = 0x9F5BCF20
GP260 = 0x9F5BD840
P260 = 0x9F5BD9C0
C260 = 0x9F5BDA10
C2 = 0x9F5BDA50

STW_RE = re.compile(
    r"FR-STW: pc=0x([0-9a-fA-F]+) addr=0x([0-9a-fA-F]+) size=(\d+) "
    r"old=0x([0-9a-fA-F]+) new=0x([0-9a-fA-F]+) steps=(\d+)"
)
REG_RE = re.compile(r"FR: REG pc=0x([0-9a-fA-F]+)")
ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


class Rep:
    def __init__(self):
        self.checks = []
        self.static = {}
        self.pure = {}
        self.oracle = {}
        self.dynamic = {}

    def check(self, name, ok):
        self.checks.append({"name": name, "ok": bool(ok)})
        print(("PASS " if ok else "FAIL ") + name, flush=True)

    def ok(self):
        return all(c["ok"] for c in self.checks)


# ---------------------------------------------------------------------------
# 纯函数模型（不依赖全局可变状态）
# ---------------------------------------------------------------------------

def sext16(v):
    v &= 0xFFFF
    return v - 0x10000 if v & 0x8000 else v


def row_pointer(rowtbl, cursor_lo, cursor_hi):
    s = sext16(cursor_lo) + sext16(cursor_hi)
    return (rowtbl + (s << 4)) & 0xFFFFFFFF


def pure_120f44(w31f8, w31f4, w31ec, mmio107):
    if w31f8 != 0 or w31f4 != 0 or w31ec != 0:
        return False
    return (mmio107 & 0x40) == 0


def pure_17a71a(v):
    if not pure_120f44(v["w31f8"], v["w31f4"], v["w31ec"], v["mmio107"]):
        return False
    if v["b_d453"] & 0x40:
        return False
    if (v["b_84a2"] & 0xFF) == 0:
        return False
    if v["svc96_r12"] != 0:
        return False
    if (v["b_d442"] & 0x20) == 0:
        return False
    if (v["b_106b"] & 0xFF) == 2:
        return False
    return True


def pure_17a78c(v):
    if (v["b_106b"] & 0xFF) != 2:
        return False
    if (v["b_10ee"] & 0xFF) != 0:
        return False
    if not pure_120f44(v["w31f8"], v["w31f4"], v["w31ec"], v["mmio107"]):
        return False
    if (v["b_84a2"] & 0xFF) == 0:
        return False
    if v["svc96_r12"] != 0:
        return False
    return True


def pure_17a71a_byte_conditions(v):
    """只针对 RAM/MMIO 字节与半字的子条件逐项 True/False 列表（SVC 结果另列）。"""
    return {
        "c120f44_31f8_zero": v["w31f8"] == 0,
        "c120f44_31f4_zero": v["w31f4"] == 0,
        "c120f44_31ec_zero": v["w31ec"] == 0,
        "c120f44_mmio107_bit40_clear": (v["mmio107"] & 0x40) == 0,
        "c_d453_bit40_clear": (v["b_d453"] & 0x40) == 0,
        "c_84a2_nonzero": (v["b_84a2"] & 0xFF) != 0,
        "c_d442_bit20_set": (v["b_d442"] & 0x20) != 0,
        "c_106b_not2": (v["b_106b"] & 0xFF) != 2,
    }


def pure_17a78c_byte_conditions(v):
    return {
        "c_106b_eq2": (v["b_106b"] & 0xFF) == 2,
        "c_10ee_zero": (v["b_10ee"] & 0xFF) == 0,
        "c120f44_31f8_zero": v["w31f8"] == 0,
        "c120f44_31f4_zero": v["w31f4"] == 0,
        "c120f44_31ec_zero": v["w31ec"] == 0,
        "c120f44_mmio107_bit40_clear": (v["mmio107"] & 0x40) == 0,
        "c_84a2_nonzero": (v["b_84a2"] & 0xFF) != 0,
    }


def pure_dual60_status_bits32(b):
    return ((b & 0xFF) >> 2) & 3 == 3


def pure_root_init_byte(r4):
    return 6 if r4 == 0 else 7


def pure_mode_route(mode):
    if mode == 1:
        return "mode1_producer_80"
    if mode == 2:
        return "mode2_producer_40"
    if mode == 3:
        return "mode3_non_cmd0d_branch"
    if mode == 4:
        return "mode4_producer_80"
    return "default_no_cmd0d"


# ---------------------------------------------------------------------------
# B 固件函数级 Oracle（真实 ROM 指令执行，显式桩边界）
# ---------------------------------------------------------------------------

class OracleB:
    def __init__(self, rom, fs_ok=1, fw_ret=0, svc96_ret=0):
        self.rom = rom
        self.m = fr_emu.Mem()
        self.m.load_rom(B_BASE, rom)
        blob = rom[BLOB_ROM - B_BASE:BLOB_ROM - B_BASE + BLOB_LEN]
        for i, b in enumerate(blob):
            self.m.ram[BLOB_RAM + i] = b
        self.cpu = fr_emu.Fr(self.m, fr_emu.TABLE)
        self.cpu.r[15] = 0x9F800000
        self.cpu.dr[2] = 0x9F800000
        self.tick = 0
        self.fs_ok = fs_ok
        self.fw_ret = fw_ret
        self.svc96_ret = svc96_ret
        self.extra_r4_stubs = {}
        # 纯 UI 重绘/提示音/通知副作用叶子（避免 Oracle 卡入 LCD/DMA 忙等；与门判断无关）
        self.ui_stubs = {
            0x23A2C2, 0x14CD98, 0x254D66, 0x23B34E, 0x23B908, 0x23CCD4, 0x19B822,
            0x1203CC, 0x14E614, 0x120064, 0x17AB8E, 0x17AC10, 0x19B8F0, 0x23E9CC,
            0x1B6342, 0x17B166, 0x243232, 0x1489C4, 0x2396C4, 0x14CD16, 0x14CD54,
            0x21CBF8, 0x248E20, 0x161802,
        }
        self.calls = []
        self.svcs = []
        self.fs_calls = []
        self.fw_calls = []
        self.stubbed_log = []

    def set_c(self, c, cl=0, ch=0):
        self.m.wr(CTX_GLOBAL, 4, c)
        if c:
            self.m.wr(c + 0xC, 2, cl)
            self.m.wr(c + 0xE, 2, ch)

    def set_mode(self, mode):
        self.m.wr(MODE_BYTE, 4, mode)

    def set_gates(self, **kw):
        m = self.m
        m.wr(0x9F5A31F8, 2, kw.get("w31f8", 0))
        m.wr(0x9F5A31F4, 2, kw.get("w31f4", 0))
        m.wr(0x9F5A31EC, 2, kw.get("w31ec", 0))
        m.wr(0x50000107, 1, kw.get("mmio107", 0))
        m.wr(0x9F58D453, 1, kw.get("b_d453", 0))
        m.wr(0x84A2, 1, kw.get("b_84a2", 1))
        m.wr(0x9F58D442, 1, kw.get("b_d442", 0x20))
        m.wr(0x9F5A106B, 1, kw.get("b_106b", 0))
        m.wr(0x9F5A10EE, 1, kw.get("b_10ee", 0))
        m.wr(SIZE_B4, 4, kw.get("size_b4", 0x80002))

    def _stub_kind(self, target):
        if target == 0x17AE04:
            return "fs"
        if target == 0x125A42:
            return "fw"
        if target == 0x40492:
            return "tick"
        if target == 0x124F5A:
            return "fixed"
        if target in self.ui_stubs or target in self.extra_r4_stubs:
            return "fixed"
        return None

    def run(self, entry, r4=0, r5=0, c=None, cl=None, ch=None,
            max_steps=60000, stop_after_cmd0d_poster=False):
        m = self.m
        cpu = self.cpu
        self.calls = []
        self.svcs = []
        self.fs_calls = []
        self.fw_calls = []
        self.stubbed_log = []
        if c is not None:
            self.set_c(c, cl if cl is not None else 0, ch if ch is not None else 0)
        else:
            cur = m.rd(CTX_GLOBAL, 4)
            if cur and cl is not None:
                m.wr(cur + 0xC, 2, cl)
            if cur and ch is not None:
                m.wr(cur + 0xE, 2, ch)
        cpu.pc = entry
        cpu.r[4] = r4
        cpu.r[5] = r5
        cpu.dr[1] = STOP
        cpu.delay = None
        cpu.halted = False
        cpu.halt_reason = ""
        steps = 0
        stop_ret_pc = None
        while steps < max_steps:
            if stop_ret_pc is not None and cpu.pc == stop_ret_pc:
                break
            if stop_ret_pc is None and cpu.pc == STOP:
                break
            if cpu.halted:
                break
            pc = cpu.pc
            if m.rd(pc, 2) == 0x1F40:
                s_no = cpu.r[12] & 0xFF
                self.svcs.append((pc, s_no, cpu.r[4], cpu.r[5]))
                cpu.r[12] = self.svc96_ret if s_no == 0x96 else 0
                cpu.pc += 2
                steps += 1
                continue
            ins = fr_dis.TABLE.decode(m.rom, pc - B_BASE) if B_BASE <= pc < m.rom_end else None
            if ins and ins[0] in ("call", "call:d"):
                mn = ins[0]
                sz = ins[3]
                v = ins[2]
                if "rel12" in v:
                    target = (pc + 2 + sx(v["rel12"], 11) * 2) & 0xFFFFFFFF
                else:
                    target = cpu.r[v["ri"]] & 0xFFFFFFFF
                kind = self._stub_kind(target)
                if kind is not None:
                    if mn == "call:d":
                        cpu.pc = pc + sz
                        ds_pc = cpu.pc
                        cpu.delay = None
                        cpu.step()
                        steps += 1
                        assert cpu.delay is None, "delayed op in stub delay slot @0x%X" % ds_pc
                    else:
                        cpu.pc = pc + sz
                        steps += 1
                    if kind == "fs":
                        self.fs_calls.append(cpu.r[4])
                        self.stubbed_log.append(("fs", cpu.r[4], self.fs_ok))
                        cpu.r[4] = self.fs_ok
                    elif kind == "fw":
                        self.fw_calls.append((cpu.r[4], cpu.r[5]))
                        self.stubbed_log.append(("fw", cpu.r[4], self.fw_ret))
                        cpu.r[4] = self.fw_ret
                    elif kind == "tick":
                        self.tick += 600
                        cpu.r[4] = self.tick
                    else:
                        ret_v = self.extra_r4_stubs.get(target, 0)
                        self.stubbed_log.append(("stub", target, ret_v))
                        cpu.r[4] = ret_v
                    cpu.dr[1] = cpu.pc
                    continue
                else:
                    self.calls.append((pc, target))
                    if stop_after_cmd0d_poster and target == 0x12E6F8:
                        cpu.step()
                        steps += 1
                        if stop_ret_pc is None:
                            stop_ret_pc = cpu.dr[1]
                        continue
            cpu.step()
            steps += 1
        cur_c = m.rd(CTX_GLOBAL, 4)
        pc_end = cpu.pc
        ok = (stop_ret_pc is not None and pc_end == stop_ret_pc) or pc_end == STOP
        return {
            "pc_end": hex(pc_end),
            "ok": bool(ok and not cpu.halted),
            "halted": bool(cpu.halted),
            "halt_reason": cpu.halt_reason,
            "steps": steps,
            "C": cur_c,
            "buf0D": m.rd(CMD0D_BUF, 1),
            "slot_flag": m.rd(SLOT13_FLAG, 1),
            "cl": m.rd(cur_c + 0xC, 2) if cur_c else None,
            "poster_pcs": [pc for pc, t in self.calls if t == 0x12E6F8],
            "n_17AC50": sum(1 for _, t in self.calls if t == 0x17AC50),
            "n_wrap_c1": sum(1 for _, t in self.calls if t == 0x21CB2C),
            "n_wrap_c2": sum(1 for _, t in self.calls if t == 0x248D66),
            "n_17A71A": sum(1 for _, t in self.calls if t == 0x17A71A),
            "n_17A78C": sum(1 for _, t in self.calls if t == 0x17A78C),
            "n_17AE82": sum(1 for _, t in self.calls if t == 0x17AE82),
            "n_17AF0A": sum(1 for _, t in self.calls if t == 0x17AF0A),
            "fs_calls": list(self.fs_calls),
            "fw_calls": [list(x) for x in self.fw_calls],
            "svcs_d0": [[r4, r5] for _, s, r4, r5 in self.svcs if s == 0xD0],
            "stubbed_calls": len(self.stubbed_log),
        }


def oracle_gate_simple(rom, entry, v):
    m = fr_emu.Mem()
    m.load_rom(B_BASE, rom)
    m.wr(0x9F5A31F8, 2, v["w31f8"])
    m.wr(0x9F5A31F4, 2, v["w31f4"])
    m.wr(0x9F5A31EC, 2, v["w31ec"])
    m.wr(0x50000107, 1, v["mmio107"])
    m.wr(0x9F58D453, 1, v["b_d453"])
    m.wr(0x84A2, 1, v["b_84a2"])
    m.wr(0x9F58D442, 1, v["b_d442"])
    m.wr(0x9F5A106B, 1, v["b_106b"])
    m.wr(0x9F5A10EE, 1, v["b_10ee"])
    cpu = fr_emu.Fr(m, fr_emu.TABLE)
    cpu.r[15] = 0x9F800000
    cpu.dr[2] = 0x9F800000
    cpu.pc = entry
    cpu.dr[1] = STOP
    st = 0
    while st < 5000 and cpu.pc != STOP and not cpu.halted:
        if m.rd(cpu.pc, 2) == 0x1F40:
            s_no = cpu.r[12] & 0xFF
            cpu.r[12] = v["svc96_r12"] if s_no == 0x96 else 0
            cpu.pc += 2
            st += 1
            continue
        cpu.step()
        st += 1
    return cpu.r[4]


# ---------------------------------------------------------------------------
# 快速精确的静态调用者/立即数扫描
# ---------------------------------------------------------------------------

def build_call_pat_deltas():
    out = []
    for b0 in range(0xD0, 0xE0):
        for b1 in range(256):
            b = bytes([b0, b1])
            x = fr_dis.TABLE.decode(b, 0)
            if x and x[0] in ("call", "call:d") and "rel12" in x[2]:
                t0 = fr_dis.target_of(1000, x[2])
                out.append((b, x[0], t0 - 1000))
    return out


def direct_calls_fast(rom, target, pats):
    found = set()
    for pb, mn, delta in pats:
        pc = target - delta
        i = pc - B_BASE
        if 0 <= i <= len(rom) - 2 and (i % 2) == 0 and rom[i:i + 2] == pb:
            x = fr_dis.TABLE.decode(rom, i)
            if x and fr_dis.target_of(pc, x[2]) == target:
                found.add((pc, x[0]))
    return sorted(found)


def strict_ldi_calls(rom, target):
    out = []
    pat = struct.pack(">I", target)
    s = 0
    while True:
        i = rom.find(pat, s)
        if i < 0:
            break
        if i >= 2 and rom[i - 2] == 0x9F and (rom[i - 1] & 0xF0) == 0x80:
            reg = rom[i - 1] & 0xF
            w = struct.unpack(">H", rom[i + 4:i + 6])[0]
            if w == (0x9710 | reg) or w == (0x9F10 | reg):
                out.append(B_BASE + i - 2)
        s = i + 1
    return sorted(out)


# ---------------------------------------------------------------------------
# 静态与纯函数检查
# ---------------------------------------------------------------------------

def static_checks(rep, rom, ctxs, pats):
    st = rep.static

    def dec(pc):
        return fr_dis.TABLE.decode(rom, pc - B_BASE)

    def mn_at(pc):
        x = dec(pc)
        return x[0] if x else None

    def tgt_at(pc):
        x = dec(pc)
        return fr_dis.target_of(pc, x[2]) if x else None

    # S1 root/chain context headers + screen method table
    exp_scr = {
        192: (0xC0000000, 0x21710E, 0x20736C),
        214: (0xC0000000, 0x24614C, 0x246370),
        257: (0xC0000000, 0x247D3E, 0x247AEA),
        260: (0xC0000000, 0x2484FA, 0x24854A),
        261: (0xC0000000, 0x24895E, 0x248980),
        266: (0xC0000000, 0x21C1D8, 0x21C224),
        267: (0xC0000000, 0x21C752, 0x21C774),
    }
    scr_ok = True
    scr_got = {}
    for s, exp in exp_scr.items():
        got = struct.unpack(">III", rom[SCREEN_TAB_ROM + s * 12 - B_BASE:SCREEN_TAB_ROM + s * 12 - B_BASE + 12])
        scr_got[str(s)] = [hex(x) for x in got]
        scr_ok = scr_ok and got == exp
    hdr_p266 = struct.unpack(">HHIHHHHHHIII", rom[0x26F534 + (P266 - BLOB_RAM) - B_BASE:
                                                   0x26F534 + (P266 - BLOB_RAM) - B_BASE + 32])
    rt_c266 = struct.unpack(">I", rom[0x26F534 + (C266 - BLOB_RAM) - B_BASE + 0x1C:
                                     0x26F534 + (C266 - BLOB_RAM) - B_BASE + 0x20])[0]
    rt_gp260 = struct.unpack(">I", rom[0x26F534 + (GP260 - BLOB_RAM) - B_BASE + 0x1C:
                                      0x26F534 + (GP260 - BLOB_RAM) - B_BASE + 0x20])[0]
    rt_p260 = struct.unpack(">I", rom[0x26F534 + (P260 - BLOB_RAM) - B_BASE + 0x1C:
                                     0x26F534 + (P260 - BLOB_RAM) - B_BASE + 0x20])[0]
    rt_c260 = struct.unpack(">I", rom[0x26F534 + (C260 - BLOB_RAM) - B_BASE + 0x1C:
                                     0x26F534 + (C260 - BLOB_RAM) - B_BASE + 0x20])[0]
    rt_c1 = struct.unpack(">I", rom[0x26F534 + (C1 - BLOB_RAM) - B_BASE + 0x1C:
                                   0x26F534 + (C1 - BLOB_RAM) - B_BASE + 0x20])[0]
    rt_c2 = struct.unpack(">I", rom[0x26F534 + (C2 - BLOB_RAM) - B_BASE + 0x1C:
                                   0x26F534 + (C2 - BLOB_RAM) - B_BASE + 0x20])[0]
    st["screen_table"] = scr_got
    st["context_rowtbls"] = {
        "P266": hex(0x9F5BCFC0), "C266": hex(rt_c266), "GP260": hex(rt_gp260),
        "P260": hex(rt_p260), "C260": hex(rt_c260), "C1": hex(rt_c1), "C2": hex(rt_c2),
    }
    blob_ram_off_ok = (ACTION_TAB_RAM - BLOB_RAM == ACTION_TAB_ROM - BLOB_ROM
                       and SCREEN_TAB_RAM - BLOB_RAM == SCREEN_TAB_ROM - BLOB_ROM)
    s1 = (scr_ok and hdr_p266[8] == 192 and hdr_p266[9] == 0
          and hdr_p266[3] == 21 and hdr_p266[4] == 21 and hdr_p266[11] == 0x9F5BCFC0
          and rt_c266 == 0x9F5BCF80 and rt_gp260 == 0x9F5BD860 and rt_p260 == 0x9F5BD9E0
          and rt_c260 == 0x9F5BDA30 and rt_c1 == 0x9F5BCF40 and rt_c2 == 0x9F5BDA70
          and blob_ram_off_ok)
    rep.check("S1 root P266 header, chain rowtbls & 7 screen method entries", s1)

    # S2 187 static UI contexts: word3 incoming edge uniqueness
    target_ctxs = {P266: "P266", C266: "C266", C260: "C260", GP260: "GP260",
                   P260: "P260", C1: "C1", C2: "C2"}
    in_edges = {k: [] for k in target_ctxs}
    for c in ctxs:
        rt = c["rowbase"]
        for ri in range(c["n"]):
            ro = (rt - BLOB_RAM) + 16 * ri
            w3 = struct.unpack(">I", rom[BLOB_ROM - B_BASE + ro + 12:BLOB_ROM - B_BASE + ro + 16])[0]
            if w3 in in_edges:
                aidx = struct.unpack(">H", rom[BLOB_ROM - B_BASE + ro + 10:BLOB_ROM - B_BASE + ro + 12])[0]
                in_edges[w3].append({
                    "ctx": c["ram"], "screen": c["screen"], "ri": ri, "row": hex(rt + 16 * ri),
                    "action_idx": aidx, "word3": hex(w3),
                })
    st["word3_in_edges"] = {target_ctxs[k]: v for k, v in in_edges.items()}
    s2 = (
        len(ctxs) == 187
        and len(in_edges[P266]) == 0
        and len(in_edges[C266]) == 1 and in_edges[C266][0]["screen"] == 192 and in_edges[C266][0]["ri"] == 20
        and in_edges[C266][0]["row"] == "0x9f5bd100" and in_edges[C266][0]["action_idx"] == 813
        and len(in_edges[C260]) == 1 and in_edges[C260][0]["screen"] == 257 and in_edges[C260][0]["ri"] == 2
        and in_edges[C260][0]["row"] == "0x9f5bda00" and in_edges[C260][0]["action_idx"] == 957
        and len(in_edges[GP260]) == 1 and in_edges[GP260][0]["screen"] == 192 and in_edges[GP260][0]["ri"] == 13
        and in_edges[GP260][0]["row"] == "0x9f5bd090" and in_edges[GP260][0]["action_idx"] == 812
        and len(in_edges[P260]) == 1 and in_edges[P260][0]["screen"] == 214 and in_edges[P260][0]["ri"] == 2
        and in_edges[P260][0]["row"] == "0x9f5bd880" and in_edges[P260][0]["action_idx"] == 873
        and len(in_edges[C1]) == 1 and in_edges[C1][0]["screen"] == 266 and in_edges[C1][0]["ri"] == 1
        and in_edges[C1][0]["row"] == "0x9f5bcf90" and in_edges[C1][0]["action_idx"] == 973
        and len(in_edges[C2]) == 1 and in_edges[C2][0]["screen"] == 260 and in_edges[C2][0]["ri"] == 1
        and in_edges[C2][0]["row"] == "0x9f5bda40" and in_edges[C2][0]["action_idx"] == 959
    )
    rep.check("S2 187 static contexts: unique word3 in-edges on both chains (P266 root 0 in)", s2)

    # S3 action table entries and row word3 values on chain rows
    exp_actions = {
        812: (1, 0xFFFF, 1, 0x217426),
        813: (1, 0xFFFF, 1, 0x217426),
        873: (1, 0xFFFF, 1, 0x246618),
        957: (1, 0x6076, 1, 0x247DC6),
        958: (1, 0x6047, 1, 0x24891A),
        959: (1, 0x6076, 1, 0x24891A),
        972: (1, 0x6047, 1, 0x21C70C),
        973: (1, 0x6076, 1, 0x21C70C),
        974: (1, 0x6075, 1, 0x21CB2C),
        975: (1, 0x6075, 3, 0x21CB2C),
        960: (1, 0x6075, 3, 0x248D66),
        961: (1, 0x6075, 1, 0x248D66),
    }
    a_ok = True
    for idx, exp in exp_actions.items():
        raw = rom[ACTION_TAB_ROM - B_BASE + idx * 12:ACTION_TAB_ROM - B_BASE + idx * 12 + 12]
        got = struct.unpack(">HHHHI", raw)
        a_ok = a_ok and got[3] == 0 and (got[0], got[1], got[2], got[4]) == exp
    row_w3 = lambda a: struct.unpack(">I", rom[BLOB_ROM - B_BASE + (a - BLOB_RAM) + 12:
                                               BLOB_ROM - B_BASE + (a - BLOB_RAM) + 16])[0]
    s3 = (a_ok and row_w3(0x9F5BD100) == C266 and row_w3(0x9F5BD090) == GP260
          and row_w3(0x9F5BD880) == P260 and row_w3(0x9F5BDA00) == C260
          and row_w3(0x9F5BCF90) == C1 and row_w3(0x9F5BDA40) == C2)
    rep.check("S3 12 chain action entries exact; row word3 targets match chain", s3)

    # S4 root menu initializer 0x21E81E anchors & unique caller
    d_81e = list(fr_dis.disasm_addr(rom, 0x21E81E, 0x21E856, B_BASE))
    s4 = (
        dec(0x21E832)[0] == "st" and dec(0x21E832)[2].get("rj") == 5 and dec(0x21E832)[2].get("ri") == 6
        and dec(0x21E838)[0] == "sth" and dec(0x21E83E)[0] == "cmp"
        and mn_at(0x21E852) == "ret:d" and mn_at(0x21E854) == "stb"
        and tgt_at(0x21E840) == 0x21E84A
        and direct_calls_fast(rom, 0x21E81E, pats) == []
        and strict_ldi_calls(rom, 0x21E81E) == [0x178832]
        and len(d_81e) > 10
    )
    rep.check("S4 root init 0x21E81E instruction anchors & unique call site 0x178832", s4)

    # S5 0x207FC0 dispatcher contract anchors and callers
    d_ok = [
        (0x207FC8, "mov", {"rj": 4, "ri": 10}),
        (0x207FD0, "ldi:32", {"i32": ACTION_TAB_RAM, "ri": 11}),
        (0x207FD6, "ldi:32", {"i32": 0x9F58D452, "ri": 4}),
        (0x20831E, "ld", {}),
        (0x208466, "call", {"ri": 0}),
    ]
    seq_ok = True
    for pc, mn, kv in d_ok:
        x = dec(pc)
        if not x or x[0] != mn or any(x[2].get(k) != v for k, v in kv.items()):
            seq_ok = False
    dc_207 = direct_calls_fast(rom, 0x207FC0, pats)
    sc_207 = strict_ldi_calls(rom, 0x207FC0)
    s5 = (
        seq_ok and tgt_at(0x208402) == 0x208432
        and [x[0] for x in dc_207] == [0x207C50, 0x207F1C]
        and len(sc_207) == 113 and 0x1FB5F0 in sc_207
        and _find_u32(rom, 0x17AC50) == [0x21CBC8, 0x248E08]
        and direct_calls_fast(rom, 0x17AC50, pats) == []
        and strict_ldi_calls(rom, 0x17AC50) == [0x21CBC6, 0x248E06]
    )
    rep.check("S5 0x207FC0 entry/OK call anchors, 2 direct + 113 ldi callers; 0x17AC50 closed", s5)

    # S6 0x17AC50 mode jump table, gate/producer calls and producer bit ops
    jt = struct.unpack(">4I", rom[0x1CAD94 - B_BASE:0x1CAD94 - B_BASE + 16])
    mode3_calls = []
    p = 0x17AD58
    while p < 0x17ADA0:
        x = dec(p)
        if not x:
            break
        if x[0] in ("call", "call:d") and "rel12" in x[2]:
            mode3_calls.append((p, (p + 2 + sx(x[2]["rel12"], 11) * 2) & 0xFFFFFFFF))
        p += x[3]
    s6 = (
        jt == (0x17ACAA, 0x17AD06, 0x17AD58, 0x17ADA0)
        and tgt_at(0x17ACAA) == 0x17A71A and tgt_at(0x17ACEC) == 0x17AE82
        and tgt_at(0x17AD06) == 0x17A71A and tgt_at(0x17AD38) == 0x17AF0A
        and tgt_at(0x17ADA0) == 0x17A78C and tgt_at(0x17ADC6) == 0x17AE82
        and mn_at(0x17AEAA) == "borh" and dec(0x17AEAA)[2]["u4"] == 8
        and mn_at(0x17AF2E) == "borh" and dec(0x17AF2E)[2]["u4"] == 4
        and tgt_at(0x17AEB2) is None
        and dec(0x17AEB2)[0] == "call:d" and dec(0x17AEB2)[2]["ri"] == 12
        and dec(0x17AF36)[0] == "call:d"
        and 0x17AE82 not in [t for _, t in mode3_calls] and 0x17AF0A not in [t for _, t in mode3_calls]
    )
    rep.check("S6 0x17AC50 jump table 1..4, mode-specific gates, borh payload and mode3 absence", s6)

    # S7 0x17A71A / 0x17A78C / 0x120F44 bit/byte gate instruction anchors
    s7 = (
        mn_at(0x17A734) == "btsth" and dec(0x17A734)[2]["u4"] == 4
        and mn_at(0x17A76E) == "btsth" and dec(0x17A76E)[2]["u4"] == 2
        and mn_at(0x17A77E) == "cmp" and dec(0x17A77E)[2].get("u4") == 2
        and mn_at(0x17A780) == "beq:d" and tgt_at(0x17A780) == 0x17A786
        and dec(0x17A782)[2].get("i8") == 0 and dec(0x17A782)[2].get("ri") == 4
        and dec(0x17A784)[2].get("i8") == 1 and dec(0x17A784)[2].get("ri") == 4
        and dec(0x17A796)[2].get("i20") == 0x36B and dec(0x17A7A4)[2].get("i20") == 0x3EE
        and dec(0x120F74)[2].get("i32") == 0x50000107
        and dec(0x1A36E8)[2].get("i20") == 0x100 and dec(0x1A36EE)[2].get("u4") == 12
        and dec(0x1A36F0)[2].get("u4") == 14
    )
    rep.check("S7 0x17A71A/0x17A78C/0x120F44/0x1A36DA bit masks and branches exact", s7)

    # S8 Task 21 chain, callers and ITRON SVC names from repo table
    tasks, _ = task_cover.load_tasks(FWB)
    t21 = [t for t in tasks if t[0] == 21]
    abi_txt = (Path(REPO) / "qemu-fr" / "target" / "fr" / "d300_itron_abi.c").read_text(
        encoding="utf-8", errors="replace")
    s8 = (
        len(t21) == 1 and t21[0][3] == 0x15C89A
        and direct_calls_fast(rom, 0x15CB52, pats) == [(0x15C8E6, "call")]
        and strict_ldi_calls(rom, 0x15CB52) == []
        and tgt_at(0x15CB82) == 0x15CB8C and dec(0x15CB84)[2].get("i32") == 0x15CD20
        and dec(0x15CBB8)[2].get("i8") == 1 and mn_at(0x15CBBA) == "stb"
        and dec(0x15CDCC)[2].get("i8") == 0 and mn_at(0x15CDD4) == "stb"
        and dec(0x15C8DC)[2].get("i32") == 0x1A1A58 and mn_at(0x15C8E2) == "call:d"
        and tgt_at(0x15C8E6) == 0x15CB52
        and dec(0x1A3698)[2].get("i8") == 0xAB and mn_at(0x1A369C) == "int"
        and dec(0x1A369E)[2].get("i8") == 0
        and mn_at(0x1A36AA) == "int"
        and "0xFFFFFFABu, \"sys_dly_tsk\"" in abi_txt
        and "0xFFFFFFCBu, \"sys_wai_sem\"" in abi_txt
        and "0xFFFFFF96u, \"sys_pol_flg\"" in abi_txt
        and "0xFFFFFFD0u, \"sys_set_flg\"" in abi_txt
    )
    rep.check("S8 Task 21 entry, sole 0x15CB52 caller, dly_tsk PCs & ITRON SVC names", s8)


def _find_u32(rom, value):
    pat = struct.pack(">I", value)
    out = []
    s = 0
    while True:
        i = rom.find(pat, s)
        if i < 0:
            break
        out.append(B_BASE + i)
        s = i + 1
    return out


def pure_checks(rep):
    pr = rep.pure
    # P1 row pointer sign semantics
    p1 = (
        row_pointer(0x9F5BCF40, 0, 0) == 0x9F5BCF40
        and row_pointer(0x9F5BCF40, 1, 0) == 0x9F5BCF50
        and row_pointer(0x9F5BCF40, 0xFFFF, 0) == (0x9F5BCF40 - 16) & 0xFFFFFFFF
        and row_pointer(0x9F5BCF40, 1, 0xFFFF) == 0x9F5BCF40
        and row_pointer(0x9F5BCFC0, 20, 0) == 0x9F5BD100
        and sext16(0x8000) == -32768 and sext16(0x7FFF) == 32767
    )
    pr["row_pointer"] = {"row20": hex(row_pointer(0x9F5BCFC0, 20, 0))}
    rep.check("P1 rowptr formula sign-extension & cancellation non-trivial", p1)

    # P2 pure_120f44 16-combination truth table (exactly 1 passing combination)
    combos120 = []
    n_true120 = 0
    for w8, w4, we, m40 in itertools.product((0, 1), (0, 1), (0, 1), (0, 0x40)):
        r = pure_120f44(w8, w4, we, m40)
        combos120.append(r)
        n_true120 += 1 if r else 0
    p2 = len(combos120) == 16 and n_true120 == 1 and combos120[0] is True and combos120[-1] is False
    rep.check("P2 pure_120f44 truth table: 1 of 16 passing (non-constant)", p2)

    # P3 pure_17a71a and pure_17a78c 1024-vector pass counts & necessary-factor cofactors
    keys = ["w31f8", "w31f4", "w31ec", "mmio107", "b_d453", "b_84a2",
            "svc96_r12", "b_d442", "b_106b", "b_10ee"]
    vals = [(0, 1), (0, 1), (0, 1), (0, 0x40), (0, 0x40),
            (0, 1), (0, 5), (0, 0x20), (0, 2), (0, 1)]
    vecs = []
    for tup in itertools.product(*vals):
        vecs.append(dict(zip(keys, tup)))
    r71 = [pure_17a71a(v) for v in vecs]
    r78 = [pure_17a78c(v) for v in vecs]
    # necessary-factor check: for each factor, there exists a vector whose output flips when only it flips
    def all_factors_necessary(fn, field_names):
        for f in field_names:
            idx = keys.index(f)
            alt_vals = vals[idx]
            found_flip = False
            for i, v in enumerate(vecs):
                for av in alt_vals:
                    if av == v[f]:
                        continue
                    v2 = dict(v)
                    v2[f] = av
                    if fn(v) != fn(v2):
                        found_flip = True
                        break
                if found_flip:
                    break
            if not found_flip:
                return False
        return True

    nec71 = all_factors_necessary(pure_17a71a, keys[:9])
    nec78 = all_factors_necessary(
        pure_17a78c, ["b_106b", "b_10ee", "w31f8", "w31f4", "w31ec", "mmio107", "b_84a2", "svc96_r12"])
    p3 = (sum(1 for x in r71 if x) == 2 and sum(1 for x in r78 if x) == 4 and nec71 and nec78)
    pr["gate_pass_counts"] = {"n_vectors": len(vecs), "true_17a71a": sum(1 for x in r71 if x),
                              "true_17a78c": sum(1 for x in r78 if x)}
    rep.check("P3 pure gate pass counts (2/1024, 4/1024) and all factors necessary", p3)

    # P4 dual60 status byte predicate over 0..255
    p4 = (sum(1 for b in range(256) if pure_dual60_status_bits32(b)) == 64
          and all(pure_dual60_status_bits32(b) == ((b & 0x0C) == 0x0C) for b in range(256)))
    rep.check("P4 dual60 status (b>>2)&3==3 has exactly 64 true values in 0..255", p4)

    # P5 root init byte and mode route mapping
    routes = [pure_mode_route(m) for m in range(256)]
    p5 = (
        pure_root_init_byte(0) == 6 and pure_root_init_byte(1) == 7
        and pure_root_init_byte(0x100) == 7 and pure_root_init_byte(0xFFFFFFFF) == 7
        and routes.count("mode1_producer_80") == 1
        and routes.count("mode2_producer_40") == 1
        and routes.count("mode3_non_cmd0d_branch") == 1
        and routes.count("mode4_producer_80") == 1
        and routes.count("default_no_cmd0d") == 252
    )
    rep.check("P5 root init byte (r4==0 full width) & mode route census on 0..255", p5)


def oracle_checks(rep, rom):
    orr = rep.oracle

    # O1 1024-vector x 2 gate functions differential vs real ROM
    keys = ["w31f8", "w31f4", "w31ec", "mmio107", "b_d453", "b_84a2",
            "svc96_r12", "b_d442", "b_106b", "b_10ee"]
    vals = [(0, 1), (0, 1), (0, 1), (0, 0x40), (0, 0x40),
            (0, 1), (0, 5), (0, 0x20), (0, 2), (0, 1)]
    mism = 0
    n_rom_true71 = 0
    n_rom_true78 = 0
    for tup in itertools.product(*vals):
        v = dict(zip(keys, tup))
        o71 = oracle_gate_simple(rom, 0x17A71A, v) != 0
        o78 = oracle_gate_simple(rom, 0x17A78C, v) != 0
        if o71:
            n_rom_true71 += 1
        if o78:
            n_rom_true78 += 1
        if o71 != pure_17a71a(v) or o78 != pure_17a78c(v):
            mism += 1
    orr["gate_diff_1024"] = {"vectors": 1024, "mismatches": mism,
                             "rom_true_71": n_rom_true71, "rom_true_78": n_rom_true78}
    o1 = (mism == 0 and n_rom_true71 == 2 and n_rom_true78 == 4)
    rep.check("O1 1024-vector x2 pure-vs-ROM gate differential (2048 runs, 0 mismatch)", o1)

    # O2 exhaustive byte differential on 0x1A36DA + real 0x21E81E root init execution
    mism36 = 0
    for b in range(256):
        m = fr_emu.Mem()
        m.load_rom(B_BASE, rom)
        m.wr(0x8400, 4, 0x60000000)
        m.wr(0x60000100, 1, b)
        cpu = fr_emu.Fr(m, fr_emu.TABLE)
        cpu.r[15] = 0x9F800000
        cpu.dr[2] = 0x9F800000
        cpu.pc = 0x1A36DA
        cpu.r[4] = 0
        cpu.dr[1] = STOP
        st = 0
        while st < 500 and cpu.pc != STOP and not cpu.halted:
            cpu.step()
            st += 1
        if (cpu.r[4] != 0) != pure_dual60_status_bits32(b):
            mism36 += 1
    root_results = {}
    for r4 in (0, 1, 0x100):
        o = OracleB(rom)
        o.m.wr(ROOT_PTR, 4, 0)
        o.run(0x21E81E, r4=r4)
        root_results[str(r4)] = [o.m.rd(ROOT_PTR, 4), o.m.rd(ROOT_PTR + 4, 2), o.m.rd(ROOT_PTR + 6, 1)]
    o2 = (
        mism36 == 0
        and root_results["0"] == [P266, 0, 6]
        and root_results["1"] == [P266, 0, 7]
        and root_results["256"] == [P266, 0, 7]
    )
    orr["dual60_diff_256"] = {"mismatches": mism36}
    orr["root_init"] = root_results
    rep.check("O2 0x1A36DA 256-byte exhaustive diff + real 0x21E81E root init", o2)

    # O3 Path A hops through real 0x207FC0(OK) in continuous memory + negatives
    oa = OracleB(rom)
    oa.m.wr(ROOT_PTR, 4, P266)
    oa.set_c(P266, 20)
    ra1 = oa.run(0x207FC0, r4=0x4000000)
    ra2 = oa.run(0x207FC0, r4=0x4000000, c=ra1["C"], cl=1)
    rn_c266_r0 = oa.run(0x207FC0, r4=0x4000000, c=C266, cl=0)
    rn_p266_r0 = oa.run(0x207FC0, r4=0x4000000, c=P266, cl=0)
    orr["path_a_hops"] = {"hop1": ra1["C"], "hop2": ra2["C"],
                          "c266_row0_C": rn_c266_r0["C"], "p266_row0_C": rn_p266_r0["C"]}
    o3 = (
        ra1["ok"] and ra2["ok"]
        and ra1["C"] == C266 and ra2["C"] == C1
        and rn_c266_r0["C"] == P266 and rn_c266_r0["C"] != C1
        and rn_p266_r0["C"] not in (C266, C1) and rn_p266_r0["C"] == 0x9F5BE6D0
    )
    rep.check("O3 Path A real 0x207FC0 OK hops P266r20->C266->C1 + row0 negatives", o3)

    # O4 Path B hops through real 0x207FC0(OK) + negatives
    ob = OracleB(rom)
    ob.m.wr(ROOT_PTR, 4, P266)
    rb1 = ob.run(0x207FC0, r4=0x4000000, c=P266, cl=13)
    rb2 = ob.run(0x207FC0, r4=0x4000000, c=rb1["C"], cl=2)
    rb3 = ob.run(0x207FC0, r4=0x4000000, c=rb2["C"], cl=2)
    rb4 = ob.run(0x207FC0, r4=0x4000000, c=rb3["C"], cl=1)
    rn_gp0 = ob.run(0x207FC0, r4=0x4000000, c=GP260, cl=0)
    rn_c260_r0 = ob.run(0x207FC0, r4=0x4000000, c=C260, cl=0)
    orr["path_b_hops"] = {"hops": [rb1["C"], rb2["C"], rb3["C"], rb4["C"]],
                          "gp_row0_C": rn_gp0["C"], "c260_row0_C": rn_c260_r0["C"]}
    o4 = (
        all(x["ok"] for x in (rb1, rb2, rb3, rb4))
        and rb1["C"] == GP260 and rb2["C"] == P260 and rb3["C"] == C260 and rb4["C"] == C2
        and rn_gp0["C"] == 0x9F5BDC70 and rn_gp0["C"] != P260
        and rn_c260_r0["C"] == P260 and rn_c260_r0["C"] != C2
    )
    rep.check("O4 Path B real 0x207FC0 OK hops P266r13->GP260->P260->C260->C2 + negatives", o4)

    # O5 init fail-closed + asymmetric failure branch of the two wrappers
    # C1 with root_ptr = P266 and root_ptr = 0x9F5B6C30 (two distinct root_ptr values)
    o5a = OracleB(rom)
    o5a.m.wr(ROOT_PTR, 4, P266)
    o5a.set_c(C1, 0)
    o5a.run(0x21C752)
    cl_after_init267 = o5a.m.rd(C1 + 0xC, 2)
    rc1_fail = o5a.run(0x207FC0, r4=0x4000000, cl=1)
    o5b = OracleB(rom)
    alt_root = 0x9F5B6C30
    o5b.m.wr(ROOT_PTR, 4, alt_root)
    rc1_fail_alt = o5b.run(0x207FC0, r4=0x4000000, c=C1, cl=1)
    o5c = OracleB(rom)
    o5c.set_c(C2, 0)
    o5c.run(0x24895E)
    cl_after_init261 = o5c.m.rd(C2 + 0xC, 2)
    rc2_fail = o5c.run(0x207FC0, r4=0x4000000, cl=1)
    o5 = (
        cl_after_init267 == 1 and cl_after_init261 == 1
        and rc1_fail["ok"] and rc1_fail["n_wrap_c1"] == 1 and rc1_fail["n_17AC50"] == 0
        and len(rc1_fail["poster_pcs"]) == 0 and rc1_fail["C"] == P266
        and rc1_fail_alt["C"] == alt_root and rc1_fail_alt["n_17AC50"] == 0
        and rc2_fail["ok"] and rc2_fail["n_wrap_c2"] == 1 and rc2_fail["n_17AC50"] == 0
        and rc2_fail["C"] == P260
    )
    orr["init_failclosed"] = {
        "init267_cl": cl_after_init267, "init261_cl": cl_after_init261,
        "c1_fail_C_rootP266": rc1_fail["C"], "c1_fail_C_altroot": rc1_fail_alt["C"],
        "c2_fail_C": rc2_fail["C"],
    }
    rep.check("O5 init row1 fail-closed; C1 bounce to root_ptr vs C2 to grandparent", o5)

    # O6 cursor movement & Back event bits on real 0x207FC0
    ev_down_wrap = OracleB(rom).run(0x207FC0, r4=0x00100000, c=C1, cl=1)
    ev_prev = OracleB(rom).run(0x207FC0, r4=0x00200000, c=C1, cl=1)
    ev_back = OracleB(rom).run(0x207FC0, r4=0x00400000, c=C1, cl=1)
    inert_res = {}
    for ev in (0x100, 0x200, 0x400, 0x800, 0x01000000):
        ri = OracleB(rom).run(0x207FC0, r4=ev, c=C1, cl=1)
        inert_res[hex(ev)] = [ri["C"], ri["cl"]]
    o6 = (
        ev_down_wrap["C"] == C1 and ev_down_wrap["cl"] == 0
        and ev_prev["C"] == C1 and ev_prev["cl"] == 0
        and ev_back["C"] == C266
        and all(v[0] == C1 and v[1] == 1 for v in inert_res.values())
    )
    orr["cursor_events"] = {
        "0x100000_cl": ev_down_wrap["cl"], "0x200000_cl": ev_prev["cl"],
        "0x400000_C": hex(ev_back["C"]), "inert": inert_res,
    }
    rep.check("O6 0x207FC0 cursor bits 0x100000/0x200000 move 1->0, Back=0x400000, 5 inert", o6)

    # O7 end-to-end UI -> 0x17AC50 chain A (C1 row0 OK) positive & 3 negatives
    def run_ui_c1(mode, gate_kw=None, **orc_kw):
        o = OracleB(rom)
        o.m.wr(ROOT_PTR, 4, P266)
        o.set_mode(mode)
        o.set_gates(**(gate_kw or {}))
        o.fs_ok = orc_kw.get("fs_ok", 1)
        o.fw_ret = orc_kw.get("fw_ret", 0)
        o.svc96_ret = orc_kw.get("svc96_ret", 0)
        return o.run(0x207FC0, r4=0x4000000, c=C1, cl=0, stop_after_cmd0d_poster=True)

    p1_ok = run_ui_c1(1)
    n_mode0 = run_ui_c1(0)
    n_a71a = run_ui_c1(1, {"b_d442": 0})
    n_svc96 = run_ui_c1(1, None, svc96_ret=7)
    orr["ui_c1_chain"] = {"pos": p1_ok, "neg_mode0": n_mode0,
                          "neg_b442": n_a71a, "neg_svc96": n_svc96}
    o7 = (
        p1_ok["ok"] and p1_ok["buf0D"] == 0x80 and p1_ok["slot_flag"] == 0x80
        and p1_ok["n_wrap_c1"] == 1 and p1_ok["n_17AC50"] == 1 and p1_ok["n_17A71A"] == 1
        and p1_ok["n_17AE82"] == 1 and len(p1_ok["poster_pcs"]) == 1
        and p1_ok["poster_pcs"][0] == 0x17AEB2
        and [3, 8] in p1_ok["svcs_d0"]
        and n_mode0["n_17AC50"] == 1 and n_mode0["n_17AE82"] == 0 and len(n_mode0["poster_pcs"]) == 0 and n_mode0["buf0D"] == 0
        and n_a71a["n_17AC50"] == 1 and n_a71a["n_17A71A"] == 1 and n_a71a["n_17AE82"] == 0 and n_a71a["buf0D"] == 0
        and n_svc96["buf0D"] == 0 and len(n_svc96["poster_pcs"]) == 0
    )
    rep.check("O7 UI C1 row0 OK end-to-end mode1->0x80+poster plus 3 single-gate negatives", o7)

    # O8 end-to-end Chain B (C2 mode2), conditional fw verify, mode4 gate and mode3 absence
    def run_ui_c2(**kw):
        o = OracleB(rom)
        o.set_mode(2)
        o.set_gates(**kw.get("gkw", {}))
        o.fs_ok = kw.get("fs_ok", 1)
        o.fw_ret = kw.get("fw_ret", 0)
        o.svc96_ret = kw.get("svc96_ret", 0)
        return o.run(0x207FC0, r4=0x4000000, c=C2, cl=0, stop_after_cmd0d_poster=True)

    m2_pos = run_ui_c2()
    m2_nofw = run_ui_c2(gkw={"size_b4": 0x12345}, fw_ret=1)
    m2_fs0 = run_ui_c2(fs_ok=0)

    o_m4p = OracleB(rom)
    o_m4p.set_mode(4)
    o_m4p.set_gates(b_106b=2, b_84a2=1, b_10ee=0)
    m4_pos = o_m4p.run(0x17AC50, stop_after_cmd0d_poster=True)

    o_m4f = OracleB(rom)
    o_m4f.set_mode(4)
    o_m4f.set_gates(b_106b=0, b_84a2=1)
    m4_neg = o_m4f.run(0x17AC50)

    o_m3 = OracleB(rom)
    o_m3.set_mode(3)
    o_m3.set_gates()
    m3_res = o_m3.run(0x17AC50, max_steps=8000)

    orr["chain_b_and_mode34"] = {
        "m2_pos": m2_pos, "m2_no_fw_check": m2_nofw, "m2_fs0": m2_fs0,
        "m4_pos": m4_pos, "m4_neg": m4_neg,
        "m3": {k: v for k, v in m3_res.items() if k != "poster_pcs"},
    }
    o8 = (
        m2_pos["buf0D"] == 0x40 and m2_pos["n_wrap_c2"] == 1 and m2_pos["n_17AC50"] == 1
        and m2_pos["n_17AF0A"] == 1 and len(m2_pos["poster_pcs"]) == 1
        and m2_pos["poster_pcs"][0] == 0x17AF36
        and m2_pos["fs_calls"] == [0x80002] and m2_pos["fw_calls"] == [[0x80002, 0x80000000]]
        and m2_nofw["fw_calls"] == [] and m2_nofw["buf0D"] == 0x40
        and m2_fs0["buf0D"] == 0 and len(m2_fs0["poster_pcs"]) == 0
        and m4_pos["buf0D"] == 0x80 and m4_pos["n_17A78C"] == 1 and m4_pos["n_17A71A"] == 0
        and m4_pos["n_17AE82"] == 1 and len(m4_pos["poster_pcs"]) == 1
        and m4_neg["buf0D"] == 0 and len(m4_neg["poster_pcs"]) == 0 and m4_neg["n_17AE82"] == 0
        and m3_res["buf0D"] == 0 and m3_res["n_17AE82"] == 0 and m3_res["n_17AF0A"] == 0
        and len(m3_res["poster_pcs"]) == 0
    )
    rep.check("O8 UI C2 mode2->0x40, 0x80002 conditional verify, mode4 own gate, mode3 silent", o8)


# ---------------------------------------------------------------------------
# 真实 QEMU B-only 只读观测（自然基线 + 既有默认关模型组合反事实）
# ---------------------------------------------------------------------------

def run_qemu_obs(name, pcs, runtime=12.0, stw_addr=None, stw_len=None,
                 extra_env=None, dumps=None, xp_addrs=None):
    with tempfile.TemporaryDirectory(prefix="r266_") as td:
        sock = os.path.join(td, "mon.sock")
        log = os.path.join(td, name + ".log")
        env = os.environ.copy()
        for k in ("D300_B_TICK48", "D300_DUAL60_DEV", "D300_DUAL60_RAM", "D300_CF",
                  "D300_DUAL60_STATUS", "D300_CF_STATUS"):
            env.pop(k, None)
        env.update({"D300_DISPATCH": "1", "D300_EVT": "1", "D300_DONE": "1"})
        if extra_env:
            env.update(extra_env)
        args = [
            QEMU, "-M", "d300-b", "-bios", FWB, "-display", "none", "-serial", "none",
            "-monitor", "unix:%s,server,nowait" % sock,
            "-D", log, "-d", "unimp",
        ]
        for i, pc in enumerate(pcs):
            key = "fr-cpu.reglog-on-pc" + ("" if i == 0 else str(i + 1))
            args += ["-global", "%s=0x%X" % (key, pc)]
        if pcs:
            args += ["-global", "fr-cpu.reglog-max=2000000"]
        if stw_addr is not None:
            args += [
                "-global", "fr-cpu.stw-addr=0x%X" % stw_addr,
                "-global", "fr-cpu.stw-len=%d" % (stw_len or 4),
                "-global", "fr-cpu.stw-max=400000",
            ]
        p = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             env=env, cwd=td)
        dumps_out = {}
        xp_out = {}
        try:
            time.sleep(runtime)
            if dumps or xp_addrs:
                conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                conn.settimeout(0.5)
                deadline = time.time() + 5.0
                while time.time() < deadline:
                    try:
                        conn.connect(sock)
                        break
                    except OSError:
                        time.sleep(0.05)
                conn.settimeout(0.3)

                def rp():
                    buf = b""
                    end = time.time() + 4.0
                    while time.time() < end:
                        try:
                            d = conn.recv(4096)
                        except socket.timeout:
                            continue
                        if not d:
                            break
                        buf += d
                        if b"(qemu)" in buf.replace(b"\r", b"\n"):
                            return buf
                    return buf

                rp()
                for key, (addr, size, fname) in (dumps or {}).items():
                    conn.sendall(('pmemsave 0x%X %d "%s"\n' % (addr, size, fname)).encode("ascii"))
                    rp()
                for xa in (xp_addrs or []):
                    conn.sendall(("xp /1bx 0x%X\n" % xa).encode("ascii"))
                    raw = ANSI_RE.sub("", rp().decode("utf-8", errors="replace"))
                    xp_out[xa] = raw
                if dumps:
                    fend = time.time() + 5.0
                    while time.time() < fend:
                        if all((Path(td) / v[2]).exists() and (Path(td) / v[2]).stat().st_size == v[1]
                               for v in dumps.values()):
                            break
                        time.sleep(0.05)
                    for key, (_addr, _size, fname) in dumps.items():
                        fp = Path(td) / fname
                        dumps_out[key] = fp.read_bytes() if fp.exists() else b""
                conn.close()
        finally:
            p.terminate()
            try:
                p.wait(timeout=6)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait(timeout=6)
        txt = Path(log).read_text(encoding="utf-8", errors="replace") if os.path.exists(log) else ""
        reg = Counter()
        stw = []
        for line in txt.splitlines():
            m = REG_RE.search(line)
            if m:
                reg[int(m.group(1), 16)] += 1
            m2 = STW_RE.search(line)
            if m2:
                stw.append({
                    "pc": int(m2.group(1), 16), "addr": int(m2.group(2), 16),
                    "size": int(m2.group(3)), "old": int(m2.group(4), 16),
                    "new": int(m2.group(5), 16), "steps": int(m2.group(6)),
                })
        return {
            "name": name,
            "reg_counts": {hex(k): v for k, v in sorted(reg.items())},
            "stw": stw,
            "dumps_bytes": dumps_out,
            "xp_raw_clean": xp_out,
        }


def _stw_exact(rows, addr):
    return [r for r in rows if r["addr"] == addr]


def dynamic_checks(rep):
    if not os.path.exists(QEMU) or not os.path.exists(FWB):
        print("SKIP/ENV-MISSING qemu or firmware not found", flush=True)
        sys.exit(2)
    dyn = rep.dynamic

    # N1: natural boot dumps + xp + root init/step PC census + stw root_ptr
    dumps_d1 = {
        "c": (CTX_GLOBAL, 4, "c.bin"),
        "root8": (ROOT_PTR, 8, "root8.bin"),
        "mode8": (MODE_BYTE, 8, "mode8.bin"),
        "g31": (0x9F5A31EC, 16, "g31.bin"),
        "g44": (0x9F58D440, 32, "g44.bin"),
        "g84": (0x84A0, 16, "g84.bin"),
        "g106": (0x9F5A1060, 160, "g106.bin"),
        "p266": (P266, 32, "p266.bin"),
    }
    n1 = run_qemu_obs("n1_boot_dump_root", [BOOT_CLEAR_PC, 0x21E81E, 0x20736C],
                      runtime=12.0, stw_addr=ROOT_PTR, stw_len=4,
                      dumps=dumps_d1, xp_addrs=[0x50000107, 0x60000100])
    # N2..N4 natural UI/ring/wrapper/producer census + gate byte stw
    n2 = run_qemu_obs("n2_dispatch_ring", [BOOT_CLEAR_PC, 0x207FC0, 0x138C72],
                      runtime=12.0, stw_addr=0x9F58D440, stw_len=32)
    n3 = run_qemu_obs("n3_select_cb_84a2", [BOOT_CLEAR_PC, 0x217426, 0x23C772],
                      runtime=12.0, stw_addr=0x84A2, stw_len=1)
    n4 = run_qemu_obs("n4_wrap_prod", [BOOT_CLEAR_PC, 0x21CB2C, 0x17AC50], runtime=12.0)

    db = n1["dumps_bytes"]
    g31 = db.get("g31", b"")
    g44 = db.get("g44", b"")
    g84 = db.get("g84", b"")
    g106 = db.get("g106", b"")
    root8 = db.get("root8", b"\xff" * 8)
    mode8 = db.get("mode8", b"\xff" * 8)
    rom = Path(FWB).read_bytes()
    exp_p266 = rom[BLOB_ROM - B_BASE + (P266 - BLOB_RAM):BLOB_ROM - B_BASE + (P266 - BLOB_RAM) + 32]

    xp1_raw = n1["xp_raw_clean"].get(0x50000107, "")
    m_xp1 = re.search(r"0000000050000107:\s*0x([0-9a-fA-F]+)", xp1_raw)
    mmio107_nat = int(m_xp1.group(1), 16) if m_xp1 else -1
    xp600_txt = n1["xp_raw_clean"].get(0x60000100, "")
    xp600_unmapped = ("Cannot access memory" in xp600_txt)

    nat_v = {
        "w31f8": struct.unpack(">H", g31[12:14])[0] if len(g31) >= 14 else -1,
        "w31f4": struct.unpack(">H", g31[8:10])[0] if len(g31) >= 10 else -1,
        "w31ec": struct.unpack(">H", g31[0:2])[0] if len(g31) >= 2 else -1,
        "mmio107": mmio107_nat,
        "b_d453": g44[0x13] if len(g44) > 0x13 else -1,     # 0x9F58D440 + 0x13 = 0x9F58D453
        "b_84a2": g84[2] if len(g84) > 2 else -1,           # 0x84A0 + 2 = 0x84A2
        "b_d442": g44[2] if len(g44) > 2 else -1,           # 0x9F58D440 + 2 = 0x9F58D442
        "b_106b": g106[0x0B] if len(g106) > 0x0B else -1,   # 0x9F5A1060 + 0xB = 0x9F5A106B
        "b_10ee": g106[0x8E] if len(g106) > 0x8E else -1,   # 0x9F5A1060 + 0x8E = 0x9F5A10EE
        "svc96_r12": 0,
    }
    c71_byte = pure_17a71a_byte_conditions(nat_v)
    c78_byte = pure_17a78c_byte_conditions(nat_v)
    failed71 = sorted(k for k, ok in c71_byte.items() if not ok)
    failed78 = sorted(k for k, ok in c78_byte.items() if not ok)
    exp_failed71 = sorted(["c_84a2_nonzero", "c_d442_bit20_set"])
    exp_failed78 = sorted(["c_106b_eq2", "c_84a2_nonzero"])

    dyn["natural_boot_dump"] = {
        "c_hex": db.get("c", b"").hex(), "root8_hex": root8.hex(), "mode8_hex": mode8.hex(),
        "gate_v": nat_v, "gate_120f44": pure_120f44(nat_v["w31f8"], nat_v["w31f4"], nat_v["w31ec"], nat_v["mmio107"]),
        "gate_71_full_opt_svc": pure_17a71a(nat_v), "gate_78_full_opt_svc": pure_17a78c(nat_v),
        "failed71_byte_conditions": failed71, "failed78_byte_conditions": failed78,
        "mmio107": mmio107_nat, "xp_60000100_unmapped": xp600_unmapped,
        "p266_matches_blob": db.get("p266") == exp_p266,
        "n1_reg": n1["reg_counts"], "n1_stw_root": len(n1["stw"]),
    }
    d1 = (
        db.get("c") == b"\x00\x00\x00\x00" and root8[:4] == b"\x00" * 4 and mode8[:4] == b"\x00" * 4
        and mmio107_nat == 0x12 and xp600_unmapped
        and pure_120f44(nat_v["w31f8"], nat_v["w31f4"], nat_v["w31ec"], nat_v["mmio107"]) is True
        and pure_17a71a(nat_v) is False and pure_17a78c(nat_v) is False
        and failed71 == exp_failed71 and failed78 == exp_failed78
        and db.get("p266") == exp_p266
        and n1["reg_counts"].get("0x40384", 0) >= 1
        and n1["reg_counts"].get("0x21e81e", 0) == 0 and n1["reg_counts"].get("0x20736c", 0) == 0
        and all(r["new"] == 0 for r in n1["stw"]) and len(n1["stw"]) == 1
        and n1["stw"][0]["pc"] == BOOT_CLEAR_PC
    )
    rep.check("D1 natural boot: C/root/mode=0, 120F44 pass, 71/78 byte gates fail exact bits", d1)

    ui_groups = {n["name"]: n for n in (n2, n3, n4)}
    zeros_ok = True
    for grp, targets in ((n2, (0x207FC0, 0x138C72)), (n3, (0x217426, 0x23C772)),
                         (n4, (0x21CB2C, 0x17AC50))):
        zeros_ok = zeros_ok and grp["reg_counts"].get("0x40384", 0) >= 1
        for t in targets:
            zeros_ok = zeros_ok and grp["reg_counts"].get(hex(t), 0) == 0
    dyn["natural_ui_groups"] = {k: v["reg_counts"] for k, v in ui_groups.items()}
    rep.check("D2 natural 12s x3 UI groups: boot control hits; dispatcher/ring/cb/wrap/prod all 0", zeros_ok)

    rows_d442 = _stw_exact(n2["stw"], 0x9F58D442)
    rows_84a2 = _stw_exact(n3["stw"], 0x84A2)
    pcs_d442 = sorted(set(r["pc"] for r in rows_d442))
    pcs_84a2 = sorted(set(r["pc"] for r in rows_84a2))
    dyn["natural_gate_stw"] = {
        "d442_pcs": [hex(x) for x in pcs_d442], "d442_new": sorted(set(r["new"] for r in rows_d442)),
        "84a2_pcs": [hex(x) for x in pcs_84a2], "84a2_new": sorted(set(r["new"] for r in rows_84a2)),
    }
    d3 = (
        len(rows_d442) >= 1 and pcs_d442 == [0x15C91C]
        and set(r["new"] for r in rows_d442) == {0}
        and len(rows_84a2) >= 1 and pcs_84a2 == [0x15C86E]
        and set(r["new"] for r in rows_84a2) == {0}
    )
    rep.check("D3 natural gate byte stw: 0x9F58D442 only PC 0x15C91C=0, 0x84A2 only PC 0x15C86E=0", d3)

    # D4 natural Task 21 block chain
    n5a = run_qemu_obs("n5a_t21_entry", [BOOT_CLEAR_PC, 0x15C89A, 0x15CB52], runtime=12.0)
    n5b = run_qemu_obs("n5b_dly10", [BOOT_CLEAR_PC, 0x1A369C, 0x1A369E], runtime=12.0)
    n5c = run_qemu_obs("n5c_set1_and_init904", [BOOT_CLEAR_PC, 0x15CBBA, 0x15C904], runtime=12.0)
    dyn["natural_task21_block"] = {n["name"]: n["reg_counts"] for n in (n5a, n5b, n5c)}
    d4 = (
        n5a["reg_counts"].get("0x40384", 0) >= 1
        and n5a["reg_counts"].get("0x15c89a", 0) >= 1 and n5a["reg_counts"].get("0x15cb52", 0) == 0
        and n5b["reg_counts"].get("0x40384", 0) >= 1
        and n5b["reg_counts"].get("0x1a369c", 0) >= 1 and n5b["reg_counts"].get("0x1a369e", 0) == 0
        and n5c["reg_counts"].get("0x40384", 0) >= 1
        and n5c["reg_counts"].get("0x15c904", 0) >= 1 and n5c["reg_counts"].get("0x15cbba", 0) == 0
    )
    rep.check("D4 natural Task 21 reaches 0x1A369C dly_tsk(10) but 0 return; 0x15CB52/BA never", d4)

    # D5 Counterfactual A: only pre-existing default-off D300_B_TICK48=1
    ca1 = run_qemu_obs("ca1_tick_only", [BOOT_CLEAR_PC, 0x1A369E, 0x15CB52],
                       runtime=20.0, stw_addr=0x84A2, stw_len=1,
                       extra_env={"D300_B_TICK48": "1"},
                       dumps={"g44_8": (0x9F58D440, 8, "g44_8.bin"),
                              "g84": (0x84A0, 4, "g84_4.bin")},
                       xp_addrs=[0x60000100])
    g44_8 = ca1["dumps_bytes"].get("g44_8", b"")
    g84_4 = ca1["dumps_bytes"].get("g84", b"")
    b84_ca = g84_4[2] if len(g84_4) > 2 else -1
    b442_ca = g44_8[2] if len(g44_8) > 2 else -1
    stw84_ca = _stw_exact(ca1["stw"], 0x84A2)
    ca_pcs_84 = sorted(set(r["pc"] for r in stw84_ca))
    xp600_ca_unmapped = ("Cannot access memory" in ca1["xp_raw_clean"].get(0x60000100, ""))
    dyn["cf_A_tick_only"] = {
        "reg": ca1["reg_counts"], "b84": b84_ca, "b442": b442_ca,
        "stw_84_pcs": [hex(x) for x in ca_pcs_84],
        "stw_84_new_values": sorted(set(r["new"] for r in stw84_ca)),
        "xp_60000100_unmapped": xp600_ca_unmapped,
    }
    d5 = (
        ca1["reg_counts"].get("0x40384", 0) >= 1
        and ca1["reg_counts"].get("0x1a369e", 0) >= 1 and ca1["reg_counts"].get("0x15cb52", 0) >= 1
        and 0x15CDD4 in ca_pcs_84
        and len(stw84_ca) >= 2 and set(r["new"] for r in stw84_ca) == {0}
        and b84_ca == 0 and b442_ca == 0x80 and xp600_ca_unmapped
    )
    rep.check("D5 CF-A tick-only: dly returns & 0x15CB52 hit, 0x1A36DA gate diverts via 0x15CDD4 (84A2=0)", d5)

    # D6/D7/D8 Counterfactual B: D300_B_TICK48 + DUAL60_DEV(status=0x8C) composition
    cb_env = {"D300_B_TICK48": "1", "D300_DUAL60_DEV": "1", "D300_DUAL60_STATUS": "0x8C"}
    cb1 = run_qemu_obs("cb1_84a2_set1", [BOOT_CLEAR_PC, 0x15CB52, 0x15CBBA],
                       runtime=24.0, stw_addr=0x84A2, stw_len=1,
                       extra_env=cb_env,
                       dumps={"g84": (0x84A0, 4, "cb_g84.bin")})
    b84_cb1 = cb1["dumps_bytes"].get("g84", b"")[2]
    stw84_cb1 = _stw_exact(cb1["stw"], 0x84A2)
    has_cbba_1 = any(r["pc"] == 0x15CBBA and r["size"] == 1 and r["new"] == 1 for r in stw84_cb1)
    dyn["cf_B1_84a2"] = {
        "reg": cb1["reg_counts"], "b84": b84_cb1, "has_stw_15cbba_new1": has_cbba_1,
    }
    d6 = (
        cb1["reg_counts"].get("0x40384", 0) >= 1
        and cb1["reg_counts"].get("0x15cb52", 0) >= 1 and cb1["reg_counts"].get("0x15cbba", 0) >= 1
        and has_cbba_1 and b84_cb1 == 1
    )
    rep.check("D6 CF-B dual60+tick models: real store 0x15CBBA sets [0x84A2]=1 (no RAM poke)", d6)

    cb_dumps = {
        "g44": (0x9F58D440, 32, "cb_g44.bin"),
        "g31": (0x9F5A31EC, 16, "cb_g31.bin"),
        "g84": (0x84A0, 4, "cb_g84.bin"),
        "b106b": (0x9F5A106B, 1, "cb_b106b.bin"),
        "c": (CTX_GLOBAL, 4, "cb_c.bin"),
        "mode": (MODE_BYTE, 4, "cb_mode.bin"),
        "root": (ROOT_PTR, 4, "cb_root.bin"),
    }
    cb2 = run_qemu_obs("cb2_prod_disp_and_b442", [BOOT_CLEAR_PC, 0x17AC50, 0x207FC0],
                       runtime=24.0, stw_addr=0x9F58D440, stw_len=32,
                       extra_env=cb_env, dumps=cb_dumps)
    cb3 = run_qemu_obs("cb3_ring_wrap_and_gates", [BOOT_CLEAR_PC, 0x138C72, 0x21CB2C],
                       runtime=24.0, extra_env=cb_env,
                       dumps=cb_dumps, xp_addrs=[0x50000107])

    cdb2 = cb2["dumps_bytes"]
    b442_cb2 = cdb2.get("g44", b"")[2]
    b84_cb2 = cdb2.get("g84", b"")[2]
    c_cb2 = struct.unpack(">I", cdb2.get("c", b"\xff" * 4))[0]
    mode_cb2 = struct.unpack(">I", cdb2.get("mode", b"\xff" * 4))[0]
    root_cb2 = struct.unpack(">I", cdb2.get("root", b"\xff" * 4))[0]

    dyn["cf_B2_remains_blocked"] = {
        "reg": cb2["reg_counts"], "b84": b84_cb2, "b442": b442_cb2,
        "C": c_cb2, "mode": mode_cb2, "root_ptr": root_cb2,
    }
    d7 = (
        cb2["reg_counts"].get("0x40384", 0) >= 1
        and cb2["reg_counts"].get("0x17ac50", 0) == 0 and cb2["reg_counts"].get("0x207fc0", 0) == 0
        and b84_cb2 == 1 and b442_cb2 == 0xC8 and (b442_cb2 & 0x20) == 0
        and c_cb2 == 0 and mode_cb2 == 0 and root_cb2 == 0
    )
    rep.check("D7 CF-B end state: 0x84A2=1 and 0x9F58D442=0xC8 but bit0x20=0; C/mode=0 and UI/prod 0", d7)

    cbdb3 = cb3["dumps_bytes"]
    b442_cb3 = cbdb3.get("g44", b"")[2]
    cb_v = {
        "w31f8": struct.unpack(">H", cbdb3["g31"][12:14])[0],
        "w31f4": struct.unpack(">H", cbdb3["g31"][8:10])[0],
        "w31ec": struct.unpack(">H", cbdb3["g31"][0:2])[0],
        "mmio107": 0,
        "b_d453": cbdb3["g44"][0x13] if len(cbdb3["g44"]) > 0x13 else -1,
        "b_84a2": cbdb3["g84"][2],
        "b_d442": b442_cb3,
        "b_106b": cbdb3["b106b"][0],
        "svc96_r12": 0,
    }
    mxp = re.search(r"0000000050000107:\s*0x([0-9a-fA-F]+)", cb3["xp_raw_clean"].get(0x50000107, ""))
    mmio_cb3 = int(mxp.group(1), 16) if mxp else -1
    cb_v["mmio107"] = mmio_cb3
    cb_byte_conds = pure_17a71a_byte_conditions(cb_v)
    failed_cb3 = sorted(k for k, ok in cb_byte_conds.items() if not ok)
    dyn["cf_B3_ring_wrap_and_remaining_gate"] = {
        "reg": cb3["reg_counts"], "gate_v": cb_v, "failed_byte_conditions": failed_cb3,
        "only_d442_bit20_fails": failed_cb3 == ["c_d442_bit20_set"],
    }
    d8 = (
        cb3["reg_counts"].get("0x40384", 0) >= 1
        and cb3["reg_counts"].get("0x138c72", 0) == 0 and cb3["reg_counts"].get("0x21cb2c", 0) == 0
        and failed_cb3 == ["c_d442_bit20_set"] and pure_17a71a(cb_v) is False
        and cb_v["b_84a2"] == 1
    )
    rep.check("D8 CF-B cb3: ring/wrap still 0; sole remaining RAM/MMIO 0x17A71A byte gate is 0x9F58D442 bit0x20", d8)


def main():
    t0 = time.time()
    rep = Rep()
    rom = Path(FWB).read_bytes()
    ctxs_blob = rom[BLOB_ROM - B_BASE:BLOB_ROM - B_BASE + BLOB_LEN]
    ctxs = scan_contexts(ctxs_blob, BLOB_RAM)
    pats = build_call_pat_deltas()
    static_checks(rep, rom, ctxs, pats)
    pure_checks(rep)
    oracle_checks(rep, rom)
    dynamic_checks(rep)
    n_pass = sum(1 for c in rep.checks if c["ok"])
    n_fail = len(rep.checks) - n_pass
    out = {
        "round": 266,
        "known_issues": "§一.1 P1 (R265 next-step ①②)",
        "p1_status": "OPEN",
        "scope": ("zero C/H changes; zero guest RAM/IRQ/flag/frame injection; natural QEMU read-only; "
                  "CF sections toggle only pre-existing default-off model env vars "
                  "(D300_B_TICK48, D300_DUAL60_DEV/_STATUS); Oracle stubs explicitly bounded"),
        "static": rep.static,
        "pure": rep.pure,
        "oracle": rep.oracle,
        "dynamic": rep.dynamic,
        "checks": rep.checks,
        "summary": {"pass": n_pass, "fail": n_fail, "total": len(rep.checks),
                    "elapsed_s": round(time.time() - t0, 1)},
    }
    ART.mkdir(parents=True, exist_ok=True)
    JSON_OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("RESULT: %d PASS / %d FAIL (%.1f s)" % (n_pass, n_fail, time.time() - t0), flush=True)
    sys.exit(0 if n_fail == 0 else 1)


if __name__ == "__main__":
    main()
