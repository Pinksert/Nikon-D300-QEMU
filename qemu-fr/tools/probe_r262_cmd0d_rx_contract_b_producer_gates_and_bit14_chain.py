#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r262_cmd0d_rx_contract_b_producer_gates_and_bit14_chain.py — Round 262 (P1 §1).

子缺口（衔接 R258 的 cmd 0x0D / [0x41B0E] 入口与 R259/R260 的 A 侧门控，不重复其结论）：
`cmd 0x0D` 从 B 侧 payload 缓冲 [0x9F58D44E] 与槽请求 poster 0x12E6F8 的生产门控，
到 A 侧串口字节 ISR 0xAD28E 的精确帧/校验契约、选择器 0xACEAC 的 0x41A5C 优先覆盖规则、
再到 0xAD030 -> [0x3F8D1] bit5 -> 0xA1C40 -> [0x3F9A2]/[0x3F8ED] -> 0x9EAF2 -> [0x3F8C7]
bit14（0x40）的端到端因果闭环，以及自然运行断点定位。

取证纪律：
- 不改 C/H 模型、不新增环境变量、不写客户机 RAM、不注入 IRQ/flag/stacd/假帧到真实 QEMU。
- 真实 QEMU 动态部分为纯只读串行运行（miso_fifo=False、R258 late12 环境），仅用 reglog
  （最多 3 个 PC）与 stw 观测窗口。
- fr_emu Oracle 仅在离线解释器中执行真实 ROM 指令：Task 8 的 slp_tsk (SVC 0xDA) 通过
  暂停在 int #0x40 之后并在喂入真实 ISR 字节后恢复来精确模拟睡眠/唤醒交错；int #0x40
  系统调用一律记录参数并跳过（不执行 OS 内部）；B 侧 0x12E6F8 的外部 call 0x124F5A
  在 flag bit7 未置的分支被调，按 r4=0 返回桩处理并在 JSON 中显式声明。
- 本轮未打通自然链路：P1 仍为 OPEN，外部激励不宣称为自然打通。

退出码：0 全 PASS；1 有 FAIL；2 环境缺失。
"""
import json
import os
import re
import struct
import sys
from collections import Counter
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = Path(os.path.dirname(os.path.dirname(HERE)))
sys.path.insert(0, os.path.join(REPO, "emu"))
sys.path.insert(0, HERE)

import fr_dis  # noqa: E402
import fr_emu  # noqa: E402
import probe_r253_extint_drv_pin_edges_and_task4_bitmap_starvation as r253  # noqa: E402

fr_dis.ANNOTATE = True
p147 = r253.p147
QEMU, FWA, FWB = r253.QEMU, r253.FWA, r253.FWB

ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r262_cmd0d_rx_contract_b_producer_gates_and_bit14_chain"
JSON_OUT = ART / "r262_cmd0d_rx_contract_b_producer_gates_and_bit14_chain.json"

A_BASE = 0x80000
B_BASE = 0x40000
RET = 0x70000

B_TX_TABLE = 0x1BC020
B_PAYLOAD_44E = 0x9F58D44E
B_SLOT_BASE = 0x9F58D508
B_SLOT_POSTER = 0x12E6F8
B_MODE_WORD = 0x9F59F8B8
B_MODE_FUNC = 0x17AC50
B_DESC_BASE = 0x272488
B_DESC_N = 80
B_DESC_SIZE = 12

A_CMD_TABLE = 0xE6908
A_ENTRY_SIZE = 12
CMD0D = 13
BITMAP_D0 = 0x3F8D0
BITMAP_C6 = 0x3F8C6

STW_RE = re.compile(
    r"FR-STW: pc=0x([0-9a-fA-F]+) addr=0x([0-9a-fA-F]+) size=(\d+) "
    r"old=0x([0-9a-fA-F]+) new=0x([0-9a-fA-F]+) steps=(\d+)"
)
REG_FULL_RE = re.compile(r"FR: REG pc=0x([0-9a-fA-F]+).*?steps=(\d+)")
REG_KV_RE = re.compile(r"r(\d+)=0x([0-9a-fA-F]+)")


class Rep:
    def __init__(self):
        self.checks = []
        self.static = {}
        self.oracle = {}
        self.dynamic = {}

    def check(self, name, ok, detail=None):
        self.checks.append({"name": name, "ok": bool(ok), "detail": detail})
        print("[%s] %s" % ("PASS" if ok else "FAIL", name), flush=True)


rep = Rep()


def _insns(rom, lo, hi, base):
    out = {}
    for line in fr_dis.disasm_addr(rom, lo, hi, base):
        parts = line.lower().split(None, 2)
        if len(parts) >= 3:
            try:
                out[int(parts[0], 16)] = parts[2]
            except ValueError:
                continue
    return out


def _has(d, pc, *needles):
    text = " ".join(d.get(pc, "").split())
    return all(" ".join(n.lower().split()) in text for n in needles)


def _single_call_target(rom, pc, base):
    """对单条指令边界上的 call / call:d 用 fr_emu 精确求目标 PC（非 call 返回 None）。"""
    mem = fr_emu.Mem()
    mem.load_rom(base, rom)
    cpu = fr_emu.Fr(mem, fr_emu.TABLE)
    cpu.pc = pc
    cpu.r[15] = 0x90000000
    cpu.dr[1] = RET
    txt = fr_dis.disasm_addr(rom, pc, pc + 2, base)[0]
    if "call" not in txt or "r12" in txt:
        return None
    cpu.step()
    if cpu.pc == pc + 2:
        cpu.step()
    return cpu.pc


def _run_a_func(m, mem, start_pc, stop_before_svc=None, max_steps=80000):
    """在 fr_emu 中执行真实 A ROM 函数；int #0x40 记录 (pc, svc, r4, r5) 后跳过。
    stop_before_svc 命中时不执行该 int #0x40 而将 m.pc 置为其后地址（模拟 slp_tsk 唤醒返回点）。
    """
    m.pc = start_pc
    mem.io_value[0x90] = 0x06  # UART3 SSR: TX 就绪位有效、bit3 错误位为 0
    svcs = []
    steps = 0
    while steps < max_steps:
        if m.pc == RET:
            return "ret", svcs
        if mem.rd(m.pc, 2, m.pc) == 0x1F40:
            svc_no = m.r[12] & 0xFF
            svcs.append((m.pc, svc_no, m.r[4], m.r[5]))
            if stop_before_svc is not None and svc_no == stop_before_svc:
                m.pc += 2
                return "svc_stop", svcs
            m.pc += 2
            steps += 1
            continue
        m.step()
        steps += 1
    raise RuntimeError("A Oracle 超时 pc=0x%X" % m.pc)


def _run_a_isr_byte(mem, byte):
    """在独立 Fr 实例上执行真实 RX 字节 ISR 0xAD28E，直到 ret 到 RET。"""
    mem.io_value[0x90] = 0
    mem.io_value[0x96] = byte & 0xFF
    m2 = fr_emu.Fr(mem, fr_emu.TABLE)
    m2.pc = 0xAD28E
    m2.r[15] = 0x58000
    m2.dr[1] = RET
    m2.dr[0] = 0x68000
    woke = False
    svcs = []
    steps = 0
    while steps < 8000 and m2.pc != RET:
        if m2.pc == 0xAD39A:
            woke = True
        if mem.rd(m2.pc, 2, m2.pc) == 0x1F40:
            svcs.append((m2.pc, m2.r[12] & 0xFF, m2.r[4], m2.r[5]))
            m2.pc += 2
            steps += 1
            continue
        m2.step()
        steps += 1
    if m2.pc != RET:
        raise RuntimeError("ISR Oracle 超时")
    return woke, svcs


def oracle_a_rx_chain(b0, tail, s41a5c=0):
    """端到端交错 Oracle：真实 0xACE4A -> ISR(byte0) -> 恢复 0xACE4A -> 0xACEAC ->
    0xACEF2 -> 0xACFEA(睡到 slp_tsk) -> ISR(tail + 0x00 时钟直到 rem=0 唤醒) ->
    恢复 0xACFEA 尾声 -> 检查 [0x41A56] bit3 -> 0xAD030 -> 0xA1C40 -> 0x9EAF2(r4=0)。
    初始前置仅设置 [0x41A5C]=s41a5c（其余 RAM 为 0，等价于无其它挂起位图/无初始错误位）。
    """
    mem = fr_emu.Mem()
    mem.load_rom(A_BASE, Path(FWA).read_bytes())
    mem.ram[0x41A5C] = s41a5c & 0xFF
    m = fr_emu.Fr(mem, fr_emu.TABLE)
    m.r[15] = 0x60000
    m.dr[1] = RET

    out = {"b0": b0, "tail_in": list(tail), "s41a5c_in": s41a5c}
    reason1, _ = _run_a_func(m, mem, 0xACE4A, stop_before_svc=0xDA)
    out["ace4a_sleep_stop"] = reason1
    woke0, _ = _run_a_isr_byte(mem, b0)
    out["b0_isr_woke"] = woke0
    _run_a_func(m, mem, m.pc)
    out["d_41a5d"] = mem.ram.get(0x41A5D, 0)
    out["fl56_after_b0"] = mem.ram.get(0x41A56, 0)
    out["cnt_after_b0"] = (mem.ram.get(0x4184A, 0) << 8) | mem.ram.get(0x4184B, 0)

    _run_a_func(m, mem, 0xACEAC)
    out["sel_41a5b"] = mem.ram.get(0x41A5B, 0)
    out["sel_41a5e"] = mem.ram.get(0x41A5E, 0)

    _run_a_func(m, mem, 0xACEF2)
    tx_len = (mem.ram.get(0x41844, 0) << 8) | mem.ram.get(0x41845, 0)
    out["tx_len"] = tx_len
    out["tx_bytes"] = [mem.ram.get(0x4184E + i, 0) for i in range(min(tx_len, 32))]

    _run_a_func(m, mem, 0xACFEA, stop_before_svc=0xDA)
    out["rem_after_acfea"] = (mem.ram.get(0x4184C, 0) << 8) | mem.ram.get(0x4184D, 0)
    out["t48_after_acfea"] = (mem.ram.get(0x41848, 0) << 8) | mem.ram.get(0x41849, 0)

    fed = []
    woke_main = False
    for i in range(32):
        b = tail[i] if i < len(tail) else 0x00
        woke, _ = _run_a_isr_byte(mem, b)
        fed.append(b)
        if woke:
            woke_main = True
            break
    out["fed_tail"] = fed
    out["woke_by_rem_countdown"] = woke_main
    out["fl56_after_rx"] = mem.ram.get(0x41A56, 0)
    out["cnt_after_rx"] = (mem.ram.get(0x4184A, 0) << 8) | mem.ram.get(0x4184B, 0)
    out["rx_buf_0_7"] = [mem.ram.get(0x41952 + i, 0) for i in range(8)]
    out["bit3_inhibit"] = bool(out["fl56_after_rx"] & 0x08)

    _run_a_func(m, mem, m.pc)  # 0xACFEA 尾声 ret
    out["ad030_ran"] = False
    out["bit14_set"] = False
    if not out["bit3_inhibit"]:
        _run_a_func(m, mem, 0xAD030)
        out["ad030_ran"] = True
        out["v41b0e"] = mem.ram.get(0x41B0E, 0)
        out["v3f8d1_after_ad030"] = mem.ram.get(0x3F8D1, 0)
        _run_a_func(m, mem, 0xA1C40)
        out["v3f9a2"] = mem.ram.get(0x3F9A2, 0)
        out["v3f8ed"] = mem.ram.get(0x3F8ED, 0)
        out["v3f8d1_after_a1c40"] = mem.ram.get(0x3F8D1, 0)
        m.r[4] = 0
        _run_a_func(m, mem, 0x9EAF2)
        out["v3f8c7"] = mem.ram.get(0x3F8C7, 0)
        out["v3f9a3"] = mem.ram.get(0x3F9A3, 0)
        out["v3f255"] = mem.ram.get(0x3F255, 0)
        out["bit14_set"] = bool(out["v3f8c7"] & 0x40)
    return out


def oracle_b_slot_poster(cmd, init_flag):
    brom = Path(FWB).read_bytes()
    mem = fr_emu.Mem()
    mem.load_rom(B_BASE, brom)
    slot_flag = B_SLOT_BASE + cmd * 12 + 9
    mem.ram[slot_flag] = init_flag & 0xFF
    m = fr_emu.Fr(mem, fr_emu.TABLE)
    m.pc = B_SLOT_POSTER
    m.r[4] = cmd & 0xFF
    m.r[15] = 0x90000000
    m.dr[1] = RET
    svcs = []
    steps = 0
    stubbed_ext = 0
    while steps < 5000 and m.pc != RET:
        if mem.rd(m.pc, 2, m.pc) == 0x1F40:
            svcs.append([m.pc, m.r[12] & 0xFF, m.r[4], m.r[5]])
            m.pc += 2
            steps += 1
            continue
        if m.pc == 0x12E728:
            # 显式桩：外部 call 0x124F5A（在 flag bit7 未置、准备置 0x80 的分支调用）按返回 r4=0 跳过
            stubbed_ext += 1
            m.r[4] = 0
            m.pc = 0x12E72C
            steps += 1
            continue
        m.step()
        steps += 1
    return {
        "cmd": cmd, "init_flag": init_flag, "flag_addr": hex(slot_flag),
        "final_flag": mem.ram.get(slot_flag, 0), "pc_end": hex(m.pc),
        "svcs": svcs, "stubbed_ext_calls": stubbed_ext,
        "cmd13_flag_byte": mem.ram.get(0x9F58D5AD, 0),
        "cmd1_flag_byte": mem.ram.get(0x9F58D51D, 0),
    }


def setbit_base_d0(cmd_index):
    idx = cmd_index & 0xFF
    if idx == 0:
        return None
    return BITMAP_D0 + (idx >> 3), 1 << (idx & 7)


def ref_setbit_base_d0(cmd_index):
    if cmd_index <= 0 or cmd_index > 255:
        return None
    q, r = divmod(cmd_index, 8)
    return 0x3F8D0 + q, 1 << r


# ---------------------------------------------------------------------------
# B 侧静态 + Oracle
# ---------------------------------------------------------------------------

B_SITES = (0x17AEA4, 0x17AF28, 0x17B012, 0x17B1C4, 0x17B21A, 0x17B3B8)


def b_static_and_oracle(brom):
    d_main = _insns(brom, 0x17AC50, 0x17B3E0, B_BASE)
    d_poster = _insns(brom, 0x12E6F8, 0x12E754, B_BASE)
    d_tblref = _insns(brom, 0x12E250, 0x12E280, B_BASE)

    # B1: 6 个 [0x9F58D44E] 修改点 + 紧跟 0x12E6F8 入槽请求（r4=0x0D 在 call:d 延迟槽）
    site_rows = []
    ok_sites = True
    for site in B_SITES:
        sub = _insns(brom, site, site + 24, B_BASE)
        pcs = sorted(sub)
        # 指令序列：ldi:32 / borh|bandh / ldi:32 #0x12e6f8 / call:d r12 / ldi:8 #0xd, r4
        seq_txt = [sub[p] for p in pcs[:5]]
        has_imm = "#0x9f58d44e" in seq_txt[0]
        bitop_ok = ("borh" in seq_txt[1]) or ("bandh" in seq_txt[1])
        poster_ok = "#0x12e6f8" in seq_txt[2] and "call:d" in seq_txt[3] and "#0xd" in seq_txt[4]
        site_rows.append({"site": hex(site), "seq": seq_txt})
        if not (has_imm and bitop_ok and poster_ok):
            ok_sites = False
    poster_anchors = (
        (0x12E6FE, "#0xc"), (0x12E700, "mul r0, r4"), (0x12E704, "#0x9f58d508"),
        (0x12E714, "mov r8, r0"), (0x12E716, "#0x9"), (0x12E734, "#0xd0"),
    )
    poster_ok = all(_has(d_poster, pc, n) for pc, n in poster_anchors)
    rep.static["b44e_sites"] = {"sites": site_rows, "poster_anchors_ok": poster_ok}
    rep.check(
        "静态 B1：[0x9F58D44E] 的 6 处位修改点（0x17AEA4/0x17AF28/0x17B012/0x17B1C4/0x17B21A/"
        "0x17B3B8）均紧跟 0x12E6F8 调用且在 call:d 延迟槽置 r4=0x0D；0x12E6F8 槽地址公式为 "
        "0x9F58D508 + 12*cmd、操作槽内 +9 标志字节并发 set_flg(3,8)",
        ok_sites and poster_ok,
    )

    # B2: 0x1BC020 表 16B 步长（lsl #4）与 entry 13 字段
    tbl_anchors = (0x12E26A, 0x12E270)
    entries = []
    for i in range(16):
        ea = B_TX_TABLE + i * 16
        off = ea - B_BASE
        w = struct.unpack(">4I", brom[off:off + 16])
        entries.append({"idx": i, "addr": hex(ea), "w": [hex(x) for x in w]})
    non_null = [e["idx"] for e in entries if e["w"][0] != "0x0"]
    e13w = [int(x, 16) for x in entries[13]["w"]]
    rep.static["b_tx_table"] = {
        "entries_0_15": entries, "non_null_indices": non_null, "entry13": e13w,
        "lsl4_anchor": d_tblref.get(0x12E270, ""),
    }
    rep.check(
        "静态 B2：B 表 0x1BC020 以 lsl #4（16B）索引；entry 13 @0x1BC0F0 = "
        "{ptr=0x9F58D44E, len=1, flag=1, cb=0x12E752}，非空 ptr 项恰为 idx 1..14（14 项），"
        "idx 0 与 idx 15 均为 ptr=0 哑元/终止项",
        _has(d_tblref, 0x12E26A, "#0x1bc020") and _has(d_tblref, 0x12E270, "lsl #0x4")
        and e13w == [0x9F58D44E, 1, 1, 0x12E752] and non_null == list(range(1, 15))
        and entries[0]["w"][0] == "0x0" and entries[15]["w"][0] == "0x0",
    )

    # B3: 0x12E6F8 真实 ROM Oracle（3 例）
    o_13_0 = oracle_b_slot_poster(13, 0)
    o_1_0 = oracle_b_slot_poster(1, 0)
    o_13_80 = oracle_b_slot_poster(13, 0x80)
    rep.oracle["b_slot_poster"] = [o_13_0, o_1_0, o_13_80]
    svcs_13_0 = [(s[1], s[2], s[3]) for s in o_13_0["svcs"]]
    svcs_13_80 = [(s[1], s[2], s[3]) for s in o_13_80["svcs"]]
    rep.check(
        "Oracle B3：真实 B ROM 0x12E6F8 槽请求执行——cmd=13 初值 0（bit7 未置）时经外部调用分支"
        "（0x124F5A 桩 r4=0）把 0x9F58D5AD 置 0x80 并发出 SVC(0xCB,r4=17)、set_flg SVC(0xD0,r4=3,r5=8)、"
        "SVC(0xC9,r4=17,r5=8)；cmd=1 只动 0x9F58D51D 不动 0x9F58D5AD；cmd=13 初值已 0x80 时改走短路支路"
        "累加为 0xC0 且不再调用 0x124F5A / set_flg(3,8)",
        o_13_0["final_flag"] == 0x80 and o_13_0["cmd1_flag_byte"] == 0
        and svcs_13_0 == [(0xCB, 17, 0), (0xD0, 3, 8), (0xC9, 17, 8)]
        and o_13_0["pc_end"] == hex(RET) and o_13_0["stubbed_ext_calls"] == 1
        and o_1_0["final_flag"] == 0x80 and o_1_0["cmd13_flag_byte"] == 0 and o_1_0["flag_addr"] == "0x9f58d51d"
        and o_13_80["final_flag"] == 0xC0
        and all(s[0] != 0xD0 for s in svcs_13_80) and o_13_80["stubbed_ext_calls"] == 0,
    )

    # B4: 0x17AC50 mode 状态机与 4 路跳表、各分支生产者调用
    jump_tbl = []
    for i in range(4):
        off = 0x1CAD94 + i * 4 - B_BASE
        jump_tbl.append(struct.unpack(">I", brom[off:off + 4])[0])
    # 线性反汇编 0x17AC50..0x17AE04 收集对齐 call 指令及目标
    aligned_calls = []
    for line in fr_dis.disasm_addr(brom, 0x17AC50, 0x17AE04, B_BASE):
        parts = line.lower().split(None, 2)
        if len(parts) >= 3 and parts[2].startswith("call") and "r12" not in parts[2]:
            pc = int(parts[0], 16)
            tgt = _single_call_target(brom, pc, B_BASE)
            aligned_calls.append((pc, tgt))
    calls_ae82 = [hex(pc) for pc, t in aligned_calls if t == 0x17AE82]
    calls_af0a = [hex(pc) for pc, t in aligned_calls if t == 0x17AF0A]
    mode3_calls = [hex(pc) for pc, t in aligned_calls if 0x17AD58 <= pc < 0x17ADA0 and t in (0x17AE82, 0x17AF0A)]
    def_calls_poster = [pc for pc, t in aligned_calls if 0x17ADEC <= pc < 0x17AE04 and t == B_SLOT_POSTER]
    def_d = _insns(brom, 0x17ADEC, 0x17AE04, B_BASE)
    mode_anchors_ok = (
        _has(d_main, 0x17AC80, "#0x9f59f8b8") and _has(d_main, 0x17AC8E, "add2 #-1")
        and _has(d_main, 0x17AC90, "#0x4") and _has(d_main, 0x17ADFC, "int #0x40")
    )
    rep.static["b_mode_func"] = {
        "jump_table_1cad94": [hex(x) for x in jump_tbl],
        "calls_to_17AE82": calls_ae82, "calls_to_17AF0A": calls_af0a,
        "mode3_branch_producer_calls": mode3_calls,
        "default_branch_poster_calls": def_calls_poster,
        "default_branch_insns": {hex(k): v for k, v in def_d.items()},
    }
    rep.check(
        "静态 B4：0x17AC50 读 mode 字 [0x9F59F8B8]，(mode-1) 无符号 >=4（含 mode=0 或 >4）跳默认支路 "
        "0x17ADEC（仅 set_flg(10,0x10000000)、不调用槽 poster）；跳表 0x1CAD94 4 项 = "
        "0x17ACAA/0x17AD06/0x17AD58/0x17ADA0；全函数内 0x17AE82(产 0x80) 仅 mode 1(0x17ACEC) 与 "
        "mode 4(0x17ADC6) 两个调用点，0x17AF0A(产 0x40) 仅 mode 2(0x17AD38) 一个调用点，mode 3 均不调",
        jump_tbl == [0x17ACAA, 0x17AD06, 0x17AD58, 0x17ADA0] and mode_anchors_ok
        and sorted(calls_ae82) == ["0x17acec", "0x17adc6"] and calls_af0a == ["0x17ad38"]
        and mode3_calls == [] and def_calls_poster == []
        and _has(def_d, 0x17ADF0, "#0x10000000") and _has(def_d, 0x17ADF8, "#0xa"),
    )

    # B5: 6 个写点真实指令字节变换 Oracle 与 A 侧 0xC0 门对照
    def site_byte(site, init_val):
        mem = fr_emu.Mem()
        mem.load_rom(B_BASE, brom)
        mem.ram[B_PAYLOAD_44E] = init_val
        m = fr_emu.Fr(mem, fr_emu.TABLE)
        m.pc = site
        m.r[15] = 0x90000000
        m.dr[1] = RET
        for _ in range(12):
            if m.pc in (0x17AEB2, 0x17AF36, 0x17B020, 0x17B1D2, 0x17B228, 0x17B3C6):
                break
            m.step()
        return mem.ram.get(B_PAYLOAD_44E, 0)

    from_zero = [site_byte(s, 0) for s in B_SITES]
    from_ff = [site_byte(s, 0xFF) for s in B_SITES]
    rep.oracle["b44e_byte_transforms"] = {
        "sites": [hex(s) for s in B_SITES], "from_zero": from_zero, "from_ff": from_ff,
        "pass_a_9eaf2_c0_mask_from_zero": [bool(v & 0xC0) for v in from_zero],
    }
    rep.check(
        "Oracle B5：6 个 [0x9F58D44E] 位修改指令在真实 fr_emu 下的字节结果（初值 0）依次为 "
        "0x80/0x40/0x00/0x10/0x00/0x00（初值 0xFF 为 0xFF/0xFF/0xBF/0xFF/0xEF/0xEF），"
        "其中来自 0x17AC50 的 0x80(mode1/4) 与 0x40(mode2) 恰能通过 A 侧 0x9EAF2 Path A 的 0xC0 掩码门，"
        "而 0x10 位修改点与清位点单独不能满足 0xC0",
        from_zero == [0x80, 0x40, 0x00, 0x10, 0x00, 0x00]
        and from_ff == [0xFF, 0xFF, 0xBF, 0xFF, 0xEF, 0xEF]
        and [bool(v & 0xC0) for v in from_zero] == [True, True, False, False, False, False],
    )

    # B6: 0x17AC50 封闭上游引用 + 两个包装函数指针等式门 + 80 项描述符表
    pb_17ac50 = struct.pack(">I", 0x17AC50)
    refs_17ac50 = []
    pos = brom.find(pb_17ac50)
    while pos != -1:
        refs_17ac50.append(hex(pos + B_BASE))
        pos = brom.find(pb_17ac50, pos + 1)

    desc_entries = []
    for i in range(B_DESC_N):
        ea = B_DESC_BASE + i * B_DESC_SIZE
        off = ea - B_BASE
        desc_entries.append(struct.unpack(">4HI", brom[off:off + 12]))
    wrap_hits = [i for i, e in enumerate(desc_entries) if e[4] in (0x21CB2C, 0x248D66)]
    wrap_ptr_refs = {}
    for hp in (0x21CB2C, 0x248D66):
        pb = struct.pack(">I", hp)
        addrs = []
        pos = brom.find(pb)
        while pos != -1:
            addrs.append(pos + B_BASE)
            pos = brom.find(pb, pos + 1)
        wrap_ptr_refs[hex(hp)] = [hex(a) for a in sorted(addrs)]
    d_w1 = _insns(brom, 0x21CB50, 0x21CBD0, B_BASE)
    d_w2 = _insns(brom, 0x248D66, 0x248E20, B_BASE)
    wrap_keys = sorted((desc_entries[i][0], desc_entries[i][1], desc_entries[i][2]) for i in wrap_hits)
    rep.static["b_upper_gates"] = {
        "refs_17ac50": sorted(refs_17ac50), "desc_table_range": [hex(B_DESC_BASE), hex(B_DESC_BASE + B_DESC_N * B_DESC_SIZE)],
        "wrap_entry_indices": wrap_hits, "wrap_entry_keys_f0_f1_f2": wrap_keys,
        "wrap_ptr_refs": wrap_ptr_refs,
    }
    expected_ptrs = sorted([hex(0x2726B0 + 8), hex(0x2726BC + 8), hex(0x272758 + 8), hex(0x272764 + 8)])
    actual_all_ptrs = sorted(wrap_ptr_refs["0x21cb2c"] + wrap_ptr_refs["0x248d66"])
    rep.check(
        "静态 B6：0x17AC50 全 ROM 仅 2 处 4B 指针引用（0x21CBC8、0x248E08 的 ldi:32 立即数，"
        "对应 call r12 于 0x21CBCC/0x248E0C），前置指针等式门分别为 cmp 0x9F5BCF40（0x21CB64 bne 跳过）"
        "与 cmp 0x9F5BDA70（0x248D98 bne 跳过）；包装函数 0x21CB2C/0x248D66 全 ROM 4B 指针引用仅落在 "
        "80x12B 描述符表 0x272488..0x272848 的 4 个表项内且键全为 (f0=1, f1=0x6075, f2∈{1,3})",
        sorted(refs_17ac50) == sorted(["0x21cbc8", "0x248e08"])
        and _has(d_w1, 0x21CB5E, "#0x9f5bcf40") and _has(d_w1, 0x21CB66, "bne")
        and _has(d_w1, 0x21CBCC, "call r12")
        and _has(d_w2, 0x248D92, "#0x9f5bda70") and _has(d_w2, 0x248D9A, "bne")
        and _has(d_w2, 0x248E0C, "call r12")
        and len(wrap_hits) == 4 and actual_all_ptrs == expected_ptrs
        and all(f0 == 1 and f1 == 0x6075 and f2 in (1, 3) for f0, f1, f2 in wrap_keys),
    )


# ---------------------------------------------------------------------------
# A 侧静态 + Oracle
# ---------------------------------------------------------------------------

def a_static_and_oracle(arom):
    # A1: 静态锚点
    d_isr = _insns(arom, 0xAD28E, 0xAD3B0, A_BASE)
    d_sel = _insns(arom, 0xACEAC, 0xACEF2, A_BASE)
    d_main = _insns(arom, 0xACC80, 0xACCA8, A_BASE)
    d_880 = _insns(arom, 0x880AC, 0x88100, A_BASE)
    off_e13 = A_CMD_TABLE + CMD0D * A_ENTRY_SIZE - A_BASE
    raw13 = arom[off_e13:off_e13 + A_ENTRY_SIZE]
    e13 = (raw13[0], raw13[1], raw13[3], int.from_bytes(raw13[9:12], "big"))
    call_13_target = _single_call_target(arom, 0xACC90, A_BASE)
    rep.static["a_anchors"] = {
        "entry13_fixed_payload_k_dst": e13,
        "call_at_0xACC90_target": hex(call_13_target) if call_13_target else None,
    }
    a_anchors_ok = (
        _has(d_isr, 0xAD2A8, "#0x41952") and _has(d_isr, 0xAD2B4, "#0x41848")
        and _has(d_isr, 0xAD328, "#0x1") and _has(d_isr, 0xAD350, "#0xff")
        and _has(d_isr, 0xAD356, "#0x41a56") and _has(d_isr, 0xAD35A, "borl #0x9")
        and _has(d_isr, 0xAD360, "sth r8, r0") and _has(d_isr, 0xAD39A, "int #0x40")
        and _has(d_sel, 0xACEDA, "borl #0xa") and _has(d_sel, 0xACEDE, "#0x2")
        and _has(d_sel, 0xACEE8, "#0x1")
        and _has(d_main, 0xACC8C, "btstl #0x8") and _has(d_main, 0xACC8E, "bne")
        and call_13_target == 0xAD030
        and e13 == (0, 1, 7, 0x41B0E)
    )
    rep.check(
        "静态 A1：A RX ISR 0xAD28E（缓冲 0x41952、t48=0x41848、cnt=0x4184A、cnt==1 处理 L、"
        "校验累加 [0x41A63] 在 0xFF 不符时置 0x41A56 的 0x09、0xAD39A 唤醒 SVC）与主循环 "
        "0xACC8C 对 [0x41A56] bit3 的抑制分支（bit3=1 跳过 0xACC90 的 0xAD030 调用）锚点齐全；"
        "cmd 表 entry 13 = payload_len 1 / k=7 / dst=0x41B0E",
        a_anchors_ok,
    )

    # A2: 选择器 0xACEAC 真值表（真实 ROM 执行）
    sel_cases = []
    for c5c, c5d in ((0, 0x0D), (2, 0x0D), (0, 0x00), (0, 0x50), (0, 0x4F)):
        mem = fr_emu.Mem()
        mem.load_rom(A_BASE, arom)
        mem.ram[0x41A5C] = c5c
        mem.ram[0x41A5D] = c5d
        m = fr_emu.Fr(mem, fr_emu.TABLE)
        m.r[15] = 0x60000
        m.dr[1] = RET
        _run_a_func(m, mem, 0xACEAC)
        sel_cases.append({
            "in_41a5c": c5c, "in_41a5d": c5d,
            "out_41a5b": mem.ram.get(0x41A5B, 0), "out_41a5e": mem.ram.get(0x41A5E, 0),
            "fl56_bit3": bool(mem.ram.get(0x41A56, 0) & 0x08),
        })
    rep.oracle["a_selector_table"] = sel_cases
    s0 = sel_cases[0]
    rep.check(
        "Oracle A2：选择器 0xACEAC 真实执行——(0x41A5C,0x41A5D)=(0,0x0D) 选 mode2 且 0x41A5E=13；"
        "(2,0x0D) 被 0x41A5C 优先覆盖为 mode1 且 0x41A5E=2；(0,0) 与 (0,0x50) 越界时 0x41A5B=0/"
        "0x41A5E=0 且置 0x41A56 bit3；上界 (0,0x4F) 仍合法选 mode2",
        (s0["out_41a5b"], s0["out_41a5e"]) == (2, 13) and not s0["fl56_bit3"]
        and (sel_cases[1]["out_41a5b"], sel_cases[1]["out_41a5e"]) == (1, 2)
        and sel_cases[2]["out_41a5b"] == 0 and sel_cases[2]["out_41a5e"] == 0 and sel_cases[2]["fl56_bit3"]
        and sel_cases[3]["out_41a5b"] == 0 and sel_cases[3]["fl56_bit3"]
        and (sel_cases[4]["out_41a5b"], sel_cases[4]["out_41a5e"]) == (2, 0x4F) and not sel_cases[4]["fl56_bit3"],
    )

    # A3: 完整交错 Oracle —— cmd 0x0D 合法 L=1（payload 0x80/0x40/0x00）与 L=3 帧
    o80 = oracle_a_rx_chain(0x0D, [0x01, 0x80, 0x71])
    o40 = oracle_a_rx_chain(0x0D, [0x01, 0x40, 0xB1])
    o00 = oracle_a_rx_chain(0x0D, [0x01, 0x00, 0xF1])
    chk_l3 = (0xFF - (0x0D + 0x03 + 0x80 + 0x00 + 0x00)) & 0xFF
    oL3 = oracle_a_rx_chain(0x0D, [0x03, 0x80, 0x00, 0x00, chk_l3])
    rep.oracle["a_rx_chain_valid_and_controls"] = {"p80": o80, "p40": o40, "p00": o00, "L3_p80": oL3}
    ok_pos = all(
        r["b0_isr_woke"] and r["d_41a5d"] == 13 and r["sel_41a5b"] == 2 and r["sel_41a5e"] == 13
        and r["woke_by_rem_countdown"] and r["fl56_after_rx"] == 0 and not r["bit3_inhibit"]
        and r["ad030_ran"] and r["v41b0e"] == p and r["v3f8d1_after_ad030"] == 0x20
        and r["v3f9a2"] == p and (r["v3f8ed"] & 0x20) != 0 and r["v3f8d1_after_a1c40"] == 0
        and r["bit14_set"] and (r["v3f8c7"] & 0x40) != 0 and r["v3f9a3"] == p and (r["v3f255"] & 0x40) != 0
        for r, p in ((o80, 0x80), (o40, 0x40), (oL3, 0x80))
    )
    rep.check(
        "Oracle A3：在真实 A ROM 上按 OS 睡眠/唤醒交错执行完整链——cmd=0x0D 的合法帧 "
        "L=1 payload=0x80/0x40 与 L=3 payload0=0x80（如 0D 03 80 00 00 6F）均被 ISR 以 fl56=0 收妥、"
        "rem 倒数归零经 0xAD39A 自然唤醒，依次经 0xAD030(0x41B0E=p,0x3F8D1 bit5=1)、0xA1C40"
        "(0x3F9A2=p,0x3F8ED bit5=1 且清 0x3F8D1 bit5)、0x9EAF2 置 [0x3F8C7] bit14(0x40)；"
        "而校验合法但 payload=0x00 的对照组虽同样置 0x3F8D1/0x3F8ED bit5 却不置 bit14",
        ok_pos and o00["fl56_after_rx"] == 0 and o00["ad030_ran"]
        and o00["v3f8d1_after_ad030"] == 0x20 and (o00["v3f8ed"] & 0x20) != 0
        and o00["v41b0e"] == 0 and o00["v3f9a2"] == 0 and not o00["bit14_set"],
    )

    # A4: R60 仅改首字节破坏校验、0x41A5C 覆盖、自然他命令正对照
    r_r60 = oracle_a_rx_chain(0x0D, [0x03, 0x31, 0x31, 0x31, 0x68])
    r_ovr = oracle_a_rx_chain(0x0D, [0x01, 0x80, 0x71], s41a5c=2)
    r_nat29 = oracle_a_rx_chain(0x29, [0x03, 0x00, 0x00, 0x01, 0xD2])
    rep.oracle["a_rx_chain_failures_and_controls"] = {"r60_first_byte_only": r_r60, "s41a5c2_override": r_ovr, "natural_0x29": r_nat29}
    rep.check(
        "Oracle A4：断点机理定量——①R60 式仅把 B 自然帧 01 03 31 31 31 68 首字节改 0D 得 "
        "[0D 03 31 31 31 68]，虽选中 cmd13 mode2 但 L=3 在 cnt=t48=5 校验和≠0xFF，置 0x41A56=0x09，"
        "bit3 置位触发 0xACC8C 抑制而不执行 0xAD030；②0x41A5C=2 非零时即使收到 0x0D 也被覆盖成 "
        "cmd2 mode1，不置 bit13/bit14；③B 自然帧 cmd=0x29 [29 03 00 00 01 D2] 走同路径以 fl56=0 "
        "正常执行 0xAD030 但不置 0x3F8D1 bit5（证明 A 收帧/分派机制本身健康，独缺 cmd13 源）",
        r_r60["d_41a5d"] == 13 and r_r60["sel_41a5e"] == 13 and r_r60["t48_after_acfea"] == 2
        and r_r60["fl56_after_rx"] == 0x09 and r_r60["bit3_inhibit"] and not r_r60["ad030_ran"] and not r_r60["bit14_set"]
        and r_ovr["d_41a5d"] == 13 and (r_ovr["sel_41a5b"], r_ovr["sel_41a5e"]) == (1, 2)
        and r_ovr["ad030_ran"] and (r_ovr["v3f8d1_after_ad030"] & 0x20) == 0 and not r_ovr["bit14_set"]
        and r_nat29["d_41a5d"] == 0x29 and r_nat29["fl56_after_rx"] == 0 and r_nat29["ad030_ran"]
        and (r_nat29["v3f8d1_after_ad030"] & 0x20) == 0 and not r_nat29["bit14_set"],
    )

    # A5: cmd 13 回调 0x880AC vs 0x880CA（sta_tsk(2,0) 归属）
    cb_rows = []
    for v3e, v3f in ((0, 3), (5, 3), (0, 2)):
        mem = fr_emu.Mem()
        mem.load_rom(A_BASE, arom)
        mem.ram[0x4003E] = v3e
        mem.ram[0x4003F] = v3f
        m = fr_emu.Fr(mem, fr_emu.TABLE)
        m.r[15] = 0x60000
        m.dr[1] = RET
        reason, svcs = _run_a_func(m, mem, 0x880AC)
        cb_rows.append({"v3e": v3e, "v3f": v3f, "v3f5d5": mem.ram.get(0x3F5D5, 0), "svcs": svcs, "end": reason})
    mem2 = fr_emu.Mem()
    mem2.load_rom(A_BASE, arom)
    m2 = fr_emu.Fr(mem2, fr_emu.TABLE)
    m2.r[15] = 0x60000
    m2.dr[1] = RET
    _, svcs_880ca = _run_a_func(m2, mem2, 0x880CA)
    sta_tsk_svcs = [(hex(pc), s, r4, r5) for pc, s, r4, r5 in svcs_880ca if s == 0xE9]
    rep.oracle["cmd13_callback_vs_880ca"] = {
        "cb_880ac_cases": cb_rows, "sta_tsk_svcs_in_880ca": sta_tsk_svcs,
        "anchors_880fa": d_880.get(0x880FA, ""),
    }
    rep.check(
        "Oracle A5：cmd13 回调 0x880AC 仅在 [0x4003E]≠5 且 [0x4003F]>2 时置 [0x3F5D5] bit2(0x04)，"
        "三组输入均 0 次 OS SVC（不启动任何任务）；而相邻函数 0x880CA 在 0x880FA 发出 "
        "sta_tsk SVC(0xE9, r4=2, r5=0)——证明 Task 2 的 sta_tsk 属于 0x3F8C7 bit14(cmd0x0E 位)/0x3F9A3 "
        "链路的 0x880CA，而非 cmd13 自身回调 0x880AC",
        cb_rows[0]["v3f5d5"] == 0x04 and cb_rows[1]["v3f5d5"] == 0 and cb_rows[2]["v3f5d5"] == 0
        and all(r["svcs"] == [] and r["end"] == "ret" for r in cb_rows)
        and sta_tsk_svcs == [("0x880fa", 0xE9, 2, 0)] and _has(d_880, 0x880FA, "int #0x40"),
    )


# ---------------------------------------------------------------------------
# 真实 QEMU 串行只读自然基线
# ---------------------------------------------------------------------------

def _clean_globals(pcs, stw):
    ag = r253.p208._clean_globals(pcs[0])
    for i, pc in enumerate(pcs):
        key = "fr-cpu.reglog-on-pc" + ("" if i == 0 else str(i + 1))
        ag += ["-global", "%s=0x%X" % (key, pc)]
    ag += ["-global", "fr-cpu.reglog-max=2000000"]
    ag += [
        "-global", "fr-cpu.stw-addr=0x%X" % stw[0],
        "-global", "fr-cpu.stw-len=%d" % stw[1],
        "-global", "fr-cpu.stw-max=600000",
    ]
    return ag


def dynamic_checks():
    a_pcs = (0xAD0B0, 0xAD0CA, 0x9EB62)
    stw = (0x3F8C0, 0x100)
    wb = dict(p147.ZERO_W_B)
    wb.pop("D300_TIMER_TICK", None)
    wb.pop("D300_CF", None)
    wb["D300_B_TICK48"] = "1"
    wa = dict(p147.ZERO_W_A)
    wa.update({
        "D300_A_D582": "1", "D300_A_DMA208": "1", "D300_A_DMA208_DELAY_US": "20000",
        "D300_A_FRT_BE": "1", "D300_A_FRT_BE_LOG": "1", "D300_A_FRT_BE_PERIOD_US": "1000",
        "D300_A_SER560": "1", "D300_A_SER560_LOG": "1", "D300_A_SER560_DELAY_US": "200",
        "D300_A_EXTINT": "1", "D300_A_EXTINT_DRV": "1", "D300_A_EXTINT_DRV_MASK": "0x08",
        "D300_A_EXTINT_DRV_HALF_US": "1000",
        "D300_A_UART3_TX_IRQ": "0", "D300_A_TICK2": "0", "D300_TIMER2_MAX": "0",
        "D300_A_FRT_BE_LATCH": "1",
    })

    r = None
    la = []
    used_rt = 0.0
    attempts = []
    for rt in (60.0, 90.0):
        br = r253.SpiDuplexBridge(
            QEMU, FWA, FWB, runtime_b=rt, miso_fifo=False,
            reg_pc="0x%X" % a_pcs[0], a_globals=_clean_globals(a_pcs, stw),
            watch_a=wa, watch_b=wb,
            a_uart1_late_pairs=12, a_uart1_late_start_s=12.0, a_uart1_late_period_s=2.0,
        )
        r = br.run(label="r262_natural_%d" % int(rt))
        la = Path(r["a_log"]).read_text(encoding="utf-8", errors="replace").splitlines()
        used_rt = rt
        n_ad0b0 = sum(1 for l in la if re.search(r"FR: REG pc=0x0*ad0b0\b", l, re.I))
        attempts.append({"rt": rt, "n_ad0b0": n_ad0b0, "phase": r.get("phase")})
        if n_ad0b0 >= 10 and r.get("phase") == "spi":
            break

    per = {p: [] for p in a_pcs}
    stw_rows = []
    for line in la:
        m = REG_FULL_RE.search(line)
        if m and int(m.group(1), 16) in per:
            kv = {int(k): int(v, 16) for k, v in REG_KV_RE.findall(line)}
            per[int(m.group(1), 16)].append((int(m.group(2)), kv))
        ms = STW_RE.search(line)
        if ms:
            stw_rows.append((
                int(ms.group(6)), int(ms.group(1), 16), int(ms.group(2), 16),
                int(ms.group(3)), int(ms.group(4), 16), int(ms.group(5), 16),
            ))

    ad0b0 = per[0xAD0B0]
    ad0ca = per[0xAD0CA]
    r4_seen = sorted({kv.get(4, -1) for _, kv in ad0b0})
    pred_pairs = [setbit_base_d0(kv.get(4, 0)) for _, kv in ad0b0 if setbit_base_d0(kv.get(4, 0)) is not None]
    obs_pairs = [(kv.get(0, 0), kv.get(5, 0)) for _, kv in ad0ca]
    pairs_ok = Counter(pred_pairs) == Counter(obs_pairs) and len(pred_pairs) > 0
    bit13_at_ad0ca = [(kv.get(0), kv.get(5)) for _, kv in ad0ca if kv.get(0) == 0x3F8D1 and kv.get(5) == 0x20]

    nonboot_vals = {0x3F8C7: [], 0x3F8D1: []}
    nonboot_pcs = {0x3F8C7: set(), 0x3F8D1: set()}
    for st, pc, a, sz, old, new in sorted(stw_rows, key=lambda x: x[0]):
        if pc == 0x80518:
            continue
        for target in (0x3F8C7, 0x3F8D1):
            if a <= target < a + sz:
                val = (new >> (8 * (a + sz - 1 - target))) & 0xFF
                nonboot_vals[target].append(val)
                nonboot_pcs[target].add(pc)

    setbit_mismatches = sum(
        1 for c in r4_seen if setbit_base_d0(c) != ref_setbit_base_d0(c)
    )
    rep.dynamic["natural_run"] = {
        "runtime_b": used_rt, "attempts": attempts, "phase": r.get("phase"), "error": r.get("error"),
        "b_count": r.get("b_count"), "cmd02_windows": len(r.get("cmd02_windows") or []),
        "spi_xfers_len": len(r.get("spi_xfers") or []),
        "counts": {"0xad0b0": len(ad0b0), "0xad0ca": len(ad0ca), "0x9eb62": len(per[0x9EB62])},
        "r4_seen": r4_seen, "r4_seen_hex": [hex(x) for x in r4_seen],
        "pred_pairs_n": len(pred_pairs), "obs_pairs_n": len(obs_pairs), "pred_eq_obs": pairs_ok,
        "bit13_at_ad0ca_n": len(bit13_at_ad0ca),
        "nonboot_stw_vals": {hex(k): sorted(set(v)) for k, v in nonboot_vals.items()},
        "nonboot_stw_n": {hex(k): len(v) for k, v in nonboot_vals.items()},
        "nonboot_stw_pcs": {hex(k): sorted(hex(p) for p in v) for k, v in nonboot_pcs.items()},
    }

    rep.check(
        "动态 D1：真实 QEMU 严格串行纯 pass-through（miso_fifo=False）自然基线健康完成——"
        "phase=spi、b_count=%s、0xAD0B0 分派置位调用 %d 次、0xAD0CA 写点 %d 次、不同命令 %d 个，"
        "cmd 0x02 窗口 %d 个"
        % (r.get("b_count"), len(ad0b0), len(ad0ca), len(r4_seen), len(r.get("cmd02_windows") or [])),
        r.get("error") is None and r.get("phase") == "spi"
        and (r.get("b_count") or 0) >= 100 and len(ad0b0) >= 10 and len(r4_seen) >= 5
        and len(r.get("cmd02_windows") or []) >= 1,
    )
    rep.check(
        "动态 D2：自然基线中 0xAD0B0 的 r4（=[0x41A5E] 命令号）集合不含 13 且全部落在 1..79，"
        "0xAD0CA 的 (r0,r5) 写位对与 r4 推导的 setbit(0x3F8D0,r4) 序列完全一致（Counter 相等），"
        "且 (0x3F8D1, 0x20)（cmd13 位图位）写入为 0 次",
        CMD0D not in r4_seen and all(0 < v < 80 for v in r4_seen)
        and pairs_ok and setbit_base_d0(13) == ref_setbit_base_d0(13) == (0x3F8D1, 0x20)
        and setbit_mismatches == 0 and len(bit13_at_ad0ca) == 0,
    )
    vals_c7 = nonboot_vals[0x3F8C7]
    vals_d1 = nonboot_vals[0x3F8D1]
    rep.check(
        "动态 D3：下游位图窗口与 bit14 置位点同步确认——0x9EB62（0x3F8C7 bit14 置位指令）0 次命中；"
        "非启动 stw 窗口中 [0x3F8C7] 观测 %d 次写、取值集合 %s 均不含 0x40，[0x3F8D1] 观测 %d 次写、"
        "取值集合 %s 均不含 0x20；自然观测命令回灌 setbit_base_d0 无一命中 (0x3F8D1,0x20)"
        % (len(vals_c7), sorted(set(vals_c7)), len(vals_d1), sorted(set(vals_d1))),
        len(per[0x9EB62]) == 0 and len(vals_c7) >= 3 and all((v & 0x40) == 0 for v in vals_c7)
        and len(vals_d1) >= 3 and all((v & 0x20) == 0 for v in vals_d1)
        and all(setbit_base_d0(c) != (0x3F8D1, 0x20) for c in r4_seen),
    )


def main():
    for p in (QEMU, FWA, FWB):
        if not os.path.exists(p):
            print("MISSING %s" % p, file=sys.stderr)
            return 2
    brom = Path(FWB).read_bytes()
    arom = Path(FWA).read_bytes()
    b_static_and_oracle(brom)
    a_static_and_oracle(arom)
    dynamic_checks()
    ART.mkdir(parents=True, exist_ok=True)
    n_pass = sum(1 for c in rep.checks if c["ok"])
    n_fail = len(rep.checks) - n_pass
    out = {
        "round": 262,
        "probe": os.path.basename(__file__),
        "topic": "cmd0d_rx_contract_b_producer_gates_and_bit14_chain",
        "natural_pass_claim": False,
        "p1_status": "OPEN",
        "oracle_stub_policy": "int #0x40 OS SVC 记录并跳过；B 0x12E6F8 外部 0x124F5A 在 flag bit7 未置分支按 r4=0 返回桩；不写真实 QEMU RAM/IRQ/flag",
        "pass": n_pass, "fail": n_fail, "total": len(rep.checks),
        "checks": rep.checks, "static": rep.static, "oracle": rep.oracle, "dynamic": rep.dynamic,
    }
    JSON_OUT.write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    print("SUMMARY pass=%d fail=%d total=%d json=%s" % (n_pass, n_fail, len(rep.checks), JSON_OUT))
    return 0 if n_fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
