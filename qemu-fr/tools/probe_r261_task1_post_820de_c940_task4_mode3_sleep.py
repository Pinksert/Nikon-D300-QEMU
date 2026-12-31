#!/usr/bin/env python3
"""Round 261：Task 1 完成 0x820DE 后段与 Task 4 mode3 重启取证。

纯只读固件探针（未改任何 C/H 模型文件、未新增设备环境变量、未写客户机 RAM/flag/槽值）。
在 R260 外部 UART1 socket 合法校验帧（14B 全 0x08 + 0x98，逐窗加和为 0）与
a_uart1_preload_pause 首帧预装载基础上，静态闭包 0x820DE 第三段等待后的分支：
[0x3F0EA] bit1 短路 → 两次 0x8C940 调用（r4=0 重启 Task 4 stacd=0x8803 mode3，
r4=1 等待 flag1 0x8000）→ Task 4 入口 0x8C486 以 r4=0x8803 进入 mode3。
0x8C940(1) 后 Task 1 回落 0x813C2 的 0xD8/0xDA slp_tsk 链路由静态 S4 锁定；探索运行中
曾观测到 Task 4 mode3 退出块 0x8C600 set_flg(1,0x8000) 唤醒 0x8C940(1) → 0x821D2 返回 →
0x813D4 slp_tsk，也存在停在 /install 的 Task 5 槽 [0x3F074] 竞争，本轮确定性动态判定只
锁定到 Task 4 mode3 启动与负对照。仅通过外部 UART1 字节激励取证，不伪造上游事件。
推进仍依赖 LATCH=1、R256 默认关 HS/RIE_RX 模型、EXTINT_DRV INT3 与外部 UART1 帧脚本，P1 仍 OPEN。
"""

import json
import os
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "emu"))
sys.path.insert(0, str(REPO / "qemu-fr/tools"))

import probe_r259_checksum_valid_uart1_frames_task1_task6_gate as r259

r255 = r259.r255
r243 = r259.r243
p147 = r259.p147

QEMU = r259.QEMU
FWA = r259.FWA
FWB = r259.FWB

ROUND_DIR = REPO / "results/analysis/artifacts/r261_task1_post_820de_c940_task4_mode3_sleep"
JSON_OUT = ROUND_DIR / "r261_task1_post_820de_c940_task4_mode3_sleep.json"

_BODY = r259._BODY

RUNTIME_B = 15.0
SCRIPT_T_END = 12.0


class _Rep:
    def __init__(self):
        self.checks = []
        self.static = {}
        self.dynamic = {}

    def check(self, name, ok, detail):
        self.checks.append({"name": name, "ok": bool(ok), "detail": detail})
        print(f"[{'PASS' if ok else 'FAIL'}] {name}", flush=True)


rep = _Rep()


def norm(pc):
    return re.sub(r"\s+", " ", r259.code_only(_BODY.get(pc, ""))).strip()


def imm_at(pc, reg):
    c = norm(pc)
    m = re.search(r"ldi(?::\d+)? #0x([0-9A-Fa-f]+), %s$" % reg, c)
    return int(m.group(1), 16) if m else None


def is_int40(pc):
    c = norm(pc)
    return c.startswith("int ") and "#0x40" in c


def branch_target(pc):
    c = norm(pc)
    m = re.search(r"\*(?:-?\d+)", c)
    if not m:
        return None
    off = int(m.group(0)[1:])
    return (pc + 2 + off) & 0xFFFFFFFF


# ---------------------------------------------------------------------------
# 纯函数模型：0x820DE 后段分支、0x8C940 两次调用、Task 4 mode 分派与 Task 1 休眠
# ---------------------------------------------------------------------------

def post_wait_route(flag0ea, flag0eb):
    """模拟 0x8216E..0x821C2：bit1 短路优先，否则测 0x3F0EB bit2，均 0 则走 Task 7 等待。"""
    if flag0ea & 0x02:
        return "short_bit1"
    if flag0eb & 0x04:
        return "short_bit2"
    return "via_task7"


def ref_post_wait_route(flag0ea, flag0eb):
    """独立参考：逐位布尔真值表。"""
    a1 = bool((flag0ea >> 1) & 1)
    b2 = bool((flag0eb >> 2) & 1)
    if a1:
        return "short_bit1"
    if b2:
        return "short_bit2"
    return "via_task7"


def f7b5_bit3(flag7b5):
    """0x82176 btstl #8 取 [0x3F7B5] bit3，0x8217E 存入 [0x3F410]。"""
    return 1 if (flag7b5 & 0x08) else 0


def ref_f7b5_bit3(flag7b5):
    return (flag7b5 >> 3) & 1


def c940_action(r4):
    """0x8C942 cmp #0,r4：0 走 launch 分支，非 0 走 wait 分支。"""
    return "launch_task4_mode3" if (r4 & 0xFF) == 0 else "wait_flag1_8000"


def ref_c940_action(r4):
    if (r4 & 0xFF) == 0:
        return "launch_task4_mode3"
    return "wait_flag1_8000"


def c940_two_call_sequence(initial_r4):
    """0x821C2/0x821CE 两次调用：第一次参数来自前序等待返回值，第二次 delay-slot 置 r4=1。"""
    return (c940_action(initial_r4), c940_action(1))


def ref_c940_two_call_sequence(initial_r4):
    first = "launch_task4_mode3" if (initial_r4 & 0xFF) == 0 else "wait_flag1_8000"
    return (first, "wait_flag1_8000")


def task4_loop_order(mode, preset_3ff5f):
    """0x8C50C..0x8C536：mode=0 跳 0x8C53A；否则预置 [0x3FF5F]==8 时先 /install 后 0x8E134。"""
    if mode == 0:
        return "zero_mode_branch_8c53a"
    if (preset_3ff5f & 0xFF) == 8:
        return "install_then_e134"
    return "e134_then_install"


def ref_task4_loop_order(mode, preset_3ff5f):
    if mode == 0:
        return "zero_mode_branch_8c53a"
    return "install_then_e134" if preset_3ff5f == 8 else "e134_then_install"


def task1_after_820de(can_wup_ret, slp_woken):
    """Task 1 0x813C2..0x813D6：先 0xD8 服务，再 0xDA slp_tsk；未唤醒则停在 0x813D4。"""
    if slp_woken:
        return "exit_813f6"
    return "blocked_at_813d4"


def ref_task1_after_820de(can_wup_ret, slp_woken):
    if slp_woken:
        return "exit_813f6"
    return "blocked_at_813d4"


# ---------------------------------------------------------------------------
# 静态闭包
# ---------------------------------------------------------------------------

def static_checks():
    s1_ok = (
        imm_at(0x820E4, "r9") == 0x3F0EA
        and imm_at(0x820E8, "r10") == 0x3F410
        and norm(0x8216E) == "btstl #0x1, r9"
        and norm(0x82170) == "bne cc=3, *80"
        and branch_target(0x82170) == 0x821C2
        and imm_at(0x82172, "r0") == 0x3F7B5
        and norm(0x82176) == "btstl #0x8, r0"
        and norm(0x82178) == "beq:d cc=2, *4"
        and norm(0x8217E) == "stb r10, r0"
        and norm(0x82180) == "add #0x1, r9"
        and norm(0x82182) == "btstl #0x4, r9"
        and norm(0x82184) == "bne cc=3, *60"
        and branch_target(0x82184) == 0x821C2
        and imm_at(0x82186, "r4") == 6
        and imm_at(0x82188, "r5") == 0xFFFFFEFF
        and norm(0x8218E) == "ldi:8 #0xD1, r12"
        and is_int40(0x82192)
        and imm_at(0x821A6, "r4") == 7
        and imm_at(0x821A8, "r5") == 0x31
        and norm(0x821AA) == "ldi:8 #0xE9, r12"
        and is_int40(0x821AE)
        and imm_at(0x821B2, "r5") == 6
        and imm_at(0x821B4, "r6") == 0x100
        and imm_at(0x821B8, "r7") == 2
        and norm(0x821BA) == "ldi:8 #0xD2, r12"
        and is_int40(0x821BE)
        and norm(0x821C2) == "ldi:20 #0x8C940, r12"
        and norm(0x821C6) == "call:d r12"
        and imm_at(0x821C8, "r4") == 0
        and norm(0x821CA) == "ldi:20 #0x8C940, r12"
        and norm(0x821CE) == "call:d r12"
        and imm_at(0x821D0, "r4") == 1
        and norm(0x821D2) == "leave"
    )
    rep.static["S1"] = {
        "8216E": norm(0x8216E), "82170": norm(0x82170), "82170_target": hex(branch_target(0x82170)),
        "82182": norm(0x82182), "82184_target": hex(branch_target(0x82184)),
        "821C2": norm(0x821C2), "821CE": norm(0x821CE), "821D0": norm(0x821D0),
    }
    rep.check("静态 S1：0x820DE 第三段等待 0x8216A 返回后，0x8216E btstl #1,r9 测 [0x3F0EA] bit1 并 bne→0x821C2；fallthrough 取 [0x3F7B5] bit3→[0x3F410]，0x82180 add #1,r9 后测 [0x3F0EB] bit2 再 bne→0x821C2；均 0 才 clr_flg(6)/sta_tsk(7,0x31)/wai_flg(6,0x100,mode2)；汇合后 0x821C2/0x821CE 两次 call:d 0x8C940（0x821C8 ldi #0、0x821D0 delay-slot ldi #1），0x821D2 leave", s1_ok, rep.static["S1"])

    s2_ok = (
        norm(0x8C942) == "cmp #0x0, r4"
        and norm(0x8C944) == "bne cc=3, *36"
        and branch_target(0x8C944) == 0x8C96A
        and imm_at(0x8C946, "r0") == 8
        and imm_at(0x8C948, "r12") == 0x3FF5F
        and norm(0x8C94C) == "stb r12, r0"
        and imm_at(0x8C94E, "r4") == 1
        and imm_at(0x8C950, "r5") == 0xFFFF7FFF
        and norm(0x8C956) == "ldi:8 #0xD1, r12"
        and is_int40(0x8C95A)
        and imm_at(0x8C95C, "r4") == 4
        and imm_at(0x8C95E, "r5") == 0x8803
        and norm(0x8C962) == "ldi:8 #0xE9, r12"
        and is_int40(0x8C966)
        and norm(0x8C968) == "bra cc=0, *20"
        and branch_target(0x8C968) == 0x8C97E
        and norm(0x8C96A) == "mov r14, r4"
        and norm(0x8C96C) == "add2 #-4, r4"
        and imm_at(0x8C96E, "r5") == 1
        and imm_at(0x8C970, "r6") == 0x8000
        and imm_at(0x8C974, "r7") == 2
        and norm(0x8C976) == "ldi:8 #0xD2, r12"
        and is_int40(0x8C97A)
        and norm(0x8C97E) == "leave"
        and norm(0x8C980) == "ret"
    )
    rep.static["S2"] = {
        "8C942": norm(0x8C942), "8C944_target": hex(branch_target(0x8C944)),
        "8C948": norm(0x8C948), "8C94C": norm(0x8C94C), "8C95C": norm(0x8C95C),
        "8C95E": norm(0x8C95E), "8C96A": norm(0x8C96A), "8C976": norm(0x8C976),
        "8C980": norm(0x8C980),
    }
    rep.check("静态 S2：0x8C940 cmp #0,r4 分流；r4==0 分支写 [0x3FF5F]=8、clr_flg(1,~0x8000)、sta_tsk(4,0x8803) 后 bra 0x8C97E；r4!=0 分支 mov/add2 后 wai_flg(1,0x8000,mode2) 并 leave/ret；即第一次调用启动 Task 4 mode3，第二次调用等待 flag1 0x8000", s2_ok, rep.static["S2"])

    s3_ok = (
        norm(0x8C486) == "stm1 {r13,r14,r15}"
        and norm(0x8C48C) == "mov r4, r8"
        and imm_at(0x8C48E, "r10") == 0x3FF5F
        and imm_at(0x8C494, "r0") == 0x3F
        and norm(0x8C496) == "and r0, r8"
        and norm(0x8C4A0) == "extuh r8"
        and norm(0x8C50C) == "cmp #0x0, r8"
        and norm(0x8C50E) == "beq cc=2, *42"
        and norm(0x8C510) == "ldub r10, r0"
        and norm(0x8C512) == "cmp #0x8, r0"
        and norm(0x8C514) == "beq cc=2, *22"
        and norm(0x8C516) == "ldi:20 #0x8E134, r12"
        and norm(0x8C51E) == "ldi:20 #0x8EB2C, r12"
        and norm(0x8C524) == "ldi:20 #0x96AA4, r12"
        and norm(0x8C52C) == "ldi:20 #0x8EB2C, r12"
        and norm(0x8C532) == "ldi:20 #0x8E134, r12"
        and norm(0x8C5EC) == "ldi:8 #0xE5, r12"
        and imm_at(0x8C5EE, "r4") == 4
        and imm_at(0x8C5F0, "r5") == 1
        and is_int40(0x8C5F4)
        and imm_at(0x8C5F6, "r5") == 0x8000
        and norm(0x8C5FA) == "ldi:8 #0xD0, r12"
        and imm_at(0x8C5FC, "r4") == 1
        and is_int40(0x8C600)
        and imm_at(0x8C602, "r0") == 0
        and norm(0x8C604) == "ldi:8 #0xEB, r12"
        and norm(0x8C606) == "stb r10, r0"
        and is_int40(0x8C60A)
    )
    rep.static["S3"] = {
        "8C486": norm(0x8C486), "8C48E": norm(0x8C48E), "8C494": norm(0x8C494),
        "8C496": norm(0x8C496), "8C510": norm(0x8C510), "8C512": norm(0x8C512),
        "8C514": norm(0x8C514), "8C52C": norm(0x8C52C), "8C5F6": norm(0x8C5F6),
        "8C5FA": norm(0x8C5FA), "8C5FC": norm(0x8C5FC), "8C600": "int #0x40", "8C604": norm(0x8C604),
        "8C606": norm(0x8C606), "8C60A": "int #0x40",
    }
    rep.check("静态 S3：Task 4 入口 0x8C486 取 stacd & 0x3F，0x8C510 读 [0x3FF5F]，==8 走 0x8C52C 先 0x8EB2C(/install) 再 0x8C532 调 0x8E134，!=8 反向；退出块 0x8C5EC..0x8C600 先 chg_pri(4,1) 再 set_flg(1,0x8000)，0x8C602..0x8C60A 清 [0x3FF5F]=0 并 ext_tsk", s3_ok, rep.static["S3"])

    s4_ok = (
        norm(0x813C2) == "mov r14, r4"
        and norm(0x813C4) == "add2 #-4, r4"
        and imm_at(0x813C6, "r5") == 1
        and norm(0x813C8) == "ldi:8 #0xD8, r12"
        and is_int40(0x813CC)
        and norm(0x813D0) == "ldi:8 #0xDA, r12"
        and is_int40(0x813D4)
        and imm_at(0x813D6, "r4") == 0
        and norm(0x813F2) == "ldi:8 #0xEB, r12"
        and is_int40(0x813F6)
    )
    rep.static["S4"] = {
        "813C2": norm(0x813C2), "813C4": norm(0x813C4), "813C8": norm(0x813C8),
        "813CC": "int #0x40", "813D0": norm(0x813D0), "813D4": "int #0x40",
        "813D6": norm(0x813D6), "813F2": norm(0x813F2), "813F6": "int #0x40",
    }
    rep.check("静态 S4：Task 1 在 0x813BC 间接调用 0x820DE 返回后，0x813C2..0x813CC 调服务 0xD8，随后 0x813D0..0x813D4 调服务 0xDA（slp_tsk）；只有该服务返回才会执行 0x813D6 并最终到 0x813F2/0x813F6 的 0xEB（ext_tsk）", s4_ok, rep.static["S4"])

    refs_820de = r259.ldi_refs(0x820DE)
    refs_8c940 = r259.ldi_refs(0x8C940)
    refs_880fe = r259.ldi_refs(0x880FE)
    calls_887a8 = r259.direct_calls(0x887A8)
    refs_887a8 = r259.ldi_refs(0x887A8)
    refs_888a2 = r259.ldi_refs(0x888A2)
    s5_ok = (
        refs_820de == ["0x813BC"]
        and refs_8c940 == ["0x821C2", "0x821CA"]
        and refs_880fe == ["0x896D4", "0x8B13E", "0x8B1AC"]
        and calls_887a8 == ["0x88192"]
        and refs_887a8 == []
        and refs_888a2 == []
        and not any(int(x, 16) in (0x880FE, 0x887A8, 0x888A2)
                    for x in r259.ldi_refs(0x820DE) + r259.direct_calls(0x820DE))
    )
    rep.static["S5"] = {
        "ldi_refs_820DE": refs_820de, "ldi_refs_8C940": refs_8c940,
        "ldi_refs_880FE": refs_880fe, "direct_calls_887A8": calls_887a8,
        "ldi_refs_887A8": refs_887a8, "ldi_refs_888A2": refs_888a2,
    }
    rep.check("静态 S5：可达性闭包——0x820DE 仅由 0x813BC 载入且不载入/直接调用 0x880FE/0x887A8/0x888A2；0x8C940 仅由 0x821C2/0x821CA 载入；0x880FE 仅由 Task 2 的 0x896D4 与 ASCII 处理器 0x8B13E/0x8B1AC 载入；0x887A8 仅由 0x88192 直接调用且无 ldi 引用，0x888A2 无 ldi 引用——因此 0x820DE 后段及 Task 4 mode3 重启链路结构上到不了 0x888A2/bit14", s5_ok, rep.static["S5"])

    # ---------- 纯函数 ----------
    mismatches = 0
    counts = {"short_bit1": 0, "short_bit2": 0, "via_task7": 0}
    for a in range(256):
        for b in range(256):
            got = post_wait_route(a, b)
            want = ref_post_wait_route(a, b)
            if got != want:
                mismatches += 1
            counts[got] += 1
    f_mis = sum(1 for x in range(256) if f7b5_bit3(x) != ref_f7b5_bit3(x))
    p1_ok = (
        mismatches == 0 and f_mis == 0
        and counts["short_bit1"] == 32768 and counts["short_bit2"] == 16384 and counts["via_task7"] == 16384
        and post_wait_route(0x82, 0x00) == "short_bit1"
        and post_wait_route(0x00, 0x04) == "short_bit2"
        and post_wait_route(0x80, 0x00) == "via_task7"
        and post_wait_route(0x82, 0x04) == "short_bit1"
    )
    rep.check("纯函数 P1：post_wait_route 对 flag0ea×flag0eb 256×256 全枚举与独立逐位参考 0 失配（short_bit1=32768/short_bit2=16384/via_task7=16384 均非空），f7b5_bit3 256 组 0 失配；反事实证明 [0x3F0EA] bit1 置位优先于 [0x3F0EB] bit2，清除 bit1 且 bit2=0 时改道 Task 7 等待", p1_ok, {"mismatch": mismatches, "f7b5_mismatch": f_mis, "counts": counts, "counterfactual": {"0x82/0x00": post_wait_route(0x82, 0x00), "0x80/0x00": post_wait_route(0x80, 0x00), "0x00/0x04": post_wait_route(0x00, 0x04), "0x82/0x04": post_wait_route(0x82, 0x04)}, "actual_flag0ea": hex(0x82)})

    c_mis = 0
    c_counts = {"launch_task4_mode3": 0, "wait_flag1_8000": 0}
    seq_ok = 0
    for r4 in range(256):
        got = c940_action(r4)
        want = ref_c940_action(r4)
        if got != want:
            c_mis += 1
        c_counts[got] += 1
        if c940_two_call_sequence(r4) == ref_c940_two_call_sequence(r4):
            seq_ok += 1
    p2_ok = (
        c_mis == 0 and seq_ok == 256
        and c_counts["launch_task4_mode3"] == 1 and c_counts["wait_flag1_8000"] == 255
        and c940_two_call_sequence(0) == ("launch_task4_mode3", "wait_flag1_8000")
        and c940_two_call_sequence(1) == ("wait_flag1_8000", "wait_flag1_8000")
    )
    rep.check("纯函数 P2：c940_action 对 r4 0..255 全枚举与独立参考 0 失配（launch 仅 r4==0 1 个，wait 255 个）；c940_two_call_sequence 256 组 0 失配；反事实证明初值 r4=0 时得到 (launch,wait)，初值改为 1 时退化为 (wait,wait)、不再启动 Task 4 mode3", p2_ok, {"mismatch": c_mis, "seq_mismatch": 256 - seq_ok, "counts": c_counts, "counterfactual": {"initial_0": c940_two_call_sequence(0), "initial_1": c940_two_call_sequence(1)}})

    t_mis = 0
    t_counts = {"zero_mode_branch_8c53a": 0, "install_then_e134": 0, "e134_then_install": 0}
    for mode in range(256):
        for v in range(256):
            got = task4_loop_order(mode, v)
            want = ref_task4_loop_order(mode, v)
            if got != want:
                t_mis += 1
            t_counts[got] += 1
    p3_ok = (
        t_mis == 0
        and t_counts["zero_mode_branch_8c53a"] == 256
        and t_counts["install_then_e134"] == 255
        and t_counts["e134_then_install"] == 65025
        and task4_loop_order(3, 8) == "install_then_e134"
        and task4_loop_order(3, 7) == "e134_then_install"
        and task4_loop_order(0, 8) == "zero_mode_branch_8c53a"
    )
    rep.check("纯函数 P3：task4_loop_order 对 mode×[0x3FF5F] 256×256 全枚举与独立参考 0 失配（zero_mode=256/install_then=255/e134_then=65025 均非空）；实际 mode=3 且 [0x3FF5F]==8 走 install_then_e134，反事实改为 7 走 e134_then_install、mode=0 走 zero_mode 分支", p3_ok, {"mismatch": t_mis, "counts": t_counts, "counterfactual": {"mode3_v8": task4_loop_order(3, 8), "mode3_v7": task4_loop_order(3, 7), "mode0_v8": task4_loop_order(0, 8)}})

    a_mis = 0
    a_counts = {"blocked_at_813d4": 0, "exit_813f6": 0}
    for can in (0, 1, 0xFFFFFFFF):
        for woke in (0, 1):
            got = task1_after_820de(can, woke)
            want = ref_task1_after_820de(can, woke)
            if got != want:
                a_mis += 1
            a_counts[got] += 1
    p4_ok = (
        a_mis == 0 and a_counts["blocked_at_813d4"] == 3 and a_counts["exit_813f6"] == 3
        and task1_after_820de(0, 0) == "blocked_at_813d4"
        and task1_after_820de(0, 1) == "exit_813f6"
    )
    rep.check("纯函数 P4：task1_after_820de 对 0xD8 返回值×slp 唤醒位 6 组与独立参考 0 失配（blocked/exit 各 3 非空）；实际 slp_woken=0 停在 0x813D4，反事实置 1 才继续到 0x813F6 ext_tsk", p4_ok, {"mismatch": a_mis, "counts": a_counts, "counterfactual": {"blocked": task1_after_820de(0, 0), "woken": task1_after_820de(0, 1)}})


# ---------------------------------------------------------------------------
# 动态取证：外部 UART1 socket 合法帧流
# ---------------------------------------------------------------------------

def make_early_script(pb, n=14, period=0.002, t_end=None, burst_frames=1):
    if t_end is None:
        t_end = SCRIPT_T_END
    frame = r259.make_valid_frame(n, pb)
    entries = [(0.0, frame * burst_frames)]
    t = period
    while t < t_end:
        entries.append((round(t, 5), frame))
        t += period
    total_bytes = sum(len(payload) for _, payload in entries)
    return entries, total_bytes


GROUPS = {
    "post_all8": ((0x8216A, 0x821C2, 0x8C942), (0x3F0EA, 2)),
    "task4_all8": ((0x8C94E, 0x8C96A, 0x8C486), (0x3FF5F, 1)),
    "bound_all8": ((0x888A2, 0x9EBE0, 0x89632), None),
    "neg_all0": ((0x8216A, 0x821C2, 0x8C942), None),
}


def build_jobs():
    jobs = []
    for group in GROUPS:
        for i in range(2):
            mode = "all0" if group == "neg_all0" else "all8"
            runtime_b = 15.0 if group in ("bound_all8", "neg_all0") else 22.0
            jobs.append({"label": "%s_r%d" % (group, i), "group": group, "mode": mode,
                         "runtime_b": runtime_b})
    return jobs


def run_bridge_case(spec):
    label = spec["label"]
    group = spec["group"]
    mode = spec["mode"]
    runtime_b = spec.get("runtime_b", RUNTIME_B)
    pcs, stw = GROUPS[group]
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
        "D300_A_EXTINT_DRV_HALF_US": "1000", "D300_A_EXTINT_INT": "0x04",
        "D300_A_EXTINT_HS": "1", "D300_A_UART_RIE_RX": "1",
        "D300_A_UART3_TX_IRQ": "0", "D300_A_TICK2": "0", "D300_TIMER2_MAX": "0",
        "D300_A_FRT_BE_LATCH": "1",
    })
    if mode == "all8":
        script, script_total_bytes = make_early_script(0x08)
    elif mode == "all0":
        script, script_total_bytes = make_early_script(0x00)
    else:
        raise ValueError("unknown mode " + mode)

    ag = r255._clean_globals(pcs)
    if stw:
        ag += ["-global", "fr-cpu.stw-addr=0x%X" % stw[0], "-global", "fr-cpu.stw-len=%d" % stw[1],
               "-global", "fr-cpu.stw-max=400000"]
    br = r259.r253.SpiDuplexBridge(
        QEMU, FWA, FWB, runtime_b=runtime_b,
        reg_pc="0x%X" % pcs[0], a_globals=ag, watch_a=wa, watch_b=wb,
        a_uart1_custom_script=script,
        a_uart1_late_pairs=0, a_uart1_late_start_s=40.0, a_uart1_late_period_s=2.0,
        a_uart1_late_burst=1,
        a_uart1_preload_pause=True,
    )
    r = br.run(label=label)
    la = Path(r["a_log"]).read_text(encoding="utf-8", errors="replace").splitlines()
    per_a = {p: [] for p in pcs}
    for line in la:
        m = r243.p124.REG_RE.search(line)
        if m and int(m.group(1), 16) in per_a:
            kv = {int(k): int(v, 16) for k, v in r243.p124.REG_KV.findall(m.group(3))}
            per_a[int(m.group(1), 16)].append((int(m.group(5)), kv))
    amax = max([int(m.group(1)) for line in la for m in
                [re.search(r"受理中断 vec=0x2[bB].*?steps=(\d+)", line)] if m] or [1])
    out = {
        "label": label, "group": group, "mode": mode, "runtime_b": runtime_b,
        "phase": r.get("phase"), "error": r.get("error"),
        "b_count": r.get("b_count"), "amax": amax,
        "rx80": sum(1 for line in la if "FR-A-UART[0x00080]: rx 0x" in line),
        "script_total_bytes": script_total_bytes,
        "counts": {hex(k): len(v) for k, v in per_a.items()},
        "first_steps": {hex(k): (v[0][0] if v else None) for k, v in per_a.items()},
        "last_steps": {hex(k): (v[-1][0] if v else None) for k, v in per_a.items()},
        "first_ratios": {hex(k): (round(v[0][0] / amax, 5) if v else None) for k, v in per_a.items()},
        "last_ratios": {hex(k): (round(v[-1][0] / amax, 5) if v else None) for k, v in per_a.items()},
        "r4_head": {hex(k): [kv.get(4) for _s, kv in v[:8]] for k, v in per_a.items()},
        "r4_last": {hex(k): (v[-1][1].get(4) if v else None) for k, v in per_a.items()},
    }
    if stw:
        _, dedup_stw = r255.dedup_stw_events(la)
        addr = stw[0]
        events = []
        vals = set()
        for s, pc, a, sz, _old, new in sorted(dedup_stw, key=lambda x: x[0]):
            if a <= addr < a + sz:
                shift = 8 * (a + sz - 1 - addr)
                b = (new >> shift) & 0xFF
                vals.add(b)
                events.append([s, "0x%X" % pc, b])
        out["stw_addr"] = "0x%X" % addr
        out["stw_vals"] = sorted(vals)
        out["stw_events"] = events
    return label, out


def dynamic_data():
    runs = {}
    # 串行运行以避免多个 QEMU 进程抢占 CPU 使外部 socket 线程错过早期一次性门窗口
    for spec in build_jobs():
        label, out = run_bridge_case(spec)
        runs[label] = out
        print("  run", label, "b=", out["b_count"], "rx80=", out["rx80"],
              "cnts=", out["counts"], flush=True)
    return {"runs": runs}


def evaluate_dynamic(data):
    runs = data["runs"]
    rep.dynamic["runs"] = runs

    def grp(name):
        return {k: v for k, v in runs.items() if k.startswith(name + "_r")}

    cnt = lambda r, pc: r.get("counts", {}).get(pc, 0)
    first = lambda r, pc: r.get("first_steps", {}).get(pc)
    last = lambda r, pc: r.get("last_steps", {}).get(pc)

    post = grp("post_all8")
    d1_ok = len(post) == 2 and all(
        cnt(r, "0x8216a") == 1 and cnt(r, "0x821c2") == 1 and cnt(r, "0x8c942") == 2
        and first(r, "0x8216a") is not None and first(r, "0x821c2") is not None
        and first(r, "0x8c942") is not None
        and first(r, "0x8216a") < first(r, "0x821c2") <= first(r, "0x8c942")
        and r.get("r4_head", {}).get("0x8c942", [None, None])[:2] == [0, 1]
        and any((v & 0x02) for v in r.get("stw_vals", []))
        for r in post.values()
    )
    rep.check("动态 D1：post_all8 2 组（外部 UART1 首帧 14B 全 0x08+末 0x98 合法校验帧经 preload pause 于 CPU 放行前送达，后续每 2 ms 一帧流）每组 0x8216A→0x821C2 各 1 次且步数递增，0x8C942 两次调用的 r4 依次为 0/1，且 stw [0x3F0EA] 观测到 bit1 置位（0x82/0x92/0xB2 等）；证明第三段等待返回后由 [0x3F0EA] bit1 直接短路到 0x821C2，再按 r4=0 启动/按 r4=1 等待各调一次 0x8C940", d1_ok, {k: {"c": r["counts"], "first": r["first_steps"], "r4_head": r["r4_head"], "stw": r.get("stw_vals")} for k, r in post.items()})

    task4 = grp("task4_all8")

    def event8_step(r):
        for ev in r.get("stw_events", []):
            if ev[2] == 8 and ev[1] == "0x8C94C":
                return ev[0]
        return None

    def clear_after_8_ok(r):
        s8 = event8_step(r)
        if s8 is None:
            return False
        return all(ev[1] == "0x8C606" for ev in r.get("stw_events", [])
                   if ev[2] == 0 and ev[0] > s8)

    d2_ok = len(task4) == 2 and all(
        cnt(r, "0x8c94e") == 1 and cnt(r, "0x8c96a") == 1 and cnt(r, "0x8c486") >= 1
        and r.get("r4_last", {}).get("0x8c486") == 0x8803
        and first(r, "0x8c94e") is not None and first(r, "0x8c96a") is not None
        and last(r, "0x8c486") is not None
        and first(r, "0x8c94e") < first(r, "0x8c96a") <= last(r, "0x8c486")
        and event8_step(r) is not None and clear_after_8_ok(r)
        for r in task4.values()
    )
    rep.check("动态 D2：task4_all8 2 组每组 0x8C94E（launch 分支 r4=0）与 0x8C96A（wait 分支 r4=1）各 1 次，随后 Task 4 入口 0x8C486 的末次命中 r4=0x8803（mode3）；stw [0x3FF5F] 每组均观测到 0x8C94C 写入 8，且 8 之后若观测到清 0，写者恒为 0x8C606；证明 0x8C940(0) 真实以 stacd=0x8803 启动 Task 4 mode3，0x8C940(1) 等待 flag1 0x8000，Task 4 进入 mode3 执行（Task 4 mode3 退出与 Task 1 回到 0x813D4 slp_tsk 的观测依赖 Task 5 对 UART1 RX 槽 [0x3F074] 的竞争，作为探索现象与 R262 方向记录，不纳入本轮确定性判定）", d2_ok, {k: {"c": r["counts"], "first": r["first_steps"], "last": r["last_steps"], "r4_last": r["r4_last"], "event8_step": event8_step(r), "clear_after_8_ok": clear_after_8_ok(r), "stw_events": r.get("stw_events")} for k, r in task4.items()})

    bound = grp("bound_all8")
    d3_ok = len(bound) == 2 and all(
        cnt(r, "0x888a2") == 0 and cnt(r, "0x9ebe0") == 0 and cnt(r, "0x89632") == 0
        for r in bound.values()
    )
    rep.check("动态 D3：诚实边界——bound_all8 2 组中独立 bit14 生产者 0x888A2、cmd 0x0E 处理 0x9EBE0 与 Task 2 入口 0x89632 命中仍严格全 0；即使 Task 1 已完成 0x820DE 后段并由 0x8C940(0) 重启 Task 4 mode3，也未自动进入 0x888A2/bit14 或命令会话环，P1 仍 OPEN", d3_ok, {k: {"c": r["counts"], "b": r["b_count"]} for k, r in bound.items()})

    neg = grp("neg_all0")
    d4_ok = len(neg) == 2 and all(
        cnt(r, "0x8216a") == 0 and cnt(r, "0x821c2") == 0 and cnt(r, "0x8c942") == 0
        and r.get("rx80", 0) > 0 and r.get("rx80", 0) <= r.get("script_total_bytes", 0)
        and r.get("b_count", 0) > 100 and r.get("error") is None
        for r in neg.values()
    ) and len(post) == 2 and all(cnt(r, "0x821c2") == 1 and cnt(r, "0x8c942") == 2 for r in post.values())
    rep.check("动态 D4：单变量负对照 neg_all0 2 组（与 post_all8 同样的 preload 首帧/2 ms 帧周期/14B 帧长/加和恒合法，仅载荷 0x08 改为 0x00 使 bit3 全 0）中 0x8216A/0x821C2/0x8C942 严格全 0，而 rx80>0 且 b_count>100；与 post_all8 全正对照，证明推进由外部帧 bit3 内容因果驱动而非流量/时序偶然", d4_ok, {k: {"c": r["counts"], "rx80": r["rx80"], "cap": r["script_total_bytes"], "b": r["b_count"]} for k, r in neg.items()})

    d5_ok = len(runs) == 8 and all(
        r.get("phase") == "spi" and r.get("error") is None
        and r.get("b_count", 0) > 100
        and 0 < r.get("rx80", 0) <= r.get("script_total_bytes", 0)
        for r in runs.values()
    )
    rep.check("动态 D5：全部 8 组外部 UART1 帧脚本运行（post/task4/bound all8 与 neg_all0）均满足 phase=spi、error=null、b_count>100，且 QEMU UART1 实收字节 rx80 严格满足 0 < rx80 <= 脚本实际发送总字节数（按每个 payload 真实长度求和），证明外部字节物理守恒、无 RAM/内部假字节注入", d5_ok, {k: {"rx80": r["rx80"], "cap": r["script_total_bytes"], "b": r["b_count"]} for k, r in runs.items()})

    def all_required(group_name, pcs):
        g = grp(group_name)
        return len(g) == 2 and all(all(cnt(r, p) >= 1 for p in pcs) for r in g.values())

    d6_ok = (
        all_required("post_all8", ("0x8216a", "0x821c2", "0x8c942"))
        and all_required("task4_all8", ("0x8c94e", "0x8c96a", "0x8c486"))
    )
    rep.check("动态 D6：两个正例组（post/task4 all8）各 2 个重复共 4 组运行全部 2/2 命中本组要求 PC，证明 preload pause 首帧 + 2 ms 帧周期方案在串行 22s 运行下对 0x820DE 后段短路、0x8C940 两次调用与 Task 4 mode3 启动具有可重复性", d6_ok, {k: {kk: v["counts"] for kk, v in grp(k).items()} for k in ("post_all8", "task4_all8")})


def main():
    for p in (QEMU, FWA, FWB):
        if not os.path.exists(p):
            print("MISSING %s" % p, file=sys.stderr)
            return 2
    static_checks()
    data = dynamic_data()
    evaluate_dynamic(data)
    ROUND_DIR.mkdir(parents=True, exist_ok=True)
    n_pass = sum(1 for c in rep.checks if c["ok"])
    n_fail = len(rep.checks) - n_pass
    out = {
        "round": 261,
        "probe": os.path.basename(__file__),
        "pass": n_pass, "fail": n_fail, "total": len(rep.checks),
        "checks": rep.checks,
        "static": rep.static,
        "dynamic": rep.dynamic,
    }
    JSON_OUT.write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    print("SUMMARY %d/%d PASS, %d FAIL" % (n_pass, len(rep.checks), n_fail), flush=True)
    return 0 if n_fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
