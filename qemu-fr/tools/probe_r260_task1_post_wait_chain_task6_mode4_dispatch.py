#!/usr/bin/env python3
"""Round 260：Task 1 越过 sta_tsk(6,3) 后的第二等待链与 sta_tsk(6,4) 推进取证。

纯只读固件探针（未改任何 C/H 模型文件、未新增设备环境变量、未写客户机 RAM/flag/槽值）。
在 R259 外部 UART1 socket 合法校验帧（14B 全 0x08 + 0x98，逐窗加和为 0）基础上，
把首帧提前到 socket accept 时刻成批送出并保持周期流，使 Task 1 一次性 bit3 门稳定打开；
仅通过外部 UART1 字节激励取证，不伪造上游事件。推进仍依赖 LATCH=1、R256 默认关
HS/RIE_RX 模型、EXTINT_DRV INT3 与外部 UART1 帧脚本，P1 仍 OPEN。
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

ROUND_DIR = REPO / "results/analysis/artifacts/r260_task1_post_wait_chain_task6_mode4_dispatch"
JSON_OUT = ROUND_DIR / "r260_task1_post_wait_chain_task6_mode4_dispatch.json"

_INSNS = r259._INSNS
_BODY = r259._BODY


class _Rep:
    def __init__(self):
        self.checks = []
        self.static = {}
        self.dynamic = {}

    def check(self, name, ok, detail):
        self.checks.append({"name": name, "ok": bool(ok), "detail": detail})
        print(f"[{'PASS' if ok else 'FAIL'}] {name}", flush=True)


rep = _Rep()


def code_at(pc):
    return r259.code_only(_BODY.get(pc, ""))


def has_comment(pc, target):
    body = _BODY.get(pc, "")
    m = re.search(r"->\s*0x([0-9A-Fa-f]+)", body)
    return bool(m) and int(m.group(1), 16) == target


def imm_at(pc, reg):
    c = code_at(pc)
    m = re.search(r"ldi(?::\d+)?\s+#0x([0-9A-Fa-f]+),\s*%s$" % reg, c)
    return int(m.group(1), 16) if m else None


def is_int40(pc):
    c = re.sub(r"\s+", " ", code_at(pc))
    return c.startswith("int ") and "#0x40" in c


# ---------------------------------------------------------------------------
# 纯函数模型：µITRON OR 等待、Task 1 分支与后段链模拟
# ---------------------------------------------------------------------------

def wait_flg_or_returns(flag_word, pattern):
    """D300 RealOS mode=2（OR 等待）：flag_word 与 pattern 有任意公共位即返回。"""
    return (flag_word & pattern) != 0


def ref_wait_flg_or_returns(flag_word, pattern):
    """独立参考：按位枚举检查是否存在同一位同时置位。"""
    for bit in range(32):
        if ((flag_word >> bit) & 1) and ((pattern >> bit) & 1):
            return True
    return False


def task1_post_81b2a(r8):
    """模拟 0x8138A..0x813BC：以 r8 返回值决定循环/分支/调 0x820DE。"""
    if r8 == 2:
        return "loop_81388"
    if r8 == 1:
        return "branch_81398"
    return "call_820DE"


def ref_task1_post_81b2a(r8):
    """独立参考：直接按反汇编比较式转写。"""
    return "loop_81388" if r8 == 2 else ("branch_81398" if r8 == 1 else "call_820DE")


def simulate_task1_post_chain(flags4, flags9, b2a_r8):
    """组合等待门与 Task 1 分派：返回链上可观察到的终态。"""
    if not wait_flg_or_returns(flags4, 0x2000):
        return "block_at_first_wait"
    if not wait_flg_or_returns(flags9, 0x001B):
        return "block_at_second_wait"
    if task1_post_81b2a(b2a_r8) == "call_820DE":
        return "call_820DE"
    if task1_post_81b2a(b2a_r8) == "branch_81398":
        return "branch_81398"
    return "loop_81388"


def ref_simulate_task1_post_chain(flags4, flags9, b2a_r8):
    """独立参考：显式真值表展开。"""
    w1 = bool(flags4 & 0x2000)
    w2 = bool(flags9 & 0x001B)
    if not w1:
        return "block_at_first_wait"
    if not w2:
        return "block_at_second_wait"
    return ref_task1_post_81b2a(b2a_r8)


# ---------------------------------------------------------------------------
# 静态检查 S1–S5
# ---------------------------------------------------------------------------

def static_checks():
    # S1：0x81BF4 两次 wai_flg 调用点与返回后 0x81CA4 置 [0x3F0EC] bit7
    s1_detail = {
        "sta6_3_args": [imm_at(0x81C76, "r4"), imm_at(0x81C78, "r5"), imm_at(0x81C74, "r12")],
        "wait1_args": [imm_at(0x81C88, "r5"), imm_at(0x81C80, "r6"), imm_at(0x81C8A, "r7"), imm_at(0x81C84, "r12")],
        "wait2_args": [imm_at(0x81C94, "r5"), imm_at(0x81C96, "r6"), imm_at(0x81C98, "r7"), imm_at(0x81C90, "r12")],
        "wait2_return": code_at(0x81C9E),
        "set_bit7": code_at(0x81CA4),
        "call_81bde": has_comment(0x81CA8, 0x81BDE),
        "calls": [imm_at(0x81CAC, "r12"), imm_at(0x81CB2, "r12")],
        "stack_ret": code_at(0x81CB8),
        "branch_a": has_comment(0x81CC2, 0x81D28),
        "branch_b": has_comment(0x81CD0, 0x81D28),
    }
    s1_ok = (
        is_int40(0x81C7C) and s1_detail["sta6_3_args"] == [6, 3, 0xE9]
        and is_int40(0x81C8E) and s1_detail["wait1_args"] == [4, 0x2000, 2, 0xD2]
        and is_int40(0x81C9C) and s1_detail["wait2_args"] == [9, 0x1B, 2, 0xD2]
        and code_at(0x81C9E).startswith("ldi") and "0x3F0EC" in code_at(0x81C9E)
        and "borh" in s1_detail["set_bit7"] and "#0x8" in s1_detail["set_bit7"]
        and s1_detail["call_81bde"] and s1_detail["calls"] == [0x8C658, 0x8C8F4]
        and s1_detail["stack_ret"].startswith("ld") and "#-8" in s1_detail["stack_ret"]
        and s1_detail["branch_a"] and s1_detail["branch_b"]
    )
    rep.check("静态 S1：0x81BF4 在 sta_tsk(6,3) 后依次发起两次 wai_flg（0x81C8E 参数 r5=4/r6=0x2000/r7=2/r12=0xD2，0x81C9C 参数 r5=9/r6=0x1B/r7=2/r12=0xD2），第二次返回点 0x81C9E 后经 0x81CA4 对 [0x3F0EC] 置 bit7(0x80)，并调 0x81BDE/0x8C658/0x8C8F4、读栈返回到 0x81D28 分支", s1_ok, s1_detail)
    rep.static["s1"] = s1_detail

    # S2：返回分支后段 0x81D14/0x81D1E 调 0x81D62/0x81DD6 并汇合到 0x81D28
    s2_detail = {
        "call_81d62": has_comment(0x81D14, 0x81D62),
        "call_81dd6": has_comment(0x81D1E, 0x81DD6),
        "epilogue": [code_at(pc) for pc in (0x81D28, 0x81D2A, 0x81D2C, 0x81D2E)],
        "d62_entry": code_at(0x81D62),
        "dd6_entry": code_at(0x81DD6),
    }
    s2_ok = (
        s2_detail["call_81d62"] and s2_detail["call_81dd6"]
        and s2_detail["epilogue"][0].startswith("leave")
        and s2_detail["epilogue"][1].startswith("ld")
        and s2_detail["epilogue"][2].startswith("ldm1")
        and s2_detail["epilogue"][3].startswith("ret")
        and s2_detail["d62_entry"].startswith("st") and s2_detail["dd6_entry"].startswith("ldi")
    )
    rep.check("静态 S2：0x81CB8 分支深路径 0x81D14 调用 0x81D62、0x81D1E 调用 0x81DD6，并汇合到 0x81D28 的 leave/ld dr1/ldm1/ret 返回序列（确认后段返回值经两条子函数处理而非直接退出）", s2_ok, s2_detail)
    rep.static["s2"] = s2_detail

    # S3：Task 1 循环与 0x813BC 调用 0x820DE
    s3_detail = {
        "call_b2a": has_comment(0x81388, 0x81B2A),
        "ret_cmp2": code_at(0x8138C), "beq_loop": has_comment(0x8138E, 0x81388),
        "ret_cmp1": code_at(0x81394), "bne_813bc": has_comment(0x81396, 0x813BC),
        "ldi_820de": code_at(0x813BC), "call_r12": code_at(0x813C0),
    }
    s3_ok = (
        s3_detail["call_b2a"]
        and re.sub(r"\s+", " ", code_at(0x8138A)) == "mov r4, r8"
        and re.sub(r"\s+", " ", s3_detail["ret_cmp2"]) == "cmp #0x2, r8" and s3_detail["beq_loop"]
        and re.sub(r"\s+", " ", s3_detail["ret_cmp1"]) == "cmp #0x1, r8" and s3_detail["bne_813bc"]
        and "0x820DE" in s3_detail["ldi_820de"]
        and re.sub(r"\s+", " ", s3_detail["call_r12"]) == "call r12"
    )
    rep.check("静态 S3：Task 1 在 0x81388 调用 0x81B2A，返回后以 r8 比较 2 循环回 0x81388、比较 1 分支到 0x81398，否则经 0x81396 跳到 0x813BC 调用 0x820DE（本轮实测走该路径）", s3_ok, s3_detail)
    rep.static["s3"] = s3_detail

    # S4：0x820DE 的 sta_tsk(6,4) 与三段等待；Task 6 mode3/mode4 的 set_flg(4,0x2000)
    s4_detail = {
        "sta6_4_args": [imm_at(0x82114, "r4"), imm_at(0x82116, "r5"), imm_at(0x82118, "r12")],
        "wait_a": [imm_at(0x82124, "r5"), imm_at(0x82126, "r6"), imm_at(0x8212A, "r7"), imm_at(0x8212C, "r12")],
        "wait_b": [imm_at(0x82136, "r5"), imm_at(0x82138, "r6"), imm_at(0x8213A, "r7"), imm_at(0x8213C, "r12")],
        "wait_c": [imm_at(0x8215E, "r5"), imm_at(0x82160, "r6"), imm_at(0x82164, "r7"), imm_at(0x82166, "r12")],
        "t6_mode3_args": [imm_at(0xA6AF2, "r4"), imm_at(0xA6AF4, "r5"), imm_at(0xA6AF8, "r12")],
        "t6_mode4_args": [imm_at(0xA6BB4, "r4"), imm_at(0xA6BB6, "r5"), imm_at(0xA6BBA, "r12")],
    }
    s4_ok = (
        is_int40(0x8211C) and s4_detail["sta6_4_args"] == [6, 4, 0xE9]
        and is_int40(0x82130) and s4_detail["wait_a"] == [4, 0x2000, 2, 0xD2]
        and is_int40(0x82140) and s4_detail["wait_b"] == [9, 0x80, 2, 0xD2]
        and is_int40(0x8216A) and s4_detail["wait_c"] == [3, 0x2000, 2, 0xD2]
        and is_int40(0xA6AFC) and s4_detail["t6_mode3_args"] == [4, 0x2000, 0xD0]
        and is_int40(0xA6BBE) and s4_detail["t6_mode4_args"] == [4, 0x2000, 0xD0]
    )
    rep.check("静态 S4：0x820DE 于 0x8211C 执行 sta_tsk(6,4)，随后三段等待 0x82130(flag4,0x2000,mode2)/0x82140(flag9,0x80,mode2)/0x8216A(flag3,0x2000,mode2)；Task 6 mode3 与 mode4 分别于 0xA6AFC/0xA6BBE 以 set_flg(4,0x2000) 应答（r12=0xD0）", s4_ok, s4_detail)
    rep.static["s4"] = s4_detail

    # S5：独立 bit14 生产者 0x888A2 仍不在 Task1 直接路径上
    s5_detail = {
        "ldi_3f8c7": code_at(0x8889E), "borh_bit14": code_at(0x888A2),
        "upstream_callers_887a8": r259.direct_calls(0x887A8),
        "task1_calls_820de": r259.direct_calls(0x820DE),
    }
    s5_ok = (
        "0x3F8C7" in s5_detail["ldi_3f8c7"] and "borh" in s5_detail["borh_bit14"]
        and "#0x4" in s5_detail["borh_bit14"]
        and s5_detail["upstream_callers_887a8"] == ["0x88192"]
        and "0x813C0" not in s5_detail["task1_calls_820de"]
    )
    rep.check("静态 S5：位图 bit14 的独立生产者 0x888A2（0x8889E 装 0x3F8C7、0x888A2 borh #0x4）上游 0x887A8 仅由 0x88192 调用，不在 Task 1 本轮 0x820DE 路径上（边界锚点）", s5_ok, s5_detail)
    rep.static["s5"] = s5_detail

    # P1：OR 等待纯函数穷举与显式正反例
    mismatch = 0
    true_n = false_n = 0
    for pat in (0x2000, 0x001B, 0x0080, 0x0000):
        for word in range(256):
            got = wait_flg_or_returns(word, pat)
            exp = ref_wait_flg_or_returns(word, pat)
            if got != exp:
                mismatch += 1
            if got:
                true_n += 1
            else:
                false_n += 1
    explicit = [
        (0x2000, 0x2000, True), (0x0000, 0x2000, False), (0x1000, 0x2000, False),
        (0x001B, 0x001B, True), (0x0004, 0x001B, False), (0x0008, 0x001B, True),
        (0x0080, 0x0080, True), (0x2000, 0x0000, False),
    ]
    explicit_ok = all(wait_flg_or_returns(w, p) == e for w, p, e in explicit)
    rep.static["p1"] = {"mismatches": mismatch, "true_n": true_n, "false_n": false_n, "explicit_ok": explicit_ok}
    rep.check("纯函数 P1：mode=2 OR-wait 判定 wait_flg_or_returns(flag_word,pattern) 对 4 种 pattern×0..255 共 1024 组与独立逐位枚举参考 0 失配，正例/反例均非空，且 0x2000/0x001B 边界样例全部正确", mismatch == 0 and true_n > 0 and false_n > 0 and explicit_ok, rep.static["p1"])

    # P2：Task 1 返回分派纯函数全字节域
    p2_bad = 0
    p2_classes = {}
    for r8 in range(256):
        got = task1_post_81b2a(r8)
        if got != ref_task1_post_81b2a(r8):
            p2_bad += 1
        p2_classes[got] = p2_classes.get(got, 0) + 1
    p2_ok = (p2_bad == 0 and set(p2_classes) == {"loop_81388", "branch_81398", "call_820DE"}
             and p2_classes["loop_81388"] == 1 and p2_classes["branch_81398"] == 1)
    rep.static["p2"] = {"mismatches": p2_bad, "classes": p2_classes}
    rep.check("纯函数 P2：task1_post_81b2a(r8) 在 0..255 全域与独立参考 0 失配，三类结果均非空（r8=2 循环回 0x81388、r8=1 分支 0x81398、其余 254 个值走 0x813BC 调 0x820DE）", p2_ok, rep.static["p2"])

    # P3：组合链模拟与反事实（只改一个条件即改变终态）
    scenarios = [
        (0x2000, 0x001B, 0, "call_820DE"),
        (0x2000, 0x0000, 0, "block_at_second_wait"),
        (0x0000, 0x001B, 0, "block_at_first_wait"),
        (0x1000, 0x001B, 0, "block_at_first_wait"),
        (0x2000, 0x1B10, 0, "call_820DE"),
        (0x2000, 0x1B1B, 1, "branch_81398"),
        (0x2000, 0x1B1B, 2, "loop_81388"),
        (0x2000, 0x1B1B, 7, "call_820DE"),
    ]
    p3_bad = []
    for f4, f9, r8, exp in scenarios:
        got = simulate_task1_post_chain(f4, f9, r8)
        ref = ref_simulate_task1_post_chain(f4, f9, r8)
        if got != exp or ref != exp:
            p3_bad.append([hex(f4), hex(f9), r8, got, ref, exp])
    # exhaustive small-domain cross-check
    p3_mismatch = 0
    for f4 in (0x0000, 0x1000, 0x2000):
        for f9 in (0x0000, 0x0004, 0x0008, 0x001B):
            for r8 in (0, 1, 2, 7):
                if simulate_task1_post_chain(f4, f9, r8) != ref_simulate_task1_post_chain(f4, f9, r8):
                    p3_mismatch += 1
    rep.static["p3"] = {"scenarios": len(scenarios), "bad": p3_bad, "domain_mismatch": p3_mismatch}
    rep.check("纯函数 P3：simulate_task1_post_chain 与独立真值表参考在 8 个显式正反场景与 3×4×4=48 组小域穷举上 0 失配；flags4=0 或 flags9 无 0x1B 交集或 r8=1/2 均使链在到达 0x820DE 之前改道，证明场景断言非恒真", not p3_bad and p3_mismatch == 0 and all(s[3] != "call_820DE" for s in scenarios[1:4]), rep.static["p3"])


# ---------------------------------------------------------------------------
# 动态运行
# ---------------------------------------------------------------------------

RUNTIME_B = 15.0
SCRIPT_T_END = 12.0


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
    "post_all8": ((0x81C7C, 0x81C90, 0x81C9E), (0x3F0EC, 1)),
    "deep_all8": ((0x81D62, 0x81DD6, 0x81D28), None),
    "t1loop_all8": ((0x8138A, 0x813BC, 0x8211C), None),
    "t6both_all8": ((0xA6AFC, 0xA6BBE, 0x8216A), None),
    "bound_all8": ((0x888A2, 0x9EBE0, 0x89632), None),
    "neg_all0": ((0x81C7C, 0x81C90, 0x81C9E), None),
}


def build_jobs():
    jobs = []
    for group in GROUPS:
        for i in range(2):
            mode = "all0" if group == "neg_all0" else "all8"
            jobs.append({"label": "%s_r%d" % (group, i), "group": group, "mode": mode})
    return jobs


def run_bridge_case(spec):
    label = spec["label"]
    group = spec["group"]
    mode = spec["mode"]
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
        QEMU, FWA, FWB, runtime_b=RUNTIME_B,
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
        "label": label, "group": group, "mode": mode,
        "phase": r.get("phase"), "error": r.get("error"),
        "b_count": r.get("b_count"), "amax": amax,
        "rx80": sum(1 for line in la if "FR-A-UART[0x00080]: rx 0x" in line),
        "script_total_bytes": script_total_bytes,
        "counts": {hex(k): len(v) for k, v in per_a.items()},
        "first_steps": {hex(k): (v[0][0] if v else None) for k, v in per_a.items()},
        "last_ratios": {hex(k): (round(v[-1][0] / amax, 5) if v else None) for k, v in per_a.items()},
    }
    if stw:
        _, dedup_stw = r255.dedup_stw_events(la)
        addr = stw[0]
        vals = set()
        for _s, _p, a, sz, _old, new in sorted(dedup_stw, key=lambda x: x[0]):
            if a <= addr < a + sz:
                shift = 8 * (a + sz - 1 - addr)
                vals.add((new >> shift) & 0xFF)
        out["stw_vals"] = sorted(vals)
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

    post = grp("post_all8")
    d1_ok = len(post) == 2 and all(
        cnt(r, "0x81c7c") == 1 and cnt(r, "0x81c90") == 1 and cnt(r, "0x81c9e") == 1
        and first(r, "0x81c7c") is not None and first(r, "0x81c90") is not None
        and first(r, "0x81c9e") is not None
        and first(r, "0x81c7c") < first(r, "0x81c90") < first(r, "0x81c9e")
        and 0x80 in r.get("stw_vals", [])
        for r in post.values()
    )
    rep.check("动态 D1：post_all8 2 组（外部 UART1 socket 首帧 14B 全 0x08+末 0x98 合法校验帧经 preload pause 于 CPU 放行前送达，后续每 2 ms 一帧流）每组 0x81C7C→0x81C90→0x81C9E 各命中恰好 1 次且步数严格递增，同时 stw [0x3F0EC] 观测到 0x80（bit7=1），证明 Task 1 越过 sta_tsk(6,3) 后的两次等待均返回并写 [0x3F0EC] bit7", d1_ok, {k: {"c": r["counts"], "first": r["first_steps"], "stw": r.get("stw_vals")} for k, r in post.items()})

    deep = grp("deep_all8")
    d2_ok = len(deep) == 2 and all(
        cnt(r, "0x81d62") == 1 and cnt(r, "0x81dd6") == 1 and cnt(r, "0x81d28") == 1
        and first(r, "0x81d62") is not None and first(r, "0x81dd6") is not None
        and first(r, "0x81d28") is not None
        and first(r, "0x81d62") <= first(r, "0x81d28")
        and first(r, "0x81dd6") <= first(r, "0x81d28")
        for r in deep.values()
    )
    rep.check("动态 D2：deep_all8 2 组每组在 0x81D28 返回前均执行 0x81D62（1 次）与 0x81DD6（1 次）并最终命中 0x81D28（1 次），证明 0x81CB8 之后的深路径真实运行且返回，不是首条分支短路", d2_ok, {k: {"c": r["counts"], "first": r["first_steps"]} for k, r in deep.items()})

    t1 = grp("t1loop_all8")
    d3_ok = len(t1) == 2 and all(
        cnt(r, "0x8138a") == 1 and cnt(r, "0x813bc") == 1 and cnt(r, "0x8211c") == 1
        and first(r, "0x8138a") is not None and first(r, "0x813bc") is not None
        and first(r, "0x8211c") is not None
        and first(r, "0x8138a") <= first(r, "0x813bc") <= first(r, "0x8211c")
        for r in t1.values()
    )
    rep.check("动态 D3：t1loop_all8 2 组每组 0x8138A（0x81B2A 返回）→0x813BC（调 0x820DE）→0x8211C（sta_tsk(6,4)）各恰好 1 次且步数有序，证明 Task 1 返回后沿 r8≠1 路径进入 0x820DE 并发出 Task 6 mode 4 启动", d3_ok, {k: {"c": r["counts"], "first": r["first_steps"]} for k, r in t1.items()})

    t6 = grp("t6both_all8")
    d4_ok = len(t6) == 2 and all(
        cnt(r, "0xa6afc") == 1 and cnt(r, "0xa6bbe") == 1 and cnt(r, "0x8216a") == 1
        and first(r, "0xa6afc") is not None and first(r, "0xa6bbe") is not None
        and first(r, "0x8216a") is not None
        for r in t6.values()
    )
    rep.check("动态 D4：t6both_all8 2 组每组 0xA6AFC（Task 6 mode3 set_flg(4,0x2000)）与 0xA6BBE（Task 6 mode4 set_flg(4,0x2000)）及 0x8216A（0x820DE 第三段等待返回）各恰好 1 次，证明两次等待返回均对应真实 Task 6 mode3/mode4 应答而非超时，且 0x820DE 后续等待链继续推进", d4_ok, {k: {"c": r["counts"], "first": r["first_steps"]} for k, r in t6.items()})

    bound = grp("bound_all8")
    d5_ok = len(bound) == 2 and all(
        cnt(r, "0x888a2") == 0 and cnt(r, "0x9ebe0") == 0 and cnt(r, "0x89632") == 0
        for r in bound.values()
    )
    rep.check("动态 D5：诚实边界——bound_all8 2 组中独立 bit14 生产者 0x888A2、cmd 0x0E 处理 0x9EBE0 与 Task 2 入口 0x89632 命中仍严格全 0；即使 Task 1 已推进到 sta_tsk(6,4) 并跑完三段等待，也未自动进入 0x888A2/bit14 或命令会话环，P1 仍 OPEN", d5_ok, {k: {"c": r["counts"], "b": r["b_count"]} for k, r in bound.items()})

    neg = grp("neg_all0")
    d6_ok = len(neg) == 2 and all(
        cnt(r, "0x81c7c") == 0 and cnt(r, "0x81c90") == 0 and cnt(r, "0x81c9e") == 0
        and r.get("rx80", 0) > 0 and r.get("rx80", 0) <= r.get("script_total_bytes", 0)
        and r.get("b_count", 0) > 100 and r.get("error") is None
        for r in neg.values()
    ) and len(post) == 2 and all(cnt(r, "0x81c9e") == 1 for r in post.values())
    rep.check("动态 D6：单变量负对照 neg_all0 2 组（与 post_all8 同样的 preload 首帧/2 ms 帧周期/14B 帧长/加和恒合法，仅载荷 0x08 改为 0x00 使 bit3 全 0）中 0x81C7C/0x81C90/0x81C9E 严格全 0，而 rx80>0 且 b_count>100；与 post_all8 全 1 对照，证明推进由外部帧 bit3 内容因果驱动而非流量/时序偶然", d6_ok, {k: {"c": r["counts"], "rx80": r["rx80"], "cap": r["script_total_bytes"], "b": r["b_count"]} for k, r in neg.items()})

    d7_ok = len(runs) == 12 and all(
        r.get("phase") == "spi" and r.get("error") is None
        and r.get("b_count", 0) > 100
        and 0 < r.get("rx80", 0) <= r.get("script_total_bytes", 0)
        for r in runs.values()
    )
    rep.check("动态 D7：全部 12 组外部 UART1 帧脚本运行（post/deep/t1loop/t6both/bound all8 与 neg_all0）均满足 phase=spi、error=null、b_count>100，且 QEMU UART1 实收字节 rx80 严格满足 0 < rx80 <= 脚本实际发送总字节数（按每个 payload 真实长度求和），证明外部字节物理守恒、无 RAM/内部假字节注入", d7_ok, {k: {"rx80": r["rx80"], "cap": r["script_total_bytes"], "b": r["b_count"]} for k, r in runs.items()})

    # D8：各组两重复一致性（全部正例组均 2/2 命中各自采样 PC）
    def all_required(group_name, pcs):
        g = grp(group_name)
        return len(g) == 2 and all(all(cnt(r, p) >= 1 for p in pcs) for r in g.values())

    d8_ok = (
        all_required("post_all8", ("0x81c7c", "0x81c90", "0x81c9e"))
        and all_required("deep_all8", ("0x81d62", "0x81dd6", "0x81d28"))
        and all_required("t1loop_all8", ("0x8138a", "0x813bc", "0x8211c"))
        and all_required("t6both_all8", ("0xa6afc", "0xa6bbe", "0x8216a"))
    )
    rep.check("动态 D8：四个正例组（post/deep/t1loop/t6both all8）各 2 个重复共 8 组运行全部 2/2 命中本组三个采样 PC，证明 preload pause 首帧 + 2 ms 帧周期方案在串行 15s 运行下对 post-sta_tsk(6,3) 等待链与 mode4 推进具有可重复性", d8_ok, {k: {kk: v["counts"] for kk, v in grp(k).items()} for k in ("post_all8", "deep_all8", "t1loop_all8", "t6both_all8")})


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
        "round": 260,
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
