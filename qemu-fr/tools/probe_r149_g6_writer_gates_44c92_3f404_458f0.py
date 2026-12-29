#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r149_g6_writer_gates_44c92_3f404_458f0.py — Round 149（P1 §1：G6 flag1 0x4000 写者门控链路）

承接 R148：在既有默认关诊断组合（R147 A G1 + B D300_CF=1/D300_TIMER_TICK=1）下，
Task1 已越过 G4/G5 进入 0x818C4，停在 G6 0x8195E wai_flg(1,0x4000,2)；三个直接写者
0xADFC2/0xAF6B6/0xB6664 在 15 s 内均 0 命中。R149 静态+动态推进到写者之前的三道局部门：

1. 通用守卫 [0x458D9]：三写者写前均 btsth u4=14（真实掩码 (14<<4)&0xFF=0xE0，bits5-7），
   运行时 [0x458D9]=0x04 -> 0x04&0xE0=0，守卫实际是放行而非阻塞（纠正此前把 u4 当掩码
   0x0E/bits1-3 的误读）。
2. 写者1 0xADFC2：状态机 0xADE7E 由 0xAD7A0 调用，15 s 内进入循环体 0xADEB6 多次；但每轮
   wai_flg(10,0x2800,2) 返回后 0xADED0 btsth u4=8,@[0x44C92] 测 bit7，运行时
   [0x44C92]=0x02（bit7=0）-> 每次落 0xAE05E 回环，永不到 0xADF62/0xADFB4/0xADFC2。
   全镜像 [0x44C92] bit7 唯一直接置位者是 0xB81B6 的 borh u4=8；其调用点 0xDEC6C/0xDED02
   动态 0 命中。
3. 写者2 0xAF6B6（函数 0xAF64C）：唯一直接调用点是分派链 0x8062E；分派器执行到
   0x8062A btsth u4=8,@r10（运行时 r10=0x3F404），[0x3F404]=0x00 -> bit7=0，恒走
   0x80634 跳过 0x8062E。即使被调用，函数入口 0xAF65E/0xAF664 也比较 [0x45900] 与
   [0x3F755]（本窗口 [0x45900] 与 0x02 不等），不等即 0xAF666 bne 早退。
4. 写者3 0xB6664（函数 0xB65E4）：唯一直接调用点 0xB5818 位于 0xB57F8 内，而 0xB57F8 的
   全部直接调用点 0xADF30/0xAE010 都在写者1 状态机下游（被 [0x44C92] bit7 门挡住）；且
   0xB65F8 btsth u4=8,@[0x458F0] 测 [0x458F0] bit7，运行时 [0x458F0]=0x00 -> 早退
   0xB6670 清 [0x45902]=0。

边界：沿用 R147 A 诊断 G1 + 既有默认关 D300_CF=1/D300_TIMER_TICK=1；不改 C/H、不新增 env、
不写 RAM、不伪造外部事件；只读 reglog/dumpmem。周期 tick 为默认关诊断源，非自然打通。
"""
import json
import os
import re
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
for extra in (os.path.join(REPO, "emu"), HERE):
    if extra not in sys.path:
        sys.path.insert(0, extra)

import probe_r124_cmd05_payload_chain as p124  # noqa: E402
import probe_r129_step_state_machine as p129  # noqa: E402
import probe_r147_flag9_1000_cmd05_g4_81700 as p147  # noqa: E402
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402

QEMU = p147.QEMU
FWA = p147.FWA
FWB = os.path.join(REPO, "data", "B3000111.bin")
A_BASE = 0x80000
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r149_g6_writer_gates_44c92_3f404_458f0"
JSON_OUT = ART / "r149_g6_writer_gates_44c92_3f404_458f0.json"
RUNTIME_B = 15.0
TICK_ENV = {
    "D300_CF": "1", "D300_TIMER_TICK": "1", "D300_TIMER_MS": "2",
    "D300_TIMER_VEC": "0x18", "D300_TIMER_LVL": "0x08", "D300_TIMER_MAX": "0",
}

Reporter = p147.Reporter


def static_checks(rep, out, fwa):
    sa = p129.load_sites(fwa, A_BASE)
    bya = {pc: {"mn": mn, "v": v, "sz": sz} for pc, mn, v, sz in sa}

    def ia(pc, mn, **kw):
        s = bya.get(pc)
        return bool(s and s["mn"] == mn and all(s["v"].get(k) == v for k, v in kw.items()))

    def sref_ldi(tgt):
        return [(pc, mn, v) for pc, mn, v, _ in sa if v.get("i20") == tgt or v.get("i32") == tgt]

    # S0：G6 等待点仍然原样
    ok_s0 = (
        ia(0x81950, "ldi:20", i20=0x4000, ri=6)
        and ia(0x81954, "ldi:8", i8=0xD2, ri=12)
        and ia(0x81958, "ldi:8", i8=1, ri=5)
        and ia(0x8195A, "ldi:8", i8=2, ri=7)
        and ia(0x8195C, "extsb")
        and ia(0x8195E, "int", u8=64) and ia(0x81960, "st")
    )
    rep.check("静态 S0：G6 等待点不变 0x81950 r6=0x4000 / 0x81958 r5=1 / 0x8195A r7=2 / "
              "0x8195E int（wai_flg(1,0x4000,2)），下一 PC 0x81960 st",
              ok_s0, {"g6": "0x8195E"})
    out["s0_g6_wait"] = {
        "wait": "0x81950 ldi:20 #0x4000,r6; 0x81954 ldi:8 #0xD2,r12; 0x81958 ldi:8 #1,r5; "
                "0x8195A ldi:8 #2,r7; 0x8195C extsb; 0x8195E int 0x40; next 0x81960 st",
        "args": {"flag_id": 1, "pattern": "0x4000", "mode": 2},
    }

    # S1：三个直接写者与共同守卫 btsth u4=14（真实掩码 0xE0）
    w4000 = []
    for pc, mn, v, sz in sa:
        pass
    # 用与 R148 相同的序列扫描：int 0x40 前 r12=0xD0, r4=1, r5=0x4000
    for i, (pc, mn, v, sz) in enumerate(sa):
        if mn != "int" or v.get("u8") != 64:
            continue
        regs = {}
        for j in range(i - 1, max(-1, i - 16), -1):
            _, mmn, mv, _ = sa[j]
            if mmn.startswith("ldi:"):
                ri = mv.get("ri")
                vv = mv.get("i32", mv.get("i20", mv.get("i8", mv.get("i4"))))
                if ri is not None and ri not in regs:
                    regs[ri] = vv
        if regs.get(12) == 0xD0 and regs.get(4) == 1 and regs.get(5) == 0x4000:
            w4000.append(pc)
    w4000 = sorted(w4000)
    guards = []
    for g_pc, ldi_pc, br_pc in ((0xADF72, 0xADF6E, 0xADF74),
                                (0xAF67A, 0xAF676, 0xAF67C),
                                (0xB6624, 0xB6620, 0xB6626)):
        guards.append(
            ia(ldi_pc, "ldi:20", i20=0x458D9, ri=0)
            and ia(g_pc, "btsth", u4=14, ri=0) and ia(br_pc, "bne")
        )
    ok_s1 = w4000 == [0xADFC2, 0xAF6B6, 0xB6664] and all(guards)
    rep.check("静态 S1：A 全镜像 flag1 0x4000 直接写者仍恰 3 处 0xADFC2/0xAF6B6/0xB6664；"
              "三者在 int 0x40 前均 ldi 0x458D9,r0 + btsth u4=14（掩码 (14<<4)&0xFF=0xE0，"
              "测 bits5-7）+ bne 守卫",
              ok_s1, {"direct_1_4000": [hex(x) for x in w4000],
                      "guard_masks": "btsth u4=14 => 0xE0 (bits5-7), not bits1-3"})
    out["s1_writers_guard"] = {
        "direct_1_4000": [hex(x) for x in w4000],
        "guard_sites": ["0xADF6E/0xADF72/0xADF74", "0xAF676/0xAF67A/0xAF67C",
                        "0xB6620/0xB6624/0xB6626"],
        "guard_bits": "btsth u4=14 -> mask 0xE0 (bits5-7)",
    }

    # S2：写者1 外层调用与状态机局部循环门
    ok_s2 = (
        ia(0xAD7A0, "call", rel12=878) and ia(0xADE7E, "stm1")
        and ia(0xADEB6, "mov", rj=14, ri=9)
        and ia(0xADEC8, "int", u8=64)
        and ia(0xADECC, "mov", rj=8, ri=0) and ia(0xADECE, "add", u4=2, ri=0)
        and ia(0xADED0, "btsth", u4=8, ri=0) and ia(0xADED2, "bne")
        and ia(0xADED4, "ldi:20", i20=0xAE05E, ri=12) and ia(0xADED8, "jmp", ri=12)
        and ia(0xAE05E, "mov") and ia(0xAE078, "btstl", u4=8, ri=8)
        and ia(0xAE07C, "ldi:20", i20=0xADEB6, ri=12)
    )
    rep.check("静态 S2：0xAD7A0 call -> 0xADE7E（写者1 状态机入口）；循环体 0xADEB6 -> 0xADEC8 "
              "wai_flg(10,0x2800,2) -> 0xADECC r0=r8 / 0xADECE r0+=2 / 0xADED0 btsth u4=8,@r0"
              "（[0x44C92] bit7）-> 不满足分支 0xADED4 r12=0xAE05E / 0xADED8 jmp；0xAE05E 收尾后经 "
              "0xAE07C 跳回 0xADEB6",
              ok_s2, {"entry": "0xAD7A0 call -> 0xADE7E", "gate": "0xADED0 btsth #8,@[0x44C92]",
                      "loop_target": "0xAE05E", "loop_back": "0xAE07C -> 0xADEB6"})
    out["s2_writer1_loop_gate"] = {
        "entry": "0xAD7A0 call +878 -> 0xADE7E",
        "loop_head": "0xADEB6",
        "wait": "0xADEB6..0xADEC8 int 0x40 (wai_flg(10,0x2800,2))",
        "gate": "0xADECC r0=r8(0x44C90); 0xADECE r0+=2 -> 0x44C92; 0xADED0 btsth u4=8,@r0 (bit7); "
                "0xADED2 bne -> 0xADEDA; fail 0xADED4 r12=0xAE05E; 0xADED8 jmp r12",
        "loop_back": "0xAE05E..0xAE07C ldi r12=0xADEB6; jmp r12",
    }

    # S3：写者1 后半段（flag1 4 等待与 0xADFC2）
    ok_s3 = (
        ia(0xADF6C, "ldi:8", i8=4, ri=5)
        and ia(0xADF7C, "ldi:20", i20=0x3F0EA, ri=0)
        and ia(0xADF80, "btstl", u4=2, ri=0)
        and ia(0xADF82, "bne:d")
        and ia(0xADFAA, "ldi:8", i8=1, ri=5) and ia(0xADFAC, "ldi:8", i8=4, ri=6)
        and ia(0xADFAE, "ldi:8", i8=2, ri=7) and ia(0xADFB0, "ldi:8", i8=0xD2, ri=12)
        and ia(0xADFB4, "int", u8=64)
        and ia(0xADFBA, "ldi:20", i20=0x4000, ri=5)
        and ia(0xADFC2, "int", u8=64)
    )
    rep.check("静态 S3：写者1 在 0xADED0 放行后还须经 0xADF6C/0xADF72（[0x458D9] 守卫）、"
              "0xADF7C/0xADF80 [0x3F0EA]&0x02 可选门、0xADFA6..0xADFB4 wai_flg(1,4,2)，"
              "随后 0xADFBA ldi r5=0x4000 / 0xADFC2 int 才 set_flg(1,0x4000)",
              ok_s3, {"gate": "0xADED0 masks it", "later_wait": "0xADFB4 wai_flg(1,4,2)",
                      "writer": "0xADFC2"})
    out["s3_writer1_late_path"] = {
        "guard": "0xADF6E ldi 0x458D9; 0xADF72 btsth u4=14; 0xADF74 bne -> 0xADFC6",
        "opt_gate": "0xADF7C ldi 0x3F0EA; 0xADF80 btstl u4=2; 0xADF82 bne:d -> 0xADFBA",
        "wait_flag1_4": "0xADFAA r5=1; 0xADFAC r6=4; 0xADFAE r7=2; 0xADFB0 r12=0xD2; 0xADFB4 int",
        "writer": "0xADFBA r5=0x4000; 0xADFBE r12=0xD0; 0xADFC2 int",
    }

    # S4：0x44C92 bit7 唯一直接置位者与调用点
    bit7_setters = []
    for i, (pc, mn, v, sz) in enumerate(sa):
        if mn == "ldi:20" and v.get("i20") == 0x44C92:
            nxt = sa[i + 1] if i + 1 < len(sa) else None
            if nxt and nxt[1] == "borh" and nxt[2].get("u4") == 8 and nxt[2].get("ri") == 0:
                bit7_setters.append(pc)
    callers = []
    for pc, mn, v in sref_ldi(0xB81B6):
        callers.append(pc)
    ok_s4 = (
        bit7_setters == [0xB81B6]
        and callers == [0xDEC6C, 0xDED02]
        and ia(0xDEC6C, "ldi:20", i20=0xB81B6, ri=12) and ia(0xDEC70, "call:d", ri=12)
        and ia(0xDED02, "ldi:20", i20=0xB81B6, ri=12) and ia(0xDED06, "call:d", ri=12)
        and ia(0xADE52, "ldi:20", i20=0x44C92, ri=0)
        and ia(0xADE56, "borh", u4=1, ri=0)
        and ia(0xB81BA, "borh", u4=8, ri=0)
    )
    rep.check("静态 S4：全镜像 [0x44C92] bit7 唯一直接置位者 0xB81B6（0xB81BA borh u4=8）；"
              "其直接调用点 0xDEC6C/0xDEC70 与 0xDED02/0xDED06；另 0xADE52/0xADE56 borh u4=1 "
              "只置 bit4（0x10），不置 bit7",
              ok_s4, {"bit7_setters": [hex(x) for x in bit7_setters],
                      "callers": [hex(x) for x in callers],
                      "note": "0xADE56 u4=1 -> 0x10 (bit4)"})
    out["s4_44c92_bit7_setter"] = {
        "bit7_setters": [hex(x) for x in bit7_setters],
        "setter_callers": [hex(x) for x in callers],
        "setter_insn": "0xB81B6 ldi:20 #0x44C92,r0; 0xB81BA borh u4=8,r0 (mask 0x80)",
        "not_bit7": "0xADE52/0xADE56 borh u4=1 -> mask 0x10 (bit4)",
    }

    # S5：写者2 分派分支与函数入口比较
    ok_s5 = (
        ia(0x805D6, "ldi:20", i20=0xAF61C, ri=12)
        and ia(0x8062A, "btsth", u4=8, ri=10)
        and ia(0x8062C, "beq") and ia(0x8062E, "ldi:20", i20=0xAF64C, ri=12)
        and ia(0x80632, "call", ri=12)
        and ia(0xAF64C, "stm1")
        and ia(0xAF65E, "ldub") and ia(0xAF660, "ldi:20", i20=0x3F755, ri=8)
        and ia(0xAF664, "cmp") and ia(0xAF666, "bne")
        and ia(0xAF676, "ldi:20", i20=0x458D9, ri=0) and ia(0xAF67A, "btsth", u4=14, ri=0)
        and ia(0xAF6B6, "int", u8=64)
    )
    rep.check("静态 S5：写者2 唯一直接调用点 0x8062E/0x80632（分派链 0x805D6 之后）；分派先 "
              "0x8062A btsth u4=8,@r10（bit7）→ 0x8062C beq 跳过 0x8062E；函数 0xAF64C 内 "
              "0xAF65E/0xAF664 比较 [0x45900] 与 [0x3F755]，0xAF666 bne 早退；放行后仍须 "
              "0xAF67A [0x458D9] btsth u4=14 守卫与 0xAF6B6 int",
              ok_s5, {"call_site": "0x8062E", "dispatch_gate": "0x8062A btsth u4=8",
                      "early_cmp": "0xAF65E/0xAF664/0xAF666", "writer": "0xAF6B6"})
    out["s5_writer2_dispatch"] = {
        "dispatch_gate": "0x8062A btsth u4=8,@r10 (bit7); 0x8062C beq -> 0x80634",
        "call_site": "0x8062E ldi:20 #0xAF64C,r12; 0x80632 call r12",
        "early_compare": "0xAF65E ldub (from [0x45900]); 0xAF660 ldi #0x3F755; 0xAF664 cmp; "
                         "0xAF666 bne -> return",
        "guard": "0xAF676 ldi 0x458D9; 0xAF67A btsth u4=14; 0xAF67C bne",
        "writer": "0xAF6AC r5=0x4000; 0xAF6B2 r4=1; 0xAF6B6 int (set_flg(1,0x4000))",
    }

    # S6：写者3 调用链与函数内早退门
    w3_refs = []
    for pc, mn, v, sz in sa:
        hit = v.get("i20") == 0xB65E4 or v.get("i32") == 0xB65E4
        try:
            if mn in ("call", "call:d") and p129.rel_target(pc, sz, v) == 0xB65E4:
                hit = True
        except Exception:
            pass
        if hit:
            w3_refs.append(pc)
    b57_refs = []
    for pc, mn, v, sz in sa:
        hit = v.get("i20") == 0xB57F8 or v.get("i32") == 0xB57F8
        try:
            if mn in ("call", "call:d") and p129.rel_target(pc, sz, v) == 0xB57F8:
                hit = True
        except Exception:
            pass
        if hit:
            b57_refs.append(pc)
    ok_s6 = (
        w3_refs == [0xB5818]
        and ia(0xB5818, "ldi:20", i20=0xB65E4, ri=12) and ia(0xB581C, "call", ri=12)
        and b57_refs == [0xADF30, 0xAE010]
        and ia(0xADF30, "ldi:20", i20=0xB57F8, ri=12)
        and ia(0xAE010, "ldi:20", i20=0xB57F8, ri=12)
        and ia(0xB57F8, "stm1")
    )
    rep.check("静态 S6：写者3 唯一直接调用点 0xB5818/0xB581C（函数 0xB57F8 内）；0xB57F8 的"
              "全部直接调用点仅 0xADF30 与 0xAE010，均在写者1 状态机下游（被 0xADED0 门挡）",
              ok_s6, {"w3_refs": [hex(x) for x in w3_refs],
                      "b57f8_callers": [hex(x) for x in b57_refs]})
    out["s6_writer3_caller_chain"] = {
        "writer3_call_site": "0xB5818 ldi:20 #0xB65E4,r12; 0xB581C call r12 (in 0xB57F8 stm1)",
        "b57f8_callers": [hex(x) for x in b57_refs],
        "caller_sites": ["0xADF30 ldi 0xB57F8 (inside writer1 late path)",
                         "0xAE010 ldi 0xB57F8 (inside writer1 late path)"],
    }

    ok_s7 = (
        ia(0xB65E4, "ldi:20", i20=0x458F1, ri=4)
        and ia(0xB65E8, "ldi:20", i20=0x45902, ri=5)
        and ia(0xB65EC, "ldi:20", i20=0x3F755, ri=6)
        and ia(0xB65F0, "ldi:20", i20=0x44CCC, ri=7)
        and ia(0xB65F4, "ldi:20", i20=0x458F0, ri=0)
        and ia(0xB65F8, "btsth", u4=8, ri=0) and ia(0xB65FA, "beq")
        and ia(0xB6670, "ldi:8", i8=0, ri=0) and ia(0xB6672, "stb") and ia(0xB6674, "ret")
        and ia(0xB6624, "btsth", u4=14, ri=0) and ia(0xB6664, "int", u8=64)
    )
    rep.check("静态 S7：写者3 函数 0xB65E4 首先 0xB65F8 btsth u4=8,@[0x458F0]（bit7），不满足 "
              "0xB65FA beq -> 0xB6670 写 [0x45902]=0 并 ret；通过后才有 0xB6624 [0x458D9] "
              "守卫与 0xB6664 int",
              ok_s7, {"gate": "0xB65F8 btsth u4=8,@[0x458F0]", "early_exit": "0xB6670..0xB6674",
                      "writer": "0xB6664"})
    out["s7_writer3_function_gate"] = {
        "gate": "0xB65F4 ldi 0x458F0; 0xB65F8 btsth u4=8,@r0; 0xB65FA beq -> 0xB6670",
        "early_exit": "0xB6670 ldi:8 #0; 0xB6672 stb (r5=0x45902); 0xB6674 ret",
        "guard": "0xB6620 ldi 0x458D9; 0xB6624 btsth u4=14; 0xB6626 bne",
        "writer": "0xB6658 ldi 0x4000,r5; 0xB6660 ldi #1,r4; 0xB6664 int",
    }

    oks = [ok_s0, ok_s1, ok_s2, ok_s3, ok_s4, ok_s5, ok_s6, ok_s7]
    return oks


def _one(label, pc):
    wb = dict(p147.ZERO_W_B)
    wb.update(TICK_ENV)
    ag = list(p147.MAIN_GLOBALS) + ["-global", f"fr-cpu.reglog-on-pc=0x{pc:X}",
                                    "-global", "fr-cpu.reglog-max=16"]
    b = SpiDuplexBridge(QEMU, FWA, FWB, runtime_b=RUNTIME_B, reg_pc="0x0AD316",
                        a_globals=ag, watch_a=p147.ZERO_W_A, watch_b=wb)
    r = b.run(label=label)
    txt = open(r["a_log"], errors="replace").read()
    hits = []
    for line in txt.splitlines():
        m = p124.REG_RE.search(line)
        if m:
            hits.append({
                "pc": int(m.group(1), 16),
                "steps": int(m.group(5)),
                "regs": {int(k): int(v, 16) for k, v in p124.REG_KV.findall(m.group(3))},
            })
    return {"phase": r.get("phase"), "error": r.get("error"),
            "b_count": int(r.get("b_count", 0)), "xfers": len(r.get("spi_xfers", [])),
            "hits": hits}


def _dump(label, addr, length, pc=0x8195E):
    wb = dict(p147.ZERO_W_B)
    wb.update(TICK_ENV)
    ag = list(p147.MAIN_GLOBALS) + [
        "-global", f"fr-cpu.dumpmem-on-pc=0x{pc:X}",
        "-global", "fr-cpu.dumpmem-after=0",
        "-global", f"fr-cpu.dumpmem-addr=0x{addr:X}",
        "-global", f"fr-cpu.dumpmem-len={length}",
    ]
    b = SpiDuplexBridge(QEMU, FWA, FWB, runtime_b=RUNTIME_B, reg_pc=f"0x{pc:X}",
                        a_globals=ag, watch_a=p147.ZERO_W_A, watch_b=wb)
    r = b.run(label=label)
    lines = open(r["a_log"], errors="replace").read().splitlines()
    dumps = []
    i = 0
    while i < len(lines):
        if "FR: 转储" in lines[i]:
            dm = re.search(r"FR: 转储 0x([0-9a-f]+) \+(\d+)（pc=0x([0-9a-f]+) steps=(\d+)）", lines[i])
            if dm:
                bs = b""
                j = i + 1
                while j < len(lines) and re.match(r"^\s*\+[0-9a-f]{3}", lines[j]):
                    hexs = re.findall(r"\b([0-9a-f]{2})\b", lines[j].strip()[5:])
                    bs += bytes(int(x, 16) for x in hexs)
                    j += 1
                dumps.append({"addr": int(dm.group(1), 16), "len": int(dm.group(2)),
                              "pc": int(dm.group(3), 16), "steps": int(dm.group(4)),
                              "bytes": bs.hex()})
                i = j
        i += 1
    return {"phase": r.get("phase"), "error": r.get("error"),
            "b_count": int(r.get("b_count", 0)), "dumps": dumps}


def _rr(h):
    return {str(k): hex(v) for k, v in h["regs"].items()} if h else None


def dynamic_checks(rep, out):
    if not (os.path.isfile(QEMU) and os.path.isfile(FWA) and os.path.isfile(FWB)):
        rep.info("skip", "缺 QEMU/固件，动态用例跳过")
        return

    jobs = [
        ("a_8195e_g6_wait", 0x8195E),
        ("a_81960_g6_ret", 0x81960),
        ("a_ade7e_entry", 0xADE7E),
        ("a_adeb6_loop", 0xADEB6),
        ("a_aded2_gate", 0xADED2),
        ("a_ae05e_loopback", 0xAE05E),
        ("a_adf62_unreached", 0xADF62),
        ("a_adf74_guard_unreached", 0xADF74),
        ("a_adfb4_wait_unreached", 0xADFB4),
        ("a_adfc2_writer", 0xADFC2),
        ("a_b81b6_setter", 0xB81B6),
        ("a_dec6c_setter_caller", 0xDEC6C),
        ("a_ded02_setter_caller", 0xDED02),
        ("a_805d6_dispatch", 0x805D6),
        ("a_8062a_gate", 0x8062A),
        ("a_8062e_call_w2", 0x8062E),
        ("a_80634_skip_w2", 0x80634),
        ("a_af64c_entry", 0xAF64C),
        ("a_af6b6_writer", 0xAF6B6),
        ("a_b57f8_entry", 0xB57F8),
        ("a_b65e4_entry", 0xB65E4),
        ("a_b6664_writer", 0xB6664),
    ]
    dumps = [
        ("m_44c80", 0x44C80, 0x20),
        ("m_458d0", 0x458D0, 0x40),
        ("m_45900", 0x45900, 0x08),
        ("m_3f3f0", 0x3F3F0, 0x20),
        ("m_3f750", 0x3F750, 0x08),
        ("m_3f2b0", 0x3F2B0, 0x10),
        ("m_3f0e0", 0x3F0E0, 0x10),
    ]

    results = {}
    dres = {}
    with ThreadPoolExecutor(max_workers=4) as ex:
        futs = {}
        for nm, pc in jobs:
            futs[ex.submit(_one, "r149_" + nm, pc)] = ("reg", nm)
        for nm, addr, length in dumps:
            futs[ex.submit(_dump, "r149_" + nm, addr, length)] = ("dump", nm)
        for f in as_completed(futs):
            kind, nm = futs[f]
            try:
                if kind == "reg":
                    results[nm] = f.result()
                else:
                    dres[nm] = f.result()
            except Exception as e:  # pragma: no cover
                if kind == "reg":
                    results[nm] = {"phase": None, "error": repr(e), "b_count": 0,
                                   "xfers": 0, "hits": []}
                else:
                    dres[nm] = {"phase": None, "error": repr(e), "b_count": 0, "dumps": []}

    out["dynamic_runs"] = {}
    for nm, v in results.items():
        out["dynamic_runs"][nm] = {
            "phase": v["phase"], "error": v["error"], "b_count": v["b_count"],
            "xfers": v["xfers"], "hits": len(v["hits"]),
            "first": _rr(v["hits"][0]) if v["hits"] else None,
        }
    out["dynamic_dumps"] = {}
    for nm, v in dres.items():
        ds = v["dumps"]
        out["dynamic_dumps"][nm] = {
            "phase": v["phase"], "error": v["error"], "b_count": v["b_count"],
            "dumps": [{"addr": hex(d["addr"]), "pc": hex(d["pc"]), "steps": d["steps"],
                       "bytes": d["bytes"]} for d in ds],
        }
    for nm in sorted(out["dynamic_runs"]):
        v = out["dynamic_runs"][nm]
        print(f"  {nm}: hits={v['hits']} phase={v['phase']} b_count={v['b_count']}")

    def H(nm):
        return results[nm]["hits"]

    def clean(nm):
        return results[nm]["error"] is None and results[nm]["phase"] == "spi"

    def D(nm):
        return dres[nm]["dumps"][0] if dres[nm]["dumps"] else None

    def byte_at(nm, addr):
        d = D(nm)
        if not d:
            return None
        off = addr - d["addr"]
        bs = bytes.fromhex(d["bytes"])
        return bs[off] if 0 <= off < len(bs) else None

    # D0：G6 等待点原样且未返回
    v = results["a_8195e_g6_wait"]
    r0 = v["hits"][0]["regs"] if v["hits"] else {}
    ok_d0 = (
        clean("a_8195e_g6_wait") and len(v["hits"]) >= 1
        and r0.get(5) == 1 and r0.get(6) == 0x4000 and r0.get(7) == 2
        and clean("a_81960_g6_ret") and len(H("a_81960_g6_ret")) == 0
    )
    rep.check(f"动态 D0（15 s，R147 G1+D300_CF/TICK）：G6 0x8195E wai_flg(1,0x4000,2) 命中 "
              f"{len(v['hits'])}（r5={hex(r0.get(5, 0))} r6={hex(r0.get(6, 0))} r7={r0.get(7, 0)}），"
              f"0x81960 命中 0 → G6 仍阻塞",
              ok_d0, {"8195E": len(v["hits"]), "81960": len(H("a_81960_g6_ret")),
                      "first": _rr(v["hits"][0]) if v["hits"] else None})
    out["d0_g6"] = {"hits_8195e": len(v["hits"]), "hits_81960": len(H("a_81960_g6_ret")),
                    "regs_8195e": _rr(v["hits"][0]) if v["hits"] else None}

    # D1：写者1 状态机在运行，但反复回环
    h_entry = len(H("a_ade7e_entry"))
    h_loop = len(H("a_adeb6_loop"))
    h_gate = len(H("a_aded2_gate"))
    h_back = len(H("a_ae05e_loopback"))
    ok_d1 = (
        clean("a_ade7e_entry") and h_entry >= 1
        and clean("a_adeb6_loop") and h_loop >= 3
        and clean("a_aded2_gate") and h_gate >= 3
        and clean("a_ae05e_loopback") and h_back >= 2
    )
    rep.check(f"动态 D1（15 s）：写者1 状态机入口 0xADE7E={h_entry}；循环体 0xADEB6={h_loop}、"
              f"门槛 0xADED2={h_gate}、失败回环 0xAE05E={h_back} → 状态机在运行但反复走回环",
              ok_d1, {"ade7e": h_entry, "adeb6": h_loop, "aded2": h_gate, "ae05e": h_back})
    out["d1_writer1_loop"] = {"ade7e": h_entry, "adeb6": h_loop, "aded2": h_gate, "ae05e": h_back}

    # D2：写者1 后段路径全部未到达
    names2 = ["a_adf62_unreached", "a_adf74_guard_unreached",
              "a_adfb4_wait_unreached", "a_adfc2_writer"]
    cnt2 = {nm: len(H(nm)) for nm in names2}
    ok_d2 = all(clean(nm) and cnt2[nm] == 0 for nm in names2)
    rep.check(f"动态 D2（15 s）：写者1 后段 0xADF62/0xADF74/0xADFB4/0xADFC2 命中 {list(cnt2.values())} "
              f"→ [0x44C92] bit7 门未通过，写者 0xADFC2 不可达", ok_d2, cnt2)
    out["d2_writer1_unreached"] = cnt2

    # D3：0x44C92 bit7 唯一置位方与其调用点 0 命中
    names3 = ["a_b81b6_setter", "a_dec6c_setter_caller", "a_ded02_setter_caller"]
    cnt3 = {nm: len(H(nm)) for nm in names3}
    ok_d3 = all(clean(nm) and cnt3[nm] == 0 for nm in names3)
    rep.check(f"动态 D3（15 s）：[0x44C92] bit7 唯一置位方 0xB81B6 及其调用点 0xDEC6C/0xDED02 "
              f"命中 {list(cnt3.values())} → bit7 置位路径在窗口内从未执行", ok_d3, cnt3)
    out["d3_44c92_bit7_zero"] = cnt3

    # D4：写者2 分派门恒跳过调用点
    h_disp = len(H("a_805d6_dispatch"))
    h_g2 = len(H("a_8062a_gate"))
    h_c2 = len(H("a_8062e_call_w2"))
    h_skip = len(H("a_80634_skip_w2"))
    h_w2 = len(H("a_af64c_entry"))
    h_w2b = len(H("a_af6b6_writer"))
    ok_d4 = (
        clean("a_805d6_dispatch") and h_disp >= 1
        and clean("a_8062a_gate") and h_g2 >= 1
        and clean("a_8062e_call_w2") and h_c2 == 0
        and clean("a_80634_skip_w2") and h_skip >= 1
        and clean("a_af64c_entry") and h_w2 == 0
        and clean("a_af6b6_writer") and h_w2b == 0
    )
    rep.check(f"动态 D4（15 s）：分派链经过 0x805D6={h_disp}、门槛 0x8062A={h_g2}，但调用点 "
              f"0x8062E={h_c2}、跳过目标 0x80634={h_skip}，写者2 函数 0xAF64C={h_w2} / 写点 "
              f"0xAF6B6={h_w2b} → 分派门恒跳过写者2",
              ok_d4, {"805d6": h_disp, "8062a": h_g2, "8062e": h_c2, "80634": h_skip,
                      "af64c": h_w2, "af6b6": h_w2b})
    out["d4_writer2_dispatch"] = {"805d6": h_disp, "8062a": h_g2, "8062e": h_c2,
                                  "80634": h_skip, "af64c": h_w2, "af6b6": h_w2b}

    # D5：写者3 调用链全部 0 命中
    names5 = ["a_b57f8_entry", "a_b65e4_entry", "a_b6664_writer"]
    cnt5 = {nm: len(H(nm)) for nm in names5}
    ok_d5 = all(clean(nm) and cnt5[nm] == 0 for nm in names5)
    rep.check(f"动态 D5（15 s）：写者3 上游 0xB57F8={cnt5['a_b57f8_entry']}、函数入口 "
              f"0xB65E4={cnt5['a_b65e4_entry']}、写点 0xB6664={cnt5['a_b6664_writer']} → "
              f"写者3 链路完全未执行", ok_d5, cnt5)
    out["d5_writer3_zero"] = cnt5

    # M1：44C92 = 0x02（bit7=0）
    d44_clean = dres["m_44c80"]["error"] is None and dres["m_44c80"]["phase"] == "spi" and D("m_44c80") is not None
    v44_92 = byte_at("m_44c80", 0x44C92)
    v44_90 = byte_at("m_44c80", 0x44C90)
    v44_93 = byte_at("m_44c80", 0x44C93)
    ok_m1 = (d44_clean and v44_92 == 0x02 and (v44_92 & 0x80) == 0
             and v44_90 == 0x20 and v44_93 == 0x08)
    rep.check(f"动态 M1（15 s，0x8195E 转储）：[0x44C90..93]=0x{v44_90:02x}/0x{v44_92:02x}/0x{v44_93:02x} "
              f"→ [0x44C92]=0x02，bit7=0，写者1 门槛不满足",
              ok_m1, {"44c90": hex(v44_90 or 0), "44c92": hex(v44_92 or 0), "44c93": hex(v44_93 or 0)})
    out["m1_44c92"] = {"44c90": v44_90, "44c92": v44_92, "44c93": v44_93}

    # M2：458D9=0x04（守卫 bits5-7=0 放行）；458F0=0x00（bit7=0）；
    vd9 = byte_at("m_458d0", 0x458D9)
    vf0 = byte_at("m_458d0", 0x458F0)
    vf1 = byte_at("m_458d0", 0x458F1)
    ok_m2 = (
        dres["m_458d0"]["error"] is None and dres["m_458d0"]["phase"] == "spi"
        and vd9 == 0x04 and (vd9 & 0xE0) == 0
        and vf0 == 0x00 and (vf0 & 0x80) == 0
        and vf1 == 0x08
    )
    rep.check(f"动态 M2（15 s，0x8195E 转储）：[0x458D9]=0x{vd9:02x} → &0xE0=0（三写者共同守卫"
              f"实际放行）；[0x458F0]=0x{vf0:02x} → bit7=0（写者3 入口门关闭）；[0x458F1]=0x{vf1:02x}",
              ok_m2, {"458d9": hex(vd9 or 0), "458d9_guard": hex((vd9 or 0) & 0xE0),
                      "458f0": hex(vf0 or 0), "458f1": hex(vf1 or 0)})
    out["m2_guards"] = {"458d9": vd9, "458d9_bits5_7": (vd9 or 0) & 0xE0,
                        "458f0": vf0, "458f1": vf1}

    # M3：写者2/3 数据门与状态位
    v900 = byte_at("m_45900", 0x45900)
    v902 = byte_at("m_45900", 0x45902)
    v404 = byte_at("m_3f3f0", 0x3F404)
    v755 = byte_at("m_3f750", 0x3F755)
    v2bc = byte_at("m_3f2b0", 0x3F2BC)
    v0ea = byte_at("m_3f0e0", 0x3F0EA)
    ok_m3 = (
        dres["m_45900"]["error"] is None and dres["m_45900"]["phase"] == "spi"
        and dres["m_3f3f0"]["error"] is None and dres["m_3f3f0"]["phase"] == "spi"
        and dres["m_3f750"]["error"] is None and dres["m_3f750"]["phase"] == "spi"
        and dres["m_3f2b0"]["error"] is None and dres["m_3f2b0"]["phase"] == "spi"
        and dres["m_3f0e0"]["error"] is None and dres["m_3f0e0"]["phase"] == "spi"
        and v900 != v755 and v902 == 0x00
        and v404 == 0x00 and (v404 & 0x80) == 0
        and v755 == 0x02
        and v2bc == 0x40 and v0ea == 0x30
    )
    rep.check(f"动态 M3（15 s，转储）：[0x3F404]=0x{v404:02x}（bit7=0，分派门关闭）；"
              f"[0x45900]=0x{v900:02x} != [0x3F755]=0x{v755:02x}（写者2 入口比较不等）；"
              f"[0x45902]=0x{v902:02x}；[0x3F2BC]=0x{v2bc:02x}；[0x3F0EA]=0x{v0ea:02x}",
              ok_m3, {"3f404": hex(v404 or 0), "45900": hex(v900 or 0),
                      "3f755": hex(v755 or 0), "45902": hex(v902 or 0),
                      "3f2bc": hex(v2bc or 0), "3f0ea": hex(v0ea or 0)})
    out["m3_data_gates"] = {"3f404": v404, "45900": v900, "3f755": v755,
                            "45902": v902, "3f2bc": v2bc, "3f0ea": v0ea}

    oks = [ok_d0, ok_d1, ok_d2, ok_d3, ok_d4, ok_d5, ok_m1, ok_m2, ok_m3]
    summary = {
        "diagnostic_knobs": "R147 G1 + D300_CF=1 + D300_TIMER_TICK=1 "
                            "(D300_TIMER_MS=2,VEC=0x18,LVL=0x08,MAX=0)",
        "g6_wait_hits": len(H("a_8195e_g6_wait")),
        "g6_return_hits": len(H("a_81960_g6_ret")),
        "writer1_entry_ade7e": h_entry,
        "writer1_loop_adeb6": h_loop,
        "writer1_gate_aded2": h_gate,
        "writer1_loopback_ae05e": h_back,
        "writer1_late_hits": cnt2,
        "setter_44c92_bit7": cnt3,
        "writer2_dispatch": {"805d6": h_disp, "8062a": h_g2, "8062e": h_c2,
                             "80634": h_skip, "af64c": h_w2, "af6b6": h_w2b},
        "writer3_hits": cnt5,
        "mem": {"44c92": v44_92, "458d9": vd9, "458f0": vf0, "458f1": vf1,
                "3f404": v404, "45900": v900, "3f755": v755, "45902": v902,
                "3f2bc": v2bc, "3f0ea": v0ea},
        "gate_summary": "G6 flag1 0x4000 not set because: writer1 state machine loops at 0xADED0 "
                        "on [0x44C92]&0x80=0 (bit7 setter 0xB81B6 never called); writer2 dispatcher "
                        "always skips 0x8062E at 0x8062A because [0x3F404]&0x80=0 and its early "
                        f"compare runtime [0x45900]=0x{v900:02x} != [0x3F755]=0x{v755:02x}; writer3 caller 0xB57F8 lies "
                        "downstream of writer1 path and [0x458F0]&0x80=0. Common guard [0x458D9] "
                        "btsth u4=14 is mask 0xE0 and [0x458D9]=0x04 passes (not a blocker).",
        "note": "Existing default-off diagnostic combination: R147 A G1 + D300_CF=1 + "
                "D300_TIMER_TICK=1. No C/H change, no new env, no RAM write, no fake external "
                "event; read-only reglog/dumpmem. Periodic tick is a diagnostic source, not proven "
                "natural hardware tick. Not natural linkage.",
    }
    out["summary"] = summary
    rep.check("汇总：G6 仍停 0x8195E；写者1 状态机运行但被 [0x44C92] bit7=0 挡在 0xADED0 回环，"
              "唯一 setter 0xB81B6 0 命中；写者2 分派门 [0x3F404] bit7=0 恒跳过 0x8062E 且 "
              "运行时 [0x45900] != [0x3F755]=0x02；写者3 上游 0xB57F8 在写者1 下游且 [0x458F0] "
              "bit7=0；共同守卫 [0x458D9]&0xE0=0 实际放行；诊断反事实、非自然打通",
              all(oks), {"failed_dynamic": [i for i, ok in enumerate(oks) if not ok]})


def main():
    rep = Reporter()
    out = {}
    print("== 静态/纯函数核验 ==")
    fwa = Path(FWA).read_bytes()
    static_checks(rep, out, fwa)
    print("== 动态核验（15 s；R147 G1 + D300_CF/D300_TIMER_TICK；只读 reglog/dumpmem）==")
    dynamic_checks(rep, out)
    print(f"RESULT: {rep.passed} PASS / {rep.failed} FAIL")
    ART.mkdir(parents=True, exist_ok=True)
    JSON_OUT.write_text(json.dumps({
        "round": 149,
        "source": "user continuation '继续推进双固件联动' on KNOWN_ISSUES.md §1 P1; static + 15 s "
                  "dynamic counterfactual using R147 G1 plus existing default-off D300_CF=1 + "
                  "D300_TIMER_TICK=1",
        "summary": "R149 gates before the three flag1 0x4000 writers of G6 0x8195E: (1) common "
                   "guard [0x458D9] btsth u4=14 is mask 0xE0 (bits5-7), runtime 0x04 passes; "
                   "(2) writer1 0xADFC2 state machine 0xADE7E runs (body 0xADEB6 loops), but "
                   "0xADED0 tests [0x44C92]&0x80 and runtime [0x44C92]=0x02 -> loopback 0xAE05E, "
                   "never reaching 0xADF62/0xADFB4/0xADFC2; only bit7 setter 0xB81B6 and callers "
                   "0xDEC6C/0xDED02 are 0 hits; (3) writer2 0xAF6B6 only called from dispatcher "
                   "0x8062E, but 0x8062A tests [0x3F404]&0x80 with runtime 0x00 and always branches "
                   "to 0x80634, plus early compare runtime [0x45900] != [0x3F755]=0x02; (4) writer3 "
                   "0xB6664 caller 0xB57F8 is only called from writer1 late path 0xADF30/0xAE010 "
                   "and its function gate [0x458F0]&0x80=0. Dynamic 15 s confirms G6 still blocked, "
                   "all three writers and prerequisites 0 hits, and memory gates as above. "
                   "Diagnostic counterfactual only; no C/H change; not natural linkage.",
        "passed": rep.passed, "failed": rep.failed,
        "checks": rep.records, "data": out,
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0 if rep.failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
