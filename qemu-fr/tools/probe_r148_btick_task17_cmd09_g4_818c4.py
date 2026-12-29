#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r148_btick_task17_cmd09_g4_818c4.py — Round 148（P1 §1：B 内核 tick 饥饿 -> cmd09 -> G4/G5 -> 新阻塞 G6）

承接 R147：R147 在默认关 A 诊断 G1 下用 46 s 证真实 B cmd07->cmd05 自然置 flag9 0x1000，
Task1 越过 G2/G3 并停在 G4 0x81700 wai_flg(9,0x800,2)，等待从未发出的 cmd09。
R148 找到 B 侧不发 cmd09 的根因：Task17（入口 0x137B12）首个循环前调用 0x139138，
其帧内 0x1391EC/0x1391EE/0x1391F0 执行 sys_dly_tsk(1)，但 B 默认无内核 tick，
停在该 int 永不返回（0x1391F2=0，0x137B60=0），Task17 永远不进 cmd09 分支 0x19EA1E。

沿用既有默认关开关组合（不改 C/H、不新增 env、不写 RAM、不伪造外部事件）：
  R147 的 A 诊断 G1 + B 侧 D300_CF=1 + D300_TIMER_TICK=1（周期 tick，默认 vec0x18/lvl0x08）
即可让 B 内核 tick 恢复、dly_tsk 返回、Task17 循环运行并走到 0x19EAA6 cmd09 分支；
真实 B cmd09 在 A 0x8262E 置 flag9 0x800 -> G4 自然解除，G5 flag9 0x200 自然解除，
Task1 返回 0x81362 -> 0x8136A 调用 0x818C4 -> 内部等待逐个返回后停在
0x8195E wai_flg(1,0x4000,2)（新阻塞 G6；0x81960=0，三个直接写者动态 0 命中）。

边界：诊断反事实（D300_CF=1 同时启用 CF/IDE 与 DMAC 模型，可能副作用；QEMU 周期 tick 是
默认关诊断源，不是已证明的自然硬件 tick）；不能宣称自然打通。
"""
import json
import os
import re
import shutil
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
B_BASE = 0x40000
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r148_btick_task17_cmd09_g4_818c4"
JSON_OUT = ART / "r148_btick_task17_cmd09_g4_818c4.json"
RUNTIME_B = 15.0
TICK_ENV = {
    "D300_CF": "1", "D300_TIMER_TICK": "1", "D300_TIMER_MS": "2",
    "D300_TIMER_VEC": "0x18", "D300_TIMER_LVL": "0x08", "D300_TIMER_MAX": "0",
}

Reporter = p147.Reporter


def scan_setflg_base(fw, base, flag_id, bits, lookback=20):
    sites = p129.load_sites(fw, base)
    found = []
    for i, (pc, mn, v, sz) in enumerate(sites):
        if mn != "int" or v.get("u8") != 64:
            continue
        regs = {}
        for j in range(i - 1, max(-1, i - lookback), -1):
            mpc, mmn, mv, msz = sites[j]
            if mmn.startswith("ldi:"):
                ri = mv.get("ri")
                vv = mv.get("i32", mv.get("i20", mv.get("i8", mv.get("i4"))))
                if ri is not None and ri not in regs:
                    regs[ri] = vv
        if regs.get(12) == 0xD0 and regs.get(4) == flag_id and regs.get(5) == bits:
            found.append(pc)
    return sorted(found)


def static_checks(rep, out, fwa, fwb):
    sa = p129.load_sites(fwa, A_BASE)
    bya = {pc: {"mn": mn, "v": v, "sz": sz} for pc, mn, v, sz in sa}
    sb = p129.load_sites(fwb, B_BASE)
    byb = {pc: {"mn": mn, "v": v, "sz": sz} for pc, mn, v, sz in sb}

    def ia(pc, mn, **kw):
        s = bya.get(pc)
        return bool(s and s["mn"] == mn and all(s["v"].get(k) == v for k, v in kw.items()))

    def ib(pc, mn, **kw):
        s = byb.get(pc)
        return bool(s and s["mn"] == mn and all(s["v"].get(k) == v for k, v in kw.items()))

    ok_s0 = (
        ib(0x137B56, "ldi:32", i32=0x139138, ri=12) and ib(0x137B5C, "call:d", ri=12)
        and ib(0x137B60, "ldi:32", i32=0x84A2, ri=12)
        and ib(0x139138, "stm1")
        and ib(0x1391EC, "ldi:8", i8=0xAB, ri=12) and ib(0x1391EE, "extsb")
        and ib(0x1391F0, "int", u8=64) and ib(0x1391F2, "nop")
    )
    rep.check("静态 S0：B Task17 入口 0x137B56 call 0x139138；0x139138 内 0x1391EC ldi:8 #0xAB,r12 "
              "+ 0x1391EE extsb + 0x1391F0 int 0x40（sys_dly_tsk(1)），下一 PC 0x1391F2 nop；"
              "循环头 0x137B60",
              ok_s0, {"dly_tsk_call": "0x137B5C call:d r12(0x139138)", "wait_int": "0x1391F0",
                      "next": "0x1391F2", "loop_head": "0x137B60"})
    out["s0_task17_dly_block"] = {
        "entry_call": "0x137B56 ldi:32 #0x139138,r12; 0x137B5C call:d r12 (Task17)",
        "dly_tsk": "0x1391EC ldi:8 #0xAB,r12; 0x1391EE extsb; 0x1391F0 int 0x40; next 0x1391F2 nop",
        "loop_head": "0x137B60",
    }

    ok_s1 = (
        ib(0x19EA1E, "stm1")
        and ib(0x19EA3C, "btsth", u4=8, ri=0) and ib(0x19EA3E, "beq")
        and ib(0x19EA5A, "ldi:8", i8=0x32, ri=1)
        and ib(0x19EAA6, "call:d", ri=12) and ib(0x19EAA8, "ldi:8", i8=9, ri=4)
        and ib(0x12E6F8, "st")
    )
    rep.check("静态 S1：B cmd09 分支 0x19EA1E 入口（0x19EA3C 早退守卫 bit3）、0x19EA5A tick 差阈值 0x32；"
              "0x19EAA6 call:d 0x12E6F8 延迟槽 0x19EAA8 ldi:8 #9,r4 = enqueue cmd09",
              ok_s1, {"guard": "0x19EA3C btsth #8,[0x9F58D098]; 0x19EA3E beq",
                      "threshold": "0x19EA5A ldi:8 #0x32,r1", "cmd09_call": "0x19EAA6 call:d; 0x19EAA8 r4=9"})
    out["s1_cmd09_branch"] = {
        "entry": "0x19EA1E stm1",
        "guard": "0x19EA3C btsth #8,[0x9F58D098]; 0x19EA3E beq skip",
        "threshold": "0x19EA5A ldi:8 #0x32,r1 (tick delta >= 0x32)",
        "cmd09": "0x19EAA6 call:d r12 -> 0x12E6F8; delay slot 0x19EAA8 ldi:8 #9,r4",
    }

    ok_s2 = (
        ia(0x81700, "int", u8=64) and ia(0x81702, "st")
        and ia(0x81708, "call") and ia(0x8170E, "btsth", u4=8)
        and ia(0x81720, "int", u8=64)
        and ia(0x81730, "extsb") and ia(0x81732, "int", u8=64)
        and ia(0x81742, "ret")
    )
    w800 = scan_setflg_base(fwa, A_BASE, 9, 0x800)
    w200 = scan_setflg_base(fwa, A_BASE, 9, 0x200)
    ok_s3 = (
        w800 == [0x8262E] and w200 == [0x822C0]
        and ia(0x822B6, "ldi:8", i8=9, ri=4) and ia(0x822B8, "ldi:20", i20=0x200, ri=5)
        and ia(0x822BC, "ldi:8", i8=0xD0, ri=12) and ia(0x822C0, "int", u8=64)
    )
    rep.check("静态 S2：Task1 G4 0x81700 wai_flg(9,0x800,2) 后 0x81702 返回；可选门 0x8170E btsth #8，"
              "0x81720 wai_flg(4,0x800,2)；G5 0x81730/0x81732 wai_flg(9,0x200,2)；0x81742 ret",
              ok_s2, {"g4": "0x81700", "opt": "0x81720", "g5": "0x81732", "ret": "0x81742"})
    rep.check("静态 S3：A 全镜像 flag9 0x800 唯一直接写者 0x8262E（slot4/cmd09）；"
              "flag9 0x200 唯一直接写者 0x822C0（0x822B6 ldi r4=9 / 0x822B8 r5=0x200 / r12=0xD0）",
              ok_s3, {"w800": [hex(x) for x in w800], "w200": [hex(x) for x in w200]})
    out["s2_task1_g4_g5_return"] = {
        "g4_wait": "0x81700 int 0x40; return 0x81702 st",
        "optional_gate": "0x8170E btsth #8; 0x81720 wai_flg(4,0x800,2)",
        "g5_wait": "0x81730 extsb; 0x81732 int 0x40 (wai_flg(9,0x200,2))",
        "ret": "0x81742 ret",
    }
    out["s3_flag9_800_200_writers"] = {"direct_9_800": [hex(x) for x in w800],
                                       "direct_9_200": [hex(x) for x in w200]}

    ok_s4 = (
        ia(0x81362, "mov", rj=9, ri=0) and ia(0x81368, "bne")
        and ia(0x8136A, "call", rel12=684) and ia(0x8136C, "call", rel12=790)
        and ia(0x819DE, "ldi:20", i20=0x3F40C, ri=0) and ia(0x819E2, "borl", u4=2, ri=0)
    )
    rep.check("静态 S4：Task1 从 0x81400 返回 0x81362 后 0x81368 bne；0x8136A call +684 -> 0x818C4；"
              "返回后 0x8136C call +790 -> 0x8199A；0x819DE/0x819E2 对 [0x3F40C] |= 2",
              ok_s4, {"call_818c4": "0x8136A rel12=684", "call_8199a": "0x8136C rel12=790",
                      "set_bit": "0x819DE ldi 0x3F40C,r0; 0x819E2 borl #2,r0"})
    out["s4_after_return"] = {
        "81362": "mov r9->r0; 0x81368 bne -> 0x81374",
        "call_818c4": "0x8136A call rel12=684 -> 0x818C4",
        "call_8199a": "0x8136C call rel12=790 -> 0x8199A",
        "flag_store": "0x819DE ldi 0x3F40C,r0; 0x819E2 borl #2,r0; [0x3F40C] |= 0x02",
    }

    ok_s5 = (
        ia(0x818EA, "int", u8=64) and ia(0x81910, "int", u8=64)
        and ia(0x81930, "int", u8=64) and ia(0x8194C, "int", u8=64)
        and ia(0x81950, "ldi:20", i20=0x4000, ri=6)
        and ia(0x81954, "ldi:8", i8=0xD2, ri=12)
        and ia(0x81958, "ldi:8", i8=1, ri=5)
        and ia(0x8195A, "ldi:8", i8=2, ri=7)
        and ia(0x8195C, "extsb") and ia(0x8195E, "int", u8=64)
        and ia(0x81960, "st")
        and ia(0x81962, "ldi:20", i20=0x8C712, ri=12) and ia(0x81966, "call:d", ri=12)
    )
    rep.check("静态 S5：0x818C4 内依次等待 flag9 0x100 (0x818EA)、flag9 0x10000 (0x81910)、"
              "flag6 0x1000 (0x81930)、flag6 0x100 (0x8194C)，随后 0x81950 r6=0x4000 / "
              "0x81958 r5=1 / 0x8195A r7=2 / 0x8195E int（wai_flg(1,0x4000,2)），"
              "返回 0x81960；再 0x81962 ldi 0x8C712 / 0x81966 call:d",
              ok_s5, {"g6_wait": "0x8195E wai_flg(1,0x4000,2)", "pending_call": "0x8C712"})
    out["s5_818c4_chain"] = {
        "waits": ["0x818EA flag9 0x100", "0x81910 flag9 0x10000", "0x81930 flag6 0x1000",
                  "0x8194C flag6 0x100", "0x8195E flag1 0x4000"],
        "g6_wait": "0x81950 ldi 0x4000,r6; 0x81954 ldi #0xD2,r12; 0x81958 r5=1; 0x8195A r7=2; "
                   "0x8195C extsb; 0x8195E int 0x40; next 0x81960 st",
        "after_g6": "0x81962 ldi:20 #0x8C712,r12; 0x81966 call:d r12 (r4=0); 0x8196E second call r4=1",
    }

    w4000 = scan_setflg_base(fwa, A_BASE, 1, 0x4000)
    w8000 = scan_setflg_base(fwa, A_BASE, 1, 0x8000)
    ok_s6 = (w4000 == [0xADFC2, 0xAF6B6, 0xB6664] and w8000 == [0x8C600])
    rep.check("静态 S6：A 全镜像 flag1 0x4000 直接写者恰 3 处 0xADFC2/0xAF6B6/0xB6664；"
              "flag1 0x8000 唯一写者 0x8C600（仅 r4=1 分支 0x8C79C 等待）",
              ok_s6, {"w4000": [hex(x) for x in w4000], "w8000": [hex(x) for x in w8000]})
    out["s6_flag1_writers"] = {"direct_1_4000": [hex(x) for x in w4000],
                               "direct_1_8000": [hex(x) for x in w8000]}


def _one(label, pc, tick, is_b):
    wb = dict(p147.ZERO_W_B)
    if tick:
        wb.update(TICK_ENV)
    ag = list(p147.MAIN_GLOBALS) + ["-global", f"fr-cpu.reglog-on-pc=0x{pc:X}",
                                    "-global", "fr-cpu.reglog-max=16"]
    bg = ["-global", f"fr-cpu.reglog-on-pc=0x{pc:X}", "-global", "fr-cpu.reglog-max=16"]
    b = SpiDuplexBridge(QEMU, FWA, FWB, runtime_b=RUNTIME_B, reg_pc="0x0AD316",
                        a_globals=ag, b_globals=bg, watch_a=p147.ZERO_W_A, watch_b=wb)
    r = b.run(label=label)
    txt = open(r["b_log"] if is_b else r["a_log"], errors="replace").read()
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


def _rr(h):
    return {str(k): hex(v) for k, v in h["regs"].items()} if h else None


def dynamic_checks(rep, out):
    if not (os.path.isfile(QEMU) and os.path.isfile(FWA) and os.path.isfile(FWB)):
        rep.info("skip", "缺 QEMU/固件，动态用例跳过")
        return

    jobs = [
        ("base_b_1391f2", 0x1391F2, False, True),
        ("b_1391f2_ret", 0x1391F2, True, True),
        ("b_137b60_loop", 0x137B60, True, True),
        ("b_19eaa6_cmd09", 0x19EAA6, True, True),
        ("b_12e6f8_enqueue", 0x12E6F8, True, True),
        ("a_8262e_setflag", 0x8262E, True, False),
        ("a_81700_g4_wait", 0x81700, True, False),
        ("a_81702_g4_ret", 0x81702, True, False),
        ("a_81720_opt_wait", 0x81720, True, False),
        ("a_81732_g5_wait", 0x81732, True, False),
        ("a_81742_ret", 0x81742, True, False),
        ("a_8136a_call818", 0x8136A, True, False),
        ("a_8136c_next", 0x8136C, True, False),
        ("a_8199a_next", 0x8199A, True, False),
        ("a_819de_flag", 0x819DE, True, False),
        ("a_818c4_entry", 0x818C4, True, False),
        ("a_8195e_g6_wait", 0x8195E, True, False),
        ("a_81960_g6_ret", 0x81960, True, False),
        ("a_adfc2_w", 0xADFC2, True, False),
        ("a_af6b6_w", 0xAF6B6, True, False),
        ("a_b6664_w", 0xB6664, True, False),
    ]
    results = {}
    with ThreadPoolExecutor(max_workers=4) as ex:
        futs = {ex.submit(_one, "r148_" + nm, pc, tick, is_b): nm for nm, pc, tick, is_b in jobs}
        for f in as_completed(futs):
            nm = futs[f]
            try:
                results[nm] = f.result()
            except Exception as e:  # pragma: no cover
                results[nm] = {"phase": None, "error": repr(e), "b_count": 0, "xfers": 0, "hits": []}
    out["dynamic_runs"] = {nm: {"phase": v["phase"], "error": v["error"], "b_count": v["b_count"],
                                "xfers": v["xfers"], "hits": len(v["hits"]), "first": _rr(v["hits"][0]) if v["hits"] else None}
                           for nm, v in results.items()}
    for nm, v in out["dynamic_runs"].items():
        print(f"  {nm}: hits={v['hits']} phase={v['phase']} b_count={v['b_count']}")

    def H(nm):
        return results[nm]["hits"]

    def clean(nm):
        return results[nm]["error"] is None and results[nm]["phase"] == "spi"

    # 对照：无 B tick 时 0x1391F2 不命中
    v = results["base_b_1391f2"]
    ok_d0 = clean("base_b_1391f2") and len(v["hits"]) == 0
    rep.check(f"动态 D0（15 s，无 B tick 对照）：B 0x1391F2 0 命中 → Task17 仍停在 0x1391F0 sys_dly_tsk(1)；"
              f"phase={v['phase']} b_count={v['b_count']}", ok_d0,
              {"hits": len(v["hits"]), "b_count": v["b_count"], "phase": v["phase"]})

    v = results["b_1391f2_ret"]
    ok_d1 = clean("b_1391f2_ret") and len(v["hits"]) >= 1
    rep.check(f"动态 D1（15 s，D300_CF=1+D300_TIMER_TICK=1）：B 0x1391F2 命中 {len(v['hits'])} → "
              f"dly_tsk(1) 返回，Task17 恢复运行；phase={v['phase']} b_count={v['b_count']}", ok_d1,
              {"hits": len(v["hits"]), "first": _rr(v["hits"][0]) if v["hits"] else None})
    v = results["b_137b60_loop"]
    ok_d2 = clean("b_137b60_loop") and len(v["hits"]) >= 16
    rep.check(f"动态 D2（15 s，有 tick）：B Task17 循环头 0x137B60 命中 {len(v['hits'])}（max=16 封顶）→ "
              f"Task17 主循环真实运行；phase={v['phase']} b_count={v['b_count']}", ok_d2,
              {"hits": len(v["hits"]), "first": _rr(v["hits"][0]) if v["hits"] else None})
    v = results["b_19eaa6_cmd09"]
    ok_d3 = clean("b_19eaa6_cmd09") and len(v["hits"]) == 1
    rep.check(f"动态 D3（15 s，有 tick）：B 0x19EAA6 cmd09 call:d 命中 1（延迟槽 0x19EAA8 ldi:8 #9,r4）→ "
              f"Task17 进入 cmd09 enqueue 分支；phase={v['phase']} b_count={v['b_count']}", ok_d3,
              {"hits": len(v["hits"]), "first": _rr(v["hits"][0]) if v["hits"] else None})
    v = results["b_12e6f8_enqueue"]
    seq = [h["regs"].get(4) for h in v["hits"]]
    ok_d4 = clean("b_12e6f8_enqueue") and len(v["hits"]) >= 9 and 9 in seq
    rep.check(f"动态 D4（15 s，有 tick）：B 0x12E6F8 enqueue 命中 {len(v['hits'])}，r4 序列 {seq} 含 9"
              f"（真实 cmd09 enqueue）；phase={v['phase']} b_count={v['b_count']}", ok_d4,
              {"r4_sequence": seq, "steps": [h["steps"] for h in v["hits"]]})
    v = results["a_8262e_setflag"]
    r0 = v["hits"][0]["regs"] if v["hits"] else {}
    ok_d5 = (clean("a_8262e_setflag") and len(v["hits"]) >= 1
             and r0.get(4) == 9 and r0.get(5) == 0x800 and r0.get(12) == 0xFFFFFFD0)
    rep.check(f"动态 D5（15 s，有 tick）：A 0x8262E（槽4/cmd09 回调 set_flg）命中 {len(v['hits'])}，"
              f"r4={hex(r0.get(4, 0))} r5={hex(r0.get(5, 0))} r12={hex(r0.get(12, 0))} → 真实 B cmd09 "
              f"自然置 flag9 0x800", ok_d5, {"hits": len(v["hits"]), "first": _rr(v["hits"][0]) if v["hits"] else None})
    v = results["a_81700_g4_wait"]
    r0 = v["hits"][0]["regs"] if v["hits"] else {}
    ok_d6 = (clean("a_81700_g4_wait") and len(v["hits"]) >= 1
             and r0.get(5) == 9 and r0.get(6) == 0x800 and r0.get(7) == 2)
    rep.check(f"动态 D6（15 s，有 tick）：A 0x81700 wai_flg(9,0x800,2) 命中 {len(v['hits'])}，"
              f"r6={hex(r0.get(6, 0))} r7={r0.get(7, 2)} → G4 被真实 B cmd09 自然解除", ok_d6,
              {"hits": len(v["hits"]), "first": _rr(v["hits"][0]) if v["hits"] else None})
    v = results["a_81702_g4_ret"]
    ok_d7 = clean("a_81702_g4_ret") and len(v["hits"]) >= 1
    rep.check(f"动态 D7（15 s，有 tick）：A 0x81702（0x81700 返回后 st）命中 {len(v['hits'])} → G4 已返回",
              ok_d7, {"hits": len(v["hits"]), "first": _rr(v["hits"][0]) if v["hits"] else None})
    v = results["a_81720_opt_wait"]
    r0 = v["hits"][0]["regs"] if v["hits"] else {}
    ok_d8 = clean("a_81720_opt_wait") and len(v["hits"]) >= 1 and r0.get(5) == 4 and r0.get(6) == 0x800
    rep.check(f"动态 D8（15 s，有 tick）：A 0x81720 wai_flg(4,0x800,2) 命中 {len(v['hits'])}，"
              f"r5={hex(r0.get(5, 27))} r6={hex(r0.get(6, 0))} → 可选门已进入并返回", ok_d8,
              {"hits": len(v["hits"]), "first": _rr(v["hits"][0]) if v["hits"] else None})
    v = results["a_81732_g5_wait"]
    r0 = v["hits"][0]["regs"] if v["hits"] else {}
    ok_d9 = clean("a_81732_g5_wait") and len(v["hits"]) >= 1 and r0.get(6) == 0x200 and r0.get(7) == 2
    rep.check(f"动态 D9（15 s，有 tick）：A 0x81732 wai_flg(9,0x200,2) 命中 {len(v['hits'])}，"
              f"r6={hex(r0.get(6, 0))} r7={r0.get(7, 0)} → G5 flag9 0x200 自然解除", ok_d9,
              {"hits": len(v["hits"]), "first": _rr(v["hits"][0]) if v["hits"] else None})
    v = results["a_81742_ret"]
    ok_d10 = clean("a_81742_ret") and len(v["hits"]) >= 1
    rep.check(f"动态 D10（15 s，有 tick）：A 0x81742 ret 命中 {len(v['hits'])} → 0x81400 返回 Task1", ok_d10,
              {"hits": len(v["hits"]), "first": _rr(v["hits"][0]) if v["hits"] else None})
    v1 = results["a_8136a_call818"]
    v2 = results["a_8136c_next"]
    v3 = results["a_8199a_next"]
    v4 = results["a_819de_flag"]
    ok_d11 = (clean("a_8136a_call818") and len(v1["hits"]) >= 1
              and clean("a_8136c_next") and len(v2["hits"]) == 0
              and clean("a_8199a_next") and len(v3["hits"]) == 0
              and clean("a_819de_flag") and len(v4["hits"]) == 0)
    rep.check(f"动态 D11（15 s，有 tick）：A 0x8136A call 0x818C4 命中 {len(v1['hits'])}，"
              f"但 0x8136C={len(v2['hits'])} / 0x8199A={len(v3['hits'])} / 0x819DE={len(v4['hits'])} → "
              f"Task1 尚未返回至 [0x3F40C]|=0x02", ok_d11,
              {"8136A": len(v1["hits"]), "8136C": len(v2["hits"]), "8199A": len(v3["hits"]), "819DE": len(v4["hits"])})
    v = results["a_818c4_entry"]
    ok_d12 = clean("a_818c4_entry") and len(v["hits"]) >= 1
    rep.check(f"动态 D12（15 s，有 tick）：A 0x818C4 入口命中 {len(v['hits'])} → Task1 已进入 0x818C4",
              ok_d12, {"hits": len(v["hits"]), "first": _rr(v["hits"][0]) if v["hits"] else None})
    v = results["a_8195e_g6_wait"]
    r0 = v["hits"][0]["regs"] if v["hits"] else {}
    ok_d13 = (clean("a_8195e_g6_wait") and len(v["hits"]) >= 1
              and r0.get(5) == 1 and r0.get(6) == 0x4000 and r0.get(7) == 2 and r0.get(12) == 0xFFFFFFD2)
    rep.check(f"动态 D13（15 s，有 tick）：A 0x8195E int 命中 {len(v['hits'])}，r5={hex(r0.get(5, 0))} "
              f"r6={hex(r0.get(6, 0))} r7={hex(r0.get(7, 0))} r12={hex(r0.get(12, 0))} → 新阻塞 G6="
              f"wai_flg(1,0x4000,2)（0x818C4 内前置等待均已通过）", ok_d13,
              {"hits": len(v["hits"]), "first": _rr(v["hits"][0]) if v["hits"] else None})
    v = results["a_81960_g6_ret"]
    ok_d14 = clean("a_81960_g6_ret") and len(v["hits"]) == 0
    rep.check(f"动态 D14（15 s，有 tick）：A 0x81960（0x8195E 下一 PC）0 命中 → G6 flag1 0x4000 未返回",
              ok_d14, {"hits": len(v["hits"]), "phase": v["phase"]})
    ws = [results[nm] for nm in ("a_adfc2_w", "a_af6b6_w", "a_b6664_w")]
    hy = [len(w["hits"]) for w in ws]
    ok_d15 = all(clean(nm) and len(results[nm]["hits"]) == 0 for nm in ("a_adfc2_w", "a_af6b6_w", "a_b6664_w"))
    rep.check(f"动态 D15（15 s，有 tick）：A flag1 0x4000 三个直接写者 0xADFC2/0xAF6B6/0xB6664 命中 {hy} → "
              f"当前窗口无写者唤醒 G6", ok_d15, {"hits": hy})

    oks = [ok_d0, ok_d1, ok_d2, ok_d3, ok_d4, ok_d5, ok_d6, ok_d7, ok_d8, ok_d9,
           ok_d10, ok_d11, ok_d12, ok_d13, ok_d14, ok_d15]
    summary = {
        "diagnostic_knobs": "R147 G1 + D300_CF=1 + D300_TIMER_TICK=1 (D300_TIMER_MS=2,VEC=0x18,LVL=0x08,MAX=0)",
        "baseline_1391f2": len(results["base_b_1391f2"]["hits"]),
        "tick_1391f2": len(results["b_1391f2_ret"]["hits"]),
        "tick_137b60": len(results["b_137b60_loop"]["hits"]),
        "tick_19eaa6": len(results["b_19eaa6_cmd09"]["hits"]),
        "tick_12e6f8_r4": seq,
        "a_8262e": len(results["a_8262e_setflag"]["hits"]),
        "a_81700": len(results["a_81700_g4_wait"]["hits"]),
        "a_81702": len(results["a_81702_g4_ret"]["hits"]),
        "a_81720": len(results["a_81720_opt_wait"]["hits"]),
        "a_81732": len(results["a_81732_g5_wait"]["hits"]),
        "a_81742": len(results["a_81742_ret"]["hits"]),
        "a_8136A": len(results["a_8136a_call818"]["hits"]),
        "a_8136C": len(results["a_8136c_next"]["hits"]),
        "a_8199A": len(results["a_8199a_next"]["hits"]),
        "a_819DE": len(results["a_819de_flag"]["hits"]),
        "a_818C4": len(results["a_818c4_entry"]["hits"]),
        "a_8195E": len(results["a_8195e_g6_wait"]["hits"]),
        "a_81960": len(results["a_81960_g6_ret"]["hits"]),
        "a_flag1_4000_writers": hy,
        "new_blocker": "G6 A 0x8195E wai_flg(1,0x4000,2)",
        "note": "Existing default-off diagnostic combination: R147 G1 + D300_CF=1 + D300_TIMER_TICK=1. "
                "No C/H change, no new env, no RAM write, no fake external event. D300_CF also creates CF/IDE and "
                "DMAC windows (possible side effects); QEMU periodic tick is a diagnostic source, not proven natural "
                "hardware tick. B tick starvation is dynamically shown to gate Task17 dly_tsk(1) -> cmd09. Not natural linkage.",
    }
    out["summary"] = summary
    rep.check("汇总：无 tick 时 B 0x1391F2=0；加既有 D300_CF+D300_TIMER_TICK 后 B dly_tsk 返回、Task17 循环运行、"
              "0x19EAA6 cmd09 入队（r4 序列含 9）；A 0x8262E 自然置 flag9 0x800 解除 G4，G5 解除，0x81400 返回；"
              "Task1 进 0x818C4 后停在 0x8195E wai_flg(1,0x4000,2)，0x81960=0，三个 flag1 0x4000 写者 0 命中；"
              "诊断反事实、不改 C/H、非自然打通", all(oks),
              {"failed": [jobs[i][0] for i, ok in enumerate(oks) if not ok]})
    out["d0_control_no_tick"] = {k: out["dynamic_runs"][k] for k in ("base_b_1391f2",)}


def main():
    rep = Reporter()
    out = {}
    print("== 静态/纯函数核验 ==")
    fwa = Path(FWA).read_bytes()
    fwb = Path(FWB).read_bytes()
    static_checks(rep, out, fwa, fwb)
    print("== 动态核验（15 s；无 tick 对照 + R147 G1 + D300_CF/D300_TIMER_TICK）==")
    dynamic_checks(rep, out)
    print(f"RESULT: {rep.passed} PASS / {rep.failed} FAIL")
    ART.mkdir(parents=True, exist_ok=True)
    JSON_OUT.write_text(json.dumps({
        "round": 148,
        "source": "user continuation '继续推进双固件联动' on KNOWN_ISSUES.md §1 P1; static + 15 s dynamic "
                  "counterfactual using R147 G1 plus existing default-off D300_CF=1 + D300_TIMER_TICK=1",
        "summary": "R148 identifies B kernel tick starvation as the blocker before cmd09: Task17 calls 0x139138 "
                   "whose frame executes 0x1391F0 sys_dly_tsk(1); with no B tick the int never returns "
                   "(baseline 0x1391F2=0). With existing default-off D300_CF=1 + D300_TIMER_TICK=1 (periodic tick "
                   "vec0x18) plus R147 A diagnostic G1, B dly_tsk returns (0x1391F2>=1), Task17 loop 0x137B60 runs, "
                   "0x19EAA6 cmd09 branch fires once, 0x12E6F8 enqueues r4=9; A slot4 callback 0x8262E sets "
                   "flag9 0x800, G4 0x81700 returns (0x81702=1), optional 0x81720 returns, G5 0x81732 returns, "
                   "0x81742 ret returns Task1 to 0x81362/0x8136A calling 0x818C4. Inside 0x818C4 waits pass and "
                   "Task1 stops at new blocker G6 0x8195E wai_flg(1,0x4000,2): 0x81960=0, Task1 never reaches "
                   "0x8136C/0x8199A/0x819DE and [0x3F40C] bit1 stays 0. All three direct flag1 0x4000 writers "
                   "(0xADFC2/0xAF6B6/0xB6664) are 0 hits in 15 s. Diagnostic counterfactual only; no C/H change; "
                   "D300_CF also enables CF/IDE and DMAC; not natural linkage.",
        "passed": rep.passed, "failed": rep.failed,
        "checks": rep.records, "data": out,
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0 if rep.failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())