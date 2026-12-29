#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 161: 追出 Task6 stacd=1 的启动上游——Task1 自身启动阶段 0x81360 调用 0x81400，
  经 0x81744 调度 0x8225E 延迟回调链（0x8225E→0x82278→0x82298→0x822B6），在 0x82298/0x822A2
   执行 sys_sta_tsk(6,1)。同一 Task1 后期 0x816D2 再发 sta_tsk(6,2) 必然 E_OBJ（0x816D4 r12=E_OBJ）。
静态 7 + 动态 14（D0..D13）+ 汇总 1；90 s、12 运行（10 reglog + 2 stw），并发 6。
沿用 R154/R159 g4b 配置（D300_A_D582=1）并剔除 setflg-on-pc/id/bits；不改默认 env/模型。
"""
import json
import struct
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
for extra in (REPO / "emu", REPO / "qemu-fr" / "tools"):
    if str(extra) not in sys.path:
        sys.path.insert(0, str(extra))

import probe_r129_step_state_machine as p129
import probe_r147_flag9_1000_cmd05_g4_81700 as p147
import probe_r154_d582_vec1d_g6_writer2 as p154
import probe_r155_task4_fe01_flag7_2000_blocker as p155
from d300_ab_bridge import SpiDuplexBridge

RUNTIME = 90.0
ART = REPO / "results/analysis/artifacts/r161_task1_boot_timer_chain_spawns_task6_stacd1"
JSON_OUT = ART / "r161_task1_boot_timer_chain_spawns_task6_stacd1.json"
SRC_FW = REPO / "data/A3000111.bin"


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
        self.records.append({"name": name, "pass": ok, "detail": d[:4000]})
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}" + (f" :: {d[:280]}" if not ok else ""))


def _one(label, pc, stw=None):
    wb = dict(p147.ZERO_W_B)
    wb.update(p154.TICK_ENV)
    wa = dict(p147.ZERO_W_A)
    wa["D300_A_D582"] = "1"
    raw_ag = p154._a_globals(pc, "g4b")
    ag = []
    i = 0
    while i < len(raw_ag):
        if raw_ag[i] == "-global" and (
            raw_ag[i + 1].startswith("fr-cpu.setflg-on-pc=")
            or raw_ag[i + 1].startswith("fr-cpu.setflg-id=")
            or raw_ag[i + 1].startswith("fr-cpu.setflg-bits=")
        ):
            i += 2
            continue
        ag.append(raw_ag[i])
        i += 1
    if stw:
        ag = ag + [
            "-global", f"fr-cpu.stw-addr=0x{stw[0]:X}",
            "-global", f"fr-cpu.stw-len={stw[1]}",
            "-global", "fr-cpu.stw-max=60000",
        ]
    b = SpiDuplexBridge(p154.QEMU, p154.FWA, str(REPO / "data" / "B3000111.bin"),
                        runtime_b=RUNTIME, reg_pc="0x0AD316",
                        a_globals=ag, watch_a=wa, watch_b=wb)
    r = b.run(label=label)
    lines = open(r["a_log"], errors="replace").read().splitlines()
    hits = p155._reg_hits(lines)
    ev = p155._stw_events(lines) if stw else []
    return {
        "phase": r.get("phase"), "error": r.get("error"), "b_count": r.get("b_count"),
        "hits": hits, "stw": ev,
    }


def _h0(res, lab):
    hs = res[lab]["hits"]
    return hs[0] if hs else {}


def _hregs(res, lab):
    h = _h0(res, lab)
    return h.get("regs", {}) if h else {}


def static_checks(rep, out):
    fw = SRC_FW.read_bytes()
    sites = p129.load_sites(fw, 0x80000)
    by_pc = {pc: (mn, f, sz) for pc, mn, f, sz in sites}

    def is_i(pc, mn, **kw):
        if pc not in by_pc:
            return False
        m, f, _ = by_pc[pc]
        if m != mn:
            return False
        return all(f.get(k) == v for k, v in kw.items())

    def tgt(pc):
        m, f, sz = by_pc[pc]
        return p129.rel_target(pc, sz, f)

    # S1 Task1 早期 0x81360 调用 0x81400
    s1 = (is_i(0x8135A, "ldi:8", ri=5, i8=2) and is_i(0x8135C, "cmp", u4=0, ri=8)
          and is_i(0x8135E, "bne") and tgt(0x8135E) == 0x81378
          and is_i(0x81360, "call") and tgt(0x81360) == 0x81400
          and is_i(0x8133A, "stm1") and is_i(0x813FE, "ret"))
    rep.check("静态 S1：Task1（0x8133A）在 0x8135C cmp #0,r8 / 0x8135E bne→0x81378 的闸门后，"
              "于 0x81360 call→0x81400（r8=0 时必走）",
              s1, {"tgt81360": hex(tgt(0x81360))})
    out["s1_task1_call_81400"] = {"ok": bool(s1), "tgt": hex(tgt(0x81360))}

    # S2 0x81400 初始化 flag 并调度 0x8225E（delay=0xC）
    s2 = (is_i(0x8140E, "ldi:8", ri=4, i8=4) and is_i(0x81410, "ldi:32", ri=5, i32=0xFFFFDFFF)
          and is_i(0x81416, "ldi:8", ri=12, i8=0xD1) and is_i(0x8141A, "int", u8=0x40)
          and is_i(0x81438, "ldi:8", ri=4, i8=2) and is_i(0x8143A, "ldi:20", ri=5, i20=0x4000)
          and is_i(0x81444, "ldi:8", ri=4, i8=6) and is_i(0x81446, "ldi:20", ri=5, i20=0x1000)
          and is_i(0x81450, "ldi:8", ri=4, i8=9) and is_i(0x81452, "ldi:8", ri=5, i8=4)
          and is_i(0x8145A, "ldi:8", ri=4, i8=1) and is_i(0x8145C, "ldi:8", ri=5, i8=0xC)
          and is_i(0x8145E, "ldi:20", ri=6, i20=0x8225E) and is_i(0x81462, "call")
          and tgt(0x81462) == 0x81744)
    rep.check("静态 S2：0x81400 先 clr_flg(4,~0x2000)/set_flg(2,0x4000)/set_flg(6,0x1000)/set_flg(9,4)，"
              "再 0x8145A r4=1/r5=0xC/r6=0x8225E/0x81462 call→0x81744 调度 0x8225E",
              s2, {"tgt81462": hex(tgt(0x81462))})
    out["s2_init_schedules_8225e"] = {"ok": bool(s2), "tgt": hex(tgt(0x81462))}

    # S3 0x81744 定时回调调度器
    s3 = (is_i(0x81744, "ldi:20", ri=7, i20=0x3F404) and is_i(0x81748, "cmp", u4=1, ri=4)
          and is_i(0x8174A, "bne") and tgt(0x8174A) == 0x8175C
          and is_i(0x8174C, "ldi:20", ri=12, i20=0x417F0) and is_i(0x81750, "sth")
          and is_i(0x81752, "ldi:20", ri=12, i20=0x417EC) and is_i(0x81756, "st")
          and is_i(0x81758, "borl", u4=2, ri=7) and is_i(0x8175A, "bra")
          and tgt(0x8175A) == 0x8175E and is_i(0x8175C, "bandl", u4=0xD, ri=7)
          and is_i(0x8175E, "ret"))
    rep.check("静态 S3：0x81744 在 r4=1 时 [0x417F0]=r5（倒计时）、[0x417EC]=r6（回调），"
              "[0x3F404] |= 0x2（bit1 使能）；否则 [0x3F404] &= ~0x2",
              s3)
    out["s3_scheduler_81744"] = {"ok": bool(s3)}

    # S4 0x80588 定时分发 0x8223A；0x8223A 递减并在 0 时调 [0x417EC]
    s4 = (is_i(0x80592, "ldi:20", ri=9, i20=0x3F40E) and is_i(0x80596, "ldi:20", ri=10, i20=0x3F404)
          and is_i(0x80602, "btstl", u4=2, ri=10) and is_i(0x80604, "beq")
          and tgt(0x80604) == 0x8060C and is_i(0x80606, "ldi:20", ri=12, i20=0x8223A)
          and is_i(0x8060A, "call")
          and is_i(0x8223A, "ldi:20", ri=4, i20=0x417F0) and is_i(0x82240, "lduh")
          and is_i(0x82242, "add2") and is_i(0x82244, "sth") and is_i(0x82246, "lduh")
          and is_i(0x82248, "cmp", u4=0, ri=0) and is_i(0x8224A, "bne")
          and tgt(0x8224A) == 0x8225A and is_i(0x8224C, "ldi:20", ri=0, i20=0x3F404)
          and is_i(0x82250, "bandl", u4=0xD, ri=0)
          and is_i(0x82252, "ldi:20", ri=12, i20=0x417EC) and is_i(0x82256, "ld")
          and is_i(0x82258, "call")
          and struct.unpack_from(">I", fw, 0xFFF50 - 0x80000)[0] == 0x80588)
    rep.check("静态 S4：0x80588（字表 0xFFF50 指向它）在 0x80602 btstl #2,[0x3F404] 后 0x80606→0x8223A；"
              "0x8223A 对 [0x417F0] 减 1，归零后取 [0x417EC] 并 call r0（r4=0x417F0 处状态掩码 [0x3F404]&=0xD）",
              s4)
    out["s4_timer_dispatch"] = {"ok": bool(s4)}

    # S5 延迟回调链
    s5 = (is_i(0x8225E, "st") and is_i(0x82260, "ldi:20", ri=12, i20=0xCF4AA)
          and is_i(0x82264, "call") and is_i(0x82266, "ldi:20", ri=6, i20=0x82278)
          and is_i(0x8226A, "ldi:8", ri=4, i8=1) and is_i(0x8226C, "ldi:20", ri=12, i20=0x81744)
          and is_i(0x82270, "call:d") and is_i(0x82272, "ldi:8", ri=5, i8=10)
          and is_i(0x82278, "ldi:20", ri=5, i20=0x400) and is_i(0x8227C, "ldi:8", ri=12, i8=0xD0)
          and is_i(0x82280, "ldi:8", ri=4, i8=9) and is_i(0x82284, "int", u8=0x40)
          and is_i(0x82286, "ldi:20", ri=6, i20=0x82298)
          and is_i(0x8228A, "ldi:8", ri=4, i8=1) and is_i(0x8228C, "ldi:20", ri=12, i20=0x81744)
          and is_i(0x82290, "call:d") and is_i(0x82292, "ldi:8", ri=5, i8=8)
          and is_i(0x82298, "ldi:8", ri=12, i8=0xE9) and is_i(0x8229C, "ldi:8", ri=4, i8=6)
          and is_i(0x8229E, "ldi:8", ri=5, i8=1) and is_i(0x822A2, "int", u8=0x40)
          and is_i(0x822A4, "ldi:20", ri=6, i20=0x822B6)
          and is_i(0x822A8, "ldi:8", ri=4, i8=1) and is_i(0x822AA, "ldi:20", ri=12, i20=0x81744)
          and is_i(0x822AE, "call:d") and is_i(0x822B0, "ldi:8", ri=5, i8=0x1E)
          and is_i(0x822B6, "ldi:8", ri=4, i8=9) and is_i(0x822B8, "ldi:20", ri=5, i20=0x200)
          and is_i(0x822BC, "ldi:8", ri=12, i8=0xD0) and is_i(0x822BE, "extsb")
          and is_i(0x822C0, "int", u8=0x40))
    rep.check("静态 S5：延迟链 0x8225E→(delay 10)0x82278 set_flg(9,0x400)→(delay 8)0x82298 "
              "sta_tsk(6,1)@0x822A2→(delay 30)0x822B6 set_flg(9,0x200)",
              s5)
    out["s5_delayed_chain"] = {"ok": bool(s5)}

    # S6 Task1 后期仍发 sta_tsk(6,2)
    s6 = (is_i(0x816CA, "ldi:8", ri=4, i8=6) and is_i(0x816CC, "ldi:8", ri=5, i8=2)
          and is_i(0x816CE, "ldi:8", ri=12, i8=0xE9) and is_i(0x816D2, "int", u8=0x40)
          and is_i(0x816D4, "ldi:20", ri=0, i20=0x45571) and is_i(0x816D8, "borh", u4=8))
    rep.check("静态 S6：同一 Task1 后期 0x816CA..0x816D2 仍发 sta_tsk(6,2)（r4=6/r5=2/r12=0xE9），"
              "随后 0x816D4/0x816D8 置 [0x45571] bit7",
              s6)
    out["s6_task1_later_sta62"] = {"ok": bool(s6)}

    # S7 Task6 入口与等待点
    s7 = (is_i(0xA6A30, "stm1") and is_i(0xA6CB2, "cmp", u4=2)
          and is_i(0xA7FB8, "ldi:20", ri=6, i20=0x780) and is_i(0xA7FBC, "ldi:8", ri=12, i8=0xD2)
          and is_i(0xA7FC0, "ldi:8", ri=5, i8=4) and is_i(0xA7FC2, "ldi:8", ri=7, i8=2)
          and is_i(0xA7FC6, "int", u8=0x40))
    rep.check("静态 S7：Task6 入口 0xA6A30 与 0xA7FC6 wai_flg(4,0x780,2)（r5=4/r6=0x780/r7=2/r12=0xD2）",
              s7)
    out["s7_task6_entry_wait"] = {"ok": bool(s7)}


def dynamic_checks(rep, out):
    jobs = [
        ("a81360", 0x81360, None),
        ("a81462", 0x81462, None),
        ("a8225e", 0x8225E, None),
        ("a82284", 0x82284, None),
        ("a82298", 0x82298, None),
        ("a822a2", 0x822A2, None),
        ("a822c0", 0x822C0, None),
        ("a6a30", 0xA6A30, None),
        ("a816d2", 0x816D2, None),
        ("a816d4", 0x816D4, None),
        ("stw_sched", 0x822A2, (0x417EC, 0x8)),
        ("stw_flag9", 0x822A2, (0x45CC0, 0x10)),
    ]
    results = {}
    with ThreadPoolExecutor(max_workers=6) as ex:
        futs = {ex.submit(_one, lab, pc, stw): lab for lab, pc, stw in jobs}
        for f in as_completed(futs):
            lab = futs[f]
            try:
                results[lab] = f.result()
            except Exception as e:
                results[lab] = {"phase": "EXC", "error": repr(e), "b_count": None,
                                "hits": [], "stw": []}

    trim = {}
    for lab, _, _ in jobs:
        r = results[lab]
        trim[lab] = {
            "phase": r["phase"], "error": r["error"], "b_count": r["b_count"],
            "nhits": len(r["hits"]),
            "hits": [{"steps": h["steps"],
                      "regs": {str(k): hex(v) for k, v in h["regs"].items()
                               if k in (4, 5, 6, 7, 8, 12)}} for h in r["hits"][:3]],
            "stw": [{"pc": hex(e["pc"]), "addr": hex(e["addr"]), "old": hex(e["old"]),
                     "new": hex(e["new"]), "steps": e["steps"]}
                    for e in r["stw"] if e["new"] != 0 or e["old"] != 0][:80],
        }
    out["runs"] = trim

    def cnt(lab):
        return len(results[lab]["hits"])

    def step(lab):
        h = _h0(results, lab)
        return h.get("steps") if h else None

    bad = [lab for lab, _, _ in jobs if results[lab]["phase"] != "spi" or results[lab]["error"] is not None]
    rep.check("动态 D0：12 个 90 s 运行（10 reglog + 2 stw，并发 6）全部 phase=spi、error=None（未改默认 env/模型）",
              not bad, {"bad": bad})

    r1 = _hregs(results, "a81360")
    d1 = (cnt("a81360") >= 1 and r1.get(5) == 2 and r1.get(8) == 0)
    rep.check("动态 D1：reglog 0x81360 命中≥1（r8=0/r5=2）→ Task1 进入 0x81400 启动初始化调用",
              d1, {"hits": cnt("a81360"), "regs": {k: hex(v) for k, v in r1.items()}})

    r2 = _hregs(results, "a81462")
    d2 = (cnt("a81462") >= 1 and r2.get(4) == 1 and r2.get(5) == 0xC
          and r2.get(6) == 0x8225E)
    rep.check("动态 D2：reglog 0x81462 命中≥1（r4=1/r5=0xC/r6=0x8225E）→ 0x81400 确实"
              "调度 0x8225E（delay=0xC）",
              d2, {"hits": cnt("a81462"), "regs": {k: hex(v) for k, v in r2.items()}})

    d3 = cnt("a8225e") >= 1
    rep.check("动态 D3：reglog 0x8225E 命中≥1 → 延迟回调 0x8225E 实际被 0x8223A 调度执行",
              d3, {"hits": cnt("a8225e"), "steps": step("a8225e")})

    r4 = _hregs(results, "a82284")
    d4 = (cnt("a82284") >= 1 and r4.get(4) == 9 and r4.get(5) == 0x400
          and (r4.get(12, 0) & 0xFF) == 0xD0)
    rep.check("动态 D4：reglog 0x82284 命中≥1（r4=9/r5=0x400/r12=0xD0）→ 0x82278 真正执行 "
              "set_flg(9,0x400)",
              d4, {"hits": cnt("a82284"), "regs": {k: hex(v) for k, v in r4.items()}})

    d5 = cnt("a82298") >= 1
    rep.check("动态 D5：reglog 0x82298 命中≥1 → 第二段延迟回调 0x82278 继续调度 0x82298",
              d5, {"hits": cnt("a82298")})

    r6 = _hregs(results, "a822a2")
    d6 = (cnt("a822a2") >= 1 and r6.get(4) == 6 and r6.get(5) == 1
          and (r6.get(12, 0) & 0xFF) == 0xE9)
    rep.check("动态 D6：reglog 0x822A2 命中≥1（r4=6/r5=1/r12 low=0xE9）→ 0x82298 发出 sta_tsk(6,1)",
              d6, {"hits": cnt("a822a2"), "regs": {k: hex(v) for k, v in r6.items()}})

    r7 = _hregs(results, "a822c0")
    d7 = (cnt("a822c0") >= 1 and r7.get(4) == 9 and r7.get(5) == 0x200
          and (r7.get(12, 0) & 0xFF) == 0xD0)
    rep.check("动态 D7：reglog 0x822C0 命中≥1（r4=9/r5=0x200/r12=0xD0）→ 第三段回调 0x822B6 执行 "
              "set_flg(9,0x200)",
              d7, {"hits": cnt("a822c0"), "regs": {k: hex(v) for k, v in r7.items()}})

    r8 = _hregs(results, "a6a30")
    d8 = (cnt("a6a30") >= 1 and r8.get(4) == 1)
    rep.check("动态 D8：reglog 0xA6A30（Task6 入口）命中≥1 且 r4=1 → 该延迟链启动的 Task6 以 stacd=1 运行",
              d8, {"hits": cnt("a6a30"), "regs": {k: hex(v) for k, v in r8.items()}})

    r9 = _hregs(results, "a816d2")
    d9 = (cnt("a816d2") >= 1 and r9.get(4) == 6 and r9.get(5) == 2
          and (r9.get(12, 0) & 0xFF) == 0xE9)
    rep.check("动态 D9：reglog 0x816D2 命中≥1（r4=6/r5=2/r12 low=0xE9）→ Task1 后期仍尝试 sta_tsk(6,2)",
              d9, {"hits": cnt("a816d2"), "regs": {k: hex(v) for k, v in r9.items()}})

    r10 = _hregs(results, "a816d4")
    d10 = (cnt("a816d4") >= 1 and r10.get(12) == 0xFFFFFFC1)
    rep.check("动态 D10：reglog 0x816D4 命中≥1 且 r12=0xFFFFFFC1（E_OBJ）→ sta_tsk(6,2) 被拒",
              d10, {"hits": cnt("a816d4"), "regs": {k: hex(v) for k, v in r10.items()}})

    order = ["a81360", "a81462", "a8225e", "a82284", "a82298", "a822a2",
             "a822c0", "a6a30", "a816d2"]
    steps = {lab: step(lab) for lab in order}
    # 每个 PC 是独立运行，step 存在小幅跨运行漂移；只对间隔明确的阶段做严格不等式，
    # 0x82298/0x822A2 属同一延迟回调瞬间，用同一窗口（<10m）约束。
    phase_ok = (
        steps["a81360"] is not None and steps["a81462"] is not None
        and steps["a81360"] < 1_000_000 and steps["a81462"] < 1_000_000
        and steps["a8225e"] is not None and steps["a82284"] is not None
        and steps["a82298"] is not None and steps["a822a2"] is not None
        and steps["a6a30"] is not None and steps["a822c0"] is not None
        and steps["a816d2"] is not None
        and 10_000_000 < steps["a8225e"] < steps["a82284"] < 200_000_000
        and all(40_000_000 < steps[k] < 200_000_000
                for k in ("a82284", "a82298", "a822a2", "a6a30"))
        and 200_000_000 < steps["a822c0"] < 500_000_000
        and steps["a816d2"] > 2_000_000_000
        and abs(steps["a82298"] - steps["a822a2"]) < 25_000_000)
    rep.check("动态 D11：阶段窗口成立——启动调用 0x81360/0x81462 <1e6；回调链 0x8225E(1e7–2e8)→"
              "0x82284/0x82298/0x822A2/Task6 入口(4e7–2e8)→0x822C0(2e8–5e8)；Task1 后期 0x816D2 >2e9；"
              "0x82298 与 0x822A2 同阶段（差<25m，容忍独立运行 step 漂移）",
              phase_ok, {"steps": {k: v for k, v in steps.items()}})

    ev_s = results["stw_sched"]["stw"]
    ev_ptr = [e for e in ev_s if e["addr"] == 0x417EC]
    ptr_vals = {e["new"] for e in ev_ptr}
    d12 = (results["stw_sched"]["phase"] == "spi"
           and {0x8225E, 0x82278, 0x82298, 0x822B6}.issubset(ptr_vals))
    rep.check("动态 D12：stw [0x417EC..0x417F4) 见回调指针依次写入 0x8225E/0x82278/0x82298/0x822B6 → "
              "调度器回调链闭环",
              d12, {"events": len(ev_s), "ptrs": [hex(v) for v in sorted(ptr_vals)],
                    "sample": [(e["pc"], e["addr"], e["old"], e["new"]) for e in ev_s[:16]]})

    ev_f9 = [e for e in results["stw_flag9"]["stw"] if e["addr"] == 0x45CC0]
    new_vals = [e["new"] for e in ev_f9]
    d13 = (results["stw_flag9"]["phase"] == "spi"
           and any(v & 0x400 for v in new_vals) and any(v & 0x200 for v in new_vals))
    rep.check("动态 D13：stw flag9 pattern 0x45CC0 见 0x400 与 0x200 置位 → 0x82278/0x822B6 的 "
              "set_flg(9,...) 自然生效",
              d13, {"events": len(ev_f9), "vals": [hex(v) for v in new_vals[:12]],
                    "sample": [(hex(e["pc"]), hex(e["steps"]), hex(e["new"])) for e in ev_f9[:12]]})

    out["summary"] = {
        "order_steps": steps,
        "sched_ptrs": [hex(v) for v in sorted(ptr_vals)],
        "flag9_vals": [hex(v) for v in new_vals[:12]],
        "a816d4_r12": hex(r10.get(12, 0)),
    }


def main():
    rep = Reporter()
    out = {}
    print("== Round 161 static checks ==")
    static_checks(rep, out)
    print("== Round 161 dynamic (g4b + D582；剔除 setflg-on-pc；90 s；12 运行；并发 6) ==")
    dynamic_checks(rep, out)
    before_summary = rep.passed
    rep.check("汇总：Round 161 静态 7 + 动态 14（D0..D13）= 21 项检查全部执行，且 0 FAIL",
              rep.failed == 0 and before_summary == 21, {"passed": rep.passed, "failed": rep.failed})
    out["checks"] = rep.records
    out["passed"] = rep.passed
    out["failed"] = rep.failed
    ART.mkdir(parents=True, exist_ok=True)
    JSON_OUT.write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"round161: {rep.passed} PASS / {rep.failed} FAIL -> {JSON_OUT}")
    return 0 if rep.failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
