#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 163: D300_A_D582 重武装/日志洪泛评估（只读取证）。

R154 留下的问题：默认关 D300_A_D582=1 下短期出现约 2.6k–2.9k 条 `FR-A-D582` 日志，
注释称“触发位保留导致中断洪泛，待评估边沿/arm 清除条件”。本轮从 C 模型与 A 侧固件
两侧评估洪泛来源、重武装环与终止条件：
  * C 模型没有 fired/armed 锁存，timer callback 只清 pending、置 regs[5] bit0、请求
    vec 0x1D；callback 自身不调用 update/timer_mod，不会自环重武装；
  * 固件 vec 0x1D ISR 0x080C24 取槽 0x3F050 并 call；槽 handler 0x0AE08A 先 call
    0xAF5E2，再在 [0x44C90] 高 nibble==2 支路 call 0xAF4A6，并把 0xAE08A 写回槽；
    0xAF4A6 在 0xAF558..0xAF570 反复写 0x582/0x585=0x10（并在 0xAF5CC 置 [0x583] bit0），
    每次写都触发 d300_a_d582_update 重新 timer_mod(now+200000ns)；
  * 0xAF5E2 的 [0x44C92] bit1 测试（0xAF5F0 btstl #1）成立时走 0xAF5FA..0xAF612
    清 0x582=0、0x585=0、槽 0x3F050=0；但 handler 在 state2 支路随后又重装槽并重写 0x585。

动态在既有 g4b 诊断组合（含 setflg-on-pc=0x81720）+ D300_A_D582=1 下做只读 reglog
（10 s、cap=8000、并发 4），另做 D582 关闭的 0 对照；不改默认 env/模型、无 RAM poke、
无 C/H 修改。所有 g4b/Task6 相关结论仍受 setflg-on-pc=0x81720 诊断边界约束，不代表
自然双固件联动已打通。
"""
import json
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
from fr_src_view import read_source  # Round 265 split-module source view

RUNTIME = 10.0
ART = REPO / "results/analysis/artifacts/r163_d582_rearm_and_log_flood_evaluation"
JSON_OUT = ART / "r163_d582_rearm_and_log_flood_evaluation.json"
SRC = REPO / "qemu-fr/hw/fr/nikon_d300.c"
BRIDGE_SRC = REPO / "qemu-fr/tools/d300_ab_bridge.py"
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


def _ag(pc, cap=8000):
    raw = p154._a_globals(pc, "g4b")
    out = []
    i = 0
    while i < len(raw):
        if raw[i] == "-global" and raw[i + 1].startswith("fr-cpu.reglog-max="):
            out += ["-global", f"fr-cpu.reglog-max={cap}"]
            i += 2
            continue
        out.append(raw[i])
        i += 1
    return out


def _one(label, pc, d582=True):
    wb = dict(p147.ZERO_W_B)
    wb.update(p154.TICK_ENV)
    wa = dict(p147.ZERO_W_A)
    if d582:
        wa["D300_A_D582"] = "1"
    b = SpiDuplexBridge(p154.QEMU, p154.FWA, str(REPO / "data" / "B3000111.bin"),
                        runtime_b=RUNTIME, reg_pc="0x0AD316",
                        a_globals=_ag(pc), watch_a=wa, watch_b=wb)
    r = b.run(label=label)
    lines = open(r["a_log"], errors="replace").read().splitlines()
    hits = p155._reg_hits(lines)
    d582_lines = [ln for ln in lines if "FR-A-D582" in ln]
    return {
        "phase": r.get("phase"), "error": r.get("error"), "b_count": r.get("b_count"),
        "hits": hits, "d582_count": len(d582_lines),
        "d582_first": d582_lines[0] if d582_lines else None,
    }


def static_checks(rep, out):
    src = read_source(SRC, errors="replace")
    bridge = read_source(BRIDGE_SRC, errors="replace")

    cb_start = src.index("static void d300_a_d582_timer_cb")
    cb_end = src.index("static void d300_a_d582_update", cb_start)
    cb = src[cb_start:cb_end]
    upd_start = cb_end
    upd_end = src.index("static uint64_t d300_a_d582_read", upd_start)
    upd = src[upd_start:upd_end]
    wr_start = upd_end
    wr_end = src.index("static const MemoryRegionOps d300_a_d582_ops", wr_start)
    wr = src[wr_start:wr_end]

    st_start = src.index("typedef struct D300AD582")
    st_end = src.index("} D300AD582;", st_start)
    st = src[st_start:st_end]
    s1 = (
        "int pending;" in st
        and "bool fired" not in st and "bool armed" not in st
        and "d->pending = 0;" in cb
        and "d->regs[5] |= 0x01u;" in cb
        and "fr_request_irq(d->env, 0x1D, 0x10);" in cb
        and 'qemu_log_mask(LOG_UNIMP, "FR-A-D582' in cb
        and "timer_mod" not in cb and "d300_a_d582_update" not in cb
        and "d->pending = 1;" in upd
        and "200000LL" in upd
        and "timer_mod(d->timer" in upd
        and "((d->regs[3] & 0x03u) == 0x03u) && (d->regs[5] & 0x10u)" in upd
        and "!(d->regs[5] & 0x01u)" in upd and "fr_cancel_irq(d->env, 0x1D)" in upd
        and "d300_a_d582_update(d);" in wr
    )
    rep.check("静态 S1：C 模型 D300AD582 只有 pending、无 fired/armed 锁存；timer_cb 清 pending、"
              "置 regs[5] bit0、fr_request_irq(0x1D,0x10) 并打 LOG_UNIMP 'FR-A-D582'，"
              "不调用 update/timer_mod；update 仅在写寄存器时按 trig=(regs[3]&3==3 && regs[5]&0x10) "
              "且 !pending 时单次 timer_mod(+200000ns)，!trig 时删 timer，且仅在 regs[5] bit0=0 时 cancel IRQ",
              s1, {"cb": cb.strip()[:500], "update": upd.strip()[:600]})
    out["s1_model_pending_only"] = {"ok": bool(s1)}

    fw = SRC_FW.read_bytes()
    sites = p129.load_sites(fw, 0x80000)
    by_pc = {pc: (mn, f, sz) for pc, mn, f, sz in sites}

    def is_i(pc, mn, **kw):
        if pc not in by_pc:
            return False
        m, f, _ = by_pc[pc]
        return m == mn and all(f.get(k) == v for k, v in kw.items())

    def t(pc):
        m, f, sz = by_pc[pc]
        return p129.rel_target(pc, sz, f)

    s2 = (
        is_i(0x80C2E, "ldi:20", ri=4, i20=0x3F050)
        and is_i(0x80C32, "ldi:20", ri=0, i20=0x585)
        and is_i(0x80C36, "bandl", u4=0xE, ri=0)
        and is_i(0x80C3C, "beq") and t(0x80C3C) == 0x80C44
        and is_i(0x80C40, "call") and is_i(0x80C44, "call")
    )
    rep.check("静态 S2：vec 0x1D ISR 0x080C24 取槽地址 0x3F050，0x080C32/0x080C36 清 [0x585] bit0，"
              "槽非空时 0x080C40 call 槽、否则 0x080C3C beq 跳过到 0x080C44 call 0x081336(ret)",
              s2, {hex(p): by_pc.get(p, (None,))[0] for p in (0x80C2E, 0x80C32, 0x80C36, 0x80C3C, 0x80C40, 0x80C44)})
    out["s2_isr"] = {"ok": bool(s2)}

    s3 = (
        is_i(0xAE08A, "stm1")
        and is_i(0xAE08C, "ldi:20", ri=9, i20=0x3F050)
        and is_i(0xAE098, "ldi:20", ri=12, i20=0xAF476)
        and is_i(0xAE09C, "call")
        and is_i(0xAE09E, "ldi:20", ri=12, i20=0xAF5E2)
        and is_i(0xAE0A2, "call:d", ri=12)
        and is_i(0xAE0A6, "ldub")
        and is_i(0xAE0AC, "lsr", u4=4)
        and is_i(0xAE0AE, "cmp", u4=2)
        and is_i(0xAE0B0, "bne") and t(0xAE0B0) == 0xAE104
        and is_i(0xAE0F6, "ldi:20", ri=0, i20=0xAE08A)
        and is_i(0xAE0FA, "ldi:20", ri=12, i20=0xAF4A6)
        and is_i(0xAE0FE, "call:d", ri=12)
        and is_i(0xAE100, "st", rj=9, ri=0)
        and is_i(0xAE102, "bra") and t(0xAE102) == 0xAE134
    )
    rep.check("静态 S3：槽 handler 0x0AE08A 先 0xAE098 call 0xAF476、0xAE09E/0xAE0A2 call:d 0xAF5E2；"
              "读 [0x44C90] 高 nibble，==2 支路（0xAE0AE cmp #2、0xAE0B0 bne→0xAE104）"
              "在 0xAE0F6 装 0xAE08A 到 r0、0xAE0FA 调 0xAF4A6 后于 0xAE100 把 0xAE08A 写回槽 0x3F050",
              s3, {"pcs": {hex(p): by_pc.get(p, (None,))[0] for p in
                           (0xAE08A, 0xAE098, 0xAE09E, 0xAE0A2, 0xAE0AE, 0xAE0F6, 0xAE0FA, 0xAE0FE, 0xAE100)}})
    out["s3_handler_rearm"] = {"ok": bool(s3)}

    s4 = (
        is_i(0xAF4A6, "stm1")
        and is_i(0xAF4A8, "ldi:20", ri=10, i20=0x44C90)
        and is_i(0xAF4B8, "ldub")
        and is_i(0xAF4C2, "ldi:8", i8=0x30, ri=1)
        and is_i(0xAF4C6, "stb")
        and is_i(0xAF558, "ldi:20", ri=0, i20=0x583)
        and is_i(0xAF55C, "bandh", u4=8, ri=0)
        and is_i(0xAF564, "ldi:20", ri=12, i20=0x582)
        and is_i(0xAF568, "sth", rj=12, ri=4)
        and is_i(0xAF56A, "ldi:8", i8=0x10, ri=0)
        and is_i(0xAF56C, "ldi:20", ri=12, i20=0x585)
        and is_i(0xAF570, "stb", rj=12, ri=0)
        and is_i(0xAF5CC, "ldi:20", ri=0, i20=0x583)
        and is_i(0xAF5D0, "borl", u4=1, ri=0)
        and is_i(0xAF5D8, "call")
    )
    rep.check("静态 S4：0xAF4A6 入口 0xAF4B8..0xAF4C6 把 [0x44C90] 高 nibble 写 0x30（→2→3 路径）；"
              "0xAF558..0xAF570 写 [0x582]=16 位值、[0x585]=0x10；0xAF5CC/0xAF5D0 置 [0x583] bit0 并 0xAF5D8 call 0xAF372",
              s4, {"pcs": {hex(p): by_pc.get(p, (None,))[0] for p in
                           (0xAF4A8, 0xAF4B8, 0xAF4C2, 0xAF558, 0xAF564, 0xAF568, 0xAF56C, 0xAF570, 0xAF5CC, 0xAF5D0)}})
    out["s4_af4a6_writes"] = {"ok": bool(s4)}

    s5 = (
        is_i(0xAF5E2, "ldi:20", ri=5, i20=0x44C90)
        and is_i(0xAF5EC, "mov", rj=5, ri=0)
        and is_i(0xAF5EE, "add", u4=2, ri=0)
        and is_i(0xAF5F0, "btstl", u4=1, ri=0)
        and is_i(0xAF5F2, "beq") and t(0xAF5F2) == 0xAF614
        and is_i(0xAF5F6, "bandl", u4=0xE, ri=5)
        and is_i(0xAF5FA, "ldi:20", ri=12, i20=0x582)
        and is_i(0xAF5FE, "sth", rj=12, ri=0)
        and is_i(0xAF600, "ldi:20", ri=12, i20=0x585)
        and is_i(0xAF604, "stb", rj=12, ri=0)
        and is_i(0xAF60E, "ldi:20", ri=12, i20=0x3F050)
        and is_i(0xAF612, "st", rj=12, ri=0)
        and is_i(0xAF614, "cmp")
    )
    rep.check("静态 S5：0xAF5E2 对 [0x44C92] 做 btstl #1（0xAF5F0），0xAF5F2 beq 跳过清除到 0xAF614；"
              "成立时走 0xAF5FA/0xAF5FE 清 0x582=0、0xAF600/0xAF604 清 0x585=0、0xAF60E/0xAF612 清槽 0x3F050=0；"
              "该清除块并不终止 handler 的 state2 重装支路",
              s5, {"pcs": {hex(p): by_pc.get(p, (None,))[0] for p in
                           (0xAF5E2, 0xAF5F0, 0xAF5F2, 0xAF5FA, 0xAF600, 0xAF60E, 0xAF612, 0xAF614)}})
    out["s5_af5e2_clear"] = {"ok": bool(s5)}

    s6 = (
        'if (d300_env_on("D300_A_D582"))' in src
        and "D300_A_D582" not in bridge
        and "memory_region_add_subregion_overlap" in src
        and 'qemu_log_mask(LOG_UNIMP, "FR-A-D582' in src
    )
    rep.check("静态 S6：器件仅在 d300_env_on(\"D300_A_D582\") 时实例化（默认关），"
              "bridge 中无 D300_A_D582 注入；FR-A-D582 日志仅来自 timer_cb 的逐事件 LOG_UNIMP，无速率限制",
              s6, {"source": str(SRC.relative_to(REPO))})
    out["s6_default_off_log"] = {"ok": bool(s6)}


def dynamic_checks(rep, out):
    jobs = [
        ("on_80C24", 0x80C24, True),
        ("on_AE0A2", 0xAE0A2, True),
        ("on_AE0FE", 0xAE0FE, True),
        ("on_AE11E", 0xAE11E, True),
        ("on_AF568", 0xAF568, True),
        ("on_AF570", 0xAF570, True),
        ("on_AF600", 0xAF600, True),
        ("on_AF612", 0xAF612, True),
        ("on_A7FC6", 0xA7FC6, True),
        ("off_80C24", 0x80C24, False),
        ("off_AF570", 0xAF570, False),
    ]
    results = {}
    with ThreadPoolExecutor(max_workers=4) as ex:
        futs = {ex.submit(_one, lab, pc, d582): lab for lab, pc, d582 in jobs}
        for f in as_completed(futs):
            lab = futs[f]
            try:
                results[lab] = f.result()
            except Exception as e:
                results[lab] = {"phase": "EXC", "error": repr(e), "b_count": None,
                                "hits": [], "d582_count": 0, "d582_first": None}

    trim = {}
    for lab, _, _ in jobs:
        r = results[lab]
        trim[lab] = {
            "phase": r["phase"], "error": r["error"], "b_count": r["b_count"],
            "nhits": len(r["hits"]), "d582_count": r["d582_count"],
            "d582_first": r["d582_first"],
            "hits": [{"steps": h["steps"],
                      "regs": {str(k): hex(v) for k, v in h["regs"].items()
                               if k in (0, 4, 5, 6, 9, 12)}} for h in r["hits"][:2]],
        }
    out["runs"] = trim

    def cnt(lab):
        return len(results[lab]["hits"])

    def d582(lab):
        return results[lab]["d582_count"]

    def near(a, b, tol=0.15):
        return a > 0 and b > 0 and abs(a - b) <= tol * max(a, b)

    bad = [lab for lab, _, _ in jobs
           if results[lab]["phase"] != "spi" or results[lab]["error"] is not None]
    rep.check("动态 D0：11 个 10 s 运行（9 个 D582 开 + 2 个 D582 关对照，并发 4）全部 phase=spi、error=None",
              not bad, {"bad": bad})
    out["d0_phase"] = {"ok": not bad, "bad": bad}

    on_isr = cnt("on_80C24")
    on_isr_d582 = d582("on_80C24")
    d1 = 500 <= on_isr <= 6000 and on_isr_d582 >= 500 and near(on_isr, on_isr_d582, 0.02)
    rep.check("动态 D1：D582 开时 vec 0x1D ISR 0x080C24 命中数与 FR-A-D582 日志数均在 500–6000 且 1:1 一致"
              "（±2%）→ 每次 timer 回调恰好一次 vec 0x1D ISR，日志洪泛即逐 timer 回调打印",
              d1, {"80C24": on_isr, "d582": on_isr_d582})
    out["on_isr"] = {"hits": on_isr, "d582": on_isr_d582}

    d2 = cnt("on_AE0FE") >= 500 and near(cnt("on_AE0FE"), d582("on_AE0FE"), 0.15)
    rep.check("动态 D2：D582 开时 handler state2 支路 0xAE0FE（call:d 0xAF4A6）命中数与日志数同量级"
              "（±15%）→ 每次 ISR 期间固件都进入重武装调用支路",
              d2, {"hits": cnt("on_AE0FE"), "d582": d582("on_AE0FE")})
    out["handler_state2"] = {"hits": cnt("on_AE0FE"), "d582": d582("on_AE0FE")}

    d3 = (cnt("on_AF568") >= 500 and cnt("on_AF570") >= 500
          and near(cnt("on_AF568"), d582("on_AF568"), 0.15)
          and near(cnt("on_AF570"), d582("on_AF570"), 0.15))
    rep.check("动态 D3：0xAF4A6 内重武装写点 0xAF568（[0x582] sth）与 0xAF570（[0x585]←0x10）"
              "各 ≥500 且与日志数 ±15% → 固件在每个事件周期重新写入 D582 触发寄存器",
              d3, {"AF568": cnt("on_AF568"), "AF568_d582": d582("on_AF568"),
                   "AF570": cnt("on_AF570"), "AF570_d582": d582("on_AF570")})
    out["rearm_writes"] = {"AF568": cnt("on_AF568"), "AF570": cnt("on_AF570")}

    d4 = (cnt("on_AF600") >= 500 and cnt("on_AF612") >= 500
          and near(cnt("on_AF600"), d582("on_AF600"), 0.15)
          and near(cnt("on_AF612"), d582("on_AF612"), 0.15))
    rep.check("动态 D4：0xAF5E2 清除块 0xAF600（[0x585]←0）与 0xAF612（槽 [0x3F050]←0）"
              "各 ≥500 且与日志数 ±15% → 清除块几乎每个事件都执行，但随后被 state2 支路重新写回，未终止本轮循环",
              d4, {"AF600": cnt("on_AF600"), "AF600_d582": d582("on_AF600"),
                   "AF612": cnt("on_AF612"), "AF612_d582": d582("on_AF612")})
    out["clear_block"] = {"AF600": cnt("on_AF600"), "AF612": cnt("on_AF612")}

    d5 = cnt("on_AE11E") >= 500 and near(cnt("on_AE11E"), d582("on_AE11E"), 0.15)
    rep.check("动态 D5：state3 支路 0xAE11E（0xAE10C..0xAE11A 置 [0x44C90] 高 nibble 后清槽）"
              "也 ≥500 且与日志数 ±15% → 高 nibble 3 支路与 state2 重装支路在事件流中并存，"
              "单看槽清除点不能作为洪泛终止条件",
              d5, {"AE11E": cnt("on_AE11E"), "d582": d582("on_AE11E")})
    out["handler_state3"] = {"hits": cnt("on_AE11E"), "d582": d582("on_AE11E")}

    d6 = cnt("on_A7FC6") == 1 and d582("on_A7FC6") >= 500
    rep.check("动态 D6：同一 D582 开配置下 Task6 case1 等待点 0xA7FC6 恰 1 次，而日志 ≥500 → "
              "D582 洪泛发生在 Task6 单次等待期间的主线/中断活动内，不是 Task6 循环造成的",
              d6, {"A7FC6": cnt("on_A7FC6"), "d582": d582("on_A7FC6")})
    out["task6_wait"] = {"hits": cnt("on_A7FC6"), "d582": d582("on_A7FC6")}

    d7 = (cnt("off_80C24") == 0 and cnt("off_AF570") <= 16
          and d582("off_80C24") == 0 and d582("off_AF570") == 0)
    rep.check("动态 D7：D582 关对照（其余 g4b/env 不变）0x80C24=0、日志=0、0xAF570 只有 ≤16 次基线写入"
              "（远小于开启时的数千次）→ 器件默认关零中断影响；D582 器件把 0xAF4A6 的少量基线写放大为自持重武装环",
              d7, {"80C24": cnt("off_80C24"), "AF570": cnt("off_AF570"),
                   "d582_80C24": d582("off_80C24"), "d582_AF570": d582("off_AF570")})
    out["off_control"] = {"80C24": cnt("off_80C24"), "AF570": cnt("off_AF570"),
                          "d582_80C24": d582("off_80C24"), "d582_AF570": d582("off_AF570")}


def main():
    rep = Reporter()
    out = {}
    print("== Round 163 static checks ==")
    static_checks(rep, out)
    print("== Round 163 dynamic (g4b + D300_A_D582=1；10 s；9 开 + 2 关；并发 4) ==")
    dynamic_checks(rep, out)
    before_summary = rep.passed
    rep.check("汇总：Round 163 静态 6 + 动态 8（D0..D7）= 14 项检查全部执行，且 0 FAIL",
              rep.failed == 0 and before_summary == 14, {"passed": rep.passed, "failed": rep.failed})
    out["checks"] = rep.records
    out["passed"] = rep.passed
    out["failed"] = rep.failed
    ART.mkdir(parents=True, exist_ok=True)
    JSON_OUT.write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"round163: {rep.passed} PASS / {rep.failed} FAIL -> {JSON_OUT}")
    return 0 if rep.failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())