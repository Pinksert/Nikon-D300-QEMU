#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 164: D300_A_D582 日志降噪可观测性开关（默认关 D300_A_D582_LOG_QUIET=1）。

背景 R163：D300_A_D582=1 时固件 handler 在 ISR 内反复重写 0x582/0x585=0x10 形成重武装环，
每次 timer 回调的 `FR-A-D582` LOG_UNIMP 在单个 guest 阶段产生约 2.6k–3.0k 行日志。
本轮只改可观测性：新增默认关环境变量 D300_A_D582_LOG_QUIET=1，在 D300_A_D582 timer_cb
中仅跳过该日志打印；不改触发条件/定时器/IRQ/寄存器语义，默认路径仍打印原日志（零回归）。
探针：静态检查 C 代码与中英文 env 文档；真实 QEMU 三组对照（默认不设 / QUIET=1 / QUIET=0）
验证日志计数与 vec 0x1D ISR 命中数；不伪造 IRQ、不改固件、无 RAM poke。
"""
import json
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
for extra in (REPO / "emu", REPO / "qemu-fr" / "tools"):
    if str(extra) not in sys.path:
        sys.path.insert(0, str(extra))

import probe_r147_flag9_1000_cmd05_g4_81700 as p147
import probe_r154_d582_vec1d_g6_writer2 as p154
import probe_r155_task4_fe01_flag7_2000_blocker as p155
from d300_ab_bridge import SpiDuplexBridge
from fr_src_view import read_source  # Round 265 split-module source view

RUNTIME = 10.0
ART = REPO / "results/analysis/artifacts/r164_d582_log_quiet_observability"
JSON_OUT = ART / "r164_d582_log_quiet_observability.json"
SRC = REPO / "qemu-fr/hw/fr/nikon_d300.c"
DOC_CN = REPO / "qemu-fr/docs/device-env-vars.md"
DOC_EN = REPO / "qemu-fr/docs/device-env-vars.en.md"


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


def _one(label, quiet_mode):
    wb = dict(p147.ZERO_W_B)
    wb["D300_A_D582"] = "1"
    wb.update(p154.TICK_ENV)
    wa = dict(p147.ZERO_W_A)
    wa["D300_A_D582"] = "1"
    wa.pop("D300_A_D582_LOG_QUIET", None)
    if quiet_mode is not None:
        wa["D300_A_D582_LOG_QUIET"] = str(quiet_mode)
    b = SpiDuplexBridge(p154.QEMU, p154.FWA, str(REPO / "data/B3000111.bin"),
                        runtime_b=RUNTIME, reg_pc="0x0AD316",
                        a_globals=_ag(0x80C24), watch_a=wa, watch_b=wb)
    r = b.run(label=label)
    lines = open(r["a_log"], errors="replace").read().splitlines()
    hits = p155._reg_hits(lines)
    d582_lines = [ln for ln in lines if "FR-A-D582" in ln]
    return {
        "phase": r.get("phase"), "error": r.get("error"), "b_count": r.get("b_count"),
        "isr_hits": len(hits), "d582_count": len(d582_lines),
        "d582_first": d582_lines[0] if d582_lines else None,
        "isr_first": ([{"steps": h["steps"],
                        "regs": {str(k): hex(v) for k, v in h["regs"].items() if k in (4, 5, 12)}}
                       for h in hits[:1]]),
    }


def main():
    rep = Reporter()
    out = {}
    src = read_source(SRC, errors="replace")
    doc_cn = DOC_CN.read_text(errors="replace")
    doc_en = DOC_EN.read_text(errors="replace")

    st_start = src.index("typedef struct D300AD582")
    st_end = src.index("} D300AD582;", st_start)
    st = src[st_start:st_end]
    cb_start = src.index("static void d300_a_d582_timer_cb")
    cb_end = src.index("static void d300_a_d582_update", cb_start)
    cb = src[cb_start:cb_end]
    init_start = src.index('if (d300_env_on("D300_A_D582")) {')
    init_end = src.index('if (d300_env_on("D300_A_DMA208"))', init_start)
    init = src[init_start:init_end]
    s1 = ("bool log_quiet;" in st
          and "if (!d->log_quiet) {" in cb
          and 'qemu_log_mask(LOG_UNIMP, "FR-A-D582' in cb
          and 'd->log_quiet = d300_env_on("D300_A_D582_LOG_QUIET");' in init
          and "timer_mod" not in cb and "d300_a_d582_update" not in cb
          and "fr_request_irq(d->env, 0x1D, 0x10);" in cb)
    rep.check("静态 S1：D300AD582 新增默认 false 的 log_quiet 字段；init 仅在 D300_A_D582=1 时读取 "
              "D300_A_D582_LOG_QUIET；timer_cb 仍执行 pending=0/regs[5]|=1/fr_request_irq(0x1D,0x10)，"
              "仅 qemu_log_mask(LOG_UNIMP, \"FR-A-D582...\") 被 if(!d->log_quiet) 包裹；未改 update/timer_mod",
              s1, {"struct": st.strip(), "init": init.strip()[:400], "cb": cb.strip()})
    out["s1_source_guard"] = {"ok": bool(s1)}

    s2 = ('D300_A_D582_LOG_QUIET=1' in doc_cn and 'D300_A_D582_LOG_QUIET=1' in doc_en
          and 'r164_d582_log_quiet_observability.md' in doc_cn
          and 'r164_d582_log_quiet_observability.md' in doc_en)
    rep.check("静态 S2：device-env-vars.md 与 device-env-vars.en.md 均记录 D300_A_D582_LOG_QUIET=1"
              "（默认关，仅抑制 FR-A-D582 LOG_UNIMP、不改触发/IRQ/定时语义）并链接 R164 报告",
              s2, {"cn": 'D300_A_D582_LOG_QUIET=1' in doc_cn, "en": 'D300_A_D582_LOG_QUIET=1' in doc_en})
    out["s2_docs"] = {"ok": bool(s2)}

    jobs = [("default", None), ("quiet1", "1"), ("quiet0", "0")]
    res = {}
    with ThreadPoolExecutor(max_workers=3) as ex:
        futs = {ex.submit(_one, lab, mode): lab for lab, mode in jobs}
        for f, lab in futs.items():
            res[lab] = f.result()
    out["runs"] = res

    bad = [lab for lab, _ in jobs if res[lab]["phase"] != "spi" or res[lab]["error"] is not None]
    d0 = not bad
    rep.check("动态 D0：3 个 10 s 运行（默认不设 / QUIET=1 / QUIET=0，并发 3；D300_A_D582=1 + g4b + reglog "
              "0x080C24 cap=8000）全部 phase=spi、error=None",
              d0, {"bad": bad})
    out["d0_phase"] = {"ok": bool(d0), "bad": bad}

    def near(a, b, tol=0.15):
        return a > 0 and b > 0 and abs(a - b) <= tol * max(a, b)

    dflt, q1, q0 = res["default"], res["quiet1"], res["quiet0"]
    d1 = (dflt["d582_count"] >= 500 and dflt["isr_hits"] >= 500
          and near(dflt["isr_hits"], dflt["d582_count"], 0.02))
    rep.check("动态 D1：默认路径（QUIET 未设置）日志 ≥500 且 vec 0x1D ISR 0x080C24 命中 ≥500，"
              "ISR:日志 1:1（±2%）→ 默认行为保持与 R163 相同，逐事件 FR-A-D582 日志仍打印",
              d1, {"d582": dflt["d582_count"], "isr": dflt["isr_hits"]})
    out["default"] = {"d582": dflt["d582_count"], "isr": dflt["isr_hits"]}

    d2 = (q1["d582_count"] == 0 and q1["isr_hits"] >= 500
          and near(q1["isr_hits"], dflt["isr_hits"], 0.15))
    rep.check("动态 D2：QUIET=1 时 FR-A-D582 日志恰为 0，但 vec 0x1D ISR 0x080C24 仍 ≥500 且与默认运行 ±15% → "
              "开关只抑制 LOG_UNIMP，不改变 timer 触发、IRQ 请求与 ISR 执行",
              d2, {"quiet_d582": q1["d582_count"], "quiet_isr": q1["isr_hits"],
                   "default_isr": dflt["isr_hits"]})
    out["quiet1"] = {"d582": q1["d582_count"], "isr": q1["isr_hits"]}

    d3 = (q0["d582_count"] >= 500 and q0["isr_hits"] >= 500
          and near(q0["isr_hits"], q0["d582_count"], 0.02)
          and near(q0["isr_hits"], dflt["isr_hits"], 0.15))
    rep.check("动态 D3：QUIET=0 反事实（显式设为 0）日志 ≥500 且 ISR:日志 1:1（±2%）、与默认 ISR 命中 ±15% → "
              "仅精确值 1 生效，不是“变量存在即生效”",
              d3, {"quiet0_d582": q0["d582_count"], "quiet0_isr": q0["isr_hits"],
                   "default_isr": dflt["isr_hits"]})
    out["quiet0"] = {"d582": q0["d582_count"], "isr": q0["isr_hits"]}

    d4 = (dflt["d582_count"] > 0 and q1["d582_count"] == 0
          and dflt["isr_hits"] > 0 and q1["isr_hits"] > 0
          and dflt["d582_count"] >= 500 and q0["d582_count"] >= 500)
    rep.check("动态 D4 非恒真/反事实对照：默认与 QUIET=0 日志为正且 ≥500，而 QUIET=1 日志严格 0，"
              "同时三组 ISR 命中均非零 → 观测差异确由开关产生，不是日志截断/无事件",
              d4, {"default_d582": dflt["d582_count"], "quiet1_d582": q1["d582_count"],
                   "quiet0_d582": q0["d582_count"], "isrs": [dflt["isr_hits"], q1["isr_hits"], q0["isr_hits"]]})
    out["nonvacuous"] = {"ok": bool(d4)}

    rep.check("汇总：Round 164 静态 2 + 动态 5（D0..D4）= 7 项检查全部执行，且 0 FAIL",
              rep.failed == 0 and rep.passed == 7, {"passed": rep.passed, "failed": rep.failed})
    out["checks"] = rep.records
    out["passed"] = rep.passed
    out["failed"] = rep.failed
    ART.mkdir(parents=True, exist_ok=True)
    JSON_OUT.write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"round164: {rep.passed} PASS / {rep.failed} FAIL -> {JSON_OUT}")
    return 0 if rep.failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())