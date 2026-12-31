#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 221（P1 §1，承接 R220）：vec `0x19` 触发源归因与 R220「自然命中」措辞勘误。

R220 将纯底座 78 次 vec `0x19` ISR `0x080B78` 记为「自然命中」。本轮查明：

  * `d300_ab_bridge.py` 的 A 侧默认环境硬编码 `D300_A_RLT50="1"` 与
    `D300_A_RLT50_DELAY_US="500000"`（500 ms 固定周期），而 A 镜像
    `0x0050..0x0057` 的 RLT50 模型默认向量正是 `vec=0x19 / lvl=0x10`，
    到期经 `fr_request_irq(s->env, s->vec, s->level)` 投递。
  * A 向量表全 256 项中 `0x19 → 0x080B78` 是唯一入口，且 `0x080B78`
    全镜像 0 处直接 call/分支引用 → 仅能由中断向量到达。
  * 对照实验（40 s）：桥接默认环境下 RLT50 到期与 `受理中断 vec=0x19`
    均 >0、`0x080B92` reglog 与之一致；通过 `watch_a` 关掉
    `D300_A_RLT50=0` 后两者与 `0xAD430`/`0xADFC2` 全部降为 0，且
    B→A 流量 `b_count` 从 331 跌至 9。

因此 R220 的 78 次中断是**桥接器诊断 RLT50 模型产生的合成周期中断**，
不是固件/真机自然事件；`0xAD430`（含 `0xADFC2 set_flg(1,0x4000)`）
在当前底座下无自然 vec `0x19` 源。纯只读取证（仅切换模型开关做对照，
不改 C/H、不写自然 RAM、不伪造 IRQ/flag），P1 仍 OPEN。

运行（须在支持 AF_UNIX 的 WSL/Linux Python 下）：
    python3 -u qemu-fr/tools/probe_r221_vec19_rlt50_diagnostic_source_erratum.py
"""
import json
import re
import sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
for extra in (REPO / "emu", REPO / "qemu-fr" / "tools"):
    if str(extra) not in sys.path:
        sys.path.insert(0, str(extra))

import fr_dis  # noqa: E402
import probe_r124_cmd05_payload_chain as p124  # noqa: E402
import probe_r147_flag9_1000_cmd05_g4_81700 as p147  # noqa: E402
import probe_r154_d582_vec1d_g6_writer2 as p154  # noqa: E402
import probe_r155_task4_fe01_flag7_2000_blocker as p155  # noqa: E402
import probe_r208_frtbe_ser560_chain as p208  # noqa: E402
import probe_r209_b1_bit6_external_latch_audit as p209  # noqa: E402
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402
from fr_src_view import read_source  # Round 265 split-module source view

FW = REPO / "data" / "A3000111.bin"
BASE = 0x80000
ART = REPO / "results" / "analysis" / "artifacts" / "r221_vec19_rlt50_diagnostic_source_erratum"
OUT = ART / "r221_vec19_rlt50_diagnostic_source_erratum.json"

VEC19_ISR = 0x080B78
VEC19_CALL = 0x080B92
CB_AD430 = 0x0AD430
SET_FLG1 = 0x0ADFC2
SLOT = 0x3F040
RUNTIME = 40.0

RLT50_FIRE_RE = re.compile(r"FR-A-RLT50: TMRLR=0x[0-9a-fA-F]+ fire #\d+ → vec=0x19")
IRQ19_ACCEPT_RE = re.compile(r"FR: 受理中断 vec=0x19 lvl=\d+ .*-> 0x00080b78")


class Reporter:
    def __init__(self):
        self.checks = []
        self.info = []

    def check(self, name, ok, detail=""):
        ok = bool(ok)
        self.checks.append({"name": name, "ok": ok, "detail": str(detail)[:6000]})
        print("  [%s] %s%s" % ("PASS" if ok else "FAIL", name,
                              (" :: " + str(detail)[:300]) if not ok else ""), flush=True)
        return ok

    def note(self, key, detail):
        self.info.append({"key": key, "detail": str(detail)[:2000]})


def _windows(stw, isr_steps):
    by_val = {}
    cur, start = None, None
    for e in stw + [{"steps": 10 ** 18, "new": None}]:
        val = e["new"]
        if val == cur:
            continue
        if cur is not None:
            key = hex(cur)
            n = sum(1 for t in isr_steps if start <= t < e["steps"])
            s = by_val.setdefault(key, {"windows": 0, "isr_inside": 0})
            s["windows"] += 1
            s["isr_inside"] += n
        cur, start = val, e["steps"]
    return by_val


def _run(label, runtime, rlt50_on=True):
    wb = dict(p147.ZERO_W_B)
    wb.pop("D300_TIMER_TICK", None)
    wb.pop("D300_CF", None)
    wb["D300_B_TICK48"] = "1"
    wa = dict(p147.ZERO_W_A)
    wa.update({"D300_A_D582": "1", "D300_A_DMA208": "1",
               "D300_A_DMA208_DELAY_US": "20000",
               "D300_A_FRT_BE": "1", "D300_A_FRT_BE_LOG": "1",
               "D300_A_FRT_BE_PERIOD_US": "1000"})
    if not rlt50_on:
        wa["D300_A_RLT50"] = "0"
    ag = p208._clean_globals(VEC19_CALL)
    ag += ["-global", "fr-cpu.reglog-on-pc=0x%X" % VEC19_CALL,
           "-global", "fr-cpu.reglog-on-pc2=0x%X" % CB_AD430,
           "-global", "fr-cpu.reglog-on-pc3=0x%X" % SET_FLG1,
           "-global", "fr-cpu.reglog-max=100000",
           "-global", "fr-cpu.stw-addr=0x%X" % SLOT,
           "-global", "fr-cpu.stw-len=4",
           "-global", "fr-cpu.stw-max=20000"]
    r = None
    for _ in range(2):
        b = SpiDuplexBridge(p154.QEMU, p154.FWA, str(REPO / "data" / "B3000111.bin"),
                            runtime_b=runtime, reg_pc="0x%X" % VEC19_CALL,
                            a_globals=ag, watch_a=wa, watch_b=wb, a_debug="unimp")
        r = b.run(label=label)
        if (r.get("phase") == "spi" and r.get("error") is None
                and Path(r["a_log"]).is_file()):
            break
    lines = Path(r["a_log"]).read_text(encoding="utf-8", errors="replace").splitlines()
    regs = Counter()
    isr_steps = []
    for line in lines:
        m = p124.REG_RE.search(line)
        if m:
            pc = int(m.group(1), 16)
            regs[pc] += 1
            if pc == VEC19_CALL:
                isr_steps.append(int(m.group(5)))
    stw = sorted([e for e in p155._stw_events(lines)
                  if SLOT <= e["addr"] < SLOT + 4], key=lambda e: e["steps"])
    txt = "\n".join(lines)
    return {"label": label, "rlt50_on": rlt50_on,
            "phase": r.get("phase"), "error": r.get("error"),
            "b_count": r.get("b_count"),
            "frt_irq": [l for l in lines if "FR-A-FRTBE: vec" in l][:3],
            "rlt50_banner": [l for l in lines if "FR-A-RLT50: 0x0050" in l][:1],
            "rlt50_fires": len(RLT50_FIRE_RE.findall(txt)),
            "irq19_accepts": len(IRQ19_ACCEPT_RE.findall(txt)),
            "reg_counts": {hex(p): regs[p] for p in (VEC19_CALL, CB_AD430, SET_FLG1)},
            "slot_writes": len(stw),
            "slot_vals": sorted({hex(e["new"]) for e in stw})[:16],
            "windows": _windows(stw, isr_steps)}


def static_checks(rep, out):
    print("== 静态：桥接器默认 RLT50 模型 ↔ A vec 0x19 唯一入口 ==", flush=True)
    bridge = read_source((REPO / "qemu-fr" / "tools" / "d300_ab_bridge.py"), encoding="utf-8")
    cmake = read_source((REPO / "qemu-fr" / "hw" / "fr" / "nikon_d300.c"), encoding="utf-8")
    data = FW.read_bytes()
    vec19 = int.from_bytes(data[0xFFF98 - BASE:0xFFF9C - BASE], "big")
    vec_hits = []
    for v in range(256):
        a = 0xFFC00 + 0x3FC - 4 * v
        if BASE <= a <= BASE + len(data) - 4:
            if int.from_bytes(data[a - BASE:a + 4 - BASE], "big") == VEC19_ISR:
                vec_hits.append(v)
    idx, order = p209._decode()
    refs = []
    for pc in order:
        m, v = idx[pc]
        tg = fr_dis.target_of(pc, v)
        if tg == VEC19_ISR:
            refs.append((hex(pc), m, "rel"))
        for k, x in v.items():
            if isinstance(x, int) and x == VEC19_ISR:
                refs.append((hex(pc), m, k))
    out["static"] = {"bridge_default": [l.strip() for l in bridge.splitlines()
                                        if "D300_A_RLT50" in l and "500000" in l],
                     "vec19_table_hits": vec_hits, "isr_direct_refs": refs,
                     "c_rlt50_vec": [l.strip() for l in cmake.splitlines()
                                     if "0x19u" in l or "FR-A-RLT50: TMRLR=" in l][:4]}
    rep.check("静态 S0：桥接器 A 侧默认环境硬编码 `D300_A_RLT50=1` 与"
              " `D300_A_RLT50_DELAY_US=500000`（500 ms 固定周期）",
              'D300_A_RLT50="1"' in bridge
              and 'D300_A_RLT50_DELAY_US="500000"' in bridge
              and "if self.watch_a:" in bridge,
              out["static"]["bridge_default"])

    rep.check("静态 S1：`nikon_d300.c` RLT50 `0x0050..0x0057` 默认"
              " `s->vec=0x19`、`s->level=0x10`，到期经 `fr_request_irq` 投递；"
              "A 向量表全 256 项中 `0x19→0x080B78` 唯一，`0x080B78` 0 处直接 call/分支引用",
              "s->vec = (vs && vs[0]) ? (uint8_t)strtoul(vs, NULL, 0) : 0x19u;" in cmake
              and "FR-A-RLT50: TMRLR=" in cmake
              and vec19 == VEC19_ISR and vec_hits == [0x19] and refs == [],
              {"vec19": hex(vec19), "vec_hits": vec_hits, "refs": refs,
               "c": out["static"]["c_rlt50_vec"]})


def dynamic_checks(rep, out):
    print("== 动态 40 s 对照：RLT50 开（桥接默认） vs RLT50 关 ==", flush=True)
    cases = [("r221_rlt_on", RUNTIME, True),
             ("r221_rlt_off", RUNTIME, False),
             ("r221_off5s", 5.0, True)]
    with ThreadPoolExecutor(max_workers=3) as ex:
        runs = list(ex.map(lambda c: _run(*c), cases))
    on, off, short = runs
    out["runs"] = runs
    w430 = on["windows"].get(hex(CB_AD430), {"windows": 0, "isr_inside": 0})

    rep.check("动态 D1：三组全部 phase=spi / error=None，40 s 两组自然触发 FRT_BE vec 0x3E",
              all(x["phase"] == "spi" and x["error"] is None for x in runs)
              and all(len(x["frt_irq"]) >= 1 for x in (on, off)),
              [{"label": x["label"], "phase": x["phase"], "error": x["error"],
                "b_count": x["b_count"], "frt": x["frt_irq"]} for x in runs])

    rep.check("动态 D2（勘误 R220）：桥接默认下 `FR-A-RLT50 ... fire → vec=0x19`"
              " 与 `FR: 受理中断 vec=0x19 ... -> 0x00080b78` 均 >0，"
              "与 ISR `0x080B92` reglog 一致；`0xAD430` 窗口内 ISR 0 次",
              on["rlt50_fires"] > 0 and on["irq19_accepts"] > 0
              and on["irq19_accepts"] == on["reg_counts"][hex(VEC19_CALL)]
              and on["reg_counts"][hex(CB_AD430)] == 0
              and on["reg_counts"][hex(SET_FLG1)] == 0
              and w430["windows"] > 0 and w430["isr_inside"] == 0,
              {"rlt50_fires": on["rlt50_fires"], "irq19_accepts": on["irq19_accepts"],
               "reg_counts": on["reg_counts"], "w430": w430,
               "banner": on["rlt50_banner"]})

    rep.check("动态 D3：通过 `watch_a` 关 `D300_A_RLT50=0` 后 RLT50 日志、"
              "`受理中断 vec=0x19`、`0x080B92`/`0xAD430`/`0xADFC2` 全部归 0，"
              "证 R220 所计 78 次中断完全来自诊断 RLT50 模型，而非自然固件源",
              off["rlt50_banner"] == [] and off["rlt50_fires"] == 0
              and off["irq19_accepts"] == 0
              and all(v == 0 for v in off["reg_counts"].values())
              and (on["b_count"] or 0) > (off["b_count"] or 0) * 5,
              {"off": {k: off[k] for k in ("b_count", "rlt50_fires", "irq19_accepts",
                                           "reg_counts", "slot_writes", "slot_vals")},
               "on_b_count": on["b_count"], "off_b_count": off["b_count"]})

    rep.check("动态 D4：5 s RLT50 开对照仍见 vec `0x19` 受理，"
              "`0xAD430`/`0xADFC2` 全 0（与 40 s 一致）",
              short["rlt50_fires"] > 0 and short["irq19_accepts"] > 0
              and short["reg_counts"][hex(CB_AD430)] == 0
              and short["reg_counts"][hex(SET_FLG1)] == 0,
              {"fires": short["rlt50_fires"], "accepts": short["irq19_accepts"],
               "counts": short["reg_counts"]})

    rep.note("boundary", "R220 所称「vec 0x19 自然 78 次」为桥接器硬编码诊断"
                         " RLT50（500 ms）产生的合成中断；关闭该模型后 A 端 vec 0x19"
                         " 与 0xAD430/0xADFC2 归零且 A↔B 流量大幅收缩。"
                         " 真实 FR Reload Timer ch.0 周期与 0xAD430 自然派发条件未证，"
                         " 不外推、不伪造 IRQ/flag，P1 仍 OPEN。")


def main():
    rep = Reporter()
    out = {"round": 221,
           "base": "clean (no g4b inject) + bridge default D300_A_RLT50=1/500000us vs D300_A_RLT50=0 control",
           "note": "纯只读取证；非自然打通"}
    static_checks(rep, out)
    dynamic_checks(rep, out)
    out["checks"] = rep.checks
    out["pass"] = sum(1 for c in rep.checks if c["ok"])
    out["total"] = len(rep.checks)
    out["info"] = rep.info
    ART.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("RESULT %d/%d PASS -> %s" % (out["pass"], out["total"], OUT), flush=True)
    return 0 if out["pass"] == out["total"] else 1


if __name__ == "__main__":
    sys.exit(main())
