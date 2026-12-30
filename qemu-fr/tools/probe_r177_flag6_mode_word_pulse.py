#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 177（P1 §1）：`flag6` 模式字 `0x45C90` 单运行脉冲序列与内核写点归属

承接 R176（`clr_flg` 保留掩码语义纠正、`0xAC942` 唯一 `clr_flg` 清除
`flag6 0x80`、清除→重武装顺序随跨运行调度波动）。本轮用 RealOS Oracle
一手定位的 flag6 控制块 (`0x045C88`, `+0x08` 位模式 = **`0x045C90`**)
做单运行非扰动写监视（`stw-addr=0x45C90, stw-len=4`），同时用 `reglog`
采样应用侧调用点，在同一运行内闭合脉冲时序：

  - `0xFED42 st disp10=2,r5`：内核 `set_flg`/等待释放 OR 置位写点；
  - `0xFEDD6`：内核 `clr_flg` 保留掩码写点（与 `0xAC942` reglog 命中近邻，
    `flg &= clrptn`，bit7 未置时呈等值写）；
  - `0xFEE48` / `0xFEEA4 st disp10=2,r9(r9=0)`：TA_CLR（mode&1）整体清零写点
    （与 `0xAC996 pol_flg(6,0x1000,3)` 近邻）；
  - 实测 `0x80` 置位仅一次（`0x200→0x280`，与 `0xAA160` reglog 命中近邻），
    且发生在两次 `0xFEDD6` 与两次 TA_CLR 清零之后，故 `flag6 0x80` 自
    ~3.306e9 步起在 60 s 运行内持续保持（解释长窗持久性）。

底座沿用 R173–R176（g4b + `D300_A_D582=1` + `D300_A_DMA208=1` +
`D300_A_DMA208_DELAY_US=20000` + B `D300_CF=1`/`D300_TIMER_TICK=1`），
含 `setflg-on-pc=0x81720` 与 `inject-on-pc=0x0ADEB6` 等默认关诊断，
**不是自然双固件打通**；未改 C/H、未新增环境变量、未写自然 RAM 或伪造 IRQ/flag。

运行：
    python3 -u qemu-fr/tools/probe_r177_flag6_mode_word_pulse.py
"""
import json
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
for extra in (REPO / "emu", REPO / "qemu-fr" / "tools"):
    if str(extra) not in sys.path:
        sys.path.insert(0, str(extra))

import probe_r129_step_state_machine as p129  # noqa: E402
import probe_r147_flag9_1000_cmd05_g4_81700 as p147  # noqa: E402
import probe_r154_d582_vec1d_g6_writer2 as p154  # noqa: E402
import probe_r173_task7_flag6_80_stacd_gate as p173  # noqa: E402
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402

FW = REPO / "data" / "A3000111.bin"
FWB = REPO / "data" / "B3000111.bin"
OBJECTS = REPO / "results" / "frbox" / "realos-objects.txt"
ART = REPO / "results" / "analysis" / "artifacts" / "r177_flag6_mode_word_pulse"
OUT = ART / "r177_flag6_mode_word_pulse.json"
FLAG6_CB = 0x045C88
FLAG6_PATTERN = 0x045C90
A_BASE = 0x80000
RUNTIME = 60.0


class Reporter:
    def __init__(self):
        self.checks = []

    def check(self, name, ok, detail=""):
        ok = bool(ok)
        self.checks.append({"name": name, "ok": ok, "detail": str(detail)[:4000]})
        print("  [%s] %s%s" % ("PASS" if ok else "FAIL", name,
                              (" :: " + str(detail)[:300]) if not ok else ""), flush=True)
        return ok


def _sites():
    return p129.load_sites(FW.read_bytes(), A_BASE)


def _idx(sites):
    return {s[0]: i for i, s in enumerate(sites)}


def static_checks(rep):
    obj = OBJECTS.read_text(encoding="utf-8")
    ok_cb = ("6     0x045C88   0x00045C88         0x045C88          0x00001000     0x000FE1D4" in obj
             and "3. 标志控制块 @0x045C38（步长 0x10）" in obj)
    rep.check("静态 S1：RealOS Oracle 一手实证 flag6 控制块 0x045C88、"
              "+0x08 位模式字 0x045C90（初值 0x1000）",
              ok_cb, "realos-objects.txt 中 flag6 控制块条目不符")

    s = _sites(); ix = _idx(s)
    ok_writes = (all(s[ix[pc]][1] == "st" and s[ix[pc]][2].get("disp10") == 2
                     and s[ix[pc]][2].get("ri") == ri
                     for pc, ri in ((0xFED42, 5), (0xFEDD6, 5),
                                    (0xFEE48, 9), (0xFEEA4, 9))))
    rep.check("静态 S2：内核 flag 模式字写点解码——0xFED42（OR 置位）、"
              "0xFEDD6（clr_flg 保留掩码写）、0xFEE48/0xFEEA4（TA_CLR 整体清零，"
              "disp10=2/r9=0）",
              ok_writes, "内核写点解码不符")


def _run(case):
    label, pc = case
    wb = dict(p147.ZERO_W_B)
    wb.update(p154.TICK_ENV)
    wa = dict(p147.ZERO_W_A)
    wa["D300_A_D582"] = "1"
    wa["D300_A_DMA208"] = "1"
    wa["D300_A_DMA208_DELAY_US"] = "20000"
    ag = p154._a_globals(pc, "g4b") + [
        "-global", "fr-cpu.stw-addr=0x%X" % FLAG6_PATTERN,
        "-global", "fr-cpu.stw-len=4",
        "-global", "fr-cpu.stw-max=4000",
    ]
    b = SpiDuplexBridge(p154.QEMU, p154.FWA, str(FWB),
                        runtime_b=RUNTIME, reg_pc=pc, a_globals=ag,
                        watch_a=wa, watch_b=wb)
    r = b.run(label=label)
    lines = Path(r["a_log"]).read_text(encoding="utf-8", errors="replace").splitlines()
    hits = p173.p170.p155._reg_hits(lines)
    stw = p173.p170.p155._stw_events(lines)
    return {
        "label": label, "pc": hex(pc), "phase": r.get("phase"),
        "error": r.get("error"), "b_count": r.get("b_count"),
        "hits": [{"steps": h["steps"],
                  "regs": {k: h["regs"].get(k) for k in (4, 5, 6, 7, 12)}} for h in hits],
        "stw": [{"steps": e["steps"], "pc": hex(e["pc"]), "addr": hex(e["addr"]),
                 "size": e["size"], "old": e["old"], "new": e["new"]} for e in stw],
    }


def dynamic_checks(rep, out):
    cases = [("pulse_clr", 0xAC942), ("pulse_set", 0xAA160)]
    with ThreadPoolExecutor(max_workers=2) as ex:
        results = list(ex.map(_run, cases))
    by = {r["label"]: r for r in results}
    out["runs"] = results

    for r in results:
        core = [e for e in r["stw"] if e["addr"] == "0x45c90"]
        r["core_events"] = core
        bit7_up = [e for e in core if ((e["old"] ^ e["new"]) & 0x80) and (e["new"] & 0x80)]
        bit7_down = [e for e in core if ((e["old"] ^ e["new"]) & 0x80) and not (e["new"] & 0x80)]
        r["bit7_up"] = bit7_up
        r["bit7_down"] = bit7_down

    c, s = by["pulse_clr"], by["pulse_set"]
    rep.check("动态 D1：两次单运行内 flag6 模式字 0x45C90 完整捕获"
              "（开机 0→0x1000、内核 clr_flg/TA_CLR 清零、0x200→0x280 置 bit7）",
              all(any(e["pc"] == "0xfed42" and e["old"] == 0 and e["new"] == 0x1000
                      for e in r["core_events"])
                  and any(e["pc"] == "0xfee48" and e["old"] == 0x1000 and e["new"] == 0
                          for e in r["core_events"])
                  and any(e["pc"] == "0xfeea4" and e["new"] == 0
                          for e in r["core_events"])
                  and len(r["bit7_up"]) == 1
                  and r["bit7_up"][0]["pc"] == "0xfed42"
                  and r["bit7_up"][0]["old"] == 0x200 and r["bit7_up"][0]["new"] == 0x280
                  for r in (c, s)),
              {r["label"]: r["core_events"] for r in (c, s)})

    rep.check("动态 D2：bit7 置位（0x200→0x280）在同运行内发生在全部 "
              "0xFEDD6/0xFEE48/0xFEEA4 清零写之后，之后无 bit7 清除（长窗持久）",
              all(not r["bit7_down"]
                  and r["bit7_up"]
                  and max(e["steps"] for e in r["core_events"]
                          if e["pc"] in ("0xfedd6", "0xfee48", "0xfeea4"))
                  < r["bit7_up"][0]["steps"]
                  for r in (c, s)),
              {r["label"]: {"up": r["bit7_up"], "down": r["bit7_down"]} for r in (c, s)})

    rep.check("动态 D3：0xAC942 clr_flg(6,0xFFFFFF7F) reglog 命中近邻"
              "0xFEDD6 保留掩码写（间隔 < 200 步），确认 0xFEDD6 为 clr_flg 内核写点",
              len(c["hits"]) == 1
              and any(e["pc"] == "0xfedd6"
                      and 0 <= e["steps"] - c["hits"][0]["steps"] < 200
                      for e in c["core_events"]),
              {"hits": c["hits"],
               "fedd6": [e for e in c["core_events"] if e["pc"] == "0xfedd6"]})

    rep.check("动态 D4：0xAA160 set_flg(6,0x80) reglog 命中近邻"
              "0xFED42 置 bit7 写（间隔 < 200 步），确认应用置位→内核模式字因果",
              len(s["hits"]) == 1
              and s["hits"][0]["regs"].get(5) == 0x80
              and any(e["pc"] == "0xfed42" and e["old"] == 0x200 and e["new"] == 0x280
                      and 0 <= e["steps"] - s["hits"][0]["steps"] < 200
                      for e in s["core_events"]),
              {"hits": s["hits"], "up": s["bit7_up"]})

    rep.check("动态 D5：全部 %d 运行桥接保持 phase=spi/error=None" % len(results),
              all(r["phase"] == "spi" and r["error"] is None for r in results),
              [r["label"] for r in results if r["phase"] != "spi" or r["error"] is not None])

    rep.check("汇总：静态 2 + 动态 5 全通过",
              all(ch["ok"] for ch in rep.checks), "存在未通过项")


def main():
    rep = Reporter()
    out = {"round": 177, "checks": rep.checks}
    print("== 静态 Oracle 控制块与内核写点核验 ==", flush=True)
    static_checks(rep)
    print("== 动态核验（60 s × 2，并发 2；单运行内 stw 0x45C90 + reglog）==", flush=True)
    dynamic_checks(rep, out)
    out["checks"] = rep.checks
    out["summary"] = {"pass": sum(1 for c in rep.checks if c["ok"]),
                      "fail": sum(1 for c in rep.checks if not c["ok"])}
    ART.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
    print("SUMMARY: %d PASS / %d FAIL -> %s" % (out["summary"]["pass"], out["summary"]["fail"], OUT),
          flush=True)
    return 0 if out["summary"]["fail"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
