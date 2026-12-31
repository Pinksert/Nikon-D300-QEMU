#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 197（P1 §1，按用户 R191 路线第 1 步）：在真实 B tick 模型
`D300_B_TICK48=1`（移除合成 `D300_TIMER_TICK`/`D300_CF`）下长窗口对照
`[0x3F3FE].bit1` 自然脉冲与 `0xADEDA` 检查点时序重合性（承接 R191/R185）。

回答：`0xAF376` 脉冲频率是否会随 B 侧 tick 节拍前移并与 writer1 检查点重合？
方法：两种 B 底座（tick48 vs legacy TIMER_TICK）× 90 s × 2 + 5 s 默认关对照，
`stw 0x3F3FE len=2` 建 bit1 脉冲窗、`reglog-on-pc=0xAF376/0xAF432/0xADEDA`
（cap 100000）统计检查点数与落入脉冲窗的精确重合数。

未改 C/H/默认 env、未写自然 RAM、未伪造 IRQ/flag；底座含 g4b 诊断，
不宣称自然打通。运行（须在支持 AF_UNIX 的 WSL/Linux Python 下）：
    python3 -u qemu-fr/tools/probe_r197_writer1_btick48_pulse_window.py
"""
import bisect
import json
import sys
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
import probe_r184_writer1_gate_bit1_44c90_audit as p184  # noqa: E402
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402
from fr_src_view import read_source  # Round 265 split-module source view

FW = REPO / "data" / "A3000111.bin"
NIKON = REPO / "qemu-fr" / "hw" / "fr" / "nikon_d300.c"
ART = REPO / "results" / "analysis" / "artifacts" / "r197_writer1_btick48_pulse_window"
OUT = ART / "r197_writer1_btick48_pulse_window.json"

ADDR = 0x3F3FE
PC_SET = 0xAF376
PC_CLR = 0xAF432
PC_CHK = 0xADEDA
RUNTIME = 90.0


class Reporter:
    def __init__(self):
        self.checks = []

    def check(self, name, ok, detail=""):
        ok = bool(ok)
        self.checks.append({"name": name, "ok": ok, "detail": str(detail)[:5000]})
        print("  [%s] %s%s" % ("PASS" if ok else "FAIL", name,
                              (" :: " + str(detail)[:300]) if not ok else ""), flush=True)
        return ok


def _windows(stw):
    """从 stw(old,new) 序列提取 bit1=1 的 [set_step, clear_step) 窗。"""
    wins, start = [], None
    for e in sorted(stw, key=lambda x: x["steps"]):
        if (e["new"] & 2) and not (e["old"] & 2):
            start = e["steps"]
        elif (e["old"] & 2) and not (e["new"] & 2) and start is not None:
            wins.append((start, e["steps"]))
            start = None
    if start is not None:
        wins.append((start, None))
    return wins


def _overlap(step, wins):
    """检查 step 是否落入任一半开脉冲窗 [s,c)。"""
    for s, c in wins:
        if step >= s and (c is None or step < c):
            return True
    return False


def _callers(fw, target):
    out, off, base = [], 0, 0x80000
    while off + 2 <= len(fw):
        d = fr_dis.TABLE.decode(fw, off)
        if d:
            if d[0].startswith("call"):
                t = fr_dis.target_of(base + off, d[2])
                if t == target:
                    out.append(hex(base + off))
            off += d[3]
        else:
            off += 2
    return out


def _run(label, tick48=True, runtime=RUNTIME, boot_knobs=True):
    wb = dict(p147.ZERO_W_B)
    if tick48 and boot_knobs:
        wb["D300_B_TICK48"] = "1"
    elif not tick48 and boot_knobs:
        wb.update(p154.TICK_ENV)
    wa = dict(p147.ZERO_W_A)
    if boot_knobs:
        wa["D300_A_D582"] = "1"
        wa["D300_A_DMA208"] = "1"
        wa["D300_A_DMA208_DELAY_US"] = "20000"
    raw = p154._a_globals(PC_SET, "g4b")
    pairs = list(zip(raw[0::2], raw[1::2]))
    ag = [x for pair in pairs
          if not (pair[1].startswith("fr-cpu.reglog-on-pc=")
                  or pair[1].startswith("fr-cpu.reglog-max="))
          for x in pair]
    ag += ["-global", "fr-cpu.reglog-on-pc=0x%X" % PC_SET,
           "-global", "fr-cpu.reglog-on-pc2=0x%X" % PC_CLR,
           "-global", "fr-cpu.reglog-on-pc3=0x%X" % PC_CHK,
           "-global", "fr-cpu.reglog-max=100000",
           "-global", "fr-cpu.stw-addr=0x%X" % ADDR,
           "-global", "fr-cpu.stw-len=2", "-global", "fr-cpu.stw-max=20000"]
    r = None
    for _attempt in range(2):
        b = SpiDuplexBridge(p154.QEMU, p154.FWA, str(REPO / "data" / "B3000111.bin"),
                            runtime_b=runtime, reg_pc="0x%X" % PC_SET,
                            a_globals=ag, watch_a=wa, watch_b=wb)
        r = b.run(label=label)
        if r.get("phase") == "spi" and r.get("error") is None and Path(r["a_log"]).is_file():
            break
    lines = Path(r["a_log"]).read_text(encoding="utf-8", errors="replace").splitlines()
    stw = [e for e in p155._stw_events(lines) if e["addr"] == ADDR]
    regs = [e for e in p184._reg_events(lines)
            if e["pc"] in (PC_SET, PC_CLR, PC_CHK)]
    wins = _windows(stw)
    chk = sorted(e["steps"] for e in regs if e["pc"] == PC_CHK)
    overlaps = [s for s in chk if _overlap(s, wins)]
    return {"label": label, "tick48": tick48, "phase": r.get("phase"),
            "error": r.get("error"), "b_count": r.get("b_count"),
            "stw_n": len(stw), "windows": wins,
            "chk_n": len(chk), "chk_first": chk[0] if chk else None,
            "chk_last": chk[-1] if chk else None,
            "overlap_n": len(overlaps), "overlap_samples": overlaps[:5]}


def main():
    rep = Reporter()
    fw = FW.read_bytes()
    nikon = read_source(NIKON, encoding="utf-8")
    callers = _callers(fw, 0xAF372)

    rep.check("静态 S1：D300_B_TICK48 独立于 D300_CF/D300_TIMER_TICK；"
              "0xAF372 三个固件调用点不变（0xAF0BE/0xAF5D8/0xAF750）",
              'if (d300_env_on("D300_B_TICK48") && cpu != NULL)' in nikon
              and callers == ["0xaf0be", "0xaf5d8", "0xaf750"],
              {"callers": callers, "tick48_independent": True})

    wins = [(100, 200), (500, 600)]
    rep.check("纯函数 S2：脉冲窗重合判定非恒真（窗内/窗外/边界各异）",
              _overlap(150, wins) and not _overlap(300, wins)
              and not _overlap(200, wins) and _overlap(100, wins),
              {"inside": _overlap(150, wins), "outside": _overlap(300, wins),
               "end_open": _overlap(200, wins), "start_closed": _overlap(100, wins)})

    cases = [("r197_t48_a", True, RUNTIME, True), ("r197_t48_b", True, RUNTIME, True),
             ("r197_leg_a", False, RUNTIME, True), ("r197_leg_b", False, RUNTIME, True),
             ("r197_off", True, 5.0, False)]
    with ThreadPoolExecutor(max_workers=5) as ex:
        results = list(ex.map(lambda c: _run(*c), cases))
    t48, leg, off = results[:2], results[2:4], results[4]

    rep.check("动态 D1：90 s × 4 全部 phase=spi / error=None",
              all(r["phase"] == "spi" and r["error"] is None for r in results[:4])
              and all((r["b_count"] or 0) > 100 for r in results[:4]),
              [{"label": r["label"], "phase": r["phase"],
                "error": r["error"], "b_count": r["b_count"]} for r in results[:4]])

    rep.check("动态 D2：`0xADEDA` 检查点在 90 s × 4 均充足（>1000），"
              "非恒真负对照",
              all(r["chk_n"] > 1000 for r in results[:4]),
              [{"label": r["label"], "chk_n": r["chk_n"],
                "range": (r["chk_first"], r["chk_last"])} for r in results[:4]])

    rep.check("动态 D3：D300_B_TICK48=1（无合成 tick）与 legacy 底座下，"
              "0xADEDA 检查点落在 [0x3F3FE].bit1=1 脉冲窗内的重合数均为 0",
              all(r["overlap_n"] == 0 for r in results[:4]),
              [{"label": r["label"], "windows": r["windows"],
                "overlap_n": r["overlap_n"],
                "chk_last": r["chk_last"], "b_count": r["b_count"]} for r in results[:4]])

    rep.check("动态 D4：90 s × 4 共现自然 0xAF376 0→2 脉冲（稀疏、不保证每档必现），"
              "且所有脉冲窗与 0xADEDA 检查点仍完全错开（B 侧节拍未带来时序重合）",
              sum(len(r["windows"]) for r in results[:4]) >= 1
              and all(r["overlap_n"] == 0 for r in results[:4]),
              {"tick48_windows": [r["windows"] for r in t48],
               "legacy_windows": [r["windows"] for r in leg]})

    rep.check("动态 D5：5 s 默认关对照 0xADEDA 检查点为 0（脉冲可仅由 g4b 诊断驱动，"
              "不构成 writer1 检查点）",
              off["phase"] == "spi" and off["error"] is None
              and off["chk_n"] == 0 and off["overlap_n"] == 0,
              {"label": off["label"], "chk_n": off["chk_n"],
               "windows": off["windows"], "overlap_n": off["overlap_n"],
               "b_count": off["b_count"]})

    out = {"round": 197, "checks": rep.checks,
           "pass": sum(1 for c in rep.checks if c["ok"]),
           "total": len(rep.checks), "runs": results}
    ART.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
    print("RESULT: %d PASS / %d FAIL -> %s" % (out["pass"], out["total"] - out["pass"], OUT), flush=True)
    return 0 if out["pass"] == out["total"] else 1


if __name__ == "__main__":
    sys.exit(main())
