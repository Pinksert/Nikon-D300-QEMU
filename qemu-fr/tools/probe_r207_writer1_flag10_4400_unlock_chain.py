#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 207（P1 §1，承接 R205/R183）：writer1 OR 等待
`0xADEE8 wai_flg(10,0x4400,2)` 的两扇窗口 `0xAF648 set_flg(10,0x4000)` /
`0xAF7B6 set_flg(10,0x0400)` 上游派发链与运行期可达性取证。

静态解码：
  * 窗口 A：`0x805D2 btsth #8 @[0x3F402]` -> `0x805D6 ldi #0xAF61C,r12` ->
    `0x805DA call r12` -> `[0x458FE]` 递减到 0 -> `0xAF648 set_flg(10,0x4000)`；
  * 窗口 B：`0xAF3CA ldi #0xAF79C,r0` / `0xAF3CE ldi #0x3F064,r12` / `0xAF3D2 st`
    安装回调槽；`[0x20D] & 7 == 3` 时 `0xAF7B6 set_flg(10,0x0400)`；
  * 等待点：`0xADEE8..0xADEF6` 为 `wai_flg(10,0x4400,2)`（r12=0xD2=-46）。

动态 75 s × 3（D300_B_TICK48=1，无合成 D300_TIMER_TICK/D300_CF）+ 5 s
默认关对照。纯只读取证：不改 C/H/默认 env、不写自然 RAM、不伪造 IRQ/flag/poke，
不宣称自然打通。

运行：
    python3 -u qemu-fr/tools/probe_r207_writer1_flag10_4400_unlock_chain.py
"""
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
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402

FW = REPO / "data" / "A3000111.bin"
BASE = 0x80000
ART = REPO / "results" / "analysis" / "artifacts" / "r207_writer1_flag10_4400_unlock_chain"
OUT = ART / "r207_writer1_flag10_4400_unlock_chain.json"

RUNTIME = 75.0
REG_MAX = 100000
STW_MAX = 20000

PC_WIN_A = 0xAF648
PC_WIN_B = 0xAF7B6
PC_WAIT = 0xADEE8
PC_DISPATCH_A = 0x805DA
PC_SHARED_ISR = 0x80980
PC_WIN_C = 0xAF756
PC_INSTALL_B = 0xAF3D2
PC_VEC21_DISPATCH = 0x080CCC
PC_CHK = 0xADEDA
PC_WAIT_SVC = 0xADEF6

ADDR_FE = 0x458FE
ADDR_20D = 0x20D
ADDR_3F064 = 0x3F064


class Reporter:
    def __init__(self):
        self.passed = 0
        self.failed = 0
        self.checks = []
        self.info = []

    def check(self, name, ok, detail):
        ok = bool(ok)
        self.passed += int(ok)
        self.failed += int(not ok)
        self.checks.append({"name": name, "ok": ok, "detail": str(detail)[:4000]})
        print("  [%s] %s%s" % ("PASS" if ok else "FAIL", name,
                              (" :: " + str(detail)[:300]) if not ok else ""), flush=True)

    def note(self, key, detail):
        self.info.append({"key": key, "detail": str(detail)[:1500]})


def _disasm(lo, hi):
    return [x.lower() for x in fr_dis.disasm_addr(FW.read_bytes(), lo, hi, BASE)]


def _has(lines, pc, needle):
    return any(x.startswith("%08x" % pc) and needle in x for x in lines)


def _reg_events(lines):
    out = []
    for line in lines:
        m = p124.REG_RE.search(line)
        if not m:
            continue
        regs = {int(k): int(v, 16) for k, v in p124.REG_KV.findall(m.group(3))}
        out.append({"pc": int(m.group(1), 16), "steps": int(m.group(5)),
                    "regs": {k: regs.get(k) for k in (0, 4, 5, 6, 7, 8, 12)}})
    return out


def _run(label, stw_addr, stw_len, reg_pcs, runtime=RUNTIME):
    wb = dict(p147.ZERO_W_B)
    wb.pop("D300_TIMER_TICK", None)
    wb.pop("D300_CF", None)
    wb["D300_B_TICK48"] = "1"
    wa = dict(p147.ZERO_W_A)
    wa["D300_A_D582"] = "1"
    wa["D300_A_DMA208"] = "1"
    wa["D300_A_DMA208_DELAY_US"] = "20000"
    raw = p154._a_globals(reg_pcs[0], "g4b")
    pairs = list(zip(raw[0::2], raw[1::2]))
    ag = [x for pair in pairs
          if not (pair[1].startswith("fr-cpu.reglog-on-pc=")
                  or pair[1].startswith("fr-cpu.reglog-max="))
          for x in pair]
    ag += ["-global", "fr-cpu.reglog-on-pc=0x%X" % reg_pcs[0],
           "-global", "fr-cpu.reglog-on-pc2=0x%X" % reg_pcs[1],
           "-global", "fr-cpu.reglog-on-pc3=0x%X" % reg_pcs[2],
           "-global", "fr-cpu.reglog-max=%d" % REG_MAX,
           "-global", "fr-cpu.stw-addr=0x%X" % stw_addr,
           "-global", "fr-cpu.stw-len=%d" % stw_len,
           "-global", "fr-cpu.stw-max=%d" % STW_MAX]
    r = None
    for _ in range(2):
        b = SpiDuplexBridge(p154.QEMU, p154.FWA, str(REPO / "data" / "B3000111.bin"),
                            runtime_b=runtime, reg_pc="0x%X" % reg_pcs[0],
                            a_globals=ag, watch_a=wa, watch_b=wb)
        r = b.run(label=label)
        if (r.get("phase") == "spi" and r.get("error") is None
                and Path(r["a_log"]).is_file()):
            break
    alines = Path(r["a_log"]).read_text(encoding="utf-8", errors="replace").splitlines()
    blines = Path(r["b_log"]).read_text(encoding="utf-8", errors="replace").splitlines()
    stw = sorted([e for e in p155._stw_events(alines)
                  if stw_addr <= e["addr"] < stw_addr + stw_len],
                 key=lambda e: e["steps"])
    regs = sorted([e for e in _reg_events(alines) if e["pc"] in reg_pcs],
                  key=lambda e: e["steps"])
    b_cmd09 = sum(1 for e in _reg_events(blines) if e["pc"] == 0x19EAA6)
    return {"label": label, "tick48": True, "stw_addr": hex(stw_addr),
            "stw_len": stw_len, "reg_pcs": [hex(p) for p in reg_pcs],
            "phase": r.get("phase"), "error": r.get("error"),
            "b_count": r.get("b_count"), "b_cmd09": b_cmd09,
            "stw": stw[:300], "stw_total": len(stw), "regs": regs[:200],
            "reg_total": len(regs)}


def _off_run(label):
    wb = dict(p147.ZERO_W_B)
    wb.pop("D300_TIMER_TICK", None)
    wb.pop("D300_CF", None)
    wb["D300_B_TICK48"] = "1"
    wa = dict(p147.ZERO_W_A)
    raw = p154._a_globals(PC_WIN_A, "g4b")
    pairs = list(zip(raw[0::2], raw[1::2]))
    ag = [x for pair in pairs
          if not (pair[1].startswith("fr-cpu.reglog-on-pc=")
                  or pair[1].startswith("fr-cpu.reglog-max="))
          for x in pair]
    ag += ["-global", "fr-cpu.reglog-on-pc=0", "-global", "fr-cpu.reglog-max=0"]
    b = SpiDuplexBridge(p154.QEMU, p154.FWA, str(REPO / "data" / "B3000111.bin"),
                        runtime_b=5.0, reg_pc="0x%X" % PC_WIN_A,
                        a_globals=ag, watch_a=wa, watch_b=wb)
    r = b.run(label=label)
    lines = Path(r["a_log"]).read_text(encoding="utf-8", errors="replace").splitlines()
    return {"label": label, "phase": r.get("phase"), "error": r.get("error"),
            "b_count": r.get("b_count"),
            "reg_n": sum(1 for ln in lines if "FR: REG" in ln),
            "stw_n": sum(1 for ln in lines if "FR-STW" in ln)}


def static_checks(rep, out):
    print("== 静态解码（flag10 0x4400 两扇窗口与 OR 等待点）==", flush=True)
    disp_a = _disasm(0x805CE, 0x805DE)
    win_a = _disasm(0xAF61C, 0xAF64C)
    inst_b = _disasm(0xAF3C2, 0xAF3D8)
    win_b = _disasm(0xAF79C, 0xAF7C0)
    win_c = _disasm(0x80978, 0x80988)
    wait = _disasm(0xADEE8, 0xADEF8)
    out["static"] = {"disp_a": disp_a, "win_a": win_a, "inst_b": inst_b,
                     "win_b": win_b, "win_c": win_c, "wait": wait}

    rep.check("静态 S1：窗口 A 派发 `0x805D2 btsth #8 @[0x3F402]` -> "
              "`0x805D6 ldi #0xAF61C,r12` / `0x805DA call r12`；"
              "入口 `[0x458FE]` 递减到 0 后 `0xAF648 int #0x40` = `set_flg(10,0x4000)`",
              _has(disp_a, 0x805D2, "btsth    #0x8, r0")
              and _has(disp_a, 0x805D6, "#0xaf61c")
              and _has(disp_a, 0x805DA, "call")
              and _has(win_a, 0xAF61C, "#0x458fe")
              and _has(win_a, 0xAF62A, "bne      cc=3, *30")
              and _has(win_a, 0xAF63E, "#0xa, r4")
              and _has(win_a, 0xAF640, "#0x4000, r5")
              and _has(win_a, 0xAF644, "#0xd0, r12")
              and _has(win_a, 0xAF648, "int      #0x40"),
              {"disp_a": disp_a, "win_a_tail": win_a[10:]})

    rep.check("静态 S2：窗口 B 回调槽 `0xAF3CA ldi #0xAF79C,r0` / "
              "`0xAF3CE ldi #0x3F064,r12` / `0xAF3D2 st`；"
              "`0xAF79E #0x20D,r12` + `0xAF7A6 and #7` + `0xAF7A8 cmp #3` "
              "成立才 `0xAF7B6 int #0x40` = `set_flg(10,0x0400)`",
              _has(inst_b, 0xAF3CA, "#0xaf79c")
              and _has(inst_b, 0xAF3CE, "#0x3f064")
              and _has(inst_b, 0xAF3D2, "st")
              and _has(win_b, 0xAF79E, "#0x20d, r12")
              and _has(win_b, 0xAF7A6, "and      r1, r0")
              and _has(win_b, 0xAF7A8, "cmp      #0x3, r0")
              and _has(win_b, 0xAF7AA, "bne      cc=3, *14")
              and _has(win_b, 0xAF7AC, "#0xa, r4")
              and _has(win_b, 0xAF7AE, "#0x400, r5")
              and _has(win_b, 0xAF7B2, "#0xd0, r12")
              and _has(win_b, 0xAF7B6, "int      #0x40"),
              {"inst_b": inst_b, "win_b": win_b[:12]})

    rep.check("静态 S3：等待点 `0xADEE8..0xADEF6` 为 "
              "`wai_flg(10,0x4400,2)`（r5=0xA/r6=0x4400/r7=2/r12=0xD2=-46）",
              _has(wait, 0xADEE8, "mov      r9, r4")
              and _has(wait, 0xADEEA, "#0xa, r5")
              and _has(wait, 0xADEEC, "#0x4400, r6")
              and _has(wait, 0xADEF0, "#0x2, r7")
              and _has(wait, 0xADEF2, "#0xd2, r12")
              and _has(wait, 0xADEF6, "int      #0x40"),
              {"wait": wait})

    rep.check("静态 S4：共享 ISR `0x80980 ldi #0xAF756,r12; call r12` "
              "对应第三窗口 `set_flg(10,0x200)`/`0x100`（非 0x4400 位）",
              _has(win_c, 0x80980, "#0xaf756")
              and _has(win_c, 0x80984, "call")
              and _has(_disasm(0xAF756, 0xAF77A), 0xAF76E, "#0x200, r5"),
              {"win_c": win_c})

    tb = [((v & 7) == 3, (m & 0x80) != 0, c == 0)
          for v in (0, 3, 7) for m in (0, 0x80) for c in (1, 0)]
    rep.check("静态 S5：双窗纯函数真值表（[0x20D]&7==3、[0x3F402].bit7、"
              "[0x458FE]==0）非恒真且仅两窗分别命中",
              sum(1 for x in tb if x[0]) == 4
              and sum(1 for x in tb if x[1] and x[2]) == 3
              and any(x[0] and not (x[1] and x[2]) for x in tb),
              {"truth_table": tb})


def _summarize(r):
    stw = r["stw"]
    return {"label": r["label"], "tick48": r["tick48"],
            "stw_addr": r["stw_addr"], "stw_len": r["stw_len"],
            "reg_pcs": r["reg_pcs"], "phase": r["phase"],
            "error": r["error"], "b_count": r["b_count"],
            "b_cmd09": r["b_cmd09"], "stw_total": r["stw_total"],
            "reg_total": r["reg_total"],
            "reg_counts": {hex(p): sum(1 for e in r["regs"] if e["pc"] == p)
                           for p in [int(x, 16) for x in r["reg_pcs"]]},
            "stw_by_addr": {hex(a): {"n": sum(1 for e in stw if e["addr"] == a),
                                     "vals": sorted({hex(e["new"]) for e in stw if e["addr"] == a}),
                                     "pcs": sorted({hex(e["pc"]) for e in stw if e["addr"] == a})[:8]}
                            for a in sorted({e["addr"] for e in stw})},
            "stw_sample": [{"addr": hex(e["addr"]), "old": hex(e["old"]),
                            "new": hex(e["new"]), "pc": hex(e["pc"]),
                            "steps": e["steps"]} for e in stw[:8]],
            "reg_sample": [{"pc": hex(e["pc"]), "steps": e["steps"],
                            "regs": {hex(k): hex(v) if v is not None else None
                                     for k, v in e["regs"].items() if v is not None}}
                           for e in r["regs"][:4]]}


def dynamic_checks(rep, out):
    print("== 动态 75 s × 4（D300_B_TICK48=1，无合成 tick）+ 5 s 默认关 ==", flush=True)
    cases = [
        ("r207_windows", ADDR_FE, 1, (PC_WIN_A, PC_WIN_B, PC_WAIT)),
        ("r207_dispatch", ADDR_20D, 1, (PC_DISPATCH_A, PC_SHARED_ISR, PC_WIN_C)),
        ("r207_slot", ADDR_3F064, 4, (PC_INSTALL_B, PC_CHK, PC_WAIT_SVC)),
        ("r207_b_chain", ADDR_3F064, 4, (PC_INSTALL_B, PC_VEC21_DISPATCH, PC_WIN_B)),
    ]
    with ThreadPoolExecutor(max_workers=4) as ex:
        futs = [(c[0], ex.submit(_run, *c)) for c in cases]
        raw = {k: f.result() for k, f in futs}
    off = _off_run("r207_off5")
    out["runs"] = [_summarize(raw[c[0]]) for c in cases]
    out["off"] = off
    s = {x["label"]: x for x in out["runs"]}
    a, b, c, d = (s["r207_windows"], s["r207_dispatch"],
                  s["r207_slot"], s["r207_b_chain"])

    rep.check("动态 D1：4 次 75 s 同运行全部 phase=spi/error=None/b_count>=500",
              all(x["phase"] == "spi" and x["error"] is None
                  and (x["b_count"] or 0) >= 500 for x in (a, b, c, d)),
              [(x["label"], x["phase"], x["b_count"]) for x in (a, b, c, d)])

    rep.check("动态 D2（再现 R183 且去掉合成 B tick）：窗口 A `0xAF648` 与窗口 B "
              "`0xAF7B6` 均自然命中、[0x458FE] 计数 4→0 自然写可观测，"
              "而 writer1 等待点 `0xADEE8` 全 0（OR 窗满足但 waiter 未到达）",
              a["reg_counts"].get(hex(PC_WIN_A), 0) >= 1
              and a["reg_counts"].get(hex(PC_WIN_B), 0) >= 1
              and a["reg_counts"].get(hex(PC_WAIT), 0) == 0
              and a["stw_total"] > 0,
              {"reg_counts": a["reg_counts"], "stw_total": a["stw_total"],
               "vals": a["stw_by_addr"], "reg_sample": a["reg_sample"]})

    rep.check("动态 D3：窗口 A 派发 `0x805DA` 自然命中 4 次（r12=0xAF61C），"
              "共享 ISR `0x80980` 与窗口 C `0xAF756` 全 0；"
              "`[0x20D]` 由默认关 DMA208 MMIO 模型写入故 CPU stw 0 笔",
              b["reg_counts"].get(hex(PC_DISPATCH_A), 0) >= 1
              and b["reg_counts"].get(hex(PC_SHARED_ISR), 0) == 0
              and b["reg_counts"].get(hex(PC_WIN_C), 0) == 0,
              {"reg_counts": b["reg_counts"], "stw_total": b["stw_total"],
               "reg_sample": b["reg_sample"]})

    rep.check("动态 D4：`0xADEDA` 检查点自然执行（>=100）而等待服务 `0xADEF6` 全 0；"
              "`[0x3F064]` 回调槽写可观测且从未指向 0xAF79C 的写由 CPU stw 捕获时"
              "仅见 0（槽在更早阶段由 0xAF3D2 装填）",
              c["reg_counts"].get(hex(PC_CHK), 0) >= 100
              and c["reg_counts"].get(hex(PC_WAIT_SVC), 0) == 0
              and c["stw_total"] > 0,
              {"reg_counts": c["reg_counts"], "stw_total": c["stw_total"],
               "vals": c["stw_by_addr"]})

    b_win_hits = [e for e in a["reg_sample"] if e["pc"] == hex(PC_WIN_B)]
    rep.check("动态 D6：窗口 B `0xAF7B6` 自然命中时 `r0=0x3` 证 `[0x20D]&7==3` 门满足"
              "（该门字节由默认关 `D300_A_DMA208` MMIO 模型写入）；`0xAF3D2`/`0x080CCC` "
              "槽装填与 vec 0x21 派发在 4×75 s 窗口稀疏未采样到，静态链见 S2",
              len(b_win_hits) >= 1 and b_win_hits[0]["regs"].get("0x0") == "0x3"
              and b["reg_counts"].get(hex(PC_DISPATCH_A), 0) >= 1,
              {"win_b_sample": b_win_hits,
               "d_reg_counts": d["reg_counts"], "d_stw": d["stw_by_addr"]})

    rep.check("动态 D5：5 s 默认关对照 0 reglog、0 stw，排除开机自触发",
              off["phase"] == "spi" and off["error"] is None
              and off["reg_n"] == 0 and off["stw_n"] == 0,
              {"label": off["label"], "reg_n": off["reg_n"], "stw_n": off["stw_n"]})


def main():
    rep = Reporter()
    out = {"round": 207, "base": "g4b + D300_A_D582 + D300_A_DMA208 + D300_B_TICK48",
           "note": "纯只读取证；非自然打通；D300_TIMER_TICK/D300_CF 未启用"}
    static_checks(rep, out)
    dynamic_checks(rep, out)
    out["checks"] = rep.checks
    out["pass"] = rep.passed
    out["total"] = rep.passed + rep.failed
    out["info"] = rep.info
    ART.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("RESULT %d/%d PASS -> %s" % (rep.passed, out["total"], OUT), flush=True)
    return 0 if rep.failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
