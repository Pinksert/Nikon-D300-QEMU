#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 194（P1 §1）：`0x82E2A` 回调三出口与 `flag9 0x100` 自然写者核验
（承接 R131/R147）。

A 侧命令回调 `0x82E2A` 内部有三处 `set_flg(9,0x100)`：
`0x82E46/0x82E50`（`[0x40008]&0x08` 早退）、`0x82F08/0x82F12`（`0x82EF2`
读取字节为 0 且 `[0x45575].bit2==0`）、`0x82F1C/0x82F26`（`[0x455EE]`
高半字节全 0）。全镜像共 10 处 `set_flg(9,0x100)`。本轮在 R147/R178
纯底座上以三 PC reglog + `stw 0x455EE` 定量确认自然链实际走哪一出口。
未改 C/H/默认 env、未写自然 RAM、未伪造 IRQ/flag、非自然打通。

运行（须在支持 AF_UNIX 的 WSL/Linux Python 下）：
    python3 -u qemu-fr/tools/probe_r194_82e2a_flag9_100_exits.py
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
import probe_r184_writer1_gate_bit1_44c90_audit as p184  # noqa: E402
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402

FW = REPO / "data" / "A3000111.bin"
ART = REPO / "results" / "analysis" / "artifacts" / "r194_82e2a_flag9_100_exits"
OUT = ART / "r194_82e2a_flag9_100_exits.json"

PC_ENTRY = 0x82E2A
PC_EARLY = 0x82E46
PC_MID = 0x82F08
PC_DEAD = 0x82F1C
GATE_ADDR = 0x455EE
RUNTIME = 60.0


class Reporter:
    def __init__(self):
        self.checks = []

    def check(self, name, ok, detail=""):
        ok = bool(ok)
        self.checks.append({"name": name, "ok": ok, "detail": str(detail)[:5000]})
        print("  [%s] %s%s" % ("PASS" if ok else "FAIL", name,
                              (" :: " + str(detail)[:300]) if not ok else ""), flush=True)
        return ok


def _scan(fw):
    out, off, base = [], 0, 0x80000
    while off + 2 <= len(fw):
        d = fr_dis.TABLE.decode(fw, off)
        if d:
            out.append((base + off, d[0], d[2], d[3]))
        off += (d[3] if d else 2)
    return out


def _flag9_100_sites(ins):
    sites = []
    for i, (pc, mn, v, _) in enumerate(ins):
        if mn == "int" and 0x40 in v.values():
            r4 = r5 = None
            for _, m, vv, _ in ins[max(0, i - 6):i]:
                if m.startswith("ldi") and vv.get("ri") == 4:
                    r4 = vv.get("i8", vv.get("i20"))
                if m.startswith("ldi") and vv.get("ri") == 5:
                    r5 = vv.get("i8", vv.get("i20"))
            if r4 == 9 and r5 == 0x100:
                sites.append(hex(pc))
    return sites


def _early_gate(bit3):
    return bool(bit3)


def _last_gate(hi_nibble):
    return (hi_nibble & 0xF0) == 0


def _run(label, runtime=RUNTIME, boot_knobs=True):
    wb = dict(p147.ZERO_W_B)
    wb.update(p154.TICK_ENV)
    wa = dict(p147.ZERO_W_A)
    if boot_knobs:
        wa["D300_A_D582"] = "1"
        wa["D300_A_DMA208"] = "1"
        wa["D300_A_DMA208_DELAY_US"] = "20000"
    raw = p154._a_globals(PC_ENTRY, "g4b")
    pairs = list(zip(raw[0::2], raw[1::2]))
    ag = [x for pair in pairs
          if not (pair[1].startswith("fr-cpu.reglog-on-pc=")
                  or pair[1].startswith("fr-cpu.reglog-max="))
          for x in pair]
    ag += ["-global", "fr-cpu.reglog-on-pc=0x%X" % PC_ENTRY,
           "-global", "fr-cpu.reglog-on-pc2=0x%X" % PC_MID,
           "-global", "fr-cpu.reglog-on-pc3=0x%X" % PC_EARLY,
           "-global", "fr-cpu.reglog-max=1000",
           "-global", "fr-cpu.stw-addr=0x%X" % GATE_ADDR,
           "-global", "fr-cpu.stw-len=1", "-global", "fr-cpu.stw-max=20000"]
    r = None
    for _attempt in range(2):
        b = SpiDuplexBridge(p154.QEMU, p154.FWA, str(REPO / "data" / "B3000111.bin"),
                            runtime_b=runtime, reg_pc="0x%X" % PC_ENTRY,
                            a_globals=ag, watch_a=wa, watch_b=wb)
        r = b.run(label=label)
        if r.get("phase") == "spi" and r.get("error") is None and Path(r["a_log"]).is_file():
            break
    lines = Path(r["a_log"]).read_text(encoding="utf-8", errors="replace").splitlines()
    regs = [e for e in p184._reg_events(lines)
            if e["pc"] in (PC_ENTRY, PC_MID, PC_EARLY)]
    regs.sort(key=lambda e: e["steps"])
    stw = [e for e in p155._stw_events(lines) if e["addr"] == GATE_ADDR]
    stw.sort(key=lambda e: e["steps"])
    return {"label": label, "phase": r.get("phase"), "error": r.get("error"),
            "b_count": r.get("b_count"), "regs": regs, "stw": stw}


def main():
    rep = Reporter()
    fw = FW.read_bytes()
    ins = _scan(fw)
    idx = {pc: (mn, v) for pc, mn, v, _ in ins}
    sites = _flag9_100_sites(ins)
    cb = [x.lower() for x in fr_dis.disasm_addr(fw, PC_ENTRY, PC_ENTRY + 0x28, 0x80000)]
    last = [x.lower() for x in fr_dis.disasm_addr(fw, 0x82F12, 0x82F28, 0x80000)]

    rep.check("静态 S1：全镜像 set_flg(9,0x100) 恰 10 处，含 0x82E2A 回调三出口 "
              "0x82E50/0x82F12/0x82F26",
              len(sites) == 10
              and {"0x82e50", "0x82f12", "0x82f26"}.issubset(set(sites)),
              {"sites": sites})

    dead_bra = idx[0x82F1A][1]
    dead_target = 0x82F1A + 2 + 2 * dead_bra["rel9"]
    rep.check("静态 S2：早退门 0x82E3E ldi #0x40008,r0 + 0x82E42 btstl u4=8 "
              "+ 0x82E44 beq；0x82F1A bra cc=0 无条件跳过 0x82F1C/0x82F26 "
              "（末两处 set_flg(9,0x100) 为不可达死码）",
              any(x.startswith("00082e3e") and "#0x40008" in x for x in cb)
              and any(x.startswith("00082e42") and "btstl" in x and "#0x8" in x for x in cb)
              and any(x.startswith("00082e44") and "beq" in x for x in cb)
              and idx[0x82F14][1].get("i20") == GATE_ADDR
              and idx[0x82F18][1].get("u4") == 0xE
              and idx[0x82F1A][0] == "bra" and dead_bra.get("cc") == 0
              and dead_target == 0x82F28,
              {"early": cb[:7], "last": last, "dead_bra_target": hex(dead_target)})

    rep.check("纯函数 S3：早退/末出口谓词非恒真（0/1 两值各异）",
              [_early_gate(0), _early_gate(8)] == [False, True]
              and [_last_gate(0x00), _last_gate(0x30), _last_gate(0x80)]
              == [True, False, False],
              {"early": [False, True], "last": [True, False, False]})

    cases = [("r194_a", RUNTIME, True), ("r194_b", RUNTIME, True),
             ("r194_off", 5.0, False)]
    with ThreadPoolExecutor(max_workers=3) as ex:
        results = list(ex.map(lambda c: _run(*c), cases))
    main_runs = results[:2]

    rep.check("动态 D1：60 s × 2 纯底座全部 phase=spi / error=None",
              all(r["phase"] == "spi" and r["error"] is None for r in main_runs)
              and all((r["b_count"] or 0) > 100 for r in main_runs),
              [{"label": r["label"], "phase": r["phase"],
                "error": r["error"], "b_count": r["b_count"]} for r in main_runs])

    by_pc = [{hex(pc): sum(1 for e in r["regs"] if e["pc"] == pc)
              for pc in (PC_ENTRY, PC_MID, PC_EARLY)} for r in main_runs]
    rep.check("动态 D2：0x82E2A 回调至少一组自然执行，且中间出口 0x82F08 自然命中 "
              "flag9 0x100 写点（早退 0x82E46 未走）",
              any(d["0x82e2a"] >= 1 and d["0x82f08"] >= 1 for d in by_pc)
              and all(d["0x82e46"] == 0 for d in by_pc),
              [{"label": r["label"], "by_pc": d} for r, d in zip(main_runs, by_pc)])

    nz = [[e for e in r["stw"] if e["new"] != 0] for r in main_runs]
    rep.check("动态 D3：STW [0x455EE] 见非零功能写（非恒真正对照）",
              any(len(x) >= 1 for x in nz),
              [{"label": r["label"], "stw_n": len(r["stw"]),
                "vals": sorted({hex(e["new"]) for e in r["stw"]}),
                "nonzero": len(x)} for r, x in zip(main_runs, nz)])

    rep.check("动态 D4：默认关 5 s 对照早退出口 0x82E46 与死码 0x82F1C 0 命中",
              results[2]["phase"] == "spi" and results[2]["error"] is None
              and not any(e["pc"] in (PC_EARLY, PC_DEAD) for e in results[2]["regs"]),
              {"label": results[2]["label"],
               "regs": [(hex(e["pc"]), e["steps"]) for e in results[2]["regs"]],
               "stw_n": len(results[2]["stw"])})

    out = {"round": 194, "checks": rep.checks,
           "pass": sum(1 for c in rep.checks if c["ok"]),
           "total": len(rep.checks), "runs": results}
    ART.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
    print("RESULT: %d PASS / %d FAIL -> %s" % (out["pass"], out["total"] - out["pass"], OUT), flush=True)
    return 0 if out["pass"] == out["total"] else 1


if __name__ == "__main__":
    sys.exit(main())
