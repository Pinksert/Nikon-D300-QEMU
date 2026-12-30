#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 193（P1 §1）：`[0x6]` bit2 / `[0x3F7C9]` bit7 双门与
`[0x3FDF6]` 源块拷贝可达性只读取证（承接 R134）。

R134 记录：`0x8E83C`（经 `[0x3FF94]` 的间接写者）被 `[0x3F7C9].bit7` 门关闭；
上游 `0x8E646 btstl u4=4` 测 `[0x6].bit2`（掩码 `0x04`），为 0 时
`0x8E648 beq` 跳过，且 `0x8E692` 置 `[0x3F7C9].bit7=0x80` 后
`0x8E696 bne` 再次跳过拷贝。本轮静态闭合两条门与全镜像 `[0x6]` 写者，
并在 R178/R188 纯底座上做非扰动动态核验。未改 C/H/默认 env、未写自然 RAM、
未伪造 IRQ/flag，不宣称自然打通。

运行（须在支持 AF_UNIX 的 WSL/Linux Python 下）：
    python3 -u qemu-fr/tools/probe_r193_6_bit2_3f7c9_gate.py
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
ART = REPO / "results" / "analysis" / "artifacts" / "r193_6_bit2_3f7c9_gate"
OUT = ART / "r193_6_bit2_3f7c9_gate.json"

PC_GATE = 0x8E646         # btstl u4=4 @[0x6]
PC_COPY = 0x8E698         # bit7==0 时的拷贝块入口
PC_INDIRECT = 0x8E848     # btsth u4=8 @[0x3F7C9]
ADDR6 = 0x6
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


def _scan_ins(fw):
    out, off, base = [], 0, 0x80000
    while off + 2 <= len(fw):
        ins = fr_dis.TABLE.decode(fw, off)
        if ins is None:
            off += 2
            continue
        mn, bs, v, size, w = ins
        out.append((base + off, mn, v, size))
        off += size
    return out


def _gate(bit2, bit7):
    """纯函数重放 0x8E646/0x8E696 双门：仅 bit2=1 且 bit7=0 到达拷贝。"""
    return bool(bit2) and not bool(bit7)


def _run(label, runtime=RUNTIME, boot_knobs=True):
    wb = dict(p147.ZERO_W_B)
    wb.update(p154.TICK_ENV)
    wa = dict(p147.ZERO_W_A)
    if boot_knobs:
        wa["D300_A_D582"] = "1"
        wa["D300_A_DMA208"] = "1"
        wa["D300_A_DMA208_DELAY_US"] = "20000"
    raw = p154._a_globals(PC_GATE, "g4b")
    pairs = list(zip(raw[0::2], raw[1::2]))
    ag = [x for pair in pairs
          if not (pair[1].startswith("fr-cpu.reglog-on-pc=")
                  or pair[1].startswith("fr-cpu.reglog-max="))
          for x in pair]
    ag += ["-global", "fr-cpu.reglog-on-pc=0x%X" % PC_GATE,
           "-global", "fr-cpu.reglog-on-pc2=0x%X" % PC_COPY,
           "-global", "fr-cpu.reglog-on-pc3=0x%X" % PC_INDIRECT,
           "-global", "fr-cpu.reglog-max=1000",
           "-global", "fr-cpu.stw-addr=0x%X" % ADDR6,
           "-global", "fr-cpu.stw-len=1", "-global", "fr-cpu.stw-max=20000"]
    r = None
    for _attempt in range(2):
        b = SpiDuplexBridge(p154.QEMU, p154.FWA, str(REPO / "data" / "B3000111.bin"),
                            runtime_b=runtime, reg_pc="0x%X" % PC_GATE,
                            a_globals=ag, watch_a=wa, watch_b=wb)
        r = b.run(label=label)
        if r.get("phase") == "spi" and r.get("error") is None and Path(r["a_log"]).is_file():
            break
    lines = Path(r["a_log"]).read_text(encoding="utf-8", errors="replace").splitlines()
    regs = [e for e in p184._reg_events(lines)
            if e["pc"] in (PC_GATE, PC_COPY, PC_INDIRECT)]
    regs.sort(key=lambda e: e["steps"])
    stw = [e for e in p155._stw_events(lines) if e["addr"] == ADDR6]
    stw.sort(key=lambda e: e["steps"])
    return {"label": label, "phase": r.get("phase"), "error": r.get("error"),
            "b_count": r.get("b_count"), "regs": regs, "stw": stw}


def main():
    rep = Reporter()
    fw = FW.read_bytes()
    ins = _scan_ins(fw)
    idx = {pc: (mn, v) for pc, mn, v, _ in ins}
    g = [x.lower() for x in fr_dis.disasm_addr(fw, PC_GATE - 4, PC_GATE + 0x8, 0x80000)]
    c = [x.lower() for x in fr_dis.disasm_addr(fw, PC_INDIRECT, PC_INDIRECT + 0x10, 0x80000)]

    rep.check("静态 S1：0x8E642 ldi #0x6,r0 + 0x8E646 btstl u4=4（掩码 0x04=bit2）"
              "+ 0x8E648 beq 跳过；0x8E88C/0x8E91E 同门",
              any(x.startswith("0008e642") and "#0x6" in x for x in g)
              and any(x.startswith("0008e646") and "btstl" in x and "#0x4" in x for x in g)
              and any(x.startswith("0008e648") and "beq" in x for x in g)
              and idx[0x8E88C][1].get("i20") == 6 and idx[0x8E890][1].get("u4") == 4
              and idx[0x8E91E][1].get("i20") == 6 and idx[0x8E922][1].get("u4") == 4,
              {"gate": g})

    # 所有 ldi:20 #0x6 的紧随指令（bit 测试 vs 写）
    writes6, tests6 = [], []
    for i, (pc, mn, v, _) in enumerate(ins):
        if mn == "ldi:20" and v.get("i20") == 0x6:
            nxt = ins[i + 1][1] if i + 1 < len(ins) else ""
            (tests6 if nxt.startswith("btst") else writes6).append((hex(pc), nxt))
    rep.check("静态 S2：全镜像 ldi:20 #0x6 共 25 处，24 处紧随 btst* 读取、"
              "1 处 0xA7F1A 把 6 作纯函数 0xA9A3C 参数（该函数不写 r9），0 处固件置 [0x6].bit2",
              len(tests6) == 24 and writes6 == [("0xa7f1a", "ldi:20")]
              and idx[0xA9A3C][0] == "ldi:20" and idx[0xA9A4C][0] == "ret",
              {"tests": len(tests6), "non_btst": writes6, "sample": tests6[:8]})

    rep.check("静态 S3：0x8E68E/0x8E692 borh u4=8 置 [0x3F7C9].bit7 后 "
              "0x8E694 btsth u4=8 / 0x8E696 bne 跳过拷贝；0x8E848 同门",
              any(x.startswith("0008e848") and "btsth" in x and "#0x8" in x for x in c)
              and any(x.startswith("0008e84a") and "bne" in x for x in c)
              and idx[0x8E68E][1].get("u4") == 8 and idx[0x8E692][1].get("u4") == 8
              and idx[0x8E694][1].get("u4") == 8 and idx[0x8E696][0] == "bne",
              {"indirect": c[:6]})

    rep.check("纯函数 S4：双门仅 (bit2=1, bit7=0) 放行拷贝（非恒真）",
              [(_gate(a, b)) for a, b in ((0, 0), (0, 1), (1, 0), (1, 1))]
              == [False, False, True, False],
              {"table": [[bool(a), bool(b), _gate(a, b)]
                         for a, b in ((0, 0), (0, 1), (1, 0), (1, 1))]})

    cases = [("r193_a", RUNTIME, True), ("r193_b", RUNTIME, True),
             ("r193_off", 5.0, False)]
    with ThreadPoolExecutor(max_workers=3) as ex:
        results = list(ex.map(lambda c: _run(*c), cases))
    main_runs = results[:2]

    rep.check("动态 D1：60 s × 2 纯底座全部 phase=spi / error=None",
              all(r["phase"] == "spi" and r["error"] is None for r in main_runs)
              and all((r["b_count"] or 0) > 100 for r in main_runs),
              [{"label": r["label"], "phase": r["phase"],
                "error": r["error"], "b_count": r["b_count"]} for r in main_runs])

    nonzero = [[e for e in r["stw"] if e["new"] != 0] for r in main_runs]
    bit2 = [[e for e in r["stw"] if e["new"] & 0x04] for r in main_runs]
    rep.check("动态 D2：STW [0x6] 见非零功能写（非恒真正对照），全窗 0 笔置 bit2(0x04)",
              all(len(x) >= 1 for x in nonzero) and all(len(x) == 0 for x in bit2),
              [{"label": r["label"], "stw_n": len(r["stw"]),
                "vals": sorted({hex(e["new"]) for e in r["stw"]}),
                "nonzero": len(n), "bit2": len(b)}
               for r, n, b in zip(main_runs, nonzero, bit2)])

    gate_hits = [[e for e in r["regs"] if e["pc"] == PC_GATE] for r in main_runs]
    copy_hits = [[e for e in r["regs"] if e["pc"] in (PC_COPY, PC_INDIRECT)] for r in main_runs]
    rep.check("动态 D3：0x8E646 门至少一组自然求值且拷贝块 0x8E698 / 间接门 0x8E848 全 0 命中",
              any(len(x) >= 1 for x in gate_hits)
              and all(len(x) == 0 for x in copy_hits),
              [{"label": r["label"], "gate_n": len(g),
                "gate_first": (g[0]["steps"], g[0]["regs"].get(0)) if g else None,
                "copy_n": len(x)}
               for r, g, x in zip(main_runs, gate_hits, copy_hits)])

    rep.check("动态 D4：默认关 5 s 对照同样 0 笔置 bit2、0 拷贝命中",
              results[2]["phase"] == "spi" and results[2]["error"] is None
              and not any(e["new"] & 0x04 for e in results[2]["stw"])
              and not any(e["pc"] in (PC_COPY, PC_INDIRECT) for e in results[2]["regs"]),
              {"label": results[2]["label"], "stw_n": len(results[2]["stw"]),
               "vals": sorted({hex(e["new"]) for e in results[2]["stw"]}),
               "reg_n": len(results[2]["regs"])})

    out = {"round": 193, "checks": rep.checks,
           "pass": sum(1 for c in rep.checks if c["ok"]),
           "total": len(rep.checks), "runs": results}
    ART.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
    print("RESULT: %d PASS / %d FAIL -> %s" % (out["pass"], out["total"] - out["pass"], OUT), flush=True)
    return 0 if out["pass"] == out["total"] else 1


if __name__ == "__main__":
    sys.exit(main())
