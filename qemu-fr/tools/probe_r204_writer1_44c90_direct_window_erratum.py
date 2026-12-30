#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 204（P1 §1）：writer1 `[0x44C90].bit1` 直接窗口假阴性勘误与独立动态复核。

承接并发 R203 的间接调用写者发现，勘误本报告初版（R203 直接立即数 +10 指令窗口扫描）的
假阴性：`0xB5846 call @r12→0xB6984` 内 4 处 `borl #2 @r5(=0x44C90)` 确为固件写者，
但运行期该路径休眠 + 活跃 `0xAE564 bandl #D` 清零。本探针独立核验直接窗口为何漏检，
并以 `stw 0x44C90 len=4` 动态复核 bit1 恒 0 而 bit0/bit3/bit4/高半字节自然写可观测。

纯只读取证，未改 C/H/默认 env、未写自然 RAM、未伪造 IRQ/flag，不宣称自然打通。

运行（须在支持 AF_UNIX 的 WSL/Linux Python 下）：
    python3 -u qemu-fr/tools/probe_r204_writer1_44c90_direct_window_erratum.py
"""
import json
import sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
for extra in (REPO / "emu", REPO / "qemu-fr" / "tools"):
    if str(extra) not in sys.path:
        sys.path.insert(0, str(extra))

import fr_dis  # noqa: E402
import probe_r147_flag9_1000_cmd05_g4_81700 as p147  # noqa: E402
import probe_r154_d582_vec1d_g6_writer2 as p154  # noqa: E402
import probe_r155_task4_fe01_flag7_2000_blocker as p155  # noqa: E402
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402

FW = REPO / "data" / "A3000111.bin"
ART = REPO / "results" / "analysis" / "artifacts" / "r204_writer1_44c90_direct_window_erratum"
OUT = ART / "r204_writer1_44c90_direct_window_erratum.json"
GATE = 0x44C90
RUNTIME = 30.0


class Reporter:
    def __init__(self):
        self.checks = []

    def check(self, name, ok, detail=""):
        ok = bool(ok)
        self.checks.append({"name": name, "ok": ok, "detail": str(detail)[:5000]})
        print("  [%s] %s%s" % ("PASS" if ok else "FAIL", name,
                              (" :: " + str(detail)[:300]) if not ok else ""), flush=True)
        return ok


def _run(label, runtime, boot_knobs=True):
    wb = dict(p147.ZERO_W_B)
    wb.update(p154.TICK_ENV)
    wa = dict(p147.ZERO_W_A)
    if boot_knobs:
        wa.update({"D300_A_D582": "1", "D300_A_DMA208": "1",
                   "D300_A_DMA208_DELAY_US": "20000"})
    raw = p154._a_globals(0x81700, "g4b")
    pairs = list(zip(raw[0::2], raw[1::2]))
    ag = [x for pair in pairs
          if not (pair[1].startswith("fr-cpu.reglog-on-pc=")
                  or pair[1].startswith("fr-cpu.reglog-max="))
          for x in pair]
    ag += ["-global", "fr-cpu.stw-addr=0x%X" % GATE,
           "-global", "fr-cpu.stw-len=4", "-global", "fr-cpu.stw-max=20000"]
    r = None
    for _attempt in range(2):
        b = SpiDuplexBridge(p154.QEMU, p154.FWA, str(REPO / "data" / "B3000111.bin"),
                            runtime_b=runtime, reg_pc="0x%X" % 0x81700,
                            a_globals=ag, watch_a=wa, watch_b=wb)
        r = b.run(label=label)
        if r.get("phase") == "spi" and r.get("error") is None and Path(r["a_log"]).is_file():
            break
    lines = Path(r["a_log"]).read_text(encoding="utf-8", errors="replace").splitlines()
    stw = [e for e in p155._stw_events(lines) if GATE <= e["addr"] < GATE + 4]
    stw.sort(key=lambda e: e["steps"])
    return {"label": label, "phase": r.get("phase"), "error": r.get("error"),
            "b_count": r.get("b_count"), "stw": stw}


def main():
    rep = Reporter()
    fw = FW.read_bytes()
    base = 0x80000
    off = 0
    ins = []
    while off + 2 <= len(fw):
        d = fr_dis.TABLE.decode(fw, off)
        if d:
            ins.append((base + off, d[0], d[2], d[3]))
        off += (d[3] if d else 2)
    order = [pc for pc, _, _, _ in ins]
    pos = {pc: i for i, pc in enumerate(order)}
    idx = {pc: (mn, v) for pc, mn, v, _ in ins}

    near = Counter()
    for pc, mn, v, _ in ins:
        for val in v.values():
            if isinstance(val, int) and 0x44C80 <= val <= 0x44C9F:
                near[hex(val)] += 1
    rep.check("静态 S1：`0x44C80..0x44C9F` 邻域引用共 %d 处，全部以 0x44C90 起，"
              "0 处 `0x44C80` 基址+0x10 间接写者" % sum(near.values()),
              sum(near.values()) == 77 and "0x44c80" not in near
              and near.get("0x44c90") == 33,
              {"histogram": dict(sorted(near.items()))})

    refs90 = [pc for pc, mn, v, _ in ins
              if any(isinstance(x, int) and x == GATE for x in v.values())]
    callee = [x.lower() for x in fr_dis.disasm_addr(fw, 0xB6984, 0xB69A0, base)]
    caller = [x.lower() for x in fr_dis.disasm_addr(fw, 0xB57F8, 0xB5850, base)]
    setters = [(hex(pc), idx[pc][0]) for pc in (0xB6A4C, 0xB6A5A, 0xB6A72, 0xB6AA8)
               if idx[pc][0] == "borl" and idx[pc][1].get("u4") == 2 and idx[pc][1].get("ri") == 5]
    rep.check("静态 S2（勘误初版假阴性）：间接 callee `0xB6984` 以 `0xB698A ldi #0x44C90,r5` 建立地址，"
              "4 处 `borl #2 @r5` 置 `[0x44C90].bit1`；调用者 `0xB5846 call @r12→0xB6984`，"
              "返回后 `0xB5848 btstl #2 @r9` 消费（直接 +10 窗口漏扫该 callee）",
              len(setters) == 4
              and any(x.startswith("000b698a") and "#0x44c90" in x for x in callee)
              and any(x.startswith("000b5800") and "#0x44c90" in x for x in caller)
              and any(x.startswith("000b5842") and "#0xb6984" in x for x in caller)
              and any(x.startswith("000b5846") and "call" in x for x in caller)
              and any(x.startswith("000b5848") and "btstl" in x and "#0x2" in x for x in caller),
              {"callee_setters": setters, "caller": caller[-6:]})

    mask_sites = []
    for pc in (0xAE4CA, 0xAF3E4, 0xAEEE0, 0xB6630):
        win = [x for x in fr_dis.disasm_addr(fw, pc, pc + 0x18, base)]
        mask_sites.append({"pc": hex(pc), "lines": win[:10]})
    rep.check("静态 S3：直接立即数窗口内写 `[0x44C90]` 的掩码仅 bit0(0xAEEE4)/bit3(0xB6638)/"
              "高半字节与 `0xFFFFFF0F` 保留掩码 + 0x10/0x70（正是该窗口口径造成 bit1 假阴性）",
              all("0x44c90" in "".join(x["lines"]).lower() for x in mask_sites)
              and "ffffff0f" in "".join("".join(x["lines"]) for x in mask_sites).lower(),
              {"sites": mask_sites})

    def apply(old, op):
        if op == "0x01":
            return old | 0x01
        if op == "0x08":
            return old | 0x08
        if op == "preserve_10":
            return (old & 0x0F) | 0x10
        if op == "preserve_70":
            return (old & 0x0F) | 0x70
        return old
    vals = []
    for op in ("0x01", "0x08", "preserve_10", "preserve_70"):
        vals.append(apply(vals[-1] if vals else 0, op))
    rep.check("纯函数 S4：顺序应用固件四种已知掩码从 0 出发 bit1 恒 0；"
              "反事实 `old|0x02` 才置位（非恒真）",
              all((v & 0x02) == 0 for v in vals) and ((0 | 0x02) & 0x02) != 0,
              {"vals": [hex(v) for v in vals], "cf": hex(0 | 0x02)})

    cases = [("r203_a", RUNTIME, True), ("r203_b", RUNTIME, True),
             ("r203_off", 5.0, False)]
    with ThreadPoolExecutor(max_workers=3) as ex:
        results = list(ex.map(lambda c: _run(*c), cases))
    main_runs = results[:2]

    rep.check("动态 D1：30 s × 2 g4b 底座全部 phase=spi / error=None",
              all(r["phase"] == "spi" and r["error"] is None for r in main_runs)
              and all((r["b_count"] or 0) > 100 for r in main_runs),
              [{"label": r["label"], "phase": r["phase"], "error": r["error"],
                "b_count": r["b_count"]} for r in main_runs])

    rep.check("动态 D2：`stw 0x44C90 len=4` 有自然写（bit0/bit3/bit4 可观测，非恒真），"
              "但全窗 `[0x44C90].bit1` 恒 0（静态间接写者路径休眠 + `0xAE564` 活跃清零）",
              all(len(r["stw"]) > 0 for r in results)
              and all(not any(e["addr"] == GATE and (e["new"] & 0x02) for e in r["stw"])
                      for r in results)
              and all(any(e["addr"] == GATE and (e["new"] & (0x01 | 0x08 | 0x10))
                          for e in r["stw"]) for r in results),
              [{"label": r["label"], "stw_n": len(r["stw"]),
                "vals90": sorted({hex(e["new"]) for e in r["stw"] if e["addr"] == GATE}),
                "pcs": sorted({hex(e["pc"]) for e in r["stw"] if e["addr"] == GATE})}
               for r in results])

    rep.check("动态 D3：默认关 5 s 对照同样 bit1 恒 0 且有非零写（非恒真）",
              results[2]["phase"] == "spi" and results[2]["error"] is None
              and any(e["addr"] == GATE and (e["new"] & (0x01 | 0x08 | 0x10))
                      for e in results[2]["stw"])
              and not any(e["addr"] == GATE and (e["new"] & 0x02)
                          for e in results[2]["stw"]),
              {"label": results[2]["label"], "stw_n": len(results[2]["stw"]),
               "vals90": sorted({hex(e["new"]) for e in results[2]["stw"]
                                 if e["addr"] == GATE})})

    ART.mkdir(parents=True, exist_ok=True)
    slim = []
    for r in results:
        c = dict(r)
        c["stw_total"] = len(r["stw"])
        c["stw_vals"] = sorted({hex(e["new"]) for e in r["stw"] if e["addr"] == GATE})
        c["stw_pcs"] = sorted({hex(e["pc"]) for e in r["stw"] if e["addr"] == GATE})
        c["stw"] = r["stw"][:100]  # 保留样本，避免工件膨胀
        slim.append(c)
    out = {"round": 204, "checks": rep.checks,
           "pass": sum(1 for c in rep.checks if c["ok"]),
           "total": len(rep.checks), "runs": slim}
    OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("SUMMARY %d/%d PASS -> %s" % (out["pass"], out["total"], OUT), flush=True)
    return 0 if out["pass"] == out["total"] else 1


if __name__ == "__main__":
    sys.exit(main())
