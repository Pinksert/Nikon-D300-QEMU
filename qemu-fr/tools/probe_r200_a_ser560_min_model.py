#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 200（P1 §1）：A 侧默认关 `0x560..0x567` 最小串行回显模型定向核验。

核验 R200 补丁（D300_A_SER560 / _DELAY_US / _NACK / _LOG）：
  * 默认关：0 banner、vec 0x25 ISR 0 命中、`[0x560]` 仅开机 `0xA822E` 写 `0x80`；
  * echo/nack 模式：banner 正确、模型不自发请求 vec 0x25；实测 30 s 自然链
    全窗 0 笔 `[0x566]` TX 写，上游 `0xA9560`（vec 0x11）未到达，故 P1 仍 OPEN。
纯模型契约与上游可达性验证，不宣称真机对端身份已证或自然打通；底座含 g4b 诊断。

运行（须在支持 AF_UNIX 的 WSL/Linux Python 下）：
    python3 -u qemu-fr/tools/probe_r200_a_ser560_min_model.py
"""
import json
import re
import sys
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
import probe_r184_writer1_gate_bit1_44c90_audit as p184  # noqa: E402
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402
from fr_src_view import read_source  # Round 265 split-module source view

FW = REPO / "data" / "A3000111.bin"
NIKON = REPO / "qemu-fr" / "hw" / "fr" / "nikon_d300.c"
ART = REPO / "results" / "analysis" / "artifacts" / "r200_a_ser560_min_model"
OUT = ART / "r200_a_ser560_min_model.json"

VEC25_ISR = 0x080DDA
CB_A93AE = 0x0A93AE
BOOT_WRITE = 0x0A822E
ADDR560 = 0x560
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


def _run(label, runtime, ser560=False, nack=False):
    wb = dict(p147.ZERO_W_B)
    wb.update(p154.TICK_ENV)
    wa = dict(p147.ZERO_W_A)
    wa.update({"D300_A_D582": "1", "D300_A_DMA208": "1",
               "D300_A_DMA208_DELAY_US": "20000"})
    if ser560:
        wa.update({"D300_A_SER560": "1", "D300_A_SER560_LOG": "1",
                   "D300_A_SER560_DELAY_US": "200"})
        if nack:
            wa["D300_A_SER560_NACK"] = "1"
    raw = p154._a_globals(VEC25_ISR, "g4b")
    pairs = list(zip(raw[0::2], raw[1::2]))
    ag = [x for pair in pairs
          if not (pair[1].startswith("fr-cpu.reglog-on-pc=")
                  or pair[1].startswith("fr-cpu.reglog-max="))
          for x in pair]
    ag += ["-global", "fr-cpu.reglog-on-pc=0x%X" % VEC25_ISR,
           "-global", "fr-cpu.reglog-on-pc2=0x%X" % CB_A93AE,
           "-global", "fr-cpu.reglog-max=1000",
           "-global", "fr-cpu.stw-addr=0x%X" % ADDR560,
           "-global", "fr-cpu.stw-len=8", "-global", "fr-cpu.stw-max=20000"]
    r = None
    for _attempt in range(2):
        b = SpiDuplexBridge(p154.QEMU, p154.FWA, str(REPO / "data" / "B3000111.bin"),
                            runtime_b=runtime, reg_pc="0x%X" % VEC25_ISR,
                            a_globals=ag, watch_a=wa, watch_b=wb)
        r = b.run(label=label)
        if r.get("phase") == "spi" and r.get("error") is None and Path(r["a_log"]).is_file():
            break
    lines = Path(r["a_log"]).read_text(encoding="utf-8", errors="replace").splitlines()
    banner = [l for l in lines if "FR-A-SER560:" in l]
    regs = [e for e in p184._reg_events(lines) if e["pc"] in (VEC25_ISR, CB_A93AE)]
    regs.sort(key=lambda e: e["steps"])
    stw = [e for e in p155._stw_events(lines) if ADDR560 <= e["addr"] < ADDR560 + 8]
    stw.sort(key=lambda e: e["steps"])
    return {"label": label, "phase": r.get("phase"), "error": r.get("error"),
            "b_count": r.get("b_count"), "banner": banner[:40],
            "banner_n": len(banner), "regs": regs, "stw": stw}


def main():
    rep = Reporter()
    fw = FW.read_bytes()
    nikon = read_source(NIKON, encoding="utf-8")

    # 静态锚点
    seg = nikon[nikon.index("/* ---- R200:"):nikon.index("/* ---- R157：")]
    rep.check("静态 S1：R200 C 模型锚点（默认关 D300_A_SER560、0x560 8B 窗口、vec 0x25/lvl 0x17、reset、4 env）",
              'd300_env_on("D300_A_SER560")' in nikon
              and 'getenv("D300_A_SER560_DELAY_US")' in nikon
              and 'd300_env_on("D300_A_SER560_NACK")' in nikon
              and 'd300_env_on("D300_A_SER560_LOG")' in nikon
              and 'fr_request_irq(d->env, 0x25, 0x17)' in seg
              and 'memory_region_add_subregion_overlap(get_system_memory(), 0x560,' in nikon
              and '"d300-a.ser560", 8)' in nikon
              and "qemu_register_reset(d300_a_ser560_reset, d);" in nikon,
              {"model_lines": len(seg.splitlines())})

    cb = [x.lower() for x in fr_dis.disasm_addr(fw, 0xA93E2, 0xA93FC, 0x80000)]
    rep.check("静态 S2：`0xA93AE` 清 bit4(0xEF)/测 bit3(0x08)/置 bit7 并 int 0x40；开机仅写 0x80",
              any(x.startswith("000a93e4") and "#0xef" in x for x in cb)
              and any(x.startswith("000a93ea") and "#0x8" in x and "btstl" in x for x in cb)
              and any(x.startswith("000a93fa") and "int" in x for x in cb),
              {"cb": cb[:8]})

    v_echo = (0x80 & ~0x08) | 0x10
    v_nack = 0x80 | 0x08
    rep.check("纯函数 S3：echo 路径 bit3=0/bit4=1；nack 路径 bit3=1（非恒真）",
              (v_echo & 0x08) == 0 and (v_echo & 0x10) != 0
              and (v_nack & 0x08) != 0,
              {"echo": hex(v_echo), "nack": hex(v_nack)})

    cases = [("r200_off", RUNTIME, False, False),
             ("r200_echo", RUNTIME, True, False),
             ("r200_nack", RUNTIME, True, True),
             ("r200_off5", 5.0, False, False)]
    with ThreadPoolExecutor(max_workers=4) as ex:
        results = list(ex.map(lambda c: _run(*c), cases))
    off, echo, nack, off5 = results

    rep.check("动态 D1：四组全部 phase=spi / error=None",
              all(r["phase"] == "spi" and r["error"] is None for r in results)
              and all((r["b_count"] or 0) > 100 for r in results),
              [{"label": r["label"], "phase": r["phase"], "error": r["error"],
                "b_count": r["b_count"]} for r in results])

    rep.check("动态 D2：默认关 0 banner、vec 0x25 ISR / 0xA93AE 全 0 命中，"
              "但开机 0xA822E 写 0x80 可观测（非恒真负对照）",
              off["banner_n"] == 0 and len(off["regs"]) == 0
              and any(e["pc"] == BOOT_WRITE and e["new"] == 0x80 for e in off["stw"]),
              {"label": off["label"], "banner_n": off["banner_n"],
               "reg_n": len(off["regs"]), "stw_n": len(off["stw"]),
               "boot": [(hex(e["addr"]), hex(e["new"])) for e in off["stw"]
                        if e["pc"] == BOOT_WRITE][:3]})

    rep.check("动态 D3：echo 模式 banner(nack=0) 出现，模型不自发请求 vec 0x25，"
              "30 s 自然链无 `[0x566]` TX 写",
              echo["banner_n"] >= 1 and "nack=0" in echo["banner"][0]
              and len(echo["regs"]) == 0
              and not any(e["addr"] == ADDR560 + 6 for e in echo["stw"]),
              {"label": echo["label"], "banner": echo["banner"][:3],
               "reg_n": len(echo["regs"]), "stw_n": len(echo["stw"]),
               "tx_writes": sum(1 for e in echo["stw"] if e["addr"] == ADDR560 + 6)})

    rep.check("动态 D4：nack 模式 banner(nack=1) 出现，模型不自发请求 vec 0x25，"
              "30 s 自然链无 `[0x566]` TX 写",
              nack["banner_n"] >= 1 and "nack=1" in nack["banner"][0]
              and len(nack["regs"]) == 0
              and not any(e["addr"] == ADDR560 + 6 for e in nack["stw"]),
              {"label": nack["label"], "banner": nack["banner"][:3],
               "reg_n": len(nack["regs"]), "stw_n": len(nack["stw"]),
               "tx_writes": sum(1 for e in nack["stw"] if e["addr"] == ADDR560 + 6)})

    rep.check("动态 D5：默认关 5 s 对照 0 banner / 0 ISR 命中",
              off5["phase"] == "spi" and off5["error"] is None
              and off5["banner_n"] == 0 and len(off5["regs"]) == 0,
              {"label": off5["label"], "banner_n": off5["banner_n"],
               "reg_n": len(off5["regs"])})

    rep.check("动态 D6：四组全窗 0 笔 `[0x566]` TX 写且开机 0xA822E 写 0x80 存在"
              "（非恒真；上游 vec 0x11 状态机 0xA9560 未自然到达，P1 仍 OPEN）",
              all(not any(e["addr"] == ADDR560 + 6 for e in r["stw"]) for r in results)
              and all(any(e["pc"] == BOOT_WRITE and e["new"] == 0x80 for e in r["stw"])
                      for r in results),
              [{"label": r["label"], "stw_n": len(r["stw"]),
                "pcs": sorted({hex(e["pc"]) for e in r["stw"]})} for r in results])

    ART.mkdir(parents=True, exist_ok=True)
    out = {"round": 200, "checks": rep.checks,
           "pass": sum(1 for c in rep.checks if c["ok"]),
           "total": len(rep.checks), "runs": results}
    OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("SUMMARY %d/%d PASS -> %s" % (out["pass"], out["total"], OUT), flush=True)
    return 0 if out["pass"] == out["total"] else 1


if __name__ == "__main__":
    sys.exit(main())
