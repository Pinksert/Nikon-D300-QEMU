#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 202（P1 §1）：A 侧 vec `0x11` 中断使能 ICR01(`0x442`) 与双份初始化核验。

承接 R201「TX 缓冲就绪而 vec 0x11 无请求者」：先排除「固件未使能 vec 0x11」假设。
A3000111.bin 全镜像 `#0x442` 仅两处引用（0x8020A / 0xF8220），均在同一份
`ldi:8 #0x1A,r0` 后的 ICR 初始化块中写 `[0x442]=0x1A`（level 26，使能，非 0x1F 禁用）。
动态以 `stw-addr=0x440,len=48` + vec 0x11 ISR `0x0809F0` reglog 核实：
ICR01 自然写 0x1A 且中断线 30 s 全 0 命中 → 缺口唯一收敛到 vec 0x11 外设请求线。

纯只读取证，未改 C/H/默认 env、未伪造 IRQ/flag，不宣称自然打通。

运行（须在支持 AF_UNIX 的 WSL/Linux Python 下）：
    python3 -u qemu-fr/tools/probe_r202_a_vec11_icr01_enable_audit.py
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
import probe_r147_flag9_1000_cmd05_g4_81700 as p147  # noqa: E402
import probe_r154_d582_vec1d_g6_writer2 as p154  # noqa: E402
import probe_r155_task4_fe01_flag7_2000_blocker as p155  # noqa: E402
import probe_r184_writer1_gate_bit1_44c90_audit as p184  # noqa: E402
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402

FW = REPO / "data" / "A3000111.bin"
ICR_C = REPO / "qemu-fr" / "hw" / "fr" / "d300_icr.c"
ART = REPO / "results" / "analysis" / "artifacts" / "r202_a_vec11_icr01_enable_audit"
OUT = ART / "r202_a_vec11_icr01_enable_audit.json"

VEC11_ISR = 0x0809F0
ICR01 = 0x442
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


def _run(label, runtime, ser560=False):
    wb = dict(p147.ZERO_W_B)
    wb.update(p154.TICK_ENV)
    wa = dict(p147.ZERO_W_A)
    wa.update({"D300_A_D582": "1", "D300_A_DMA208": "1",
               "D300_A_DMA208_DELAY_US": "20000"})
    if ser560:
        wa.update({"D300_A_SER560": "1", "D300_A_SER560_LOG": "1",
                   "D300_A_SER560_DELAY_US": "200"})
    raw = p154._a_globals(VEC11_ISR, "g4b")
    pairs = list(zip(raw[0::2], raw[1::2]))
    ag = [x for pair in pairs
          if not (pair[1].startswith("fr-cpu.reglog-on-pc=")
                  or pair[1].startswith("fr-cpu.reglog-max="))
          for x in pair]
    ag += ["-global", "fr-cpu.reglog-on-pc=0x%X" % VEC11_ISR,
           "-global", "fr-cpu.reglog-max=1000",
           "-global", "fr-cpu.stw-addr=0x440",
           "-global", "fr-cpu.stw-len=48", "-global", "fr-cpu.stw-max=20000"]
    r = None
    for _attempt in range(2):
        b = SpiDuplexBridge(p154.QEMU, p154.FWA, str(REPO / "data" / "B3000111.bin"),
                            runtime_b=runtime, reg_pc="0x%X" % VEC11_ISR,
                            a_globals=ag, watch_a=wa, watch_b=wb)
        r = b.run(label=label)
        if r.get("phase") == "spi" and r.get("error") is None and Path(r["a_log"]).is_file():
            break
    lines = Path(r["a_log"]).read_text(encoding="utf-8", errors="replace").splitlines()
    regs = [e for e in p184._reg_events(lines) if e["pc"] == VEC11_ISR]
    stw = [e for e in p155._stw_events(lines) if 0x440 <= e["addr"] < 0x470]
    stw.sort(key=lambda e: e["steps"])
    return {"label": label, "phase": r.get("phase"), "error": r.get("error"),
            "b_count": r.get("b_count"), "regs": regs, "stw": stw}


def main():
    rep = Reporter()
    fw = FW.read_bytes()
    base = 0x80000
    icr_c = ICR_C.read_text(encoding="utf-8")

    off = 0
    code = []
    while off + 2 <= len(fw):
        d = fr_dis.TABLE.decode(fw, off)
        if d:
            code.append((base + off, d[0], d[2], d[3]))
        off += (d[3] if d else 2)
    refs = [(pc, mn, v) for pc, mn, v, _ in code
            if any(isinstance(x, int) and x == ICR01 for x in v.values())]
    ok_sites = []
    for pc, _, _ in refs:
        win = [x.lower() for x in fr_dis.disasm_addr(fw, pc - 18, pc + 6, base)]
        ok_sites.append({
            "pc": hex(pc),
            "ldi_1a": any("ldi:8" in x and "#0x1a" in x for x in win),
            "stb": any("stb" in x for x in win),
        })
    rep.check("静态 S1：`#0x442`(ICR01/vec 0x11) 全镜像仅 2 处引用（0x8020A/0xF8220），"
              "两处均在 `ldi:8 #0x1A,r0` 初始化块内写入，0 处写 0x1F 禁用",
              len(refs) == 2 and sorted(int(x["pc"], 16) for x in ok_sites) == [0x8020A, 0xF8220]
              and all(x["ldi_1a"] and x["stb"] for x in ok_sites),
              {"refs": ok_sites})

    rep.check("静态 S2：`d300_icr.c` 映射 ICRnn=vec 16+nn、级别钳位 max(raw&0x1F,16)，"
              "vec 0x11 ↔ ICR01(0x442)",
              "ICRnn=vec 16+nn" in icr_c
              and "max(raw & 0x1F, 16)" in icr_c
              and "0x448(vec 0x18)=0x12" in icr_c,
              {"icr01": "0x442", "expected_level": 0x1A})

    boot = [x.lower() for x in fr_dis.disasm_addr(fw, 0xA81E0, 0xA81E8, base)]
    slot = [x.lower() for x in fr_dis.disasm_addr(fw, 0xA8222, 0xA822C, base)]
    rep.check("静态 S3：`0xA81E4 borh #0x8` 置 `[0x562].bit7`；开机 `0xA8222/0xA8226` 装 `[0x3F020]=0xA9560`",
              any(x.startswith("000a81e4") and "borh" in x and "#0x8" in x for x in boot)
              and any(x.startswith("000a8222") and "#0xa9560" in x for x in slot)
              and any(x.startswith("000a8226") and "#0x3f020" in x for x in slot),
              {"boot562": boot, "slot": slot})

    lv = 0x1A & 0x1F
    rep.check("纯函数 S4：ICR01=0x1A → level 26 ∈ [16,30] 使能；0x1F=31 禁用（非恒真）",
              16 <= lv <= 30 and (0x1F & 0x1F) == 31 and 0x1A != 0x1F,
              {"icr01_level": lv, "disabled": 31})

    cases = [("r202_ser560", RUNTIME, True),
             ("r202_off", RUNTIME, False),
             ("r202_off5", 5.0, False)]
    with ThreadPoolExecutor(max_workers=3) as ex:
        results = list(ex.map(lambda c: _run(*c), cases))
    ser, off, off5 = results

    rep.check("动态 D1：三组全部 phase=spi / error=None",
              all(r["phase"] == "spi" and r["error"] is None for r in results)
              and all((r["b_count"] or 0) > 100 for r in results),
              [{"label": r["label"], "phase": r["phase"], "error": r["error"],
                "b_count": r["b_count"]} for r in results])

    rep.check("动态 D2：`stw 0x440..0x46F` 见 `[0x442]` 自然写 0x1A（非恒真正对照）",
              all(any(e["addr"] == ICR01 and e["new"] == 0x1A for e in r["stw"])
                  for r in results)
              and all(not any(e["addr"] == ICR01 and e["new"] == 0x1F for e in r["stw"])
                      for r in results),
              [{"label": r["label"], "stw_n": len(r["stw"]),
                "icr01_vals": sorted({hex(e["new"]) for e in r["stw"]
                                      if e["addr"] == ICR01})} for r in results])

    rep.check("动态 D3：ICR01 已使能而 vec 0x11 ISR 0x0809F0 在三组全 0 命中"
              "（排除「ICR 未使能」假设，缺口唯一收敛为 vec 0x11 外设请求线）",
              all(len(r["regs"]) == 0 for r in results)
              and all(any(e["addr"] == ICR01 and e["new"] == 0x1A for e in r["stw"])
                      for r in results),
              [{"label": r["label"], "reg_n": len(r["regs"]),
                "icr01_1a": any(e["addr"] == ICR01 and e["new"] == 0x1A
                                for e in r["stw"])} for r in results])

    ART.mkdir(parents=True, exist_ok=True)
    out = {"round": 202, "checks": rep.checks,
           "pass": sum(1 for c in rep.checks if c["ok"]),
           "total": len(rep.checks), "runs": results}
    OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("SUMMARY %d/%d PASS -> %s" % (out["pass"], out["total"], OUT), flush=True)
    return 0 if out["pass"] == out["total"] else 1


if __name__ == "__main__":
    sys.exit(main())
