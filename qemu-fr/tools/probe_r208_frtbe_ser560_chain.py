#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 208（P1 §1）：默认关 `D300_A_FRT_BE=1` 最小自由运行/比较匹配模型
与 `D300_A_SER560=1` 串联验证（vec 0x3E → 0x0A92E8 → TX → vec 0x25 → flag4）。

模型契约（`qemu-fr/hw/fr/nikon_d300.c`，默认关）：
  * `[0xBE..0xBF]` 16-bit 大端自由运行计数，虚拟时钟周期
    `D300_A_FRT_BE_PERIOD_US`（默认 1000 us）；
  * `[0xAA..0xAB]` 16-bit 比较寄存器，`[0xAB].bit5`（`borh #0x2`）武装；
  * `(cnt & 0x1FFF) == (cmp & 0x1FFF)` 时请求 A `vec 0x3E`
    （`D300_A_FRT_BE_VEC`/`_LVL`，默认 `0x3E`/`0x1A`，ICR `0x46E=0x1A`）。

纯只读取证：不改 C/H/默认 env、不写自然 RAM、不伪造 IRQ/flag/poke，
不宣称自然打通或真机时钟频率已证。

运行（须在支持 AF_UNIX 的 WSL/Linux Python 下）：
    python3 -u qemu-fr/tools/probe_r208_frtbe_ser560_chain.py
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
import probe_r124_cmd05_payload_chain as p124  # noqa: E402
import probe_r147_flag9_1000_cmd05_g4_81700 as p147  # noqa: E402
import probe_r154_d582_vec1d_g6_writer2 as p154  # noqa: E402
import probe_r155_task4_fe01_flag7_2000_blocker as p155  # noqa: E402
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402
from fr_src_view import read_source  # Round 265 split-module source view

FW = REPO / "data" / "A3000111.bin"
NIKON = REPO / "qemu-fr" / "hw" / "fr" / "nikon_d300.c"
BASE = 0x80000
ART = REPO / "results" / "analysis" / "artifacts" / "r208_frtbe_ser560_chain"
OUT = ART / "r208_frtbe_ser560_chain.json"

RUNTIME = 40.0
REG_MAX = 100000
STW_MAX = 20000

PC_VEC3E = 0x08129C
PC_CB92E8 = 0x0A92E8
PC_VEC25 = 0x080DDA
PC_CB93AE = 0x0A93AE
PC_SET100 = 0x0A939E
PC_SET400 = 0x0A93F6
PC_WAIT = 0x0A7FC6
ADDR_AA = 0xAA
ADDR_560 = 0x560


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
        self.checks.append({"name": name, "ok": ok, "detail": str(detail)[:5000]})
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
        pm = re.search(r"ps=0x([0-9a-f]+)", m.group(0), re.I)
        out.append({"pc": int(m.group(1), 16), "ps": int(pm.group(1), 16) if pm else None,
                    "steps": int(m.group(5)),
                    "regs": {k: regs.get(k) for k in (0, 4, 5, 6, 7, 8, 10, 11, 12)}})
    return out


def _clean_globals(pc):
    """剥离 g4b 诊断注入/setflg/evtAt，仅保留纯固件路径 + reglog/stw。"""
    raw = p154._a_globals(pc, "g4b")
    drop = ("fr-cpu.inject-", "fr-cpu.evtat-", "fr-cpu.setflg-",
            "fr-cpu.reglog-on-pc=", "fr-cpu.reglog-max=")
    return [x for i in range(0, len(raw), 2)
            if not any(raw[i + 1].startswith(k) for k in drop)
            for x in (raw[i], raw[i + 1])]


def _run(label, runtime, frt=False, ser560=False, reg_pcs=(PC_VEC3E, PC_CB92E8, PC_VEC25),
         stw_addr=ADDR_AA, stw_len=2, clean=False):
    wb = dict(p147.ZERO_W_B)
    wb.pop("D300_TIMER_TICK", None)
    wb.pop("D300_CF", None)
    wb["D300_B_TICK48"] = "1"
    wa = dict(p147.ZERO_W_A)
    wa.update({"D300_A_D582": "1", "D300_A_DMA208": "1",
               "D300_A_DMA208_DELAY_US": "20000"})
    if frt:
        wa.update({"D300_A_FRT_BE": "1", "D300_A_FRT_BE_LOG": "1",
                   "D300_A_FRT_BE_PERIOD_US": "1000"})
    if ser560:
        wa.update({"D300_A_SER560": "1", "D300_A_SER560_LOG": "1",
                   "D300_A_SER560_DELAY_US": "200"})
    ag = _clean_globals(reg_pcs[0]) if clean else None
    if ag is None:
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
    frt_banner = [l for l in alines if "FR-A-FRTBE: enabled" in l]
    frt_irq = [l for l in alines if "FR-A-FRTBE: vec" in l]
    ser_banner = [l for l in alines if "FR-A-SER560: enabled" in l]
    stw = sorted([e for e in p155._stw_events(alines)
                  if stw_addr <= e["addr"] < stw_addr + stw_len],
                 key=lambda e: e["steps"])
    regs = sorted([e for e in _reg_events(alines) if e["pc"] in reg_pcs],
                  key=lambda e: e["steps"])
    b_cmd09 = sum(1 for e in _reg_events(blines) if e["pc"] == 0x19EAA6)
    return {"label": label, "phase": r.get("phase"), "error": r.get("error"),
            "b_count": r.get("b_count"), "b_cmd09": b_cmd09,
            "frt_banner": frt_banner[:3], "frt_irq": frt_irq[:8],
            "frt_irq_n": len(frt_irq), "ser_banner": ser_banner[:3],
            "reg_pcs": [hex(p) for p in reg_pcs],
            "reg_counts": {hex(p): sum(1 for e in regs if e["pc"] == p)
                           for p in reg_pcs},
            "reg_total": len(regs),
            "reg_sample": [{"pc": hex(e["pc"]), "steps": e["steps"],
                            "ps": hex(e["ps"]) if e.get("ps") is not None else None,
                            "regs": {hex(k): hex(v) if v is not None else None
                                     for k, v in e["regs"].items() if v is not None}}
                           for e in regs[:6]],
            "stw_addr": hex(stw_addr), "stw_len": stw_len,
            "stw_total": len(stw),
            "stw_vals": sorted({hex(e["new"]) for e in stw})[:16],
            "stw_sample": [{"addr": hex(e["addr"]), "old": hex(e["old"]),
                            "new": hex(e["new"]), "pc": hex(e["pc"]),
                            "steps": e["steps"]} for e in stw[:10]]}


def static_checks(rep, out):
    print("== 静态解码（FRT_BE 契约与 vec 0x3E / Task6 链）==", flush=True)
    boot = _disasm(0x0A7F98, 0x0A7FC8)
    cb = _disasm(0x0A92E8, 0x0A93A8)
    isr3e = _disasm(0x08129C, 0x0812D0)
    nikon = read_source(NIKON, encoding="utf-8")
    out["static"] = {"boot": boot, "cb": cb[:24], "isr3e": isr3e}

    rep.check("静态 S1：开机 `0x0A7F98 dmovh #190` 读 [0xBE]、`0x0A7FA2 dmovh #170` "
              "写 [0xAA]=[0xBE]+[0x41834]，`0x0A7FA8 borh #0x2` 置启动位后 "
              "`0x0A7FC6` 进入 `wai_flg(4,0x780,2)`",
              _has(boot, 0x0A7F98, "dmovh    #190")
              and _has(boot, 0x0A7F9A, "#0x41834")
              and _has(boot, 0x0A7FA2, "dmovh    #170")
              and _has(boot, 0x0A7FA8, "borh     #0x2, r0")
              and _has(boot, 0x0A7FB8, "#0x780, r6")
              and _has(boot, 0x0A7FC6, "int      #0x40"),
              {"boot": boot})

    rep.check("静态 S2：vec 0x3E 槽 `0x0FFF04=0x08129C` 读 `[0x3F0E4]` 并 `call r0`；"
              "`0x0A7F7A` 装 `[0x3F0E4]=0x0A92E8`；"
              "`ICR[0x46E]`(vec 0x3E) 初始化 `0x1A`（level 26 使能）",
              _has(isr3e, 0x08129C, "stm0")
              and _has(isr3e, 0x0812AA, "#0x3f0e4")
              and _has(isr3e, 0x0812CC, "call     r0")
              and _has(_disasm(0x0A7F7A, 0x0A7F84), 0x0A7F7A, "#0xa92e8")
              and _has(_disasm(0x0A7F7A, 0x0A7F84), 0x0A7F7E, "#0x3f0e4")
              and _has(_disasm(0x08033E, 0x080346), 0x08033E, "#0x46e")
              and int.from_bytes(FW.read_bytes()[0x0FFF04 - BASE:0x0FFF04 - BASE + 4], "big") == 0x08129C,
              {"isr3e": isr3e})

    rep.check("静态 S3：回调 `0x0A92E8` 读 [0xBE]、重装 [0xAA]=[0xBE]+0x7A2 并置启动位、"
              "`0x0A939E set_flg(4,0x100)`",
              _has(cb, 0x0A9322, "lduh     r8, r13")
              and _has(cb, 0x0A9324, "#0x7a2, r1")
              and _has(cb, 0x0A932A, "dmovh    #170")
              and _has(cb, 0x0A9330, "borh     #0x2, r0")
              and _has(cb, 0x0A939E, "#0x100, r5")
              and _has(cb, 0x0A93A6, "int      #0x40"),
              {"cb": cb[8:20]})

    rep.check("静态 S4：C 模型锚点（默认关 D300_A_FRT_BE、双 2B 窗口 0xAA/0xBE、"
              "vec 0x3E/lvl 0x1A、reset 无 fr_cancel_irq）",
              all(k in nikon for k in ('d300_env_on("D300_A_FRT_BE")',
                                       "#define D300_A_FRT_BE_CMP  0x0000AA",
                                       "#define D300_A_FRT_BE_CNT  0x0000BE",
                                       "fr_request_irq(d->env, d->vec, d->level)",
                                       "d300_a_frtbe_reset")),
              {"ok": True})

    gate = _disasm(0x0812AE, 0x0812CE)
    boot_b1 = _disasm(0x0A7FA4, 0x0A7FB6)
    rep.check("静态 S5：vec 0x3E ISR `0x0812B2 btsth #4 @[0xB1]`（掩码 0x40）与 "
              "`0x0812BA btsth #1 @[0xB1]`（掩码 0x10）须同时为 1 才调 `[0x3F0E4]`；"
              "开机 `0xA7FA8/0xA7FAC` 仅置 `[0xAB].bit5`/`[0xB1].bit1`（`0x22`）",
              _has(gate, 0x0812B2, "btsth    #0x4, r0")
              and _has(gate, 0x0812BA, "btsth    #0x1, r0")
              and _has(gate, 0x0812CC, "call     r0")
              and _has(boot_b1, 0x0A7FA8, "borh     #0x2, r0")
              and _has(boot_b1, 0x0A7FAC, "borl     #0x2, r11"),
              {"gate": gate[:10], "boot_b1": boot_b1})


def dynamic_checks(rep, out):
    print("== 动态 40 s × 4（其中 3 组纯底座无 g4b 注入）+ 5 s 默认关 ==", flush=True)
    cases = [
        ("r208_g4b", RUNTIME, True, True, (PC_VEC3E, PC_CB92E8, PC_VEC25), ADDR_560, 8, False),
        ("r208_clean", RUNTIME, True, True, (PC_VEC3E, PC_CB92E8, PC_CB93AE), 0xB0, 2, True),
        ("r208_frt_only", RUNTIME, True, False, (PC_VEC3E, PC_CB92E8, PC_WAIT), ADDR_AA, 2, True),
        ("r208_ser_only", RUNTIME, False, True, (PC_VEC3E, PC_CB92E8, PC_VEC25), ADDR_560, 8, True),
    ]
    with ThreadPoolExecutor(max_workers=4) as ex:
        futs = [(c[0], ex.submit(_run, *c)) for c in cases]
        raw = {k: f.result() for k, f in futs}
    off = _run("r208_off", 5.0, False, False, clean=True)
    out["runs"] = [raw[c[0]] for c in cases]
    out["off"] = off
    a, b, c, d = (raw["r208_g4b"], raw["r208_clean"],
                  raw["r208_frt_only"], raw["r208_ser_only"])

    rep.check("动态 D1：4 次 40 s 全部 phase=spi/error=None；FRT_BE banner 仅在开模型组可见",
              all(x["phase"] == "spi" and x["error"] is None
                  and (x["b_count"] or 0) >= 300 for x in (a, b, c, d))
              and all(len(x["frt_banner"]) >= 1 for x in (a, b, c))
              and d["frt_banner"] == [],
              [(x["label"], x["phase"], x["b_count"], x["frt_banner"]) for x in (a, b, c, d)])

    rep.check("动态 D2：FRT_BE 比较匹配自然请求 vec 0x3E（`cnt=0x0271 cmp=0x0271`）",
              all(x["frt_irq_n"] >= 1 for x in (a, b, c))
              and d["frt_irq_n"] == 0,
              [(x["label"], x["frt_irq_n"], x["frt_irq"][:2]) for x in (a, b, c, d)])

    rep.check("动态 D3：vec 0x3E ISR `0x08129C` 在纯底座（无 g4b 注入）下自然命中 >=1，"
              "证明 FRT_BE 请求已被 A CPU 受理",
              b["reg_counts"].get(hex(PC_VEC3E), 0) >= 1
              and c["reg_counts"].get(hex(PC_VEC3E), 0) >= 1,
              {"clean": b["reg_counts"], "frt_only": c["reg_counts"],
               "samples": [b["reg_sample"][:2], c["reg_sample"][:2]]})

    rep.check("动态 D4：`[0xB1]` 纯底座自然写仅 `0x0/0x20/0x22`（无 `0x40|0x10=0x50`），"
              "`[0x3F0E4]` 回调 `0x0A92E8` 0 命中，故 `0xA92E8→[0x566]→vec 0x25` 链未打通",
              b["stw_total"] > 0
              and all((int(v, 16) & 0x50) != 0x50 for v in b["stw_vals"])
              and b["reg_counts"].get(hex(PC_CB92E8), 0) == 0
              and b["reg_counts"].get(hex(PC_CB93AE), 0) == 0,
              {"stw_vals": b["stw_vals"], "reg_counts": b["reg_counts"]})

    rep.check("动态 D5：默认关 5 s 对照 0 FRT_BE banner、0 IRQ、0 SER560 banner、vec 0x3E ISR 0 命中",
              off["phase"] == "spi" and off["error"] is None
              and off["frt_banner"] == [] and off["frt_irq_n"] == 0
              and off["ser_banner"] == []
              and off["reg_counts"].get(hex(PC_VEC3E), 0) == 0,
              {"label": off["label"], "frt_irq_n": off["frt_irq_n"],
               "reg_counts": off["reg_counts"]})


def main():
    rep = Reporter()
    out = {"round": 208, "base": "g4b + D300_A_D582 + D300_A_DMA208 + D300_B_TICK48",
           "note": "默认关 D300_A_FRT_BE / D300_A_SER560 串联验证；非自然打通"}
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
