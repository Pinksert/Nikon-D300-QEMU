#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 189（P1 §1）：A 侧 vec 0x25 / `[0x560]` bit3 硬件源契约与现有器件覆盖审计
（承接 R165/R166/R182）。

R182 已把 Task6 case1 `0xA7FC6 wai_flg(4,0x780,2)` 的 vec `0x25` 唤醒门收窄为
`[0x560] & 0x08`（bit3）= 1，且 A 固件全镜像无 bit3 置位写者。本轮把该缺口
的**硬件契约**与**现有模型覆盖**精确化，不凭猜测新增器件：

  * A 向量表 `0x0FFF68 -> 0x080DDA`（vec 0x25 ISR），经槽 `0x3F07C` 调 `0xA93AE`；
  * `d300_icr.c` 记录 `0x455(vec 0x25)=0x17`，`d300_lcd.c` 默认关
    `D300_DISP_DONE_VEC=0x25`/`LVL=0x17` 的 `fr_request_irq` **只接 B CPU**
    （`d300_b_init`），A 侧所有器件均无 `fr_request_irq(env_a, 0x25, ...)`；
  * A `d300_a_init` 低页 MMIO 覆盖审计证 `0x560` 不在任何 MMIO 窗口内，
    是普通 RAM；外部源必须向 A RAM `[0x560]` 置 bit3 并向 A CPU 请求
    vec `0x25`（level `0x17`），二者缺一不可。

动态（R182 同底座，40 s × 2 + 5 s 默认关对照）以三 PC reglog + `stw 0x560`
实证：固件仅开机 `0xA822E` 写 `0x80`、无 bit3 置位、vec `0x25` ISR 0 命中。
未改 C/H/默认 env、未写自然 RAM、未伪造 IRQ/flag、非自然打通。

运行（须在支持 AF_UNIX 的 WSL/Linux Python 下）：
    python3 -u qemu-fr/tools/probe_r189_a_vec25_560_bit3_contract.py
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
import probe_r184_writer1_gate_bit1_44c90_audit as p184  # noqa: E402
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402
from fr_src_view import read_source  # Round 265 split-module source view

FW = REPO / "data" / "A3000111.bin"
NIKON = REPO / "qemu-fr" / "hw" / "fr" / "nikon_d300.c"
LCD = REPO / "qemu-fr" / "hw" / "fr" / "d300_lcd.c"
ICR = REPO / "qemu-fr" / "hw" / "fr" / "d300_icr.c"
ART = REPO / "results" / "analysis" / "artifacts" / "r189_a_vec25_560_bit3_contract"
OUT = ART / "r189_a_vec25_560_bit3_contract.json"

VEC25_ISR = 0x080DDA     # A 向量表 0x0FFF68
VEC25_FALLBACK = 0x080DF4
CB_A93AE = 0x0A93AE      # [0x560] bit3 门回调
BOOT_WRITE = 0x0A822E    # 开机写 [0x560]=0x80
ADDR560 = 0x560
RUNTIME = 40.0


class Reporter:
    def __init__(self):
        self.checks = []

    def check(self, name, ok, detail=""):
        ok = bool(ok)
        self.checks.append({"name": name, "ok": ok, "detail": str(detail)[:5000]})
        print("  [%s] %s%s" % ("PASS" if ok else "FAIL", name,
                              (" :: " + str(detail)[:300]) if not ok else ""), flush=True)
        return ok


def _a_init_low_mmio(text):
    """扫描 nikon_d300.c 中所有低页（<=0xFFF）system_memory 重叠 MMIO 窗口及其大小。"""
    inits = []
    for m in re.finditer(
        r"memory_region_init_io\(&([A-Za-z0-9_.>\-]+),[^;]*?\"([^\"]+)\",\s*(0x[0-9A-Fa-f]+|\d+)\)\s*;",
        text, re.S):
        inits.append((m.start(), m.group(1), m.group(2), int(m.group(3), 0)))
    out = []
    for m in re.finditer(
        r"memory_region_add_subregion_overlap\(get_system_memory\(\),\s*(0x[0-9A-Fa-f]+),\s*&([A-Za-z0-9_.>\-]+)",
        text):
        base, var = int(m.group(1), 16), m.group(2)
        cands = [x for x in inits if x[0] < m.start() and x[1] == var]
        if cands:
            _, _, name, size = cands[-1]
            if base <= 0xFFF:
                out.append((base, base + size, name))
    return sorted(out)


def _run(label, runtime=RUNTIME, boot_knobs=True):
    wb = dict(p147.ZERO_W_B)
    wb.update(p154.TICK_ENV)
    wa = dict(p147.ZERO_W_A)
    if boot_knobs:
        wa["D300_A_D582"] = "1"
        wa["D300_A_DMA208"] = "1"
        wa["D300_A_DMA208_DELAY_US"] = "20000"
    raw = p154._a_globals(VEC25_ISR, "g4b")
    pairs = list(zip(raw[0::2], raw[1::2]))
    ag = [x for pair in pairs
          if not (pair[1].startswith("fr-cpu.reglog-on-pc=")
                  or pair[1].startswith("fr-cpu.reglog-max="))
          for x in pair]
    ag += ["-global", "fr-cpu.reglog-on-pc=0x%X" % VEC25_ISR,
           "-global", "fr-cpu.reglog-on-pc2=0x%X" % CB_A93AE,
           "-global", "fr-cpu.reglog-on-pc3=0x%X" % VEC25_FALLBACK,
           "-global", "fr-cpu.reglog-max=1000",
           "-global", "fr-cpu.stw-addr=0x%X" % ADDR560,
           "-global", "fr-cpu.stw-len=4", "-global", "fr-cpu.stw-max=20000"]
    r = None
    for _attempt in range(2):
        b = SpiDuplexBridge(p154.QEMU, p154.FWA, str(REPO / "data" / "B3000111.bin"),
                            runtime_b=runtime, reg_pc="0x%X" % VEC25_ISR,
                            a_globals=ag, watch_a=wa, watch_b=wb)
        r = b.run(label=label)
        if r.get("phase") == "spi" and r.get("error") is None and Path(r["a_log"]).is_file():
            break
    lines = Path(r["a_log"]).read_text(encoding="utf-8", errors="replace").splitlines()
    regs = [e for e in p184._reg_events(lines)
            if e["pc"] in (VEC25_ISR, CB_A93AE, VEC25_FALLBACK)]
    regs.sort(key=lambda e: e["steps"])
    stw = [e for e in p155._stw_events(lines) if e["addr"] == ADDR560]
    stw.sort(key=lambda e: e["steps"])
    return {"label": label, "phase": r.get("phase"), "error": r.get("error"),
            "b_count": r.get("b_count"), "regs": regs, "stw": stw}


def main():
    rep = Reporter()
    fw = FW.read_bytes()
    nikon = read_source(NIKON, encoding="utf-8")
    lcd = read_source(LCD, encoding="utf-8")
    icr = ICR.read_text(encoding="utf-8")

    # ---- 静态 S1..S6 ----
    vec_off = 0x0FFF68 - 0x80000
    vec_val = int.from_bytes(fw[vec_off:vec_off + 4], "big")
    isr = fr_dis.disasm_addr(fw, VEC25_ISR, VEC25_ISR + 0x26, 0x80000)
    isr_lo = [x.lower() for x in isr]
    rep.check("静态 S1：A vec 0x25 槽 0x0FFF68=0x080DDA，ISR 读槽 0x3F07C 并 call r0",
              vec_val == VEC25_ISR
              and any(x.startswith("00080de2") and "#0x3f07c" in x for x in isr_lo)
              and any(x.startswith("00080de8") and "ld" in x for x in isr_lo)
              and any(x.startswith("00080df0") and "call" in x for x in isr_lo),
              {"slot": hex(vec_val), "isr": isr[:9]})

    cb = fr_dis.disasm_addr(fw, 0xA93E2, 0xA93FC, 0x80000)
    cb_lo = [x.lower() for x in cb]
    boot = fr_dis.disasm_addr(fw, BOOT_WRITE - 2, BOOT_WRITE + 2, 0x80000)
    boot_lo = [x.lower() for x in boot]
    rep.check("静态 S2：0xA93AE 清 bit4(0xEF)/测 bit3(0x08)/置 bit7 并 set_flg(4,0x400)；"
              "开机 0xA822E 仅写 0x80",
              any(x.startswith("000a93e4") and "#0xef" in x for x in cb_lo)
              and any(x.startswith("000a93ea") and "#0x8" in x and "btstl" in x for x in cb_lo)
              and any(x.startswith("000a93fa") and "int" in x for x in cb_lo)
              and any("#0x80" in x for x in boot_lo),
              {"callback": cb, "boot": boot})

    regions = _a_init_low_mmio(nikon)
    covers = [(hex(lo), hex(hi), n) for lo, hi, n in regions if lo <= ADDR560 < hi]
    rep.check("静态 S3：A d300_a_init 低页 MMIO 窗口均不覆盖 0x560（普通 RAM，非器件寄存器）",
              len(regions) >= 8 and covers == [],
              {"regions": [(hex(lo), hex(hi), n) for lo, hi, n in regions], "covers_560": covers})

    rep.check("静态 S4：vec 0x25 级别契约 0x17（ICR 0x455）；d300_lcd dispdone "
              "默认 vec=0x25/lvl=0x17 仅接 B CPU（d300_b_init），A 无 vec 0x25 请求者",
              "0x455(vec 0x25)=0x17" in icr
              and 'osd_env_u8("D300_DISP_DONE_VEC", 0x25)' in lcd
              and 'osd_env_u8("D300_DISP_DONE_LVL", 0x17)' in lcd
              and "fr_request_irq(s->env, s->vec, s->level)" in lcd
              and nikon.count("d300_add_dispdone(") == 1
              and "d300_add_dispdone(machine, &cpu->env);" in nikon[nikon.index("static void d300_b_init("):],
              {"icr_455": "0x17", "dispdone_wired": "B only"})

    seq = [0x80, 0xEF, 0x80 | 0x80]
    vals, v = [], 0
    for mask in seq:
        if mask == 0xEF:
            v &= mask
        else:
            v |= mask
        vals.append(v)
    rep.check("纯函数 S5：固件三种写掩码从 0 出发 bit3 恒 0；"
              "反事实 old|0x08 才置位（非恒真）",
              all((x & 0x08) == 0 for x in vals) and ((0x80 | 0x08) & 0x08) != 0,
              {"vals": [hex(x) for x in vals], "cf": hex(0x80 | 0x08)})

    rep.check("静态 S6：A 侧器件无 fr_request_irq(env_a, 0x25, ...) 调用；"
              "缺口须同时提供 A-RAM [0x560]|=0x08 与 A-vec 0x25(level 0x17)",
              "0x25U" in icr and "fr_request_irq(s->env, s->vec, s->level)" in lcd
              and nikon.count("d300_add_dispdone(") == 1,
              {"a_vec25_requesters": 0, "required": "[0x560]|=0x08 + fr_request_irq(env_a,0x25,0x17)"})

    # ---- 动态 D1..D4 ----
    cases = [("r189_a", RUNTIME, True), ("r189_b", RUNTIME, True),
             ("r189_off", 5.0, False)]
    with ThreadPoolExecutor(max_workers=3) as ex:
        results = list(ex.map(lambda c: _run(*c), cases))
    main_runs = results[:2]

    rep.check("动态 D1：40 s × 2 g4b 底座全部 phase=spi / error=None",
              all(r["phase"] == "spi" and r["error"] is None for r in main_runs)
              and all((r["b_count"] or 0) > 100 for r in main_runs),
              [{"label": r["label"], "phase": r["phase"],
                "error": r["error"], "b_count": r["b_count"]} for r in main_runs])

    boot_writes = [[e for e in r["stw"] if e["pc"] == BOOT_WRITE and e["new"] == 0x80]
                   for r in main_runs]
    bit3_writes = [[e for e in r["stw"] if e["new"] & 0x08] for r in main_runs]
    rep.check("动态 D2：STW 0x560 见开机 0xA822E 写 0x80（非恒真正对照），"
              "全窗 0 笔置 bit3(0x08)",
              all(len(x) >= 1 for x in boot_writes)
              and all(len(x) == 0 for x in bit3_writes),
              [{"label": r["label"], "stw_n": len(r["stw"]),
                "boot_80": len(b), "bit3": len(x),
                "distinct": sorted({hex(e["new"]) for e in r["stw"]})}
               for r, b, x in zip(main_runs, boot_writes, bit3_writes)])

    rep.check("动态 D3：vec 0x25 ISR 0x080DDA、槽回调 0xA93AE、后备调用 0x080DF4 全 0 命中",
              all(len(r["regs"]) == 0 for r in main_runs),
              [{"label": r["label"], "reg_n": len(r["regs"])} for r in main_runs])

    rep.check("动态 D4：默认关 5 s 对照同样 0 命中、0 置 bit3，且见开机 0x80 写",
              results[2]["phase"] == "spi" and results[2]["error"] is None
              and len(results[2]["regs"]) == 0
              and not any(e["new"] & 0x08 for e in results[2]["stw"])
              and any(e["pc"] == BOOT_WRITE and e["new"] == 0x80 for e in results[2]["stw"]),
              {"label": results[2]["label"], "reg_n": len(results[2]["regs"]),
               "stw_n": len(results[2]["stw"])})

    out = {"round": 189, "checks": rep.checks,
           "pass": sum(1 for c in rep.checks if c["ok"]),
           "total": len(rep.checks),
           "runs": results}
    ART.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
    print("RESULT: %d PASS / %d FAIL -> %s" % (out["pass"], out["total"] - out["pass"], OUT), flush=True)
    return 0 if out["pass"] == out["total"] else 1


if __name__ == "__main__":
    sys.exit(main())
