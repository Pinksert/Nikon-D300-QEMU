#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 217（P1 §1，承接 R216）：Task 4 两条启动通道分流与 Task 1 G6 闭环。

R216 证明 `/install` 链最上游门是 Task 4 入口 `0x8C486` 的 `(stacd&0x3F)>=5`
条件。本轮把全镜像 23 处 `sys_sta_tsk(4,stacd)` 按所属启动通道闭合：

  * 通道 A（自然通道）：`0x81544/0x8154C` 调 `0x8C7BE(r4=0/1)`；其 r4==0
    分支向 `[0x3FF5F]` 写 3、以保留掩码 `0xFFFFFDFF`/`0xFFFF7FFF` 清 `flag7 0x200`/`flag1 0x8000`，随后
    `0x8C7F4 sys_sta_tsk(4,0x8082)` → Task 4 `0x8C49E` 早退 `0x8C57E`，
    绕过 `/install`。
  * 通道 B（Task 1 G6 后）：`0x8195E`/`0x820C4 wai_flg(1,0x4000,2)` 之后
    `0x81962/0x8196A` 与 `0x820C8/0x820D0` 调 `0x8C712(r4=0/1)`；
    **全部 5 处通过 `(stacd&0x3F)>=5` 门控的 `sta_tsk(4,stacd)`**
    （`0x8C842`=0x8085、`0x8CF3E`=0x30、`0x8CF7E`=0x31、
     `0x8CFC0`=0x832、`0x8CFFC`=0x6）均在 `0x8C712` 内。

故 `/install` 链与 Task 1 G6 `0x8195E wai_flg(1,0x4000,2)` 是同一道上游闸门，
P1 子项 ① 与 G6 链在此合流。纯底座 40 s × 2 + 5 s 默认关证通道 A 自然运行
（`0x8C7BE`=2、`0x8C7F4`=1、`[0x3FF5F]∈{0,3}`），通道 B 与 5 处通过门站点 0 命中。

纯只读取证：不改 C/H/默认 env、不写自然 RAM、不伪造 IRQ/flag/poke、
不宣称自然打通，P1 仍 OPEN。

运行（须在支持 AF_UNIX 的 WSL/Linux Python 下）：
    python3 -u qemu-fr/tools/probe_r217_task4_two_start_channels_g6_closure.py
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
import probe_r209_b1_bit6_external_latch_audit as p209  # noqa: E402
import probe_r216_task4_stacd_install_entry_gate as p216  # noqa: E402

FW = REPO / "data" / "A3000111.bin"
BASE = 0x80000
ART = REPO / "results" / "analysis" / "artifacts" / "r217_task4_two_start_channels_g6_closure"
OUT = ART / "r217_task4_two_start_channels_g6_closure.json"

FUNC_A = 0x08C7BE
CALL_A1 = 0x081544
CALL_A2 = 0x08154C
STA_8082 = 0x08C7F4
FUNC_B = 0x08C712
CALL_B = (0x081962, 0x08196A, 0x0820C8, 0x0820D0)
WAI_G6 = (0x08195E, 0x0820C4)
PASS_SITES = {0x08C842: 0x8085, 0x08CF3E: 0x0030, 0x08CF7E: 0x0031,
              0x08CFC0: 0x0832, 0x08CFFC: 0x0006}
ADDR_3FF5F = 0x3FF5F
RUNTIME = 40.0


class Reporter:
    def __init__(self):
        self.checks = []
        self.info = []

    def check(self, name, ok, detail=""):
        ok = bool(ok)
        self.checks.append({"name": name, "ok": ok, "detail": str(detail)[:6000]})
        print("  [%s] %s%s" % ("PASS" if ok else "FAIL", name,
                              (" :: " + str(detail)[:300]) if not ok else ""), flush=True)
        return ok

    def note(self, key, detail):
        self.info.append({"key": key, "detail": str(detail)[:2000]})


def _disasm(lo, hi):
    fr_dis.ANNOTATE = True
    return [x.lower() for x in fr_dis.disasm_addr(FW.read_bytes(), lo, hi, BASE)]


def _has(lines, pc, needle):
    return any(x.startswith("%08x" % pc) and needle in x for x in lines)


def _scan_sta4(idx, order):
    pos = {pc: i for i, pc in enumerate(order)}
    out = []
    for pc in order:
        m, v = idx[pc]
        if m == "int" and 0x40 in v.values():
            vals = {}
            for q in order[max(0, pos[pc] - 8):pos[pc] + 1]:
                mm, vv = idx[q]
                if mm.startswith("ldi") and "ri" in vv:
                    val = vv.get("i8", vv.get("i20"))
                    if val is not None:
                        vals[vv["ri"]] = val
            if vals.get(12) == 0xE9 and vals.get(4) == 4:
                out.append((pc, vals.get(5, 0)))
    return out


def static_checks(rep, out):
    print("== 静态：23 处 sta_tsk(4,stacd) 按启动通道 A/B 分流 ==", flush=True)
    idx, order = p209._decode()
    sta = _scan_sta4(idx, order)
    passing = [(hex(pc), hex(s)) for pc, s in sta if p216._can_call_install(s)]
    out["static"] = {"n": len(sta), "passing": passing, "all": [[hex(p), hex(s)] for p, s in sta]}

    rep.check("静态 S0：A 镜像线性解码 233072 条（与 R129/R209/R216 同口径）",
              len(order) == 233072, {"n": len(order)})

    rep.check("静态 S1：全镜像 23 处 `sys_sta_tsk(4,stacd)`（服务 `0xE9`）中恰 5 处通过"
              " `(stacd&0x3F)>=5` 门控：`0x8C842`(0x8085)、`0x8CF3E`(0x30)、"
              "`0x8CF7E`(0x31)、`0x8CFC0`(0x832)、`0x8CFFC`(0x6)",
              len(sta) == 23 and passing == [(hex(p), hex(s)) for p, s in sorted(PASS_SITES.items())],
              {"passing": passing})

    fa = _disasm(FUNC_A, 0x08C812)
    cb = _disasm(0x081538, 0x081554)
    out["static"]["channel_a"] = cb + fa
    rep.check("静态 S2：通道 A `0x81544/0x8154C` 调 `0x8C7BE(r4=0/1)`；"
              "其 r4==0 分支写 `[0x3FF5F]=3`、以保留掩码 `0xFFFFFDFF`/`0xFFFF7FFF` 清 `flag7 0x200`/`flag1 0x8000`，"
              "再 `0x8C7F4 sta_tsk(4,0x8082)` → `0x8C49E` 早退、绕过 `/install`",
              _has(cb, CALL_A1, "#0x8c7be, r12") and _has(cb, CALL_A2, "#0x8c7be, r12")
              and _has(fa, 0x08C7C2, "cmp      #0x0, r4")
              and _has(fa, 0x08C7C6, "#0x3, r0") and _has(fa, 0x08C7CC, "stb      r12, r0")
              and _has(fa, 0x08C7D0, "#0xfffffdff, r5") and _has(fa, 0x08C7DE, "#0xffff7fff, r5")
              and _has(fa, 0x08C7EC, "#0x8082, r5")
              and _has(fa, STA_8082, "int      #0x40")
              and not p216._can_call_install(0x8082),
              {"channel_a_call": cb, "channel_a_body": [x for x in fa if x.startswith("0008c7c")
                                                        or x.startswith("0008c7e")]})

    fb = _disasm(FUNC_B, 0x08C7A0)
    g6a = _disasm(0x081950, 0x081970)
    g6b = _disasm(0x0820B0, 0x0820D6)
    out["static"]["channel_b"] = {"g6a": g6a, "g6b": g6b, "head": fb[:8]}
    rep.check("静态 S3：通道 B 中 5 处通过门站点全部位于 `0x8C712` 函数体内；"
              "`0x8C712` 仅由 `0x81962/0x8196A` 与 `0x820C8/0x820D0` 以 r4=0/1 调用，"
              "两组调用均紧随 Task 1 G6 `wai_flg(1,0x4000,2)`（`0x8195E`/`0x820C4`）",
              all(FUNC_B <= pc <= 0x08D068 for pc in PASS_SITES)
              and _has(g6a, WAI_G6[0], "int      #0x40") and _has(g6a, 0x081950, "#0x4000, r6")
              and all(_has(g6a, c, "#0x8c712, r12") for c in CALL_B[:2])
              and _has(g6b, WAI_G6[1], "int      #0x40") and _has(g6b, 0x0820B6, "#0x4000, r6")
              and all(_has(g6b, c, "#0x8c712, r12") for c in CALL_B[2:]),
              out["static"]["channel_b"])

    refs_b = []
    for pc in order:
        m, v = idx[pc]
        for k, x in v.items():
            if isinstance(x, int) and x == FUNC_B:
                refs_b.append(hex(pc))
    rep.check("静态 S4：`0x8C712` 全镜像仅 4 处立即数引用（0x81962/0x8196A/0x820C8/0x820D0），"
              "无其它入口；纯函数真值表非恒真：`0x8082` 走通道 A 早退、5 处通过门 stacd 均放行",
              refs_b == [hex(x) for x in CALL_B]
              and not p216._can_call_install(0x8082)
              and all(p216._can_call_install(s) for s in PASS_SITES.values()),
              {"refs": refs_b, "pass_truth": {hex(p): p216._can_call_install(s)
                                              for p, s in PASS_SITES.items()}})


def dynamic_checks(rep, out):
    print("== 动态 40 s × 2 + 5 s 默认关（纯底座，无 g4b 注入）==", flush=True)
    cases = [
        ("r217_nat", RUNTIME, (CALL_A1, FUNC_A, STA_8082), True, True),
        ("r217_g6", RUNTIME, (WAI_G6[0], WAI_G6[1], FUNC_B), True, True),
        ("r217_off", 5.0, (CALL_A1, STA_8082, FUNC_B), False, False),
    ]
    with ThreadPoolExecutor(max_workers=3) as ex:
        runs = list(ex.map(lambda c: p216._run(*c[:3], frt=c[3], ser560=c[4]), cases))
    nat, g6, off = runs
    out["runs"] = runs

    rep.check("动态 D1：三组全部 phase=spi / error=None，40 s 两组自然触发 FRT_BE vec 0x3E",
              all(r["phase"] == "spi" and r["error"] is None for r in runs)
              and all((r["b_count"] or 0) > 100 for r in (nat, g6))
              and all(len(r["frt_irq"]) >= 1 for r in (nat, g6)),
              [{"label": r["label"], "phase": r["phase"], "error": r["error"],
                "b_count": r["b_count"], "frt": r["frt_irq"]} for r in runs])

    rep.check("动态 D2：通道 A 自然运行——`0x81544`=1、`0x8C7BE`=2、`0x8C7F4`=1"
              "（`sta_tsk(4,0x8082)`），`[0x3FF5F]` 写值仅 `{0x0,0x3}`",
              nat["reg_counts"][hex(CALL_A1)] == 1
              and nat["reg_counts"][hex(FUNC_A)] == 2
              and nat["reg_counts"][hex(STA_8082)] == 1
              and set(nat["stw_vals"]).issubset({"0x0", "0x3"})
              and "0x3" in nat["stw_vals"],
              {"counts": nat["reg_counts"], "stw_vals": nat["stw_vals"],
               "sample": nat["stw_sample"][:5]})

    rep.check("动态 D3：通道 B 与 Task 1 G6 在纯底座全 0 命中"
              "（`0x8195E`/`0x820C4`/`0x8C712`=0/0/0）→ 5 处可通过 `stacd` 门的"
              " `sta_tsk(4,*)` 自然不可达",
              all(v == 0 for v in g6["reg_counts"].values()),
              {"g6_counts": g6["reg_counts"]})

    rep.check("动态 D4：5 s 全默认关对照仍只见通道 A（`0x81544`=1、`0x8C7F4`=1、"
              "`0x8C712`=0），证通道分流为自然启动行为",
              off["phase"] == "spi" and off["error"] is None
              and off["reg_counts"][hex(CALL_A1)] == 1
              and off["reg_counts"][hex(STA_8082)] == 1
              and off["reg_counts"][hex(FUNC_B)] == 0,
              {"off_counts": off["reg_counts"]})

    rep.note("boundary", "通道 B 的开启依赖 Task 1 G6 `wai_flg(1,0x4000,2)`"
                         "（R170 证其自然写者 `0xAF6B6` 在诊断底座下可达）；"
                         "纯底座 G6 0 命中，故 `/install` 链与 G6 链合流。"
                         "不外推 G6 的自然触发源，P1 仍 OPEN。")


def main():
    rep = Reporter()
    out = {"round": 217,
           "base": "clean (no g4b inject) + D300_A_D582 + D300_A_DMA208 + D300_B_TICK48 + D300_A_FRT_BE + D300_A_SER560",
           "note": "纯只读取证；非自然打通"}
    static_checks(rep, out)
    dynamic_checks(rep, out)
    out["checks"] = rep.checks
    out["pass"] = sum(1 for c in rep.checks if c["ok"])
    out["total"] = len(rep.checks)
    out["info"] = rep.info
    ART.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("RESULT %d/%d PASS -> %s" % (out["pass"], out["total"], OUT), flush=True)
    return 0 if out["pass"] == out["total"] else 1


if __name__ == "__main__":
    sys.exit(main())
