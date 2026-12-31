#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 180（P1 §1）：B 侧 vec `0x18` / ICR08 自然硬件源静态审计与 tick 开关对照

承接 P1 断点总览首行（`B 内核 tick → cmd 0x09`，R148 诊断底座）。本轮用
`emu/fr_emu.py` 全镜像静态解码 B3000111.bin + QEMU B 模型核对 +
B 侧 `D300_TIMER_TICK` 开关对照，定位自然源缺口性质：

  - **B 固件唯一 ICR08 写者**：`0x040450 ldi:20 #0x440,r14` +
    `0x040454 ldi:8 #0x12,r0` + `0x040456 stb r0,disp8=8(@r14)` →
    `[0x448] = 0x12`（vec `0x18` 中断级别 0x12）；全镜像无第二处
    `disp8=8` 写 `[0x440] + 8`，也无 `0x448` 直接立即数引用；
  - **vec `0x18` ISR** `0x04046E..0x04048E`：`stm1/stm0` + `dmovh dir9=0x27`
    + `call 0x040A44` + `reti`，无 MMIO 应答；`0x040A44` 仅递增
    `0x68000110` 64 位软件计数器并与 `0x68000118` 比较、不等则
    `borh #1,@0x68000132` 置软件中断标志；
  - **QEMU B 模型**：`qemu-fr/hw/fr/d300_cf.c` 中 vec `0x18` 唯一来源为
    默认关的 `D300_TIMER_TICK` 诊断定时器（`cf_cmd_irq_cb`，5 ms × 20 次），
    无硬件 RLT/16 位定时器映射 → 自然源缺口为**模型缺口**，
    缺一手 FR60 低页定时器寄存器依据，禁止臆断外设。

底座沿用 R170/R173/R178（A g4b + `D300_A_D582=1` + `D300_A_DMA208=1` +
`D300_A_DMA208_DELAY_US=20000`）；B 侧仅切换 `D300_CF=1` 与
`D300_TIMER_TICK=1`，`reglog-on-pc` 挂在 B 侧 `0x040A44` 与 `0x019EAA6`。
未改 C/H、未新增环境变量、未写自然 RAM 或伪造 IRQ/flag。

运行：
    python3 -u qemu-fr/tools/probe_r180_b_vec18_icr08_source_audit.py
"""
import json
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
for extra in (REPO / "emu", REPO / "qemu-fr" / "tools"):
    if str(extra) not in sys.path:
        sys.path.insert(0, str(extra))

import probe_r129_step_state_machine as p129  # noqa: E402
import probe_r147_flag9_1000_cmd05_g4_81700 as p147  # noqa: E402
import probe_r154_d582_vec1d_g6_writer2 as p154  # noqa: E402
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402
from fr_src_view import read_source  # Round 265 split-module source view

FWB = REPO / "data" / "B3000111.bin"
CF_C = REPO / "qemu-fr" / "hw" / "fr" / "d300_cf.c"
ART = REPO / "results" / "analysis" / "artifacts" / "r180_b_vec18_icr08_source_audit"
OUT = ART / "r180_b_vec18_icr08_source_audit.json"
B_BASE = 0x40000
RUNTIME = 40.0


class Reporter:
    def __init__(self):
        self.checks = []

    def check(self, name, ok, detail=""):
        ok = bool(ok)
        self.checks.append({"name": name, "ok": ok, "detail": str(detail)[:4000]})
        print("  [%s] %s%s" % ("PASS" if ok else "FAIL", name,
                              (" :: " + str(detail)[:300]) if not ok else ""), flush=True)
        return ok


def _sites():
    return p129.load_sites(FWB.read_bytes(), B_BASE)


def static_checks(rep):
    sites = _sites(); idx = {s[0]: i for i, s in enumerate(sites)}
    ok_icr = (sites[idx[0x40450]][1] == "ldi:20"
              and sites[idx[0x40450]][2].get("i20") == 0x440
              and sites[idx[0x40454]][1] == "ldi:8"
              and sites[idx[0x40454]][2].get("i8") == 0x12
              and sites[idx[0x40456]][1] == "stb"
              and sites[idx[0x40456]][2].get("disp8") == 8)
    uniq = [pc for k, (pc, m, v, _sz) in enumerate(sites)
            if m == "stb" and v.get("disp8") == 8
            and any(sites[j][2].get("i20") == 0x440 or sites[j][2].get("i32") == 0x440
                    for j in range(max(0, k - 6), k))]
    direct = [pc for pc, m, v, _sz in sites
              if any(k.startswith("i") and isinstance(val, int) and val == 0x448
                     for k, val in v.items())]
    rep.check("静态 S1：B 固件全镜像 ICR08 `[0x448]` 唯一立即数写者 "
              "0x040450/0x040454/0x040456 写 level 0x12（vec 0x18）",
              ok_icr and uniq == [0x40456] and not direct,
              {"uniq": [hex(x) for x in uniq], "direct": [hex(x) for x in direct]})

    ok_isr = (sites[idx[0x4046E]][1] == "stm1"
              and sites[idx[0x4047A]][1] == "dmovh"
              and sites[idx[0x4047A]][2].get("dir9") == 0x27
              and sites[idx[0x4047C]][1] == "ldi:32"
              and sites[idx[0x4047C]][2].get("i32") == 0x40A44
              and sites[idx[0x40482]][1] == "call"
              and sites[idx[0x4048E]][1] == "reti")
    rep.check("静态 S2：vec 0x18 ISR 0x04046E..0x04048E 仅保存上下文 + "
              "dmovh dir9=0x27 + call 0x040A44 + reti，无 MMIO 应答",
              ok_isr, "vec18 ISR 解码不符")

    ok_tick = (sites[idx[0x40A44]][1] == "st"
               and sites[idx[0x40A48]][1] == "ldi:32"
               and sites[idx[0x40A48]][2].get("i32") == 0x68000110
               and sites[idx[0x40A56]][1] == "add"
               and sites[idx[0x40A60]][1] == "ldi:32"
               and sites[idx[0x40A60]][2].get("i32") == 0x68000118
               and sites[idx[0x40A70]][1] == "ldi:32"
               and sites[idx[0x40A70]][2].get("i32") == 0x68000132
               and sites[idx[0x40A76]][1] == "borh")
    rep.check("静态 S3：0x040A44 为软件 tick 计数器（0x68000110 递增、"
              "与 0x68000118 比较、不等则 borh #1,@0x68000132），不武装硬件定时器",
              ok_tick, "0x040A44 解码不符")

    cf = read_source(CF_C, encoding="utf-8")
    ok_model = ('s->tick_on = (ch == 0) && d300_env_on("D300_TIMER_TICK");' in cf
                and "s->tick_vec = (vec_s && vec_s[0]) ? (unsigned)strtoul(vec_s, NULL, 0) : 0x18u;" in cf
                and "s->tick_lvl = (lvl_s && lvl_s[0]) ? (unsigned)strtoul(lvl_s, NULL, 0) : 0x08u;" in cf)
    rep.check("静态 S4：QEMU B 模型 d300_cf.c 中 vec 0x18 唯一来源为默认关 "
              "D300_TIMER_TICK 诊断定时器（5 ms/20 次合成，无硬件 RLT/Timer）",
              ok_model, "d300_cf.c 诊断定时器锚点不符")


def _run(case):
    label, pc, tick = case
    wb = dict(p147.ZERO_W_B)
    wb["D300_CF"] = "1"
    if tick:
        wb["D300_TIMER_TICK"] = "1"
    wa = dict(p147.ZERO_W_A)
    wa["D300_A_D582"] = "1"
    wa["D300_A_DMA208"] = "1"
    wa["D300_A_DMA208_DELAY_US"] = "20000"
    ag = p154._a_globals(0x81720, "g4b")
    bg = ["-global", "fr-cpu.reglog-on-pc=0x%X" % pc,
          "-global", "fr-cpu.reglog-max=32"]
    b = SpiDuplexBridge(p154.QEMU, p154.FWA, str(FWB),
                        runtime_b=RUNTIME, reg_pc="0x0AD316",
                        a_globals=ag, b_globals=bg, watch_a=wa, watch_b=wb)
    r = b.run(label=label)
    lines = Path(r["b_log"]).read_text(encoding="utf-8", errors="replace").splitlines()
    import probe_r170_dma208_delay_writer1_phase as p170
    hits = p170.p155._reg_hits(lines)
    return {
        "label": label, "pc": hex(pc), "timer_tick": tick,
        "phase": r.get("phase"), "error": r.get("error"), "b_count": r.get("b_count"),
        "hits": [{"steps": h["steps"],
                  "regs": {k: h["regs"].get(k) for k in (0, 4, 5, 6, 7, 12)}} for h in hits],
    }


def dynamic_checks(rep, out):
    cases = [
        ("notick_40a44", 0x40A44, False),
        ("notick_19eaa6", 0x19EAA6, False),
        ("tick_40a44", 0x40A44, True),
        ("tick_19eaa6", 0x19EAA6, True),
    ]
    with ThreadPoolExecutor(max_workers=4) as ex:
        results = list(ex.map(_run, cases))
    out["runs"] = results
    by = {r["label"]: r for r in results}

    rep.check("动态 D1：无 D300_TIMER_TICK 时 B 侧软件 tick 0x040A44 与 "
              "cmd09 发送点 0x019EAA6 均 0 命中",
              not by["notick_40a44"]["hits"] and not by["notick_19eaa6"]["hits"],
              {k: len(by[k]["hits"]) for k in ("notick_40a44", "notick_19eaa6")})

    rep.check("动态 D2：启用 D300_TIMER_TICK=1 后 0x040A44 自然命中 >= 1 次",
              len(by["tick_40a44"]["hits"]) >= 1,
              by["tick_40a44"]["hits"][:3])

    rep.check("动态 D3：启用 D300_TIMER_TICK=1 后 0x019EAA6 发 cmd09 自然命中 >= 1 次",
              len(by["tick_19eaa6"]["hits"]) >= 1,
              by["tick_19eaa6"]["hits"][:3])

    rep.check("动态 D4：全部 %d 运行桥接保持 phase=spi/error=None" % len(results),
              all(r["phase"] == "spi" and r["error"] is None for r in results),
              [r["label"] for r in results if r["phase"] != "spi" or r["error"] is not None])

    rep.check("汇总：静态 4 + 动态 4 全通过",
              all(c["ok"] for c in rep.checks), "存在未通过项")


def main():
    rep = Reporter()
    out = {"round": 180, "checks": rep.checks}
    print("== 静态 B 固件 ICR08/vec18 与 QEMU 模型核验 ==", flush=True)
    static_checks(rep)
    print("== 动态核验（40 s × 4，B tick 开关对照）==", flush=True)
    dynamic_checks(rep, out)
    out["checks"] = rep.checks
    out["summary"] = {"pass": sum(1 for c in rep.checks if c["ok"]),
                      "fail": sum(1 for c in rep.checks if not c["ok"])}
    ART.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
    print("SUMMARY: %d PASS / %d FAIL -> %s" % (out["summary"]["pass"], out["summary"]["fail"], OUT),
          flush=True)
    return 0 if out["summary"]["fail"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
