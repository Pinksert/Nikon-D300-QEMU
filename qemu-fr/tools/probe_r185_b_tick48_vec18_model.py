#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 185（P1 §1）：B 侧低页 0x48/0x4E → vec 0x18 默认关事件源模型落地验证

承接 R180 的模型缺口判定，并修正 R180 报告的两处口径：
  - ISR 0x040478 ldi:8 #0x1A,r13 / 0x04047A dmovh dir9=0x27 实为写直接页
    0x4E（dir9*2=0x4E）= 0x1A 的 MMIO 中断应答（清 bit0），并非 R180 所称“无 MMIO 应答”；
  - 固件初始化 0x04045C dmovh dir9=0x24 写 [0x48]=0x80E8、0x040460 dmovh dir9=0x27
    写 [0x4E]=0x1B，向量槽 0x000EFF9C=0x04046E（与 docs/03-frbox.md V54/V55、
    emu/frbox/dev_tick18.py 既有实证一致）。

模型（qemu-fr/hw/fr/nikon_d300.c，默认关 D300_B_TICK48=1）：
  - 映射 0x48..0x4F 影子窗口（overlap d300-b.mmio 普通 RAM），读写回环；
  - 写低字节 bit0=1（如 0x1B）武装/重装周期定时器；ISR 写 0x1A 清 bit0 不拆周期；
    写 0x00（0x1B 掩码全清，如共享 helper 0x404AC）停表；
  - 周期到期仅 fr_request_irq（默认 vec=0x18 / lvl=0x12），周期为显式模型参数
    D300_B_TICK48_PERIOD_US（默认 5000 us），不把 0x80E8 当已证频率（KI#191 仍 OPEN）；
  - 带 qemu_register_reset，默认关不建窗口、逐字节不变。

动态 4 组均不开 D300_TIMER_TICK 也不开 D300_CF，沿用 R170/R180 A 侧诊断底座
（底座含 setflg/inject 注入，结论只证明 B 侧模型契约与固件 ISR 路径接通，
不宣称 P1 自然双固件已打通）。

运行：
    python3 -u qemu-fr/tools/probe_r185_b_tick48_vec18_model.py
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
import probe_r155_task4_fe01_flag7_2000_blocker as p155  # noqa: E402
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402
from fr_src_view import read_source  # Round 265 split-module source view

FWB = REPO / "data" / "B3000111.bin"
NIKON_C = REPO / "qemu-fr" / "hw" / "fr" / "nikon_d300.c"
DOC_ZH = REPO / "qemu-fr" / "docs" / "device-env-vars.md"
DOC_EN = REPO / "qemu-fr" / "docs" / "device-env-vars.en.md"
ART = REPO / "results" / "analysis" / "artifacts" / "r185_b_tick48_vec18_model"
OUT = ART / "r185_b_tick48_vec18_model.json"
B_BASE = 0x40000
TBR = 0xEFC00
RUNTIME = 40.0


class Reporter:
    def __init__(self):
        self.checks = []

    def check(self, name, ok, detail=""):
        ok = bool(ok)
        self.checks.append({"name": name, "ok": ok, "detail": str(detail)[:4000]})
        print("  [%s] %s%s" % ("PASS" if ok else "FAIL", name,
                              (" :: " + str(detail)[:300]) if not ok else ""),
              flush=True)
        return ok


def _sites():
    return p129.load_sites(FWB.read_bytes(), B_BASE)


def static_checks(rep):
    import struct
    fw = FWB.read_bytes()
    sites = _sites()
    idx = {s[0]: i for i, s in enumerate(sites)}
    slot = TBR + (255 - 0x18) * 4
    isr_ptr = struct.unpack(">I", fw[slot - B_BASE:slot - B_BASE + 4])[0]

    ok_init = (
        sites[idx[0x40456]][1] == "stb"
        and sites[idx[0x40456]][2].get("disp8") == 8
        and sites[idx[0x40458]][1] == "ldi:20"
        and sites[idx[0x40458]][2].get("i20") == 0x80E8
        and sites[idx[0x4045C]][1] == "dmovh"
        and sites[idx[0x4045C]][2].get("dir9") == 0x24
        and sites[idx[0x4045E]][1] == "ldi:8"
        and sites[idx[0x4045E]][2].get("i8") == 0x1B
        and sites[idx[0x40460]][1] == "dmovh"
        and sites[idx[0x40460]][2].get("dir9") == 0x27
        and 0x24 * 2 == 0x48 and 0x27 * 2 == 0x4E
        and isr_ptr == 0x04046E
    )
    rep.check("静态 S1：B 固件初始化 [0x48]=0x80E8、[0x4E]=0x1B 与 ICR08=0x12，"
              "vec 0x18 向量槽 0x000EFF9C 指向 ISR 0x04046E",
              ok_init, {"isr_slot": hex(slot), "isr_ptr": hex(isr_ptr)})

    ok_isr = (
        sites[idx[0x40478]][1] == "ldi:8"
        and sites[idx[0x40478]][2].get("i8") == 0x1A
        and sites[idx[0x4047A]][1] == "dmovh"
        and sites[idx[0x4047A]][2].get("dir9") == 0x27
        and sites[idx[0x4047C]][2].get("i32") == 0x40A44
        and sites[idx[0x4048E]][1] == "reti"
    )
    rep.check("静态 S2：vec 0x18 ISR 在 0x040478/0x04047A 写 [0x4E]=0x1A MMIO 应答"
              "（纠正 R180“无 MMIO 应答”表述），随后 call 0x040A44",
              ok_isr, "ISR 0x1A 应答序列解码不符")

    c = read_source(NIKON_C, encoding="utf-8")
    ok_c = (
        'd300_env_on("D300_B_TICK48")' in c
        and "qemu_register_reset(d300_b_tick48_reset, s);" in c
        and "fr_request_irq(s->env, s->vec, s->level);" in c
        and "#define D300_B_TICK48_BASE  0x000048" in c
        and "#define D300_B_TICK48_CTRL  0x06" in c
        and "lo & 0x01u" in c
        and "D300_B_TICK48_MASK" in c
        and 'getenv("D300_B_TICK48_PERIOD_US")' in c
    )
    rep.check("静态 S3：C 模型 D300_B_TICK48 默认关门控、0x48 窗口 overlap、"
              "bit0 武装/掩码停表、fr_request_irq 与 qemu_register_reset 锚点齐备",
              ok_c, "nikon_d300.c 模型锚点缺失")

    zh = DOC_ZH.read_text(encoding="utf-8")
    en = DOC_EN.read_text(encoding="utf-8")
    names = ("D300_B_TICK48", "D300_B_TICK48_PERIOD_US", "D300_B_TICK48_VEC",
             "D300_B_TICK48_LVL", "D300_B_TICK48_LOG", "D300_GDB_TIMEOUT")
    missing_zh = [n for n in names if n not in zh]
    missing_en = [n for n in names if n not in en]
    rep.check("静态 S4：新增模型 5 个旋钮与补登的 D300_GDB_TIMEOUT 均已写入中英"
              " device-env-vars 文档", not missing_zh and not missing_en,
              {"missing_zh": missing_zh, "missing_en": missing_en})


def _run(case):
    label, model_on, extra_globals = case
    wb = dict(p147.ZERO_W_B)
    wb.pop("D300_TIMER_TICK", None)
    wb.pop("D300_CF", None)
    if model_on:
        wb["D300_B_TICK48"] = "1"
    wa = dict(p147.ZERO_W_A)
    wa["D300_A_D582"] = "1"
    wa["D300_A_DMA208"] = "1"
    wa["D300_A_DMA208_DELAY_US"] = "20000"
    ag = p154._a_globals(0x81720, "g4b")
    bg = list(extra_globals)
    b = SpiDuplexBridge(p154.QEMU, p154.FWA, str(FWB),
                        runtime_b=RUNTIME, reg_pc="0x0AD316",
                        a_globals=ag, b_globals=bg, watch_a=wa, watch_b=wb)
    r = b.run(label=label)
    lines = Path(r["b_log"]).read_text(encoding="utf-8", errors="replace").splitlines()
    hits = p155._reg_hits(lines)
    stw = p155._stw_events(lines)
    banner = [ln for ln in lines if "FR-B-TICK48:" in ln]
    return {
        "label": label, "model_on": model_on,
        "phase": r.get("phase"), "error": r.get("error"), "b_count": r.get("b_count"),
        "banner_n": len(banner), "banner_sample": banner[:2],
        "reg_hits": [{"steps": h["steps"], "pc_reg0": h["regs"].get(0)} for h in hits],
        "stw_n": len(stw), "stw": stw[:2000],
    }


def dynamic_checks(rep, out):
    g_off = [
        "-global", "fr-cpu.reglog-on-pc=0x40A44",
        "-global", "fr-cpu.reglog-max=64",
        "-global", "fr-cpu.stw-addr=0x4E",
        "-global", "fr-cpu.stw-len=2",
        "-global", "fr-cpu.stw-max=20000",
    ]
    g_ctr = [
        "-global", "fr-cpu.stw-addr=0x68000110",
        "-global", "fr-cpu.stw-len=8",
        "-global", "fr-cpu.stw-max=20000",
    ]
    g_cmd09 = [
        "-global", "fr-cpu.reglog-on-pc=0x19EAA6",
        "-global", "fr-cpu.reglog-max=32",
    ]
    cases = [
        ("off_40a44", False, g_off),
        ("on_tick_ack", True, g_off),
        ("on_counter", True, g_ctr),
        ("on_cmd09", True, g_cmd09),
    ]
    with ThreadPoolExecutor(max_workers=4) as ex:
        results = list(ex.map(_run, cases))
    out["runs"] = results
    by = {r["label"]: r for r in results}

    r_off = by["off_40a44"]
    init_writes_off = [e for e in r_off["stw"]
                       if e["pc"] == 0x040460 and e["addr"] == 0x4E and e["new"] == 0x1B]
    rep.check("动态 D1：默认关（无 D300_B_TICK48 / D300_TIMER_TICK / D300_CF）时"
              "模型窗口未建（0 条 banner）、0x040A44 0 命中，且负对照非恒真——"
              "固件自然 init 写 [0x4E]=0x1B（PC 0x040460）仍被观测到 >=1 次",
              r_off["banner_n"] == 0 and len(r_off["reg_hits"]) == 0
              and len(init_writes_off) >= 1,
              {"banner_n": r_off["banner_n"], "hits": len(r_off["reg_hits"]),
               "init_writes_off": len(init_writes_off)})

    r_on = by["on_tick_ack"]
    init_writes_on = [e for e in r_on["stw"]
                      if e["pc"] == 0x040460 and e["addr"] == 0x4E and e["new"] == 0x1B]
    acks = [e for e in r_on["stw"]
            if e["pc"] == 0x04047A and e["addr"] == 0x4E and e["new"] == 0x1A]
    ack_steps = sorted({e["steps"] for e in acks})
    tick_after_first_ack = [h for h in r_on["reg_hits"]
                            if ack_steps and h["steps"] >= ack_steps[0]]
    rep.check("动态 D2：开 D300_B_TICK48=1 后 0x040A44 命中 >=10，固件 init 写 0x1B "
              ">=1 次、ISR 0x04047A 写 0x1A 应答 >=5 个不同步数，且首次 ISR 应答之后"
              "仍有后续 tick 命中（证明 ISR 清 bit0 未拆周期定时器）",
              r_on["banner_n"] >= 1 and len(r_on["reg_hits"]) >= 10
              and len(init_writes_on) >= 1 and len(ack_steps) >= 5
              and len(tick_after_first_ack) >= 4,
              {"banner_n": r_on["banner_n"], "tick_hits": len(r_on["reg_hits"]),
               "init_writes": len(init_writes_on), "distinct_acks": len(ack_steps),
               "ticks_at_or_after_first_ack": len(tick_after_first_ack)})

    r_ctr = by["on_counter"]
    ctr_w = [e for e in r_ctr["stw"] if e["pc"] in (0x040A5A, 0x040A5C)]
    distinct_vals = {(e["addr"], e["new"]) for e in ctr_w}
    rep.check("动态 D3：模型驱动的 ISR 自然写入客户机 64 位 tick 计数器 "
              "0x68000110..0x68000117（PC 0x040A5A/0x040A5C 写 >=10 笔且不同 (地址,值) "
              ">=5 组，非模拟器代写）",
              len(ctr_w) >= 10 and len(distinct_vals) >= 5,
              {"ctr_writes": len(ctr_w), "distinct_pairs": len(distinct_vals),
               "stw_total": r_ctr["stw_n"]})

    r_c9 = by["on_cmd09"]
    rep.check("动态 D4：不开 D300_TIMER_TICK 也不开 D300_CF，仅 D300_B_TICK48=1 "
              "即可让 cmd09 发送点 0x019EAA6 自然命中 >=1（对照 R180 模型缺口）",
              len(r_c9["reg_hits"]) >= 1 and r_c9["banner_n"] >= 1,
              {"cmd09_hits": len(r_c9["reg_hits"]), "banner_n": r_c9["banner_n"]})

    rep.check("动态 D5：全部 %d 运行桥接保持 phase=spi 且 error=None" % len(results),
              all(r["phase"] == "spi" and r["error"] is None for r in results),
              [{"label": r["label"], "phase": r["phase"], "error": r["error"]}
               for r in results if r["phase"] != "spi" or r["error"] is not None])


def main():
    rep = Reporter()
    out = {"round": 185, "checks": rep.checks}
    print("== 静态 B 固件 0x48/0x4E 契约、ISR 应答与 C 模型/文档核验 ==", flush=True)
    static_checks(rep)
    print("== 动态核验（40 s × 4 并发，无 D300_TIMER_TICK / 无 D300_CF）==", flush=True)
    dynamic_checks(rep, out)
    out["checks"] = rep.checks
    out["summary"] = {"pass": sum(1 for c in rep.checks if c["ok"]),
                      "fail": sum(1 for c in rep.checks if not c["ok"])}
    ART.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
    print("SUMMARY: %d PASS / %d FAIL -> %s" % (out["summary"]["pass"],
                                                out["summary"]["fail"], OUT),
          flush=True)
    return 0 if out["summary"]["fail"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
