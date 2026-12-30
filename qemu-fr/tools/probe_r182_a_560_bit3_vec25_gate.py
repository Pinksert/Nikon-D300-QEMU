#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 182（P1 §1）：A 侧 `[0x560]` bit3/bit4 位语义与 vec `0x25` 门静态收窄

承接 R165/R166（Task6 case1 `0xA7FC6` 唤醒靠 vec `0x25` 诊断注入；
`[0x560]` 与队列 `0x4561C..` 生产者未闭环）。本轮以全镜像静态解码 +
短窗非扰动写监视精确还原：

  - **全镜像 `#0x560` 立即数引用恰 5 处**：`0xA81A8`、`0xA8274`、
    `0xA92F4`、`0xA93B8`、`0xA9560`；
  - **vec `0x25` 槽回调 `0xA93AE` 位语义**：
    `0xA93E2 ldub @[0x560]` → `0xA93E4/#0xEF` + `0xA93E6 and` +
    `0xA93E8 stb`（清 bit4=`0x10`）；`0xA93EA btstl #8`（mask `0x08` =
    bit3）→ 仅 bit3=1 才 `0xA93EE borh #8`（置 bit7=`0x80`）+ `set_flg(4,0x400)`
    （`0xA93F2/#0x400` + `0xA93F6/#0xD0` + `0xA93FA int`）；bit3=0 则
    `0xA93EC beq → 0xA9402` 走 `[0x4561D]&0x10` 队列消费路径；
  - **固件无 bit3/bit4 置位者**：5 处引用所属函数的直接位写集合不含
    `0x08`/`0x10` 置位（`0xA81A6` 仅操作 `[0x562]`、`0xA9A3C` 只返回
    flag4 掩码 `0x404`/`0x402`），故 `[0x560]` bit3/bit4 属于外部/硬件
    写入位，与 A vec `0x25` 自然硬件源缺口一致。

底座沿用 R173–R180（g4b + `D300_A_D582=1` + `D300_A_DMA208=1` +
`D300_A_DMA208_DELAY_US=20000` + B `D300_CF=1`/`D300_TIMER_TICK=1`），
`stw-addr=0x560, stw-len=4`；未改 C/H、未新增环境变量、未写自然 RAM 或伪造 IRQ/flag。

运行：
    python3 -u qemu-fr/tools/probe_r182_a_560_bit3_vec25_gate.py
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

FW = REPO / "data" / "A3000111.bin"
FWB = REPO / "data" / "B3000111.bin"
ART = REPO / "results" / "analysis" / "artifacts" / "r182_a_560_bit3_vec25_gate"
OUT = ART / "r182_a_560_bit3_vec25_gate.json"
A_BASE = 0x80000
REFS_560 = (0xA81A8, 0xA8274, 0xA92F4, 0xA93B8, 0xA9560)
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
    return p129.load_sites(FW.read_bytes(), A_BASE)


def static_checks(rep):
    sites = _sites(); idx = {s[0]: i for i, s in enumerate(sites)}
    refs = tuple(pc for pc, m, v, _sz in sites
                 if any(k.startswith("i") and val == 0x560 for k, val in v.items()))
    rep.check("静态 S1：A 固件全镜像 `#0x560` 立即数引用恰 5 处 "
              "0xA81A8/0xA8274/0xA92F4/0xA93B8/0xA9560",
              refs == REFS_560, [hex(x) for x in refs])

    ok_cb = (sites[idx[0xA93E2]][1] == "ldub"
             and sites[idx[0xA93E4]][1] == "ldi:8" and sites[idx[0xA93E4]][2].get("i8") == 0xEF
             and sites[idx[0xA93E6]][1] == "and"
             and sites[idx[0xA93E8]][1] == "stb"
             and sites[idx[0xA93EA]][1] == "btstl" and sites[idx[0xA93EA]][2].get("u4") == 8
             and p129.rel_target(0xA93EC, sites[idx[0xA93EC]][3], sites[idx[0xA93EC]][2]) == 0xA9402
             and sites[idx[0xA93EE]][1] == "borh" and sites[idx[0xA93EE]][2].get("u4") == 8
             and sites[idx[0xA93F2]][2].get("i20") == 0x400
             and sites[idx[0xA93F6]][2].get("i8") == 0xD0
             and p129.svc_of_int(sites, idx[0xA93FA]) == -48)
    rep.check("静态 S2：vec 0x25 槽 0xA93AE 清 bit4(`&=0xEF`)、"
              "btstl #8(mask 0x08=bit3) 才置 bit7(`borh #8`=0x80) 并 "
              "set_flg(4,0x400)；bit3=0 → 0xA9402 队列消费路径",
              ok_cb, "0xA93AE 位语义解码不符")

    ok_init = (sites[idx[0xA81A8]][1] == "ldi:20" and sites[idx[0xA81A8]][2].get("i20") == 0x560
               and sites[idx[0xA81E4]][1] == "borh" and sites[idx[0xA81E4]][2].get("u4") == 8
               and sites[idx[0xA81E6]][1] == "mov"
               and sites[idx[0xA81EC]][1] == "ldi:32" and sites[idx[0xA81EC]][2].get("i32") == 0xFFFFFF1F
               and sites[idx[0xA9A3C]][1] == "ldi:20" and sites[idx[0xA9A3C]][2].get("i20") == 0x400)
    rep.check("静态 S3：0xA81A6 仅对 [0x562](r4+2) 等位操作、不含 [0x560] bit3/bit4 置位；"
              "0xA9A3C helper 仅返回 flag4 掩码 0x404/0x402",
              ok_init, "初始化/helper 解码不符")

    ok_writes560 = (sites[idx[0xA822C]][1] == "ldi:8"
                    and sites[idx[0xA822C]][2].get("i8") == 0x80
                    and sites[idx[0xA822E]][1] == "stb"
                    and sites[idx[0xA93E8]][1] == "stb"
                    and sites[idx[0xA93EE]][1] == "borh"
                    and sites[idx[0xA93EE]][2].get("u4") == 8)
    rep.check("静态 S4：[0x560] 三处直接写掩码固定为 "
              "`0xA822E ← 0x80` / `0xA93E8 ← old & 0xEF` / `0xA93EE ← old | 0x80`，"
              "无 bit3(0x08)/bit4(0x10) 置位（属外部/硬件写入位）",
              ok_writes560, "[0x560] 直接写站点解码不符")


def _run(label):
    wb = dict(p147.ZERO_W_B); wb["D300_CF"] = "1"; wb["D300_TIMER_TICK"] = "1"
    wa = dict(p147.ZERO_W_A)
    wa["D300_A_D582"] = "1"; wa["D300_A_DMA208"] = "1"
    wa["D300_A_DMA208_DELAY_US"] = "20000"
    ag = p154._a_globals(0x80DDA, "g4b") + [
        "-global", "fr-cpu.stw-addr=0x560",
        "-global", "fr-cpu.stw-len=4",
        "-global", "fr-cpu.stw-max=4000",
    ]
    b = SpiDuplexBridge(p154.QEMU, p154.FWA, str(FWB),
                        runtime_b=RUNTIME, reg_pc="0x0AD316",
                        a_globals=ag, watch_a=wa, watch_b=wb)
    r = b.run(label=label)
    import probe_r170_dma208_delay_writer1_phase as p170
    lines = Path(r["a_log"]).read_text(encoding="utf-8", errors="replace").splitlines()
    stw = p170.p155._stw_events(lines)
    hits = p170.p155._reg_hits(lines)
    return {
        "label": label, "phase": r.get("phase"), "error": r.get("error"),
        "b_count": r.get("b_count"),
        "vec25_hits": len(hits),
        "stw560": [{"steps": e["steps"], "pc": hex(e["pc"]), "addr": hex(e["addr"]),
                    "old": e["old"], "new": e["new"]} for e in stw],
    }


def dynamic_checks(rep, out):
    with ThreadPoolExecutor(max_workers=2) as ex:
        results = list(ex.map(_run, ("gate_a", "gate_b")))
    out["runs"] = results
    rep.check("动态 D1：两次 40 s 基线运行 vec 0x25 ISR 0x080DDA 均 0 命中",
              all(r["vec25_hits"] == 0 for r in results),
              [r["vec25_hits"] for r in results])
    rep.check("动态 D2：[0x560] 写入仅 0xA822E 写 0x80（bit3/bit4 恒 0），"
              "与固件无 bit3/bit4 置位者一致",
              all(any(e["pc"] == "0xa822e" and e["addr"] == "0x560" and e["new"] == 0x80
                      for e in r["stw560"])
                  and all((e["new"] & 0x18) == 0 for e in r["stw560"] if e["addr"] == "0x560")
                  for r in results),
              [[e for e in r["stw560"] if e["addr"] == "0x560"] for r in results])
    rep.check("动态 D3：全部 %d 运行桥接保持 phase=spi/error=None" % len(results),
              all(r["phase"] == "spi" and r["error"] is None for r in results),
              [r["label"] for r in results if r["phase"] != "spi" or r["error"] is not None])
    rep.check("汇总：静态 4 + 动态 3 全通过",
              all(c["ok"] for c in rep.checks), "存在未通过项")


def main():
    rep = Reporter()
    out = {"round": 182, "checks": rep.checks}
    print("== 静态 #0x560 位语义与置位者核验 ==", flush=True)
    static_checks(rep)
    print("== 动态核验（40 s × 2，stw [0x560..0x563]）==", flush=True)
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
