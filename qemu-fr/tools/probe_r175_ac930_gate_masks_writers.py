#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 175（P1 §1）：`0xAC930` 门控掩码纠正与 `[0x3FAF0/1]`/`[0x3F7A0/1]` 写者取证

承接 R174（`flag6 0x1000` 自然生产者 `0x08144E`/`0x0AA1EA`，Task4 两次调
`0xAC930`，入口 `0xAC942 clr_flg(6,0xFFFFFF7F)` 清 bit12 保留 bit7）。本轮用
静态解码 + 非扰动写监视（`stw`）核验 `0xAC930` 的三处 `btsth` 门：

  - **纠正 R174 表述**：`btsth` 的 `u4` 是高半字节**掩码** `(u4 << 4) & 0xFF`
    （QEMU `trans_btsth` / `emu/fr_emu.py`），不是位号。故三处测试为
    `0xAC96E btsth #1,@[0x3FAF1]` → mask `0x10`、
    `0xAC976 btsth #2,@[0x3FAF0]` → mask `0x20`、
    `0xAC97E btsth #8,@[0x3F7A1]` → mask `0x80`；
  - **分支方向**：`[0x3FAF1]&0x10 == 0` → `0xAC970 beq` 跳 `0xAC97A`；
    `[0x3FAF0]&0x20 != 0` → `0xAC978 bne` 跳 `0xAC982`（延迟槽 `r4=1` 不放行）；
    `[0x3F7A1]&0x80 == 0` → `0xAC980 beq` 跳 `0xAC986 pol_flg(6,0x1000,3)`，
    否则 `0xAC982 brad` 跳 `0xAC99E`/`0xAC9A0`（QEMU 含延迟槽基准 `pc+4`）
    跳过 `pol_flg`；即 `[0x3F7A1]&0x80 == 0` 才是进入 `pol_flg` 的必要条件；
  - **动态写监视**：R174 底座 60 s × 4 运行中，`[0x3FAF0..0x3FAF1]` 仅开机
    `0x80518` 写 `0→0`、两字节恒 `0x00`；`[0x3F7A1]` 仅 `0x09BA34/3A/40/46/9A/9E`
    写 `0→0`、恒 `0x00`，而邻字节 `[0x3F7A0]` 由 `0x091A60` / `0x09B4DA` /
    `0x09B758` 活动写 `0→0x20→0xA0→0xA4`。因此三处门在底座下均取值 0，
    `pol_flg` 分支自然可达，**不是外部硬件事件锁存阻塞**。

底座沿用 R174（g4b + `D300_A_D582=1` + `D300_A_DMA208=1` +
`D300_A_DMA208_DELAY_US=20000` + B `D300_CF=1`/`D300_TIMER_TICK=1`），
含 `setflg-on-pc=0x81720` 与 `inject-on-pc=0x0ADEB6` 等默认关诊断，
**不是自然双固件打通**；未改 C/H、未新增环境变量、未写自然 RAM 或伪造 IRQ/flag。

运行：
    python3 -u qemu-fr/tools/probe_r175_ac930_gate_masks_writers.py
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
import probe_r173_task7_flag6_80_stacd_gate as p173  # noqa: E402
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402

FW = REPO / "data" / "A3000111.bin"
FWB = REPO / "data" / "B3000111.bin"
QEMU_IMPL = REPO / "qemu-fr" / "target" / "fr" / "insns-impl.c"
ART = REPO / "results" / "analysis" / "artifacts" / "r175_ac930_gate_masks_writers"
OUT = ART / "r175_ac930_gate_masks_writers.json"
A_BASE = 0x80000
RUNTIME = 60.0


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


def _idx(sites):
    return {s[0]: i for i, s in enumerate(sites)}


def _insn(sites, idx, pc, mnem, **want):
    i = idx.get(pc)
    if i is None or sites[i][1] != mnem:
        return False
    v = sites[i][2]
    return all((k in v and v[k] == val) for k, val in want.items())


def static_checks(rep):
    sites = _sites()
    idx = _idx(sites)

    impl = QEMU_IMPL.read_text(encoding="utf-8")
    ok_mask = ("(uint32_t)((a->u4 << 4) & 0xFF)" in impl
               and "fr_bit_test(ctx, a->ri, (uint32_t)a->u4)" in impl)
    ok_tests = (all(_insn(sites, idx, pc, "btsth", u4=u4, ri=0)
                    for pc, u4 in ((0xAC96E, 1), (0xAC976, 2), (0xAC97E, 8)))
                and _insn(sites, idx, 0xAC96A, "ldi:20", i20=0x3FAF1, ri=0)
                and _insn(sites, idx, 0xAC972, "ldi:20", i20=0x3FAF0, ri=0)
                and _insn(sites, idx, 0xAC97A, "ldi:20", i20=0x3F7A1, ri=0))
    rep.check("静态 S1：纠正 R174 掩码解读——btsth u4 为 (u4<<4)&0xFF 高半字节掩码，"
              "0xAC96E/#1→0x10(@0x3FAF1)、0xAC976/#2→0x20(@0x3FAF0)、"
              "0xAC97E/#8→0x80(@0x3F7A1)，非 bit1/bit2/bit8",
              ok_mask and ok_tests, {"qemu_impl": ok_mask, "insns": ok_tests})

    ok_branch = (_insn(sites, idx, 0xAC970, "beq")
                 and p129.rel_target(0xAC970, 2, sites[idx[0xAC970]][2]) == 0xAC97A
                 and _insn(sites, idx, 0xAC978, "bne")
                 and p129.rel_target(0xAC978, 2, sites[idx[0xAC978]][2]) == 0xAC982
                 and _insn(sites, idx, 0xAC980, "beq")
                 and p129.rel_target(0xAC980, 2, sites[idx[0xAC980]][2]) == 0xAC986
                 and _insn(sites, idx, 0xAC982, "bra:d", rel9=13)
                 and 0xAC982 + 4 + 13 * 2 == 0xAC9A0  # QEMU trans_brad: pc_next(=pc+2)+2+rel*2
                 and _insn(sites, idx, 0xAC984, "ldi:8", i8=1, ri=4)
                 and _insn(sites, idx, 0xAC986, "mov", rj=14, ri=4))
    rep.check("静态 S2：0xAC970 beq→0xAC97A（mask 0x10==0 旁路）；"
              "0xAC978 bne→0xAC982（mask 0x20!=0 不放行，延迟槽 r4=1）；"
              "0xAC980 beq→0xAC986（mask 0x80==0 进入 pol_flg）；"
              "0xAC982 brad 按 QEMU pc+4 基准跳 0xAC9A0（INFO：Oracle pc+2 得 0xAC99E）",
              ok_branch, "0xAC930 分支方向解码不符")

    ok_writers = (_insn(sites, idx, 0x09BA34, "bandh", u4=13, ri=0)
                  and _insn(sites, idx, 0x09BA3A, "bandh", u4=14, ri=0)
                  and _insn(sites, idx, 0x09BA40, "bandl", u4=13, ri=0)
                  and _insn(sites, idx, 0x09BA46, "bandl", u4=14, ri=0)
                  and _insn(sites, idx, 0x09BA9A, "bandl", u4=7, ri=0)
                  and _insn(sites, idx, 0x09BA9E, "bandl", u4=11, ri=4)
                  and _insn(sites, idx, 0x09B4DA, "borh", u4=8, ri=4)
                  and _insn(sites, idx, 0x09B758, "borl", u4=4, ri=0)
                  and _insn(sites, idx, 0x091A60, "borh", u4=2, ri=0)
                  and _insn(sites, idx, 0x0907A2, "bandl", u4=13, ri=0)
                  and _insn(sites, idx, 0x08E2B4, "ldi:20", i20=0x3F7A1, ri=0)
                  and _insn(sites, idx, 0x08E2B8, "btsth", u4=8, ri=0)
                  and _insn(sites, idx, 0x08E2BE, "borl", u4=8, ri=0))
    rep.check("静态 S3：固件 RMW 写者（bandh/bandl/borh/borl 自身即读-改-写内存）——"
              "[0x3F7A1] 邻域 0x09BA34..0x09BA9E、[0x3F7A0] 0x091A60/0x09B4DA/0x09B758、"
              "[0x3FAF0] 0x0907A2 bandl #0xD；0x08E2B4/B8/BE 对 [0x3F7A1] 测 0x80 且 OR 0x08（不改 0x80）",
              ok_writers, "写者站点解码不符")


def _run(case):
    label, pc, stw_addr, stw_len = case
    wb = dict(p147.ZERO_W_B)
    wb.update(p154.TICK_ENV)
    wa = dict(p147.ZERO_W_A)
    wa["D300_A_D582"] = "1"
    wa["D300_A_DMA208"] = "1"
    wa["D300_A_DMA208_DELAY_US"] = "20000"
    ag = p154._a_globals(pc, "g4b") + [
        "-global", "fr-cpu.stw-addr=0x%X" % stw_addr,
        "-global", "fr-cpu.stw-len=%d" % stw_len,
        "-global", "fr-cpu.stw-max=4000",
    ]
    b = SpiDuplexBridge(p154.QEMU, p154.FWA, str(FWB),
                        runtime_b=RUNTIME, reg_pc=pc, a_globals=ag,
                        watch_a=wa, watch_b=wb)
    r = b.run(label=label)
    lines = Path(r["a_log"]).read_text(encoding="utf-8", errors="replace").splitlines()
    hits = p170_hits(lines)
    stw = p170_stw(lines)
    return {
        "label": label, "pc": hex(pc), "stw_addr": hex(stw_addr),
        "phase": r.get("phase"), "error": r.get("error"), "b_count": r.get("b_count"),
        "hits": [{"steps": h["steps"],
                  "regs": {k: h["regs"].get(k) for k in (0, 4, 5, 6, 7, 12)}} for h in hits],
        "stw_events": [{"steps": e["steps"], "pc": hex(e["pc"]), "addr": hex(e["addr"]),
                        "old": e["old"], "new": e["new"]} for e in stw],
    }


def p170_hits(lines):
    return p173.p170.p155._reg_hits(lines)


def p170_stw(lines):
    return p173.p170.p155._stw_events(lines)


def dynamic_checks(rep, out):
    cases = [
        ("af0_ac9aa", 0xAC9AA, 0x3FAF0, 2),
        ("af0_8c500", 0x8C500, 0x3FAF0, 2),
        ("7a0_ac996", 0xAC996, 0x3F7A0, 2),
        ("7a0_ac9aa", 0xAC9AA, 0x3F7A0, 2),
    ]
    with ThreadPoolExecutor(max_workers=4) as ex:
        results = list(ex.map(_run, cases))
    out["runs"] = results
    by = {r["label"]: r for r in results}

    af0 = [e for r in by.values() if r["stw_addr"] == "0x3faf0" for e in r["stw_events"]]
    rep.check("动态 D1：[0x3FAF0..0x3FAF1] 在 60 s 底座下仅开机 0x80518 写 0→0，"
              "两字节恒 0x00（0x10/0x20 掩码均不成立）",
              af0 and all(e["pc"] == "0x80518" and e["old"] == 0 and e["new"] == 0 for e in af0),
              af0)

    rep.check("动态 D2：0xAC9AA sta_tsk(7,0x24) 与 0x8C500 调用 0xAC930 在 "
              "[0x3FAF0/1] 恒 0 下自然命中",
              len(by["af0_ac9aa"]["hits"]) == 1
              and by["af0_ac9aa"]["hits"][0]["regs"].get(4) == 7
              and by["af0_ac9aa"]["hits"][0]["regs"].get(5) == 0x24
              and len(by["af0_8c500"]["hits"]) == 1
              and by["af0_8c500"]["hits"][0]["regs"].get(12) == 0xAC930,
              {"ac9aa": by["af0_ac9aa"]["hits"], "8c500": by["af0_8c500"]["hits"]})

    a7 = [e for r in by.values() if r["stw_addr"] == "0x3f7a0" for e in r["stw_events"]]
    b7 = [e for e in a7 if e["addr"] == "0x3f7a1"]
    a7_lo = [e for e in a7 if e["addr"] == "0x3f7a0" and e["old"] != e["new"]]
    rep.check("动态 D3：[0x3F7A1] 仅 0x09BA34/3A/40/46/9A/9E 写 0→0，恒 0x00"
              "（0x80 掩码恒不成立 → 0xAC980 beq 恒进入 pol_flg）",
              b7 and all(e["old"] == 0 and e["new"] == 0 for e in b7)
              and {e["pc"] for e in b7} <= {"0x9ba34", "0x9ba3a", "0x9ba40",
                                            "0x9ba46", "0x9ba9a", "0x9ba9e"},
              b7)

    rep.check("动态 D4：[0x3F7A0] 邻字节由 0x091A60/0x09B4DA/0x09B758 活动写"
              " 0→0x20→0xA0→0xA4，与 [0x3F7A1] 恒 0 分离",
              [e["new"] for e in a7_lo][:3] == [0x20, 0xA0, 0xA4]
              and {e["pc"] for e in a7_lo[:3]} == {"0x91a60", "0x9b4da", "0x9b758"},
              a7_lo[:6])

    rep.check("动态 D5：0xAC996 pol_flg(6,0x1000,3) 与 0xAC9AA 在门字节恒 0 下自然命中",
              len(by["7a0_ac996"]["hits"]) == 1
              and by["7a0_ac996"]["hits"][0]["regs"].get(5) == 6
              and by["7a0_ac996"]["hits"][0]["regs"].get(6) == 0x1000
              and by["7a0_ac996"]["hits"][0]["regs"].get(12) == 0xFFFFFF96
              and len(by["7a0_ac9aa"]["hits"]) == 1,
              {"ac996": by["7a0_ac996"]["hits"], "ac9aa": by["7a0_ac9aa"]["hits"]})

    rep.check("动态 D6：全部 %d 运行桥接保持 phase=spi/error=None" % len(results),
              all(r["phase"] == "spi" and r["error"] is None for r in results),
              [r["label"] for r in results if r["phase"] != "spi" or r["error"] is not None])

    rep.check("汇总：静态 3 + 动态 6 全通过",
              all(c["ok"] for c in rep.checks), "存在未通过项")


def main():
    rep = Reporter()
    out = {"round": 175, "checks": rep.checks}
    print("== 静态掩码与分支方向核验（纠正 R174）==", flush=True)
    static_checks(rep)
    print("== 动态核验（60 s × 4，并发 4；R174 底座）==", flush=True)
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
