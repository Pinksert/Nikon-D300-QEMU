#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 176（P1 §1）：`clr_flg` 保留掩码语义纠正与 `flag6 0x80` 清除/重武装脉冲

承接 R173–R175。**本轮纠正 R174/R175 与 KNOWN_ISSUES.md 的一处语义错误**：
µITRON `clr_flg(flgid, clrptn)` 的 `clrptn` 是**保留掩码**（`flgptn &= clrptn`，
1 保留、0 清除；见 `qemu-fr/target/fr/d300_itron_flg.c` 的 `d300_itron_flg_clr`），
因此 `0xAC942 clr_flg(6,0xFFFFFF7F)` **清除 `flag6 0x80`（bit7）并保留 bit12=`0x1000`**，
而非旧文档所称“清 bit12 保留 bit7”。

全镜像一手统计：
  - `flag6 0x80` 置位恰 2 处 `0xAA160` / `0xAC476`（R173 Task7 四路分派 `==4`）；
    清除恰 **1 处** `0xAC942`（Task4 两次调用 `0xAC930` 的入口）；
  - `flag6 0x1000` 置位恰 4 处（R174）；清除恰 3 处
    `0x088962` / `0x08A8B6`（mask `0xDF`）/ `0x0AB1F2`（mask `0xFE`）。

因此 P1 的“`flag6 0x80` 持久性”缺口实为**清除→重武装脉冲窗口**：
`0xAC942` 清 `0x80` 后，必须等 Task7 `0xAA160` 再置 `0x80`，Task4
`0x8C562 wai_flg(6,0x80,2)` 才可能返回并 `0x8C600 set_flg(1,0x8000)`；
而 Task7 的再武装需 `0xAC996 pol_flg(6,0x1000,3)`（OR+清位，返回 `r4==0`）
在 `flag6 0x1000` 由 `0x08144E`/`0x0AA1EA` 重新置位后成功。

底座沿用 R173–R175（g4b + `D300_A_D582=1` + `D300_A_DMA208=1` +
`D300_A_DMA208_DELAY_US=20000` + B `D300_CF=1`/`D300_TIMER_TICK=1`），
含 `setflg-on-pc=0x81720` 与 `inject-on-pc=0x0ADEB6` 等默认关诊断，
**不是自然双固件打通**；未改 C/H、未新增环境变量、未写自然 RAM 或伪造 IRQ/flag。

运行：
    python3 -u qemu-fr/tools/probe_r176_flag6_80_clear_rearm_pulse.py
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
import probe_r174_flag6_1000_producer_gate as p174  # noqa: E402
import probe_r173_task7_flag6_80_stacd_gate as p173  # noqa: E402

FW = REPO / "data" / "A3000111.bin"
FLG_C = REPO / "qemu-fr" / "target" / "fr" / "d300_itron_flg.c"
ART = REPO / "results" / "analysis" / "artifacts" / "r176_flag6_80_clear_rearm_pulse"
OUT = ART / "r176_flag6_80_clear_rearm_pulse.json"
A_BASE = 0x80000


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


def _svc_sites(sites, svc, flgid):
    out = []
    for k, (pc, m, v, _sz) in enumerate(sites):
        if m != "int" or v.get("u8") != 64 or p129.svc_of_int(sites, k) != svc:
            continue
        pre = p129.ldi_pre(sites, k, 12)
        if pre.get(4) == flgid and pre.get(5) is not None:
            out.append((pc, pre[5] & 0xFFFFFFFF))
    return out


def static_checks(rep):
    sites = _sites()
    flg_c = FLG_C.read_text(encoding="utf-8")

    rep.check("静态 S1：纠正 clr_flg 语义——d300_itron_flg_clr 为 flg & clrptn"
              "（保留掩码，1 保留/0 清除）；d300_itron_flg_set 为 flg | setptn",
              "return flg & clrptn;" in flg_c and "return flg | setptn;" in flg_c,
              "d300_itron_flg.c 语义不符")

    clr6 = _svc_sites(sites, -47, 6)
    set6 = _svc_sites(sites, -48, 6)
    clear80 = [(pc, hex(m)) for pc, m in clr6 if (m & 0x80) == 0]
    clear1000 = [(pc, hex(m)) for pc, m in clr6 if (m & 0x1000) == 0]
    set80 = [(pc, hex(p)) for pc, p in set6 if p & 0x80]
    set1000 = [(pc, hex(p)) for pc, p in set6 if p & 0x1000]
    rep.check("静态 S2：全镜像 flag6 0x80 置位恰 2 处 0xAA160/0xAC476、"
              "清除恰 1 处 0xAC942 clr_flg(6,0xFFFFFF7F)（清 bit7、保留 bit12，纠正 R174/R175）",
              [pc for pc, _ in set80] == [0xAA160, 0xAC476]
              and clear80 == [(0xAC942, "0xffffff7f")],
              {"set80": set80, "clear80": clear80})

    rep.check("静态 S3：全镜像 flag6 0x1000 置位恰 4 处（R174），"
              "清除恰 3 处 0x088962/0x08A8B6(mask 0xDF)/0x0AB1F2(mask 0xFE)",
              tuple(pc for pc, _ in set1000) == p174.SETTERS
              and [pc for pc, _ in clear1000] == [0x088962, 0x08A8B6, 0x0AB1F2],
              {"set1000": set1000, "clear1000": clear1000})

    s = _sites()
    ix = p174._idx(s)
    ok_chain = (p174._insn(s, ix, 0x8C500, "ldi:20", i20=0xAC930, ri=12)
                and p174._insn(s, ix, 0x8C504, "call", ri=12)
                and p174._insn(s, ix, 0x8C586, "ldi:20", i20=0xAC930, ri=12)
                and p174._insn(s, ix, 0x8C58A, "call", ri=12)
                and p174._insn(s, ix, 0x8C562, "int")
                and p129.svc_of_int(s, ix[0x8C562]) == -46
                and p174._insn(s, ix, 0x8C600, "int")
                and p129.svc_of_int(s, ix[0x8C600]) == -48)
    rep.check("静态 S4：0xAC942 位于 Task4 两次调用 0xAC930 入口（0x8C500/0x8C586）；"
              "0x8C562 wai_flg(6,0x80,2) 需 0xAC942 之后由 0xAA160/0xAC476 重武装",
              ok_chain, "脉冲链锚点解码不符")


def dynamic_checks(rep, out):
    cases = [
        ("set80_aa160", 0xAA160),
        ("set80_ac476", 0xAC476),
        ("clr80_ac942", 0xAC942),
        ("wait_8c562", 0x8C562),
        ("set8000_8c600", 0x8C600),
        ("clr1000_88962", 0x088962),
        ("clr1000_8a8b6", 0x08A8B6),
        ("clr1000_ab1f2", 0x0AB1F2),
    ]
    with ThreadPoolExecutor(max_workers=4) as ex:
        results = list(ex.map(lambda c: p173._run(c[0], c[1], None, False), cases))
    by = {r["label"]: r for r in results}
    out["runs"] = results
    out["hits_index"] = {k: len(v["hits"]) for k, v in by.items()}

    def _regs(key):
        h = by[key]["hits"]
        return h[0]["regs"] if h else {}

    rep.check("动态 D1：唯一清除者 0xAC942 clr_flg(6,0xFFFFFF7F) 自然命中"
              "（r4=6/r5=0xFFFFFF7F/r12=0xFFFFFFD1）",
              len(by["clr80_ac942"]["hits"]) == 1
              and all(_regs("clr80_ac942").get(k) == v for k, v in
                      ((4, 6), (5, 0xFFFFFF7F), (12, 0xFFFFFFD1))),
              by["clr80_ac942"]["hits"])

    rep.check("动态 D2：0xAA160 set_flg(6,0x80) 自然重武装"
              "（r4=6/r5=0x80/r12=0xFFFFFFD0）",
              len(by["set80_aa160"]["hits"]) == 1
              and all(_regs("set80_aa160").get(k) == v for k, v in
                      ((4, 6), (5, 0x80), (12, 0xFFFFFFD0))),
              by["set80_aa160"]["hits"])

    rep.check("动态 D3：第二写者 0xAC476、Task4 等待 0x8C562 与三处 0x1000 清除者"
              "（0x088962/0x08A8B6/0x0AB1F2）在 60 s 基线均 0 命中",
              all(not by[k]["hits"] for k in
                  ("set80_ac476", "wait_8c562", "clr1000_88962",
                   "clr1000_8a8b6", "clr1000_ab1f2")),
              out["hits_index"])

    rep.check("动态 D4：0x8C600 set_flg(1,0x8000) 在开机自然命中 2 次（r4=1/r5=0x8000）",
              len(by["set8000_8c600"]["hits"]) == 2
              and all(h["regs"].get(4) == 1 and h["regs"].get(5) == 0x8000
                      for h in by["set8000_8c600"]["hits"]),
              by["set8000_8c600"]["hits"])

    rep.check("动态 D5：全部 %d 运行桥接保持 phase=spi/error=None" % len(results),
              all(r["phase"] == "spi" and r["error"] is None for r in results),
              [r["label"] for r in results if r["phase"] != "spi" or r["error"] is not None])

    rep.check("汇总：静态 4 + 动态 5 全通过",
              all(c["ok"] for c in rep.checks), "存在未通过项")


def main():
    rep = Reporter()
    out = {"round": 176, "checks": rep.checks}
    print("== 静态语义纠正与全镜像唯一性核验 ==", flush=True)
    static_checks(rep)
    print("== 动态核验（60 s × 8，并发 4；R173–R175 底座）==", flush=True)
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
