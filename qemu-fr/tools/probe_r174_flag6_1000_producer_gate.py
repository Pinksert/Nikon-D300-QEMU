#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 174（P1 §1）：`flag6 0x1000` 立即数生产者与 Task4→`0xAC930`→Task7 武装门

承接 R173（唯一 `0x0AC9AA sta_tsk(7,0x24)` 受 `0xAC996 pol_flg(6,0x1000,3)`
返回 `r4==0` 门控）。本轮用 `emu/fr_emu.py` 全镜像静态解码 + R170/R173
既有默认关诊断底座的定向 QEMU 双机运行核验：

  - 全镜像 `set_flg(6,0x1000)`（svc `-48`, r4=6, r5=0x1000）立即数写者恰 4 处：
    `0x08144E`（Task1 宿主 `0x081404`）、`0x0AA1EA`（Task7 侧函数 `0x0A9D6A`）、
    `0x0AC4EA` 与 `0x0AC51A`（`0x0AC2E2` 内两处）；
  - `0xAC930..0xAC9B4` 由 Task4 `0x8C500/0x8C504` 唯一调用，入口
    `0xAC942 clr_flg(6,0xFFFFFF7F)` 清 flag6 除 bit7 外全部位（含 bit12），
    再按 `[0x3FF5F]==0x32` 走 `0xAC960 wai_flg(6,0x1000,3)` 或按
    `[0x3FAF1].bit1`/`[0x3FAF0].bit2`/`[0x3F7A1].bit8` 走
    `0xAC996 pol_flg(6,0x1000,3)` → `0xAC99E cmp #0,r4` → `0xAC9A0 bne:d`
    → `0xAC9A2/0xAC9AA sta_tsk(7,0x24)`；
  - 动态核验各生产点与门控点在既有底座下是否自然到达。

底座沿用 R173，含 `setflg-on-pc=0x81720` 与 `inject-on-pc=0x0ADEB6`
等默认关诊断，**不是自然双固件打通**；未改 C/H、未新增环境变量、
未写自然 RAM 或伪造 IRQ/flag。

运行：
    python3 -u qemu-fr/tools/probe_r174_flag6_1000_producer_gate.py
"""
import bisect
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

FW = REPO / "data" / "A3000111.bin"
ART = REPO / "results" / "analysis" / "artifacts" / "r174_flag6_1000_producer_gate"
OUT = ART / "r174_flag6_1000_producer_gate.json"
A_BASE = 0x80000
SETTERS = (0x08144E, 0x0AA1EA, 0x0AC4EA, 0x0AC51A)
GATE_FUNC = 0xAC930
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


def _set_flag6_sites(sites, svc, want_mask=None):
    out = []
    for k, (pc, m, v, _sz) in enumerate(sites):
        if m != "int" or v.get("u8") != 64 or p129.svc_of_int(sites, k) != svc:
            continue
        pre = p129.ldi_pre(sites, k, 12)
        if pre.get(4) != 6 or pre.get(5) is None:
            continue
        if want_mask is None or (pre[5] & 0xFFFFFFFF) == want_mask:
            out.append((pc, pre[5] & 0xFFFFFFFF))
    return out


def static_checks(rep):
    sites = _sites()
    idx = _idx(sites)

    s6_1000 = _set_flag6_sites(sites, -48, 0x1000)
    rep.check("静态 S1：全镜像 set_flg(6,0x1000)（svc -48, r4=6/r5=0x1000）"
              "立即数写者恰 4 处 0x08144E/0x0AA1EA/0x0AC4EA/0x0AC51A",
              [pc for pc, _ in s6_1000] == list(SETTERS), s6_1000)

    s6_other = _set_flag6_sites(sites, -48)
    rep.check("静态 S2：全镜像 svc -48 flgid=6 立即数站点共 %d 处，"
              "其中 pattern 含 bit12 的仅上述 4 处" % len(s6_other),
              len(s6_other) == 34 and sum(1 for _, p in s6_other if p & 0x1000) == 4,
              len(s6_other))

    clr7f = _set_flag6_sites(sites, -47, 0xFFFFFF7F)
    rep.check("静态 S3：全镜像 clr_flg(6,0xFFFFFF7F) 唯一站点 0x0AC942"
              "（清 flag6 除 bit7 外全部位，含 bit12）",
              [pc for pc, _ in clr7f] == [0x0AC942], clr7f)

    ok_gate = (_insn(sites, idx, 0xAC930, "enter", u10=2)
               and _insn(sites, idx, 0xAC942, "int", u8=64)
               and p129.svc_of_int(sites, idx[0xAC942]) == -47
               and _insn(sites, idx, 0xAC948, "ldub")
               and _insn(sites, idx, 0xAC94A, "ldi:8", i8=50, ri=1)
               and p129.svc_of_int(sites, idx[0xAC960]) == -46
               and p129.ldi_pre(sites, idx[0xAC960], 8).get(6) == 0x1000
               and p129.ldi_pre(sites, idx[0xAC960], 8).get(7) == 3
               and p129.rel_target(0xAC94E, sites[idx[0xAC94E]][3], sites[idx[0xAC94E]][2]) == 0xAC96A
               and p129.rel_target(0xAC966, sites[idx[0xAC966]][3], sites[idx[0xAC966]][2]) == 0xAC99E
               and p129.rel_target(0xAC982, sites[idx[0xAC982]][3], sites[idx[0xAC982]][2]) == 0xAC99E)
    rep.check("静态 S4：0xAC930 入口 clr_flg(6,~0x7F) + [0x3FF5F]==0x32 分支"
              "0xAC960 wai_flg(6,0x1000,3)，另一分支汇入 0xAC99E 判 r4",
              ok_gate, "0xAC930 门控解码不符")

    ok_pol = (p129.svc_of_int(sites, idx[0xAC996]) == -106
              and p129.ldi_pre(sites, idx[0xAC996], 8).get(5) == 6
              and p129.ldi_pre(sites, idx[0xAC996], 8).get(6) == 0x1000
              and p129.ldi_pre(sites, idx[0xAC996], 8).get(7) == 3
              and _insn(sites, idx, 0xAC99E, "cmp", u4=0, ri=4)
              and p129.rel_target(0xAC9A0, sites[idx[0xAC9A0]][3], sites[idx[0xAC9A0]][2]) == 0xAC9B0
              and p129.svc_of_int(sites, idx[0xAC9AA]) == -23
              and p129.ldi_pre(sites, idx[0xAC9AA], 8).get(4) == 7
              and p129.ldi_pre(sites, idx[0xAC9AA], 8).get(5) == 0x24)
    rep.check("静态 S5：0xAC996 pol_flg(6,0x1000,3) 返回 r4==0 才到"
              "0xAC9A2/0xAC9AA sta_tsk(7,0x24)（与 R173 S4 一致）",
              ok_pol, "0xAC996→0xAC9AA 解码不符")

    callers = []
    for k, (pc, m, v, sz) in enumerate(sites):
        if m.startswith("call") and p129.rel_target(pc, sz, v) == GATE_FUNC:
            callers.append(pc)
    ind = [(pc, val)
           for k, (pc, m, v, _sz) in enumerate(sites)
           for key, val in v.items()
           if key.startswith("i") and isinstance(val, int) and val == GATE_FUNC]
    ok_caller = (not callers
                 and [pc for pc, _ in ind] == [0x8C500, 0x8C586]
                 and all(val == GATE_FUNC for _, val in ind)
                 and all(_insn(sites, idx, g, "btstl", u4=4)
                         and p129.rel_target(g + 2, sites[idx[g + 2]][3], sites[idx[g + 2]][2]) == call + 6
                         and _insn(sites, idx, call, "call", ri=12)
                         for g, call in ((0x8C4FC, 0x8C504), (0x8C582, 0x8C58A))))
    rep.check("静态 S6：0xAC930 无直接 call，仅 Task4 两处间接调用 "
              "0x8C500/0x8C504（0x8C562 等待前）与 0x8C586/0x8C58A（等待后），"
              "均门于 btstl #4（0x8C4FC/0x8C582）",
              ok_caller, {"direct": callers, "indirect": ind})

    ok_prod = (_insn(sites, idx, 0x081404, "enter")
               and _insn(sites, idx, 0x0A9D6A, "enter")
               and _insn(sites, idx, 0x0AC2E2, "enter")
               and _insn(sites, idx, 0x0AA1D6, "cmp", u4=1)
               and _insn(sites, idx, 0x0AA1DE, "bandh", u4=11)
               and _insn(sites, idx, 0x0AC4D6, "st")
               and _insn(sites, idx, 0x0AC50E, "st"))
    rep.check("静态 S7：4 处 setter 分属 Task1 宿主 0x081404、Task7 侧 "
              "0x0A9D6A（门 0x3F40C & 0xB）与 0x0AC2E2 两处（先清 [0x3F03C]）",
              ok_prod, "setter 所属函数/门控不符")


def _run(case):
    label, pc, stw = case
    return p173._run(label, pc, stw, False)


def dynamic_checks(rep, out):
    cases = [
        ("s_8144e", 0x08144E, None),
        ("s_aa1ea", 0x0AA1EA, 0x3F40C),
        ("s_ac4ea", 0x0AC4EA, 0x3F03C),
        ("s_ac51a", 0x0AC51A, None),
        ("g_8c500", 0x08C500, None),
        ("g_ac942", 0x0AC942, 0x3FF5F),
        ("g_ac960", 0x0AC960, None),
        ("g_ac996", 0x0AC996, 0x3F7A1),
        ("g_ac9aa", 0x0AC9AA, None),
    ]
    with ThreadPoolExecutor(max_workers=4) as ex:
        results = list(ex.map(_run, cases))
    out["runs"] = results
    by = {r["label"]: r for r in results}
    out["hits_index"] = {k: len(v["hits"]) for k, v in by.items()}

    def _regs(key, idx_hit=0):
        h = by[key]["hits"]
        return h[idx_hit]["regs"] if len(h) > idx_hit else {}

    rep.check("动态 D1：Task1 宿主 0x08144E set_flg(6,0x1000)（r4=6/r5=0x1000/"
              "r12=0xFFFFFFD0）在开机早期自然执行",
              len(by["s_8144e"]["hits"]) == 1
              and all(_regs("s_8144e").get(k) == v for k, v in
                      ((4, 6), (5, 0x1000), (12, 0xFFFFFFD0))),
              by["s_8144e"]["hits"])

    rep.check("动态 D2：Task7 侧 0x0AA1EA set_flg(6,0x1000) 在 ~2.019e9 步自然执行 "
              "2 次，门控字节 [0x3F40C]=0x28",
              len(by["s_aa1ea"]["hits"]) == 2
              and all(_regs("s_aa1ea").get(k) == v for k, v in
                      ((4, 6), (5, 0x1000), (12, 0xFFFFFFD0)))
              and any(e["addr"] == "0x3f40c" and e["new"] == 0x28
                      for e in by["s_aa1ea"]["stw_events"]),
              {"hits": by["s_aa1ea"]["hits"], "stw": by["s_aa1ea"]["stw_events"]})

    rep.check("动态 D3：0x0AC2E2 内两处 setter（0x0AC4EA/0x0AC51A）在 60 s 底座下"
              "均 0 命中，且 [0x3F03C] 仅开机写 0→0（非本链自然生产者）",
              not by["s_ac4ea"]["hits"] and not by["s_ac51a"]["hits"]
              and all(e["old"] == 0 and e["new"] == 0 for e in by["s_ac4ea"]["stw_events"]),
              {"ac4ea": by["s_ac4ea"]["hits"], "ac51a": by["s_ac51a"]["hits"],
               "stw": by["s_ac4ea"]["stw_events"]})

    rep.check("动态 D4：Task4 0x8C500 自然调用 0xAC930（r12=0xAC930）",
              len(by["g_8c500"]["hits"]) == 1 and _regs("g_8c500").get(12) == GATE_FUNC,
              by["g_8c500"]["hits"])

    rep.check("动态 D5：0xAC942 clr_flg(6,0xFFFFFF7F) 自然执行（r4=6/r5=0xFFFFFF7F/"
              "r12=0xFFFFFFD1），此前 [0x3FF5F]=0x02≠0x32",
              len(by["g_ac942"]["hits"]) == 1
              and all(_regs("g_ac942").get(k) == v for k, v in
                      ((4, 6), (5, 0xFFFFFF7F), (12, 0xFFFFFFD1)))
              and any(e["addr"] == "0x3ff5f" and e["new"] == 2
                      for e in by["g_ac942"]["stw_events"]),
              {"hits": by["g_ac942"]["hits"], "stw": by["g_ac942"]["stw_events"]})

    rep.check("动态 D6：[0x3FF5F]==0x32 分支 0xAC960 wai_flg(6,0x1000,3) 在该底座下"
              "0 命中，实际走 0xAC996 pol_flg 分支",
              not by["g_ac960"]["hits"], by["g_ac960"]["hits"])

    rep.check("动态 D7：0xAC996 pol_flg(6,0x1000,3)（r5=6/r6=0x1000/r7=3/"
              "r12=0xFFFFFF96）与 0xAC9AA sta_tsk(7,0x24) 均自然命中",
              len(by["g_ac996"]["hits"]) == 1
              and all(_regs("g_ac996").get(k) == v for k, v in
                      ((5, 6), (6, 0x1000), (7, 3), (12, 0xFFFFFF96)))
              and len(by["g_ac9aa"]["hits"]) == 1
              and _regs("g_ac9aa").get(4) == 7 and _regs("g_ac9aa").get(5) == 0x24,
              {"ac996": by["g_ac996"]["hits"], "ac9aa": by["g_ac9aa"]["hits"]})

    rep.check("动态 D8：全部 %d 运行桥接保持 phase=spi/error=None" % len(results),
              all(r["phase"] == "spi" and r["error"] is None for r in results),
              [r["label"] for r in results if r["phase"] != "spi" or r["error"] is not None])

    rep.check("汇总：静态 7 + 动态 8 全通过",
              all(c["ok"] for c in rep.checks), "存在未通过项")


def main():
    rep = Reporter()
    out = {"round": 174, "checks": rep.checks}
    print("== 静态全镜像解码核验 ==", flush=True)
    static_checks(rep)
    print("== 动态核验（60 s × 9，并发 4；R173 底座）==", flush=True)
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
