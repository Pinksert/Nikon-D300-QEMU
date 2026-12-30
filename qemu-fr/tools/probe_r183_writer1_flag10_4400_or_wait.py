#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 183（P1 §1）：writer1 `wai_flg(10,0x4400,2)` 的 RealOS OR 等待语义
与三处竞争性等待者纠正（承接 R153/R157/R170）。

R153 把 `0xAEBC4`/`0xAEC84`/`0xAED1E` 称为「flag10 `0x4400` 三个潜在投递分支」；
本轮以 `emu/fr_emu.py` 全镜像静态解码 + `d300_itron_flg.c` 一手语义口径纠正为
**与 writer1 `0xADEF6` 并列竞争同一 flag10 `0x4400` 的 `wai_flg` 等待者**（全镜像共 5 处：
`0xADEF6`/`0xAEC6A`/`0xAED10`/`0xAEDE6`/`0xB8010`），
并核验 `mode=2` 在 D300 Fujitsu RealOS 下为 OR 等待（任一 `0x4400` 位即满足），
因此自然置位源 `0xAF648 set_flg(10,0x4000)` 或 `0xAF6AA`/`0xAF7B6 set_flg(10,0x0400)`
单独即可满足等待；用 R181 新增的 `reglog-on-pc2` 在同一运行同时采样两个自然写者，
并以 flag10 控制块模式字 `0x45CD0` 非扰动写监视核对内核 OR/clear 序列。

底座沿用 R173–R181（g4b + `D300_A_D582=1` + `D300_A_DMA208=1` +
`D300_A_DMA208_DELAY_US=20000` + B `D300_CF=1`/`D300_TIMER_TICK=1`）；
不新增模型/环境变量、不写自然 RAM、不伪造 IRQ/flag，非自然打通。

运行：
    python3 -u qemu-fr/tools/probe_r183_writer1_flag10_4400_or_wait.py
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

import probe_r124_cmd05_payload_chain as p124  # noqa: E402
import probe_r129_step_state_machine as p129  # noqa: E402
import probe_r147_flag9_1000_cmd05_g4_81700 as p147  # noqa: E402
import probe_r154_d582_vec1d_g6_writer2 as p154  # noqa: E402
import probe_r155_task4_fe01_flag7_2000_blocker as p155  # noqa: E402
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402

FW = REPO / "data" / "A3000111.bin"
FLG_C = REPO / "qemu-fr" / "target" / "fr" / "d300_itron_flg.c"
ITRON_PY = REPO / "emu" / "frbox" / "itron.py"
R153 = REPO / "results" / "analysis" / "r153_writer1_gate_chain_af6f0_bit7_clear.md"
ART = REPO / "results" / "analysis" / "artifacts" / "r183_writer1_flag10_4400_or_wait"
OUT = ART / "r183_writer1_flag10_4400_or_wait.json"
RUNTIME = 60.0
FLAG10_MODE = 0x45CD0  # Oracle realos-objects.txt: flag10 CB 0x045CC8 + 0x08
AF648 = 0xAF648
AF7B6 = 0xAF7B6
WAITER_SITES = {0xADEF6, 0xAEC6A, 0xAED10, 0xAEDE6, 0xB8010}
OWNERS = {0xADEF6: "writer1", 0xAEC6A: "0xAEBC4", 0xAED10: "0xAEC84",
          0xAEDE6: "0xAED1E", 0xB8010: "0xB7F6E"}


class Reporter:
    def __init__(self):
        self.checks = []

    def check(self, name, ok, detail=""):
        ok = bool(ok)
        self.checks.append({"name": name, "ok": ok, "detail": str(detail)[:4000]})
        print("  [%s] %s%s" % ("PASS" if ok else "FAIL", name,
                              (" :: " + str(detail)[:300]) if not ok else ""), flush=True)
        return ok


def _load():
    sites = p129.load_sites(FW.read_bytes(), 0x80000)
    idx = {p: (m, v, sz) for p, m, v, sz in sites}
    return sites, idx


def _prev(idx, keys, p, n=12):
    i = bisect.bisect_left(keys, p)
    return [(k, idx[k][0], idx[k][1]) for k in keys[max(0, i - n):i]]


def _syscalls(sites, idx, keys):
    waits, sets = [], []
    for p, m, v, _sz in sites:
        if m != "int" or v.get("u8") != 64:
            continue
        w = _prev(idx, keys, p)
        r12 = [x for x in w if x[1] == "ldi:8" and x[2].get("ri") == 12]
        if not r12:
            continue
        sid = r12[-1][2].get("i8")
        if sid == 0xD2:  # sys_wai_flg: r5=flgid, r6=waiptn, r7=mode
            r5 = [x for x in w if x[1] == "ldi:8" and x[2].get("ri") == 5]
            r6 = [x for x in w if x[1] in ("ldi:8", "ldi:20", "ldi:32")
                  and x[2].get("ri") == 6]
            r7 = [x for x in w if x[1] == "ldi:8" and x[2].get("ri") == 7]
            if (r5 and r5[-1][2].get("i8") == 10 and r6 and r6[-1][2].get("i20") == 0x4400
                    and r7 and r7[-1][2].get("i8") == 2):
                waits.append(p)
        elif sid == 0xD0:  # sys_set_flg: r4=flgid, r5=setptn
            r4 = [x for x in w if x[1] == "ldi:8" and x[2].get("ri") == 4]
            r5 = [x for x in w if x[1] in ("ldi:8", "ldi:20", "ldi:32")
                  and x[2].get("ri") == 5]
            if r4 and r4[-1][2].get("i8") == 10 and r5:
                pat = r5[-1][2].get("i20", r5[-1][2].get("i8"))
                if pat in (0x4000, 0x0400, 0x4400):
                    sets.append((p, pat))
    return sorted(waits), sorted(sets)


def _cond_realos(flg, waiptn, mode):
    """与 qemu-fr/target/fr/d300_itron_flg.c d300_itron_flg_cond_realos 等价的纯函数。"""
    if waiptn == 0:
        return False
    return (flg & waiptn) != 0 if (mode & 0x02) != 0 else (flg & waiptn) == waiptn


def static_checks(rep):
    sites, idx = _load()
    keys = sorted(idx)
    flg_c = FLG_C.read_text(encoding="utf-8")
    itron = ITRON_PY.read_text(encoding="utf-8")

    rep.check("静态 S1：一手 RealOS 事件flag 语义确认 mode=2 为 OR 等待"
              "（TWF_ORW=0x02；d300_itron_flg.c 引 emu/frbox/itron.py）",
              "TWF_ORW=0x02" in flg_c and "mode&0x02 = OR 等待" in flg_c
              and "TWF_ORW" in itron,
              "语义锚点缺失")

    waits, sets = _syscalls(sites, idx, keys)
    rep.check("静态 S2：全镜像 `wai_flg(10,0x4400,2)` 恰 5 处（writer1 0xADEF6 + "
              "0xAEC6A/0xAED10/0xAEDE6/0xB8010 均为并列等待者），"
              "且无立即数 `set_flg(10,0x4400)`",
              waits == sorted(WAITER_SITES)
              and not any(pat == 0x4400 for _p, pat in sets),
              {"waits": [hex(p) for p in waits], "sets": [(hex(p), hex(v)) for p, v in sets]})

    rep.check("静态 S3：`set_flg(10,0x4000)` 唯一 0xAF648、`set_flg(10,0x0400)` 两处 "
              "0xAF6AA/0xAF7B6；OR 等待纯函数重放 0x0400/0x4000/0x4400 均满足，"
              "反事实 AND 口径对 0x0400/0x4000 均不满足",
              sets == [(AF648, 0x4000), (0xAF6AA, 0x400), (AF7B6, 0x400)]
              and all(_cond_realos(f, 0x4400, 2) for f in (0x400, 0x4000, 0x4400))
              and not _cond_realos(0x800, 0x4400, 2)
              and not _cond_realos(0x400, 0x4400, 0)
              and not _cond_realos(0x4000, 0x4400, 0),
              {"sets": [(hex(p), hex(v)) for p, v in sets]})

    rep.check("静态 S4：R153 报告原文确把 0xAEBC4/0xAEC84/0xAED1E 记为『投递分支』，"
              "本轮据静态解码纠正为竞争等待者（另补 0xB7F6E 分支 0xB8010）",
              "三个潜在投递分支" in R153.read_text(encoding="utf-8"),
              "R153 原文锚点变化")


def _reg_events(lines):
    out = []
    for line in lines:
        m = p124.REG_RE.search(line)
        if not m:
            continue
        regs = {int(k): int(v, 16) for k, v in p124.REG_KV.findall(m.group(3))}
        out.append({"pc": int(m.group(1), 16), "steps": int(m.group(5)),
                    "regs": {k: regs.get(k) for k in (0, 4, 5, 6, 7, 12)}})
    return out


def _run(label):
    wb = dict(p147.ZERO_W_B)
    wb.update(p154.TICK_ENV)
    wa = dict(p147.ZERO_W_A)
    wa["D300_A_D582"] = "1"
    wa["D300_A_DMA208"] = "1"
    wa["D300_A_DMA208_DELAY_US"] = "20000"
    ag = p154._a_globals(AF648, "g4b")
    ag += [
        "-global", "fr-cpu.reglog-on-pc2=0x%X" % AF7B6,
        "-global", "fr-cpu.stw-addr=0x%X" % FLAG10_MODE,
        "-global", "fr-cpu.stw-len=4", "-global", "fr-cpu.stw-max=2000",
    ]
    r = None
    for _attempt in range(2):
        b = SpiDuplexBridge(p154.QEMU, p154.FWA, str(REPO / "data" / "B3000111.bin"),
                            runtime_b=RUNTIME, reg_pc="0x%X" % AF648,
                            a_globals=ag, watch_a=wa, watch_b=wb)
        r = b.run(label=label)
        if r.get("phase") == "spi" and r.get("error") is None and Path(r["a_log"]).is_file():
            break
    lines = Path(r["a_log"]).read_text(encoding="utf-8", errors="replace").splitlines()
    stw = [e for e in p155._stw_events(lines) if e["addr"] == FLAG10_MODE]
    return {
        "label": label, "phase": r.get("phase"), "error": r.get("error"),
        "b_count": r.get("b_count"),
        "reg_events": _reg_events(lines),
        "stw_events": [{"steps": e["steps"], "pc": hex(e["pc"]),
                        "old": e["old"], "new": e["new"]} for e in stw],
    }


def dynamic_checks(rep, out):
    with ThreadPoolExecutor(max_workers=3) as ex:
        runs = list(ex.map(_run, ["same_%d" % i for i in range(1, 4)]))
    out["runs"] = runs

    rep.check("动态 D1：3 次 60 s 同运行双 PC 采样全部 phase=spi/error=None/b_count≥700，"
              "3/3 命中 0xAF648，且至少 1 次同日志同时命中 0xAF648 与 0xAF7B6",
              all(r["phase"] == "spi" and r["error"] is None
                  and (r["b_count"] or 0) >= 700
                  and any(e["pc"] == AF648 for e in r["reg_events"])
                  for r in runs)
              and sum(1 for r in runs
                      if any(e["pc"] == AF648 for e in r["reg_events"])
                      and any(e["pc"] == AF7B6 for e in r["reg_events"])) >= 1,
              [(r["label"], r["phase"], r["error"], r["b_count"],
                sorted({e["pc"] for e in r["reg_events"]})) for r in runs])

    rep.check("动态 D2：0xAF648 为 set_flg(10,0x4000)（r4=10/r5=0x4000/r12=0xD0），"
              "0xAF7B6 为 set_flg(10,0x0400)（r4=10/r5=0x400/r12=0xD0）",
              all(any(e["pc"] == AF648 and e["regs"][4] == 10 and e["regs"][5] == 0x4000
                      and e["regs"][12] == 0xFFFFFFD0 for e in r["reg_events"])
                  for r in runs)
              and all(e["regs"][4] == 10 and e["regs"][5] == 0x400
                      and e["regs"][12] == 0xFFFFFFD0
                      for r in runs for e in r["reg_events"] if e["pc"] == AF7B6)
              and sum(1 for r in runs for e in r["reg_events"] if e["pc"] == AF7B6) >= 1,
              [[e for e in r["reg_events"] if e["pc"] in (AF648, AF7B6)][:6] for r in runs])

    detail = []
    ok_or = True
    for r in runs:
        # 内核 OR 置位写：0xFED42；0xFEDD6 为 clr_flg 保留掩码清 0x4000
        set4000 = [e for e in r["stw_events"]
                   if e["pc"] == "0xfed42" and e["old"] == 0 and e["new"] == 0x4000]
        clr4000 = [e for e in r["stw_events"]
                   if e["pc"] == "0xfedd6" and e["old"] == 0x4000 and e["new"] == 0]
        # 反事实 AND 口径：需 0x4000 与 0x0400 同时置位；实测三运行从未同时为 1
        both = [e for e in r["stw_events"] if (e["new"] & 0x4400) == 0x4400]
        ok_run = (len(set4000) == 1 and len(clr4000) == 1
                  and set4000[0]["steps"] < clr4000[0]["steps"]
                  and not both)
        ok_or = ok_or and ok_run
        detail.append({"set4000": set4000, "clr4000": clr4000,
                       "duration_steps": (clr4000[0]["steps"] - set4000[0]["steps"])
                       if set4000 and clr4000 else None,
                       "both_bits_stw": len(both)})
    rep.check("动态 D3：3/3 运行 flag10 模式字 0x45CD0 见 0xFED42 0x0→0x4000 "
              "（OR 等待满足）后被 0xFEDD6 0x4000→0x0 清除，且窗口内从无 "
              "0x4000+0x0400 同时置位（证 AND 口径与实测不符）",
              ok_or, detail)

    ok_d4 = True
    for r, d in zip(runs, detail):
        clr = d["clr4000"][0]["steps"] if d["clr4000"] else None
        for e in r["reg_events"]:
            if e["pc"] == AF7B6:
                ok_d4 = ok_d4 and clr is not None and e["steps"] > clr
    rep.check("动态 D4（OR 双窗时序）：0xAF7B6 的 0x0400 置位发生在 0x4000 清除之后，"
              "构成与 0xAF648 互斥的第二 OR 满足窗（非与 0x4000 共存的 AND 条件）",
              ok_d4 and sum(1 for r in runs for e in r["reg_events"] if e["pc"] == AF7B6) >= 1,
              {"af7b6_steps": [[e["steps"] for e in r["reg_events"] if e["pc"] == AF7B6]
                               for r in runs],
               "clr4000_steps": [d["clr4000"][0]["steps"] if d["clr4000"] else None
                                 for d in detail]})

    rep.check("汇总：静态 4 + 动态 4 全通过",
              all(c["ok"] for c in rep.checks), "存在未通过项")


def main():
    rep = Reporter()
    out = {"round": 183, "checks": rep.checks}
    print("== 静态 OR 等待语义 / 全镜像解码 / 纯函数重放 ==", flush=True)
    static_checks(rep)
    print("== 动态双 PC 采样 + flag10 模式字 stw（60 s × 3，并发 3）==", flush=True)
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
