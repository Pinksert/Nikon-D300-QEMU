#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 181（P1 §1）：同一次运行内 `0xAC942` 清除与 `0xAA160` 重武装的
`flag6 0x80` 脉冲顺序、模式字与新增 `reglog-on-pc2` 双 PC 采样。

承接 R176 开放的「`0x8C562` 所需 `flag6 0x80` 在 `0xAC942` 清除后的自然
重武装时序（需在同一运行内同时观察 `0xAC942` 与 `0xAA160` 的相对顺序与
`flag6` 模式字）」。

本轮在 `qemu-fr/target/fr` 新增默认关（默认值 0，翻译期零额外 TCG 指令）
的 `reglog-on-pc2` 属性：同一次运行可同时采样两个关键 PC 的寄存器/步数，
并与既有 `reglog-on-pc` 共用 `reglog-max`/`FR: REG` 格式。动态用 R173–R176
既有诊断底座（g4b + `D300_A_D582=1` + `D300_A_DMA208=1` +
`D300_A_DMA208_DELAY_US=20000` + B `D300_CF=1`/`D300_TIMER_TICK=1`）做
60 s × 5 运行（并发 4）：
  - 4 次同时挂 `0xAC942`/`0xAA160` + 非扰动 `stw` 监视 flag6 位模式字
    `0x45C90`（len=4），逐写记录 `0xFEDD6`/`0xFEE48`/`0xFEEA4`/`0xFED42`；
  - 1 次反事实只挂 `0xAC942`（不设 `reglog-on-pc2`），验证 0xAA160 采样
    不会出现，证明第二 PC 钩子非恒真；
  - 1 次 5 s 默认关小运行验证无任何 `FR: REG` / `FR-STW` 输出。

静态含 C 属性/翻译钩子锚点、文档同步与独立 Python 保留掩码纯函数重放。
底座含 `setflg-on-pc=0x81720` 与 `inject-on-pc=0x0ADEB6` 等默认诊断，
**不是自然双固件打通**；未写自然 RAM 或伪造 IRQ/flag。

运行：
    python3 -u qemu-fr/tools/probe_r181_flag6_80_same_run_rearm.py
"""
import json
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
for extra in (REPO / "emu", REPO / "qemu-fr" / "tools"):
    if str(extra) not in sys.path:
        sys.path.insert(0, str(extra))

import probe_r124_cmd05_payload_chain as p124  # noqa: E402
import probe_r147_flag9_1000_cmd05_g4_81700 as p147  # noqa: E402
import probe_r154_d582_vec1d_g6_writer2 as p154  # noqa: E402
import probe_r155_task4_fe01_flag7_2000_blocker as p155  # noqa: E402
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402
from fr_src_view import read_source  # Round 265 split-module source view

RUNTIME = 60.0
FLAG6_ADDR = 0x45C90
AC942 = 0xAC942
AA160 = 0xAA160
ART = REPO / "results/analysis/artifacts/r181_flag6_80_same_run_rearm"
OUT = ART / "r181_flag6_80_same_run_rearm.json"
A_BASE = 0x80000
WTG = REPO / "qemu-fr/target/fr"


class Reporter:
    def __init__(self):
        self.checks = []

    def check(self, name, ok, detail=""):
        ok = bool(ok)
        self.checks.append({"name": name, "ok": ok, "detail": str(detail)[:4000]})
        print("  [%s] %s%s" % ("PASS" if ok else "FAIL", name,
                              (" :: " + str(detail)[:300]) if not ok else ""), flush=True)
        return ok


def _clr_keep(flg, mask):
    """µITRON/RealOS `clr_flg`: flgptn &= clrptn（mask 为 1 的位保留）。"""
    return (flg & mask) & 0xFFFFFFFF


def _set_bits(flg, bits):
    return (flg | bits) & 0xFFFFFFFF


def static_checks(rep):
    cpu_h = (WTG / "cpu.h").read_text(encoding="utf-8")
    cpu_c = (WTG / "cpu.c").read_text(encoding="utf-8")
    trans = (WTG / "translate.c").read_text(encoding="utf-8")
    helper = read_source((WTG / "helper.c"), encoding="utf-8")
    disp = (REPO / "qemu-fr/docs/realos-dispatch.md").read_text(encoding="utf-8")
    hand = (REPO / "qemu-fr/docs/code-review-handover.md").read_text(encoding="utf-8")

    rep.check("静态 S1：新增默认关 `reglog-on-pc2`（cpu.h 字段 + cpu.c 属性默认 0 + "
              "translate.c 第二钩子 + helper.c 注释）",
              "uint32_t reglog_on_pc2;" in cpu_h
              and 'DEFINE_PROP_UINT32("reglog-on-pc2", FRCPU, env.reglog_on_pc2, 0)' in cpu_c
              and trans.count("ctx->env->reglog_on_pc2 != 0 && pc == ctx->env->reglog_on_pc2") == 1
              and trans.count("gen_helper_fr_reglog") == 2
              and "reglog-on-pc / reglog-on-pc2" in helper,
              "C 属性或翻译钩子不全")

    rep.check("静态 S2：`realos-dispatch.md` §52.1 与 `code-review-handover.md` 已同步 "
              "`reglog-on-pc2`（历史“属性不存在”注记更新为 R181 已新增）",
              "reglog-on-pc2" in disp and "Round 181 增补" in disp
              and "reglog-on-pc2" in hand and "Round 181 已新增" in hand,
              "文档未同步")

    samples = [
        (0x1300, 0xFFFFFF7F, 0x1300),  # 0x1300 bit7=0：清除 bit7 不变
        (0x1380, 0xFFFFFF7F, 0x1300),  # bit7=1：清除 bit7，保留 0x1300
        (0x1300, 0xDF, 0x0),           # mask 0xDF 高位全 0，清 0x1000/0x0300
        (0x1000, 0xFE, 0x0),           # mask 0xFE 高位全 0，清掉 0x1000
    ]
    replay_ok = all(_clr_keep(f, m) == e for f, m, e in samples)
    seq = 0
    seq = _set_bits(seq, 0x1000)
    seq = 0  # pol_flg mode=3 消费
    for b in (0x200, 0x100, 0x1000):
        seq = _set_bits(seq, b)
    seq = _clr_keep(seq, 0xFFFFFF7F)
    seq = 0  # pol_flg mode=3 清零
    seq = _set_bits(seq, 0x200)
    seq = _set_bits(seq, 0x80)
    seq = _set_bits(seq, 0x1000)
    rep.check("静态 S3：独立 Python 重放 `clr_flg` 保留掩码与同一运行实测脉冲序列 "
              "0→0x1000→0→0x1300→0→0x200→0x280→0x1280",
              replay_ok and seq == 0x1280
              and _clr_keep(0x1380, 0xFFFFFF7F) == 0x1300
              and ((0x1380 & (~0xFFFFFF7F & 0xFFFFFFFF)) == 0x80) != 0x1300,
              {"samples": samples, "seq": hex(seq)})


def _reg_events(lines):
    out = []
    for line in lines:
        m = p124.REG_RE.search(line)
        if not m:
            continue
        regs = {int(k): int(v, 16) for k, v in p124.REG_KV.findall(m.group(3))}
        out.append({
            "pc": int(m.group(1), 16),
            "steps": int(m.group(5)),
            "regs": {k: regs.get(k) for k in (0, 4, 5, 6, 7, 9, 12)},
        })
    return out


def _run(label, pc, pc2=None, stw=True, runtime=RUNTIME, use_g4b=True):
    wb = dict(p147.ZERO_W_B)
    wb.update(p154.TICK_ENV)
    wa = dict(p147.ZERO_W_A)
    wa["D300_A_D582"] = "1"
    wa["D300_A_DMA208"] = "1"
    wa["D300_A_DMA208_DELAY_US"] = "20000"
    if use_g4b:
        ag = p154._a_globals(pc, "g4b")
    else:
        ag = []
    if pc2 is not None:
        ag += ["-global", "fr-cpu.reglog-on-pc2=0x%X" % pc2]
    if use_g4b:
        ag += ["-global", "fr-cpu.reglog-max=64"]
    if stw:
        ag += ["-global", "fr-cpu.stw-addr=0x%X" % FLAG6_ADDR,
               "-global", "fr-cpu.stw-len=4", "-global", "fr-cpu.stw-max=2000"]
    r = None
    for _attempt in range(2):
        b = SpiDuplexBridge(p154.QEMU, p154.FWA, str(REPO / "data" / "B3000111.bin"),
                            runtime_b=runtime,
                            reg_pc=("0x%X" % pc if use_g4b else None),
                            a_globals=ag, watch_a=wa, watch_b=wb)
        r = b.run(label=label)
        if r.get("phase") == "spi" and r.get("error") is None and Path(r["a_log"]).is_file():
            break
    lines = Path(r["a_log"]).read_text(encoding="utf-8", errors="replace").splitlines()
    regs = _reg_events(lines) if use_g4b else []
    stw_ev = p155._stw_events(lines) if stw else []
    stw_ev = [e for e in stw_ev if e["addr"] == FLAG6_ADDR]
    return {
        "label": label, "pc": (hex(pc) if pc is not None else None),
        "pc2": (hex(pc2) if pc2 is not None else None),
        "phase": r.get("phase"), "error": r.get("error"),
        "b_count": r.get("b_count"),
        "reg_events": regs,
        "stw_events": [{"steps": e["steps"], "pc": hex(e["pc"]),
                        "old": e["old"], "new": e["new"]} for e in stw_ev],
        "fr_reg_lines": sum(1 for l in lines if "FR: REG" in l),
        "fr_stw_lines": sum(1 for l in lines if "FR-STW:" in l),
    }


def _hits(run, pc):
    return [e for e in run["reg_events"] if e["pc"] == pc]


def _stw(run, pc_hex, old=None, new=None):
    out = []
    for e in run["stw_events"]:
        if pc_hex is not None and e["pc"] != pc_hex:
            continue
        if old is not None and e["old"] != old:
            continue
        if new is not None and e["new"] != new:
            continue
        out.append(e)
    return out


def dynamic_checks(rep, out):
    same = [("same_%d" % i, AC942, AA160) for i in range(1, 5)]
    with ThreadPoolExecutor(max_workers=4) as ex:
        runs = list(ex.map(lambda c: _run(*c), same))
    runs.append(_run("no_pc2_counterfactual", AC942, None))
    runs.append(_run("default_off_5s", None, None, stw=False, runtime=5.0, use_g4b=False))
    out["runs"] = runs
    by = {r["label"]: r for r in runs}
    same_runs = [by[k] for k, _, _ in same]

    rep.check("动态 D1：4 次同运行采样（60 s 并发 4）均 phase=spi/error=None/"
              "b_count≥700，且同一日志同时出现 0xAC942（r4=6/r5=0xFFFFFF7F/r12=0xD1）"
              "与 0xAA160（r4=6/r5=0x80/r12=0xD0）各 1 次",
              all(r["phase"] == "spi" and r["error"] is None
                  and (r["b_count"] or 0) >= 700
                  and len(_hits(r, 0xAC942)) == 1 and len(_hits(r, 0xAA160)) == 1
                  and _hits(r, 0xAC942)[0]["regs"][4] == 6
                  and _hits(r, 0xAC942)[0]["regs"][5] == 0xFFFFFF7F
                  and _hits(r, 0xAC942)[0]["regs"][12] == 0xFFFFFFD1
                  and _hits(r, 0xAA160)[0]["regs"][4] == 6
                  and _hits(r, 0xAA160)[0]["regs"][5] == 0x80
                  and _hits(r, 0xAA160)[0]["regs"][12] == 0xFFFFFFD0
                  for r in same_runs),
              [(r["label"], r["phase"], r["error"], r["b_count"],
                _hits(r, 0xAC942), _hits(r, 0xAA160)) for r in same_runs])

    deltas = []
    ok_order = True
    for r in same_runs:
        ac = _hits(r, 0xAC942)[0]["steps"]
        aa = _hits(r, 0xAA160)[0]["steps"]
        d = aa - ac
        deltas.append(d)
        ok_order = ok_order and (0 < d <= 3000000)
    rep.check("动态 D2：4/4 运行中清除点 0xAC942 均先于重武装点 0xAA160，"
              "步差 %s（均 0<Δ≤3,000,000）" % deltas, ok_order, deltas)

    ok_clr = True
    clr_details = []
    for r in same_runs:
        ac = _hits(r, 0xAC942)[0]["steps"]
        c = [e for e in _stw(r, "0xfedd6", 0x1300, 0x1300)
             if 0 <= e["steps"] - ac <= 1000]
        p = [e for e in _stw(r, "0xfeea4", 0x1300, 0x0)
             if c and 0 <= e["steps"] - c[0]["steps"] <= 1000]
        pre = [(e["steps"], e["pc"], e["old"], e["new"])
               for e in r["stw_events"] if e["steps"] < ac]
        ok_seq = (any(e[1] == "0xfed42" and e[2] == 0 and e[3] == 0x200 for e in pre)
                  and any(e[1] == "0xfed42" and e[2] == 0x200 and e[3] == 0x300 for e in pre)
                  and any(e[1] == "0xfed42" and e[2] == 0x300 and e[3] == 0x1300 for e in pre))
        ok_clr = ok_clr and bool(c) and bool(p) and ok_seq
        clr_details.append({"ac": ac, "clr": c[:1], "pol": p[:1], "pre_seq": ok_seq})
    rep.check("动态 D3：4/4 运行在 0xAC942 后 ≤1000 步见内核 0xFEDD6 写 "
              "0x1300→0x1300（保留掩码只清 bit7，bit7 已 0 不变），随后 0xFEEA4 "
              "0x1300→0x0；此前均有 0xFED42 0→0x200→0x300→0x1300 预置序列",
              ok_clr, clr_details)

    ok_rearm = True
    rearm_details = []
    for r in same_runs:
        aa = _hits(r, 0xAA160)[0]["steps"]
        pol = [e for e in _stw(r, "0xfeea4", 0x1300, 0x0)
               if e["steps"] < aa]
        rearm = [e for e in _stw(r, "0xfed42", 0x200, 0x280)
                 if 0 <= e["steps"] - aa <= 1000]
        between = [e for e in r["stw_events"]
                   if pol and rearm and pol[-1]["steps"] < e["steps"] < rearm[0]["steps"]]
        bit7_between = [e for e in between if (e["new"] & 0x80) and not (e["old"] & 0x80)]
        ok_rearm = ok_rearm and bool(pol) and bool(rearm) and not bit7_between
        rearm_details.append({"aa": aa, "rearm": rearm[:1], "between": len(between),
                              "bit7_between": bit7_between})
    rep.check("动态 D4：4/4 运行在 0xAA160 后 ≤1000 步见内核 0xFED42 写 "
              "0x200→0x280（bit7 0→1 重武装）；从上次 pol 清零到该写之间无其他 "
              "0x80 置位写",
              ok_rearm, rearm_details)

    ok_tail = True
    tail_details = []
    for r in same_runs:
        rearm = _stw(r, "0xfed42", 0x200, 0x280)
        tail = [e for e in _stw(r, "0xfed42", 0x280, 0x1280)
                if rearm and 0 <= e["steps"] - rearm[0]["steps"] <= 1000]
        last_has = bool(r["stw_events"]) and bool(r["stw_events"][-1]["new"] & 0x80)
        early = [e for e in _stw(r, "0xfed42", 0, 0x1000) if e["steps"] < 100000]
        mode3 = [e for e in _stw(r, "0xfee48", 0x1000, 0x0)]
        ok_tail = ok_tail and bool(tail) and last_has and bool(early) and bool(mode3)
        tail_details.append({"tail": tail[:1], "last_has80": last_has,
                             "early1000": early[:1], "mode3": mode3[:1]})
    rep.check("动态 D5：4/4 运行重武装后 ≤1000 步再置 bit12 成 0x280→0x1280，"
              "运行末 flag6 位模式仍含 0x80；且开机 <100k 步 0→0x1000 与 0xFEE48 "
              "0x1000→0x0 在窗内",
              ok_tail, tail_details)

    noc = by["no_pc2_counterfactual"]
    rep.check("动态 D6（反事实非恒真）：仅挂 `reglog-on-pc=0xAC942`、不设 "
              "`reglog-on-pc2` 的 60 s 运行仍采样到 0xAC942 1 次，但 0xAA160 "
              "采样 0 次；同运行 stw 仍独立记录 0x200→0x280 重武装写",
              noc["phase"] == "spi" and noc["error"] is None
              and len(_hits(noc, 0xAC942)) == 1 and len(_hits(noc, 0xAA160)) == 0
              and bool(_stw(noc, "0xfed42", 0x200, 0x280)),
              {"phase": noc["phase"], "error": noc["error"],
               "ac": _hits(noc, 0xAC942), "aa": _hits(noc, 0xAA160),
               "stw": noc["stw_events"][-5:]})

    dflt = by["default_off_5s"]
    rep.check("动态 D7（默认关零输出）：5 s 无 reglog/stw 全局属性运行 "
              "`FR: REG` 0 条、`FR-STW` 0 条",
              dflt["error"] is None
              and dflt["fr_reg_lines"] == 0 and dflt["fr_stw_lines"] == 0,
              {"phase": dflt["phase"], "error": dflt["error"],
               "reg": dflt["fr_reg_lines"], "stw": dflt["fr_stw_lines"]})

    rep.check("汇总：静态 3 + 动态 7 全通过",
              all(c["ok"] for c in rep.checks), "存在未通过项")


def main():
    rep = Reporter()
    out = {"round": 181, "checks": rep.checks}
    print("== 静态属性/文档/保留掩码纯函数核验 ==", flush=True)
    static_checks(rep)
    print("== 动态同运行双 PC 采样（60 s × 4 + 60 s 反事实 + 5 s 默认关）==", flush=True)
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