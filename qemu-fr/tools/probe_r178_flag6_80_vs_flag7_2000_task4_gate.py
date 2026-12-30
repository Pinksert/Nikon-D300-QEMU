#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 178（P1 §1）：单运行并列量化 `flag6 0x80` 长窗与 `flag7 0x2000` 缺失

承接 R177（`flag6 0x80` 自 ~4.6e9 步起在 60 s 底座内持续为 1）与
R158/R159（Task4 `0x8EB7A wai_flg(7,0x2000,2)` 时间线错位：
vec `0x23` 7 次全部早于 `0x8EC2A` 装槽，安装后无 UART1 RX 事件 →
`flag7 0x2000` 三写者全 0，仅 R159 延迟 UART1 注入可解锁）。

本轮用 RealOS Oracle 一手控制块布局，取 `stw-addr=0x45C90, stw-len=0x28`
**一次覆盖 flag6/7/8 三个模式字**（`0x45C90`/`0x45CA0`/`0x45CB0`），
并在纯底座与 R159 延迟注入两个对照下采样 `0x8EB7A` / `0x8C562`，
定量钉死 Task4 `0x8C562 wai_flg(6,0x80,2)` 不到达的唯一自然门槛：

  - 纯底座：`flag6 0x80` 持续为 1，但 `flag7` 模式字 `0x45CA0` 全窗
    从未出现 bit13=`0x2000` → `0x8EB7A` 命中后 `0x8C562` 0 命中；
  - R159 延迟 UART1 注入对照：`flag7 0x2000` 出现且 `0x8C562` 自然到达。

底座沿用 R173–R177（g4b + `D300_A_D582=1` + `D300_A_DMA208=1` +
`D300_A_DMA208_DELAY_US=20000` + B `D300_CF=1`/`D300_TIMER_TICK=1`），
含 `setflg-on-pc=0x81720` 与 `inject-on-pc=0x0ADEB6` 等默认关诊断，
**不是自然双固件打通**；未改 C/H、未新增环境变量、未写自然 RAM 或伪造 IRQ/flag。

运行：
    python3 -u qemu-fr/tools/probe_r178_flag6_80_vs_flag7_2000_task4_gate.py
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
import probe_r173_task7_flag6_80_stacd_gate as p173  # noqa: E402

FW = REPO / "data" / "A3000111.bin"
OBJECTS = REPO / "results" / "frbox" / "realos-objects.txt"
ART = REPO / "results" / "analysis" / "artifacts" / "r178_flag6_80_vs_flag7_2000_task4_gate"
OUT = ART / "r178_flag6_80_vs_flag7_2000_task4_gate.json"
A_BASE = 0x80000
WATCH_ADDR = 0x45C90
WATCH_LEN = 0x28
FLAG6_PAT = 0x45C90
FLAG7_PAT = 0x45CA0
FLAG8_PAT = 0x45CB0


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


def static_checks(rep):
    obj = OBJECTS.read_text(encoding="utf-8")
    ok_cb = all(x in obj for x in (
        "6     0x045C88   0x00045C88         0x045C88          0x00001000     0x000FE1D4",
        "7     0x045C98   0x00045C98         0x045C98          0x00000000     0x000FE1E4",
        "8     0x045CA8   0x00045CA8         0x045CA8          0x00000000     0x000FE1F4",
    ))
    rep.check("静态 S1：Oracle flag6/7/8 控制块 0x045C88/0x045C98/0x045CA8"
              "（步长 0x10，+0x08 模式字 0x45C90/0x45CA0/0x45CB0）",
              ok_cb, "realos-objects.txt 控制块表不符")

    s = _sites(); ix = _idx(s)
    ok_chain = (p129.svc_of_int(s, ix[0x8EB7A]) == -46
                and p129.ldi_pre(s, ix[0x8EB7A], 8).get(5) == 7
                and p129.ldi_pre(s, ix[0x8EB7A], 8).get(6) == 0x2000
                and p129.svc_of_int(s, ix[0x8C562]) == -46
                and p129.ldi_pre(s, ix[0x8C562], 8).get(5) == 6
                and p129.ldi_pre(s, ix[0x8C562], 8).get(6) == 0x80
                and p129.svc_of_int(s, ix[0x8C600]) == -48
                and s[ix[0x8C528]][1] == "call")
    rep.check("静态 S2：Task4 前置链 0x8C528 call 0x96AA4 → "
              "0x8EB7A wai_flg(7,0x2000,2) → 0x8C562 wai_flg(6,0x80,2) → "
              "0x8C600 set_flg(1,0x8000)（R158/R159）",
              ok_chain, "Task4 前置链解码不符")

    ok_writers = all(p129.svc_of_int(s, ix[pc]) == -48
                     and p129.ldi_pre(s, ix[pc], 8).get(4) == 7
                     and p129.ldi_pre(s, ix[pc], 8).get(5) == 0x2000
                     for pc in (0x8E954, 0x8ECFE, 0x8ED3C))
    rep.check("静态 S3：flag7 0x2000 全镜像三处立即数写者 "
              "0x8E954/0x8ECFE/0x8ED3C（一次性自注销槽回调，R158）",
              ok_writers, "flag7 0x2000 写者解码不符")


def _run(case):
    import probe_r147_flag9_1000_cmd05_g4_81700 as p147
    import probe_r154_d582_vec1d_g6_writer2 as p154
    from d300_ab_bridge import SpiDuplexBridge
    label, pc, late = case
    wb = dict(p147.ZERO_W_B); wb.update(p154.TICK_ENV)
    wa = dict(p147.ZERO_W_A)
    wa["D300_A_D582"] = "1"; wa["D300_A_DMA208"] = "1"
    wa["D300_A_DMA208_DELAY_US"] = "20000"
    ag = p154._a_globals(pc, "g4b") + [
        "-global", "fr-cpu.stw-addr=0x%X" % WATCH_ADDR,
        "-global", "fr-cpu.stw-len=%d" % WATCH_LEN,
        "-global", "fr-cpu.stw-max=4000",
    ]
    for _ in range(2):
        b = SpiDuplexBridge(p154.QEMU, p154.FWA, str(p173.FWB),
                            runtime_b=p173.RUNTIME, reg_pc=pc, a_globals=ag,
                            watch_a=wa, watch_b=wb,
                            a_uart1_late_pairs=(8 if late else 0),
                            a_uart1_late_start_s=40.0, a_uart1_late_period_s=2.0)
        rr = b.run(label=label)
        if rr.get("phase") == "spi" and rr.get("error") is None and Path(rr["a_log"]).is_file():
            break
    lines = Path(rr["a_log"]).read_text(encoding="utf-8", errors="replace").splitlines()
    stw = p173.p170.p155._stw_events(lines)
    hits = p173.p170.p155._reg_hits(lines)
    return {
        "label": label, "pc": hex(pc), "late_uart1": late,
        "phase": rr.get("phase"), "error": rr.get("error"), "b_count": rr.get("b_count"),
        "hits": [{"steps": h["steps"],
                  "regs": {k: h["regs"].get(k) for k in (4, 5, 6, 7, 12)}} for h in hits],
        "stw": [{"steps": e["steps"], "pc": hex(e["pc"]), "addr": hex(e["addr"]),
                 "old": e["old"], "new": e["new"]} for e in stw],
    }


def dynamic_checks(rep, out):
    cases = [
        ("base_eb7a", 0x8EB7A, False),
        ("base_8c562", 0x8C562, False),
        ("late_8c562", 0x8C562, True),
        ("late_eb7a", 0x8EB7A, True),
    ]
    with ThreadPoolExecutor(max_workers=4) as ex:
        results = list(ex.map(_run, cases))
    out["runs"] = results
    by = {r["label"]: r for r in results}

    def _flag_up(r, addr, bit):
        return [e for e in r["stw"] if e["addr"] == addr
                and ((e["old"] ^ e["new"]) & bit) and (e["new"] & bit)]

    def _flag_down(r, addr, bit):
        return [e for e in r["stw"] if e["addr"] == addr
                and ((e["old"] ^ e["new"]) & bit) and not (e["new"] & bit)]

    rep.check("动态 D1：纯底座两次运行中 flag6 模式字 0x45C90 均出现 bit7=0x80 置位"
              "（0x200→0x280）且之后无 bit7 清除（R177 长窗复现）",
              all(len(_flag_up(by[k], "0x45c90", 0x80)) == 1
                  and not _flag_down(by[k], "0x45c90", 0x80)
                  for k in ("base_eb7a", "base_8c562")),
              {k: (_flag_up(by[k], "0x45c90", 0x80), _flag_down(by[k], "0x45c90", 0x80))
               for k in ("base_eb7a", "base_8c562")})

    rep.check("动态 D2：纯底座两次运行中 flag7 模式字 0x45CA0 全窗从未出现 "
              "bit13=0x2000（所有写入 new & 0x2000 == 0）",
              all(all((e["new"] & 0x2000) == 0
                      for e in by[k]["stw"] if e["addr"] == "0x45ca0")
                  for k in ("base_eb7a", "base_8c562")),
              {k: [e for e in by[k]["stw"]
                   if e["addr"] == "0x45ca0" and (e["new"] & 0x2000)]
               for k in ("base_eb7a", "base_8c562")})

    rep.check("动态 D3：纯底座下 0x8EB7A wai_flg(7,0x2000,2) 自然命中 1 次"
              "并永久阻塞，0x8C562 wai_flg(6,0x80,2) 0 命中",
              len(by["base_eb7a"]["hits"]) == 1
              and not by["base_8c562"]["hits"],
              {"eb7a": by["base_eb7a"]["hits"], "8c562": by["base_8c562"]["hits"]})

    rep.check("动态 D4：R159 延迟 UART1 注入对照下 flag7 模式字 0x45CA0 "
              "出现 bit13=0x2000，且 0x8C562 自然命中",
              all(_flag_up(by[k], "0x45ca0", 0x2000)
                  for k in ("late_8c562", "late_eb7a"))
              and bool(by["late_8c562"]["hits"]),
              {k: {"flag7": _flag_up(by[k], "0x45ca0", 0x2000),
                   "hits": len(by[k]["hits"])} for k in ("late_8c562", "late_eb7a")})

    rep.check("动态 D5：全部 %d 运行桥接保持 phase=spi/error=None" % len(results),
              all(r["phase"] == "spi" and r["error"] is None for r in results),
              [r["label"] for r in results if r["phase"] != "spi" or r["error"] is not None])

    rep.check("汇总：静态 3 + 动态 5 全通过",
              all(c["ok"] for c in rep.checks), "存在未通过项")


def main():
    rep = Reporter()
    out = {"round": 178, "checks": rep.checks}
    print("== 静态控制块布局与 Task4 前置链核验 ==", flush=True)
    static_checks(rep)
    print("== 动态核验（60 s × 4，纯底座 vs R159 注入，stw 覆盖 flag6/7/8）==", flush=True)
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
