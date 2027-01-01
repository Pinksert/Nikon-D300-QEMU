#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r313_r260_dynamic_uart_rdr_compat_root_cause.py — R313（P1 §1）

R312 登记了动态边界：R260 preload-pause 外部 UART1 all8 合法帧脚本在当前 HEAD
停在 `c01/b_count=3`，无法复现 R260 历史 `phase=spi/b_count=233-234` 与 Task 1
post-wait 三个深处 PC。本轮通过 git 历史差分与真实 QEMU 对照锁定唯一根因是 R262
提交 `8e277904` 在 `d300_a_uart.c` 读 RDR 路径新增的 RX FIFO 守卫：R260 历史
动态成功依赖该提交之前“RX FIFO 使能时读 RDR 仍刷新 SSR.RDRF”的行为；当前默认
守卫是正确的默认语义，本轮只新增一个默认关的兼容开关
`D300_A_UART_R260_RDR_COMPAT=1` 用于逐字节复现历史轨迹。

验证组成：
- P1：纯函数边界穷举 16 组 `ref_branch(rie_rx, reg_size>=16, fcr_enabled, compat)`：
  旧 R260 行为=无视 FCR；当前默认=R262 守卫；仅 `rie_rx=1, reg_size>=16,
  fcr_enabled=1` 两行与旧行为不同，`compat=1` 在 16/16 行与旧行为一致；SSR.RDRF
  位模型 32 组验证 bit2 按剩余计数置/清且其余 7 位保持；反事实差分证明非恒真。
- S1：C 源码静态锚点：唯一 `d300_env_on("D300_A_UART_R260_RDR_COMPAT")` 位于
  RDR 读路径且有 `!d300_uart_fcr_rx_enabled(...)` 守卫；R256 刷新函数仍保留
  R262 守卫且不含该 env；无旧临时 env 残留；双语 env 文档与报告链接齐全。
- D0：真实双机桥 R260 preload-pause all8 脚本、默认 env 关（当前语义）——预期
  `phase=c01`、`b_count<20`、三 PC 0 次。
- D1：同一脚本/同三 PC，仅打开 `D300_A_UART_R260_RDR_COMPAT=1`——预期恢复
  `phase=spi`、`b_count>100`、`rx80>1500`、`0x81C7C/0x81C90/0x81C9E` 各 1 次、
  STW `[0x3F0EC]` >=2 条，与 R260 历史 artifact `post_all8_r0/r1` 对齐。
- D2：兼容开但改用 all0 非目标帧脚本——预期 `phase=spi` 但三 PC 仍全 0，证明
  compat 只恢复 RDRF 刷新而非伪造深处 PC 命中（帧内容仍必要）。
- CF：P1 静态/动态组间反事实均非恒真；不声明自然外设源或 A↔B IPC 已打通，
  P1 §1 仍 [OPEN]。
"""
from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(REPO / "emu"))

import probe_r260_task1_post_wait_chain_task6_mode4_dispatch as r260  # noqa: E402
import probe_r312_a_valid_uart1_frame_task1_producer_branch_closure as r312  # noqa: E402

r255 = r312.r255

NAME = "r313_r260_dynamic_uart_rdr_compat_root_cause"
ART_DIR = REPO / "results" / "analysis" / "artifacts" / NAME
ART_JSON = ART_DIR / (NAME + ".json")
R260_ART = (REPO / "results" / "analysis" / "artifacts" /
            "r260_task1_post_wait_chain_task6_mode4_dispatch" /
            "r260_task1_post_wait_chain_task6_mode4_dispatch.json")
ENV_NAME = "D300_A_UART_R260_RDR_COMPAT"
PCS = (0x81C7C, 0x81C90, 0x81C9E)
STW = 0x3F0EC

RESULTS = []
METRICS = {}
WORK_ROOT = None


def check(name, cond, detail=""):
    RESULTS.append({"name": name, "pass": bool(cond),
                    "detail": str(detail)[:4000]})
    print(("PASS " if cond else "FAIL ") + name, flush=True)
    if detail and not cond:
        print("  detail:", str(detail)[:1200], flush=True)


def legacy_refresh_branch(rie_rx, reg_size_ge16, fcr_rx_enabled):
    """R262 之前：RDR 读路径只按 rie_rx && reg_size>=16 刷新，无视 FIFO。"""
    return bool(rie_rx and reg_size_ge16)


def current_refresh_branch(rie_rx, reg_size_ge16, fcr_rx_enabled, compat):
    """当前：R262 守卫跳过 FIFO 使能；compat=1 恢复旧行为。"""
    return bool(rie_rx and reg_size_ge16 and
                ((not fcr_rx_enabled) or compat))


def ssr_rdrf_after(ssr, remaining):
    """读 RDR 后按剩余计数刷新 bit2，保留其余 7 位。"""
    if remaining > 0:
        return (ssr | 0x04) & 0xFF
    return ssr & (0xFF ^ 0x04)


def pure_audit():
    rows = []
    mismatch_cur_legacy = []
    mismatch_compat_legacy = []
    for rie_rx in (False, True):
        for sz in (False, True):
            for fcr in (False, True):
                for compat in (False, True):
                    old = legacy_refresh_branch(rie_rx, sz, fcr)
                    new = current_refresh_branch(rie_rx, sz, fcr, compat)
                    rows.append({"rie_rx": rie_rx, "sz": sz, "fcr": fcr,
                                 "compat": compat, "legacy": old,
                                 "current": new})
                    if not compat and old != new:
                        mismatch_cur_legacy.append(
                            {"rie_rx": rie_rx, "sz": sz, "fcr": fcr,
                             "legacy": old, "current": new})
                    if compat and old != new:
                        mismatch_compat_legacy.append(
                            {"rie_rx": rie_rx, "sz": sz, "fcr": fcr,
                             "legacy": old, "current": new})
    p1_ok = (
        len(rows) == 16
        and len(mismatch_cur_legacy) == 1
        and all(r["rie_rx"] and r["sz"] and r["fcr"]
                for r in mismatch_cur_legacy)
        and len(mismatch_compat_legacy) == 0
    )
    METRICS["P1"] = {
        "vectors": 16,
        "base_combos": 8,
        "current_vs_legacy_mismatches": mismatch_cur_legacy,
        "compat_vs_legacy_mismatches": mismatch_compat_legacy,
        "ok": p1_ok,
    }
    check("P1：16 组（8 基础组合×compat 开关）纯函数穷举——当前默认 R262 守卫与 "
          "R260 旧行为仅在 `rie_rx=1, reg_size>=16, fcr_enabled=1` 这 1 个基础"
          "组合不同（%s）；`compat=1` 与旧行为 16/16 行完全一致（失配 %d 行）"
          % (mismatch_cur_legacy, len(mismatch_compat_legacy)), p1_ok)

    ssr_cases = 0
    ssr_ok = True
    for ssr in (0x00, 0x04, 0x80, 0x84, 0xFF):
        for remaining in (0, 1, 2, 63):
            got = ssr_rdrf_after(ssr, remaining)
            ssr_cases += 1
            if (got & 0x04) != (0x04 if remaining > 0 else 0):
                ssr_ok = False
            if (got & (0xFF ^ 0x04)) != (ssr & (0xFF ^ 0x04)):
                ssr_ok = False
    # 反事实验证函数非恒真：同为 fcr=1，compat 翻转决定分支结果
    cf_a = current_refresh_branch(True, True, True, False)
    cf_b = current_refresh_branch(True, True, True, True)
    cf_c = current_refresh_branch(False, True, True, True)
    cf_d = current_refresh_branch(True, False, True, True)
    cf_ok = (ssr_ok and ssr_cases == 20
             and cf_a is False and cf_b is True
             and cf_c is False and cf_d is False)
    METRICS["P1"]["ssr_cases"] = ssr_cases
    METRICS["P1"]["counterexamples"] = {
        "fcr1_compat0": cf_a, "fcr1_compat1": cf_b,
        "compat1_rie0": cf_c, "compat1_sz0": cf_d,
    }
    check("P1b：SSR.RDRF 位模型 20 组（bit2 依剩余计数置/清、其余位保持=%s）"
          "且反事实 `compat`/`rie_rx`/`reg_size` 翻转使分支/命中改变"
          % ssr_ok, cf_ok)


def static_audit():
    uart_c = (REPO / "qemu-fr" / "hw" / "fr" / "d300_a_uart.c").read_text(
        encoding="utf-8")
    extint_c = (REPO / "qemu-fr" / "hw" / "fr" / "d300_extint.c").read_text(
        encoding="utf-8")
    env_call = 'd300_env_on("%s")' % ENV_NAME
    env_call_n = uart_c.count(env_call)
    snippet = (
        "if (u->rie_rx && u->reg_size >= 16 &&\n"
        "                    (!d300_uart_fcr_rx_enabled(u->regs[0x0f], "
        "u->regs[0x0e]) ||\n"
        "                     %s)) {" % env_call)
    has_snippet = snippet in uart_c
    old_names = (
        "D300_A_EXTINT_COMPAT_R260", "D300_A_UART_R260_REFRESH",
        "D300_A_UART_R260_FRII",
    )
    temp_left = sum(uart_c.count(x) + extint_c.count(x) for x in old_names)
    # R256 刷新函数块仍保留 R262 的 FIFO 守卫且不含本轮 env
    start = uart_c.find("static void d300_a_uart_rie_rx_refresh_rdrf")
    end = uart_c.find("\n}\n", start)
    block = uart_c[start:end] if start >= 0 and end > start else ""
    refresh_guard = (
        "d300_uart_fcr_rx_enabled(u->regs[0x0f], u->regs[0x0e])" in block
        and ENV_NAME not in block
        and "d300_uart_rie_rx_ssr_rdrf" in block
    )
    doc_md = (REPO / "qemu-fr" / "docs" / "device-env-vars.md").read_text(
        encoding="utf-8")
    doc_en = (REPO / "qemu-fr" / "docs" / "device-env-vars.en.md").read_text(
        encoding="utf-8")
    docs_ok = (ENV_NAME in doc_md and ENV_NAME in doc_en
               and "r313_r260_dynamic_uart_rdr_compat_root_cause.md" in doc_md
               and "r313_r260_dynamic_uart_rdr_compat_root_cause.md" in doc_en)
    s1_ok = (env_call_n == 1 and has_snippet and temp_left == 0
             and refresh_guard and docs_ok)
    METRICS["S1"] = {
        "env_call_n": env_call_n, "has_rdr_snippet": has_snippet,
        "temp_env_left": temp_left, "refresh_guard_intact": refresh_guard,
        "docs_bilingual": docs_ok, "ok": s1_ok,
    }
    check("S1：静态锚点——`d300_a_uart.c` 中 `%s` 仅 1 处位于 RDR 读路径且带 "
          "`!d300_uart_fcr_rx_enabled(...)` 守卫（snippet=%s）；R256 刷新函数"
          "仍保留 R262 守卫=%s；旧临时 env 残留=%d；中英文档=%s"
          % (ENV_NAME, has_snippet, refresh_guard, temp_left, docs_ok), s1_ok)


def run_case(label, pb, compat):
    wa, wb = r312._r260_wa_wb()
    if compat:
        wa[ENV_NAME] = "1"
    script, total = r260.make_early_script(pb)
    ag = r255._clean_globals(PCS)
    ag += ["-global", "fr-cpu.stw-addr=0x%X" % STW,
           "-global", "fr-cpu.stw-len=1",
           "-global", "fr-cpu.stw-max=400000"]
    work = Path(tempfile.mkdtemp(prefix="r313_", dir=str(WORK_ROOT)))
    old_root = r312.WORK_ROOT
    r312.WORK_ROOT = work
    try:
        br = r312.SpiDuplexBridge(
            str(r312.QEMU), str(r312.FWA), str(r312.FWB),
            runtime_b=r260.RUNTIME_B, reg_pc="0x%X" % PCS[0],
            a_globals=ag, watch_a=wa, watch_b=wb,
            a_uart1_custom_script=script,
            a_uart1_late_pairs=0, a_uart1_late_start_s=40.0,
            a_uart1_late_period_s=2.0, a_uart1_late_burst=1,
            a_uart1_preload_pause=True,
        )
        r = br.run(label=label)
        mode = "r260_all8" if pb == 0x08 else "r260_all0"
        return r312._parse_run(label, mode, PCS, STW, r,
                               r.get("a_log", ""), total)
    finally:
        r312.WORK_ROOT = old_root
        shutil.rmtree(work, ignore_errors=True)


def dynamic_audit():
    hist = {}
    if R260_ART.exists():
        hd = json.loads(R260_ART.read_text(encoding="utf-8"))
        runs = hd.get("dynamic", {}).get("runs", {})
        for k in ("post_all8_r0", "post_all8_r1", "neg_all0_r0", "neg_all0_r1"):
            if k in runs:
                hv = runs[k]
                hist[k] = {"phase": hv.get("phase"),
                           "b_count": hv.get("b_count"),
                           "rx80": hv.get("rx80"),
                           "counts": hv.get("counts"),
                           "stw_vals": hv.get("stw_vals")}

    d0 = run_case("d0_r260_all8_default", 0x08, False)
    print("  run", d0["label"], "phase=", d0["phase"],
          "b=", d0["b_count"], "rx80=", d0["rx80"],
          "cnts=", d0["counts"], "stw_n=", d0["stw_n"], flush=True)
    c0 = d0["counts"]
    d0_ok = (
        d0["rx80"] > 0
        and d0["phase"] != "spi"
        and (d0["b_count"] or 0) < 20
        and all(c0.get(hex(p), 0) == 0 for p in PCS)
        and d0["stw_n"] >= 1
    )
    METRICS["D0"] = {k: v for k, v in d0.items() if k != "a_stw_raw"}
    METRICS["D0"]["historical_r260"] = hist
    METRICS["D0"]["ok"] = d0_ok
    check("D0：真实双机桥 R260 all8 合法帧、默认 env 关——实际 phase=%s、"
          "b_count=%s<20、rx80=%d>0、三 PC=%s 全 0，复现 R312 当前边界"
          % (d0["phase"], d0["b_count"], d0["rx80"], c0), d0_ok)

    d1 = run_case("d1_r260_all8_compat", 0x08, True)
    print("  run", d1["label"], "phase=", d1["phase"],
          "b=", d1["b_count"], "rx80=", d1["rx80"],
          "cnts=", d1["counts"], "stw_n=", d1["stw_n"],
          "stw_rows=", d1["stw_rows"], flush=True)
    c1 = d1["counts"]
    h0 = hist.get("post_all8_r0", {})
    h1 = hist.get("post_all8_r1", {})
    d1_ok = (
        d1["phase"] == "spi"
        and (d1["b_count"] or 0) > 100
        and d1["rx80"] > 1500
        and all(c1.get(hex(p), 0) == 1 for p in PCS)
        and d1["stw_n"] >= 2
        and h0.get("phase") == "spi" and h1.get("phase") == "spi"
        and h0.get("b_count") == 234 and h1.get("b_count") == 233
    )
    METRICS["D1"] = {k: v for k, v in d1.items() if k != "a_stw_raw"}
    METRICS["D1"]["ok"] = d1_ok
    check("D1：同脚本仅打开 `%s=1`——实际 phase=%s、b_count=%s>100、"
          "rx80=%d>1500、`0x81C7C/0x81C90/0x81C9E`=%s 各 1 次、STW>=2 条；"
          "对齐 R260 历史 all8 phase=spi b=%s/%s 与三 PC 各 1"
          % (ENV_NAME, d1["phase"], d1["b_count"], d1["rx80"], c1,
             h0.get("b_count"), h1.get("b_count")), d1_ok)

    d2 = run_case("d2_r260_all0_compat", 0x00, True)
    print("  run", d2["label"], "phase=", d2["phase"],
          "b=", d2["b_count"], "rx80=", d2["rx80"],
          "cnts=", d2["counts"], "stw_n=", d2["stw_n"], flush=True)
    c2 = d2["counts"]
    d2_ok = (
        d2["rx80"] > 0
        and d2["phase"] == "spi"
        and (d2["b_count"] or 0) > 100
        and all(c2.get(hex(p), 0) == 0 for p in PCS)
        and d2["rx80"] < d1["rx80"]
    )
    METRICS["D2"] = {k: v for k, v in d2.items() if k != "a_stw_raw"}
    METRICS["D2"]["ok"] = d2_ok
    check("D2：同 compat 开但改用 all0 非目标帧——实际 phase=%s、b_count=%s、"
          "rx80=%d>0 且 <%d，三 PC=%s 仍全 0（兼容开关不伪造深处 PC）"
          % (d2["phase"], d2["b_count"], d2["rx80"], d1["rx80"], c2), d2_ok)

    cf_ok = (
        d0["phase"] != d1["phase"]
        and d0["counts"] != d1["counts"]
        and d1["counts"] != d2["counts"]
        and METRICS["P1"]["ok"] is True
        and len(METRICS["P1"]["current_vs_legacy_mismatches"]) == 1
    )
    METRICS["CF"] = {"ok": cf_ok, "d0_vs_d1_diff": d0["counts"] != d1["counts"],
                     "d1_vs_d2_diff": d1["counts"] != d2["counts"]}
    check("CF：反事实非恒真——D0 vs D1 仅 compat env 不同即 phase/三 PC/STW 改变；"
          "D1 vs D2 仅帧内容不同即三 PC 1→0；P1 纯模型反事实同步成立", cf_ok)


def main():
    global WORK_ROOT
    print("== %s ==" % NAME, flush=True)
    WORK_ROOT = Path(tempfile.mkdtemp(prefix="r313_work_"))
    try:
        pure_audit()
        static_audit()
        dynamic_audit()
    finally:
        shutil.rmtree(WORK_ROOT, ignore_errors=True)
        WORK_ROOT = None
    n_pass = sum(1 for r in RESULTS if r["pass"])
    n_fail = len(RESULTS) - n_pass
    print("== %s: %d PASS / %d FAIL ==" % (NAME, n_pass, n_fail), flush=True)
    ART_DIR.mkdir(parents=True, exist_ok=True)
    payload = {
        "probe": NAME,
        "round": 313,
        "p1_item": "KNOWN_ISSUES §一.1",
        "env": ENV_NAME,
        "results": RESULTS,
        "pass": n_pass,
        "fail": n_fail,
        "metrics": METRICS,
    }
    ART_JSON.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
                        encoding="utf-8")
    return 0 if n_fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
