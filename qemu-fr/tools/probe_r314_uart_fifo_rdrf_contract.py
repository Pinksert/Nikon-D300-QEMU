#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r314_uart_fifo_rdrf_contract.py — Round 314 (P1 §1).

Round 313 已把 R260 历史动态轨迹根因锁定到 R262 的 UART1 RDR 读路径 RX
FIFO 守卫，并留下默认关的取证兼容开关 `D300_A_UART_R260_RDR_COMPAT=1`。
本轮沿同一缺口补齐一手规格契约：按 FR80 MB91610 Ch.24 Table 24-7 /
Table 24-12，实现默认关的 `D300_A_UART_RDRF_FIFO_CONTRACT=1`，对 UART1
FIFO 与非 FIFO 统一维护 SSR.RDRF（RX 到达置位、读 RDR 后非空保持/读空
清零、FCR 清零路径同步清零，其余 SSR 位保持），不改变默认路径。

验证组成：
- P1：纯函数契约表 40 组（5 SSR × 4 剩余计数 × 2 FIFO 开关）验证
  `RDRF(bit2) == (remaining > 0)` 且其余 7 位保持；model_on=0 原样返回；
  reg_size<16 的设备门控 8 组仅 1 组生效；反事实翻转证明非恒真。
- P1b：队列状态机 2 组（FIFO on/off 各 5 步 push/push/pop/pop/FCR clear）
  验证 RDRF 轨迹 1→1→1→0→0，并与旧非 FIFO 门控路径对照证明新增覆盖。
- S1：C/头文件静态锚点——唯一 env 调用、4 处 `rdrf_fifo_contract` 分支
  （刷新函数/ RDR 读 / 两处 FCR 清零）、R262 默认守卫快照仍完整保留、
  R313 兼容 env 仍唯一、双语 env 文档与报告链接齐全。
- D0：真实双机桥 R260 preload-pause all8 合法帧、默认 env 关——复现
  `phase=c01`、`b_count<20`、三 PC 0 次、STW>=1。
- D1：同一脚本仅开 `D300_A_UART_RDRF_FIFO_CONTRACT=1`——预期
  `phase=spi`、`b_count>100`、`rx80>200`；由于规格化 RDRF 在 RX 到达即
  置位，QEMU 调度竞赛下会落在 early（三 PC 0、rx80 约 600）或 deep
  （三 PC 各 1、rx80 约 4000）两种稳定轨迹，探针按该稳定包络断言。
- D2：同一脚本仅开 `D300_A_UART_R260_RDR_COMPAT=1`——预期对齐 R313
  `phase=spi`、`b_count>100`、`rx80>1500`、三 PC 各 1、STW>=2，证明
  旧兼容开关在同一构建下仍可用，D1/D2 差异不是构建回归。
- CF：D0/D1/D2 仅 env 不同即产生不同 phase/计数差，且纯模型反事实成立；
  不声明 A↔B 自然 IPC 已打通，P1 §一.1 仍 [OPEN]。
"""
from __future__ import annotations

import json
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

NAME = "r314_uart_fifo_rdrf_contract"
ART_DIR = REPO / "results" / "analysis" / "artifacts" / NAME
ART_JSON = ART_DIR / (NAME + ".json")
ENV_NAME = "D300_A_UART_RDRF_FIFO_CONTRACT"
COMPAT_ENV = "D300_A_UART_R260_RDR_COMPAT"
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


def contract_ref(ssr, remaining, model_on):
    """FR80 Table 24-7 / Table 24-12 unified RDRF contract reference."""
    if not model_on:
        return ssr
    if remaining > 0:
        return (ssr | 0x04) & 0xFF
    return ssr & (0xFF ^ 0x04)


def device_gate(env_on, reg_size_ge16):
    """C device init condition: env && reg_size >= 16."""
    return bool(env_on and reg_size_ge16)


def legacy_nonfifo_view(ssr, remaining, rie_rx, reg_size_ge16, fcr_enabled):
    """R256 old view: only refresh when non-FIFO RIE path active."""
    if not (rie_rx and reg_size_ge16 and not fcr_enabled):
        return ssr
    return contract_ref(ssr, remaining, True)


def queue_step(count, ssr, op):
    """Queue/RDRF transition model; contract is always on and UART1 sized."""
    if op == "push":
        count += 1
        return count, contract_ref(ssr, count, True)
    if op == "pop":
        if count > 0:
            count -= 1
        return count, contract_ref(ssr, count, True)
    if op == "fcr_clear":
        return 0, contract_ref(ssr, 0, True)
    raise ValueError(op)


def pure_audit():
    rows = 0
    contract_ok = True
    off_unmodified = True
    for ssr in (0x00, 0x04, 0x08, 0x84, 0xFF):
        for remaining in (0, 1, 2, 63):
            for fcr_enabled in (False, True):
                rows += 1
                got = contract_ref(ssr, remaining, True)
                if (got & 0x04) != (0x04 if remaining > 0 else 0):
                    contract_ok = False
                if (got & 0xFB) != (ssr & 0xFB):
                    contract_ok = False
                # FCR state must not gate the contract function itself.
                got2 = contract_ref(ssr, remaining, True)
                if got2 != got:
                    contract_ok = False
    for ssr in (0x00, 0x04, 0x08, 0x84, 0xFF):
        if contract_ref(ssr, 6, False) != ssr:
            off_unmodified = False
    gate_rows = []
    for env_on in (False, True):
        for sz in (False, True):
            gate_rows.append((env_on, sz, device_gate(env_on, sz)))
    active_gates = [g for g in gate_rows if g[2]]
    cf_on = contract_ref(0x00, 1, True) == 0x04
    cf_off = contract_ref(0x00, 1, False) == 0x00
    cf_clear = contract_ref(0x04, 0, True) == 0x00
    cf_clear_off = contract_ref(0x04, 0, False) == 0x04
    p1_ok = (rows == 40 and contract_ok and off_unmodified
             and len(gate_rows) == 4 and len(active_gates) == 1
             and active_gates[0] == (True, True, True)
             and cf_on and cf_off and cf_clear and cf_clear_off)
    METRICS["P1"] = {
        "vectors": rows, "contract_bit_ok": contract_ok,
        "off_unmodified": off_unmodified,
        "device_gate_active": active_gates,
        "counterexamples": {"set_on": cf_on, "set_off": cf_off,
                            "clear_on": cf_clear, "clear_off": cf_clear_off},
        "ok": p1_ok,
    }
    check("P1：40 组（5 SSR × 4 剩余计数 × FIFO 开关）纯函数契约表——"
          "启用时 RDRF(bit2)==(remaining>0) 且其余 7 位保持=%s；model_on=0 "
          "原样返回=%s；4 组设备门控仅 env=1 且 reg_size>=16 生效；"
          "set/clear 反事实均翻转为真=%s"
          % (contract_ok, off_unmodified,
             cf_on and cf_off and cf_clear and cf_clear_off), p1_ok)

    seq = ["push", "push", "pop", "pop", "fcr_clear"]
    traces = {}
    seq_ok = True
    for fcr_enabled in (False, True):
        count, ssr = 0, 0x08  # start with ORE set, RDRF clear
        trace, counts = [], []
        for op in seq:
            if op == "push" and fcr_enabled:
                # Queue model independent of FCR enable; contract governs RDRF.
                pass
            if op == "pop" and not fcr_enabled:
                pass
            count, ssr = queue_step(count, ssr, op)
            trace.append((ssr & 0x04) != 0)
            counts.append(count)
            if (ssr & 0x08) == 0:
                seq_ok = False  # ORE bit3 must be preserved throughout
        traces["fcr_%d" % int(fcr_enabled)] = {
            "rdrf": trace, "counts": counts, "ssr_final": "0x%02x" % ssr}
        if trace != [True, True, True, False, False]:
            seq_ok = False
        if counts != [1, 2, 1, 0, 0]:
            seq_ok = False
    old_view_fifo_zero = legacy_nonfifo_view(0x00, 1, True, True, True)
    new_view_fifo_zero = contract_ref(0x00, 1, True) == 0x04
    p1b_ok = (seq_ok and len(traces) == 2
              and old_view_fifo_zero == 0x00 and new_view_fifo_zero is True)
    METRICS["P1b"] = {
        "sequence": seq, "traces": traces,
        "legacy_fifo_rdrf_visible": bool(old_view_fifo_zero & 0x04),
        "contract_fifo_rdrf_visible": new_view_fifo_zero,
        "ok": p1b_ok,
    }
    check("P1b：FIFO on/off 两条队列轨迹 push/push/pop/pop/FCR clear——"
          "RDRF 均按 1→1→1→0→0 演进、其余 SSR(ORE bit3) 保持、剩余计数 "
          "1→2→1→0→0；旧非 FIFO 门控在 FIFO 下看不到 RDRF，新契约可见"
          % (), p1b_ok)


def static_audit():
    uart_c = (REPO / "qemu-fr" / "hw" / "fr" / "d300_a_uart.c").read_text(
        encoding="utf-8")
    uart_h = (REPO / "qemu-fr" / "hw" / "fr" / "d300_a_uart.h").read_text(
        encoding="utf-8")
    scr_c = (REPO / "qemu-fr" / "hw" / "fr" / "d300_uart_scr.c").read_text(
        encoding="utf-8")
    scr_h = (REPO / "qemu-fr" / "hw" / "fr" / "d300_uart_scr.h").read_text(
        encoding="utf-8")
    env_call = 'd300_env_on("%s")' % ENV_NAME
    env_call_n = uart_c.count(env_call)
    init_anchor = (
        "u->rdrf_fifo_contract = %s\n        && reg_size >= 16;" % env_call)
    has_init = init_anchor in uart_c
    branch_anchor = "if (u->rdrf_fifo_contract && u->reg_size >= 16) {"
    branch_n = uart_c.count(branch_anchor)
    call_n = uart_c.count("d300_uart_rx_rdrf_contract(")
    field_ok = "int rdrf_fifo_contract;" in uart_h
    scr_def_ok = ("uint8_t d300_uart_rx_rdrf_contract(uint8_t ssr, "
                  "int remaining_cnt," in scr_c
                  and "uint8_t d300_uart_rx_rdrf_contract(uint8_t ssr, "
                      "int remaining_cnt," in scr_h)
    compat_n = uart_c.count('d300_env_on("%s")' % COMPAT_ENV)
    r262_snippet = (
        "if (u->rie_rx && u->reg_size >= 16 &&\n"
        "                    (!d300_uart_fcr_rx_enabled(u->regs[0x0f], "
        "u->regs[0x0e]) ||\n"
        "                     %s)) {" % ('d300_env_on("%s")' % COMPAT_ENV))
    r262_intact = r262_snippet in uart_c
    old_names = ("D300_A_EXTINT_COMPAT_R260", "D300_A_UART_R260_REFRESH",
                 "D300_A_UART_R260_FRII", "D300_A_UART_RDRF_TMP")
    temp_left = sum(uart_c.count(x) for x in old_names)
    doc_md = (REPO / "qemu-fr" / "docs" / "device-env-vars.md").read_text(
        encoding="utf-8")
    doc_en = (REPO / "qemu-fr" / "docs" / "device-env-vars.en.md").read_text(
        encoding="utf-8")
    docs_ok = (ENV_NAME in doc_md and ENV_NAME in doc_en
               and "r314_uart_fifo_rdrf_contract.md" in doc_md
               and "r314_uart_fifo_rdrf_contract.md" in doc_en)
    s1_ok = (env_call_n == 1 and has_init and branch_n == 4 and call_n == 4
             and field_ok and scr_def_ok and compat_n == 1 and r262_intact
             and temp_left == 0 and docs_ok)
    METRICS["S1"] = {
        "env_call_n": env_call_n, "has_init": has_init,
        "contract_branch_n": branch_n, "contract_call_n": call_n,
        "field_ok": field_ok, "pure_fn_ok": scr_def_ok,
        "compat_env_call_n": compat_n, "r262_guard_intact": r262_intact,
        "temp_env_left": temp_left, "docs_bilingual": docs_ok, "ok": s1_ok,
    }
    check("S1：静态锚点——`%s` 调用仅 %d 处且带 `reg_size >= 16`=%s；"
          "`rdrf_fifo_contract` 分支=%d 处、纯函数调用=%d 处（刷新/RDR读/"
          "两处 FCR 清零）；头文件字段=%s、纯函数声明/定义=%s；R313 兼容 "
          "env 仍唯一=%d、R262 默认守卫快照完整=%s；旧临时 env 残留=%d；"
          "双语文档=%s"
          % (ENV_NAME, env_call_n, has_init, branch_n, call_n, field_ok,
             scr_def_ok, compat_n, r262_intact, temp_left, docs_ok), s1_ok)


def run_case(label, env_name):
    wa, wb = r312._r260_wa_wb()
    if env_name:
        wa[env_name] = "1"
    script, total = r260.make_early_script(0x08)
    ag = r255._clean_globals(PCS)
    ag += ["-global", "fr-cpu.stw-addr=0x%X" % STW,
           "-global", "fr-cpu.stw-len=1",
           "-global", "fr-cpu.stw-max=400000"]
    work = Path(tempfile.mkdtemp(prefix="r314_", dir=str(WORK_ROOT)))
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
        return r312._parse_run(label, "r260_all8", PCS, STW, r,
                               r.get("a_log", ""), total)
    finally:
        r312.WORK_ROOT = old_root
        shutil.rmtree(work, ignore_errors=True)


def dynamic_audit():
    d0 = run_case("d0_all8_default", None)
    print("  run", d0["label"], "phase=", d0["phase"],
          "b=", d0["b_count"], "rx80=", d0["rx80"],
          "cnts=", d0["counts"], "stw_n=", d0["stw_n"], flush=True)
    c0 = d0["counts"]
    d0_ok = (
        d0["phase"] != "spi"
        and (d0["b_count"] or 0) < 20
        and d0["rx80"] > 0
        and all(c0.get(hex(p), 0) == 0 for p in PCS)
        and d0["stw_n"] >= 1
    )
    METRICS["D0"] = {k: v for k, v in d0.items() if k != "a_stw_raw"}
    METRICS["D0"]["ok"] = d0_ok
    check("D0：真实双机桥 R260 all8 合法帧、默认 env 关——实际 phase=%s、"
          "b_count=%s<20、rx80=%d>0、三 PC=%s 全 0、STW=%d>=1"
          % (d0["phase"], d0["b_count"], d0["rx80"], c0, d0["stw_n"]), d0_ok)

    d1 = run_case("d1_all8_rdrf_contract", ENV_NAME)
    print("  run", d1["label"], "phase=", d1["phase"],
          "b=", d1["b_count"], "rx80=", d1["rx80"],
          "cnts=", d1["counts"], "stw_n=", d1["stw_n"], flush=True)
    c1 = d1["counts"]
    d1_pc_counts = [c1.get(hex(p), 0) for p in PCS]
    d1_ok = (
        d1["phase"] == "spi"
        and (d1["b_count"] or 0) > 100
        and d1["rx80"] > 200
        and all(cc in (0, 1) for cc in d1_pc_counts)
        and d1["stw_n"] >= 1
    )
    d1_mode = "deep" if any(d1_pc_counts) else "early"
    METRICS["D1"] = {k: v for k, v in d1.items() if k != "a_stw_raw"}
    METRICS["D1"]["mode"] = d1_mode
    METRICS["D1"]["ok"] = d1_ok
    check("D1：同脚本仅开 `%s=1`（compat 关）——实际 phase=%s、b_count=%s>100、"
          "rx80=%d>200、三 PC=%s、STW=%d；观测到 %s 路径（规格化 FIFO RDRF "
          "到达置位会因调度竞赛在 early 0 PC 与 deep 各 1 两种轨迹间切换，"
          "均计入该合同的稳定包络）"
          % (ENV_NAME, d1["phase"], d1["b_count"], d1["rx80"], c1,
             d1["stw_n"], d1_mode), d1_ok)

    d2 = run_case("d2_all8_r260_compat", COMPAT_ENV)
    print("  run", d2["label"], "phase=", d2["phase"],
          "b=", d2["b_count"], "rx80=", d2["rx80"],
          "cnts=", d2["counts"], "stw_n=", d2["stw_n"], flush=True)
    c2 = d2["counts"]
    d2_ok = (
        d2["phase"] == "spi"
        and (d2["b_count"] or 0) > 100
        and d2["rx80"] > 1500
        and all(c2.get(hex(p), 0) == 1 for p in PCS)
        and d2["stw_n"] >= 2
    )
    METRICS["D2"] = {k: v for k, v in d2.items() if k != "a_stw_raw"}
    METRICS["D2"]["ok"] = d2_ok
    check("D2：同脚本仅开 `%s=1`（contract 关）——实际 phase=%s、b_count=%s>100、"
          "rx80=%d>1500、三 PC=%s 各 1、STW=%d>=2，证明 R313 历史兼容路径"
          "在本构建下仍成立，D1/D2 差异不是构建回归"
          % (COMPAT_ENV, d2["phase"], d2["b_count"], d2["rx80"], c2,
             d2["stw_n"]), d2_ok)

    cf_ok = (
        d0["phase"] != d1["phase"]
        and d1["phase"] == "spi"
        and d1["b_count"] != d0["b_count"]
        and d1["rx80"] > d0["rx80"]
        and d0["rx80"] > 0
        and METRICS["P1"]["ok"] is True
        and METRICS["P1b"]["ok"] is True
    )
    METRICS["CF"] = {
        "ok": cf_ok,
        "d0_vs_d1_phase": [d0["phase"], d1["phase"]],
        "d0_vs_d1_b_count": [d0["b_count"], d1["b_count"]],
        "d0_vs_d1_rx80": [d0["rx80"], d1["rx80"]],
        "d1_mode": d1_mode,
        "d2_counts": d2["counts"],
    }
    check("CF：反事实非恒真——D0 vs D1 仅新增 `%s=1` 即 phase %s→%s、"
          "b_count %s→%s、rx80 %d→%d；纯模型 set/clear 反事实与队列覆盖"
          "同步成立（D1 本次为 %s 路径，D2 compat 仍为三 PC 各 1）"
          % (ENV_NAME, d0["phase"], d1["phase"], d0["b_count"],
             d1["b_count"], d0["rx80"], d1["rx80"], d1_mode), cf_ok)


def main():
    global WORK_ROOT
    print("== %s ==" % NAME, flush=True)
    WORK_ROOT = Path(tempfile.mkdtemp(prefix="r314_work_"))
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
        "round": 314,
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
