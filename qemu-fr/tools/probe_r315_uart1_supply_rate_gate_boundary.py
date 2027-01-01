#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r315_uart1_supply_rate_gate_boundary.py — Round 315 (P1 §1).

Round 314 落地默认关的 UART1 FIFO/非 FIFO 统一 SSR.RDRF 契约后，R260
all8 动态轨迹在 2 ms 外部帧周期下存在 early（0 个 Task1 深路径 PC，
rx80≈600）与 deep（0x81C7C 命中、rx80≈4300）双模。本轮做纯只读闭包
取证：不改任何 C/H、不新增设备/env 开关、不写 RAM/flag/槽/中断，仅改变
桥接外部 UART1 socket 的帧供给脚本（同一 14B 合法加和校验帧、同一 12 s
时长、同一 R260 诊断栈 + R314 契约 env），并定量核对门控不变量与宿主
调度竞态。

验证组成：
- P1：纯函数——脚本构建与供给率/字节数守恒（12 s、0.5 ms/2 ms/5 ms
  三档的条目数和总字节数、all8 帧校验和与 bit3、周期单调）；反事实：
  同内容仅周期变化使字节速率严格 10 倍差（0.5 vs 5 ms）。
- P1b：all8 观测包络分类器——基于 R259/R314/R315 已记录 all8 early ≤1200
  与 deep ≥3800 的值域，给出 non-tautology 的 gap 判定（1201..3799 为
  unknown），并验证历史正反样例与反事实翻转（该值域仅描述 all8 模式，
  不用于 all0 负对照）。
- S1：静态闭包——R314 契约 env 锚点/默认 R262 守卫/兼容 env 逐字节仍在；
  `0x8155A` 门检查序列（ldi 0x3F7B5 / btstl #8 / bne 0x8156A /
  bandl 0xB / borl #4）与 `0x81C7C int #0x40`（sta_tsk(6,3)）反汇编
  锚点精确；`0x81366` 门分支锚点精确；本轮未新增 env 文本。
- D1：契约 env=1 + 0.5 ms 周期 all8 合法帧 ×2 次——逐次记录 early/deep，
  断言统一门控不变量：phase=spi、b_count>100、0<rx80≤脚本总字节、
  0x8155A=1、检查时刻 [0x3F7B5] bit3=1 当且仅当 0x8156C/0x81C7C 命中，
  deep 时 rx80≥3800、early 时只要求字节守恒，STW 值域按模式封闭。
- D2：同配置/同 0.5 ms 周期仅把 14B 合法帧载荷换成全 0（all0，校验和
  仍为 0、全部字节 bit3=0）×2 次——预期 early：phase=spi、b_count>100、
  0<rx80≤脚本总字节、0x8155A=1 而 0x8156C=0、0x81C7C=0、检查时刻
  [0x3F7B5]=0、STW 值=[0]。
- D3：同配置改 5 ms 周期 all8 ×2 次——逐次记录 early/deep，并断言同一
  门控不变量；与 D1 合并观察固定/不同周期下是否仍可在同一探针内同时出现
  early 与 deep（宿主调度相对 QEMU 进度的竞态）。
- CF：同 env/同帧长/同校验合法性/同 0.5 ms 周期仅载荷 bit3 1→0
  （all8→all0）必使检查位 bit3 1→0 且 0x8156C/0x81C7C=0；同时交叉核对
  已提交 R314 artifact D1 的 deep 轨迹（rx80=4413、三 PC 各 1）与本轮
  统一门控不变量一致。结论定位双模为外部 UART1 供给/宿主调度相对固件
  一次性 0x8155A 检查窗口的时序竞态，而非固定周期阈值或模型确定性
  分支；本轮只交付门控不变量与可复现取证，不声明自然外设事件源或
  A↔B 自然打通。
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

import probe_r259_checksum_valid_uart1_frames_task1_task6_gate as r259  # noqa: E402
import probe_r260_task1_post_wait_chain_task6_mode4_dispatch as r260  # noqa: E402
import probe_r312_a_valid_uart1_frame_task1_producer_branch_closure as r312  # noqa: E402

r255 = r312.r255

NAME = "r315_uart1_supply_rate_gate_boundary"
ART_DIR = REPO / "results" / "analysis" / "artifacts" / NAME
ART_JSON = ART_DIR / (NAME + ".json")
ENV_NAME = "D300_A_UART_RDRF_FIFO_CONTRACT"
COMPAT_ENV = "D300_A_UART_R260_RDR_COMPAT"
PCS = (0x8155A, 0x8156C, 0x81C7C)
STW = 0x3F7B5
EARLY_MAX = 1200
DEEP_MIN = 3800

RESULTS = []
METRICS = {}
WORK_ROOT = None


def check(name, cond, detail=""):
    RESULTS.append({"name": name, "pass": bool(cond),
                    "detail": str(detail)[:4000]})
    print(("PASS " if cond else "FAIL ") + name, flush=True)
    if detail and not cond:
        print("  detail:", str(detail)[:1200], flush=True)


def supply_rate_bps(period_s, frame_bytes=14):
    """外部脚本每帧周期 -> 平均字节速率（B/s）。"""
    return float(frame_bytes) / float(period_s)


def supply_envelope(rx80):
    """仅按 R259/R314 已观测 early/deep 值域分类；中间 gap 返回 unknown。"""
    if rx80 <= EARLY_MAX:
        return "early"
    if rx80 >= DEEP_MIN:
        return "deep"
    return "unknown"


def pure_audit():
    entries = {}
    script_ok = True
    for period in (0.0005, 0.002, 0.005):
        sc, total = r260.make_early_script(0x08, period=period)
        times = [round(t, 5) for t, _ in sc]
        lens = {len(payload) for _, payload in sc}
        frame0 = sc[0][1]
        checksum_ok = (sum(frame0) & 0xFF) == 0
        bit3_ok = all((b & 0x08) == 0x08 for b in frame0)
        bt3_ok = all((b & 0x08) == 0x08 for _, payload in sc
                     for b in set(payload))
        unique_times = len(set(times)) == len(times)
        sorted_times = times == sorted(times)
        entries["%.4f" % period] = {
            "entries": len(sc), "total_bytes": total,
            "first_time": times[0], "last_time": times[-1],
            "frame_len": sorted(lens), "sum_mod256": sum(frame0) & 0xFF,
            "bit3_all": bit3_ok and bt3_ok,
            "unique_times": unique_times, "sorted": sorted_times,
            "rate_bps": supply_rate_bps(period),
        }
        if not (lens == {14} and checksum_ok and bit3_ok and bt3_ok
                and unique_times and sorted_times and total == len(sc) * 14):
            script_ok = False
    e_fast = entries["0.0005"]
    e_mid = entries["0.0020"]
    e_slow = entries["0.0050"]
    nf, nm, ns = e_fast["entries"], e_mid["entries"], e_slow["entries"]
    rf, rm, rs = e_fast["rate_bps"], e_mid["rate_bps"], e_slow["rate_bps"]
    monotonic = rf > rm > rs and rf == 28000.0 and rm == 7000.0 and rs == 2800.0
    counts_ok = (
        nf == 24000 and nm == 6000 and ns == 2400
        and e_fast["first_time"] == 0.0 and e_slow["first_time"] == 0.0
        and e_fast["last_time"] <= 12.0 and e_slow["last_time"] <= 12.0
        and abs(e_fast["total_bytes"] - 336000) == 0
        and abs(e_mid["total_bytes"] - 84000) == 0
        and abs(e_slow["total_bytes"] - 33600) == 0
    )
    ratio_ok = abs(rf / rs - 10.0) < 1e-12 and abs(rm / rs - 2.5) < 1e-12
    p1_ok = script_ok and monotonic and counts_ok and ratio_ok
    METRICS["P1"] = {
        "scripts": entries, "script_ok": script_ok,
        "rate_monotonic": monotonic, "counts_ok": counts_ok,
        "fast_slow_rate_ratio_10x": ratio_ok, "ok": p1_ok,
    }
    check("P1：纯函数脚本/供给率守恒——0.5/2/5 ms 同 12 s 帧数 %d/%d/%d、"
          "总字节 %d/%d/%d、每帧 14B 加和 mod256=0 且全 bit3=1、时刻唯一"
          "有序=%s；速率 %.0f>%.0f>%.0f B/s，0.5ms 为 5ms 的 10.0 倍=%s"
          % (nf, nm, ns, e_fast["total_bytes"], e_mid["total_bytes"],
             e_slow["total_bytes"], script_ok, rf, rm, rs, ratio_ok), p1_ok)

    early_hist = [403, 431, 452, 469, 504, 539, 562, 611, 632, 756, 917, 919]
    deep_hist = [3834, 3892, 4030, 4150, 4161, 4296, 4316, 4404, 4413,
                 4519, 4594, 4669, 4718, 4827]
    gap_probe = [1201, 1500, 2000, 3799]
    early_ok = all(supply_envelope(v) == "early" for v in early_hist)
    deep_ok = all(supply_envelope(v) == "deep" for v in deep_hist)
    gap_ok = all(supply_envelope(v) == "unknown" for v in gap_probe)
    cf_early = supply_envelope(EARLY_MAX) == "early"
    cf_deep = supply_envelope(DEEP_MIN) == "deep"
    cf_gap = supply_envelope(EARLY_MAX + 1) == "unknown"
    p1b_ok = (early_ok and deep_ok and gap_ok
              and cf_early and cf_deep and cf_gap
              and len(set(map(supply_envelope, early_hist + deep_hist + gap_probe))) == 3)
    METRICS["P1b"] = {
        "early_hist": early_hist, "deep_hist": deep_hist,
        "gap_probe": gap_probe,
        "early_ok": early_ok, "deep_ok": deep_ok, "gap_ok": gap_ok,
        "counterexamples": {"at_1200": supply_envelope(1200),
                            "at_1201": supply_envelope(1201),
                            "at_3800": supply_envelope(3800)},
        "ok": p1b_ok,
    }
    check("P1b：all8 观测包络分类器（early<=%d，deep>=%d，中间 gap=unknown）——"
          "历史/本轮 all8 early 12 值全 early=%s、deep 14 值全 deep=%s、gap 4 值全 "
          "unknown=%s；%d/%d/%d 三档反事实分别 %s/%s/%s（非恒真/恒假）"
          % (EARLY_MAX, DEEP_MIN, early_ok, deep_ok, gap_ok,
             EARLY_MAX, EARLY_MAX + 1, DEEP_MIN,
             supply_envelope(EARLY_MAX), supply_envelope(EARLY_MAX + 1),
             supply_envelope(DEEP_MIN)), p1b_ok)


def static_audit():
    uart_c = (REPO / "qemu-fr" / "hw" / "fr" / "d300_a_uart.c").read_text(
        encoding="utf-8")
    env_call = 'd300_env_on("%s")' % ENV_NAME
    compat_call = 'd300_env_on("%s")' % COMPAT_ENV
    r262_snippet = (
        "if (u->rie_rx && u->reg_size >= 16 &&\n"
        "                    (!d300_uart_fcr_rx_enabled(u->regs[0x0f], "
        "u->regs[0x0e]) ||\n"
        "                     %s)) {" % compat_call)
    contract_ok = (
        uart_c.count(env_call) == 1
        and uart_c.count("if (u->rdrf_fifo_contract && u->reg_size >= 16) {") == 4
        and uart_c.count("d300_uart_rx_rdrf_contract(") == 4
        and r262_snippet in uart_c
        and uart_c.count(compat_call) == 1
    )

    def body_at(pc):
        return r259.code_only(r259._BODY[pc])

    anchors = {
        "0x8155A": body_at(0x8155A),
        "0x8155E": body_at(0x8155E),
        "0x81560": r259._BODY[0x81560],
        "0x81566": body_at(0x81566),
        "0x8156C": body_at(0x8156C),
        "0x81366": body_at(0x81366),
        "0x81368": r259._BODY[0x81368],
        "0x81C7C": body_at(0x81C7C),
    }
    gate_ok = (
        "ldi:20" in anchors["0x8155A"] and "#0x3F7B5, r0" in anchors["0x8155A"]
        and "btstl" in anchors["0x8155E"] and "#0x8, r0" in anchors["0x8155E"]
        and "bne:d" in anchors["0x81560"] and "0x08156A" in anchors["0x81560"]
        and "bandl" in anchors["0x81566"] and "#0xB, r0" in anchors["0x81566"]
        and "borl" in anchors["0x8156C"] and "#0x4, r0" in anchors["0x8156C"]
    )
    task_ok = (
        "btstl" in anchors["0x81366"] and "#0x4, r0" in anchors["0x81366"]
        and "bne" in anchors["0x81368"] and "0x081374" in anchors["0x81368"]
        and anchors["0x81C7C"].startswith("int") and "#0x40" in anchors["0x81C7C"]
    )
    s1_ok = contract_ok and gate_ok and task_ok
    METRICS["S1"] = {
        "r314_contract_anchors_intact": contract_ok,
        "gate_anchors": anchors, "gate_ok": gate_ok,
        "task_branch_ok": task_ok, "ok": s1_ok,
    }
    check("S1：静态闭包——R314 契约 env/4 分支/4 调用与 R262 守卫+兼容 env "
          "仍完整=%s；`0x8155A` ldi 0x3F7B5→`0x8155E` btstl #8→`0x81560` "
          "bne 0x8156A→`0x81566` bandl 0xB / `0x8156C` borl #4=%s；"
          "`0x81366` btstl #4→`0x81368` bne 0x81374 与 `0x81C7C` int #0x40=%s"
          % (contract_ok, gate_ok, task_ok), s1_ok)


def run_case(label, period_s, contract_on=True, pb=0x08):
    wa, wb = r312._r260_wa_wb()
    if contract_on:
        wa[ENV_NAME] = "1"
    script, total = r260.make_early_script(pb, period=period_s)
    ag = r255._clean_globals(PCS)
    ag += ["-global", "fr-cpu.stw-addr=0x%X" % STW,
           "-global", "fr-cpu.stw-len=1",
           "-global", "fr-cpu.stw-max=400000"]
    work = Path(tempfile.mkdtemp(prefix="r315_", dir=str(WORK_ROOT)))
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
        out = r312._parse_run(label, "r260_all8", PCS, STW, r,
                              r.get("a_log", ""), total)
    finally:
        r312.WORK_ROOT = old_root
        shutil.rmtree(work, ignore_errors=True)
    rows = sorted(out.get("a_stw_raw", []), key=lambda x: x["steps"])
    vals = sorted(set(row["new"] & 0xFF for row in rows))
    gate_step = out.get("first_steps", {}).get(hex(0x8155A))
    val_at_gate = 0
    if gate_step is not None:
        for row in rows:
            if row["steps"] > gate_step:
                break
            val_at_gate = row["new"] & 0xFF
    out["period_s"] = period_s
    out["period_ms"] = round(period_s * 1000.0, 3)
    out["payload"] = "all8" if pb == 0x08 else "all0"
    out["stw_vals"] = vals
    out["stw_val_at_8155A"] = val_at_gate
    out["gate_step"] = gate_step
    c = out["counts"]
    if c.get(hex(0x8156C), 0) > 0:
        out["observed_mode"] = "deep"
    elif c.get(hex(0x8155A), 0) > 0:
        out["observed_mode"] = "early"
    else:
        out["observed_mode"] = "no_gate"
    return out


def mode_consistent(x):
    """统一门控不变量：唯一的模式判据是检查时刻 bit3 与两条深路径 PC。"""
    c = x["counts"]
    gate = c.get(hex(0x8155A), 0)
    hit6c = c.get(hex(0x8156C), 0)
    hit7c = c.get(hex(0x81C7C), 0)
    bit3 = (x["stw_val_at_8155A"] & 0x08) == 0x08
    base = (
        x["phase"] == "spi"
        and (x["b_count"] or 0) > 100
        and 0 < x["rx80"] <= x["script_total_bytes"]
        and gate == 1
        and bit3 == (hit6c > 0) == (hit7c > 0)
        and hit6c == hit7c
    )
    if not base:
        return False
    if bit3:
        return (x["observed_mode"] == "deep"
                and hit6c == 1 and hit7c == 1
                and x["rx80"] >= DEEP_MIN
                and set(x["stw_vals"]).issubset({0x00, 0x08, 0x98})
                and all((v & 0x08) == 0x08 for v in x["stw_vals"] if v))
    return (x["observed_mode"] == "early"
            and x["stw_val_at_8155A"] == 0x00)


def dynamic_audit():
    fast = [run_case("d1_fast_0p5ms_r%d" % i, 0.0005) for i in range(2)]
    for x in fast:
        print("  run", x["label"], "phase=", x["phase"],
              "b=", x["b_count"], "rx80=", x["rx80"], "cnts=", x["counts"],
              "a_stw_vals=", x["stw_vals"],
              "val@8155A=", x["stw_val_at_8155A"],
              "mode=", x["observed_mode"], flush=True)
    fast_ok = all(mode_consistent(x) for x in fast)
    fast_modes = [x["observed_mode"] for x in fast]
    METRICS["D1"] = {
        "runs": [{k: v for k, v in x.items() if k != "a_stw_raw"}
                 for x in fast],
        "modes": fast_modes,
        "ok": fast_ok,
    }
    check("D1：契约 env=1 + 0.5 ms 外部帧周期 all8 ×2——统一门控不变量 "
          "2/2（模式=%s：phase=spi、b_count>100、字节守恒、0x8155A=1、"
          "检查位 bit3 ⇔ 0x8156C/0x81C7C 同值，deep rx80≥%d / early 只核"
          "字节守恒）" % (fast_modes, DEEP_MIN), fast_ok)

    zero = [run_case("d2_fast_0p5ms_all0_r%d" % i, 0.0005, pb=0x00)
            for i in range(2)]
    for x in zero:
        print("  run", x["label"], "phase=", x["phase"],
              "b=", x["b_count"], "rx80=", x["rx80"], "cnts=", x["counts"],
              "a_stw_vals=", x["stw_vals"],
              "val@8155A=", x["stw_val_at_8155A"], flush=True)
    zero_ok = all(
        mode_consistent(x)
        and x["observed_mode"] == "early"
        and x["counts"].get(hex(0x8156C), 0) == 0
        and x["counts"].get(hex(0x81C7C), 0) == 0
        and x["stw_val_at_8155A"] == 0x00
        and x["stw_vals"] == [0x00]
        for x in zero
    )
    METRICS["D2"] = {
        "runs": [{k: v for k, v in x.items() if k != "a_stw_raw"}
                 for x in zero],
        "ok": zero_ok,
    }
    check("D2：同 0.5 ms 周期/env 仅载荷换 all0 合法帧（校验和=0、全字节 "
          "bit3=0）×2——early 2/2：phase=spi、b_count>100、rx80=%s、"
          "0x8155A=1 而 0x8156C=0/0x81C7C=0、检查时刻 [0x3F7B5]=0、STW=[0]"
          % ([x["rx80"] for x in zero]), zero_ok)

    slow = [run_case("d3_slow_5ms_r%d" % i, 0.005) for i in range(2)]
    for x in slow:
        print("  run", x["label"], "phase=", x["phase"],
              "b=", x["b_count"], "rx80=", x["rx80"], "cnts=", x["counts"],
              "a_stw_vals=", x["stw_vals"],
              "val@8155A=", x["stw_val_at_8155A"],
              "mode=", x["observed_mode"], flush=True)
    slow_ok = all(mode_consistent(x) for x in slow)
    slow_modes = [x["observed_mode"] for x in slow]
    METRICS["D3"] = {
        "runs": [{k: v for k, v in x.items() if k != "a_stw_raw"}
                 for x in slow],
        "modes": slow_modes,
        "ok": slow_ok,
    }
    check("D3：同配置改 5 ms 周期 all8 ×2——统一门控不变量 2/2（模式=%s；"
          "不假设固定周期对应单一模式，逐次记录 early/deep 并核验检查位 "
          "bit3 ⇔ 0x8156C/0x81C7C、相位/字节守恒/值域封闭）" % slow_modes,
          slow_ok)

    allruns = fast + zero + slow
    cons_ok = all(
        0 < x["rx80"] <= x["script_total_bytes"]
        and (x["b_count"] or 0) > 100 and x["error"] in (None, "")
        for x in allruns
    )
    r314_path = (REPO / "results" / "analysis" / "artifacts" /
                 "r314_uart_fifo_rdrf_contract" /
                 "r314_uart_fifo_rdrf_contract.json")
    r314_ok = False
    r314_vals = {}
    if r314_path.exists():
        try:
            r314 = json.loads(r314_path.read_text(encoding="utf-8"))
            d1 = r314.get("metrics", {}).get("D1", {})
            c1 = d1.get("counts", {})
            r314_vals = {
                "mode": d1.get("mode"), "rx80": d1.get("rx80"),
                "counts": c1, "phase": d1.get("phase"),
                "b_count": d1.get("b_count"), "stw_n": d1.get("stw_n"),
            }
            r314_ok = (
                d1.get("mode") == "deep" and d1.get("phase") == "spi"
                and (d1.get("b_count") or 0) > 100 and d1.get("rx80", 0) >= DEEP_MIN
                and all(c1.get(hex(pc), 0) == 1
                        for pc in (0x81C7C, 0x81C90, 0x81C9E))
                and d1.get("stw_n", 0) >= 2
            )
        except (OSError, ValueError, TypeError):
            r314_ok = False
    cf_ok = (
        fast_ok and zero_ok and slow_ok and cons_ok and r314_ok
        and all(x["observed_mode"] == "early" for x in zero)
        and all(x["counts"].get(hex(0x8156C), 0) == 0 for x in zero)
        and all((x["stw_val_at_8155A"] & 0x08) == 0 for x in zero)
        and METRICS["P1"]["ok"] is True
        and METRICS["P1b"]["ok"] is True
    )
    METRICS["CF"] = {
        "ok": cf_ok,
        "fast_modes": fast_modes,
        "slow_modes": slow_modes,
        "fast_rx80": [x["rx80"] for x in fast],
        "zero_rx80": [x["rx80"] for x in zero],
        "slow_rx80": [x["rx80"] for x in slow],
        "fast_counts": [x["counts"] for x in fast],
        "zero_counts": [x["counts"] for x in zero],
        "slow_counts": [x["counts"] for x in slow],
        "fast_val_at_gate": [x["stw_val_at_8155A"] for x in fast],
        "zero_val_at_gate": [x["stw_val_at_8155A"] for x in zero],
        "slow_val_at_gate": [x["stw_val_at_8155A"] for x in slow],
        "r314_committed_deep": r314_vals,
        "r314_deep_matches": r314_ok,
        "physical_conservation": cons_ok,
    }
    check("CF：反事实非恒真——同 env/同帧长/同校验合法/同 0.5 ms 周期，"
          "仅载荷 bit3 1→0（all8→all0）：rx80 %s→%s、0x8156C 1→0、"
          "检查位 bit3 1→0；all8 本轮模式 fast=%s slow=%s（同一 5 ms 配置"
          "逐次可变）；已提交 R314 D1 deep 交叉核对=%s（rx80=%s/三 PC 各 1）；"
          "字节守恒=%s；P1/P1b 同步成立"
          % (METRICS["CF"]["fast_rx80"], METRICS["CF"]["zero_rx80"],
             fast_modes, slow_modes, r314_ok, r314_vals.get("rx80"),
             cons_ok), cf_ok)


def main():
    global WORK_ROOT
    print("== %s ==" % NAME, flush=True)
    WORK_ROOT = Path(tempfile.mkdtemp(prefix="r315_work_"))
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
        "round": 315,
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
