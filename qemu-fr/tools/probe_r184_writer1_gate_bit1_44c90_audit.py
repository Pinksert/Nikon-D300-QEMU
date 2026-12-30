#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 184（P1 §1）：writer1 gate byte `[0x44C90]` bit1 静态/动态闭合审计
（承接 R153/R154/R183）。

R183 已证明 writer1 的 `wai_flg(10,0x4400,2)` 是 OR 等待且自然 `0xAF648`
`set_flg(10,0x4000)` 即可满足，但 writer1 仍未通过前置门。本轮把 writer1 的
完整门链放在同一运行里用新增的 `reglog-on-pc3`（默认 0 关）同时采样
`0xADEDA`（bit7 已过后读 `0x3F3FE`）、`0xADEDE`（`0x3F3FE` bit1 测试）与
`0xADEE8`（通过前两门后执行 flag10 `0x4400` 等待入口），并用非扰动 `stw`
分别监视三个门字节：

  * Run A `0x44C90`：`[0x44C90]` 低半字节 bit1（writer1 最终门 `0xADF36`）；
  * Run B `0x44C92`：bit7（`0xADED0`）与 transient bit6（`0xADEFE`）；
  * Run C `0x3F3FE`：bit1（`0xADEDE`）。

另外做静态解码审计：`0x44C90` 所有直接写入指令（高半字节保留型 `stb`、
低半字节置 1 型 `stb`、`borl/bandl`）均不设置 bit1；`0x44C92` 的 bit7/bit6
及 `0x3F3FE` bit1 有明确自然写者。反事实：纯函数若把 `[0x44C90]` bit1
补成 1，最终门谓词翻真；默认关 5 s 无 reglog/stw；单独 `reglog-on-pc3`
5 s 在 `0x80518` 能输出 `FR: REG`（证明新钩子有效）。

底座沿用 g4b + `D300_A_D582=1` + `D300_A_DMA208=1` +
`D300_A_DMA208_DELAY_US=20000` + B `D300_CF=1`/`D300_TIMER_TICK=1`；
不写自然 RAM、不伪造 IRQ/flag，非自然打通。

运行：
    python3 -u qemu-fr/tools/probe_r184_writer1_gate_bit1_44c90_audit.py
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
ART = REPO / "results" / "analysis" / "artifacts" / "r184_writer1_gate_bit1_44c90_audit"
OUT = ART / "r184_writer1_gate_bit1_44c90_audit.json"
RUNTIME = 60.0
REG_MAX = 1000
PC_B7_PASS = 0xADEDA   # bit7=1 后才执行：ldi 0x3F3FE
PC_B1_TEST = 0xADEDE   # btstl u4=2 @0x3F3FE
PC_WAIT4400 = 0xADEE8  # bit7&bit1 都通过后才执行
PC_FINAL_BIT1 = 0xADF36
PC_PC3_PROBE = 0x80518  # Step ~39k 的早期已知 PC，用于验证 pc3 钩子

# 0x44C90 直接 stb 写者（静态模式）：
PRESERVE_HIGH = {0xAE14C: 0x60, 0xAE4E0: 0x10, 0xAF3F8: 0x70,
                 0xAF44E: 0x20, 0xAF4C6: 0x30, 0xB7F98: 0xD0}
LOW_ONE = {0xAEBF4, 0xAECB0}
ZERO_INIT = 0x80518
# RMW 作用于 [0x44C90] 低字节：borl 只允许 u4 不含 bit1（0x02）；bandl 不会置位。
BASE_RMW = {0xAEE04: ("bandl", 0x7), 0xAEEE4: ("borl", 0x1),
            0xB6638: ("borl", 0x8)}


class Reporter:
    def __init__(self):
        self.checks = []

    def check(self, name, ok, detail=""):
        ok = bool(ok)
        self.checks.append({"name": name, "ok": ok, "detail": str(detail)[:5000]})
        print("  [%s] %s%s" % ("PASS" if ok else "FAIL", name,
                              (" :: " + str(detail)[:300]) if not ok else ""), flush=True)
        return ok


def _load():
    sites = p129.load_sites(FW.read_bytes(), 0x80000)
    idx = {p: (m, v, sz) for p, m, v, sz in sites}
    return sites, idx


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


def _state_at(events, step, init):
    """events 按 steps 升序；返回 <= step 的最后一次写入后的字节值。"""
    lo, hi = 0, len(events)
    while lo < hi:
        mid = (lo + hi) // 2
        if events[mid]["steps"] <= step:
            lo = mid + 1
        else:
            hi = mid
    return events[lo - 1]["new"] if lo > 0 else init


def _init_val(events):
    return events[0]["old"] if events else 0


def _window_has(idx, keys, pc, mnem, i, lookback=10):
    pos = bisect.bisect_left(keys, pc)
    for q in keys[max(0, pos - lookback):pos + 1]:
        m, v, _ = idx[q]
        if q == pc:
            continue
        if m == mnem and any(v.get(k) == i for k in ("i8", "i20", "i32")):
            return True
    return False


def _addr_ops(idx, keys, target, horizon=10):
    """收集对立即数 target 的直接 RMW/置位操作（遇无条件跳转/调用/返回即截断）。"""
    sets, clrs = [], []
    for pos, pc in enumerate(keys):
        m, v, _ = idx[pc]
        if m != "ldi:20" or v.get("i20") != target:
            continue
        for q in keys[pos + 1:pos + 1 + horizon]:
            mm, vv, _ = idx[q]
            if mm in ("ret", "ret:d", "jmp", "bra", "call", "call:d"):
                break
            if mm == "borl" and vv.get("u4") == 2:
                sets.append(q)
            if mm == "bandl" and vv.get("u4") == 0xD:
                clrs.append(q)
    return sets, clrs


def _sim_preserve(old, hi):
    return (old & 0x0F) | hi


def _sim_low_one(old):
    return (old & 0xF0) | 0x01


def _sim_borl(old, u4):
    return old | (u4 & 0x0F)


def _sim_bandl(old, u4):
    return old & (0xF0 | (u4 & 0x0F))


def _final_gate(byte0):
    return (byte0 & 0x02) != 0


def static_checks(rep):
    sites, idx = _load()
    keys = sorted(idx)
    try:
        pc_b7_set = next(p for p in (0xAF4CC,) if idx[p][0] == "borh")
        pc_b6_set = 0xAE150
        pc_b1_set_1 = 0xAF376
        pc_b1_set_2 = 0xAF76A
        pc_b1_clr = 0xAF432
        pc_b7_clr = 0xAF6F0
        ok_gate = (idx[0xADED0][0] == "btsth" and idx[0xADED0][1].get("u4") == 8
                   and idx[0xADEDA][0] == "ldi:20" and idx[0xADEDA][1].get("i20") == 0x3F3FE
                   and idx[0xADEDE][0] == "btstl" and idx[0xADEDE][1].get("u4") == 2
                   and idx[0xADEE8][0] == "mov"
                   and any(idx[q][0] == "ldi:20" and idx[q][1].get("i20") == 0x4400
                           for q in keys[keys.index(0xADEE8):keys.index(0xADEE8) + 7])
                   and idx[0xADEFE][0] == "btsth" and idx[0xADEFE][1].get("u4") == 4
                   and idx[0xADF36][0] == "btstl" and idx[0xADF36][1].get("u4") == 2
                   and idx[0xADF80][0] == "btstl" and idx[0xADF80][1].get("u4") == 2)
    except (KeyError, StopIteration):
        ok_gate = False
    rep.check("静态 S1：writer1 门链解码确认：0xADED0 btsth bit7 @44C92 → "
              "0xADEDA ldi 3F3FE → 0xADEDE btstl bit1 → 0xADEE8/0xADEF6 wai flag10 0x4400 → "
              "0xADEFE bit6 @44C92 → 0xADF36 bit1 @44C90 → 0xADF80 bit1 @3F0EA",
              ok_gate, "解码锚点缺失")

    ok_pres = True
    detail = {}
    for pc, hi in PRESERVE_HIGH.items():
        m = idx[pc][0]
        pat = (m == "stb"
               and _window_has(idx, keys, pc, "ldi:8", hi, 12)
               and any(idx[q][0] == "ldi:32"
                       and (idx[q][1].get("i32", 0) & 0xFFFFFFFF) == 0xFFFFFF0F
                       for q in keys[max(0, keys.index(pc) - 12):keys.index(pc)]))
        ok_pres = ok_pres and pat
        detail[hex(pc)] = pat
    rep.check("静态 S2：0x44C90 高半字节保留型 stb 写者 6 处"
              "（AE14C/AE4E0/AF3F8/AF44E/AF4C6/B7F98）均为 `(old & 0x0F)|high`，"
              "低半字节含 bit1 原样保留", ok_pres, detail)

    ok_low1 = True
    for pc in sorted(LOW_ONE):
        win = keys[max(0, keys.index(pc) - 12):keys.index(pc)]
        pat = (idx[pc][0] == "stb"
               and any(idx[q][0] == "ldi:8" and idx[q][1].get("i8") == 0xF0 for q in win)
               and any(idx[q][0] == "ldi:8" and idx[q][1].get("i8") == 0x01 for q in win)
               and any(idx[q][0] == "and" for q in win)
               and any(idx[q][0] == "or" for q in win))
        ok_low1 = ok_low1 and pat
    rep.check("静态 S3：0x44C90 低半字节置 1 型 stb 写者 0xAEBF4/0xAECB0 均为 "
              "`(old & 0xF0)|0x01`（bit1 强制 0）；零初始化 0x80518 也清 bit1",
              ok_low1 and idx[ZERO_INIT][0] in ("st", "stb", "sth"), "写者模式缺失")

    ok_rmw = True
    d_rmw = {}
    for pc, (m, u4) in BASE_RMW.items():
        got = idx[pc][0] == m and idx[pc][1].get("u4") == u4
        if m == "borl":
            got = got and ((u4 & 0x02) == 0)
        got = got and _window_has(idx, keys, pc, "ldi:20", 0x44C90, 12)
        ok_rmw = ok_rmw and got
        d_rmw[hex(pc)] = [m, hex(u4), got]
    # R183/R153 已知 0xAF43E borl u4=2 的目标是 0x44C90+2=0x44C92，不是 byte0
    off2 = (idx[0xAF43E][0] == "borl" and idx[0xAF43E][1].get("u4") == 2
            and idx[0xAF43C][0] == "add" and idx[0xAF43C][1].get("u4") == 2)
    rep.check("静态 S4：0x44C90 低字节 RMW 仅 bandl 7 / borl 1 / borl 8，"
              "无含 bit1 掩码的 borl；0xAF43E borl 2 是 +2 偏移到 0x44C92",
              ok_rmw and off2, d_rmw)

    ok_92 = (idx[pc_b7_set][0] == "borh" and idx[pc_b7_set][1].get("u4") == 8
             and idx[pc_b7_clr][0] == "bandh" and idx[pc_b7_clr][1].get("u4") == 7
             and idx[pc_b6_set][0] == "borh" and idx[pc_b6_set][1].get("u4") == 4
             and _window_has(idx, keys, pc_b7_set, "ldi:20", 0x44C90, 24)
             and _window_has(idx, keys, pc_b7_clr, "ldi:20", 0x44C90, 24)
             and _window_has(idx, keys, pc_b6_set, "ldi:20", 0x44C90, 24))
    rep.check("静态 S5：0x44C92 自然写者：AF4CC borh 8 置 bit7、AF6F0 bandh 7 清 bit7、"
              "AE150 borh 4 置 bit6（均以 0x44C90+2 为基址）",
              ok_92, {"b7_set": hex(pc_b7_set), "b7_clr": hex(pc_b7_clr),
                      "b6_set": hex(pc_b6_set)})

    b1_sets, b1_clrs = _addr_ops(idx, keys, 0x3F3FE)
    rep.check("静态 S6：0x3F3FE bit1 自然置位点为 AF376 与 AF76A（borl 2），"
              "清除点含 AF2F2/AF432（bandl D）；静态自然源存在，非恒为 0",
              b1_sets == [0xAF376, 0xAF76A] and 0xAF432 in b1_clrs and 0xAF2F2 in b1_clrs,
              {"sets": [hex(x) for x in b1_sets], "clrs": [hex(x) for x in b1_clrs]})

    # 纯函数反事实：从 0 出发任意组合高半字节保留 / low=1 / bit0/bit2/bit3 RMW 都不置 bit1
    vals = [0]
    for old in list(vals):
        for hi in PRESERVE_HIGH.values():
            vals.append(_sim_preserve(old, hi))
        vals.append(_sim_low_one(old))
        vals.append(_sim_borl(old, 0x1))
        vals.append(_sim_borl(old, 0x8))
        vals.append(_sim_bandl(old, 0x7))
        vals.append(_sim_bandl(old, 0xB))
    cf_true = _final_gate(_sim_borl(0, 0x2))
    rep.check("静态 S7（纯函数/反事实）：上述写者闭包从 0 出发所有结果 bit1 恒 0，"
              "而反事实 borl 0x2 可使最终门谓词翻真（非恒真）",
              len(vals) > 10 and all((v & 0x02) == 0 for v in vals)
              and not _final_gate(0x20) and cf_true,
              {"distinct": sorted(set(vals)), "cf_true": cf_true})


def _run(label, stw_addr, reg_max=REG_MAX):
    wb = dict(p147.ZERO_W_B)
    wb.update(p154.TICK_ENV)
    wa = dict(p147.ZERO_W_A)
    wa["D300_A_D582"] = "1"
    wa["D300_A_DMA208"] = "1"
    wa["D300_A_DMA208_DELAY_US"] = "20000"
    ag = p154._a_globals(PC_B7_PASS, "g4b")
    ag = ["fr-cpu.reglog-max=%d" % reg_max if x == "fr-cpu.reglog-max=16" else x for x in ag]
    ag += [
        "-global", "fr-cpu.reglog-on-pc2=0x%X" % PC_B1_TEST,
        "-global", "fr-cpu.reglog-on-pc3=0x%X" % PC_WAIT4400,
        "-global", "fr-cpu.stw-addr=0x%X" % stw_addr,
        "-global", "fr-cpu.stw-len=1", "-global", "fr-cpu.stw-max=20000",
    ]
    r = None
    for _attempt in range(2):
        b = SpiDuplexBridge(p154.QEMU, p154.FWA, str(REPO / "data" / "B3000111.bin"),
                            runtime_b=RUNTIME, reg_pc="0x%X" % PC_B7_PASS,
                            a_globals=ag, watch_a=wa, watch_b=wb)
        r = b.run(label=label)
        if r.get("phase") == "spi" and r.get("error") is None and Path(r["a_log"]).is_file():
            break
    lines = Path(r["a_log"]).read_text(encoding="utf-8", errors="replace").splitlines()
    stw = [e for e in p155._stw_events(lines) if e["addr"] == stw_addr]
    stw.sort(key=lambda e: e["steps"])
    regs = [e for e in _reg_events(lines) if e["pc"] in (PC_B7_PASS, PC_B1_TEST, PC_WAIT4400)]
    regs.sort(key=lambda e: e["steps"])
    return {"label": label, "phase": r.get("phase"), "error": r.get("error"),
            "b_count": r.get("b_count"), "regs": regs, "stw": stw,
            "addr": stw_addr, "a_log": r.get("a_log")}


def _short_run(label, ag_extra, need_pc=None):
    wb = dict(p147.ZERO_W_B)
    wb.update(p154.TICK_ENV)
    wa = dict(p147.ZERO_W_A)
    wa["D300_A_D582"] = "1"
    wa["D300_A_DMA208"] = "1"
    wa["D300_A_DMA208_DELAY_US"] = "20000"
    raw = p154._a_globals(PC_B7_PASS, "g4b")
    # 短跑只验证默认关/单独 pc3：成对移除默认 reglog-on-pc 与 reglog-max
    pairs = list(zip(raw[0::2], raw[1::2]))
    ag = [x for pair in pairs
          if not (pair[1].startswith("fr-cpu.reglog-on-pc=")
                  or pair[1].startswith("fr-cpu.reglog-max="))
          for x in pair]
    ag += ag_extra
    r = None
    for _attempt in range(2):
        b = SpiDuplexBridge(p154.QEMU, p154.FWA, str(REPO / "data" / "B3000111.bin"),
                            runtime_b=5.0, reg_pc="0x%X" % PC_B7_PASS,
                            a_globals=ag, watch_a=wa, watch_b=wb)
        r = b.run(label=label)
        if r.get("phase") == "spi" and r.get("error") is None and Path(r["a_log"]).is_file():
            break
    lines = Path(r["a_log"]).read_text(encoding="utf-8", errors="replace").splitlines()
    reg_lines = [ln for ln in lines if "FR: REG" in ln]
    stw_lines = [ln for ln in lines if "FR-STW" in ln]
    hit_pc = any(need_pc is not None and ("pc=0x%08x" % need_pc) in ln
                 or need_pc is not None and ("pc=0x%X" % need_pc).lower() in ln.lower()
                 for ln in reg_lines)
    return {"label": label, "phase": r.get("phase"), "error": r.get("error"),
            "b_count": r.get("b_count"), "reg_n": len(reg_lines),
            "stw_n": len(stw_lines), "hit_pc": hit_pc,
            "sample": reg_lines[:2]}


def _sum_reg(r):
    by = {}
    for e in r["regs"]:
        by.setdefault(hex(e["pc"]), []).append(e["steps"])
    return {k: {"n": len(v), "first": v[0], "last": v[-1]} for k, v in by.items()}


def _sum_stw(r):
    pcs = {}
    vals = []
    for e in r["stw"]:
        pcs[hex(e["pc"])] = pcs.get(hex(e["pc"]), 0) + 1
        if e["new"] not in vals:
            vals.append(e["new"])
    return {"addr": hex(r["addr"]), "n": len(r["stw"]),
            "pc_counts": pcs, "distinct_new": vals[:64],
            "first": r["stw"][:3], "last": r["stw"][-3:]}


def dynamic_checks(rep, out):
    configs = [("run_a_44c90", 0x44C90), ("run_b_44c92", 0x44C92),
               ("run_c_3f3fe", 0x3F3FE)]
    with ThreadPoolExecutor(max_workers=3) as ex:
        runs = list(ex.map(lambda c: _run(c[0], c[1]), configs))
    out["runs"] = []
    for r in runs:
        out["runs"].append({"label": r["label"], "phase": r["phase"], "error": r["error"],
                            "b_count": r["b_count"], "reg": _sum_reg(r),
                            "stw": _sum_stw(r)})
    ra, rb, rc = runs

    rep.check("动态 D1：3 次 60 s 运行全部 phase=spi/error=None/b_count≥700；"
              "每条运行均命中 0xADEDA 与 0xADEDE（bit7 已过、到达 bit1 测试），"
              "且 0xADEE8 命中 0（无任何一次通过 0x3F3FE bit1 门）",
              all(r["phase"] == "spi" and r["error"] is None and (r["b_count"] or 0) >= 700
                  for r in runs)
              and all(any(e["pc"] == PC_B7_PASS for e in r["regs"])
                      and any(e["pc"] == PC_B1_TEST for e in r["regs"]) for r in runs)
              and all(not any(e["pc"] == PC_WAIT4400 for e in r["regs"]) for r in runs),
              [{"label": r["label"], "phase": r["phase"], "error": r["error"],
                "b_count": r["b_count"], "regs": _sum_reg(r)} for r in runs])

    # Run A: [0x44C90] bit1 never set across every byte write, and at checkpoints
    ev_a = ra["stw"]
    init_a = _init_val(ev_a)
    ok_a = (len(ev_a) >= 10 and (init_a & 0x02) == 0
            and all((e["old"] & 0x02) == 0 and (e["new"] & 0x02) == 0 for e in ev_a))
    ck_a = []
    for e in ra["regs"]:
        if e["pc"] in (PC_B7_PASS, PC_B1_TEST, PC_WAIT4400):
            st = _state_at(ev_a, e["steps"], init_a)
            ck_a.append({"pc": hex(e["pc"]), "steps": e["steps"], "byte0": st})
    ok_a = ok_a and all((c["byte0"] & 0x02) == 0 for c in ck_a)
    # 反事实：同批观测值若补 bit1 则 predicate 翻真
    cf_vals = [v | 0x02 for v in (_init_val(ev_a),) + tuple(e["new"] for e in ev_a[:8])]
    rep.check("动态 D2：Run A 监视 0x44C90 字节：所有写入及全部检查点 "
              "bit1 恒 0（(value & 0x02) 从不为真）；补 bit1 反事实谓词翻真",
              ok_a and all(_final_gate(v) for v in cf_vals),
              {"n": len(ev_a), "init": init_a, "distinct": _sum_stw(ra)["distinct_new"],
               "ckpt_n": len(ck_a), "ckpt_sample": ck_a[:4]})
    out["run_a_events"] = {"n": len(ev_a), "init": init_a,
                           "distinct_new": _sum_stw(ra)["distinct_new"],
                           "pc_counts": _sum_stw(ra)["pc_counts"],
                           "checkpoints": ck_a[:200]}

    # Run B: [0x44C92] bit7 observed 1 at every 0xADEDA checkpoint; bit6 transient exists
    ev_b = rb["stw"]
    init_b = _init_val(ev_b)
    ck_b = []
    for e in rb["regs"]:
        if e["pc"] in (PC_B7_PASS, PC_B1_TEST, PC_WAIT4400):
            st = _state_at(ev_b, e["steps"], init_b)
            ck_b.append({"pc": hex(e["pc"]), "steps": e["steps"], "byte2": st})
    b7_rises = [e for e in ev_b if (e["old"] & 0x80) == 0 and (e["new"] & 0x80)]
    b6_rises = [e for e in ev_b if (e["old"] & 0x40) == 0 and (e["new"] & 0x40)]
    b6_falls = [e for e in ev_b if (e["old"] & 0x40) and (e["new"] & 0x40) == 0]
    ok_b = (len(ck_b) >= 1 and all((c["byte2"] & 0x80) == 0x80 for c in ck_b)
            and len(b7_rises) >= 1 and len(b6_rises) >= 1 and len(b6_falls) >= 1
            and all((e["new"] & 0x80) in (0, 0x80, 0x40, 0xC0, 0x01, 0x41, 0x81, 0xC1)
                    for e in ev_b))
    rep.check("动态 D3：Run B 监视 0x44C92 字节：每次 0xADEDA 检查点 bit7 均为 1，"
              "自然 bit7 置位边沿、bit6 置位/清除边沿均出现（bit6 为瞬态门）",
              ok_b, {"ckpt_n": len(ck_b), "ckpt_sample": ck_b[:6],
                     "b7_rises": len(b7_rises), "b6_rises": len(b6_rises),
                     "b6_falls": len(b6_falls)})
    out["run_b_events"] = {"n": len(ev_b), "init": init_b, "distinct_new": _sum_stw(rb)["distinct_new"],
                           "pc_counts": _sum_stw(rb)["pc_counts"],
                           "b7_rises": len(b7_rises), "b6_rises": len(b6_rises),
                           "b6_falls": len(b6_falls), "checkpoints": ck_b[:200]}

    # Run C: [0x3F3FE] bit1 pulses occur but all 0xADEDA checkpoints see bit1=0
    ev_c = rc["stw"]
    init_c = _init_val(ev_c)
    ck_c = []
    for e in rc["regs"]:
        if e["pc"] in (PC_B7_PASS, PC_B1_TEST, PC_WAIT4400):
            st = _state_at(ev_c, e["steps"], init_c)
            ck_c.append({"pc": hex(e["pc"]), "steps": e["steps"], "byte_3f3fe": st,
                         "bit1": (st & 0x02) != 0})
    rises_c = [e for e in ev_c if (e["old"] & 0x02) == 0 and (e["new"] & 0x02)]
    falls_c = [e for e in ev_c if (e["old"] & 0x02) and (e["new"] & 0x02) == 0]
    nonzero_c = [e for e in ev_c if e["new"] != 0]
    ok_c = (len(ck_c) >= 1 and all((c["byte_3f3fe"] & 0x02) == 0 for c in ck_c)
            and len(ev_c) >= 10 and len(nonzero_c) >= 1)
    rep.check("动态 D4：Run C 监视 0x3F3FE 字节：每次 0xADEDA/0xADEDE 检查点 bit1 均为 0"
              "（bit1 自然 setter AF376 偶发/可为 0 次，记录其置位边沿计数）；"
              "该字节有非零/非 bit1 写入（监视非空、非恒 0）",
              ok_c, {"ckpt_n": len(ck_c), "ckpt_sample": ck_c[:6],
                     "rises": len(rises_c), "falls": len(falls_c),
                     "nonzero_writes": len(nonzero_c),
                     "distinct_new": _sum_stw(rc)["distinct_new"][:16]})
    out["run_c_events"] = {"n": len(ev_c), "init": init_c, "distinct_new": _sum_stw(rc)["distinct_new"],
                           "pc_counts": _sum_stw(rc)["pc_counts"],
                           "rises": len(rises_c), "falls": len(falls_c),
                           "checkpoints": ck_c[:200]}

    # 跨运行闭合：即使前两门自然通过，writer1 最终门 [0x44C90] bit1 无自然置位
    rep.check("动态 D5（闭合）：Run A 的 0x44C90 bit1 恒 0 与静态 S2-S4 无 bit1 写者互证："
              "writer1 0xADF36 的 bit1 门永远不能自然通过，故 0xADFC2 不可达；"
              "且 R183 已满足的 flag10 0x4400 OR 等待不是唯一阻塞",
              len(ev_a) >= 10 and all((e["new"] & 0x02) == 0 for e in ev_a)
              and not any(e["pc"] == PC_WAIT4400 for r in runs for e in r["regs"]),
              {"byte0_n": len(ev_a), "byte0_vals": _sum_stw(ra)["distinct_new"],
               "wait4400_hits": sum(1 for r in runs for e in r["regs"] if e["pc"] == PC_WAIT4400)})

    # D6: default-off + reglog-on-pc3 hook validation
    with ThreadPoolExecutor(max_workers=2) as ex:
        off_r = ex.submit(_short_run, "off_5s",
                          ["-global", "fr-cpu.reglog-on-pc=0",
                           "-global", "fr-cpu.reglog-max=0"])
        pc3_r = ex.submit(_short_run, "pc3_only_5s",
                          ["-global", "fr-cpu.reglog-on-pc=0",
                           "-global", "fr-cpu.reglog-on-pc3=0x%X" % PC_PC3_PROBE,
                           "-global", "fr-cpu.reglog-max=8"], PC_PC3_PROBE)
        off = off_r.result()
        pc3 = pc3_r.result()
    out["short_runs"] = {"off": off, "pc3_only": pc3}
    rep.check("动态 D6（默认关/新钩子）：默认无 reglog/stw 5 s 运行 FR: REG=0/FR-STW=0；"
              "单独挂 reglog-on-pc3=0x80518 5 s 运行输出至少 1 条 pc=0x80518 的 FR: REG",
              off["phase"] == "spi" and off["error"] is None and off["reg_n"] == 0
              and off["stw_n"] == 0
              and pc3["phase"] == "spi" and pc3["error"] is None and pc3["reg_n"] >= 1
              and pc3["hit_pc"],
              {"off": off, "pc3": pc3})

    rep.check("汇总：静态 7 + 动态 6 全通过",
              all(c["ok"] for c in rep.checks), "存在未通过项")


def main():
    rep = Reporter()
    out = {"round": 184, "checks": rep.checks}
    print("== 静态 writer1 门链 / 0x44C90 写者闭包 / 反事实 ==", flush=True)
    static_checks(rep)
    print("== 动态 3 字节 stw + 3 PC 采样（60 s × 3 并发）+ 默认关/PC3 5 s ==", flush=True)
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