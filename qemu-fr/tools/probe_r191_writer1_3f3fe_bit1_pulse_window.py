#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 191（P1 §1）：writer1 前门 `[0x3F3FE]` bit1 脉冲与检查点窗口收敛（R153/R184）。

R153 在 28 s 诊断底座下观测到 `0xAF376` 置 `[0x3F3FE]` bit1 13 次、
`0xAF432` 清 12 次；R184 在 60 s g4b+D582+DMA208(20000) 底座下 3/3 观测
bit1 置位 0 次，并称静态 setter「可偶发（本次 0 次）」。本轮用同一非扰动
`stw` 窗口 + 高上限 `reglog` 在同运行内重建两种底座，量化：

  * `[0x3F3FE]` 全镜像 11 处 `ldi:20` 引用中 bit1 的两个置位点
    `0xAF376`/`0xAF76A`、bit1 清零点与 `0x9C958`/`0x9C992` bit2 瞬态对；
  * g4b 底座下 bit1 自然脉冲的次数、步数窗口，与 `0xADEDA` 检查点
    （3459 次/60 s）及 `0xAF648 set_flg(10,0x4000)` 的先后关系；
  * R153 诊断底座 13 次脉冲复现与其 `0xADED0` bit7 前门 0 命中的反差。

底座沿用 R184 g4b + `D300_A_D582=1` + `D300_A_DMA208=1` +
`D300_A_DMA208_DELAY_US=20000` + B `D300_CF=1`/`D300_TIMER_TICK=1`；
R153 对照底座沿用其 `setflg-on-pc=0xA7FC6` + evtat `C0000000:4:800`。
不改 C/H/默认 env，不写自然 RAM、不伪造 IRQ/flag，非自然打通。

运行：
    python3 -u qemu-fr/tools/probe_r191_writer1_3f3fe_bit1_pulse_window.py
"""
import bisect
import json
import sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
for extra in (REPO / "emu", REPO / "qemu-fr" / "tools"):
    if str(extra) not in sys.path:
        sys.path.insert(0, str(extra))

import probe_r124_cmd05_payload_chain as p124  # noqa: E402
import probe_r129_step_state_machine as p129  # noqa: E402
import probe_r147_flag9_1000_cmd05_g4_81700 as p147  # noqa: E402
import probe_r153_writer1_gate_chain_af6f0_bit7_clear as p153  # noqa: E402
import probe_r154_d582_vec1d_g6_writer2 as p154  # noqa: E402
import probe_r155_task4_fe01_flag7_2000_blocker as p155  # noqa: E402
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402

FW = REPO / "data" / "A3000111.bin"
ART = REPO / "results" / "analysis" / "artifacts" / "r191_writer1_3f3fe_bit1_pulse_window"
OUT = ART / "r191_writer1_3f3fe_bit1_pulse_window.json"

ADDR = 0x3F3FE
BIT1 = 0x02
PC_BIT7 = 0xADED0
PC_CHECK = 0xADEDA
PC_B1_TEST = 0xADEDE
PC_WAIT4400 = 0xADEE8
PC_ALT_TEST = 0xADE2C
PC_FLAG10_4000 = 0xAF648
PC_SET1 = 0xAF376
PC_CLR1 = 0xAF432
PC_SET2 = 0xAF76A
PC_BIT2_SET = 0x9C958
PC_BIT2_CLR = 0x9C992
RUNTIME = 60.0
REG_MAX = 100000
STW_MAX = 20000


class Reporter:
    def __init__(self):
        self.passed = 0
        self.failed = 0
        self.checks = []
        self.info = []

    def check(self, name, ok, detail):
        ok = bool(ok)
        self.passed += int(ok)
        self.failed += int(not ok)
        self.checks.append({"name": name, "ok": ok, "detail": str(detail)[:1200]})
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}" + (f" :: {str(detail)[:220]}" if not ok else ""),
              flush=True)

    def note(self, key, detail):
        self.info.append({"key": key, "detail": str(detail)[:1200]})


def _load():
    sites = p129.load_sites(FW.read_bytes(), 0x80000)
    return sites, {p: (m, v, s) for p, m, v, s in sites}


def _callers(idx):
    out = {}
    for p, (m, v, s) in idx.items():
        if m in ("call", "call:d"):
            t = p129.rel_target(p, s, v)
            if t is not None:
                out.setdefault(t, []).append(p)
    return out


def _same_reg_ops(idx, keys, pc, span=32):
    """从 ldi:20 #0x3F3FE 起，沿线性指令流跟踪同一地址寄存器 ri 的位操作，
    遇到 ri 被改写（add/mov/ldi/ld*）或 ret 即停止；避免跨函数误归属。"""
    pos = bisect.bisect_left(keys, pc)
    ri = idx[pc][1].get("ri")
    seq = []
    for q in keys[pos + 1:pos + 1 + span]:
        m, v, s = idx[q]
        if m in ("ret", "ret:d", "reti"):
            break
        if m in ("borl", "bandl", "btstl", "borh", "bandh", "btsth") and v.get("ri") == ri:
            seq.append((m, v, s))
        if v.get("ri") == ri and m not in ("borl", "bandl", "btstl", "borh", "bandh", "btsth"):
            break
    return seq


def static_checks(rep, out):
    sites, idx = _load()
    keys = sorted(idx)
    ldi = [p for p, (m, v, s) in idx.items()
           if m == "ldi:20" and v.get("i20") == ADDR]

    # S1: 全镜像 #0x3F3FE 立即数引用集合与紧随其后的位操作
    ops = {}
    for p in ldi:
        ops[p] = _same_reg_ops(idx, keys, p)
    setters = {p for p, seq in ops.items()
               if any(m == "borl" and v.get("u4") == BIT1 for m, v, s in seq)}
    clearers = {p for p, seq in ops.items()
                if any(m == "bandl" and v.get("u4") == 0xD for m, v, s in seq)}
    tests = {p for p, seq in ops.items()
             if any(m == "btstl" and v.get("u4") == BIT1 for m, v, s in seq)}
    # 0x8A1A6/0x8A1AC 为 bandh u4=11（高半字节清 bit6，不动 bit1）；
    # 0x8A1E4 btstl u4=1 作用于 r5（非 0x3F3FE 的 r6）
    ok_s1 = (len(ldi) == 11 and setters == {PC_SET1 - 4, 0xAF75A}
             and clearers == {0xAEE60, 0xAEECA, 0xAF2EE, PC_CLR1 - 4}
             and tests == {PC_ALT_TEST - 4, PC_CHECK})
    rep.check("静态 S1：全镜像 #0x3F3FE 立即数引用恰 11 处；bit1 置位点恰 0xAF372/0xAF75A，"
              "bit1 清零点 4 处，bit1 测试点 0xADE28/0xADEDA",
              ok_s1, {"ldi": [hex(p) for p in ldi], "setters": [hex(p) for p in setters],
                      "clearers": [hex(p) for p in clearers], "tests": [hex(p) for p in tests]})
    out["s1_ldi"] = {"all": [hex(p) for p in ldi], "setters": [hex(p) for p in sorted(setters)],
                     "clearers": [hex(p) for p in sorted(clearers)], "tests": [hex(p) for p in sorted(tests)]}

    # S2: bit 掩码与纯函数非恒真反事实
    m_set = idx[PC_SET1][1].get("u4")
    m_clr = idx[PC_CLR1][1].get("u4")
    m_b2s = idx[PC_BIT2_SET][1].get("u4")
    m_b2c = idx[PC_BIT2_CLR][1].get("u4")
    m_test = idx[PC_B1_TEST][1].get("u4")
    b2_keep = (m_b2c | 0xF0) & 0xFF
    b1_keep = (m_clr | 0xF0) & 0xFF
    v = 0
    v |= m_set                       # 0xAF376：置 bit1
    v &= b2_keep                     # 0x9C992：清 bit2 并保留 bit1
    v |= m_b2s                       # 0x9C958：置 bit2
    v &= b2_keep                     # 0x9C992：再清 bit2，bit1 仍保留
    v_after_toggles = v
    v &= b1_keep                     # 0xAF432：清 bit1
    predicate = lambda x: (x & m_test) != 0  # noqa: E731
    ok_s2 = (m_set == 2 and m_clr == 0xD and m_b2s == 4 and m_b2c == 0xB
             and m_test == 2 and v_after_toggles == 2 and v == 0
             and not predicate(v) and predicate(2))
    rep.check("静态 S2：0xAF376 borl u4=2 置 bit1、0xAF432 bandl u4=13 清 bit1；"
              "0x9C958/0x9C992 (u4=4/11) 仅切换 bit2 并保留 bit1；"
              "纯函数重放 0→2→4→0 且 bit1 谓词可翻真（非恒真）",
              ok_s2, {"m_set": m_set, "m_clr": m_clr, "m_b2s": m_b2s,
                      "m_b2c": m_b2c, "m_test": m_test, "replay": v})

    # S3: 两个 setter 的调用点闭包与门控字节
    callers = _callers(idx)
    c1 = sorted(callers.get(0xAF372, []))
    c2 = [p for p, (m, v2, s) in idx.items() if any(x == 0xAF756 for x in v2.values())]
    g1 = [(hex(p), idx[p][0], idx[p][1]) for p in (0xAF34C, 0xAF350, 0xAF354, 0xAF360)]
    ok_s3 = (c1 == [0xAF0BE, 0xAF5D8, 0xAF750] and c2 == [0x80980]
             and idx[0xAF344][1].get("i20") == 0x44C90
             and idx[0xAF348][1].get("i20") == 0x458DE
             and idx[0xAF358][1].get("i20") == 0x3F767
             and idx[0xAF766][0] == "bne" and idx[0xAF768][0] == "bandl")
    rep.check("静态 S3：0xAF372 直接调用点 0xAF0BE/0xAF5D8/0xAF750，"
              "门控 [0x44C90] bit3/bit0 与 [0x458DE]/[0x3F6F7]；"
              "0xAF756 唯一引用 0x80980（[0x3F403] bit1 派发）",
              ok_s3, {"c1": [hex(p) for p in c1], "c2": [hex(p) for p in c2], "g1": g1})
    out["s3_callers"] = {"af372": [hex(p) for p in c1], "af756_ref": [hex(p) for p in c2]}

    # S4: writer1 前门链与另一 bit1 消费者
    chain = [(PC_BIT7, "btsth", 8), (PC_CHECK, "ldi:20", ADDR),
             (PC_B1_TEST, "btstl", 2), (PC_ALT_TEST, "btstl", 2)]
    ok_s4 = all(idx[p][0] == m and (idx[p][1].get("u4") == u if "u4" in idx[p][1]
                                    else idx[p][1].get("i20") == u)
                for p, m, u in chain)
    rep.check("静态 S4：writer1 前门 0xADED0 btsth u4=8 → 0xADEDA ldi #0x3F3FE → "
              "0xADEDE btstl u4=2 → 0xADEE8；另有 0xADE2C 同掩码消费者",
              ok_s4, [(hex(p), idx[p][0], idx[p][1]) for p, _, _ in chain])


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


def _state_at(events, step, init=0):
    lo, hi = 0, len(events)
    while lo < hi:
        mid = (lo + hi) // 2
        if events[mid]["steps"] <= step:
            lo = mid + 1
        else:
            hi = mid
    return events[lo - 1]["new"] if lo > 0 else init


def _base_run(label, delay, runtime, reg_pcs, reg_max, stw_addr=ADDR, stw_len=2):
    wb = dict(p147.ZERO_W_B)
    wb.update(p154.TICK_ENV)
    wa = dict(p147.ZERO_W_A)
    wa["D300_A_D582"] = "1"
    wa["D300_A_DMA208"] = "1"
    wa["D300_A_DMA208_DELAY_US"] = str(delay)
    ag = p154._a_globals(reg_pcs[0], "g4b")
    ag = ["fr-cpu.reglog-max=%d" % reg_max if x == "fr-cpu.reglog-max=16" else x for x in ag]
    for i, pc in enumerate(reg_pcs[1:], start=2):
        ag += ["-global", "fr-cpu.reglog-on-pc%d=%s" % (i, "0x%X" % pc)]
    ag += ["-global", "fr-cpu.stw-addr=0x%X" % stw_addr,
           "-global", "fr-cpu.stw-len=%d" % stw_len,
           "-global", "fr-cpu.stw-max=%d" % STW_MAX]
    r = None
    for _ in range(2):
        b = SpiDuplexBridge(p154.QEMU, p154.FWA, str(REPO / "data" / "B3000111.bin"),
                            runtime_b=runtime, reg_pc="0x%X" % reg_pcs[0],
                            a_globals=ag, watch_a=wa, watch_b=wb)
        r = b.run(label=label)
        if (r.get("phase") == "spi" and r.get("error") is None
                and Path(r["a_log"]).is_file()):
            break
    lines = Path(r["a_log"]).read_text(encoding="utf-8", errors="replace").splitlines()
    stw = [e for e in p155._stw_events(lines) if e["addr"] == stw_addr]
    stw.sort(key=lambda e: e["steps"])
    regs = [e for e in _reg_events(lines) if e["pc"] in reg_pcs]
    regs.sort(key=lambda e: e["steps"])
    return {"label": label, "phase": r.get("phase"), "error": r.get("error"),
            "b_count": r.get("b_count"), "reg_max": reg_max, "stw": stw, "regs": regs}


def _diag_run(label):
    """R153 诊断底座复现（setflg-on-pc=0xA7FC6 + evtat C0000000:4:800）。"""
    wb = dict(p147.ZERO_W_B)
    wb.update(p153.TICK_ENV)
    ag = p153._base_ag(PC_BIT7)
    ag += ["-global", "fr-cpu.reglog-on-pc2=0x%X" % PC_CHECK,
           "-global", "fr-cpu.reglog-max=%d" % REG_MAX,
           "-global", "fr-cpu.stw-addr=0x%X" % ADDR,
           "-global", "fr-cpu.stw-len=2", "-global", "fr-cpu.stw-max=%d" % STW_MAX]
    b = SpiDuplexBridge(p153.QEMU, p153.FWA, str(REPO / "data" / "B3000111.bin"),
                        runtime_b=p153.RUNTIME_B, reg_pc="0x0AD316",
                        a_globals=ag, watch_a=p147.ZERO_W_A, watch_b=wb)
    r = b.run(label=label)
    lines = Path(r["a_log"]).read_text(encoding="utf-8", errors="replace").splitlines()
    stw = [e for e in p155._stw_events(lines) if e["addr"] == ADDR]
    stw.sort(key=lambda e: e["steps"])
    regs = [e for e in _reg_events(lines) if e["pc"] in (PC_BIT7, PC_CHECK)]
    regs.sort(key=lambda e: e["steps"])
    return {"label": label, "phase": r.get("phase"), "error": r.get("error"),
            "b_count": r.get("b_count"), "stw": stw, "regs": regs}


def _off_run(label):
    """默认关 5 s：无 stw/reglog 输出。"""
    wb = dict(p147.ZERO_W_B)
    wb.update(p154.TICK_ENV)
    wa = dict(p147.ZERO_W_A)
    wa["D300_A_D582"] = "1"
    wa["D300_A_DMA208"] = "1"
    wa["D300_A_DMA208_DELAY_US"] = "20000"
    raw = p154._a_globals(PC_CHECK, "g4b")
    pairs = list(zip(raw[0::2], raw[1::2]))
    ag = [x for pair in pairs
          if not (pair[1].startswith("fr-cpu.reglog-on-pc=")
                  or pair[1].startswith("fr-cpu.reglog-max="))
          for x in pair]
    ag += ["-global", "fr-cpu.reglog-on-pc=0", "-global", "fr-cpu.reglog-max=0"]
    b = SpiDuplexBridge(p154.QEMU, p154.FWA, str(REPO / "data" / "B3000111.bin"),
                        runtime_b=5.0, reg_pc="0x%X" % PC_CHECK,
                        a_globals=ag, watch_a=wa, watch_b=wb)
    r = b.run(label=label)
    lines = Path(r["a_log"]).read_text(encoding="utf-8", errors="replace").splitlines()
    return {"label": label, "phase": r.get("phase"), "error": r.get("error"),
            "b_count": r.get("b_count"),
            "reg_n": sum(1 for ln in lines if "FR: REG" in ln),
            "stw_n": sum(1 for ln in lines if "FR-STW" in ln)}


def _summarize(r):
    byte0 = [e for e in r["stw"] if e["addr"] == ADDR]
    sets = [e for e in byte0 if e["pc"] == PC_SET1 and e["old"] == 0 and e["new"] == BIT1]
    clrs = [e for e in byte0 if e["pc"] == PC_CLR1 and e["old"] == BIT1 and e["new"] == 0]
    chk = [e for e in r["regs"] if e["pc"] == PC_CHECK]
    chk_b1 = sum(1 for e in chk if (_state_at(byte0, e["steps"], byte0[0]["old"] if byte0 else 0) & BIT1) != 0)
    f10 = [e for e in r["regs"] if e["pc"] == PC_FLAG10_4000]
    return {"label": r["label"], "phase": r["phase"], "error": r["error"],
            "b_count": r["b_count"], "stw_n": len(r["stw"]),
            "pc_counts": dict(Counter(hex(e["pc"]) for e in r["stw"])),
            "bit1_sets": sets, "bit1_clrs": clrs,
            "checkpoints": len(chk), "checkpoints_bit1": chk_b1,
            "flag10_4000": f10,
            "bit2_toggles": sum(1 for e in byte0 if e["pc"] == PC_BIT2_SET and e["old"] == 0 and e["new"] == 4)}


def dynamic_checks(rep, out):
    print("== 动态 60 s × 3 g4b 底座 + 28 s R153 诊断底座 + 5 s 默认关 ==", flush=True)
    with ThreadPoolExecutor(max_workers=3) as ex:
        futs = {}
        for i in range(3):
            futs["g4b_%d" % i] = ex.submit(_base_run, "g4b_%d" % i, 20000, RUNTIME,
                                           [PC_CHECK, PC_B1_TEST, PC_FLAG10_4000], REG_MAX)
        futs["r153_diag"] = ex.submit(_diag_run, "r153_diag")
        for k, f in futs.items():
            out[k] = _summarize(f.result())
    out["off"] = _off_run("off")

    g = [out["g4b_%d" % i] for i in range(3)]
    ok_d1 = all(x["phase"] == "spi" and x["error"] is None and x["b_count"] >= 500
                and x["stw_n"] >= 1000 and x["checkpoints"] >= 100 for x in g)
    rep.check("动态 D1：3 次 60 s g4b 底座全部 phase=spi/error=None/b_count>=500，"
              "stw>=1000 条且 0xADEDA 检查点>=100",
              ok_d1, [(x["label"], x["phase"], x["b_count"], x["stw_n"], x["checkpoints"]) for x in g])

    pulses = sum(len(x["bit1_sets"]) for x in g)
    clrs = sum(len(x["bit1_clrs"]) for x in g)
    ok_d2 = (pulses >= 1 and clrs == pulses
             and all(e["pc"] == PC_SET1 for x in g for e in x["bit1_sets"])
             and all(e["pc"] == PC_CLR1 for x in g for e in x["bit1_clrs"]))
    rep.check("动态 D2：g4b 底座下 0xAF376 自然置 [0x3F3FE] bit1 脉冲确实存在（>=1 次），"
              "且每次均被 0xAF432 清零（次数一致）",
              ok_d2, {"sets": pulses, "clrs": clrs,
                      "windows": [[x["bit1_sets"], x["bit1_clrs"]] for x in g]})

    chk_b1 = sum(x["checkpoints_bit1"] for x in g)
    ok_d3 = chk_b1 == 0
    rep.check("动态 D3：全部 0xADEDA 检查点（按 stw 重建 [0x3F3FE] 字节）bit1 均为 0，"
              "即自然脉冲窗口与 writer1 检查时刻错开",
              ok_d3, {"total_checkpoints": sum(x["checkpoints"] for x in g), "bit1_at_checkpoint": chk_b1})

    order = [(x["flag10_4000"][0]["steps"] if x["flag10_4000"] else None,
              x["bit1_sets"][0]["steps"] if x["bit1_sets"] else None) for x in g]
    ok_d4 = any(f is not None and s is not None and f < s for f, s in order)
    rep.check("动态 D4：至少一次同运行中 0xAF648 set_flg(10,0x4000) 早于 0xAF376 bit1 脉冲，"
              "证 OR 等待满足窗与 bit1 前门窗不相交",
              ok_d4, {"flag10_steps_vs_bit1_set_steps": order})

    d = out["r153_diag"]
    ok_d5 = (d["phase"] == "spi" and d["error"] is None
             and len(d["bit1_sets"]) >= 5 and len(d["bit1_clrs"]) >= 5
             and d["checkpoints"] == 0)
    rep.check("动态 D5（R153 诊断底座复现）：28 s 见 >=5 次 0xAF376 bit1 置位/0xAF432 清零，"
              "但 0xADED0 bit7 前门 0 命中（0xADEDA 0 次）→ 脉冲频次非充分条件",
              ok_d5, {"sets": len(d["bit1_sets"]), "clrs": len(d["bit1_clrs"]),
                      "adeda": d["checkpoints"], "b_count": d["b_count"]})

    off = out["off"]
    ok_d6 = (off["phase"] == "spi" and off["error"] is None
             and off["reg_n"] == 0 and off["stw_n"] == 0)
    rep.check("动态 D6（默认关）：5 s 无 stw/reglog 时 FR-STW=0 / FR: REG=0",
              ok_d6, {"reg_n": off["reg_n"], "stw_n": off["stw_n"]})

    rep.check("汇总：静态 4 + 动态 6 全通过", rep.failed == 0,
              {"passed": rep.passed, "failed": rep.failed})


def main():
    rep = Reporter()
    out = {"round": 191, "source": "probe_r191_writer1_3f3fe_bit1_pulse_window.py"}
    print("== 静态取证 ==", flush=True)
    static_checks(rep, out)
    dynamic_checks(rep, out)
    out["summary"] = {"passed": rep.passed, "failed": rep.failed}
    out["checks"] = rep.checks
    out["info"] = rep.info
    ART.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("== 结果：%d PASS / %d FAIL ==" % (rep.passed, rep.failed), flush=True)
    print("JSON -> %s" % OUT, flush=True)
    return 0 if rep.failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
