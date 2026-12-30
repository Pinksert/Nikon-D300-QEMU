#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 205（P1 §1，承接 R203/R204）：writer1 `[0x44C90].bit1` 间接写者路径
`0xADF34`/`0xAE014 -> 0xB57F8 -> 0xB5846 -> 0xB6984` 的门控激活条件取证，
并同运行核对 `0xAF372` 三调用点 `0xAF0BE`/`0xAF5D8`/`0xAF750` 的自然可达性。

静态逐条解码 0xB57F8 入口三重门、两处调用者与 0xAF372 三调用点各自门控；
动态 75 s × 3（D300_B_TICK48=1，无合成 D300_TIMER_TICK/D300_CF）+ 5 s
默认关对照，用 stw 与三 PC reglog 观测门字节自然写与门控路径命中。
本轮新事实：0xB57F8 三重门字节自然写均不置 bit7（非阻塞），其休眠唯一
原因是两处调用者位于 `0xADEE8 wai_flg(10,0x4400,2)` 下游未到达；同时
`0xAF750` 在 75 s 自然命中 1 次，为 `[0x3F3FE].bit1` 稀疏脉冲给出自然上游。
纯只读取证：不改 C/H/默认 env、不写客户机 RAM、不伪造 IRQ/flag/poke，
不宣称自然打通。

运行：
    python3 -u qemu-fr/tools/probe_r205_writer1_b57f8_indirect_gate_activation.py
"""
import json
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
for extra in (REPO / "emu", REPO / "qemu-fr" / "tools"):
    if str(extra) not in sys.path:
        sys.path.insert(0, str(extra))

import fr_dis  # noqa: E402
import probe_r124_cmd05_payload_chain as p124  # noqa: E402
import probe_r147_flag9_1000_cmd05_g4_81700 as p147  # noqa: E402
import probe_r154_d582_vec1d_g6_writer2 as p154  # noqa: E402
import probe_r155_task4_fe01_flag7_2000_blocker as p155  # noqa: E402
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402

FW = REPO / "data" / "A3000111.bin"
BASE = 0x80000
ART = REPO / "results" / "analysis" / "artifacts" / "r205_writer1_b57f8_indirect_gate_activation"
OUT = ART / "r205_writer1_b57f8_indirect_gate_activation.json"

RUNTIME = 75.0
REG_MAX = 100000
STW_MAX = 20000

PC_CALLER1 = 0xADF34
PC_CALLER2 = 0xAE014
PC_B57F8 = 0xB57F8
PC_GATE93 = 0xB5810
PC_GATEF0 = 0xB5822
PC_GATEF1 = 0xB582A
PC_B5846 = 0xB5846
PC_B5848 = 0xB5848
PC_CALLEE = 0xB6984
PC_SET1 = 0xB6A4C
PC_AF372 = 0xAF372
PC_CALL_A = 0xAF0BE
PC_CALL_B = 0xAF5D8
PC_CALL_C = 0xAF750

ADDR90 = 0x44C90
ADDR93 = 0x44C93
ADDRF0 = 0x458F0
ADDRF1 = 0x458F1
ADDRFC = 0x44CFC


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
        self.checks.append({"name": name, "ok": ok, "detail": str(detail)[:4000]})
        print("  [%s] %s%s" % ("PASS" if ok else "FAIL", name,
                              (" :: " + str(detail)[:300]) if not ok else ""), flush=True)

    def note(self, key, detail):
        self.info.append({"key": key, "detail": str(detail)[:1500]})


def _disasm(lo, hi):
    return [x.lower() for x in fr_dis.disasm_addr(FW.read_bytes(), lo, hi, BASE)]


def _has(lines, pc, needle):
    return any(x.startswith("%08x" % pc) and needle in x for x in lines)


def _reg_events(lines):
    out = []
    for line in lines:
        m = p124.REG_RE.search(line)
        if not m:
            continue
        regs = {int(k): int(v, 16) for k, v in p124.REG_KV.findall(m.group(3))}
        out.append({"pc": int(m.group(1), 16), "steps": int(m.group(5)),
                    "regs": {k: regs.get(k) for k in (0, 4, 5, 6, 7, 8, 9, 10, 11, 12)}})
    return out


def _run(label, stw_addr, stw_len, reg_pcs, runtime=RUNTIME):
    wb = dict(p147.ZERO_W_B)
    wb.pop("D300_TIMER_TICK", None)
    wb.pop("D300_CF", None)
    wb["D300_B_TICK48"] = "1"
    wa = dict(p147.ZERO_W_A)
    wa["D300_A_D582"] = "1"
    wa["D300_A_DMA208"] = "1"
    wa["D300_A_DMA208_DELAY_US"] = "20000"
    raw = p154._a_globals(reg_pcs[0], "g4b")
    pairs = list(zip(raw[0::2], raw[1::2]))
    ag = [x for pair in pairs
          if not (pair[1].startswith("fr-cpu.reglog-on-pc=")
                  or pair[1].startswith("fr-cpu.reglog-max="))
          for x in pair]
    ag += ["-global", "fr-cpu.reglog-on-pc=0x%X" % reg_pcs[0],
           "-global", "fr-cpu.reglog-on-pc2=0x%X" % reg_pcs[1],
           "-global", "fr-cpu.reglog-on-pc3=0x%X" % reg_pcs[2],
           "-global", "fr-cpu.reglog-max=%d" % REG_MAX,
           "-global", "fr-cpu.stw-addr=0x%X" % stw_addr,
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
    alines = Path(r["a_log"]).read_text(encoding="utf-8", errors="replace").splitlines()
    blines = Path(r["b_log"]).read_text(encoding="utf-8", errors="replace").splitlines()
    stw = sorted([e for e in p155._stw_events(alines)
                  if stw_addr <= e["addr"] < stw_addr + stw_len],
                 key=lambda e: e["steps"])
    regs = sorted([e for e in _reg_events(alines) if e["pc"] in reg_pcs],
                  key=lambda e: e["steps"])
    b_cmd09 = sum(1 for e in _reg_events(blines) if e["pc"] == 0x19EAA6)
    return {"label": label, "tick48": True, "stw_addr": hex(stw_addr),
            "stw_len": stw_len, "reg_pcs": [hex(p) for p in reg_pcs],
            "phase": r.get("phase"), "error": r.get("error"),
            "b_count": r.get("b_count"), "b_cmd09": b_cmd09,
            "stw": stw[:300], "stw_total": len(stw), "regs": regs[:200],
            "reg_total": len(regs)}


def _off_run(label):
    wb = dict(p147.ZERO_W_B)
    wb.pop("D300_TIMER_TICK", None)
    wb.pop("D300_CF", None)
    wb["D300_B_TICK48"] = "1"
    wa = dict(p147.ZERO_W_A)
    raw = p154._a_globals(PC_B57F8, "g4b")
    pairs = list(zip(raw[0::2], raw[1::2]))
    ag = [x for pair in pairs
          if not (pair[1].startswith("fr-cpu.reglog-on-pc=")
                  or pair[1].startswith("fr-cpu.reglog-max="))
          for x in pair]
    ag += ["-global", "fr-cpu.reglog-on-pc=0", "-global", "fr-cpu.reglog-max=0"]
    b = SpiDuplexBridge(p154.QEMU, p154.FWA, str(REPO / "data" / "B3000111.bin"),
                        runtime_b=5.0, reg_pc="0x%X" % PC_B57F8,
                        a_globals=ag, watch_a=wa, watch_b=wb)
    r = b.run(label=label)
    lines = Path(r["a_log"]).read_text(encoding="utf-8", errors="replace").splitlines()
    return {"label": label, "phase": r.get("phase"), "error": r.get("error"),
            "b_count": r.get("b_count"),
            "reg_n": sum(1 for ln in lines if "FR: REG" in ln),
            "stw_n": sum(1 for ln in lines if "FR-STW" in ln)}


def static_checks(rep, out):
    print("== 静态解码（0xB57F8 三重门、两处调用者、0xAF372 三调用点）==", flush=True)
    fn = _disasm(PC_B57F8, 0xB5850)
    chain = _disasm(0xADEE8, 0xAE022)
    c1 = chain
    c2 = chain
    call_a = _disasm(0xAF0A8, 0xAF0C4)
    call_b = _disasm(0xAF5C6, 0xAF5DE)
    call_c = _disasm(0xAF736, 0xAF756)
    callee = _disasm(0xB6984, 0xB69A0)
    out["static"] = {"fn": fn, "caller1": c1, "caller2": c2,
                     "call_a": call_a, "call_b": call_b, "call_c": call_c,
                     "callee": callee}

    rep.check("静态 S1：0xB57F8 入口 r9=0x44C90，第一门 `0xB5810 btsth #0x8 @(r9+3)`"
              "（测 [0x44C93].bit7，掩码 0x80）非零则 `0xB5812 bne -> 0xB58D2` 绕过整条链",
              _has(fn, 0xB5800, "#0x44c90")
              and _has(fn, 0xB580E, "add      #0x3, r0")
              and _has(fn, 0xB5810, "btsth    #0x8, r0")
              and _has(fn, 0xB5812, "bne      cc=3, *190")
              and fr_dis.target_of(0xB5812, {"rel9": 95}) == 0xB58D2,
              {"first_gate": fn[:10]})

    rep.check("静态 S2：第二/三内门 `[0x458F0].bit7`（0xB5822 -> 0xB58CA）与"
              "`[0x458F1].bit7`（0xB582A -> 0xB5860）须同时为 0 才到"
              "`0xB5842 ldi #0xB6984,r12` / `0xB5846 call r12` / `0xB5848 btstl #2 @r9`",
              _has(fn, 0xB581E, "#0x458f0") and _has(fn, 0xB5822, "btsth    #0x8, r0")
              and _has(fn, 0xB5824, "bne      cc=3, *164")
              and fr_dis.target_of(0xB5824, {"rel9": 82}) == 0xB58CA
              and _has(fn, 0xB5826, "#0x458f1") and _has(fn, 0xB582A, "btsth    #0x8, r0")
              and _has(fn, 0xB582C, "bne:d    cc=3, *50")
              and fr_dis.target_of(0xB582C, {"rel9": 25}) == 0xB5860
              and _has(fn, 0xB5842, "#0xb6984") and _has(fn, 0xB5846, "call")
              and _has(fn, 0xB5848, "btstl    #0x2, r9"),
              {"inner_gates": fn[10:26]})

    rep.check("静态 S3：`0xB57F8` 全镜像两处直接调用 `0xADF34`/`0xAE014`"
              "（均经 `ldi:20 #0xB57F8,r12; call r12`），callee `0xB6984` 序言"
              "`0xB698A ldi #0x44C90,r5` 且 4 处 `borl #2 @r5`（R203 口径）",
              _has(c1, 0xADF30, "#0xb57f8") and _has(c1, 0xADF34, "call")
              and _has(c2, 0xAE010, "#0xb57f8") and _has(c2, 0xAE014, "call")
              and _has(callee, 0xB698A, "#0x44c90")
              and sum(1 for x in _disasm(0xB6A40, 0xB6AB0)
                      if "borl     #0x2, r5" in x) == 4,
              {"caller1": c1[-4:], "caller2": c2[:4]})

    rep.check("静态 S4：`0xAF372` 三调用点各自门控（0xAF476 含后两处，"
              "0xAF0BE 属 0xAF30A 尾块；0xAF5D8 须 [r10].bit3==0，"
              "0xAF750 须 [0x3F404].bit6!=0 且 [0x44CFC] 递减到 0）",
              _has(call_a, 0xAF0B2, "btsth    #0x4, r0")
              and _has(call_a, 0xAF0BE, "call")
              and _has(call_b, 0xAF5CC, "#0x583") and _has(call_b, 0xAF5D0, "borl     #0x1, r0")
              and _has(call_b, 0xAF5D4, "btstl    #0x8, r10")
              and _has(call_b, 0xAF5D8, "call")
              and _has(call_c, 0xAF736, "#0x44cfc") and _has(call_c, 0xAF73A, "#0x3f404")
              and _has(call_c, 0xAF73E, "btsth    #0x4, r5")
              and _has(call_c, 0xAF74E, "bandh    #0xb, r5")
              and _has(call_c, 0xAF750, "call"),
              {"call_a": call_a[:6], "call_b": call_b[2:8], "call_c": call_c[:8]})

    # 非恒真纯函数真值表：0xB5846 可达条件
    reach = [all((v & m) == 0 for v, m in
                 [(b93, 0x80), (bf0, 0x80), (bf1, 0x80)])
             for b93 in (0x00, 0x80) for bf0 in (0x00, 0x80) for bf1 in (0x00, 0x80)]
    rep.check("静态 S5：0xB5846 可达真值表（[0x44C93]/[0x458F0]/[0x458F1] 三 bit7）"
              "仅 (0,0,0) 放行，非恒真",
              reach == [True, False, False, False, False, False, False, False],
              {"truth_table": reach})

    wait = _disasm(0xADEE8, 0xADEF8)
    rep.check("静态 S6：两处 0xB57F8 调用者均位于 writer1 `0xADEE8 wai_flg(10,0x4400,2)`"
              " 下游（0xADF34 经 0xADF1C/0xADF24 双门，0xAE014 经 0xADFF0 btsth #1 @r10 门），"
              "故间接 bit1 写者链在 OR 等待未解锁前不可能激活",
              _has(wait, 0xADEE8, "mov      r9, r4")
              and _has(wait, 0xADEEA, "#0xa, r5")
              and _has(wait, 0xADEEC, "#0x4400, r6")
              and _has(wait, 0xADEF0, "#0x2, r7")
              and _has(wait, 0xADEF6, "int      #0x40")
              and _has(c1, 0xADF1C, "btsth    #0x8, r0")
              and _has(c1, 0xADF22, "btsth    #0x1, r10")
              and _has(c2, 0xADFF0, "btsth    #0x1, r10"),
              {"wait": wait, "caller1_gates": c1[10:18], "caller2_gate": c2[:4]})


def _summarize(r):
    stw = r["stw"]
    return {"label": r["label"], "tick48": r["tick48"],
            "stw_addr": r["stw_addr"], "stw_len": r["stw_len"],
            "reg_pcs": r["reg_pcs"], "phase": r["phase"],
            "error": r["error"], "b_count": r["b_count"],
            "b_cmd09": r["b_cmd09"], "stw_total": r["stw_total"],
            "reg_total": r["reg_total"],
            "reg_counts": {hex(p): sum(1 for e in r["regs"] if e["pc"] == p)
                           for p in [int(x, 16) for x in r["reg_pcs"]]},
            "stw_by_addr": {hex(a): {"n": sum(1 for e in stw if e["addr"] == a),
                                     "vals": sorted({hex(e["new"]) for e in stw if e["addr"] == a}),
                                     "pcs": sorted({hex(e["pc"]) for e in stw if e["addr"] == a})[:8]}
                            for a in sorted({e["addr"] for e in stw})},
            "stw_sample": [{"addr": hex(e["addr"]), "old": hex(e["old"]),
                            "new": hex(e["new"]), "pc": hex(e["pc"]),
                            "steps": e["steps"]} for e in stw[:8]],
            "reg_sample": [{"pc": hex(e["pc"]), "steps": e["steps"],
                            "regs": {hex(k): hex(v) if v is not None else None
                                     for k, v in e["regs"].items() if v is not None}}
                           for e in r["regs"][:4]]}


def dynamic_checks(rep, out):
    print("== 动态 75 s × 4（D300_B_TICK48=1，无合成 tick）+ 5 s 默认关 ==", flush=True)
    cases = [
        ("r205_b57f8", ADDRF0, 2, (PC_B57F8, PC_B5846, PC_CALLEE)),
        ("r205_callers", ADDR90, 4, (PC_CALLER1, PC_CALLER2, PC_GATE93)),
        ("r205_af372_a", ADDRFC, 2, (PC_CALL_A, PC_CALL_B, PC_CALL_C)),
        ("r205_af372_b", ADDRFC, 2, (PC_CALL_A, PC_CALL_B, PC_CALL_C)),
    ]
    with ThreadPoolExecutor(max_workers=4) as ex:
        futs = [(c[0], ex.submit(_run, *c)) for c in cases]
        raw = {k: f.result() for k, f in futs}
    off = _off_run("r205_off5")
    out["runs"] = [_summarize(raw[c[0]]) for c in cases]
    out["off"] = off
    s = {x["label"]: x for x in out["runs"]}
    a, b = s["r205_b57f8"], s["r205_callers"]
    cs = [s["r205_af372_a"], s["r205_af372_b"]]

    rep.check("动态 D1：4 次 75 s 同运行全部 phase=spi/error=None/b_count>=500",
              all(x["phase"] == "spi" and x["error"] is None
                  and (x["b_count"] or 0) >= 500
                  for x in (a, b, *cs)),
              [(x["label"], x["phase"], x["b_count"]) for x in (a, b, *cs)])

    rep.check("动态 D2：0xB57F8 两处调用者 0xADF34/0xAE014 与入口第一门 0xB5810 "
              "在 75 s 全 0 命中，[0x44C90..0x44C93] 有自然写（非恒真）"
              "而 [0x44C90].bit1 恒 0",
              b["reg_total"] == 0 and b["stw_total"] > 0
              and all((int(v, 16) & 0x02) == 0 for v in b["stw_by_addr"].get("0x44c90", {}).get("vals", [])),
              {"reg_counts": b["reg_counts"], "stw_total": b["stw_total"],
               "vals": b["stw_by_addr"]})

    rep.check("动态 D3：0xB5846（间接调用 0xB6984）与 callee 0xB6984 全 0 命中；"
              "内门 [0x458F0]/[0x458F1] 自然写可观测（非恒真正对照）",
              a["reg_counts"].get(hex(PC_B5846), 0) == 0
              and a["reg_counts"].get(hex(PC_CALLEE), 0) == 0
              and a["reg_total"] == 0
              and a["stw_total"] > 0,
              {"reg_counts": a["reg_counts"], "stw_total": a["stw_total"],
               "vals": a["stw_by_addr"]})

    c_hits = {hex(pc): sum(x["reg_counts"].get(hex(pc), 0) for x in cs)
              for pc in (PC_CALL_A, PC_CALL_B, PC_CALL_C)}
    rep.check("动态 D4：两次 75 s 中 `0xAF750` 稀疏自然命中 >=1（[0x44CFC] 递减计数器"
              "自然写 4→0 后经 0xAF74E 触发，为 R191/R197 稀疏 `[0x3F3FE].bit1` 脉冲"
              "提供自然上游），另两处 0xAF0BE/0xAF5D8 全 0",
              c_hits[hex(PC_CALL_C)] >= 1
              and c_hits[hex(PC_CALL_A)] == 0
              and c_hits[hex(PC_CALL_B)] == 0
              and all(x["stw_total"] > 0 for x in cs),
              {"aggregated_reg_counts": c_hits,
               "per_run": [(x["label"], x["reg_counts"], x["stw_by_addr"]) for x in cs]})

    rep.check("动态 D6：0xB57F8 三重门字节自然写均从未置 bit7(0x80)"
              "（[0x44C93]∈{0,4,8}、[0x458F0]∈{0,1}、[0x458F1]∈{0,8}），"
              "即门本身非阻塞；休眠唯一原因是两处调用者 0xADF34/0xAE014 未到达",
              all((int(v, 16) & 0x80) == 0
                  for r, addr in ((a, "0x458f0"), (a, "0x458f1"), (b, "0x44c93"))
                  for v in r["stw_by_addr"].get(addr, {}).get("vals", []))
              and all(len(r["stw_by_addr"].get(addr, {}).get("vals", [])) > 0
                      for r, addr in ((a, "0x458f0"), (a, "0x458f1"), (b, "0x44c93"))),
              {"0x458f0": a["stw_by_addr"].get("0x458f0"),
               "0x458f1": a["stw_by_addr"].get("0x458f1"),
               "0x44c93": b["stw_by_addr"].get("0x44c93")})

    rep.check("动态 D5：5 s 默认关对照 0 reglog、0 stw，排除开机自触发",
              off["phase"] == "spi" and off["error"] is None
              and off["reg_n"] == 0 and off["stw_n"] == 0,
              {"label": off["label"], "reg_n": off["reg_n"], "stw_n": off["stw_n"]})


def main():
    rep = Reporter()
    out = {"round": 205, "base": "g4b + D300_A_D582 + D300_A_DMA208 + D300_B_TICK48",
           "note": "纯只读取证；非自然打通；D300_TIMER_TICK/D300_CF 未启用"}
    static_checks(rep, out)
    dynamic_checks(rep, out)
    out["checks"] = rep.checks
    out["pass"] = rep.passed
    out["total"] = rep.passed + rep.failed
    out["info"] = rep.info
    ART.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("RESULT %d/%d PASS -> %s" % (rep.passed, out["total"], OUT), flush=True)
    return 0 if rep.failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
