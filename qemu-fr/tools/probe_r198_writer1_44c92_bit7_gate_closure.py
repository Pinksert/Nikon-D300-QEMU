#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 198（P1 §1）：writer1 外门 `[0x44C92]` bit7 全镜像静态闭包与
R185 `D300_B_TICK48` 自然 tick 底座下的同运行门时序取证（承接 R183/R184/R191/R195/R197）。

R183 证全镜像有 5 处并列 `wai_flg(10,0x4400,2)` 等待者；R184/R191 把 writer1
`0xADEE8` 的阻塞收敛为 `[0x44C92] bit7` 前门 + `[0x3F3FE] bit1` 脉冲窗错开，
但 R191 遗留「在 R185 `D300_B_TICK48` 自然 tick 底座上观测 bit1 脉冲与
`0xADEDA` 检查窗是否重合」以及 bit7 门自身的完整静态闭包。

本轮以 `emu/fr_emu.py` 派生解码表（`probe_r129.load_sites`）+ QEMU
`insns-impl.c` 掩码口径 + 90 s × 3 同运行 `stw`/`reglog`：
  * 静态：基本块内地址寄存器前向跟踪，闭合 `[0x44C92] bit7` 的全部
    `borh #8` 置位点、`bandh #7` 清零点与 `btsth #8` 测试点，并证明 5 处
    bit7 测试与 R183 的 5 处 flag10 `0x4400` 并列等待者 1:1 对应；
  * 动态：`D300_B_TICK48=1`（不开 `D300_TIMER_TICK`/`D300_CF`）与 R191
    g4b 底座并列量化 bit7 通过率、`0xAF376` bit1 自然脉冲窗与全部
    `0xADEDA` 检查点的位状态，核验延长窗口/换自然 tick 源后仍不相交。

不改 C/H/默认 env，不写自然 RAM、不伪造 IRQ/flag，非自然打通。
运行：
    python3 -u qemu-fr/tools/probe_r198_writer1_44c92_bit7_gate_closure.py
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
IMPL = REPO / "qemu-fr" / "target" / "fr" / "insns-impl.c"
ART = REPO / "results" / "analysis" / "artifacts" / "r198_writer1_44c92_bit7_gate_closure"
OUT = ART / "r198_writer1_44c92_bit7_gate_closure.json"

GATE92 = 0x44C92
BIT7 = 0x80
ADDR3F = 0x3F3FE
BIT1 = 0x02
PC_BIT7_TEST = 0xADED0       # writer1 btsth #8 @[0x44C92]
PC_B7_PASS = 0xADEDA         # bit7=1 后 ldi #0x3F3FE
PC_B1_TEST = 0xADEDE         # btstl #2 @[0x3F3FE]
PC_WAIT4400 = 0xADEF6        # wai_flg(10,0x4400,2)
PC_SET1 = 0xAF376            # borl #2 @[0x3F3FE]
PC_CLR1 = 0xAF432            # bandl #D @[0x3F3FE]
PC_B7_SET_A = 0xAF4CC        # borh #8 @[0x44C92]
PC_B7_SET_B = 0xB81BA        # borh #8 @[0x44C92]
SET_SITES = [PC_B7_SET_A, PC_B7_SET_B]
CLR_SITES = [0xAD996, 0xAE55C, 0xAF070, 0xAF0DE, 0xAF6F0, 0xB6B42]
PC_B7_CLR_LIVE = 0xAE55C     # 动态实测主要清零者（属上述静态闭包）
WAITER_TESTS = [0xADED0, 0xAEC58, 0xAECFE, 0xAEDD4, 0xB7FFE]
WAITER_FLAG10 = [0xADEF6, 0xAEC6A, 0xAED10, 0xAEDE6, 0xB8010]
RUNTIME = 90.0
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
        self.checks.append({"name": name, "ok": ok, "detail": str(detail)[:4000]})
        print("  [%s] %s%s" % ("PASS" if ok else "FAIL", name,
                              (" :: " + str(detail)[:260]) if not ok else ""), flush=True)

    def note(self, key, detail):
        self.info.append({"key": key, "detail": str(detail)[:1500]})


def _load():
    idx = {p: (m, v, s) for p, m, v, s in p129.load_sites(FW.read_bytes(), 0x80000)}
    return sorted(idx), idx


def _addr_ops(keys, idx, target):
    """线性扫描全镜像，跟踪立即数地址寄存器（含 add #imm / mov rj,ri），
    在 ret 处清空；对目标字节的 high-bit 位操作与测试分类。
    尾调用 jmp/call 不清空 callee-saved 寄存器映射。"""
    regs = {}
    ops = {"set": [], "clr": [], "test": []}
    for pc in keys:
        m, v, _ = idx[pc]
        if m in ("ret", "ret:d", "reti"):
            regs = {}
            continue
        if m in ("call", "call:d", "int"):
            # FR60 ABI：r0..r5 为 caller-saved，调用/系统调用后不可再假定旧地址
            for r in range(6):
                regs.pop(r, None)
        ri = v.get("ri")
        if m in ("borh", "bandh", "btsth") and ri in regs and regs[ri] == target:
            u4 = v.get("u4", 0)
            mask = (u4 << 4) & 0xFF
            if m == "borh" and (mask & 0x80):
                ops["set"].append((pc, m, u4))
            elif m == "bandh" and not (mask & 0x80):
                ops["clr"].append((pc, m, u4))
            elif m == "btsth" and (mask & 0x80):
                ops["test"].append((pc, m, u4))
        if m == "ldi:20" and ri is not None:
            regs[ri] = v.get("i20")
        elif m == "add" and ri is not None:
            u4 = v.get("u4", 0)
            off = u4 if u4 < 8 else u4 - 16
            if ri in regs:
                regs[ri] += off
            else:
                regs.pop(ri, None)
        elif m == "mov" and ri is not None:
            rj = v.get("rj")
            if rj in regs:
                regs[ri] = regs[rj]
            else:
                regs.pop(ri, None)
        elif m not in ("borh", "bandh", "btsth", "borl", "bandl", "btstl",
                       "beorl", "beorh") and ri is not None:
            # 位操作只把 ri 当地址读，不改写 ri；其余指令按目的寄存器清映射
            regs.pop(ri, None)
    return ops


def _near_ldi20(keys, idx, pc, target, back=24):
    pos = bisect.bisect_left(keys, pc)
    return any(idx[q][0] == "ldi:20" and idx[q][1].get("i20") == target
               for q in keys[max(0, pos - back):pos + 1])


def _ref_sites(keys, idx, target):
    """收集 `ldi:20 #target, rN` 且随后 4 条内以 call/call:d  indirect 调用的加载点。"""
    out = []
    for p in keys:
        m, v, _ = idx[p]
        if m != "ldi:20" or v.get("i20") != target:
            continue
        pos = bisect.bisect_left(keys, p)
        if any(idx[q][0] in ("call", "call:d")
               for q in keys[pos + 1:pos + 5]):
            out.append(p)
    return out


def static_checks(rep, out):
    keys, idx = _load()
    ops = _addr_ops(keys, idx, GATE92)
    sets = [p for p, _, _ in ops["set"]]
    clrs = [p for p, _, _ in ops["clr"]]
    tests = [p for p, _, _ in ops["test"]]
    ok_s1 = (sets == SET_SITES and clrs == CLR_SITES and tests == WAITER_TESTS)
    rep.check("静态 S1：全镜像 `[0x44C92]` bit7 基本块地址寄存器跟踪闭包："
              "置位 2 处（AF4CC/B81BA borh #8）、清零 6 处"
              "（AD996/AE55C/AF070/AF0DE/AF6F0/B6B42 bandh #7）、"
              "测试 5 处（ADED0/AEC58/AECFE/AEDD4/B7FFE btsth #8）",
              ok_s1, {"set": [hex(p) for p in sets], "clr": [hex(p) for p in clrs],
                      "test": [hex(p) for p in tests]})
    out["s1_ops"] = {"set": [hex(p) for p in sets], "clr": [hex(p) for p in clrs],
                     "test": [hex(p) for p in tests]}

    # S2：5 处 bit7 测试与 R183 的 5 处 wai_flg(10,0x4400,2) 1:1 对应
    pairs = []
    for t, w in zip(WAITER_TESTS, WAITER_FLAG10):
        pos = bisect.bisect_left(keys, t)
        has_4400 = any(idx[q][0] == "ldi:20" and idx[q][1].get("i20") == 0x4400
                       for q in keys[pos:pos + 24])
        has_wait = (idx[w][0] == "int" and idx[w][1].get("u8") == 64)
        pairs.append({"test": hex(t), "wait": hex(w), "has_4400": has_4400, "has_wait": has_wait})
    ok_s2 = (len(pairs) == 5 and all(x["has_4400"] and x["has_wait"] for x in pairs))
    rep.check("静态 S2：5 处 `[0x44C92]` bit7 测试与 R183 的 5 处 "
              "`wai_flg(10,0x4400,2)`（ADEF6/AEC6A/AED10/AEDE6/B8010）1:1 匹配，"
              "bit7 是全部 5 个并列等待者的共同外门",
              ok_s2, pairs)
    out["s2_pairs"] = pairs

    # S3：掩码口径核对（insns-impl.c）+ 纯函数门控与反事实
    impl = IMPL.read_text(encoding="utf-8")
    mask_ok = ("(uint32_t)(a->u4 | 0xF0)" in impl
               and "(uint32_t)((a->u4 << 4) | 0x0F)" in impl
               and "(uint32_t)((a->u4 << 4) & 0xFF)" in impl)
    borh_mask = (8 << 4) & 0xFF
    bandh_mask = ((7 << 4) | 0x0F) & 0xFF
    btsth_mask = (8 << 4) & 0xFF
    v = 0x40
    v |= borh_mask
    passes = (v & btsth_mask) != 0
    v &= bandh_mask
    blocked = (v & btsth_mask) == 0
    ok_s3 = (mask_ok and borh_mask == 0x80 and bandh_mask == 0x7F
             and btsth_mask == 0x80 and passes and blocked)
    rep.check("静态 S3：QEMU `insns-impl.c` 掩码口径 borh #8=0x80 / "
              "bandh #7=0x7F / btsth #8=0x80；纯函数 0x40→0xC0 放行、"
              "→0x40 不放行（非恒真，反事实置位可翻真）",
              ok_s3, {"borh": hex(borh_mask), "bandh": hex(bandh_mask),
                      "btsth": hex(btsth_mask), "passes": passes, "blocked": blocked})

    # S4：bit7 置位/清零函数的调用者闭包
    c_set_a = _ref_sites(keys, idx, 0xAF4A6)
    c_set_b = _ref_sites(keys, idx, 0xB81A0)
    c_clr = _ref_sites(keys, idx, 0xAF5E2)
    ok_s4 = (c_set_a == [0xAE0FA] and c_set_b == []
             and sorted(c_clr) == [0xADE20, 0xAE09E, 0xB81CE]
             and _near_ldi20(keys, idx, PC_B7_SET_B, GATE92)
             and idx[PC_B7_SET_B][0] == "borh" and idx[PC_B7_SET_B][1].get("u4") == 8
             and idx[PC_B7_CLR_LIVE][0] == "bandh"
             and idx[PC_B7_CLR_LIVE][1].get("u4") == 7
             and _near_ldi20(keys, idx, PC_B7_CLR_LIVE, 0x44C90, 140))
    rep.check("静态 S4：0xAF4CC 属 0xAF4A6（唯一调用者 0xAE0FA/D582 状态回调），"
              "0xAF6F0 属 0xAF5E2（调用者 0xADE20/0xAE09E/0xB81CE），"
              "动态活跃清零者 0xAE55C 以 0xAE4CA 的 #0x44C90+2 为址，"
              "0xB81BA 直接以 #0x44C92 置 bit7",
              ok_s4, {"af4a6_callers": [hex(p) for p in c_set_a],
                      "b81a0_callers": [hex(p) for p in c_set_b],
                      "af5e2_callers": [hex(p) for p in c_clr]})
    out["s4_callers"] = {"af4a6": [hex(p) for p in c_set_a],
                         "b81a0": [hex(p) for p in c_set_b],
                         "af5e2": [hex(p) for p in c_clr]}

    # S5：writer1 前门与 [0x3F3FE] bit1 自然源锚点复核
    chain = [(PC_BIT7_TEST, "btsth", 8), (PC_B7_PASS, "ldi:20", ADDR3F),
             (PC_B1_TEST, "btstl", 2), (PC_SET1, "borl", 2), (PC_CLR1, "bandl", 0xD)]
    ok_s5 = all(idx[p][0] == m and idx[p][1].get("u4", idx[p][1].get("i20")) == u
                for p, m, u in chain)
    rep.check("静态 S5：writer1 前门 ADED0 btsth #8 → ADEDA ldi #0x3F3FE → "
              "ADEDE btstl #2，且 bit1 自然置位 AF376 borl #2 / 清零 AF432 bandl #D 成立",
              ok_s5, [(hex(p), idx[p][0], idx[p][1]) for p, _, _ in chain])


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


def _run(label, stw_addr, stw_len, tick48, runtime=RUNTIME):
    wb = dict(p147.ZERO_W_B)
    if tick48:
        wb.pop("D300_TIMER_TICK", None)
        wb.pop("D300_CF", None)
        wb["D300_B_TICK48"] = "1"
    else:
        wb.update(p154.TICK_ENV)
    wa = dict(p147.ZERO_W_A)
    wa["D300_A_D582"] = "1"
    wa["D300_A_DMA208"] = "1"
    wa["D300_A_DMA208_DELAY_US"] = "20000"
    ag = p154._a_globals(PC_B7_PASS, "g4b")
    ag = ["fr-cpu.reglog-max=%d" % REG_MAX if x == "fr-cpu.reglog-max=16" else x for x in ag]
    ag += ["-global", "fr-cpu.reglog-on-pc2=0x%X" % PC_BIT7_TEST,
           "-global", "fr-cpu.reglog-on-pc3=0x%X" % PC_SET1,
           "-global", "fr-cpu.stw-addr=0x%X" % stw_addr,
           "-global", "fr-cpu.stw-len=%d" % stw_len,
           "-global", "fr-cpu.stw-max=%d" % STW_MAX]
    bg = ["-global", "fr-cpu.reglog-on-pc=0x19EAA6", "-global", "fr-cpu.reglog-max=32"]
    r = None
    for _ in range(2):
        b = SpiDuplexBridge(p154.QEMU, p154.FWA, str(REPO / "data" / "B3000111.bin"),
                            runtime_b=runtime, reg_pc="0x%X" % PC_B7_PASS,
                            a_globals=ag, b_globals=bg, watch_a=wa, watch_b=wb)
        r = b.run(label=label)
        if (r.get("phase") == "spi" and r.get("error") is None
                and Path(r["a_log"]).is_file()):
            break
    alines = Path(r["a_log"]).read_text(encoding="utf-8", errors="replace").splitlines()
    blines = Path(r["b_log"]).read_text(encoding="utf-8", errors="replace").splitlines()
    stw = sorted([e for e in p155._stw_events(alines) if e["addr"] == stw_addr],
                 key=lambda e: e["steps"])
    regs = sorted([e for e in _reg_events(alines)
                   if e["pc"] in (PC_B7_PASS, PC_BIT7_TEST, PC_SET1)],
                  key=lambda e: e["steps"])
    b_cmd09 = sum(1 for e in _reg_events(blines) if e["pc"] == 0x19EAA6)
    return {"label": label, "tick48": tick48, "stw_addr": hex(stw_addr),
            "phase": r.get("phase"), "error": r.get("error"), "b_count": r.get("b_count"),
            "b_cmd09": b_cmd09, "stw": stw, "regs": regs}


def _off_run(label):
    wb = dict(p147.ZERO_W_B)
    wb.pop("D300_TIMER_TICK", None)
    wb.pop("D300_CF", None)
    wb["D300_B_TICK48"] = "1"
    wa = dict(p147.ZERO_W_A)
    wa["D300_A_D582"] = "1"
    wa["D300_A_DMA208"] = "1"
    wa["D300_A_DMA208_DELAY_US"] = "20000"
    raw = p154._a_globals(PC_B7_PASS, "g4b")
    pairs = list(zip(raw[0::2], raw[1::2]))
    ag = [x for pair in pairs
          if not (pair[1].startswith("fr-cpu.reglog-on-pc=")
                  or pair[1].startswith("fr-cpu.reglog-max="))
          for x in pair]
    ag += ["-global", "fr-cpu.reglog-on-pc=0", "-global", "fr-cpu.reglog-max=0"]
    b = SpiDuplexBridge(p154.QEMU, p154.FWA, str(REPO / "data" / "B3000111.bin"),
                        runtime_b=5.0, reg_pc="0x%X" % PC_B7_PASS,
                        a_globals=ag, watch_a=wa, watch_b=wb)
    r = b.run(label=label)
    lines = Path(r["a_log"]).read_text(encoding="utf-8", errors="replace").splitlines()
    return {"label": label, "phase": r.get("phase"), "error": r.get("error"),
            "b_count": r.get("b_count"),
            "reg_n": sum(1 for ln in lines if "FR: REG" in ln),
            "stw_n": sum(1 for ln in lines if "FR-STW" in ln)}


def _summarize(r, mask, bit):
    ev = r["stw"]
    init = ev[0]["old"] if ev else 0
    sets = [e for e in ev if (e["old"] & bit) == 0 and (e["new"] & bit) != 0]
    clrs = [e for e in ev if (e["old"] & bit) != 0 and (e["new"] & bit) == 0]
    chk = [e for e in r["regs"] if e["pc"] == PC_B7_PASS]
    b7test = [e for e in r["regs"] if e["pc"] == PC_BIT7_TEST]
    pulses = [e for e in r["regs"] if e["pc"] == PC_SET1]
    chk_bit = sum(1 for e in chk if (_state_at(ev, e["steps"], init) & bit) != 0)
    pulse_bit = sum(1 for e in pulses if (_state_at(ev, e["steps"], init) & bit) != 0)
    return {"label": r["label"], "tick48": r["tick48"], "stw_addr": r["stw_addr"],
            "phase": r["phase"], "error": r["error"], "b_count": r["b_count"],
            "b_cmd09": r["b_cmd09"], "stw_n": len(ev),
            "bit_sets": len(sets), "bit_clrs": len(clrs),
            "set_pcs": sorted({hex(e["pc"]) for e in sets}),
            "clr_pcs": sorted({hex(e["pc"]) for e in clrs}),
            "b7_tests": len(b7test), "checkpoints": len(chk),
            "checkpoints_bit": chk_bit, "set1_hits": len(pulses),
            "set1_bit_at_hit": pulse_bit,
            "first_checkpoint": chk[0]["steps"] if chk else None,
            "last_checkpoint": chk[-1]["steps"] if chk else None,
            "first_pulse": pulses[0]["steps"] if pulses else None,
            "last_pulse": pulses[-1]["steps"] if pulses else None}


def dynamic_checks(rep, out):
    print("== 动态 90 s × 3（D300_B_TICK48 自然 tick + R191 g4b 延窗）+ 5 s 默认关 ==", flush=True)
    cases = [("tick48_92", GATE92, 1, True),
             ("tick48_3f", ADDR3F, 2, True),
             ("g4b_long_3f", ADDR3F, 2, False)]
    with ThreadPoolExecutor(max_workers=3) as ex:
        futs = [(c[0], ex.submit(_run, *c)) for c in cases]
        raw = {k: f.result() for k, f in futs}
    out["runs"] = []
    for k, r in raw.items():
        mask, bit = (GATE92, BIT7) if k == "tick48_92" else (ADDR3F, BIT1)
        out["runs"].append(_summarize(r, mask, bit))
    off = _off_run("off")
    out["off"] = off
    s = {x["label"]: x for x in out["runs"]}
    a, b, c = s["tick48_92"], s["tick48_3f"], s["g4b_long_3f"]

    ok_d1 = all(x["phase"] == "spi" and x["error"] is None and (x["b_count"] or 0) >= 500
                and x["checkpoints"] >= 100 for x in (a, b, c))
    rep.check("动态 D1：3 次 90 s 同运行全部 phase=spi/error=None/b_count>=500，"
              "且 0xADEDA 检查点均>=100",
              ok_d1, [(x["label"], x["phase"], x["b_count"], x["checkpoints"]) for x in (a, b, c)])

    ok_d2 = (a["tick48"] and b["tick48"] and a["b_cmd09"] >= 1 and b["b_cmd09"] >= 1
             and not c["tick48"])
    rep.check("动态 D2：两个 R185 底座运行不开 D300_TIMER_TICK/D300_CF，"
              "仅 D300_B_TICK48=1 即自然驱动 B cmd09（0x19EAA6）命中",
              ok_d2, {"tick48_cmd09": [a["b_cmd09"], b["b_cmd09"]], "g4b_cmd09": c["b_cmd09"]})

    ok_d3 = (a["b7_tests"] > 0 and a["checkpoints"] > 0
             and a["checkpoints_bit"] == a["checkpoints"])
    rep.check("动态 D3：D300_B_TICK48 底座下 0xADED0 反复求值 `[0x44C92]` bit7，"
              "且全部 0xADEDA 检查点 bit7=1 → 外门自然满足，非 writer1 阻塞",
              ok_d3, {"b7_tests": a["b7_tests"], "adeda": a["checkpoints"],
                      "adeda_bit7_1": a["checkpoints_bit"]})

    allowed_set = {hex(p) for p in SET_SITES}
    allowed_clr = {hex(p) for p in CLR_SITES}
    ok_d4 = (a["bit_sets"] >= 1 and a["bit_clrs"] >= 1
             and set(a["set_pcs"]).issubset(allowed_set)
             and set(a["clr_pcs"]).issubset(allowed_clr))
    rep.check("动态 D4：非扰动 stw 0x44C92 的自然 bit7 置位/清零全部落在静态闭包内"
              "（实测活跃置位者 AF4CC、活跃清零者 AE55C，非仅静态闭包中的 AF6F0）",
              ok_d4, {"sets": a["bit_sets"], "clrs": a["bit_clrs"],
                      "set_pcs": a["set_pcs"], "clr_pcs": a["clr_pcs"]})

    pulses = b["set1_hits"] + c["set1_hits"]
    chk_b1 = b["checkpoints_bit"] + c["checkpoints_bit"]
    ok_d5 = (pulses >= 1 and chk_b1 == 0
             and b["checkpoints_bit"] == 0 and c["checkpoints_bit"] == 0)
    rep.check("动态 D5（与 R197 交叉互证）：把 R191 窗口由 60 s 延长至 90 s 并换 "
              "D300_B_TICK48 自然 tick 源后，0xAF376 自然 bit1 脉冲仍存在，"
              "但全部 0xADEDA 检查点 bit1 仍为 0（错开不消失）",
              ok_d5, {"tick48_pulse": b["set1_hits"], "g4b_pulse": c["set1_hits"],
                      "tick48_chk": b["checkpoints"], "g4b_chk": c["checkpoints"],
                      "bit1_at_checkpoint": chk_b1,
                      "pulse_steps": [b["first_pulse"], c["first_pulse"]]})

    ok_d6 = (off["phase"] == "spi" and off["error"] is None
             and off["reg_n"] == 0 and off["stw_n"] == 0)
    rep.check("动态 D6（默认关）：5 s 无 stw/reglog 时 FR-STW=0 / FR: REG=0",
              ok_d6, {"reg_n": off["reg_n"], "stw_n": off["stw_n"]})

    rep.check("汇总：静态 5 + 动态 6 全通过", rep.failed == 0,
              {"passed": rep.passed, "failed": rep.failed})


def main():
    rep = Reporter()
    out = {"round": 198, "source": "probe_r198_writer1_44c92_bit7_gate_closure.py"}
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
