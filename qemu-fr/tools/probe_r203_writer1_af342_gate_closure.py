#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 203（P1 §1，承接 R191/R195/R197/R198）：writer1 门控字节的
全镜像静态写者闭包与同运行动态门态取证，检出并勘误两项历史口径：
  * R191 将 `0xAF342` 四门字节表述为 `0xAF372` 上游门，但 `0xAF342` 实为
    `0x8D392 call @r12→0xAF30A` 路径尾块并以 `0xAF370 ret` 与 `0xAF372` 隔开；
  * R184/R195 称 `[0x44C90].bit1` 全镜像无固件置位写者，实际存在
    `0xB5846 call @r12→0xB6984` 间接调用链内 4 处 `borl #2 @r5(=0x44C90)`，
    并由调用者 `0xB5848 btstl #2 @r9(=0x44C90)` 消费；R195 的 +0x60 字节
    窗口漏扫间接 callee 导致假阴性。运行期 bit1 恒 0 系该路径休眠+活跃清零。

本轮仅用 `emu/fr_emu.py` 派生解码表（probe_r129.load_sites）、QEMU
`insns-impl.c` 掩码口径与既有只读 QEMU 调试属性（stw/reglog）做确定性取证；
不改 C/H/默认 env、不写自然 RAM、不伪造 IRQ/flag/poke，不宣称自然打通。

运行：
    python3 -u qemu-fr/tools/probe_r203_writer1_af342_gate_closure.py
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
import probe_r191_writer1_3f3fe_bit1_pulse_window as p191  # noqa: E402
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402

FW = REPO / "data" / "A3000111.bin"
IMPL = REPO / "qemu-fr" / "target" / "fr" / "insns-impl.c"
ART = REPO / "results" / "analysis" / "artifacts" / "r203_writer1_af342_gate_closure"
OUT = ART / "r203_writer1_af342_gate_closure.json"

GATE90 = 0x44C90      # bit3 (0x08) / bit0 (0x01) / bit1 (0x02, R184/R195)
GATEDE = 0x458DE      # bit7 (0x80)
GATE67 = 0x3F767      # ldub == 0 门
ADDR3F = 0x3F3FE      # bit1 自然脉冲目标
PC_GATE = 0xAF342     # ld @(r8) 入口块
PC_T_B3 = 0xAF34C     # btstl #8 @r4 (0x44C90)
PC_T_B0 = 0xAF350     # btstl #1 @r4 (0x44C90)
PC_T_DE = 0xAF354     # btsth #8 @r5 (0x458DE)
PC_T_67 = 0xAF35E     # cmp #0, ldub @(0x3F767)
PC_PASS = 0xAF362     # bandh #7 @r5 + int #64 (set_flg 路径)
PC_SET1 = 0xAF376     # borl #2 @[0x3F3FE]
PC_CLR1 = 0xAF432     # bandl #D @[0x3F3FE]
PC_CHK = 0xADEDA      # writer1 检查点 ldi #0x3F3FE
PC_WAIT4000 = 0xAF648
CALL_AF372 = [0xAF0BE, 0xAF5D8, 0xAF750]
RUNTIME = 75.0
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
    """全镜像基本块地址寄存器前向跟踪：对目标字节的位操作/字节存取做闭包分类。
    与 R198 同口径：ret 清空、call/int 清 r0..r5、高半字节掩码按 insns-impl.c。"""
    regs = {}
    ops = {"set": [], "clr": [], "test": [], "byte_read": [], "byte_write": []}
    for pc in keys:
        m, v, _ = idx[pc]
        if m in ("ret", "ret:d", "reti"):
            regs = {}
            continue
        if m in ("call", "call:d", "int"):
            for r in range(6):
                regs.pop(r, None)
        ri = v.get("ri")
        # insns-impl.c: trans_ld/trans_ldub/trans_st/trans_stb 以 rj 为有效地址、ri 为数据寄存器；
        # 位操作指令以 ri 为地址寄存器。
        areg = v.get("rj") if m in ("ld", "ldub", "st", "stb", "lduh", "sth") else ri
        base = regs.get(areg) if areg is not None else None
        if base == target:
            u4 = v.get("u4", 0)
            lomask = (u4 | 0xF0) & 0xFF
            himask = (u4 << 4) & 0xFF
            if m == "borl":
                ops["set"].append((pc, m, u4, lomask))
            elif m == "bandl":
                ops["clr"].append((pc, m, u4, lomask))
            elif m == "btstl":
                ops["test"].append((pc, m, u4, lomask))
            elif m == "borh":
                ops["set"].append((pc, m, u4, himask))
            elif m == "bandh":
                ops["clr"].append((pc, m, u4, (u4 << 4) | 0x0F))
            elif m == "btsth":
                ops["test"].append((pc, m, u4, himask))
            elif m in ("stb", "ldub"):
                ops["byte_write" if m == "stb" else "byte_read"].append((pc, m, v))
        if m == "ldi:20" and ri is not None:
            regs[ri] = v.get("i20")
        elif m == "add" and ri is not None:
            off = v.get("u4", 0)
            off = off if off < 8 else off - 16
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
        elif m not in ("borl", "bandl", "btstl", "borh", "bandh", "btsth",
                       "beorl", "beorh") and ri is not None:
            regs.pop(ri, None)
    return ops


def _callers(idx, target):
    out = []
    for p, (m, v, s) in idx.items():
        if m in ("call", "call:d"):
            t = p129.rel_target(p, s, v)
            if t == target:
                out.append(p)
    return sorted(out)


def _branch_targets(idx, lo, hi):
    out = {}
    for p in range(lo, hi):
        if p not in idx:
            continue
        m, v, s = idx[p]
        if any(k.startswith("rel") for k in v):
            t = p129.rel_target(p, s, v)
            if t is not None:
                out[p] = (m, t)
    return out


def static_checks(rep, out):
    keys, idx = _load()
    # S1：0xAF342 门控块逐条指令与分支目标 + 0xAF372 三调用点
    gseq = [(hex(p), idx[p][0], idx[p][1]) for p in range(PC_GATE, 0xAF372) if p in idx]
    branches = _branch_targets(idx, PC_GATE, 0xAF372)
    ok_s1 = (
        idx[PC_GATE][0] == "ld" and idx[PC_GATE][1].get("ri") == 8
        and idx[0xAF344][1].get("i20") == GATE90
        and idx[0xAF348][1].get("i20") == GATEDE
        and idx[PC_T_B3][0] == "btstl" and idx[PC_T_B3][1].get("u4") == 8
        and idx[PC_T_B0][0] == "btstl" and idx[PC_T_B0][1].get("u4") == 1
        and idx[PC_T_DE][0] == "btsth" and idx[PC_T_DE][1].get("u4") == 8
        and idx[0xAF358][1].get("i20") == GATE67
        and idx[0xAF35C][0] == "ldub" and idx[PC_T_67][0] == "cmp"
        and idx[PC_PASS][0] == "bandh" and idx[PC_PASS][1].get("u4") == 7
        and idx[0xAF370][0] == "ret" and idx[PC_SET1][0] == "borl"
        and idx[PC_SET1][1].get("u4") == 2
        and branches.get(0xAF34E, (None, None))[1] == PC_PASS
        and branches.get(0xAF352, (None, None))[1] == PC_PASS
        and branches.get(0xAF356, (None, None))[1] == 0xAF370
        and branches.get(0xAF360, (None, None))[1] == 0xAF370
        and _callers(idx, 0xAF372) == CALL_AF372
        and not _callers(idx, PC_GATE)
    )
    rep.check("静态 S1：0xAF342 门控块（ld @r8 / [0x44C90] bit3|bit0 / "
              "[0x458DE] bit7 / [0x3F767]==0 → 0xAF362 放行并 bandh #7 清 "
              "[0x458DE].bit7；否则 0xAF370 ret）逐条与分支目标一致；"
              "0xAF342 无直接 call 站点、0xAF372 恰 3 个直接调用点",
              ok_s1, {"branches": {hex(k): (v[0], hex(v[1])) for k, v in branches.items()},
                      "af372_callers": [hex(p) for p in _callers(idx, 0xAF372)],
                      "af342_direct_callers": [hex(p) for p in _callers(idx, PC_GATE)]})
    out["s1_gate_seq"] = gseq
    out["s1_branches"] = {hex(k): (v[0], hex(v[1])) for k, v in branches.items()}

    # S2：掩码口径与四门纯函数谓词（含反事实翻转）
    impl = IMPL.read_text(encoding="utf-8")
    mask_ok = ("(uint32_t)(a->u4 | 0xF0)" in impl
               and "(uint32_t)((a->u4 << 4) & 0xFF)" in impl
               and "(uint32_t)((a->u4 << 4) | 0x0F)" in impl)

    def gate_pass(v90, vde, v67):
        return bool((v90 & 0x08) or (v90 & 0x01) or ((vde & 0x80) and v67 == 0))

    truth = {
        "all_zero": gate_pass(0x00, 0x00, 0x00),
        "bit3": gate_pass(0x08, 0x00, 0x01),
        "bit0": gate_pass(0x01, 0x00, 0x01),
        "de7_67zero": gate_pass(0x00, 0x80, 0x00),
        "de7_67nonzero": gate_pass(0x00, 0x80, 0x01),
        "de7_only": gate_pass(0x00, 0x80, 0x00),
    }
    clear_de7 = (0x80 & ((7 << 4) | 0x0F)) == 0
    ok_s2 = (mask_ok and clear_de7
             and not truth["all_zero"] and truth["bit3"] and truth["bit0"]
             and truth["de7_67zero"] and not truth["de7_67nonzero"])
    rep.check("静态 S2：QEMU 掩码口径 borl/bandl/btstl/borh/bandh/btsth 与 "
              "insns-impl.c 一致；纯函数四门谓词 (bit3|bit0)|(DE.bit7 & [3F767]==0) "
              "非恒真（全 0 阻断、单独三路各可放行、3F767!=0 阻断）且 bandh #7 清 DE.bit7",
              ok_s2, {"mask_ok": mask_ok, "clear_de7": clear_de7, "truth": truth})
    out["s2_truth"] = truth

    # S3：四个门控字节的全镜像写者/测试闭包
    o90 = _addr_ops(keys, idx, GATE90)
    ode = _addr_ops(keys, idx, GATEDE)
    o67 = _addr_ops(keys, idx, GATE67)
    def _fmt_ops(d):
        return {k: [hex(e[0]) for e in v] for k, v in d.items()}

    out["s3_closures"] = {"44C90": _fmt_ops(o90), "458DE": _fmt_ops(ode),
                          "3F767": _fmt_ops(o67)}
    # 位过滤：只统计对目标位有实际影响（置 1 / 清 0 / 测试该位）的操作
    def _bit_ops(ops, bit):
        s = sorted({hex(p) for p, m, u4, mask in ops["set"] if mask & bit})
        c = sorted({hex(p) for p, m, u4, mask in ops["clr"] if not (mask & bit)})
        t = sorted({hex(p) for p, m, u4, mask in ops["test"] if mask & bit})
        return {"set": s, "clr": c, "test": t}

    b3 = _bit_ops(o90, 0x08)
    b0 = _bit_ops(o90, 0x01)
    b1 = _bit_ops(o90, 0x02)
    bde = _bit_ops(ode, 0x80)
    rep.check("静态 S3：全镜像基本块地址寄存器跟踪闭合 [0x44C90] bit3/bit0/bit1、"
              "[0x458DE] bit7 的置位/清零/测试站点，以及 #0x3F767 字节引用集合",
              (bool(o90["set"] or o90["clr"] or o90["test"])
               and bool(ode["set"] or ode["clr"] or ode["test"])
               and bool(b3["test"] and b0["test"] and bde["test"] and b1["test"])),
              {"44C90.bit3": b3, "44C90.bit0": b0, "44C90.bit1": b1,
               "458DE.bit7": bde, "3F767_refs": out["s3_closures"]["3F767"]})
    out["s3_bit_ops"] = {"44C90.bit3": b3, "44C90.bit0": b0,
                         "44C90.bit1": b1, "458DE.bit7": bde}

    # S4：0xAF342 所属路径可达性（勘误 R191「0xAF342 门控 0xAF372」）
    imm_refs = [hex(p) for p in keys
                if idx[p][0] == "ldi:20" and idx[p][1].get("i20") == PC_GATE]
    raw_refs = []
    blob = FW.read_bytes()
    pat = PC_GATE.to_bytes(4, "big")
    off = blob.find(pat)
    while off >= 0:
        raw_refs.append(hex(0x80000 + off))
        off = blob.find(pat, off + 1)
    af30a_refs = [hex(p) for p in keys
                  if idx[p][0] == "ldi:20" and idx[p][1].get("i20") == 0xAF30A]
    ok_s4 = (not _callers(idx, PC_GATE) and not imm_refs and not raw_refs
             and af30a_refs == ["0x8d38e"]
             and idx[0x8D392][0] == "call" and idx[0x8D392][1].get("ri") == 12
             and idx[0xAF36E][0] == "int" and idx[0xAF36E][1].get("u8") == 64
             and idx[0xAF364][1].get("i8") == 10 and idx[0xAF366][1].get("i20") == 0x2000
             and idx[0xAF370][0] == "ret")
    rep.check("静态 S4（勘误 R191）：0xAF342 全镜像 0 直接 call/分支/立即数/函数指针引用，"
              "属 0x8D392 call @r12→0xAF30A 路径尾块并 0xAF370 ret 返回；"
              "0xAF36E int #0x40 以 r4=10/r5=0x2000 调 sys_set_flg(10,0x2000)，"
              "与 0xAF372 三调用点（0xAF0BE/0xAF5D8/0xAF750）之间无直接控制流，"
              "故四门字节不应再表述为「0xAF372 上游门」",
              ok_s4, {"af342_direct_callers": [hex(p) for p in _callers(idx, PC_GATE)],
                      "ldi_refs": imm_refs, "raw_ptr_refs": raw_refs,
                      "af30a_ldi_refs": af30a_refs, "set_flg": "set_flg(10,0x2000)"})
    out["s4_af342_refs"] = {"direct_callers": [hex(p) for p in _callers(idx, PC_GATE)],
                            "ldi_refs": imm_refs, "raw_ptr_refs": raw_refs,
                            "af30a_ldi_refs": af30a_refs}

    # S5：[0x44C90].bit1 静态置位写者闭包（勘误 R184/R195「全镜像无固件写者」）
    b1_setters = b1["set"]
    b1_clearers = b1["clr"]
    b1_tests = b1["test"]
    b6984_setters = ["0xb6a4c", "0xb6a5a", "0xb6a72", "0xb6aa8"]
    ok_s5 = (b1_setters == b6984_setters
             and "0xb6a2a" in b1_clearers and "0xb6a50" in b1_clearers
             and "0xb5848" in b1_tests
             and idx[0xB5842][0] == "ldi:20" and idx[0xB5842][1].get("i20") == 0xB6984
             and idx[0xB5846][0] == "call" and idx[0xB5846][1].get("ri") == 12
             and idx[0xB5800][0] == "ldi:20" and idx[0xB5800][1].get("i20") == GATE90
             and idx[0xB5800][1].get("ri") == 9
             and idx[0xB698A][0] == "ldi:20" and idx[0xB698A][1].get("i20") == GATE90
             and idx[0xB698A][1].get("ri") == 5
             and all(idx[int(p, 16)][0] == "borl" and idx[int(p, 16)][1].get("u4") == 2
                     and idx[int(p, 16)][1].get("ri") == 5 for p in b6984_setters))
    rep.check("静态 S5（勘误 R184/R195）：[0x44C90].bit1 存在 4 处真实固件置位点 "
              "0xB6A4C/0xB6A5A/0xB6A72/0xB6AA8（borl #2 @r5，r5=0x44C90），"
              "位于 0xB5846 call @r12→0xB6984 间接调用目标内；调用者 0xB57F8 以 r9=0x44C90 "
              "在 0xB5848 btstl #2 消费该位；R195 +0x60 字节窗口漏扫间接 callee 致假阴性",
              ok_s5, {"bit1_set": b1_setters, "bit1_clr": b1_clearers,
                      "bit1_test": b1_tests, "indirect_call": "0xB5846 -> 0xB6984"})
    out["s5_bit1_closure"] = {"set": b1_setters, "clr": b1_clearers, "test": b1_tests}


def _reg_events(lines):
    out = []
    for line in lines:
        m = p124.REG_RE.search(line)
        if not m:
            continue
        regs = {int(k): int(v, 16) for k, v in p124.REG_KV.findall(m.group(3))}
        out.append({"pc": int(m.group(1), 16), "steps": int(m.group(5)),
                    "regs": {k: regs.get(k) for k in (0, 4, 5, 6, 7, 8, 12)}})
    return out


def _run(label, stw_addr, reg_pcs, tick48=True, runtime=RUNTIME):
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
    ag = p154._a_globals(reg_pcs[0], "g4b")
    ag = ["fr-cpu.reglog-max=%d" % REG_MAX if x == "fr-cpu.reglog-max=16" else x for x in ag]
    ag += ["-global", "fr-cpu.reglog-on-pc2=0x%X" % reg_pcs[1],
           "-global", "fr-cpu.reglog-on-pc3=0x%X" % reg_pcs[2],
           "-global", "fr-cpu.stw-addr=0x%X" % stw_addr,
           "-global", "fr-cpu.stw-len=1", "-global", "fr-cpu.stw-max=%d" % STW_MAX]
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
    stw = sorted([e for e in p155._stw_events(alines) if e["addr"] == stw_addr],
                 key=lambda e: e["steps"])
    regs = sorted([e for e in _reg_events(alines) if e["pc"] in reg_pcs],
                  key=lambda e: e["steps"])
    b_cmd09 = sum(1 for e in _reg_events(blines) if e["pc"] == 0x19EAA6)
    return {"label": label, "tick48": tick48, "stw_addr": hex(stw_addr),
            "reg_pcs": [hex(p) for p in reg_pcs],
            "phase": r.get("phase"), "error": r.get("error"), "b_count": r.get("b_count"),
            "b_cmd09": b_cmd09, "stw": stw, "regs": regs}


def _off_run(label):
    wb = dict(p147.ZERO_W_B)
    wb.pop("D300_TIMER_TICK", None)
    wb.pop("D300_CF", None)
    wb["D300_B_TICK48"] = "1"
    wa = dict(p147.ZERO_W_A)
    raw = p154._a_globals(PC_SET1, "g4b")
    pairs = list(zip(raw[0::2], raw[1::2]))
    ag = [x for pair in pairs
          if not (pair[1].startswith("fr-cpu.reglog-on-pc=")
                  or pair[1].startswith("fr-cpu.reglog-max="))
          for x in pair]
    ag += ["-global", "fr-cpu.reglog-on-pc=0", "-global", "fr-cpu.reglog-max=0"]
    b = SpiDuplexBridge(p154.QEMU, p154.FWA, str(REPO / "data" / "B3000111.bin"),
                        runtime_b=5.0, reg_pc="0x%X" % PC_SET1,
                        a_globals=ag, watch_a=wa, watch_b=wb)
    r = b.run(label=label)
    lines = Path(r["a_log"]).read_text(encoding="utf-8", errors="replace").splitlines()
    return {"label": label, "phase": r.get("phase"), "error": r.get("error"),
            "b_count": r.get("b_count"),
            "reg_n": sum(1 for ln in lines if "FR: REG" in ln),
            "stw_n": sum(1 for ln in lines if "FR-STW" in ln)}


def _state_at(events, step):
    lo, hi = 0, len(events)
    while lo < hi:
        mid = (lo + hi) // 2
        if events[mid]["steps"] <= step:
            lo = mid + 1
        else:
            hi = mid
    return events[lo - 1]["new"] if lo > 0 else 0


def _summarize(r, bit):
    ev = r["stw"]
    sets = [e for e in ev if (e["old"] & bit) == 0 and (e["new"] & bit) != 0]
    clrs = [e for e in ev if (e["old"] & bit) != 0 and (e["new"] & bit) == 0]
    nonzero = [e for e in ev if e["new"] != 0]
    from collections import Counter
    return {"label": r["label"], "tick48": r["tick48"], "stw_addr": r["stw_addr"],
            "reg_pcs": r["reg_pcs"],
            "phase": r["phase"], "error": r["error"], "b_count": r["b_count"],
            "b_cmd09": r["b_cmd09"], "stw_n": len(ev), "nonzero_writes": len(nonzero),
            "bit_sets": len(sets), "bit_clrs": len(clrs),
            "set_pcs": sorted({hex(e["pc"]) for e in sets}),
            "clr_pcs": sorted({hex(e["pc"]) for e in clrs}),
            "nonzero_pcs": Counter(hex(e["pc"]) for e in nonzero).most_common(12),
            "new_values": Counter(e["new"] for e in nonzero).most_common(12),
            "reg_counts": {hex(p): sum(1 for e in r["regs"] if e["pc"] == p)
                           for p in sorted({e["pc"] for e in r["regs"]})},
            "reg_samples": [{"pc": hex(e["pc"]), "steps": e["steps"], "regs": e["regs"]}
                            for e in r["regs"][:4]]}


def dynamic_checks(rep, out):
    print("== 动态 75 s × 4（D300_B_TICK48 自然 tick + 四字节 stw + 三 PC reglog）+ 5 s 默认关 ==",
          flush=True)
    cases = [("r203_90_b1", GATE90, 0x02, (0xB6A4C, 0xB5848, 0xAF376)),
             ("r203_de_b7", GATEDE, 0x80, (0xAF34C, 0xAF354, 0xAF35C)),
             ("r203_3f_b1", ADDR3F, 0x02, (0xAF376, 0xAF432, PC_CHK)),
             ("r203_67_z", GATE67, 0xFF, (0xAF376, 0xAF432, PC_CHK))]
    with ThreadPoolExecutor(max_workers=4) as ex:
        futs = [(c[0], ex.submit(_run, c[0], c[1], c[3], True)) for c in cases]
        raw = {k: f.result() for k, f in futs}
    out["runs"] = [_summarize(raw[k], bit) for k, _, bit, _ in cases]
    off = _off_run("r203_off")
    out["off"] = off
    s = {x["label"]: x for x in out["runs"]}
    a, b, c, d = (s["r203_90_b1"], s["r203_de_b7"],
                  s["r203_3f_b1"], s["r203_67_z"])

    ok_d1 = all(x["phase"] == "spi" and x["error"] is None
                and (x["b_count"] or 0) >= 500 for x in (a, b, c, d))
    rep.check("动态 D1：4 次 75 s 同运行全部 phase=spi/error=None/b_count>=500"
              "（D300_B_TICK48 底座，无 D300_TIMER_TICK/D300_CF）",
              ok_d1, [(x["label"], x["phase"], x["b_count"], x["b_cmd09"])
                      for x in (a, b, c, d)])

    ok_d2 = (a["reg_counts"].get(hex(0xB6A4C), 0) == 0
             and a["reg_counts"].get(hex(0xB5848), 0) == 0
             and a["bit_sets"] == 0 and a["stw_n"] >= 1000
             and any(pc == "0xae564" for pc, _ in a["nonzero_pcs"]))
    rep.check("动态 D2（R184/R195 运行期口径成立、静态口径已勘误）：75 s 下 "
              "0xB6A4C 静态 bit1 置位点与 0xB5848 消费者均 0 命中、[0x44C90].bit1 置位 0 次，"
              "而活跃清零者 0xAE564 bandl #D 持续执行 → bit1 恒 0 系间接调用路径未激活"
              "而非全镜像无固件写者",
              ok_d2, {"reg_counts": a["reg_counts"], "bit_sets": a["bit_sets"],
                      "stw_n": a["stw_n"], "nonzero_pcs": a["nonzero_pcs"][:8]})

    ok_d3 = (b["stw_n"] == 0 and not b["reg_counts"])
    rep.check("动态 D3：0xAF30A/0xAF342 路径在 g4b+tick48 底座休眠"
              "（[0x458DE] 0 写、0xAF34C/0xAF354/0xAF35C 0 命中），"
              "与静态 S4「0xAF342 非 0xAF372 直接上游」一致",
              ok_d3, {"stw_n": b["stw_n"], "reg_counts": b["reg_counts"]})

    pulses = c["reg_counts"].get(hex(PC_SET1), 0) + d["reg_counts"].get(hex(PC_SET1), 0)
    chk_c = c["reg_counts"].get(hex(PC_CHK), 0)
    chk_d = d["reg_counts"].get(hex(PC_CHK), 0)
    ok_d4 = (chk_c >= 100 and chk_d >= 100 and d["new_values"] == []
             and pulses >= 1)
    rep.check("动态 D4：0xADEDA 检查点充足（c/d 均>=100）、[0x3F767] 无非零写"
              "且 0xAF376 自然 bit1 脉冲在双运行中共现（稀疏、不保证单次必现）",
              ok_d4, {"pulses": pulses, "chk": [chk_c, chk_d],
                      "67_new_values": d["new_values"],
                      "3f_reg_counts": c["reg_counts"], "67_reg_counts": d["reg_counts"]})

    ok_d5 = (off["phase"] == "spi" and off["error"] is None
             and off["reg_n"] == 0 and off["stw_n"] == 0)
    rep.check("动态 D5（默认关）：5 s 无 stw/reglog 时 FR-STW=0 / FR: REG=0",
              ok_d5, {"reg_n": off["reg_n"], "stw_n": off["stw_n"]})

    rep.check("汇总：静态 5 + 动态 5 全通过", rep.failed == 0,
              {"passed": rep.passed, "failed": rep.failed})


def main():
    rep = Reporter()
    out = {"round": 203, "source": "probe_r203_writer1_af342_gate_closure.py"}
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
