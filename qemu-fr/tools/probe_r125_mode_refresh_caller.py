#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r125_mode_refresh_caller.py — Round 125（P1 §1：定位 0x0A1798 状态拷贝链的唯一调用者——
模式刷新调度器 0x0A156C 的调用点 0x098990、调用者函数 0x098924、上层 0x0988E0 与 Task5 派发门
[0x46636].bit7；并用非扰动 stw/reglog 抓 RP 与两次调用时序）

Round 124 把 G1 上游的瓶颈定位为「[0x3F8D0] 自然升到 0xBE 后无人重入 0x0A1798」。本轮静态+动态
把「谁能重入 0x0A1798」整条调用链钉死：

  - 静态（A 镜像全量解码扫描）：
      * 0x0A1798 无任何 ldi:20 直接引用（0 处）——只能经调度器 0x0A156C 到达；
      * 0x0A156C 全镜像 ldi:20 引用恰 **1 处**：`0x09898C ldi:20 #0x0A156C,r12` + `0x098990 call @r12`
        （RP = 0x098990+2 = **0x098992**）；
      * 0x0A156C 本身是一个顺序调度器：0x0A157C..0x0A158E 依次 call 9 个函数
        [0x0A1758, **0x0A1798**, **0x0A1A32**, 0x0A1B26, 0x0A1BD2, 0x0A1C40, 0x0A1C68, 0x0A1C90, 0x0A1D0C]
        （其中 0x0A1798=链1 门函数、0x0A1A32=链2 门函数；`call rel12` 目标 = pc+2+rel12*2）；
      * 调用点所在函数 0x098924（prologue `stm1; st rp,@-r15; enter #3`）由 `0x0988E2 call rel12=0x20`
        唯一调用；该函数在 0x098936 先 `ldi:20 #0x0A62D8,r12; call @r12`（G1 flag4 0x2000 模块入口），
        再经 0x09893C.. 一连串模式字节判定后才到 0x09898C 调用调度器；
      * 0x0988E0 全镜像 ldi:20 引用恰 2 处：`0x08C4B4` 与 `0x08C5CA`（Task5 消息派发 0x08C486 段），
        两处前置门均为 `btsth #8,[r14-6]`（掩码 0x80 = [0x46636].bit7，Round 120 已证纯默认 `[0x46636]=0x80`），
        `beq` 目标跳过 `ldi #0x0988E0; call @r12`。

  - 动态（真实双机，方案 B + evtat G1+G2；沿用既有默认关只读观测 stw/reglog）：
      D1 方案 B + `stw 0x46614 len4` + `reglog-on-pc=0x0A156C`：栈顶槽 0x46614 上 `pc=0x0A156C` 的
        `st rp,@-r15` 逐条 new=**0x098992**，条数 == 调度器命中数（2）；窗口内其余 20 条写来自其它 prologue
        （0x08E170/0x08E60C/0x0989C6/0x099802/...）→ 过滤 pc 非空转。
      D2 方案 B + `reglog-on-pc=0x098990`：调用点恰 2 次、每次 r12=0x0A156C。
      D3 方案 B + `reglog-on-pc=0x098936`：同一函数内 G1 模块入口 `0x0A62D8` 的 call 点也恰 2 次、r12=0x0A62D8。
      D4 base（无 SPI_GATE）+ `stw 0x46614` + `reglog 0x0A156C`：同样 2 次、new 同为 0x098992（调用点与
        配置无关）；与 D1 的差别只在 b_count/phase（base 206 vs 方案 B 375）。
      D5 方案 B + `stw 0x3F8D0 len1` + `reglog 0x0A156C`（同运行）：调度器两次（r12=0x0A156C）都早于
        [0x3F8D0] 首次带 bit7 的 0x9E 与首次带 bit5 的 0xBE（运行末值 0xBE）；第二次调度器命中后 28 步
        由 0x0A1794 bandl 清 bit1（调度器首个 callee 0x0A1758 的尾段）→ 时序闭合。

诚实边界：SPI_GATE/TX_ZERO_ACK/RXGATE/FRAME 仍为默认关诊断旋钮；G1/G2 仍由 evtat 注入。本轮未改 C/H、
未新增环境变量、默认路径逐字节零改动、不伪造上游事件。未引入新的外部开源项目。

退出码：0 全部 PASS；1 有 FAIL。
"""
import json
import os
import re
import shutil
import sys
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

from d300_ab_bridge import SpiDuplexBridge  # noqa: E402,F401  (确保桥接模块可导入)
sys.path.insert(0, os.path.join(REPO, "emu"))
from fr_emu import TABLE  # noqa: E402

import probe_r124_cmd05_payload_chain as p124  # noqa: E402

QEMU = os.environ.get("QEMU", shutil.which("qemu-system-fr")
                      or str(Path.home() / "qemu" / "build-fr" / "qemu-system-fr"))
FWA = os.path.join(REPO, "data", "A3000111.bin")
FWB = os.path.join(REPO, "data", "B3000111.bin")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r125_mode_refresh_caller"
JSON_OUT = ART / "r125_mode_refresh_caller.json"

A_BASE = 0x80000
DISPATCH_PC = 0x0A156C
CALLSITE_PC = 0x098990
RP_EXPECT = 0x098992
STACK_SLOT = 0x46614
G1_MODULE = 0x0A62D8


class Reporter:
    def __init__(self):
        self.passed = 0
        self.failed = 0
        self.records = []

    def check(self, name, ok, detail=""):
        ok = bool(ok)
        self.passed += int(ok)
        self.failed += int(not ok)
        d = detail if isinstance(detail, str) else json.dumps(detail, ensure_ascii=False)
        self.records.append({"name": name, "pass": ok, "detail": d[:2400]})
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}" + (f" :: {d[:300]}" if not ok else ""))

    def info(self, name, detail):
        d = detail if isinstance(detail, str) else json.dumps(detail, ensure_ascii=False)
        self.records.append({"name": name, "info": d[:2400]})


# ---------------- 静态解码辅助 ----------------

def _fw(path):
    with open(path, "rb") as f:
        return f.read()


def scan_ldi_refs(fw, base, targets, max_hits=16):
    """全镜像解码扫描：统计 ldi:20 立即数落入 targets 的站点。"""
    hits = {t: [] for t in targets}
    p = 0
    n = len(fw)
    while p < n:
        r = TABLE.decode(fw, p)
        if not r:
            p += 2
            continue
        mnem, _b, vals, size, _w = r
        if mnem == "ldi:20" and isinstance(vals.get("i20"), int) and vals["i20"] in hits:
            lst = hits[vals["i20"]]
            if len(lst) < max_hits:
                lst.append(base + p)
        p += size
    return hits


def scan_rel12_callers(fw, base, targets, max_hits=16):
    hits = {t: [] for t in targets}
    p = 0
    n = len(fw)
    while p < n:
        r = TABLE.decode(fw, p)
        if not r:
            p += 2
            continue
        mnem, _b, vals, size, _w = r
        if mnem in ("call", "call:d") and isinstance(vals.get("rel12"), int):
            pc = base + p
            t = pc + 2 + vals["rel12"] * 2
            if t in hits and len(hits[t]) < max_hits:
                hits[t].append(pc)
        p += size
    return hits


def dis(fw, base, addr):
    r = TABLE.decode(fw, addr - base)
    if not r:
        return None
    mnem, _b, vals, size, word = r
    return {"addr": addr, "mnem": mnem, "vals": vals, "size": size, "word": word}


def rel12_target(pc, rel12_val):
    """call/call:d：目标 = pc + 2 + rel12*2（translate.c trans_call）。"""
    return pc + 2 + rel12_val * 2


# ---------------- 纯函数 ----------------

def nib_mask(u4):
    """btsth/btstl 4 位立即数位操作掩码：h 结尾左移 4 位。"""
    return (u4 << 4) & 0xFF


def rp_value(call_pc, delayed=False):
    """call 的返回地址：call → pc+2；call:d → pc+4。"""
    return call_pc + (4 if delayed else 2)


def resolve_callsite(rp, decode_at):
    """给定压栈的返回地址 rp，反解唯一 call 调用点（decode_at(addr) → dict|None）；无解返回 None。"""
    cands = []
    for pc, delayed in ((rp - 2, False), (rp - 4, True)):
        r = decode_at(pc)
        if not r:
            continue
        if delayed:
            if r["mnem"] == "call:d":
                cands.append(pc)
        else:
            if r["mnem"] == "call":
                cands.append(pc)
    return cands[0] if len(cands) == 1 else None


def gate_invocations(dispatcher_calls):
    """调度器每被调用一次，内部串联的 9 个 callee 各执行一次（含 0x0A1798/0x0A1A32 两门函数）。"""
    return {"gate1_calls": int(dispatcher_calls), "gate2_calls": int(dispatcher_calls)}


def dispatcher_callees(fw, base, call_pcs):
    out = []
    for pc in call_pcs:
        r = dis(fw, base, pc)
        if r and r["mnem"] in ("call", "call:d") and isinstance(r["vals"].get("rel12"), int):
            out.append(rel12_target(pc, r["vals"]["rel12"]))
    return out


# ---------------- 静态/纯函数核验 ----------------

def static_checks(rep, st):
    fw = _fw(FWA)

    # S1 唯一引用 vs 零直接引用
    h = scan_ldi_refs(fw, A_BASE, [DISPATCH_PC, 0x0A1798], max_hits=8)
    refs_disp, refs_gate = h[DISPATCH_PC], h[0x0A1798]
    rep.check("静态 S1：全镜像 ldi:20 扫描——调度器 0x0A156C 恰 1 处直接引用 0x09898C；拷贝链函数 0x0A1798 直接引用 0 处（只能经调度器内部 call 到达）",
              refs_disp == [0x09898C] and refs_gate == [],
              {"refs_0A156C": [hex(x) for x in refs_disp], "refs_0A1798": [hex(x) for x in refs_gate]})
    st["ldi_refs_dispatch"] = [hex(x) for x in refs_disp]

    # S2 调用点指令字形：ldi r12 + call @r12 → RP=0x098992
    a, b, c = dis(fw, A_BASE, 0x09898C), dis(fw, A_BASE, CALLSITE_PC), dis(fw, A_BASE, RP_EXPECT)
    ok2 = (a and a["mnem"] == "ldi:20" and a["vals"].get("i20") == DISPATCH_PC
           and a["vals"].get("ri") == 12 and a["size"] == 4
           and b and b["mnem"] == "call" and b["vals"].get("ri") == 12 and b["size"] == 2
           and c and c["mnem"] == "call" and isinstance(c["vals"].get("rel12"), int))
    rep.check("静态 S2：调用点字形——0x09898C ldi:20 #0x0A156C,r12（4B）+ 0x098990 call @r12（2B）→ RP=0x098990+2=0x098992；返回后 0x098992 为下一条 call rel12",
              ok2, {"a": a, "b": b})
    st["callsite_words"] = {"ldi": hex(a["word"]) if a else None, "call": hex(b["word"]) if b else None}

    # S3 调用者函数 0x098924 prologue 与先调 G1 模块入口 0x0A62D8
    p0, p1, p2 = dis(fw, A_BASE, 0x098924), dis(fw, A_BASE, 0x098926), dis(fw, A_BASE, 0x098928)
    r9 = dis(fw, A_BASE, 0x098932)
    m = dis(fw, A_BASE, 0x098936)
    cc = dis(fw, A_BASE, 0x09893A)
    ok3 = (p0 and p0["mnem"] == "stm1" and p1 and p1["mnem"] == "st" and p1["vals"].get("rs2") == 1
           and p2 and p2["mnem"] == "enter"
           and r9 and r9["mnem"] == "ldi:20" and r9["vals"].get("i20") == 0x3F99A and r9["vals"].get("ri") == 9
           and m and m["mnem"] == "ldi:20" and m["vals"].get("i20") == G1_MODULE and m["vals"].get("ri") == 12
           and cc and cc["mnem"] == "call" and cc["vals"].get("ri") == 12)
    rep.check("静态 S3：调用者函数 0x098924 首三条为 prologue（stm1; st rp,@-r15; enter）；0x098932 ldi #0x3F99A,r9 后 0x098936 ldi #0x0A62D8,r12 + 0x09893A call @r12（每次进入先调 G1 flag4 模块入口）",
              ok3, {"prologue": [p0 and p0["mnem"], p1 and p1["mnem"], p2 and p2["mnem"]]})

    # S4 0x0988E0 函数结构：call rel12=0x20 → 0x098924；唯一调用者；0x0988E0 的两处 ldi 引用
    e0 = dis(fw, A_BASE, 0x0988E0)
    e1 = dis(fw, A_BASE, 0x0988E2)
    tgt = rel12_target(0x0988E2, e1["vals"]["rel12"]) if e1 and isinstance(e1["vals"].get("rel12"), int) else None
    cr = scan_rel12_callers(fw, A_BASE, [0x098924], max_hits=8)[0x098924]
    lr = scan_ldi_refs(fw, A_BASE, [0x0988E0], max_hits=8)[0x0988E0]
    ok4 = (e0 and e0["mnem"] == "st" and e0["vals"].get("rs2") == 1
           and e1 and e1["mnem"] == "call" and tgt == 0x098924
           and cr == [0x0988E2] and lr == [0x08C4B4, 0x08C5CA])
    rep.check("静态 S4：0x0988E0（st rp 序言）在 0x0988E2 call rel12=0x20 → 0x0988E2+2+0x20*2=0x098924，且 0x098924 的唯一 call rel12 调用者就是 0x0988E2；0x0988E0 全镜像恰 2 处 ldi 引用 0x08C4B4 / 0x08C5CA",
              ok4, {"tgt": hex(tgt) if tgt else None, "callers": [hex(x) for x in cr],
                    "ldi_refs": [hex(x) for x in lr]})
    st["caller_chain"] = {"0x098924_called_from": [hex(x) for x in cr],
                          "0x0988E0_ldi_refs": [hex(x) for x in lr]}

    # S5 两处 Task5 派发门：btsth #8（掩码 0x80）→ beq 跳过 ldi #0x0988E0; call @r12
    def gate_site(g_pc, skip_rel, ldi_pc, call_pc):
        g = dis(fw, A_BASE, g_pc)
        br = dis(fw, A_BASE, g_pc + 2)
        ld = dis(fw, A_BASE, ldi_pc)
        cl = dis(fw, A_BASE, call_pc)
        beq_tgt = (g_pc + 2) + 2 + br["vals"]["rel9"] * 2 if br and isinstance(br["vals"].get("rel9"), int) else None
        ok = (g and g["mnem"] == "btsth" and g["vals"].get("u4") == 8 and nib_mask(g["vals"]["u4"]) == 0x80
              and br and br["mnem"] == "beq" and beq_tgt == call_pc + 2
              and ld and ld["mnem"] == "ldi:20" and ld["vals"].get("i20") == 0x0988E0 and ld["vals"].get("ri") == 12
              and cl and cl["mnem"] == "call" and cl["vals"].get("ri") == 12)
        return ok, beq_tgt

    ok5a, bt_a = gate_site(0x08C4B0, 3, 0x08C4B4, 0x08C4B8)
    ok5b, bt_b = gate_site(0x08C5C6, 3, 0x08C5CA, 0x08C5CE)
    rep.check("静态 S5：Task5 派发两处门 0x08C4B0 / 0x08C5C6 均为 btsth #8（掩码 0x80=[r14-6].bit7），beq 目标 = call 之后（0x08C4BA / 0x08C5D0）即跳过 ldi #0x0988E0 + call @r12",
              ok5a and ok5b, {"a": ok5a, "b": ok5b, "tgt_a": hex(bt_a) if bt_a else None})
    st["gate_sites"] = {"0x08C4B0": ok5a, "0x08C5C6": ok5b}

    # S6 纯函数：RP 规则与反解（含负例）
    dec = lambda addr: dis(fw, A_BASE, addr)
    c1 = rp_value(CALLSITE_PC, False)
    c2 = rp_value(CALLSITE_PC, True)
    ok6 = (c1 == 0x098992 and c2 == 0x098994
           and resolve_callsite(RP_EXPECT, dec) == CALLSITE_PC
           and resolve_callsite(0x123456, dec) is None
           and resolve_callsite(0x098996, dec) is None)
    rep.check("纯函数 S6：rp 规则 call→pc+2 / call:d→pc+4；反解 resolve_callsite(0x098992) → 0x098990（唯一），resolve_callsite(0x123456)=None，resolve_callsite(pc+4)=None（0x09898E 不是 call）——非恒真",
              ok6, {"rp": hex(c1), "rp_d": hex(c2)})

    # S7 调度器 0x0A156C 的 9 个串联 callee 目标
    calls = [0x0A157C, 0x0A1580, 0x0A1582, 0x0A1584, 0x0A1586, 0x0A1588, 0x0A158A, 0x0A158C, 0x0A158E]
    tg = dispatcher_callees(fw, A_BASE, calls)
    exp = [0x0A1758, 0x0A1798, 0x0A1A32, 0x0A1B26, 0x0A1BD2, 0x0A1C40, 0x0A1C68, 0x0A1C90, 0x0A1D0C]
    g1 = gate_invocations(0)
    g2 = gate_invocations(2)
    ok7 = (tg == exp and tg.index(0x0A1798) == 1 and tg.index(0x0A1A32) == 2
           and g1 == {"gate1_calls": 0, "gate2_calls": 0} and g2 == {"gate1_calls": 2, "gate2_calls": 2})
    rep.check("静态 S7：调度器 0x0A157C..0x0A158E 的 9 个 call 目标 == [0x0A1758, 0x0A1798(链1 门), 0x0A1A32(链2 门), 0x0A1B26, 0x0A1BD2, 0x0A1C40, 0x0A1C68, 0x0A1C90, 0x0A1D0C]；纯函数计数模型 0→0 / 2→2（非恒真）",
              ok7, {"targets": [hex(x) for x in tg]})
    st["dispatcher_callees"] = [hex(x) for x in tg]


# ---------------- 动态 ----------------

def _run(label, gate=True, stw_addr=None, stw_len=0, stw_max=64, reg_pc=None, reg_max=8, runtime=46.0):
    ag = list(p124.GL_G1G2)
    if stw_addr is not None:
        ag += ["-global", f"fr-cpu.stw-addr=0x{stw_addr:X}",
               "-global", f"fr-cpu.stw-len={stw_len}",
               "-global", f"fr-cpu.stw-max={stw_max}"]
    if reg_pc is not None:
        ag += ["-global", f"fr-cpu.reglog-on-pc={reg_pc}",
               "-global", f"fr-cpu.reglog-max={reg_max}"]
    b = SpiDuplexBridge(QEMU, FWA, FWB, runtime_b=runtime, reg_pc="0x0AD316",
                        a_globals=ag, watch_a=p124.W_DIAG, b_tx_irq_spi_gate=gate)
    r = b.run(label=label)
    at = open(r["a_log"], errors="replace").read()
    stw, regs = [], []
    for line in at.splitlines():
        m = p124.STW_RE.search(line)
        if m:
            stw.append({"pc": int(m.group(1), 16), "addr": int(m.group(2), 16),
                        "size": int(m.group(3)), "old": int(m.group(4), 16),
                        "new": int(m.group(5), 16), "steps": int(m.group(6))})
        m = p124.REG_RE.search(line)
        if m:
            regs.append({"pc": int(m.group(1), 16), "n": int(m.group(4)), "steps": int(m.group(5)),
                         "regs": {int(k): int(v, 16) for k, v in p124.REG_KV.findall(m.group(3))}})
    return {"phase": r.get("phase"), "b_count": int(r.get("b_count", 0)), "stw": stw, "regs": regs}


def dynamic_checks(rep, out):
    if not os.path.isfile(QEMU) or not os.path.isfile(FWA) or not os.path.isfile(FWB):
        rep.info("skip", "缺 QEMU/固件，动态用例跳过")
        return

    # D1 方案 B + stw(0x46614,4) + reglog 0x0A156C
    d1 = _run("r125_d1", gate=True, stw_addr=STACK_SLOT, stw_len=4, stw_max=64,
              reg_pc="0x0A156C", reg_max=8, runtime=46.0)
    disp1 = [g for g in d1["regs"] if g["pc"] == DISPATCH_PC]
    slot1 = [x for x in d1["stw"] if x["addr"] == STACK_SLOT]
    push1 = [x for x in slot1 if x["pc"] == DISPATCH_PC]
    other1 = [x for x in slot1 if x["pc"] != DISPATCH_PC]
    rep.info("D1", {"phase": d1["phase"], "b_count": d1["b_count"], "n_disp": len(disp1),
                    "n_slot": len(slot1), "n_push": len(push1),
                    "disp_steps": [g["steps"] for g in disp1],
                    "push_steps": [x["steps"] for x in push1],
                    "push_new": [hex(x["new"]) for x in push1],
                    "other_pcs": sorted({hex(x["pc"]) for x in other1})})
    rep.check("动态 D1（方案 B + stw 0x46614 len4 + reglog 0x0A156C）：phase=spi、b_count>=350；调度器命中恰 2 次且每次 r12=0x0A156C",
              d1["phase"] == "spi" and d1["b_count"] >= 350 and len(disp1) == 2
              and all(g["regs"].get(12) == DISPATCH_PC for g in disp1),
              {"phase": d1["phase"], "b_count": d1["b_count"], "n": len(disp1)})
    rep.check("动态 D1：栈顶槽 0x46614 上 pc=0x0A156C 的 st rp 写恰 2 条（== 命中数）、逐条 new=0x098992 → 返回地址 = 调用点 0x098990+2",
              len(push1) == len(disp1) == 2 and all(x["new"] == RP_EXPECT for x in push1),
              {"n_push": len(push1), "new": [hex(x["new"]) for x in push1]})
    rep.check("动态 D1：同槽 0x46614 另有 >0 条来自其它 pc 的写（别的函数序言），pc 过滤非空转；调度器压栈步与 reglog 命中步相邻（±2 步内）",
              len(other1) > 0 and all(abs(push1[i]["steps"] - disp1[i]["steps"]) <= 2 for i in range(min(len(push1), len(disp1)))) and
              [x["steps"] for x in push1] == sorted([x["steps"] for x in push1]),
              {"n_other": len(other1), "other_pcs": sorted({hex(x["pc"]) for x in other1})[:8]})

    # D2 方案 B + reglog 0x098990（调用点）
    d2 = _run("r125_d2", gate=True, reg_pc=hex(CALLSITE_PC), reg_max=8, runtime=46.0)
    cs2 = [g for g in d2["regs"] if g["pc"] == CALLSITE_PC]
    rep.info("D2", {"phase": d2["phase"], "b_count": d2["b_count"], "n": len(cs2),
                    "r12": [hex(g["regs"].get(12, 0)) for g in cs2], "steps": [g["steps"] for g in cs2]})
    rep.check("动态 D2（方案 B + reglog 0x098990）：调用点恰 2 次、每次 r12=0x0A156C，次数 == D1 调度器命中数",
              d2["phase"] == "spi" and len(cs2) == len(disp1) == 2
              and all(g["regs"].get(12) == DISPATCH_PC for g in cs2),
              {"n": len(cs2), "r12": [hex(g["regs"].get(12, 0)) for g in cs2]})

    # D3 方案 B + reglog 0x098936（G1 模块入口 0x0A62D8 调用点）
    d3 = _run("r125_d3", gate=True, reg_pc="0x098936", reg_max=8, runtime=46.0)
    gm3 = [g for g in d3["regs"] if g["pc"] == 0x098936]
    rep.info("D3", {"phase": d3["phase"], "b_count": d3["b_count"], "n": len(gm3),
                    "r12": [hex(g["regs"].get(12, 0)) for g in gm3], "steps": [g["steps"] for g in gm3]})
    rep.check("动态 D3（方案 B + reglog 0x098936）：同一函数内 0x0A62D8（G1 模块入口）的 call 点恰 2 次、每次 r12=0x0A62D8，次数 == D2 调用点次数",
              d3["phase"] == "spi" and len(gm3) == len(cs2) == 2
              and all(g["regs"].get(12) == G1_MODULE for g in gm3),
              {"n": len(gm3), "r12": [hex(g["regs"].get(12, 0)) for g in gm3]})

    # D4 base 负对照（无 SPI_GATE）
    d4 = _run("r125_d4", gate=False, stw_addr=STACK_SLOT, stw_len=4, stw_max=64,
              reg_pc="0x0A156C", reg_max=8, runtime=46.0)
    disp4 = [g for g in d4["regs"] if g["pc"] == DISPATCH_PC]
    push4 = [x for x in d4["stw"] if x["pc"] == DISPATCH_PC]
    rep.info("D4", {"phase": d4["phase"], "b_count": d4["b_count"], "n_disp": len(disp4),
                    "n_push": len(push4), "new": [hex(x["new"]) for x in push4], "steps": [g["steps"] for g in disp4]})
    rep.check("动态 D4（base 无 SPI_GATE + stw 0x46614 + reglog 0x0A156C）：不扰动（phase=spi、b_count<350 与方案 B 375 可区分）；调度器 2 次、压栈 new 同为 0x098992 → 调用点与配置无关",
              d4["phase"] == "spi" and 0 < d4["b_count"] < 350 and len(disp4) == 2
              and len(push4) == 2 and all(x["new"] == RP_EXPECT for x in push4),
              {"phase": d4["phase"], "b_count": d4["b_count"], "n_disp": len(disp4)})

    # D5 同运行：调度器命中步 vs [0x3F8D0] 置位步
    d5 = _run("r125_d5", gate=True, stw_addr=0x3F8D0, stw_len=1, stw_max=32,
              reg_pc="0x0A156C", reg_max=8, runtime=46.0)
    disp5 = [g for g in d5["regs"] if g["pc"] == DISPATCH_PC]
    bm = [x for x in d5["stw"] if x["addr"] == 0x3F8D0]
    sets = [x for x in bm if x["pc"] == 0x0AD0CA]
    first_bit7 = next((x["steps"] for x in sets if (x["new"] & 0x80)), None)
    first_bit5 = next((x["steps"] for x in sets if (x["new"] & 0x20)), None)
    bandl = [x for x in bm if x["pc"] == 0x0A1794]
    final_bm = bm[-1]["new"] if bm else None
    rep.info("D5", {"phase": d5["phase"], "b_count": d5["b_count"],
                    "disp_steps": [g["steps"] for g in disp5],
                    "bitmap": [(x["pc"], hex(x["old"]), hex(x["new"]), x["steps"]) for x in bm],
                    "final": hex(final_bm) if final_bm is not None else None})
    ok5a = (d5["phase"] == "spi" and len(disp5) == 2 and final_bm == 0xBE
            and first_bit7 is not None and first_bit5 is not None
            and all(g["steps"] < first_bit7 and g["steps"] < first_bit5 for g in disp5))
    rep.check("动态 D5（方案 B + stw 0x3F8D0 len1 + reglog 0x0A156C，同运行）：调度器两次命中（2 次）都早于 [0x3F8D0] 首次带 bit7（0x9E）与首次带 bit5（0xBE）的 0x0AD0CA 写步，运行末位图 0xBE → 位图置起后调度器未被再次调用",
              ok5a, {"disp": [g["steps"] for g in disp5], "bit7": first_bit7, "bit5": first_bit5,
                     "final": hex(final_bm) if final_bm is not None else None})
    ok5b = (len(bandl) >= 1 and len(disp5) == 2
            and 0 < bandl[0]["steps"] - disp5[-1]["steps"] < 200
            and bandl[0]["old"] == 0x02 and bandl[0]["new"] == 0x00)
    rep.check("动态 D5：第二次调度器命中后 200 步内出现 0x0A1794 bandl #0xd（0x02→0x00 清 bit1）——即调度器首个 callee 0x0A1758 的尾段，时序自洽",
              ok5b, {"bandl": [(hex(x["old"]), hex(x["new"]), x["steps"]) for x in bandl],
                     "disp_last": disp5[-1]["steps"] if disp5 else None})

    out["d1"] = {"phase": d1["phase"], "b_count": d1["b_count"], "n_disp": len(disp1),
                 "disp_steps": [g["steps"] for g in disp1],
                 "push_steps": [x["steps"] for x in push1], "push_new": [hex(x["new"]) for x in push1],
                 "other_pcs": sorted({hex(x["pc"]) for x in other1})}
    out["d2"] = {"phase": d2["phase"], "b_count": d2["b_count"], "steps": [g["steps"] for g in cs2],
                 "r12": [hex(g["regs"].get(12, 0)) for g in cs2]}
    out["d3"] = {"phase": d3["phase"], "b_count": d3["b_count"], "steps": [g["steps"] for g in gm3],
                 "r12": [hex(g["regs"].get(12, 0)) for g in gm3]}
    out["d4"] = {"phase": d4["phase"], "b_count": d4["b_count"], "n_disp": len(disp4),
                 "steps": [g["steps"] for g in disp4]}
    out["d5"] = {"phase": d5["phase"], "b_count": d5["b_count"],
                 "disp_steps": [g["steps"] for g in disp5],
                 "bitmap": [(x["pc"], hex(x["old"]), hex(x["new"]), x["steps"]) for x in bm],
                 "final": hex(final_bm) if final_bm is not None else None}


def main():
    rep = Reporter()
    st, out = {}, {}
    print("== 静态/纯函数核验 ==")
    static_checks(rep, st)
    print("== 动态核验（真实双机：调度器 0x0A156C 调用点 / RP / 与位图置位时序）==")
    dynamic_checks(rep, out)
    print(f"RESULT: {rep.passed} PASS / {rep.failed} FAIL")
    ART.mkdir(parents=True, exist_ok=True)
    JSON_OUT.write_text(json.dumps({
        "round": 125,
        "source": "KNOWN_ISSUES.md §1 P1 — unique caller of the G1-upstream state copy chain 0x0A1798: "
                  "dispatcher 0x0A156C <- call @r12 at 0x098990 (ldi #0x0A156C at 0x09898C, RP=0x098992) "
                  "inside 0x098924 <- 0x0988E0 <- Task5 dispatch gates 0x08C4B0/0x08C5C6 ([0x46636].bit7)",
        "passed": rep.passed, "failed": rep.failed,
        "checks": rep.records, "static": st, "dynamic": out,
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0 if rep.failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())