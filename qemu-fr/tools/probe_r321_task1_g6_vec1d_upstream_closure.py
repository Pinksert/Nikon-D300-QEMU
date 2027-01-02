#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 321（P1 §1.1，承接 R198/R219）：Task 1 G6 上游 0xAE08A / [0x3F050] /
[0x44C90] 状态机闭合、R219 `btsth` 勘误与纯底座/ g4b 双运行对照（纯只读）。

要点（基于 data/A3000111.bin，A_BASE=0x80000）：
  * 勘误 R219：FR80 `btsth #u4,Ri` 测的是 `[Ri]` 指向的单字节内存
    （insns-impl.c `fr_bit_test` 先 `fr_do_ld_to(t,1,addr)` 再 `t & mask`），
    因此 `0x8062A btsth #0x8,r10`（r10=0x3F404）测的是 `u8[0x3F404]&0x80`，
    不是指针值 `0x3F404&0x80`；`0x8062E → 0xAF64C → 0xAF668 bandh #7` 清
    `[0x3F404].bit7` 并在 `0xAF6B6 int #0x40`（r4=1,r5=0x4000）set_flg(1,0x4000)。
  * 上游：`0xAE08A` 入口 r8=0x44C90、r9=0x3F050；先读 `[0x44C90]>>4`。
    高半字节==2 走状态 2：调用 `0xAF4A6`（`0xAF4C6` 置高半字节=3、`0xAF4CC`
    置 `[0x44C92].bit7`、`0xAF4D2` 置 `[0x458F0].bit0`），随后
    `0xAE100 st r9,r0` 试图把 `0xAE08A` 写入 `[0x3F050]`；高半字节==3 才走
    `0xAE104 → 0xAE13A`（置 `0x44C90` 高半字节=6、`[0x3F404].bit7` 经
    `0xAE152/0xAE156`）。
  * 本轮发现（本轮核心）：① `0xAE0F6 ldi #0xAE08A,r0` 在 `0xAE0FE call
    0xAF4A6` 之前，r0 为 caller-saved，返回后 r0=0；真实运行中 `0xAE100`
    写 `[0x3F050]` 观测为 `00→00`（新值恒 0），因此 `D300_A_D582=1` 的
    vec 0x1D ISR `0x80C24` 读 `[0x3F050]==0` 走 `0x81336` 回落，槽从未登记
    `0xAE08A`。② 即使经 g4b 诊断注入使 `0xAE08A` 被调用（44 次），
    `0xAF4A6` 置高半字节=3 后，在下次进入 `0xAE08A` 前被
    `0xAF3F8`(→7) → `0xAE4E0`(→1) → `0xAF44E`(→2) 重置，
    因此 `0xAE104` 仍 0 次，`[0x3F404].bit7` 从未置位，`0xAF6B6` 0 次。
  * 动态对照（90 s × 2 并行）：clean 仅 `D300_A_D582=1`+`DMA208`+B tick48，
    正控 `0x81758`≥1 证明 reglog 生效，`0xAE08A/0xAE104` 均 0；g4b 运行
    `0xAE08A`>0 而 `0xAE104`==0、`[0x3F050]` 所有写新值==0、`[0x44C90]`
    顺序含 3→7→1→2 环、`[0x3F404]` 仅 bit6（0x40）无 bit7。结论：R219
    “死分支”不成立（勘误），但纯底座下 `0xAE152`→`[0x3F404].bit7`→Task 1 G6
    仍被 `[0x3F050]` 登记清零与 `[0x44C90]` 高半字节重置截断；不宣称 G6 打通。
    纯只读、零 C/H/env/flag/RAM/IRQ/帧注入（g4b 为既有默认关诊断开关，仅作对照）。

运行：
    python3 -u qemu-fr/tools/probe_r321_task1_g6_vec1d_upstream_closure.py
"""
import json
import os
import re
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
for extra in (REPO / "emu", REPO / "qemu-fr" / "tools"):
    if str(extra) not in sys.path:
        sys.path.insert(0, str(extra))

import fr_dis  # noqa: E402
import probe_r147_flag9_1000_cmd05_g4_81700 as p147  # noqa: E402
import probe_r154_d582_vec1d_g6_writer2 as p154  # noqa: E402
import probe_r208_frtbe_ser560_chain as p208  # noqa: E402
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402

FW = REPO / "data" / "A3000111.bin"
BASE = 0x80000
IMPL = REPO / "qemu-fr" / "target" / "fr" / "insns-impl.c"
ART = (REPO / "results" / "analysis" / "artifacts" /
       "r321_task1_g6_vec1d_upstream_closure")
OUT = ART / "r321_task1_g6_vec1d_upstream_closure.json"
RUNTIME = 90.0
WATCH_ADDRS = (0x3F050, 0x3F404, 0x44C90, 0x44C92)
CLEAN_PCS = (0xAE08A, 0xAE104, 0x81758)
G4B_PCS = (0xAE08A, 0xAE104, 0xAF6B6)

WATCH_RE = re.compile(
    r"W step=(\d+) addr=0x([0-9a-f]+) size=(\d+) old=([0-9a-f]+) "
    r"new=([0-9a-f]+).*?pc=0x([0-9a-f]+)", re.I)
REG_RE = re.compile(r"FR: REG pc=0x([0-9a-f]+)", re.I)
STEPS_RE = re.compile(r"steps=(\d+)")


class Reporter:
    def __init__(self):
        self.checks = []
        self.info = []

    def check(self, name, ok, detail=""):
        ok = bool(ok)
        self.checks.append({"name": name, "ok": ok, "detail": str(detail)[:7000]})
        print("  [%s] %s%s" % ("PASS" if ok else "FAIL", name,
                              (" :: " + str(detail)[:300]) if not ok else ""),
              flush=True)
        return ok

    def note(self, key, detail):
        self.info.append({"key": key, "detail": str(detail)[:2000]})


def _disasm(lo, hi):
    fr_dis.ANNOTATE = True
    return [" ".join(x.lower().split())
            for x in fr_dis.disasm_addr(FW.read_bytes(), lo, hi, BASE)]


def _has(lines, pc, sub):
    pre = "%08x" % pc
    sub = " ".join(sub.lower().split())
    return any(x.startswith(pre) and sub in x for x in lines)


def _has_anywhere(lines, sub):
    sub = " ".join(sub.lower().split())
    return any(sub in x for x in lines)


def _high_nibble(v):
    return (v >> 4) & 0x0F


def _state_path(v):
    """0xAE08A 0xAE0A6..0xAE10A: 高半字节==2 走状态2，==3 走 0xAE104。"""
    hi = _high_nibble(v)
    if hi == 2:
        return "state2_af4a6"
    if hi == 3:
        return "state3_ae104"
    return "other_return"


def _apply_high(old, hi):
    return (old & 0x0F) | ((hi & 0x0F) << 4)


def _btsth_mem(byte, mask):
    return bool(byte & mask)


def _parse_watch(path):
    events = []
    if not os.path.exists(path):
        return events
    for line in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
        m = WATCH_RE.search(line)
        if not m:
            continue
        events.append({
            "step": int(m.group(1)), "addr": int(m.group(2), 16),
            "size": int(m.group(3)), "old": int(m.group(4), 16),
            "new": int(m.group(5), 16), "pc": int(m.group(6), 16),
        })
    return events


def _parse_regs(lines, pcs):
    events = []
    for line in lines:
        m = REG_RE.search(line)
        if not m:
            continue
        pc = int(m.group(1), 16)
        if pc not in pcs:
            continue
        ms = STEPS_RE.search(line)
        if not ms:
            continue
        regs = {int(k): int(v, 16) for k, v in
                re.findall(r"\br(\d+)=0x([0-9a-f]+)", line, re.I)}
        events.append({"pc": pc, "steps": int(ms.group(1)), "regs": regs})
    return events


def _run(label, mode, pcs, runtime=RUNTIME):
    wlog = "/tmp/r321_watch_%s.log" % label
    if os.path.exists(wlog):
        os.remove(wlog)
    wb = dict(p147.ZERO_W_B)
    wb.pop("D300_TIMER_TICK", None)
    wb.pop("D300_CF", None)
    wb["D300_B_TICK48"] = "1"
    wa = dict(p147.ZERO_W_A)
    wa.update({
        "D300_A_D582": "1", "D300_A_DMA208": "1",
        "D300_A_DMA208_DELAY_US": "20000",
        "D300_WATCH": ",".join("0x%X" % a for a in WATCH_ADDRS),
        "D300_WATCH_LEN": "1", "D300_WATCH_LOG": wlog,
    })
    base = (p208._clean_globals(pcs[0]) if mode == "clean"
            else p154._a_globals(pcs[0], "g4b"))
    ag = base + [
        "-global", "fr-cpu.reglog-on-pc=0x%X" % pcs[0],
        "-global", "fr-cpu.reglog-on-pc2=0x%X" % pcs[1],
        "-global", "fr-cpu.reglog-on-pc3=0x%X" % pcs[2],
        "-global", "fr-cpu.reglog-max=100000",
    ]
    b = SpiDuplexBridge(p154.QEMU, p154.FWA,
                        str(REPO / "data" / "B3000111.bin"),
                        runtime_b=runtime, reg_pc="0x%X" % pcs[0],
                        a_globals=ag, watch_a=wa, watch_b=wb,
                        a_debug="unimp")
    r = b.run(label=label)
    time.sleep(0.6)
    lines = Path(r["a_log"]).read_text(encoding="utf-8",
                                       errors="replace").splitlines()
    regs = _parse_regs(lines, pcs)
    counts = {hex(p): 0 for p in pcs}
    samples = {hex(p): [] for p in pcs}
    for e in regs:
        counts[hex(e["pc"])] += 1
        if len(samples[hex(e["pc"])]) < 3:
            samples[hex(e["pc"])].append({
                "steps": e["steps"],
                "r0": e["regs"].get(0), "r4": e["regs"].get(4),
                "r8": e["regs"].get(8), "r9": e["regs"].get(9),
                "r10": e["regs"].get(10),
            })
    watch = _parse_watch(wlog)
    by_addr = {}
    for e in watch:
        by_addr.setdefault(e["addr"], []).append(e)
    summary = {}
    for a in WATCH_ADDRS:
        ev = by_addr.get(a, [])
        pcs_cnt = {}
        for e in ev:
            pcs_cnt[hex(e["pc"])] = pcs_cnt.get(hex(e["pc"]), 0) + 1
        summary[hex(a)] = {
            "n": len(ev),
            "old_values": sorted({e["old"] for e in ev}),
            "new_values": sorted({e["new"] for e in ev}),
            "pcs": pcs_cnt,
        }
    seq44 = [{"step": e["step"], "old": e["old"], "new": e["new"],
              "pc": hex(e["pc"])} for e in by_addr.get(0x44C90, [])]
    special = [e for e in watch
               if (e["addr"] == 0x3F404 and (e["new"] & 0xC0))
               or (e["addr"] == 0x3F050 and e["new"] != 0)
               or e["pc"] in (0xAE0EE, 0xAE100, 0xAE156, 0xAF66C,
                              0xAF6B6, 0xAF74E, 0xAF4C6, 0xAF4CC)]
    return {
        "label": label, "mode": mode,
        "phase": r.get("phase"), "error": r.get("error"),
        "b_count": r.get("b_count"), "pc_counts": counts,
        "reg_samples": samples,
        "watch_summary": summary, "watch_total": len(watch),
        "seq_44c90": seq44[:80],
        "seq_44c90_len": len(seq44),
        "special_watch": special[:40],
        "watch_events": watch,
    }


def static_checks(rep, out):
    print("== 静态：R219 勘误、0xAE08A/0xAE104 与 [0x44C90] 重置链 ==",
          flush=True)
    fw = FW.read_bytes()
    all_lines = _disasm(BASE, BASE + len(fw))
    impl = IMPL.read_text(encoding="utf-8")
    d = {}
    for lo, hi in ((0x80620, 0x80638), (0xAF64C, 0xAF6C8),
                   (0xAE08A, 0xAE15A), (0xAF4A6, 0xAF4D4),
                   (0xAF436, 0xAF460), (0xAE4CA, 0xAE4E4),
                   (0xAF3E4, 0xAF404), (0x80C24, 0x80C48)):
        d[lo] = _disasm(lo, hi)
    out["static"] = d

    rep.check(
        "静态 S1（勘误 R219）：`fr_bit_test` 先 `fr_do_ld_to(t,1,addr)` 再按掩码测试"
        "（btsth 测 `[Ri]` 单字节而非指针值）；`0x8062A btsth #0x8,r10`→"
        "`0x8062E ldi #0xAF64C,r12; call r12`；`0xAF668 ldi #0x3F404,r0`+"
        "`0xAF66C bandh #0x7,r0`（清 bit7）只有在 `[0x45900]` 递减到 0 才执行；"
        "`0xAF6B6 int #0x40` 配 r4=1/r5=0x4000；唯一 `[0x3F404].bit7` 置位点 "
        "`0xAE152 ldi #0x3F404,r0`→`0xAE156 borh #0x8,r0`，另有 `0xAF2E6/0xAF3FE` "
        "等清零点",
        "tcg_gen_mov_i32(addr, cpu_r[ri])" in impl
        and "fr_do_ld_to(t, 1, addr)" in impl
        and "tcg_gen_andi_i32(t, t, mask)" in impl
        and _has(all_lines, 0x08062A, "btsth #0x8, r10")
        and _has(all_lines, 0x08062C, "beq cc=2, *6")
        and _has(all_lines, 0x08062E, "ldi:20 #0xaf64c, r12")
        and _has(all_lines, 0x0AF668, "ldi:20 #0x3f404, r0")
        and _has(all_lines, 0x0AF66C, "bandh #0x7, r0")
        and _has(all_lines, 0x0AF6B2, "ldi:8 #0x1, r4")
        and _has(all_lines, 0x0AF6AC, "ldi:20 #0x4000, r5")
        and _has(all_lines, 0x0AF6B6, "int #0x40")
        and _has(all_lines, 0x0AE152, "ldi:20 #0x3f404, r0")
        and _has(all_lines, 0x0AE156, "borh #0x8, r0")
        and _has(all_lines, 0x0AF2E6, "bandh #0x7, r0")
        and _has(all_lines, 0x0AF3FE, "bandh #0x7, r0"),
        {"806": d[0x80620], "af64c": d[0xAF64C], "ae08a": d[0xAE08A]})

    rep.check(
        "静态 S2（0xAE08A 状态机与 0xAF4A6）：入口 `0xAE08C ldi #0x3F050,r9`、"
        "`0xAE094 ldi #0x44C90,r8`，`0xAE0A6 ldub r8,r0`→`0xAE0AC lsr #4,r0`→"
        "`0xAE0AE cmp #2,r0`→`0xAE0B0 bne 0xAE104`；状态 2 路径 `0xAE0F6 ldi "
        "#0xAE08A,r0`→`0xAE0FA ldi #0xAF4A6,r12`→`0xAE0FE call r12`→`0xAE100 st "
        "r9,r0`；`0xAF4C2 ldi #0x30,r1`+`0xAF4C4 or r1,r0`+`0xAF4C6 stb r10,r0` 置"
        "高半字节 3，`0xAF4CC borh #8,r0` 置 [0x44C92].bit7，`0xAF4D2 borl #1,r0`；"
        "`0xAF4A6` 全镜像唯一立即数引用点仅 `0xAE0FA`",
        _has(all_lines, 0x0AE08C, "ldi:20 #0x3f050, r9")
        and _has(all_lines, 0x0AE094, "ldi:20 #0x44c90, r8")
        and _has(all_lines, 0x0AE0A6, "ldub r8, r0")
        and _has(all_lines, 0x0AE0AC, "lsr #0x4, r0")
        and _has(all_lines, 0x0AE0AE, "cmp #0x2, r0")
        and _has(all_lines, 0x0AE0B0, "bne cc=3, *82")
        and _has(all_lines, 0x0AE0F6, "ldi:20 #0xae08a, r0")
        and _has(all_lines, 0x0AE0FA, "ldi:20 #0xaf4a6, r12")
        and _has(all_lines, 0x0AE0FE, "call:d r12")
        and _has(all_lines, 0x0AE100, "st r9, r0")
        and _has(all_lines, 0x0AF4C2, "ldi:8 #0x30, r1")
        and _has(all_lines, 0x0AF4C4, "or r1, r0")
        and _has(all_lines, 0x0AF4C6, "stb r10, r0")
        and _has(all_lines, 0x0AF4CC, "borh #0x8, r0")
        and _has(all_lines, 0x0AF4D2, "borl #0x1, r0")
        and sum(1 for x in all_lines if "#0xaf4a6" in x) == 1,
        {"ae08a": d[0xAE08A], "af4a6": d[0xAF4A6]})

    rep.check(
        "静态 S3（0xAE104→0xAE13A 与重置环）：`0xAE104 ldub r8,r0`→"
        "`0xAE108 cmp #3,r0`→`0xAE10A bne`，命中才 `0xAE126 call 0xAE13A`；"
        "`0xAE13A` 置 `[0x44C90]` 高半字节=6（`0xAE148 ldi #0x60,r1`），"
        "`0xAE152/0xAE156` 置 `[0x3F404].bit7`；高半字节重置链：`0xAF3F4 ldi "
        "#0x70,r2`+`0xAF3F8 stb r0,r1`（→7 且 `0xAF3FE` 清 [0x3F404].bit7）、"
        "`0xAE4DC ldi #0x10,r1`+`0xAE4E0 stb r10,r0`（→1）、`0xAF44A ldi "
        "#0x20,r1`+`0xAF44E stb r6,r0`（→2）；ISR `0x80C24` 读 `[0x3F050]` 为 0 时"
        "走 `0x80C44 call 0x81336`",
        _has(all_lines, 0x0AE104, "ldub r8, r0")
        and _has(all_lines, 0x0AE108, "cmp #0x3, r0")
        and _has(all_lines, 0x0AE126, "call op5=0, *18")
        and _has(all_lines, 0x0AE13A, "ldi:20 #0x44c90, r4")
        and _has(all_lines, 0x0AE148, "ldi:8 #0x60, r1")
        and _has(all_lines, 0x0AE14C, "stb r4, r0")
        and _has(all_lines, 0x0AF3F4, "ldi:8 #0x70, r2")
        and _has(all_lines, 0x0AF3F8, "stb r0, r1")
        and _has(all_lines, 0x0AE4DC, "ldi:8 #0x10, r1")
        and _has(all_lines, 0x0AE4E0, "stb r10, r0")
        and _has(all_lines, 0x0AF44A, "ldi:8 #0x20, r1")
        and _has(all_lines, 0x0AF44E, "stb r6, r0")
        and _has(all_lines, 0x080C38, "ld r4, r0")
        and _has(all_lines, 0x080C3A, "cmp #0x0, r0")
        and _has(all_lines, 0x080C3C, "beq cc=2, *6")
        and _has(all_lines, 0x080C44, "call op5=0, *1776"),
        {"ae08a_to_ae13a": d[0xAE08A], "80c24": d[0x80C24]})

    paths = [_state_path(x) for x in (0x20, 0x30, 0x10, 0x70)]
    chain = [_apply_high(0x20, 3), _apply_high(0x30, 7),
             _apply_high(0x70, 1), _apply_high(0x10, 2)]
    out["static"]["pure"] = {
        "paths": paths, "chain": chain,
        "btsth_mem": [_btsth_mem(0x80, 0x80), _btsth_mem(0x04, 0x80),
                      _btsth_mem(0x40, 0x80)],
    }
    rep.check(
        "静态 S4（纯函数/反事实）：`_state_path` 0x20→state2、0x30→state3(0xAE104)、"
        "0x70/0x10→other_return；高半字节写链 0x20→0x30(AF4C6)→0x70(AF3F8)→"
        "0x10(AE4E0)→0x20(AF44E) 正好把 3 覆盖回 2；`_btsth_mem` 用内存字节 "
        "0x80 得 True、0x04（旧 R219 误用的低字节指针值）得 False、0x40 得 False，"
        "非恒真",
        paths == ["state2_af4a6", "state3_ae104", "other_return", "other_return"]
        and chain == [0x30, 0x70, 0x10, 0x20]
        and out["static"]["pure"]["btsth_mem"] == [True, False, False],
        out["static"]["pure"])


def main():
    ART.mkdir(parents=True, exist_ok=True)
    rep = Reporter()
    out = {"round": 321, "checks": [], "info": []}
    print("== Round 321：Task 1 G6 上游 0xAE08A/0x3F050/[0x44C90] 与 R219 勘误 ==",
          flush=True)
    static_checks(rep, out)

    print("== 动态：clean 与 g4b 各 90 s 并行 ==", flush=True)
    with ThreadPoolExecutor(max_workers=2) as pool:
        f0 = pool.submit(_run, "clean", "clean", CLEAN_PCS)
        f1 = pool.submit(_run, "g4b", "g4b", G4B_PCS)
        d0 = f0.result()
        d1 = f1.result()
    for r in (d0, d1):
        r["watch_nonzero_3f050"] = [
            {"step": e["step"], "old": e["old"], "new": e["new"],
             "pc": hex(e["pc"])} for e in r["watch_events"]
            if e["addr"] == 0x3F050 and e["new"] != 0]
        r["watch_bit7_3f404"] = [
            {"step": e["step"], "old": e["old"], "new": e["new"],
             "pc": hex(e["pc"])} for e in r["watch_events"]
            if e["addr"] == 0x3F404 and (e["new"] & 0x80)]
        r["watch_bit6_3f404"] = [
            {"step": e["step"], "old": e["old"], "new": e["new"],
             "pc": hex(e["pc"])} for e in r["watch_events"]
            if e["addr"] == 0x3F404 and (e["new"] & 0x40)]
        r["ae100_3f050"] = [
            {"step": e["step"], "old": e["old"], "new": e["new"]}
            for e in r["watch_events"]
            if e["addr"] == 0x3F050 and e["pc"] == 0xAE100]
        r["nibble_cycle"] = []
        seq = [e for e in r["watch_events"]
               if e["addr"] == 0x44C90 and e["old"] != e["new"]]
        for i in range(len(seq) - 3):
            w = seq[i:i + 4]
            if ([e["new"] >> 4 for e in w] == [3, 7, 1, 2]
                    and [e["pc"] for e in w] == [0xAF4C6, 0xAF3F8, 0xAE4E0, 0xAF44E]):
                r["nibble_cycle"].append(w[0]["step"])
        for k in ("watch_events", "special_watch"):
            r.pop(k, None)
        out.setdefault("runs", []).append(r)

    ok_clean = (
        d0["phase"] == "spi" and d0["error"] is None
        and d0["pc_counts"][hex(0x81758)] >= 1
        and d0["pc_counts"][hex(0xAE08A)] == 0
        and d0["pc_counts"][hex(0xAE104)] == 0
        and len(d0["watch_nonzero_3f050"]) == 0
        and len(d0["watch_bit7_3f404"]) == 0
        and len(d0["watch_bit6_3f404"]) == 0
        and all((v >> 4) != 3 for v in
                d0["watch_summary"]["0x44c90"]["new_values"]))
    rep.check(
        "动态 D1（纯底座 clean）：90 s 两机 `phase=spi/error=None`；正控 "
        "`0x81758`>=1（reglog 生效）；`0xAE08A`=0、`0xAE104`=0；`[0x3F050]` "
        "所有写新值恒 0；`[0x3F404]` 无 bit7、无 bit6；`[0x44C90]` 从未写高半字节 3；"
        "证明纯 `D300_A_D582=1` 底座下 0xAE08A 从未被驱动",
        ok_clean,
        {k: d0[k] for k in ("label", "mode", "phase", "error", "b_count",
                            "pc_counts", "watch_summary", "watch_nonzero_3f050",
                            "watch_bit7_3f404")})

    ok_g4b = (
        d1["phase"] == "spi" and d1["error"] is None
        and d1["pc_counts"][hex(0xAE08A)] >= 1
        and d1["pc_counts"][hex(0xAE104)] == 0
        and d1["pc_counts"][hex(0xAF6B6)] == 0
        and len(d1["watch_nonzero_3f050"]) == 0
        and len(d1["watch_bit7_3f404"]) == 0
        and len(d1["watch_bit6_3f404"]) >= 1
        and any(e["new"] == 0 for e in d1["ae100_3f050"])
        and len(d1["nibble_cycle"]) >= 1
        and d1["watch_summary"]["0x44c92"]["n"] >= 1)
    rep.check(
        "动态 D2（g4b 诊断对照）：90 s 两机 `phase=spi/error=None`；`0xAE08A`>=1"
        "（被注入路径驱动），但 `0xAE104`=0、`0xAF6B6`=0；`[0x3F050]` 所有写新值恒 0，"
        "含 `0xAE100` 写 `00→00`；`[0x3F404]` 只出现 bit6（0x40）无 bit7；"
        "`[0x44C90]` 观测到完整 0x30→0x70→0x10→0x20 重置环（PC 顺序 AF4C6→AF3F8→"
        "AE4E0→AF44E）",
        ok_g4b,
        {k: d1[k] for k in ("label", "mode", "phase", "error", "b_count",
                            "pc_counts", "watch_summary", "watch_nonzero_3f050",
                            "watch_bit7_3f404", "watch_bit6_3f404",
                            "ae100_3f050", "nibble_cycle")})

    r4_samples = d1["reg_samples"].get(hex(0xAE08A), [])
    out["counterfactual"] = {
        "clean_positive_control": d0["pc_counts"][hex(0x81758)],
        "g4b_ae08a_samples": r4_samples,
        "g4b_ae100_3f050": d1["ae100_3f050"],
        "g4b_nibble_cycles": len(d1["nibble_cycle"]),
        "r219_old_wrong_predicate": bool(0x3F404 & 0x80),
        "r219_mem_predicate_on_80": _btsth_mem(0x80, 0x80),
        "entry_3f050_without_registration": _state_path(0x30) == "state3_ae104",
    }
    rep.check(
        "反事实 CF：旧 R219 谓词 `0x3F404 & 0x80` = False，而内存谓词 "
        "`u8[0x3F404]=0x80 & 0x80` = True；若高半字节为 3，`0xAE08A` 会走 0xAE104"
        "（state3），但 clean 无 0xAE08A，g4b 的高半字节在下次进入前已被重置回 2，"
        "且 0xAE100 写入 [0x3F050] 的新值恒 0",
        out["counterfactual"]["r219_old_wrong_predicate"] is False
        and out["counterfactual"]["r219_mem_predicate_on_80"] is True
        and out["counterfactual"]["entry_3f050_without_registration"] is True
        and len(d1["ae100_3f050"]) >= 1
        and all(e["new"] == 0 for e in d1["ae100_3f050"]),
        out["counterfactual"])

    rep.note(
        "boundary",
        "R321 将 R219 勘误落地（btsth 测 [r10] 内存字节，0x8062A 非死分支），"
        "并定位纯底座下 G6 上游被双截断：① 0xAE0F6 ldi r0=0xAE08A 后经 "
        "0xAE0FE call 0xAF4A6，r0 caller-saved 返回 0，0xAE100 写 [0x3F050] 新值"
        "恒 0，vec 0x1D ISR 0x80C24 读 [0x3F050]==0 走 0x81336 回落；② g4b 注入下"
        "虽 0xAE08A 被调用，但 [0x44C90] 高半字节在下次进入前经 AF4C6(3)→"
        "AF3F8(7)→AE4E0(1)→AF44E(2) 重置，0xAE104 仍 0 次，[0x3F404].bit7 未置位，"
        "0xAF6B6 set_flg(1,0x4000) 未执行。纯只读、无 C/H/env 改动、无注入；"
        "g4b 仅为既有默认关诊断对照。不宣称 Task 1 G6 自然打通，P1 §1.1 仍 OPEN。")

    out["checks"] = rep.checks
    out["info"] = rep.info
    OUT.write_text(json.dumps(out, indent=2, ensure_ascii=False) + "\n",
                   encoding="utf-8")
    passed = sum(1 for c in rep.checks if c["ok"])
    print("RESULT %d PASS / %d FAIL -> %s" %
          (passed, len(rep.checks) - passed, OUT), flush=True)
    return 0 if passed == len(rep.checks) else 1


if __name__ == "__main__":
    raise SystemExit(main())
