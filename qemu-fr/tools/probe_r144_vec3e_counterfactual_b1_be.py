#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r144_vec3e_counterfactual_b1_be.py — Round 144（P1 §1：双固件联动补证）

承接 R143：A vec0x3E ISR 0x8129C 以 [0xB1] 位测试为门，QEMU 无 vec0x3E 请求源。
本轮不改 C/H，只用既有默认关诊断开关（-global fr-cpu.inject-on-pc / inject-set-*）
做反事实，核验 A 侧槽 0x3F0E4 回调链在拿到事件后能走多远：

  静态 S0：ISR 0x8129C 精确门语义
    - 通道0（槽 0x3F0E0）：0x812B2 btsth #4→bit6、0x812BA btsth #1→bit4；两者均 1 才
      0x812C2 bandh #11（保留 0xBF，清 bit6）+ 0x812CC call；否则跳 0x812D2。
    - 通道1（槽 0x3F0E4）：0x812D6 btsth #8→bit7、0x812DE btsth #2→bit5；两者均 1 才
      0x812E6 bandh #7（保留 0x7F，清 bit7）+ 0x812F0 call；否则跳 0x812F6 返回。
  静态 S1：回调 0xA92E8 入口后即 0xA9320 把槽 0x3F0E4 改写为 0xA9616，随后进入
      0xA9348 lduh r0,[r8=0xBE] … 0xA9354 blt → 0xA9348 的读 0xBE 自旋环。
  静态 S2：已盘点的 [0xB1] RMW 站点中，固件只会清 bit7（init 0xA8290 bandh #7）或清/置
      bit5/bit1；没有任何固件站点置 bit7 → bit7 是纯硬件事件状态位，bit5 是使能位。
  纯函数 S3：btsth/bandh/borh/borl 掩码与 16 位大端 OR 写入（0xB0 |= 0x00A0：0x0022→0x00A2）。
  动态（零旋钮 10 s? 实为 runtime_b=5 s ×7；A/B 双机固定零旋钮；诊断开关仅 A 侧、默认关）：
    D0 阴性对照：vec0x3E 在 I=1 的 0xCE136 处单次受理（1 次），但不置 [0xB1] bit7
       → 0x812F0 槽 call 0 命中，桥保持 spi 正常跑。
    D1 阳性：同锚点 + inject-set 0xB0 |= 0x00A0（日志 0x0022→0x00A2）→ 0x8129C=1。
    D2 阳性：0x812F0=1 且 r0=0xA92E8 / r8=0x3F0E4。
    D3 阳性：回调入口 0xA92E8=1。
    D4 阳性：0xA9320=1 且 r0=0xA9616 / r12=0x3F0E4 / r8=0xBE / r9=0xB0 / r10=0x560。
    D5 阳性：0xA9348 环 cap64 饱和 64 次（r8=0xBE/r13=0x7A2/r4=0），桥 phase=c01 b_count=1
       → 回调卡在 [0xBE] 轮询环，CPU 不再推进 A/B 字节流。
    D6 基线：无任何注入，0xA9348=0，桥 phase=spi 且 b_count>=50。
"""
import json
import os
import re
import shutil
import sys
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
for extra in (os.path.join(REPO, "emu"), HERE):
    if extra not in sys.path:
        sys.path.insert(0, extra)

import probe_r124_cmd05_payload_chain as p124  # noqa: E402
import probe_r129_step_state_machine as p129  # noqa: E402
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402

QEMU = os.environ.get("QEMU", shutil.which("qemu-system-fr")
                      or str(Path.home() / "qemu" / "build-fr" / "qemu-system-fr"))
FWA = os.path.join(REPO, "data", "A3000111.bin")
FWB = os.path.join(REPO, "data", "B3000111.bin")
A_BASE = 0x80000
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r144_vec3e_counterfactual_b1_be"
JSON_OUT = ART / "r144_vec3e_counterfactual_b1_be.json"

RUNTIME_B = 5.0
ZERO_W_A = {"D300_A_UART3_MODE2_TX_ACK": "1"}
ZERO_W_B = {"D300_CTR5C_SPI_GATE_NATURAL": "1"}
ANCHOR_PC = "0x0CE136"          # 一次命中、ps=0x001f0030（I=1, ILM=0x1F）的 A 侧锚点
INJECT_VEC = "0x3E"
INJECT_LEVEL = "0x1E"
POKE_ADDR = "0xB0"              # 16 位大端写 0xB0/0xB1：|0x00A0 即 B1 |= bit7|bit5
POKE_MASK = "0x00A0"
PS_RE = re.compile(r"ps=0x([0-9a-fA-F]+)")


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
        self.records.append({"name": name, "pass": ok, "detail": d[:4000]})
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}"
              + (f" :: {d[:300]}" if not ok else ""))

    def info(self, name, detail):
        d = detail if isinstance(detail, str) else json.dumps(detail, ensure_ascii=False)
        self.records.append({"name": name, "info": d[:4000]})


# ---------------- 纯函数 ----------------

def btsth_mask(u4):
    return (u4 << 4) & 0xFF


def bandh_keep(u4):
    return ((u4 << 4) | 0x0F) & 0xFF


def borh_mask(u4):
    return ((u4 << 4) & 0xFF)


def gate_flags(b1):
    return {
        "bit6": bool(b1 & 0x40), "bit4": bool(b1 & 0x10),
        "bit7": bool(b1 & 0x80), "bit5": bool(b1 & 0x20),
    }


def ch0_fires(b1):
    f = gate_flags(b1)
    return f["bit6"] and f["bit4"]


def ch1_fires(b1):
    f = gate_flags(b1)
    return f["bit7"] and f["bit5"]


def poke_le16_hi_byte(addr, old16, mask16):
    """fr_poke_ld16/st16 为 16 位大端：addr 处高字节在 addr，低字节在 addr+1。"""
    nv = (old16 | (mask16 & 0xFFFF)) & 0xFFFF
    return nv, (nv & 0xFF) if addr == 0xB0 else ((nv >> 8) & 0xFF)


# ---------------- 静态 ----------------

def static_checks(rep, out, fw):
    sites = p129.load_sites(fw, A_BASE)
    by = {pc: {"mn": mn, "v": v, "sz": sz} for pc, mn, v, sz in sites}

    def inst(pc, mn, **kw):
        s = by.get(pc)
        return bool(s and s["mn"] == mn and all(s["v"].get(k) == v for k, v in kw.items()))

    t = lambda pc: p129.rel_target(pc, by[pc]["sz"], by[pc]["v"])

    ok_s0 = (
        inst(0x812B2, "btsth", u4=4, ri=0) and btsth_mask(by[0x812B2]["v"]["u4"]) == 0x40
        and inst(0x812BA, "btsth", u4=1, ri=0) and btsth_mask(by[0x812BA]["v"]["u4"]) == 0x10
        and inst(0x812C2, "bandh", u4=11, ri=0) and bandh_keep(by[0x812C2]["v"]["u4"]) == 0xBF
        and inst(0x812CC, "call", ri=0)
        and t(0x812B4) == 0x812D2 and t(0x812BC) == 0x812D2
        and inst(0x812D6, "btsth", u4=8, ri=0) and btsth_mask(by[0x812D6]["v"]["u4"]) == 0x80
        and inst(0x812DE, "btsth", u4=2, ri=0) and btsth_mask(by[0x812DE]["v"]["u4"]) == 0x20
        and inst(0x812E6, "bandh", u4=7, ri=0) and bandh_keep(by[0x812E6]["v"]["u4"]) == 0x7F
        and inst(0x812F0, "call", ri=0)
        and t(0x812D8) == 0x812F6 and t(0x812E0) == 0x812F6 and t(0x812F2) == 0x812F6
        and inst(0x812AE, "ldi:20", i20=0xB1, ri=0) and inst(0x812D2, "ldi:20", i20=0xB1, ri=0)
    )
    rep.check("静态 S0：vec0x3E ISR 双通道门语义 = 通道0([B1] bit6&bit4→清 bit6→0x812CC 调 0x3F0E0)；"
              "通道1([B1] bit7&bit5→清 bit7→0x812F0 调 0x3F0E4)；任一条件缺失走 0x812D2/0x812F6",
              ok_s0, {"s0": "gate"})
    out["s0_gate"] = {
        "ch0": {"condition_bits": ["bit6(0x40)", "bit4(0x10)"],
                "btsth_pcs": ["0x812B2", "0x812BA"], "clear_keep_mask": "0xBF", "call": "0x812CC"},
        "ch1": {"condition_bits": ["bit7(0x80)", "bit5(0x20)"],
                "btsth_pcs": ["0x812D6", "0x812DE"], "clear_keep_mask": "0x7F", "call": "0x812F0"},
        "miss_targets": {"ch1_entry": "0x812D2", "epilogue": "0x812F6"},
    }

    ok_s1 = (
        inst(0xA92EC, "ldi:20", i20=0xBE, ri=8)
        and inst(0xA9318, "ldi:20", i20=0xA9616, ri=0)
        and inst(0xA931C, "ldi:20", i20=0x3F0E4, ri=12)
        and inst(0xA9320, "st", rj=12, ri=0)
        and inst(0xA9348, "lduh", rj=8, ri=0)
        and inst(0xA934A, "sub") and inst(0xA934C, "ldi:20", i20=0xFFFF)
        and inst(0xA9350, "and") and inst(0xA9352, "cmp")
        and inst(0xA9354, "blt") and t(0xA9354) == 0xA9348
        and inst(0xA9356, "ldi:20", i20=0x6, ri=0)
        and inst(0xA935A, "btstl", u4=2, ri=0)
        and inst(0xA93A8, "ld") and inst(0xA93AA, "ldm1")
    )
    rep.check("静态 S1：cb_SH 0xA92E8 先用 0xA9318/0xA931C/0xA9320 把槽 0x3F0E4 改写为 0xA9616；"
              "随后 0xA9348 lduh r0,[r8=0xBE]（r8 由 0xA92EC 载入）→ 0xA9354 blt 回边 0xA9348 "
              "→ 若 [0xBE] 的换算比较不过则原地自旋，出口 0xA9356→…→0xA93A8/0xA93AA ldm1", ok_s1,
              {"loop_target": hex(t(0xA9354))})
    out["s1_callback"] = {"slot_rewrite": ["0xA9318 -> r0=0xA9616", "0xA931C -> r12=0x3F0E4",
                                            "0xA9320 st [r12]"],
                          "be_port_load": "0xA92EC ldi 190=0xBE -> r8",
                          "poll_loop": {"head": "0xA9348 lduh r0,[r8]", "backedge": "0xA9354 blt -> 0xA9348",
                                         "threshold_constant": "0xA9356 ldi #6"},
                          "return": "0xA93A8 ld / 0xA93AA ldm1"}

    # 已盘点的 [0xB1] RMW 站点：pc, mnem, u4, effect_bits
    b1_sites = [
        (0xA8290, "bandh", 7, "clear bit7"), (0xA8296, "bandh", 13, "clear bit5"),
        (0xA829A, "bandl", 13, "clear bit1"),
        (0xA930C, "bandh", 13, "clear bit5"), (0xA9312, "bandl", 13, "clear bit1"),
        (0xA9330, "borh", 2, "set bit5"), (0xA9336, "borl", 2, "set bit1"),
        (0xA938E, "bandh", 13, "clear bit5"), (0xA9392, "bandl", 13, "clear bit1"),
        (0xA93D4, "bandh", 13, "clear bit5"), (0xA93DA, "bandl", 13, "clear bit1"),
        (0xA9570, "bandh", 13, "clear bit5"), (0xA9574, "bandl", 13, "clear bit1"),
        (0xA95FA, "bandh", 13, "clear bit5"), (0xA95FE, "bandl", 13, "clear bit1"),
    ]
    ok_s2 = True
    b1_mods = []
    for pc, mn, u4, effect in b1_sites:
        if not inst(pc, mn, u4=u4):
            ok_s2 = False
        if mn == "bandh":
            keep = bandh_keep(u4)
            clear_mask = (~keep) & 0xFF
            b1_mods.append([hex(pc), mn, effect, f"clear_mask=0x{clear_mask:02X}"])
            if "bit7" in effect and not (clear_mask & 0x80):
                ok_s2 = False
        elif mn == "bandl":
            keep = u4 | 0xF0
            clear_mask = (~keep) & 0xFF
            b1_mods.append([hex(pc), mn, effect, f"clear_mask=0x{clear_mask:02X}"])
        elif mn in ("borh", "borl"):
            set_mask = borh_mask(u4) if mn == "borh" else u4
            b1_mods.append([hex(pc), mn, effect, f"set_mask=0x{set_mask:02X}"])
            if set_mask & 0x80:
                ok_s2 = False
    # init 0xA8290 bandh #7 确实清 bit7；ISR 0x812E6 bandh #7 也清 bit7；列出站点中无置 bit7
    ok_s2 = ok_s2 and ((~bandh_keep(7)) & 0xFF) == 0x80 and ((~bandh_keep(11)) & 0xFF) == 0x40
    rep.check("静态 S2：已盘点的 [0xB1] RMW 站点（init 0xA8270、cb_SH 0xA92E8、cb25 0xA93AE、"
              "cb11 0xA9560/0xA95F2）中，唯一置位是 cb_SH 0xA9330 borh #2 / 0xA9336 borl #2 → bit5/bit1；"
              "bit7 只见清除（init 0xA8290 bandh #7 与 ISR 0x812E6 bandh #7），无固件站点置 bit7 → "
              "[0xB1].bit7 是外部硬件事件状态位、bit5 是使能位", ok_s2,
              {"b1_mods": b1_mods})
    out["s2_b1_rmw"] = b1_mods

    ok_s3 = (
        btsth_mask(4) == 0x40 and btsth_mask(1) == 0x10 and btsth_mask(8) == 0x80 and btsth_mask(2) == 0x20
        and bandh_keep(11) == 0xBF and bandh_keep(7) == 0x7F and bandh_keep(13) == 0xDF
        and borh_mask(2) == 0x20 and ((2 | 0xF0) & 0xFF) == 0xF2
        and (ch0_fires(0x22) is False) and (ch1_fires(0x22) is False)
        and (ch1_fires(0xA2) is True) and (ch0_fires(0xA2) is False)
        and poke_le16_hi_byte(0xB0, 0x0022, 0x00A0) == (0x00A2, 0xA2)
        and poke_le16_hi_byte(0xB0, 0x0022, 0x0000) == (0x0022, 0x22)
    )
    rep.check("纯函数 S3：btsth/bandh/borh/borl 掩码与门判定——[B1]=0x22 时 ch0/ch1 均不触发；"
              "16 位大端 0xB0 |= 0x00A0 得 0x00A2 → [B1]=0xA2 时 ch1(bit7&bit5) 触发、ch0 不触发；"
              "mask=0 阴性保持 0x0022/0x22", ok_s3,
              {"22": gate_flags(0x22), "A2": gate_flags(0xA2)})
    out["s3_pure"] = {"gate_0x22": gate_flags(0x22), "gate_0xA2": gate_flags(0xA2),
                      "poke_0022_or_A0": ["0x00A2", "0xA2"]}


# ---------------- 动态 ----------------

def _run(label, reg_pc, inject=True, set_bits=True, regmax=16):
    ag = []
    if inject:
        ag += ["-global", f"fr-cpu.inject-on-pc={ANCHOR_PC}",
               "-global", f"fr-cpu.inject-on-pc-vec={INJECT_VEC}",
               "-global", f"fr-cpu.inject-level={INJECT_LEVEL}"]
        if set_bits:
            ag += ["-global", f"fr-cpu.inject-set-addr={POKE_ADDR}",
                   "-global", f"fr-cpu.inject-set-mask={POKE_MASK}"]
    if regmax != 16:
        ag += ["-global", f"fr-cpu.reglog-max={regmax}"]
    b = SpiDuplexBridge(QEMU, FWA, FWB, runtime_b=RUNTIME_B, reg_pc=reg_pc,
                        watch_a=ZERO_W_A, watch_b=ZERO_W_B, a_globals=ag or None)
    r = b.run(label=label)
    txt = open(r["a_log"], errors="replace").read()
    lines = txt.splitlines()
    regs = []
    for ln in lines:
        m = p124.REG_RE.search(ln)
        if not m:
            continue
        pm = PS_RE.search(ln)
        regs.append({"pc": int(m.group(1), 16), "steps": int(m.group(5)),
                     "ps": int(pm.group(1), 16) if pm else None,
                     "regs": {int(k): int(v, 16)
                              for k, v in p124.REG_KV.findall(m.group(3))}})
    ack = [ln for ln in lines if "受理中断 vec=0x3E" in ln]
    ev = [ln for ln in lines if "事件位" in ln]
    inj = [ln for ln in lines if "注入请求" in ln]
    return {"phase": r.get("phase"), "error": r.get("error"),
            "b_count": int(r.get("b_count", 0)),
            "xfers": len(r.get("spi_xfers", [])),
            "cmd02": len(r.get("cmd02_windows", [])),
            "regs": regs, "ack": len(ack), "ack_first": ack[0][:240] if ack else None,
            "ev": len(ev), "ev_first": ev[0][:240] if ev else None,
            "inj": len(inj)}


def dynamic_checks(rep, out):
    if not (os.path.isfile(QEMU) and os.path.isfile(FWA) and os.path.isfile(FWB)):
        rep.info("skip", "缺 QEMU/固件，动态用例跳过")
        return

    # D0 阴性：vec0x3E 受理但不置 B1 bit7 → 槽 call 0 命中，桥保持 spi
    d0 = _run("r144_d0_gate_off", "0x812F0", inject=True, set_bits=False)
    ok_d0 = (d0["error"] is None and d0["ack"] == 1 and d0["ev"] == 0
             and len(d0["regs"]) == 0 and d0["phase"] == "spi"
             and d0["b_count"] >= 10 and d0["ack_first"] is not None
             and "0x0008129c" in d0["ack_first"])
    rep.check("动态 D0 阴性对照：0xCE136 单次合成 vec0x3E 被受理 1 次（ret=0xCE138→0x8129C，"
              "[0xB1] 保持 0x22 不置 bit7）；0x812F0（槽 0x3F0E4 call）0 命中；桥 phase=spi "
              f"b_count={d0['b_count']} → 门控必要", ok_d0,
              {"ack": d0["ack"], "ev": d0["ev"], "hits": len(d0["regs"]),
               "phase": d0["phase"], "b_count": d0["b_count"],
               "xfers": d0["xfers"], "cmd02": d0["cmd02"]})
    out["d0_gate_off"] = {"ack": d0["ack"], "ev": d0["ev"], "hits_812f0": len(d0["regs"]),
                          "phase": d0["phase"], "b_count": d0["b_count"],
                          "xfers": d0["xfers"], "cmd02": d0["cmd02"],
                          "ack_first": d0["ack_first"]}

    # D1 阳性 ISR 入口
    d1 = _run("r144_d1_isr", "0x8129C", inject=True, set_bits=True)
    ok_d1 = (d1["error"] is None and d1["ack"] == 1 and d1["ev"] == 1
             and "0x000000b0: 0x0022 -> 0x00a2" in (d1["ev_first"] or "")
             and len(d1["regs"]) == 1 and d1["regs"][0]["pc"] == 0x8129C)
    rep.check("动态 D1 阳性：0xCE136 单次合成 vec0x3E + inject-set 0xB0|=0x00A0"
              "（事件位日志 0x000000b0: 0x0022 -> 0x00a2）→ 受理 vec0x3E → 0x8129C 命中 1 次",
              ok_d1, {"ack": d1["ack"], "ev": d1["ev_first"], "hits": len(d1["regs"])})
    out["d1_isr_entry"] = {"ack": d1["ack"], "ev_first": d1["ev_first"],
                           "hits_8129c": len(d1["regs"]),
                           "first": {str(k): hex(v) for k, v in d1["regs"][0]["regs"].items()}
                           if d1["regs"] else None}

    # D2 阳性槽 call
    d2 = _run("r144_d2_call", "0x812F0", inject=True, set_bits=True)
    r2 = d2["regs"][0]["regs"] if d2["regs"] else {}
    ok_d2 = (d2["error"] is None and len(d2["regs"]) == 1 and r2.get(0) == 0xA92E8
             and r2.get(8) == 0x3F0E4 and r2.get(4) == 0x3F0E0)
    rep.check("动态 D2 阳性：0x812F0（槽 0x3F0E4 间接 call）命中 1 次，r0=0xA92E8 / "
              "r8=0x3F0E4 / r4=0x3F0E0 → ISR 第二分支把 0x3F0E4 当前回调 0xA92E8 调入", ok_d2,
              {"hits": len(d2["regs"]), "r0": hex(r2.get(0, 0)), "r8": hex(r2.get(8, 0))})
    out["d2_slot_call"] = {"hits_812f0": len(d2["regs"]),
                           "first": {str(k): hex(v) for k, v in r2.items()}}

    # D3 阳性回调入口
    d3 = _run("r144_d3_cb", "0x0A92E8", inject=True, set_bits=True)
    r3 = d3["regs"][0]["regs"] if d3["regs"] else {}
    ok_d3 = (d3["error"] is None and len(d3["regs"]) == 1 and r3.get(0) == 0xA92E8)
    rep.check("动态 D3 阳性：回调入口 0xA92E8 命中 1 次（r0=0xA92E8）→ 合成 vec0x3E 事件"
              "完成 ISR→槽→回调派发", ok_d3,
              {"hits": len(d3["regs"]), "r0": hex(r3.get(0, 0))})
    out["d3_callback_entry"] = {"hits_a92e8": len(d3["regs"]),
                                "first": {str(k): hex(v) for k, v in r3.items()}}

    # D4 阳性槽改写
    d4 = _run("r144_d4_rewrite", "0x0A9320", inject=True, set_bits=True)
    r4 = d4["regs"][0]["regs"] if d4["regs"] else {}
    ok_d4 = (d4["error"] is None and len(d4["regs"]) == 1 and r4.get(0) == 0xA9616
             and r4.get(12) == 0x3F0E4 and r4.get(8) == 0xBE
             and r4.get(9) == 0xB0 and r4.get(10) == 0x560)
    rep.check("动态 D4 阳性：0xA9320 命中 1 次，r0=0xA9616 / r12=0x3F0E4 → 回调在轮询 [0xBE] 前"
              "先把槽 0x3F0E4 改写为 0xA9616；同拍 r8=0xBE / r9=0xB0 / r10=0x560 / r11=0x45625",
              ok_d4, {"hits": len(d4["regs"]), "r0": hex(r4.get(0, 0)),
                      "r12": hex(r4.get(12, 0)), "r8": hex(r4.get(8, 0))})
    out["d4_slot_rewrite"] = {"hits_a9320": len(d4["regs"]),
                              "first": {str(k): hex(v) for k, v in r4.items()}}

    # D5 自旋环 cap64
    d5 = _run("r144_d5_spin", "0x0A9348", inject=True, set_bits=True, regmax=64)
    ok_d5 = (d5["error"] is None and len(d5["regs"]) == 64
             and all(x["pc"] == 0xA9348 and x["regs"].get(8) == 0xBE
                     and x["regs"].get(13) == 0x7A2 for x in d5["regs"])
             and d5["phase"] == "c01" and d5["b_count"] <= 2)
    rep.check("动态 D5 阳性：0xA9348（[0xBE] 轮询环头）在 reglog-max=64 下饱和命中 64 次，"
              "每次 r8=0xBE / r13=0x7A2 / r4=0；同轮 phase=c01 b_count=" + str(d5["b_count"])
              + "（桥不再推进 SPI）→ 回调在无 [0xBE] 硬件数据时原地自旋", ok_d5,
              {"hits": len(d5["regs"]), "phase": d5["phase"], "b_count": d5["b_count"],
               "first": {str(k): hex(v) for k, v in (d5["regs"][0]["regs"].items()
                                                     if d5["regs"] else [])}})
    out["d5_be_spin"] = {"hits_a9348": len(d5["regs"]), "phase": d5["phase"],
                         "b_count": d5["b_count"], "xfers": d5["xfers"],
                         "first": {str(k): hex(v) for k, v in d5["regs"][0]["regs"].items()}
                         if d5["regs"] else None}

    # D6 基线无注入
    d6 = _run("r144_d6_base", "0x0A9348", inject=False, set_bits=False)
    ok_d6 = (d6["error"] is None and len(d6["regs"]) == 0
             and d6["phase"] == "spi" and d6["b_count"] >= 50 and d6["xfers"] >= 40)
    rep.check("动态 D6 基线：不加任何注入，0xA9348 0 命中；桥 phase=spi b_count="
              f"{d6['b_count']} xfers={d6['xfers']} → 自旋环与 c01 停滞均由合成 vec0x3E 事件引入",
              ok_d6, {"hits": len(d6["regs"]), "phase": d6["phase"],
                      "b_count": d6["b_count"], "xfers": d6["xfers"]})
    out["d6_baseline"] = {"hits_a9348": len(d6["regs"]), "phase": d6["phase"],
                          "b_count": d6["b_count"], "xfers": d6["xfers"],
                          "cmd02": d6["cmd02"]}

    ok_sum = (ok_d0 and ok_d1 and ok_d2 and ok_d3 and ok_d4 and ok_d5 and ok_d6
              and out["d0_gate_off"]["ack"] == 1 and out["d0_gate_off"]["hits_812f0"] == 0
              and out["d1_isr_entry"]["hits_8129c"] == 1
              and out["d2_slot_call"]["hits_812f0"] == 1
              and out["d3_callback_entry"]["hits_a92e8"] == 1
              and out["d4_slot_rewrite"]["hits_a9320"] == 1
              and out["d5_be_spin"]["hits_a9348"] == 64
              and out["d6_baseline"]["hits_a9348"] == 0)
    rep.check("汇总：vec0x3E 事件门控（bit7=0 拒绝 0/bit7&bit5=1 放行 1）→ 槽 0x3F0E4 call 1 → "
              "回调 0xA92E8 1 → 槽改写 0xA9616 1 → [0xBE] 轮询环 64 饱和；基线 0 命中 → "
              "R143 的缺口是事件源；补上 vec0x3E/[0xB1].bit7 后下一阻塞点是回调对 [0xBE] 的硬件数据等待",
              ok_sum, out["d5_be_spin"])
    out["summary"] = {
        "negative_gate_ack": out["d0_gate_off"]["ack"],
        "negative_gate_slot_hits": out["d0_gate_off"]["hits_812f0"],
        "positive_isr_hits": out["d1_isr_entry"]["hits_8129c"],
        "positive_slot_hits": out["d2_slot_call"]["hits_812f0"],
        "positive_callback_hits": out["d3_callback_entry"]["hits_a92e8"],
        "positive_rewrite_hits": out["d4_slot_rewrite"]["hits_a9320"],
        "positive_be_spin_hits": out["d5_be_spin"]["hits_a9348"],
        "baseline_be_spin_hits": out["d6_baseline"]["hits_a9348"],
        "note": "diagnostic counterfactual via existing default-off fr-cpu injection knobs; "
                "no C/H change; not a natural QEMU hardware model and not counted as natural linkage",
    }


def main():
    rep = Reporter()
    out = {}
    print("== 静态/纯函数核验 ==")
    fw = Path(FWA).read_bytes()
    static_checks(rep, out, fw)
    print("== 动态反事实核验（真实 A/B 双机零旋钮 5 s，既有诊断注入开关，默认关）==")
    dynamic_checks(rep, out)
    print(f"RESULT: {rep.passed} PASS / {rep.failed} FAIL")
    ART.mkdir(parents=True, exist_ok=True)
    JSON_OUT.write_text(json.dumps({
        "round": 144,
        "source": "user continuation '继续推进双固件联动' on KNOWN_ISSUES.md §1 P1; "
                  "read-only static + default-off diagnostic counterfactual; no C/H change",
        "summary": "R143 located the dispatcher of slot 0x3F0E4 at A vec0x3E ISR 0x8129C gated by [0xB1]. "
                   "R144 decodes gate masks: ch0 slot 0x3F0E0 requires bit6&bit4 then clears bit6; ch1 "
                   "slot 0x3F0E4 requires bit7&bit5 then clears bit7. Among inventoried [0xB1] RMW sites, "
                   "firmware only clears bit7 (init 0xA8290; ISR 0x812E6) and sets/clears bit5/bit1 (cb_SH "
                   "0xA9330 borh #2 / 0xA9336 borl #2); no firmware site sets bit7 -> bit7 is an external "
                   "hardware event status bit, bit5 is enable. Using existing default-off diagnostic knobs "
                   "(inject-on-pc=0xCE136, inject-on-pc-vec=0x3E, inject-level=0x1E, inject-set-addr=0xB0, "
                   "inject-set-mask=0x00A0) with zero-knob A/B bridge: negative (no set mask) vec0x3E is "
                   "accepted once but [0xB1]=0x22 bit7=0 rejects, 0x812F0 0 hits and bridge stays phase=spi; "
                   "positive logs 0xB0 0x0022->0x00A2, accepts vec0x3E once, 0x8129C=1, 0x812F0=1 "
                   "(r0=0xA92E8, r8=0x3F0E4), callback 0xA92E8=1, 0xA9320=1 writes slot 0x3F0E4=0xA9616, "
                   "then 0xA9348 poll loop (lduh [0xBE]) hits 64 (reglog-max=64) and bridge stalls at "
                   "phase=c01 b_count<=2; baseline no injection: 0xA9348=0, phase=spi. Thus synthetic "
                   "vec0x3E reaches and runs cb_SH, but cb_SH immediately blocks polling [0xBE]; Task6 "
                   "flag4 0x780 is not released. Boundary: counterfactual diagnostic, not natural linkage.",
        "passed": rep.passed, "failed": rep.failed,
        "checks": rep.records, "data": out,
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0 if rep.failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())