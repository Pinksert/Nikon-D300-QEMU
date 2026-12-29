#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r145_be_delta_poll_exit_task6_wake.py — Round 145（P1 §1：双固件联动反事实续）

承接 R144：合成 vec0x3E + [0xB1].bit7 后，cb_SH 0xA92E8 改写槽 0x3F0E4=0xA9616，
随后卡在 0xA9348 lduh [0xBE] 轮询环。本轮不改 C/H、不新增环境变量，继续只用既有默认关诊断开关
（fr-cpu.poke-on-pc / poke-set，以及 R144 已验证的 inject-on-pc / inject-set-*）做反事实：

  S0：轮询语义是“相对快照的增量”：0xA9338 lduh [0xBE] -> r4（快照）；0xA933A lduh [0xBE] -> r0；
      0xA933C sub r4,r0；and 0xFFFF；cmp #2；0xA9346 bge -> 0xA9356；否则 0xA9348 lduh/sub/and/cmp，
      0xA9354 blt -> 0xA9348。差值 >=2 才出环。
  S1：出环后 0xA9356 ldi #6,r0；0xA935A btstl #2,r0；按 fr_bit_test，btstl 的 u4 直接作位掩码
      （mask=0x02，即 [0x06] 的 bit1）。0xA935C bne -> 0xA938A：清 B1 bit5/bit1、清槽 0x3F0E4、
      0xA93A6 int #0x40 = set_flg(4,0x100)；若 [0x06]&0x02==0 走 0xA935E..0xA9386 bra:d->0xA93A8，
      该段无 int、不置 flag4。
  S2：Task6 0xA7FC6 wai_flg(4,0x780,2) 返回点 0xA7FC8 -> 0xA7FD0 beq->0xA800A -> call 0xA8022
      （测 0x100、r4=0x7A2、call 0xA8F58）-> 0xA8F7A 槽 0x3F0E4=0xA95F2 -> int 0xD1=clr_flg(~0x200)
      -> 0xA8FC6 int 0xD2=wai_flg(4,0x200,0)。
  S3 纯函数：btstl_mask(2)=0x02；be_delta=(val-base)&0xFFFF：base=0 时 0/1 不出环、2/3 出环；
      clr_flg(~0x200) 后只剩 0x200。
  动态（A/B 双机零旋钮 runtime_b=5 s；诊断开关仅 A 侧、默认关；只读 reglog）：
    D0 基线无注入：0xA9348=0，phase=spi。
    D1 复现 R144：仅合成 vec0x3E+[B1] bit7：0xA9348 饱和 64，phase=c01。
    D2 合成事件+0xA9338 快照后 poke [0xBE]|=2（不置 [0x06]）：0xA9356=1、0xA938A=0、0xA7FC8=0。
    D3 合成事件+[0xBE]|=2+[0x06]|=0x02：0xA9356=1→0xA938A=1→0xA93A6=1(r4=4,r5=0x100)→
      Task6 0xA7FC8=1(r5=4,r6=0x780,r7=2)→0xA8FC6=1(r5=4,r6=0x200,r7=0)；0xA8FC8=0、0xA6AFC=0、
      0x81624=0，phase=spi。
    D4 边界：仅 [0xBE]|=1（差值 1<2）即使 [0x06] bit1 置位也仍自旋：0xA9348 饱和 16、0xA9356=0。
  边界：既有默认关诊断开关反事实，不是自然硬件模型；[0xBE]/[0x06] 真实来源未建模，不计自然打通。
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
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r145_be_delta_poll_exit_task6_wake"
JSON_OUT = ART / "r145_be_delta_poll_exit_task6_wake.json"

RUNTIME_B = 5.0
ZERO_W_A = {"D300_A_UART3_MODE2_TX_ACK": "1"}
ZERO_W_B = {"D300_CTR5C_SPI_GATE_NATURAL": "1"}
ANCHOR_PC = "0x0CE136"
INJECT_VEC = "0x3E"
INJECT_LEVEL = "0x1E"
POKE_ON_PC = "0x0A9338"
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
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}" + (f" :: {d[:300]}" if not ok else ""))

    def info(self, name, detail):
        d = detail if isinstance(detail, str) else json.dumps(detail, ensure_ascii=False)
        self.records.append({"name": name, "info": d[:4000]})


def btstl_mask(u4):
    return u4 & 0xFF


def be_delta(base, val):
    return (val - base) & 0xFFFF


def be_exits_small(base, val):
    return be_delta(base, val) >= 2


def after_clr_keep_mask(clr_bits):
    return (~clr_bits) & 0xFFFF


def static_checks(rep, out, fw):
    sites = p129.load_sites(fw, A_BASE)
    by = {pc: {"mn": mn, "v": v, "sz": sz} for pc, mn, v, sz in sites}

    def inst(pc, mn, **kw):
        s = by.get(pc)
        return bool(s and s["mn"] == mn and all(s["v"].get(k) == v for k, v in kw.items()))

    t = lambda pc: p129.rel_target(pc, by[pc]["sz"], by[pc]["v"])

    ok_s0 = (
        inst(0xA9322, "lduh", rj=8, ri=13) and inst(0xA9324, "ldi:20", i20=0x7A2, ri=1)
        and inst(0xA9328, "add", rj=1, ri=13) and inst(0xA9338, "lduh", rj=8, ri=4)
        and inst(0xA933A, "lduh", rj=8, ri=0) and inst(0xA933C, "sub", rj=4, ri=0)
        and inst(0xA933E, "ldi:20", i20=0xFFFF, ri=1) and inst(0xA9342, "and", rj=1, ri=0)
        and inst(0xA9344, "cmp", u4=2, ri=0) and inst(0xA9346, "bge") and t(0xA9346) == 0xA9356
        and inst(0xA9348, "lduh", rj=8, ri=0) and inst(0xA934A, "sub", rj=4, ri=0)
        and inst(0xA934C, "ldi:20", i20=0xFFFF, ri=1) and inst(0xA9350, "and", rj=1, ri=0)
        and inst(0xA9352, "cmp", u4=2, ri=0) and inst(0xA9354, "blt") and t(0xA9354) == 0xA9348
    )
    rep.check("静态 S0：[0xBE] 轮询=相对快照增量（0xA9338 lduh [BE]->r4 快照；sub r4,r0+and 0xFFFF+"
              "cmp #2：0xA9346 bge->0xA9356 跳过轮询，0xA9354 blt->0xA9348 原地自旋；0xA9322 另读 [BE]->r13+0x7A2）",
              ok_s0, {"bge_target": hex(t(0xA9346)), "blt_target": hex(t(0xA9354))})
    out["s0_be_poll"] = {
        "snapshot_load": "0xA9338 lduh [r8=0xBE] -> r4",
        "pre_check": "0xA933A lduh [0xBE]->r0; 0xA933C sub r4,r0; and 0xFFFF; cmp #2; 0xA9346 bge->0xA9356",
        "poll_loop": "0xA9348 lduh [0xBE]->r0; sub r4,r0; and 0xFFFF; cmp #2; 0xA9354 blt->0xA9348",
        "side_copy": "0xA9322 lduh [0xBE]->r13; +0x7A2",
    }

    ok_s1 = (
        inst(0xA9356, "ldi:20", i20=0x6, ri=0) and inst(0xA935A, "btstl", u4=2, ri=0)
        and inst(0xA935C, "bne") and t(0xA935C) == 0xA938A and inst(0xA938A, "mov", rj=9, ri=0)
        and inst(0xA938E, "bandh", u4=13, ri=0) and inst(0xA9392, "bandl", u4=13, ri=9)
        and inst(0xA9394, "ldi:8", i8=0, ri=0) and inst(0xA9396, "ldi:20", i20=0x3F0E4, ri=12)
        and inst(0xA939A, "st", rj=12, ri=0) and inst(0xA939C, "ldi:8", i8=4, ri=4)
        and inst(0xA939E, "ldi:20", i20=0x100, ri=5) and inst(0xA93A2, "ldi:8", i8=0xD0, ri=12)
        and inst(0xA93A4, "extsb", ri=12) and inst(0xA93A6, "int", u8=64)
        and inst(0xA93A8, "ld") and inst(0xA93AA, "ldm1") and inst(0xA93AC, "ret")
        and inst(0xA9386, "bra:d") and t(0xA9386) == 0xA93A8
        and not any(by[pc]["mn"] == "int" for pc in by if 0xA935E <= pc <= 0xA9384)
    )
    rep.check("静态 S1：出环后 0xA935A btstl #2,r0（u4=2 直接作 mask=0x02，测字节 [0x06] bit1）-> "
              "0xA935C bne 目标 0xA938A：清 B1 bit5/bit1、清槽 0x3F0E4=0、0xA93A6 int 0x40=set_flg(4,0x100)；"
              "为零时 0xA935E..0xA9386 bra:d->0xA93A8 且该段无 int/不置 flag4", ok_s1,
              {"bne_target": hex(t(0xA935C)), "bra_d_target": hex(t(0xA9386))})
    out["s1_post_loop_branch"] = {
        "test": "0xA935A btstl u4=2 ri=0 -> fr_bit_test loads byte [r0=0x06] & 0x02",
        "nonzero": "0xA935C bne->0xA938A: clear B1 bit5/1; clear slot 0x3F0E4; set_flg(4,0x100) at 0xA93A6; ret 0xA93AC",
        "zero": "0xA935E..0xA9386 bra:d->0xA93A8, no int/flag4 write",
    }

    ok_s2 = (
        inst(0xA7FB8, "ldi:20", i20=0x780, ri=6) and inst(0xA7FC0, "ldi:8", i8=4, ri=5)
        and inst(0xA7FC2, "ldi:8", i8=2, ri=7) and inst(0xA7FC6, "int", u8=64)
        and inst(0xA7FC8, "st", rj=4, ri=13) and inst(0xA7FD0, "beq") and t(0xA7FD0) == 0xA800A
        and inst(0xA800A, "call:d") and t(0xA800A) == 0xA8022 and inst(0xA8036, "ldi:20", i20=0x100, ri=1)
        and inst(0xA803A, "and") and inst(0xA8040, "ldi:20", i20=0x7A2, ri=4)
        and inst(0xA8044, "ldi:20", i20=0xA8F58, ri=12) and inst(0xA8048, "call:d", ri=12)
        and inst(0xA8F72, "ldi:20", i20=0xA95F2, ri=0)
        and inst(0xA8F76, "ldi:20", i20=0x3F0E4, ri=12) and inst(0xA8F7A, "st", rj=12, ri=0)
        and inst(0xA8F7C, "ldi:8", i8=4, ri=4) and inst(0xA8F7E, "ldi:32", i32=0xFFFFFDFF, ri=5)
        and inst(0xA8F84, "ldi:8", i8=0xD1, ri=12) and inst(0xA8F88, "int", u8=64)
        and inst(0xA8FBA, "ldi:8", i8=4, ri=5) and inst(0xA8FBC, "ldi:20", i20=0x200, ri=6)
        and inst(0xA8FC0, "ldi:8", i8=0, ri=7) and inst(0xA8FC2, "ldi:8", i8=0xD2, ri=12)
        and inst(0xA8FC6, "int", u8=64) and inst(0xA8FC8, "st", rj=4, ri=13)
    )
    rep.check("静态 S2：Task6 0xA7FC6 wai_flg(4,0x780,2) 返回点 0xA7FC8 -> 0xA7FD0 beq->0xA800A -> "
              "call 0xA8022（测 0x100，r4=0x7A2，call 0xA8F58）-> 0xA8F7A 槽 0x3F0E4=0xA95F2 -> "
              "int 0xD1=clr_flg(4,~0x200) -> 0xA8FC6 int 0xD2=wai_flg(4,0x200,0)，下一 PC 0xA8FC8",
              ok_s2, {"beq_target": hex(t(0xA7FD0)), "call_target": "0xA8F58"})
    out["s2_task6_next"] = {
        "wake_return": "0xA7FC8 after 0xA7FC6 wai_flg(4,0x780,2)",
        "dispatch": "0xA7FD0 beq->0xA800A -> call 0xA8022",
        "rearm_callback": "0x3F0E4=0xA95F2 at 0xA8F7A",
        "clear_then_wait": "0xA8F88 int 0xD1 clr_flg(4,0xFFFFFDFF) keeps only 0x200; 0xA8FC6 int 0xD2 wai_flg(4,0x200,0)",
    }

    ok_s3 = (
        btstl_mask(2) == 0x02 and (0x00 & btstl_mask(2)) == 0
        and (0x02 & btstl_mask(2)) == 0x02 and (0x04 & btstl_mask(2)) == 0
        and (be_exits_small(0, 0) is False) and (be_exits_small(0, 1) is False)
        and (be_exits_small(0, 2) is True) and (be_exits_small(0, 3) is True)
        and be_delta(0, 1) == 1 and be_delta(0, 2) == 2
        and after_clr_keep_mask(0xFFFFFDFF) == 0x200
    )
    rep.check("纯函数 S3：btstl_mask(2)=0x02（[0x06] bit1：0x00/0x04 不过、0x02 过）；be_delta(base=0,val)："
              "0/1 不出环、2/3 出环；clr_flg(~0x200) 后只剩 0x200", ok_s3,
              {"mask": hex(btstl_mask(2)), "keep": hex(after_clr_keep_mask(0xFFFFFDFF))})
    out["s3_pure"] = {"btstl_mask_2": "0x02", "be_small": {"0": False, "1": False, "2": True, "3": True},
                      "keep_after_clr": "0x0200"}


def _run(label, reg_pc, inject=True, be_mask=None, b06_mask=None, regmax=16):
    ag = []
    if inject:
        ag += ["-global", f"fr-cpu.inject-on-pc={ANCHOR_PC}",
               "-global", f"fr-cpu.inject-on-pc-vec={INJECT_VEC}",
               "-global", f"fr-cpu.inject-level={INJECT_LEVEL}",
               "-global", "fr-cpu.inject-set-addr=0xB0",
               "-global", "fr-cpu.inject-set-mask=0x00A0"]
    groups = []
    if be_mask is not None:
        groups.append(f"BE:{be_mask:04x}")
    if b06_mask is not None:
        groups.append(f"06:{b06_mask:04x}")
    if groups:
        ag += ["-global", f"fr-cpu.poke-on-pc={POKE_ON_PC}",
               "-global", "fr-cpu.poke-set=" + ",".join(groups),
               "-global", "fr-cpu.poke-max=1"]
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
                     "regs": {int(k): int(v, 16) for k, v in p124.REG_KV.findall(m.group(3))}})
    ack = [ln for ln in lines if "受理中断 vec=0x3E" in ln]
    pokes = [ln for ln in lines if "FR: poke" in ln]
    return {"phase": r.get("phase"), "error": r.get("error"),
            "b_count": int(r.get("b_count", 0)), "xfers": len(r.get("spi_xfers", [])),
            "cmd02": len(r.get("cmd02_windows", [])),
            "regs": regs, "ack": len(ack), "pokes": pokes}


def _rr(x):
    return {str(k): hex(v) for k, v in x["regs"].items()} if x else None


def dynamic_checks(rep, out):
    if not (os.path.isfile(QEMU) and os.path.isfile(FWA) and os.path.isfile(FWB)):
        rep.info("skip", "缺 QEMU/固件，动态用例跳过")
        return
    # D0 基线
    d0 = _run("r145_d0_base", "0x0A9348", inject=False)
    ok_d0 = (d0["error"] is None and len(d0["regs"]) == 0 and d0["phase"] == "spi"
             and d0["b_count"] >= 50 and d0["xfers"] >= 40 and d0["pokes"] == [])
    rep.check(f"动态 D0 基线：无注入/poke，0xA9348 0 命中、phase={d0['phase']} b_count={d0['b_count']} "
              f"xfers={d0['xfers']}", ok_d0, {"hits": len(d0["regs"]), "phase": d0["phase"],
              "b_count": d0["b_count"], "xfers": d0["xfers"]})
    out["d0_baseline"] = {"hits_a9348": len(d0["regs"]), "phase": d0["phase"],
                          "b_count": d0["b_count"], "xfers": d0["xfers"], "cmd02": d0["cmd02"]}

    # D1 R144 复现
    d1 = _run("r145_d1_spin", "0x0A9348", inject=True, regmax=64)
    ok_d1 = (d1["error"] is None and len(d1["regs"]) == 64
             and all(x["pc"] == 0xA9348 and x["regs"].get(8) == 0xBE and x["regs"].get(4) == 0
                     for x in d1["regs"]) and d1["phase"] == "c01" and d1["b_count"] <= 2)
    rep.check(f"动态 D1 复现 R144：仅 vec0x3E+[B1]bit7 无 [0xBE] 增量，0xA9348 饱和 64、phase={d1['phase']} "
              f"b_count={d1['b_count']}", ok_d1, {"hits": len(d1["regs"]), "phase": d1["phase"],
              "b_count": d1["b_count"], "first": _rr(d1["regs"][0] if d1["regs"] else None)})
    out["d1_r144_spin"] = {"hits_a9348": len(d1["regs"]), "phase": d1["phase"],
                           "b_count": d1["b_count"], "first": _rr(d1["regs"][0] if d1["regs"] else None)}

    # D2 仅 BE|=2
    d2a = _run("r145_d2a_out", "0x0A9356", inject=True, be_mask=0x0002)
    r2a = d2a["regs"][0]["regs"] if d2a["regs"] else {}
    ok_d2a = (d2a["error"] is None and len(d2a["regs"]) == 1 and d2a["regs"][0]["pc"] == 0xA9356
              and r2a.get(0) == 6 and r2a.get(4) == 0 and r2a.get(8) == 0xBE
              and any("poke-set 1" in p and "pc=0x000a9338" in p for p in d2a["pokes"])
              and d2a["phase"] == "spi")
    rep.check(f"动态 D2a：vec0x3E 后于 0xA9338 快照后 poke [0xBE] 0x0000->0x0002（不置 [0x06]），"
              f"0xA9356 命中 1（r0=6/r4=0/r8=0xBE）；phase={d2a['phase']} b_count={d2a['b_count']}", ok_d2a,
              {"hits": len(d2a["regs"]), "pokes": d2a["pokes"][:2], "phase": d2a["phase"],
               "b_count": d2a["b_count"], "first": _rr(d2a["regs"][0] if d2a["regs"] else None)})
    out["d2a_exit_only"] = {"hits_a9356": len(d2a["regs"]), "phase": d2a["phase"],
                            "b_count": d2a["b_count"], "xfers": d2a["xfers"],
                            "poke": d2a["pokes"][0][:200] if d2a["pokes"] else None,
                            "first": _rr(d2a["regs"][0] if d2a["regs"] else None)}

    d2b = _run("r145_d2b_no_branch", "0x0A938A", inject=True, be_mask=0x0002)
    ok_d2b = d2b["error"] is None and len(d2b["regs"]) == 0
    rep.check(f"动态 D2b：仅 [0xBE]|=2 时 0xA938A（set_flg 分支）0 命中、phase={d2b['phase']}", ok_d2b,
              {"hits": len(d2b["regs"]), "phase": d2b["phase"], "b_count": d2b["b_count"]})
    out["d2b_fallback_no_branch"] = {"hits_a938a": len(d2b["regs"]), "phase": d2b["phase"],
                                     "b_count": d2b["b_count"]}

    d2c = _run("r145_d2c_no_wake", "0x0A7FC8", inject=True, be_mask=0x0002)
    ok_d2c = d2c["error"] is None and len(d2c["regs"]) == 0 and d2c["phase"] == "spi"
    rep.check(f"动态 D2c：仅 [0xBE]|=2 时 Task6 返回点 0xA7FC8 仍 0 命中、phase={d2c['phase']}", ok_d2c,
              {"hits": len(d2c["regs"]), "phase": d2c["phase"], "b_count": d2c["b_count"]})
    out["d2c_task6_not_woken"] = {"hits_a7fc8": len(d2c["regs"]), "phase": d2c["phase"],
                                  "b_count": d2c["b_count"]}
    # D3 全量：BE|=2 + [0x06]|=0x0200
    d3a = _run("r145_d3a_out", "0x0A9356", inject=True, be_mask=0x0002, b06_mask=0x0200)
    ok_d3a = (d3a["error"] is None and len(d3a["regs"]) == 1 and d3a["regs"][0]["pc"] == 0xA9356
              and any("poke-set 2" in p for p in d3a["pokes"]) and d3a["phase"] == "spi")
    rep.check(f"动态 D3a：poke-set 2 组（BE|=2, [0x06]|=0x02）后 0xA9356 命中 1、phase={d3a['phase']} "
              f"b_count={d3a['b_count']}", ok_d3a,
              {"hits": len(d3a["regs"]), "pokes": d3a["pokes"][:1], "phase": d3a["phase"]})
    out["d3a_exit"] = {"hits_a9356": len(d3a["regs"]), "phase": d3a["phase"], "b_count": d3a["b_count"],
                       "poke": d3a["pokes"][0][:200] if d3a["pokes"] else None}

    d3b = _run("r145_d3b_branch", "0x0A938A", inject=True, be_mask=0x0002, b06_mask=0x0200)
    ok_d3b = d3b["error"] is None and len(d3b["regs"]) == 1 and d3b["regs"][0]["pc"] == 0xA938A
    rep.check("动态 D3b：同条件下 0xA938A 命中 1 → [0x06]&0x02!=0 走 set_flg 分支", ok_d3b,
              {"hits": len(d3b["regs"]), "first": _rr(d3b["regs"][0] if d3b["regs"] else None)})
    out["d3b_branch"] = {"hits_a938a": len(d3b["regs"]), "first": _rr(d3b["regs"][0] if d3b["regs"] else None)}

    d3c = _run("r145_d3c_setflg100", "0x0A93A6", inject=True, be_mask=0x0002, b06_mask=0x0200)
    r3c = d3c["regs"][0]["regs"] if d3c["regs"] else {}
    ok_d3c = (d3c["error"] is None and len(d3c["regs"]) == 1 and d3c["regs"][0]["pc"] == 0xA93A6
              and r3c.get(4) == 4 and r3c.get(5) == 0x100 and d3c["phase"] == "spi")
    rep.check(f"动态 D3c：0xA93A6 int 0x40 命中 1，r4=4/r5=0x100 → set_flg(4,0x100)；phase={d3c['phase']}",
              ok_d3c, {"hits": len(d3c["regs"]), "r4": hex(r3c.get(4, 0)), "r5": hex(r3c.get(5, 0)),
                       "phase": d3c["phase"], "b_count": d3c["b_count"]})
    out["d3c_setflg100"] = {"hits_a93a6": len(d3c["regs"]), "phase": d3c["phase"],
                            "b_count": d3c["b_count"], "first": _rr(d3c["regs"][0] if d3c["regs"] else None)}

    d3d = _run("r145_d3d_task6wake", "0x0A7FC8", inject=True, be_mask=0x0002, b06_mask=0x0200)
    r3d = d3d["regs"][0]["regs"] if d3d["regs"] else {}
    ok_d3d = (d3d["error"] is None and len(d3d["regs"]) == 1 and d3d["regs"][0]["pc"] == 0xA7FC8
              and r3d.get(5) == 4 and r3d.get(6) == 0x780 and r3d.get(7) == 2 and d3d["phase"] == "spi")
    rep.check(f"动态 D3d：Task6 0xA7FC6 的下一 PC 0xA7FC8 命中 1，r5=4/r6=0x780/r7=2 → Task6 等待返回；"
              f"phase={d3d['phase']} b_count={d3d['b_count']}", ok_d3d,
              {"hits": len(d3d["regs"]), "r5": hex(r3d.get(5, 0)), "r6": hex(r3d.get(6, 0)),
               "r7": hex(r3d.get(7, 0)), "phase": d3d["phase"], "b_count": d3d["b_count"]})
    out["d3d_task6_wake"] = {"hits_a7fc8": len(d3d["regs"]), "phase": d3d["phase"],
                             "b_count": d3d["b_count"], "first": _rr(d3d["regs"][0] if d3d["regs"] else None)}

    d3e = _run("r145_d3e_wait200", "0x0A8FC6", inject=True, be_mask=0x0002, b06_mask=0x0200)
    r3e = d3e["regs"][0]["regs"] if d3e["regs"] else {}
    ok_d3e = (d3e["error"] is None and len(d3e["regs"]) == 1 and d3e["regs"][0]["pc"] == 0xA8FC6
              and r3e.get(5) == 4 and r3e.get(6) == 0x200 and r3e.get(7) == 0 and d3e["phase"] == "spi")
    rep.check(f"动态 D3e：Task6 被唤醒后 0xA8FC6 int 0xD2 命中 1，r5=4/r6=0x200/r7=0 → 槽改 0xA95F2 后"
              f"阻塞等 flag4 0x200；phase={d3e['phase']} b_count={d3e['b_count']}", ok_d3e,
              {"hits": len(d3e["regs"]), "r5": hex(r3e.get(5, 0)), "r6": hex(r3e.get(6, 0)),
               "r7": hex(r3e.get(7, 0)), "phase": d3e["phase"], "b_count": d3e["b_count"]})
    out["d3e_task6_wait200"] = {"hits_a8fc6": len(d3e["regs"]), "phase": d3e["phase"],
                                "b_count": d3e["b_count"], "first": _rr(d3e["regs"][0] if d3e["regs"] else None)}

    d3f = _run("r145_d3f_still_stuck", "0x0A8FC8", inject=True, be_mask=0x0002, b06_mask=0x0200)
    ok_d3f = d3f["error"] is None and len(d3f["regs"]) == 0 and d3f["phase"] == "spi"
    rep.check(f"动态 D3f：0xA8FC6 下一 PC 0xA8FC8 为 0 命中 → Task6 卡在 wai_flg(4,0x200,0)；"
              f"phase={d3f['phase']}", ok_d3f, {"hits": len(d3f["regs"]), "phase": d3f["phase"]})
    out["d3f_task6_still_blocked"] = {"hits_a8fc8": len(d3f["regs"]), "phase": d3f["phase"],
                                      "b_count": d3f["b_count"]}

    d3g = _run("r145_d3g_no_2000", "0x0A6AFC", inject=True, be_mask=0x0002, b06_mask=0x0200)
    ok_d3g = d3g["error"] is None and len(d3g["regs"]) == 0
    rep.check("动态 D3g：0xA6AFC（Task6 首处 set_flg(4,0x2000)）仍 0 命中 → Task6 卡在 0x200，未产出 0x2000",
              ok_d3g, {"hits": len(d3g["regs"]), "phase": d3g["phase"], "b_count": d3g["b_count"]})
    out["d3g_no_2000_writer"] = {"hits_a6afc": len(d3g["regs"]), "phase": d3g["phase"],
                                 "b_count": d3g["b_count"]}

    d3h = _run("r145_d3h_task1_stuck", "0x081624", inject=True, be_mask=0x0002, b06_mask=0x0200)
    ok_d3h = d3h["error"] is None and len(d3h["regs"]) == 0 and d3h["phase"] == "spi"
    rep.check(f"动态 D3h：Task1 0x81622 下一 PC 0x81624 仍 0 命中 → Task1 仍卡 flag4 0x2000；"
              f"phase={d3h['phase']}", ok_d3h, {"hits": len(d3h["regs"]), "phase": d3h["phase"]})
    out["d3h_task1_still_blocked"] = {"hits_a81624": len(d3h["regs"]), "phase": d3h["phase"],
                                      "b_count": d3h["b_count"]}

    # D4 边界：BE 增量=1
    d4a = _run("r145_d4a_delta1_spin", "0x0A9348", inject=True, be_mask=0x0001, b06_mask=0x0200, regmax=16)
    ok_d4a = (d4a["error"] is None and len(d4a["regs"]) == 16
              and all(x["pc"] == 0xA9348 and x["regs"].get(8) == 0xBE and x["regs"].get(4) == 0
                      for x in d4a["regs"]) and d4a["phase"] == "c01" and d4a["b_count"] <= 2)
    rep.check(f"动态 D4a 边界：poke [0xBE]=1（差值 1<2）且 [0x06]|=0x02，0xA9348 仍饱和 16、"
              f"phase={d4a['phase']} b_count={d4a['b_count']}", ok_d4a,
              {"hits": len(d4a["regs"]), "phase": d4a["phase"], "b_count": d4a["b_count"]})
    out["d4a_delta1_still_spin"] = {"hits_a9348": len(d4a["regs"]), "phase": d4a["phase"],
                                    "b_count": d4a["b_count"],
                                    "first": _rr(d4a["regs"][0] if d4a["regs"] else None)}

    d4b = _run("r145_d4b_delta1_no_exit", "0x0A9356", inject=True, be_mask=0x0001, b06_mask=0x0200)
    ok_d4b = d4b["error"] is None and len(d4b["regs"]) == 0 and d4b["phase"] == "c01"
    rep.check(f"动态 D4b 边界：差值 1 条件下 0xA9356 0 命中、phase={d4b['phase']} → 未出环", ok_d4b,
              {"hits": len(d4b["regs"]), "phase": d4b["phase"], "b_count": d4b["b_count"]})
    out["d4b_delta1_no_exit"] = {"hits_a9356": len(d4b["regs"]), "phase": d4b["phase"],
                                 "b_count": d4b["b_count"]}

    ok_sum = all([ok_d0, ok_d1, ok_d2a, ok_d2b, ok_d2c, ok_d3a, ok_d3b, ok_d3c, ok_d3d,
                  ok_d3e, ok_d3f, ok_d3g, ok_d3h, ok_d4a, ok_d4b])
    out["summary"] = {
        "baseline_a9348_hits": out["d0_baseline"]["hits_a9348"],
        "single_vec_a9348_hits": out["d1_r144_spin"]["hits_a9348"],
        "be_delta2_only_a9356_hits": out["d2a_exit_only"]["hits_a9356"],
        "be_delta2_only_a938a_hits": out["d2b_fallback_no_branch"]["hits_a938a"],
        "be_delta2_only_a7fc8_hits": out["d2c_task6_not_woken"]["hits_a7fc8"],
        "full_a9356_hits": out["d3a_exit"]["hits_a9356"],
        "full_a938a_hits": out["d3b_branch"]["hits_a938a"],
        "full_a93a6_hits": out["d3c_setflg100"]["hits_a93a6"],
        "full_a7fc8_hits": out["d3d_task6_wake"]["hits_a7fc8"],
        "full_a8fc6_hits": out["d3e_task6_wait200"]["hits_a8fc6"],
        "full_a8fc8_hits": out["d3f_task6_still_blocked"]["hits_a8fc8"],
        "full_a6afc_hits": out["d3g_no_2000_writer"]["hits_a6afc"],
        "full_a81624_hits": out["d3h_task1_still_blocked"]["hits_a81624"],
        "delta1_a9348_hits": out["d4a_delta1_still_spin"]["hits_a9348"],
        "delta1_a9356_hits": out["d4b_delta1_no_exit"]["hits_a9356"],
        "note": "diagnostic counterfactual via existing default-off fr-cpu injection/poke knobs; "
                "no C/H change; [0xBE]/[0x06] hardware sources still unmodelled; not natural linkage",
    }
    rep.check("汇总：基线 0；仅 vec0x3E 时 0xA9348 64 饱和；BE 增量 1 仍 16 饱和；BE|=2 单独 0xA9356=1 但 "
              "0xA938A/0xA7FC8=0；BE|=2+[0x06]&0x02 后 0xA938A=1→0xA93A6=1(r4=4,r5=0x100)→Task6 0xA7FC8=1→"
              "0xA8FC6=1(r5=4,r6=0x200,r7=0)，随后 0xA8FC8=0/0xA6AFC=0/0x81624=0 → 下一阻塞=Task6 flag4 0x200；"
              "诊断反事实、不改 C/H、非自然打通", ok_sum, out["summary"])


def main():
    rep = Reporter()
    out = {}
    print("== 静态/纯函数核验 ==")
    fw = Path(FWA).read_bytes()
    static_checks(rep, out, fw)
    print("== 动态反事实核验（真实 A/B 双机零旋钮 5 s，既有默认关诊断开关）==")
    dynamic_checks(rep, out)
    print(f"RESULT: {rep.passed} PASS / {rep.failed} FAIL")
    ART.mkdir(parents=True, exist_ok=True)
    JSON_OUT.write_text(json.dumps({
        "round": 145,
        "source": "user continuation '继续推进双固件联动' on KNOWN_ISSUES.md §1 P1; read-only static + default-off diagnostic counterfactual; no C/H change",
        "summary": "R144 showed cb_SH spins polling [0xBE]. R145 decodes the poll as delta-from-snapshot: 0xA9338 lduh [0xBE]->r4; exit when (([0xBE]-r4)&0xFFFF)>=2 (0xA9346 bge / 0xA9354 blt). After exit 0xA935A btstl #2 tests [0x06]&0x02 (u4 is a mask, bit1). Nonzero -> 0xA938A clears B1 bit5/1, clears slot 0x3F0E4, 0xA93A6 set_flg(4,0x100); zero -> fallback returns no flag4. Counterfactual using existing default-off poke-on-pc=0xA9338: baseline 0xA9348=0; single vec0x3E gives 64 hits/c01; BE|=2 alone gives 0xA9356=1 but 0xA938A=0 and Task6 0xA7FC8=0; BE|=1 stays spinning. BE|=2 + [0x06]|=0x02: 0xA9356=1 -> 0xA938A=1 -> 0xA93A6=1 (r4=4,r5=0x100) -> Task6 wake 0xA7FC8=1 (r5=4,r6=0x780,r7=2) -> Task6 calls 0xA8F58, sets slot 0x3F0E4=0xA95F2, clears flag4 except 0x200, blocks at 0xA8FC6 wai_flg(4,0x200,0); 0xA8FC8=0, 0xA6AFC=0, 0x81624=0; bridge stays spi. Next blocker = Task6 flag4 0x200; diagnostic counterfactual only, no C/H change, not natural hardware/linkage.",
        "passed": rep.passed, "failed": rep.failed,
        "checks": rep.records, "data": out,
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0 if rep.failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())