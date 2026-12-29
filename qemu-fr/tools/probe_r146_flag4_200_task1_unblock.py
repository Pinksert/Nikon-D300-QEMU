#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r146_flag4_200_task1_unblock.py — Round 146（P1 §1：双固件联动反事实续）

承接 R145：Task6 改写槽 0x3F0E4=0xA95F2 后阻塞在 0xA8FC6 wai_flg(4,0x200,0)。
本轮不改 C/H、不新增环境变量，只用既有默认关诊断开关做两步反事实：

  S0：Task6 0xA7F10 每轮先用 int 0xD1 清 flag4 0x780 位（r5=0xFFFFF87F），
      再把槽 0x3F0E4 重置为 0xA92E8，随后在 0xA7FC6 wai_flg(4,0x780,2) 等待。
      0xA7FD0 只测返回结果的 bit7(0x80)；为 0 则 0xA800A call 0xA8022。
  S1：0xA8022 测 0x100 分支 -> 0xA8F58：槽=0xA95F2，int 0xD1 clr_flg(4,0xFFFFFDFF)，
      0xA8FC6 wai_flg(4,0x200,0)。
  S2：槽回调 0xA95F2 清槽并 int 0xD0=set_flg(4,0x200)；ISR 0x8129C 读 B1 条件后经
      0x812E8/0x812F0 call 槽 0x3F0E4。
  S3：Task6 状态 1 循环 0xA6BF2->0xA6C02->0xA6C28->0xA6C50->0xA6C88->0xA6C96->0xA6CAA；
      0xA6CAA int 0xD0=set_flg(4,0x2000)，全镜像共 7 处同型写者。
  动态（真实 A/B 双机零旋钮 5 s；诊断开关仅 A 侧、默认关；只读 reglog）：
    D0 基线：0x81624=0。
    D1 setflg-on-pc=0xA7FC6 bits=0x100 + inject-on-pc=0xA8FC4 vec0x3E：
       0xA6CAA=1（r4=4,r5=0x2000,r12=0xD0）-> 0x81624=1（r5=4,r6=0x2000,r7=2）。
    D2 Task6 路径：0xA6C02=1、0xA6C88=1、槽回调 0xA95F2=2（两次真实 vec0x3E）。
    D3 Task1 越过 0x81622 后卡在下一等待 0x81654 wai_flg(9,0x1000,2)（0x81654=1，0x81656=0）。
    D4 其余 6 处 set_flg(4,0x2000) 写者与基线 0 命中；仅 0xA6CAA 命中。
  边界：现有默认关诊断开关反事实，不是自然硬件模型；不计自然打通，不改 C/H。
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
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r146_flag4_200_task1_unblock"
JSON_OUT = ART / "r146_flag4_200_task1_unblock.json"

RUNTIME_B = 5.0
ZERO_W_A = {"D300_A_UART3_MODE2_TX_ACK": "1"}
ZERO_W_B = {"D300_CTR5C_SPI_GATE_NATURAL": "1"}
PS_RE = re.compile(r"ps=0x([0-9a-fA-F]+)")
MAIN_GLOBALS = [
    "-global", "fr-cpu.setflg-on-pc=0x0A7FC6",
    "-global", "fr-cpu.setflg-id=4",
    "-global", "fr-cpu.setflg-bits=0x100",
    "-global", "fr-cpu.inject-on-pc=0x0A8FC4",
    "-global", "fr-cpu.inject-on-pc-vec=0x3E",
    "-global", "fr-cpu.inject-level=0x1E",
    "-global", "fr-cpu.inject-set-addr=0xB0",
    "-global", "fr-cpu.inject-set-mask=0x00A0",
]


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


def wake_or(flag, pattern):
    return (flag & pattern) != 0


def static_checks(rep, out, fw):
    sites = p129.load_sites(fw, A_BASE)
    by = {pc: {"mn": mn, "v": v, "sz": sz} for pc, mn, v, sz in sites}

    def inst(pc, mn, **kw):
        s = by.get(pc)
        return bool(s and s["mn"] == mn and all(s["v"].get(k) == v for k, v in kw.items()))

    def t(pc):
        return p129.rel_target(pc, by[pc]["sz"], by[pc]["v"])

    def near_r5(pc, val):
        return any(by.get(p, {}).get("mn") == "ldi:20" and by[p]["v"].get("i20") == val
                   and by[p]["v"].get("ri") == 5 for p in range(pc - 14, pc, 2) if p in by)

    ok_s0 = (
        inst(0xA7F6C, "ldi:8", i8=4, ri=4) and inst(0xA7F6E, "ldi:32", i32=0xFFFFF87F, ri=5)
        and inst(0xA7F74, "ldi:8", i8=0xD1, ri=12) and inst(0xA7F78, "int", u8=64)
        and inst(0xA7F7A, "ldi:20", i20=0xA92E8, ri=0) and inst(0xA7F7E, "ldi:20", i20=0x3F0E4, ri=12)
        and inst(0xA7F82, "st", rj=12, ri=0) and inst(0xA7FB8, "ldi:20", i20=0x780, ri=6)
        and inst(0xA7FBC, "ldi:8", i8=0xD2, ri=12) and inst(0xA7FC0, "ldi:8", i8=4, ri=5)
        and inst(0xA7FC2, "ldi:8", i8=2, ri=7) and inst(0xA7FC6, "int", u8=64)
        and inst(0xA7FC8, "st", rj=4, ri=13) and inst(0xA7FCC, "ldi:8", i8=0x80, ri=1)
        and inst(0xA7FCE, "and") and inst(0xA7FD0, "beq") and t(0xA7FD0) == 0xA800A
    )
    rep.check("静态 S0：Task6 0xA7F10 先 clr_flg(4,0xFFFFF87F) 清 0x780 位、槽 0x3F0E4 重置 "
              "0xA92E8，再 0xA7FC6 wai_flg(4,0x780,2)；返回后 0xA7FD0 测 0x80 位，为 0 跳 0xA800A",
              ok_s0, {"beq_target": hex(t(0xA7FD0)), "clr_mask_r5": "0xFFFFF87F"})
    out["s0_task6_reset_wait"] = {
        "pre_clear": "0xA7F6C ldi r4=4; 0xA7F6E ldi32 r5=0xFFFFF87F; 0xA7F78 int 0xD1 clr_flg(4,~0x780)",
        "slot_reset": "0xA7F7A ldi r0=0xA92E8; 0xA7F7E ldi r12=0x3F0E4; 0xA7F82 st",
        "wait": "0xA7FBC r12=0xD2; 0xA7FB8 r6=0x780; 0xA7FC0 r5=4; 0xA7FC2 r7=2; 0xA7FC6 int 0x40",
        "post_wait": "0xA7FC8 st; 0xA7FCC ldi r1=0x80; 0xA7FCE and; 0xA7FD0 beq->0xA800A",
    }

    ok_s1 = (
        inst(0xA800A, "call:d") and t(0xA800A) == 0xA8022
        and inst(0xA8036, "ldi:20", i20=0x100, ri=1) and inst(0xA803A, "and")
        and inst(0xA803C, "beq:d") and t(0xA803C) == 0xA8052
        and inst(0xA8044, "ldi:20", i20=0xA8F58, ri=12) and inst(0xA8048, "call:d", ri=12)
        and inst(0xA804C, "ldi:20", i20=0xA819A, ri=12) and inst(0xA8050, "jmp", ri=12)
        and inst(0xA8F72, "ldi:20", i20=0xA95F2, ri=0) and inst(0xA8F76, "ldi:20", i20=0x3F0E4, ri=12)
        and inst(0xA8F7A, "st", rj=12, ri=0) and inst(0xA8F7E, "ldi:32", i32=0xFFFFFDFF, ri=5)
        and inst(0xA8F84, "ldi:8", i8=0xD1, ri=12) and inst(0xA8F88, "int", u8=64)
        and inst(0xA8FBC, "ldi:20", i20=0x200, ri=6) and inst(0xA8FC0, "ldi:8", i8=0, ri=7)
        and inst(0xA8FC2, "ldi:8", i8=0xD2, ri=12) and inst(0xA8FC6, "int", u8=64)
        and inst(0xA8FC8, "st", rj=4, ri=13)
    )
    rep.check("静态 S1：0x100 分支 0xA800A call 0xA8022 -> 0xA8F58 写槽 0xA95F2 -> "
              "0xA8F88 clr_flg(4,0xFFFFFDFF) -> 0xA8FC6 wai_flg(4,0x200,0)",
              ok_s1, {"branch": "0xA803C beq->0xA8052; 0xA8048 call 0xA8F58; 0xA8050 jmp 0xA819A"})
    out["s1_task6_branch_100"] = {
        "call": "0xA800A call:d->0xA8022",
        "test_100": "0xA8036 ldi r1=0x100; 0xA803A and; 0xA803C beq->0xA8052 (other branches)",
        "call_a8f58": "0xA8044 r12=0xA8F58; 0xA8048 call:d r12; 0xA804C r12=0xA819A; 0xA8050 jmp r12",
        "a8f58": "0xA8F7A slot 0x3F0E4=0xA95F2; 0xA8F7E r5=0xFFFFFDFF; 0xA8F88 int 0xD1; "
                 "0xA8FBC r6=0x200; 0xA8FC6 int 0xD2 wai_flg(4,0x200,0)",
    }

    ok_s2 = (
        inst(0xA95F2, "ldi:20", i20=0xB0, ri=4) and inst(0xA9600, "ldi:8", i8=0, ri=0)
        and inst(0xA9602, "ldi:20", i20=0x3F0E4, ri=12) and inst(0xA9606, "st", rj=12, ri=0)
        and inst(0xA9608, "ldi:8", i8=4, ri=4) and inst(0xA960A, "ldi:20", i20=0x200, ri=5)
        and inst(0xA960E, "ldi:8", i8=0xD0, ri=12) and inst(0xA9612, "int", u8=64)
        and inst(0xA9614, "ret") and inst(0x812A6, "ldi:20", i20=0x3F0E0, ri=4)
        and inst(0x812AA, "ldi:20", i20=0x3F0E4, ri=8)
        and inst(0x812E8, "ld") and inst(0x812EE, "ld") and inst(0x812F0, "call", ri=0)
    )
    rep.check("静态 S2：槽回调 0xA95F2 清 0x3F0E4=0 并 int 0xD0=set_flg(4,0x200)；ISR 0x8129C 在 "
              "0x812E8/0x812EE/0x812F0 读 B1 条件并 call 槽函数", ok_s2,
              {"slot_clear": "0xA9602/0xA9606", "setflg": "0xA9608 r4=4; 0xA960A r5=0x200; 0xA9612 int 0xD0"})
    out["s2_slot_callback"] = {
        "callback": "0xA95F2: clear slot 0x3F0E4 at 0xA9606; r4=4 at 0xA9608; r5=0x200 at 0xA960A; "
                    "r12=0xD0 at 0xA960E; int 0x40 at 0xA9612; ret 0xA9614",
        "isr_dispatch": "0x812A6 r4=0x3F0E0; 0x812AA r8=0x3F0E4; 0x812E8 ld r8; 0x812EE ld r8; 0x812F0 call r0",
    }

    flg4_2000 = [0xA6AFC, 0xA6BBE, 0xA6CAA, 0xA6CDC, 0xA7400, 0xA8EB8, 0xA9170]
    ok_sites = all(inst(pc, "int", u8=64) and near_r5(pc, 0x2000) for pc in flg4_2000)
    ok_s3 = (
        inst(0xA6BF2, "btsth", u4=8, ri=10) and inst(0xA6BF4, "beq") and t(0xA6BF4) == 0xA6C02
        and inst(0xA6C02, "ldi:20", i20=0xA7BBC, ri=12) and inst(0xA6C06, "call", ri=12)
        and inst(0xA6C08, "ldi:20", i20=0xA7C16, ri=12) and inst(0xA6C0C, "call", ri=12)
        and inst(0xA6C0E, "btsth", u4=8, ri=9) and inst(0xA6C10, "beq:d") and t(0xA6C10) == 0xA6C28
        and inst(0xA6C28, "cmp", u4=0, ri=11) and inst(0xA6C2A, "bne") and t(0xA6C2A) == 0xA6C32
        and inst(0xA6C50, "bandh", u4=7, ri=10) and inst(0xA6C52, "call") and t(0xA6C52) == 0xA6F44
        and inst(0xA6C54, "btsth", u4=8, ri=10) and inst(0xA6C56, "beq")
        and inst(0xA6C62, "ldi:20", i20=0xA7BBC, ri=12) and inst(0xA6C68, "ldi:20", i20=0xA7C16, ri=12)
        and inst(0xA6C72, "btstl", u4=4, ri=0) and inst(0xA6C74, "bne:d") and t(0xA6C74) == 0xA6C80
        and inst(0xA6C80, "ldi:20", i20=0x6, ri=0) and inst(0xA6C84, "btstl", u4=2, ri=0)
        and inst(0xA6C86, "bne") and t(0xA6C86) == 0xA6C50
        and inst(0xA6C88, "ldi:8", i8=0, ri=0) and inst(0xA6C8A, "ldi:20", i20=0x3F00C, ri=12)
        and inst(0xA6C8E, "st", rj=12, ri=0) and inst(0xA6C90, "ldi:20", i20=0x3F008, ri=12)
        and inst(0xA6C94, "st", rj=12, ri=0) and inst(0xA6C96, "ldi:8", i8=6, ri=4)
        and inst(0xA6C98, "ldi:8", i8=1, ri=5) and inst(0xA6C9A, "ldi:8", i8=0xE5, ri=12)
        and inst(0xA6C9E, "int", u8=64) and inst(0xA6CA0, "ldi:8", i8=4, ri=4)
        and inst(0xA6CA2, "ldi:20", i20=0x2000, ri=5) and inst(0xA6CA6, "ldi:8", i8=0xD0, ri=12)
        and inst(0xA6CAA, "int", u8=64) and inst(0xA6CAC, "ldi:20", i20=0xA6E0A, ri=12)
        and inst(0xA6CB0, "jmp", ri=12) and ok_sites
    )
    rep.check("静态 S3：Task6 状态 1 循环 0xA6C02->0xA6C28->0xA6C50->0xA6C88 后落入 0xA6C96..0xA6CAA "
              "int 0xD0=set_flg(4,0x2000)，再 0xA6CAC jmp 0xA6E0A；全镜像 7 处 0x2000 int 写者核验",
              ok_s3, {"fallthrough": "0xA6C88..0xA6CAA", "int_sites": [hex(x) for x in flg4_2000]})
    out["s3_state1_loop_setflg2000"] = {
        "loop_entry": "0xA6BF2 btsth #8,r10 / 0xA6BF4 beq->0xA6C02",
        "calls": "0xA6C02 call 0xA7BBC; 0xA6C08 call 0xA7C16; 0xA6C0E btsth #8,r9 -> 0xA6C28",
        "second_pass": "0xA6C50..0xA6C86 calls 0xA7BBC/0xA7C16 and branches back to 0xA6C50",
        "fallthrough": "0xA6C88 clear 0x3F00C/0x3F008; 0xA6C96 r4=6/r5=1; 0xA6CA0 r4=4; "
                       "0xA6CA2 r5=0x2000; 0xA6CA6 r12=0xD0; 0xA6CAA int 0x40; 0xA6CAC jmp 0xA6E0A",
        "writers_4_2000": [hex(x) for x in flg4_2000],
    }

    ok_s4 = (wake_or(0x100, 0x780) is True and wake_or(0x200, 0x780) is True
             and wake_or(0x080, 0x780) is True and wake_or(0x400, 0x780) is True
             and wake_or(0x2000, 0x780) is False and wake_or(0, 0x780) is False
             and wake_or(0x200, 0x2000) is False)
    rep.check("纯函数 S4：wai_flg mode=2 OR 语义（flag4 0x100/0x200/0x80/0x400 均满足 0x780；"
              "0x2000 不满足 0x780/0x200，0 不满足）", ok_s4,
              {"0x100": True, "0x200": True, "0x2000": False})
    out["s4_pure"] = {"wake_0x100": True, "wake_0x200": True, "wake_0x80": True,
                      "wake_0x400": True, "wake_0x2000": False, "wake_zero": False}


def _run(label, reg_pc, base=False, regmax=16):
    ag = [] if base else list(MAIN_GLOBALS)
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
    return {"phase": r.get("phase"), "error": r.get("error"),
            "b_count": int(r.get("b_count", 0)), "xfers": len(r.get("spi_xfers", [])),
            "cmd02": len(r.get("cmd02_windows", [])), "regs": regs,
            "setflg_logs": [ln for ln in lines if "投事件 set_flg" in ln],
            "inject_logs": [ln for ln in lines if "注入请求 vec=0x3E" in ln],
            "ack3e": [ln for ln in lines if "受理中断 vec=0x3E" in ln]}


def _rr(x):
    return {str(k): hex(v) for k, v in x["regs"].items()} if x else None


def dynamic_checks(rep, out):
    if not (os.path.isfile(QEMU) and os.path.isfile(FWA) and os.path.isfile(FWB)):
        rep.info("skip", "缺 QEMU/固件，动态用例跳过")
        return
    d0 = _run("r146_d0_base", "0x081624", base=True)
    ok_d0 = (d0["error"] is None and len(d0["regs"]) == 0 and d0["phase"] == "spi")
    rep.check(f"动态 D0 基线：无诊断开关时 0x81624 0 命中、phase={d0['phase']} b_count={d0['b_count']}",
              ok_d0, {"hits": len(d0["regs"]), "phase": d0["phase"], "b_count": d0["b_count"]})
    out["d0_baseline"] = {"hits_a81624": len(d0["regs"]), "phase": d0["phase"],
                          "b_count": d0["b_count"], "xfers": d0["xfers"]}

    d1 = _run("r146_d1_setfg2000", "0x0A6CAA")
    r1 = d1["regs"][0]["regs"] if d1["regs"] else {}
    sf1 = len([x for x in d1["setflg_logs"] if "set_flg(4, 0x00000100)" in x])
    inj1 = len(d1["inject_logs"])
    ok_d1 = (d1["error"] is None and len(d1["regs"]) == 1 and d1["regs"][0]["pc"] == 0xA6CAA
             and r1.get(4) == 4 and r1.get(5) == 0x2000 and r1.get(12) == 0xFFFFFFD0
             and sf1 == 2 and inj1 == 2 and d1["phase"] == "spi")
    rep.check(f"动态 D1：setflg-on-pc=0xA7FC6 投 0x100 两次 + inject-on-pc=0xA8FC4 投 vec0x3E 两次后 "
              f"0xA6CAA 命中 1（r4=4/r5=0x2000/r12=0xD0）；phase={d1['phase']} b_count={d1['b_count']}",
              ok_d1, {"hits": len(d1["regs"]), "setflg_100": sf1, "inject_3e": inj1,
                      "phase": d1["phase"], "first": _rr(d1["regs"][0] if d1["regs"] else None)})
    out["d1_setflg2000"] = {"hits_a6caa": len(d1["regs"]), "setflg_100_count": sf1,
                            "inject_3e_count": inj1, "phase": d1["phase"],
                            "b_count": d1["b_count"], "first": _rr(d1["regs"][0] if d1["regs"] else None)}

    d2a = _run("r146_d2a_loop", "0x0A6C02")
    ok_d2a = (d2a["error"] is None and len(d2a["regs"]) == 1 and d2a["regs"][0]["pc"] == 0xA6C02)
    rep.check(f"动态 D2a：Task6 0xA6C02 命中 1 → 状态 1 循环重新进入 0xA7BBC/0xA7C16；phase={d2a['phase']}",
              ok_d2a, {"hits": len(d2a["regs"]), "phase": d2a["phase"], "b_count": d2a["b_count"]})
    out["d2a_state1_loop"] = {"hits_a6c02": len(d2a["regs"]), "phase": d2a["phase"],
                              "b_count": d2a["b_count"],
                              "first": _rr(d2a["regs"][0] if d2a["regs"] else None)}

    d2b = _run("r146_d2b_fallthrough", "0x0A6C88")
    ok_d2b = (d2b["error"] is None and len(d2b["regs"]) == 1 and d2b["regs"][0]["pc"] == 0xA6C88)
    rep.check(f"动态 D2b：Task6 0xA6C88 命中 1 → 二次 0xA7BBC/0xA7C16 后落入 set_flg(4,0x2000) 段；"
              f"phase={d2b['phase']}", ok_d2b,
              {"hits": len(d2b["regs"]), "phase": d2b["phase"], "b_count": d2b["b_count"]})
    out["d2b_state1_fallthrough"] = {"hits_a6c88": len(d2b["regs"]), "phase": d2b["phase"],
                                     "b_count": d2b["b_count"],
                                     "first": _rr(d2b["regs"][0] if d2b["regs"] else None)}

    d2c = _run("r146_d2c_callback", "0x0A95F2")
    ok_d2c = (d2c["error"] is None and len(d2c["regs"]) == 2
              and all(x["pc"] == 0xA95F2 for x in d2c["regs"])
              and len(d2c["ack3e"]) == 2)
    rep.check(f"动态 D2c：槽回调 0xA95F2 命中 2（两次 vec0x3E 受理 2 次）→ 两次真实回调置 flag4 0x200；"
              f"phase={d2c['phase']}", ok_d2c,
              {"hits": len(d2c["regs"]), "ack3e": len(d2c["ack3e"]), "phase": d2c["phase"],
               "first": _rr(d2c["regs"][0] if d2c["regs"] else None)})
    out["d2c_callback_a95f2"] = {"hits_a95f2": len(d2c["regs"]), "ack3e": len(d2c["ack3e"]),
                                 "phase": d2c["phase"], "b_count": d2c["b_count"],
                                 "first": _rr(d2c["regs"][0] if d2c["regs"] else None)}

    d3a = _run("r146_d3a_task1_wake", "0x081624")
    r3a = d3a["regs"][0]["regs"] if d3a["regs"] else {}
    ok_d3a = (d3a["error"] is None and len(d3a["regs"]) == 1 and d3a["regs"][0]["pc"] == 0x81624
              and r3a.get(5) == 4 and r3a.get(6) == 0x2000 and r3a.get(7) == 2)
    rep.check(f"动态 D3a：Task1 0x81622 wai_flg(4,0x2000,2) 下一 PC 0x81624 命中 1（r5=4/r6=0x2000/r7=2）"
              f" → Task1 被 0xA6CAA 的 set_flg(4,0x2000) 唤醒；phase={d3a['phase']}",
              ok_d3a, {"hits": len(d3a["regs"]), "r5": hex(r3a.get(5, 0)), "r6": hex(r3a.get(6, 0)),
                       "first": _rr(d3a["regs"][0] if d3a["regs"] else None)})
    out["d3a_task1_wake"] = {"hits_a81624": len(d3a["regs"]), "phase": d3a["phase"],
                             "b_count": d3a["b_count"],
                             "first": _rr(d3a["regs"][0] if d3a["regs"] else None)}

    d3b = _run("r146_d3b_next_wait", "0x081654")
    r3b = d3b["regs"][0]["regs"] if d3b["regs"] else {}
    ok_d3b = (d3b["error"] is None and len(d3b["regs"]) == 1 and d3b["regs"][0]["pc"] == 0x81654
              and r3b.get(5) == 9 and r3b.get(6) == 0x1000 and r3b.get(7) == 2)
    rep.check(f"动态 D3b：Task1 越过 0x81622 后到达 0x81654 wai_flg(9,0x1000,2)（r5=9/r6=0x1000/r7=2）；"
              f"phase={d3b['phase']}", ok_d3b,
              {"hits": len(d3b["regs"]), "r5": hex(r3b.get(5, 0)), "r6": hex(r3b.get(6, 0)),
               "first": _rr(d3b["regs"][0] if d3b["regs"] else None)})
    out["d3b_next_wait"] = {"hits_a81654": len(d3b["regs"]), "phase": d3b["phase"],
                            "b_count": d3b["b_count"],
                            "first": _rr(d3b["regs"][0] if d3b["regs"] else None)}

    d3c = _run("r146_d3c_stuck_next", "0x081656")
    ok_d3c = (d3c["error"] is None and len(d3c["regs"]) == 0 and d3c["phase"] == "spi")
    rep.check(f"动态 D3c：0x81654 下一 PC 0x81656 0 命中 → Task1 新阻塞点=flag9 0x1000；"
              f"phase={d3c['phase']}", ok_d3c,
              {"hits": len(d3c["regs"]), "phase": d3c["phase"], "b_count": d3c["b_count"]})
    out["d3c_stuck_next"] = {"hits_a81656": len(d3c["regs"]), "phase": d3c["phase"],
                             "b_count": d3c["b_count"]}

    others = [("A6AFC", "0x0A6AFC"), ("A6BBE", "0x0A6BBE"), ("A6CDC", "0x0A6CDC"),
              ("A7400", "0x0A7400"), ("A8EB8", "0x0A8EB8"), ("A9170", "0x0A9170")]
    oth = {}
    for nm, pc in others:
        d = _run(f"r146_d4_{nm.lower()}", pc)
        oth[nm] = {"hits": len(d["regs"]), "phase": d["phase"], "b_count": d["b_count"]}
    ok_oth = all(v["hits"] == 0 for v in oth.values())
    rep.check("动态 D4：其余 6 处 set_flg(4,0x2000) 写者（0xA6AFC/0xA6BBE/0xA6CDC/0xA7400/0xA8EB8/"
              "0xA9170）均 0 命中 → 本链唯一触发的是 0xA6CAA", ok_oth, oth)
    out["d4_other_writers"] = oth

    ok_sum = all([ok_d0, ok_d1, ok_d2a, ok_d2b, ok_d2c, ok_d3a, ok_d3b, ok_d3c, ok_oth])
    out["summary"] = {
        "baseline_a81624_hits": out["d0_baseline"]["hits_a81624"],
        "main_a6caa_hits": out["d1_setflg2000"]["hits_a6caa"],
        "main_setflg100_count": out["d1_setflg2000"]["setflg_100_count"],
        "main_inject3e_count": out["d1_setflg2000"]["inject_3e_count"],
        "state1_a6c02_hits": out["d2a_state1_loop"]["hits_a6c02"],
        "state1_a6c88_hits": out["d2b_state1_fallthrough"]["hits_a6c88"],
        "callback_a95f2_hits": out["d2c_callback_a95f2"]["hits_a95f2"],
        "task1_a81624_hits": out["d3a_task1_wake"]["hits_a81624"],
        "task1_a81654_hits": out["d3b_next_wait"]["hits_a81654"],
        "task1_a81656_hits": out["d3c_stuck_next"]["hits_a81656"],
        "other_2000_writers_hits": {k: v["hits"] for k, v in oth.items()},
        "note": "diagnostic counterfactual via existing default-off fr-cpu setflg-on-pc / inject-on-pc knobs; "
                "no C/H change; not natural hardware/linkage; next blocker = Task1 0x81654 wai_flg(9,0x1000,2)",
    }
    rep.check("汇总：基线 0x81624=0；A7FC6 投 0x100 每轮唤醒 + A8FC4 投 vec0x3E 调槽 0xA95F2 后，"
              "Task6 两轮循环落入 0xA6C88→0xA6CAA set_flg(4,0x2000)，Task1 0x81624=1 被唤醒，"
              "随后在 0x81654 wai_flg(9,0x1000,2) 处 0x81656=0 阻塞；诊断反事实、不改 C/H、非自然打通",
              ok_sum, out["summary"])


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
        "round": 146,
        "source": "user continuation '继续推进双固件联动' on KNOWN_ISSUES.md §1 P1; read-only static + default-off diagnostic counterfactual; no C/H change",
        "summary": "R146 breaks the Task6 flag4 0x200 blocker from R145 using only existing default-off knobs: setflg-on-pc=0xA7FC6 bits=0x100 wakes Task6's 0xA7FC6 wai_flg(4,0x780,2) each cycle, and inject-on-pc=0xA8FC4 vec0x3E calls the re-armed slot callback 0x3F0E4=0xA95F2 which clears the slot and sets flag4 0x200, releasing 0xA8FC6 wai_flg(4,0x200,0). After two cycles Task6 falls through 0xA6C02/A6C28/A6C50/A6C88 and executes 0xA6CAA int 0xD0 set_flg(4,0x2000) (r4=4,r5=0x2000,r12=0xD0), waking Task1's 0x81622 wai_flg(4,0x2000,2): 0x81624 hits 1 with r5=4/r6=0x2000/r7=2. Task1 then reaches the next wait 0x81654 wai_flg(9,0x1000,2) (0x81654 hits 1, 0x81656 hits 0), which is the new blocker. Only 0xA6CAA of the 7 set_flg(4,0x2000) writers fires; the other six are 0 hits. Diagnostic counterfactual only; no C/H change; not natural hardware/linkage.",
        "passed": rep.passed, "failed": rep.failed,
        "checks": rep.records, "data": out,
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0 if rep.failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())