#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r147_flag9_1000_cmd05_g4_81700.py — Round 147（P1 §1：双固件联动反事实长窗续）

承接 R146：R146 只用既有默认关诊断开关（A 侧 setflg-on-pc=0x0A7FC6 bits=0x100 +
inject-on-pc=0x0A8FC4 vec0x3E）让 Task6 在 0xA6CAA 执行 set_flg(4,0x2000)，Task1 越过
0x81622 并在 5 s 窗口内停在 0x81654 wai_flg(9,0x1000,2)。R147 不改 C/H、不新增环境变量，
沿同一配置把窗口延长到 46 s，核验 flag9 0x1000 的真实自然写者与 Task1 后续阻塞：

  S0：Task1 0x81654 wai_flg(9,0x1000,2) -> 0x81658 call 0x9F250 -> 0x81680
      wai_flg(9,0x100,2) -> 0x8169E call 0x82E2A -> 0x816DA/0x816DE 测 [0x3F0EA] bit2/bit3
      -> 0x81700 wai_flg(9,0x800,2) -> 0x81702 st。
  S1：全镜像 sys_set_flg(9,0x1000) 唯一两处 int PC=0x825F8/0x82618，分别位于槽2回调
      0x825DC（cmd07：EA bit4，清 0x3F164，测 bit5）与槽3回调 0x825FC（cmd05：EA bit5，
      清 0x3F168，测 bit4）；两者互补置位后第二个回调执行 set_flg(9,0x1000)。
  S2：0xAD144.. 安装槽表 0x3F15C：slot1=0x82572, slot2=0x825DC, slot3=0x825FC, slot4=0x8261C；
      A 命令表 0x0E6908 80×12B：slot2 唯一命令 0x07，slot3 唯一命令 0x05，slot4 唯一命令 0x09。
  S3：Task1 新等待 0x81700 wai_flg(9,0x800,2) 的唯一直接写者是槽4回调 0x8261C 的
      0x82624/0x82626/0x8262A/0x8262E int 0xD0=set_flg(9,0x800)（cmd09）。
  动态（真实 A/B 双机零旋钮；R146 同一默认关诊断配置；只读 reglog/dumpmem）：
    D0 5 s：0x82618 0 命中（自然 cmd05 尚未到，R146 5 s 窗口为何停在 0x81654）。
    D1 46 s：0x82618（slot3/cmd05 分支）命中 1，r4=9/r5=0x1000/r12=0xD0/r13=0xC，
       [0x3F0EA]=0x30 -> 真实 sys_set_flg(9,0x1000)。
    D2 46 s：0x81656 命中 1（越过 0x81654 G2，r5=9/r6=0x1000/r7=2）。
    D3 46 s：0x81682 命中 1（越过 0x81680 G3，r5=9/r6=0x100/r7=2）-> G3 flag9 0x100 自然满足。
    D4 46 s：0x81700 命中 1（r5=9/r6=0x800/r7=2/r12=0xFFFFFFD2）-> 新阻塞 G4 flag9 0x800。
    D5 46 s：0x81702 0 命中（0x81700 未返回）。
    D6 46 s：0x8262E（唯一 flag9 0x800 写者/slot4 cmd09）0 命中 -> 46 s 自然序列未发 cmd09。
  边界：不是自然打通；仅 R146 一项默认关诊断 G1 反事实，G2 依赖真实 B 命令 0x07/0x05，
  G3 由既有自然 flag9 0x100 满足，G4 停在自然序列缺失的 cmd0x09（B 侧发送条件仍未建模）。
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
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r147_flag9_1000_cmd05_g4_81700"
JSON_OUT = ART / "r147_flag9_1000_cmd05_g4_81700.json"

RUNTIME_B = 46.0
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


def scan_setflg(fw, flag_id, bits, lookback=20):
    """按最近 ldi 寄存器回溯统计 A 侧 int 0xD0=set_flg(flag_id,bits) 的直接 int PC。"""
    sites = p129.load_sites(fw, A_BASE)
    found = []
    for i, (pc, mn, v, sz) in enumerate(sites):
        if mn != "int" or v.get("u8") != 64:
            continue
        regs = {}
        for j in range(i - 1, max(-1, i - lookback), -1):
            mpc, mmn, mv, msz = sites[j]
            if mmn.startswith("ldi:"):
                ri = mv.get("ri")
                vv = mv.get("i32", mv.get("i20", mv.get("i8", mv.get("i4"))))
                if ri is not None and ri not in regs:
                    regs[ri] = vv
        if regs.get(12) == 0xD0 and regs.get(4) == flag_id and regs.get(5) == bits:
            found.append(pc)
    return sorted(found)


def static_checks(rep, out, fw):
    sites = p129.load_sites(fw, A_BASE)
    by = {pc: {"mn": mn, "v": v, "sz": sz} for pc, mn, v, sz in sites}

    def inst(pc, mn, **kw):
        s = by.get(pc)
        return bool(s and s["mn"] == mn and all(s["v"].get(k) == v for k, v in kw.items()))

    def t(pc):
        return p129.rel_target(pc, by[pc]["sz"], by[pc]["v"])

    ok_s0 = (
        inst(0x81646, "mov", rj=9, ri=4) and inst(0x81648, "ldi:8", i8=9, ri=5)
        and inst(0x8164A, "ldi:20", i20=0x1000, ri=6) and inst(0x8164E, "ldi:8", i8=2, ri=7)
        and inst(0x81650, "ldi:8", i8=0xD2, ri=12) and inst(0x81652, "extsb")
        and inst(0x81654, "int", u8=64) and inst(0x81656, "st")
        and inst(0x81658, "ldi:20", i20=0x9F250, ri=12) and inst(0x8165C, "call:d", ri=12)
        and inst(0x81676, "ldi:20", i20=0x100, ri=6) and inst(0x8167A, "ldi:8", i8=2, ri=7)
        and inst(0x8167C, "ldi:8", i8=0xD2, ri=12) and inst(0x81680, "int", u8=64)
        and inst(0x81682, "st")
        and inst(0x8169E, "ldi:20", i20=0x82E2A, ri=12) and inst(0x816A2, "call", ri=12)
        and inst(0x816A4, "mov")
        and inst(0x816DA, "btstl", u4=2, ri=8) and inst(0x816DC, "bne") and t(0x816DC) == 0x81704
        and inst(0x816DE, "btstl", u4=8, ri=8) and inst(0x816E0, "bne") and t(0x816E0) == 0x81704
        and inst(0x816E2, "ldi:20", i20=0x9DC94, ri=12) and inst(0x816E6, "call:d", ri=12)
        and inst(0x816EA, "ldi:20", i20=0x9EC5E, ri=12) and inst(0x816EE, "call:d", ri=12)
        and inst(0x816F2, "mov", rj=9, ri=4) and inst(0x816F4, "ldi:8", i8=9, ri=5)
        and inst(0x816F6, "ldi:20", i20=0x800, ri=6) and inst(0x816FA, "ldi:8", i8=2, ri=7)
        and inst(0x816FC, "ldi:8", i8=0xD2, ri=12) and inst(0x81700, "int", u8=64)
        and inst(0x81702, "st")
    )
    rep.check("静态 S0：Task1 0x81654 wai_flg(9,0x1000,2) -> call 0x9F250 -> 0x81680 "
              "wai_flg(9,0x100,2) -> call 0x82E2A -> 0x81700 wai_flg(9,0x800,2)；bit2/bit3 置位时跳 0x81704",
              ok_s0, {"calls": ["0x9F250", "0x82E2A", "0x9DC94", "0x9EC5E"],
                      "waits": ["0x81654:9/0x1000", "0x81680:9/0x100", "0x81700:9/0x800"]})
    out["s0_task1_wait_chain"] = {
        "g2_wait": "0x81654 wai_flg(9,0x1000,2), r4=9,r5=9,r6=0x1000,r7=2,r12=0xD2",
        "g2_return": "0x81656 st; 0x81658 ldi 0x9F250; 0x8165C call:d",
        "g3_wait": "0x81680 wai_flg(9,0x100,2), r6=0x100,r7=2,r12=0xD2",
        "g3_return": "0x81682 st; 0x81684..0x81690 clr_flg(9,0xFFFFFDFF); 0x81692..0x8169C set_flg(1,0x200)",
        "pre_g4": "0x8169E ldi 0x82E2A / 0x816A2 call; 0x816A4 mov; 0x816DA btstl #2 on [0x3F0EA]; "
                  "0x816DE btstl #8 on [0x3F0EA]; both set -> 0x81704; else call 0x9DC94 + 0x9EC5E",
        "g4_wait": "0x816F2 mov r9->r4; 0x816F4 r5=9; 0x816F6 r6=0x800; 0x816FA r7=2; "
                   "0x816FC r12=0xD2; 0x81700 int 0x40; 0x81702 st",
    }

    w1000 = scan_setflg(fw, 9, 0x1000)
    w800 = scan_setflg(fw, 9, 0x800)
    ok_s1 = (
        w1000 == [0x825F8, 0x82618]
        and inst(0x825DC, "ldi:20", i20=0x3F0EA, ri=4) and inst(0x825E0, "borh", u4=1, ri=4)
        and inst(0x825E4, "ldi:20", i20=0x3F164, ri=12) and inst(0x825E8, "st")
        and inst(0x825EA, "btsth", u4=2, ri=4) and inst(0x825EC, "beq")
        and inst(0x825EE, "ldi:8", i8=9, ri=4) and inst(0x825F0, "ldi:20", i20=0x1000, ri=5)
        and inst(0x825F4, "ldi:8", i8=0xD0, ri=12) and inst(0x825F8, "int", u8=64)
        and inst(0x825FA, "ret")
        and inst(0x825FC, "ldi:20", i20=0x3F0EA, ri=4) and inst(0x82600, "borh", u4=2, ri=4)
        and inst(0x82604, "ldi:20", i20=0x3F168, ri=12) and inst(0x82608, "st")
        and inst(0x8260A, "btsth", u4=1, ri=4) and inst(0x8260C, "beq")
        and inst(0x8260E, "ldi:8", i8=9, ri=4) and inst(0x82610, "ldi:20", i20=0x1000, ri=5)
        and inst(0x82614, "ldi:8", i8=0xD0, ri=12) and inst(0x82618, "int", u8=64)
        and inst(0x8261A, "ret")
    )
    rep.check("静态 S1：全镜像 sys_set_flg(9,0x1000) 恰两处 int PC=0x825F8/0x82618；"
              "槽2 0x825DC 置 [0x3F0EA] bit4、清 [0x3F164]、测 bit5；槽3 0x825FC 置 bit5、"
              "清 [0x3F168]、测 bit4；互补才在第二回调执行 set_flg(9,0x1000)",
              ok_s1, {"w1000": [hex(x) for x in w1000], "w800": [hex(x) for x in w800]})
    out["s1_flag9_1000_writers"] = {
        "direct_writers_9_1000": [hex(x) for x in w1000],
        "slot2_825DC": "0x825DC ldi 0x3F0EA,r4; 0x825E0 borh #1,r4 (bit4); 0x825E4 ldi 0x3F164,r12; "
                       "0x825E8 st 0; 0x825EA btsth #2,r4 (bit5); if set 0x825EE r4=9 / 0x825F0 r5=0x1000 / "
                       "0x825F4 r12=0xD0 / 0x825F8 int 0x40; 0x825FA ret",
        "slot3_825FC": "0x825FC ldi 0x3F0EA,r4; 0x82600 borh #2,r4 (bit5); 0x82604 ldi 0x3F168,r12; "
                       "0x82608 st 0; 0x8260A btsth #1,r4 (bit4); if set 0x8260E r4=9 / 0x82610 r5=0x1000 / "
                       "0x82614 r12=0xD0 / 0x82618 int 0x40; 0x8261A ret",
    }

    cmd_off = 0x0E6908 - A_BASE
    cmd_slots = [fw[cmd_off + 12 * i + 3] for i in range(80)]
    slot2_cmds = [i for i, s in enumerate(cmd_slots) if s == 2]
    slot3_cmds = [i for i, s in enumerate(cmd_slots) if s == 3]
    slot4_cmds = [i for i, s in enumerate(cmd_slots) if s == 4]
    ok_s2 = (
        inst(0xAD14E, "ldi:20", i20=0x82572, ri=0) and inst(0xAD152, "ldi:8", i8=4, ri=13)
        and inst(0xAD154, "st")
        and inst(0xAD156, "ldi:20", i20=0x825DC, ri=0) and inst(0xAD15A, "ldi:8", i8=8, ri=13)
        and inst(0xAD15C, "st")
        and inst(0xAD15E, "ldi:20", i20=0x825FC, ri=0) and inst(0xAD162, "ldi:8", i8=12, ri=13)
        and inst(0xAD164, "st")
        and inst(0xAD166, "ldi:20", i20=0x8261C, ri=0) and inst(0xAD16A, "ldi:8", i8=16, ri=13)
        and inst(0xAD16C, "st")
        and slot2_cmds == [0x07] and slot3_cmds == [0x05] and slot4_cmds == [0x09]
    )
    rep.check("静态 S2：0xAD144.. 安装槽表 0x3F15C：slot1=0x82572, slot2=0x825DC, slot3=0x825FC, "
              "slot4=0x8261C；80×12B 命令表唯一映射 cmd0x07->slot2, cmd0x05->slot3, cmd0x09->slot4",
              ok_s2, {"slot2_cmds": slot2_cmds, "slot3_cmds": slot3_cmds, "slot4_cmds": slot4_cmds})
    out["s2_slot_dispatch"] = {
        "install": "0xAD14E 0x82572->slot1; 0xAD156 0x825DC->slot2; 0xAD15E 0x825FC->slot3; "
                   "0xAD166 0x8261C->slot4 (base 0x3F15C, offsets 4/8/12/16)",
        "slot2_cmds": slot2_cmds, "slot3_cmds": slot3_cmds, "slot4_cmds": slot4_cmds,
        "cmd_entries": {"0x07": "slot2", "0x05": "slot3", "0x09": "slot4"},
    }

    ok_s3 = (
        w800 == [0x8262E]
        and inst(0x8261C, "ldi:8", i8=0, ri=0) and inst(0x8261E, "ldi:20", i20=0x3F16C, ri=12)
        and inst(0x82622, "st") and inst(0x82624, "ldi:8", i8=9, ri=4)
        and inst(0x82626, "ldi:20", i20=0x800, ri=5) and inst(0x8262A, "ldi:8", i8=0xD0, ri=12)
        and inst(0x8262E, "int", u8=64) and inst(0x82630, "ret")
    )
    rep.check("静态 S3：全镜像 sys_set_flg(9,0x800) 唯一写者 0x8262E 位于槽4回调 0x8261C（cmd09）；"
              "先清 [0x3F16C]=0，再 r4=9/r5=0x800/r12=0xD0 执行 int 0x40",
              ok_s3, {"w800": [hex(x) for x in w800]})
    out["s3_flag9_800_writer"] = {
        "direct_writers_9_800": [hex(x) for x in w800],
        "slot4_8261C": "0x8261C ldi r0=0; 0x8261E ldi r12=0x3F16C; 0x82622 st; 0x82624 r4=9; "
                       "0x82626 r5=0x800; 0x8262A r12=0xD0; 0x8262E int 0x40; 0x82630 ret",
    }

    ok_s4 = (
        wake_or(0x1000, 0x1000) is True and wake_or(0x100, 0x1000) is False
        and wake_or(0x800, 0x800) is True and wake_or(0x1000, 0x800) is False
        and wake_or(0x800, 0x1000) is False
    )
    rep.check("纯函数 S4：wai_flg mode=2 OR 语义（flag9 0x1000 只满足 0x1000，flag9 0x800 只满足 "
              "0x800；0x100 不满足 G2、0x1000 不满足 G4）", ok_s4,
              {"1000_for_1000": True, "100_for_1000": False, "800_for_800": True,
               "1000_for_800": False})
    out["s4_pure"] = {
        "wake_9_0x1000_by_0x1000": True, "wake_9_0x1000_by_0x100": False,
        "wake_9_0x800_by_0x800": True, "wake_9_0x800_by_0x1000": False,
    }


def _run(label, reg_pc, runtime=RUNTIME_B, regmax=64, dump=None):
    ag = list(MAIN_GLOBALS)
    ag += ["-global", f"fr-cpu.reglog-max={regmax}"]
    if dump is not None:
        ag += ["-global", f"fr-cpu.dumpmem-on-pc={reg_pc}",
               "-global", "fr-cpu.dumpmem-after=0",
               "-global", f"fr-cpu.dumpmem-addr=0x{dump[0]:x}",
               "-global", f"fr-cpu.dumpmem-len={dump[1]}"]
    b = SpiDuplexBridge(QEMU, FWA, FWB, runtime_b=runtime, reg_pc=reg_pc,
                        watch_a=ZERO_W_A, watch_b=ZERO_W_B, a_globals=ag or None)
    r = b.run(label=label)
    txt = open(r["a_log"], errors="replace").read()
    lines = txt.splitlines()
    regs, dumps = [], []
    for i, ln in enumerate(lines):
        m = p124.REG_RE.search(ln)
        if m:
            pm = PS_RE.search(ln)
            regs.append({"pc": int(m.group(1), 16), "steps": int(m.group(5)),
                         "ps": int(pm.group(1), 16) if pm else None,
                         "regs": {int(k): int(v, 16) for k, v in p124.REG_KV.findall(m.group(3))}})
        if "FR: 转储" in ln and i + 1 < len(lines):
            dm = re.search(r"FR: 转储 0x([0-9a-f]+) \+(\d+)（pc=0x([0-9a-f]+) steps=(\d+)）", ln)
            if dm:
                hexs = re.findall(r"\b([0-9a-f]{2})\b", lines[i + 1].split("+000")[-1])
                dumps.append({"addr": int(dm.group(1), 16), "pc": int(dm.group(3), 16),
                              "steps": int(dm.group(4)), "bytes": [int(x, 16) for x in hexs]})
    return {"phase": r.get("phase"), "error": r.get("error"),
            "b_count": int(r.get("b_count", 0)), "xfers": len(r.get("spi_xfers", [])),
            "cmd02": len(r.get("cmd02_windows", [])), "regs": regs, "dumps": dumps,
            "setflg_logs": [ln for ln in lines if "投事件 set_flg" in ln],
            "inject_logs": [ln for ln in lines if "注入请求 vec=0x3E" in ln],
            "ack3e": [ln for ln in lines if "受理中断 vec=0x3E" in ln]}


def _rr(x):
    return {str(k): hex(v) for k, v in x["regs"].items()} if x else None


def dynamic_checks(rep, out):
    if not (os.path.isfile(QEMU) and os.path.isfile(FWA) and os.path.isfile(FWB)):
        rep.info("skip", "缺 QEMU/固件，动态用例跳过")
        return

    d0 = _run("r147_d0_5s_cmd05", "0x082618", runtime=5.0)
    ok_d0 = (d0["error"] is None and len(d0["regs"]) == 0 and d0["phase"] == "spi")
    rep.check(f"动态 D0（5 s 对照）：主配置 0x82618 0 命中、phase={d0['phase']} b_count={d0['b_count']} "
              "-> 短窗时 B 自然命令尚未到 cmd05，flag9 0x1000 未置", ok_d0,
              {"hits": len(d0["regs"]), "phase": d0["phase"], "b_count": d0["b_count"]})
    out["d0_5s"] = {"hits_82618": len(d0["regs"]), "phase": d0["phase"],
                    "b_count": d0["b_count"], "xfers": d0["xfers"]}

    d1 = _run("r147_d1_natural_setflag9_1000", "0x082618", dump=(0x3F0EA, 4))
    r1 = d1["regs"][0]["regs"] if d1["regs"] else {}
    dump1 = d1["dumps"][0]["bytes"] if d1["dumps"] else []
    ok_d1 = (d1["error"] is None and len(d1["regs"]) == 1 and d1["regs"][0]["pc"] == 0x82618
             and r1.get(4) == 9 and r1.get(5) == 0x1000 and r1.get(12) == 0xFFFFFFD0
             and r1.get(13) == 0xC and len(dump1) >= 4 and dump1[0] == 0x30
             and d1["phase"] == "spi")
    rep.check(f"动态 D1（46 s）：cmd05 槽3 分支 0x82618 命中 1，r4=9/r5=0x1000/r12=0xD0/r13=0xC，"
              f"[0x3F0EA]={dump1[:4]} → 真实 sys_set_flg(9,0x1000)；phase={d1['phase']} "
              f"b_count={d1['b_count']}", ok_d1,
              {"hits": len(d1["regs"]), "r4": r1.get(4), "r5": hex(r1.get(5, 0)),
               "r12": hex(r1.get(12, 0)), "ea": dump1,
               "first": _rr(d1["regs"][0] if d1["regs"] else None)})
    out["d1_natural_setflg9_1000"] = {
        "hits_82618": len(d1["regs"]), "first": _rr(d1["regs"][0] if d1["regs"] else None),
        "ea_bytes": dump1, "phase": d1["phase"], "b_count": d1["b_count"], "xfers": d1["xfers"],
    }

    d2 = _run("r147_d2_task1_g2_pass", "0x081656")
    r2 = d2["regs"][0]["regs"] if d2["regs"] else {}
    ok_d2 = (d2["error"] is None and len(d2["regs"]) == 1 and d2["regs"][0]["pc"] == 0x81656
             and r2.get(5) == 9 and r2.get(6) == 0x1000 and r2.get(7) == 2 and d2["phase"] == "spi")
    rep.check(f"动态 D2（46 s）：Task1 0x81656 命中 1（r5=9/r6=0x1000/r7=2）→ 0x81654 被自然 "
              f"sys_set_flg(9,0x1000) 唤醒；phase={d2['phase']} b_count={d2['b_count']}", ok_d2,
              {"hits": len(d2["regs"]), "r5": hex(r2.get(5, 0)), "r6": hex(r2.get(6, 0)),
               "first": _rr(d2["regs"][0] if d2["regs"] else None)})
    out["d2_task1_g2_return"] = {
        "hits_81656": len(d2["regs"]), "first": _rr(d2["regs"][0] if d2["regs"] else None),
        "phase": d2["phase"], "b_count": d2["b_count"], "xfers": d2["xfers"],
    }

    d3 = _run("r147_d3_task1_g3_pass", "0x081682")
    r3 = d3["regs"][0]["regs"] if d3["regs"] else {}
    ok_d3 = (d3["error"] is None and len(d3["regs"]) == 1 and d3["regs"][0]["pc"] == 0x81682
             and r3.get(5) == 9 and r3.get(6) == 0x100 and r3.get(7) == 2 and d3["phase"] == "spi")
    rep.check(f"动态 D3（46 s）：Task1 0x81682 命中 1（r5=9/r6=0x100/r7=2）→ 0x81680 flag9 0x100 "
              f"G3 自然已满足；phase={d3['phase']} b_count={d3['b_count']}", ok_d3,
              {"hits": len(d3["regs"]), "r5": hex(r3.get(5, 0)), "r6": hex(r3.get(6, 0)),
               "first": _rr(d3["regs"][0] if d3["regs"] else None)})
    out["d3_task1_g3_return"] = {
        "hits_81682": len(d3["regs"]), "first": _rr(d3["regs"][0] if d3["regs"] else None),
        "phase": d3["phase"], "b_count": d3["b_count"], "xfers": d3["xfers"],
    }

    d4 = _run("r147_d4_task1_g4_wait", "0x081700")
    r4 = d4["regs"][0]["regs"] if d4["regs"] else {}
    ok_d4 = (d4["error"] is None and len(d4["regs"]) == 1 and d4["regs"][0]["pc"] == 0x81700
             and r4.get(5) == 9 and r4.get(6) == 0x800 and r4.get(7) == 2
             and r4.get(12) == 0xFFFFFFD2 and d4["phase"] == "spi")
    rep.check(f"动态 D4（46 s）：Task1 0x81700 命中 1（r5=9/r6=0x800/r7=2/r12=0xFFFFFFD2）→ "
              f"新等待 G4=wai_flg(9,0x800,2)；phase={d4['phase']} b_count={d4['b_count']}", ok_d4,
              {"hits": len(d4["regs"]), "r5": hex(r4.get(5, 0)), "r6": hex(r4.get(6, 0)),
               "r12": hex(r4.get(12, 0)), "first": _rr(d4["regs"][0] if d4["regs"] else None)})
    out["d4_task1_g4_wait"] = {
        "hits_81700": len(d4["regs"]), "first": _rr(d4["regs"][0] if d4["regs"] else None),
        "phase": d4["phase"], "b_count": d4["b_count"], "xfers": d4["xfers"],
    }

    d5 = _run("r147_d5_g4_no_return", "0x081702")
    ok_d5 = (d5["error"] is None and len(d5["regs"]) == 0 and d5["phase"] == "spi")
    rep.check(f"动态 D5（46 s）：0x81702（0x81700 下一 PC）0 命中 → G4 flag9 0x800 未返回；"
              f"phase={d5['phase']} b_count={d5['b_count']}", ok_d5,
              {"hits": len(d5["regs"]), "phase": d5["phase"], "b_count": d5["b_count"]})
    out["d5_g4_no_return"] = {"hits_81702": len(d5["regs"]), "phase": d5["phase"],
                              "b_count": d5["b_count"]}

    d6 = _run("r147_d6_flag9_800_writer", "0x08262E")
    ok_d6 = (d6["error"] is None and len(d6["regs"]) == 0 and d6["phase"] == "spi")
    rep.check(f"动态 D6（46 s）：唯一 flag9 0x800 写者 0x8262E（槽4/cmd09）0 命中 → 46 s 自然命令序列"
              f"确实未发 cmd09；phase={d6['phase']} b_count={d6['b_count']}", ok_d6,
              {"hits": len(d6["regs"]), "phase": d6["phase"], "b_count": d6["b_count"]})
    out["d6_flag9_800_writer_zero"] = {"hits_8262E": len(d6["regs"]), "phase": d6["phase"],
                                       "b_count": d6["b_count"]}

    ok_sum = all([ok_d0, ok_d1, ok_d2, ok_d3, ok_d4, ok_d5, ok_d6])
    out["summary"] = {
        "diagnostic_knobs_only": "fr-cpu.setflg-on-pc=0x0A7FC6 bits=0x100 + inject-on-pc=0x0A8FC4 vec0x3E",
        "d0_5s_82618_hits": out["d0_5s"]["hits_82618"],
        "d1_82618_hits": out["d1_natural_setflg9_1000"]["hits_82618"],
        "d1_ea_at_setflg": out["d1_natural_setflg9_1000"]["ea_bytes"],
        "d2_81656_hits": out["d2_task1_g2_return"]["hits_81656"],
        "d3_81682_hits": out["d3_task1_g3_return"]["hits_81682"],
        "d4_81700_hits": out["d4_task1_g4_wait"]["hits_81700"],
        "d5_81702_hits": out["d5_g4_no_return"]["hits_81702"],
        "d6_8262e_hits": out["d6_flag9_800_writer_zero"]["hits_8262E"],
        "note": "46 s extended window under R146 default-off diagnostic G1; G2 naturally released by real B "
                "cmd07/cmd05; G3 flag9 0x100 naturally satisfied; new blocker G4 0x81700 wai_flg(9,0x800,2) "
                "awaiting cmd09; no C/H change; not natural linkage",
    }
    rep.check("汇总：46 s 长窗仅沿用 R146 默认关诊断 G1 后，真实 B cmd07->cmd05 在 0x82618 自然置 "
              "flag9 0x1000，Task1 越过 0x81654 与 0x81680，到达新阻塞 0x81700 wai_flg(9,0x800,2)"
              "（0x81702=0，唯一写者 0x8262E=0）；诊断反事实、不改 C/H、非自然打通",
              ok_sum, out["summary"])


def main():
    rep = Reporter()
    out = {}
    print("== 静态/纯函数核验 ==")
    fw = Path(FWA).read_bytes()
    static_checks(rep, out, fw)
    print("== 动态核验（真实 A/B 双机零旋钮；R146 默认关诊断 G1，5 s 对照 + 46 s 长窗）==")
    dynamic_checks(rep, out)
    print(f"RESULT: {rep.passed} PASS / {rep.failed} FAIL")
    ART.mkdir(parents=True, exist_ok=True)
    JSON_OUT.write_text(json.dumps({
        "round": 147,
        "source": "user continuation '继续推进双固件联动' on KNOWN_ISSUES.md §1 P1; static + extended 46 s "
                  "dynamic counterfactual using R146 default-off diagnostic G1; no C/H change",
        "summary": "R147 extends R146's diagnostic G1 to 46 s and shows Task1 advances naturally through "
                   "two gates: flag9 0x1000 has only two direct writers, slot2 0x825DC (cmd07) and slot3 "
                   "0x825FC (cmd05). Real B command sequence reaches cmd07 then cmd05; cmd05 callback "
                   "0x825FC/0x82618 sets flag9 0x1000 naturally ([0x3F0EA] 0x10->0x30), returning Task1 "
                   "0x81654 -> 0x81656. Task1 then passes 0x81680 wai_flg(9,0x100,2) -> 0x81682 and calls "
                   "0x82E2A, reaching new blocker 0x81700 wai_flg(9,0x800,2) (r5=9/r6=0x800/r7=2/r12=0xFFFFFFD2). "
                   "0x81702 and unique writer 0x8262E (slot4 cmd09 set_flg(9,0x800)) are both 0 hits; natural "
                   "46 s command sequence contains 0x07/0x05 but not 0x09. Diagnostic G1 only; no C/H change; "
                   "not natural linkage.",
        "passed": rep.passed, "failed": rep.failed,
        "checks": rep.records, "data": out,
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0 if rep.failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())