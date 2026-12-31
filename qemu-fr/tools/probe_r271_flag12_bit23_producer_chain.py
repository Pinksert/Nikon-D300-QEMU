#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r271_flag12_bit23_producer_chain.py —— Round 271 (P1 §一.2)。

交接文档 §5.2「阶段 2」：沿 Round 270 的未决问题「定位 set_flg(12,0x80000000)
@446653 与 set_flg(12,0x1)@1549123 的调用者；闭合 T7 主路入口条件」做纯只读
静态 + 动态取证。不改 C/H、不写 RAM/flag、不注入 IRQ/帧、不改默认路径行为。

本轮回答：
1) R270 观测到的 flag12 两次写入都是 T7 自己的 set_flg 站点：入口 0x17521E..0x17522A
   写 bit31（0x80000000）；旁路 0x1753FC 测 bit31 -> 清 bit31 -> call 0x175876（10 次
   延时轮询）返回 0 -> 0x1754D0 -> call 0x1758EC（memset 0x9F59F7C8 0x180 字节后
   set_flg(12,0x1)@0x175904）。旁路另一支 0x17544C 的 bit31 写入 6 s 内 0 命中。
2) 主路门槛：0x17528E 在 bit23(0x800000)==0 时跳到 0x17536A；即要进入 T7 主路
   0x175290，flag12 必须出现 mask 0xA2A05E1C 中 bit23 的置位。
3) 全 ROM 规范 set_flg 音节（cd 0c 97 8c 1f 40）扫描：568 处；其中直接立即数
   ldi r4=12 的 32 处，掩码里只有 0x1201DE（int 0x1201E2，r5=0x800000）带 bit23。
4) 该唯一生产者位于 B Task 2（TCB 0x68000168，入口 0x1200AC）路径 0x1201CE
   wai_sem(0x15) -> 0x1201E2 set_flg(12,0x800000)；6 s 自然基线下 Task 2 在
   0x120302 btsth #8,r8 非零 -> 0x1203AC -> 0x1203BE wai_flg(flag3,0x200000,OR)
   阻塞，0x1201E2/0x1203A8 0 命中，10M 步 TCB waiptn=0x200000。
5) flag3 bit21 的唯一直接立即数生产者是 0x12F1A4（int 0x12F1A8，r5=0x200000），
   所在函数 0x12F15A 只被描述符表 0x1BC340 引用（索引 50）；表基 0x1BC020 全 ROM
   只在派发器 0x12E26A 被引用。6 s 内 0x12F15A/0x12F1A8 均 0 命中。

边界：静态清单只覆盖「cd 0c 97 8c 1f 40 + 前置立即数 ldi r4/r5」规范音节的直接
set_flg 站点；通过寄存器/封装函数间接传 flag id 或 mask 的生产者不在本清单内。
零注入只读取证，不宣称自然打通。

用法：QEMU=<QEMU_BUILD>/qemu-system-fr python3 qemu-fr/tools/probe_r271_flag12_bit23_producer_chain.py
退出码：0 全 PASS；1 有 FAIL；2 环境缺失。
"""
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = Path(os.path.dirname(os.path.dirname(HERE)))
sys.path.insert(0, os.path.join(REPO, "emu"))
sys.path.insert(0, HERE)

import fr_dis  # noqa: E402

QEMU = os.environ.get("QEMU", str(Path.home() / "qemu" / "build-fr" / "qemu-system-fr"))
FWB = str(REPO / "data" / "B3000111.bin")
ART = REPO / "results" / "analysis" / "artifacts" / "r271_flag12_bit23_producer_chain"
JSON_OUT = ART / "r271_flag12_bit23_producer_chain.json"

B_BASE = 0x40000
TASK_BASE = 0x54C00
TASK_STRIDE = 0x1C

T2_ENTRY = 0x1200AC
T2_TCB = 0x68000168
T2_BTSTH = 0x120302
T2_WAIFLG = 0x1203BE
T2_SEM15_SITE = 0x1201CE
T2_BIT23_SITE = 0x1201E2
T2_BIT31_SITE = 0x1203A8

T7_ENTRY = 0x175192
T7_TCB = 0x68000244
T7_INIT_SITE = 0x17522A
T7_GATE_BR = 0x17528E
T7_BYPASS = 0x17536A
T7_CLR31_SITE = 0x175408
T7_WAITBN_SITE = 0x17544C
T7_CALL876 = 0x175418
T7_BEQ_D0 = 0x17541C
T7_TAIL = 0x1754D0
T7_CALL8EC = 0x1754D6
T7_HELPER = 0x1758EC
T7_BIT0_SITE = 0x175904

FLAG12_PRODUCER_CD = 0x1201DE
FLAG3_PRODUCER_CD = 0x12F1A4
FLAG3_CB = 0x12F15A
FLAG3_DESC = 0x1BC340
DESC_TABLE = 0x1BC020
DISPATCHER_LDI = 0x12E26A

FLAG12_OBJ = 0x68000968
FLAG12_WORD = 0x68000970
T19_TCB = 0x68000454
T22_TCB = 0x680004D8
BOOT_PC = 0x40384
KERN_BASE = 0x68000000
KERN_LEN = 0xC00B
SNAP_STEP = 10_000_000

NATURAL_ENV = {
    "D300_DISPATCH": "1",
    "D300_EXPEED_PORTS": "1",
    "D300_SER50_IRQ": "1",
    "D300_DUAL60_DEV": "1",
    "D300_DUAL60_STATUS": "0x8C",
}

REG_RE = re.compile(r"FR: REG pc=0x([0-9a-fA-F]+) ps=0x([0-9a-fA-F]+)(.*?)第\s*(\d+)\s*次\s*steps=(\d+)")
REG_ITEM_RE = re.compile(r"r(\d+)=0x([0-9a-fA-F]+)")
SETFLG_SYL = re.compile(rb"\xcd\x0c\x97\x8c\x1f\x40")


class Rep:
    def __init__(self):
        self.checks = []
        self.dynamic = {}
        self.static = {}

    def check(self, name, ok, detail=None):
        self.checks.append({"name": name, "ok": bool(ok), "detail": detail})
        print("%s  %s%s" % ("PASS" if ok else "FAIL", name,
                            ("  " + str(detail)) if detail is not None else ""), flush=True)


def decode(data, addr):
    txt = fr_dis.disasm_addr(data, addr, addr + 8, B_BASE)
    line = txt[0] if txt else ""
    parts = line.split(None, 2)
    insn = " ".join(parts[2].split()) if len(parts) == 3 else ""
    return insn, line


def task_table(data):
    count, stride = struct.unpack_from(">HH", data, TASK_BASE - 4 - B_BASE)
    tasks = []
    for i in range(count + 4):
        off = TASK_BASE - B_BASE + i * stride
        if off + stride > len(data):
            break
        w = [struct.unpack_from(">I", data, off + j * 4)[0] for j in range(7)]
        if w[4] == 0 or not (B_BASE <= w[4] < B_BASE + len(data)):
            break
        tasks.append({"idx": i, "tid": i + 1, "tcb": w[0], "entry": w[4]})
    return tasks


def scan_canonical_setflg(data):
    """Fast whole-ROM scan of canonical immediate set_flg syllables.

    A syllable is `cd 0c 97 8c 1f 40` (ldi:8 #0xD0,r12; extsb r12; int #0x40).
    For sites whose 18-byte prefix ends with `c0 c4` (ldi:8 #12,r4) or
    `c0 34` (ldi:8 #3,r4), parse the immediate r5 load right after it.
    Returns list of {'cd': addr, 'int': addr+4, 'flag': id, 'mask': val}.
    """
    out = []
    for m in SETFLG_SYL.finditer(data):
        h = m.start()
        pre = data[max(0, h - 20):h]
        for tag, flag_id in ((b"\xc0\xc4", 12), (b"\xc0\x34", 3)):
            i = pre.rfind(tag)
            if i < 0:
                continue
            p = pre[i + 2:]
            mask, n = None, 0
            if p[:2] == b"\x9f\x85" and len(p) >= 6:
                mask, n = int.from_bytes(p[2:6], "big"), 6
            elif p[:2] == b"\x9b\x05" and len(p) >= 4:
                mask, n = int.from_bytes(p[2:4], "big"), 4
            elif len(p) >= 2 and p[0] == 0xC0 and (p[1] & 0x0F) == 5:
                mask, n = p[1] >> 4, 2
            # require the r5 load to be contiguous up to the set_flg syllable
            if mask is not None and len(p) == n:
                out.append({"cd": B_BASE + h, "int": B_BASE + h + 4,
                            "flag": flag_id, "mask": mask})
                break
    return out


def static_checks(rep, data):
    tasks = {t["tid"]: t for t in task_table(data)}
    s = rep.static
    s["task_table"] = {k: {"tcb": hex(v["tcb"]), "entry": hex(v["entry"])}
                       for k, v in tasks.items() if k in (2, 7, 19, 22)}
    rep.check("S1 task table: T2 tcb=0x68000168 entry=0x1200AC; T7 tcb=0x68000244 entry=0x175192",
              tasks.get(2, {}).get("tcb") == T2_TCB and tasks.get(2, {}).get("entry") == T2_ENTRY
              and tasks.get(7, {}).get("tcb") == T7_TCB and tasks.get(7, {}).get("entry") == T7_ENTRY,
              s["task_table"])

    # S2: T7's own bit31 producer at entry (R270 saw flag12 0->0x80000000 at 0x41A60)
    seq2 = [
        (0x17521E, "ldi:8 #0xC, r4"), (0x175220, "ldi:32 #0x80000000, r5"),
        (0x175226, "ldi:8 #0xD0, r12"), (0x175228, "extsb r12"),
        (T7_INIT_SITE, "int #0x40"),
    ]
    s["t7_init_setflg"] = [{"pc": hex(pc), "insn": decode(data, pc)[0]} for pc, _ in seq2]
    rep.check("S2 T7 entry self-producer 0x17521E..0x17522A: set_flg(12,0x80000000) immediate form",
              all(decode(data, pc)[0] == exp for pc, exp in seq2), s["t7_init_setflg"])

    # S3: main-path gate at 0x175284..0x17528E (bit23) -> bypass 0x17536A
    s["gate"] = {hex(pc): decode(data, pc)[0] for pc in (0x175284, 0x175286, 0x17528C, 0x17528E, T7_BYPASS)}
    gate_ok = (decode(data, 0x175284)[0] == "ld #-12, r0"
               and decode(data, 0x175286)[0] == "ldi:32 #0x800000, r1"
               and decode(data, 0x17528C)[0] == "and r1, r0"
               and decode(data, T7_GATE_BR)[0] == "beq cc=2, *218"
               and 0x175290 + 218 == T7_BYPASS
               and decode(data, T7_BYPASS)[0] == "ld #-12, r0")
    rep.check("S3 T7 gate 0x175284 test bit23; zero -> beq *218 -> 0x17536A; main path 0x175290 needs bit23",
              gate_ok, s["gate"])

    # S4: bypass bit31 branch and self-produced bit0@0x175904 inside helper 0x1758EC
    seq4a = [
        (0x1753FC, "ld #-12, r0"), (0x1753FE, "ldi:32 #0x80000000, r1"),
        (0x175404, "and r1, r0"), (0x175406, "beq cc=2, *246"),
        (0x175408, "ldi:8 #0xC, r4"), (0x17540A, "ldi:32 #0x7FFFFFFF, r5"),
        (0x175410, "ldi:8 #0xD1, r12"), (0x175412, "extsb r12"),
        (0x175414, "int #0x40"), (0x175416, "nop"),
        (T7_CALL876, "call op5=0, *1116"), (0x17541A, "cmp #0x0, r4"),
        (T7_BEQ_D0, "beq cc=2, *178"), (T7_TAIL, "mov r10, r0"),
        (T7_CALL8EC, "call:d op5=1, *1044"),
    ]
    seq4b = [
        (T7_HELPER, "ldi:32 #0x9F59F7C8, r0"), (0x1758FC, "ldi:8 #0xC, r4"),
        (0x1758FE, "ldi:8 #0x1, r5"), (0x175900, "ldi:8 #0xD0, r12"),
        (0x175902, "extsb r12"), (T7_BIT0_SITE, "int #0x40"), (0x175906, "ret"),
        (0x1754DA, "ldi:32 #0x17087E, r12"), (0x1754E0, "call:d r12"),
        (0x1754E4, "ldi:8 #0xE, r4"), (0x1754E6, "ldi:32 #0x80000000, r5"),
        (0x1754EC, "ldi:8 #0xD0, r12"), (0x1754F0, "int #0x40"),
        (0x1754F4, "ldi:32 #0x17525A, r12"), (0x1754FA, "jmp:d r12"),
    ]
    s["bypass"] = [{"pc": hex(pc), "insn": decode(data, pc)[0]} for pc, _ in seq4a + seq4b]
    ok4 = (all(decode(data, pc)[0] == exp for pc, exp in seq4a)
           and all(decode(data, pc)[0] == exp for pc, exp in seq4b)
           and 0x175408 + 246 == 0x1754FE
           and 0x17541A + 1116 == 0x175876
           and 0x17541E + 178 == T7_TAIL
           and 0x1754D8 + 1044 == T7_HELPER)
    rep.check("S4 bypass: 0x1753FC bit31 -> clr31 -> call 0x175876 -> beq 0x1754D0 -> call 0x1758EC "
              "-> memset+set_flg(12,0x1)@0x175904 -> set_flg(14,0x80000000) -> jmp 0x17525A",
              ok4, s["bypass"])

    # S5: canonical set_flg scan, flag12 immediate sites and unique bit23 producer
    sites = scan_canonical_setflg(data)
    f12 = [x for x in sites if x["flag"] == 12]
    f3 = [x for x in sites if x["flag"] == 3]
    bit23 = [x for x in f12 if x["mask"] & 0x800000]
    masks12 = sorted(set(x["mask"] for x in f12))
    s["scan"] = {
        "syllable_total": len(SETFLG_SYL.findall(data)),
        "parsed_total": len(sites),
        "flag12_count": len(f12),
        "flag3_count": len(f3),
        "flag12_masks": [hex(m) for m in masks12],
        "flag12_bit23_sites": [{"cd": hex(x["cd"]), "int": hex(x["int"]), "mask": hex(x["mask"])}
                               for x in bit23],
    }
    seq5 = [
        (0x1201D6, "ldi:8 #0xC, r4"), (0x1201D8, "ldi:32 #0x800000, r5"),
        (FLAG12_PRODUCER_CD, "ldi:8 #0xD0, r12"), (0x1201E0, "extsb r12"),
        (T2_BIT23_SITE, "int #0x40"),
    ]
    s["flag12_bit23_seq"] = [{"pc": hex(pc), "insn": decode(data, pc)[0]} for pc, _ in seq5]
    ok5 = (s["scan"]["syllable_total"] == 568
           and s["scan"]["flag12_count"] == 32
           and len(bit23) == 1
           and bit23[0]["cd"] == FLAG12_PRODUCER_CD
           and bit23[0]["int"] == T2_BIT23_SITE
           and bit23[0]["mask"] == 0x800000
           and all(decode(data, pc)[0] == exp for pc, exp in seq5))
    rep.check("S5 canonical set_flg scan: 568 syllables, 32 immediate flag12 sites; unique bit23 mask "
              "0x800000 at 0x1201DE (int 0x1201E2) in Task 2",
              ok5, s["scan"])

    # S6: flag3 bit21 unique immediate producer at 0x12F1A4 (int 0x12F1A8)
    bit21 = [x for x in f3 if x["mask"] & 0x200000]
    s["flag3_bit21_sites"] = [{"cd": hex(x["cd"]), "int": hex(x["int"]), "mask": hex(x["mask"])}
                              for x in bit21]
    seq6 = [
        (0x12F19C, "ldi:8 #0x3, r4"), (0x12F19E, "ldi:32 #0x200000, r5"),
        (FLAG3_PRODUCER_CD, "ldi:8 #0xD0, r12"), (0x12F1A6, "extsb r12"),
        (0x12F1A8, "int #0x40"), (0x12F1AA, "ret"),
    ]
    s["flag3_bit21_seq"] = [{"pc": hex(pc), "insn": decode(data, pc)[0]} for pc, _ in seq6]
    ok6 = (len(f3) == 22 and len(bit21) == 1
           and bit21[0]["cd"] == FLAG3_PRODUCER_CD
           and bit21[0]["int"] == 0x12F1A8
           and bit21[0]["mask"] == 0x200000
           and all(decode(data, pc)[0] == exp for pc, exp in seq6))
    rep.check("S6 canonical set_flg scan: 22 immediate flag3 sites; unique bit21 mask 0x200000 producer "
              "at 0x12F1A4 (int 0x12F1A8)",
              ok6, {"flag3_count": len(f3), "flag3_bit21_sites": s["flag3_bit21_sites"],
                    "seq": s["flag3_bit21_seq"], "ok": ok6})

    # S7: descriptor table entry 0x1BC340 -> callback 0x12F15A, dispatcher table ref unique
    ent = struct.unpack_from(">4I", data, FLAG3_DESC - B_BASE)
    table_imm = data.count(b"\x9f\x8c\x00\x1b\xc0\x20")
    cb_const = data.count(b"\x00\x12\xf1\x5a")
    disp_insn = decode(data, DISPATCHER_LDI)[0]
    s["descriptor"] = {
        "entry_0x1BC340": [hex(x) for x in ent],
        "index": (FLAG3_DESC - DESC_TABLE) // 16,
        "table_imm_count": table_imm,
        "cb_const_count": cb_const,
        "dispatcher_insn": disp_insn,
    }
    ok7 = (ent == (0x9F58D098, 3, 0, FLAG3_CB)
           and (FLAG3_DESC - DESC_TABLE) % 16 == 0
           and table_imm == 1 and cb_const == 1
           and disp_insn == "ldi:32 #0x1BC020, r12")
    rep.check("S7 flag3 bit21 callback 0x12F15A referenced only by table entry 0x1BC340 "
              "(idx 50); table base 0x1BC020 only referenced by dispatcher 0x12E26A",
              ok7, s["descriptor"])

    # S8: callback 0x12F15A body landmarks
    seq8 = [
        (FLAG3_CB, "ldi:32 #0x9F58D098, r6"), (0x12F160, "ldi:32 #0x9F58D873, r7"),
        (0x12F174, "btsth #0x8, r6"), (0x12F17A, "ldi:32 #0x9F58D08F, r12"),
        (0x12F180, "stb r12, r0"), (0x12F184, "ldi:8 #0x1, r4"),
        (0x12F186, "ldi:20 #0x10000, r5"), (0x12F18E, "int #0x40"),
        (0x12F192, "btsth #0x8, r6"), (0x12F196, "borh #0x1, r7"),
        (0x12F19C, "ldi:8 #0x3, r4"), (0x12F19E, "ldi:32 #0x200000, r5"),
        (FLAG3_PRODUCER_CD, "ldi:8 #0xD0, r12"), (0x12F1A8, "int #0x40"),
        (0x12F1AA, "ret"),
    ]
    s["callback"] = [{"pc": hex(pc), "insn": decode(data, pc)[0]} for pc, _ in seq8]
    rep.check("S8 callback 0x12F15A body: reads 0x9F58D098/0x9F58D873, sets 0x9F58D08F=1, "
              "conditional set_flg(3,0x10000), ends set_flg(3,0x200000)",
              all(decode(data, pc)[0] == exp for pc, exp in seq8), s["callback"])

    # S9: Task 2 blocker path and alternate bit23 producer path
    seq9 = [
        (T2_BTSTH, "btsth #0x8, r8"), (0x120304, "bne cc=3, *166"),
        (0x1203AC, "mov r14, r4"), (0x1203AE, "add2 #-4, r4"),
        (0x1203B0, "ldi:8 #0x3, r5"), (0x1203B2, "ldi:32 #0x200000, r6"),
        (0x1203B8, "ldi:8 #0x2, r7"), (0x1203BA, "ldi:8 #0xD2, r12"),
        (T2_WAIFLG, "int #0x40"),
        (T2_SEM15_SITE, "ldi:8 #0x15, r4"), (0x1201D0, "ldi:8 #0xCB, r12"),
        (0x1201D4, "int #0x40"),
        (0x12039C, "ldi:8 #0xC, r4"), (0x12039E, "ldi:32 #0x80000000, r5"),
        (0x1203A4, "ldi:8 #0xD0, r12"), (T2_BIT31_SITE, "int #0x40"),
    ]
    s["task2"] = [{"pc": hex(pc), "insn": decode(data, pc)[0]} for pc, _ in seq9]
    ok9 = (all(decode(data, pc)[0] == exp for pc, exp in seq9)
           and 0x120304 + 166 == 0x1203AA)
    rep.check("S9 Task 2: 0x120302 btsth #8,r8 -> bne *166 -> 0x1203AC -> 0x1203BE wai_flg(3,0x200000,OR); "
              "wai_sem(0x15)@0x1201CE precedes 0x1201E2; 0x1203A8 writes flag12 bit31",
              ok9, s["task2"])


def parse_log(lines):
    regs = []
    for line in lines:
        m = REG_RE.search(line)
        if m:
            regs.append({
                "pc": int(m.group(1), 16), "ps": int(m.group(2), 16),
                "regs": {int(k): int(v, 16) for k, v in REG_ITEM_RE.findall(m.group(3))},
                "nth": int(m.group(4)), "steps": int(m.group(5)),
            })
    return regs


def run_reglog(pcs, runtime=6.0):
    td = tempfile.mkdtemp(prefix="r271_")
    log = os.path.join(td, "q.log")
    env = dict(os.environ)
    env.update(NATURAL_ENV)
    args = [QEMU, "-M", "d300-b", "-bios", FWB, "-display", "none", "-serial", "none",
            "-D", log, "-d", "unimp", "-global", "fr-cpu.tick-every=10000"]
    for i, pc in enumerate(pcs):
        key = "fr-cpu.reglog-on-pc" + ("" if i == 0 else str(i + 1))
        args += ["-global", "%s=0x%X" % (key, pc)]
    args += ["-global", "fr-cpu.reglog-max=64"]
    p = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         env=env, cwd=td)
    try:
        time.sleep(runtime)
    finally:
        p.terminate()
        try:
            p.wait(timeout=8)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait(timeout=8)
    lines = []
    if os.path.exists(log):
        with open(log, encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
    shutil.rmtree(td, ignore_errors=True)
    return parse_log(lines)


def run_snapshot():
    td = tempfile.mkdtemp(prefix="r271s_")
    kern = os.path.join(td, "kern.bin")
    log = os.path.join(td, "q.log")
    env = dict(os.environ)
    env.update(NATURAL_ENV)
    args = [QEMU, "-M", "d300-b", "-bios", FWB, "-display", "none", "-serial", "none",
            "-D", log, "-d", "unimp", "-global", "fr-cpu.tick-every=10000",
            "-global", "fr-cpu.dump-at-step=%d" % SNAP_STEP,
            "-global", "fr-cpu.memdump-addr=0x%X" % KERN_BASE,
            "-global", "fr-cpu.memdump-len=0x%X" % KERN_LEN,
            "-global", "fr-cpu.memdump-file=%s" % kern]
    subprocess.run(args, env=env, stdin=subprocess.DEVNULL,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120)
    kb = Path(kern).read_bytes() if os.path.exists(kern) else b""
    shutil.rmtree(td, ignore_errors=True)
    return kb


def k32(kb, addr):
    o = addr - KERN_BASE
    return int.from_bytes(kb[o:o + 4], "big") if 0 <= o + 4 <= len(kb) else None


def k16(kb, addr):
    o = addr - KERN_BASE
    return int.from_bytes(kb[o:o + 2], "big") if 0 <= o + 2 <= len(kb) else None


def dynamic_checks(rep):
    if not os.path.exists(QEMU) or not os.path.exists(FWB):
        print("SKIP/ENV-MISSING qemu or firmware not found", flush=True)
        sys.exit(2)
    d = rep.dynamic

    def by_pc(regs, pc):
        return [r for r in regs if r["pc"] == pc]

    # D1: T7's two self producers of flag12 bits 31 and 0
    regs = run_reglog([BOOT_PC, T7_INIT_SITE, T7_BIT0_SITE])
    boot = by_pc(regs, BOOT_PC)
    b31 = by_pc(regs, T7_INIT_SITE)
    b0 = by_pc(regs, T7_BIT0_SITE)
    d["D1"] = {"boot": len(boot),
               "init_site": [{"r4": hex(r["regs"].get(4, 0)), "r5": hex(r["regs"].get(5, 0)),
                              "r12": hex(r["regs"].get(12, 0)), "steps": r["steps"]} for r in b31],
               "bit0_site": [{"r4": hex(r["regs"].get(4, 0)), "r5": hex(r["regs"].get(5, 0)),
                              "r12": hex(r["regs"].get(12, 0)), "steps": r["steps"]} for r in b0]}
    ok1 = (len(boot) == 1 and len(b31) == 1 and len(b0) == 1
           and b31[0]["regs"].get(4) == 0xC and b31[0]["regs"].get(5) == 0x80000000
           and b31[0]["regs"].get(12) == 0xFFFFFFD0
           and b0[0]["regs"].get(4) == 0xC and b0[0]["regs"].get(5) == 0x1
           and b0[0]["regs"].get(12) == 0xFFFFFFD0
           and b31[0]["steps"] < b0[0]["steps"])
    rep.check("D1 natural B 6s: T7 self-producers 0x17522A (r4=12,r5=0x80000000) x1 and "
              "0x175904 (r4=12,r5=0x1) x1, ordered",
              ok1, d["D1"])

    # D2: bypass tail reached once, alternate bit31 site 0x17544C never hit
    regs = run_reglog([BOOT_PC, T7_TAIL, T7_WAITBN_SITE])
    boot = by_pc(regs, BOOT_PC)
    tail = by_pc(regs, T7_TAIL)
    alt = by_pc(regs, T7_WAITBN_SITE)
    d["D2"] = {"boot": len(boot), "tail_0x1754D0": [r["steps"] for r in tail],
               "alt_0x17544C": len(alt)}
    ok2 = (len(boot) == 1 and len(tail) == 1 and len(alt) == 0
           and tail[0]["regs"].get(4) == 0)
    rep.check("D2 natural B 6s: bypass tail 0x1754D0 x1 (r4=0); alternate set_flg site 0x17544C hit=0",
              ok2, d["D2"])

    # D3: Task 2 entry -> wai_flg(flag3,0x200000,OR) blocker
    regs = run_reglog([BOOT_PC, T2_ENTRY, T2_WAIFLG])
    boot = by_pc(regs, BOOT_PC)
    ent = by_pc(regs, T2_ENTRY)
    wai = by_pc(regs, T2_WAIFLG)
    d["D3"] = {"boot": len(boot), "t2_entry": len(ent),
               "waiflg": [{"r4": hex(r["regs"].get(4, 0)), "r5": r["regs"].get(5),
                           "r6": hex(r["regs"].get(6, 0)), "r7": r["regs"].get(7),
                           "r12": hex(r["regs"].get(12, 0)), "steps": r["steps"]} for r in wai]}
    ok3 = (len(boot) == 1 and len(ent) == 1 and len(wai) == 1
           and wai[0]["regs"].get(5) == 3 and wai[0]["regs"].get(6) == 0x200000
           and wai[0]["regs"].get(7) == 2 and wai[0]["regs"].get(12) == 0xFFFFFFD2
           and ent[0]["steps"] < wai[0]["steps"])
    rep.check("D3 natural B 6s: Task 2 entry 0x1200AC x1 -> 0x1203BE wai_flg(flag3=3,0x200000,OR=2) x1, ordered",
              ok3, d["D3"])

    # D4: both Task 2 flag12 set_flg sites cold; D5: callback 0x12F15A and its bit21 site cold
    regs = run_reglog([BOOT_PC, T2_BIT23_SITE, 0x12F1A8])
    d["D4"] = {"boot": len(by_pc(regs, BOOT_PC)), "t2_bit23_site": len(by_pc(regs, T2_BIT23_SITE)),
               "cb_bit21_site": len(by_pc(regs, 0x12F1A8))}
    rep.check("D4 natural B 6s: 0x1201E2 (flag12 bit23 producer) hit=0; 0x12F1A8 (flag3 bit21 producer) hit=0",
              len(by_pc(regs, BOOT_PC)) == 1 and len(by_pc(regs, T2_BIT23_SITE)) == 0
              and len(by_pc(regs, 0x12F1A8)) == 0, d["D4"])

    regs = run_reglog([BOOT_PC, T2_BIT31_SITE, FLAG3_CB])
    d["D5"] = {"boot": len(by_pc(regs, BOOT_PC)), "t2_bit31_site": len(by_pc(regs, T2_BIT31_SITE)),
               "flag3_callback": len(by_pc(regs, FLAG3_CB))}
    rep.check("D5 natural B 6s: 0x1203A8 (Task 2 flag12 bit31 site) hit=0; callback 0x12F15A hit=0",
              len(by_pc(regs, BOOT_PC)) == 1 and len(by_pc(regs, T2_BIT31_SITE)) == 0
              and len(by_pc(regs, FLAG3_CB)) == 0, d["D5"])

    # D6: kernel snapshot at 10M steps confirms Task 2 blocked on flag3 0x200000
    kb = run_snapshot()
    t2_state, t2_mode, t2_ptn = k32(kb, T2_TCB + 8), k16(kb, T2_TCB + 0x0E), k32(kb, T2_TCB + 0x14)
    t7_state, t7_mode, t7_ptn = k32(kb, T7_TCB + 8), k16(kb, T7_TCB + 0x0E), k32(kb, T7_TCB + 0x14)
    t19_state, t22_state = k32(kb, T19_TCB + 8), k32(kb, T22_TCB + 8)
    f12_word, f12_head = k32(kb, FLAG12_WORD), k32(kb, FLAG12_OBJ)
    d["D6"] = {"kern_len": len(kb),
               "t2_state": None if t2_state is None else hex(t2_state),
               "t2_wfmode": t2_mode,
               "t2_waiptn": None if t2_ptn is None else hex(t2_ptn),
               "t7_state": None if t7_state is None else hex(t7_state),
               "t7_wfmode": t7_mode,
               "t7_waiptn": None if t7_ptn is None else hex(t7_ptn),
               "t19_state": None if t19_state is None else hex(t19_state),
               "t22_state": None if t22_state is None else hex(t22_state),
               "flag12_word": None if f12_word is None else hex(f12_word),
               "flag12_head": None if f12_head is None else hex(f12_head)}
    ok6 = (len(kb) == KERN_LEN and t2_state == 0x100004 and t2_mode == 2
           and t2_ptn == 0x200000
           and t7_state == 0x100004 and t7_mode == 2 and t7_ptn == 0xA2A05E1C
           and t19_state == 0x10 and t22_state == 0x10
           and f12_word == 0x1 and f12_head == T7_TCB)
    rep.check("D6 snapshot 10M steps: Task 2 WAITING waiptn=0x200000 OR; T7 WAITING waiptn=0xA2A05E1C; "
              "flag12 word=0x1 head=T7; T19/T22 dormant",
              ok6, d["D6"])


def main():
    data = Path(FWB).read_bytes() if os.path.exists(FWB) else b""
    if not data:
        print("SKIP/ENV-MISSING firmware not found", flush=True)
        return 2
    rep = Rep()
    static_checks(rep, data)
    dynamic_checks(rep)
    ART.mkdir(parents=True, exist_ok=True)
    out = {
        "round": 271,
        "known_issues": "§一.2 P1 (handoff §5.2 phase 2: flag12 bit23 producer chain via B Task 2 / flag3 bit21 callback)",
        "p1_status": "OPEN",
        "scope": "read-only ROM decode + fast canonical set_flg scan + reglog sampling + kernel snapshot; "
                 "no C/H change; no RAM/flag/IRQ injection",
        "static": rep.static,
        "dynamic": rep.dynamic,
        "checks": rep.checks,
        "summary": {"pass": sum(1 for c in rep.checks if c["ok"]),
                    "fail": sum(1 for c in rep.checks if not c["ok"]),
                    "total": len(rep.checks)},
    }
    JSON_OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("SUMMARY pass=%d fail=%d total=%d" % (out["summary"]["pass"], out["summary"]["fail"],
                                                out["summary"]["total"]), flush=True)
    return 0 if out["summary"]["fail"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
