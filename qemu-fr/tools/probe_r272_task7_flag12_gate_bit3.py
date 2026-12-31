#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r272_task7_flag12_gate_bit3_and_producer_attribution.py —— Round 272 (P1 §一.1)。

承接 Round 270 的 Task 7 循环定位，回答 R270 留下的两个调用者问题并闭合
0x17536A 旁路出口：

1) 自然基线中两次真实写 flag12 字（0x68000970）的调用者：
   - steps 446653 的 0x41A60 0->0x80000000 来自 Task 7 自己入口段的
     0x17522A set_flg(12,0x80000000)（0x17521E..0x17522A 直线序列）；
   - steps 1549123 的 0x41A60 0->0x1 来自 0x1754D6 call:d -> 0x1758EC
     清零循环末尾 0x175904 set_flg(12,0x1)。
2) 0x17536A 旁路的出口：第一次唤醒后 local -12 = 0x80000000，依次跳过
   bit23(0x175284)/bit29(0x17536A)/bit2(0x1753A6)，在 0x1753FC 命中 bit31；
   0x175408 clr_flg(12,0x7FFFFFFF) 清掉 bit31，0x175418 调 0x175876 轮询
   0x50000107 bit3（lsl2 #0xC = 左移 28，lsr2 #0xF = 右移 31，纯函数提取
   bit3）。自然读回 0x12 -> bit3=0 -> 返回 r4=0 -> 0x17541C beq 跳到
   0x1754D0 -> 0x1754D6 调 0x1758EC（清 0x60B 缓冲并 set_flg(12,1)）->
   0x17525A 第二次 twai_flg 只见到 bit0（不在掩码 0xA2A05E1C 内）而永久阻塞。

只读 ROM 解码 + reglog/stw 采样；不改 C/H、不新增 env、不写客户机 RAM/flag、
不注入 IRQ/帧。唯一反事实是切换仓库既有默认关旋钮 D300_SER50_STS107=0x08
（把 0x50000107 bit3 置 1），仅用于证明静态/动态判据不是恒真并展示门控因果，
不代表自然事件源已经存在。P1 §一.1 仍 OPEN。

用法：QEMU=<QEMU_BUILD>/qemu-system-fr python3 qemu-fr/tools/probe_r272_task7_flag12_gate_bit3_and_producer_attribution.py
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
from fr_emu import TABLE  # noqa: E402

QEMU = os.environ.get("QEMU", str(Path.home() / "qemu" / "build-fr" / "qemu-system-fr"))
FWB = str(REPO / "data" / "B3000111.bin")
ART = REPO / "results" / "analysis" / "artifacts" / "r272_task7_flag12_gate_bit3_and_producer_attribution"
JSON_OUT = ART / "r272_task7_flag12_gate_bit3_and_producer_attribution.json"

B_BASE = 0x40000
T7_ENTRY = 0x175192
T7_LOOP_HEAD = 0x17525A
T7_SELF_SET = 0x17522A
TWAI12 = 0x175270
AFTER_TWAI = 0x175284
T7_TAIL_CALL = 0x1754D6
T7_TAIL_HELPER = 0x1758EC
T7_TAIL_SET1 = 0x175904
T7_POLL_GATE = 0x175876
T7_POLL_CMP = 0x1758B8
T7_NONZERO_EDGE = 0x17541E
T7_FALLBACK = 0x1754D0
FLAG12_OBJ = 0x68000968
FLAG12_WORD = 0x68000970
KSTORE_SET = 0x41A60
KSTORE_CLR = 0x41AFE
BOOT_PC = 0x40384
SER50_STS7 = 0x50000107
SER50_STS7_BOOT = 0x402AA
SER50_STS7_BOOT_VAL = 0x12

NATURAL_ENV = {
    "D300_DISPATCH": "1",
    "D300_EXPEED_PORTS": "1",
    "D300_SER50_IRQ": "1",
    "D300_DUAL60_DEV": "1",
    "D300_DUAL60_STATUS": "0x8C",
}

REG_RE = re.compile(r"FR: REG pc=0x([0-9a-fA-F]+) ps=0x([0-9a-fA-F]+)(.*?)第\s*(\d+)\s*次\s*steps=(\d+)")
REG_ITEM_RE = re.compile(r"r(\d+)=0x([0-9a-fA-F]+)")
STW_RE = re.compile(
    r"FR-STW: pc=0x([0-9a-fA-F]+) addr=0x([0-9a-fA-F]+) size=(\d+) "
    r"old=0x([0-9a-fA-F]+) new=0x([0-9a-fA-F]+) steps=(\d+)"
)
LD_RE = re.compile(r"^ldi:(?:8|20|32)\s+#(0x[0-9A-Fa-f]+|\d+),\s*(r\d+)$")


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


def branch_target(pc, disp):
    """FR rel9/rel12 文本显示的是位移字节数；目标 = pc + 2 + disp。"""
    return (pc + 2 + disp) & 0xFFFFFFFF


def extract_bit3(byte_val):
    """0x175876 的门：lsl2 #0xC = u4(12)+16 = 28 位左移；lsr2 #0xF = 15+16 = 31 位右移。"""
    byte_val &= 0xFF
    return ((byte_val << 28) & 0xFFFFFFFF) >> 31


def _back_decode(data, int_off, maxback=64, maxinsns=20):
    best = None
    for start in range(max(0, int_off - maxback), int_off):
        off = start
        seq = []
        ok = False
        for _ in range(maxinsns):
            if off == int_off:
                ok = True
                break
            if off > int_off or off >= len(data):
                break
            ins = TABLE.decode(data, off)
            if ins is None:
                break
            mn, bs, v, size, w = ins
            if size <= 0:
                break
            seq.append(B_BASE + off)
            off += size
        if ok and (best is None or len(seq) > len(best)):
            best = seq
    return best


def classify_set_flg12_sites(data):
    """直线常量参数静态扫描：r4=12、r12=0xD0(set_flg)、r5=常量。"""
    cands = []
    i = 0
    while True:
        j = data.find(b"\x1f\x40", i)
        if j < 0:
            break
        if data[max(0, j - 30):j].find(b"\xcd\x0c") >= 0:
            cands.append(j)
        i = j + 1
    sites = []
    for io in cands:
        seq = _back_decode(data, io)
        if not seq:
            continue
        r4 = r5 = r12 = None
        for pc in reversed(seq):
            line = fr_dis.line(data, pc - B_BASE, B_BASE)[0]
            p = line.split(None, 2)
            s = p[2].strip() if len(p) == 3 else ""
            if s.startswith(("int", "call", "jmp", "ret")):
                break
            m = LD_RE.match(s)
            if m:
                r = m.group(2)
                val = int(m.group(1), 0)
                if r == "r4" and r4 is None:
                    r4 = val
                elif r == "r5" and r5 is None:
                    r5 = val
                elif r == "r12" and r12 is None:
                    r12 = val
        if r12 is not None and (r12 & 0xFF) == 0xD0 and r4 is not None and (r4 & 0xFF) == 0xC:
            sites.append({"pc": B_BASE + io, "mask": r5})
    sites.sort(key=lambda x: x["pc"])
    return sites


def parse_log(lines):
    regs, stws = [], []
    for line in lines:
        m = REG_RE.search(line)
        if m:
            regs.append({
                "pc": int(m.group(1), 16), "ps": int(m.group(2), 16),
                "regs": {int(k): int(v, 16) for k, v in REG_ITEM_RE.findall(m.group(3))},
                "nth": int(m.group(4)), "steps": int(m.group(5)),
            })
            continue
        m = STW_RE.search(line)
        if m:
            stws.append({"pc": int(m.group(1), 16), "addr": int(m.group(2), 16),
                         "size": int(m.group(3)), "old": int(m.group(4), 16),
                         "new": int(m.group(5), 16), "steps": int(m.group(6))})
    return regs, stws


def run_reglog(pcs, runtime=8.0, stw=(FLAG12_WORD, 4), extra_env=None):
    td = tempfile.mkdtemp(prefix="r271_")
    log = os.path.join(td, "q.log")
    env = dict(os.environ)
    env.update(NATURAL_ENV)
    if extra_env:
        env.update(extra_env)
    args = [QEMU, "-M", "d300-b", "-bios", FWB, "-display", "none", "-serial", "none",
            "-D", log, "-d", "unimp", "-global", "fr-cpu.tick-every=10000"]
    for i, pc in enumerate(pcs):
        key = "fr-cpu.reglog-on-pc" + ("" if i == 0 else str(i + 1))
        args += ["-global", "%s=0x%X" % (key, pc)]
    args += ["-global", "fr-cpu.reglog-max=64"]
    if stw is not None:
        args += ["-global", "fr-cpu.stw-addr=0x%X" % stw[0],
                 "-global", "fr-cpu.stw-len=%d" % stw[1],
                 "-global", "fr-cpu.stw-max=400000"]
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


def effective_flag12_writes(stw):
    return [r for r in stw if r["addr"] == FLAG12_WORD and r["old"] != r["new"]]


def static_checks(rep, data):
    s = rep.static

    # S1: Task7 入口自举 bit31 + 0x175232 回循环头
    seq1 = [
        (0x1751AC, "ldi:8 #0xC, r4"), (0x1751AE, "ldi:32 #0xFF7FFFFF, r5"),
        (0x1751B4, "ldi:8 #0xD1, r12"), (0x1751B8, "int #0x40"),
        (0x17521E, "ldi:8 #0xC, r4"), (0x175220, "ldi:32 #0x80000000, r5"),
        (0x175226, "ldi:8 #0xD0, r12"), (0x17522A, "int #0x40"),
        (0x175232, "beq cc=2, *38"),
    ]
    got1 = [(pc, decode(data, pc)[0]) for pc, _ in seq1]
    tgt232 = branch_target(0x175232, 38)
    s["s1"] = {"seq": [{"pc": hex(pc), "insn": g} for pc, g in got1],
               "beq_175232_target": hex(tgt232)}
    rep.check("S1 Task7 entry clr_flg(12,0xFF7FFFFF) + self set_flg(12,0x80000000)@0x17522A; 0x175232 beq -> 0x17525A loop head",
              all(decode(data, pc)[0] == exp for pc, exp in seq1) and tgt232 == T7_LOOP_HEAD, s["s1"])

    # S2: 全 B ROM 直线常量 set_flg(12, const) 站点分类
    sites = classify_set_flg12_sites(data)
    bit31 = [x["pc"] for x in sites if x["mask"] == 0x80000000]
    bit0 = [x["pc"] for x in sites if x["mask"] == 1]
    exp31 = [0x1203A8, 0x17522A, 0x175338, 0x1753A2, 0x1753F8,
             0x17544C, 0x1754C4, 0x175870]
    exp0 = [0x175904, 0x175962, 0x175998, 0x175A12, 0x175A7C]
    s["s2"] = {"site_count": len(sites),
               "sites": [{"pc": hex(x["pc"]), "mask": None if x["mask"] is None else hex(x["mask"])}
                         for x in sites],
               "bit31": [hex(x) for x in bit31], "bit0": [hex(x) for x in bit0]}
    rep.check("S2 direct constant set_flg(12,*): 48 sites; bit31=8 expected, bit0=5 expected",
              len(sites) == 48
              and all(x["mask"] is not None for x in sites)
              and bit31 == exp31 and bit0 == exp0, {"count": len(sites), "bit31": s["s2"]["bit31"],
                                                     "bit0": s["s2"]["bit0"]})

    # S3: 0x17536A 旁路出口：bit31 -> clr_flg -> call 0x175876 -> zero path -> 0x1754D0/0x1754D6
    seq3 = [
        (0x1753FC, "ld #-12, r0"), (0x1753FE, "ldi:32 #0x80000000, r1"),
        (0x175404, "and r1, r0"), (0x175406, "beq cc=2, *246"),
        (0x175408, "ldi:8 #0xC, r4"), (0x17540A, "ldi:32 #0x7FFFFFFF, r5"),
        (0x175410, "ldi:8 #0xD1, r12"), (0x175414, "int #0x40"),
        (0x175418, "call op5=0, *1116"), (0x17541C, "beq cc=2, *178"),
        (0x1754D0, "mov r10, r0"), (0x1754D6, "call:d op5=1, *1044"),
    ]
    got3 = [(pc, decode(data, pc)[0]) for pc, _ in seq3]
    tgt406 = branch_target(0x175406, 246)
    tgt41c = branch_target(0x17541C, 178)
    tgt418 = branch_target(0x175418, 1116)
    tgt4d6 = branch_target(0x1754D6, 1044)
    s["s3"] = {"seq": [{"pc": hex(pc), "insn": g} for pc, g in got3],
               "targets": {"beq_175406": hex(tgt406), "call_175418": hex(tgt418),
                           "beq_17541C": hex(tgt41c), "call_1754D6": hex(tgt4d6)}}
    rep.check("S3 after first wake: bit31 branch -> clr_flg -> call 0x175876 -> beq *178 -> 0x1754D0; call:d->0x1758EC",
              all(decode(data, pc)[0] == exp for pc, exp in seq3)
              and tgt406 == 0x1754FE and tgt418 == T7_POLL_GATE
              and tgt41c == T7_FALLBACK and tgt4d6 == T7_TAIL_HELPER, s["s3"])

    # S4: 0x1758EC clear loop + set_flg(12,1)
    seq4 = [
        (0x1758EC, "ldi:32 #0x9F59F7C8, r0"), (0x1758F2, "ldi:8 #0x0, r1"),
        (0x1758F4, "ldi:8 #0x60, r13"), (0x1758F6, "add2 #-4, r13"),
        (0x1758F8, "bgt:d cc=13, *-4"), (0x1758FA, "st r0, r1"),
        (0x1758FC, "ldi:8 #0xC, r4"), (0x1758FE, "ldi:8 #0x1, r5"),
        (0x175900, "ldi:8 #0xD0, r12"), (0x175904, "int #0x40"),
    ]
    got4 = [(pc, decode(data, pc)[0]) for pc, _ in seq4]
    s["s4"] = [{"pc": hex(pc), "insn": g} for pc, g in got4]
    rep.check("S4 0x1758EC zeroes 0x60 bytes @0x9F59F7C8 then set_flg(12,0x1)@0x175904",
              all(decode(data, pc)[0] == exp for pc, exp in seq4), s["s4"])

    # S5: 0x175876 bit3 gate + pure extract_bit3 vectors
    seq5 = [
        (0x175876, "ldi:32 #0x50000000, r7"), (0x175882, "ldub r7, r6"),
        (0x175884, "lsl2 #0xC, r6"), (0x175886, "lsr2 #0xF, r6"),
        (0x17588A, "ldi:8 #0xDB, r12"), (0x17588E, "int #0x40"),
        (0x1758B8, "cmp #0x0, r4"), (0x1758E2, "cmp #0x0, r4"),
        (0x1758E4, "bne:d cc=3, *4"),
    ]
    got5 = [(pc, decode(data, pc)[0]) for pc, _ in seq5]
    vectors = [(0x12, 0), (0x1A, 1), (0x00, 0), (0x08, 1), (0xFF, 1), (0x07, 0), (0xF7, 0)]
    vec_out = [{"byte": "0x%02X" % b, "bit3": extract_bit3(b), "expect": exp}
               for b, exp in vectors]
    s["s5"] = {"seq": [{"pc": hex(pc), "insn": g} for pc, g in got5],
               "bit3_vectors": vec_out}
    rep.check("S5 0x175876 polls u8[0x50000107] bit3 (lsl2=28/lsr2=31); pure extract_bit3 matches 7 vectors",
              all(decode(data, pc)[0] == exp for pc, exp in seq5)
              and all(extract_bit3(b) == exp for b, exp in vectors), s["s5"])

    # S6: all five call:d targets into 0x1758EC
    calls = [(0x1752E4, 1542), (0x175386, 1380), (0x1753C4, 1318), (0x1754D6, 1044)]
    got6 = []
    for pc, disp in calls:
        ins = decode(data, pc)[0]
        tgt = branch_target(pc, disp)
        got6.append({"pc": hex(pc), "insn": ins, "target": hex(tgt)})
    s["s6"] = got6
    rep.check("S6 helper 0x1758EC has 4 direct call:d sites (0x1752E4/0x175386/0x1753C4/0x1754D6)",
              all(x["insn"].startswith("call:d") and x["target"] == hex(T7_TAIL_HELPER) for x in got6)
              and [int(x["pc"], 16) for x in got6] == [pc for pc, _ in calls], s["s6"])

    # S7: boot writes 0x12 to 0x50000107; bit3 is clear
    seq7 = [(0x402A2, "ldi:32 #0x50000107, r0"), (0x402A8, "ldi:8 #0x12, r1"),
            (0x402AA, "stb r0, r1"), (0x402AC, "ldi:32 #0x50000207, r0"),
            (0x402B2, "ldi:8 #0x12, r1"), (0x402B4, "stb r0, r1")]
    got7 = [(pc, decode(data, pc)[0]) for pc, _ in seq7]
    s["s7"] = {"seq": [{"pc": hex(pc), "insn": g} for pc, g in got7],
               "boot_val_bit3": extract_bit3(SER50_STS7_BOOT_VAL)}
    rep.check("S7 boot init writes 0x12 to 0x50000107 (and 0x50000207); bit3=0",
              all(decode(data, pc)[0] == exp for pc, exp in seq7)
              and extract_bit3(SER50_STS7_BOOT_VAL) == 0, s["s7"])


def dynamic_checks(rep):
    if not os.path.exists(QEMU) or not os.path.exists(FWB):
        print("SKIP/ENV-MISSING qemu or firmware not found", flush=True)
        sys.exit(2)
    d = rep.dynamic

    def by_pc(regs, pc):
        return [r for r in regs if r["pc"] == pc]

    # D1: natural first wake: 0x17522A self set -> kernel store -> twai#1 -> 284 -> clr -> bit0 -> twai#2
    regs, stw = run_reglog([T7_SELF_SET, TWAI12, AFTER_TWAI], runtime=8.0)
    selfh, twai, aft = by_pc(regs, T7_SELF_SET), by_pc(regs, TWAI12), by_pc(regs, AFTER_TWAI)
    eff = effective_flag12_writes(stw)
    d["D1"] = {"self_set": len(selfh), "twai12": len(twai), "after_twai": len(aft),
               "self_regs": ({k: hex(v) for k, v in selfh[0]["regs"].items()}
                             if selfh else None),
               "twai_steps": [r["steps"] for r in twai],
               "after_steps": [r["steps"] for r in aft],
               "effective_writes": [{"pc": hex(r["pc"]), "old": hex(r["old"]),
                                     "new": hex(r["new"]), "steps": r["steps"]} for r in eff]}
    ok1 = (len(selfh) == 1 and len(twai) == 2 and len(aft) == 1
           and selfh[0]["regs"].get(4) == 0xC and selfh[0]["regs"].get(5) == 0x80000000
           and selfh[0]["regs"].get(12) == 0xFFFFFFD0
           and len(eff) == 3
           and eff[0]["pc"] == KSTORE_SET and eff[0]["old"] == 0 and eff[0]["new"] == 0x80000000
           and eff[1]["pc"] == KSTORE_CLR and eff[1]["old"] == 0x80000000 and eff[1]["new"] == 0
           and eff[2]["pc"] == KSTORE_SET and eff[2]["old"] == 0 and eff[2]["new"] == 0x1
           and 0 < eff[0]["steps"] - selfh[0]["steps"] < 256
           and selfh[0]["steps"] < eff[0]["steps"] < twai[0]["steps"] < aft[0]["steps"]
           < eff[1]["steps"] < eff[2]["steps"] < twai[1]["steps"]
           and all(r["size"] == 4 for r in eff))
    rep.check("D1 natural B 8s: 0x17522A self set_flg(12,0x80000000) -> 0x41A60 0->0x80000000 within 256 steps; 3 effective writes ordered",
              ok1, d["D1"])

    # D2: tail fallback reaches 0x1754D0 -> 0x1754D6 -> 0x1758EC
    regs, stw = run_reglog([T7_FALLBACK, T7_TAIL_CALL, T7_TAIL_HELPER], runtime=8.0)
    fb, call, helper = by_pc(regs, T7_FALLBACK), by_pc(regs, T7_TAIL_CALL), by_pc(regs, T7_TAIL_HELPER)
    d["D2"] = {"fallback": [r["steps"] for r in fb], "call": [r["steps"] for r in call],
               "helper": [r["steps"] for r in helper]}
    ok2 = (len(fb) == 1 and len(call) == 1 and len(helper) == 1
           and 0 < call[0]["steps"] - fb[0]["steps"] <= 8
           and 0 < helper[0]["steps"] - call[0]["steps"] <= 8)
    rep.check("D2 natural B 8s: 0x1754D0 -> 0x1754D6 call:d -> 0x1758EC ordered in one fallback entry",
              ok2, d["D2"])

    # D3: helper's set_flg(12,1) -> 0x41A60 0->1 -> second twai blocks
    regs, stw = run_reglog([T7_TAIL_HELPER, T7_TAIL_SET1, TWAI12], runtime=8.0)
    helper, set1, twai = by_pc(regs, T7_TAIL_HELPER), by_pc(regs, T7_TAIL_SET1), by_pc(regs, TWAI12)
    eff = effective_flag12_writes(stw)
    bit0_rows = [r for r in eff if r["pc"] == KSTORE_SET and r["new"] == 1]
    d["D3"] = {"helper": len(helper), "set1": len(set1), "twai12": len(twai),
               "set1_regs": ({k: hex(v) for k, v in set1[0]["regs"].items()}
                             if set1 else None),
               "bit0_rows": [{"old": hex(r["old"]), "new": hex(r["new"]),
                              "steps": r["steps"]} for r in bit0_rows],
               "twai_steps": [r["steps"] for r in twai]}
    ok3 = (len(helper) == 1 and len(set1) == 1 and len(twai) == 2
           and set1[0]["regs"].get(4) == 0xC and set1[0]["regs"].get(5) == 1
           and set1[0]["regs"].get(12) == 0xFFFFFFD0
           and len(bit0_rows) == 1 and bit0_rows[0]["old"] == 0 and bit0_rows[0]["new"] == 1
           and 0 < bit0_rows[0]["steps"] - set1[0]["steps"] < 256
           and bit0_rows[0]["steps"] < twai[1]["steps"]
           and helper[0]["steps"] < set1[0]["steps"] < twai[1]["steps"])
    rep.check("D3 natural B 8s: 0x175904 set_flg(12,0x1) -> 0x41A60 0->1 within 256 steps; occurs before blocked twai#2",
              ok3, d["D3"])

    # D4a..D4d: other flag12 bit31/bit0 writers are silent in natural B 8s; stw control proves full window
    zero_groups = [
        ("D4a", [0x1203A8, 0x175338, 0x1753A2]),
        ("D4b", [0x1753F8, 0x17544C, 0x1754C4]),
        ("D4c", [0x175870, 0x175962, 0x175998]),
        ("D4d", [0x175A12, 0x175A7C, TWAI12]),
    ]
    for key, pcs in zero_groups:
        regs, stw = run_reglog(pcs, runtime=8.0)
        hits = {hex(pc): len(by_pc(regs, pc)) for pc in pcs}
        eff = effective_flag12_writes(stw)
        ctrl_ok = (len(eff) == 3 and any(r["pc"] == KSTORE_SET and r["new"] == 1 for r in eff)
                   and (key != "D4d" or len(by_pc(regs, TWAI12)) == 2))
        silent_pcs = pcs[:2] if key == "D4d" else pcs
        silent_ok = all(len(by_pc(regs, pc)) == 0 for pc in silent_pcs)
        d[key] = {"hits": hits, "stw_control": len(eff) == 3,
                  "silent_pcs": [hex(pc) for pc in silent_pcs]}
        rep.check("%s natural B 8s: %s hits=0; stw control 0->1 observed%s" %
                  (key, "/".join("0x%X" % p for p in silent_pcs),
                   " and twai control=2" if key == "D4d" else ""),
                  ctrl_ok and silent_ok, d[key])

    # D5: counterfactual: existing default-off D300_SER50_STS107=0x08 sets bit3 -> nonzero edge, no fallback/bit0=1
    regs, stw = run_reglog([T7_POLL_CMP, T7_NONZERO_EDGE, T7_FALLBACK], runtime=8.0,
                           extra_env={"D300_SER50_STS107": "0x08"})
    cmp_hits, edge, fb2 = by_pc(regs, T7_POLL_CMP), by_pc(regs, T7_NONZERO_EDGE), by_pc(regs, T7_FALLBACK)
    eff2 = effective_flag12_writes(stw)
    d["D5"] = {"poll_cmp": len(cmp_hits),
               "poll_cmp_r4": None if not cmp_hits else hex(cmp_hits[0]["regs"].get(4, 0)),
               "nonzero_edge": len(edge), "fallback": len(fb2),
               "writes_new_eq_1": sum(1 for r in eff2 if r["pc"] == KSTORE_SET and r["new"] == 1),
               "writes_bit24": sum(1 for r in eff2 if r["pc"] == KSTORE_SET and (r["new"] & 0x1000000)),
               "effective_count": len(eff2)}
    ok5 = (len(cmp_hits) >= 1 and cmp_hits[0]["regs"].get(4) == 1
           and len(edge) >= 1 and len(fb2) == 0
           and d["D5"]["writes_new_eq_1"] == 0 and d["D5"]["writes_bit24"] >= 1)
    rep.check("D5 counterfactual STS107=0x08 only: 0x1758B8 r4=1 -> 0x17541E, no 0x1754D0/0->1 path, bit24 write instead",
              ok5, d["D5"])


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
        "round": 272,
        "known_issues": "§一.1 P1 (Task 7 flag12 producer attribution and 0x17536A/0x175876 bypass closure)",
        "p1_status": "OPEN",
        "scope": "read-only ROM decode + reglog/stw sampling; no C/H change; no RAM/flag/IRQ/frame injection; "
                 "counterfactual only switches existing default-off D300_SER50_STS107=0x08",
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
