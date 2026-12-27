#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r66_task1_flag9_gates.py — Round 66:
闭环 R65 遗留「A 侧 flag4 外设事件源自然建模 + Task1 启动链剩余门控」中的
**Task1 启动链剩余门控序列**，精确定位 R65 反事实「单一事件不足以驱动整链」的
确切第二道阻塞点及其上游写者。

静态（A3000111.bin，基址 0x80000）：
  - Task1 启动链三道 wai_flg 门（mode=2 = OR 等待，r5=flgid/r6=waiptn/r7=mode/r4=返回值）：
      G1 `0x081622 int #0x40` = wai_flg(4, 0x2000, 2)，返回点 `0x081624 st r4,r13`（R65 已定位）
      G2 `0x081654 int #0x40` = wai_flg(9, 0x1000, 2)，返回点 `0x081656 st r4,r13`
      G3 `0x081680 int #0x40` = wai_flg(9, 0x0100, 2)，返回点 `0x081682 st r4,r13`
    门间：`0x081626..0x08164E`（bit2/bit8 分支 + 3 次 helper call）、
      `0x081658..0x081672`（0x9F250 call + bandl #0xD,r10 + 2 次 0x8C818 call），
      门后：`0x081684 clr_flg(9,~0x100)` / `0x081692 set_flg(1,0x200)` /
      `0x08169E call 0x82E2A` → `r8=r0` → `0x0816DA btstl #0x2,r8` /
      `0x0816DE btstl #0x8,r8` 两道跳过条件 → `0x0816E2 call:d 0x09DC94`（bit3 置位入口，R65）。
  - G2 上游 `set_flg(9,0x1000)` 全镜像恰 2 处：`0x0825F8`（`[0x3F0EA]|=0x01` 后 `btsth #0x2` 判 bit5）
    与 `0x082618`（`[0x3F0EA]|=0x02` 后 `btsth #0x1` 判 bit4）；G3 上游 `set_flg(9,0x100)` 10 处；
    G1 上游 `set_flg(4,0x2000)` 7 处（R65 口径复核）。

动态（WSL Debian 真实双机 QEMU，无侵入 `reglog-on-pc`）：
  - natural：G1 `0x081622` 命中 1、`0x081624` 0（R65 复核）；G2 `0x081654`、G3 `0x081680`、
    `0x0816E2` 全 0 命中；G2 上游 `0x0825F8`/`0x082618` 全 0 命中，双机 cmd02 窗口正常（win=2）。
  - 分级诊断反事实（QEMU `setflg-on-pc=0x081622 / setflg-id=4 / setflg-bits=0x2000`，
    真实 `sys_set_flg`、不覆写 SDRAM）：`FR: 投事件 set_flg(4,0x2000)` 命中，
    `0x081624`/`0x081626`/`0x081636` 解除 G1 并推进，但精确停在 G2 ——
    `0x081654` 命中 1 次且 `r5=9, r6=0x1000, r7=2, r12=0xFFFFFFD2`，
    `0x081656` 0 命中、`0x081680`/`0x0816E2` 0 命中、A 未发 Clock 0（`spi_xfers=0`）。
    结论：R65「单一事件不足」的确切原因是第二道门 `0x081654 wai_flg(9,0x1000)`，
    且 G2 上游 `set_flg(9,0x1000)`（0x0825F8/0x082618）natural 无写入，与 Task8/外设事件源缺口同源。
  - 方法学边界（如实记录，不作自然证明）：`evtat-on-pc=0x080588`（vec 0x2B timer ISR）有序
    投递 3 道门事件时，`fr_eit` 在中断上下文嵌套破坏 Task1 派发（`0x081622`/`0x081624` 0 命中），
    故不伪造上游触发，仅以单事件 G1→G2 分级诊断闭环。

退出码：0 全部 PASS；1 有 FAIL。无 QEMU 时动态用例记 INFO SKIP，仅跑静态。
"""
import collections
import json
import os
import re
import struct
import sys
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
for p in (HERE, os.path.join(REPO, "emu")):
    if p not in sys.path:
        sys.path.insert(0, p)

from d300_ab_bridge import SpiDuplexBridge  # noqa: E402
from fr_dis import disasm_addr  # noqa: E402

QEMU = os.environ.get("QEMU", str(Path.home() / "qemu/build-fr/qemu-system-fr"))
FWA = os.path.join(REPO, "data", "A3000111.bin")
FWB = os.path.join(REPO, "data", "B3000111.bin")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r66_task1_flag9_gates"
JSON_OUT = ART / "r66_task1_flag9_gates.json"

A_BASE = 0x80000
RUNTIME_B = 9.5
C01 = ["01", "03", "31", "31", "31", "68", "00", "00"]
CF_GL = ["-global", "fr-cpu.setflg-on-pc=0x081622",
         "-global", "fr-cpu.setflg-id=4",
         "-global", "fr-cpu.setflg-bits=0x2000"]
EV_GL = ["-global", "fr-cpu.evtat-on-pc=0x080588",
         "-global", "fr-cpu.evtat-set=1000:4:2000,2000:9:1000,3000:9:100"]

# int #0x40 站点（= R65 ldi 站点 + 10B）
SETFLG_4_2000_SITES = [
    "0x0A6AFC", "0x0A6BBE", "0x0A6CAA", "0x0A6CDC",
    "0x0A7400", "0x0A8EB8", "0x0A9170",
]
SETFLG_9_1000_SITES = ["0x0825F8", "0x082618"]
SETFLG_9_100_SITES = [
    "0x0826C8", "0x082774", "0x082A66", "0x082AE2",
    "0x082E50", "0x082F12", "0x082F26", "0x08384A",
    "0x083A60", "0x08701A",
]

# 全链关键指令字（大端；ldi:20/ldi:32 为 32 位，其余 16 位）
WORDS = {
    # 前段（R65 复核）
    0x081604: 0x8828,      0x081608: 0x8888,      0x08160C: 0x9B9CDB48,
    0x081610: 0x9F1C,      0x081612: 0xC014,      0x081614: 0x8B94,
    # G1 wai_flg(4, 0x2000, mode=2)
    0x081616: 0xC045,      0x081618: 0x9B062000,  0x08161C: 0xC027,
    0x08161E: 0xCD2C,      0x081620: 0x978C,      0x081622: 0x1F40,
    0x081624: 0x144D,
    # G1→G2 门间
    0x081626: 0x8828,      0x081628: 0xE31B,      0x08162A: 0x8888,
    0x08162C: 0xE319,      0x08162E: 0x9B9CFB98,  0x081632: 0x9F1C,
    0x081634: 0xC014,      0x081636: 0x9B9CDB9A,  0x08163A: 0x9F1C,
    0x08163C: 0xC014,      0x08163E: 0x9BAC0E8E,  0x081642: 0x9F1C,
    0x081644: 0xC014,      0x081646: 0x8B94,
    # G2 wai_flg(9, 0x1000, mode=2)
    0x081648: 0xC095,      0x08164A: 0x9B061000,  0x08164E: 0xC027,
    0x081650: 0xCD2C,      0x081652: 0x978C,      0x081654: 0x1F40,
    0x081656: 0x144D,
    # G2→G3 门间
    0x081658: 0x9B9CF250,  0x08165C: 0x9F1C,      0x08165E: 0xC014,
    0x081660: 0x80DA,      0x081662: 0x9B8CC818,  0x081666: 0x9F1C,
    0x081668: 0xC004,      0x08166A: 0x9B8CC818,  0x08166E: 0x9F1C,
    0x081670: 0xC014,      0x081672: 0x8B94,
    # G3 wai_flg(9, 0x0100, mode=2)
    0x081674: 0xC095,      0x081676: 0x9B060100,  0x08167A: 0xC027,
    0x08167C: 0xCD2C,      0x08167E: 0x978C,      0x081680: 0x1F40,
    0x081682: 0x144D,
    # 门后链
    0x081684: 0xC094,      0x081686: 0x9F85FFFFFEFF, 0x08168C: 0xCD1C,
    0x08168E: 0x978C,      0x081690: 0x1F40,      0x081692: 0xC014,
    0x081694: 0x9B050200,  0x081698: 0xCD0C,      0x08169A: 0x978C,
    0x08169C: 0x1F40,      0x08169E: 0x9B8C2E2A,  0x0816A2: 0x971C,
    0x0816A4: 0x8B80,
    # 两道跳过条件 → bit3 置位入口（R65）
    0x0816DA: 0x8828,      0x0816DC: 0xE313,      0x0816DE: 0x8888,
    0x0816E0: 0xE311,      0x0816E2: 0x9B9CDC94,  0x0816E6: 0x9F1C,
    0x0816E8: 0xC014,
    # G2 上游 set_flg(9,0x1000) 两处
    0x0825DC: 0x9B34F0EA,  0x0825E0: 0x9114,      0x0825EA: 0x8924,
    0x0825EC: 0xE206,      0x0825EE: 0xC094,      0x0825F0: 0x9B051000,
    0x0825F4: 0xCD0C,      0x0825F6: 0x978C,      0x0825F8: 0x1F40,
    0x0825FC: 0x9B34F0EA,  0x082600: 0x9124,      0x08260A: 0x8914,
    0x08260C: 0xE206,      0x08260E: 0xC094,      0x082610: 0x9B051000,
    0x082614: 0xCD0C,      0x082616: 0x978C,      0x082618: 0x1F40,
}


class Reporter:
    def __init__(self):
        self.checks = []
        self.infos = []
        self.static = {}
        self.dynamic = {}

    def check(self, name, ok, detail=""):
        self.checks.append((name, bool(ok), str(detail)))

    def info(self, topic, msg):
        self.infos.append((topic, str(msg)))

    @property
    def n_pass(self):
        return sum(1 for _, ok, _ in self.checks if ok)

    @property
    def n_fail(self):
        return sum(1 for _, ok, _ in self.checks if not ok)


rep = Reporter()


def u16(d, addr):
    return struct.unpack_from(">H", d, addr - A_BASE)[0]


def u32(d, addr):
    return struct.unpack_from(">I", d, addr - A_BASE)[0]


def insn_val(d, a):
    w = u16(d, a)
    if (w & 0xFF00) == 0x9B00:  # ldi:20 (4B)
        return u32(d, a)
    if (w & 0xFFF0) == 0x9F80:  # ldi:32 (6B: 0x9F8x + 4B imm)
        return (w << 32) | u32(d, a + 2)
    return w


def scan_syscalls(d):
    """全镜像解析 int #0x40 系统调用站点，返回 (svc, regs, pc) 列表。"""
    lines = disasm_addr(d, A_BASE, A_BASE + len(d) - 8, A_BASE)
    parsed = []
    for l in lines:
        m = re.match(r"^([0-9a-fA-F]{6,8})\s+([0-9a-fA-F]{4,8})\s+(\S+)(?:\s+(.*))?$",
                     l.strip())
        if m:
            parsed.append((int(m.group(1), 16), m.group(3), (m.group(4) or "").strip()))
    out = []
    for i, (pc, op, arg) in enumerate(parsed):
        if op == "int" and arg == "#0x40":
            ctx = parsed[max(0, i - 12):i + 1]
            regs = {}
            for _a, _o, g in reversed(ctx):
                for rn in (4, 5, 6, 7, 12):
                    if rn not in regs:
                        mm = re.search(r"#0x([0-9a-fA-F]+),\s*r%d" % rn, g)
                        if mm:
                            regs[rn] = int(mm.group(1), 16)
            out.append((regs.get(12), regs, pc))
    return out


def static_checks():
    d = open(FWA, "rb").read()
    bad = [(hex(a), hex(insn_val(d, a)), hex(w))
           for a, w in WORDS.items() if insn_val(d, a) != w]
    rep.check("静态:Task1 启动链全部门控 %d 条关键指令字逐条一致" % len(WORDS),
              not bad, bad[:10])
    rep.static["words"] = {hex(a): hex(w) for a, w in WORDS.items()}

    gates = [
        ("0x081622", 4, "0x2000", "0x081624"),
        ("0x081654", 9, "0x1000", "0x081656"),
        ("0x081680", 9, "0x0100", "0x081682"),
    ]
    for pc, flgid, waiptn, ret in gates:
        p = int(pc, 16)
        rp = int(ret, 16)
        ok = (WORDS[p] == 0x1F40 and WORDS[p - 2] == 0x978C
              and WORDS[p - 4] == 0xCD2C and WORDS[p - 6] == 0xC027
              and WORDS[p - 10] == (0x9B060000 | int(waiptn, 16))
              and WORDS[p - 12] == (0xC000 | (flgid << 4) | 5)
              and WORDS[rp] == 0x144D)
        rep.check("静态:%s = wai_flg(%d,%s,mode=2)，返回点 %s" % (pc, flgid, waiptn, ret),
                  ok, {"flgid": flgid, "waiptn": waiptn, "mode": 2, "svc": "0xD2"})
    rep.static["gates"] = [{"pc": p, "flgid": f, "waiptn": w, "mode": 2, "ret": r}
                           for p, f, w, r in gates]

    # 门后两道跳过条件 + bit3 置位入口
    # bne *N 目标 = pc + 2 + N（N 为字节位移）
    bne_g2 = 0x0816DC + 2 + 0x13 * 2
    bne_g3 = 0x0816E0 + 2 + 0x11 * 2
    rep.check("静态:0x0816DA/0x0816DE btstl #0x2/#0x8,r8 命中则跳过 0x0816E2（bit3 入口）",
              WORDS[0x0816DA] == 0x8828 and WORDS[0x0816DE] == 0x8888
              and bne_g2 > 0x0816E2 and bne_g3 > 0x0816E2
              and WORDS[0x0816E2] == 0x9B9CDC94 and WORDS[0x0816E6] == 0x9F1C,
              {"bne2_target": hex(bne_g2), "bne3_target": hex(bne_g3)})
    rep.check("静态:0x08169E call 0x82E2A → 0x0816A4 mov r8,r0 为 r8 来源",
              WORDS[0x08169E] == 0x9B8C2E2A and WORDS[0x0816A2] == 0x971C
              and WORDS[0x0816A4] == 0x8B80)
    rep.check("静态:0x081684 clr_flg(9,~0x100) + 0x081692 set_flg(1,0x200)",
              WORDS[0x081684] == 0xC094 and WORDS[0x081686] == 0x9F85FFFFFEFF
              and WORDS[0x08168C] == 0xCD1C and WORDS[0x081692] == 0xC014
              and WORDS[0x081694] == 0x9B050200 and WORDS[0x081698] == 0xCD0C)

    # set_flg 全镜像站点普查
    sc = scan_syscalls(d)
    set4_2000 = sorted("0x%06X" % pc for svc, r, pc in sc
                       if svc == 0xD0 and r.get(4) == 4 and r.get(5) == 0x2000)
    set9_1000 = sorted("0x%06X" % pc for svc, r, pc in sc
                       if svc == 0xD0 and r.get(4) == 9 and r.get(5) == 0x1000)
    set9_100 = sorted("0x%06X" % pc for svc, r, pc in sc
                      if svc == 0xD0 and r.get(4) == 9 and r.get(5) == 0x100)
    wai9 = [(("0x%06X" % pc), r.get(6), r.get(7)) for svc, r, pc in sc
            if svc == 0xD2 and r.get(5) == 9]
    rep.check("静态:G1 上游 set_flg(4,0x2000) 全镜像恰 7 处（R65 口径复核）",
              set4_2000 == sorted(SETFLG_4_2000_SITES),
              {"found": set4_2000, "expect": sorted(SETFLG_4_2000_SITES)})
    rep.check("静态:G2 上游 set_flg(9,0x1000) 全镜像恰 2 处 0x0825F8/0x082618",
              set9_1000 == SETFLG_9_1000_SITES,
              {"found": set9_1000, "expect": SETFLG_9_1000_SITES})
    rep.check("静态:G3 上游 set_flg(9,0x0100) 全镜像恰 10 处",
              set9_100 == SETFLG_9_100_SITES,
              {"found": set9_100, "expect": SETFLG_9_100_SITES})
    rep.check("静态:wai_flg(9,...) 恰 24 处且含 G2(0x1000,mode2)/G3(0x100,mode2)",
              len(wai9) == 24
              and ("0x081654", 0x1000, 2) in wai9
              and ("0x081680", 0x100, 2) in wai9,
              {"count": len(wai9), "gates": [x for x in wai9
                                             if x[0] in ("0x081654", "0x081680")]})
    rep.check("静态:0x0825DC/0x0825FC 门控 [0x3F0EA] bit5/bit4 → set_flg(9,0x1000)",
              WORDS[0x0825E0] == 0x9114 and WORDS[0x0825EA] == 0x8924
              and WORDS[0x082600] == 0x9124 and WORDS[0x08260A] == 0x8914)
    rep.static["setflg_4_2000"] = set4_2000
    rep.static["setflg_9_1000"] = set9_1000
    rep.static["setflg_9_100"] = set9_100
    rep.static["wai_flg_9_count"] = len(wai9)


def run_reg(pc, label, a_globals=None):
    b = SpiDuplexBridge(QEMU, FWA, FWB, runtime_b=RUNTIME_B,
                        reg_pc=pc, a_globals=a_globals)
    r = b.run(label=label)
    txt = open(r["a_log"], errors="replace").read()
    lines = [l.strip() for l in txt.splitlines() if "FR: REG" in l]
    regs = []
    for l in lines:
        vals = dict(re.findall(r"\br(\d+)=0x([0-9a-f]+)", l))
        regs.append({int(k): int(v, 16) for k, v in vals.items()})
    injected = [l.strip() for l in txt.splitlines()
                if "FR: 投事件 set_flg(4, 0x00002000)" in l]
    evtat = [l.strip() for l in txt.splitlines() if "FR-EVTAT" in l]
    c01 = ["%02X" % v for p, v in r["a_rx_stream"] if p == "c01"]
    return {"n": len(lines), "regs": regs, "lines": lines,
            "injected": injected, "evtat": evtat,
            "win": r["cmd02_windows"], "b_count": r["b_count"],
            "xfers": len(r["spi_xfers"]), "c01": c01}


def dynamic_checks():
    if not os.path.exists(QEMU):
        rep.info("skip", f"未找到 QEMU {QEMU}，动态用例跳过")
        return

    # natural：G1 阻塞，G2/G3/bit3 入口与 G2 上游写者全 0
    nat = {}
    for pc in ["0x081622", "0x081624", "0x081654", "0x081656",
               "0x081680", "0x0816E2", "0x0825F8", "0x082618"]:
        for t in range(2):
            cand = run_reg(pc, f"r66_nat_{pc[2:]}_t{t}")
            if cand["win"] and cand["c01"] == C01:
                nat[pc] = cand
                break
        else:
            nat[pc] = cand
    rep.check("动态:natural G1 0x081622 命中 1、返回点 0x081624 命中 0（R65 复核）",
              nat["0x081622"]["n"] == 1 and nat["0x081624"]["n"] == 0,
              {"0x081622": nat["0x081622"]["n"], "0x081624": nat["0x081624"]["n"]})
    rep.check("动态:natural G2/G3/bit3 入口 0x081654/0x081680/0x0816E2 全 0 命中",
              all(nat[p]["n"] == 0 for p in
                  ["0x081654", "0x081680", "0x0816E2"]),
              {p: nat[p]["n"] for p in ["0x081654", "0x081680", "0x0816E2"]})
    rep.check("动态:natural G2 上游 set_flg(9,0x1000) 0x0825F8/0x082618 全 0 命中",
              nat["0x0825F8"]["n"] == 0 and nat["0x082618"]["n"] == 0,
              {"0x0825F8": nat["0x0825F8"]["n"], "0x082618": nat["0x082618"]["n"]})
    rep.dynamic["natural"] = {p: nat[p]["n"] for p in nat}

    # 分级诊断反事实：仅投 G1 的 flag4 0x2000 → 精确停在 G2
    cf = {}
    for pc in ["0x081624", "0x081626", "0x081636", "0x081654",
               "0x081656", "0x081680", "0x0816E2"]:
        for t in range(2):
            cand = run_reg(pc, f"r66_cf_{pc[2:]}_t{t}", CF_GL)
            if cand["injected"] and cand["c01"] == C01:
                cf[pc] = cand
                break
        else:
            cf[pc] = cand
    rep.check("动态:反事实日志出现 FR: 投事件 set_flg(4, 0x00002000)",
              all(bool(cf[p]["injected"]) for p in cf),
              {p: len(cf[p]["injected"]) for p in cf})
    rep.check("动态:反事实 G1 解除并推进 0x081624/0x081626/0x081636 均 >=1 命中",
              all(cf[p]["n"] >= 1 for p in
                  ["0x081624", "0x081626", "0x081636"]),
              {p: cf[p]["n"] for p in ["0x081624", "0x081626", "0x081636"]})
    rep.check("动态:精确第二道阻塞点 G2 0x081654 命中 1 次、返回点 0x081656 命中 0 次",
              cf["0x081654"]["n"] == 1 and cf["0x081656"]["n"] == 0,
              {"0x081654": cf["0x081654"]["n"], "0x081656": cf["0x081656"]["n"]})
    r654 = cf["0x081654"]["regs"][0] if cf["0x081654"]["regs"] else {}
    rep.check("动态:0x081654 r5=9,r6=0x1000,r7=2,r12=0xFFFFFFD2（wai_flg(9,0x1000,mode=2)）",
              r654.get(5) == 9 and r654.get(6) == 0x1000
              and r654.get(7) == 2 and r654.get(12) == 0xFFFFFFD2,
              {k: hex(v) for k, v in r654.items() if k in (4, 5, 6, 7, 12)})
    rep.check("动态:反事实 G3/bit3 入口仍 0 命中且 A 未发 Clock 0（单一事件只解 G1）",
              cf["0x081680"]["n"] == 0 and cf["0x0816E2"]["n"] == 0
              and cf["0x081654"]["xfers"] == 0,
              {"0x081680": cf["0x081680"]["n"], "0x0816E2": cf["0x0816E2"]["n"],
               "xfers": cf["0x081654"]["xfers"]})
    rep.dynamic["counterfactual_g1_only"] = {p: cf[p]["n"] for p in cf}
    rep.dynamic["counterfactual_g2_regs"] = {
        k: hex(v) for k, v in r654.items() if k in (5, 6, 7, 12)}

    # 方法学边界：evtat 在 ISR 上下文有序投递 3 事件会破坏 Task1 派发
    bd = run_reg("0x081624", "r66_boundary_evtat", EV_GL)
    rep.check("动态:边界 evtat-on-pc=0x080588 投递 3 条有序事件但 Task1 未推进（0x081624 0 命中）",
              len(bd["evtat"]) >= 4 and bd["n"] == 0,
              {"evtat_lines": len(bd["evtat"]), "0x081624": bd["n"]})
    rep.dynamic["boundary_evtat"] = {"evtat_lines": len(bd["evtat"]),
                                     "0x081624": bd["n"]}
    rep.info("closure",
             "静态闭环 Task1 启动链三道 wai_flg 门 "
             "G1 0x081622(4,0x2000)→G2 0x081654(9,0x1000)→G3 0x081680(9,0x100) "
             "及门后 clr_flg(9,~0x100)/set_flg(1,0x200)/两道 r8 跳过条件→0x0816E2 置位 bit3；"
             "真实双机 natural 停在 G1、G2/G3 与 G2 上游 set_flg(9,0x1000)(0x0825F8/0x082618) 全 0；"
             "分级诊断仅投 flag4 0x2000 精确解除 G1 后阻塞在 G2 0x081654(9,0x1000)，"
             "坐实 R65「单一事件不足」的确切原因是第二道门；上游 flag9 0x1000/0x100 自然缺口"
             "与 A Task8/外设事件源同源。evtat ISR 上下文注入破坏派发如实记为边界，不伪造上游触发。")


def main():
    static_checks()
    dynamic_checks()
    ART.mkdir(parents=True, exist_ok=True)
    out = {
        "round": 66,
        "pass": rep.n_pass,
        "fail": rep.n_fail,
        "checks": [[n, ok, d] for n, ok, d in rep.checks],
        "infos": rep.infos,
        "static": rep.static,
        "dynamic": rep.dynamic,
    }
    JSON_OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n",
                        encoding="utf-8")
    for n, ok, d in rep.checks:
        print(f"{'PASS' if ok else 'FAIL'} {n}" + (f"  [{d}]" if not ok else ""))
    for t, m in rep.infos:
        print(f"INFO [{t}] {m}")
    print(f"R66 SUMMARY: {rep.n_pass} PASS / {rep.n_fail} FAIL")
    return 0 if rep.n_fail == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
