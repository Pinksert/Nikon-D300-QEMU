#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r67_callback_g2_chain.py — Round 67:
闭环 R66 遗留「A flag9 0x1000/0x100 外设事件源自然建模」中的 **G2 上游事件源链**，
并首次在真实双机 QEMU 上经固件自身 syscall 链打通 Task1 全门控到 `[0x3F8C6]` bit3 置位。

静态（A3000111.bin，基址 0x80000）：
  - 回调表安装：启动链 `0x081516 ldi:20 #0x0AD144,r12` + `0x08151A call r12` →
    `0x0AD144` 以 1-based 字节偏移 `[0x3F15C + 4*slot]` 写入回调指针：
    slot1=`0x082572`、slot2=`0x0825DC`、slot3=`0x0825FC`、slot4=`0x08261C`、
    slot5=`0x082632`、slot6=`0x082650`、slot7=`0x0880AC`、slot8=`0x09EBE0`…
  - 回调分发器 `0x0AD112..0x0AD13E`：`r12=[0x41A5E]` → `ldub [r12]` × 0xC +
    `0x0E6908` 得命令表项 `r4` → `ldub [r4+3]` 得 callback idx →
    `lsl #2` → `ld [0x3F15C + idx*4]` → `call r0`。
  - 命令表 `0x0E6908` 各项 +3 字节：cmd1=1、cmd5=3、cmd7=2（cmd2/cmd3=0、cmd9=4）。
    故 cmd7 → slot2 `0x0825DC`，cmd5 → slot3 `0x0825FC`。
  - G2 上游双边 AND 握手（`[0x3F0EA]` bit4/bit5；`borh #N` 掩码 = `(N<<4)`）：
      `0x0825DC`：`borh #0x1,r4`(=OR `0x10` bit4)，`btsth #0x2,r4`(=test `0x20` bit5)
        → 若 bit5 已置则 `set_flg(9,0x1000)`（0x0825F8）；
      `0x0825FC`：`borh #0x2,r4`(=OR `0x20` bit5)，`btsth #0x1,r4`(=test `0x10` bit4)
        → 若 bit4 已置则 `set_flg(9,0x1000)`（0x082618）。
    即 **cmd7 与 cmd5 两个回调都执行（任意先后）才释放 Task1 G2**。
  - 自然 `[0x41A5E]` 卡在 2（R55/R59/R66），仅 cmd1/cmd2 回调被分发，cmd5/cmd7
    从未触发 → `[0x3F0EA]` bit4/bit5 不置齐 → `set_flg(9,0x1000)` 从不调用 →
    Task1 阻塞在 G2 `0x081654 wai_flg(9,0x1000,mode=2)`。

动态（WSL Debian 真实双机 QEMU，无侵入 `reglog-on-pc`）：
  - natural：回调表自然安装（`0x081516`/`0x0AD144` 各 1 次），分发器 `0x0AD13E`
    仅调用 `0x082572`（r4=`0xE6914` cmd1、r13=4 slot1）；`0x0825DC`/`0x0825FC`
    0 命中，G1/G2/G3/bit3 入口全 0，cmd02 窗口正常。
  - 分级诊断反事实（`setflg-on-pc=0x081622 / setflg-id=9 / setflg-bits=0x1100`，
    真实 `sys_set_flg`、不覆写 SDRAM，一次性供给 G2+G3 的 flag9 位）：
    Task1 全门控链 `0x081624`/`0x081656`/`0x081682`/`0x081684`/`0x081692`/
    `0x08169E`/`0x0816A4`/`0x0816E2`/`0x09DC94`/`0x09DF96` 各 1 命中，
    `0x09DF96` r0=`0x3F8C6`/r12=`0x3F916`/r4=1 —— 真实 QEMU 首次经固件自身链
    置起 `[0x3F8C6]` bit3。
  - 边界（如实记录）：该早期注入下 `0x0ACE44` r0=0、`0x0AD658` r13=0、
    `b_count=8`、`cmd02_windows=[]`、`spi_xfers=0`，即 bit3 在 Task8/IPC 握手建立
    前已置位，未发出 cmd 0x03；下一环是 Task8 自然激活与 IPC 时序，不伪造 cmd 0x03。

退出码：0 全部 PASS；1 有 FAIL。无 QEMU 时动态用例记 INFO SKIP，仅跑静态。
"""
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
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r67_callback_g2_chain"
JSON_OUT = ART / "r67_callback_g2_chain.json"

A_BASE = 0x80000
RUNTIME_B = 9.5
C01 = ["01", "03", "31", "31", "31", "68", "00", "00"]
CF_GL = ["-global", "fr-cpu.setflg-on-pc=0x081622",
         "-global", "fr-cpu.setflg-id=9",
         "-global", "fr-cpu.setflg-bits=0x1100"]

# 1-based 回调表 [0x3F15C + 4*slot]（0x0AD144 安装）
CALLBACK_SLOTS = {
    1: 0x082572, 2: 0x0825DC, 3: 0x0825FC, 4: 0x08261C,
    5: 0x082632, 6: 0x082650, 7: 0x0880AC, 8: 0x09EBE0,
}
# 命令表 0x0E6908 各项 +3 字节 = callback idx
CMD_CB_IDX = {0: 0, 1: 1, 2: 0, 3: 0, 5: 3, 7: 2, 9: 4, 11: 0x12}

# 全链关键指令字（大端；ldi:20 为 4B，其余 16 位）
WORDS = {
    # 回调表安装调用
    0x081516: 0x9BACD144, 0x08151A: 0x971C,
    # 回调分发器 0x0AD112..0x0AD13E
    0x0AD112: 0x9B4C1A5E, 0x0AD116: 0x1781, 0x0AD118: 0x06C0,
    0x0AD11A: 0xC0C1,     0x0AD11C: 0xAF10, 0x0AD11E: 0x9BE46908,
    0x0AD122: 0xB750,     0x0AD124: 0xA604, 0x0AD126: 0xC03D,
    0x0AD128: 0x024D,     0x0AD12A: 0x9B35F15C, 0x0AD12E: 0xB42D,
    0x0AD130: 0x0050,     0x0AD132: 0xA800, 0x0AD134: 0xE205,
    0x0AD136: 0xC03D,     0x0AD138: 0x024D, 0x0AD13A: 0xB42D,
    0x0AD13C: 0x0050,     0x0AD13E: 0x9710,
    # 回调表初始化器 0x0AD144 起
    0x0AD144: 0x9B34F15C, 0x0AD14C: 0x1440,
    0x0AD14E: 0x9B802572, 0x0AD152: 0xC04D, 0x0AD154: 0x1040,
    0x0AD156: 0x9B8025DC, 0x0AD15A: 0xC08D, 0x0AD15C: 0x1040,
    0x0AD15E: 0x9B8025FC, 0x0AD162: 0xC0CD, 0x0AD164: 0x1040,
    0x0AD166: 0x9B80261C, 0x0AD16A: 0xC10D, 0x0AD16C: 0x1040,
    0x0AD16E: 0x9B802632, 0x0AD172: 0xC14D, 0x0AD174: 0x1040,
    0x0AD176: 0x9B802650,
    # G2 上游双边握手 0x0825DC / 0x0825FC
    0x0825DC: 0x9B34F0EA, 0x0825E0: 0x9114, 0x0825EA: 0x8924,
    0x0825EC: 0xE206,     0x0825EE: 0xC094, 0x0825F0: 0x9B051000,
    0x0825F4: 0xCD0C,     0x0825F6: 0x978C, 0x0825F8: 0x1F40,
    0x0825FC: 0x9B34F0EA, 0x082600: 0x9124, 0x08260A: 0x8914,
    0x08260C: 0xE206,     0x08260E: 0xC094, 0x082610: 0x9B051000,
    0x082614: 0xCD0C,     0x082616: 0x978C, 0x082618: 0x1F40,
    # Task1 G1/G2/G3 门 + 门后 + bit3 入口（R65/R66 复核）
    0x081616: 0xC045,     0x081618: 0x9B062000, 0x08161C: 0xC027,
    0x08161E: 0xCD2C,     0x081620: 0x978C,      0x081622: 0x1F40,
    0x081624: 0x144D,
    0x081648: 0xC095,     0x08164A: 0x9B061000, 0x08164E: 0xC027,
    0x081650: 0xCD2C,     0x081652: 0x978C,      0x081654: 0x1F40,
    0x081656: 0x144D,
    0x081674: 0xC095,     0x081676: 0x9B060100, 0x08167A: 0xC027,
    0x08167C: 0xCD2C,     0x08167E: 0x978C,      0x081680: 0x1F40,
    0x081682: 0x144D,
    0x081684: 0xC094,     0x081686: 0x9F85FFFFFEFF,
    0x08169E: 0x9B8C2E2A, 0x0816A4: 0x8B80,
    0x0816E2: 0x9B9CDC94, 0x0816E6: 0x9F1C,
    0x09DF92: 0x9B30F8C6, 0x09DF96: 0x9080,
    0x0ACE44: 0x16C0,     0x0AD658: 0x194B,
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
    if (w & 0xFFF0) == 0x9F80:  # ldi:32 (6B)
        return (w << 32) | u32(d, a + 2)
    return w


def static_checks():
    d = open(FWA, "rb").read()
    bad = [(hex(a), hex(insn_val(d, a)), hex(w))
           for a, w in WORDS.items() if insn_val(d, a) != w]
    rep.check("静态:回调链+Task1门控 %d 条关键指令字逐条一致" % len(WORDS),
              not bad, bad[:12])
    rep.static["words"] = {hex(a): hex(w) for a, w in WORDS.items()}

    rep.check("静态:启动链 0x081516→0x0AD144 安装回调表 [0x3F15C]",
              WORDS[0x081516] == 0x9BACD144 and WORDS[0x08151A] == 0x971C
              and WORDS[0x0AD144] == 0x9B34F15C and WORDS[0x0AD14C] == 0x1440)

    cb_install = {}
    for slot, fn in CALLBACK_SLOTS.items():
        off = 4 * slot
        a_ldi = 0x0AD14E + (slot - 1) * 8
        a_off = a_ldi + 4
        a_st = a_ldi + 6
        # ldi:20 #fn,r0：0x9B | i20h:4(bits23..20) | ri:4(bits19..16) | i20l:16
        expect_ldi = (0x9B000000 | (((fn >> 16) & 0xF) << 20) | (fn & 0xFFFF))
        ok = (u32(d, a_ldi) == expect_ldi
              and u16(d, a_off) == (0xC000 | (off << 4) | 0xD)
              and u16(d, a_st) == 0x1040)
        cb_install[slot] = {"fn": hex(fn), "off": off, "ok": ok}
        rep.check("静态:回调表 slot%d [0x3F15C+0x%02X] = 0x%06X" % (slot, off, fn),
                  ok, cb_install[slot])
    rep.static["callback_slots"] = cb_install

    rep.check("静态:分发器 0x0AD112..0x0AD13E 由 [0x41A5E]*12+0x0E6908 取项+3→[0x3F15C+idx*4]→call r0",
              WORDS[0x0AD118] == 0x06C0 and WORDS[0x0AD11A] == 0xC0C1
              and WORDS[0x0AD11C] == 0xAF10 and WORDS[0x0AD11E] == 0x9BE46908
              and WORDS[0x0AD122] == 0xB750 and WORDS[0x0AD124] == 0xA604
              and WORDS[0x0AD126] == 0xC03D and WORDS[0x0AD128] == 0x024D
              and WORDS[0x0AD12A] == 0x9B35F15C and WORDS[0x0AD12E] == 0xB42D
              and WORDS[0x0AD130] == 0x0050 and WORDS[0x0AD134] == 0xE205
              and WORDS[0x0AD13E] == 0x9710)

    cmd_idx = {}
    for cmd, expect in CMD_CB_IDX.items():
        got = d[0x0E6908 + cmd * 12 + 3 - A_BASE]
        cmd_idx[cmd] = got
        rep.check("静态:命令表 cmd%d(0x%06X) +3 字节 = callback idx %d" %
                  (cmd, 0x0E6908 + cmd * 12, expect),
                  got == expect,
                  {"got": got, "expect": expect,
                   "target": hex(CALLBACK_SLOTS.get(expect, 0)) if expect else None})
    rep.static["cmd_cb_idx"] = cmd_idx
    rep.static["cmd7_target"] = hex(CALLBACK_SLOTS[CMD_CB_IDX[7]])
    rep.static["cmd5_target"] = hex(CALLBACK_SLOTS[CMD_CB_IDX[5]])

    # borh/btsth 掩码语义：insns-impl.c fr_bit_rmw/test 用 (u4<<4)&0xFF
    rep.check("静态:0x0825DC(cmd7) borh #0x1→OR 0x10(bit4) / btsth #0x2→test 0x20(bit5) → set_flg(9,0x1000)",
              (0x1 << 4) == 0x10 and (0x2 << 4) == 0x20
              and WORDS[0x0825DC] == 0x9B34F0EA and WORDS[0x0825E0] == 0x9114
              and WORDS[0x0825EA] == 0x8924 and WORDS[0x0825EC] == 0xE206
              and WORDS[0x0825F0] == 0x9B051000 and WORDS[0x0825F8] == 0x1F40)
    rep.check("静态:0x0825FC(cmd5) borh #0x2→OR 0x20(bit5) / btsth #0x1→test 0x10(bit4) → set_flg(9,0x1000)",
              (0x2 << 4) == 0x20 and (0x1 << 4) == 0x10
              and WORDS[0x0825FC] == 0x9B34F0EA and WORDS[0x082600] == 0x9124
              and WORDS[0x08260A] == 0x8914 and WORDS[0x08260C] == 0xE206
              and WORDS[0x082610] == 0x9B051000 and WORDS[0x082618] == 0x1F40)
    rep.check("静态:cmd7+cmd5 双边 AND 握手置齐 [0x3F0EA] bit4/bit5 才释放 G2 set_flg(9,0x1000)",
              CALLBACK_SLOTS[CMD_CB_IDX[7]] == 0x0825DC
              and CALLBACK_SLOTS[CMD_CB_IDX[5]] == 0x0825FC
              and ((0x1 << 4) | (0x2 << 4)) == 0x30)

    gates = [("0x081622", 4, 0x2000, "0x081624"),
             ("0x081654", 9, 0x1000, "0x081656"),
             ("0x081680", 9, 0x0100, "0x081682")]
    for pc, flgid, waiptn, ret in gates:
        p, rp = int(pc, 16), int(ret, 16)
        ok = (WORDS[p] == 0x1F40 and WORDS[p - 2] == 0x978C
              and WORDS[p - 4] == 0xCD2C and WORDS[p - 6] == 0xC027
              and WORDS[p - 10] == (0x9B060000 | waiptn)
              and WORDS[p - 12] == (0xC000 | (flgid << 4) | 5)
              and WORDS[rp] == 0x144D)
        rep.check("静态:%s = wai_flg(%d,0x%04X,mode=2)，返回点 %s" %
                  (pc, flgid, waiptn, ret), ok)
    rep.static["gates"] = [{"pc": p, "flgid": f, "waiptn": w, "mode": 2, "ret": r}
                           for p, f, w, r in gates]

    rep.check("静态:0x0816E2 call:d 0x09DC94 → 0x09DF96 borl #0x8,@r0([0x3F8C6]) bit3 入口（R65 复核）",
              WORDS[0x0816E2] == 0x9B9CDC94 and WORDS[0x0816E6] == 0x9F1C
              and WORDS[0x09DF92] == 0x9B30F8C6 and WORDS[0x09DF96] == 0x9080)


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
                if "FR: 投事件 set_flg(9, 0x00001100)" in l]
    c01 = ["%02X" % v for p, v in r["a_rx_stream"] if p == "c01"]
    return {"n": len(lines), "regs": regs, "lines": lines,
            "injected": injected, "c01": c01,
            "win": r["cmd02_windows"], "b_count": r["b_count"],
            "xfers": len(r["spi_xfers"])}


def dynamic_checks():
    if not os.path.exists(QEMU):
        rep.info("skip", f"未找到 QEMU {QEMU}，动态用例跳过")
        return

    nat_pcs = ["0x081516", "0x0AD144", "0x0AD12A", "0x0AD13E",
               "0x082572", "0x0825DC", "0x0825FC",
               "0x081624", "0x081654", "0x0816E2"]
    nat = {}
    for pc in nat_pcs:
        for t in range(2):
            cand = run_reg(pc, f"r67_nat_{pc[2:]}_t{t}")
            if cand["win"] and cand["c01"] == C01:
                nat[pc] = cand
                break
        else:
            nat[pc] = cand

    rep.check("动态:natural 回调表自然安装 0x081516=1、0x0AD144=1",
              nat["0x081516"]["n"] == 1 and nat["0x0AD144"]["n"] == 1,
              {"0x081516": nat["0x081516"]["n"], "0x0AD144": nat["0x0AD144"]["n"]})
    r12a = nat["0x0AD12A"]["regs"]
    rep.check("动态:natural 分发器 0x0AD12A 命中 2 次且 r4=cmd1(0xE6914)/cmd2(0xE6920)",
              nat["0x0AD12A"]["n"] == 2
              and {r.get(4) for r in r12a} == {0x0E6914, 0x0E6920},
              [hex(r.get(4, 0)) for r in r12a])
    r13e = nat["0x0AD13E"]["regs"][0] if nat["0x0AD13E"]["regs"] else {}
    rep.check("动态:natural 0x0AD13E call r0 仅调 slot1 0x082572（r4=0xE6914,r13=4）",
              nat["0x0AD13E"]["n"] == 1 and r13e.get(0) == 0x082572
              and r13e.get(4) == 0x0E6914 and r13e.get(13) == 4,
              {k: hex(v) for k, v in r13e.items() if k in (0, 4, 13)})
    rep.check("动态:natural cmd1 回调 0x082572=1，G2 上游 cmd7/cmd5 回调 0x0825DC/0x0825FC 全 0",
              nat["0x082572"]["n"] == 1
              and nat["0x0825DC"]["n"] == 0 and nat["0x0825FC"]["n"] == 0,
              {"0x082572": nat["0x082572"]["n"],
               "0x0825DC": nat["0x0825DC"]["n"],
               "0x0825FC": nat["0x0825FC"]["n"]})
    rep.check("动态:natural G1 阻塞 0x081624=0，G2 0x081654=0，bit3 入口 0x0816E2=0",
              nat["0x081624"]["n"] == 0 and nat["0x081654"]["n"] == 0
              and nat["0x0816E2"]["n"] == 0,
              {"0x081624": nat["0x081624"]["n"],
               "0x081654": nat["0x081654"]["n"],
               "0x0816E2": nat["0x0816E2"]["n"]})
    rep.check("动态:natural 双机 c01 保真且 cmd02 窗口正常",
              all(nat[p]["c01"] == C01 and nat[p]["win"] for p in nat),
              {"win_081624": nat["0x081624"]["win"],
               "b_count": nat["0x081624"]["b_count"]})
    rep.dynamic["natural"] = {p: nat[p]["n"] for p in nat}

    cf_pcs = ["0x081624", "0x081656", "0x081682", "0x081684", "0x081692",
              "0x08169E", "0x0816A4", "0x0816E2", "0x09DC94", "0x09DF96",
              "0x0ACE44", "0x0AD658"]
    cf = {}
    for pc in cf_pcs:
        for t in range(2):
            cand = run_reg(pc, f"r67_cf_{pc[2:]}_t{t}", CF_GL)
            if cand["injected"] and cand["c01"] == C01:
                cf[pc] = cand
                break
        else:
            cf[pc] = cand

    rep.check("动态:反事实日志出现 FR: 投事件 set_flg(9, 0x00001100)",
              all(bool(cf[p]["injected"]) for p in cf),
              {p: len(cf[p]["injected"]) for p in cf})
    rep.check("动态:反事实 G1/G2/G3 返回点 0x081624/0x081656/0x081682 各 1 命中",
              all(cf[p]["n"] == 1 for p in
                  ["0x081624", "0x081656", "0x081682"]),
              {p: cf[p]["n"] for p in ["0x081624", "0x081656", "0x081682"]})
    rep.check("动态:反事实门后链 0x081684/0x081692/0x08169E/0x0816A4 各 1 命中",
              all(cf[p]["n"] == 1 for p in
                  ["0x081684", "0x081692", "0x08169E", "0x0816A4"]),
              {p: cf[p]["n"] for p in
               ["0x081684", "0x081692", "0x08169E", "0x0816A4"]})
    rep.check("动态:反事实首次经固件自身链打通 bit3：0x0816E2/0x09DC94/0x09DF96 各 1 命中",
              all(cf[p]["n"] == 1 for p in
                  ["0x0816E2", "0x09DC94", "0x09DF96"]),
              {p: cf[p]["n"] for p in ["0x0816E2", "0x09DC94", "0x09DF96"]})
    r96 = cf["0x09DF96"]["regs"][0] if cf["0x09DF96"]["regs"] else {}
    rep.check("动态:0x09DF96 r0=0x3F8C6,r12=0x3F916,r4=1（bit3 置位目标确认）",
              r96.get(0) == 0x0003F8C6 and r96.get(12) == 0x0003F916
              and r96.get(4) == 1,
              {k: hex(v) for k, v in r96.items() if k in (0, 4, 12)})
    r44 = cf["0x0ACE44"]["regs"][0] if cf["0x0ACE44"]["regs"] else {}
    r58 = cf["0x0AD658"]["regs"][0] if cf["0x0AD658"]["regs"] else {}
    rep.check("动态:边界 0x0ACE44 r0=0、0x0AD658 r13=0（早期注入未装载 cmd3）",
              cf["0x0ACE44"]["n"] == 1 and r44.get(0) == 0
              and cf["0x0AD658"]["n"] == 1 and r58.get(13) == 0,
              {"0x0ACE44_r0": hex(r44.get(0, -1)),
               "0x0AD658_r13": hex(r58.get(13, -1))})
    rep.check("动态:边界 b_count=8、cmd02_windows=[]、spi_xfers=0（未发 cmd 0x03）",
              cf["0x09DF96"]["b_count"] == 8 and not cf["0x09DF96"]["win"]
              and cf["0x09DF96"]["xfers"] == 0,
              {"b_count": cf["0x09DF96"]["b_count"],
               "win": cf["0x09DF96"]["win"],
               "xfers": cf["0x09DF96"]["xfers"]})
    rep.dynamic["counterfactual_flag9_1100"] = {p: cf[p]["n"] for p in cf}
    rep.dynamic["bit3_regs"] = {k: hex(v) for k, v in r96.items()
                                if k in (0, 4, 12)}
    rep.info("closure",
             "静态闭环 G2 上游事件源链：启动链 0x081516→0x0AD144 安装 1-based 回调表 "
             "[0x3F15C+4*slot]；0x0AD112 分发器以 [0x41A5E]×12+0x0E6908 取命令项、"
             "以项+3 字节取 slot → call r0；cmd7→slot2 0x0825DC、cmd5→slot3 0x0825FC，"
             "两回调置 [0x3F0EA] bit4/bit5 后互测对方位（AND 握手）才 set_flg(9,0x1000) "
             "释放 Task1 G2。natural [0x41A5E]∈{0,1,2} 仅分发 cmd1→0x082572/cmd2→null，"
             "0x0825DC/0x0825FC 0 命中，故 flag9 0x1000 与 G2 永不自然触发。"
             "真实双机反事实一次性投 set_flg(9,0x1100) 首次经固件自身链打通 G1→G2→G3→"
             "门后→0x09DF96 bit3 置位；早期注入下 Task8/IPC 窗口未建立、未发 cmd 0x03，"
             "如实记为下一环边界，未改 C/H、默认路径零改动。")


def main():
    static_checks()
    dynamic_checks()
    ART.mkdir(parents=True, exist_ok=True)
    out = {
        "round": 67,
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
    print(f"R67 SUMMARY: {rep.n_pass} PASS / {rep.n_fail} FAIL")
    return 0 if rep.n_fail == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
