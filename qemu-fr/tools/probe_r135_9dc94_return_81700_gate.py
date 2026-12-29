#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r135_9dc94_return_81700_gate.py — Round 135（P1 §1：纠正 Round 132
「0x9DC94 未返回」口径，定位 Task1 消费者 A 的真实阻塞门 `0x081700 wai_flg(9,0x800,2)`
与 flag9 0x800 的唯一写者 callback slot4 `0x08261C`）

Round 132 在 `[0x45571]` 消费者取证中记录「消费者 A `0x08170A` 0 命中（`0x9DC94` 未返回）」。
本轮顺着调用点 `0x0816E2 ldi #0x9DC94,r12; 0x0816E6 call:d r12` 往下逐站取证：

  - `0x09DC94` 函数体 `[0x09DC94,0x09DF9E]` 恰 292 条指令、唯一 `ret` 在 `0x09DF9E`，
    体内 0 条 `int`/`call`；首条 `0x09DC94 ldi:20 #0x3F8C6,r0` + `0x09DC98 btstl #8,[r0]`
    （掩码 0x08 测 `[0x3F8C6]` bit3）+ `0x09DC9A beq -> 0x09DCA2`；bit3=1 时
    `0x09DC9C ldi #0x09DF9E,r12` + `0x09DCA0 jmp r12` 直接跳到函数尾 `0x09DF9E ret`，
    两条路都经 `0x09DF9E ret` 返回 —— 该函数没有系统调用等待点，不存在「不返回」。
  - 调用点返回地址 `0x0816EA`：紧接 `0x0816E6 call:d r12` 的延迟槽 `0x0816E8 ldi #1,r4`
    之后；全镜像无任何分支直接跳往 `0x0816EA` → 运行期命中 `0x0816EA` 即证明
    `0x09DC94` 已返回。返回后 `0x0816EA ldi #0x9EC5E,r12` + `0x0816EE call:d r12`
    （延迟槽 `0x0816F0 ldi #1,r4`）；`0x09EC5E` 体 `[0x09EC5E,0x09EF90]` 恰 317 条、
    唯一 `ret` `0x09EF90`、0 条 `int`/`call`，同样立即返回。
  - 随后 `0x0816F2 mov r9,r4` + `0x0816F4 ldi:8 #9,r5` + `0x0816F6 ldi:20 #0x800,r6` +
    `0x0816FA ldi:8 #2,r7` + `0x0816FC ldi:8 #210,r12` + `0x0816FE extsb` +
    `0x081700 int #0x40` = `wai_flg(9,0x800,2)`（svc -46 = 0xFFFFFFD2）→ 真实阻塞门。
  - flag9 0x800 静态写者普查：全镜像 `int #0x40` 且 svc=-48（`sys_set_flg`）共 213 站；
    其中 `r4==9` 共 39 站；`r5` 立即数等于 0x800 的恰 1 站 `0x08262E`。
    `0x08262E` 位于短回调 `0x08261C..0x082630`（9 条，唯一 `ret` 0x082630）：
    `0x08261C ldi:8 #0,r0` + `0x08261E ldi #0x3F16C,r12` + `0x082622 st r12,r0`
    （自清 `[0x3F16C]=0`，即 slot4 指针槽）+ `0x082624 ldi #9,r4` +
    `0x082626 ldi #0x800,r5` + `0x08262A ldi #208,r12` + `0x08262C extsb` +
    `0x08262E int #0x40` + `0x082630 ret`。
  - 回调表安装 `0x0AD144 ldi #0x3F15C,r4` 后，`0x0AD166 ldi #0x08261C,r0` +
    `0x0AD16A ldi #16,r13` + `0x0AD16C st` 把 `0x08261C` 安装到
    `[0x3F15C+16]=[0x3F16C]`（slot4）。分发器 `0x0AD112`：`0x0AD118 ldub [r12=0x41A5E]`
    取命令字节 → `0x0AD11A..0x0AD124` 计算 `0x0E6908 + 12*cmd` → `0x0AD128 ldub [entry+3]`
    取 slot → `0x0AD12E lsl #2` → `0x0AD130 ld [0x3F15C+4*slot]` → `0x0AD13E call r0`。
    命令表 0..47 中恰 index 9（`0x0E6974` 字节 `00 06 1e 04 00 03 f9 94 00 04 1b 00`，
    +3=4）映射 slot4 → `0x08261C`。
  - 动态（真实双机，只读既有默认关 `fr-cpu.stw-*`/`reglog`）：
      方案 B 42 s reglog `0x0AD11C`：分发器恰 14 次，命令序列
        `[01,02,04,18,03,11,15,2c,01,07,29,05,45,0b]`，全部 r12=0x41A5E，**无 09**；
      方案 B 42 s reglog `0x0816EA`：恰 1 次（r12=0x9EC5E → `0x09DC94` 已返回）；
      方案 B 42 s reglog `0x081700`：恰 1 次且 r5=9/r6=0x800/r7=2/r12=0xFFFFFFD2；
      方案 B 42 s `stw 0x3F16C len4` + reglog `0x08262E`：恰 2 条写
        = `0x080518` BSS 4B@0x3F16C 0→0 + `0x0AD16C` 4B@0x3F16C 0→0x08261C（slot4 安装），
        无 `0x082622` 自清写、`0x08262E` 0 命中；
      纯默认 35 s reglog `0x081700`：0 次（b_count>=60）→ 该门仅在方案 B 下自然到达，
        纯默认负对照不命中。
  - 结论：Round 132 的「0x9DC94 未返回」需更正为「0x9DC94 与 0x9EC5E 均立即返回，
    消费者 A 真正阻塞在 0x081700 `wai_flg(9,0x800,2)`」；flag9 0x800 的唯一静态写者是
    callback slot4 `0x08261C`（命令表 index 9 → slot4 → 0x08261C），而自然窗口内分发器
    14 条命令不含 09、`0x08261C` 未被调用、`[0x3F16C]` 保持已安装指针未被自清，故
    `wai_flg(9,0x800,2)` 无法满足。剩余开放收敛为「B→A 命令帧 09 自然到达 / 分发器收到
    cmd 9 以调用 slot4 0x08261C（或其它 flag9 0x800 写入来源）」。

诚实边界：纯取证（未改 C/H、未新增环境变量、默认路径逐字节零改动、不伪造上游事件）；
不引入新的外部开源项目。`r4==9` / `r5==0x800` 的静态参数按 int #0x40 前 20 条内的最近
ldi 立即数归属，属立即数形态普查；间接寄存器来源未在自然窗口观测到。

退出码：0 全部 PASS；1 有 FAIL。
"""
import bisect
import json
import os
import re
import sys
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(REPO, "emu"))

from fr_emu import TABLE  # noqa: E402
import probe_r124_cmd05_payload_chain as p124  # noqa: E402
import probe_r129_step_state_machine as p129  # noqa: E402

QEMU = os.environ.get("QEMU")
if not QEMU:
    QEMU = str(Path.home() / "qemu" / "build-fr" / "qemu-system-fr")
FWA = os.path.join(REPO, "data", "A3000111.bin")
FWB = os.path.join(REPO, "data", "B3000111.bin")
A_BASE = 0x80000
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r135_9dc94_return_81700_gate"
JSON_OUT = ART / "r135_9dc94_return_81700_gate.json"
RUNTIME_PLANB = 42.0
RUNTIME_DEFAULT = 35.0

F_9DC94 = 0x09DC94
RET_9DC94 = 0x09DF9E
JMP_9DC94 = 0x09DF9E  # bit3=1 时 ldi r12=0x09DF9E; jmp r12 直接到 ret
CALL_9DC94 = 0x0816E6
RET_FROM_9DC94 = 0x0816EA
CALL_9EC5E = 0x0816EE
F_9EC5E = 0x09EC5E
RET_9EC5E = 0x09EF90
GATE_81700 = 0x081700
CB_8261C = 0x08261C
CB_RET = 0x082630
SETFLG_800 = 0x08262E
SLOT_TABLE = 0x03F15C
SLOT4_ADDR = 0x03F16C
CMD_PTR = 0x041A5E
CMD_TABLE = 0x0E6908
DISPATCHER = 0x0AD112
INSTALL_8261C = 0x0AD16C

EXPECTED_CMD_SEQ = [0x01, 0x02, 0x04, 0x18, 0x03, 0x11, 0x15, 0x2c,
                    0x01, 0x07, 0x29, 0x05, 0x45, 0x0b]
EXPECTED_9DC94_COUNT = 292
EXPECTED_9EC5E_COUNT = 317
EXPECTED_SETFLG_TOTAL = 213
EXPECTED_FLG9_SET_TOTAL = 39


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


# ---------------- 纯函数 ----------------

def wai_flg_ready(flag_value, pattern, mode=2):
    """wai_flg(flgid, pattern, mode=2 ORW): 任一 pattern 位被置起即可返回。"""
    if mode != 2:
        return False
    return (flag_value & pattern) != 0


def slot_from_cmd(fw, cmd):
    """分发器 0x0AD112: entry = 0x0E6908 + 12*cmd; slot = byte[entry+3]。"""
    off = (CMD_TABLE - A_BASE) + 12 * cmd + 3
    if off < 0 or off >= len(fw):
        return None
    return fw[off]


def dispatch_next_ptr(cmd, fw, installed):
    """slot = table[cmd].b3 -> ptr = installed.get(slot); 0/None 则不调用。"""
    slot = slot_from_cmd(fw, cmd)
    if not slot:
        return None
    return installed.get(slot)


# ---------------- 静态辅助 ----------------

def _fw(path):
    with open(path, "rb") as f:
        return f.read()


def body_between(sites, addrs, lo, hi):
    i = bisect.bisect_left(addrs, lo)
    out = []
    while i < len(sites) and sites[i][0] <= hi:
        out.append(sites[i])
        i += 1
    return out


def branch_tgt(pc, size, mnem, v):
    if mnem.startswith(("beq", "bne", "bge", "blt", "bgt", "ble", "bra", "bhi", "bls")):
        return p129.rel_target(pc, size, v)
    return None


def static_checks(rep, st, fw, sites, addrs):
    # S0：线性解码规模
    ok0 = len(sites) == 233072 and sites[0][0] == A_BASE
    rep.check("静态 S0：A 固件线性解码 233072 条、首址 0x80000", ok0, {"n": len(sites)})
    st["s0"] = {"n": len(sites)}

    # S1：0x09DC94 函数体（292 条、唯一 ret、无 int/call、尾跳）
    b1 = body_between(sites, addrs, F_9DC94, RET_9DC94)
    m1 = {a: (m, v, s) for a, m, v, s in b1}
    has_int_call1 = [hex(a) for a, m, v, s in b1 if m.startswith(("int", "call"))]
    rets1 = [hex(a) for a, m, v, s in b1 if m.startswith("ret")]
    jmps1 = [(hex(a), v.get("ri")) for a, m, v, s in b1 if m.startswith("jmp")]
    tgts1 = [branch_tgt(a, s, m, v) for a, m, v, s in b1
             if branch_tgt(a, s, m, v) is not None]
    in_body1 = all(F_9DC94 <= t <= RET_9DC94 for t in tgts1)
    ok1 = (len(b1) == EXPECTED_9DC94_COUNT
           and b1[0][0] == F_9DC94 and b1[0][1] == "ldi:20"
           and b1[0][2].get("i20") == 0x3F8C6 and b1[0][2].get("ri") == 0
           and m1[0x09DC98][0] == "btstl" and m1[0x09DC98][1].get("u4") == 8
           and m1[0x09DC9A][0] == "beq"
           and branch_tgt(0x09DC9A, 2, "beq", m1[0x09DC9A][1]) == 0x09DCA2
           and m1[0x09DC9C][1].get("i20") == JMP_9DC94
           and m1[0x09DCA0][0] == "jmp" and m1[0x09DCA0][1].get("ri") == 12
           and b1[-1][0] == RET_9DC94 and b1[-1][1] == "ret"
           and len(rets1) == 1 and len(has_int_call1) == 0
           and len(jmps1) == 1 and jmps1[0][1] == 12 and in_body1)
    rep.check("静态 S1：0x09DC94 体 [0x09DC94,0x09DF9E] 恰 292 条、唯一 ret 0x09DF9E、0 条 int/call；"
              "0x09DC94 ldi #0x3F8C6,r0 + 0x09DC98 btstl #8 (0x08 测 bit3) + 0x09DC9A beq→0x09DCA2；"
              "bit3=1 经 0x09DC9C ldi #0x09DF9E,r12 + 0x09DCA0 jmp r12 直达 ret 0x09DF9E；所有分支目标在体内",
              ok1, {"n": len(b1), "rets": rets1, "int_call": has_int_call1,
                    "jmps": jmps1, "in_body": in_body1})

    # S2：返回点 0x0816EA 与 0x09EC5E 叶函数
    b2 = body_between(sites, addrs, F_9EC5E, RET_9EC5E)
    m2 = {a: (m, v, s) for a, m, v, s in b2}
    has_int_call2 = [hex(a) for a, m, v, s in b2 if m.startswith(("int", "call"))]
    rets2 = [hex(a) for a, m, v, s in b2 if m.startswith("ret")]
    jmps2 = [(hex(a), v.get("ri")) for a, m, v, s in b2 if m.startswith("jmp")]
    tgts2 = [branch_tgt(a, s, m, v) for a, m, v, s in b2
             if branch_tgt(a, s, m, v) is not None]
    in_body2 = all(F_9EC5E <= t <= RET_9EC5E for t in tgts2)
    branch_to_ret = [hex(a) for a, m, v, s in sites
                     if branch_tgt(a, s, m, v) == RET_FROM_9DC94]
    m_816e2 = [x for x in sites if x[0] == 0x0816E2][0]
    m_816e6 = [x for x in sites if x[0] == CALL_9DC94][0]
    m_816e8 = [x for x in sites if x[0] == 0x0816E8][0]
    m_816ea = [x for x in sites if x[0] == RET_FROM_9DC94][0]
    ok2 = (m_816e2[1] == "ldi:20" and m_816e2[2].get("i20") == F_9DC94
           and m_816e2[2].get("ri") == 12
           and m_816e6[1] == "call:d" and m_816e6[2].get("ri") == 12
           and m_816e8[1] == "ldi:8" and m_816e8[2].get("ri") == 4
           and m_816e8[2].get("i8") == 1
           and m_816ea[1] == "ldi:20" and m_816ea[2].get("i20") == F_9EC5E
           and m_816ea[2].get("ri") == 12
           and len(branch_to_ret) == 0
           and len(b2) == EXPECTED_9EC5E_COUNT and b2[-1][0] == RET_9EC5E
           and b2[-1][1] == "ret" and len(rets2) == 1 and len(has_int_call2) == 0
           and len(jmps2) == 1 and m2[0x09EC66][1].get("i20") == RET_9EC5E
           and m2[0x09EC6A][1].get("ri") == 12 and in_body2)
    rep.check("静态 S2：0x0816E2 ldi #0x9DC94,r12 + 0x0816E6 call:d r12（延迟槽 0x0816E8 ldi #1,r4）→ "
              "返回点 0x0816EA ldi #0x9EC5E,r12 且全镜像 0 处分支直接跳 0x0816EA；0x09EC5E 体 "
              "[0x09EC5E,0x09EF90] 恰 317 条、唯一 ret 0x09EF90、0 条 int/call、0x09EC66 ldi #0x09EF90,r12 + 0x09EC6A jmp",
              ok2, {"n2": len(b2), "rets2": rets2, "branch_to_ret": branch_to_ret,
                    "in_body2": in_body2})

    # S3：0x081700 门参数
    exp = {
        0x0816EE: ("call:d", "ri", 12),
        0x0816F0: ("ldi:8", "i8", 1),
        0x0816F2: ("mov", "ri", 4),
        0x0816F4: ("ldi:8", "ri", 5),
        0x0816F6: ("ldi:20", "i20", 0x800),
        0x0816FA: ("ldi:8", "i8", 2),
        0x0816FC: ("ldi:8", "i8", 210),
        0x0816FE: ("extsb", None, None),
        0x081700: ("int", "u8", 64),
    }
    by_addr = {a: (m, v, s) for a, m, v, s in sites if a in exp}
    ok3 = (0x0816EE in by_addr and by_addr[0x0816EE][0] == "call:d"
           and by_addr[0x0816EE][1].get("ri") == 12
           and by_addr[0x0816F4][0] == "ldi:8" and by_addr[0x0816F4][1].get("i8") == 9
           and by_addr[0x0816F4][1].get("ri") == 5
           and by_addr[0x0816F6][0] == "ldi:20" and by_addr[0x0816F6][1].get("i20") == 0x800
           and by_addr[0x0816F6][1].get("ri") == 6
           and by_addr[0x0816FA][1].get("i8") == 2 and by_addr[0x0816FA][1].get("ri") == 7
           and by_addr[0x0816FC][1].get("i8") == 210 and by_addr[0x0816FC][1].get("ri") == 12
           and by_addr[0x081700][0] == "int" and by_addr[0x081700][1].get("u8") == 64)
    idx = bisect.bisect_left(addrs, 0x081700)
    svc3 = p129.svc_of_int(sites, idx)
    ok3 = ok3 and svc3 == -46
    rep.check("静态 S3：0x0816F4 ldi #9,r5 + 0x0816F6 ldi #0x800,r6 + 0x0816FA ldi #2,r7 + "
              "0x0816FC ldi #210,r12 + 0x0816FE extsb + 0x081700 int #0x40 = wai_flg(9,0x800,2)（svc -46）",
              ok3, {"svc": svc3})

    # S4：sys_set_flg 普查与 flag9 0x800 唯一点
    sf = []
    for i, (a, m, v, sz) in enumerate(sites):
        if m == "int" and v.get("u8") == 64:
            svc = p129.svc_of_int(sites, i)
            if svc == -48:
                pre = p129.ldi_pre(sites, i, span=20)
                sf.append((a, pre.get(4), pre.get(5)))
    f9 = [x for x in sf if x[1] == 9]
    f800 = [x for x in f9 if x[2] == 0x800]
    ok4 = (len(sf) == EXPECTED_SETFLG_TOTAL and len(f9) == EXPECTED_FLG9_SET_TOTAL
           and len(f800) == 1 and f800[0][0] == SETFLG_800)
    rep.check("静态 S4：全镜像 int #0x40 且 svc=-48 的 sys_set_flg 共 213 站，其中 r4=9 共 39 站；"
              "r5 立即数 == 0x800 的恰 1 站 0x08262E（flag9 bit 0x800 唯一立即数形态写者）",
              ok4, {"total": len(sf), "flg9": len(f9), "f800": f800,
                    "bits": sorted(x[2] for x in f9 if x[2] is not None)})

    # S5：唯一写者 0x08261C 短回调与 slot4 安装
    b5 = body_between(sites, addrs, CB_8261C, CB_RET)
    m5 = {a: (m, v, s) for a, m, v, s in b5}
    inst = {x[0]: x for x in sites if x[0] in (0x0AD144, 0x0AD166, 0x0AD16A, INSTALL_8261C)}
    ok5 = (len(b5) == 9 and b5[-1][0] == CB_RET and b5[-1][1] == "ret"
           and m5[0x08261C][0] == "ldi:8" and m5[0x08261C][1].get("i8") == 0
           and m5[0x08261C][1].get("ri") == 0
           and m5[0x08261E][0] == "ldi:20" and m5[0x08261E][1].get("i20") == SLOT4_ADDR
           and m5[0x08261E][1].get("ri") == 12
           and m5[0x082622][0] == "st" and m5[0x082622][1].get("rj") == 12
           and m5[0x082622][1].get("ri") == 0
           and m5[0x082624][0] == "ldi:8" and m5[0x082624][1].get("ri") == 4
           and m5[0x082624][1].get("i8") == 9
           and m5[0x082626][0] == "ldi:20" and m5[0x082626][1].get("ri") == 5
           and m5[0x082626][1].get("i20") == 0x800
           and m5[0x08262E][0] == "int" and m5[0x08262E][1].get("u8") == 64
           and inst[0x0AD144][1] == "ldi:20" and inst[0x0AD144][2].get("i20") == SLOT_TABLE
           and inst[0x0AD166][1] == "ldi:20" and inst[0x0AD166][2].get("i20") == CB_8261C
           and inst[0x0AD16A][1] == "ldi:8" and inst[0x0AD16A][2].get("i8") == 16
           and inst[INSTALL_8261C][1] == "st" and inst[INSTALL_8261C][2].get("rj") == 4
           and inst[INSTALL_8261C][2].get("ri") == 0)
    rep.check("静态 S5：0x08261C..0x082630 共 9 条、唯一 ret 0x082630；0x08261C/0x08261E/0x082622 把 0 写入 "
              "[0x3F16C]（自清 slot4 指针）+ 0x082624 ldi #9,r4 + 0x082626 ldi #0x800,r5 + int #0x40；"
              "0x0AD144 ldi #0x3F15C,r4 + 0x0AD166 ldi #0x08261C,r0 + 0x0AD16A ldi #16,r13 + 0x0AD16C st 安装 slot4",
              ok5, {"n": len(b5)})

    # S6：分发器与命令表 index 9 -> slot4 -> 0x08261C
    disp_sites = {x[0]: x for x in sites if 0x0AD118 <= x[0] <= 0x0AD142}
    ok_disp = (disp_sites[0x0AD118][1] == "ldub"
               and disp_sites[0x0AD11A][2].get("i8") == 12
               and disp_sites[0x0AD11E][2].get("i20") == CMD_TABLE
               and disp_sites[0x0AD126][2].get("i8") == 3
               and disp_sites[0x0AD128][1] == "ldub"
               and disp_sites[0x0AD12A][2].get("i20") == SLOT_TABLE
               and disp_sites[0x0AD12E][1] == "lsl" and disp_sites[0x0AD12E][2].get("u4") == 2
               and disp_sites[0x0AD130][1] == "ld"
               and disp_sites[0x0AD13E][1] == "call")
    slots_0_47 = [slot_from_cmd(fw, c) for c in range(48)]
    cmd9_only = [c for c in range(48) if slots_0_47[c] == 4]
    installed = {1: 0x082572, 2: 0x0825DC, 3: 0x0825FC, 4: CB_8261C}
    route9 = dispatch_next_ptr(9, fw, installed)
    natural_routes = [dispatch_next_ptr(c, fw, installed) for c in EXPECTED_CMD_SEQ]
    ok6 = (ok_disp and slots_0_47[9] == 4 and cmd9_only == [9]
           and route9 == CB_8261C and CB_8261C not in natural_routes
           and all(dispatch_next_ptr(c, fw, installed) != CB_8261C for c in EXPECTED_CMD_SEQ))
    rep.check("静态/纯函数 S6：分发器 0x0AD112 取 [0x41A5E]×12+0x0E6908 的 +3 字节 slot 再查 [0x3F15C+4*slot]；"
              "命令 index 0..47 中恰 index 9 的 slot=4 → 安装指针 0x08261C；自然 14 条命令中无一映射 0x08261C",
              ok6, {"slot9": slots_0_47[9] if len(slots_0_47) > 9 else None,
                    "cmd9_only": cmd9_only, "route9": hex(route9) if route9 else None})
    st["s6"] = {"slot9": slots_0_47[9] if len(slots_0_47) > 9 else None,
                "cmd9_only": cmd9_only, "route9": route9, "ok_disp": ok_disp}

    # S7：wai_flg mode=2 纯函数 65536 值真值
    true_cnt = sum(1 for v in range(0x10000) if wai_flg_ready(v, 0x800, 2))
    ok7 = (true_cnt == 32768
           and not wai_flg_ready(0x0000, 0x800, 2)
           and wai_flg_ready(0x0800, 0x800, 2)
           and wai_flg_ready(0xFFFF, 0x800, 2)
           and not wai_flg_ready(0x07FF, 0x800, 2))
    rep.check("纯函数 S7：wai_flg(_,0x800,mode=2 ORW) 对 65536 个 flag 值恰 32768 个可满足；"
              "0x0000/0x07FF 假、0x0800/0xFFFF 真（非恒真）", ok7, {"true": true_cnt})


# ---------------- 动态 ----------------

def _run(label, planb=True, stw_addr=None, stw_len=0, stw_max=64,
         reg_pc=None, reg_max=8, runtime=RUNTIME_PLANB):
    ag = list(p124.GL_G1G2) if planb else []
    if stw_addr is not None:
        ag += ["-global", f"fr-cpu.stw-addr=0x{stw_addr:X}",
               "-global", f"fr-cpu.stw-len={stw_len}",
               "-global", f"fr-cpu.stw-max={stw_max}"]
    if reg_pc is not None:
        ag += ["-global", f"fr-cpu.reglog-on-pc=0x{reg_pc:X}",
               "-global", f"fr-cpu.reglog-max={reg_max}"]
    b = p124.SpiDuplexBridge(QEMU, FWA, FWB, runtime_b=runtime, reg_pc="0x0AD316",
                             a_globals=ag, watch_a=p124.W_DIAG,
                             b_tx_irq_spi_gate=planb)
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
            regs.append({"pc": int(m.group(1), 16), "ps": int(m.group(2), 16),
                         "n": int(m.group(4)), "steps": int(m.group(5)),
                         "regs": {int(k): int(v, 16) for k, v in p124.REG_KV.findall(m.group(3))}})
    return {"phase": r.get("phase"), "b_count": int(r.get("b_count", 0)),
            "stw": stw, "regs": regs}


def dynamic_checks(rep, out):
    if not os.path.isfile(QEMU) or not os.path.isfile(FWA) or not os.path.isfile(FWB):
        rep.info("skip", "缺 QEMU/固件，动态用例跳过")
        return

    # D1 方案 B 42 s：分发器命令序列
    r = _run("r135_d1", planb=True, reg_pc=0x0AD11C, reg_max=64, runtime=RUNTIME_PLANB)
    seq = [g["regs"].get(0) for g in r["regs"]]
    ok1 = (r["phase"] == "spi" and r["b_count"] >= 300
           and seq == EXPECTED_CMD_SEQ and 9 not in seq
           and all(g["regs"].get(12) == CMD_PTR for g in r["regs"]))
    rep.check("动态 D1（方案 B 42 s）：reglog 0x0AD11C 恰 14 次，命令序列 == "
              "[01,02,04,18,03,11,15,2c,01,07,29,05,45,0b]，全部 r12=0x41A5E；序列无 09 → "
              "命令表 index 9（slot4→0x08261C）在自然窗口未被分发", ok1,
              {"phase": r["phase"], "b_count": r["b_count"],
               "seq": [hex(x) if x is not None else None for x in seq]})
    out["d1"] = {"phase": r["phase"], "b_count": r["b_count"], "seq": seq}

    # D2 方案 B 42 s：0x09DC94 返回点 0x0816EA
    r = _run("r135_d2", planb=True, reg_pc=RET_FROM_9DC94, reg_max=8, runtime=RUNTIME_PLANB)
    ok2 = (r["phase"] == "spi" and r["b_count"] >= 300 and len(r["regs"]) == 1
           and r["regs"][0]["regs"].get(12) == F_9EC5E)
    rep.check("动态 D2（方案 B 42 s）：reglog 0x0816EA 恰 1 次且 r12=0x9EC5E —— 该地址是 "
              "0x0816E6 call:d 0x09DC94 的延迟槽后返回点（无分支直接跳入）→ 0x09DC94 已返回，"
              "更正 Round 132「0x9DC94 未返回」", ok2,
              {"phase": r["phase"], "b_count": r["b_count"], "n": len(r["regs"]),
               "r12": [hex(g["regs"].get(12, 0)) for g in r["regs"]]})
    out["d2"] = {"phase": r["phase"], "b_count": r["b_count"], "n": len(r["regs"]),
                 "r12": [g["regs"].get(12) for g in r["regs"]]}

    # D3 方案 B 42 s：阻塞门 0x081700
    r = _run("r135_d3", planb=True, reg_pc=GATE_81700, reg_max=8, runtime=RUNTIME_PLANB)
    g3 = r["regs"][0]["regs"] if r["regs"] else {}
    ok3 = (r["phase"] == "spi" and r["b_count"] >= 300 and len(r["regs"]) == 1
           and g3.get(5) == 9 and g3.get(6) == 0x800 and g3.get(7) == 2
           and g3.get(12) == 0xFFFFFFD2)
    rep.check("动态 D3（方案 B 42 s）：reglog 0x081700 恰 1 次，r5=9 / r6=0x800 / r7=2 / "
              "r12=0xFFFFFFD2 = wai_flg(9,0x800,2) 阻塞门", ok3,
              {"phase": r["phase"], "b_count": r["b_count"], "n": len(r["regs"]),
               "r5": g3.get(5), "r6": hex(g3.get(6, 0)), "r7": g3.get(7),
               "r12": hex(g3.get(12, 0))})
    out["d3"] = {"phase": r["phase"], "b_count": r["b_count"], "n": len(r["regs"]),
                 "r5": g3.get(5), "r6": g3.get(6), "r7": g3.get(7), "r12": g3.get(12)}

    # D4 方案 B 42 s：slot4 安装 + setter 0x08262E 0 命中
    r = _run("r135_d4", planb=True, stw_addr=SLOT4_ADDR, stw_len=4, stw_max=64,
             reg_pc=SETFLG_800, reg_max=8, runtime=RUNTIME_PLANB)
    w = r["stw"]
    ok4 = (r["phase"] == "spi" and r["b_count"] >= 300 and len(w) == 2
           and w[0]["pc"] == 0x080518 and w[0]["addr"] == SLOT4_ADDR and w[0]["size"] == 4
           and w[0]["old"] == 0 and w[0]["new"] == 0
           and w[1]["pc"] == INSTALL_8261C and w[1]["addr"] == SLOT4_ADDR and w[1]["size"] == 4
           and w[1]["old"] == 0 and w[1]["new"] == CB_8261C and w[1]["steps"] > w[0]["steps"]
           and all(x["pc"] not in (0x082622, SETFLG_800) for x in w)
           and len(r["regs"]) == 0)
    rep.check("动态 D4（方案 B 42 s）：stw 0x3F16C len4 恰 2 条 = 0x080518 BSS 4B 0→0 + "
              "0x0AD16C 4B 0→0x08261C（slot4 安装）；无 0x082622 自清写；reglog 0x08262E 0 次 → "
              "flag9 0x800 唯一写者未被调用", ok4,
              {"phase": r["phase"], "b_count": r["b_count"], "n_stw": len(w),
               "stw": [(hex(x["pc"]), hex(x["addr"]), x["size"], x["old"], hex(x["new"])) for x in w],
               "n_reg": len(r["regs"])})
    out["d4"] = {"phase": r["phase"], "b_count": r["b_count"],
                 "stw": [(hex(x["pc"]), hex(x["addr"]), x["size"], x["old"], x["new"]) for x in w],
                 "n_8262e": len(r["regs"])}

    # D5 纯默认 35 s：负对照，门不到达
    r = _run("r135_d5", planb=False, reg_pc=GATE_81700, reg_max=8, runtime=RUNTIME_DEFAULT)
    ok5 = r["phase"] == "spi" and r["b_count"] >= 60 and len(r["regs"]) == 0
    rep.check("动态 D5（纯默认 35 s，b_count>=60）：reglog 0x081700 0 次 → 该 wai_flg(9,0x800,2) 门"
              "只在方案 B（A 侧 G1+G2 且 B 侧 SPI gate）下自然到达，纯默认负对照不命中（非恒真）", ok5,
              {"phase": r["phase"], "b_count": r["b_count"], "n": len(r["regs"])})
    out["d5"] = {"phase": r["phase"], "b_count": r["b_count"], "n": len(r["regs"])}

    ok_sum = (out["d1"]["seq"] == EXPECTED_CMD_SEQ
              and out["d2"]["n"] == 1 and out["d2"]["r12"] == [F_9EC5E]
              and out["d3"]["n"] == 1 and out["d3"]["r6"] == 0x800
              and out["d4"]["n_8262e"] == 0 and len(out["d4"]["stw"]) == 2
              and out["d5"]["n"] == 0)
    rep.check("纯函数汇总：D1 无 cmd09（唯一 slot4 路由不触发）+ D2 0x0816EA 返回命中 + "
              "D3 方案 B 0x081700 wai_flg(9,0x800,2) 恰 1 次 / D5 纯默认 0 次（非恒真）+ "
              "D4 slot4 已安装但 0x08262E 0 命中 → 精确阻塞点 = flag9 0x800 缺回调 slot4 自然触发",
              ok_sum, {"d1_len": len(out["d1"]["seq"]), "d2_n": out["d2"]["n"],
                       "d3_n": out["d3"]["n"], "d4_n": out["d4"]["n_8262e"],
                       "d4_stw": len(out["d4"]["stw"]), "d5_n": out["d5"]["n"]})


def main():
    rep = Reporter()
    st, out = {}, {}
    fw = _fw(FWA)
    sites = p129.load_sites(fw, A_BASE)
    addrs = [x[0] for x in sites]
    print("== 静态/纯函数核验 ==")
    static_checks(rep, st, fw, sites, addrs)
    print("== 动态核验（方案 B 42 s ×4 + 纯默认 35 s ×1，只读 stw/reglog）==")
    dynamic_checks(rep, out)
    print(f"RESULT: {rep.passed} PASS / {rep.failed} FAIL")
    ART.mkdir(parents=True, exist_ok=True)
    JSON_OUT.write_text(json.dumps({
        "round": 135,
        "source": "KNOWN_ISSUES.md §1 P1 — correct Round 132 '0x9DC94 not returned': "
                  "0x09DC94 body [0x09DC94,0x09DF9E] 292 instr, single ret 0x09DF9E, 0 int/call; "
                  "0x0816E6 call:d returns at 0x0816EA (no direct branch) and calls leaf 0x09EC5E; "
                  "0x081700 wai_flg(9,0x800,2) is the real blocking gate; unique set_flg(9,0x800) "
                  "writer 0x08262E in callback slot4 0x08261C (self-clears [0x3F16C], installed by "
                  "0x0AD16C; command index 9 -> slot4); runtime plan B 42 s dispatcher sequence "
                  "01,02,04,18,03,11,15,2c,01,07,29,05,45,0b has no 09, 0x0816EA 1 hit, 0x081700 "
                  "1 hit under plan B (0 hits pure default 35 s negative control), 0x08262E 0 hits, "
                  "[0x3F16C] installed 0x08261C never self-cleared",
        "passed": rep.passed, "failed": rep.failed,
        "checks": rep.records, "static": st, "dynamic": out,
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0 if rep.failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())