#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r124_cmd05_payload_chain.py — Round 124（P1 §1：B→A cmd 0x05/0x07 载荷落入 a_p2 的逐字节实证
+ 状态拷贝链 0x0A17A8/0x0A1A3A 的双门控与求值时序）

承接 Round 123（B→A cmd 0x07/0x05 帧元数据对齐）与本轮静态发现：A 表 cmd 0x05 的接收缓冲
`a_p2=0x041A9A`（33B）与 cmd 0x07 的 `a_p2=0x041ADC`（18B）恰是 G1 上游「模式状态字」块
`[0x41A9A..0x41ABA]` 的起点，而 0x0A1798 函数把这两块分别展开拷贝到 `[0x3F92E..0x3F94E]`（33B，
门=[0x3F8D0] bit5）与 `[0x3F970..0x3F981]`（18B，门=[0x3F8D0] bit7）；`[0x3F943]=[0x41AAF]=payload5[21]`
又是 Round 116/117 的 `>>6==3` 模式门状态字。本轮用既有只读观测把「载荷到达→状态拷贝」整链钉死：

  - 静态/纯函数：
      * 目录：cmd 0x05/0x07 均为 B2A，`a_w0` 低字节 0x21/0x12 == `b_len` 33/18，`a_p2` =
        0x041A9A / 0x041ADC（`parse_catalog()`）。
      * 展开拷贝链：0x0A17A8 起 33 对 `[0x41A9A+i]→[0x3F92E+i]`（i=0..32，止于 0x0A1934 call）；
        0x0A1A3A 起 18 对 `[0x41ADC+i]→[0x3F970+i]`（i=0..17，止于 0x0A1B12）。
      * 双门：0x0A179E `btsth #2,[0x3F8D0]`（掩码 0x20）→ `bne` 跳链1入口 0x0A17A8，否则落
        0x0A17A2 `ldi #0x0A198A` 跳过；0x0A1A36 `btsth #8,[0x3F8D0]`（掩码 0x80）→ `beq` 跳
        0x0A1B24 `ret` 跳过链2。
      * 状态字：`[0x3F943]` = 链1 目标索引 21 ← 源 `[0x41AAF]` = payload5[21]；模式门
        0x0A61F8..0x0A6206 = `ldub [0x3F943]` → `lsr #6` → `cmp #3` → `bne`。
      * 纯函数：`(b>>6)&3 == 3` 判别表（0x00/0x3F/0x80 假，0xC0/0xFF 真）；门掩码模型
        `bitmap & 0x20 / 0x80`（0x00/0x02 双关、0x9E 只开链2、0xBE 双开）；载荷→状态模型
        （P5 的 [21]=0x00 → 假；合成 [21]=0xC0 → 真）。

  - 动态（真实双机；A 侧诊断层为既有默认关旋钮 SPI_GATE / TX_ZERO_ACK / FRAME / RXGATE；
      注入仍为 evtat `set_flg(4,0x2000)`+`set_flg(9,0x1000)`）：
      R1 方案 B + G1+G2 + `stw(0x41A9A,33)` + `reglog 0x0AD716`：33 条连续 memcpy 写
        （pc=0x0AD716，步距 11）落在 0x41A9A..0x41ABA，逐字节 == P5；寄存器逐条
        r0=0x41A9A+i、r5=0x41954+i、r6=32-i、r10=0x41A5E、r11=0x41A60、r12=0x41A5B、
        r15=0x469D0 → `memcpy(a_p2, RX+2, a_w0)`；`[0x41AAF]=P5[21]=0x00`。
      R2 方案 B + G1+G2 + `stw(0x41ADC,18)` + `reglog 0x0AD716`：18 条 memcpy 写
        0x41ADC..0x41AED 逐字节 == P7，寄存器同构（r6=17-i）。
      R3 方案 B + G1+G2 + `reglog 0x0A1798` + `stw(0x3F8D0,1)`：门函数 0x0A1798 恰命中 2 次，
        两次都早于 [0x3F8D0] 首次置起 bit5（0x9E→0xBE，0x0AD0CA）的写步；运行末
        [0x3F8D0]=0xBE（bit5+bit7 均自然置起）→ 门已「武装」但再未被求值。
      R4 方案 B + G1+G2 + `stw(0x41A9A,33)` + `reglog 0x0A1798`：同上 2 次门命中且
        max(门步) < min(P5 填充步) → 载荷到达时门函数已不再被调用。
      R5 负对照 base（无 SPI_GATE）+ G1+G2 + `stw(0x41A9A,33)`：窗口内 0 条 memcpy 写
        （0x0AD716 0 命中）→ 载荷到达依赖方案 B 的 B→A 链路。

诚实边界：SPI_GATE / TX_ZERO_ACK / FRAME / RXGATE 仍为默认关诊断旋钮；G1 的 flag4 0x2000
与 G2 的 flag9 0x1000 仍由 evtat 注入（非自然源）。本轮未改 C/H、未新增环境变量、默认路径
逐字节零改动、不伪造上游事件。另：即使门函数之后被重新求值，本轮实测 P5[21]=0x00 也不满足
`>>6==3`（需顶 2 位为 11 的载荷字节）。

退出码：0 全部 PASS；1 有 FAIL；2 缺 QEMU/固件。
"""
import json
import os
import re
import shutil
import sys
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

from d300_ab_bridge import SpiDuplexBridge  # noqa: E402

sys.path.insert(0, os.path.join(REPO, "emu"))
from fr_emu import TABLE  # noqa: E402

from probe_r98_ipc_msgcat import parse_catalog  # noqa: E402

QEMU = os.environ.get("QEMU", shutil.which("qemu-system-fr")
                      or str(Path.home() / "qemu" / "build-fr" / "qemu-system-fr"))
FWA = os.path.join(REPO, "data", "A3000111.bin")
FWB = os.path.join(REPO, "data", "B3000111.bin")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r124_cmd05_payload_chain"
JSON_OUT = ART / "r124_cmd05_payload_chain.json"

A_BASE = 0x80000
B_BASE = 0x40000

GL_G1G2 = ["-global", "fr-cpu.evtat-on-pc=0x0AD316",
           "-global", "fr-cpu.evtat-set=50000000:4:2000,50000000:9:1000"]
W_DIAG = {
    "D300_A_UART3_TX_ZERO_ACK": "1",
    "D300_A_UART3_RXGATE": "1", "D300_A_UART3_RXGATE_LOG": "1",
    "D300_A_UART3_FRAME": "1", "D300_A_UART3_FRAME_LOG": "1",
}

STW_RE = re.compile(
    r"FR-STW: pc=0x([0-9a-f]+) addr=0x([0-9a-f]+) size=(\d+) "
    r"old=0x([0-9a-f]+) new=0x([0-9a-f]+) steps=(\d+)", re.I)
REG_RE = re.compile(
    r"FR: REG pc=0x([0-9a-f]+) ps=0x([0-9a-f]+)((?: r\d+=0x[0-9a-f]+)+)"
    r".*?第 (\d+) 次 steps=(\d+)", re.I)
REG_KV = re.compile(r"r(\d+)=0x([0-9a-f]+)", re.I)

# 本轮实测的两帧 B→A 载荷（a_p2 目标缓冲内容；见 R1/R2 动态逐字节断言）
P5 = [0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x03, 0x64,
      0x00, 0x00, 0x05, 0x08, 0x18, 0x00, 0x11, 0x00, 0x20, 0x00, 0x81, 0x00,
      0x39, 0x90, 0x00, 0x09, 0x09, 0x09, 0x00, 0x00, 0x00]
P7 = [0x00, 0x06, 0x00, 0x48, 0x40, 0x00, 0x00, 0x00, 0x00, 0x14,
      0x20, 0x98, 0x00, 0x15, 0x3C, 0x13, 0x88, 0x00]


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


# ---------------- 静态解码辅助 ----------------

def _fw(path):
    with open(path, "rb") as f:
        return f.read()


def decode_triples_chain(fw, base, start, maxn=64):
    """解析 ldi:20 src; ldub; ldi:20 dst; stb 四指令一组的展开拷贝链。

    返回 (pairs [(src, dst, addr_of_stb)], end_addr)。end_addr 是首条非四元组指令地址。
    """
    p = start - base
    out = []
    for _ in range(maxn):
        r1 = TABLE.decode(fw, p)
        if not r1:
            break
        r2 = TABLE.decode(fw, p + r1[3])
        r3 = TABLE.decode(fw, p + r1[3] + r2[3])
        r4 = TABLE.decode(fw, p + r1[3] + r2[3] + r3[3])
        if r1[0] == "ldi:20" and r2[0] == "ldub" and r3[0] == "ldi:20" and r4[0] == "stb":
            out.append((r1[2]["i20"], r3[2]["i20"], base + p + r1[3] + r2[3] + r3[3]))
            p += r1[3] + r2[3] + r3[3] + r4[3]
        else:
            break
    return out, base + p


def decode_one(fw, base, addr):
    r = TABLE.decode(fw, addr - base)
    return r


# ---------------- 纯函数 ----------------

def nib_mask(u4):
    """btsth/btstl 4 位立即数位操作掩码：h 结尾左移 4 位（insns-impl.c）。"""
    return (u4 << 4) & 0xFF


def mode_gate(state_byte):
    """0x0A61FC..0x0A6204：ldub [0x3F943] → lsr #6 → cmp #3（相等才不跳）。"""
    return ((state_byte & 0xFF) >> 6) == 3


def gate_open(bitmap, mask):
    """btsth 语义：([bitmap] & mask) != 0 → 门开（[0x3F8D0] 为固件事件位图，bit5=0x20 / bit7=0x80）。"""
    return (bitmap & mask) != 0


def chain_state(payload, src0, dst0, state0):
    """对展开拷贝链建模：payload[i] 写入 [src0+i] 之后被拷到 [dst0+i]，返回按 i 索引的状态表。"""
    st = {}
    for i, b in enumerate(payload):
        st[i] = b
    return st


def chain_apply_observed(dst_list, state_off=0):
    st = {}
    for i, b in enumerate(dst_list):
        st[state_off + i] = b
    return st


# ---------------- 静态/纯函数核验 ----------------

def static_checks(rep):
    fw = _fw(FWA)

    # S1 目录：cmd 5/7 a_w0/a_p2 与 b_len
    cat = parse_catalog()
    by = {e["cmd"]: e for e in cat}
    e5, e7 = by[0x05], by[0x07]
    s1 = (int(e5["a_w0"], 16) & 0xFF) == 0x21 and int(e5["a_p2"], 16) == 0x041A9A
    s1 = s1 and (int(e7["a_w0"], 16) & 0xFF) == 0x12 and int(e7["a_p2"], 16) == 0x041ADC
    s1 = s1 and e5.get("b_len") == 33 and e7.get("b_len") == 18
    s1 = s1 and e5.get("group") == "B2A" and e7.get("group") == "B2A"
    rep.check("静态 S1：目录——cmd 0x05/0x07 均为 B2A，a_w0 低字节 0x21/0x12 == b_len 33/18，a_p2 = 0x041A9A / 0x041ADC",
              s1, {"a5": e5["a_w0"], "p2_5": e5["a_p2"], "a7": e7["a_w0"], "p2_7": e7["a_p2"]})

    # S2 链1
    c1, end1 = decode_triples_chain(fw, A_BASE, 0x0A17A8)
    ok_c1 = (len(c1) == 33
             and all(c1[i][0] == 0x41A9A + i and c1[i][1] == 0x3F92E + i for i in range(33))
             and end1 == 0x0A1934)
    rep.check("静态 S2：展开拷贝链1（0x0A17A8 起）恰 33 对 [0x41A9A+i]→[0x3F92E+i]（i=0..32），止于 0x0A1934 call",
              ok_c1, {"n": len(c1), "end": hex(end1),
                      "first": [hex(x) for x in c1[0]], "last": [hex(x) for x in c1[-1]]})

    # S3 链2
    c2, end2 = decode_triples_chain(fw, A_BASE, 0x0A1A3A)
    ok_c2 = (len(c2) == 18
             and all(c2[i][0] == 0x41ADC + i and c2[i][1] == 0x3F970 + i for i in range(18))
             and end2 == 0x0A1B12)
    rep.check("静态 S3：展开拷贝链2（0x0A1A3A 起）恰 18 对 [0x41ADC+i]→[0x3F970+i]（i=0..17），止于 0x0A1B12",
              ok_c2, {"n": len(c2), "end": hex(end2),
                      "first": [hex(x) for x in c2[0]], "last": [hex(x) for x in c2[-1]]})

    # S4 双门：0x0A1798..0x0A17A8 / 0x0A1A32..0x0A1A3A
    g1 = [decode_one(fw, A_BASE, 0x0A179A + 0), decode_one(fw, A_BASE, 0x0A179E),
          decode_one(fw, A_BASE, 0x0A17A0), decode_one(fw, A_BASE, 0x0A17A2)]
    g2 = [decode_one(fw, A_BASE, 0x0A1A32), decode_one(fw, A_BASE, 0x0A1A36),
          decode_one(fw, A_BASE, 0x0A1A38)]
    ok_g1 = (g1[0][0] == "ldi:20" and g1[0][2]["i20"] == 0x3F8D0
             and g1[1][0] == "btsth" and g1[1][2]["u4"] == 2
             and nib_mask(g1[1][2]["u4"]) == 0x20
             and g1[2][0] == "bne"
             # bne target = 0A17A0 + 2 + rel9*2 == chain1 head? (rel9=3 → 0A17A8)
             and (0x0A17A0 + 2 + g1[2][2]["rel9"] * 2) == 0x0A17A8
             and g1[3][0] == "ldi:20" and g1[3][2]["i20"] == 0x0A198A)
    ok_g2 = (g2[0][0] == "ldi:20" and g2[0][2]["i20"] == 0x3F8D0
             and g2[1][0] == "btsth" and g2[1][2]["u4"] == 8
             and nib_mask(g2[1][2]["u4"]) == 0x80
             and g2[2][0] == "beq"
             and (0x0A1A38 + 2 + g2[2][2]["rel9"] * 2) == 0x0A1B24)
    rep.check("静态 S4：双门——0x0A179E btsth #2,[0x3F8D0]（掩码 0x20）bne→链1入口 0x0A17A8，否则 0x0A17A2 跳 0x0A198A；0x0A1A36 btsth #8,[0x3F8D0]（掩码 0x80）beq→0x0A1B24 ret 跳过链2",
              ok_g1 and ok_g2, {"g1": [x[0] for x in g1], "g2": [x[0] for x in g2]})

    # S5 状态字：链1 dst 索引 21 == 0x3F943 ← src 0x41A9A+21=0x41AAF；模式门 0x0A61F8..0x0A6206
    idx21 = ({c1[i][1]: (i, c1[i][0]) for i in range(len(c1))}).get(0x3F943)
    m = [decode_one(fw, A_BASE, a) for a in (0x0A61F8, 0x0A61FC, 0x0A6202, 0x0A6204, 0x0A6206)]
    ok_s5 = (idx21 == (21, 0x41AAF)
             and m[0][0] == "ldi:20" and m[0][2]["i20"] == 0x3F943
             and m[1][0] == "ldub"
             and m[2][0] == "lsr" and m[2][2]["u4"] == 6
             and m[3][0] == "cmp" and m[3][2]["u4"] == 3
             and m[4][0] == "bne")
    rep.check("静态 S5：状态字 [0x3F943] 是链1 目标索引 21（0x3F92E+21）← 源 0x41AAF=payload5[21]；模式门 0x0A61F8..0x0A6206 = ldub [0x3F943]→lsr #6→cmp #3→bne",
              ok_s5, {"idx21": [idx21[0], hex(idx21[1])] if idx21 else None,
                      "m": [x[0] for x in m]})

    # S6 纯函数：模式门判别表（非恒真）
    cases = {0x00: False, 0x3F: False, 0x7F: False, 0x80: False, 0xBF: False,
             0xC0: True, 0xE5: True, 0xFF: True}
    ok6 = all(mode_gate(b) == exp for b, exp in cases.items())
    rep.check("纯函数 S6：mode_gate(b) = (b>>6)==3 判别表——0x00/0x3F/0x7F/0x80/0xBF 假，0xC0/0xE5/0xFF 真（两组都有，非恒真）",
              ok6, {hex(k): v for k, v in cases.items()})

    # S7 纯函数：门掩码独立性
    ok7 = (gate_open(0x00, 0x20) is False and gate_open(0x02, 0x20) is False
           and gate_open(0x9E, 0x20) is False and gate_open(0x9E, 0x80) is True
           and gate_open(0xA6, 0x20) is True and gate_open(0xA6, 0x80) is True
           and gate_open(0xBE, 0x20) is True and gate_open(0xBE, 0x80) is True)
    rep.check("纯函数 S7：门模型 gate_open(bitmap,mask)——0x00/0x02 双关、0x9E 只开链2（bit7）、0xA6 双开、0xBE 双开（两门独立，非恒真）",
              ok7)

    # S8 纯函数：载荷→状态模型 + 实测 P5/P7 长度
    st5 = chain_state(P5, 0x41A9A, 0x3F92E, {})
    syn = [0x00] * 33
    syn[21] = 0xC0
    st_syn = chain_state(syn, 0x41A9A, 0x3F92E, {})
    ok8 = (len(P5) == 33 and len(P7) == 18
           and P5[21] == 0x00 and st5[21] == 0x00 and not mode_gate(st5[21])
           and st_syn[21] == 0xC0 and mode_gate(st_syn[21]))
    rep.check("纯函数 S8：载荷→状态模型——len(P5)=33/len(P7)=18；实测 P5[21]=0x00 → 状态字 0x00 → 门假；合成载荷 [21]=0xC0 → 状态字 0xC0 → 门真（可判别）",
              ok8, {"P5_21": hex(P5[21]), "syn_21": hex(st_syn[21])})


# ---------------- 动态 ----------------

def run_case(label, gate=True, stw_addr=None, stw_len=0, stw_max=64,
             reg_pc=None, reg_max=2048, runtime=48.0, dump=None):
    ag = list(GL_G1G2)
    if stw_addr is not None:
        ag += ["-global", f"fr-cpu.stw-addr=0x{stw_addr:X}",
               "-global", f"fr-cpu.stw-len={stw_len}",
               "-global", f"fr-cpu.stw-max={stw_max}"]
    if reg_pc is not None:
        ag += ["-global", f"fr-cpu.reglog-on-pc={reg_pc}",
               "-global", f"fr-cpu.reglog-max={reg_max}"]
    if dump is not None:
        ag += ["-global", f"fr-cpu.dumpmem-on-pc={dump['pc']}",
               "-global", f"fr-cpu.dumpmem-after={dump['after']}",
               "-global", f"fr-cpu.dumpmem-addr=0x{dump['addr']:X}",
               "-global", f"fr-cpu.dumpmem-len={dump['len']}"]
    b = SpiDuplexBridge(QEMU, FWA, FWB, runtime_b=runtime, reg_pc="0x0AD316",
                        a_globals=ag, watch_a=W_DIAG, b_tx_irq_spi_gate=gate)
    r = b.run(label=label)
    at = open(r["a_log"], errors="replace").read()
    stw = []
    for line in at.splitlines():
        m = STW_RE.search(line)
        if m:
            stw.append({"pc": int(m.group(1), 16), "addr": int(m.group(2), 16),
                        "size": int(m.group(3)), "old": int(m.group(4), 16),
                        "new": int(m.group(5), 16), "steps": int(m.group(6))})
    regs = []
    for line in at.splitlines():
        m = REG_RE.search(line)
        if m:
            regs.append({"pc": int(m.group(1), 16), "n": int(m.group(4)),
                         "steps": int(m.group(5)),
                         "regs": {int(k): int(v, 16) for k, v in REG_KV.findall(m.group(3))}})
    dumps = []
    lines = at.splitlines()
    for i, line in enumerate(lines):
        if "FR: 转储" in line:
            dm = re.search(r"FR: 转储 0x([0-9a-f]+) \+(\d+)（pc=0x([0-9a-f]+) steps=(\d+)）", line)
            if dm and i + 1 < len(lines):
                hexs = re.findall(r"\b([0-9a-f]{2})\b", lines[i + 1].split("+000")[-1])
                dumps.append({"addr": int(dm.group(1), 16), "pc": int(dm.group(3), 16),
                              "steps": int(dm.group(4)), "bytes": [int(x, 16) for x in hexs]})
    return {"phase": r.get("phase"), "b_count": int(r.get("b_count", 0)),
            "stw": stw, "regs": regs, "dumps": dumps, "text": at}


def pick_memcpy_regs(regs, dst_lo, dst_hi):
    out = []
    for rg in regs:
        r0 = rg["regs"].get(0, 0)
        if dst_lo <= r0 <= dst_hi:
            out.append(rg)
    return out


def dynamic_checks(rep, out):
    if not os.path.isfile(QEMU) or not os.path.isfile(FWA) or not os.path.isfile(FWB):
        rep.info("skip", "缺 QEMU/固件，动态用例跳过")
        return

    # ---- R1：方案 B + G1+G2 + stw(0x41A9A,33) + reglog 0x0AD716 ----
    r1 = run_case("r124_r1_cmd05", gate=True, stw_addr=0x41A9A, stw_len=33,
                  reg_pc="0x0AD716", reg_max=2048, runtime=48.0)
    mem1 = [x for x in r1["stw"] if x["pc"] == 0x0AD716]
    bss1 = [x for x in r1["stw"] if x["pc"] == 0x080518]
    bytes1 = [x["new"] for x in mem1]
    addr_ok1 = ([x["addr"] for x in mem1] == [0x41A9A + i for i in range(33)])
    step_ok1 = all(mem1[i + 1]["steps"] - mem1[i]["steps"] == 11 for i in range(len(mem1) - 1))
    rep.info("R1_bridge", {"phase": r1["phase"], "b_count": r1["b_count"],
                           "n_stw": len(r1["stw"]), "n_memcpy": len(mem1),
                           "n_bss": len(bss1), "n_reg": len(r1["regs"]),
                           "bytes": bytes1})
    rep.check("动态 R1（方案 B + G1+G2 + stw 0x41A9A len33）：不扰动（phase=spi、b_count>=350），窗口内 0x0AD716（memcpy 循环 stb）恰 33 条写、地址连续 0x41A9A..0x41ABA、步距 11",
              r1["phase"] == "spi" and r1["b_count"] >= 350 and len(mem1) == 33
              and addr_ok1 and step_ok1,
              {"phase": r1["phase"], "b_count": r1["b_count"], "n": len(mem1),
               "addr_ok": addr_ok1, "step_ok": step_ok1})
    rep.check("动态 R1：33 字节载荷内容逐字节 == P5（00 01 00 00 00 00 00 20 00 00 03 64 00 00 05 08 18 00 11 00 20 00 81 00 39 90 00 09 09 09 00 00 00）",
              bytes1 == P5, {"got": [f"{b:02x}" for b in bytes1]})
    rep.check("动态 R1：P5[21] 处实测 new=0x00（[0x41AAF]=0x00 → 模式字 >>6==0）",
              len(mem1) == 33 and mem1[21]["addr"] == 0x41AAF and mem1[21]["new"] == 0x00,
              {"byte21": mem1[21]["new"] if len(mem1) > 21 else None})
    # 写前的 BSS 清零（0x080518）覆盖窗口
    rep.check("动态 R1：窗口里 0x080518（BSS 清零循环）9 条 4B 同值 0→0 写在 memcpy 之前（旧值清理，非载荷）",
              len(bss1) == 9 and all(x["old"] == 0 and x["new"] == 0 and x["size"] == 4 for x in bss1)
              and all(x["steps"] < mem1[0]["steps"] for x in bss1) if mem1 else False,
              {"n_bss": len(bss1)})
    sel1 = pick_memcpy_regs(r1["regs"], 0x41A9A, 0x41ABA)
    ok_reg1 = (len(sel1) == 33
               and all(g["regs"].get(0) == 0x41A9A + i and g["regs"].get(5) == 0x41954 + i
                       and g["regs"].get(6) == 32 - i for i, g in enumerate(sel1))
               and all(g["regs"].get(10) == 0x41A5E and g["regs"].get(11) == 0x41A60
                       and g["regs"].get(12) == 0x41A5B and g["regs"].get(15) == 0x469D0
                       for g in sel1))
    rep.check("动态 R1：memcpy 调用现场（reglog 0x0AD716）dst 在 0x41A9A..0x41ABA 恰 33 条，逐条 r0=0x41A9A+i、r5=0x41954+i（RX 帧缓冲 +2）、r6=32-i，上下文 r10=0x41A5E / r11=0x41A60 / r12=0x41A5B / r15=0x469D0 → memcpy(a_p2, RX+2, a_w0)",
              ok_reg1, {"n": len(sel1),
                        "first": [hex(sel1[0]["regs"].get(k, 0)) for k in (0, 5, 6, 10, 11, 12, 15)] if sel1 else None})

    # ---- R2：方案 B + G1+G2 + stw(0x41ADC,18) + reglog 0x0AD716 ----
    r2 = run_case("r124_r2_cmd07", gate=True, stw_addr=0x41ADC, stw_len=18,
                  reg_pc="0x0AD716", reg_max=2048, runtime=48.0)
    mem2 = [x for x in r2["stw"] if x["pc"] == 0x0AD716]
    bytes2 = [x["new"] for x in mem2]
    addr_ok2 = ([x["addr"] for x in mem2] == [0x41ADC + i for i in range(18)])
    step_ok2 = all(mem2[i + 1]["steps"] - mem2[i]["steps"] == 11 for i in range(len(mem2) - 1))
    sel2 = pick_memcpy_regs(r2["regs"], 0x41ADC, 0x41AED)
    ok_reg2 = (len(sel2) == 18
               and all(g["regs"].get(0) == 0x41ADC + i and g["regs"].get(5) == 0x41954 + i
                       and g["regs"].get(6) == 17 - i for i, g in enumerate(sel2))
               and all(g["regs"].get(10) == 0x41A5E and g["regs"].get(11) == 0x41A60
                       and g["regs"].get(12) == 0x41A5B and g["regs"].get(15) == 0x469D0
                       for g in sel2))
    rep.info("R2_bridge", {"phase": r2["phase"], "b_count": r2["b_count"],
                           "n_memcpy": len(mem2), "bytes": bytes2, "n_selreg": len(sel2)})
    rep.check("动态 R2（方案 B + G1+G2 + stw 0x41ADC len18）：0x0AD716 恰 18 条写、地址 0x41ADC..0x41AED、步距 11，内容逐字节 == P7（00 06 00 48 40 00 00 00 00 14 20 98 00 15 3C 13 88 00）",
              r2["phase"] == "spi" and r2["b_count"] >= 350 and len(mem2) == 18
              and addr_ok2 and step_ok2 and bytes2 == P7,
              {"phase": r2["phase"], "b_count": r2["b_count"], "n": len(mem2),
               "got": [f"{b:02x}" for b in bytes2]})
    rep.check("动态 R2：同源寄存器现场——r0=0x41ADC+i、r5=0x41954+i、r6=17-i，上下文同 R1（r10=0x41A5E / r11=0x41A60 / r12=0x41A5B / r15=0x469D0）→ cmd 0x07 载荷 memcpy(a_p2=0x41ADC, RX+2, 18)",
              ok_reg2, {"n": len(sel2),
                        "first": [hex(sel2[0]["regs"].get(k, 0)) for k in (0, 5, 6)] if sel2 else None})

    # ---- R3：方案 B + G1+G2 + reglog 0x0A1798 + stw(0x3F8D0,1)（位图时间线 vs 门求值）----
    r3 = run_case("r124_r3_bitmap", gate=True, stw_addr=0x3F8D0, stw_len=1,
                  reg_pc="0x0A1798", reg_max=16, runtime=46.0,
                  dump={"pc": 0x0A1798, "after": 3000000000, "addr": 0x3F8D0, "len": 4})
    gates3 = [g for g in r3["regs"] if g["pc"] == 0x0A1798]
    bm = [x for x in r3["stw"] if x["addr"] == 0x3F8D0]
    sets3 = [x for x in bm if x["pc"] == 0x0AD0CA]
    bit5_step = next((x["steps"] for x in sets3 if (x["new"] & 0x20)), None)
    bit7_step = next((x["steps"] for x in sets3 if (x["new"] & 0x80)), None)
    final_bm = bm[-1]["new"] if bm else None
    rep.info("R3_bridge", {"phase": r3["phase"], "b_count": r3["b_count"],
                           "gate_steps": [g["steps"] for g in gates3],
                           "bitmap_writes": [(x["pc"], hex(x["old"]), hex(x["new"]), x["steps"]) for x in bm],
                           "final_bitmap": hex(final_bm) if final_bm is not None else None,
                           "dumps": r3["dumps"]})
    rep.check("动态 R3（方案 B + G1+G2 + reglog 0x0A1798 + stw 0x3F8D0 len1）：[0x3F8D0] 经 0x0AD0CA 自然置位到运行末值 0xBE（bit5=0x20 与 bit7=0x80 均置起，两门皆已『武装』）",
              r3["phase"] == "spi" and final_bm == 0xBE and bit5_step is not None and bit7_step is not None,
              {"final": hex(final_bm) if final_bm is not None else None,
               "bit5": bit5_step, "bit7": bit7_step, "bm": [(hex(x["old"]), hex(x["new"])) for x in bm]})
    ok_gate3 = (len(gates3) == 2 and bit5_step is not None
                and all(g["steps"] < bit5_step for g in gates3)
                and all(g["steps"] < bit7_step for g in gates3)
                and final_bm == 0xBE)
    rep.check("动态 R3：门函数 0x0A1798 恰命中 2 次且两次都早于 [0x3F8D0] 首次置起 bit5 / bit7 的写步 → 位图置起后门函数不再被求值（链1/链2 展开拷贝从未执行）",
              ok_gate3, {"gate_steps": [g["steps"] for g in gates3],
                         "bit5": bit5_step, "bit7": bit7_step})

    # ---- R4：方案 B + G1+G2 + stw(0x41A9A,33) + reglog 0x0A1798 ----
    r4 = run_case("r124_r4_order", gate=True, stw_addr=0x41A9A, stw_len=33,
                  reg_pc="0x0A1798", reg_max=16, runtime=48.0)
    mem4 = [x for x in r4["stw"] if x["pc"] == 0x0AD716]
    gates4 = [g for g in r4["regs"] if g["pc"] == 0x0A1798]
    fill_steps = mem4[0]["steps"] if mem4 else None
    ok4 = (r4["phase"] == "spi" and len(mem4) == 33 and len(gates4) == 2
           and fill_steps is not None
           and all(g["steps"] < fill_steps for g in gates4)
           and [x["new"] for x in mem4] == P5)
    rep.info("R4_bridge", {"phase": r4["phase"], "b_count": r4["b_count"],
                           "gate_steps": [g["steps"] for g in gates4],
                           "fill_first_step": fill_steps, "n_fill": len(mem4)})
    rep.check("动态 R4（方案 B + G1+G2 + stw 0x41A9A len33 + reglog 0x0A1798）：同运行内 0x0A1798 命中 2 次且 max(门步) < P5 填充首步（0x41A9A 的 memcpy 写步）→ 载荷到达晚于最后一次门求值",
              ok4, {"gate_steps": [g["steps"] for g in gates4], "fill": fill_steps})

    # ---- R5：负对照 base（无 SPI_GATE）+ G1+G2 + stw(0x41A9A,33) ----
    r5 = run_case("r124_r5_base", gate=False, stw_addr=0x41A9A, stw_len=33, runtime=45.0)
    mem5 = [x for x in r5["stw"] if x["pc"] == 0x0AD716]
    rep.info("R5_bridge", {"phase": r5["phase"], "b_count": r5["b_count"],
                           "n_stw": len(r5["stw"]), "n_memcpy": len(mem5)})
    rep.check("动态 R5（负对照 base 无 SPI_GATE + G1+G2 + stw 0x41A9A len33）：窗口内 0x0AD716（memcpy）0 条写 → cmd 0x05 载荷落入 a_p2 依赖方案 B 的 B→A 链路（非恒真）",
              r5["phase"] == "spi" and len(mem5) == 0,
              {"phase": r5["phase"], "b_count": r5["b_count"], "n_memcpy": len(mem5)})

    out["r1"] = {"phase": r1["phase"], "b_count": r1["b_count"],
                 "n_memcpy": len(mem1), "bytes": bytes1,
                 "reg_first": {str(k): sel1[0]["regs"].get(k) for k in (0, 5, 6, 10, 11, 12, 15)} if sel1 else None}
    out["r2"] = {"phase": r2["phase"], "b_count": r2["b_count"],
                 "n_memcpy": len(mem2), "bytes": bytes2}
    out["r3"] = {"phase": r3["phase"], "b_count": r3["b_count"],
                 "gate_steps": [g["steps"] for g in gates3],
                 "bitmap": [(x["pc"], hex(x["old"]), hex(x["new"]), x["steps"]) for x in bm],
                 "dumps": r3["dumps"]}
    out["r4"] = {"phase": r4["phase"], "b_count": r4["b_count"],
                 "gate_steps": [g["steps"] for g in gates4],
                 "fill_first_step": fill_steps}
    out["r5"] = {"phase": r5["phase"], "b_count": r5["b_count"], "n_memcpy": len(mem5)}


def main():
    rep = Reporter()
    out = {}
    print("== 静态/纯函数核验 ==")
    static_checks(rep)
    print("== 动态核验（真实双机：cmd 0x05/0x07 载荷 → a_p2；状态拷贝链双门与求值时序）==")
    dynamic_checks(rep, out)
    print(f"RESULT: {rep.passed} PASS / {rep.failed} FAIL")
    ART.mkdir(parents=True, exist_ok=True)
    JSON_OUT.write_text(json.dumps({
        "round": 124,
        "source": "KNOWN_ISSUES.md §1 P1 — B->A cmd 0x05/0x07 payload delivery into a_p2 "
                  "([0x41A9A] 33B / [0x41ADC] 18B via memcpy at 0x0AD716 from RX+2) and the "
                  "state-copy chains 0x0A17A8/0x0A1A3A gated by [0x3F8D0] bit5/bit7",
        "passed": rep.passed, "failed": rep.failed,
        "checks": rep.records,
        "dynamic": out,
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0 if rep.failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())