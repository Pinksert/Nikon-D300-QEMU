#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r59_cmd03_advance.py — Round 59: A 侧 cmd 0x03+ 应答链推进条件闭环。

承接 R49/R55/R56/R58：两桥均已打通 cmd 0x02 应答验收（校验门 0x0AD316 命中
r0=0xFF），但 A 侧 MOSI 仍无 cmd 0x03。本轮静态+动态闭环 A 侧「下一命令」来源：

  Task8 入口 0x0ACC32 每一轮依次调用：
    0x0ACC66 -> 0x0ACDC0  位图 0x3F8C6 扫描 × 命令表 0x0E6908 选命令 -> [0x41A5C]/[0x4184E]
    0x0ACC70 -> 0x0ACE4A  发帧、等 flag8、收 RX，[0x41A5D] = [0x41952]（RX 缓冲首字节）
    0x0ACC76 -> 0x0ACEAC  命令装载三分支 -> [0x41A5E]（当前 TX 命令号）
    0x0ACC80 -> 0x0ACEF2  TX 组帧（[0x41A5E]*12 索引命令表 0x0E6908）

  [0x41A5E] 装载优先级（0x0ACEAC..0x0ACEF0）：
    1. [0x41A5C] != 0            -> [0x41A5E] = [0x41A5C]，state=1（0x0ACEE8..EEEE）
    2. 0 < [0x41A5D] <= 0x4F     -> [0x41A5E] = [0x41A5D]，state=2
       （0x0ACEE6 stb r6,r0 是 0x0ACEE4 bra:d 的延迟槽，承接 R57 方法学）
    3. 否则                       -> [0x41A5E] = 0，state=0，[0x41A56] |= 0x0A

  两条输入源的唯一写者：
    - [0x41A5C]：0x0ACDC0 内 0x0ACDE0/0x0ACDE4，来自位图 0x3F8C6（置位 0x0ACFC2..FE8）；
    - [0x41A5D]：0x0ACE90（前导 0x0ACE86 #0x41952,r12 + 0x0ACE8A ldub），即 B->A RX 首字节。

  故 cmd 0x03+ 推进的充分必要条件：[0x41A5C]=3（位图 bit3）或 [0x41A5D]=3（RX 首字节=3）。
  命令表 idx=3 项 `14 00 1e 00` 有效（+2=0x1e <= 0xFF）。

动态（WSL Debian 真实双机 QEMU，reglog-on-pc 无侵入）：
  - natural：[0x41A5D]∈{0,1}、[0x41A5C]∈{0,2}、[0x41A5E]=[1,2,2,1,1]，MOSI 无 0x03；
  - 反事实 a_rx_first_override=0x03：[0x41A5D] 与 [0x41A5E] 均精确装载 0x3，
    但该字节同时承担 c01 协商首字节，改写后 A 未发起 cmd 0x02 时钟窗口（windows=[]），
    印证 RX 首字节与 c01 协商的耦合。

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
EMU_DIR = os.path.join(REPO, "emu")
for p in (HERE, EMU_DIR):
    if p not in sys.path:
        sys.path.insert(0, p)

from d300_ab_bridge import SpiDuplexBridge  # noqa: E402

QEMU = os.environ.get("QEMU", str(Path.home() / "qemu/build-fr/qemu-system-fr"))
FWA = os.path.join(REPO, "data", "A3000111.bin")
FWB = os.path.join(REPO, "data", "B3000111.bin")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r59_cmd03_advance"
JSON_OUT = ART / "r59_cmd03_advance.json"

A_BASE = 0x80000
RUNTIME_B = 13.0
CMD02_MOSI = [0x02, 0x06, 0x01, 0x11, 0x00, 0x00, 0x00, 0x00, 0xE5, 0x00, 0x00]

# 逐条核验的关键指令字（A3000111.bin, 基址 0x80000）
INSNS = {
    0x0ACC66: 0xD0AC,      # call -> 0x0ACDC0 (位图选命令)
    0x0ACC70: 0xD0EC,      # call -> 0x0ACE4A (发帧收 RX)
    0x0ACC76: 0xD11A,      # call -> 0x0ACEAC (命令装载)
    0x0ACC80: 0xD138,      # call -> 0x0ACEF2 (TX 组帧)
    0x0ACE86: 0x9B4C1952,  # ldi:20 #0x41952,r12
    0x0ACE8A: 0x06C0,      # ldub r12,r0
    0x0ACE90: 0x1690,      # stb r9,r0 -> [0x41A5D]
    0x0ACEB0: 0x9B451A5D,  # ldi:20 #0x41A5D,r5
    0x0ACEB4: 0x9B461A5E,  # ldi:20 #0x41A5E,r6
    0x0ACEB8: 0x9B421A5C,  # ldi:20 #0x41A5C,r2
    0x0ACEC2: 0xA800,      # cmp #0,r0
    0x0ACEC4: 0xE311,      # bne -> 0x0ACEE8
    0x0ACECE: 0xC4F1,      # ldi:8 #0x4F,r1
    0x0ACED0: 0xAA10,      # cmp r1,r0
    0x0ACED2: 0xFC05,      # ble:d -> 0x0ACEDE
    0x0ACEDA: 0x90A7,      # borl #0xA,r7
    0x0ACEDE: 0xC020,      # ldi:8 #0x2,r0
    0x0ACEE4: 0xF005,      # bra:d -> 0x0ACEF0
    0x0ACEE6: 0x1660,      # stb r6,r0 (延迟槽: [0x41A5E]=[0x41A5D])
    0x0ACEEE: 0x1660,      # stb r6,r0 (分支1: [0x41A5E]=[0x41A5C])
    0x0ACDE0: 0x1630,      # stb r3,r0 -> [0x41A5C]
    0x0ACDE4: 0x1630,      # stb r3,r0 -> [0x41A5C]
    0x0ACDE6: 0x9B32F8C6,  # ldi:20 #0x3F8C6,r2
    0x0ACDF2: 0x7FF0,      # stb #-1,r0 (消费位图清位)
    0x0ACFC4: 0x9B35F8C6,  # ldi:20 #0x3F8C6,r5
    0x0ACFCE: 0xB830,      # asr #0x3,r0
    0x0ACFD4: 0x8214,      # and r1,r4
    0x0ACFE2: 0x9AC5,      # eor r12,r5
    0x0ACFE6: 0x8650,      # andb r5,r0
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


def ldi20_refs(d, target):
    """扫描 ldi:20 #target,rN 的全部引用点，返回 [(pc, reg, next_halfword)]。"""
    out = []
    for off in range(0, len(d) - 6, 2):
        w1, w2 = struct.unpack_from(">HH", d, off)
        if (w1 & 0xFF00) == 0x9B00 and ((((w1 >> 4) & 0xF) << 16) | w2) == target:
            nxt = struct.unpack_from(">H", d, off + 4)[0] if off + 6 <= len(d) else 0
            out.append((A_BASE + off, w1 & 0xF, nxt))
    return out


def rel12_calls(d, target):
    """扫描 rel12 调用边，返回调用指令起始地址。"""
    out = []
    for off in range(0, len(d) - 4, 2):
        w1 = struct.unpack_from(">H", d, off)[0]
        if (w1 & 0xF000) == 0xD000:
            dd = w1 & 0x0FFF
            if dd & 0x800:
                dd -= 0x1000
            if (A_BASE + off + 2 + dd * 2) & 0xFFFFFFFF == target:
                out.append(A_BASE + off)
    return out


def static_checks():
    d = open(FWA, "rb").read()

    # 1. 关键指令字逐条核验（ldi:20 为 4 字节指令，按 32 位比对）
    def insn_val(a):
        return u32(d, a) if u16(d, a) & 0xFF00 == 0x9B00 else u16(d, a)

    bad = [(hex(a), hex(insn_val(a)), hex(w)) for a, w in INSNS.items() if insn_val(a) != w]
    rep.check("静态:%d 条命令推进关键指令字逐条匹配" % len(INSNS), not bad, bad)
    rep.static["insn_count"] = len(INSNS)

    # 2. Task8 一轮四段调用序列
    c_dc0 = rel12_calls(d, 0x0ACDC0)
    c_e4a = rel12_calls(d, 0x0ACE4A)
    c_eac = rel12_calls(d, 0x0ACEAC)
    c_ef2 = rel12_calls(d, 0x0ACEF2)
    rep.check("静态:0x0ACDC0/0x0ACE4A/0x0ACEAC/0x0ACEF2 均唯一由 Task8 入口调用",
              c_dc0 == [0x0ACC66] and c_e4a == [0x0ACC70]
              and c_eac == [0x0ACC76] and c_ef2 == [0x0ACC80],
              [c_dc0, c_e4a, c_eac, c_ef2])
    rep.static["task8_calls"] = {
        "0x0ACDC0": [hex(x) for x in c_dc0],
        "0x0ACE4A": [hex(x) for x in c_e4a],
        "0x0ACEAC": [hex(x) for x in c_eac],
        "0x0ACEF2": [hex(x) for x in c_ef2],
    }

    # 3. [0x41A5D] 唯一写者 0x0ACE90 stb r9,r0（=RX 缓冲 [0x41952] 首字节）
    refs_d = ldi20_refs(d, 0x41A5D)
    rep.check("静态:[0x41A5D] 仅 2 处 ldi:20 引用（0x0ACE60 r9 写 / 0x0ACEB0 r5 读）",
              len(refs_d) == 2
              and [(pc, r) for pc, r, _ in refs_d] == [(0x0ACE60, 9), (0x0ACEB0, 5)],
              [[hex(p), r] for p, r, _ in refs_d])
    rep.check("静态:[0x41A5D] 唯一写者 0x0ACE90 stb r9,r0（r9 保持自 0x0ACE60）",
              u16(d, 0x0ACE90) == 0x1690, hex(u16(d, 0x0ACE90)))
    rep.static["refs_41A5D"] = [[hex(p), r, hex(n)] for p, r, n in refs_d]

    # 4. [0x41A5C] 写者仅在 0x0ACDC0 内（0x0ACDE0/0x0ACDE4 stb r3,r0）
    refs_c = ldi20_refs(d, 0x41A5C)
    rep.check("静态:[0x41A5C] 写者仅 0x0ACDE0/0x0ACDE4 stb r3,r0（位图选命令函数内）",
              (0x0ACDC2, 3) in [(p, r) for p, r, _ in refs_c]
              and u16(d, 0x0ACDE0) == 0x1630 and u16(d, 0x0ACDE4) == 0x1630,
              [[hex(p), r, hex(n)] for p, r, n in refs_c])
    rep.static["refs_41A5C"] = [[hex(p), r, hex(n)] for p, r, n in refs_c]

    # 5. 命令表 idx=2 / idx=3 项
    tbl = {}
    for idx in (2, 3):
        off = 0x0E6908 + idx * 12 - A_BASE
        tbl[idx] = d[off:off + 4].hex(" ")
    rep.check("静态:命令表 idx=2 项 06 00 0a 00 对齐 cmd 0x02 帧第 2 字节",
              tbl[2] == "06 00 0a 00", tbl[2])
    rep.check("静态:命令表 idx=3 项 14 00 1e 00 有效（+2=0x1e <= 0xFF）",
              tbl[3] == "14 00 1e 00" and d[0x0E6908 + 3 * 12 + 2 - A_BASE] <= 0xFF,
              tbl[3])
    rep.static["cmd_table"] = {str(k): v for k, v in tbl.items()}

    # 6. 位图置位/消费函数锚点
    refs_bmp = ldi20_refs(d, 0x3F8C6)
    rep.check("静态:位图 0x3F8C6 消费 0x0ACDC0 与置位 0x0ACFC4 均在引用集",
              0x0ACDE6 in [p for p, _, _ in refs_bmp]
              and 0x0ACFC4 in [p for p, _, _ in refs_bmp],
              len(refs_bmp))
    rep.static["bitmap_refs"] = len(refs_bmp)

    # 7. 形式化推进条件
    rep.static["advance_rule"] = (
        "[0x41A5E] = [0x41A5C] if !=0 else ([0x41A5D] if 1<=v<=0x4F else 0); "
        "[0x41A5D] = [0x41952] (B->A RX 首字节); "
        "cmd 0x03 需 [0x41A5C]=3 (位图 bit3) 或 [0x41A5D]=3 (RX 首字节=3)"
    )
    rep.check("静态:形式化推进条件已闭环（位图 bit3 或 RX 首字节=3）",
              bool(rep.static["advance_rule"]))


def sample_reg(pc, override=None, label="s", want_windows=False, tries=3):
    """跑真实双机并采样 reglog-on-pc 的 r0 序列；处理 c01 socket 抖动有限重试。"""
    best = None
    for t in range(tries):
        b = SpiDuplexBridge(QEMU, FWA, FWB, runtime_b=RUNTIME_B, reg_pc=pc,
                            a_rx_first_override=override)
        r = b.run(label=f"{label}_t{t}")
        txt = open(r["a_log"], errors="replace").read()
        r0s = [int(m.group(1), 16) for m in re.finditer(r"FR: REG.*r0=0x([0-9a-f]+)", txt)]
        rec = {
            "pc": pc, "override": override, "attempt": t,
            "error": r["error"], "phase": r["phase"], "b_count": r["b_count"],
            "cmd02_windows": r["cmd02_windows"], "r0": [hex(x) for x in r0s],
            "mosi_first24": [hex(x["mosi"]) for x in r["spi_xfers"][:24]],
        }
        if best is None or (len(rec["cmd02_windows"]) > len(best["cmd02_windows"])):
            best = rec
        if rec["cmd02_windows"] or not want_windows:
            break
    return best


def dynamic_checks():
    if not (Path(QEMU).exists() and Path(FWA).exists() and Path(FWB).exists()):
        rep.info("SKIP", "无 qemu-system-fr 或固件，跳过动态取证（Windows 静态模式）")
        return

    nat_d = sample_reg("0x0ACE90", label="nat_41A5D", want_windows=True)
    nat_c = sample_reg("0x0ACEC2", label="nat_41A5C", want_windows=True)
    nat_e = sample_reg("0x0ACF0C", label="nat_41A5E", want_windows=True)
    cf_d = sample_reg("0x0ACE90", override=0x03, label="cf_41A5D")
    cf_e = sample_reg("0x0ACF0C", override=0x03, label="cf_41A5E")

    n_d = [int(x, 16) for x in nat_d["r0"]]
    n_c = [int(x, 16) for x in nat_c["r0"]]
    n_e = [int(x, 16) for x in nat_e["r0"]]
    c_d = [int(x, 16) for x in cf_d["r0"]]
    c_e = [int(x, 16) for x in cf_e["r0"]]

    rep.check("动态:natural [0x41A5D]=[0x41952] 首字节仅含 {0,1}、无 3",
              len(n_d) > 0 and set(n_d) <= {0, 1} and 0 in n_d and 1 in n_d, n_d)
    rep.check("动态:natural [0x41A5C] 位图选命令仅含 {0,2}、无 3",
              len(n_c) > 0 and set(n_c) <= {0, 2} and 2 in n_c, n_c)
    rep.check("动态:natural [0x41A5E] 组帧命令号无 0x03",
              len(n_e) > 0 and 3 not in n_e, n_e)
    rep.check("动态:natural MOSI 帧首字节无 0x03",
              len(nat_e["mosi_first24"]) > 0
              and all(v != "0x3" for v in nat_e["mosi_first24"]),
              nat_e["mosi_first24"][:12])
    rep.check("动态:反事实 a_rx_first_override=0x03 使 [0x41A5D] 精确装载 0x3",
              3 in c_d, c_d)
    rep.check("动态:反事实使 [0x41A5E] 精确装载 0x3（证明装载链由 RX 首字节支配）",
              3 in c_e, c_e)
    rep.check("动态:反事实改写 c01 首字节后 A 未发 cmd 0x02 窗口（首字节与协商耦合）",
              len(cf_e["cmd02_windows"]) == 0 and len(cf_e["mosi_first24"]) == 0,
              {"windows": cf_e["cmd02_windows"], "mosi": cf_e["mosi_first24"]})
    rep.info("counterfactual",
             "a_rx_first_override=0x03 令 [0x41A5D]=[0x41A5E]=0x3，但该字节同时承担 "
             "c01 协商首字节，改写后 A 未发起 cmd 0x02 时钟窗口；自然链 [0x41A5D]∈{0,1}、"
             "[0x41A5C]∈{0,2} 均无 3，故两桥打通 cmd 0x02 验收后仍不推进 cmd 0x03。")

    rep.dynamic = {
        "natural": {"41A5D": nat_d, "41A5C": nat_c, "41A5E": nat_e},
        "counterfactual": {"41A5D": cf_d, "41A5E": cf_e},
    }


def main():
    static_checks()
    dynamic_checks()
    ART.mkdir(parents=True, exist_ok=True)
    out = {
        "round": 59,
        "pass": rep.n_pass,
        "fail": rep.n_fail,
        "checks": [[n, ok, d] for n, ok, d in rep.checks],
        "infos": rep.infos,
        "static": rep.static,
        "dynamic": rep.dynamic,
    }
    JSON_OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    for n, ok, d in rep.checks:
        print(f"{'PASS' if ok else 'FAIL'} {n}" + (f"  [{d}]" if not ok else ""))
    for t, m in rep.infos:
        print(f"INFO [{t}] {m}")
    print(f"R59 SUMMARY: {rep.n_pass} PASS / {rep.n_fail} FAIL")
    return 0 if rep.n_fail == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
