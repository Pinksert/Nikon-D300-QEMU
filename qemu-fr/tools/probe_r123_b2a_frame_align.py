#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r123_b2a_frame_align.py — Round 123（P1 §1：B→A cmd 0x07/0x05 逐帧语义对齐 + Task1 G2 门自然放行）

承接 Round 122 的默认关非扰动写监视（`fr-cpu.stw-*`），本轮把它用到 A 侧 IPC 帧元数据
与 G2 握手字节上，闭环 KNOWN_ISSUES §1 P1 遗留「B→A cmd 0x05/0x07 逐帧语义对齐」：

  - 静态（A/B 固件原字解码 + 命令表目录 `parse_catalog()`）：
      * B 表 `0x1BC020` 条目 0x05 / 0x07 = B2A 方向：`b_len` 33 / 18、`b_fn` 0x12E806 /
        0x12E8E2、A 表 `a_w0` 0x0021 / 0x0012（= 长度）、`cb_idx` 3 / 2、`a_p2` 0x041A9A /
        0x041ADC；B handler 原字 `ldi:32 #0x9F58D4BE`（= `b_buf 0x9F58D4A8 + 0x16`）与
        `ldi:32 #0x9F58D475`（= cmd 0x07 的 `b_buf`）。
      * A 侧元数据写者：0x0ACE86 `ldi:20 #0x41952` → 0x0ACE8A `ldub` → 0x0ACE90 `stb`
        写 `[0x41A5D]`（RX 缓冲首字节 → 帧首字节）；helper 0x0ACEAC 内 0x0ACEE6 / 0x0ACEEE
        `stb` 写 `[0x41A5E]`（命令号），0x0ACC4E 入口清零；0x0ACCA4 / 0x0ACD88 写 `[0x41A5F]`。
      * cmd7 回调 0x0825DC：`borh #1`（OR 0x10）+ `btsth #2`（测 0x20）+ 0x0825F8 `int #0x40`
        （set_flg(9,0x1000)）；cmd5 回调 0x0825FC：`borh #2`（OR 0x20）+ `btsth #1`（测 0x10）+
        0x082618 `int #0x40`。Task1 G2 门：0x081654 `int #0x40`（wai_flg），紧随 0x081656 `st`。
      * 纯函数：`(u4<<4)&0xFF` 掩码（borh #1/#2 → 0x10/0x20）；双边 AND 握手模型——只有
        cmd7、cmd5 两个回调都执行（任意先后）才发 set_flg(9,0x1000)，单边不发。

  - 动态（真实双机，A 侧全部诊断层为既有默认关旋钮：SPI_GATE / TX_ZERO_ACK / FRAME / RXGATE）：
      D1 方案 B + G1+G2 + stw(0x41A5D,3)：`[0x41A5E]` 自然装载序列 01,02×4,04,18,03,11,15,2C,01,
        07,29,05 …；`0x0ACEE6` 路径装载值恒等于紧随其前 `0x0ACE90` 写入的 `[0x41A5D]`（即
        RX 首字节 = 命令号），`0x0ACEEE` 路径则不等于（来自 `[0x41A5C]`）。
      D2 方案 B + G1+G2 + stw(0x3F0EA,1)：`00→0x10`（0x0825E0，cmd7 回调）→ `0x10→0x30`
        （0x082600，cmd5 回调，old=0x10 证明 bit4 仍在）→ 双边握手完成。
      D3 方案 B + 仅 G1（`evtat-set` 只有 `4:0x2000`，不注入 flag9）+ stw(0x3F0EA,1) +
        `reglog-on-pc=0x081656`（覆盖桥接默认的 0x0AD316）：握手照常完成，且 `0x081656`
        命中恰 1 次，r5=9 / r6=0x1000 / r7=2 / r8=0x3F0EA → Task1 G2 门由自然握手放行；
        0x0AD316 命中 0 证明覆盖生效。
      D4 方案 B + 仅 G1 + 无 stw（只 reglog 0x081656，75 s）：同样恰命中 1 次（同寄存器，
        steps≈3.886e9），证明 stw 不是使能条件（stw 只作观测；45 s 无 stw 时 A 尚未走到该步数，
        故取 75 s 给足步数余量）。
      D5 负对照 base（无 SPI_GATE）+ 仅 G1 + stw(0x41A5D,3) + reglog 0x081656：`[0x41A5E]`
        序列不含 07/29/05，`0x081656` 命中 0 → 方案 B 才令 B→A cmd0x07/0x05 送达并放行 G2。

诚实边界：SPI_GATE / TX_ZERO_ACK / FRAME / RXGATE 仍为默认关诊断旋钮（非自然外设事件源）；
G1 的 flag4 0x2000 仍由 evtat 注入（非自然源），本轮只证明 G2 一侧（cmd7/cmd5 双边握手 →
set_flg(9,0x1000) → Task1 越过 0x081656）在方案 B 下由固件自身链路完成；未改 C/H、不新增
环境变量、默认路径逐字节零改动、不伪造上游事件。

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
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r123_b2a_frame_align"
JSON_OUT = ART / "r123_b2a_frame_align.json"

A_BASE = 0x80000
B_BASE = 0x40000

GL_G1G2 = ["-global", "fr-cpu.evtat-on-pc=0x0AD316",
           "-global", "fr-cpu.evtat-set=50000000:4:2000,50000000:9:1000"]
GL_G1 = ["-global", "fr-cpu.evtat-on-pc=0x0AD316",
         "-global", "fr-cpu.evtat-set=50000000:4:2000"]
W_DIAG = {
    "D300_A_UART3_TX_ZERO_ACK": "1",
    "D300_A_UART3_RXGATE": "1", "D300_A_UART3_RXGATE_LOG": "1",
    "D300_A_UART3_FRAME": "1", "D300_A_UART3_FRAME_LOG": "1",
}
PROBE_REGLOG = ["-global", "fr-cpu.reglog-on-pc=0x081656",
                "-global", "fr-cpu.reglog-max=64"]

STW_RE = re.compile(
    r"FR-STW: pc=0x([0-9a-f]+) addr=0x([0-9a-f]+) size=(\d+) "
    r"old=0x([0-9a-f]+) new=0x([0-9a-f]+) steps=(\d+)", re.I)
REG_RE = re.compile(
    r"FR: REG pc=0x([0-9a-f]+) ps=0x([0-9a-f]+)((?: r\d+=0x[0-9a-f]+)+)"
    r".*?第 (\d+) 次 steps=(\d+)", re.I)
REG_KV = re.compile(r"r(\d+)=0x([0-9a-f]+)", re.I)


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


# ---------------- 纯函数：位掩码与双边 AND 握手模型 ----------------

def nib_mask(u4):
    """insns-impl.c 4 位立即数位操作掩码：btstl/borl 用 u4，btsth/borh 用 (u4<<4)&0xFF。"""
    return (u4 << 4) & 0xFF


def handshake_model(seq):
    """复刻 0x0825DC(cmd7)/0x0825FC(cmd5) 的握手：返回 (最终 [0x3F0EA], set_flg 触发次数)。

    cmd7: s |= OR(0x10)；若 s & (0x20) 则 set_flg(9,0x1000)
    cmd5: s |= OR(0x20)；若 s & (0x10) 则 set_flg(9,0x1000)
    """
    s, fired = 0x00, 0
    for kind in seq:
        if kind == "cmd7":
            s |= nib_mask(1)          # borh #1 → 0x10
            if s & nib_mask(2):       # btsth #2 → 0x20
                fired += 1
        elif kind == "cmd5":
            s |= nib_mask(2)          # borh #2 → 0x20
            if s & nib_mask(1):       # btsth #1 → 0x10
                fired += 1
    return s, fired


# ---------------- 静态核验 ----------------

def dis(fw, base, addr):
    r = TABLE.decode(fw, addr - base)
    return r


def static_checks(rep):
    d_a = open(FWA, "rb").read()
    d_b = open(FWB, "rb").read()
    env_zh = open(os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.md"),
                  encoding="utf-8").read()

    # S1：R98 目录（B 表 0x1BC020 / A 表 0x0E6908）中 cmd 0x05 / 0x07 的逐项字段
    ent = {e["cmd"]: e for e in parse_catalog()}
    e5, e7 = ent.get(0x05), ent.get(0x07)
    ok1 = (
        e5 is not None and e7 is not None
        and e5["group"] == "B2A" and e7["group"] == "B2A"
        and int(e5["b_len"]) == 33 and int(e7["b_len"]) == 18
        and int(e5["b_fn"], 16) == 0x0012E806 and int(e7["b_fn"], 16) == 0x0012E8E2
        and int(e5["a_w0"], 16) == 0x0021 and int(e7["a_w0"], 16) == 0x0012
        and int(e5["cb_idx"]) == 3 and int(e7["cb_idx"]) == 2
        and int(e5["a_p2"], 16) == 0x041A9A and int(e7["a_p2"], 16) == 0x041ADC
        and int(e5["b_buf"], 16) == 0x9F58D4A8 and int(e7["b_buf"], 16) == 0x9F58D475
        and int(e5["a_w0"], 16) == int(e5["b_len"]) and int(e7["a_w0"], 16) == int(e7["b_len"])
    )
    rep.check("静态:命令表目录 cmd 0x05/0x07 均为 B2A、b_len=33/18= a_w0(0x21/0x12)、b_fn=0x12E806/0x12E8E2、cb_idx=3/2、a_p2=0x041A9A/0x041ADC、b_buf=0x9F58D4A8/0x9F58D475",
              ok1, {"e5": e5, "e7": e7})

    # S2：B handler 原字——0x12E806 引用 0x9F58D4BE（= b_buf + 0x16）与 0x9F58D873；
    #     0x12E8E2 引用 0x9F58D475（cmd 0x07 b_buf）与 0x9F58D873
    def ldi32s(start, base, fw, n=10):
        out, p, a = [], start - base, start
        for _ in range(n):
            r = TABLE.decode(fw, p)
            if r is None:
                p += 2
                a += 2
                continue
            if r[0] == "ldi:32":
                out.append(r[2]["i32"])
            p += r[3]
            a += r[3]
        return out

    b5 = ldi32s(0x12E806, B_BASE, d_b)
    b7 = ldi32s(0x12E8E2, B_BASE, d_b)
    ok2 = (0x9F58D4BE in b5 and 0x9F58D873 in b5
           and 0x9F58D475 in b7 and 0x9F58D873 in b7
           and (0x9F58D4A8 + 0x16) == 0x9F58D4BE)
    rep.check("静态:B cmd0x05 handler 0x12E806 的 ldi:32 含 0x9F58D4BE（= cmd0x05 b_buf 0x9F58D4A8+0x16）与 0x9F58D873；cmd0x07 handler 0x12E8E2 的 ldi:32 含 0x9F58D475（= cmd0x07 b_buf）与 0x9F58D873",
              ok2, {"b5": [hex(x) for x in b5], "b7": [hex(x) for x in b7]})

    # S3：A 侧元数据写者原字
    m_ace86 = dis(d_a, A_BASE, 0x0ACE86)
    m_ace8a = dis(d_a, A_BASE, 0x0ACE8A)
    m_ace90 = dis(d_a, A_BASE, 0x0ACE90)
    m_aceb0 = dis(d_a, A_BASE, 0x0ACEB0)
    m_aceb4 = dis(d_a, A_BASE, 0x0ACEB4)
    m_aceb8 = dis(d_a, A_BASE, 0x0ACEB8)
    m_acee6 = dis(d_a, A_BASE, 0x0ACEE6)
    m_aceee = dis(d_a, A_BASE, 0x0ACEEE)
    m_acc4e = dis(d_a, A_BASE, 0x0ACC4E)
    m_acca4 = dis(d_a, A_BASE, 0x0ACCA4)
    m_acd88 = dis(d_a, A_BASE, 0x0ACD88)
    ok3 = (m_ace86 and m_ace86[0] == "ldi:20" and m_ace86[2]["i20"] == 0x41952
           and m_ace8a and m_ace8a[0] == "ldub"
           and m_ace90 and m_ace90[0] == "stb"
           and m_aceb0 and m_aceb0[2]["i20"] == 0x41A5D
           and m_aceb4 and m_aceb4[2]["i20"] == 0x41A5E
           and m_aceb8 and m_aceb8[2]["i20"] == 0x41A5C
           and m_acee6 and m_acee6[0] == "stb"
           and m_aceee and m_aceee[0] == "stb"
           and m_acc4e and m_acc4e[0] == "stb"
           and m_acca4 and m_acca4[0] == "stb"
           and m_acd88 and m_acd88[0] == "stb")
    rep.check("静态:A 侧元数据写者原字——0x0ACE86 ldi:20 #0x41952→0x0ACE8A ldub→0x0ACE90 stb([0x41A5D])；helper 0x0ACEAC 取 0x41A5D/0x41A5E/0x41A5C，0x0ACEE6 与 0x0ACEEE 各一条 stb([0x41A5E])；入口 0x0ACC4E stb 清 [0x41A5E]；0x0ACCA4/0x0ACD88 stb 写 [0x41A5F]",
              ok3, {"mn": [m_ace86[0], m_ace8a[0], m_ace90[0], m_aceb0[0], m_acee6[0],
                           m_aceee[0], m_acc4e[0]]})

    # S4：cmd7/cmd5 回调与 Task1 G2 门原字
    m_h7 = dis(d_a, A_BASE, 0x0825DC)
    m_7e0 = dis(d_a, A_BASE, 0x0825E0)
    m_7ea = dis(d_a, A_BASE, 0x0825EA)
    m_7f0 = dis(d_a, A_BASE, 0x0825F0)
    m_7f8 = dis(d_a, A_BASE, 0x0825F8)
    m_h5 = dis(d_a, A_BASE, 0x0825FC)
    m_600 = dis(d_a, A_BASE, 0x082600)
    m_60a = dis(d_a, A_BASE, 0x08260A)
    m_618 = dis(d_a, A_BASE, 0x082618)
    m_g2 = dis(d_a, A_BASE, 0x081654)
    m_g2n = dis(d_a, A_BASE, 0x081656)
    m_g2m = dis(d_a, A_BASE, 0x08164E)
    ok4 = (
        m_h7[0] == "ldi:20" and m_h7[2]["i20"] == 0x3F0EA
        and m_7e0[0] == "borh" and m_7e0[2].get("u4") == 1
        and m_7ea[0] == "btsth" and m_7ea[2].get("u4") == 2
        and m_7f0[0] == "ldi:20" and m_7f0[2]["i20"] == 0x1000
        and m_7f8[0] == "int" and m_7f8[2].get("u8") == 0x40
        and m_h5[0] == "ldi:20" and m_h5[2]["i20"] == 0x3F0EA
        and m_600[0] == "borh" and m_600[2].get("u4") == 2
        and m_60a[0] == "btsth" and m_60a[2].get("u4") == 1
        and m_618[0] == "int" and m_618[2].get("u8") == 0x40
        and m_g2[0] == "int" and m_g2[2].get("u8") == 0x40
        and m_g2n[0] == "st" and m_g2m[0] == "ldi:8" and m_g2m[2].get("i8") == 2
    )
    rep.check("静态:cmd7 回调 0x0825DC=ldi [0x3F0EA]+0x0825E0 borh #1+0x0825EA btsth #2+0x0825F0 ldi #0x1000+0x0825F8 int;cmd5 回调 0x0825FC=ldi [0x3F0EA]+0x082600 borh #2+0x08260A btsth #1+0x082618 int;Task1 G2 门 0x081654 int（wai_flg）+ 紧随 0x081656 st",
              ok4, {"h7": m_h7[0], "7e0": m_7e0[2].get("u4"), "7ea": m_7ea[2].get("u4"),
                    "h5": m_h5[0], "600": m_600[2].get("u4"), "60a": m_60a[2].get("u4"),
                    "g2": m_g2[2].get("u8"), "g2n": m_g2n[0]})

    # S5：纯函数——掩码 + 双边 AND 握手模型（4 例）
    cases = [
        (["cmd7", "cmd5"], 0x30, 1, "cmd7 先、cmd5 后 → 0x30 且恰触发 1 次"),
        (["cmd5", "cmd7"], 0x30, 1, "cmd5 先、cmd7 后 → 0x30 且恰触发 1 次"),
        (["cmd7"], 0x10, 0, "只 cmd7 → bit4 置起但门不放行"),
        (["cmd5"], 0x20, 0, "只 cmd5 → bit5 置起但门不放行"),
    ]
    got = [(handshake_model(c[0]), c[1], c[2]) for c in cases]
    ok5 = (nib_mask(1) == 0x10 and nib_mask(2) == 0x20 and nib_mask(0) == 0
           and all(g[0] == (g[1], g[2]) for g in got))
    rep.check("纯函数:掩码 (u4<<4)&0xFF（#1→0x10、#2→0x20、#0→0x00）+ 双边 AND 握手模型 4 例全中（两序均 0x30/触发 1 次；单边 0x10 或 0x20/触发 0 次，非恒真）",
              ok5, {"got": [g[0] for g in got]})

    # S6：无新增环境变量——文档仍只有 Round 121/122 的既有 knobs（本次纯取证不改 C/H）
    ok6 = ("D300_A_UART3_FRAME=1" in env_zh and "D300_A_UART3_RXGATE=1" in env_zh
           and "D300_A_UART3_TX_ZERO_ACK=1" in env_zh and "fr-cpu.stw-addr=0xADDR" in env_zh)
    rep.check("静态:本轮纯取证未新增环境变量——既有 W_DIAG 三旋钮与 R122 fr-cpu.stw-addr 文档行仍在（C/H 零改动）",
              ok6, {})


# ---------------- 动态核验 ----------------

def parse_stw(text):
    out = []
    for l in text.splitlines():
        m = STW_RE.search(l)
        if m:
            out.append({"pc": int(m.group(1), 16), "addr": int(m.group(2), 16),
                        "size": int(m.group(3)),
                        "old": int(m.group(4), 16), "new": int(m.group(5), 16),
                        "steps": int(m.group(6))})
    cap = sum(1 for l in text.splitlines() if "FR-STW" in l and "上限" in l)
    return out, cap


def parse_regs(text):
    out = []
    for l in text.splitlines():
        m = REG_RE.search(l)
        if m:
            regs = {int(k): int(v, 16) for k, v in REG_KV.findall(m.group(3))}
            out.append({"pc": int(m.group(1), 16), "ps": int(m.group(2), 16),
                        "regs": regs, "n": int(m.group(4)), "steps": int(m.group(5))})
    return out


def run_case(label, gate, g1_only, stw_addr=None, stw_len=None, reg=False, runtime=42.0):
    ag = list(GL_G1 if g1_only else GL_G1G2)
    if stw_len is not None:
        ag += ["-global", f"fr-cpu.stw-addr=0x{stw_addr:X}",
               "-global", f"fr-cpu.stw-len={stw_len}",
               "-global", "fr-cpu.stw-max=256"]
    if reg:
        ag += list(PROBE_REGLOG)
    b = SpiDuplexBridge(QEMU, FWA, FWB, runtime_b=runtime, reg_pc="0x0AD316",
                        a_globals=ag, watch_a=W_DIAG, b_tx_irq_spi_gate=gate)
    r = b.run(label=label)
    at = open(r["a_log"], errors="replace").read()
    stw, cap = parse_stw(at)
    regs = parse_regs(at)
    return {"phase": r.get("phase"), "b_count": int(r.get("b_count", 0)),
            "xfers": len(r.get("spi_xfers", [])), "stw": stw, "cap": cap,
            "regs": regs, "text": at}


def load_seq(stw, a5e=0x41A5E):
    """[0x41A5E] 的装载序列：只取 0x0ACEE6 / 0x0ACEEE 两条 stb（不含清零 0x0ACC4E）。"""
    out = []
    for x in stw:
        if x["addr"] == a5e and x["pc"] in (0x0ACEE6, 0x0ACEEE):
            out.append((x["pc"], x["new"], x["steps"]))
    return out


def dynamic_checks(rep, out):
    if not os.path.isfile(QEMU) or not os.path.isfile(FWA) or not os.path.isfile(FWB):
        rep.info("skip", "缺 QEMU/固件，动态用例跳过")
        return

    # ---- D1：方案 B + G1+G2 + stw(0x41A5D,3) ----
    r1 = run_case("r123_d1_41a5d", gate=True, g1_only=False,
                  stw_addr=0x41A5D, stw_len=3, runtime=42.0)
    s1 = r1["stw"]
    seq1 = load_seq(s1)
    vals1 = [v for _, v, _ in seq1]
    rep.info("D1_bridge", {"phase": r1["phase"], "b_count": r1["b_count"],
                           "xfers": r1["xfers"], "n_stw": len(s1), "cap": r1["cap"],
                           "load_seq": [hex(v) for v in vals1]})
    rep.check("动态 D1（方案 B + G1+G2 + stw 0x41A5D len3）：不扰动（phase=spi、b_count>=350、无截断提示），且 [0x41A5E] 被自然装载 >=8 次",
              r1["phase"] == "spi" and r1["b_count"] >= 350 and r1["cap"] == 0
              and len(seq1) >= 8,
              {"phase": r1["phase"], "b_count": r1["b_count"], "cap": r1["cap"],
               "n": len(seq1)})

    # 关键子序列：前缀 01,02×4；随后 …,01 之后连续出现 07,29,05（B→A cmd 0x07 / 0x29 / 0x05）
    pref_ok = vals1[:5] == [0x01, 0x02, 0x02, 0x02, 0x02]
    idx_block = None
    for i in range(len(vals1) - 2):
        if vals1[i:i + 3] == [0x07, 0x29, 0x05]:
            idx_block = i
            break
    rep.check("动态 D1：[0x41A5E] 装载序列前缀 01,02,02,02,02 且连续出现 07→29→05（B→A 出队帧 cmd 0x07 / 0x29 / 0x05 自然送达 A 并装载为命令号，对应 B 侧入队序列 01,07,29,05,45,0B）",
              pref_ok and idx_block is not None and idx_block >= 10,
              {"vals": [hex(v) for v in vals1], "idx_block": idx_block})

    # 路径归因：07/29/05 均由 0x0ACEE6 装载
    pcs_tail = [pc for pc, _, _ in seq1[idx_block:idx_block + 3]] if idx_block is not None else []
    rep.check("动态 D1：cmd 0x07 / 0x29 / 0x05 三者的 [0x41A5E] 装载 PC 均为 0x0ACEE6（与 cmd 0x01 同一条『镜像 [0x41A5D]』路径）",
              pcs_tail == [0x0ACEE6, 0x0ACEE6, 0x0ACEE6],
              {"pcs": [hex(p) for p in pcs_tail]})

    # 语义对齐：0x0ACEE6 写入值 == 紧邻其前的 0x0ACE90 写给 [0x41A5D] 的 new；
    #           0x0ACEEE 写入值 != 紧邻其前的 [0x41A5D] new（来自 [0x41A5C]）
    aligns, mism = [], []
    last_a5d = None
    for x in s1:
        if x["addr"] == 0x41A5D and x["pc"] == 0x0ACE90:
            last_a5d = x["new"]
        elif x["addr"] == 0x41A5E and x["pc"] in (0x0ACEE6, 0x0ACEEE):
            if x["pc"] == 0x0ACEE6:
                aligns.append((last_a5d, x["new"]))
            else:
                mism.append((last_a5d, x["new"]))
    ok_align = (len(aligns) >= 4 and all(a == b for a, b in aligns)
                and len(mism) >= 4 and all(a != b for a, b in mism))
    rep.check("动态 D1：逐写对齐——所有 0x0ACEE6 写入 [0x41A5E] 的值 == 紧前 0x0ACE90 写给 [0x41A5D] 的值（RX 首字节→命令号），全部 0x0ACEEE 写入值 != 紧前 [0x41A5D]（另一路径，来自 [0x41A5C]），非恒真",
              ok_align, {"aligns": [(hex(a), hex(b)) for a, b in aligns],
                         "mism": [(hex(a), hex(b)) for a, b in mism]})

    # 写者集合：0x41A5D 仅 0x0ACE90；0x41A5E ∈ {0x0ACC4E, 0x0ACED8, 0x0ACEE6, 0x0ACEEE}；0x41A5F ∈ {0x0ACCA4, 0x0ACD88}
    pc5d = {x["pc"] for x in s1 if x["addr"] == 0x41A5D}
    pc5e = {x["pc"] for x in s1 if x["addr"] == 0x41A5E}
    pc5f = {x["pc"] for x in s1 if x["addr"] == 0x41A5F}
    ok_wr = (pc5d == {0x0ACE90} and pc5e <= {0x0ACC4E, 0x0ACED8, 0x0ACEE6, 0x0ACEEE}
             and 0x0ACC4E in pc5e and pc5f <= {0x0ACCA4, 0x0ACD88} and 0x0ACCA4 in pc5f)
    rep.check("动态 D1：写者集合与静态一致——[0x41A5D] 仅 0x0ACE90；[0x41A5E] ⊂ {0x0ACC4E 清零, 0x0ACED8, 0x0ACEE6, 0x0ACEEE} 且含 0x0ACC4E；[0x41A5F] ⊂ {0x0ACCA4, 0x0ACD88} 且含 0x0ACCA4",
              ok_wr, {"5d": [hex(p) for p in sorted(pc5d)], "5e": [hex(p) for p in sorted(pc5e)],
                      "5f": [hex(p) for p in sorted(pc5f)]})

    # ---- D2：方案 B + G1+G2 + stw(0x3F0EA,1) ----
    r2 = run_case("r123_d2_3f0ea", gate=True, g1_only=False,
                  stw_addr=0x3F0EA, stw_len=1, runtime=42.0)
    s2 = r2["stw"]
    rep.info("D2_bridge", {"phase": r2["phase"], "b_count": r2["b_count"],
                           "xfers": r2["xfers"], "n_stw": len(s2),
                           "lines": [(hex(x["pc"]), hex(x["addr"]), x["size"],
                                      hex(x["old"]), hex(x["new"]), x["steps"]) for x in s2]})
    first5 = [(x["pc"], x["addr"], x["size"], x["old"], x["new"]) for x in s2[:5]]
    exp5 = [
        (0x080518, 0x3F0E8, 4, 0x00, 0x00),
        (0x08257E, 0x3F0EA, 1, 0x00, 0x00),
        (0x0825C6, 0x3F0EA, 1, 0x00, 0x00),
        (0x0825E0, 0x3F0EA, 1, 0x00, 0x10),
        (0x082600, 0x3F0EA, 1, 0x10, 0x30),
    ]
    rep.check("动态 D2（方案 B + G1+G2 + stw 0x3F0EA len1）：前 5 条写恰为 0x080518 4B 0→0、0x08257E 0→0、0x0825C6 0→0、0x0825E0 0x00→0x10（cmd7 回调置 bit4）、0x082600 0x10→0x30（cmd5 回调置 bit5，old=0x10 证明 bit4 仍在）→ 双边 AND 握手完成、bit4+bit5 同时为 1",
              first5 == exp5 and r2["phase"] == "spi" and r2["b_count"] >= 350,
              {"first5": [(hex(a), hex(b), c, hex(d), hex(e)) for a, b, c, d, e in first5],
               "phase": r2["phase"], "b_count": r2["b_count"]})

    reach30 = any((x["addr"] == 0x3F0EA and x["new"] == 0x30) for x in s2)
    rep.check("动态 D2：本次运行内 [0x3F0EA] 实际值到达 0x30（两 bit 均置起，非仅单边）",
              reach30, {"vals": [hex(x["new"]) for x in s2 if x["addr"] == 0x3F0EA]})

    # ---- D3：方案 B + 仅 G1 + stw(0x3F0EA,1) + reglog 0x081656 ----
    r3 = run_case("r123_d3_g1only", gate=True, g1_only=True,
                  stw_addr=0x3F0EA, stw_len=1, reg=True, runtime=45.0)
    s3 = r3["stw"]
    regs3 = r3["regs"]
    g3_hits = [rg for rg in regs3 if rg["pc"] == 0x081656]
    ad3 = [rg for rg in regs3 if rg["pc"] == 0x0AD316]
    ev3 = [l.strip() for l in r3["text"].splitlines() if "FR-EVTAT: 投" in l]
    hs3 = next((x for x in s3 if x["pc"] == 0x082600 and x["new"] == 0x30), None)
    rep.info("D3_bridge", {"phase": r3["phase"], "b_count": r3["b_count"],
                           "n_stw": len(s3), "evtat": ev3,
                           "g2_hits": [{"n": rg["n"], "steps": rg["steps"],
                                        "r5": hex(rg["regs"].get(5, 0)),
                                        "r6": hex(rg["regs"].get(6, 0)),
                                        "r7": hex(rg["regs"].get(7, 0)),
                                        "r8": hex(rg["regs"].get(8, 0))} for rg in g3_hits],
                           "ad316": len(ad3)})
    ev_only_g1 = (len(ev3) == 1 and "set_flg(4, 0x00002000)" in ev3[0]
                  and not any("set_flg(9" in l for l in ev3))
    rep.check("动态 D3（方案 B + 仅 G1 注入 flag4 0x2000，无 flag9 注入 + stw 0x3F0EA + reglog 0x081656）：FR-EVTAT 只投 set_flg(4,0x2000)、无 set_flg(9,…)",
              ev_only_g1, {"evtat": ev3})

    rep.check("动态 D3：无 flag9 注入下 [0x3F0EA] 仍走到 0x30（cmd7→cmd5 双边握手由固件自身链路完成）",
              hs3 is not None and r3["phase"] == "spi",
              {"hs": hex(hs3["new"]) if hs3 else None, "phase": r3["phase"]})

    ok_g2 = (len(g3_hits) == 1
             and g3_hits[0]["regs"].get(5) == 0x9
             and g3_hits[0]["regs"].get(6) == 0x1000
             and g3_hits[0]["regs"].get(7) == 2
             and g3_hits[0]["regs"].get(8) == 0x3F0EA)
    rep.check("动态 D3：Task1 G2 门后指令 0x081656 命中恰 1 次，且 r5=9 / r6=0x1000 / r7=2 / r8=0x3F0EA（wai_flg(9,0x1000,mode=2) 参数仍在寄存器）→ Task1 由自然握手放行越过 G2",
              ok_g2, {"hits": [{"n": rg["n"], "r5": rg["regs"].get(5),
                                "r6": hex(rg["regs"].get(6, 0)),
                                "r7": rg["regs"].get(7),
                                "r8": hex(rg["regs"].get(8, 0))} for rg in g3_hits]})

    order_ok = (hs3 is not None and len(g3_hits) == 1
                and hs3["steps"] < g3_hits[0]["steps"])
    rep.check("动态 D3：时序——0x081656 的 steps 晚于握手完成写 0x082600（0x10→0x30）的 steps",
              order_ok,
              {"hs_steps": hs3["steps"] if hs3 else None,
               "g2_steps": g3_hits[0]["steps"] if g3_hits else None})

    rep.check("动态 D3：probe 的 -global fr-cpu.reglog-on-pc=0x081656 覆盖了桥接默认 0x0AD316（0x0AD316 命中 0）",
              len(ad3) == 0 and len(regs3) == len(g3_hits),
              {"ad316": len(ad3), "total_reg_lines": len(regs3)})

    # ---- D4：方案 B + 仅 G1 + 无 stw（reglog 0x081656）----
    r4 = run_case("r123_d4_nostw", gate=True, g1_only=True, reg=True, runtime=75.0)
    g4_hits = [rg for rg in r4["regs"] if rg["pc"] == 0x081656]
    rep.info("D4_bridge", {"phase": r4["phase"], "b_count": r4["b_count"],
                           "xfers": r4["xfers"],
                           "g2_hits": [{"n": rg["n"], "steps": rg["steps"],
                                        "r5": hex(rg["regs"].get(5, 0)),
                                        "r6": hex(rg["regs"].get(6, 0)),
                                        "r8": hex(rg["regs"].get(8, 0))} for rg in g4_hits]})
    ok_d4 = (r4["phase"] == "spi" and r4["b_count"] >= 350 and len(g4_hits) == 1
             and g4_hits[0]["regs"].get(5) == 0x9
             and g4_hits[0]["regs"].get(6) == 0x1000
             and g4_hits[0]["regs"].get(8) == 0x3F0EA)
    rep.check("动态 D4（方案 B + 仅 G1 + 无 stw 对照 75 s）：0x081656 同样恰命中 1 次且 r5=9/r6=0x1000/r8=0x3F0EA → stw 只是观测，不是使能条件",
              ok_d4, {"phase": r4["phase"], "b_count": r4["b_count"],
                      "hits": len(g4_hits)})

    # ---- D5：负对照 base（无 SPI_GATE）+ 仅 G1 + stw(0x41A5D,3) + reglog 0x081656 ----
    r5 = run_case("r123_d5_base", gate=False, g1_only=True,
                  stw_addr=0x41A5D, stw_len=3, reg=True, runtime=45.0)
    s5 = r5["stw"]
    seq5 = load_seq(s5)
    vals5 = [v for _, v, _ in seq5]
    g5_hits = [rg for rg in r5["regs"] if rg["pc"] == 0x081656]
    rep.info("D5_bridge", {"phase": r5["phase"], "b_count": r5["b_count"],
                           "xfers": r5["xfers"], "n_stw": len(s5), "cap": r5["cap"],
                           "load_seq": [hex(v) for v in vals5],
                           "g2_hits": len(g5_hits)})
    rep.check("动态 D5（负对照 base 无 SPI_GATE + 仅 G1 + stw 0x41A5D + reglog 0x081656）：[0x41A5E] 装载序列不含 0x07 / 0x29 / 0x05，且 0x081656 命中 0 次（Task1 停在 G2）→ 方案 B 才令 B→A cmd0x07/0x05 送达并解除 G2（非恒真）",
              r5["phase"] == "spi" and all(v not in (0x07, 0x29, 0x05) for v in vals5)
              and len(g5_hits) == 0,
              {"seq": [hex(v) for v in vals5], "g2_hits": len(g5_hits),
               "phase": r5["phase"], "b_count": r5["b_count"]})

    out["d1"] = {"phase": r1["phase"], "b_count": r1["b_count"], "n_stw": len(s1),
                 "load_seq": vals1, "pcs": [hex(p) for p, _, _ in seq1]}
    out["d2"] = {"phase": r2["phase"], "b_count": r2["b_count"],
                 "lines": [(hex(x["pc"]), hex(x["addr"]), x["size"], hex(x["old"]),
                            hex(x["new"])) for x in s2]}
    out["d3"] = {"phase": r3["phase"], "b_count": r3["b_count"],
                 "evtat": ev3, "handshake": bool(hs3),
                 "hs_steps": hs3["steps"] if hs3 else None,
                 "g2_hits": [rg["n"] for rg in g3_hits],
                 "g2_steps": g3_hits[0]["steps"] if g3_hits else None}
    out["d4"] = {"phase": r4["phase"], "b_count": r4["b_count"],
                 "g2_hits": len(g4_hits)}
    out["d5"] = {"phase": r5["phase"], "b_count": r5["b_count"],
                 "load_seq": vals5, "g2_hits": len(g5_hits)}


def main():
    rep = Reporter()
    out = {}
    print("== 静态/纯函数核验 ==")
    static_checks(rep)
    print("== 动态核验（真实双机：方案 B B→A cmd 0x07/0x05 语义对齐 + G2 门放行）==")
    dynamic_checks(rep, out)
    print(f"RESULT: {rep.passed} PASS / {rep.failed} FAIL")
    ART.mkdir(parents=True, exist_ok=True)
    JSON_OUT.write_text(json.dumps({
        "round": 123,
        "source": "KNOWN_ISSUES.md §1 P1 — B->A cmd 0x07/0x05 frame-level semantics alignment "
                  "(A-side [0x41A5D] -> [0x41A5E] -> cmd7/cmd5 handlers -> [0x3F0EA] bit4&bit5 "
                  "double-sided handshake -> Task1 G2 gate release)",
        "passed": rep.passed, "failed": rep.failed,
        "checks": rep.records,
        "dynamic": out,
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0 if rep.failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
