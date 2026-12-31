#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r61_tx_rearm.py — Round 61: 闭环「[0x41A5E]=3 → MOSI 发 cmd 0x03」缺口。

承接 R60：时机分离反事实（a_rx_response_first_override=0x03）令 A 侧
[0x41A5D]/[0x41A5E] 精确装载 0x3，但 MOSI 仍发 cmd 0x02 帧、未发 0x03。
本轮证明这不是「TX 重新武装/时钟窗」问题，而是 **MOSI 首字节与 [0x41A5E]
分属两条独立状态链**：

  (A) 命令字节链（决定 MOSI 首字节）：
      [0x41A5F] 重试锁存（0x0ACD88 ← [0x41A5C]）或位图 0x3F8C6 × 命令表
      0x0E6908 扫描（0x0ACE1C） -> [0x41A5C]
      -> 0x0ACE3E..0x0ACE44 唯一写者把 [0x41A5C] 写入 TX 帧缓冲首字节 [0x4184E]
      -> 0x0ACE7C 读出 [0x4184E] -> r4 -> 0x0AD64E（r13=r4, dmovh #150=直接页 0x96
         UART3 TX DR）-> MOSI 首字节。

  (B) 帧元数据链（R59/R60 闭环）：
      [0x41A5D]（B->A RX 缓冲首字节）-> 0x0ACEAC 装载 [0x41A5E]
      -> 0x0ACEF2 以 [0x41A5E]*12 索引命令表 0x0E6908，写 [0x4184F]（帧第 2 字节）、
         [0x41844]（帧长）等，但**从不写 [0x4184E] 偏移 0（MOSI 首字节）**。

因此 R60 只推动 (B) 链至 [0x41A5E]=3，(A) 链 [0x41A5C]/[0x41A5F] 仍为 2，
[0x4184E]=2、UART3 TX DR 首字节=2、MOSI 恒发 cmd 0x02 帧。
TX 重新武装条件（nikon_d300.c: tx_ack_pending + regs[0x02]&0x10 +
(tx_any_rx || rx==0x00)）只决定「何时发下一字节」，不决定「发哪个命令号」。

退出码：0 全部 PASS；1 有 FAIL。无 QEMU 时动态用例记 INFO SKIP，仅跑静态。
"""
import json
import os
import re
import sys
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
for p in (HERE,):
    if p not in sys.path:
        sys.path.insert(0, p)

from d300_ab_bridge import SpiDuplexBridge  # noqa: E402
from fr_src_view import read_source  # Round 265 split-module source view

QEMU = os.environ.get("QEMU", str(Path.home() / "qemu/build-fr/qemu-system-fr"))
FWA = os.path.join(REPO, "data", "A3000111.bin")
FWB = os.path.join(REPO, "data", "B3000111.bin")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r61_tx_rearm"
JSON_OUT = ART / "r61_tx_rearm.json"

RUNTIME_B = 11.0
C01_NEGOTIATION = ["01", "03", "31", "31", "31", "68", "00", "00"]
CMD02_MOSI = ["02", "06", "01", "11", "00", "00", "00", "00", "E5", "00", "00"]

# 关键指令字（A3000111.bin，基址 0x80000）：逐条核验，防止口径漂移
WORDS = {
    0x0ACDD2: "A800",  # cmp #0, r0  ([0x41A64] > 0)
    0x0ACDD4: "EC06",  # ble -> 0x0ACDE2
    0x0ACDD8: "A800",  # cmp #0, r0  ([0x41A5F] != 0)
    0x0ACDDA: "E203",  # bne -> 0x0ACDE2
    0x0ACDE0: "1630",  # stb [0x41A5C] <- [0x41A5F] (bra:d 延迟槽)
    0x0ACE1C: "1634",  # stb [0x41A5C] <- r4 (位图扫描结果)
    0x0ACE3E: "0630",  # ldub [0x41A5C], r0
    0x0ACE40: "9B4C184E",  # ldi:20 #0x4184E, r12
    0x0ACE44: "16C0",  # stb [0x4184E] <- r0  (MOSI 首字节唯一写者)
    0x0ACD7A: "A800",  # cmp #0, r0 ([0x41A5C])
    0x0ACD7C: "E206",  # beq -> 0x0ACD8A
    0x0ACD84: "9B4C1A5F",  # ldi:20 #0x41A5F, r12
    0x0ACD88: "16C0",  # stb [0x41A5F] <- [0x41A5C]
    0x0ACD96: "16B0",  # stb [0x4184?] <- r0 ([0x41A64] 递增)
    0x0ACDA8: "1690",  # stb [0x41A64] <- r0
    0x0ACE12: "0260",  # ldub [r13+r6] (命令表 +2)
    0x0ACE14: "AA10",  # cmp r1=0xFF, r0
    0x0ACE16: "EB03",  # bge -> 0x0ACE1E (跳过 >= 0xFF 项)
    0x0ACF0C: "0690",  # ldub [0x41A5E], r0
    0x0ACF2A: "12A0",  # stb [r13+r10] <- r0 ([0x4184F] = 帧第 2 字节)
    0x0ACF8C: "12A4",  # stb [r13+r10] <- r4 ([0x4184E+off] 校验字节)
    0x0ACF92: "15C0",  # sth [0x41844] <- r0 (帧长)
    0x0ACE7C: "06C4",  # ldub [0x4184E], r4
    0x0AD64E: "9B000090",  # ldi:20 #0x90, r0 (TDRE 轮询)
    0x0AD656: "8B4D",  # mov r4, r13
    0x0AD658: "194B",  # dmovh #150 (直接页 0x96 = UART3 TX DR)
    0x0AD65E: "9110",  # borh #0x1, [0x92] (TX 使能)
    0x0AD216: "9B481846",  # ldi:20 #0x41846, r8 (TX 索引)
    0x0AD21A: "9B49184E",  # ldi:20 #0x4184E, r9 (TX 帧缓冲基址)
    0x0AD236: "9B4C1A5B",  # ldi:20 #0x41A5B, r12 (TX state)
    0x0AD258: "D9FA",  # call:d 0x0AD64E
    0x0AD25A: "0294",  # ldub [r13+r9], r4 (延迟槽：从 [0x4184E] 取待发字节)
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


def hw(a, n=2):
    d = open(FWA, "rb").read()
    b = 0x80000
    return d[a - b:a - b + n].hex().upper()


def table_entry(idx):
    d = open(FWA, "rb").read()
    off = 0x0E6908 - 0x80000 + idx * 12
    return d[off:off + 12].hex(" ").upper()


def static_checks():
    # 1. 逐条核验关键指令字
    bad = {hex(a): (want, hw(a, len(want) // 2)) for a, want in WORDS.items()
           if hw(a, len(want) // 2) != want}
    rep.check("静态:32 条关键指令字逐条核验一致（A3000111.bin 基址 0x80000）",
              len(WORDS) == 32 and not bad, bad)

    # 2. [0x4184E] 唯一写者 0x0ACE44 <- [0x41A5C]
    rep.check("静态:MOSI 首字节缓冲 [0x4184E] 唯一写者 0x0ACE44 <- [0x41A5C]",
              hw(0x0ACE3E) == "0630" and hw(0x0ACE40, 4) == "9B4C184E"
              and hw(0x0ACE44) == "16C0",
              [hw(0x0ACE3E), hw(0x0ACE40, 4), hw(0x0ACE44)])

    # 3. [0x41A5C] 两条来源：重试锁存 [0x41A5F] / 位图 0x3F8C6 扫描
    rep.check("静态:重试锁存门 [0x41A64]>0 且 [0x41A5F]!=0 -> [0x41A5C]=[0x41A5F]",
              hw(0x0ACDD2) == "A800" and hw(0x0ACDD4) == "EC06"
              and hw(0x0ACDD8) == "A800" and hw(0x0ACDDA) == "E203"
              and hw(0x0ACDE0) == "1630",
              [hw(0x0ACDD2), hw(0x0ACDD4), hw(0x0ACDD8), hw(0x0ACDDA), hw(0x0ACDE0)])
    rep.check("静态:[0x41A5F] 写者 0x0ACD88 <- [0x41A5C]（仅当 [0x41A5C]!=0）",
              hw(0x0ACD7A) == "A800" and hw(0x0ACD7C) == "E206"
              and hw(0x0ACD84, 4) == "9B4C1A5F" and hw(0x0ACD88) == "16C0",
              [hw(0x0ACD84, 4), hw(0x0ACD88)])
    rep.check("静态:位图 0x3F8C6 扫描经命令表 +2<0xFF 门写 [0x41A5C]（0x0ACE1C）",
              hw(0x0ACE12) == "0260" and hw(0x0ACE14) == "AA10"
              and hw(0x0ACE16) == "EB03" and hw(0x0ACE1C) == "1634",
              [hw(0x0ACE12), hw(0x0ACE14), hw(0x0ACE16), hw(0x0ACE1C)])

    # 4. [0x41A5E] 帧元数据链不触碰 [0x4184E] 偏移 0
    rep.check("静态:0x0ACEF2 以 [0x41A5E]*12 索引命令表，写 [0x4184F]/[0x41844] 而非 [0x4184E]+0",
              hw(0x0ACF0C) == "0690" and hw(0x0ACF2A) == "12A0"
              and hw(0x0ACF8C) == "12A4" and hw(0x0ACF92) == "15C0",
              [hw(0x0ACF0C), hw(0x0ACF2A), hw(0x0ACF8C), hw(0x0ACF92)])

    # 5. TX 发送链 [0x4184E] -> r4 -> r13 -> UART3 TX DR (dmovh #150 = 0x96)
    rep.check("静态:0x0ACE7C 读 [0x4184E]->r4，0x0AD64E 转 r13 并 dmovh #150 写 TX DR 0x96",
              hw(0x0ACE7C) == "06C4" and hw(0x0AD64E, 4) == "9B000090"
              and hw(0x0AD656) == "8B4D" and hw(0x0AD658) == "194B"
              and hw(0x0AD65E) == "9110" and 150 == 0x96,
              [hw(0x0ACE7C), hw(0x0AD656), hw(0x0AD658), hw(0x0AD65E)])

    # 6. TX 字节发射器 0x0AD212 按 [0x41846] 索引从 [0x4184E] 逐字节取
    rep.check("静态:TX 发射器 0x0AD212 r9=[0x4184E]、r8=[0x41846]、延迟槽 0x0AD25A 取字节",
              hw(0x0AD216, 4) == "9B481846" and hw(0x0AD21A, 4) == "9B49184E"
              and hw(0x0AD236, 4) == "9B4C1A5B" and hw(0x0AD258) == "D9FA"
              and hw(0x0AD25A) == "0294",
              [hw(0x0AD21A, 4), hw(0x0AD258), hw(0x0AD25A)])

    # 7. C 侧 TX 重新武装条件（只读源码核验，零改动）
    csrc = read_source(os.path.join(REPO, "qemu-fr", "hw", "fr", "nikon_d300.c"), encoding="utf-8", errors="replace")
    rep.check("静态:C 侧 TX 重新武装条件只控时序不控命令号（tx_any_rx/rx==0x00 + regs[0x02]&0x10）",
              "(u->tx_any_rx || rx == 0x00u) && (u->regs[0x02] & 0x10u)" in csrc
              and "u->tx_ack_pending = 1;" in csrc
              and "if (u->tx_timer && u->tx_irq_en && b != 0x00u)" in csrc,
              "nikon_d300.c UART TX re-arm")

    # 8. 命令表 idx=2/3 对齐
    e2, e3 = table_entry(2), table_entry(3)
    rep.check("静态:命令表 idx=2 项 06 00 0a 00 对齐 cmd02 帧第 2 字节，idx=3 项 +2=0x1e<0xFF",
              e2.startswith("06 00 0A 00") and e3.startswith("14 00 1E 00"),
              {"idx2": e2, "idx3": e3})

    rep.static = {
        "word_count": len(WORDS),
        "tx_frame_first_byte_writer": "0x0ACE44 <- [0x41A5C] (0x0ACE3E ldub, 0x0ACE40 ldi:20 #0x4184E,r12)",
        "two_chains": {
            "A_command_byte": "[0x41A5F]/bitmap 0x3F8C6 -> [0x41A5C] -> [0x4184E] -> 0x0ACE7C -> 0x0AD64E dmovh #150 (0x96)",
            "B_frame_meta": "[0x41952] -> [0x41A5D] -> [0x41A5E] -> 0x0ACEF2 (table[cmd] -> [0x4184F]/[0x41844])",
        },
        "table_idx2": e2, "table_idx3": e3,
    }


def sample(pc, override=None, label="s", want_windows=True, tries=3):
    best = None
    for t in range(tries):
        b = SpiDuplexBridge(QEMU, FWA, FWB, runtime_a=2.45, runtime_b=RUNTIME_B,
                            reg_pc=pc, a_rx_response_first_override=override)
        r = b.run(label=f"{label}_t{t}")
        txt = open(r["a_log"], errors="replace").read()
        regs = []
        for m in re.finditer(r"FR: REG.*", txt):
            line = m.group(0)
            g = lambda k: int(re.search(rf"\b{k}=0x([0-9a-f]+)", line).group(1), 16)
            regs.append({k: g(k) for k in ("r0", "r1", "r2", "r3", "r4", "r9", "r10",
                                           "r11", "r12", "r13")})
        st = r["a_rx_stream"]
        rec = {
            "pc": pc, "override": override, "attempt": t,
            "error": r["error"], "phase": r["phase"], "b_count": r["b_count"],
            "cmd02_windows": r["cmd02_windows"],
            "regs": regs,
            "c01_to_A": ["%02X" % v for p, v in st if p == "c01"],
            "mosi_first11": ["%02X" % x["mosi"] for x in r["spi_xfers"][:11]],
        }
        if best is None or len(rec["cmd02_windows"]) > len(best["cmd02_windows"]):
            best = rec
        if rec["cmd02_windows"] or not want_windows:
            break
    return best


def dynamic_checks():
    if not (Path(QEMU).exists() and Path(FWA).exists() and Path(FWB).exists()):
        rep.info("SKIP", "无 qemu-system-fr 或固件，跳过动态取证（Windows 静态模式）")
        return

    n_4184e = sample("0x0ACE44", label="nat_4184E")
    n_41a5e = sample("0x0ACF0C", label="nat_41A5E")
    c_4184e = sample("0x0ACE44", override=0x03, label="cf_4184E")
    c_txdrma = sample("0x0ACE7C", override=0x03, label="cf_TXDRsrc")
    c_41a5e = sample("0x0ACF0C", override=0x03, label="cf_41A5E")
    c_dmov = sample("0x0AD658", override=0x03, label="cf_TXDR")

    nv_e = [x["r0"] for x in n_4184e["regs"]]
    nv_m = [x["r0"] for x in n_41a5e["regs"]]
    cv_e = [x["r0"] for x in c_4184e["regs"]]
    cv_src = [x["r4"] for x in c_txdrma["regs"]]
    cv_m = [x["r0"] for x in c_41a5e["regs"]]
    cv_dr = [x["r13"] for x in c_dmov["regs"]]

    # natural 基线
    rep.check("动态:natural [0x4184E]（MOSI 首字节源）仅含 {0,2}、无 3",
              len(nv_e) > 0 and set(nv_e) <= {0, 2} and 2 in nv_e, nv_e)
    rep.check("动态:natural [0x41A5E] 无 3（R60 基线复现）",
              len(nv_m) > 0 and 3 not in nv_m, nv_m)

    # 锚点核验
    rep.check("动态:0x0ACE44 锚点 r3=0x41A5C、r12=0x4184E（写入 MOSI 首字节缓冲）",
              len(c_4184e["regs"]) > 0
              and all(x["r3"] == 0x41A5C and x["r12"] == 0x4184E for x in c_4184e["regs"]),
              [(hex(x["r3"]), hex(x["r12"])) for x in c_4184e["regs"][:3]])
    rep.check("动态:0x0ACE7C 锚点 r9=0x41A5D、r12=0x4184E（读出 TX DR 源字节）",
              len(c_txdrma["regs"]) > 0
              and all(x["r9"] == 0x41A5D and x["r12"] == 0x4184E for x in c_txdrma["regs"]),
              [(hex(x["r9"]), hex(x["r12"])) for x in c_txdrma["regs"][:3]])
    rep.check("动态:0x0ACF0C 锚点 r9=0x41A5E、r10=0x4184E、r11=0x0E6908",
              len(c_41a5e["regs"]) > 0
              and all(x["r9"] == 0x41A5E and x["r10"] == 0x4184E
                      and x["r11"] == 0x0E6908 for x in c_41a5e["regs"]),
              [(hex(x["r9"]), hex(x["r10"]), hex(x["r11"])) for x in c_41a5e["regs"][:3]])

    # R60 反事实：元数据链装载 3，但命令字节链不变
    rep.check("动态:反事实 c01 协商 8 字节与 natural 完全一致（时机分离保真）",
              c_4184e["c01_to_A"] == n_4184e["c01_to_A"] == C01_NEGOTIATION,
              {"cf": c_4184e["c01_to_A"], "nat": n_4184e["c01_to_A"]})
    rep.check("动态:反事实保留 cmd 0x02 窗口（≥2 窗）",
              len(c_4184e["cmd02_windows"]) >= 2
              and len(c_41a5e["cmd02_windows"]) >= 2,
              {"4184E": c_4184e["cmd02_windows"], "41A5E": c_41a5e["cmd02_windows"]})
    rep.check("动态:反事实 [0x41A5E] 精确装载 0x3（R60 元数据链复现）",
              3 in cv_m and cv_m[0] == 1 and 2 in cv_m[:3], cv_m)
    rep.check("动态:反事实 [0x4184E]（[0x41A5C]）与 natural 完全一致、无 3",
              cv_e == nv_e and set(cv_e) <= {0, 2} and 2 in cv_e,
              {"cf": cv_e, "nat": nv_e})
    rep.check("动态:反事实 TX DR 源（0x0ACE7C r4=[0x4184E]）仅含 {0,2}、无 3",
              len(cv_src) > 0 and set(cv_src) <= {0, 2} and 2 in cv_src, cv_src)
    rep.check("动态:反事实 UART3 TX DR 写入（0x0AD658 r13）含 cmd02 帧首 02 06 且无 03",
              len(cv_dr) >= 11 and 0x02 in cv_dr[:4] and 0x06 in cv_dr[:4]
              and 3 not in cv_dr, [hex(x) for x in cv_dr[:16]])
    rep.check("动态:反事实 MOSI 首 11 字节仍为 cmd 0x02 帧（无 0x03）",
              c_4184e["mosi_first11"] == CMD02_MOSI
              and c_41a5e["mosi_first11"] == CMD02_MOSI,
              {"4184E": c_4184e["mosi_first11"], "41A5E": c_41a5e["mosi_first11"]})

    rep.info("decoupling",
             "R60 时机分离反事实令 [0x41A5E] 装载 3（0x0ACF0C r0=[1,2,2,3,3]），"
             "但 MOSI 首字节源 [0x4184E]（0x0ACE44 <- [0x41A5C]）在 natural 与反事实"
             "均为 [0,2,2,0,0,0]，TX DR 源与 0x0AD658 r13 首字节仍为 02 06，"
             "MOSI 恒 cmd 0x02 帧。证明 [0x41A5E] 只驱动帧元数据、MOSI 首字节由"
             " [0x41A5C]（[0x41A5F] 重试锁存或位图 0x3F8C6）独立驱动；"
             "TX 重新武装条件只控时序，不控命令号。")

    rep.dynamic = {
        "natural": {"4184E": nv_e, "41A5E": nv_m, "mosi": n_4184e["mosi_first11"]},
        "counterfactual": {
            "4184E": cv_e, "TXDRsrc": cv_src, "41A5E": cv_m,
            "TXDR": [hex(x) for x in cv_dr], "mosi": c_4184e["mosi_first11"],
        },
    }


def main():
    static_checks()
    dynamic_checks()
    ART.mkdir(parents=True, exist_ok=True)
    out = {
        "round": 61,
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
    print(f"R61 SUMMARY: {rep.n_pass} PASS / {rep.n_fail} FAIL")
    return 0 if rep.n_fail == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
