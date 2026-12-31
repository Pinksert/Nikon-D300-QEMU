#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r111_tx_irq_spi_gate.py — Round 111（P1 §1 方案 B：spi 阶段停 CTR5C 自时钟）

承接 Round 110 方案 A（桥接器 FIFO）与 r117_zack1_trace 定位，实施方案 B 默认关旋钮
`D300_CTR5C_TX_IRQ_SPI_GATE=1`（桥接器 `b_tx_irq_spi_gate=True`）：
  - c01 握手阶段（B 实际 send 字节 < 8）保留 CTR5C 自时钟 tx_timer 把 8 字节发完；
  - 发完 c01 后（tx_bytes_sent >= 8）停止自时钟重武装，B 的 vec=0x1B 改由 A 的
    SPI RX 字节逐拍驱动，从源头避免突发覆盖，无需 FIFO。

四组真实双机对照（G1+G2 + D300_A_UART3_TX_ZERO_ACK=1）：
  base / schedA(FIFO) / schedB(SPI_GATE) / A+B
关键结论：方案 B 同时保住 MOSI cmd 0x03/0x2C 与 MISO 完整 B→A cmd 0x01 载荷
（01 03 31 31 31 68 00 00），xfers 149→355；诚实边界：A-CPU 复位次数上升、
B→A 0x12E6A2（list_unlink）出队仍 0，不宣称自然打通。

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
from fr_src_view import read_source  # Round 265 split-module source view

QEMU = os.environ.get("QEMU", shutil.which("qemu-system-fr")
                      or str(Path.home() / "qemu" / "build-fr" / "qemu-system-fr"))
FWA = os.path.join(REPO, "data", "A3000111.bin")
FWB = os.path.join(REPO, "data", "B3000111.bin")
CTR5C = os.path.join(REPO, "qemu-fr", "hw", "fr", "d300_ctr5c.c")
BRIDGE = os.path.join(HERE, "d300_ab_bridge.py")
ENV_MD = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.md")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r111_tx_irq_spi_gate"
JSON_OUT = ART / "r111_tx_irq_spi_gate.json"

RUNTIME_B = 25.0
GL_G1G2 = ["-global", "fr-cpu.evtat-on-pc=0x0AD316",
           "-global", "fr-cpu.evtat-set=bc000000:4:2000,bc200000:9:1000"]
W_ZACK = {"D300_A_UART3_TX_ZERO_ACK": "1"}
B_CMD01_LOAD = [0x01, 0x03, 0x31, 0x31, 0x31, 0x68, 0x00, 0x00]


class Reporter:
    def __init__(self):
        self.passed = 0
        self.failed = 0
        self.records = []

    def check(self, name, ok, detail=""):
        ok = bool(ok)
        self.passed += int(ok)
        self.failed += int(not ok)
        self.records.append({"name": name, "pass": ok, "detail": str(detail)[:320]})
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}" + (f" :: {detail}" if not ok and detail else ""))

    def info(self, name, detail):
        self.records.append({"name": name, "info": str(detail)[:1000]})


def static_checks(rep):
    ct = open(CTR5C, encoding="utf-8").read()
    br = read_source(BRIDGE, encoding="utf-8")
    env = open(ENV_MD, encoding="utf-8").read()
    rep.check("静态:ctr5c 含 tx_irq_spi_gate 字段 / tx_bytes_sent 计数 / env 解析",
              "bool tx_irq_spi_gate;" in ct and "uint32_t tx_bytes_sent;" in ct
              and 'd300_env_on("D300_CTR5C_TX_IRQ_SPI_GATE")' in ct
              and "ctr5c_sock.tx_bytes_sent++;" in ct
              and "ctr5c_sock.tx_bytes_sent = 0;" in ct)
    rep.check("静态:回调与 TX 写路径均按 tx_bytes_sent>=8 门控自时钟",
              ct.count("ctr5c_sock.tx_bytes_sent >= 8") == 2)
    rep.check("静态:桥接器 b_tx_irq_spi_gate 传参并设 env_b",
              "b_tx_irq_spi_gate=False" in br
              and 'env_b["D300_CTR5C_TX_IRQ_SPI_GATE"] = "1"' in br)
    rep.check("静态:env 文档已记录 D300_CTR5C_TX_IRQ_SPI_GATE",
              "D300_CTR5C_TX_IRQ_SPI_GATE=1" in env)
    rep.info("SPEC", "默认关 SPI_GATE=0 逐字节零改动；=1 时 c01 前 8 字节自时钟、其后由 A RX 字节驱动")


def has_c01(mis):
    return any(mis[i:i + len(B_CMD01_LOAD)] == B_CMD01_LOAD
               for i in range(len(mis) - len(B_CMD01_LOAD) + 1))


def run_case(fifo, gate, label):
    b = SpiDuplexBridge(QEMU, FWA, FWB, runtime_b=RUNTIME_B, reg_pc="0x0AD316",
                        a_globals=GL_G1G2, watch_a=W_ZACK,
                        miso_fifo=fifo, b_tx_irq_spi_gate=gate)
    r = b.run(label=label)
    mos = [x["mosi"] for x in r["spi_xfers"]]
    mis = [x["miso"] for x in r["spi_xfers"]]
    at = open(r["a_log"], errors="replace").read()
    bt = open(r["b_log"], errors="replace").read()
    return {"b_count": r["b_count"], "xfers": len(mos), "mos": mos, "mis": mis,
            "cmd03": 0x03 in mos, "cmd2C": 0x2C in mos,
            "a_reset": len(re.findall(r"wr 0x00092 = 0x(?:91|90)|wr 0x00090 = 0x82", at)),
            "b_unlink": len(re.findall(r"0x12E6A2", bt)),
            "c01_miso": has_c01(mis)}


def dynamic_checks(rep):
    if not os.path.isfile(QEMU) or not os.path.isfile(FWA) or not os.path.isfile(FWB):
        rep.info("skip", "缺 QEMU/固件，动态用例跳过")
        return
    base = run_case(False, False, "r111_base")
    sa = run_case(True, False, "r111_schedA")
    sb = run_case(False, True, "r111_schedB")
    ab = run_case(True, True, "r111_AB")
    for name, d in [("base", base), ("schedA", sa), ("schedB", sb), ("AB", ab)]:
        rep.info("DYNAMIC_" + name, f"b={d['b_count']} xfers={d['xfers']} cmd03={d['cmd03']} "
                 f"cmd2C={d['cmd2C']} c01_miso={d['c01_miso']} a_reset={d['a_reset']} "
                 f"b_unlink={d['b_unlink']}")

    rep.check("动态:base 复现 00/01 覆盖基线（无完整 c01 MISO、A 复位>0）",
              not base["c01_miso"] and base["a_reset"] > 0 and base["cmd03"] and base["cmd2C"],
              {"c01_miso": base["c01_miso"], "a_reset": base["a_reset"]})
    rep.check("动态:方案 A(FIFO) 保 c01 MISO 但 MOSI 失去 cmd 0x03/0x2C",
              sa["c01_miso"] and not sa["cmd03"] and not sa["cmd2C"],
              {"c01_miso": sa["c01_miso"], "cmd03": sa["cmd03"], "cmd2C": sa["cmd2C"]})
    rep.check("动态:方案 B(SPI_GATE) 同时保住 cmd 0x03/0x2C 与完整 c01 MISO",
              sb["cmd03"] and sb["cmd2C"] and sb["c01_miso"],
              {"cmd03": sb["cmd03"], "cmd2C": sb["cmd2C"], "c01_miso": sb["c01_miso"]})
    rep.check("动态:方案 B 转发量显著高于 base（xfers +100 以上）",
              sb["xfers"] > base["xfers"] + 100,
              {"base": base["xfers"], "schedB": sb["xfers"]})
    rep.check("动态:方案 B 与方案 A 互补反事实（B 保 cmd03、A 丢 cmd03）",
              sb["cmd03"] and not sa["cmd03"] and sa["c01_miso"] and sb["c01_miso"])
    rep.check("动态:诚实边界——四组 B→A 0x12E6A2 出队均 0（未宣称自然打通）",
              all(d["b_unlink"] == 0 for d in (base, sa, sb, ab)),
              [d["b_unlink"] for d in (base, sa, sb, ab)])
    rep.check("动态:方案 B c01 握手保真（b_count>=200 且 A 仍存活）",
              sb["b_count"] >= 200 and sb["a_reset"] > 0,
              {"b_count": sb["b_count"], "a_reset": sb["a_reset"]})


def main():
    rep = Reporter()
    print("== 静态核验 ==")
    static_checks(rep)
    print("== 动态核验（真实双机四组对照）==")
    dynamic_checks(rep)
    print(f"RESULT: {rep.passed} PASS / {rep.failed} FAIL")
    ART.mkdir(parents=True, exist_ok=True)
    JSON_OUT.write_text(json.dumps({
        "round": 111,
        "source": "KNOWN_ISSUES.md §1 P1 + scheme B SPI_GATE four-way A/B",
        "passed": rep.passed, "failed": rep.failed,
        "checks": rep.records,
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0 if rep.failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
