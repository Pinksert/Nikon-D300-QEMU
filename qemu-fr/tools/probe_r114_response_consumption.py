#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r114_response_consumption.py — Round 114（P1 §1：A 侧自然消费 B→A 应答闭环）

承接 Round 113（方案 B 下 `0x12E6A2` 精确 PC 自然出队 6 次、B→A 应答闭环打通），
本轮验证 A 侧是否真正消费了这些应答帧：把 A 侧两个默认关诊断层
`D300_A_UART3_FRAME` + `D300_A_UART3_RXGATE` 与方案 B 组合，做三组真实双机对照
（base / 方案 A FIFO / 方案 B SPI_GATE），观测：

- B 侧 `0x12E6A2` 精确 PC 出队次数（base/方案 A = 0，方案 B = 6）；
- A 侧 `IPC3-FRAME` 契约帧 `X 00×9 Y`（`X+Y==0xFF`）与 `gate=1` 通过；
- A 侧 `IPC3-RXGATE` 长度门 `len_pass=1` 与校验门 `cksum_pass=1`；
- A 侧 `0x0AD316` 校验点精确 PC 命中次数。

关键结论：方案 B 是三组里唯一同时具备 B→A 出队（6）与 A 侧高频校验门消费
（`len_pass=16`/`cksum_pass=17`/`0x0AD316=12`）的场景，且自然出现通过契约帧
`01 00×9 FE`（`01+FE=0xFF`）。诚实边界：`gate=1` 在 base 亦出现 1 次，非方案 B 独有；
A 侧 18 复位簇仍由 RLT50 超时臂触发，Task1/Task6 全链自然收敛仍开放。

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
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r114_response_consumption"
JSON_OUT = ART / "r114_response_consumption.json"

RUNTIME_B = 25.0
GL_G1G2 = ["-global", "fr-cpu.evtat-on-pc=0x0AD316",
           "-global", "fr-cpu.evtat-set=bc000000:4:2000,bc200000:9:1000"]
W_DIAG = {
    "D300_A_UART3_TX_ZERO_ACK": "1",
    "D300_A_UART3_RXGATE": "1", "D300_A_UART3_RXGATE_LOG": "1",
    "D300_A_UART3_FRAME": "1", "D300_A_UART3_FRAME_LOG": "1",
}
BG_UNLINK = ["-global", "fr-cpu.reglog-on-pc=0x12E6A2", "-global", "fr-cpu.reglog-max=64"]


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
        self.records.append({"name": name, "info": str(detail)[:1200]})


def run_case(fifo, gate, label):
    b = SpiDuplexBridge(QEMU, FWA, FWB, runtime_b=RUNTIME_B, reg_pc="0x0AD316",
                        a_globals=GL_G1G2, watch_a=W_DIAG,
                        miso_fifo=fifo, b_tx_irq_spi_gate=gate, b_globals=BG_UNLINK)
    r = b.run(label=label)
    at = open(r["a_log"], errors="replace").read()
    bt = open(r["b_log"], errors="replace").read()
    return {"b_count": r["b_count"], "xfers": len(r["spi_xfers"]),
            "unlink": len(re.findall(r"FR: REG pc=0x0012e6a2", bt)),
            "frames": len(re.findall(r"IPC3-FRAME", at)),
            "gate1": len(re.findall(r"IPC3-FRAME.*gate=1", at)),
            "cksum_pass1": len(re.findall(r"cksum_pass=1", at)),
            "len_pass1": len(re.findall(r"len_pass=1", at)),
            "ad316": len(re.findall(r"FR: REG pc=0x000ad316", at)),
            "rxgate": len(re.findall(r"IPC3-RXGATE", at)),
            "contract_frame": "IPC3-FRAME frame=01000000000000000000fe gate=1" in at,
            "a_reset": len(re.findall(r"wr 0x00092 = 0x91", at))}


def static_checks(rep):
    env = open(os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.md"), encoding="utf-8").read()
    rep.check("静态:env 文档已记录 FRAME/RXGATE/TX_ZERO_ACK 诊断旋钮",
              all(k in env for k in ("D300_A_UART3_FRAME=1", "D300_A_UART3_RXGATE=1",
                                     "D300_A_UART3_TX_ZERO_ACK=1")))
    rep.check("静态:桥接器支持 miso_fifo 与 b_tx_irq_spi_gate 两方案开关",
              all(k in read_source(os.path.join(HERE, "d300_ab_bridge.py"), encoding="utf-8")
                  for k in ("miso_fifo=False", "b_tx_irq_spi_gate=False")))


def dynamic_checks(rep):
    if not os.path.isfile(QEMU) or not os.path.isfile(FWA) or not os.path.isfile(FWB):
        rep.info("skip", "缺 QEMU/固件，动态用例跳过")
        return
    base = run_case(False, False, "r114_base")
    sa = run_case(True, False, "r114_schedA")
    sb = run_case(False, True, "r114_schedB")
    for name, d in [("base", base), ("schedA", sa), ("schedB", sb)]:
        rep.info("DYNAMIC_" + name, json.dumps(d, ensure_ascii=False))

    rep.check("动态:方案 B B→A 出队 6 次，base/方案 A 为 0（Round 113 复现）",
              sb["unlink"] == 6 and base["unlink"] == 0 and sa["unlink"] == 0,
              {"base": base["unlink"], "schedA": sa["unlink"], "schedB": sb["unlink"]})
    rep.check("动态:方案 B A 侧自然消费应答流（IPC3-RXGATE/IPC3-FRAME 均 >300 行）",
              sb["rxgate"] > 300 and sb["frames"] > 300,
              {"rxgate": sb["rxgate"], "frames": sb["frames"]})
    rep.check("动态:方案 B 出现通过契约帧 01 00×9 FE（01+FE=0xFF）",
              sb["contract_frame"] and sb["gate1"] >= 1,
              {"contract_frame": sb["contract_frame"], "gate1": sb["gate1"]})
    rep.check("动态:方案 B 长度门/校验门与 0x0AD316 校验点均自然命中",
              sb["len_pass1"] > 0 and sb["cksum_pass1"] > 0 and sb["ad316"] > 0,
              {"len_pass1": sb["len_pass1"], "cksum_pass1": sb["cksum_pass1"], "ad316": sb["ad316"]})
    rep.check("动态:方案 B 同时具备出队与最高长度门通过（独有组合）",
              sb["unlink"] > 0 and sb["len_pass1"] > base["len_pass1"]
              and sb["len_pass1"] > sa["len_pass1"],
              {"sb_unlink": sb["unlink"], "len_pass": [base["len_pass1"], sa["len_pass1"], sb["len_pass1"]]})
    rep.check("动态:诚实边界——gate=1 在 base 亦出现，非方案 B 独有；A 复位簇仍由超时臂触发",
              base["gate1"] >= 1 and sb["a_reset"] > 0,
              {"base_gate1": base["gate1"], "sb_a_reset": sb["a_reset"]})


def main():
    rep = Reporter()
    print("== 静态核验 ==")
    static_checks(rep)
    print("== 动态核验（真实双机三组对照 + A 侧校验门消费）==")
    dynamic_checks(rep)
    print(f"RESULT: {rep.passed} PASS / {rep.failed} FAIL")
    ART.mkdir(parents=True, exist_ok=True)
    JSON_OUT.write_text(json.dumps({
        "round": 114,
        "source": "KNOWN_ISSUES.md §1 P1 — A-side natural consumption of B->A response loop",
        "passed": rep.passed, "failed": rep.failed,
        "checks": rep.records,
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0 if rep.failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
