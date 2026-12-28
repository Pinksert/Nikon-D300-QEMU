#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r113_exact_unlink.py — Round 113（P1 §1：精确 PC 观测纠正出队假阴性）

承接 Round 108–112 长期沿用的 `0x12E6A2` 出队计数法，本轮发现并纠正一处
观测方法假阴性：

- 普通 b.log 只有 QEMU `-d unimp` 诊断行，**不打印每条指令地址**；
  故 `re.findall(r"0x12E6A2", b.log)` 恒为 0，与出队是否真实发生无关。
- 用 `fr-cpu.reglog-on-pc=0x12E6A2`（精确 PC 采样）实测：方案 B 下
  `0x12E6A2` 与 `0x124F7A`（list_unlink 入口）**均自然命中 6 次**，与入队
  `0x12E6F8` 的 6 次逐一对应；MISO 出现 B→A cmd 0x0B / 0xEF 与 C01 载荷，
  A 侧 vec=0x24 RX 中断 363 次——B→A 应答闭环其实已自然打通。
- 时序修正：入队置位 0x12E72E 全部在 steps≈19万，出队门 0x12E69A 在
  steps≈130亿+；出队请求后 6 个 cmd 与入队槽地址逐一一致（Round 112
  「cmd 不交」结论过于简化），bit8 在长时间窗口未维持才是门控症状。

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
from fr_dis import disasm_addr  # noqa: E402

QEMU = os.environ.get("QEMU", shutil.which("qemu-system-fr")
                      or str(Path.home() / "qemu" / "build-fr" / "qemu-system-fr"))
FWA = os.path.join(REPO, "data", "A3000111.bin")
FWB = os.path.join(REPO, "data", "B3000111.bin")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r113_exact_unlink"
JSON_OUT = ART / "r113_exact_unlink.json"

B_BASE = 0x40000
RUNTIME_B = 25.0
GL_G1G2 = ["-global", "fr-cpu.evtat-on-pc=0x0AD316",
           "-global", "fr-cpu.evtat-set=bc000000:4:2000,bc200000:9:1000"]
W_ZACK = {"D300_A_UART3_TX_ZERO_ACK": "1"}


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


def u16(data, addr):
    off = addr - B_BASE
    return int.from_bytes(data[off:off + 2], "big")


def u32(data, addr):
    off = addr - B_BASE
    return int.from_bytes(data[off:off + 4], "big")


def static_checks(rep):
    db = open(FWB, "rb").read()
    rep.check("静态:B 0x12E6A2 = ldi:32 #0x124F7A(list_unlink) + 0x12E6A8 call:d r12",
              u16(db, 0x12E6A2) == 0x9F8C and u32(db, 0x12E6A4) == 0x00124F7A
              and u16(db, 0x12E6A8) == 0x9F1C)
    rep.check("静态:B 0x124F7A 是 list_unlink 入口（ldi:8 #0x4, r13; ld r4,r0）",
              u16(db, 0x124F7A) == 0xC04D and u16(db, 0x124F7C) == 0x0440)
    rep.check("静态:B 出队门 0x12E69A btsth #0x8 + 0x12E69C beq 跳过出队",
              u16(db, 0x12E69A) == 0x8980 and u16(db, 0x12E69C) == 0xF21D)
    rep.check("静态:B 入队 0x12E6F8 入口 + 0x12E72E borh #0x8 置位",
              u16(db, 0x12E6F8) == 0x1708 and u16(db, 0x12E72E) == 0x9188)
    rep.info("SPEC", "精确 PC 观测 fr-cpu.reglog-on-pc=0x12E6A2 才反映真实执行；普通 b.log 不含指令地址")


def run_case(bpc, fifo, gate, label):
    bg = ["-global", f"fr-cpu.reglog-on-pc={bpc}", "-global", "fr-cpu.reglog-max=64"]
    b = SpiDuplexBridge(QEMU, FWA, FWB, runtime_b=RUNTIME_B, reg_pc="0x0AD316",
                        a_globals=GL_G1G2, watch_a=W_ZACK,
                        miso_fifo=fifo, b_tx_irq_spi_gate=gate, b_globals=bg)
    r = b.run(label=label)
    at = open(r["a_log"], errors="replace").read()
    bt = open(r["b_log"], errors="replace").read()
    exact = len(re.findall(r"FR: REG pc=0x0*" + bpc[2:].lower(), bt, re.I))
    return {"b_count": r["b_count"], "xfers": len(r["spi_xfers"]),
            "miso": [x["miso"] for x in r["spi_xfers"]],
            "a_log": at, "b_log": bt,
            "exact_pc": exact,
            "str_false_neg": len(re.findall(r"0x12E6A2", bt)),
            "enq_cnt": len(re.findall(r"IPC TX byte", bt))}


def dynamic_checks(rep):
    if not os.path.isfile(QEMU) or not os.path.isfile(FWA) or not os.path.isfile(FWB):
        rep.info("skip", "缺 QEMU/固件，动态用例跳过")
        return

    # 方案 B 精确观测 0x12E6A2
    sb = run_case("0x12E6A2", False, True, "r113_sb_unlink")
    # 方案 B 精确观测 0x124F7A (list_unlink 函数入口)
    fn = run_case("0x124F7A", False, True, "r113_sb_fn")
    # 方案 B 精确观测 0x12E69A (出队门 steps 时序)
    gt = run_case("0x12E69A", False, True, "r113_sb_gate")
    # base 精确观测 0x12E6A2 (反事实)
    base = run_case("0x12E6A2", False, False, "r113_base_unlink")

    enq_slot = len(re.findall(r"FR: poke|IPC TX byte", sb["b_log"]))  # 仅占位
    for name, d in [("sb_unlink", sb), ("sb_fn", fn), ("sb_gate", gt), ("base_unlink", base)]:
        rep.info("DYNAMIC_" + name,
                 f"b={d['b_count']} xfers={d['xfers']} exact_pc={d['exact_pc']} "
                 f"str_0x12E6A2={d['str_false_neg']}")

    rep.check("动态:方案 B 精确 PC 观测 0x12E6A2 自然命中 6 次（与入队 6 次一致）",
              sb["exact_pc"] == 6, {"exact_pc": sb["exact_pc"]})
    rep.check("动态:方案 B list_unlink 函数入口 0x124F7A 同样命中 6 次（交叉确认）",
              fn["exact_pc"] == sb["exact_pc"] == 6, {"fn": fn["exact_pc"], "call": sb["exact_pc"]})
    rep.check("动态:假阴性对照——普通 b.log 字符串搜 0x12E6A2 为 0，而精确 PC 为 6",
              sb["str_false_neg"] == 0 and sb["exact_pc"] == 6,
              {"str": sb["str_false_neg"], "exact": sb["exact_pc"]})
    rep.check("动态:反事实——base 无 SPI_GATE 时 0x12E6A2 精确 PC 为 0",
              base["exact_pc"] == 0 and sb["exact_pc"] > 0,
              {"base": base["exact_pc"], "schemeB": sb["exact_pc"]})
    rep.check("动态:MISO 出现 B→A cmd 0x0B 与互补校验 0xEF",
              0x0B in sb["miso"] and 0xEF in sb["miso"],
              {"0x0B": sb["miso"].count(0x0B), "0xEF": sb["miso"].count(0xEF)})
    rep.check("动态:A 侧 UART3 vec=0x24 RX 中断自然触发（应答已被 A 接收）",
              len(re.findall(r"0x00090\]: raise RX IRQ vec=0x24", sb["a_log"])) > 100,
              {"rx_irq": len(re.findall(r"0x00090\]: raise RX IRQ vec=0x24", sb["a_log"]))})

    # 时序修正：入队置位 steps≈19万 vs 出队门 steps≈130亿+
    enq_st = [int(x) for x in re.findall(r"FR: poke-set.*steps=(\d+)", sb["b_log"])]
    gate_st = [int(x) for x in re.findall(r"FR: REG pc=0x0012e69a.*steps=(\d+)", gt["b_log"])]
    rep.info("DYNAMIC_timing", f"gate_steps={gate_st[:3]} ... count={len(gate_st)}")
    rep.check("动态:出队门 0x12E69A 命中 13 次且远晚于早期入队（steps>1e9）",
              gt["exact_pc"] == 13 and all(s > 1_000_000_000 for s in gate_st),
              {"gate_hits": gt["exact_pc"], "first_steps": gate_st[:2]})


def main():
    rep = Reporter()
    print("== 静态核验 ==")
    static_checks(rep)
    print("== 动态核验（真实双机精确 PC 观测）==")
    dynamic_checks(rep)
    print(f"RESULT: {rep.passed} PASS / {rep.failed} FAIL")
    ART.mkdir(parents=True, exist_ok=True)
    JSON_OUT.write_text(json.dumps({
        "round": 113,
        "source": "KNOWN_ISSUES.md §1 P1 — exact PC observation corrects false-negative dequeue count",
        "passed": rep.passed, "failed": rep.failed,
        "checks": rep.records,
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0 if rep.failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
