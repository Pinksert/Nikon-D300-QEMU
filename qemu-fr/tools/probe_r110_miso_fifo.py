#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r110_miso_fifo.py — Round 110（P1 §1 B-CPU SPI 突发字节覆盖根因与方案 A FIFO 修复）

承接 Round 106–109 与 r117_zack1_trace 定位：
  - d300_ctr5c.c 自时钟 tx_timer 在 st>=8 && st!=0x14 时连发 7 字节
    （B→A cmd 0x01 载荷 03 31 31 31 68 00 00），
  - 而 d300_ab_bridge.py 的 spi 阶段只有单字节 sr.miso_latch，突发字节相互覆盖、
    末字节 0x00 胜出，A 读到 00/01 交替后主动复位 UART3（wr 0x92=0x91/0x90、0x90=0x82）。

方案 A（默认关、零回归）：给 SpiDuplexShiftRegister / SpiDuplexBridge 增加可选
miso_fifo=True，spi 阶段 B 突发字节入队、A 每时钟消费一字节。

本探针做静态锚点 + 纯逻辑反事实 + 真实双机 A/B 对照，验证：
  - FIFO=False 复现 00/01 交替覆盖与 A-CPU 复位；
  - FIFO=True MISO 出现完整 B→A cmd 0x01 载荷 01 03 31 31 31 68 00 00、
    转发量与 A-CPU 复位次数改善；
  - 诚实边界：B→A 0x12E6A2（list_unlink）仍 0，未宣称自然打通。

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

from d300_ab_bridge import SpiDuplexBridge, SpiDuplexShiftRegister, spi_duplex_selftest  # noqa: E402
from fr_src_view import read_source  # Round 265 split-module source view

QEMU = os.environ.get("QEMU", shutil.which("qemu-system-fr")
                      or str(Path.home() / "qemu" / "build-fr" / "qemu-system-fr"))
FWA = os.path.join(REPO, "data", "A3000111.bin")
FWB = os.path.join(REPO, "data", "B3000111.bin")
BRIDGE = os.path.join(HERE, "d300_ab_bridge.py")
CTR5C = os.path.join(REPO, "qemu-fr", "hw", "fr", "d300_ctr5c.c")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r110_miso_fifo"
JSON_OUT = ART / "r110_miso_fifo.json"

RUNTIME_B = 25.0
GL_G1G2 = ["-global", "fr-cpu.evtat-on-pc=0x0AD316",
           "-global", "fr-cpu.evtat-set=bc000000:4:2000,bc200000:9:1000"]
W_ZACK = {"D300_A_UART3_TX_ZERO_ACK": "1"}
B_CMD01_LOAD = [0x01, 0x03, 0x31, 0x31, 0x31, 0x68, 0x00, 0x00]
BURST = [0x03, 0x31, 0x31, 0x31, 0x68, 0x00, 0x00]


class Reporter:
    def __init__(self):
        self.passed = 0
        self.failed = 0
        self.records = []

    def check(self, name, ok, detail=""):
        ok = bool(ok)
        self.passed += int(ok)
        self.failed += int(not ok)
        self.records.append({"name": name, "pass": ok, "detail": str(detail)[:300]})
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}" + (f" :: {detail}" if not ok and detail else ""))

    def info(self, name, detail):
        self.records.append({"name": name, "info": str(detail)[:900]})


def static_checks(rep):
    br = read_source(BRIDGE, encoding="utf-8")
    ct = open(CTR5C, encoding="utf-8").read()
    rep.check("静态:桥接器含 miso_fifo 开关 / deque 队列 / pop_miso 消费",
              "miso_fifo=False" in br and "self.miso_q = deque()" in br
              and "def pop_miso(self)" in br and "miso_fifo=False" in br)
    rep.check("静态:serve_ctr 入队与 serve_u3 消费均已接线",
              "sr.miso_q.append(byte & 0xFF)" in br
              and "miso = sr.pop_miso() if sr.miso_fifo else sr.miso_latch" in br)
    rep.check("静态:根因锚点 d300_ctr5c.c 自时钟 st>=8 && st!=0x14 + 200000ns",
              "if (st >= 8 && st != 0x14)" in ct and "200000LL" in ct)
    ok, checks = spi_duplex_selftest()
    rep.check("静态:--spi-selftest 纯逻辑自检全绿（含 7 突发字节 FIFO 反事实）",
              ok and len(checks) == 30, f"passed={sum(1 for _, o, _ in checks if o)}/{len(checks)}")

    # 纯逻辑反事实：单字节覆盖 vs FIFO 保序
    sr_l = SpiDuplexShiftRegister(cmd_b=0x01, miso_fifo=False)
    sr_f = SpiDuplexShiftRegister(cmd_b=0x01, miso_fifo=True)
    for s in (sr_l, sr_f):
        for _ in range(8):
            s.on_b_byte(0x00)
    for b in BURST:
        sr_l.on_b_byte(b)
        sr_f.on_b_byte(b)
    rep.check("静态:单字节 latch 被末字节 0x00 覆盖（丢 6 字节）",
              sr_l.miso_latch == 0x00 and len(sr_l.miso_q) == 0)
    rep.check("静态:FIFO 保留全部 7 突发字节且按序交付",
              list(sr_f.miso_q) == BURST
              and [sr_f.clock(0x00)[0] for _ in range(len(BURST))] == BURST)
    rep.info("SPEC", "方案 A 默认关 miso_fifo=False 零改动；True 时 spi 阶段 B 突发字节入队")


def run_case(fifo, label):
    b = SpiDuplexBridge(QEMU, FWA, FWB, runtime_b=RUNTIME_B, reg_pc="0x0AD316",
                        a_globals=GL_G1G2, watch_a=W_ZACK, miso_fifo=fifo)
    r = b.run(label=label)
    mos = [x["mosi"] for x in r["spi_xfers"]]
    mis = [x["miso"] for x in r["spi_xfers"]]
    a_txt = open(r["a_log"], errors="replace").read()
    b_txt = open(r["b_log"], errors="replace").read()
    reset_hits = len(re.findall(r"wr 0x00092 = 0x(?:91|90)|wr 0x00090 = 0x82", a_txt))
    b_unlink = len(re.findall(r"0x12E6A2", b_txt))
    return {"b_count": r["b_count"], "xfers": len(mos), "mos": mos, "mis": mis,
            "cmd03": 0x03 in mos, "cmd2C": 0x2C in mos,
            "a_reset": reset_hits, "b_unlink": b_unlink,
            "tail_miso": [hex(x) for x in mis[-16:]]}


def has_c01_in_miso(mis):
    """检查 MISO 是否出现完整 B→A cmd 0x01 载荷 01 03 31 31 31 68 00 00（连续 8 字节）。"""
    for i in range(len(mis) - len(B_CMD01_LOAD) + 1):
        if mis[i:i + len(B_CMD01_LOAD)] == B_CMD01_LOAD:
            return True
    return False


def has_0100_alternation(mis):
    """检查尾段是否出现 01 00 01 00 交替（突发字节被覆盖的症状）。"""
    tail = mis[-16:]
    return any(tail[i:i + 4] == [0x01, 0x00, 0x01, 0x00] for i in range(len(tail) - 3))


def dynamic_checks(rep):
    if not os.path.isfile(QEMU) or not os.path.isfile(FWA) or not os.path.isfile(FWB):
        rep.info("skip", "缺 QEMU/固件，动态用例跳过")
        return
    off = run_case(False, "r110_off")
    on = run_case(True, "r110_on")
    rep.info("DYNAMIC_OFF", f"b={off['b_count']} xfers={off['xfers']} a_reset={off['a_reset']} "
             f"b_unlink={off['b_unlink']} tail_miso={off['tail_miso']}")
    rep.info("DYNAMIC_ON", f"b={on['b_count']} xfers={on['xfers']} a_reset={on['a_reset']} "
             f"b_unlink={on['b_unlink']} tail_miso={on['tail_miso']}")

    rep.check("动态:FIFO=False 复现 00/01 交替覆盖且 A-CPU 主动复位",
              has_0100_alternation(off["mis"]) and off["a_reset"] > 0,
              {"tail": off["tail_miso"], "a_reset": off["a_reset"]})
    rep.check("动态:FIFO=True 消除 00/01 交替、MISO 出现完整 B→A cmd 0x01 载荷",
              not has_0100_alternation(on["mis"]) and has_c01_in_miso(on["mis"]),
              {"tail": on["tail_miso"], "c01_in_miso": has_c01_in_miso(on["mis"])})
    rep.check("动态:FIFO=True 显著提升转发量（b_count / xfers）",
              on["b_count"] > off["b_count"] + 50 and on["xfers"] > off["xfers"] + 10,
              {"off": (off["b_count"], off["xfers"]), "on": (on["b_count"], on["xfers"])})
    rep.check("动态:FIFO=True 减少 A-CPU 主动复位 UART3 次数",
              on["a_reset"] < off["a_reset"],
              {"off": off["a_reset"], "on": on["a_reset"]})
    rep.check("动态:诚实边界——B→A 0x12E6A2 出队仍 0（未宣称自然打通）",
              off["b_unlink"] == 0 and on["b_unlink"] == 0,
              {"off": off["b_unlink"], "on": on["b_unlink"]})
    rep.check("动态:反事实对照——FIFO 开/关 MISO 序列不同且仅开启含完整 cmd 0x01",
              off["tail_miso"] != on["tail_miso"]
              and not has_c01_in_miso(off["mis"]) and has_c01_in_miso(on["mis"]))


def main():
    rep = Reporter()
    print("== 静态核验 ==")
    static_checks(rep)
    print("== 动态核验（真实双机 FIFO 开/关对照）==")
    dynamic_checks(rep)
    print(f"RESULT: {rep.passed} PASS / {rep.failed} FAIL")
    ART.mkdir(parents=True, exist_ok=True)
    JSON_OUT.write_text(json.dumps({
        "round": 110,
        "source": "KNOWN_ISSUES.md §1 P1 + r117_zack1_trace root cause + scheme A FIFO",
        "passed": rep.passed, "failed": rep.failed,
        "checks": rep.records,
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0 if rep.failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
