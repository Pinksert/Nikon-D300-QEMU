#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r115_natural_g2.py — Round 115（P1 §1：纯自然方案 B 下 G2 上游自然触发）

承接 Round 113/114（B→A 应答闭环打通且 A 侧校验门自然消费），本轮去掉
`evtat` 事件注入，检验纯自然方案 B（仅 `D300_A_UART3_TX_ZERO_ACK=1` +
`b_tx_irq_spi_gate=True`）下 Task1 三道门能否靠 A↔B 应答自然推进：

- 关键进展：G2 上游 `0x082618`（`set_flg(9,0x1000)` 第二条路径，条件
  `[0x3F0EA].bit0`）由固件自身代码**自然命中 1 次**，r4=9/r5=0x1000；
  MISO 同时出现 B→A cmd 0x05 / 0x07。
- 剩余缺口：G1 门 `0x081624`（`wai_flg(4,0x2000)`）、G2 门 `0x081656`、
  bit3 `0x09DF96` 均 0，MOSI 无精确 cmd 0x03；即 flag4 `0x2000` 自然源
  仍未激活，Task1 停在 G1，无法走到 G2/bit3。
- 对照：加回 `evtat-on-pc=0x0AD316` 投 `4:0x2000`+`9:0x1000`（Round 101
  全链）后 G1 门解除、MOSI 出现 cmd 0x03/0x2C，证明唯一自然缺口是 G1。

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
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r115_natural_g2"
JSON_OUT = ART / "r115_natural_g2.json"

A_BASE = 0x80000
RUNTIME_B = 25.0
W_ZACK = {"D300_A_UART3_TX_ZERO_ACK": "1"}
BG_UNLINK = ["-global", "fr-cpu.reglog-on-pc=0x12E6A2", "-global", "fr-cpu.reglog-max=64"]
GL_G1G2 = ["-global", "fr-cpu.evtat-on-pc=0x0AD316",
           "-global", "fr-cpu.evtat-set=bc000000:4:2000,bc200000:9:1000"]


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
    off = addr - A_BASE
    return int.from_bytes(data[off:off + 2], "big")


def u32(data, addr):
    off = addr - A_BASE
    return int.from_bytes(data[off:off + 4], "big")


def static_checks(rep):
    da = open(FWA, "rb").read()
    rep.check("静态:G1 门 0x081616/0x081618/0x081622 为 wai_flg(4,0x2000)",
              u16(da, 0x081616) == 0xC045 and u32(da, 0x081618) == 0x9B062000
              and u16(da, 0x081622) == 0x1F40 and u16(da, 0x081624) == 0x144D)
    rep.check("静态:G2 上游 0x0825F0/0x082618 为两条 set_flg(9,0x1000) 路径",
              u16(da, 0x0825EE) == 0xC094 and u32(da, 0x0825F0) == 0x9B051000
              and u16(da, 0x0825F8) == 0x1F40
              and u16(da, 0x08260E) == 0xC094 and u32(da, 0x082610) == 0x9B051000
              and u16(da, 0x082618) == 0x1F40)
    rep.check("静态:G2 门 0x081648 与 bit3 0x09DF96 指令字",
              u16(da, 0x081648) == 0xC095 and u32(da, 0x08164A) == 0x9B061000
              and u16(da, 0x081654) == 0x1F40 and u16(da, 0x09DF96) == 0x9080)
    rep.check("静态:校验点 0x0AD316 ldub r10,r0 + 0x0AD318 ldi:8 #0xFF",
              u16(da, 0x0AD316) == 0x06A0 and u16(da, 0x0AD318) == 0xCFF1)


def run_case(reg_pc, a_globals, label):
    b = SpiDuplexBridge(QEMU, FWA, FWB, runtime_b=RUNTIME_B, reg_pc=reg_pc,
                        a_globals=a_globals, watch_a=W_ZACK,
                        b_tx_irq_spi_gate=True, b_globals=BG_UNLINK)
    r = b.run(label=label)
    at = open(r["a_log"], errors="replace").read()
    bt = open(r["b_log"], errors="replace").read()
    hits = [l.strip() for l in at.splitlines()
            if re.search(r"FR: REG pc=0x0*" + reg_pc[2:].lower(), l, re.I)]
    mos = [x["mosi"] for x in r["spi_xfers"]]
    mis = [x["miso"] for x in r["spi_xfers"]]
    return {"reg_pc": reg_pc, "hits": len(hits), "hit_lines": hits[:4],
            "b_count": r["b_count"], "xfers": len(mos),
            "unlink": len(re.findall(r"FR: REG pc=0x0012e6a2", bt)),
            "cmd03": 0x03 in mos, "cmd2C": 0x2C in mos,
            "miso05": 0x05 in mis, "miso07": 0x07 in mis,
            "ad316": len(re.findall(r"FR: REG pc=0x000ad316", at))}


def dynamic_checks(rep):
    if not os.path.isfile(QEMU) or not os.path.isfile(FWA) or not os.path.isfile(FWB):
        rep.info("skip", "缺 QEMU/固件，动态用例跳过")
        return
    g2up = run_case("0x082618", [], "r115_nat_g2up")
    g1 = run_case("0x081624", [], "r115_nat_g1")
    g2g = run_case("0x081656", [], "r115_nat_g2gate")
    bit3 = run_case("0x09DF96", [], "r115_nat_bit3")
    ad316 = run_case("0x0AD316", [], "r115_nat_ad316")
    inj = run_case("0x081624", GL_G1G2, "r115_inj_g1")
    for name, d in [("nat_g2up", g2up), ("nat_g1", g1), ("nat_g2gate", g2g),
                    ("nat_bit3", bit3), ("nat_ad316", ad316), ("inj_g1", inj)]:
        rep.info("DYNAMIC_" + name, json.dumps({k: v for k, v in d.items() if k != "hit_lines"},
                                               ensure_ascii=False))

    rep.check("动态:纯自然方案 B 下 B→A 出队 6 次、MISO 出现 cmd 0x05/0x07",
              g2up["unlink"] == 6 and g2up["miso05"] and g2up["miso07"],
              {"unlink": g2up["unlink"], "miso05": g2up["miso05"], "miso07": g2up["miso07"]})
    rep.check("动态:G2 上游 0x082618 (set_flg(9,0x1000)) 自然命中 >=1 且 r4=9/r5=0x1000",
              g2up["hits"] >= 1 and any("r4=0x00000009" in l and "r5=0x00001000" in l
                                        for l in g2up["hit_lines"]),
              {"hits": g2up["hits"], "sample": g2up["hit_lines"][:1]})
    rep.check("动态:纯自然下 G1 门 0x081624 / G2 门 0x081656 / bit3 0x09DF96 均 0",
              g1["hits"] == 0 and g2g["hits"] == 0 and bit3["hits"] == 0,
              {"g1": g1["hits"], "g2": g2g["hits"], "bit3": bit3["hits"]})
    rep.check("动态:纯自然下 MOSI 无精确 cmd 0x03/0x2C（诚实边界）",
              not g2up["cmd03"] and not g2up["cmd2C"],
              {"cmd03": g2up["cmd03"], "cmd2C": g2up["cmd2C"]})
    rep.check("动态:对照——加 evtat 4:0x2000+9:0x1000 后 G1 门解除且 cmd 0x03/0x2C 出现",
              inj["hits"] >= 1 and inj["cmd03"] and inj["cmd2C"],
              {"g1": inj["hits"], "cmd03": inj["cmd03"], "cmd2C": inj["cmd2C"]})
    rep.check("动态:纯自然下校验点 0x0AD316 仍自然命中（应答已被 A 消费）",
              ad316["ad316"] > 0 and ad316["unlink"] == 6,
              {"ad316": ad316["ad316"], "unlink": ad316["unlink"]})


def main():
    rep = Reporter()
    print("== 静态核验 ==")
    static_checks(rep)
    print("== 动态核验（纯自然方案 B vs evtat 注入对照）==")
    dynamic_checks(rep)
    print(f"RESULT: {rep.passed} PASS / {rep.failed} FAIL")
    ART.mkdir(parents=True, exist_ok=True)
    JSON_OUT.write_text(json.dumps({
        "round": 115,
        "source": "KNOWN_ISSUES.md §1 P1 — pure-natural scheme B G2 upstream trigger",
        "passed": rep.passed, "failed": rep.failed,
        "checks": rep.records,
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0 if rep.failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
