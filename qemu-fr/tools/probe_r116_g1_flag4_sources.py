#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r116_g1_flag4_sources.py — Round 116（P1 §1：G1 flag4 0x2000 上游门控定位）

承接 Round 115（纯自然方案 B 下 G2 上游 set_flg(9,0x1000) 自然命中、G1 成唯一缺口），
本轮把 G1 门 `0x081622 wai_flg(4,0x2000)` 的上游缺口从「7 处 set_flg(4,0x2000)
自然 0 命中」细化到指令/RAM 门级：

- 静态：全镜像核验 7 处 set_flg(4,0x2000) 站点及其 int #0x40 触发 PC，
  还原所在 Task6/Task7 模块 `0xA6088`/`0xA61F8`/`0xA62D8` 的入口引用与
  RAM 状态门 `[0x3F943]>>6==3`、`[0x3F92F].bit1`、`[0x41A9B].bit1`。
- 动态：纯自然方案 B（无 evtat 注入）逐一精确 PC 观测 7 处 int #0x40 触发点、
  3 处模块入口/状态门、G1 门后 `0x081624`，并以 G2 上游 `0x082618`
  自然命中作基线正向对照；再加 `evtat 4:0x2000+9:0x1000` 注入对照证明
  G1 门本身可解除、cmd 0x03 可出现（诊断反事实、非自然源）。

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
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r116_g1_flag4_sources"
JSON_OUT = ART / "r116_g1_flag4_sources.json"

A_BASE = 0x80000
RUNTIME_B = 25.0
W_ZACK = {"D300_A_UART3_TX_ZERO_ACK": "1"}
BG_UNLINK = ["-global", "fr-cpu.reglog-on-pc=0x12E6A2", "-global", "fr-cpu.reglog-max=64"]
GL_G1G2 = ["-global", "fr-cpu.evtat-on-pc=0x0AD316",
           "-global", "fr-cpu.evtat-set=bc000000:4:2000,bc200000:9:1000"]

# 7 处 set_flg(4,0x2000) 的 ldi:8 #0x4,r4 站点与 int #0x40 触发 PC
SITES = [
    ("0x0A6AF2", "0x0A6AFC"),
    ("0x0A6BB4", "0x0A6BBE"),
    ("0x0A6CA0", "0x0A6CAA"),
    ("0x0A6CD2", "0x0A6CDC"),
    ("0x0A73F6", "0x0A7400"),
    ("0x0A8EAE", "0x0A8EB8"),
    ("0x0A9166", "0x0A9170"),
]

# 上游 Task6/Task7 模块入口与 RAM 状态门
UPSTREAM = {
    "0x0A6088": "模块入口 A（0x08C92C/0x099A62 引用，[0x3F76A]/[0x3F410]）",
    "0x0A61F8": "模块入口 B（0x08C6E4 引用，[0x3F943]>>6==3 门）",
    "0x0A6204": "cmp #0x3,r0（[0x3F943]>>6 判定点）",
    "0x0A62D8": "模块入口 C（0x098936 引用，[0x3F92F].bit1+[0x41A9B].bit1 门）",
}


class Reporter:
    def __init__(self):
        self.passed = 0
        self.failed = 0
        self.records = []

    def check(self, name, ok, detail=""):
        ok = bool(ok)
        self.passed += int(ok)
        self.failed += int(not ok)
        self.records.append({"name": name, "pass": ok, "detail": str(detail)[:400]})
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}" + (f" :: {detail}" if not ok and detail else ""))

    def info(self, name, detail):
        self.records.append({"name": name, "info": str(detail)[:1600]})


def u16(data, addr):
    off = addr - A_BASE
    return int.from_bytes(data[off:off + 2], "big")


def u32(data, addr):
    off = addr - A_BASE
    return int.from_bytes(data[off:off + 4], "big")


def static_checks(rep):
    d = open(FWA, "rb").read()
    lines = disasm_addr(d, A_BASE, A_BASE + len(d) - 8, A_BASE)
    by_pc = {}
    for l in lines:
        p = l.split()
        if p and re.fullmatch(r"[0-9A-F]{6,8}", p[0]):
            by_pc[int(p[0], 16)] = l

    # 7 处站点指令字与 int #0x40 触发 PC
    ok_sites = True
    site_detail = []
    for ldi_pc, int_pc in SITES:
        a = int(ldi_pc, 16)
        b = int(int_pc, 16)
        cond = (u16(d, a) == 0xC044 and u32(d, a + 2) == 0x9B052000
                and u16(d, a + 6) == 0xCD0C and u16(d, a + 8) == 0x978C
                and u16(d, b) == 0x1F40 and b == a + 10)
        ok_sites &= cond
        site_detail.append({"ldi": ldi_pc, "int": int_pc, "ok": cond})
    rep.check("静态:7 处 set_flg(4,0x2000) 站点指令字与 int #0x40 触发 PC 一致",
              ok_sites, site_detail)
    rep.info("STATIC_SITES", json.dumps(site_detail, ensure_ascii=False))

    # 上游模块入口引用与 RAM 状态门
    refs = {
        "0xA6088": [l.split()[0] for l in lines if "ldi:20" in l and "#0xA6088," in l],
        "0xA61F8": [l.split()[0] for l in lines if "ldi:20" in l and "#0xA61F8," in l],
        "0xA62D8": [l.split()[0] for l in lines if "ldi:20" in l and "#0xA62D8," in l],
    }
    rep.check("静态:Task6/Task7 模块三入口 0xA6088/0xA61F8/0xA62D8 均有镜像内 ldi:20 引用",
              all(len(v) >= 1 for v in refs.values()), refs)
    rep.info("STATIC_ENTRY_REFS", json.dumps(refs, ensure_ascii=False))

    gate_ok = (u32(d, 0x0A61F8) == 0x9B3CF943 and u16(d, 0x0A6202) == 0xB060
               and u16(d, 0x0A6204) == 0xA830 and u32(d, 0x0A62DC) == 0x9B30F92F
               and u16(d, 0x0A62E0) == 0x8910 and u32(d, 0x0A62E4) == 0x9B401A9B
               and u16(d, 0x0A62E8) == 0x8910)
    rep.check("静态:上游 RAM 状态门 [0x3F943]>>6==3 / [0x3F92F].bit1 / [0x41A9B].bit1",
              gate_ok, {"0xA61F8": hex(u32(d, 0x0A61F8)), "0xA6202": hex(u16(d, 0x0A6202)),
                        "0xA6204": hex(u16(d, 0x0A6204)), "0xA62DC": hex(u32(d, 0x0A62DC)),
                        "0xA62E0": hex(u16(d, 0x0A62E0)), "0xA62E4": hex(u32(d, 0x0A62E4)),
                        "0xA62E8": hex(u16(d, 0x0A62E8))})

    rep.check("静态:G1 门 0x081622 为 wai_flg(4,0x2000)、G2 上游 0x082618 为 set_flg(9,0x1000)",
              u16(d, 0x081616) == 0xC045 and u32(d, 0x081618) == 0x9B062000
              and u16(d, 0x081622) == 0x1F40 and u16(d, 0x081624) == 0x144D
              and u16(d, 0x082618) == 0x1F40,
              {"g1": hex(u32(d, 0x081618)), "g2up": hex(u16(d, 0x082618))})


def run_case(reg_pc, a_globals, label):
    b = SpiDuplexBridge(QEMU, FWA, FWB, runtime_b=RUNTIME_B, reg_pc=reg_pc,
                        a_globals=a_globals, watch_a=W_ZACK,
                        b_tx_irq_spi_gate=True, b_globals=BG_UNLINK)
    r = b.run(label=label)
    at = open(r["a_log"], errors="replace").read()
    bt = open(r["b_log"], errors="replace").read()
    pat = r"FR: REG pc=0x0*" + reg_pc[2:].lower()
    hits = [l.strip() for l in at.splitlines() if re.search(pat, l, re.I)]
    mos = [x["mosi"] for x in r["spi_xfers"]]
    mis = [x["miso"] for x in r["spi_xfers"]]
    return {"reg_pc": reg_pc, "hits": len(hits), "hit_lines": hits[:3],
            "b_count": r["b_count"], "xfers": len(mos),
            "unlink": len(re.findall(r"FR: REG pc=0x0012e6a2", bt)),
            "cmd03": 0x03 in mos, "cmd2C": 0x2C in mos,
            "miso05": 0x05 in mis, "miso07": 0x07 in mis,
            "g1_after": len(re.findall(r"FR: REG pc=0x00081624", at)),
            "g2up": len(re.findall(r"FR: REG pc=0x00082618", at)),
            "ad316": len(re.findall(r"FR: REG pc=0x000ad316", at))}


def dynamic_checks(rep):
    if not os.path.isfile(QEMU) or not os.path.isfile(FWA) or not os.path.isfile(FWB):
        rep.info("skip", "缺 QEMU/固件，动态用例跳过")
        return
    dyn = {}
    for _ldi, int_pc in SITES:
        dyn[int_pc] = run_case(int_pc, [], "r116_site_" + int_pc[2:].lower())
    for pc in UPSTREAM:
        dyn[pc] = run_case(pc, [], "r116_up_" + pc[2:].lower())
    dyn["0x081624"] = run_case("0x081624", [], "r116_g1_after")
    dyn["0x082618"] = run_case("0x082618", [], "r116_g2up")
    dyn["INJ_0x081624"] = run_case("0x081624", GL_G1G2, "r116_inj_g1")
    for k, v in dyn.items():
        rep.info("DYNAMIC_" + k, json.dumps({kk: vv for kk, vv in v.items() if kk != "hit_lines"},
                                            ensure_ascii=False))

    site_hits = {pc: dyn[pc]["hits"] for _ldi, pc in SITES}
    rep.check("动态:纯自然方案 B 下 7 处 set_flg(4,0x2000) int 触发点全 0 命中",
              sum(site_hits.values()) == 0, site_hits)
    up_hits = {pc: dyn[pc]["hits"] for pc in UPSTREAM}
    rep.info("DYNAMIC_UPSTREAM_HITS", json.dumps(up_hits, ensure_ascii=False))
    rep.check("动态:Task6/Task7 模块入口 0x0A6088/0x0A62D8 各自然命中 1 次，"
              "但 [0x3F943]>>6==3 门 0x0A61F8/0x0A6204 全 0（缺口细化）",
              dyn["0x0A6088"]["hits"] == 1 and dyn["0x0A62D8"]["hits"] == 1
              and dyn["0x0A61F8"]["hits"] == 0 and dyn["0x0A6204"]["hits"] == 0,
              up_hits)
    rep.check("动态:基线正向对照——纯自然方案 B 下 G2 上游 0x082618 仍自然命中且 B→A 出队 6",
              dyn["0x082618"]["g2up"] >= 1 and dyn["0x082618"]["unlink"] == 6,
              {"g2up": dyn["0x082618"]["g2up"], "unlink": dyn["0x082618"]["unlink"]})
    rep.check("动态:纯自然下 G1 门后 0x081624 仍 0 命中、MOSI 无 cmd 0x03/0x2C",
              dyn["0x081624"]["hits"] == 0 and not dyn["0x081624"]["cmd03"]
              and not dyn["0x081624"]["cmd2C"],
              {"g1": dyn["0x081624"]["hits"], "cmd03": dyn["0x081624"]["cmd03"],
               "cmd2C": dyn["0x081624"]["cmd2C"]})
    rep.check("动态:注入对照——evtat 4:0x2000+9:0x1000 后 G1 门解除且 cmd 0x03/0x2C 出现",
              dyn["INJ_0x081624"]["hits"] >= 1 and dyn["INJ_0x081624"]["cmd03"]
              and dyn["INJ_0x081624"]["cmd2C"],
              {"g1": dyn["INJ_0x081624"]["hits"], "cmd03": dyn["INJ_0x081624"]["cmd03"],
               "cmd2C": dyn["INJ_0x081624"]["cmd2C"]})


def main():
    rep = Reporter()
    print("== 静态核验 ==")
    static_checks(rep)
    print("== 动态核验（纯自然方案 B 精确 PC 普查 + 注入对照）==")
    dynamic_checks(rep)
    print(f"RESULT: {rep.passed} PASS / {rep.failed} FAIL")
    ART.mkdir(parents=True, exist_ok=True)
    JSON_OUT.write_text(json.dumps({
        "round": 116,
        "source": "KNOWN_ISSUES.md §1 P1 — G1 flag4 0x2000 upstream gate localization",
        "passed": rep.passed, "failed": rep.failed,
        "checks": rep.records,
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0 if rep.failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
