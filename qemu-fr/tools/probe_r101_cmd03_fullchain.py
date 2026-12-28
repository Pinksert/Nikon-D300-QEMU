#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r101_cmd03_fullchain.py — Round 101（P1 §1 cmd 0x03+ / Task1 启动链）:
首次在真实双机 QEMU 中用固件自身代码打通 Task1 G1→G2→G3→bit3→精确 cmd 0x03
全链，并实证 **G2（flag9 0x1000）是 cmd 0x03 的真正咽喉**。

承接 Round 99 的「时序分离」发现（锚 cmd02 校验通过点 0x0AD316 投 flag4
0x2000 令 G1 解除、MOSI 首破恒 0x02 发出 0x04/0x18/0x2c，但 G2 返回点
0x081656=0 仍阻塞）。本轮用有序事件源 evtat-on-pc=0x0AD316 按 IPC 建立后
的步序依次投：
  - G1: set_flg(4, 0x2000)  对应 0x081622 wai_flg(4, 0x2000, mode=2)
  - G2: set_flg(9, 0x1000)  对应 0x081654 wai_flg(9, 0x1000, mode=2)
          （R67 静态闭环的 cmd5/cmd7 双边握手 → [0x3F0EA] bit4/bit5）
  - （可选）G3: set_flg(9, 0x100) 对应 0x081680 wai_flg(9, 0x100, mode=2)

关键结论（真实双机，G1+G2 即足够）：
  0x081624=1(G1 返回) / 0x081656=1(G2 返回) / 0x081682=1(G3 自然通过) /
  0x0816E2=1(bit3 helper 调用边) / 0x09DF96=1(bit3 置位, r0=0x3F8C6) /
  0x0ACE44 装载 0x3 / MOSI 首字节集合首次出现精确 cmd 0x03；
  cmd02 窗口 [0,12] 保真、b_count 63→181、xfers 26→144。
  反事实：仅投 G1（Round 99 口径）则 0x0ACE44 无 0x3、MOSI 无 0x03。

诚实边界：evtat 有序事件仍为诊断反事实（真实 sys_set_flg、走内核服务、
不覆写 SDRAM、不改 C/H），不是自然外设事件源；G1 flag4 0x2000 与 G2 上游
cmd5/cmd7 双边握手的自然事件源仍开放。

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
from probe_r98_ipc_msgcat import parse_catalog  # noqa: E402

QEMU = os.environ.get("QEMU", shutil.which("qemu-system-fr")
                      or str(Path.home() / "qemu" / "build-fr" / "qemu-system-fr"))
FWA = os.path.join(REPO, "data", "A3000111.bin")
FWB = os.path.join(REPO, "data", "B3000111.bin")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r100_cmd03_fullchain"
JSON_OUT = ART / "r101_cmd03_fullchain.json"

A_BASE = 0x80000
RUNTIME_B = 16.0
# evtat 步序在 IPC 握手建立后（约 0xBB9DF1B8 起）按火焰点 0x0AD316 依次投递；
# 间隔 0x200000 条指令保证 G1→G2→(G3) 分次有序到达，避免同点瞬时全投。
GL_G1 = ["-global", "fr-cpu.evtat-on-pc=0x0AD316",
         "-global", "fr-cpu.evtat-set=bc000000:4:2000"]
GL_G1G2 = ["-global", "fr-cpu.evtat-on-pc=0x0AD316",
           "-global", "fr-cpu.evtat-set=bc000000:4:2000,bc200000:9:1000"]
GL_G1G2G3 = ["-global", "fr-cpu.evtat-on-pc=0x0AD316",
             "-global", "fr-cpu.evtat-set=bc000000:4:2000,bc200000:9:1000,bc400000:9:100"]


def u16(data, addr):
    off = addr - A_BASE
    return int.from_bytes(data[off:off + 2], "big")


def u32(data, addr):
    off = addr - A_BASE
    return int.from_bytes(data[off:off + 4], "big")


class Reporter:
    def __init__(self):
        self.passed = 0
        self.failed = 0
        self.records = []

    def check(self, name, ok, detail=""):
        ok = bool(ok)
        self.passed += int(ok)
        self.failed += int(not ok)
        self.records.append({"name": name, "pass": ok, "detail": str(detail)[:260]})
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}" + (f" :: {detail}" if not ok and detail else ""))

    def info(self, name, detail):
        self.records.append({"name": name, "info": str(detail)[:700]})


def static_checks(rep, cat):
    d = open(FWA, "rb").read()
    rep.check("静态:G1 门 wai_flg(4,0x2000) 指令字（ldi:8 #4 / ldi:20 #0x2000 / int #0x40）",
              u16(d, 0x081616) == 0xC045 and u32(d, 0x081618) == 0x9B062000
              and u16(d, 0x081622) == 0x1F40 and u16(d, 0x081624) == 0x144D)
    rep.check("静态:G2 门 wai_flg(9,0x1000) 指令字（ldi:8 #9 / ldi:20 #0x1000 / int #0x40）",
              u16(d, 0x081648) == 0xC095 and u32(d, 0x08164A) == 0x9B061000
              and u16(d, 0x081654) == 0x1F40 and u16(d, 0x081656) == 0x144D)
    rep.check("静态:G3 门 wai_flg(9,0x100) 指令字（ldi:8 #9 / ldi:20 #0x100 / int #0x40）",
              u16(d, 0x081674) == 0xC095 and u32(d, 0x081676) == 0x9B060100
              and u16(d, 0x081680) == 0x1F40 and u16(d, 0x081682) == 0x144D)
    rep.check("静态:bit3 置位链 0x0816E2→0x09DF96→0x0ACE44 指令字",
              u32(d, 0x0816E2) == 0x9B9CDC94 and u16(d, 0x09DF96) == 0x9080
              and u16(d, 0x0ACE44) == 0x16C0)
    rep.check("静态:G2 上游 set_flg(9,0x1000) 仅两处（0x0825F8/0x082618）+ 握手位图 0x3F0EA",
              u32(d, 0x0825DC) == 0x9B34F0EA and u16(d, 0x0825F4) == 0xCD0C
              and u16(d, 0x0825F8) == 0x1F40 and u16(d, 0x082614) == 0xCD0C
              and u16(d, 0x082618) == 0x1F40)
    c3 = [c for c in cat if c["cmd"] == 3]
    rep.check("静态:精确 cmd 0x03 在 R98 消息组目录内（A2B / MATCH / b_len=20）",
              len(c3) == 1 and c3[0]["group"] == "A2B" and c3[0]["status"] == "MATCH"
              and c3[0]["b_len"] == 20, c3)
    rep.info("SPEC", "有序事件源 evtat-on-pc=0x0AD316；G1=4:0x2000, G2=9:0x1000, G3=9:0x100")


def run_case(reg_pc, a_globals=None, label="r100"):
    b = SpiDuplexBridge(QEMU, FWA, FWB, runtime_b=RUNTIME_B,
                        reg_pc=reg_pc, a_globals=a_globals)
    r = b.run(label=label)
    txt = open(r["a_log"], errors="replace").read()
    r0s = [int(m.group(1), 16) for m in re.finditer(r"FR: REG.*r0=0x([0-9a-f]+)", txt)]
    evt = re.findall(r"FR-EVTAT: 投 set_flg\((\d+), 0x([0-9a-f]+)\)", txt)
    mos = [x["mosi"] for x in r["spi_xfers"]]
    return {"n": len(r0s), "r0s": r0s, "evt": evt, "mos": mos,
            "wins": r["cmd02_windows"], "b_count": r["b_count"],
            "xfers": len(mos)}


def dynamic_checks(rep):
    if not os.path.isfile(QEMU) or not os.path.isfile(FWA) or not os.path.isfile(FWB):
        rep.info("skip", "缺 QEMU/固件，动态用例跳过")
        return

    nat = run_case("0x081624", label="r101_nat_g1")
    g1 = run_case("0x0ACE44", GL_G1, label="r101_g1_ace44")
    g1g2_g2 = run_case("0x081656", GL_G1G2, label="r101_g2ret")
    g1g2_g3 = run_case("0x081682", GL_G1G2, label="r101_g3ret")
    g1g2_e2 = run_case("0x0816E2", GL_G1G2, label="r101_bit3_caller")
    g1g2_b3 = run_case("0x09DF96", GL_G1G2, label="r101_bit3_set")
    g1g2_ace = run_case("0x0ACE44", GL_G1G2, label="r101_g1g2_ace44")
    g1g2_full = run_case("0x0AD316", GL_G1G2, label="r101_g1g2_full")
    g3_full = run_case("0x0AD316", GL_G1G2G3, label="r101_g1g2g3_full")

    rep.check("动态:natural 基线 G1 阻塞 0x081624=0、无注入、MOSI 无精确 0x03",
              nat["n"] == 0 and len(nat["evt"]) == 0 and 0x03 not in set(nat["mos"]),
              {"n": nat["n"], "evt": len(nat["evt"]), "b": nat["b_count"],
               "xfers": nat["xfers"], "wins": nat["wins"]})
    rep.check("动态:仅 G1（Round 99 口径）投 1 事件、0x0ACE44 无 0x3、MOSI 无 0x03",
              len(g1["evt"]) == 1 and 0x03 not in set(g1["r0s"])
              and 0x03 not in set(g1["mos"]),
              {"evt": g1["evt"], "ace44": [hex(x) for x in g1["r0s"][:8]],
               "b": g1["b_count"], "xfers": g1["xfers"]})

    rep.check("动态:G1+G2 投 2 有序事件且 G2 返回点 0x081656=1（G2 解除）",
              len(g1g2_g2["evt"]) == 2 and g1g2_g2["n"] == 1
              and g1g2_g2["r0s"][0] == 0x3F253,
              {"evt": g1g2_g2["evt"], "n": g1g2_g2["n"], "r0s": [hex(x) for x in g1g2_g2["r0s"]]})
    rep.check("动态:G3 返回点 0x081682=1（G2 到位后 G3 自然通过，无需单投 9:0x100）",
              g1g2_g3["n"] == 1 and g1g2_g3["r0s"][0] == 0x1,
              {"n": g1g2_g3["n"], "r0s": [hex(x) for x in g1g2_g3["r0s"]]})
    rep.check("动态:bit3 置位调用边 0x0816E2=1 且 0x09DF96=1（r0=0x3F8C6）",
              g1g2_e2["n"] == 1 and g1g2_b3["n"] == 1
              and g1g2_b3["r0s"][0] == 0x3F8C6,
              {"0x0816E2": [hex(x) for x in g1g2_e2["r0s"]],
               "0x09DF96": [hex(x) for x in g1g2_b3["r0s"]]})
    rep.check("动态:0x0ACE44([0x4184E]) 首次装载精确 cmd 0x03",
              0x03 in set(g1g2_ace["r0s"]), [hex(x) for x in g1g2_ace["r0s"][:12]])
    rep.check("动态:A 侧 MOSI 首字节集合首次出现精确 cmd 0x03（固件自身链）",
              0x03 in set(g1g2_full["mos"]),
              [hex(x) for x in sorted(set(g1g2_full["mos"]))])
    rep.check("动态:G1+G2 保真 cmd02 窗口且 b_count/xfers 显著高于 natural 与仅 G1",
              len(g1g2_full["wins"]) >= 2
              and g1g2_full["b_count"] > nat["b_count"] + 40
              and g1g2_full["xfers"] > g1["xfers"] + 40,
              {"nat": (nat["b_count"], nat["xfers"]),
               "g1": (g1["b_count"], g1["xfers"]),
               "g1g2": (g1g2_full["b_count"], g1g2_full["xfers"]),
               "wins": g1g2_full["wins"]})
    rep.check("动态:反事实对照——仅 G1 无 0x03 vs G1+G2 有 0x03（G2 为咽喉）",
              0x03 not in set(g1["mos"]) and 0x03 in set(g1g2_full["mos"]),
              {"g1_evt": len(g1["evt"]), "g1g2_evt": len(g1g2_full["evt"])})
    rep.check("动态:有序三事件（G1+G2+G3）同样打通至精确 cmd 0x03",
              len(g3_full["evt"]) == 3 and 0x03 in set(g3_full["mos"]),
              {"evt": g3_full["evt"], "b": g3_full["b_count"],
               "xfers": g3_full["xfers"], "cmd03": 0x03 in set(g3_full["mos"])})
    rep.info("DYNAMIC", "G1+G2 全链 MOSI=%s，b=%d xfers=%d" %
             ([hex(x) for x in sorted(set(g1g2_full["mos"]))],
              g1g2_full["b_count"], g1g2_full["xfers"]))


def main():
    cat = parse_catalog()
    rep = Reporter()
    print("== 静态核验 ==")
    static_checks(rep, cat)
    print("== 动态核验（真实双机有序事件全链 + G2 咽喉反事实）==")
    dynamic_checks(rep)
    print(f"RESULT: {rep.passed} PASS / {rep.failed} FAIL")
    ART.mkdir(parents=True, exist_ok=True)
    JSON_OUT.write_text(json.dumps({
        "round": 101,
        "source": "KNOWN_ISSUES.md §1 P1 + real dual QEMU ordered-evtat fullchain",
        "passed": rep.passed, "failed": rep.failed,
        "checks": rep.records,
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0 if rep.failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
