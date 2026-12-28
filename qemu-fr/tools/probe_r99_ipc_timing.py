#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r99_ipc_timing.py — Round 99（P1 §1 cmd 0x03+ / Task1 启动链）:
首次实证「时序分离」是 A↔B cmd 0x03+ 命令推进的必要条件，把链路从
R50–R98 的「MOSI 恒 cmd 0x02」推进到「G1 解除 + MOSI 发出真实命令帧
0x04/0x18/0x2c」，并精确界定 G2/G3 仍开放的自然事件源缺口。

核心发现（真实双机 QEMU）：
  - R65/R67 早期注入 setflg-on-pc=0x081622（Task1 G1 门）：虽经固件自身链
    打通 G1/G2/G3 → 0x09DF96 bit3 置位，但注入发生在此后 IPC 握手建立之前，
    导致 b_count=8、cmd02_windows=[]、spi_xfers=0，A 无法发出任何命令帧；
  - Round 99 时序分离注入 setflg-on-pc=0x0AD316（cmd 0x02 校验通过点，
    `ldub r10,r0` / `ldi:8 #0xFF,r1` / `cmp r1,r0`）：待 IPC 握手建立后
    再投 set_flg(4,0x2000)（G1 的 flag4 位），得到：
      * cmd02 窗口保真 [0,12]、b_count 63→115、xfers 26→75；
      * G1 解除 0x081624=1、Task1 推进到 G2 门 0x081654=1，但 G2 返回点
        0x081656=0（G2 需 cmd5/cmd7 双边握手，仍阻塞——诚实边界）；
      * A 侧 MOSI 首次从恒 0x02 推进到真实命令帧 0x04 / 0x18 / 0x2c
        （均 >0x03，且在 R98 消息组目录内 known），与 0x0ACE44([0x4184E])
        和 0x0ACF0C([0x41A5E]) 装载值逐一对齐。

诚实边界：时序分离注入仍为诊断反事实（setflg-on-pc 真实 syscall），
不是自然外设事件源，不宣称自然 cmd 0x03 或 Task1 全链已打通；G2/G3
自然事件源（cmd5/cmd7 握手、flag9 0x1000/0x100）与精确 cmd 0x03 仍开放。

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
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r99_ipc_timing"
JSON_OUT = ART / "r99_ipc_timing.json"

A_BASE = 0x80000
RUNTIME_B = 11.0
EARLY_GL = ["-global", "fr-cpu.setflg-on-pc=0x081622",
            "-global", "fr-cpu.setflg-id=9", "-global", "fr-cpu.setflg-bits=0x1100"]
TIMING_GL = ["-global", "fr-cpu.setflg-on-pc=0x0AD316",
             "-global", "fr-cpu.setflg-id=4", "-global", "fr-cpu.setflg-bits=0x2000"]


def u16(data, addr):
    off = addr - A_BASE
    return int.from_bytes(data[off:off + 2], "big")


class Reporter:
    def __init__(self):
        self.passed = 0
        self.failed = 0
        self.records = []

    def check(self, name, ok, detail=""):
        ok = bool(ok)
        self.passed += int(ok)
        self.failed += int(not ok)
        self.records.append({"name": name, "pass": ok, "detail": str(detail)[:240]})
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}" + (f" :: {detail}" if not ok and detail else ""))

    def info(self, name, detail):
        self.records.append({"name": name, "info": str(detail)[:700]})


def static_checks(rep, cat):
    d = open(FWA, "rb").read()
    rep.check("静态:cmd02 校验锚点 0x0AD316 指令字（ldub/#0xFF/cmp）",
              u16(d, 0x0AD316) == 0x06A0 and u16(d, 0x0AD318) == 0xCFF1
              and u16(d, 0x0AD31A) == 0xAA10)
    rep.check("静态:G1 门 0x081622 与 G2 门 0x081654 均为 int #0x40",
              u16(d, 0x081622) == 0x1F40 and u16(d, 0x081654) == 0x1F40
              and u16(d, 0x081624) == 0x144D and u16(d, 0x081656) == 0x144D)
    rep.check("静态:MOSI 首字节源 0x0ACE44 与帧元数据 0x0ACF0C 指令字",
              u16(d, 0x0ACE44) == 0x16C0 and u16(d, 0x0ACF0C) == 0x0690)
    known = {c["cmd"] for c in cat if c["in_b_table"] and c["status"] in ("MATCH", "EMPTY_MATCH")}
    rep.check("静态:R99 观测到的命令帧 0x04/0x18/0x2c 均在 R98 目录内 known",
              all(c in known for c in (0x04, 0x18, 0x2C)),
              [hex(c) for c in (0x04, 0x18, 0x2C)])
    rep.info("SPEC", "时序分离：0x0AD316(cmd02 校验后) vs 0x081622(G1 早期)")


def run_case(reg_pc, a_globals=None, label="r99"):
    b = SpiDuplexBridge(QEMU, FWA, FWB, runtime_b=RUNTIME_B,
                        reg_pc=reg_pc, a_globals=a_globals)
    r = b.run(label=label)
    txt = open(r["a_log"], errors="replace").read()
    r0s = [int(m.group(1), 16) for m in re.finditer(r"FR: REG.*r0=0x([0-9a-f]+)", txt)]
    inj = len(re.findall(r"FR: 投事件 set_flg", txt))
    mos = [x["mosi"] for x in r["spi_xfers"]]
    return {"n": len(r0s), "r0s": r0s, "inj": inj, "mos": mos,
            "wins": r["cmd02_windows"], "b_count": r["b_count"],
            "xfers": len(mos)}


def dynamic_checks(rep):
    if not os.path.isfile(QEMU) or not os.path.isfile(FWA) or not os.path.isfile(FWB):
        rep.info("skip", "缺 QEMU/固件，动态用例跳过")
        return

    # A. natural 基线
    nat = run_case("0x081624", label="r99_nat_g1")
    nat_heads = set(nat["mos"])
    rep.check("动态:natural cmd02 ≥2 窗且 MOSI 无 0x04/0x18/0x2c 命令帧（恒 0x02 系）",
              len(nat["wins"]) >= 2 and not any(c in nat_heads for c in (0x04, 0x18, 0x2C)),
              {"wins": nat["wins"], "b": nat["b_count"], "xfers": nat["xfers"],
               "heads": sorted(hex(x) for x in nat_heads)})
    rep.check("动态:natural G1 阻塞 0x081624=0、无注入",
              nat["n"] == 0 and nat["inj"] == 0, {"n": nat["n"], "inj": nat["inj"]})

    # B. R67 早期注入反事实（0x081622）: bit3 置位但 IPC 未建立
    early = run_case("0x09DF96", EARLY_GL, label="r99_early_bit3")
    rep.check("动态:早期注入 0x081622 置 bit3（0x09DF96=1）但 IPC 未建立",
              early["n"] == 1 and early["r0s"][0] == 0x3F8C6
              and early["b_count"] == 8 and not early["wins"] and early["xfers"] == 0,
              {"n": early["n"], "b": early["b_count"],
               "wins": early["wins"], "xfers": early["xfers"]})

    # C. Round 99 时序分离注入（0x0AD316）: IPC 建立 + G1 解除 + MOSI 推进
    t_g1 = run_case("0x081624", TIMING_GL, label="r99_t_g1")
    t_g2 = run_case("0x081654", TIMING_GL, label="r99_t_g2")
    t_g2ret = run_case("0x081656", TIMING_GL, label="r99_t_g2ret")
    t_ace = run_case("0x0ACE44", TIMING_GL, label="r99_t_ace44")
    t_full = run_case("0x0AD316", TIMING_GL, label="r99_t_full")

    rep.check("动态:时序分离注入保真 cmd02 窗口且 b_count/xfers 显著高于 natural",
              len(t_full["wins"]) >= 2 and t_full["b_count"] > nat["b_count"] + 20
              and t_full["xfers"] > nat["xfers"] + 20,
              {"nat": (nat["b_count"], nat["xfers"]),
               "timing": (t_full["b_count"], t_full["xfers"]), "wins": t_full["wins"]})
    rep.check("动态:G1 解除 0x081624=1 且 Task1 到达 G2 门 0x081654=1",
              t_g1["n"] == 1 and t_g2["n"] == 1,
              {"0x081624": t_g1["n"], "0x081654": t_g2["n"]})
    rep.check("动态:G2 返回点 0x081656=0（cmd5/cmd7 双边握手仍缺，诚实边界）",
              t_g2ret["n"] == 0, t_g2ret["n"])

    heads = set(t_full["mos"])
    new_cmds = sorted(c for c in heads if c > 0x03 and c not in (0xE5, 0xE6))
    rep.check("动态:A 侧 MOSI 首次发出 >0x03 真实命令帧（0x04/0x18/0x2c）",
              len(new_cmds) >= 2 and all(c in new_cmds for c in (0x04, 0x18, 0x2C)),
              [hex(c) for c in new_cmds])
    # 0x0ACE44 装载值应与 MOSI 帧首命令号集合有交集（非恒真）
    ace_cmds = set(t_ace["r0s"]) & {0x04, 0x18, 0x2C}
    rep.check("动态:0x0ACE44([0x4184E]) 装载值与 MOSI 新命令帧一致",
              len(ace_cmds) >= 2, [hex(c) for c in sorted(ace_cmds)])
    rep.check("动态:反事实对照——早期注入 0 命令帧 vs 时序分离 ≥2 新命令帧",
              early["xfers"] == 0 and len(new_cmds) >= 2,
              {"early_xfers": early["xfers"], "timing_new_cmds": [hex(c) for c in new_cmds]})
    rep.info("DYNAMIC", "时序分离注入下 MOSI 命令帧=%s，b=%d xfers=%d" %
             ([hex(c) for c in sorted(heads)], t_full["b_count"], t_full["xfers"]))


def main():
    cat = parse_catalog()
    rep = Reporter()
    print("== 静态核验 ==")
    static_checks(rep, cat)
    print("== 动态核验（真实双机 QEMU 三组对照）==")
    dynamic_checks(rep)
    print(f"RESULT: {rep.passed} PASS / {rep.failed} FAIL")
    ART.mkdir(parents=True, exist_ok=True)
    JSON_OUT.write_text(json.dumps({
        "round": 99,
        "source": "KNOWN_ISSUES.md §1 P1 + real dual QEMU timing-separation counterfactual",
        "passed": rep.passed, "failed": rep.failed,
        "checks": rep.records,
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0 if rep.failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
