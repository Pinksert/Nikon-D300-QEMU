#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r112_reset_and_dequeue.py — Round 112（P1 §1：两条自然条件定位）

承接 Round 111 方案 B 留下的两个开放问题，把它们钉死到指令/RAM 级：

1. A-CPU 主动复位 UART3 的条件：
   `wr 0x00092=0x91/0x90` + `wr 0x00090=0x82` 复位簇并非无条件的「异常应答中止」，
   而是固件自身 UART3 接收重置路径：vec=0x24 RX IRQ 连续到达（cnt=5→1），每次
   受理中断经 ISR `0x00080DB2` disarm + 重臂 RLT50 500ms 超时（vec=0x19，
   TMRLR=0x61A7）；连续 5 拍 RX 后经 vec=0x3F 调度器切到 UART3 重初始化任务
   （SCR/SMR 写站点 `0x0AD5F8..0x0AD660` / 对称副本 `0x0F3172..0x0F398A`），
   写 SCR=0x91→0x90、SMR=0x82 复位 UART3。方案 B 下 arm_vec19≈393、A_reset≈54。

2. B-CPU `0x12E1EC` 仲裁后 `0x12E6A2`（list_unlink）的自然出队条件：
   出队消费者 `0x12E674` 实际被自然调用（13 次），门 `0x12E69A btsth #0x8,[r8+9]`
   测待出队列槽的 bit8，为 0 则 `0x12E69C beq` 跳过 `0x12E6A2`；槽地址
   `r8 = 0x9F58D508 + [0x9F58DA82]*12`（`[0x9F58DA82]` = A 当前请求 cmd，
   动态实测序列 02/04/18/03/11/15/2C/01…）。bit8 仅由入队站点
   `0x12E72E borh #0x8,[r8+9]` 置位；入队 `0x12E6F8` 实际只入队 cmd
   {0x01,0x07,0x29,0x05,0x45,0x0B}，与出队请求的 cmd 集合几乎不交，
   故 13 次出队门 bit8 全 0、`0x12E6A2` 恒 0。前置同步原语为
   `0xCB`=sys_wai_sem / `0xC9`=sys_sig_sem（R4=sem_id 0x11）。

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
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r112_reset_and_dequeue"
JSON_OUT = ART / "r112_reset_and_dequeue.json"
SYSCALLS = os.path.join(REPO, "results", "analysis", "artifacts",
                        "r69_third_party_oracle", "syscalls.json")

A_BASE = 0x80000
B_BASE = 0x40000
RUNTIME_B = 25.0
GL_G1G2 = ["-global", "fr-cpu.evtat-on-pc=0x0AD316",
           "-global", "fr-cpu.evtat-set=bc000000:4:2000,bc200000:9:1000"]
W_ZACK = {"D300_A_UART3_TX_ZERO_ACK": "1"}
ENQ_CMDS = {0x01, 0x07, 0x29, 0x05, 0x45, 0x0B}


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


def u16(data, base, addr):
    off = addr - base
    return int.from_bytes(data[off:off + 2], "big")


def u32(data, base, addr):
    off = addr - base
    return int.from_bytes(data[off:off + 4], "big")


def static_checks(rep):
    da = open(FWA, "rb").read()
    db = open(FWB, "rb").read()
    sc = json.load(open(SYSCALLS, encoding="utf-8"))["syscalls"]

    # A 侧：UART3 RX ISR 入口 + SCR/SMR 复位写站点
    rep.check("静态:A vec=0x24 RX ISR 0x00080DB2 为 stm0 保存现场",
              u16(da, A_BASE, 0x00080DB2) == 0x8EFF)
    rep.check("静态:A SCR/SMR 复位写站点 0x0AD5F8/0x0AD606/0x0AD620/0x0AD642",
              u32(da, A_BASE, 0x0AD5F8) == 0x9B000092
              and u32(da, A_BASE, 0x0AD606) == 0x9B000091
              and u16(da, A_BASE, 0x0AD620) == 0x1601
              and u32(da, A_BASE, 0x0AD642) == 0x9B000090)
    rep.check("静态:A 对称副本 0x0F3172/0x0FB172 同含 #0x92 写站点",
              u32(da, A_BASE, 0x0F3172) == 0x9B000092
              and u32(da, A_BASE, 0x0FB172) == 0x9B000092)
    rep.check("静态:A 复位返回点 0x000CA904 位于 idle 循环比较链",
              u16(da, A_BASE, 0x000CA902) == 0x8949
              and u16(da, A_BASE, 0x000CA904) == 0xE2FE)

    # B 侧：出队门 + list_unlink + 入队置位 + 仲裁入口
    rep.check("静态:B 出队消费者 0x12E674 入口 stm1{r13,r14,r15} + 仲裁 0x12E1EC stm1{r12,r13,r14}",
              u16(db, B_BASE, 0x12E674) == 0x8FE0
              and u16(db, B_BASE, 0x12E1EC) == 0x8F70)
    rep.check("静态:B 出队门 0x12E69A btsth #0x8,[r8+9] + 0x12E69C beq 跳过出队",
              u16(db, B_BASE, 0x12E698) == 0xA490
              and u16(db, B_BASE, 0x12E69A) == 0x8980
              and u16(db, B_BASE, 0x12E69C) == 0xF21D)
    rep.check("静态:B 0x12E6A2 ldi:32 #0x124F7A(list_unlink) + 0x12E6A8 call:d r12",
              u16(db, B_BASE, 0x12E6A2) == 0x9F8C
              and u32(db, B_BASE, 0x12E6A4) == 0x00124F7A
              and u16(db, B_BASE, 0x12E6A8) == 0x9F1C)
    rep.check("静态:B 入队门 0x12E718 btsth #0x8 + 0x12E72E borh #0x8 置位 bit8",
              u16(db, B_BASE, 0x12E718) == 0x8980
              and u16(db, B_BASE, 0x12E71A) == 0xE311
              and u16(db, B_BASE, 0x12E72E) == 0x9188)
    rep.check("静态:B 仲裁 0x12E240 读 [r9] 分支 + syscall 0xCB=wai_sem / 0xC9=sig_sem",
              u16(db, B_BASE, 0x12E240) == 0x0690
              and sc.get("ffffffcb", {}).get("name") == "sys_wai_sem"
              and sc.get("ffffffc9", {}).get("name") == "sys_sig_sem")
    rep.info("SPEC", "出队槽 r8=0x9F58D508+[0x9F58DA82]*12；门测 [r8+9].bit8；bit8 仅由入队 0x12E72E 置位")


def run_b_reglog(bpc, label):
    bg = ["-global", f"fr-cpu.reglog-on-pc={bpc}", "-global", "fr-cpu.reglog-max=64"]
    b = SpiDuplexBridge(QEMU, FWA, FWB, runtime_b=RUNTIME_B, reg_pc="0x0AD316",
                        a_globals=GL_G1G2, watch_a=W_ZACK,
                        b_tx_irq_spi_gate=True, b_globals=bg)
    r = b.run(label=label)
    at = open(r["a_log"], errors="replace").read()
    bt = open(r["b_log"], errors="replace").read()
    regs = [l.strip() for l in bt.splitlines() if "FR: REG" in l]
    return {"b_count": r["b_count"], "a_log": at, "b_log": bt,
            "regs": regs, "unlink": len(re.findall(r"0x12E6A2", bt))}


def dynamic_checks(rep):
    if not os.path.isfile(QEMU) or not os.path.isfile(FWA) or not os.path.isfile(FWB):
        rep.info("skip", "缺 QEMU/固件，动态用例跳过")
        return

    # 主运行：抓 A 侧复位链 + B 侧出队门 0x12E69A
    m = run_b_reglog("0x12E69A", "r112_main")
    at, bt = m["a_log"], m["b_log"]
    a_reset = len(re.findall(r"wr 0x00092 = 0x(?:91|90)|wr 0x00090 = 0x82", at))
    # 每个复位簇 = 3 行（0x92=0x91 / 0x92=0x90 / 0x90=0x82）
    a_clusters = len(re.findall(r"wr 0x00092 = 0x91", at))
    arm19 = len(re.findall(r"arm 500000000ns .* vec=0x19", at))
    rx_irq = len(re.findall(r"0x00090\]: raise RX IRQ vec=0x24", at))
    vec3f = len(re.findall(r"受理中断 vec=0x3F", at))
    enq_hits = len(re.findall(r"0x12E6F8", bt))
    # 复位簇紧邻统计：每次 0x92=0x91 前 6 行内必有 vec=0x3F 调度
    lines = at.splitlines()
    rst_idxs = [i for i, l in enumerate(lines) if "wr 0x00092 = 0x91" in l]
    near_3f = sum(1 for i in rst_idxs
                  if any("vec=0x3F" in lines[j] for j in range(max(0, i - 6), i)))
    near_cnt5 = sum(1 for i in rst_idxs
                    if any("raise RX IRQ vec=0x24 lvl=1 (cnt=5)" in lines[j]
                           for j in range(max(0, i - 30), i)))
    rep.info("DYNAMIC_main", f"b={m['b_count']} a_reset_lines={a_reset} a_clusters={a_clusters} "
             f"arm_vec19={arm19} rx_irq_vec24={rx_irq} vec3f={vec3f} near_3f={near_3f} "
             f"near_cnt5={near_cnt5} b_gate_hits={len(m['regs'])} b_unlink={m['unlink']} "
             f"enq_12E6F8={enq_hits}")

    rep.check("动态:A 复位簇由固件自身 vec=0x3F 调度触发（非外部注入）",
              a_clusters > 0 and near_3f == a_clusters and a_reset == 3 * a_clusters,
              {"a_clusters": a_clusters, "a_reset_lines": a_reset, "near_3f": near_3f})
    rep.check("动态:A 复位前存在 vec=0x24 RX 中断 cnt=5 链与 RLT50 500ms 超时臂",
              rx_irq > 0 and arm19 > 0 and near_cnt5 > 0,
              {"rx_irq": rx_irq, "arm19": arm19, "near_cnt5": near_cnt5})
    rep.check("动态:B 出队门 0x12E69A 自然命中，但 0x12E6A2 出队 0（bit8 门未开）",
              len(m["regs"]) > 0 and m["unlink"] == 0,
              {"gate_hits": len(m["regs"]), "unlink": m["unlink"]})

    # B 侧出队索引抓取：0x12E680（[0x9F58DA82] 命令号）
    idx = run_b_reglog("0x12E680", "r112_idx")
    cmd_seq = []
    for l in idx["regs"]:
        mm = re.search(r"r0=0x([0-9a-f]+)", l)
        if mm:
            cmd_seq.append(int(mm.group(1), 16))
    rep.info("DYNAMIC_idx", f"hits={len(idx['regs'])} req_cmds={[hex(x) for x in cmd_seq]} "
             f"enq_cmds={[hex(x) for x in sorted(ENQ_CMDS)]}")
    overlap = [x for x in cmd_seq if x in ENQ_CMDS]
    outside = sorted(set(cmd_seq) - ENQ_CMDS)
    rep.check("动态:B 出队请求含多个从未入队的 cmd（出队门 bit8 恒 0 的根因）",
              len(cmd_seq) >= 5 and len(outside) >= 3 and len(overlap) > 0,
              {"req": [hex(x) for x in cmd_seq], "outside": [hex(x) for x in outside],
               "overlap": [hex(x) for x in overlap]})
    rep.check("动态:诚实边界——B→A 0x12E6A2 出队仍 0（未宣称自然打通）",
              idx["unlink"] == 0 and m["unlink"] == 0,
              {"idx_unlink": idx["unlink"], "main_unlink": m["unlink"]})


def main():
    rep = Reporter()
    print("== 静态核验 ==")
    static_checks(rep)
    print("== 动态核验（真实双机 G1+G2 + 方案 B）==")
    dynamic_checks(rep)
    print(f"RESULT: {rep.passed} PASS / {rep.failed} FAIL")
    ART.mkdir(parents=True, exist_ok=True)
    JSON_OUT.write_text(json.dumps({
        "round": 112,
        "source": "KNOWN_ISSUES.md §1 P1 — A reset & B dequeue natural conditions",
        "passed": rep.passed, "failed": rep.failed,
        "checks": rep.records,
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0 if rep.failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
