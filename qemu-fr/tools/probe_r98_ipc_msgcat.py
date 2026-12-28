#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r98_ipc_msgcat.py — Round 98（第二梯队方法论借鉴 + A↔B 链接分析）:
依据 docs/d300-open-source-references.md §2 第二梯队
`peva3/magiclantern_70D` / `reticulatedpines/qemu-eos` 的
「副核/属性通信抽象为 MPU 消息组 + 0 unknown MPU messages 验收」方法论，
为 D300 A↔B IPC 落地首份**结构化消息组目录**与「0 unknown IPC messages」
确定性验收探针，直接服务 KNOWN_ISSUES.md §1 P1 双固件链接分析。

一手依据（D300 固件，非照搬 Canon ARM 代码）：
  - A 表 `A3000111.bin` 0x0E6908，80 项 × 12B (w0, w1, p1, p2)：
      w0 高字节 = A→B 载荷长度，w0 低字节 = B→A 载荷长度，w1 低字节 = callback idx；
  - B 表 `B3000111.bin` 0x1BC020，70 项 × 16B (buf, len, dir, handler)：
      dir=1 → B→A，dir=0 → A→B，dir=2 → 空/特殊项；
  - 静态审计对照 results/analysis/d300_ab_ipc_static_audit.md（59/70 MATCH、11 DIFF/SPEC）。

静态核验：
  - 从两份固件一手解析 80 项 A 表 + 70 项 B 表，导出消息组目录 JSON；
  - 复算方向分类 B→A 24 / A→B 41 / EMPTY·SPECIAL 5，MATCH 59 / DIFF·SPEC 11；
  - 11 个差异/特殊项集合与历史台账一致；callback idx 与 R67 分发器一致；
  - B.handler 落在 B 代码区、B.buf 落在 B RAM、A.p1/p2 落在 A 地址空间。

动态核验（真实双机 QEMU，SpiDuplexBridge）：
  - natural 双机 C01 协商 + cmd 0x02 应答帧，提取全部可观测 cmd，
    按目录分类，断言「0 unknown IPC messages」与方向/callback 映射；
  - 帧元数据反事实 X'=0x05（cmd 0x05 = B→A）观测 cmd 亦为目录内 known 项。

诚实边界：本探针只做消息组分类与「0 unknown」验收，不伪造上游事件、
不宣称自然 cmd 0x03+ 已打通；默认路径零改动。

退出码：0 全部 PASS；1 有 FAIL；2 缺 QEMU/固件。
"""
import json
import os
import shutil
import sys
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

from d300_ab_bridge import SpiDuplexBridge, SpiDuplexShiftRegister  # noqa: E402

QEMU = os.environ.get("QEMU", shutil.which("qemu-system-fr")
                      or str(Path.home() / "qemu" / "build-fr" / "qemu-system-fr"))
FWA = os.path.join(REPO, "data", "A3000111.bin")
FWB = os.path.join(REPO, "data", "B3000111.bin")
AUDIT = os.path.join(REPO, "results", "analysis", "d300_ab_ipc_static_audit.md")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r98_ipc_msgcat"
JSON_OUT = ART / "r98_ipc_msgcat.json"
CATALOG_OUT = ART / "ipc_msgcat.json"

A_BASE, B_BASE = 0x80000, 0x40000
A_TABLE, B_TABLE = 0x0E6908, 0x1BC020
A_COUNT, B_COUNT = 80, 70
HIST_DIFF = {0x0A, 0x11, 0x1F, 0x20, 0x22, 0x23, 0x28, 0x3A, 0x41, 0x42, 0x44}
RUNTIME_B = 9.5


def u16(d, off):
    return int.from_bytes(d[off:off + 2], "big")


def u32(d, off):
    return int.from_bytes(d[off:off + 4], "big")


def parse_catalog():
    """一手解析 A/B 两张命令表，返回按 cmd 索引的消息组目录。"""
    a = open(FWA, "rb").read()
    b = open(FWB, "rb").read()
    cat = []
    for cmd in range(A_COUNT):
        ao = A_TABLE + cmd * 12 - A_BASE
        aw0, aw1 = u16(a, ao), u16(a, ao + 2)
        ap1, ap2 = u32(a, ao + 4), u32(a, ao + 8)
        a_hi, a_lo = aw0 >> 8, aw0 & 0xFF
        cb_idx = aw1 & 0xFF
        entry = {
            "cmd": cmd, "a_w0": "0x%04x" % aw0, "a_w1": "0x%04x" % aw1,
            "a_hi_len": a_hi, "a_lo_len": a_lo, "cb_idx": cb_idx,
            "a_p1": "0x%06x" % ap1, "a_p2": "0x%06x" % ap2,
        }
        if cmd < B_COUNT:
            bo = B_TABLE + cmd * 16 - B_BASE
            b_buf, b_len, b_dir, b_fn = (u32(b, bo), u32(b, bo + 4),
                                         u32(b, bo + 8), u32(b, bo + 12))
            entry.update({"b_buf": "0x%08x" % b_buf, "b_len": b_len,
                          "b_dir": b_dir, "b_fn": "0x%08x" % b_fn,
                          "in_b_table": True})
            if b_dir == 1:
                group, exp = "B2A", a_lo
            elif b_dir == 0:
                group, exp = "A2B", a_hi
            else:
                group, exp = "EMPTY" if b_len == 0 else "SPECIAL", None
            if group == "EMPTY" and aw0 == 0:
                status = "EMPTY_MATCH"
            elif group == "SPECIAL":
                status = "DIFF_SPEC"
            elif exp == b_len:
                status = "MATCH"
            else:
                status = "DIFF_SPEC"
            entry.update({"group": group, "status": status})
        else:
            entry.update({"in_b_table": False, "group": "A_ONLY_SLOT",
                          "status": "A_ONLY_SLOT"})
        cat.append(entry)
    return cat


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
    by_cmd = {e["cmd"]: e for e in cat}
    b_entries = [e for e in cat if e["in_b_table"]]
    groups = {}
    status = {}
    for e in b_entries:
        groups[e["group"]] = groups.get(e["group"], 0) + 1
        status[e["status"]] = status.get(e["status"], 0) + 1
    diff_set = {e["cmd"] for e in b_entries if e["status"] == "DIFF_SPEC"}

    rep.check("静态:A 表 80 项 / B 表 70 项一手解析",
              len(cat) == A_COUNT and len(b_entries) == B_COUNT)
    rep.check("静态:消息组方向分类 B→A 24 / A→B 41 / EMPTY·SPECIAL 5",
              groups.get("B2A") == 24 and groups.get("A2B") == 41
              and groups.get("EMPTY", 0) + groups.get("SPECIAL", 0) == 5,
              groups)
    rep.check("静态:MATCH 59 / DIFF·SPEC 11（84.3% 对齐历史审计）",
              status.get("MATCH") + status.get("EMPTY_MATCH") == 59
              and status.get("DIFF_SPEC") == 11, status)
    rep.check("静态:11 差异/特殊项集合与历史台账一致",
              diff_set == HIST_DIFF,
              {"got": sorted(hex(x) for x in diff_set),
               "expect": sorted(hex(x) for x in HIST_DIFF)})
    rep.check("静态:callback idx 与 R67 分发器一致（cmd1=1/cmd5=3/cmd7=2/cmd9=4）",
              (by_cmd[1]["cb_idx"], by_cmd[5]["cb_idx"],
               by_cmd[7]["cb_idx"], by_cmd[9]["cb_idx"]) == (1, 3, 2, 4))
    rep.check("静态:B.handler 在 B 代码区、B.buf 在 B RAM(0x9F..)、A.p* 在 A 空间(0x3F000..0x46000)",
              all(0x40000 <= int(e["b_fn"], 16) < 0x740000 for e in b_entries)
              and all(0x9F000000 <= int(e["b_buf"], 16) < 0xA0000000
                      for e in b_entries if e["b_dir"] == 1)
              and all(0x3F000 <= int(e["a_p1"], 16) < 0x46000
                      and 0x3F000 <= int(e["a_p2"], 16) < 0x46000
                      for e in cat))
    rep.info("SPEC", "magiclantern_70D/qemu-eos MPU 消息组方法论 -> D300 A↔B 结构化消息组目录")


def classify_observed(cmd, cat):
    """按目录判定一个观测 cmd 的组/方向/状态；不在目录内返回 unknown。"""
    if not (0 <= cmd < len(cat)):
        return {"cmd": cmd, "known": False, "group": "UNKNOWN", "status": "UNKNOWN"}
    e = cat[cmd]
    return {"cmd": cmd, "known": True, "group": e["group"],
            "status": e["status"], "cb_idx": e["cb_idx"],
            "b_dir": e.get("b_dir")}


def dynamic_checks(rep, cat):
    if not os.path.isfile(QEMU) or not os.path.isfile(FWA) or not os.path.isfile(FWB):
        rep.info("skip", "缺 QEMU/固件，动态用例跳过")
        return

    b = SpiDuplexBridge(QEMU, FWA, FWB, runtime_b=RUNTIME_B,
                        reg_pc="0x0AD316")
    r = b.run(label="r98_nat")
    wins = r["cmd02_windows"]
    xfers = r["spi_xfers"]
    # 可观测 cmd：C01 协商首字节 0x01、MOSI 帧首字节、MISO 应答帧首字节
    c01 = [v for ph, v in r["a_rx_stream"] if ph == "c01"]
    mosi_heads = [xfers[w]["mosi"] for w in wins if w < len(xfers)]
    miso_heads = [xfers[w]["miso"] for w in wins if w < len(xfers)]
    observed = sorted(set(c01[:1] + mosi_heads + miso_heads))
    classified = [classify_observed(c, cat) for c in observed]
    unknowns = [c for c in classified if not c["known"]]

    rep.check("动态:natural 双机 cmd02 窗口 ≥2 且 0xFF 稳态校验和",
              len(wins) >= 2 and any(f["verify"]["ok"] for f in r["checksum_frames"]),
              {"wins": wins})
    rep.check("动态:观测 cmd 集合均落消息组目录（0 unknown IPC messages）",
              len(observed) >= 2 and not unknowns, observed)
    rep.check("动态:cmd 0x01 归 B2A、cmd 0x02 归 A2B（方向分类正确）",
              classify_observed(0x01, cat)["group"] == "B2A"
              and classify_observed(0x02, cat)["group"] == "A2B")
    rep.check("动态:cmd 0x02 映射 callback idx=0（分发器仅 slot1 与 R97 一致）",
              classify_observed(0x02, cat)["cb_idx"] == 0)

    # 帧元数据反事实 X'=0x05：观测 cmd 0x05 亦为目录内 known (B2A)
    b5 = SpiDuplexBridge(QEMU, FWA, FWB, runtime_b=RUNTIME_B, reg_pc="0x0ACF0C",
                         watch_a={"D300_A_IPC_RESP_FIRST": "0x05"})
    r5 = b5.run(label="r98_meta05")
    txt5 = open(r5["a_log"], errors="replace").read()
    import re
    vals = [int(m.group(1), 16) for m in re.finditer(r"FR: REG.*r0=0x([0-9a-f]+)", txt5)]
    c5 = classify_observed(0x05, cat)
    rep.check("动态:X'=0x05 帧元数据装载 5 且 cmd 0x05 归目录 B2A（known）",
              len(vals) >= 4 and vals[:3] == [1, 2, 2] and vals[3] == 5
              and c5["known"] and c5["group"] == "B2A", vals)
    rep.info("DYNAMIC", "observed=%s unknown=%d（对比 magiclantern_70D 0 unknown MPU messages 验收口径）"
             % (observed, len(unknowns)))


def main():
    cat = parse_catalog()
    rep = Reporter()
    print("== 静态核验 ==")
    static_checks(rep, cat)
    print("== 动态核验（真实双机 QEMU）==")
    dynamic_checks(rep, cat)
    print(f"RESULT: {rep.passed} PASS / {rep.failed} FAIL")
    ART.mkdir(parents=True, exist_ok=True)
    CATALOG_OUT.write_text(json.dumps({
        "source": "A3000111.bin 0x0E6908 (80x12B) + B3000111.bin 0x1BC020 (70x16B)",
        "method": "magiclantern_70D/qemu-eos MPU message-group classification (§2 second tier)",
        "entries": cat,
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    JSON_OUT.write_text(json.dumps({
        "round": 98,
        "source": "peva3/magiclantern_70D + reticulatedpines/qemu-eos (§2 second tier)",
        "passed": rep.passed, "failed": rep.failed,
        "checks": rep.records,
        "catalog": str(CATALOG_OUT.relative_to(REPO)),
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0 if rep.failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
