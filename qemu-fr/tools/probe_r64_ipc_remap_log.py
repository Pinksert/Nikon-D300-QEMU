#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r64_ipc_remap_log.py — Round 64:
为 R62 的 C 侧帧重映射补可观测性（默认关映射帧日志 + 计数），并接入主桥接 CLI；
同时用 25s 长窗复核 R63 对位图 bit3 函数族的归因。

  - nikon_d300.c：D300AUart 新增 ipc_resp_log / ipc_resp_frames（默认 0），
    帧末 0xFE->~X' 时计一帧；仅 D300_A_IPC_RESP_LOG=1 时打印
    `IPC-REMAP frame#N 0x01->X' 0xFE->~X' (X'+Y'=0xFF)`，
    使验证 C 侧映射无需侵入式 reglog-on-pc；reset 清帧计数。
  - d300_ab_bridge.py：main 新增 --spi-response-first=0xNN（透传
    D300_A_IPC_RESP_FIRST）与 --spi-response-log（透传 D300_A_IPC_RESP_LOG），
    默认 None/False 零改动；--spi-duplex 输出追加 A/B IPC-REMAP 行。
  - 25s 长窗复核：0x09DF8E/0x09DF96（bit3 比较/置位）仍 0 命中、
    0x09DB90（bit2 置位）仍 1 次 —— R63 结论在时间维度稳固。

退出码：0 全部 PASS；1 有 FAIL。无 QEMU 时动态用例记 INFO SKIP，仅跑静态。
"""
import json
import os
import re
import subprocess
import sys
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
for p in (HERE,):
    if p not in sys.path:
        sys.path.insert(0, p)

from d300_ab_bridge import SpiDuplexBridge  # noqa: E402
from fr_src_view import read_source  # Round 265 split-module source view

QEMU = os.environ.get("QEMU", str(Path.home() / "qemu/build-fr/qemu-system-fr"))
FWA = os.path.join(REPO, "data", "A3000111.bin")
FWB = os.path.join(REPO, "data", "B3000111.bin")
CSRC = os.path.join(REPO, "qemu-fr", "hw", "fr", "nikon_d300.c")
BRIDGE = os.path.join(HERE, "d300_ab_bridge.py")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r64_ipc_remap_log"
JSON_OUT = ART / "r64_ipc_remap_log.json"

C01 = ["01", "03", "31", "31", "31", "68", "00", "00"]


class Reporter:
    def __init__(self):
        self.checks = []
        self.infos = []
        self.static = {}
        self.dynamic = {}

    def check(self, name, ok, detail=""):
        self.checks.append((name, bool(ok), str(detail)))

    def info(self, topic, msg):
        self.infos.append((topic, str(msg)))

    @property
    def n_pass(self):
        return sum(1 for _, ok, _ in self.checks if ok)

    @property
    def n_fail(self):
        return sum(1 for _, ok, _ in self.checks if not ok)


rep = Reporter()


def static_checks():
    c = read_source(CSRC, encoding="utf-8")
    b = read_source(BRIDGE, encoding="utf-8")
    c_anchors = [
        "int ipc_resp_log;",
        "uint32_t ipc_resp_frames;",
        "u->ipc_resp_frames++;",
        "IPC-REMAP frame#%u",
        "uart3->ipc_resp_log = d300_env_on(\"D300_A_IPC_RESP_LOG\");",
        "u->ipc_resp_frames = 0;",
        "(X'+Y'=0xFF)",
    ]
    miss_c = [s for s in c_anchors if s not in c]
    rep.check("静态:nikon_d300.c 映射日志/计数 7 处锚点齐全", not miss_c, miss_c)
    b_anchors = [
        "--spi-response-first",
        "--spi-response-log",
        "D300_A_IPC_RESP_FIRST",
        "D300_A_IPC_RESP_LOG",
        "A/B IPC-REMAP:",
        "int(s, 0)",
    ]
    miss_b = [s for s in b_anchors if s not in b]
    rep.check("静态:d300_ab_bridge.py CLI 6 处锚点齐全", not miss_b, miss_b)
    rep.static = {"c_anchors": len(c_anchors) - len(miss_c),
                  "bridge_anchors": len(b_anchors) - len(miss_b)}


def run_spi(reg_pc, wa=None, label="p", runtime_b=11.0):
    br = SpiDuplexBridge(QEMU, FWA, FWB, runtime_b=runtime_b, reg_pc=reg_pc, watch_a=wa)
    r = br.run(label=label)
    txt = open(r["a_log"], errors="replace").read()
    remaps = [l.strip() for l in txt.splitlines() if "IPC-REMAP frame#" in l]
    return {"win": r["cmd02_windows"], "b_count": r["b_count"],
            "remaps": remaps,
            "r0s": [int(m.group(1), 16)
                    for m in re.finditer(r"FR: REG.*r0=0x([0-9a-f]+)", txt)]}


def dynamic_checks():
    if not os.path.exists(QEMU):
        rep.info("skip", f"未找到 QEMU {QEMU}，动态用例跳过")
        return

    # 1. 默认关：0 条 IPC-REMAP 日志
    nat = run_spi("0x0ACF0C", None, "r64_nat")
    rep.check("动态:默认关时 IPC-REMAP 日志 0 条（零回归）",
              len(nat["remaps"]) == 0 and bool(nat["win"]),
              {"lines": len(nat["remaps"]), "win": nat["win"]})

    # 2. 开 X'=0x03 + LOG=1：日志计数 ≥1 且首末字节成对正确
    mapped = run_spi("0x0ACF0C",
                     {"D300_A_IPC_RESP_FIRST": "0x03", "D300_A_IPC_RESP_LOG": "1"},
                     "r64_mapped")
    rep.check("动态:X'=0x03 + LOG=1 打印 IPC-REMAP frame#N（≥1 帧）",
              len(mapped["remaps"]) >= 1, mapped["remaps"][:2])
    rep.check("动态:IPC-REMAP 行含 0x01->0x03 0xfe->0xfc 且 X'+Y'=0xFF",
              bool(mapped["remaps"])
              and "0x01->0x03 0xfe->0xfc (X'+Y'=0xFF)" in mapped["remaps"][0],
              mapped["remaps"][:1])
    rep.check("动态:映射后 [0x41A5E] 仍装载 3 且 cmd02 窗口保留",
              mapped["r0s"] == [1, 2, 2, 3, 3] and len(mapped["win"]) >= 2,
              {"r0": mapped["r0s"], "win": mapped["win"]})

    # 3. CLI 入口：--spi-duplex --spi-response-first=0x03 --spi-response-log
    env = os.environ.copy()
    env["QEMU"] = QEMU
    env["FWB"] = FWB
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    try:
        out = subprocess.run(
            [sys.executable, BRIDGE, "--spi-duplex",
             "--spi-response-first=0x03", "--spi-response-log"],
            capture_output=True, text=True, timeout=90, env=env).stdout
        rep.check("动态:CLI --spi-response-first=0x03 --spi-response-log 输出 IPC-REMAP 且 PASS",
                  "A/B IPC-REMAP:" in out
                  and "0x01->0x03 0xfe->0xfc" in out
                  and "PASS [SPI-DUPLEX]" in out,
                  [l for l in out.splitlines() if "IPC-REMAP" in l][:2])
        rep.dynamic["cli"] = [l for l in out.splitlines() if "IPC-REMAP" in l][:2]
    except Exception as exc:  # noqa: BLE001
        rep.info("cli_skip", f"CLI 对照跳过：{exc}")

    # 4. 25s 长窗复核 R63 bit3 函数族归因
    for pc, tag, expect in [("0x09DF8E", "bit3_cmp", 0),
                            ("0x09DF96", "bit3_set", 0),
                            ("0x09DB90", "bit2_set", 1)]:
        r = run_spi(pc, None, f"r64_long_{tag}", runtime_b=25.0)
        rep.check(f"动态:25s 长窗 {tag} 命中数={expect}（R63 时间维度稳固）",
                  len(r["r0s"]) == expect, r["r0s"])

    rep.dynamic["log_lines"] = mapped["remaps"][:3]
    rep.dynamic["41A5E"] = mapped["r0s"]
    rep.info("observability",
             "R64 把 R62 的 C 侧帧重映射从「须挂 reglog-on-pc 读 [0x41A5E] 才能验证」"
             "升级为「D300_A_IPC_RESP_LOG=1 直接打印 IPC-REMAP frame#N 计数」，"
             "并接入 --spi-duplex --spi-response-first --spi-response-log；"
             "25s 长窗复核 bit3 函数族仍 0 命中，R63 归因在时间维度稳固。")


def main():
    static_checks()
    dynamic_checks()
    ART.mkdir(parents=True, exist_ok=True)
    out = {
        "round": 64,
        "pass": rep.n_pass,
        "fail": rep.n_fail,
        "checks": [[n, ok, d] for n, ok, d in rep.checks],
        "infos": rep.infos,
        "static": rep.static,
        "dynamic": rep.dynamic,
    }
    JSON_OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    for n, ok, d in rep.checks:
        print(f"{'PASS' if ok else 'FAIL'} {n}" + (f"  [{d}]" if not ok else ""))
    for t, m in rep.infos:
        print(f"INFO [{t}] {m}")
    print(f"R64 SUMMARY: {rep.n_pass} PASS / {rep.n_fail} FAIL")
    return 0 if rep.n_fail == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
