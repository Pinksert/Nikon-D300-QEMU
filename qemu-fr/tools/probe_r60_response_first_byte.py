#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r60_response_first_byte.py — Round 60: 时机分离解开 c01 协商耦合。

承接 R59：A 侧 cmd 0x03+ 的推进条件是 [0x41A5D]=[0x41952]（B->A RX 缓冲首字节）=3
或位图 0x3F8C6 bit3；R59 反事实直接改 c01 阶段首字节 -> 3 会破坏 c01 协商
（windows=[]）。本轮提出并验证「时机分离」：

  c01 协商 8 字节（01 03 31 31 31 68 00 00）完全不动，仅在 spi 阶段对发给 A 的
  应答帧首末字节同步重映射 0x01 -> X'、0xFE=~0x01 -> ~X'，维持 11 字节帧 +
  frame[9]==0 + X'+Y'==0xFF 的双桥统一校验约定（R58）。

  SpiDuplexBridge 新增 a_rx_response_first_override（默认 None，默认路径零改动）。
  取 X'=0x03 时应答帧为 `03 00×9 FC`，真实双机 QEMU 动态证明：
    - c01 协商字节与 natural 完全一致，cmd 0x02 窗口保留（[0,14]）；
    - A 侧 0x0AD316 校验门命中 r0=0xFF（cmd 0x02 验收通过）；
    - [0x41A5D] 与 [0x41A5E] 均装载 0x3（A 命令装载链接受应答帧首字节=3）；
    - MOSI 尚未发出 cmd 0x03 帧（TX 组帧/时钟重新武装缺口，如实记账）。

  退出码：0 全部 PASS；1 有 FAIL。无 QEMU 时动态用例记 INFO SKIP，仅跑静态。
"""
import json
import os
import re
import sys
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
for p in (HERE,):
    if p not in sys.path:
        sys.path.insert(0, p)

from d300_ab_bridge import (  # noqa: E402
    A_CHECKSUM_TARGET, IPC_RESPONSE_FRAME_LEN, IPC_EXT_LEN_BYTE_IDX,
    SpiDuplexBridge, SpiDuplexShiftRegister,
    b_complement, build_ipc_response_frame, verify_ipc_response_frame,
)

QEMU = os.environ.get("QEMU", str(Path.home() / "qemu/build-fr/qemu-system-fr"))
FWA = os.path.join(REPO, "data", "A3000111.bin")
FWB = os.path.join(REPO, "data", "B3000111.bin")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r60_response_first_byte"
JSON_OUT = ART / "r60_response_first_byte.json"

RUNTIME_B = 11.0
C01_NEGOTIATION = ["01", "03", "31", "31", "31", "68", "00", "00"]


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
    x = 0x03
    frame = build_ipc_response_frame(x)
    v = verify_ipc_response_frame(frame)
    rep.check("静态:build_ipc_response_frame(0x03) == 03 00×9 FC",
              frame == bytes([0x03] + [0x00] * 9 + [0xFC]), frame.hex(" "))
    rep.check("静态:应答帧满足统一约定（11字节 / frame[9]==0 / X+Y==0xFF）",
              v["ok"] and len(frame) == IPC_RESPONSE_FRAME_LEN
              and frame[IPC_EXT_LEN_BYTE_IDX] == 0x00
              and v["sum_first_last"] == A_CHECKSUM_TARGET, v)
    rep.check("静态:0x01->0x03 / 0xFE->0xFC 校验字节成对映射保持 X'+Y'==0xFF",
              b_complement(0x01) == 0xFE and b_complement(x) == 0xFC
              and (x + b_complement(x)) & 0xFF == A_CHECKSUM_TARGET,
              [hex(b_complement(0x01)), hex(b_complement(x))])
    rep.check("静态:COLLISION_BYTE==0x01 且 CMD02_MISO_EXPECT 为 01 00×9 FE",
              SpiDuplexShiftRegister.COLLISION_BYTE == 0x01
              and SpiDuplexShiftRegister.CMD02_MISO_EXPECT == build_ipc_response_frame(0x01),
              SpiDuplexShiftRegister.CMD02_MISO_EXPECT.hex(" "))
    # 参数默认 None（默认路径零改动）+ 仅在 spi 分支生效
    import inspect
    sig = inspect.signature(SpiDuplexBridge.__init__)
    rep.check("静态:a_rx_response_first_override 默认 None（默认路径零改动）",
              sig.parameters["a_rx_response_first_override"].default is None,
              str(sig.parameters["a_rx_response_first_override"].default))
    src = inspect.getsource(SpiDuplexBridge.run)
    rep.check("静态:帧首末字节重映射仅出现在 phase==spi 分支（c01 协商隔离）",
              src.count("a_rx_response_first_override is not None") == 2
              and "not was_spi" not in src.split("a_rx_response_first_override is not None")[1],
              src.count("a_rx_response_first_override is not None"))
    rep.static = {
        "frame_hex": frame.hex(" "),
        "verify": v,
        "timing_separation": (
            "c01 8 字节协商完全不动；spi 阶段仅重映射应答帧首字节 0x01->0x03、"
            "末字节 0xFE->0xFC，维持 11 字节 + frame[9]==0 + X'+Y'==0xFF"
        ),
    }


def sample(pc, override=None, label="s", want_windows=True, tries=3):
    """跑真实双机并采样 reglog-on-pc 的 r0 序列，处理 c01 socket 抖动有限重试。"""
    best = None
    for t in range(tries):
        b = SpiDuplexBridge(QEMU, FWA, FWB, runtime_b=RUNTIME_B, reg_pc=pc,
                            a_rx_response_first_override=override)
        r = b.run(label=f"{label}_t{t}")
        txt = open(r["a_log"], errors="replace").read()
        r0s = [int(m.group(1), 16) for m in re.finditer(r"FR: REG.*r0=0x([0-9a-f]+)", txt)]
        st = r["a_rx_stream"]
        rec = {
            "pc": pc, "override": override, "attempt": t,
            "error": r["error"], "phase": r["phase"], "b_count": r["b_count"],
            "cmd02_windows": r["cmd02_windows"],
            "r0": [hex(x) for x in r0s],
            "c01_to_A": ["%02X" % v for p, v in st if p == "c01"],
            "spi_to_A": ["%02X" % v for p, v in st if p == "spi"],
            "mosi_first24": ["%02X" % x["mosi"] for x in r["spi_xfers"][:24]],
            "checksum_frames": r["checksum_frames"],
        }
        if best is None or (len(rec["cmd02_windows"]) > len(best["cmd02_windows"])):
            best = rec
        if rec["cmd02_windows"] or not want_windows:
            break
    return best


def dynamic_checks():
    if not (Path(QEMU).exists() and Path(FWA).exists() and Path(FWB).exists()):
        rep.info("SKIP", "无 qemu-system-fr 或固件，跳过动态取证（Windows 静态模式）")
        return

    nat_d = sample("0x0ACE90", label="nat_41A5D", want_windows=True)
    nat_e = sample("0x0ACF0C", label="nat_41A5E", want_windows=True)
    cf_d = sample("0x0ACE90", override=0x03, label="cf_41A5D", want_windows=True)
    cf_e = sample("0x0ACF0C", override=0x03, label="cf_41A5E", want_windows=True)
    cf_g = sample("0x0AD316", override=0x03, label="cf_cksgate", want_windows=True)

    n_d = [int(x, 16) for x in nat_d["r0"]]
    n_e = [int(x, 16) for x in nat_e["r0"]]
    c_d = [int(x, 16) for x in cf_d["r0"]]
    c_e = [int(x, 16) for x in cf_e["r0"]]
    c_g = [int(x, 16) for x in cf_g["r0"]]

    # natural 基线
    rep.check("动态:natural [0x41A5D] 仅含 {0,1}、无 3",
              len(n_d) > 0 and set(n_d) <= {0, 1} and 1 in n_d, n_d)
    rep.check("动态:natural [0x41A5E] 无 0x03",
              len(n_e) > 0 and 3 not in n_e, n_e)

    # 时机分离：c01 协商保真
    rep.check("动态:反事实 c01 协商 8 字节与 natural 完全一致（c01 未被触碰）",
              cf_d["c01_to_A"] == nat_d["c01_to_A"] == C01_NEGOTIATION,
              {"cf": cf_d["c01_to_A"], "nat": nat_d["c01_to_A"]})
    rep.check("动态:反事实保留 cmd 0x02 窗口（与 R59 改 c01 首字节致 windows=[] 对照）",
              len(cf_d["cmd02_windows"]) >= 2 and len(cf_e["cmd02_windows"]) >= 2,
              {"41A5D": cf_d["cmd02_windows"], "41A5E": cf_e["cmd02_windows"]})
    rep.check("动态:反事实 spi 应答帧末字节重映射为 FC（无 FE 残留）",
              "FC" in cf_d["spi_to_A"] and "FE" not in cf_d["spi_to_A"],
              {"fc": cf_d["spi_to_A"].count("FC"), "fe": cf_d["spi_to_A"].count("FE")})

    # A 侧命令装载链接受应答帧首字节=3
    rep.check("动态:反事实 [0x41A5D] 精确装载 0x3", 3 in c_d, c_d)
    rep.check("动态:反事实 [0x41A5E] 精确装载 0x3（A 命令装载链接受首字节=3）",
              3 in c_e, c_e)
    rep.check("动态:反事实 [0x41A5E] 装载序列以 1,2 起始随后出现 3（按序推进）",
              len(c_e) >= 3 and c_e[0] == 1 and 2 in c_e[:3] and 3 in c_e, c_e)
    rep.check("动态:反事实 0x0AD316 校验门命中 r0=0xFF（cmd 0x02 验收通过）",
              0xFF in c_g, c_g)

    # 边界：MOSI 尚未发出 cmd 0x03 帧
    mosi = cf_e["mosi_first24"]
    rep.check("动态:边界确认——装载 3 后 MOSI 仍无 0x03 帧（TX 重新武装缺口）",
              all(v != "03" for v in mosi) and mosi[:11] ==
              ["02", "06", "01", "11", "00", "00", "00", "00", "E5", "00", "00"],
              mosi[:12])
    rep.info("timing_separation",
             "c01 协商 8 字节 01 03 31 31 31 68 00 00 完全不动；spi 阶段把应答帧"
             " 01 00×9 FE 同步重映射为 03 00×9 FC（frame[9]==0、3+FC==0xFF），"
             "保留 cmd 0x02 窗口与 0x0AD316 校验门 r0=0xFF，令 [0x41A5D]/[0x41A5E]"
             " 装载 0x3。与 R59 改 c01 致 windows=[] 对照，证明耦合仅在 c01 阶段、"
             "可用时机分离解开；剩余 MOSI 未发 cmd 0x03 帧属 TX 组帧/时钟重新武装缺口。")

    rep.dynamic = {
        "natural": {"41A5D": nat_d, "41A5E": nat_e},
        "counterfactual": {"41A5D": cf_d, "41A5E": cf_e, "cksgate": cf_g},
    }


def main():
    static_checks()
    dynamic_checks()
    ART.mkdir(parents=True, exist_ok=True)
    out = {
        "round": 60,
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
    print(f"R60 SUMMARY: {rep.n_pass} PASS / {rep.n_fail} FAIL")
    return 0 if rep.n_fail == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
