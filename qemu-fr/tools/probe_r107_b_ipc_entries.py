#!/usr/bin/env python3
"""probe_r107_b_ipc_entries.py — Round 107 (B-CPU cmd 0x05/0x07 IPC entry probe):

Monitors whether B-CPU executes the nine init/IPC ldi:32 reference sites for
cmd 0x05 (buf 0x9F58D4A8) and cmd 0x07 (buf 0x9F58D475) during real dual-CPU
SpiDuplexBridge boot under G1+G2 (evtat-on-pc=0x0AD316), and captures full
register snapshots (ps, r0..r15, steps) via fr-cpu.reglog-on-pc.

Pure diagnostic probe; zero C/H modifications, zero fake events on B-CPU.
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def find_repo_root() -> Path:
    for cand in [Path.cwd(), *HERE.parents]:
        if (cand / "qemu-fr" / "tools" / "d300_ab_bridge.py").exists():
            return cand
    raise FileNotFoundError("Cannot locate repo root")


REPO = find_repo_root()
TOOLS = REPO / "qemu-fr" / "tools"
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

from d300_ab_bridge import SpiDuplexBridge  # noqa: E402

FWA = str(REPO / "data" / "A3000111.bin")
FWB = str(REPO / "data" / "B3000111.bin")
FWB_BASE = 0x40000
QEMU = os.environ.get("QEMU", shutil.which("qemu-system-fr") or "qemu-system-fr")

DEFAULT_RUNTIME_B = 20.0
DEFAULT_REGLOG_MAX = 8
GL_G1G2 = [
    "-global", "fr-cpu.evtat-on-pc=0x0AD316",
    "-global", "fr-cpu.evtat-set=50000000:4:2000,50000000:9:1000",
]

CMD05_BUF = 0x9F58D4A8
CMD07_BUF = 0x9F58D475

# (label, pc, expected_cmd, expected_buf, expected_reg)
TARGETS = [
    ("cmd07_0x1203F8", 0x1203F8, 0x07, CMD07_BUF, 0),
    ("cmd05_0x12041E", 0x12041E, 0x05, CMD05_BUF, 0),
    ("cmd07_0x120478", 0x120478, 0x07, CMD07_BUF, 8),
    ("cmd05_0x120664", 0x120664, 0x05, CMD05_BUF, 0),
    ("cmd07_0x128FD2", 0x128FD2, 0x07, CMD07_BUF, 0),
    ("cmd07_0x129172", 0x129172, 0x07, CMD07_BUF, 0),
    ("cmd05_0x1291C0", 0x1291C0, 0x05, CMD05_BUF, 1),
    ("cmd07_0x12DA6E", 0x12DA6E, 0x07, CMD07_BUF, 1),
    ("cmd05_0x12DA82", 0x12DA82, 0x05, CMD05_BUF, 1),
]

REG_LINE_RE = re.compile(
    r"FR: REG pc=0x([0-9a-f]+) ps=0x([0-9a-f]+)"
    r" r0=0x([0-9a-f]+) r1=0x([0-9a-f]+) r2=0x([0-9a-f]+) r3=0x([0-9a-f]+)"
    r" r4=0x([0-9a-f]+) r5=0x([0-9a-f]+) r6=0x([0-9a-f]+) r7=0x([0-9a-f]+)"
    r" r8=0x([0-9a-f]+) r9=0x([0-9a-f]+) r10=0x([0-9a-f]+) r11=0x([0-9a-f]+)"
    r" r12=0x([0-9a-f]+) r13=0x([0-9a-f]+) r14=0x([0-9a-f]+) r15=0x([0-9a-f]+)"
    r".*?steps=(\d+)"
)


def parse_reglogs(text: str) -> list[dict]:
    hits = []
    for m in REG_LINE_RE.finditer(text):
        g = m.groups()
        rec = {
            "pc": int(g[0], 16),
            "ps": int(g[1], 16),
            "steps": int(g[18]),
        }
        for i in range(16):
            rec[f"r{i}"] = int(g[2 + i], 16)
        hits.append(rec)
    return hits


def run_static(selected: list[tuple[str, int, int, int, int]]) -> tuple[int, int]:
    ok = fail = 0
    if not os.path.isfile(FWB):
        print(f"[SKIP] 找不到固件 {FWB}")
        return ok, fail
    data = Path(FWB).read_bytes()
    for name, pc, cmd_id, exp_buf, exp_reg in selected:
        off = pc - FWB_BASE
        if off < 0 or off + 6 > len(data):
            fail += 1
            print(f"[FAIL] 静态: {name} 偏移越界 off=0x{off:X}")
            continue
        op, imm = struct.unpack_from(">HI", data, off)
        is_ldi32 = (op & 0xFFF0) == 0x9F80
        reg = op & 0x0F
        if is_ldi32 and reg == exp_reg and imm == exp_buf:
            ok += 1
            print(
                f"[PASS] 静态: {name} = ldi:32 #0x{imm:08X}, r{reg} "
                f"(cmd 0x{cmd_id:02X} buf)"
            )
        else:
            fail += 1
            print(
                f"[FAIL] 静态: {name} op=0x{op:04X} imm=0x{imm:08X} "
                f"(expect ldi:32 #0x{exp_buf:08X}, r{exp_reg})"
            )
    return ok, fail


def format_regs(hit: dict) -> str:
    return (
        f"steps={hit['steps']} ps=0x{hit['ps']:08X} "
        f"r0=0x{hit['r0']:08X} r1=0x{hit['r1']:08X} "
        f"r4=0x{hit['r4']:08X} r5=0x{hit['r5']:08X} "
        f"r8=0x{hit['r8']:08X} r12=0x{hit['r12']:08X} "
        f"r14=0x{hit['r14']:08X} r15=0x{hit['r15']:08X}"
    )


def run_dynamic(
    selected: list[tuple[str, int, int, int, int]],
    runtime_b: float,
    reglog_max: int,
) -> tuple[int, int]:
    ok = fail = 0
    if not (os.path.isfile(QEMU) and os.path.isfile(FWA) and os.path.isfile(FWB)):
        print("[SKIP] 缺 QEMU 或固件，跳过动态测试")
        return ok, fail

    print(f"[INFO] runtime_b={runtime_b}s reglog_max={reglog_max}")
    for name, pc, cmd_id, _exp_buf, _exp_reg in selected:
        res = SpiDuplexBridge(
            QEMU,
            FWA,
            FWB,
            runtime_b=runtime_b,
            reg_pc="0x0AD316",
            a_globals=GL_G1G2,
            b_globals=[
                "-global", f"fr-cpu.reglog-on-pc=0x{pc:06X}",
                "-global", f"fr-cpu.reglog-max={reglog_max}",
            ],
        ).run(label=f"r107_{name}")
        b_txt = Path(res["b_log"]).read_text(errors="replace")
        hits = parse_reglogs(b_txt)
        mosi = [x["mosi"] for x in res["spi_xfers"]]
        print(
            f"[INFO] {name} (cmd 0x{cmd_id:02X}): phase={res['phase']} "
            f"xfers={len(mosi)} b_count={res['b_count']} hits={len(hits)}"
        )
        for idx, h in enumerate(hits, 1):
            print(f"       #{idx}: {format_regs(h)}")
        if res["phase"] == "spi" and res["b_count"] > 0:
            ok += 1
            print(f"[PASS] 动态: {name} 完成双机无崩溃采样 (hits={len(hits)})")
        else:
            fail += 1
            print(
                f"[FAIL] 动态: {name} 未进入正常 SPI 交互 "
                f"(phase={res['phase']}, b_count={res['b_count']})"
            )
    return ok, fail


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dynamic", action="store_true", help="运行双核 QEMU 动态采样")
    ap.add_argument("--runtime-b", type=float, default=DEFAULT_RUNTIME_B)
    ap.add_argument("--reglog-max", type=int, default=DEFAULT_REGLOG_MAX)
    ap.add_argument(
        "--only",
        help="逗号分隔的目标 PC（十六进制），如 0x12DA6E,0x12DA82",
    )
    args = ap.parse_args()

    selected = TARGETS
    if args.only:
        wanted = {int(tok.strip(), 16) for tok in args.only.split(",") if tok.strip()}
        selected = [t for t in TARGETS if t[1] in wanted]
        if not selected:
            print(f"[FAIL] 没有匹配 --only={args.only} 的目标 PC")
            return 2

    s_ok, s_fail = run_static(selected)
    d_ok = d_fail = 0
    if args.dynamic:
        d_ok, d_fail = run_dynamic(selected, args.runtime_b, args.reglog_max)
    print(
        f"\nSUMMARY: PASS={s_ok + d_ok} FAIL={s_fail + d_fail} "
        f"(static={s_ok}/{s_ok + s_fail}, dynamic={d_ok}/{d_ok + d_fail})"
    )
    return 0 if (s_fail + d_fail) == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())