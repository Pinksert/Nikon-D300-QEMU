#!/usr/bin/env python3
"""probe_r108_b_ipc_queue.py — Round 108 (B-CPU IPC enqueue & set_flg probe):

Monitors B-CPU's generic B->A IPC enqueue function 0x12E6F8 during real dual-CPU
SpiDuplexBridge boot under G1+G2 (evtat-on-pc=0x0AD316):
  - 0x12E6F8: function entry (captures every r4 = cmd ID passed in)
  - 0x12E71C: enqueue branch (ldi:32 #0x9F58D500, r4 before call 0x124F5A)
  - 0x12E736: set_flg(3, 0x08) syscall site (r4=0x03, r5=0x08, r12=0xD0)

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
DEFAULT_REGLOG_MAX = 64
GL_G1G2 = [
    "-global", "fr-cpu.evtat-on-pc=0x0AD316",
    "-global", "fr-cpu.evtat-set=50000000:4:2000,50000000:9:1000",
]

TARGETS = [
    ("ipc_entry_0x12E6F8", 0x12E6F8, b"\x17\x08", "B->A IPC enqueue entry (r4=cmd)"),
    ("ipc_enq_0x12E71C", 0x12E71C, b"\x9F\x84\x9F\x58\xD5\x00", "enqueue branch ldi:32 #0x9F58D500, r4"),
    ("ipc_setflg_0x12E736", 0x12E736, b"\x97\x8C\x1F\x40", "set_flg(3, 0x08) syscall site"),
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


def run_static(selected: list[tuple[str, int, bytes, str]]) -> tuple[int, int]:
    ok = fail = 0
    if not os.path.isfile(FWB):
        print(f"[SKIP] 找不到固件 {FWB}")
        return ok, fail
    data = Path(FWB).read_bytes()
    for name, pc, exp_bytes, desc in selected:
        off = pc - FWB_BASE
        got = data[off : off + len(exp_bytes)]
        if got == exp_bytes:
            ok += 1
            print(f"[PASS] 静态: {name} @0x{pc:06X} ({desc}) bytes={got.hex()}")
        else:
            fail += 1
            print(
                f"[FAIL] 静态: {name} @0x{pc:06X} got={got.hex()} expect={exp_bytes.hex()}"
            )
    return ok, fail


def run_dynamic(
    selected: list[tuple[str, int, bytes, str]],
    runtime_b: float,
    reglog_max: int,
) -> tuple[int, int]:
    ok = fail = 0
    if not (os.path.isfile(QEMU) and os.path.isfile(FWA) and os.path.isfile(FWB)):
        print("[SKIP] 缺 QEMU 或固件，跳过动态测试")
        return ok, fail

    print(f"[INFO] runtime_b={runtime_b}s reglog_max={reglog_max}")
    for name, pc, _exp_bytes, desc in selected:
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
        ).run(label=f"r108_{name}")
        b_txt = Path(res["b_log"]).read_text(errors="replace")
        hits = parse_reglogs(b_txt)
        mosi = [x["mosi"] for x in res["spi_xfers"]]
        print(
            f"[INFO] {name}: phase={res['phase']} xfers={len(mosi)} "
            f"b_count={res['b_count']} hits={len(hits)}"
        )
        if pc == 0x12E6F8 and hits:
            cmds = [f"0x{h['r4']:02X}" for h in hits]
            uniq = sorted({h["r4"] for h in hits})
            print(f"       r4(cmd) seq: {', '.join(cmds)}")
            print(f"       r4(cmd) uniq: {[f'0x{c:02X}' for c in uniq]}")
        for idx, h in enumerate(hits[:12], 1):
            print(
                f"       #{idx}: steps={h['steps']} ps=0x{h['ps']:08X} "
                f"r4=0x{h['r4']:08X} r5=0x{h['r5']:08X} r8=0x{h['r8']:08X} "
                f"r12=0x{h['r12']:08X} r14=0x{h['r14']:08X} r15=0x{h['r15']:08X}"
            )
        if len(hits) > 12:
            print(f"       ... ({len(hits) - 12} more hits omitted)")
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
    ap.add_argument("--only", help="逗号分隔的目标 PC（十六进制）")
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
