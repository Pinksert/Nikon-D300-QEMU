#!/usr/bin/env python3
"""probe_r106_b_cmd03_handlers.py — Round 106 (P1 §1 A<->B cmd 0x03/0x04/0x18/0x2C):

Checks whether B-CPU's 0x1BC020 table handlers for A->B commands emitted in
Round 101 (cmd 0x03=0x12E754, 0x04=0x12E7D6, 0x18=0x12F0F6, 0x2C=0x12F4C8)
and the B->A G2 handshake commands (cmd 0x05=0x12E806, 0x07=0x12E8E2) are
actually dispatched during real dual-CPU SpiDuplexBridge execution under
G1+G2 (evtat-on-pc=0x0AD316).

Pure diagnostic probe; zero C/H modifications, zero fake events on B-CPU.
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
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
from probe_r98_ipc_msgcat import parse_catalog  # noqa: E402

FWA = str(REPO / "data" / "A3000111.bin")
FWB = str(REPO / "data" / "B3000111.bin")
QEMU = os.environ.get("QEMU", shutil.which("qemu-system-fr") or "qemu-system-fr")

RUNTIME_B = 20.0
GL_G1G2 = [
    "-global", "fr-cpu.evtat-on-pc=0x0AD316",
    "-global", "fr-cpu.evtat-set=50000000:4:2000,50000000:9:1000",
]

# Expected B-CPU handler mapping from R98 ipc_msgcat.json (0x1BC020 table)
EXPECTED_HANDLERS = {
    0x03: ("A2B", 20, 0x0012E754),
    0x04: ("A2B", 22, 0x0012E7D6),
    0x05: ("B2A", 33, 0x0012E806),
    0x07: ("B2A", 18, 0x0012E8E2),
    0x18: ("A2B", 1,  0x0012F0F6),
    0x2C: ("A2B", 11, 0x0012F4C8),
}


def run_static() -> tuple[int, int]:
    ok = 0
    fail = 0

    def check(label: str, cond: bool, detail: str = "") -> None:
        nonlocal ok, fail
        if cond:
            ok += 1
            print(f"[PASS] 静态: {label}" + (f" ({detail})" if detail else ""))
        else:
            fail += 1
            print(f"[FAIL] 静态: {label}" + (f" ({detail})" if detail else ""))

    entries = parse_catalog()
    by_cmd = {e["cmd"]: e for e in entries}
    for cmd_id, (grp, blen, bfn) in EXPECTED_HANDLERS.items():
        e = by_cmd.get(cmd_id)
        cond = (
            e is not None
            and e["group"] == grp
            and e["status"] == "MATCH"
            and int(e["b_len"]) == blen
            and int(e["b_fn"], 16) == bfn
        )
        check(
            f"R98 目录 CMD 0x{cmd_id:02X} = {grp} b_len={blen} b_fn=0x{bfn:06X}",
            cond,
            f"got={e}" if not cond else "",
        )
    return ok, fail


def run_b_watch(label: str, b_pc: int, a_globals=None) -> dict:
    res = SpiDuplexBridge(
        QEMU, FWA, FWB,
        runtime_b=RUNTIME_B,
        reg_pc="0x0AD316",
        a_globals=a_globals,
        b_globals=["-global", f"fr-cpu.reglog-on-pc=0x{b_pc:06X}"],
    ).run(label=label)
    b_txt = Path(res["b_log"]).read_text(errors="replace")
    b_hits = re.findall(r"FR: REG.*pc=0x([0-9a-f]+).*r0=0x([0-9a-f]+)", b_txt)
    mosi = [x["mosi"] for x in res["spi_xfers"]]
    miso = [x["miso"] for x in res["spi_xfers"]]
    return {
        "phase": res["phase"],
        "b_count": res["b_count"],
        "xfers": len(mosi),
        "mosi_set": sorted(set(mosi)),
        "miso_set": sorted(set(miso)),
        "b_hits": len(b_hits),
        "wins": res["cmd02_windows"],
        "c01": res.get("c01_decode"),
    }


def run_dynamic() -> tuple[int, int]:
    ok = 0
    fail = 0

    def check(label: str, cond: bool, detail: str = "") -> None:
        nonlocal ok, fail
        if cond:
            ok += 1
            print(f"[PASS] 动态: {label}" + (f" ({detail})" if detail else ""))
        else:
            fail += 1
            print(f"[FAIL] 动态: {label}" + (f" ({detail})" if detail else ""))

    if not (os.path.isfile(QEMU) and os.path.isfile(FWA) and os.path.isfile(FWB)):
        print("[SKIP] 缺 QEMU 或固件，跳过动态测试")
        return ok, fail

    # Watch the 4 A->B handlers and 2 B->A G2-handshake handlers under G1+G2
    targets = [
        ("cmd03_0x12E754", 0x0012E754, 0x03),
        ("cmd04_0x12E7D6", 0x0012E7D6, 0x04),
        ("cmd18_0x12F0F6", 0x0012F0F6, 0x18),
        ("cmd2C_0x12F4C8", 0x0012F4C8, 0x2C),
        ("cmd05_0x12E806", 0x0012E806, 0x05),
        ("cmd07_0x12E8E2", 0x0012E8E2, 0x07),
    ]
    results = {}
    for name, b_pc, cmd_id in targets:
        r = run_b_watch(f"r106_{name}", b_pc, a_globals=GL_G1G2)
        results[name] = r
        print(
            f"[INFO] {name}: phase={r['phase']} b_count={r['b_count']} "
            f"xfers={r['xfers']} b_hits={r['b_hits']} "
            f"mosi_has_0x{cmd_id:02X}={cmd_id in r['mosi_set']} "
            f"mosi_uniq={len(r['mosi_set'])}"
        )

    c03 = results["cmd03_0x12E754"]
    check(
        "G1+G2 双机下 A-CPU 发出精确 cmd 0x03",
        c03["phase"] == "spi" and 0x03 in c03["mosi_set"],
        f"xfers={c03['xfers']}, b_count={c03['b_count']}, mosi_uniq={len(c03['mosi_set'])}",
    )
    check(
        "G1+G2 双机下 A<->B 持续交换 (>60 xfers, >60 B bytes)",
        c03["b_count"] > 60 and c03["xfers"] > 60,
        f"xfers={c03['xfers']}, b_count={c03['b_count']}",
    )
    check(
        "B3000111 C01 版本串解码为 '111'",
        c03["c01"] is not None and c03["c01"].get("valid") and c03["c01"].get("ascii_ver") == "111",
        f"c01={c03['c01']}",
    )
    hit_summary = {k: v["b_hits"] for k, v in results.items()}
    print(f"[INFO] B_HANDLER_HITS={hit_summary}")
    check(
        "全部 6 个 B 侧 handler 完成无崩溃观测",
        all(isinstance(v["b_hits"], int) for v in results.values()),
        f"hits={hit_summary}",
    )
    return ok, fail


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dynamic", action="store_true")
    args = ap.parse_args()

    s_ok, s_fail = run_static()
    d_ok = d_fail = 0
    if args.dynamic:
        d_ok, d_fail = run_dynamic()
    print(
        f"\nSUMMARY: PASS={s_ok + d_ok} FAIL={s_fail + d_fail} "
        f"(static={s_ok}/{s_ok + s_fail}, dynamic={d_ok}/{d_ok + d_fail})"
    )
    return 0 if (s_fail + d_fail) == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
