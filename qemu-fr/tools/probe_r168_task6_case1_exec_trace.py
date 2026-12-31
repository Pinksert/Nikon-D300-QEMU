#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 168: Task6 case1 0xA6A30 → 0xA7FC6 real execution trace (P1 §1).

Uses QEMU's read-only `-d exec` + `-dfilter 0xA6A30..0xA7FE0` on the A CPU
through the existing SpiDuplexBridge (new optional a_debug/a_dfilter params,
default None keeps `-d unimp` byte-identical).  Reconstructs the TB execution
order inside the Task6 function in a zero-knob natural 14 s A/B run and checks
that the selected entry path (cmp #3 bne -> cmp #4 bne -> 0xA6BC6), the init
blocks and the final `0xA7FB6` block ending in `0xA7FC6 int #0x40
(wai_flg(4,0x780,2))` are reached, with no trace of post-wait PCs 0xA7FC8 /
0xA7FD2 / 0xA800A.  Negative run disables D300_A_DISPATCH=0: no Task6 trace,
phase c01, proving the trace is not tautological.

Exit code: 0 PASS, 1 FAIL, 2 missing QEMU/firmware.
"""
import json
import os
import re
import sys
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(REPO, "emu"))
from fr_src_view import read_source  # Round 265 split-module source view

from d300_ab_bridge import SpiDuplexBridge  # noqa: E402
import probe_r129_step_state_machine as p129  # noqa: E402

QEMU = os.environ.get("QEMU", str(Path.home() / "qemu/build-fr/qemu-system-fr"))
FWA = os.path.join(REPO, "data", "A3000111.bin")
FWB = os.path.join(REPO, "data", "B3000111.bin")
BRIDGE = os.path.join(HERE, "d300_ab_bridge.py")
ART = Path(REPO) / "results/analysis/artifacts/r168_task6_case1_exec_trace"
JSON_OUT = ART / "r168_task6_case1_exec_trace.json"

DF_LO, DF_HI = 0xA6A30, 0xA7FE0
TRACE_RE = re.compile(
    r"^Trace \d+: 0x[0-9a-f]+ \[[0-9a-f]+/([0-9a-f]{16})/[0-9a-f]+/[0-9a-f]+\]")
ZERO_W_A = {"D300_A_UART3_MODE2_TX_ACK": "1"}
ZERO_W_B = {"D300_CTR5C_SPI_GATE_NATURAL": "1"}
MILESTONES = [
    0xA6A30, 0xA6B04, 0xA6BC6, 0xA6BCA, 0xA6BD6, 0xA6BD8, 0xA6E1E,
    0xA6E7A, 0xA6F0C, 0xA6F44, 0xA6F96, 0xA6FB4, 0xA6FD8, 0xA6FE0,
    0xA7A74, 0xA7BBC, 0xA7BDA, 0xA7C00, 0xA7C14, 0xA7F10, 0xA7F54,
    0xA7F56, 0xA7F7A, 0xA7F8E, 0xA7F9A, 0xA7FA8, 0xA7FB6,
]
POST_WAIT_FORBIDDEN = [0xA7FC8, 0xA7FD0, 0xA7FD2, 0xA800A]


class Reporter:
    def __init__(self):
        self.checks = []

    def check(self, name, ok, detail=""):
        self.checks.append((name, bool(ok), detail))

    @property
    def n_pass(self):
        return sum(1 for _, ok, _ in self.checks if ok)

    @property
    def n_fail(self):
        return sum(1 for _, ok, _ in self.checks if not ok)


rep = Reporter()


def parse_trace_pc(line):
    """Pure: extract TB PC from a QEMU -d exec Trace line, else None."""
    m = TRACE_RE.match(line.strip())
    return int(m.group(1), 16) if m else None


def in_dfilter(pc, lo=DF_LO, hi=DF_HI):
    """Pure: QEMU -dfilter range inclusive bounds."""
    return lo <= pc <= hi


def parse_trace(lines):
    out = []
    for ln in lines:
        pc = parse_trace_pc(ln)
        if pc is not None:
            out.append(pc)
    return out


def static_checks():
    fw = open(FWA, "rb").read()
    sites = p129.load_sites(fw, 0x80000)
    by_pc = {pc: (mn, f) for pc, mn, f, _sz in sites}
    seq = [(pc, by_pc[pc][0], by_pc[pc][1]) for pc in sorted(by_pc)
           if 0xA7FB6 <= pc <= 0xA7FC6]
    pcs = [x[0] for x in seq]
    mns = [x[1] for x in seq]
    d = {pc: f for pc, _, f in seq}

    rep.check("静态 S1：入口 0xA6A30 与尾块 0xA7FB6 均属 A 固件有效解码站点",
              0xA6A30 in by_pc and 0xA7FB6 in by_pc)
    rep.check("静态 S2：0xA7FB6..0xA7FC6 连续 8 指令=mov/ldi20/ldi8/add2/ldi8/ldi8/extsb/int，"
              "无分支；r6=0x780、r5=4、r7=2、int #0x40 即 wai_flg(4,0x780,2)",
              pcs == [0xA7FB6, 0xA7FB8, 0xA7FBC, 0xA7FBE, 0xA7FC0, 0xA7FC2,
                      0xA7FC4, 0xA7FC6]
              and mns == ["mov", "ldi:20", "ldi:8", "add2", "ldi:8", "ldi:8",
                          "extsb", "int"]
              and d[0xA7FB8].get("i20") == 0x780 and d[0xA7FB8].get("ri") == 6
              and d[0xA7FC0].get("i8") == 4 and d[0xA7FC0].get("ri") == 5
              and d[0xA7FC2].get("i8") == 2 and d[0xA7FC2].get("ri") == 7
              and d[0xA7FC6].get("u8") == 0x40,
              {"pcs": [hex(x) for x in pcs], "mns": mns})
    rep.check("静态 S3：0xA7FB6 块后紧接 0xA7FC8（等待返回点），但当前块自身无跳转，"
              "执行只能到 int #0x40 被软件等待阻塞",
              mns[-1] == "int" and 0xA7FC8 in by_pc
              and not any(m.startswith(("b", "jmp", "bra", "call")) for m in mns))
    # Entry branch anchors: cmp #3/bne, cmp #4/bne from decoded fields.
    rep.check("静态 S4：入口分支锚点存在：0xA6A52/54 为 cmp #3+bne、0xA6B04/06 为 cmp #4+bne，"
              "命中非 3/4 的 stacd 路径应跳到 0xA6B04→0xA6BC6",
              by_pc[0xA6A52][0] == "cmp" and by_pc[0xA6A52][1].get("u4") == 3
              and by_pc[0xA6A54][0] == "bne" and by_pc[0xA6B04][0] == "cmp"
              and by_pc[0xA6B04][1].get("u4") == 4 and by_pc[0xA6B06][0] == "bne")
    c = read_source(BRIDGE, encoding="utf-8")
    rep.check("静态 S5：bridge 仅新增默认 None 的只读观测参数 a_debug/a_dfilter，"
              "默认 -d 仍为 self.a_debug or \"unimp\" 且无 dfilter 时不加参数",
              "a_debug=None, a_dfilter=None" in c
              and "\"-D\", la, \"-d\", self.a_debug or \"unimp\"" in c
              and "[\"-dfilter\", self.a_dfilter] if self.a_dfilter else []" in c)
    # Pure function boundary / non-tautology.
    rep.check("纯函数 P1：Trace 行解析非恒真（合法行→PC、普通日志→None）且"
              "dfilter 闭区间边界 0xA6A2F 否 /0xA6A30 是 /0xA7FE0 是 /0xA7FE1 否",
              parse_trace_pc(
                  "Trace 0: 0x7fdb14234440 [00000000/00000000000a6a30/00000000/ff000000] ")
              == 0xA6A30
              and parse_trace_pc("FR: 受理中断 vec=0x2B") is None
              and not in_dfilter(0xA6A2F) and in_dfilter(0xA6A30)
              and in_dfilter(0xA7FE0) and not in_dfilter(0xA7FE1))


def run_trace(label, watch_a, runtime_b=14.0):
    b = SpiDuplexBridge(QEMU, FWA, FWB, runtime_b=runtime_b,
                        reg_pc="0x0A7FB6", watch_a=watch_a, watch_b=ZERO_W_B,
                        a_debug="unimp,exec", a_dfilter="0xA6A30..0xA7FE0")
    r = b.run(label=label)
    lines = open(r["a_log"], errors="replace").read().splitlines()
    trace = parse_trace(lines)
    regs_at_fb6 = [ln for ln in lines
                   if ("0x0a7fb6" in ln.lower() or "0xa7fb6" in ln.lower())
                   and ln.startswith("REG")]
    return {"phase": r.get("phase"), "error": r.get("error"),
            "b_count": int(r.get("b_count", 0)),
            "xfers": len(r.get("spi_xfers", [])),
            "cmd02": len(r.get("cmd02_windows", [])),
            "trace": trace, "trace_len": len(trace),
            "reglog_fb6": regs_at_fb6[:3]}


def dynamic_checks():
    base = run_trace("r168_baseline", dict(ZERO_W_A))
    neg_w = dict(ZERO_W_A)
    neg_w["D300_A_DISPATCH"] = "0"
    neg = run_trace("r168_nodispatch", neg_w)

    tr = base["trace"]
    missing = [hex(x) for x in MILESTONES if x not in tr]
    forbidden = [hex(x) for x in POST_WAIT_FORBIDDEN if x in tr]
    in_range = all(in_dfilter(x) for x in tr)
    rep.check("动态 D1：零旋钮 14 s A/B run phase=spi/error=None 且截获 Task6 函数内 "
              "TB Trace；首=0xA6A30、次=0xA6B04、第三=0xA6BC6",
              base["phase"] == "spi" and base["error"] is None
              and len(tr) >= 45 and tr[:3] == [0xA6A30, 0xA6B04, 0xA6BC6],
              {"phase": base["phase"], "n": len(tr), "head": [hex(x) for x in tr[:5]]})
    rep.check("动态 D2：主链里程碑全部命中（入口→cmp4→0xA6BC6/BD8→0xA6E1E..0xA6FE0→"
              "0xA7A74→0xA7BBC→0xA7C14→0xA7F10→0xA7F56→0xA7F7A→0xA7FA8→0xA7FB6）",
              not missing, {"missing": missing, "trace_len": len(tr)})
    rep.check("动态 D3：Trace 末块=0xA7FB6（装载 0x780/4/2 后 int #0x40 等待），"
              "且无 0xA7FC8/0xA7FD0/0xA7FD2/0xA800A 等等待后 PC（case1 阻塞在 wai_flg）",
              tr and tr[-1] == 0xA7FB6 and not forbidden and in_range,
              {"last": hex(tr[-1]) if tr else None, "forbidden": forbidden})
    rep.check("动态 D4：负向反事实 D300_A_DISPATCH=0 时 phase=c01、0 条 Trace、"
              "证明等待链不是恒真日志且依赖 A 启动调度路径",
              neg["phase"] == "c01" and neg["trace_len"] == 0,
              {"phase": neg["phase"], "trace_len": neg["trace_len"],
               "b_count": neg["b_count"]})
    return {"baseline": base, "nodispatch": neg,
            "missing_milestones": missing, "forbidden_seen": forbidden}


def main():
    for p in (QEMU, FWA, FWB):
        if not os.path.exists(p):
            print(f"MISSING {p}", file=sys.stderr)
            return 2
    static_checks()
    dyn = dynamic_checks()
    ART.mkdir(parents=True, exist_ok=True)
    out = {
        "round": 168,
        "title": "Task6 case1 0xA6A30 to 0xA7FC6 real TB execution trace",
        "pass": rep.n_pass, "fail": rep.n_fail,
        "checks": [{"name": n, "ok": ok, "detail": d} for n, ok, d in rep.checks],
        "dynamic": dyn,
    }
    JSON_OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n",
                        encoding="utf-8")
    for n, ok, d in rep.checks:
        print(f"{'PASS' if ok else 'FAIL'}  {n}" + (f"  [{d}]" if d and not ok else ""))
    print(f"SUMMARY: {rep.n_pass} PASS / {rep.n_fail} FAIL")
    return 0 if rep.n_fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())