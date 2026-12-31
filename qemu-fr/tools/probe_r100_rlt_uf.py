#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r100_rlt_uf.py — Round 100:
依据 docs/d300-open-source-references.md §1 第一梯队 Cypress/Infineon
MB91610 Series FR80 Hardware Manual（Spec. # 002-04478 Rev.*A）
Ch.20「16-bit Reload Timer」§20.1 / §20.4.1 / §20.6，落地 A 侧 RLT50
下溢 UF 标志、W0C 清除、RELD 重装与 CSL 分频到期周期联动状态机
（D300_A_RLT_UF=1，默认逐字节零改动、不伪造客户机 CPU IRQ）。

闭环 KNOWN_ISSUES.md §4「RLT50 周期 1µs/拍是模型旋钮 / TMCSR 位定义未
接到定时器到期路径」边界，承接 Round 88（TMCSR 位解码与 CSL 分频诊断）
与 Round 92（OUTL/GATE/TMO 输出电平与门控纯函数）。

静态核验：C/H 锚点、接线与 meson、中英 env 文档同步、独立 Python 规格重放
FR80 Ch.20 下溢/重装/中断/W0C/周期 18 条样例与非恒真反事实。
动态核验（真实 d300-a QEMU）：
  1) _UF_SELFTEST=1：FR-RLT-UF-TEST PASS fails=0 + 经真实设备写/到期回调
     重放 one-shot 下溢、W0C 清 UF、reload 下溢重装、CSL=6 外部回退全链；
  2) 全部 RLT-UF wr / UNDERFLOW 行按独立 Python 状态机逐行重放 0 失配；
  3) Φ 旋钮 16M/24M/8MHz 下 arm_ns 按 16M/Φ 精确缩放（非恒定）；
  4) 客户机自然 TMCSR 写诊断行逐行重放 0 失配；
  5) 默认关同刺激 0 条 RLT-UF 行（默认路径零改动反事实）。

退出码：0 全部 PASS；1 有 FAIL；2 缺 QEMU/固件。
"""
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from fr_src_view import read_source  # Round 265 split-module source view

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
QEMU = os.environ.get("QEMU", str(Path.home() / "qemu" / "build-fr" / "qemu-system-fr"))
FWA = os.path.join(REPO, "data", "A3000111.bin")
UF_C = os.path.join(REPO, "qemu-fr", "hw", "fr", "d300_rlt_uf.c")
UF_H = os.path.join(REPO, "qemu-fr", "hw", "fr", "d300_rlt_uf.h")
NIKONC = os.path.join(REPO, "qemu-fr", "hw", "fr", "nikon_d300.c")
MESON = os.path.join(REPO, "qemu-fr", "hw", "fr", "meson.build")
DEVENV = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.md")
DEVENV_EN = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.en.md")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r100_rlt_uf"
JSON_OUT = ART / "r100_rlt_uf.json"

TEST_RE = re.compile(r"FR-RLT-UF-TEST (PASS|FAIL) \(fails=(\d+)\)")
UF_WR_RE = re.compile(
    r"FR-A-RLT50: RLT-UF wr cs=0x([0-9a-fA-F]{4}) uf=(\d+) reld=(\d+) "
    r"cn=(\d+) inte=(\d+) csl=(\d+) div=(\d+) tmrlr=0x([0-9a-fA-F]{4}) "
    r"arm_ns=(-?\d+) irq=(\d+)")
UF_UF_RE = re.compile(
    r"FR-A-RLT50: RLT-UF UNDERFLOW cs=0x([0-9a-fA-F]{4})->0x([0-9a-fA-F]{4}) "
    r"uf=(\d+) cn=(\d+) reld=(\d+) csl=(\d+) irq=(\d+) "
    r"fires=(\d+) vec=0x([0-9a-fA-F]{2})")

TRG, CNTE, UF, INTE, RELD = 0x0001, 0x0002, 0x0004, 0x0008, 0x0010
CSL_MASK, CSL_SHIFT = 0x0E00, 9


# ---- 独立 Python 规格重放（不调用被测 C）----
def csl_mode(cs):
    return (cs & CSL_MASK) >> CSL_SHIFT


def csl_div(cs):
    m = csl_mode(cs)
    return (2 << m) if m <= 5 else 0


def tick_ns(clk_hz, cs, tmrlr):
    div = csl_div(cs)
    if div == 0 or clk_hz == 0:
        return 0
    return (tmrlr + 1) * div * 1000000000 // clk_hz


def arm_ns(clk_hz, cs, tmrlr, forced=0):
    if forced > 0:
        return forced
    t = tick_ns(clk_hz, cs, tmrlr)
    return t if t > 0 else (tmrlr + 1) * 1000


def on_underflow(cs):
    out = (cs | UF) & ~TRG
    if not (cs & RELD):
        out &= ~CNTE
    return out


def irq_pending(cs):
    return int(bool((cs & INTE) and (cs & UF)))


def write_tmcsr(old_cs, wr_cs):
    out = wr_cs & ~UF
    if wr_cs & UF:
        out |= old_cs & UF
    return out


def reload_continue(cs):
    return int(bool((cs & RELD) and (cs & CNTE)))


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
        self.records.append({"name": name, "info": str(detail)[:480]})


def run_case(env_extra, wait_s=3.0):
    """在真实 d300-a QEMU 上跑一个环境组合，返回 -D 日志全文。"""
    fd, log = tempfile.mkstemp(prefix="r100_rlt_uf_", suffix=".log")
    os.close(fd)
    env = os.environ.copy()
    for k in list(env):
        if k.startswith("D300_"):
            del env[k]
    env.update(env_extra)
    cmd = [QEMU, "-M", "d300-a", "-nographic", "-monitor", "none", "-serial", "none",
           "-d", "unimp", "-D", log, "-bios", FWA]
    try:
        p = subprocess.Popen(cmd, env=env, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            p.wait(timeout=wait_s)
        except subprocess.TimeoutExpired:
            p.terminate()
            try:
                p.wait(timeout=3)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait(timeout=3)
        return open(log, "r", errors="replace").read()
    finally:
        try:
            os.unlink(log)
        except OSError:
            pass


def parse_rows(txt):
    wr, under = [], []
    for mm in UF_WR_RE.finditer(txt):
        g = mm.groups()
        wr.append({
            "cs": int(g[0], 16), "uf": int(g[1]), "reld": int(g[2]),
            "cn": int(g[3]), "inte": int(g[4]), "csl": int(g[5]),
            "div": int(g[6]), "tmrlr": int(g[7], 16),
            "arm_ns": int(g[8]), "irq": int(g[9]),
        })
    for mm in UF_UF_RE.finditer(txt):
        g = mm.groups()
        under.append({
            "cs": int(g[0], 16), "ncs": int(g[1], 16), "uf": int(g[2]),
            "cn": int(g[3]), "reld": int(g[4]), "csl": int(g[5]),
            "irq": int(g[6]), "fires": int(g[7]), "vec": int(g[8], 16),
        })
    return wr, under


def static_checks(rep):
    c = open(UF_C, encoding="utf-8").read()
    h = open(UF_H, encoding="utf-8").read()
    n = read_source(NIKONC, encoding="utf-8")
    m = open(MESON, encoding="utf-8").read()
    de = open(DEVENV, encoding="utf-8").read()
    de_en = open(DEVENV_EN, encoding="utf-8").read()

    anchors_c = [
        "uint16_t d300_rlt_uf_on_underflow(uint16_t cs)",
        "bool d300_rlt_uf_irq_pending(uint16_t cs)",
        "uint16_t d300_rlt_uf_write_tmcsr(uint16_t old_cs, uint16_t wr_cs)",
        "bool d300_rlt_uf_reload_continue(uint16_t cs)",
        "int64_t d300_rlt_uf_arm_ns(",
        "int d300_rlt_uf_selfcheck(void)",
        "FR-RLT-UF-TEST",
        "d300_rlt_uf_write(old_cs, wr_cs)",
    ]
    miss = [a for a in anchors_c if a not in c]
    rep.check("静态:d300_rlt_uf.c 8 处锚点齐全", not miss, miss)
    rep.check("静态:d300_rlt_uf.h 5 纯函数声明齐全",
              all(x in h for x in ["d300_rlt_uf_on_underflow", "d300_rlt_uf_irq_pending",
                                    "d300_rlt_uf_write_tmcsr", "d300_rlt_uf_reload_continue",
                                    "d300_rlt_uf_arm_ns"]))
    rep.check("静态:nikon_d300.c 接线齐全",
              '#include "d300_rlt_uf.h"' in n and "s->uf_model" in n
              and "RLT-UF UNDERFLOW" in n and "RLT-UF wr" in n
              and "d300_rlt_uf_selfcheck()" in n
              and "d300_a_rlt50_uf_dev_selfcheck(s)" in n
              and "D300_A_RLT_UF_SELFTEST" in n)
    rep.check("静态:meson.build 已加入 d300_rlt_uf.c", "'d300_rlt_uf.c'" in m)
    rep.check("静态:中英 env 文档同步",
              "D300_A_RLT_UF=1" in de and "D300_A_RLT_UF_SELFTEST=1" in de
              and "D300_A_RLT_UF=1" in de_en and "D300_A_RLT_UF_SELFTEST=1" in de_en
              and "r100_rlt_uf.md" in de and "r100_rlt_uf.md" in de_en)

    # 独立 Python 重放 FR80 Ch.20 规格样例（18 条）
    samples = [
        ("one-shot 0x0A→0x0C", on_underflow(0x0A), 0x0C),
        ("one-shot 0x0B→0x0C", on_underflow(0x0B), 0x0C),
        ("one-shot 0x02→0x04", on_underflow(0x02), 0x04),
        ("reload 0x1A→0x1E", on_underflow(0x1A), 0x1E),
        ("reload 0x12→0x16", on_underflow(0x12), 0x16),
        ("irq 0x0C", irq_pending(0x0C), 1),
        ("irq 0x04", irq_pending(0x04), 0),
        ("irq 0x0A", irq_pending(0x0A), 0),
        ("irq 0x1E", irq_pending(0x1E), 1),
        ("W0C 0x0C,0x08→0x08", write_tmcsr(0x0C, 0x08), 0x08),
        ("W0C 0x0E,0x0E→0x0E", write_tmcsr(0x0E, 0x0E), 0x0E),
        ("W0C 0x0C,0x0C→0x0C", write_tmcsr(0x0C, 0x0C), 0x0C),
        ("W0C 0x0A,0x0E→0x0A", write_tmcsr(0x0A, 0x0E), 0x0A),
        ("reload_cont 0x1E", reload_continue(0x1E), 1),
        ("reload_cont 0x0C", reload_continue(0x0C), 0),
        ("arm_ns CSL=0", arm_ns(16000000, 0x0000, 0x1869), 781250),
        ("arm_ns CSL=5 (32x)", arm_ns(16000000, 0x0A00, 0x1869), 25000000),
        ("arm_ns forced/ext", (arm_ns(16000000, 0x0000, 0x1869, 123456),
                               arm_ns(16000000, 0x0C00, 0x1869)), (123456, 6250000)),
    ]
    bad = [(nm, got, exp) for nm, got, exp in samples if got != exp]
    rep.check("静态:FR80 Ch.20 规格 18 条样例重放 0 失配", not bad, bad)
    rep.check("静态:非恒真反事实（one-shot 清 CNTE vs reload 保持、CSL 32 倍）",
              (on_underflow(0x0A) & CNTE) == 0
              and (on_underflow(0x1A) & CNTE) != 0
              and arm_ns(16000000, 0x0A00, 0x1869) == 32 * arm_ns(16000000, 0x0000, 0x1869)
              and csl_div(0x0C00) == 0 and csl_div(0x0E00) == 0)
    rep.info("SPEC", "FR80 Ch.20 下溢 UF/W0C/RELD/CSL 18 样例 + 非恒真反事实")


def check_wr_rows(rows, clk_hz, rep, tag):
    bad = []
    for r in rows:
        # wr 行 cs 为 W0C 后、TRG 自清前值；arm_ns 按 TRG 自清后 cs 推导
        cs_after_trg = r["cs"] & ~TRG
        exp = {
            "uf": int(bool(r["cs"] & UF)),
            "reld": int(bool(r["cs"] & RELD)),
            "cn": int(bool(r["cs"] & CNTE)),
            "inte": int(bool(r["cs"] & INTE)),
            "csl": csl_mode(r["cs"]),
            "div": csl_div(r["cs"]),
            "arm_ns": arm_ns(clk_hz, cs_after_trg, r["tmrlr"]),
            "irq": irq_pending(r["cs"]),
        }
        for k, v in exp.items():
            if r[k] != v:
                bad.append((tag, hex(r["cs"]), k, r[k], v))
    return bad


def check_under_rows(rows, rep):
    bad = []
    for r in rows:
        exp_ncs = on_underflow(r["cs"])
        exp = {
            "ncs": exp_ncs,
            "uf": int(bool(exp_ncs & UF)),
            "cn": int(bool(exp_ncs & CNTE)),
            "reld": int(bool(exp_ncs & RELD)),
            "csl": csl_mode(exp_ncs),
            "irq": irq_pending(exp_ncs),
        }
        for k, v in exp.items():
            if r[k] != v:
                bad.append((hex(r["cs"]), k, r[k], v))
    return bad


def dynamic_checks(rep):
    # 1) 自检 + 设备级状态机重放
    log_st = run_case({"D300_A_RLT50": "1", "D300_A_RLT_UF": "1",
                       "D300_A_RLT_UF_SELFTEST": "1"}, wait_s=3.0)
    tests = TEST_RE.findall(log_st)
    rep.check("动态:FR-RLT-UF-TEST PASS fails=0",
              len(tests) == 1 and tests[0] == ("PASS", "0"), tests)
    rep.check("动态:设备级自检重放起止标记齐全",
              "RLT-UF SELFCHECK-START" in log_st and "RLT-UF SELFCHECK-END" in log_st)

    st_wr, st_uf = parse_rows(log_st)
    rep.check("动态:自检产生 5 条 RLT-UF wr 行（4 自检 + 1 自然启动）",
              len(st_wr) == 5, len(st_wr))
    rep.check("动态:自检产生 2 条 RLT-UF UNDERFLOW 行", len(st_uf) == 2, len(st_uf))
    bad_wr = check_wr_rows(st_wr, 16000000, rep, "st")
    bad_uf = check_under_rows(st_uf, rep)
    rep.check("动态:自检全部 wr 行按独立纯函数重放 0 失配", not bad_wr, bad_wr[:5])
    rep.check("动态:自检全部 UNDERFLOW 行按独立纯函数重放 0 失配", not bad_uf, bad_uf[:5])

    # 关键状态跃迁：one-shot 下溢 UF=1/CNTE=0、reload 下溢 CNTE=1、W0C 清 UF
    rep.check("动态:one-shot 下溢 0x0A→0x0C UF=1/CNTE=0/irq=1",
              len(st_uf) >= 1 and st_uf[0]["cs"] == 0x000A
              and st_uf[0]["ncs"] == 0x000C and st_uf[0]["uf"] == 1
              and st_uf[0]["cn"] == 0 and st_uf[0]["irq"] == 1,
              st_uf[0] if st_uf else None)
    rep.check("动态:reload 下溢 0x1A→0x1E UF=1/CNTE=1 重装继续",
              len(st_uf) >= 2 and st_uf[1]["cs"] == 0x001A
              and st_uf[1]["ncs"] == 0x001E and st_uf[1]["uf"] == 1
              and st_uf[1]["cn"] == 1 and st_uf[1]["irq"] == 1
              and reload_continue(st_uf[1]["ncs"]) == 1,
              st_uf[1] if len(st_uf) >= 2 else None)
    rep.check("动态:W0C 写 0 清 UF（0x0008 行 uf=0/irq=0）",
              any(r["cs"] == 0x0008 and r["uf"] == 0 and r["irq"] == 0 for r in st_wr))
    # wr 行 UF 恒 0（W0C 写 0 清 / TRG 写时 UF=0），UF=1 出现在 UNDERFLOW 行；
    # 合并两类行验证 uf 0/1 双值，cn/reld/arm_ns 在 wr 行多值（非恒真）。
    all_uf = {r["uf"] for r in st_wr} | {r["uf"] for r in st_uf}
    rep.check("动态:非恒真（uf 合并双值 / cn·reld·arm_ns 多值）",
              len(all_uf) == 2
              and len({r["cn"] for r in st_wr}) >= 2
              and len({r["reld"] for r in st_wr}) == 2
              and len({r["arm_ns"] for r in st_wr}) >= 3,
              {"uf_all": sorted(all_uf),
               "cn": sorted({r["cn"] for r in st_wr}),
               "reld": sorted({r["reld"] for r in st_wr}),
               "arm_ns": sorted({r["arm_ns"] for r in st_wr})})

    # 2) Φ 旋钮反事实：自检首条 wr cs=0x000B、TMRLR=0x1869 下 arm_ns 按 16M/Φ 缩放
    runs = {}
    for hz in (16000000, 24000000, 8000000):
        txt = run_case({"D300_A_RLT50": "1", "D300_A_RLT_UF": "1",
                        "D300_A_RLT_UF_SELFTEST": "1",
                        "D300_A_RLT_CLK_HZ": str(hz)}, wait_s=3.0)
        wr, _ = parse_rows(txt)
        runs[hz] = wr
        bad = check_wr_rows(wr, hz, rep, str(hz))
        rep.check(f"动态:CLK_HZ={hz} 全部 wr 行重放 0 失配", len(wr) >= 5 and not bad, bad[:5])
    first = {hz: next((r for r in runs[hz] if r["cs"] == 0x000B), None) for hz in runs}
    rep.check("动态:Φ 三组首条 cs=0x000B 均存在", all(first[hz] is not None for hz in runs))
    n16, n24, n8 = (first[hz]["arm_ns"] for hz in (16000000, 24000000, 8000000))
    exp16, exp24, exp8 = (781250, 781250 * 16000000 // 24000000, 781250 * 2)
    rep.check("动态:arm_ns 随 Φ 按 16M/Φ 精确缩放（非恒定）",
              n16 == exp16 and n24 == exp24 and n8 == exp8
              and len({n16, n24, n8}) == 3,
              {"16M": n16, "24M": n24, "8M": n8, "expect": [exp16, exp24, exp8]})

    # 3) 客户机自然启动 TMCSR 写诊断行逐行重放
    log_nat = run_case({"D300_A_RLT50": "1", "D300_A_RLT_UF": "1"}, wait_s=3.0)
    nat_wr, nat_uf = parse_rows(log_nat)
    rep.check("动态:自然启动至少 1 条 RLT-UF wr 行", len(nat_wr) >= 1, len(nat_wr))
    bad_nat = check_wr_rows(nat_wr, 16000000, rep, "nat")
    rep.check("动态:自然启动全部 wr 行按独立纯函数重放 0 失配", not bad_nat, bad_nat[:5])
    rep.check("动态:自然启动无伪造 UNDERFLOW 行（仅自检模式下产生）",
              len(nat_uf) == 0, len(nat_uf))

    # 4) 默认关零回归
    log_off = run_case({"D300_A_RLT50": "1", "D300_A_RLT_UF_SELFTEST": "1"}, wait_s=3.0)
    off_wr, off_uf = parse_rows(log_off)
    rep.check("动态:默认关 0 条 RLT-UF 行（零改动反事实）",
              len(off_wr) == 0 and len(off_uf) == 0, (len(off_wr), len(off_uf)))

    rep.info("DYNAMIC", "自检 PASS + 8 行状态机重放 + 3 组 Φ 缩放 + 自然启动 + 默认关 0 行；"
             + json.dumps({"st_wr": st_wr[0], "st_uf": st_uf,
                           "phi": {"16M": n16, "24M": n24, "8M": n8},
                           "natural": nat_wr}, ensure_ascii=False))


def main():
    if not os.path.isfile(QEMU) or not os.path.isfile(FWA):
        print("MISSING QEMU or firmware", file=sys.stderr)
        return 2
    rep = Reporter()
    print("== 静态核验 ==")
    static_checks(rep)
    print("== 动态核验（真实 d300-a QEMU）==")
    dynamic_checks(rep)
    print(f"RESULT: {rep.passed} PASS / {rep.failed} FAIL")
    ART.mkdir(parents=True, exist_ok=True)
    JSON_OUT.write_text(json.dumps({
        "round": 100,
        "source": "Cypress/Infineon MB91610 FR80 Hardware Manual Ch.20 (002-04478 Rev.*A)",
        "passed": rep.passed, "failed": rep.failed,
        "checks": rep.records,
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0 if rep.failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
