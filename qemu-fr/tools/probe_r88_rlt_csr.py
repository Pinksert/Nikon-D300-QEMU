#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r88_rlt_csr.py — Round 88:
依据 docs/d300-open-source-references.md §1 第一梯队 Cypress/Infineon
MB91610 Series FR80 Hardware Manual（Spec. # 002-04478 Rev.*A）
Ch.20「16-bit Reload Timer」§20.1 Overview / §20.4.1 TMCSR0..2 Figure 20-2 /
§20.6 Operation in Interval Timer Mode，落地 A 侧 RLT50 TMCSR 位定义与
CSL2..0 时钟分频纯函数诊断模型（D300_A_RLT_CSR=1，默认逐字节零改动、不接管
定时器/不伪造 IRQ）。

闭环 KNOWN_ISSUES.md §4 留空的「RLT50 周期 1µs/拍是模型旋钮、TMCSR 位定义未做
一手规格解码、Φ 真机未测定」边界。

静态核验：C/H 锚点、接线与 meson、中英 env 文档同步、独立 Python 规格重放
CSL 分频表/固件实测 0x0B/UF W0C/周期反事实。
动态核验（真实 d300-a QEMU）：
  1) D300_A_RLT_CSR=1 + _SELFTEST=1：经真实纯函数重放 20 条手册/固件/反事实样例；
  2) D300_A_RLT_CSR=1：客户机自然 TMCSR 写产生 RLT-CSR 诊断行，逐行按独立
     纯函数重放 0 失配；
  3) Φ 旋钮反事实：D300_A_RLT_CLK_HZ=16000000 / 24000000 / 8000000 三组下
     tick_ns 按公式精确缩放、非恒定；
  4) 默认关 + _LOG=1：同刺激下 0 条 RLT-CSR（默认路径零改动反事实）。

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
CSR_C = os.path.join(REPO, "qemu-fr", "hw", "fr", "d300_rlt_csr.c")
CSR_H = os.path.join(REPO, "qemu-fr", "hw", "fr", "d300_rlt_csr.h")
NIKONC = os.path.join(REPO, "qemu-fr", "hw", "fr", "nikon_d300.c")
MESON = os.path.join(REPO, "qemu-fr", "hw", "fr", "meson.build")
DEVENV = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.md")
DEVENV_EN = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.en.md")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r88_rlt_csr"
JSON_OUT = ART / "r88_rlt_csr.json"

TEST_RE = re.compile(r"FR-RLT-CSR-TEST (PASS|FAIL) \(fails=(\d+)\)")
CSR_RE = re.compile(
    r"FR-A-RLT50: RLT-CSR cs=0x([0-9a-fA-F]{4}) csl=(\d+) div=(\d+) "
    r"reld=(\d+) trg=(\d+) cn=(\d+) inte=(\d+) uf=(\d+) "
    r"clk=(\d+) tick_ns=(\d+)"
)


# ---- 独立 Python 规格重放（不调用被测 C）----
def csl_mode(cs):
    return (cs & 0x0E00) >> 9


def csl_div(cs):
    m = csl_mode(cs)
    return (2 << m) if 0 <= m <= 5 else 0


def tick_ns(clk_hz, cs, tmrlr):
    div = csl_div(cs)
    if div == 0 or clk_hz == 0:
        return 0
    return (tmrlr + 1) * div * 1000000000 // clk_hz


def spec_fields(cs, clk_hz, tmrlr):
    return {
        "csl": csl_mode(cs),
        "div": csl_div(cs),
        "reld": int(bool(cs & 0x0010)),
        "trg": int(bool(cs & 0x0001)),
        "cn": int(bool(cs & 0x0002)),
        "inte": int(bool(cs & 0x0008)),
        "uf": int(bool(cs & 0x0004)),
        "clk": clk_hz,
        "tick_ns": tick_ns(clk_hz, cs, tmrlr),
    }


class Reporter:
    def __init__(self):
        self.passed = 0
        self.failed = 0
        self.records = []

    def check(self, name, ok, detail=""):
        ok = bool(ok)
        self.passed += int(ok)
        self.failed += int(not ok)
        self.records.append({"name": name, "pass": ok, "detail": str(detail)[:200]})
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}" + (f" :: {detail}" if not ok and detail else ""))

    def info(self, name, detail):
        self.records.append({"name": name, "info": str(detail)[:400]})


def run_case(env_extra, wait_s=3.0):
    """在真实 d300-a QEMU 上跑一个环境组合，返回 -D 日志全文。"""
    fd, log = tempfile.mkstemp(prefix="r88_rlt_", suffix=".log")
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


def static_checks(rep):
    c = open(CSR_C, encoding="utf-8").read()
    h = open(CSR_H, encoding="utf-8").read()
    n = read_source(NIKONC, encoding="utf-8")
    m = open(MESON, encoding="utf-8").read()
    de = open(DEVENV, encoding="utf-8").read()
    de_en = open(DEVENV_EN, encoding="utf-8").read()

    anchors_c = [
        "#include \"qemu/osdep.h\"",
        "int d300_rlt_csl_mode(uint16_t cs)",
        "uint32_t d300_rlt_csl_div(uint16_t cs)",
        "uint64_t d300_rlt_tick_ns(",
        "uint16_t d300_rlt_uf_write(",
        "int d300_rlt_csr_selfcheck(void)",
        "return 2U << mode;",
        "FR-RLT-CSR-TEST",
    ]
    miss = [a for a in anchors_c if a not in c]
    rep.check("静态:d300_rlt_csr.c 8 处锚点齐全", not miss, miss)
    rep.check("静态:d300_rlt_csr.h 位掩码齐全",
              all(x in h for x in ["D300_RLT_CSR_TRG", "D300_RLT_CSR_CNTE",
                                    "D300_RLT_CSR_UF", "D300_RLT_CSR_INTE",
                                    "D300_RLT_CSR_RELD", "D300_RLT_CSR_CSL_MASK"]))
    rep.check("静态:nikon_d300.c 接线",
              '#include "d300_rlt_csr.h"' in n and "s->csr_decode" in n
              and "RLT-CSR cs=" in n and "d300_rlt_csr_selfcheck()" in n
              and "D300_A_RLT_CLK_HZ" in n)
    rep.check("静态:meson.build 已加入 d300_rlt_csr.c", "'d300_rlt_csr.c'" in m)
    rep.check("静态:中英 env 文档同步",
              "D300_A_RLT_CSR" in de and "D300_A_RLT_CSR" in de_en
              and "D300_A_RLT_CLK_HZ" in de and "D300_A_RLT_CLK_HZ" in de_en)

    # 独立 Python 规格重放 CSL 分频表 8 项
    exp_div = [2, 4, 8, 16, 32, 64, 0, 0]
    bad_csl = [(i, csl_mode(i << 9), csl_div(i << 9))
               for i in range(8)
               if csl_mode(i << 9) != i or csl_div(i << 9) != exp_div[i]]
    rep.check("静态:FR80 Ch.20 CSL 分频表 8/8 匹配", not bad_csl, bad_csl)

    # 固件实测 TMCSR=0x0B
    fw = spec_fields(0x0B, 16000000, 0x1869)
    rep.check("静态:固件 TMCSR=0x0B 解码为 INTE|CNTE|TRG,CSL=0,RELD=0",
              fw["inte"] == 1 and fw["cn"] == 1 and fw["trg"] == 1
              and fw["csl"] == 0 and fw["div"] == 2 and fw["reld"] == 0)
    after = spec_fields(0x0A, 16000000, 0x1869)
    rep.check("静态:TRG 自清后 0x0A → trg=0/cn=1/inte=1",
              after["trg"] == 0 and after["cn"] == 1 and after["inte"] == 1)

    # 周期反事实（非恒真）
    n2 = tick_ns(16000000, 0x0000, 0x1869)
    n64 = tick_ns(16000000, 0x0A00, 0x1869)
    rep.check("静态:CSL=0 与 CSL=5 周期相差 32 倍（非恒真）",
              n2 > 0 and n64 == n2 * 32, (n2, n64))
    rep.check("静态:外部/级联模式 CSL=6/7 与 clk_hz=0 返回 0",
              tick_ns(16000000, 0x0C00, 0x1869) == 0
              and tick_ns(16000000, 0x0E00, 0x1869) == 0
              and tick_ns(0, 0x0000, 0x1869) == 0)
    rep.info("SPEC", "Ch.20 TMCSR 位定义 + CSL 分频表 + 固件 0x0B + 周期反事实")


def dynamic_checks(rep):
    # 1) 自检样例
    log_st = run_case({"D300_A_RLT50": "1", "D300_A_RLT_CSR": "1",
                       "D300_A_RLT_CSR_SELFTEST": "1"}, wait_s=3.0)
    tests = TEST_RE.findall(log_st)
    rep.check("动态:自检 FR-RLT-CSR-TEST PASS fails=0",
              len(tests) == 1 and tests[0] == ("PASS", "0"), tests)

    # 2) Φ 旋钮三组反事实
    runs = {}
    for hz in (16000000, 24000000, 8000000):
        txt = run_case({"D300_A_RLT50": "1", "D300_A_RLT_CSR": "1",
                        "D300_A_RLT_CLK_HZ": str(hz)}, wait_s=3.0)
        rows = []
        for mm in CSR_RE.finditer(txt):
            g = mm.groups()
            rows.append({
                "cs": int(g[0], 16),
                "csl": int(g[1]), "div": int(g[2]), "reld": int(g[3]),
                "trg": int(g[4]), "cn": int(g[5]), "inte": int(g[6]),
                "uf": int(g[7]), "clk": int(g[8]), "tick_ns": int(g[9]),
            })
        runs[hz] = rows
        rep.check(f"动态:CLK_HZ={hz} 至少 1 条 RLT-CSR 诊断行", len(rows) >= 1, len(rows))
        bad = []
        for r in rows:
            tmrlr = None  # 诊断行不含 TMRLR；用 tick_ns*clk/div 反解 (TMRLR+1) 校验自洽
            exp = spec_fields(r["cs"], r["clk"], 0)  # 仅校验非 TMRLR 依赖字段
            for k in ("csl", "div", "reld", "trg", "cn", "inte", "uf", "clk"):
                if r[k] != exp[k]:
                    bad.append((k, r[k], exp[k]))
            # tick_ns = (TMRLR+1)*div*1e9/clk 整数除法（向下取整）：
            # 反解 TMRLR+1 须为正整数且重算值与实测差 <= 1ns（取整容差）
            if r["div"] > 0:
                # 四舍五入反解 TMRLR+1（tick_ns 为向下取整，需补偿）
                q = ((2 * r["tick_ns"] + 1) * r["clk"]) // (2 * r["div"] * 1000000000)
                rebuilt = q * r["div"] * 1000000000 // r["clk"]
                if q < 1 or abs(rebuilt - r["tick_ns"]) > 1:
                    bad.append(("tick_ns_roundtrip", r["tick_ns"], q, rebuilt))
        rep.check(f"动态:CLK_HZ={hz} 全部诊断行按独立纯函数重放 0 失配", not bad, bad[:5])

    # Φ 缩放：三组第一条同为 cs=0x0000，tick_ns 成反比
    first = {hz: runs[hz][0] for hz in runs}
    rep.check("动态:三组首条 cs 相同（cs=0x0000）",
              all(first[hz]["cs"] == 0x0000 for hz in runs),
              {hz: hex(first[hz]["cs"]) for hz in runs})
    n16, n24, n8 = first[16000000]["tick_ns"], first[24000000]["tick_ns"], first[8000000]["tick_ns"]
    # cs=0x0000, TMRLR=0, div=2：tick_ns = 2e9/Φ，整数除法向下取整
    exp16, exp24, exp8 = (2000000000 // 16000000, 2000000000 // 24000000,
                          2000000000 // 8000000)
    rep.check("动态:tick_ns 随 Φ 按 2e9/Φ 精确缩放（含取整，非恒定）",
              n16 > 0 and n16 == exp16 and n24 == exp24 and n8 == exp8
              and len({n16, n24, n8}) == 3,
              {"16M": n16, "24M": n24, "8M": n8,
               "expect": [exp16, exp24, exp8]})

    # 3) 默认关零回归
    log_off = run_case({"D300_A_RLT50": "1", "D300_A_RLT_CSR_SELFTEST": "1"}, wait_s=3.0)
    off_rows = CSR_RE.findall(log_off)
    rep.check("动态:默认关 0 条 RLT-CSR 诊断行（零改动反事实）", len(off_rows) == 0, len(off_rows))

    rep.info("DYNAMIC", "自检 PASS + 三组 Φ 反事实 + 默认关 0 行；样本="
             + json.dumps({str(k): v[0] for k, v in runs.items()}, ensure_ascii=False))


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
        "round": 88,
        "source": "Cypress/Infineon MB91610 FR80 Hardware Manual Ch.20 (002-04478 Rev.*A)",
        "passed": rep.passed, "failed": rep.failed,
        "checks": rep.records,
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0 if rep.failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
