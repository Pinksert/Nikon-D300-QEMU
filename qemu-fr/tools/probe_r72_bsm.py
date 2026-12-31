#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r72_bsm.py — Round 72:
依据 docs/d300-open-source-references.md 第一梯队 Infineon FR60 MB91460/
91470/480 Series Hardware Manual「Bit Search Module」（Ch.8 / Ch.28），
把既有 d300_disp.c 的 0x3F4→0x3FC 优先级编码器正式锚定到一手 BSM 规格，
并补齐 0 检测（BSD0）、变化点检测（BSDC）与 BSD1 读回保存/恢复语义，
做成默认关（D300_A_BSM=1）、零回归的四寄存器模型。

寄存器布局（与 MB91460A/91460K 数据手册内存映射一致）：
  0x3F0 BSD0 [W]   0 检测：从 MSB 找首个 0 的位置，全 1 → 32
  0x3F4 BSD1 [R/W] 写=1 检测（从 MSB 找首个 1 的位置，全 0 → 32）；
                   读=BSD1 内部状态保存/恢复
  0x3F8 BSDC [W]   变化点检测：从 MSB 找首个相邻位变化位置
  0x3FC BSRR [R]   检测结果（只读，从 MSB 起 0..31，未检出 32）

关键锚定：BSD1 的 1 检测 = clz32(data)，与既有 0x3F4 写位图 / 0x3FC 读前导零
判据及手册执行样例逐条一致（0x20000000→2、0x01234567→7、0x0003FFFF→14、
0x00000001→31、0x00000000→32、0x50800000→1、0x80000000→0）。

静态核验：C 锚点、默认关零改动、环境变量文档、纯函数 0/1/变化点三模式边界
与手册 13 条执行样例（含非恒真对照）。
动态核验：真实 d300-a QEMU 开 D300_A_BSM=1 + D300_A_BSM_SELFTEST=1，经真实
MMIO 读写函数重放 13 条手册样例，逐条解析 FR-BSM-TEST 行并对照期望值；
默认关组 0 条 FR-BSM 行证明零回归。

退出码：0 全部 PASS；1 有 FAIL；2 缺 QEMU/固件。
"""
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from fr_src_view import read_source  # Round 265 split-module source view

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
QEMU = os.environ.get("QEMU", str(Path.home() / "qemu/build-fr/qemu-system-fr"))
FWA = os.path.join(REPO, "data", "A3000111.bin")
DSPC = os.path.join(REPO, "qemu-fr", "hw", "fr", "d300_disp.c")
NIKONC = os.path.join(REPO, "qemu-fr", "hw", "fr", "nikon_d300.c")
DEVENV = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.md")
DEVENV_EN = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.en.md")
REFDOC = os.path.join(REPO, "docs", "d300-open-source-references.md")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r72_bsm"
JSON_OUT = ART / "r72_bsm.json"

TEST_RE = re.compile(
    r"FR-BSM-TEST: (BSD[01C]) data=0x([0-9a-fA-F]{8}) "
    r"bsrr=(\d+) expect=(\d+) (PASS|FAIL)"
)

# FR60 MB91460 Ch.28 手册执行样例 + 既有固件实测锚点
MANUAL_VEC = [
    ("BSD0", 0xFFFFF000, 20),
    ("BSD0", 0xF849E0AA, 5),
    ("BSD0", 0x8002AAAA, 1),
    ("BSD0", 0xFFFFFFFF, 32),
    ("BSD1", 0x20000000, 2),
    ("BSD1", 0x01234567, 7),
    ("BSD1", 0x0003FFFF, 14),
    ("BSD1", 0x00000001, 31),
    ("BSD1", 0x00000000, 32),
    ("BSD1", 0x50800000, 1),   # 既有 d300_disp.c 固件实测
    ("BSD1", 0x80000000, 0),   # 既有 d300_disp.c 固件实测
    ("BSDC", 0x00000000, 32),  # 无变化
    ("BSDC", 0xFFFFFFFF, 32),  # 无变化
]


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


def clz32(x):
    """纯函数：32 位前导零个数，clz32(0)=32。"""
    x &= 0xFFFFFFFF
    if x == 0:
        return 32
    return 32 - x.bit_length()


def detect_zero(data):
    """纯函数：BSD0 0 检测（从 MSB 找首个 0）。"""
    return clz32((~data) & 0xFFFFFFFF)


def detect_one(data):
    """纯函数：BSD1 1 检测（从 MSB 找首个 1）。"""
    return clz32(data)


def detect_change(data):
    """纯函数：BSDC 变化点检测（从 MSB 找首个相邻位变化）。"""
    diff = (data ^ (data >> 1)) & 0x7FFFFFFF
    if diff == 0:
        return 32
    return clz32(diff)


DETECT = {"BSD0": detect_zero, "BSD1": detect_one, "BSDC": detect_change}


def static_checks():
    c = open(DSPC, encoding="utf-8").read()
    anchors = [
        "static uint32_t d300_bsm_detect_zero(uint32_t data)",
        "static uint32_t d300_bsm_detect_one(uint32_t data)",
        "static uint32_t d300_bsm_detect_change(uint32_t data)",
        "void d300_add_bsm(MachineState *machine)",
        "#define D300_BSM_BASE 0x000003F0",
        "#define D300_BSM_BSD0 0x0",
        "#define D300_BSM_BSD1 0x4",
        "#define D300_BSM_BSDC 0x8",
        "#define D300_BSM_BSRR 0xC",
        "return (uint32_t)clz32(~data);",
        "return (uint32_t)clz32(data);",
        "uint32_t diff = (data ^ (data >> 1)) & 0x7FFFFFFFu;",
        "FR-BSM-TEST:",
        "D300_A_BSM_SELFTEST",
    ]
    miss = [s for s in anchors if s not in c]
    rep.check("静态:d300_disp.c BSM 纯函数/寄存器/自检锚点齐全", not miss, miss)
    rep.static["anchors_checked"] = len(anchors)

    n = read_source(NIKONC, encoding="utf-8")
    rep.check("静态:nikon_d300.c 默认关 D300_A_BSM 接线且 DISPATCH 独立门控",
              'd300_env_on("D300_A_BSM")' in n
              and 'd300_add_bsm(machine);' in n
              and 'd300_env_on("D300_A_DISPATCH")' in n)
    rep.check("静态:device-env-vars.md(.en) 记录两旋钮",
              "D300_A_BSM=1" in open(DEVENV, encoding="utf-8").read()
              and "D300_A_BSM_SELFTEST=1" in open(DEVENV, encoding="utf-8").read()
              and "D300_A_BSM=1" in open(DEVENV_EN, encoding="utf-8").read()
              and "D300_A_BSM_SELFTEST=1" in open(DEVENV_EN, encoding="utf-8").read())
    rep.check("静态:外部项目汇总文档已在 A 侧 BSM 注释中引用",
              "d300-open-source-references.md" in c)

    # 纯函数逐条核验 13 条手册样例
    bad = [(m, hex(d), got, exp) for m, d, exp in MANUAL_VEC
           for got in [DETECT[m](d)] if got != exp]
    rep.check("静态:纯函数重放 13 条 FR60 手册执行样例 0 失配", not bad, bad)
    rep.static["manual_vectors"] = len(MANUAL_VEC)

    # 非恒真对照：同一模式不同输入必须给出不同结果（排除恒定返回 32 等伪实现）
    rep.check("静态:BSD0 非恒真（0xFFFFF000→20 与 0x8002AAAA→1 不同）",
              detect_zero(0xFFFFF000) == 20 and detect_zero(0x8002AAAA) == 1
              and detect_zero(0xFFFFF000) != detect_zero(0x8002AAAA))
    rep.check("静态:BSD1 非恒真（0x20000000→2 与 0x00000000→32 不同）",
              detect_one(0x20000000) == 2 and detect_one(0x00000000) == 32
              and detect_one(0x20000000) != detect_one(0x00000000))
    rep.check("静态:BSD1 与既有 d300_prio_of 的 clz32 口径完全一致",
              all(detect_one(d) == clz32(d) for d in
                  (0x50800000, 0x80000000, 0x00000001, 0x0003FFFF, 0xFFFFFFFF)))
    rep.check("静态:BSDC 非恒真（0x0000F000→16 与无变化 0x00000000→32 不同）",
              detect_change(0x0000F000) == 16 and detect_change(0x00000000) == 32
              and detect_change(0x0000F000) != detect_change(0x00000000))


def run_case(label, env_extra, wait_s=2.5):
    tmp = tempfile.mkdtemp(prefix=f"probe_r72_{label}_")
    log_path = os.path.join(tmp, "qemu.log")
    env = os.environ.copy()
    env.update(env_extra)
    proc = subprocess.Popen(
        [QEMU, "-M", "d300-a", "-nographic", "-monitor", "none", "-serial", "none",
         "-d", "unimp", "-D", log_path, "-bios", FWA],
        env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        dl = time.time() + wait_s
        txt = ""
        while time.time() < dl:
            if os.path.exists(log_path):
                txt = open(log_path, "r", errors="replace").read()
                if "FR-BSM-TEST" in txt or "FR-BSM:" in txt:
                    time.sleep(0.2)
                    break
            time.sleep(0.1)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)
    lines = open(log_path, "r", errors="replace").read().splitlines() if os.path.exists(log_path) else []
    tests = [TEST_RE.match(l.strip()).groups() for l in lines if TEST_RE.match(l.strip())]
    return {"lines": lines, "tests": tests}


def dynamic_checks():
    r_on = run_case("on", {"D300_A_BSM": "1", "D300_A_BSM_SELFTEST": "1"})
    r_off = run_case("off", {})
    rep.dynamic["on"] = {
        "test_count": len(r_on["tests"]),
        "tests": [{"mode": m, "data": d, "bsrr": b, "expect": e, "verdict": v}
                  for m, d, b, e, v in r_on["tests"]],
        "modeled": [l.strip() for l in r_on["lines"] if "FR-BSM:" in l],
    }
    rep.dynamic["off"] = {
        "bsm_lines": [l.strip() for l in r_off["lines"] if "FR-BSM" in l],
    }

    rep.check("动态:开 BSM 自检重放全部 13 条手册样例",
              len(r_on["tests"]) == len(MANUAL_VEC),
              f"got={len(r_on['tests'])} expect={len(MANUAL_VEC)}")
    bad = [(m, d, b, e, v) for m, d, b, e, v in r_on["tests"]
           if int(b) != int(e) or v != "PASS"]
    rep.check("动态:13 条 FR-BSM-TEST 经真实 MMIO 读写 0 失配", not bad, bad)
    # 与手册样例逐条比对（期望值独立于被测模型，来自 FR60 手册）
    exp = [(m, f"{d:08x}", str(e)) for m, d, e in MANUAL_VEC]
    got = [(m, d, e) for m, d, b, e, v in r_on["tests"]]
    rep.check("动态:每条 data/expect 与 FR60 手册样例表一致", got == exp)
    rep.check("动态:BSM 建模日志存在（默认关开关生效）",
              any("FR-BSM:" in l and "已建模" in l for l in r_on["lines"]))
    # 非恒真：动态日志中同一模式不同 data 给出不同 bsrr
    bsd0 = {b for m, d, b, e, v in r_on["tests"] if m == "BSD0"}
    bsd1 = {b for m, d, b, e, v in r_on["tests"] if m == "BSD1"}
    rep.check("动态:BSD0 输出非恒定（20/5/1/32 多值）", len(bsd0) >= 3, sorted(bsd0))
    rep.check("动态:BSD1 输出非恒定（2/7/14/31/32/1/0 多值）", len(bsd1) >= 5, sorted(bsd1))
    rep.check("动态:默认关组 0 条 FR-BSM 行（零回归）",
              len(rep.dynamic["off"]["bsm_lines"]) == 0,
              rep.dynamic["off"]["bsm_lines"])


def main():
    for p in (QEMU, FWA):
        if not os.path.exists(p):
            print(f"MISSING {p}", file=sys.stderr)
            return 2
    static_checks()
    dynamic_checks()
    ART.mkdir(parents=True, exist_ok=True)
    out = {
        "round": 72,
        "reference": "docs/d300-open-source-references.md §1 first tier: Infineon FR60 MB91460/91470/480 Hardware Manual, Bit Search Module (Ch.8 / Ch.28)",
        "pass": rep.n_pass, "fail": rep.n_fail,
        "checks": [{"name": n, "ok": ok, "detail": d} for n, ok, d in rep.checks],
        "static": rep.static, "dynamic": rep.dynamic,
        "infos": rep.infos,
    }
    JSON_OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    for n, ok, d in rep.checks:
        print(f"{'PASS' if ok else 'FAIL'}  {n}" + (f"  [{d}]" if d and not ok else ""))
    print(f"RESULT: {rep.n_pass} PASS / {rep.n_fail} FAIL")
    print(f"ARTIFACT: {JSON_OUT}")
    return 1 if rep.n_fail else 0


if __name__ == "__main__":
    sys.exit(main())
