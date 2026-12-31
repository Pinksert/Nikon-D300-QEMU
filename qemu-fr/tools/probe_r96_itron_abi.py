#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r96_itron_abi.py — Round 96:
依据 docs/d300-open-source-references.md §1 第一梯队其他开源项目
simeonpilgrim/nikon-firmware-tools（Java/Emulator），落地 µITRON 3.0 /
RealOS syscall ABI 与 ErrorCode 语义核对模型（D300_ITRON_ABI=1，默认关、
逐字节零改动、不接管内核、不伪造 IRQ）。

一手来源：
  - com/nikonhacker/itron/fr/FrSysCallEnvironment.java:
      BASE_ADDRESS_SYSCALL=0xFFFFFF00 / pk_robj=BASE+0x20 /
      0x1F40 INT #0x40 / 0xE0FF HALT / R12=signExtend(8, syscallNumber) /
      R4,R5 参数 / ErrorCode.fromFrValue(R12)
  - com/nikonhacker/itron/fr/ITron3.java: 6 个 8 位服务号
  - com/nikonhacker/itron/ErrorCode.java: 23 条 FR 错误码与 Tx 码
  - realos-systemcalls.properties（本地 data/realos-systemcalls.properties
    与 results/analysis/artifacts/r69_third_party_oracle/syscalls.json 58 条）

静态核验：C/H 锚点、meson、fr_eit_ex 接线、nikon_d300.c 自检、中英 env 文档、
58 条服务号表与三方 properties 集合一致、23 条 ErrorCode 独立重放、
signExtend / NONE 首匹配 / R12 服务号与错误码数值重叠反事实。
动态核验（真实 QEMU）：
  1) d300-a 自检 FR-ITRON-ABI-TEST PASS (fails=0)；
  2) d300-b 自然启动 vec 0x40 全部 FR-ITRON-ABI 行按独立 Python 表逐行重放
     0 失配（svc / svc8 / err_as_fr / overlap），且含 overlap=1 实证与
     >=5 种服务名；
  3) 默认关 + _LOG + _SELFTEST：0 条 FR-ITRON-ABI 行（零改动反事实）。

退出码：0 全部 PASS；1 有 FAIL；2 缺 QEMU/固件。
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from fr_src_view import read_source  # Round 265 split-module source view

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
QEMU = os.environ.get("QEMU", shutil.which("qemu-system-fr")
                      or str(Path.home() / "qemu" / "build-fr" / "qemu-system-fr"))
FWA = os.path.join(REPO, "data", "A3000111.bin")
FWB = os.path.join(REPO, "data", "B3000111.bin")
ABI_C = os.path.join(REPO, "qemu-fr", "target", "fr", "d300_itron_abi.c")
ABI_H = os.path.join(REPO, "qemu-fr", "target", "fr", "d300_itron_abi.h")
FR_OPS = os.path.join(REPO, "qemu-fr", "target", "fr", "fr_ops.h")
MESON = os.path.join(REPO, "qemu-fr", "target", "fr", "meson.build")
NIKONC = os.path.join(REPO, "qemu-fr", "hw", "fr", "nikon_d300.c")
DEVENV = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.md")
DEVENV_EN = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.en.md")
ORACLE = os.path.join(REPO, "results", "analysis", "artifacts",
                      "r69_third_party_oracle", "syscalls.json")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r96_itron_abi"
JSON_OUT = ART / "r96_itron_abi.json"

TEST_RE = re.compile(r"FR-ITRON-ABI-TEST (PASS|FAIL) \(fails=(\d+)\)")
ABI_RE = re.compile(
    r"FR-ITRON-ABI vec=0x([0-9a-fA-F]{2}) pc=0x([0-9a-fA-F]{8}) "
    r"r12=0x([0-9a-fA-F]{8}) svc=([a-z_?]+) svc8=0x([0-9a-fA-F]{2}) "
    r"err_as_fr=(-?\d+) overlap=([01]) "
    r"r4=0x[0-9a-fA-F]{8} r5=0x[0-9a-fA-F]{8} "
    r"r6=0x[0-9a-fA-F]{8} r7=0x[0-9a-fA-F]{8}"
)

NONE = 0x11111111
ERR_UNKNOWN = -999
# ErrorCode.java 独立 Python 重放（声明顺序，fromFrValue 线性首匹配）
ERR_TABLE = [
    ("E_OK",       0x00000000,     0),
    ("E_SYS",      NONE,          -5),
    ("E_NOSPT",    0xFFFFFFEF,    -9),
    ("E_RSFN",     0xFFFFFFEC,   -10),
    ("E_RSATR",    0xFFFFFFE8,   -11),
    ("E_PAR",      0xFFFFFFDF,   -17),
    ("E_ID",       0xFFFFFFDD,   -18),
    ("E_CTX",      0xFFFFFFBB,   -25),
    ("E_MACV",     NONE,         -26),
    ("E_OACV",     NONE,         -27),
    ("E_ILUSE",    NONE,         -28),
    ("E_NOMEM",    0xFFFFFFF6,   -33),
    ("E_NOID",     NONE,         -34),
    ("E_OBJ",      0xFFFFFFC1,   -41),
    ("E_NOEXS",    0xFFFFFFCC,   -42),
    ("E_QOVR",     0xFFFFFFB7,   -43),
    ("E_RLWAI",    0xFFFFFFAA,   -49),
    ("E_TMOUT",    0xFFFFFFAB,   -50),
    ("E_DLT",      NONE,         -51),
    ("E_CLS",      NONE,         -52),
    ("E_WBLK",     NONE,         -57),
    ("E_BOVR",     NONE,         -58),
    ("E_EMULATOR", 0xFFFFFFFF,    -1),
]
ITRON3_SVCS = {0xFFFFFFEC, 0xFFFFFFCC, 0xFFFFFFD4,
               0xFFFFFFC4, 0xFFFFFFD0, 0xFFFFFFD1}


def svc_signextend8(n):
    n &= 0xFF
    return (n - 0x100) & 0xFFFFFFFF if n & 0x80 else n


def err_from_fr(fr):
    for _, fv, tx in ERR_TABLE:
        if fv == fr:
            return tx
    return ERR_UNKNOWN


def err_to_fr(tx):
    for _, fv, cv in ERR_TABLE:
        if cv == tx:
            return fv
    return 0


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
        self.records.append({"name": name, "info": str(detail)[:600]})


def run_case(machine, bios, env_extra, wait_s=6.0):
    fd, log = tempfile.mkstemp(prefix="r96_abi_", suffix=".log")
    os.close(fd)
    env = os.environ.copy()
    for k in list(env):
        if k.startswith("D300_"):
            del env[k]
    env.update(env_extra)
    cmd = [QEMU, "-M", machine, "-nographic", "-monitor", "none", "-serial", "none",
           "-d", "unimp", "-D", log, "-bios", bios]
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


NATURAL_B = {
    "D300_CF": "1", "D300_SER50_IRQ": "1", "D300_DISPATCH": "1",
    "D300_TIMER_TICK": "1", "D300_TIMER_MS": "2", "D300_TIMER_MAX": "200",
}


def static_checks(rep):
    c = open(ABI_C, encoding="utf-8").read()
    h = open(ABI_H, encoding="utf-8").read()
    fo = open(FR_OPS, encoding="utf-8").read()
    m = open(MESON, encoding="utf-8").read()
    n = read_source(NIKONC, encoding="utf-8")
    de = open(DEVENV, encoding="utf-8").read()
    de_en = open(DEVENV_EN, encoding="utf-8").read()
    svcs = json.load(open(ORACLE, encoding="utf-8"))["syscalls"]
    svc_map = {int(k, 16): v["name"] for k, v in svcs.items()}

    anchors_c = [
        "#include \"d300_itron_abi.h\"",
        "static const D300ItronErr d300_itron_err_table[]",
        "static const D300ItronSvc d300_itron_svc_table[]",
        "uint32_t d300_itron_abi_svc(uint8_t n)",
        "int d300_itron_abi_err_from_fr(uint32_t fr)",
        "bool d300_itron_abi_svc_err_overlap(uint32_t r12)",
        "void d300_itron_abi_on_eit(CPUArchState *env, unsigned vec)",
        "FR-ITRON-ABI vec=0x%02x",
        "FR-ITRON-ABI-TEST %s (fails=%d)",
    ]
    miss = [a for a in anchors_c if a not in c]
    rep.check("静态:d300_itron_abi.c 9 处锚点齐全", not miss, miss)
    rep.check("静态:d300_itron_abi.h 常量/原型齐全",
              all(x in h for x in ["D300_ITRON_ABI_BASE", "D300_ITRON_ABI_PK_ROBJ",
                                    "D300_ITRON_ABI_INT40_OP", "D300_ITRON_ABI_REF_TSK",
                                    "D300_ITRON_ABI_ERR_UNKNOWN"]))
    rep.check("静态:fr_eit_ex 接线 + meson + nikon_d300 自检",
              "d300_itron_abi_on_eit(env, vec)" in fo
              and "'d300_itron_abi.c'" in m
              and '#include "d300_itron_abi.h"' in n
              and "d300_itron_abi_selftest();" in n)
    rep.check("静态:中英 env 文档同步 Round 96",
              "Round 96" in de and "Round 96" in de_en
              and "D300_ITRON_ABI" in de and "D300_ITRON_ABI" in de_en)

    # 58 条服务号表与三方 properties 逐条一致
    pairs = re.findall(r"\{(0x[0-9A-Fa-f]+)u, \"(sys_[a-z0-9_]+)\"\}", c)
    got = {int(v, 16): name for v, name in pairs}
    rep.check("静态:58 条服务号表与 nikon-firmware-tools properties 逐条一致",
              got == svc_map, {"c": len(got), "oracle": len(svc_map),
                               "only_c": sorted(set(got) - set(svc_map))[:4],
                               "only_o": sorted(set(svc_map) - set(got))[:4]})
    rep.check("静态:ITron3.java 6 服务号 ∈ 58 条表",
              ITRON3_SVCS.issubset(set(got)))
    rep.check("静态:signExtend(8,n) 与 ErrorCode 23 条独立重放",
              svc_signextend8(0xEC) == 0xFFFFFFEC
              and svc_signextend8(0x40) == 0x40
              and len(ERR_TABLE) == 23
              and err_from_fr(NONE) == -5
              and err_from_fr(0xFFFFFFDF) == -17
              and err_from_fr(0xFFFFFFCC) == -42
              and err_from_fr(0x12345678) == ERR_UNKNOWN
              and err_to_fr(-10) == 0xFFFFFFEC)
    rep.check("静态:R12 服务号/错误码数值重叠反事实（非恒真）",
              [r in ITRON3_SVCS and err_from_fr(r) != ERR_UNKNOWN
               for r in (0xFFFFFFEC, 0xFFFFFFCC, 0xFFFFFFD0, 0xFFFFFFD2)]
              == [True, True, False, False])
    rep.info("SPEC", "FrSysCallEnvironment / ITron3 / ErrorCode / 58 syscalls")


def dynamic_checks(rep):
    # 1) d300-a 自检
    log_st = run_case("d300-a", FWA, {
        "D300_ITRON_ABI": "1", "D300_ITRON_ABI_SELFTEST": "1",
        "D300_ITRON_ABI_LOG": "1"}, wait_s=3.0)
    tests = TEST_RE.findall(log_st)
    rep.check("动态:自检 FR-ITRON-ABI-TEST PASS fails=0",
              len(tests) == 1 and tests[0] == ("PASS", "0"), tests)

    # 2) d300-b 自然启动 + ABI 诊断，逐行独立重放
    svcs = json.load(open(ORACLE, encoding="utf-8"))["syscalls"]
    svc_map = {int(k, 16): v["name"] for k, v in svcs.items()}
    log_on = run_case("d300-b", FWB, dict(NATURAL_B, **{
        "D300_ITRON_ABI": "1", "D300_ITRON_ABI_LOG": "1",
        "D300_ITRON_ABI_SELFTEST": "1"}), wait_s=7.0)
    abi_tests = TEST_RE.findall(log_on)
    rep.check("动态:d300-b 亦触发 FR-ITRON-ABI-TEST PASS",
              len(abi_tests) == 1 and abi_tests[0] == ("PASS", "0"), abi_tests)

    rows = []
    bad = []
    for line in log_on.splitlines():
        m = ABI_RE.search(line)
        if not m:
            continue
        vec, pc, r12, svc, svc8, err, ov = m.groups()
        r12 = int(r12, 16)
        exp = {
            "vec": "40",
            "svc": svc_map.get(r12, "?"),
            "svc8": "%02x" % (r12 & 0xFF),
            "err_as_fr": str(err_from_fr(r12)),
            "overlap": str(int(r12 in ITRON3_SVCS
                               and err_from_fr(r12) != ERR_UNKNOWN)),
        }
        got = {"vec": vec, "svc": svc, "svc8": svc8,
               "err_as_fr": err, "overlap": ov}
        for k, v in exp.items():
            if got[k] != v:
                bad.append((k, got[k], v, hex(r12)))
        rows.append({"pc": pc, "r12": "0x%08x" % r12, **got})
    rep.check("动态:d300-b 自然启动产生 >=100 条 FR-ITRON-ABI 行",
              len(rows) >= 100, len(rows))
    rep.check("动态:全部 FR-ITRON-ABI 行按独立 Python 表重放 0 失配",
              not bad, bad[:5])
    names = {r["svc"] for r in rows}
    overlaps = [r for r in rows if r["overlap"] == "1"]
    rep.check("动态:覆盖 >=5 种已命名 RealOS syscall 服务",
              len(names - {"?"}) >= 5, sorted(names)[:20])
    rep.check("动态:存在 R12 服务号/错误码重叠实证（overlap=1，非恒真）",
              len(overlaps) >= 1,
              {"count": len(overlaps), "sample": overlaps[0] if overlaps else None})
    rep.info("DYNAMIC", "lines=%d names=%s overlap=%d" %
             (len(rows), sorted(names), len(overlaps)))

    # 3) 默认关零回归反事实
    log_off = run_case("d300-b", FWB, dict(NATURAL_B, **{
        "D300_ITRON_ABI_LOG": "1", "D300_ITRON_ABI_SELFTEST": "1"}), wait_s=5.0)
    off_rows = ABI_RE.findall(log_off)
    off_tests = TEST_RE.findall(log_off)
    rep.check("动态:默认关 0 条 FR-ITRON-ABI / 0 自检（零改动反事实）",
              len(off_rows) == 0 and len(off_tests) == 0,
              {"lines": len(off_rows), "tests": off_tests})


def main():
    if not os.path.isfile(QEMU) or not os.path.isfile(FWA) or not os.path.isfile(FWB):
        print("MISSING QEMU or firmware", file=sys.stderr)
        return 2
    rep = Reporter()
    print("== 静态核验 ==")
    static_checks(rep)
    print("== 动态核验（真实 d300-a / d300-b QEMU）==")
    dynamic_checks(rep)
    print(f"RESULT: {rep.passed} PASS / {rep.failed} FAIL")
    ART.mkdir(parents=True, exist_ok=True)
    JSON_OUT.write_text(json.dumps({
        "round": 96,
        "source": "simeonpilgrim/nikon-firmware-tools Java/Emulator FrSysCallEnvironment.java / ITron3.java / ErrorCode.java / realos-systemcalls.properties",
        "passed": rep.passed, "failed": rep.failed,
        "checks": rep.records,
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0 if rep.failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
