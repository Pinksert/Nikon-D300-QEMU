#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r74_dim.py — Round 74:
依据 docs/d300-open-source-references.md §1 第一梯队 Fujitsu/Infineon FR60
Hardware Manual Ch.11 §11.1 / MB91460 FR60 User Manual Ch.27 /
AN205265 §2.2–2.3，落地 FR60 Delayed Interrupt Module（DICR/DLYI）默认关
（D300_A_DIM=1）、零回归的寄存器级模型。

一手规格点：
  - DICR（FR60 Hardware Manual Ch.11 地址 0x44；MB91460 Ch.27 记为 0x38，
    D300 固件实测 0x44）：bit0 DLYI，初始 0；读 0=无请求/1=已产生请求，
    写 0=清除/1=产生请求；bit[7:1] 未定义、写无效（本模型读回 0）。
  - 固定向量 #63（vec 0x3F），无使能位；DLYI 不自清，须在 ISR 中写 0。
  - 中断级别默认取 ICR23(0x457)，REALOS 兼容位 IOS[0](0x0C03)=1 时改取
    ICR47(0x46F)；ICR 写入钳位 max(raw&0x1F,16)，31=禁用。

静态核验：C 锚点、默认关接线、meson/文档同步、纯函数边界与反事实。
动态核验（真实 d300-a QEMU）：
  1) D300_A_DIM=1 + D300_A_DIM_SELFTEST=1 经真实 MMIO 读写重放 12 条
     手册/固件样例，解析 FR-DIM-TEST 行；
  2) D300_A_DIM=1 + D300_A_DIM_IOS=1 客户机自然写 ICR47=0x1E、
     0x44=1 以 level 30 投递 vec 0x3F、0x44=0 软件清除（非恒真）；
  3) D300_A_DIM=1（默认 IOS=0）客户机 DICR 请求因 ICR23=0x1F 未投递
     （反事实：IOS[0] 级别源切换确实生效）；
  4) 默认关组 0 条 FR-DIM 行（零回归）。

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
FW = os.path.join(REPO, "data", "A3000111.bin")
DIMC = os.path.join(REPO, "qemu-fr", "hw", "fr", "d300_dim.c")
DIMH = os.path.join(REPO, "qemu-fr", "hw", "fr", "d300_dim.h")
NIKONC = os.path.join(REPO, "qemu-fr", "hw", "fr", "nikon_d300.c")
MESON = os.path.join(REPO, "qemu-fr", "hw", "fr", "meson.build")
DEVENV = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.md")
DEVENV_EN = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.en.md")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r74_dim"
JSON_OUT = ART / "r74_dim.json"

TEST_RE = re.compile(
    r"FR-DIM-TEST: (\S+) reg=0x([0-9a-fA-F]{3}) got=0x([0-9a-fA-F]{2}) "
    r"expect=0x([0-9a-fA-F]{2}) level=(\d+) enabled=(\d) (PASS|FAIL)"
)
DICR_RE = re.compile(
    r"FR-DIM: DICR\(0x([0-9a-fA-F]{3})\) <- 0x([0-9a-fA-F]{2}) "
    r"dlyi=(\d) (?:level=(\d+) icr=(\d+)\(0x([0-9a-fA-F]{3})\)"
    r"=0x([0-9a-fA-F]{2}) ios0=(\d) )?(raise|disabled|clear) prev=(\d)"
)
ICR_RE = re.compile(
    r"FR-DIM: ICR(23|47)\(0x([0-9a-fA-F]{3})\) <- 0x([0-9a-fA-F]{2}) "
    r"=> 0x([0-9a-fA-F]{2}) ios0=(\d) level=(\d+)"
)

DIM_DICR = 0x044
DIM_ICR23 = 0x457
DIM_ICR47 = 0x46F
DIM_IOS = 0xC03
LEVEL_MIN = 16
LEVEL_DISABLE = 31
DIM_VEC = 0x3F

# 期望值独立取自 FR60 Hardware Manual Ch.11 / MB91460 Ch.27 §6 /
# AN205265 §2.2–2.3 与固件实测 vec 0x3F ICR=0x1E；顺序与 d300_dim.c 一致
MANUAL_VEC = [
    ("dicr_reset_0",       DIM_DICR,  False, 0x00, 0x00),
    ("dicr_upper_write0",  DIM_DICR,  True,  0xFE, 0x00),
    ("dicr_dlyi_set",      DIM_DICR,  True,  0x01, 0x01),
    ("dicr_all_ones_mask", DIM_DICR,  True,  0xFF, 0x01),
    ("dicr_manual_clear",  DIM_DICR,  True,  0x00, 0x00),
    ("icr23_reset_1F",     DIM_ICR23, False, 0x00, 0x1F),
    ("icr23_clamp_0F",     DIM_ICR23, True,  0x0F, 0x10),
    ("icr23_fw_17",        DIM_ICR23, True,  0x17, 0x17),
    ("icr47_fw_1E",        DIM_ICR47, True,  0x1E, 0x1E),
    ("ios_reset_0",        DIM_IOS,   False, 0x00, 0x00),
    ("ios0_set_1",         DIM_IOS,   True,  0x01, 0x01),
    ("ios_upper_mask",     DIM_IOS,   True,  0xFE, 0x00),
]


class Reporter:
    def __init__(self):
        self.checks = []
        self.static = {}
        self.dynamic = {}

    def check(self, name, ok, detail=""):
        self.checks.append((name, bool(ok), str(detail)))

    @property
    def n_pass(self):
        return sum(1 for _, ok, _ in self.checks if ok)

    @property
    def n_fail(self):
        return sum(1 for _, ok, _ in self.checks if not ok)


rep = Reporter()


def dlyi_store(raw):
    """纯函数：DICR 写入仅 bit0 DLYI 有效。"""
    return raw & 0x01


def icr_store(raw):
    """纯函数：ICR 写入钳位 level = max(raw & 0x1F, 16)。"""
    level = raw & 0x1F
    return LEVEL_MIN if level < LEVEL_MIN else level


def dim_level(icr23, icr47, ios0):
    """纯函数：IOS[0] 选择级别源 0→ICR23、1→ICR47，再钳位。"""
    return icr_store(icr47 if (ios0 & 1) else icr23)


def run_case(label, env_extra, wait_s=4.0):
    tmp = tempfile.mkdtemp(prefix=f"probe_r74_{label}_")
    log_path = os.path.join(tmp, "qemu.log")
    env = os.environ.copy()
    env.update(env_extra)
    proc = subprocess.Popen(
        [QEMU, "-M", "d300-a", "-nographic", "-monitor", "none", "-serial", "none",
         "-d", "unimp", "-D", log_path, "-bios", FW],
        env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        dl = time.time() + wait_s
        while time.time() < dl:
            if os.path.exists(log_path):
                txt = open(log_path, "r", errors="replace").read()
                if "FR-DIM" in txt:
                    # 等客户机自然写 DICR 直至出现软件清除（或到 wait_s 超时）
                    if label == "ios" and "FR-DIM: DICR(0x044) <- 0x00" in txt:
                        time.sleep(0.2)
                        break
                    if label in ("defaultios", "off"):
                        time.sleep(0.3)
                        break
            time.sleep(0.1)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)
    lines = open(log_path, "r", errors="replace").read().splitlines() \
        if os.path.exists(log_path) else []
    tests = [TEST_RE.match(l.strip()).groups() for l in lines if TEST_RE.match(l.strip())]
    dicr = [DICR_RE.match(l.strip()).groups() for l in lines if DICR_RE.match(l.strip())]
    icrs = [ICR_RE.match(l.strip()).groups() for l in lines if ICR_RE.match(l.strip())]
    return {"lines": lines, "tests": tests, "dicr": dicr, "icrs": icrs}


def static_checks():
    c = open(DIMC, encoding="utf-8").read()
    h = open(DIMH, encoding="utf-8").read()
    anchors = [
        "#define DIM_LEVEL_MIN     16U",
        "#define DIM_LEVEL_DISABLE 31U",
        "static uint8_t d300_dim_dlyi_store(uint8_t raw)",
        "static uint8_t d300_dim_icr_store(uint8_t raw)",
        "static uint8_t d300_dim_level(uint8_t icr23, uint8_t icr47, uint8_t ios0)",
        "static bool d300_dim_enabled(uint8_t level)",
        "static const DimVec dim_selftest_vec[]",
        "static void d300_dim_selftest(D300Dim *s)",
        "void d300_add_dim(MachineState *machine, CPUArchState *env)",
        "FR-DIM-TEST:",
        "D300_A_DIM_IOS",
        "AN205265",
    ]
    miss = [s for s in anchors if s not in c]
    rep.check("静态:d300_dim.c 纯函数/自检/手册锚点齐全", not miss, miss)
    rep.check("静态:d300_dim.h 四寄存器与 vec 0x3F 正确",
              "#define D300_DIM_DICR  0x00000044" in h
              and "#define D300_DIM_ICR23 0x00000457" in h
              and "#define D300_DIM_ICR47 0x0000046F" in h
              and "#define D300_DIM_IOS   0x00000C03" in h
              and "#define D300_DIM_VEC   0x3FU" in h)
    rep.static["anchors_checked"] = len(anchors)

    n = read_source(NIKONC, encoding="utf-8")
    rep.check("静态:nikon_d300.c 默认关 D300_A_DIM 接线",
              'd300_env_on("D300_A_DIM")' in n and "d300_add_dim(machine, &cpu->env)" in n)
    rep.check("静态:D300_A_DIM 与 D300_A_DISPATCH 互斥",
              '&& !d300_env_on("D300_A_DIM"))' in n)
    m = open(MESON, encoding="utf-8").read()
    rep.check("静态:meson.build 纳入 d300_dim.c", "'d300_dim.c'" in m)
    de = open(DEVENV, encoding="utf-8").read()
    dee = open(DEVENV_EN, encoding="utf-8").read()
    for key in ("D300_A_DIM=1", "D300_A_DIM_SELFTEST=1", "D300_A_DIM_IOS=1"):
        rep.check(f"静态:device-env-vars.md(.en) 同步 {key}", key in de and key in dee)

    # 纯函数重放 12 条手册/固件样例
    bad = []
    for tag, reg, is_w, wval, expect in MANUAL_VEC:
        if reg == DIM_DICR:
            got = dlyi_store(wval) if is_w else 0x00
        elif reg == DIM_ICR23:
            got = icr_store(wval) if is_w else 0x1F
        elif reg == DIM_ICR47:
            got = icr_store(wval) if is_w else 0x1F
        else:
            got = (wval & 0x01) if is_w else 0x00
        if got != expect:
            bad.append((tag, hex(got), hex(expect)))
    rep.check("静态:纯函数重放 12 条 FR60 手册/固件样例 0 失配", not bad, bad)
    rep.static["manual_vectors"] = len(MANUAL_VEC)

    # 非恒真 / 反事实
    rep.check("静态:DICR 掩码非恒真（0x01→1、0xFE→0、0xFF→1）",
              dlyi_store(0x01) == 1 and dlyi_store(0xFE) == 0
              and dlyi_store(0xFF) == 1)
    rep.check("静态:ICR 钳位与反事实（0x0F→0x10≠0x0F、0x17→0x17）",
              icr_store(0x0F) == 0x10 and icr_store(0x17) == 0x17
              and (0x0F & 0x1F) != icr_store(0x0F))
    rep.check("静态:IOS[0] 级别源切换反事实（ICR23=0x1F, ICR47=0x1E）",
              dim_level(0x1F, 0x1E, 0) == LEVEL_DISABLE
              and dim_level(0x1F, 0x1E, 1) == 30
              and dim_level(0x1F, 0x1E, 0) != dim_level(0x1F, 0x1E, 1))


def dynamic_checks():
    r_test = run_case("selftest", {"D300_A_DIM": "1", "D300_A_DIM_SELFTEST": "1"})
    r_ios = run_case("ios", {"D300_A_DIM": "1", "D300_A_DIM_IOS": "1"})
    r_def = run_case("defaultios", {"D300_A_DIM": "1"})
    r_off = run_case("off", {})

    rep.dynamic["selftest"] = {
        "test_count": len(r_test["tests"]),
        "tests": [{"tag": t, "reg": r, "got": g, "expect": e,
                   "level": int(lv), "enabled": int(en), "verdict": vd}
                  for t, r, g, e, lv, en, vd in r_test["tests"]],
        "modeled": [l.strip() for l in r_test["lines"]
                    if "FR-DIM:" in l and "已建模" in l],
    }
    for name, r in (("ios", r_ios), ("defaultios", r_def)):
        rep.dynamic[name] = {
            "icrs": [{"icr": k, "addr": a, "raw": raw, "stored": st,
                      "ios0": io, "level": int(lv)}
                     for k, a, raw, st, io, lv in r["icrs"]],
            "dicr": [{"addr": a, "raw": raw, "dlyi": int(d), "level": lv,
                      "icr": ic, "icraddr": ia, "icrval": iv, "ios0": io,
                      "action": act, "prev": int(p)}
                     for a, raw, d, lv, ic, ia, iv, io, act, p in r["dicr"]],
        }
    rep.dynamic["off"] = {
        "dim_lines": [l.strip() for l in r_off["lines"] if "FR-DIM" in l],
    }

    # 1) 自检 12 条
    rep.check("动态:开 DIM 自检重放全部 12 条手册/固件样例",
              len(r_test["tests"]) == len(MANUAL_VEC),
              f"got={len(r_test['tests'])} expect={len(MANUAL_VEC)}")
    bad = [(t, r, g, e, vd) for t, r, g, e, lv, en, vd in r_test["tests"]
           if int(g, 16) != int(e, 16) or vd != "PASS"]
    rep.check("动态:12 条 FR-DIM-TEST 经真实 MMIO 读写 0 失配", not bad, bad)
    exp = [(tag, f"{reg:03x}", f"{expect:02x}") for tag, reg, _, _, expect in MANUAL_VEC]
    got = [(t, r, e) for t, r, g, e, lv, en, vd in r_test["tests"]]
    rep.check("动态:每条 tag/reg/expect 与手册样例表一致", got == exp)
    rep.check("动态:DIM 建模日志存在（默认关开关生效）",
              any("FR-DIM:" in l and "已建模" in l for l in r_test["lines"]))
    tags = {t for t, r, g, e, lv, en, vd in r_test["tests"] if vd == "PASS"}
    rep.check("动态:钳位/掩码/清除样例均 PASS（非恒真）",
              {"dicr_upper_write0", "dicr_dlyi_set", "icr23_clamp_0F",
               "ios0_set_1", "dicr_manual_clear"} <= tags, sorted(tags))

    # 2) IOS=1 客户机自然链路
    icrs_ios = rep.dynamic["ios"]["icrs"]
    dicr_ios = rep.dynamic["ios"]["dicr"]
    rep.check("动态:IOS=1 客户机自然写 ICR23=0x1F 与 ICR47=0x1E",
              any(x["icr"] == "23" and x["stored"] == "1f" for x in icrs_ios)
              and any(x["icr"] == "47" and x["stored"] == "1e" for x in icrs_ios),
              icrs_ios)
    raises = [d for d in dicr_ios if d["action"] == "raise" and d["dlyi"] == 1]
    clears = [d for d in dicr_ios if d["action"] == "clear" and d["dlyi"] == 0]
    rep.check("动态:IOS=1 客户机自然 0x44=1 按 ICR47=0x1E 投递 level=30",
              len(raises) >= 1
              and all(d["level"] == "30" and d["icr"] == "47"
                      and d["icraddr"] == "46f" and d["icrval"] == "1e"
                      and d["ios0"] == "1" for d in raises),
              raises[:3])
    rep.check("动态:IOS=1 客户机 0x44=0 软件清除 DLYI（非恒真 raise/clear）",
              len(clears) >= 1 and len(raises) >= 1,
              f"raises={len(raises)} clears={len(clears)}")
    # 按真实日志时序重放 ICR23/ICR47 状态，逐条核对 level 一致性
    st23, st47, ios0 = 0x1F, 0x1F, 1
    bad_icr = []
    for x in icrs_ios:
        if x["icr"] == "23":
            st23 = int(x["stored"], 16)
        else:
            st47 = int(x["stored"], 16)
        if (int(x["addr"], 16) != (DIM_ICR23 if x["icr"] == "23" else DIM_ICR47)
                or int(x["stored"], 16) != icr_store(int(x["raw"], 16))
                or int(x["ios0"]) != ios0
                or int(x["level"]) != dim_level(st23, st47, ios0)):
            bad_icr.append(x)
    rep.check("动态:客户机 DICR 与 ICR 写多值一致（地址/钳位/时序 level 核验）",
              all(int(d["addr"], 16) == DIM_DICR and d["dlyi"] == (int(d["raw"], 16) & 1)
                  for d in dicr_ios) and not bad_icr, bad_icr[:3])

    # 3) IOS=0 反事实
    dicr_def = rep.dynamic["defaultios"]["dicr"]
    disables = [d for d in dicr_def
                if d["action"] in ("raise", "disabled") and d["level"] == "31"]
    rep.check("动态:IOS=0 反事实——ICR23=0x1F 时 0x44=1 不投递（disabled）",
              len(disables) >= 1
              and not any(d["action"] == "raise" for d in dicr_def),
              disables[:3])

    # 4) 默认关零回归
    rep.check("动态:默认关组 0 条 FR-DIM 行（零回归）",
              len(rep.dynamic["off"]["dim_lines"]) == 0,
              rep.dynamic["off"]["dim_lines"][:5])


def main():
    for p in (QEMU, FW):
        if not os.path.exists(p):
            print(f"MISSING {p}", file=sys.stderr)
            return 2
    static_checks()
    dynamic_checks()
    ART.mkdir(parents=True, exist_ok=True)
    out = {
        "round": 74,
        "reference": "docs/d300-open-source-references.md §1 first tier: Fujitsu/Infineon FR60 Hardware Manual Ch.11 §11.1 / MB91460 FR60 User Manual Ch.27 / AN205265 §2.2-2.3 (Delayed Interrupt Module DICR/DLYI)",
        "pass": rep.n_pass, "fail": rep.n_fail,
        "checks": [{"name": n, "ok": ok, "detail": d} for n, ok, d in rep.checks],
        "static": rep.static, "dynamic": rep.dynamic,
    }
    JSON_OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n",
                        encoding="utf-8")
    for n, ok, d in rep.checks:
        print(f"{'PASS' if ok else 'FAIL'}  {n}" + (f"  [{d}]" if d and not ok else ""))
    print(f"SUMMARY: {rep.n_pass} PASS / {rep.n_fail} FAIL")
    return 0 if rep.n_fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
