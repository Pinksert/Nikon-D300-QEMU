#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r172_dim_icr_link.py — Round 172:
依据 docs/d300-open-source-references.md §1 第一梯队 AN205265 §2.2–2.3 /
MB91460 FR60 User Manual Ch.27（Delayed Interrupt Module）与 Round 74/75/171
已有的 DIM/ICR 模型，落地默认关的 DIM IOS[0]↔ICR vec 0x3F 级别源交叉联动。

一手规格点：
  - 延迟中断固定 vec 0x3F；IOS[0]=0 取 ICR23(0x457)，IOS[0]=1 取 ICR47(0x46F)；
    级别钳位 max(raw&0x1F,16)，31=禁用（AN205265 §2.2–2.3）。
  - 既有 Round 75 ICR 钩子对 vec 0x3F 固定走通用 ICR47 映射，当 IOS[0]=0 且
    ICR23 enabled/disabled 与 ICR47 不一致时会产生错配；Round 172 在显式
    D300_A_DIM_ICR_LINK=1（并要求 D300_ICR=1 + D300_ICU_ICR_LEVELS=1）时
    把 DIM 的 IOS[0] 选择回调接入 ICR 的 vec 0x3F 回调，其它向量保持
    ICRnn=vec 16+nn 不变；默认开关关闭时逐字节保持旧行为。

静态核验：C 锚点、默认关接线、中英文 env 文档同步、独立 Python 纯函数重放。
动态核验（真实 d300-a QEMU）：
  1) LINK + LINK_SELFTEST 经真实 d300_dim_dicr_write→fr_request_irq→ICR hook
     重放 4 条用例（ICR23=23 / ICR47=30 / ICR23 禁用 / 0x0F 钳位 16）；
  2) 自然固件 IOS=1 + LINK：FR-ICU vec 0x3F sw=30 icr=30，DICR 正常 raise/clear；
  3) 反事实 IOS=0 + LINK：ICR23=0x1F，DICR 请求 disabled，0 条 vec 0x3F ICU；
  4) 反事实关闭 LINK（IOS=1）：仍按旧 ICR47 路径 level 30，无 LINK/LINK-TEST；
  5) 缺 D300_ICR/D300_ICU_ICR_LEVELS 前置：打印 unavailable 且不运行 live test；
  6) 默认全关组 0 条 FR-DIM/FR-ICU/LINK 行（零回归）。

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
ICRC = os.path.join(REPO, "qemu-fr", "hw", "fr", "d300_icr.c")
ICRH = os.path.join(REPO, "qemu-fr", "hw", "fr", "d300_icr.h")
NIKONC = os.path.join(REPO, "qemu-fr", "hw", "fr", "nikon_d300.c")
DEVENV = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.md")
DEVENV_EN = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.en.md")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r172_dim_icr_link"
JSON_OUT = ART / "r172_dim_icr_link.json"

DIM_DICR = 0x044
DIM_ICR23 = 0x457
DIM_ICR47 = 0x46F
DIM_IOS = 0xC03
DIM_VEC = 0x3F
LEVEL_MIN = 16
LEVEL_DISABLE = 31

LINK_TEST_RE = re.compile(
    r"FR-DIM-ICR-LINK-TEST: (\S+) ios0=(\d) icr23=0x([0-9a-fA-F]{2}) "
    r"icr47=0x([0-9a-fA-F]{2}) expect_lvl=(\d+) expect_pend=(\d) "
    r"got_lvl=(\d+) got_pend=(\d) (PASS|FAIL)"
)
ICU_RE = re.compile(
    r"FR-ICU: vec=0x([0-9a-fA-F]{2}) sw=(\d+) icr=(\d+) (enabled|disabled)"
)
DICR_RE = re.compile(
    r"FR-DIM: DICR\(0x([0-9a-fA-F]{3})\) <- 0x([0-9a-fA-F]{2}) "
    r"dlyi=(\d) (?:level=(\d+) icr=(\d+)\(0x([0-9a-fA-F]{3})\)"
    r"=0x([0-9a-fA-F]{2}) ios0=(\d) )?(raise|disabled|clear) prev=(\d)"
)

# 期望值独立取自 AN205265 §2.2–2.3 / MB91460 Ch.27 与 Round 74 既有样例
CASES = [
    ("ios0_icr23_level23", 0, 0x17, 0x1E, 23, True),
    ("ios1_icr47_level30", 1, 0x17, 0x1E, 30, True),
    ("ios0_icr23_disabled", 0, 0x1F, 0x1E, 31, False),
    ("ios0_icr23_clamp16", 0, 0x0F, 0x1E, 16, True),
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


def icr_clamp(raw):
    """纯函数：ICR 写入钳位 max(raw & 0x1F, 16)。"""
    level = raw & 0x1F
    return LEVEL_MIN if level < LEVEL_MIN else level


def dim_level(icr23, icr47, ios0):
    """纯函数：DIM IOS[0] 级别源 0→ICR23、1→ICR47，再钳位。"""
    src = icr47 if (ios0 & 1) else icr23
    return icr_clamp(src)


def dim_vec_level(vec, icr23, icr47, ios0, fallback):
    """纯函数：Round 172 vec 0x3F 走 DIM IOS[0] 选择，其它 vec 透传 fallback。"""
    if vec == DIM_VEC:
        return dim_level(icr23, icr47, ios0)
    level = fallback & 0x1F
    return LEVEL_MIN if level < LEVEL_MIN else level


def old_generic_vec3f_level(icr47):
    """反事实：Round 75 旧钩子对 vec 0x3F 固定读取 ICR47。"""
    return icr_clamp(icr47)


def run_case(label, env_extra, wait_s=4.0, stop_substr=None):
    tmp = tempfile.mkdtemp(prefix=f"probe_r172_{label}_")
    log_path = os.path.join(tmp, "qemu.log")
    env = os.environ.copy()
    env.update(env_extra)
    proc = subprocess.Popen(
        [QEMU, "-M", "d300-a", "-nographic", "-monitor", "none", "-serial", "none",
         "-d", "unimp", "-D", log_path, "-bios", FW],
        env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        deadline = time.time() + wait_s
        while time.time() < deadline:
            if os.path.exists(log_path):
                txt = open(log_path, "r", errors="replace").read()
                if stop_substr and stop_substr in txt:
                    time.sleep(0.15)
                    break
            time.sleep(0.05)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)
    lines = open(log_path, "r", errors="replace").read().splitlines() \
        if os.path.exists(log_path) else []
    tests = [LINK_TEST_RE.match(l.strip()).groups()
             for l in lines if LINK_TEST_RE.match(l.strip())]
    icu = [ICU_RE.match(l.strip()).groups()
           for l in lines if ICU_RE.match(l.strip())]
    dicr = [DICR_RE.match(l.strip()).groups()
            for l in lines if DICR_RE.match(l.strip())]
    return {"lines": lines, "tests": tests, "icu": icu, "dicr": dicr}


def static_checks():
    c = open(DIMC, encoding="utf-8").read()
    h = open(DIMH, encoding="utf-8").read()
    ic = open(ICRC, encoding="utf-8").read()
    ih = open(ICRH, encoding="utf-8").read()
    anchors_c = [
        "static uint8_t d300_dim_vec_level(unsigned vec, uint8_t icr23, uint8_t icr47,",
        "static unsigned d300_dim_icr_link_cb(void *opaque)",
        "static void d300_dim_icr_link_selftest(D300Dim *s)",
        "FR-DIM-ICR-LINK-TEST:",
        "FR-DIM-ICR-LINK: enabled IOS[0] selector for ",
        "FR-DIM-ICR-LINK: unavailable",
        'getenv("D300_A_DIM_ICR_LINK")',
        'getenv("D300_A_DIM_ICR_LINK_SELFTEST")',
        "d300_icr_set_dim_link(d300_dim_icr_link_cb, s)",
        "AN205265",
    ]
    miss = [s for s in anchors_c if s not in c]
    rep.check("静态:d300_dim.c 纯函数/回调/live 自检/默认关锚点齐全",
              not miss, miss)
    rep.check("静态:d300_icr.c 提供 vec 0x3F 回调接入且仅 LINK 时生效",
              "d300_icr_set_dim_link" in ic
              and "d300_icr_dim_level_cb" in ic
              and "vec == 0x3FU && d300_icr_dim_level_cb != NULL" in ic
              and "d300_icr_dim_level_cb = fn" in ic)
    rep.check("静态:d300_icr.h 暴露默认关交叉联动 API",
              "D300IcrDimLevelFn" in ih
              and "bool d300_icr_set_dim_link(D300IcrDimLevelFn fn, void *opaque);" in ih)
    rep.check("静态:d300_dim.h 保留 DIM 四寄存器与 vec 0x3F",
              "D300_DIM_ICR23 0x00000457" in h
              and "D300_DIM_ICR47 0x0000046F" in h
              and "D300_DIM_IOS   0x00000C03" in h
              and "D300_DIM_VEC   0x3FU" in h)
    n = read_source(NIKONC, encoding="utf-8")
    rep.check("静态:nikon_d300.c 中 ICR 先于 DIM 建立（回调注册前提）",
              n.find("d300_icr_set_cpu(&cpu->env)") >= 0
              and n.find("d300_add_icr(machine)") < n.find("d300_add_dim(machine, &cpu->env)"))
    de = open(DEVENV, encoding="utf-8").read()
    dee = open(DEVENV_EN, encoding="utf-8").read()
    for key in ("D300_A_DIM_ICR_LINK=1", "D300_A_DIM_ICR_LINK_SELFTEST=1"):
        rep.check(f"静态:device-env-vars.md(.en) 同步 {key}",
                  key in de and key in dee)
    rep.static["anchors_checked"] = len(anchors_c)

    # 纯函数重放 4 条交叉源样例 + 非 vec0x3F 透传
    bad = []
    for tag, ios0, i23, i47, expect, _pend in CASES:
        got = dim_vec_level(DIM_VEC, i23, i47, ios0, LEVEL_DISABLE)
        if got != expect:
            bad.append((tag, hex(got), hex(expect)))
    rep.check("静态:独立纯函数重放 4 条 DIM IOS[0] 交叉源样例 0 失配", not bad, bad)
    rep.check("静态:非 vec0x3F 透传 fallback（ICRnn 通用映射不变）",
              dim_vec_level(0x27, 0x17, 0x1E, 0, 0x17) == 0x17
              and dim_vec_level(0x25, 0x17, 0x1E, 1, 0x18) == 0x18
              and dim_vec_level(0x18, 0x1F, 0x1E, 0, 0x12) == 0x12)
    rep.check("静态:纯函数及旧钩子反事实证明非恒真（30≠23、30≠31、0x0F→0x10≠0x0F）",
              dim_level(0x17, 0x1E, 0) == 23
              and old_generic_vec3f_level(0x1E) == 30
              and dim_level(0x17, 0x1E, 0) != old_generic_vec3f_level(0x1E)
              and dim_level(0x1F, 0x1E, 0) == 31
              and old_generic_vec3f_level(0x1E) != dim_level(0x1F, 0x1E, 0)
              and dim_level(0x0F, 0x1E, 0) == 16
              and (0x0F & 0x1F) != dim_level(0x0F, 0x1E, 0))
    rep.static["cases"] = len(CASES)


def dynamic_checks():
    r_self = run_case(
        "selftest",
        {"D300_ICR": "1", "D300_ICU_ICR_LEVELS": "1", "D300_A_DIM": "1",
         "D300_A_DIM_ICR_LINK": "1", "D300_A_DIM_ICR_LINK_SELFTEST": "1",
         "D300_ICU_LOG": "1"},
        wait_s=4.0, stop_substr="ios0_icr23_clamp16")
    r_ios1 = run_case(
        "natural_ios1",
        {"D300_ICR": "1", "D300_ICU_ICR_LEVELS": "1", "D300_A_DIM": "1",
         "D300_A_DIM_IOS": "1", "D300_A_DIM_ICR_LINK": "1", "D300_ICU_LOG": "1"},
        wait_s=4.0, stop_substr="FR-DIM: DICR(0x044) <- 0x00")
    r_ios0 = run_case(
        "natural_ios0",
        {"D300_ICR": "1", "D300_ICU_ICR_LEVELS": "1", "D300_A_DIM": "1",
         "D300_A_DIM_ICR_LINK": "1", "D300_ICU_LOG": "1"},
        wait_s=4.0, stop_substr="FR-DIM: DICR(0x044) <- 0x00")
    r_offlink = run_case(
        "link_off_ios1",
        {"D300_ICR": "1", "D300_ICU_ICR_LEVELS": "1", "D300_A_DIM": "1",
         "D300_A_DIM_IOS": "1", "D300_ICU_LOG": "1"},
        wait_s=4.0, stop_substr="FR-DIM: DICR(0x044) <- 0x00")
    r_unavail = run_case(
        "unavailable",
        {"D300_A_DIM": "1", "D300_A_DIM_ICR_LINK": "1",
         "D300_A_DIM_ICR_LINK_SELFTEST": "1"},
        wait_s=1.2)
    r_default = run_case("default_off", {}, wait_s=1.2)

    def dump(r):
        return {
            "tests": [{"tag": t, "ios0": int(io), "icr23": i23, "icr47": i47,
                       "expect_lvl": int(el), "expect_pend": int(ep),
                       "got_lvl": int(gl), "got_pend": int(gp), "verdict": v}
                      for t, io, i23, i47, el, ep, gl, gp, v in r["tests"]],
            "icu_vec3f": [{"sw": int(sw), "icr": int(icr), "state": st}
                          for v, sw, icr, st in r["icu"] if int(v, 16) == DIM_VEC],
            "dicr": [{"addr": a, "raw": raw, "dlyi": int(d), "level": lv,
                      "icr": ic, "icraddr": ia, "icrval": iv, "ios0": io,
                      "action": act, "prev": int(p)}
                     for a, raw, d, lv, ic, ia, iv, io, act, p in r["dicr"]],
            "link_lines": [l.strip() for l in r["lines"]
                           if "FR-DIM-ICR-LINK" in l],
            "link_test_lines": [l.strip() for l in r["lines"]
                                if "FR-DIM-ICR-LINK-TEST" in l],
            "fre_icu_lines": [l.strip() for l in r["lines"]
                              if "FR-ICU" in l],
            "dim_lines": [l.strip() for l in r["lines"] if "FR-DIM" in l],
        }

    rep.dynamic["selftest"] = dump(r_self)
    rep.dynamic["natural_ios1"] = dump(r_ios1)
    rep.dynamic["natural_ios0"] = dump(r_ios0)
    rep.dynamic["link_off_ios1"] = dump(r_offlink)
    rep.dynamic["unavailable"] = dump(r_unavail)
    rep.dynamic["default_off"] = dump(r_default)

    # 1) live 自检 4 条
    t_self = r_self["tests"]
    rep.check("动态:LINK_SELFTEST 经真实 DICR→IRQ→ICR hook 输出 4 条样例",
              len(t_self) == len(CASES), f"got={len(t_self)} expect={len(CASES)}")
    rep.check("动态:4 条 FR-DIM-ICR-LINK-TEST 全部 PASS 0 FAIL",
              len(t_self) == len(CASES)
              and all(v == "PASS" for *_, v in t_self))
    exp_tags = [c[0] for c in CASES]
    got_params = [(t[0], int(t[1]), int(t[2], 16), int(t[3], 16),
                   int(t[4]), int(t[5]) == 1) for t in t_self]
    exp_params = [(c[0], c[1], c[2], c[3], c[4], c[5]) for c in CASES]
    rep.check("动态:每条 tag/输入参数与独立 oracle 表一致",
              [t[0] for t in t_self] == exp_tags and got_params == exp_params)
    bad_self = []
    for t, io, i23, i47, el, ep, gl, gp, v in t_self:
        want_lvl = dim_vec_level(DIM_VEC, int(i23, 16), int(i47, 16), int(io),
                                 LEVEL_DISABLE)
        if int(el) != want_lvl:
            bad_self.append((t, el, want_lvl))
        if int(ep) == 1 and int(gl) != want_lvl:
            bad_self.append((t, "got_lvl", gl, want_lvl))
        if int(ep) == 0 and int(gp) != 0:
            bad_self.append((t, "got_pend", gp, 0))
    rep.check("动态:live 输出按独立纯函数重放 0 失配（非恒真 23/30/31/16）",
              not bad_self, bad_self)
    icu_levels = {x["icr"] for x in dump(r_self)["icu_vec3f"]}
    rep.check("动态:FR-ICU vec 0x3F 实际覆盖 icr=23/30/16 且 enabled",
              {23, 30, 16} <= icu_levels
              and all(x["state"] == "enabled" for x in dump(r_self)["icu_vec3f"]
                      if x["icr"] in (23, 30, 16)),
              sorted(icu_levels))
    rep.check("动态:LINK 启用日志存在且 selftest 不含 FAIL",
              any("FR-DIM-ICR-LINK: enabled" in l for l in r_self["lines"])
              and not any(v == "FAIL" for *_, v in t_self))

    # 2) 自然 IOS=1
    d_ios1 = dump(r_ios1)["dicr"]
    raises1 = [d for d in d_ios1 if d["action"] == "raise" and d["dlyi"] == 1]
    clears1 = [d for d in d_ios1 if d["action"] == "clear" and d["dlyi"] == 0]
    icu1 = dump(r_ios1)["icu_vec3f"]
    rep.check("动态:IOS=1+LINK 客户机自然 DICR 以 ICR47=0x1E level=30 投递",
              len(raises1) >= 1
              and all(d["level"] == "30" and d["icr"] == "47"
                      and d["icraddr"] == "46f" and d["icrval"] == "1e"
                      and d["ios0"] == "1" for d in raises1),
              raises1[:3])
    rep.check("动态:IOS=1+LINK 自然 FR-ICU vec 0x3F sw=30 icr=30 enabled",
              len(icu1) >= 1
              and all(x["sw"] == 30 and x["icr"] == 30 and x["state"] == "enabled"
                      for x in icu1),
              icu1[:3])
    rep.check("动态:IOS=1+LINK 客户机自然 raise/clear 双向非恒真",
              len(raises1) >= 1 and len(clears1) >= 1,
              f"raises={len(raises1)} clears={len(clears1)}")

    # 3) 反事实 IOS=0
    d_ios0 = dump(r_ios0)["dicr"]
    dis0 = [d for d in d_ios0 if d["action"] == "disabled" and d["level"] == "31"]
    icu0 = dump(r_ios0)["icu_vec3f"]
    rep.check("动态:IOS=0+LINK 反事实——ICR23=0x1F 使 DICR 请求 disabled",
              len(dis0) >= 1
              and all(d["icr"] == "23" and d["ios0"] == "0" for d in dis0)
              and not any(d["action"] == "raise" for d in d_ios0),
              dis0[:3])
    rep.check("动态:IOS=0+LINK 反事实——0 条 FR-ICU vec 0x3F（未误取 ICR47=0x1E）",
              len(icu0) == 0, icu0)

    # 4) 关闭 LINK 的 IOS=1 对照
    d_off = dump(r_offlink)["dicr"]
    raises_off = [d for d in d_off if d["action"] == "raise" and d["dlyi"] == 1]
    icu_off = dump(r_offlink)["icu_vec3f"]
    rep.check("动态:关闭 LINK 的 IOS=1 对照仍按旧路径 level=30（默认行为零改动）",
              len(raises_off) >= 1
              and all(d["level"] == "30" and d["ios0"] == "1" for d in raises_off)
              and len(icu_off) >= 1
              and all(x["sw"] == 30 and x["icr"] == 30 for x in icu_off),
              raises_off[:2])
    rep.check("动态:关闭 LINK 时 0 条 FR-DIM-ICR-LINK / LINK-TEST 行",
              len(dump(r_offlink)["link_lines"]) == 0
              and len(dump(r_offlink)["link_test_lines"]) == 0)

    # 5) 缺 ICR/LEVELS 前置
    un = dump(r_unavail)
    rep.check("动态:缺 D300_ICR/D300_ICU_ICR_LEVELS 时打印 unavailable 且不跑自检",
              any("FR-DIM-ICR-LINK: unavailable" in l for l in r_unavail["lines"])
              and len(un["link_test_lines"]) == 0,
              un["link_lines"][:3])
    rep.check("动态:缺前置时 0 条 FR-ICU vec 0x3F（不误装旧钩子）",
              len(un["icu_vec3f"]) == 0, un["icu_vec3f"])

    # 6) 默认全关
    d_def = dump(r_default)
    rep.check("动态:默认全关组 0 条 FR-DIM/FR-DIM-ICR-LINK/FR-ICU（零回归）",
              len(d_def["dim_lines"]) == 0 and len(d_def["link_lines"]) == 0
              and len(d_def["link_test_lines"]) == 0
              and len(d_def["fre_icu_lines"]) == 0,
              d_def["dim_lines"][:3])


def main():
    for p in (QEMU, FW):
        if not os.path.exists(p):
            print(f"MISSING {p}", file=sys.stderr)
            return 2
    static_checks()
    dynamic_checks()
    ART.mkdir(parents=True, exist_ok=True)
    out = {
        "round": 172,
        "reference": "docs/d300-open-source-references.md §1 first tier: AN205265 §2.2-2.3 / MB91460 FR60 User Manual Ch.27 (Delayed Interrupt Module) + Round 74/75/171 ICR/DIM models",
        "pass": rep.n_pass,
        "fail": rep.n_fail,
        "checks": [{"name": n, "ok": ok, "detail": d} for n, ok, d in rep.checks],
        "static": rep.static,
        "dynamic": rep.dynamic,
    }
    JSON_OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n",
                        encoding="utf-8")
    for n, ok, d in rep.checks:
        print(f"{'PASS' if ok else 'FAIL'}  {n}" + (f"  [{d}]" if d and not ok else ""))
    print(f"SUMMARY: {rep.n_pass} PASS / {rep.n_fail} FAIL")
    return 0 if rep.n_fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())