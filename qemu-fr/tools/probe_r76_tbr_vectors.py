#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r76_tbr_vectors.py — Round 76:
依据 docs/d300-open-source-references.md §1 第一梯队 Fujitsu MB91460 Series
FR60 User Manual Ch.6 §6「EIT Vector Table」/ Ch.24 §4.2「Interrupt Vector」/
MB91470/480 Hardware Manual Ch.3 §3.7.6，把 EIT 向量槽取址锚定为默认关的
一手规格模型：vctadr = TBR + (3FC_H - 4 × vct)，低 2 位恒清 00；改写 TBR
后 vec #0/#1 仍固定取 0x000FFFFC / 0x000FFFF8（默认关子旋钮 _FIXED=1）。

一手规格点：
  - 向量区为 TBR 起 1KB、每项 4B，vct∈[0,255]；TBR 复位初值 0x000FFC00，
    向量区 0x000FFC00..0x000FFFFF。
  - 加法结果低 2 位恒按 00 处理。
  - 改写 TBR 时 vec #0(复位)/#1(模式) 固定 0x000FFFFC / 0x000FFFF8。
  - D300 固件锚定：B vec #00→0x00040000、#1B→0x0012FDB4、#25→0x00042AD2、
    #3F→0x00040D32；A vec #00→0x000FC000、#18→0x00080B4A。

静态核验：C/H 锚点、默认关接线、与既有公式全 256 向量等价、纯函数边界与
反事实、自检期望表与固件向量表静态转储独立交叉核对。
动态核验（真实 d300-a / d300-b QEMU）：
  1) d300-b + D300_TBR_VEC=1 + _SELFTEST=1：真实取址钩子 + 地址空间读重放
     14 条手册/固件/反事实样例（含 9 条 B 固件 ISR 实测）；
  2) d300-b + D300_TBR_VEC=1 + _FIXED=1 + _SELFTEST=1：vec #0/#1 固定地址
     反事实（0x000FFFFC/0x000FFFF8 ≠ B-TBR 公式槽）；
  3) d300-a + D300_TBR_VEC=1 + _LOG=1 + D300_A_TICK/TICK2：客户机自然 EIT
     取址，逐行核验 slot/isr 与 A3000111.bin 向量表独立转储一致；
  4) 默认关组（仅 _LOG=1）0 条 FR-TBR（钩子 NULL，零回归）。

退出码：0 全部 PASS；1 有 FAIL；2 缺 QEMU/固件。
"""
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from fr_src_view import read_source  # Round 265 split-module source view

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
QEMU = os.environ.get("QEMU", str(Path.home() / "qemu" / "build-fr" / "qemu-system-fr"))
FW_A = os.path.join(REPO, "data", "A3000111.bin")
FW_B = os.path.join(REPO, "data", "B3000112.bin")
TBRC = os.path.join(REPO, "qemu-fr", "hw", "fr", "d300_tbr.c")
TBRH = os.path.join(REPO, "qemu-fr", "hw", "fr", "d300_tbr.h")
FROPS = os.path.join(REPO, "qemu-fr", "target", "fr", "fr_ops.h")
CPUH = os.path.join(REPO, "qemu-fr", "target", "fr", "cpu.h")
HELPERC = os.path.join(REPO, "qemu-fr", "target", "fr", "helper.c")
NIKONC = os.path.join(REPO, "qemu-fr", "hw", "fr", "nikon_d300.c")
MESON = os.path.join(REPO, "qemu-fr", "hw", "fr", "meson.build")
DEVENV = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.md")
DEVENV_EN = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.en.md")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r76_tbr_vectors"
JSON_OUT = ART / "r76_tbr_vectors.json"

TEST_RE = re.compile(
    r"FR-TBR-TEST: (\S+) vec=0x([0-9a-fA-F]{2}) tbr=0x([0-9a-fA-F]{8}) "
    r"slot=0x([0-9a-fA-F]{8}) expect=0x([0-9a-fA-F]{8}) "
    r"isr=0x([0-9a-fA-F]{8}) (PASS|FAIL)"
)
FETCH_RE = re.compile(
    r"FR-TBR: vec=0x([0-9a-fA-F]{2}) tbr=0x([0-9a-fA-F]{8}) "
    r"slot=0x([0-9a-fA-F]{8}) isr=0x([0-9a-fA-F]{8}) "
    r"tx=(\d+) fixed=([01])"
)

TBR_A = 0x000FFC00
TBR_B = 0x000EFC00
BASE_A = 0x00080000
BASE_B = 0x00040000
FIXED_RESET = 0x000FFFFC
FIXED_MODE = 0x000FFFF8

# 顺序与 d300_tbr.c 的 tbr_selftest_vec 一致
MANUAL_VEC = [
    ("fw_B_reset_vec00",       TBR_B,   0x00, 0, 0x000EFFFC, 0x00040000),
    ("fw_B_mode_vec01",        TBR_B,   0x01, 0, 0x000EFFF8, 0x000404F8),
    ("fw_B_inte_vec09",        TBR_B,   0x09, 0, 0x000EFFD8, 0x000404F8),
    ("fw_B_tick_vec18",        TBR_B,   0x18, 0, 0x000EFF9C, 0x0004046E),
    ("fw_B_ctr5c_vec1B",       TBR_B,   0x1B, 0, 0x000EFF90, 0x0012FDB4),
    ("fw_B_dispdone_vec25",    TBR_B,   0x25, 0, 0x000EFF68, 0x00042AD2),
    ("fw_B_dev700_vec37",      TBR_B,   0x37, 0, 0x000EFF20, 0x00172E9E),
    ("fw_B_dispatch_vec3F",    TBR_B,   0x3F, 0, 0x000EFF00, 0x00040D32),
    ("fw_B_last_vecFF",        TBR_B,   0xFF, 0, 0x000EFC00, 0x000404F8),
    ("manual_A_reset_vec00",   TBR_A,   0x00, 0, 0x000FFFFC, 0),
    ("manual_A_ctr5c_vec1B",   TBR_A,   0x1B, 0, 0x000FFF90, 0),
    ("fixed_reset_vec00",      TBR_B,   0x00, 1, FIXED_RESET, 0),
    ("fixed_mode_vec01",       TBR_B,   0x01, 1, FIXED_MODE, 0),
    ("low2_clear_tbr_efc02",   0x000EFC02, 0x18, 0, 0x000EFF9C, 0),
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


def vct_addr(tbr, vec, fixed=0):
    """纯函数：FR60 一手向量地址公式（fixed=1 时 vec 0/1 固定地址）。"""
    v = vec & 0xFF
    if fixed and v == 0:
        return FIXED_RESET
    if fixed and v == 1:
        return FIXED_MODE
    return (tbr + (0x3FC - 4 * v)) & ~3


def fw_word(fw_path, base, addr):
    """按 CPU 线性地址从固件镜像读 32 位大端向量；越界返回 None。"""
    off = addr - base
    data = open(fw_path, "rb").read()
    if off < 0 or off + 4 > len(data):
        return None
    return struct.unpack(">I", data[off:off + 4])[0]


def run_case(label, env_extra, wait_s=3.0, machine="d300-b", fw=None):
    tmp = tempfile.mkdtemp(prefix=f"probe_r76_{label}_")
    log_path = os.path.join(tmp, "qemu.log")
    env = os.environ.copy()
    env.update(env_extra)
    proc = subprocess.Popen(
        [QEMU, "-M", machine, "-nographic", "-monitor", "none", "-serial", "none",
         "-d", "unimp", "-D", log_path, "-bios", fw or FW_B],
        env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        dl = time.time() + wait_s
        while time.time() < dl:
            if os.path.exists(log_path):
                txt = open(log_path, "r", errors="replace").read()
                if label in ("selftest", "fixed") and txt.count("FR-TBR-TEST:") >= len(MANUAL_VEC):
                    break
                if label in ("linked_a", "off"):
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
    fetches = [FETCH_RE.match(l.strip()).groups() for l in lines if FETCH_RE.match(l.strip())]
    return {"lines": lines, "tests": tests, "fetches": fetches}


def static_checks():
    c = open(TBRC, encoding="utf-8").read()
    anchors_c = [
        "#define VCT_OFS_MAX          0x3FCu",
        "#define VCT_FIXED_RESET_ADDR 0x000FFFFCu",
        "#define VCT_FIXED_MODE_ADDR  0x000FFFF8u",
        "static uint32_t d300_tbr_vct_addr(uint32_t tbr, unsigned vec, bool fixed_mode)",
        "return addr & ~3u;",
        "static uint32_t d300_tbr_vec_cb(uint32_t tbr, unsigned vec, void *opaque)",
        "static const TbrVec tbr_selftest_vec[]",
        'd300_env_on("D300_TBR_VEC_SELFTEST")',
        'fr_set_vec_addr_hook(d300_tbr_vec_cb, &d300_tbr_state)',
        "FR-TBR-TEST:",
        "MB91460",
    ]
    miss = [s for s in anchors_c if s not in c]
    rep.check("静态:d300_tbr.c 一手公式/固定向量/自检/钩子锚点齐全", not miss, miss)
    rep.check("静态:d300_tbr.h 声明 d300_add_tbr",
              "void d300_add_tbr(MachineState *machine);" in open(TBRH, encoding="utf-8").read())
    ro = open(FROPS, encoding="utf-8").read()
    ch = open(CPUH, encoding="utf-8").read()
    he = read_source(HELPERC, encoding="utf-8")
    rep.check("静态:fr_ops.h 默认关取址钩子接线",
              "if (fr_vec_addr_cb != NULL)" in ro
              and "fr_vec_addr_cb(env->tbr, vec & 0xFFu, fr_vec_addr_opaque)" in ro
              and "env->tbr + (255 - (vec & 0xFFu)) * 4u" in ro)
    rep.check("静态:cpu.h/helper.c 钩子声明与定义齐全",
              "typedef uint32_t (*fr_vec_addr_fn)" in ch
              and "void fr_set_vec_addr_hook(" in ch
              and "fr_vec_addr_fn fr_vec_addr_cb;" in he
              and "void fr_set_vec_addr_hook(fr_vec_addr_fn fn, void *opaque)" in he)
    n = read_source(NIKONC, encoding="utf-8")
    rep.check("静态:nikon_d300.c A/B 两侧默认关 D300_TBR_VEC 接线",
              n.count('if (d300_env_on("D300_TBR_VEC"))') == 2
              and n.count("d300_add_tbr(machine)") == 2)
    rep.check("静态:hw/fr/meson.build 已纳入 d300_tbr.c",
              "'d300_tbr.c'" in open(MESON, encoding="utf-8").read())
    de = open(DEVENV, encoding="utf-8").read()
    dee = open(DEVENV_EN, encoding="utf-8").read()
    for key in ("D300_TBR_VEC", "D300_TBR_VEC_FIXED", "D300_TBR_VEC_LOG",
                "D300_TBR_VEC_SELFTEST"):
        rep.check(f"静态:device-env-vars.md(.en) 同步 {key}", key in de and key in dee)
    rep.static["anchors_checked"] = len(anchors_c) + 7

    # 与既有公式全 256 向量逐位等价（默认关路径零改动的数学依据）
    eq_bad = [v for v in range(256)
              if (TBR_B + (255 - v) * 4) != (TBR_B + (0x3FC - 4 * v))]
    rep.check("静态:既有公式 TBR+(255-v)*4 与 3FC-4*v 全 256 向量等价", not eq_bad, eq_bad[:5])

    # 纯函数反事实（非恒真）
    rep.check("静态:fixed=1 时 vec #0/#1 固定地址反事实",
              vct_addr(TBR_B, 0x00, 0) == 0x000EFFFC
              and vct_addr(TBR_B, 0x00, 1) == FIXED_RESET
              and vct_addr(TBR_B, 0x00, 0) != vct_addr(TBR_B, 0x00, 1)
              and vct_addr(TBR_B, 0x01, 1) == FIXED_MODE)
    rep.check("静态:低 2 位清零反事实（TBR=0xEFC02 vec0x18）",
              (0x000EFC02 + (0x3FC - 4 * 0x18)) == 0x000EFF9E
              and vct_addr(0x000EFC02, 0x18) == 0x000EFF9C)
    rep.check("静态:TBR 初值 0xFFC00 时 vec #0/#1 与固定地址重合",
              vct_addr(TBR_A, 0x00) == FIXED_RESET
              and vct_addr(TBR_A, 0x01) == FIXED_MODE)
    rep.static["vectors"] = 256

    # 独立固件向量表转储交叉核对自检期望 ISR（防止自检表自我循环）
    bad = []
    n_isr = 0
    for tag, tbr, vec, fixed, expect_slot, expect_isr in MANUAL_VEC:
        if vct_addr(tbr, vec, fixed) != expect_slot:
            bad.append((tag, "slot", hex(vct_addr(tbr, vec, fixed)), hex(expect_slot)))
        if expect_isr:
            got = fw_word(FW_B, BASE_B, expect_slot)
            n_isr += 1
            if got != expect_isr:
                bad.append((tag, "isr", hex(got or 0), hex(expect_isr)))
    rep.check("静态:14 条自检期望槽地址 + 9 条 B 固件 ISR 与静态转储 0 失配",
              not bad and n_isr == 9, bad[:5])
    rep.static["fw_isr_anchors"] = n_isr


def dynamic_checks():
    r_test = run_case("selftest", {
        "D300_TBR_VEC": "1", "D300_TBR_VEC_SELFTEST": "1",
        "D300_TBR_VEC_LOG": "1",
    }, machine="d300-b", fw=FW_B)
    r_fixed = run_case("fixed", {
        "D300_TBR_VEC": "1", "D300_TBR_VEC_FIXED": "1",
        "D300_TBR_VEC_SELFTEST": "1",
    }, machine="d300-b", fw=FW_B)
    tick_env = {"D300_A_TICK": "1", "D300_A_TICK2": "1",
                "D300_TIMER_MS": "1", "D300_TIMER2_MS": "1"}
    r_link = run_case("linked_a", {
        "D300_TBR_VEC": "1", "D300_TBR_VEC_LOG": "1", **tick_env,
    }, wait_s=2.0, machine="d300-a", fw=FW_A)
    r_off = run_case("off", {"D300_TBR_VEC_LOG": "1", **tick_env},
                     wait_s=1.5, machine="d300-a", fw=FW_A)

    rep.dynamic["selftest"] = {
        "test_count": len(r_test["tests"]),
        "tests": [{"tag": t, "vec": int(v, 16), "tbr": int(tb, 16),
                   "slot": int(sl, 16), "expect": int(ex, 16),
                   "isr": int(isr, 16), "verdict": vd}
                  for t, v, tb, sl, ex, isr, vd in r_test["tests"]],
    }
    rep.check("动态:开 D300_TBR_VEC 自检重放全部 14 条手册/固件样例",
              len(r_test["tests"]) == len(MANUAL_VEC),
              f"got={len(r_test['tests'])} expect={len(MANUAL_VEC)}")
    bad = [(t, sl, ex, vd) for t, v, tb, sl, ex, isr, vd in r_test["tests"]
           if int(sl, 16) != int(ex, 16) or vd != "PASS"]
    rep.check("动态:14 条 FR-TBR-TEST 经真实钩子+地址空间读 0 失配", not bad, bad[:5])
    exp = [(tag, f"{vec:02x}", f"{tbr:08x}", f"{slot:08x}")
           for tag, tbr, vec, fixed, slot, isr in MANUAL_VEC]
    got = [(t, v, tb, sl) for t, v, tb, sl, ex, isr, vd in r_test["tests"]]
    rep.check("动态:每条 tag/vec/tbr/slot 与手册样例表一致", got == exp)
    isr_bad = [(t, isr, f"{expect_isr:08x}")
               for t, v, tb, sl, ex, isr, vd in r_test["tests"]
               for mt, mtbr, mv, mf, msl, misr in MANUAL_VEC
               if t == mt and misr and int(isr, 16) != misr]
    rep.check("动态:9 条 B 固件 ISR 读回与静态转储一致", not isr_bad, isr_bad[:5])

    # 2) fixed=1 反事实
    fx = r_fixed["tests"]
    fx_bad = [(t, sl, ex, vd) for t, v, tb, sl, ex, isr, vd in fx
              if int(sl, 16) != int(ex, 16) or vd != "PASS"]
    rep.check("动态:fixed=1 自检 14 条 0 失配",
              len(fx) == len(MANUAL_VEC) and not fx_bad, fx_bad[:5])
    fx_fixed = {t: int(sl, 16) for t, v, tb, sl, ex, isr, vd in fx
                if t in ("fixed_reset_vec00", "fixed_mode_vec01")}
    rep.check("动态:fixed=1 反事实 vec#0/#1 取固定地址且 ≠ B-TBR 公式槽",
              fx_fixed.get("fixed_reset_vec00") == FIXED_RESET
              and fx_fixed.get("fixed_mode_vec01") == FIXED_MODE
              and FIXED_RESET != vct_addr(TBR_B, 0x00)
              and FIXED_MODE != vct_addr(TBR_B, 0x01), fx_fixed)
    rep.dynamic["fixed"] = {"test_count": len(fx), "fixed_slots": fx_fixed}

    # 3) 客户机自然 EIT 取址：逐行核验 slot/isr 与 A 固件向量表独立转储
    fetches = r_link["fetches"]
    rep.dynamic["linked_a"] = {
        "fetch_count": len(fetches),
        "fetches": [{"vec": int(v, 16), "tbr": int(tb, 16),
                     "slot": int(sl, 16), "isr": int(isr, 16),
                     "tx": int(tx), "fixed": int(fx)}
                    for v, tb, sl, isr, tx, fx in fetches[:40]],
    }
    rep.check("动态:d300-a 客户机自然 EIT 触发 FR-TBR 取址",
              len(fetches) >= 1, f"fetch_count={len(fetches)}")
    bad_fetch = []
    for v, tb, sl, isr, tx, fx in fetches:
        vec, tbr, slot = int(v, 16), int(tb, 16), int(sl, 16)
        want_isr = fw_word(FW_A, BASE_A, slot)
        if slot != vct_addr(tbr, vec, 0) or fx != "0" or int(tx) != 0 \
                or (want_isr is not None and int(isr, 16) != want_isr):
            bad_fetch.append((v, tb, sl, isr, tx, fx, want_isr))
    rep.check("动态:自然 FR-TBR 每行 slot/isr/tx/fixed 与 A 固件向量表 0 失配",
              not bad_fetch, bad_fetch[:5])
    vecs = {int(v, 16) for v, tb, sl, isr, tx, fx in fetches}
    rep.check("动态:自然取址覆盖 vec 0x18 与 0x3F 且非恒真（不同槽地址）",
              {0x18, 0x3F}.issubset(vecs)
              and len({int(sl, 16) for v, tb, sl, isr, tx, fx in fetches}) >= 2,
              sorted(hex(v) for v in vecs))

    # 4) 默认关零回归
    off_lines = [l for l in r_off["lines"] if "FR-TBR" in l]
    rep.dynamic["off"] = {"fr_tbr_lines": off_lines[:5]}
    rep.check("动态:默认关组 0 条 FR-TBR（钩子 NULL，零回归）",
              len(off_lines) == 0, off_lines[:3])


def main():
    for p in (QEMU, FW_A, FW_B):
        if not os.path.exists(p):
            print(f"缺少 QEMU/固件: {p}", file=sys.stderr)
            return 2
    static_checks()
    dynamic_checks()
    ART.mkdir(parents=True, exist_ok=True)
    data = {
        "round": 76,
        "topic": "FR60 EIT vector table address formula (TBR + 3FC - 4*vec)",
        "spec": "MB91460 FR60 User Manual Ch.6 §6 / Ch.24 §4.2 / MB91470/480 Ch.3 §3.7.6",
        "pass": rep.n_pass,
        "fail": rep.n_fail,
        "static": rep.static,
        "dynamic": rep.dynamic,
        "checks": [{"name": n, "ok": ok, "detail": d} for n, ok, d in rep.checks],
    }
    JSON_OUT.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"probe_r76_tbr_vectors: {rep.n_pass} PASS / {rep.n_fail} FAIL")
    for n, ok, d in rep.checks:
        if not ok:
            print(f"  FAIL {n}: {d[:300]}")
    print(f"artifact: {JSON_OUT}")
    return 0 if rep.n_fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
