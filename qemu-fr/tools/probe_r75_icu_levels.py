#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r75_icu_levels.py — Round 75:
依据 docs/d300-open-source-references.md §1 第一梯队 Cypress/Infineon
AN205263「F²MC-FR, MB91460, Interrupts」§2.1.1.1 / §2.3 Table 1 /
§3.1–3.3（外设中断级别由对应 ICRxx 决定、16=最高可编程级、31=禁用），
把 Round 73 的 ICR 观测/钳位层通过 fr_set_icr_level_hook() 接到
fr_request_irq，实现默认关（D300_ICR=1 且 D300_ICU_ICR_LEVELS=1）、
零回归的 ICR↔中断仲裁动态联动。

一手规格点：
  - vec>=16 的用户/外设中断级别 = 对应 ICRxx（ICRnn = vec 16+nn，
    地址 0x430+vec）；16=最高可编程级，30=最低，31=禁用。
  - ICR 写钳位 max(raw&0x1F,16)（AN205263 Table 7：0x0F→0x10）。
  - 保留向量（vec<16 异常/陷阱、vec>79）无 ICR，透传设备原级别。
  - ICR=0x1F（含复位态）时 fr_request_irq 不锁存该向量请求。

静态核验：C 锚点、默认关接线、纯函数边界与反事实、手册自检表重放。
动态核验（真实 d300-a / d300-b QEMU）：
  1) d300-b + D300_ICR=1 + D300_ICU_ICR_LEVELS=1 +
     D300_ICU_ICR_LEVELS_SELFTEST=1：经真实 MMIO 写函数 + 联动回调重放
     10 条 AN205263/固件样例；
  2) d300-a + D300_ICR=1 + D300_ICU_ICR_LEVELS=1 + D300_ICU_LOG=1 +
     D300_A_TICK/TICK2：客户机自然写 ICR00..ICR47，tick 设备自然请求
     vec 0x18/0x3F，逐行按日志时序重放 ICR 状态，核验每条 FR-ICU 的 icr
     级别与当前 ICR 一致（sw!=icr 证明覆盖生效、存在 disabled 与 enabled）；
  3) d300-a + D300_ICR=1（未开联动）+ D300_ICU_LOG=1 + TICK/TICK2：
     ICR 有自然写但 0 条 FR-ICU（反事实：联动钩子确实受
     D300_ICU_ICR_LEVELS 门控）；
  4) 默认关组 0 条 FR-ICR / FR-ICU 行（零回归）。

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
FW_A = os.path.join(REPO, "data", "A3000111.bin")
FW_B = os.path.join(REPO, "data", "B3000112.bin")
ICRC = os.path.join(REPO, "qemu-fr", "hw", "fr", "d300_icr.c")
HELPERC = os.path.join(REPO, "qemu-fr", "target", "fr", "helper.c")
CPUH = os.path.join(REPO, "qemu-fr", "target", "fr", "cpu.h")
NIKONC = os.path.join(REPO, "qemu-fr", "hw", "fr", "nikon_d300.c")
DEVENV = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.md")
DEVENV_EN = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.en.md")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r75_icu_levels"
JSON_OUT = ART / "r75_icu_levels.json"

TEST_RE = re.compile(
    r"FR-ICU-TEST: (\S+) vec=0x([0-9a-fA-F]{2}) sw=(\d+) got=(\d+) "
    r"expect=(\d+) (PASS|FAIL)"
)
ICU_RE = re.compile(
    r"FR-ICU: vec=0x([0-9a-fA-F]{2}) sw=(\d+) icr=(\d+) (enabled|disabled)"
)
ICR_RE = re.compile(
    r"FR-ICR: ICR(\d\d)\(0x([0-9a-fA-F]{3})\) vec=0x([0-9a-fA-F]{2}) "
    r"<- 0x([0-9a-fA-F]{2}) => 0x([0-9a-fA-F]{2}) level=(\d+) (enabled|disabled)"
)

LEVEL_MIN = 16
LEVEL_DISABLE = 31
VEC_FIRST = 16
VEC_LAST = 79

# 期望值独立取自 AN205263 §2.1.1.1 / §2.3 Table 1 / §3.2 与固件实测
# ICR 值；顺序与 d300_icr.c 的 icu_selftest_vec 一致
MANUAL_VEC = [
    ("icr_reset_disable",   0x18, 0x12, None, 0x00, 31),
    ("fw_icr08_vec18_12",   0x18, 0x12, 0x08, 0x12, 0x12),
    ("fw_icr15_vec25_17",   0x25, 0x17, 0x15, 0x17, 0x17),
    ("fw_icr17_vec27_17",   0x27, 0x12, 0x17, 0x17, 0x17),
    ("fw_icr39_vec37_18",   0x37, 0x12, 0x27, 0x18, 0x18),
    ("fw_icr47_vec3F_1E",   0x3F, 0x12, 0x2F, 0x1E, 0x1E),
    ("AN205263_clamp_0F",   0x18, 0x12, 0x08, 0x0F, 16),
    ("icr_disable_1F",      0x25, 0x17, 0x15, 0x1F, 31),
    ("reserved_vec07_pass", 0x07, 0x04, None, 0x00, 0x04),
    ("reserved_vec50_pass", 0x50, 0x11, None, 0x00, 0x11),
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


def icr_store(raw):
    """纯函数：FR60 ICR 写入钳位 level = max(raw & 0x1F, 16)。"""
    level = raw & 0x1F
    return LEVEL_MIN if level < LEVEL_MIN else level


def icu_level(vec, sw, regs):
    """纯函数：vec 16..79 取 ICR 当前级别（缺省=31 禁用），否则透传 sw。"""
    if VEC_FIRST <= vec <= VEC_LAST:
        stored = regs.get(vec - VEC_FIRST, LEVEL_DISABLE) \
            if isinstance(regs, dict) else regs[vec - VEC_FIRST]
        return icr_store(stored)
    return sw & 0x1F


def run_case(label, env_extra, wait_s=3.0, machine="d300-a", fw=None):
    tmp = tempfile.mkdtemp(prefix=f"probe_r75_{label}_")
    log_path = os.path.join(tmp, "qemu.log")
    env = os.environ.copy()
    env.update(env_extra)
    proc = subprocess.Popen(
        [QEMU, "-M", machine, "-nographic", "-monitor", "none", "-serial", "none",
         "-d", "unimp", "-D", log_path, "-bios", fw or FW_A],
        env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        dl = time.time() + wait_s
        while time.time() < dl:
            if os.path.exists(log_path):
                txt = open(log_path, "r", errors="replace").read()
                if label == "selftest" and "FR-ICU-TEST:" in txt:
                    break
                if label in ("linked", "icronly", "off"):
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
    # 保留原始日志行序，供 ICR 写 / ICU 请求时序重放
    events = []
    for l in lines:
        s = l.strip()
        m = ICR_RE.match(s)
        if m:
            events.append(("icr", m.groups()))
            continue
        m = ICU_RE.match(s)
        if m:
            events.append(("icu", m.groups()))
    return {"lines": lines, "tests": tests, "events": events}


def static_checks():
    c = open(ICRC, encoding="utf-8").read()
    h = read_source(HELPERC, encoding="utf-8")
    ch = open(CPUH, encoding="utf-8").read()
    anchors_c = [
        "#define ICR_VEC_FIRST 16U",
        "#define ICR_VEC_LAST  79U",
        "static unsigned d300_icr_level_for_vec(const D300Icr *s, unsigned vec,",
        "static unsigned d300_icr_level_cb(unsigned vec, unsigned level, void *opaque)",
        "static const IcuVec icu_selftest_vec[]",
        "static void d300_icr_icu_selftest(D300Icr *s)",
        'd300_env_on("D300_ICU_ICR_LEVELS")',
        "fr_set_icr_level_hook(d300_icr_level_cb, s)",
        "FR-ICU-TEST:",
        "AN205263",
    ]
    miss = [s for s in anchors_c if s not in c]
    rep.check("静态:d300_icr.c 联动回调/自检/AN205263 锚点齐全", not miss, miss)
    anchors_h = [
        "static fr_icr_level_fn fr_icr_level_cb;",
        "void fr_set_icr_level_hook(fr_icr_level_fn fn, void *opaque)",
        "if (fr_icr_level_cb != NULL)",
        'fr_env_on("D300_ICU_LOG")',
        "FR-ICU: vec=0x%02x sw=%u icr=%u %s",
    ]
    miss_h = [s for s in anchors_h if s not in h]
    rep.check("静态:helper.c 默认关钩子接线与 FR-ICU 日志齐全", not miss_h, miss_h)
    rep.check("静态:cpu.h 钩子类型声明存在",
              "typedef unsigned (*fr_icr_level_fn)" in ch
              and "void fr_set_icr_level_hook(" in ch)
    n = read_source(NIKONC, encoding="utf-8")
    rep.check("静态:nikon_d300.c A/B 两侧默认关 D300_ICR 接线",
              n.count('if (d300_env_on("D300_ICR"))') == 2
              and n.count("d300_add_icr(machine)") == 2)
    rep.static["anchors_checked"] = len(anchors_c) + len(anchors_h)

    de = open(DEVENV, encoding="utf-8").read()
    dee = open(DEVENV_EN, encoding="utf-8").read()
    for key in ("D300_ICU_ICR_LEVELS", "D300_ICU_LOG", "D300_ICU_ICR_LEVELS_SELFTEST"):
        rep.check(f"静态:device-env-vars.md(.en) 同步 {key}", key in de and key in dee)

    # 纯函数重放 10 条 AN205263/固件样例
    regs = [LEVEL_DISABLE] * 64
    bad = []
    for tag, vec, sw, off, raw, expect in MANUAL_VEC:
        if off is not None:
            regs[off] = icr_store(raw)
        got = icu_level(vec, sw, regs)
        if got != expect:
            bad.append((tag, hex(got), hex(expect)))
    rep.check("静态:纯函数重放 10 条 AN205263/固件样例 0 失配", not bad, bad)
    rep.static["manual_vectors"] = len(MANUAL_VEC)

    # 非恒真 / 反事实
    rep.check("静态:ICR 级别覆盖非恒真（sw=0x12 与 icr=0x18 不同）",
              icu_level(0x37, 0x12, {0x27: 0x18}) == 0x18
              and icu_level(0x37, 0x12, {}) == LEVEL_DISABLE
              and icu_level(0x37, 0x12, {0x27: 0x18}) != 0x12)
    rep.check("静态:ICR=0x1F 禁用与保留向量透传反事实",
              icu_level(0x25, 0x17, {0x15: 0x1F}) == LEVEL_DISABLE
              and icu_level(0x07, 0x04, {}) == 0x04
              and icu_level(0x50, 0x11, {}) == 0x11)
    rep.check("静态:ICR 钳位反事实（0x0F→0x10≠0x0F、0x17→0x17）",
              icr_store(0x0F) == 0x10 and icr_store(0x17) == 0x17
              and (0x0F & 0x1F) != icr_store(0x0F))


def dynamic_checks():
    r_test = run_case("selftest", {
        "D300_ICR": "1", "D300_ICU_ICR_LEVELS": "1",
        "D300_ICU_ICR_LEVELS_SELFTEST": "1",
    }, machine="d300-b", fw=FW_B)
    tick_env = {"D300_A_TICK": "1", "D300_A_TICK2": "1",
                "D300_TIMER_MS": "1", "D300_TIMER2_MS": "1"}
    r_link = run_case("linked", {
        "D300_ICR": "1", "D300_ICU_ICR_LEVELS": "1", "D300_ICU_LOG": "1",
        **tick_env,
    }, wait_s=2.0)
    r_icronly = run_case("icronly", {
        "D300_ICR": "1", "D300_ICU_LOG": "1", **tick_env,
    }, wait_s=2.0)
    r_off = run_case("off", {"D300_ICU_LOG": "1", **tick_env}, wait_s=1.5)

    rep.dynamic["selftest"] = {
        "test_count": len(r_test["tests"]),
        "tests": [{"tag": t, "vec": int(v, 16), "sw": int(sw),
                   "got": int(g), "expect": int(e), "verdict": vd}
                  for t, v, sw, g, e, vd in r_test["tests"]],
        "hook_enabled": [l.strip() for l in r_test["lines"]
                         if "FR-ICU:" in l and "已启用" in l],
    }
    rep.check("动态:开联动自检重放全部 10 条 AN205263/固件样例",
              len(r_test["tests"]) == len(MANUAL_VEC),
              f"got={len(r_test['tests'])} expect={len(MANUAL_VEC)}")
    bad = [(t, g, e, vd) for t, v, sw, g, e, vd in r_test["tests"]
           if int(g) != int(e) or vd != "PASS"]
    rep.check("动态:10 条 FR-ICU-TEST 经真实 MMIO+回调 0 失配", not bad, bad)
    exp = [(tag, f"{vec:02x}", str(sw), str(expect))
           for tag, vec, sw, _, _, expect in MANUAL_VEC]
    got = [(t, v, sw, e) for t, v, sw, g, e, vd in r_test["tests"]]
    rep.check("动态:每条 tag/vec/sw/expect 与手册样例表一致", got == exp)
    rep.check("动态:FR-ICU 联动启用日志存在（默认关开关生效）",
              len(rep.dynamic["selftest"]["hook_enabled"]) >= 1)

    # 2) 客户机自然链路：按日志时序重放 ICR 状态，逐条核对 FR-ICU
    icr_writes = [ev for kind, ev in r_link["events"] if kind == "icr"]
    icu_reqs = [ev for kind, ev in r_link["events"] if kind == "icu"]
    rep.dynamic["linked"] = {
        "icr_writes": len(icr_writes),
        "icu_requests": len(icu_reqs),
        "icu_sample": [{"vec": int(v, 16), "sw": int(sw), "icr": int(lv),
                        "state": st}
                       for v, sw, lv, st in icu_reqs[:40]],
    }
    rep.check("动态:客户机自然写 ICR 且触发 FR-ICU 请求",
              len(icr_writes) >= 1 and len(icu_reqs) >= 1,
              f"icr_writes={len(icr_writes)} icu_requests={len(icu_reqs)}")

    regs = [LEVEL_DISABLE] * 64
    bad_seq = []
    for kind, ev in r_link["events"]:
        if kind == "icr":
            idx, addr, vec, raw, stored, level, st = ev
            if int(stored, 16) != icr_store(int(raw, 16)) \
                    or int(level) != (int(stored, 16) & 0x1F) \
                    or int(addr, 16) != 0x430 + int(vec, 16) \
                    or int(vec, 16) != int(idx) + 16:
                bad_seq.append(("icr", ev))
            regs[int(idx)] = int(stored, 16) & 0x1F
        else:
            vec, sw, icr, st = ev
            v = int(vec, 16)
            expected = icu_level(v, int(sw), regs)
            if int(icr) != expected \
                    or st != ("disabled" if expected == LEVEL_DISABLE else "enabled"):
                bad_seq.append(("icu", ev, expected))
    rep.check("动态:逐行时序重放 ICR 状态与每条 FR-ICU 级别 0 失配",
              not bad_seq, bad_seq[:5])

    overrides = [e for e in icu_reqs if int(e[1]) != int(e[2])]
    rep.check("动态:ICR 覆盖设备硬编码级别确实发生（sw!=icr，非恒真）",
              len(overrides) >= 1, overrides[:3])
    disables = [e for e in icu_reqs if e[3] == "disabled"]
    enables = [e for e in icu_reqs if e[3] == "enabled"]
    rep.check("动态:ICR=0x1F 禁用与已使能两态均自然出现",
              len(disables) >= 1 and len(enables) >= 1,
              f"disabled={len(disables)} enabled={len(enables)}")

    # 3) 反事实：只开 ICR 观测窗口，不注册联动钩子
    icronly_icr = [ev for kind, ev in r_icronly["events"] if kind == "icr"]
    icronly_icu = [ev for kind, ev in r_icronly["events"] if kind == "icu"]
    rep.dynamic["icronly"] = {
        "icr_writes": len(icronly_icr),
        "icu_requests": len(icronly_icu),
    }
    rep.check("动态:反事实——未开 D300_ICU_ICR_LEVELS 时 ICR 有自然写但 0 条 FR-ICU",
              len(icronly_icr) >= 1 and len(icronly_icu) == 0,
              f"icr={len(icronly_icr)} icu={len(icronly_icu)}")

    # 4) 默认关零回归
    off_icr = [l for l in r_off["lines"] if "FR-ICR" in l]
    off_icu = [l for l in r_off["lines"] if "FR-ICU" in l]
    rep.dynamic["off"] = {"icr_lines": off_icr[:5], "icu_lines": off_icu[:5]}
    rep.check("动态:默认关组 0 条 FR-ICR / FR-ICU 行（零回归）",
              len(off_icr) == 0 and len(off_icu) == 0,
              off_icr[:3] + off_icu[:3])


def main():
    for p in (QEMU, FW_A, FW_B):
        if not os.path.exists(p):
            print(f"缺少 QEMU/固件: {p}", file=sys.stderr)
            return 2
    static_checks()
    dynamic_checks()
    ART.mkdir(parents=True, exist_ok=True)
    data = {
        "round": 75,
        "topic": "FR60 ICR ↔ fr_request_irq dynamic interrupt level linkage",
        "spec": "AN205263 §2.1.1.1 / §2.3 Table 1 / §3.1-3.3",
        "pass": rep.n_pass,
        "fail": rep.n_fail,
        "static": rep.static,
        "dynamic": rep.dynamic,
        "checks": [{"name": n, "ok": ok, "detail": d} for n, ok, d in rep.checks],
    }
    JSON_OUT.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"probe_r75_icu_levels: {rep.n_pass} PASS / {rep.n_fail} FAIL")
    for n, ok, d in rep.checks:
        if not ok:
            print(f"  FAIL {n}: {d[:300]}")
    print(f"artifact: {JSON_OUT}")
    return 0 if rep.n_fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
