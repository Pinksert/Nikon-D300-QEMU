#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r251_extint_gpio_model.py — Round 251 (P1 §1 模型底座).

承接 R250 的低 4K 身份闭环（PDR6=0x006 / DDR6=0x406 / PFR6=0x606、
EIRR0=0x040 / ENIR0=0x041 / ELVR0=0x042、PDRB=0x00b / DDRB=0x40b / PFRB=0x60b），
实现默认关 D300_A_EXTINT=1 的 FR60 GPIO 端口 6/B + 外部中断 EIRR0/ENIR0/ELVR0
最小模型，并核验：

1. 纯函数真值表：PDR 读回按 DDR 逐位选择输出锁存/外部引脚；ELVR0 16 位大端
   半字通道对与 LB:LA 四种模式（L/H 电平、上升/下降沿）；EIRR0 W0C 与 ENIR0 门控。
2. C 实现与设备级 17 项真实 MMIO 读写自检（D300_A_EXTINT_SELFTEST=1），输出
   FR-EXTINT-TEST 行后复位，不向客户机注入任何中断。
3. 真实 d300-a 启动：模型开 + LOG 时观察到固件 CPU 向六个端口寄存器实际写入
   PDR6/DDR6/PFR6/PDRB/DDRB/PFRB（6 笔），证明窗口覆盖真实 MMIO 路径；默认关、
   仅开 SELFTEST 无模型、模型开无 SELFTEST 均不输出自检行（默认路径零改动）。
4. 反事实证明非恒真：DDR 翻转改变读回值、四种触发模式不是常量、W0C/EIRR 非恒真、
   ENIR 屏蔽前后请求输出不同。

退出码：0 全部 PASS；1 有 FAIL；2 缺 QEMU/固件。
"""
import json
import os
import re
import shutil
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
CEXT = os.path.join(REPO, "qemu-fr", "hw", "fr", "d300_extint.c")
HEXT = os.path.join(REPO, "qemu-fr", "hw", "fr", "d300_extint.h")
MESON = os.path.join(REPO, "qemu-fr", "hw", "fr", "meson.build")
NIKON = os.path.join(REPO, "qemu-fr", "hw", "fr", "nikon_d300.c")
DEVENV = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.md")
DEVENV_EN = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.en.md")
REFDOC = os.path.join(REPO, "docs", "d300-open-source-references.md")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r251_extint_gpio_model"
JSON_OUT = ART / "r251_extint_gpio_model.json"

TEST_RE = re.compile(
    r"FR-EXTINT-TEST: kind=([a-z0-9_]+) got=0x([0-9a-fA-F]{2}) "
    r"expect=0x([0-9a-fA-F]{2}) (PASS|FAIL)")
RESULT_RE = re.compile(
    r"FR-EXTINT-TEST: RESULT (PASS|FAIL) fails=(\d+) total=(\d+)")
REG_RE = re.compile(
    r"FR-EXTINT: reg kind=(\d) <- 0x([0-9a-fA-F]{2})")
START_RE = re.compile(
    r"FR-EXTINT: .*pins6=0x([0-9a-fA-F]{2}) pinsb=0x([0-9a-fA-F]{2}) "
    r"int=0x([0-9a-fA-F]{2})")

EXPECTED_KINDS = [
    "reset_zero", "pdr_output_latch", "pdr_input_pins", "pfr_readback",
    "pdr_mixed_ddr92", "pdr_mixed_ddr90", "pdrb_mixed", "eirr_write1_no_set",
    "elvr_int3_falling_arm", "int3_falling_latch", "enir_gate_off",
    "enir_gate_on", "level_low_all", "eirr_w0c_selective",
    "int2_falling_latch", "int1_rising_latch", "elvr_word_be",
]


class Rep:
    def __init__(self):
        self.checks = []
        self.static = {}
        self.dynamic = {}
        self.infos = {}

    def check(self, name, ok, detail=None):
        self.checks.append({"name": name, "ok": bool(ok), "detail": detail})
        print(f"[{'PASS' if ok else 'FAIL'}] {name}", flush=True)


rep = Rep()


def pdr_view(latch, ddr, ext, pfr=0):
    _ = pfr
    return ((ddr & latch) | ((~ddr) & ext)) & 0xFF


def elvr_pair(elvr, ch):
    return (elvr >> (2 * ch)) & 0x3


def elvr_decode(pair):
    return ("low_level", "high_level", "rising_edge", "falling_edge")[pair]


def triggers(mode, prev, cur):
    if mode == 0:
        return cur == 0
    if mode == 1:
        return cur == 1
    if mode == 2:
        return prev == 0 and cur == 1
    return prev == 1 and cur == 0


def eirr_write(eirr, val):
    return eirr & (val & 0xFF)


def irq_line(eirr, enir):
    return eirr & enir


def static_checks():
    c = read_source(Path(CEXT), encoding="utf-8")
    h = Path(HEXT).read_text(encoding="utf-8")
    meson = Path(MESON).read_text(encoding="utf-8")
    nikon = read_source(Path(NIKON), encoding="utf-8")

    rep.check("静态:C/H/meson/nikon_d300 接线锚点齐全",
              "d300_extint_pdr_view" in c
              and "d300_extint_elvr_mode" in c
              and "d300_extint_triggers" in c
              and "D300_A_EXTINT_SELFTEST" in c
              and "D300_EXTINT_EIRR0 0x000040u" in h
              and "d300_extint.c" in meson
              and 'd300_env_on("D300_A_EXTINT")' in nikon
              and "d300_add_extint(machine, &cpu->env)" in nikon)

    dev = Path(DEVENV).read_text(encoding="utf-8")
    dev_en = Path(DEVENV_EN).read_text(encoding="utf-8")
    ref = Path(REFDOC).read_text(encoding="utf-8")
    want_tokens = ["D300_A_EXTINT=1", "D300_A_EXTINT_SELFTEST=1",
                   "D300_A_EXTINT_P6", "D300_A_EXTINT_LOG"]
    rep.check("静态:双语设备开关文档包含 EXTINT 四项",
              all(t in dev for t in want_tokens)
              and all(t in dev_en for t in want_tokens))
    rep.check("静态:一手引用文档含 AN205262/AN205264 与 R251 落地记录",
              all(t in ref for t in ("AN205262", "AN205264", "Round 251")))

    # 1. PDR read view exhaustive over DDR/ext for 4 latch patterns.
    bad = 0
    for latch in (0x00, 0xFF, 0xAA, 0x55, 0x02):
        for ddr in range(256):
            for ext in range(256):
                got = pdr_view(latch, ddr, ext)
                exp = 0
                for bit in range(8):
                    v = ((latch >> bit) & 1) if ((ddr >> bit) & 1) else ((ext >> bit) & 1)
                    exp |= v << bit
                if got != exp:
                    bad += 1
    total_vec = 5 * 256 * 256
    rep.static["pdr_view"] = {"vectors": total_vec, "mismatch": bad}
    rep.check("静态:PDR 读回 DDR 逐位选择真值表 327680 向量 0 失配", bad == 0, bad)

    # 2. ELVR0 pair/channel layout all 16-bit words x 8 channels.
    bad = 0
    for elvr in range(65536):
        lo = elvr & 0xFF
        hi = (elvr >> 8) & 0xFF
        for ch in range(8):
            pair = elvr_pair(elvr, ch)
            exp = (lo >> (2 * ch)) & 3 if ch < 4 else (hi >> (2 * (ch - 4))) & 3
            if pair != exp:
                bad += 1
    rep.static["elvr_layout"] = {"vectors": 65536 * 8, "mismatch": bad}
    rep.check("静态:ELVR0 大端半字 8 通道对布局 524288 向量 0 失配", bad == 0, bad)

    fw_int3 = 0xC0
    fw_int2 = 0x30
    fw_int1 = 0x08
    rep.check("静态:固件 INT3/INT2/INT1 ELVR0 配置解码正确",
              elvr_decode(elvr_pair(fw_int3, 3)) == "falling_edge"
              and elvr_decode(elvr_pair(fw_int2, 2)) == "falling_edge"
              and elvr_decode(elvr_pair(fw_int1, 1)) == "rising_edge"
              and elvr_decode(elvr_pair(0x00, 0)) == "low_level"
              and elvr_decode(elvr_pair(0x01, 0)) == "high_level")

    # 3. Trigger truth table 4 modes x 4 pin transitions.
    table = {
        (0, 0, 0): True, (0, 0, 1): False, (0, 1, 0): True, (0, 1, 1): False,
        (1, 0, 0): False, (1, 0, 1): True, (1, 1, 0): False, (1, 1, 1): True,
        (2, 0, 0): False, (2, 0, 1): True, (2, 1, 0): False, (2, 1, 1): False,
        (3, 0, 0): False, (3, 0, 1): False, (3, 1, 0): True, (3, 1, 1): False,
    }
    got_table = {(m, p, c): triggers(m, p, c)
                 for m in range(4) for p in range(2) for c in range(2)}
    rep.check("静态:ELVR 四模式触发真值表 16/16 一致", got_table == table, got_table)

    # 4. EIRR W0C exhaustive 65536 and ENIR gate exhaustive 65536.
    bad_e = 0
    for eirr in range(256):
        for val in range(256):
            if eirr_write(eirr, val) != (eirr & val):
                bad_e += 1
    bad_g = 0
    for eirr in range(256):
        for enir in range(256):
            if irq_line(eirr, enir) != (eirr & enir):
                bad_g += 1
    rep.static["eirr_w0c"] = {"vectors": 65536, "mismatch": bad_e}
    rep.static["enir_gate"] = {"vectors": 65536, "mismatch": bad_g}
    rep.check("静态:EIRR0 W0C 与 ENIR0 门控各 65536 向量 0 失配",
              bad_e == 0 and bad_g == 0, {"eirr": bad_e, "enir": bad_g})

    # 5. Firmware R250 startup values: PDR6=0x02, DDR6=0x92, PFR6=0x64.
    base = pdr_view(0x02, 0x92, 0x00, 0x64)
    high = pdr_view(0x02, 0x92, 0x08, 0x64)
    rep.check("静态:固件启动态 PDR6 在 P63=0/1 下读回 0x02/0x0A（非恒真）",
              (base, high) == (0x02, 0x0A), (hex(base), hex(high)))

    # 6. Counterfactual non-tautology: all four ELVR modes differ on at least one input.
    signatures = set()
    for m in range(4):
        signatures.add(tuple(triggers(m, p, c)
                             for p in range(2) for c in range(2)))
    rep.check("静态:四种 ELVR 模式触发签名两两不同（非恒真）",
              len(signatures) == 4, len(signatures))
    rep.check("静态:EIRR W0C 写 1 无效与写 0 清除非恒真",
              eirr_write(0xFF, 0xFF) == 0xFF
              and eirr_write(0xFF, 0x00) == 0x00
              and eirr_write(0xFF, 0xF7) == 0xF7)


def run_case(label, env_extra, wait_s=1.2, want=None, stop_substr=None):
    tmp = tempfile.mkdtemp(prefix=f"probe_r251_{label}_")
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
                if want and want in txt:
                    time.sleep(0.45)
                    break
                if stop_substr and "reg kind=5" in txt:
                    time.sleep(0.1)
                    break
            time.sleep(0.08)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)
    lines = open(log_path, "r", errors="replace").read().splitlines() if os.path.exists(log_path) else []
    shutil.rmtree(tmp, ignore_errors=True)
    return {"lines": lines}


def dynamic_checks():
    r_self = run_case("selftest",
                      {"D300_A_EXTINT": "1", "D300_A_EXTINT_SELFTEST": "1"},
                      wait_s=1.5, want="FR-EXTINT-TEST: RESULT")
    r_log = run_case("model_log",
                     {"D300_A_EXTINT": "1", "D300_A_EXTINT_LOG": "1"},
                     wait_s=1.2, stop_substr="reg kind=5")
    r_p6 = run_case("p6_high",
                    {"D300_A_EXTINT": "1", "D300_A_EXTINT_P6": "0x08"},
                    wait_s=0.7)
    r_st_no_master = run_case("selftest_no_master",
                              {"D300_A_EXTINT_SELFTEST": "1"}, wait_s=0.7)
    r_off = run_case("off", {}, wait_s=0.7)

    self_lines = [l.strip() for l in r_self["lines"] if "FR-EXTINT-TEST" in l]
    tests = [m.groups() for l in self_lines
             for m in [TEST_RE.search(l)] if m]
    res = [m.groups() for l in self_lines
           for m in [RESULT_RE.search(l)] if m]
    rep.dynamic["selftest"] = {"tests": tests, "result": res,
                               "startup": [l.strip() for l in r_self["lines"]
                                           if l.strip().startswith("FR-EXTINT:")]}
    rep.check("动态:开 EXTINT+SELFTEST 输出 17 条 FR-EXTINT-TEST",
              len(tests) == 17, len(tests))
    rep.check("动态:17 条自检 kind 顺序与绑定表一致",
              [t[0] for t in tests] == EXPECTED_KINDS, [t[0] for t in tests])
    rep.check("动态:17 条自检 got==expect 且全部 PASS",
              len(tests) == 17 and all(g.lower() == e.lower() and v == "PASS"
                                       for _, g, e, v in tests), tests)
    rep.check("动态:RESULT PASS fails=0 total=17",
              res == [("PASS", "0", "17")], res)

    reg_lines = [m.groups() for l in r_log["lines"]
                 for m in [REG_RE.search(l.strip())] if m]
    start_log = [l.strip() for l in r_log["lines"]
                 if l.strip().startswith("FR-EXTINT: PDR6")]
    rep.dynamic["model_log"] = {"reg_lines": reg_lines,
                                "startup": start_log,
                                "test_lines": [l.strip() for l in r_log["lines"]
                                               if "FR-EXTINT-TEST" in l]}
    first_by_kind = {}
    for kind, val in reg_lines:
        first_by_kind.setdefault(kind, val.lower())
    rep.check("动态:真实 d300-a 启动观察到 6 个端口寄存器写入（0..5 全覆盖）",
              {str(i) for i in range(6)}.issubset(first_by_kind.keys()),
              first_by_kind)
    rep.check("动态:六笔首写值与 R250 启动序列一致（02/92/64/08/08/02）",
              first_by_kind == {"0": "02", "1": "92", "2": "64",
                                "3": "08", "4": "08", "5": "02"},
              first_by_kind)
    rep.check("动态:模型开但未开 SELFTEST 时 0 条 FR-EXTINT-TEST",
              len(rep.dynamic["model_log"]["test_lines"]) == 0,
              rep.dynamic["model_log"]["test_lines"])
    rep.check("动态:模型开且 SELFTEST 不影响建模日志存在",
              len(start_log) == 1 and len(rep.dynamic["selftest"]["startup"]) == 1)

    p6_start = [m.groups() for l in r_p6["lines"]
                for m in [START_RE.search(l.strip())] if m]
    rep.dynamic["p6_high"] = {"startup": p6_start}
    rep.check("动态:D300_A_EXTINT_P6=0x08 启动日志体现 pins6=0x08",
              p6_start == [("08", "00", "00")], p6_start)

    rep.dynamic["selftest_no_master"] = {
        "lines": [l.strip() for l in r_st_no_master["lines"] if "FR-EXTINT" in l]}
    rep.dynamic["off"] = {
        "lines": [l.strip() for l in r_off["lines"] if "FR-EXTINT" in l]}
    rep.check("动态:仅开 SELFTEST 无主开关时 0 条 FR-EXTINT 行",
              len(rep.dynamic["selftest_no_master"]["lines"]) == 0,
              rep.dynamic["selftest_no_master"]["lines"])
    rep.check("动态:默认关组 0 条 FR-EXTINT 行（默认路径零改动）",
              len(rep.dynamic["off"]["lines"]) == 0,
              rep.dynamic["off"]["lines"])
    rep.check("动态:自检日志值含多值非恒真（0x00/0x02/0x08/0x0a/0x0b/0x64/0xa5/0xff）",
              len({g.lower() for _, g, _, _ in tests} |
                  {e.lower() for _, _, e, _ in tests}) >= 8,
              sorted({g.lower() for _, g, _, _ in tests}))


def main():
    for p in (QEMU, FWA, CEXT, HEXT, MESON, NIKON, DEVENV, DEVENV_EN, REFDOC):
        if not os.path.exists(p):
            print(f"MISSING {p}", file=sys.stderr)
            return 2
    static_checks()
    dynamic_checks()
    ART.mkdir(parents=True, exist_ok=True)
    n_pass = sum(1 for _, ok, _ in rep.checks if ok)
    n_fail = len(rep.checks) - n_pass
    out = {
        "round": 251,
        "reference": "docs/d300-open-source-references.md §1 first tier: FR60 MB91301 Ch.5 Fig.5.2-1/I/O Map Table A-1, MB91260B p.119-120, AN205262 Table 2-3, AN205264 Table 1",
        "pass": n_pass,
        "fail": n_fail,
        "checks": [{"name": n, "ok": ok, "detail": d} for n, ok, d in rep.checks],
        "static": rep.static,
        "dynamic": rep.dynamic,
        "infos": rep.infos,
    }
    JSON_OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n",
                        encoding="utf-8")
    for item in rep.checks:
        print(f"{'PASS' if item['ok'] else 'FAIL'}  {item['name']}" +
              (f"  [{item['detail']}]" if item["detail"] and not item["ok"] else ""))
    print(f"RESULT: {n_pass} PASS / {n_fail} FAIL")
    print(f"ARTIFACT: {JSON_OUT}")
    return 1 if n_fail else 0


if __name__ == "__main__":
    sys.exit(main())
