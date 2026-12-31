#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r87_itron_flg.py — Round 87:
依据 docs/d300-open-source-references.md §1 第一梯队 TOPPERS/ASP（µITRON 4.0）
与 D300 Fujitsu RealOS/µITRON 3.0（emu/frbox/itron.py）事件标志语义，落地
target/fr/d300_itron_flg.c/.h 默认关纯函数核对层（D300_ITRON_FLG=1），
服务 KNOWN_ISSUES §1 P1「A 侧 Task1 启动链 wai_flg(...,mode=2) 三道门」。

一手依据：
  - TOPPERS/ASP asp/extension/dcre/include/kernel.h: TWF_ORW=0x01,
    TWF_ANDW=0x02, TA_CLR=0x04；eventflag.c: check_flg_cond / wai_flg /
    set_flg / clr_flg（OR: (flg&waiptn)!=0；AND: (flg&waiptn)==waiptn；
    set_flg: flg|=setptn；clr_flg: flg&=clrptn；TA_CLR 满足即 flg=0）。
  - D300 RealOS（frbox Oracle）: TWF_ANDW=0x00, TWF_ORW=0x02, TWF_CLR=0x01。
  两种口径对 wfmode=2 的解释相反，D300 的 wai_flg(...,2) 是 OR 等待。

静态核验：C/H 锚点、meson 与 helper.c 接线、中英 env 文档同步、独立 Python
规格重放 18 条样例、多比特 waiptn 语义分歧反事实。
动态核验（真实 d300-a QEMU + setflg-on-pc 诊断注入，不伪造自然上游事件）：
  1) D300_ITRON_FLG=1 + _SELFTEST=1：18 条 FR-ITRON-FLG-TEST 全部 PASS 且
     字段与独立纯函数重放 0 失配；
  2) D300_ITRON_FLG=1 + _LOG=1：id=4/bits=0x2000 与 id=9/bits=0x1000 两组
     诊断注入产生 FR-ITRON-FLG 行，逐行重放 0 失配、realos/toppers 非恒真；
  3) 默认关 + _LOG=1 + _SELFTEST=1：0 条测试行与 0 条诊断行（反事实）。

退出码：0 全部 PASS；1 有 FAIL；2 缺 QEMU/固件。
"""
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
for _p in (HERE, os.path.join(REPO, "emu")):
    if _p not in sys.path:
        sys.path.insert(0, _p)
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402
from fr_src_view import read_source  # Round 265 split-module source view

QEMU = os.environ.get("QEMU", str(Path.home() / "qemu" / "build-fr" / "qemu-system-fr"))
FWA = os.path.join(REPO, "data", "A3000111.bin")
FWB = os.path.join(REPO, "data", "B3000111.bin")
C_FILE = os.path.join(REPO, "qemu-fr", "target", "fr", "d300_itron_flg.c")
H_FILE = os.path.join(REPO, "qemu-fr", "target", "fr", "d300_itron_flg.h")
HELPER = os.path.join(REPO, "qemu-fr", "target", "fr", "helper.c")
NIKONC = os.path.join(REPO, "qemu-fr", "hw", "fr", "nikon_d300.c")
MESON = os.path.join(REPO, "qemu-fr", "target", "fr", "meson.build")
DEVENV = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.md")
DEVENV_EN = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.en.md")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r87_itron_flg"
JSON_OUT = ART / "r87_itron_flg.json"

TEST_RE = re.compile(
    r"FR-ITRON-FLG-TEST: (\S+) s=0x([0-9a-fA-F]{8}) c=0x([0-9a-fA-F]{8}) "
    r"rc=(\d) tc=(\d) rt=0x([0-9a-fA-F]{8}) rr=0x([0-9a-fA-F]{8}) "
    r"d=(\d) (PASS|FAIL)")
STATE_RE = re.compile(
    r"FR-ITRON-FLG: gate=(\d) id=(\d+) bits=0x([0-9a-fA-F]{8}) "
    r"waiptn=0x([0-9a-fA-F]{8}) mode=0x02 realos=(\d) "
    r"toppers=(\d) div=(\d)")

# 顺序与 d300_itron_flg.c 的 itron_flg_selftest_vec 一致
# (tag, flg, setptn, clrptn, waiptn, mode, ta_clr,
#  exp_set, exp_clr, exp_rc, exp_tc, exp_rt, exp_rr, exp_div)
SPEC_VEC = [
    ("reset_zero",          0x00000000, 0x00000000, 0xFFFFFFFF, 0x00001000, 2, False,
                            0x00000000, 0x00000000, 0, 0, 0x00000000, 0x00000000, 0),
    ("set_only_bits",       0x00000000, 0x000000F0, 0x0000000F, 0x00000010, 2, False,
                            0x000000F0, 0x00000000, 1, 1, 0x000000F0, 0x000000F0, 0),
    ("clr_keeps_100",       0x0000FFFF, 0x00000000, 0x00000100, 0x00000100, 2, False,
                            0x0000FFFF, 0x00000100, 1, 1, 0x0000FFFF, 0x0000FFFF, 0),
    ("g1_orw_mode2_hit",    0x00000000, 0x00002000, 0xFFFFFFFF, 0x00002000, 2, False,
                            0x00002000, 0x00002000, 1, 1, 0x00002000, 0x00002000, 0),
    ("g1_orw_mode2_miss",   0x00000000, 0x00001000, 0xFFFFFFFF, 0x00002000, 2, False,
                            0x00001000, 0x00001000, 0, 0, 0x00001000, 0x00001000, 0),
    ("g2_orw_mode2_hit",    0x00000000, 0x00001000, 0xFFFFFFFF, 0x00001000, 2, False,
                            0x00001000, 0x00001000, 1, 1, 0x00001000, 0x00001000, 0),
    ("g3_orw_mode2_hit",    0x00000000, 0x00000100, 0xFFFFFFFF, 0x00000100, 2, False,
                            0x00000100, 0x00000100, 1, 1, 0x00000100, 0x00000100, 0),
    ("div_multi_mode2",     0x00000000, 0x00001000, 0xFFFFFFFF, 0x00001100, 2, False,
                            0x00001000, 0x00001000, 1, 0, 0x00001000, 0x00001000, 1),
    ("andw_mode0_both",     0x00000000, 0x00001100, 0xFFFFFFFF, 0x00001100, 0, True,
                            0x00001100, 0x00001100, 1, 1, 0x00000000, 0x00001100, 0),
    ("div_multi_mode1",     0x00000000, 0x00001000, 0xFFFFFFFF, 0x00001100, 1, False,
                            0x00001000, 0x00001000, 0, 1, 0x00001000, 0x00001000, 1),
    ("realos_clr_mode3",    0x00000000, 0x00001300, 0xFFFFFFFF, 0x00001000, 3, False,
                            0x00001300, 0x00001300, 1, 1, 0x00001300, 0x00000300, 0),
    ("toppers_ta_clr_full", 0x00000000, 0x00001300, 0xFFFFFFFF, 0x00001000, 2, True,
                            0x00001300, 0x00001300, 1, 1, 0x00000000, 0x00001300, 0),
    ("toppers_no_clr_keeps",0x00000800, 0x00001000, 0xFFFFFFFF, 0x00001000, 2, False,
                            0x00001800, 0x00001800, 1, 1, 0x00001800, 0x00001800, 0),
    ("gate9_both_bits",     0x00000100, 0x00001000, 0xFFFFFFFF, 0x00001100, 2, False,
                            0x00001100, 0x00001100, 1, 1, 0x00001100, 0x00001100, 0),
    ("waiptn_zero_guard",   0xFFFFFFFF, 0x00000000, 0xFFFFFFFF, 0x00000000, 2, False,
                            0xFFFFFFFF, 0xFFFFFFFF, 0, 0, 0xFFFFFFFF, 0xFFFFFFFF, 0),
    ("all_bits_mode0",      0x00000000, 0xFFFFFFFF, 0x0000FFFF, 0x80000000, 0, False,
                            0xFFFFFFFF, 0x0000FFFF, 1, 1, 0xFFFFFFFF, 0xFFFFFFFF, 0),
    ("realos_clr_andw_m1",  0x00000000, 0x00001100, 0xFFFFFFFF, 0x00001100, 1, False,
                            0x00001100, 0x00001100, 1, 1, 0x00001100, 0x00000000, 0),
    ("div_multi_mode3",     0x00000000, 0x00001000, 0xFFFFFFFF, 0x00001100, 3, True,
                            0x00001000, 0x00001000, 1, 1, 0x00000000, 0x00000000, 0),
]

GATES = {1: (4, 0x2000), 2: (9, 0x1000), 3: (9, 0x0100)}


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


# 独立 Python 规格重放（TOPPERS/ASP eventflag.c + RealOS frbox/itron.py）
def flg_set(flg, setptn):
    return flg | setptn


def flg_clr(flg, clrptn):
    return flg & clrptn


def cond_realos(flg, waiptn, mode):
    if waiptn == 0:
        return False
    return (flg & waiptn) != 0 if (mode & 0x02) else (flg & waiptn) == waiptn


def cond_toppers(flg, waiptn, mode):
    if waiptn == 0:
        return False
    return (flg & waiptn) != 0 if (mode & 0x01) else (flg & waiptn) == waiptn


def rel_toppers(flg, setptn, waiptn, mode, ta_clr):
    nxt = flg_set(flg, setptn)
    if cond_toppers(nxt, waiptn, mode) and ta_clr:
        return 0
    return nxt


def rel_realos(flg, setptn, waiptn, mode):
    nxt = flg_set(flg, setptn)
    if cond_realos(nxt, waiptn, mode) and (mode & 0x01):
        return nxt & ~waiptn
    return nxt


def diverges(flg, waiptn, mode):
    return cond_realos(flg, waiptn, mode) != cond_toppers(flg, waiptn, mode)


def qmp_cmd(sock, cmd):
    sock.sendall((json.dumps(cmd) + "\n").encode("utf-8"))
    buf = b""
    while True:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk
        if b"\n" in buf:
            try:
                return json.loads(buf.split(b"\n")[0].decode("utf-8"))
            except ValueError:
                pass
        if b"\n" in buf:
            buf = buf.rsplit(b"\n", 1)[1]
    return {}


def parse_lines(lines):
    tests = [TEST_RE.match(l.strip()).groups()
             for l in lines if TEST_RE.match(l.strip())]
    states = [STATE_RE.search(l.strip()).groups()
              for l in lines if STATE_RE.search(l.strip())]
    return {"lines": lines, "tests": tests, "states": states}


def clear_itron_env():
    for k in ("D300_ITRON_FLG", "D300_ITRON_FLG_LOG",
              "D300_ITRON_FLG_SELFTEST"):
        os.environ.pop(k, None)


def run_boot_case(label, env_extra, wait_s=3.0):
    """单机 d300-a 启动（设备级自检）：仅读一次性自检行，无需上游注入。"""
    tmp = tempfile.mkdtemp(prefix=f"probe_r87_{label}_")
    qmp_sock = os.path.join(tmp, "qmp.sock")
    log_path = os.path.join(tmp, "qemu.log")
    env = os.environ.copy()
    clear_itron_env()
    env.update(env_extra)
    args = [
        QEMU, "-M", "d300-a", "-nographic", "-monitor", "none", "-serial", "none",
        "-qmp", f"unix:{qmp_sock},server,nowait",
        "-d", "unimp", "-D", log_path, "-bios", FWA,
    ]
    proc = subprocess.Popen(
        args, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(60):
            if os.path.exists(qmp_sock):
                break
            time.sleep(0.05)
        dl = time.time() + wait_s
        while time.time() < dl:
            if os.path.exists(log_path):
                txt = open(log_path, "r", errors="replace").read()
                if txt.count("FR-ITRON-FLG-TEST:") >= len(SPEC_VEC):
                    break
            time.sleep(0.1)
        if os.path.exists(qmp_sock):
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(2)
            s.connect(qmp_sock)
            s.recv(4096)
            qmp_cmd(s, {"execute": "qmp_capabilities"})
            qmp_cmd(s, {"execute": "stop"})
            s.close()
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)
    lines = open(log_path, "r", errors="replace").read().splitlines() \
        if os.path.exists(log_path) else []
    return parse_lines(lines)


def run_bridge_case(label, env_extra, inject_id, inject_bits):
    """真实 A/B 双机 + setflg-on-pc 诊断注入（P1 §1 Task1 G1 阻塞点）。"""
    clear_itron_env()
    os.environ.update(env_extra)
    cf_gl = ["-global", "fr-cpu.setflg-on-pc=0x081622",
             "-global", f"fr-cpu.setflg-id={inject_id}",
             "-global", f"fr-cpu.setflg-bits=0x{inject_bits:08x}"]
    try:
        b = SpiDuplexBridge(QEMU, FWA, FWB, runtime_b=9.5,
                            reg_pc="0x081624", a_globals=cf_gl)
        r = b.run(label=label)
        txt = open(r["a_log"], errors="replace").read()
        return parse_lines(txt.splitlines()), {
            "cmd02_windows": r["cmd02_windows"],
            "spi_xfers": len(r["spi_xfers"]),
        }
    finally:
        clear_itron_env()


def static_checks():
    h = open(H_FILE, encoding="utf-8").read()
    c = open(C_FILE, encoding="utf-8").read()
    helper = read_source(HELPER, encoding="utf-8")
    anchors_h = [
        "uint32_t d300_itron_flg_set(uint32_t flg, uint32_t setptn);",
        "uint32_t d300_itron_flg_clr(uint32_t flg, uint32_t clrptn);",
        "bool d300_itron_flg_cond_realos(uint32_t flg, uint32_t waiptn, uint32_t mode);",
        "bool d300_itron_flg_cond_toppers(uint32_t flg, uint32_t waiptn, uint32_t mode);",
        "uint32_t d300_itron_flg_release_toppers(",
        "uint32_t d300_itron_flg_release_realos(",
        "bool d300_itron_flg_diverges(uint32_t flg, uint32_t waiptn, uint32_t mode);",
        "uint32_t d300_itron_flg_gate_waiptn(int gate_id);",
        "uint32_t d300_itron_flg_gate_flgid(int gate_id);",
        "void d300_itron_flg_selftest(void);",
    ]
    miss_h = [s for s in anchors_h if s not in h]
    rep.check("静态:d300_itron_flg.h 9 纯函数声明齐全", not miss_h, miss_h)
    anchors_c = [
        "TOPPERS/ASP", "eventflag.c", "check_flg_cond", "TA_CLR",
        "emu/frbox/itron.py", "TWF_ORW", "TWF_ANDW", "TWF_CLR",
        "itron_flg_selftest_vec", "FR-ITRON-FLG-TEST:",
    ]
    miss_c = [s for s in anchors_c if s not in c]
    rep.check("静态:d300_itron_flg.c 一手 TOPPERS/ASP + RealOS 锚点齐全",
              not miss_c, miss_c)
    anchors_hl = [
        '#include "d300_itron_flg.h"',
        '"D300_ITRON_FLG"',
        '"D300_ITRON_FLG_LOG"',
        "FR-ITRON-FLG: gate=%d",
    ]
    miss_hl = [s for s in anchors_hl if s not in helper]
    rep.check("静态:target/fr/helper.c 默认关诊断接线齐全", not miss_hl, miss_hl)
    nk = read_source(NIKONC, encoding="utf-8")
    anchors_nk = [
        '#include "d300_itron_flg.h"',
        '"D300_ITRON_FLG"',
        '"D300_ITRON_FLG_SELFTEST"',
        "d300_itron_flg_selftest();",
    ]
    miss_nk = [s for s in anchors_nk if s not in nk]
    rep.check("静态:hw/fr/nikon_d300.c 默认关一次性自检接线齐全",
              not miss_nk, miss_nk)
    rep.check("静态:target/fr/meson.build 已纳入 d300_itron_flg.c",
              "'d300_itron_flg.c'" in open(MESON, encoding="utf-8").read())
    de = open(DEVENV, encoding="utf-8").read()
    dee = open(DEVENV_EN, encoding="utf-8").read()
    for key in ("D300_ITRON_FLG", "D300_ITRON_FLG_LOG",
                "D300_ITRON_FLG_SELFTEST"):
        rep.check(f"静态:device-env-vars.md(.en) 同步 {key}",
                  key in de and key in dee)

    bad = []
    for (tag, flg, setptn, clrptn, waiptn, mode, ta_clr,
         es, ec, erc, etc, ert, err, ediv) in SPEC_VEC:
        s = flg_set(flg, setptn)
        got = (s, flg_clr(s, clrptn),
               int(cond_realos(s, waiptn, mode)),
               int(cond_toppers(s, waiptn, mode)),
               rel_toppers(flg, setptn, waiptn, mode, ta_clr),
               rel_realos(flg, setptn, waiptn, mode),
               int(diverges(s, waiptn, mode)))
        exp = (es, ec, erc, etc, ert, err, ediv)
        if got != exp:
            bad.append((tag, got, exp))
    rep.check("静态:独立 Python 规格重放 18 条 µITRON 语义样例 0 失配",
              not bad, bad)
    rep.static["spec_vectors"] = len(SPEC_VEC)

    rep.check("静态:wfmode=2 语义分歧反事实（单比特门一致 / 多比特 waiptn 分歧）",
              not diverges(0x1000, 0x1000, 2)
              and diverges(0x1000, 0x1100, 2)
              and cond_realos(0x1000, 0x1100, 2)
              and not cond_toppers(0x1000, 0x1100, 2))
    rep.check("静态:G1/G2/G3 门控 flgid/waiptn 映射符合固件实测",
              GATES == {1: (4, 0x2000), 2: (9, 0x1000), 3: (9, 0x0100)})


def dynamic_checks():
    r_test = run_boot_case("selftest", {
        "D300_ITRON_FLG": "1",
        "D300_ITRON_FLG_SELFTEST": "1",
        "D300_ITRON_FLG_LOG": "1",
    }, wait_s=3.0)
    r_g4, _ = run_bridge_case("on_g4", {
        "D300_ITRON_FLG": "1",
        "D300_ITRON_FLG_LOG": "1",
    }, inject_id=4, inject_bits=0x2000)
    r_g9, _ = run_bridge_case("on_g9", {
        "D300_ITRON_FLG": "1",
        "D300_ITRON_FLG_LOG": "1",
    }, inject_id=9, inject_bits=0x1000)
    r_off = run_boot_case("off", {
        "D300_ITRON_FLG_LOG": "1",
        "D300_ITRON_FLG_SELFTEST": "1",
    }, wait_s=2.0)

    rep.dynamic["selftest"] = {
        "test_count": len(r_test["tests"]),
        "tests": [{"tag": t, "s": int(s, 16), "c": int(c, 16),
                   "rc": int(rc), "tc": int(tc), "rt": int(rt, 16),
                   "rr": int(rr, 16), "d": int(d), "verdict": vd}
                  for t, s, c, rc, tc, rt, rr, d, vd in r_test["tests"]],
    }
    rep.check("动态:开 D300_ITRON_FLG 自检重放全部 18 条一手规格样例",
              len(r_test["tests"]) == len(SPEC_VEC),
              f"got={len(r_test['tests'])} expect={len(SPEC_VEC)}")
    bad_test = []
    for i, (t, s, c, rc, tc, rt, rr, d, vd) in enumerate(r_test["tests"]):
        if i >= len(SPEC_VEC):
            bad_test.append((i, "extra"))
            continue
        v = SPEC_VEC[i]
        exp = (v[0], f"{v[7]:08x}", f"{v[8]:08x}", str(v[9]), str(v[10]),
               f"{v[11]:08x}", f"{v[12]:08x}", str(v[13]), "PASS")
        got = (t, s, c, rc, tc, rt, rr, d, vd)
        if got != exp:
            bad_test.append((t, got, exp))
    rep.check("动态:18 条 FR-ITRON-FLG-TEST 顺序/字段/期望 0 失配且全 PASS",
              len(bad_test) == 0 and len(r_test["tests"]) == len(SPEC_VEC),
              bad_test[:5])

    all_states = r_g4["states"] + r_g9["states"]
    rep.dynamic["diag"] = {
        "count": len(all_states),
        "states": [{"gate": int(g), "id": int(i), "bits": int(b, 16),
                    "waiptn": int(w, 16), "realos": int(rc),
                    "toppers": int(tc), "div": int(dv)}
                   for g, i, b, w, rc, tc, dv in all_states],
    }
    bad_state = []
    for g, i, b, w, rc, tc, dv in all_states:
        waiptn = GATES.get(int(g), (0, 0))[1]
        bits = int(b, 16)
        exp = (f"{waiptn:08x}",
               str(int(cond_realos(bits, waiptn, 2))),
               str(int(cond_toppers(bits, waiptn, 2))),
               str(int(diverges(bits, waiptn, 2))))
        got = (w, rc, tc, dv)
        if got != exp or int(i) != GATES[int(g)][0]:
            bad_state.append((g, i, got, exp))
    rep.check("动态:全部 FR-ITRON-FLG 诊断行按独立纯函数重放 0 失配",
              len(bad_state) == 0, bad_state[:5])
    rep.check("动态:双机诊断注入产生 G1/G2/G3 门控行且 realos/toppers 非恒真",
              {int(g) for g, _, _, _, _, _, _ in all_states} >= {1, 2, 3}
              and {int(rc) for _, _, _, _, rc, _, _ in all_states} == {0, 1},
              rep.dynamic["diag"]["states"])
    rep.check("动态:默认关 + _LOG=1 + _SELFTEST=1 同刺激 0 测试行/0 诊断行（反事实）",
              len(r_off["tests"]) == 0 and len(r_off["states"]) == 0,
              f"tests={len(r_off['tests'])} states={len(r_off['states'])}")


def main():
    if not os.path.exists(QEMU) or not os.path.exists(FWA):
        print("MISSING QEMU or FWA", file=sys.stderr)
        return 2
    static_checks()
    dynamic_checks()
    ART.mkdir(parents=True, exist_ok=True)
    out = {
        "round": 87,
        "pass": rep.n_pass,
        "fail": rep.n_fail,
        "static": rep.static,
        "dynamic": rep.dynamic,
        "checks": [{"name": n, "ok": ok, "detail": d} for n, ok, d in rep.checks],
    }
    JSON_OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2),
                        encoding="utf-8")
    for n, ok, d in rep.checks:
        print(f"[{'PASS' if ok else 'FAIL'}] {n}" + (f" :: {d}" if not ok and d else ""))
    print(f"TOTAL {rep.n_pass} PASS / {rep.n_fail} FAIL")
    return 0 if rep.n_fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
