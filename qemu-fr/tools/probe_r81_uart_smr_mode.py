#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r81_uart_smr_mode.py — Round 81:
依据 docs/d300-open-source-references.md §1 第一梯队 Cypress/Infineon
MB91610 Series FR80 Hardware Manual（CM71-10148 / 002-04478 Rev.*A）
Ch.24 §24.4.2 Table 24-6，落地 A-CPU UART1 SMR 工作模式/时钟/位序解码的
默认关纯函数模型（D300_A_UART_SMR_MODE=1，默认 SMR 写路径逐字节零改动）。

一手规格点：
  - MD2MD1MD0 = 000/001/010/100 → mode 0 异步普通 / 1 异步多机 /
    2 时钟同步 / 4 I²C；011/101/110/111 禁止。
  - 同步类 mode 2/4；异步 mode 0/1 固定 LSB first；
    仅 mode 2 下 BDS=1 选 MSB first；SCKE 仅 mode 2 输出时钟；SOE 独立于模式。

静态核验：C/H 锚点、接线与 meson、中英 env 文档同步、纯函数 30 样例重放、
模式合法性与 BDS/SCKE 模式门控非恒真反事实。
动态核验（真实 d300-a QEMU）：
  1) D300_A_UART_SMR_MODE=1 + _SELFTEST=1：经真实纯函数重放 30 条手册样例；
  2) D300_A_UART_SMR_MODE=1 + _LOG=1：客户机自然写 SMR=0x4F 触发 SMR-MODE
     行，逐行按纯函数重放 0 失配，并核对 mode=2/valid=1/sync=1/msb=1/clk=1/oe=1；
  3) 默认关 + _LOG=1 + 同刺激：0 条 SMR-MODE（默认路径零改动反事实）。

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
from fr_src_view import read_source  # Round 265 split-module source view

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
QEMU = os.environ.get("QEMU", str(Path.home() / "qemu" / "build-fr" / "qemu-system-fr"))
FWA = os.path.join(REPO, "data", "A3000111.bin")
SMRC = os.path.join(REPO, "qemu-fr", "hw", "fr", "d300_uart_smr.c")
SMRH = os.path.join(REPO, "qemu-fr", "hw", "fr", "d300_uart_smr.h")
NIKONC = os.path.join(REPO, "qemu-fr", "hw", "fr", "nikon_d300.c")
MESON = os.path.join(REPO, "qemu-fr", "hw", "fr", "meson.build")
DEVENV = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.md")
DEVENV_EN = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.en.md")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r81_uart_smr_mode"
JSON_OUT = ART / "r81_uart_smr_mode.json"

TEST_RE = re.compile(
    r"FR-UART-SMR-TEST: (\S+) smr=0x([0-9a-fA-F]{2}) "
    r"got=0x([0-9a-fA-F]{2}) expect=0x([0-9a-fA-F]{2}) (PASS|FAIL)"
)
MODE_RE = re.compile(
    r"FR-A-UART\[0x([0-9a-fA-F]{5})\]: SMR-MODE smr=0x([0-9a-fA-F]{2}) "
    r"mode=(\d+) valid=(\d+) sync=(\d+) msb=(\d+) clk=(\d+) oe=(\d+)"
)

# 顺序与 d300_uart_smr.c 的 smr_selftest_vec 一致
# (tag, op, smr, expect); op: 0=mode, 1=mode_valid, 2=sync,
# 3=msb_first, 4=clk_out, 5=out_en
MANUAL_VEC = [
    ("mode0_async_normal",  0, 0x00, 0),
    ("mode1_multiproc",     0, 0x20, 1),
    ("mode2_sync",          0, 0x4F, 2),
    ("mode3_prohibited",    0, 0x60, 3),
    ("mode4_i2c",           0, 0x80, 4),
    ("mode5_prohibited",    0, 0xA0, 5),
    ("mode6_prohibited",    0, 0xC0, 6),
    ("mode7_prohibited",    0, 0xE0, 7),
    ("valid_mode0",         1, 0x00, 1),
    ("valid_mode1",         1, 0x20, 1),
    ("valid_mode2",         1, 0x4F, 1),
    ("valid_mode4",         1, 0x80, 1),
    ("invalid_mode3",       1, 0x60, 0),
    ("invalid_mode5",       1, 0xA0, 0),
    ("invalid_mode6",       1, 0xC0, 0),
    ("invalid_mode7",       1, 0xE0, 0),
    ("sync_mode2",          2, 0x4F, 1),
    ("sync_mode4",          2, 0x80, 1),
    ("sync_mode0_no",       2, 0x00, 0),
    ("sync_mode1_no",       2, 0x20, 0),
    ("msb_mode2_bds1",      3, 0x4F, 1),
    ("lsb_mode2_bds0",      3, 0x4B, 0),
    ("lsb_mode0_bds1_no",   3, 0x0F, 0),
    ("lsb_mode1_bds1_no",   3, 0x2F, 0),
    ("msb_mode4_bds1_no",   3, 0x8F, 0),
    ("clk_mode2_scke1",     4, 0x4F, 1),
    ("clk_mode2_scke0",     4, 0x4D, 0),
    ("clk_mode0_scke1_no",  4, 0x0F, 0),
    ("oe_1",                5, 0x4F, 1),
    ("oe_0",                5, 0x4E, 0),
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


def smr_mode(smr):
    return (smr & 0xE0) >> 5


def mode_valid(mode):
    return mode in (0, 1, 2, 4)


def sync(mode):
    return mode in (2, 4)


def msb_first(smr):
    return smr_mode(smr) == 2 and (smr & 0x04) != 0


def clk_out(smr):
    return smr_mode(smr) == 2 and (smr & 0x02) != 0


def out_en(smr):
    return (smr & 0x01) != 0


def pure(op, smr):
    m = smr_mode(smr)
    if op == 0:
        return m
    if op == 1:
        return int(mode_valid(m))
    if op == 2:
        return int(sync(m))
    if op == 3:
        return int(msb_first(smr))
    if op == 4:
        return int(clk_out(smr))
    return int(out_en(smr))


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


def run_case(label, env_extra, wait_s=4.0):
    tmp = tempfile.mkdtemp(prefix=f"probe_r81_{label}_")
    qmp_sock = os.path.join(tmp, "qmp.sock")
    log_path = os.path.join(tmp, "qemu.log")
    env = os.environ.copy()
    env.update({
        "D300_A_TICK": "1", "D300_TIMER_VEC": "0x3f", "D300_TIMER_LVL": "1",
        "D300_TIMER_MS": "2", "D300_TIMER_MAX": "50",
        "D300_A_ADC": "1", "D300_A_CLZ": "1", "D300_A_AF": "1",
        "D300_A_UART": "1", "D300_A_UART1": "1",
        "D300_A_UART3": "1", "D300_A_UART3_IRQ": "1",
        "D300_A_UART_BGR_TIMING": "1",
    })
    for k in ("D300_A_UART_SMR_MODE", "D300_A_UART_SMR_MODE_LOG",
              "D300_A_UART_SMR_MODE_SELFTEST"):
        env.pop(k, None)
    env.update(env_extra)
    proc = subprocess.Popen(
        [QEMU, "-M", "d300-a", "-nographic", "-monitor", "none", "-serial", "none",
         "-qmp", f"unix:{qmp_sock},server,nowait",
         "-d", "unimp", "-D", log_path, "-bios", FWA],
        env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(60):
            if os.path.exists(qmp_sock):
                break
            time.sleep(0.05)
        dl = time.time() + wait_s
        while time.time() < dl:
            if os.path.exists(log_path):
                txt = open(log_path, "r", errors="replace").read()
                if label == "selftest" and txt.count("FR-UART-SMR-TEST:") >= len(MANUAL_VEC):
                    break
                if label == "on" and txt.count("SMR-MODE ") >= 3:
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
    tests = [TEST_RE.match(l.strip()).groups() for l in lines if TEST_RE.match(l.strip())]
    modes = [MODE_RE.search(l.strip()).groups() for l in lines if MODE_RE.search(l.strip())]
    return {"lines": lines, "tests": tests, "modes": modes}


def static_checks():
    c = open(SMRC, encoding="utf-8").read()
    h = open(SMRH, encoding="utf-8").read()
    anchors_h = [
        "#define D300_UART_SMR_MD_MASK 0xE0u",
        "#define D300_UART_SMR_BDS     0x04u",
        "#define D300_UART_SMR_SCKE    0x02u",
        "#define D300_UART_SMR_SOE     0x01u",
    ]
    miss_h = [s for s in anchors_h if s not in h]
    rep.check("静态:d300_uart_smr.h SMR 位定义齐全", not miss_h, miss_h)
    anchors_c = [
        "int d300_uart_smr_mode(uint8_t smr)",
        "bool d300_uart_smr_mode_valid(int mode)",
        "bool d300_uart_smr_sync(int mode)",
        "bool d300_uart_smr_msb_first(uint8_t smr)",
        "bool d300_uart_smr_clk_out(uint8_t smr)",
        "bool d300_uart_smr_out_en(uint8_t smr)",
        "static const SmrVec smr_selftest_vec[]",
        "void d300_uart_smr_selftest(void)",
        "FR-UART-SMR-TEST:",
        "MB91610",
    ]
    miss = [s for s in anchors_c if s not in c]
    rep.check("静态:d300_uart_smr.c 一手 Table 24-6 锚点与 6 纯函数齐全", not miss, miss)
    rep.check("静态:d300_uart_smr.h 函数声明齐全",
              all(k in h for k in ("d300_uart_smr_msb_first", "d300_uart_smr_selftest")))
    n = read_source(NIKONC, encoding="utf-8")
    anchors_n = [
        'u->smr_mode = d300_env_on("D300_A_UART_SMR_MODE");',
        "SMR-MODE smr=0x%02x",
        "d300_uart_smr_msb_first(smr)",
        'd300_env_on("D300_A_UART_SMR_MODE")',
        "d300_uart_smr_selftest();",
    ]
    miss_n = [s for s in anchors_n if s not in n]
    rep.check("静态:nikon_d300.c A-CPU UART 默认关 SMR 解码接线齐全", not miss_n, miss_n)
    rep.check("静态:hw/fr/meson.build 已纳入 d300_uart_smr.c",
              "'d300_uart_smr.c'" in open(MESON, encoding="utf-8").read())
    de = open(DEVENV, encoding="utf-8").read()
    dee = open(DEVENV_EN, encoding="utf-8").read()
    for key in ("D300_A_UART_SMR_MODE", "D300_A_UART_SMR_MODE_LOG",
                "D300_A_UART_SMR_MODE_SELFTEST"):
        rep.check(f"静态:device-env-vars.md(.en) 同步 {key}", key in de and key in dee)

    bad = []
    for tag, op, smr, expect in MANUAL_VEC:
        got = pure(op, smr)
        if got != expect:
            bad.append((tag, got, expect))
    rep.check("静态:纯函数重放 30 条 FR80 手册样例 0 失配", not bad, bad)
    rep.static["manual_vectors"] = len(MANUAL_VEC)

    rep.check("静态:模式 0/1/2/4 合法、3/5/6/7 禁止（非恒真）",
              [int(mode_valid(m)) for m in range(8)] == [1, 1, 1, 0, 1, 0, 0, 0])
    rep.check("静态:BDS 仅 mode 2 生效，异步模式固定 LSB first（反事实）",
              msb_first(0x4F) and not msb_first(0x4B)
              and not msb_first(0x0F) and not msb_first(0x2F)
              and not msb_first(0x8F))
    rep.check("静态:SCKE 仅 mode 2 输出时钟、SOE 独立于模式（反事实）",
              clk_out(0x4F) and not clk_out(0x4D) and not clk_out(0x0F)
              and out_en(0x4F) and not out_en(0x4E) and out_en(0x00 | 0x01))


def dynamic_checks():
    r_test = run_case("selftest", {
        "D300_A_UART_SMR_MODE": "1",
        "D300_A_UART_SMR_MODE_SELFTEST": "1",
        "D300_A_UART_SMR_MODE_LOG": "1",
    }, wait_s=2.5)
    r_on = run_case("on", {
        "D300_A_UART_SMR_MODE": "1",
        "D300_A_UART_SMR_MODE_LOG": "1",
    }, wait_s=4.0)
    r_off = run_case("off", {"D300_A_UART_SMR_MODE_LOG": "1"}, wait_s=3.0)

    rep.dynamic["selftest"] = {
        "test_count": len(r_test["tests"]),
        "tests": [{"tag": t, "smr": int(s, 16), "got": int(g, 16),
                   "expect": int(x, 16), "verdict": vd}
                  for t, s, g, x, vd in r_test["tests"]],
    }
    rep.check("动态:开 D300_A_UART_SMR_MODE 自检重放全部 30 条手册样例",
              len(r_test["tests"]) == len(MANUAL_VEC),
              f"got={len(r_test['tests'])} expect={len(MANUAL_VEC)}")
    bad = [(t, g, x, vd) for t, s, g, x, vd in r_test["tests"]
           if int(g, 16) != int(x, 16) or vd != "PASS"]
    rep.check("动态:30 条 FR-UART-SMR-TEST 经真实纯函数 0 失配", not bad, bad[:5])
    exp = [(tag, f"{smr:02x}", f"{expect:02x}") for tag, op, smr, expect in MANUAL_VEC]
    got = [(t, s, x) for t, s, g, x, vd in r_test["tests"]]
    rep.check("动态:每条 tag/smr/expect 与手册样例表一致", got == exp)

    modes = r_on["modes"]
    rep.dynamic["on"] = {
        "mode_count": len(modes),
        "samples": [{"base": b, "smr": int(s, 16), "mode": int(m), "valid": int(v),
                     "sync": int(sy), "msb": int(msb), "clk": int(clk), "oe": int(oe)}
                    for b, s, m, v, sy, msb, clk, oe in modes[:20]],
    }
    rep.check("动态:客户机自然写 SMR(+0x03) 触发 SMR-MODE 行",
              len(modes) >= 1, f"mode_count={len(modes)}")

    bad_seq = []
    for b, s, m, v, sy, msb, clk, oe in modes:
        smr = int(s, 16)
        exp_t = (smr_mode(smr), int(mode_valid(smr_mode(smr))),
                 int(sync(smr_mode(smr))), int(msb_first(smr)),
                 int(clk_out(smr)), int(out_en(smr)))
        if (int(m), int(v), int(sy), int(msb), int(clk), int(oe)) != exp_t:
            bad_seq.append((b, s, m, v, sy, msb, clk, oe, exp_t))
    rep.check("动态:全部 SMR-MODE 行按 FR80 纯函数重放 0 失配",
              not bad_seq and len(modes) >= 1, bad_seq[:3])

    guest = [x for x in modes if x[0] == "00080" and int(x[1], 16) == 0x4F]
    rep.check("动态:客户机真实 SMR=0x4F 解码为 mode2/同步/MSB first/SCKE/SOE 置位",
              len(guest) >= 1
              and all((int(x[2]), int(x[3]), int(x[4]), int(x[5]), int(x[6]), int(x[7]))
                      == (2, 1, 1, 1, 1, 1) for x in guest),
              guest[:2])

    off_all = [l for l in r_off["lines"] if "SMR-MODE " in l]
    rep.dynamic["off"] = {"smr_mode_lines": off_all[:5]}
    rep.check("动态:默认关组 0 条 SMR-MODE（默认 SMR 写路径逐字节零改动）",
              len(off_all) == 0, off_all[:3])


def main():
    for p in (QEMU, FWA):
        if not os.path.exists(p):
            print(f"缺少 QEMU/固件: {p}", file=sys.stderr)
            return 2
    static_checks()
    dynamic_checks()
    ART.mkdir(parents=True, exist_ok=True)
    data = {
        "round": 81,
        "topic": "FR80 MB91610 UART SMR operating mode / clock / bit order decoder",
        "spec": "MB91610 FR80 Hardware Manual Ch.24 §24.4.2 Table 24-6",
        "pass": rep.n_pass,
        "fail": rep.n_fail,
        "static": rep.static,
        "dynamic": rep.dynamic,
        "checks": [{"name": n, "ok": ok, "detail": d} for n, ok, d in rep.checks],
    }
    JSON_OUT.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"probe_r81_uart_smr_mode: {rep.n_pass} PASS / {rep.n_fail} FAIL")
    for n, ok, d in rep.checks:
        if not ok:
            print(f"  FAIL {n}: {d[:300]}")
    print(f"artifact: {JSON_OUT}")
    return 0 if rep.n_fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
