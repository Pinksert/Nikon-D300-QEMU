#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r102_uart_sync_mode2.py — Round 102:
依据 docs/d300-open-source-references.md §1 第一梯队 Cypress/Infineon
MB91610 Series FR80 Hardware Manual（CM71-10148 / 002-04478 Rev.*A）
Ch.24 §24.4.2 Table 24-6（SMR:MD2MD1MD0=010 时钟同步、BDS 位序、SCKE 时钟输出、
SOE 输出使能）、§24.4.4 Table 24-8（ESCR:L2L1L0 数据位宽、INV 反相 NRZ）、
§24.5.2 时钟同步模式传输，落地 A-CPU UART1 时钟同步 mode 2 位串行移位编解码
与 SCKE/SOE/BDS 门控默认关纯函数模型（D300_A_UART_SYNC=1）。

闭环 Round 81/84 §4 遗留「BDS/SCKE 未落到逐位波形引擎、mode 2 主从切换未建模」
边界，直接服务 P1 §1 A↔B IPC 链路（客户机 UART1 SMR=0x4F 即 mode 2 时钟同步）。
与 Round 84/85 异步 NRZ 引擎的关键区别：mode 2 帧无起始/停止/校验位，仅含
5..9 位数据，主控 SCKE=1 输出 SCK 脉冲数 = 帧位数。

静态核验：C/H 锚点、接线与 meson、中英 env 文档同步、19 条手册/固件样例独立
Python 规格重放 0 失配、BDS/INV/SCKE/SOE/模式/宽度正反事实非恒真。
动态核验（真实 d300-a QEMU）：
  1) D300_A_UART_SYNC=1 + _SELFTEST=1：19 条 FR-UART-SYNC-TEST 经真实纯函数重放；
  2) D300_A_UART_SYNC=1 + _LOG=1：客户机自然写 UART1 TDR 触发 SYNC-STATE 行，
     逐行按独立纯函数重放 0 失配，data/seq 多值非恒真；
  3) 默认关 + _LOG=1 + 同刺激：0 条 SYNC-STATE（默认路径零改动反事实）。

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
SYNCC = os.path.join(REPO, "qemu-fr", "hw", "fr", "d300_uart_sync.c")
SYNCH = os.path.join(REPO, "qemu-fr", "hw", "fr", "d300_uart_sync.h")
NIKONC = os.path.join(REPO, "qemu-fr", "hw", "fr", "nikon_d300.c")
MESON = os.path.join(REPO, "qemu-fr", "hw", "fr", "meson.build")
DEVENV = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.md")
DEVENV_EN = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.en.md")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r102_uart_sync_mode2"
JSON_OUT = ART / "r102_uart_sync_mode2.json"

TEST_RE = re.compile(
    r"FR-UART-SYNC-TEST: (\S+) smr=0x([0-9a-fA-F]{2}) "
    r"escr=0x([0-9a-fA-F]{2}) data=0x([0-9a-fA-F]{2}) "
    r"role=(-?\d+) bits=(\d+) sck=(\d+) seq=(\S+) "
    r"dec=0x([0-9a-fA-F]{2}) (PASS|FAIL)"
)
STATE_RE = re.compile(
    r"FR-A-UART\[0x([0-9a-fA-F]{5})\]: SYNC-STATE "
    r"smr=0x([0-9a-fA-F]{2}) escr=0x([0-9a-fA-F]{2}) "
    r"data=0x([0-9a-fA-F]{2}) role=(-?\d+) active=(\d+) "
    r"bits=(\d+) sck=(\d+) seq=\[([01]*|-)\]"
)

# 顺序与 d300_uart_sync.c 的 sync_selftest_vec 一致
# (tag, smr, escr, data, role, bits, sck, seq)
MANUAL_VEC = [
    ("fw_smr4f_data00",      0x4F, 0x00, 0x00,  1, 8, 8, "00000000"),
    ("fw_smr4f_data03",      0x4F, 0x00, 0x03,  1, 8, 8, "00000011"),
    ("fw_smr4f_data05",      0x4F, 0x00, 0x05,  1, 8, 8, "00000101"),
    ("fw_smr4f_dataa5",      0x4F, 0x00, 0xA5,  1, 8, 8, "10100101"),
    ("fw_smr4f_datab4",      0x4F, 0x00, 0xB4,  1, 8, 8, "10110100"),
    ("bds0_lsb_datab4",      0x4B, 0x00, 0xB4,  1, 8, 8, "00101101"),
    ("bds0_lsb_data03",      0x4B, 0x00, 0x03,  1, 8, 8, "11000000"),
    ("slave_scke0_dataa5",   0x4D, 0x00, 0xA5,  0, 8, 0, "10100101"),
    ("soe0_data05",          0x4E, 0x00, 0x05,  1, 8, 8, "00000101"),
    ("inv1_dataa5",          0x4F, 0x20, 0xA5,  1, 8, 8, "01011010"),
    ("inv1_bds0_data03",     0x4B, 0x20, 0x03,  1, 8, 8, "00111111"),
    ("len5_data1f",          0x4F, 0x01, 0x1F,  1, 5, 5, "11111"),
    ("len6_data2a",          0x4F, 0x02, 0x2A,  1, 6, 6, "101010"),
    ("len7_data55",          0x4F, 0x03, 0x55,  1, 7, 7, "1010101"),
    ("len9_data1ff",         0x4F, 0x04, 0xFF,  1, 9, 9, "011111111"),
    ("len_bad_101",          0x4F, 0x05, 0xFF,  1, 0, 0, "-"),
    ("mode0_async_no",       0x0F, 0x00, 0xA5, -1, 0, 0, "-"),
    ("mode1_async_no",       0x2F, 0x00, 0xA5, -1, 0, 0, "-"),
    ("mode4_i2c_no",         0x8F, 0x00, 0xA5, -1, 0, 0, "-"),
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


# 独立 Python 规格重放（依据 FR80 MB91610 Table 24-6/24-8 与 §24.5.2，
# 不调用 C 代码），用于交叉核验 C 纯函数与客户机自然 SYNC-STATE 行。
def smr_mode(smr):
    return (smr & 0xE0) >> 5


def data_bits(escr):
    return (8, 5, 6, 7, 9, 0, 0, 0)[escr & 0x07]


def sync_role(smr):
    return -1 if smr_mode(smr) != 2 else (1 if smr & 0x02 else 0)


def tx_active(smr):
    return smr_mode(smr) == 2 and (smr & 0x01) != 0


def frame_bits(smr, escr):
    return data_bits(escr) if smr_mode(smr) == 2 else 0


def sck_pulses(smr, escr):
    return frame_bits(smr, escr) if sync_role(smr) == 1 else 0


def msb_first(smr):
    return smr_mode(smr) == 2 and (smr & 0x04) != 0


def sync_bit(smr, escr, data, idx):
    n = frame_bits(smr, escr)
    if n <= 0 or idx < 0 or idx >= n:
        return 0
    shift = (n - 1 - idx) if msb_first(smr) else idx
    bit = (data >> shift) & 1
    return bit ^ (1 if escr & 0x20 else 0)


def sync_shift(smr, escr, data):
    n = frame_bits(smr, escr)
    if n <= 0:
        return ""
    return "".join("1" if sync_bit(smr, escr, data, i) else "0" for i in range(n))


def sync_sample(smr, escr, bits):
    n = frame_bits(smr, escr)
    if n <= 0 or len(bits) != n or any(c not in "01" for c in bits):
        return 0
    val = 0
    for i, c in enumerate(bits):
        bit = (1 if c == "1" else 0) ^ (1 if escr & 0x20 else 0)
        if bit:
            shift = (n - 1 - i) if msb_first(smr) else i
            val |= 1 << shift
    return val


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
    tmp = tempfile.mkdtemp(prefix=f"probe_r102_{label}_")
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
        "D300_A_UART_FIFO_FBYTE": "1",
        "D300_A_UART_FRAME_FMT": "1",
    })
    for k in ("D300_A_UART_SYNC", "D300_A_UART_SYNC_LOG",
              "D300_A_UART_SYNC_SELFTEST"):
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
                if label == "selftest" and txt.count("FR-UART-SYNC-TEST:") >= len(MANUAL_VEC):
                    break
                if label == "on" and txt.count("SYNC-STATE ") >= 8:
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
    states = [STATE_RE.search(l.strip()).groups() for l in lines if STATE_RE.search(l.strip())]
    return {"lines": lines, "tests": tests, "states": states}


def static_checks():
    c = open(SYNCC, encoding="utf-8").read()
    h = open(SYNCH, encoding="utf-8").read()
    anchors_h = [
        "bool d300_uart_sync_tx_active(uint8_t smr);",
        "int d300_uart_sync_role(uint8_t smr);",
        "int d300_uart_sync_frame_bits(uint8_t smr, uint8_t escr);",
        "int d300_uart_sync_sck_pulses(uint8_t smr, uint8_t escr);",
        "int d300_uart_sync_bit(uint8_t smr, uint8_t escr, uint8_t data, int idx);",
        "int d300_uart_sync_shift(uint8_t smr, uint8_t escr, uint8_t data,",
        "uint8_t d300_uart_sync_sample(uint8_t smr, uint8_t escr, const char *bits);",
        "int d300_uart_sync_selftest(void);",
    ]
    miss_h = [s for s in anchors_h if s not in h]
    rep.check("静态:d300_uart_sync.h 时钟同步纯函数声明齐全", not miss_h, miss_h)
    anchors_c = [
        "bool d300_uart_sync_tx_active(uint8_t smr)",
        "int d300_uart_sync_role(uint8_t smr)",
        "int d300_uart_sync_frame_bits(uint8_t smr, uint8_t escr)",
        "int d300_uart_sync_sck_pulses(uint8_t smr, uint8_t escr)",
        "int d300_uart_sync_bit(uint8_t smr, uint8_t escr, uint8_t data, int idx)",
        "int d300_uart_sync_shift(uint8_t smr, uint8_t escr, uint8_t data,",
        "uint8_t d300_uart_sync_sample(uint8_t smr, uint8_t escr, const char *bits)",
        "static const SyncVec sync_selftest_vec[]",
        "int d300_uart_sync_selftest(void)",
        "FR-UART-SYNC-TEST:",
        "Table 24-6",
        "Table 24-8",
        "§24.5.2",
        "MB91610",
    ]
    miss = [s for s in anchors_c if s not in c]
    rep.check("静态:d300_uart_sync.c 一手 Table 24-6/24-8/§24.5.2 锚点与 7 纯函数齐全",
              not miss, miss)
    n = read_source(NIKONC, encoding="utf-8")
    anchors_n = [
        '#include "d300_uart_sync.h"',
        'u->sync = d300_env_on("D300_A_UART_SYNC");',
        "SYNC-STATE smr=0x%02x",
        "d300_a_uart_sync_diag(u, b);",
        "d300_uart_sync_selftest();",
        'd300_env_on("D300_A_UART_SYNC_LOG")',
    ]
    miss_n = [s for s in anchors_n if s not in n]
    rep.check("静态:nikon_d300.c A-CPU UART 默认关 SYNC 接线齐全", not miss_n, miss_n)
    rep.check("静态:hw/fr/meson.build 已纳入 d300_uart_sync.c",
              "'d300_uart_sync.c'" in open(MESON, encoding="utf-8").read())
    de = open(DEVENV, encoding="utf-8").read()
    dee = open(DEVENV_EN, encoding="utf-8").read()
    for key in ("D300_A_UART_SYNC", "D300_A_UART_SYNC_LOG",
                "D300_A_UART_SYNC_SELFTEST"):
        rep.check(f"静态:device-env-vars.md(.en) 同步 {key}",
                  key in de and key in dee)

    bad = []
    for tag, smr, escr, data, role, bits, sck, seq in MANUAL_VEC:
        got_seq = sync_shift(smr, escr, data) or "-"
        got = (sync_role(smr), frame_bits(smr, escr), sck_pulses(smr, escr), got_seq)
        want = (role, bits, sck, seq)
        if got != want:
            bad.append((tag, got, want))
    rep.check("静态:独立 Python 规格重放 19 条 FR80 时钟同步样例 0 失配",
              not bad, bad)
    rep.static["manual_vectors"] = len(MANUAL_VEC)

    rep.check("静态:BDS 位序在 0xB4 非回文数据上产生不同移出串（反事实非恒真）",
              sync_shift(0x4F, 0x00, 0xB4) == "10110100"
              and sync_shift(0x4B, 0x00, 0xB4) == "00101101"
              and sync_sample(0x4F, 0x00, "10110100") == 0xB4
              and sync_sample(0x4B, 0x00, "00101101") == 0xB4)
    rep.check("静态:ESCR:INV 逐位反相且采样正确去极性（非恒真）",
              sync_shift(0x4F, 0x20, 0xA5) == "01011010"
              and sync_sample(0x4F, 0x20, "01011010") == 0xA5)
    rep.check("静态:SCKE 主控输出帧位数个 SCK 脉冲、从属为 0（非恒真）",
              sck_pulses(0x4F, 0x00) == 8 and sck_pulses(0x4D, 0x00) == 0
              and sync_role(0x4F) == 1 and sync_role(0x4D) == 0
              and sync_role(0x0F) == -1)
    rep.check("静态:SOE 仅门控 TX 引脚、不门控接收移位采样（非恒真）",
              tx_active(0x4F) and not tx_active(0x4E)
              and sync_sample(0x4E, 0x00, "00000101") == 0x05)
    rep.check("静态:仅 mode2 构成时钟同步帧，异步/I2C/非法宽度/长度不符返回 0（反事实）",
              frame_bits(0x0F, 0x00) == 0 and frame_bits(0x2F, 0x00) == 0
              and frame_bits(0x8F, 0x00) == 0 and frame_bits(0x4F, 0x05) == 0
              and [frame_bits(0x4F, x) for x in range(5)] == [8, 5, 6, 7, 9]
              and sync_sample(0x4F, 0x00, "1010") == 0)


def dynamic_checks():
    r_test = run_case("selftest", {
        "D300_A_UART_SYNC": "1",
        "D300_A_UART_SYNC_SELFTEST": "1",
        "D300_A_UART_SYNC_LOG": "1",
    }, wait_s=2.5)
    r_on = run_case("on", {
        "D300_A_UART_SYNC": "1",
        "D300_A_UART_SYNC_LOG": "1",
    }, wait_s=4.5)
    r_off = run_case("off", {"D300_A_UART_SYNC_LOG": "1"}, wait_s=3.0)

    rep.dynamic["selftest"] = {
        "test_count": len(r_test["tests"]),
        "tests": [{"tag": t, "smr": int(s, 16), "escr": int(e, 16),
                   "data": int(d, 16), "role": int(ro), "bits": int(bi),
                   "sck": int(sc), "seq": sq, "dec": int(dec, 16),
                   "verdict": vd}
                  for t, s, e, d, ro, bi, sc, sq, dec, vd in r_test["tests"]],
    }
    rep.check("动态:开 D300_A_UART_SYNC 自检重放全部 19 条手册/固件样例",
              len(r_test["tests"]) == len(MANUAL_VEC),
              f"got={len(r_test['tests'])} expect={len(MANUAL_VEC)}")
    bad = [(t, s, e, d, ro, bi, sc, sq, dec, vd)
           for t, s, e, d, ro, bi, sc, sq, dec, vd in r_test["tests"]
           if vd != "PASS"
           or (t, int(s, 16), int(e, 16), int(d, 16), int(ro), int(bi), int(sc),
               sq) not in
           [(v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7]) for v in MANUAL_VEC]
           or (sq != "-" and int(dec, 16) != int(d, 16))]
    rep.check("动态:19 条 FR-UART-SYNC-TEST 经真实纯函数 0 失配且往返解码一致",
              not bad and len(r_test["tests"]) == len(MANUAL_VEC), bad[:5])

    states = r_on["states"]
    rep.dynamic["on"] = {
        "state_count": len(states),
        "samples": [{"base": b, "smr": int(s, 16), "escr": int(e, 16),
                     "data": int(d, 16), "role": int(ro), "active": int(ac),
                     "bits": int(bi), "sck": int(sc), "seq": sq}
                    for b, s, e, d, ro, ac, bi, sc, sq in states[:30]],
    }
    rep.check("动态:客户机自然写 UART1 TDR 触发 SYNC-STATE 行",
              len(states) >= 1, f"state_count={len(states)}")

    bad_seq = []
    for (b, s, e, d, ro, ac, bi, sc, sq) in states:
        smr, escr, data = int(s, 16), int(e, 16), int(d, 16)
        want_seq = sync_shift(smr, escr, data) or "-"
        want_row = (str(sync_role(smr)),
                    str(1 if tx_active(smr) else 0),
                    str(frame_bits(smr, escr)),
                    str(sck_pulses(smr, escr)), want_seq)
        got_row = (ro, ac, bi, sc, sq)
        if got_row != want_row:
            bad_seq.append((b, s, e, d, got_row, want_row))
    rep.check("动态:全部 SYNC-STATE 行按 FR80 时钟同步纯函数重放 0 失配",
              not bad_seq and len(states) >= 1, bad_seq[:3])

    smr_dist = sorted(set(int(x[1], 16) for x in states))
    escr_dist = sorted(set(int(x[2], 16) for x in states))
    data_dist = sorted(set(int(x[3], 16) for x in states))
    seq_dist = sorted(set(x[8] for x in states))
    rep.dynamic["on"].update({
        "smr_dist": smr_dist, "escr_dist": escr_dist,
        "data_dist": data_dist, "seq_dist_count": len(seq_dist),
        "role_values": sorted(set(int(x[4]) for x in states)),
        "bits_values": sorted(set(int(x[6]) for x in states)),
        "sck_values": sorted(set(int(x[7]) for x in states)),
    })
    rep.check("动态:客户机自然 TDR 数据多值非恒真",
              len(data_dist) >= 2, f"data_dist={data_dist[:16]}")
    rep.check("动态:客户机自然移出位串多值非恒真",
              len(seq_dist) >= 2, f"seq_dist_count={len(seq_dist)}")

    off_all = [l for l in r_off["lines"] if "SYNC-STATE " in l]
    rep.dynamic["off"] = {"sync_state_lines": off_all[:5]}
    rep.check("动态:默认关组 0 条 SYNC-STATE（默认 TDR 写路径逐字节零改动）",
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
        "round": 102,
        "topic": "FR80 MB91610 UART clock-synchronous mode 2 bit-serial shift codec / SCKE/SOE/BDS",
        "spec": "MB91610 FR80 Hardware Manual Ch.24 §24.4.2 Table 24-6 / §24.4.4 Table 24-8 / §24.5.2",
        "pass": rep.n_pass,
        "fail": rep.n_fail,
        "static": rep.static,
        "dynamic": rep.dynamic,
        "checks": [{"name": n, "ok": ok, "detail": d} for n, ok, d in rep.checks],
    }
    JSON_OUT.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n",
                        encoding="utf-8")
    for n, ok, d in rep.checks:
        if not ok:
            print(f"FAIL {n}: {d[:300]}")
    print(f"probe_r102_uart_sync_mode2.py: {rep.n_pass} PASS / {rep.n_fail} FAIL")
    print(f"artifact: {JSON_OUT}")
    return 0 if rep.n_fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
