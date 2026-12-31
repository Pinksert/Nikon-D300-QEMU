#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r245_uart1_sync_sck_fbyte.py — Round 245:
依据 docs/d300-open-source-references.md §1 第一梯队 Cypress/Infineon
MB91610 Series FR80 Hardware Manual（CM71-10148 / 002-04478 Rev.*A）
Ch.24 §24.4.2 Table 24-6 / §24.4.7–24.4.9 FCR1/FCR0/FBYTE1/FBYTE2 /
§24.5.2 CSIO operation，在 Round 102 单帧位串模型之上落地默认关
CSIO/FBYTE 帧预算与 SCK 脉冲/边沿诊断（D300_A_UART_SYNC_SCK=1）。

静态核验：H/C/meson/nikon 接线锚点与中英 env 文档同步；独立 Python 规格
重放 16 条 FBYTE/FIFO/主从/位宽样例 + 显式 SCR:MS/SMR:SCKE 配对校验 +
反事实（FIFO/FBYTE/从属/冲突/宽度非恒真）。
动态核验（真实 d300-a QEMU，含 R102 同款基准外设环境）：
  1) SYNC_SCK=1 + _SELFTEST=1：16 条 FR-UART-SYNC-SCK-TEST PASS +
     counterfactual PASS + RESULT PASS(fails=0 cases=16)；
  2) SYNC_SCK=1 + 自然 UART1 TDR 写：解析 SYNC-SCK 行逐字段按独立 Python
     规格重放，验证真实窗口配置（smr=4f/escr=00/fcr0=0f/fcr1=04/fbyte=0 ->
     fifo=1 fe=1 frames=0 pulses=0）与多值 data 非恒真；
  3) 默认关 + 同刺激：0 条 SYNC-SCK 行，legacy `tx 0x..` 行仍在（反事实）。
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
SCH = os.path.join(REPO, "qemu-fr", "hw", "fr", "d300_uart_sync_sck.h")
SCC = os.path.join(REPO, "qemu-fr", "hw", "fr", "d300_uart_sync_sck.c")
NIKONC = os.path.join(REPO, "qemu-fr", "hw", "fr", "nikon_d300.c")
MESON = os.path.join(REPO, "qemu-fr", "hw", "fr", "meson.build")
DEVENV = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.md")
DEVENV_EN = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.en.md")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r245_uart1_sync_sck_fbyte"
JSON_OUT = ART / "r245_uart1_sync_sck_fbyte.json"

TEST_RE = re.compile(
    r"FR-UART-SYNC-SCK-TEST: (\S+) .* role=(-?\d+) fifo=(\d+) fe=(\d) "
    r"frames=(\d+) bits=(\d+) pulses=(\d+) edges=(\d+) (PASS|FAIL)")
TEST_RES_RE = re.compile(
    r"FR-UART-SYNC-SCK-TEST RESULT (PASS|FAIL) \(fails=(\d+) cases=(\d+)\)")
SCK_RE = re.compile(
    r"FR-A-UART\[0x([0-9a-fA-F]{5})\]: SYNC-SCK data=0x([0-9a-fA-F]{2}) "
    r"smr=0x([0-9a-fA-F]{2}) escr=0x([0-9a-fA-F]{2}) "
    r"fcr0=0x([0-9a-fA-F]{2}) fcr1=0x([0-9a-fA-F]{2}) role=(-?\d+) "
    r"fifo=(\d+) fe=(\d) fbyte=(\d+) frames=(\d+) bits=(\d+) "
    r"pulses=(\d+) edges=(\d+)")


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


def mode(smr):
    return (smr >> 5) & 0x7


def clk_out(smr):
    return (smr >> 1) & 0x1


def role(smr):
    if mode(smr) != 2:
        return -1
    return 1 if clk_out(smr) else 0


def frame_bits(escr):
    return (8, 5, 6, 7, 9, 0, 0, 0)[escr & 0x7]


def role_pair(scr_ms, smr):
    if mode(smr) != 2:
        return -2
    if scr_ms:
        return -1 if clk_out(smr) else 0
    return 1 if clk_out(smr) else -1


def spec_plan(smr, escr, fcr0, fcr1, fbyte1, fbyte2):
    r = role(smr)
    tx_fifo = 2 if (fcr1 & 1) else 1
    fe = 1 if (fcr0 & (0x02 if tx_fifo == 2 else 0x01)) else 0
    fbyte = fbyte2 if tx_fifo == 2 else fbyte1
    bits = frame_bits(escr)
    if r < 0 or bits <= 0:
        frames = pulses = edges = 0
    else:
        frames = fbyte if fe else 1
        pulses = frames * bits if r == 1 else 0
        edges = pulses * 2
    return {"role": r, "fifo": tx_fifo, "fe": fe, "fbyte": fbyte,
            "frames": frames, "bits": bits if r >= 0 else 0,
            "pulses": pulses, "edges": edges}


VECTORS = [
    ("fw_sync_fifo_off", 0x4F, 0x00, 0x00, 0x00, 0, 0),
    ("fsel0_fe1_fbyte1_3", 0x4F, 0x00, 0x01, 0x00, 3, 9),
    ("fsel0_fe1_select_fbyte1", 0x4F, 0x00, 0x01, 0x00, 1, 9),
    ("fsel1_fe2_fbyte2_2", 0x4F, 0x00, 0x02, 0x01, 5, 2),
    ("fsel0_fe2_only_tx1_off", 0x4F, 0x00, 0x02, 0x00, 4, 2),
    ("fsel1_fe1_only_tx2_off", 0x4F, 0x00, 0x01, 0x01, 4, 2),
    ("fsel0_fe1_fbyte1_zero", 0x4F, 0x00, 0x01, 0x00, 0, 5),
    ("fsel0_fe1_fbyte1_255", 0x4F, 0x00, 0x01, 0x00, 255, 0),
    ("fsel0_fe1_5bit_fbyte2", 0x4F, 0x01, 0x01, 0x00, 2, 0),
    ("fsel1_fe2_9bit_fbyte3", 0x4F, 0x04, 0x02, 0x01, 0, 3),
    ("slave_scke0_fifo1_fbyte4", 0x4D, 0x00, 0x01, 0x00, 4, 0),
    ("slave_scke0_fifo_off", 0x4D, 0x00, 0x00, 0x00, 0, 0),
    ("slave_fsel1_fifo2_fbyte7", 0x4D, 0x00, 0x02, 0x01, 0, 7),
    ("nonmode0_no_sync", 0x0F, 0x00, 0x01, 0x00, 4, 0),
    ("mode4_i2c_no_sync", 0x8F, 0x00, 0x02, 0x01, 0, 2),
    ("bad_len_101_no_sync", 0x4F, 0x05, 0x01, 0x00, 3, 0),
]


def qmp_cmd(sock, obj):
    data = json.dumps(obj).encode() + b"\r\n"
    sock.sendall(data)
    sock.recv(4096)


def run_case(label, env_extra, wait_s=4.5):
    tmp = tempfile.mkdtemp(prefix=f"probe_r244_{label}_")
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
              "D300_A_UART_SYNC_SELFTEST",
              "D300_A_UART_SYNC_SCK", "D300_A_UART_SYNC_SCK_SELFTEST"):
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
                if label == "selftest" and "FR-UART-SYNC-SCK-TEST RESULT" in txt:
                    break
                if label == "on" and txt.count("SYNC-SCK data=") >= 4:
                    time.sleep(0.3)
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
    return {"lines": lines}


def parse_sck(lines):
    out = []
    for l in lines:
        m = SCK_RE.search(l.strip())
        if not m:
            continue
        g = m.groups()
        out.append({
            "base": int(g[0], 16), "data": int(g[1], 16),
            "smr": int(g[2], 16), "escr": int(g[3], 16),
            "fcr0": int(g[4], 16), "fcr1": int(g[5], 16),
            "role": int(g[6]), "fifo": int(g[7]), "fe": int(g[8]),
            "fbyte": int(g[9]), "frames": int(g[10]), "bits": int(g[11]),
            "pulses": int(g[12]), "edges": int(g[13]),
        })
    return out


def static_checks():
    h = open(SCH, encoding="utf-8").read()
    c = open(SCC, encoding="utf-8").read()
    n = read_source(NIKONC, encoding="utf-8")
    mes = open(MESON, encoding="utf-8").read()
    zh = open(DEVENV, encoding="utf-8").read()
    en = open(DEVENV_EN, encoding="utf-8").read()
    anchors_h = [
        "typedef struct D300UartSyncSckPlan",
        "int d300_uart_sync_role_pair(int scr_ms, uint8_t smr);",
        "void d300_uart_sync_sck_plan(uint8_t smr, uint8_t escr,",
        "int d300_uart_sync_sck_selftest(void);",
    ]
    anchors_c = [
        "d300_uart_sync_role_pair",
        "d300_uart_sync_sck_plan",
        "FR-UART-SYNC-SCK-TEST RESULT %s (fails=%d cases=%zu)",
        "counterfactual %s",
    ]
    anchors_n = [
        '#include "d300_uart_sync_sck.h"',
        "u->sync_sck = d300_env_on(\"D300_A_UART_SYNC_SCK\");",
        "d300_a_uart_sync_sck_diag(u, b);",
        "d300_uart_sync_sck_selftest();",
        "FR-A-UART[0x%05llx]: SYNC-SCK data=0x%02x",
    ]
    missing = [a for a in anchors_h if a not in h] + \
              [a for a in anchors_c if a not in c] + \
              [a for a in anchors_n if a not in n]
    rep.check("静态:H/C/nikon 全部模型与接线锚点存在", not missing, missing[:4])
    rep.check("静态:meson 构建清单加入 d300_uart_sync_sck.c",
              "'d300_uart_sync_sck.c'" in mes)
    rep.check("静态:中英 device-env-vars 均记录 SYNC_SCK / SYNC_SCK_SELFTEST",
              "D300_A_UART_SYNC_SCK=1" in zh
              and "D300_A_UART_SYNC_SCK_SELFTEST=1" in zh
              and "D300_A_UART_SYNC_SCK=1" in en
              and "D300_A_UART_SYNC_SCK_SELFTEST=1" in en)
    rep.check("静态:默认关（env 未开时不接线/不打印）锚点",
              'd300_env_on("D300_A_UART_SYNC_SCK")' in n
              and "if (u->sync_sck && u->reg_size >= 16)" in n)

    bad = []
    replay = {}
    for tag, smr, escr, fcr0, fcr1, fb1, fb2 in VECTORS:
        exp = spec_plan(smr, escr, fcr0, fcr1, fb1, fb2)
        replay[tag] = exp
        if exp["edges"] != exp["pulses"] * 2:
            bad.append((tag, "edges"))
    rep.check("静态:独立 Python 规格重放 16 条向量（FIFO/FBYTE/主从/位数）",
              len(replay) == 16 and not bad,
              f"vectors={len(replay)} mismatches={bad[:3]}")
    rep.check("静态:规格非恒真边界（FIFO=0 1 帧 vs FIFO=1 FBYTE=3 24 脉冲；"
              "从属 0 脉冲；FBYTE=0 0 脉冲；9-bit 27 脉冲）",
              replay["fw_sync_fifo_off"]["pulses"] == 8
              and replay["fsel0_fe1_fbyte1_3"]["pulses"] == 24
              and replay["slave_scke0_fifo1_fbyte4"]["pulses"] == 0
              and replay["fsel0_fe1_fbyte1_zero"]["pulses"] == 0
              and replay["fsel1_fe2_9bit_fbyte3"]["pulses"] == 27)
    pair_bad = []
    for ms, smr, exp in [(0, 0x4F, 1), (1, 0x4D, 0), (1, 0x4F, -1),
                         (0, 0x4D, -1), (0, 0x0F, -2), (1, 0x8F, -2)]:
        if role_pair(ms, smr) != exp:
            pair_bad.append((ms, hex(smr), role_pair(ms, smr), exp))
    rep.check("静态:纯函数 SCR:MS+SMR:SCKE 主从配对校验 6 组边界",
              not pair_bad, pair_bad[:3])
    rep.static = {
        "vectors": len(VECTORS),
        "sample_plans": {k: replay[k] for k in (
            "fw_sync_fifo_off", "fsel0_fe1_fbyte1_3",
            "slave_scke0_fifo1_fbyte4", "fsel0_fe1_fbyte1_zero",
            "fsel1_fe2_9bit_fbyte3")},
    }


def dynamic_checks():
    r_self = run_case("selftest", {
        "D300_A_UART_SYNC_SCK": "1",
        "D300_A_UART_SYNC_SCK_SELFTEST": "1",
    }, wait_s=4.0)
    test_lines = [l for l in r_self["lines"] if "FR-UART-SYNC-SCK-TEST: " in l]
    detail = [l for l in test_lines if re.search(r" role=-?\d+ ", l)]
    parsed = []
    for l in detail:
        m = TEST_RE.search(l.strip())
        if m:
            parsed.append(m.groups())
    res_m = TEST_RES_RE.search("\n".join(r_self["lines"]))
    rep.dynamic["selftest"] = {
        "detail_lines": len(parsed),
        "result": list(res_m.groups()) if res_m else None,
        "counterfactual": any("counterfactual PASS" in l for l in r_self["lines"]),
    }
    rep.check("动态:SYNC_SCK_SELFTEST 真实 C 纯函数 16 条样例逐条 PASS",
              len(parsed) == 16 and all(g[8] == "PASS" for g in parsed),
              len(parsed))
    rep.check("动态:counterfactual PASS 且 RESULT PASS(fails=0 cases=16)",
              any("counterfactual PASS" in l for l in r_self["lines"])
              and res_m is not None and res_m.group(1) == "PASS"
              and res_m.group(2) == "0" and res_m.group(3) == "16",
              rep.dynamic["selftest"])
    mism = []
    for g in parsed:
        tag = g[0]
        vec = next((v for v in VECTORS if v[0] == tag), None)
        if vec is None:
            mism.append(("unknown", tag))
            continue
        exp = spec_plan(*vec[1:])
        got = {"role": int(g[1]), "fifo": int(g[2]), "fe": int(g[3]),
               "frames": int(g[4]), "bits": int(g[5]),
               "pulses": int(g[6]), "edges": int(g[7])}
        if any(got[k] != exp[k] for k in got):
            mism.append((tag, got, exp))
    rep.check("动态:自检 16 行日志逐字段与独立 Python 规格 0 失配",
              len(parsed) == 16 and not mism, mism[:2])

    r_on = run_case("on", {"D300_A_UART_SYNC_SCK": "1"}, wait_s=4.5)
    evs = parse_sck(r_on["lines"])
    bad = []
    for e in evs:
        exp = spec_plan(e["smr"], e["escr"], e["fcr0"], e["fcr1"],
                        e["fbyte"] if e["fifo"] == 1 else 0,
                        e["fbyte"] if e["fifo"] == 2 else 0)
        got = {k: e[k] for k in ("role", "fifo", "fe", "frames", "bits",
                                 "pulses", "edges")}
        if any(got[k] != exp[k] for k in got):
            bad.append((got, exp))
        if e["base"] != 0x00080 or e["edges"] != e["pulses"] * 2:
            bad.append(("base_or_edges", e))
    uniq_data = sorted({e["data"] for e in evs})
    rep.dynamic["on"] = {
        "lines": len(evs), "mismatches": [str(x) for x in bad[:3]],
        "unique_data": uniq_data[:12],
        "first": evs[0] if evs else None,
    }
    rep.check("动态:开启后自然 UART1 TDR 写产生 SYNC-SCK 行且字段重放 0 失配",
              len(evs) >= 4 and not bad, (len(evs), bad[:2]))
    rep.check("动态:真实窗口配置为 smr=4f/escr=00/fcr0=0f/fcr1=04/fbyte=0 "
              "-> fifo=1 fe=1 frames=0 pulses=0 且 data 多值非恒真",
              len(evs) >= 4
              and all((e["smr"], e["escr"], e["fcr0"], e["fcr1"], e["fe"],
                       e["fifo"], e["fbyte"], e["frames"], e["pulses"])
                      == (0x4F, 0x00, 0x0F, 0x04, 1, 1, 0, 0, 0) for e in evs)
              and len(uniq_data) >= 2, (len(uniq_data), uniq_data[:8]))

    r_off = run_case("off", {}, wait_s=4.0)
    off_sck = [l for l in r_off["lines"] if "SYNC-SCK" in l]
    legacy_tx = [l for l in r_off["lines"] if "FR-A-UART[0x00080]: tx 0x" in l]
    rep.dynamic["off"] = {"sync_sck_lines": len(off_sck),
                          "legacy_tx_lines": len(legacy_tx)}
    rep.check("动态:默认关+同刺激 0 条 SYNC-SCK 行（默认路径零改动反事实）",
              len(off_sck) == 0, off_sck[:2])
    rep.check("动态:默认关 legacy UART1 tx 日志路径仍在",
              len(legacy_tx) >= 1, len(legacy_tx))


def main():
    missing = [p for p in (QEMU, FWA) if not os.path.exists(p)]
    if missing:
        print("SKIP: missing " + ", ".join(missing))
        sys.exit(2)
    static_checks()
    dynamic_checks()
    passed = rep.n_pass
    total = passed + rep.n_fail
    payload = {
        "round": 245,
        "topic": "uart1_sync_sck_fbyte",
        "check": "D300_A_UART_SYNC_SCK",
        "pass": passed,
        "total": total,
        "checks": [{"name": n, "ok": ok, "detail": d} for n, ok, d in rep.checks],
        "static": rep.static,
        "dynamic": rep.dynamic,
    }
    ART.mkdir(parents=True, exist_ok=True)
    JSON_OUT.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
                        encoding="utf-8")
    for n, ok, d in rep.checks:
        print(("PASS" if ok else "FAIL") + " | " + n + ((" | " + d) if d else ""))
    print(f"RESULT {passed}/{total} PASS, {rep.n_fail} FAIL")
    sys.exit(0 if rep.n_fail == 0 else 1)


if __name__ == "__main__":
    main()
