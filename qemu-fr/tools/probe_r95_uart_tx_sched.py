#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r95_uart_tx_sched.py — Round 95:
依据 docs/d300-open-source-references.md §1 第一梯队 Cypress/Infineon
MB91610 Series FR80 Hardware Manual（Spec. # 002-04478 Rev.*A）
Ch.24 §24.4.7 FCR1:FSEL/FDRQ/FTIE、§24.4.8 FCR0:FE1/FE2/FCL1/FCL2、
§24.5 Table 24-12（发送 FIFO 中断 = FTIE && FDRQ）与 §24.21.10 Table 24-46，
补全 UART 双 FIFO 的 TX 侧独立发送调度（默认关 D300_A_UART_DUALFIFO=1，
默认路径逐字节零改动、无新定时器、无伪造 IRQ）。

闭环 Round 92–94 报告留空的「TX 侧 FIFO 独立发送调度未建模
（apply_fcr0 的 fcr1 保留给未来策略门控）」边界。

静态核验：C/H 锚点、nikon_d300.c 三处接线、自检 16 组、meson、中英 env 文档、
独立 Python 规格重放 FSEL 路由 / FE 门控 / FDRQ / FTIE&&FDRQ / FCR0 策略
（含 FSEL 切换、FE=0、FTIE=0、另一 FIFO FCLx 不清当前 TX 反事实）。
动态核验（真实 d300-a QEMU + UART1 EEPROM socket 自然固件流量）：
  1) _SELFTEST=1：FR-UART-DUALFIFO-TEST PASS (fails=0)，16 组；
  2) DUALFIFO=1 + _LOG=1：全部 DUALFIFO-STATE 行（op=tx / tx-shift / fcr0 /
     rx / pop）按独立 Python 状态机逐行重放 0 失配（含 cnt1/cnt2 演化）；
  3) 默认关 + _LOG=1 + _SELFTEST=1：0 条 DUALFIFO-STATE / 自检行（零改动反事实）。

退出码：0 全部 PASS；1 有 FAIL；2 缺 QEMU/固件。
"""
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from fr_src_view import read_source  # Round 265 split-module source view

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
QEMU = os.environ.get("QEMU", shutil.which("qemu-system-fr")
                      or str(Path.home() / "qemu" / "build-fr" / "qemu-system-fr"))
FWA = os.path.join(REPO, "data", "A3000111.bin")
DF_C = os.path.join(REPO, "qemu-fr", "hw", "fr", "d300_uart_dualfifo.c")
DF_H = os.path.join(REPO, "qemu-fr", "hw", "fr", "d300_uart_dualfifo.h")
NIKONC = os.path.join(REPO, "qemu-fr", "hw", "fr", "nikon_d300.c")
MESON = os.path.join(REPO, "qemu-fr", "hw", "fr", "meson.build")
DEVENV = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.md")
DEVENV_EN = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.en.md")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r95_uart_tx_sched"
JSON_OUT = ART / "r95_uart_tx_sched.json"

TEST_RE = re.compile(r"FR-UART-DUALFIFO-TEST (PASS|FAIL) \(fails=(\d+)\)")
DF_RE = re.compile(r"FR-A-UART\[0x[0-9a-fA-F]+\]: DUALFIFO-STATE (.+)")

# FCR0(+0x0f) / FCR1(+0x0e) byte-view bit masks (FR80 Table 24-9/24-23/24-46)
FE1, FE2, FCL1, FCL2 = 0x01, 0x02, 0x04, 0x08
FSEL, FTIE, _FDRQ = 0x01, 0x02, 0x04
CAP = 64


# ---- 独立 Python 规格重放（不调用被测 C）----
def tx_id(fcr1):
    return 2 if (fcr1 & FSEL) else 1


def rx_id(fcr1):
    return 3 - tx_id(fcr1)


def fe_mask(fid):
    return FE1 if fid == 1 else FE2


def fcl_mask(fid):
    return FCL1 if fid == 1 else FCL2


def fe_on(fcr0, fid):
    return (fcr0 & fe_mask(fid)) != 0


def tx_fdrq(cnt, fcr0, fcr1):
    tid = tx_id(fcr1)
    return fe_on(fcr0, tid) and cnt[tid - 1] > 0


def tx_irq(cnt, fcr0, fcr1):
    return (fcr1 & FTIE) != 0 and tx_fdrq(cnt, fcr0, fcr1)


def tx_cleared_on_fcr0(fcr0, fcr1):
    tid = tx_id(fcr1)
    return (not fe_on(fcr0, tid)) or (fcr0 & fcl_mask(tid)) != 0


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


def start_u1_server(sock_path, tx_log):
    """UART1 EEPROM 应答：收到 05 00 回 00 00，驱动真实固件 UART1 流量。"""
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(sock_path)
    srv.listen(1)
    srv.settimeout(6.0)

    def run():
        try:
            conn, _ = srv.accept()
            conn.settimeout(0.1)
            buf = bytearray()
            end = time.time() + 5.5
            while time.time() < end:
                try:
                    d = conn.recv(64)
                    if d:
                        tx_log.extend(d)
                        buf.extend(d)
                        while len(buf) >= 2 and buf[:2] == b"\x05\x00":
                            del buf[:2]
                            conn.sendall(b"\x00\x00")
                except socket.timeout:
                    pass
        except OSError:
            pass
        finally:
            try:
                srv.close()
            except OSError:
                pass

    t = threading.Thread(target=run, daemon=True)
    t.start()
    return t


def run_case(env_extra, wait_s=4.5, with_u1=False):
    """在真实 d300-a QEMU 上跑一个环境组合，返回 (-D 日志全文, UART1 TX bytes)。"""
    tmp = tempfile.mkdtemp(prefix="r95_")
    log = os.path.join(tmp, "qemu.log")
    tx_log = bytearray()
    srv = None
    try:
        env = os.environ.copy()
        for k in list(env):
            if k.startswith("D300_"):
                del env[k]
        env.update({
            "D300_A_TICK": "1", "D300_TIMER_VEC": "0x3f", "D300_TIMER_LVL": "1",
            "D300_TIMER_MS": "2", "D300_TIMER_MAX": "50",
            "D300_A_ADC": "1", "D300_A_CLZ": "1", "D300_A_AF": "1",
            "D300_A_UART": "1", "D300_A_UART1": "1", "D300_A_UART1_IRQ": "1",
        })
        if with_u1:
            u1_sock = os.path.join(tmp, "u1.sock")
            srv = start_u1_server(u1_sock, tx_log)
            env["D300_A_UART1_SOCK"] = u1_sock
        env.update(env_extra)
        cmd = [QEMU, "-M", "d300-a", "-nographic", "-monitor", "none", "-serial", "none",
               "-d", "unimp", "-D", log, "-bios", FWA]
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
        return open(log, "r", errors="replace").read(), bytes(tx_log)
    finally:
        if srv is not None:
            srv.join(timeout=1)
        for f in (log, os.path.join(tmp, "u1.sock")):
            try:
                os.unlink(f)
            except OSError:
                pass
        try:
            os.rmdir(tmp)
        except OSError:
            pass


def parse_state_line(body):
    """把一条 DUALFIFO-STATE 行解析为 dict。"""
    out = {}
    for tok in body.split():
        if "=" not in tok:
            continue
        k, v = tok.split("=", 1)
        if v.startswith("0x"):
            out[k] = int(v, 16)
        elif v.lstrip("-").isdigit():
            out[k] = int(v, 10)
        else:
            out[k] = v
    return out


def replay_state_lines(txt):
    """按独立 Python 状态机逐行重放 DUALFIFO-STATE，返回 (总行数, 失配列表, 各 op 计数)。"""
    cnt = [0, 0]  # index 0 = FIFO1, index 1 = FIFO2
    bad = []
    ops = {}
    for line in txt.splitlines():
        m = DF_RE.search(line)
        if not m:
            continue
        d = parse_state_line(m.group(1))
        op = d.get("op")
        ops[op] = ops.get(op, 0) + 1
        mism = []
        if op == "fcr0":
            fcr0, fcr1 = d["fcr0"], d["fcr1"]
            c1 = (not fe_on(fcr0, 1)) or (fcr0 & FCL1) != 0
            c2 = (not fe_on(fcr0, 2)) or (fcr0 & FCL2) != 0
            exp_clr = (0x01 if c1 else 0) | (0x02 if c2 else 0)
            if c1:
                cnt[0] = 0
            if c2:
                cnt[1] = 0
            tid = tx_id(fcr1)
            exp = {
                "clr_mask": exp_clr,
                "tx_fifo": tid,
                "tx_clr": int(tx_cleared_on_fcr0(fcr0, fcr1)),
                "fdrq": int(tx_fdrq(cnt, fcr0, fcr1)),
                "irq": int(tx_irq(cnt, fcr0, fcr1)),
                "cnt1": cnt[0], "cnt2": cnt[1],
            }
        elif op == "tx":
            fcr0, fcr1 = d["fcr0"], d["fcr1"]
            tid = tx_id(fcr1)
            exp_pushed = fe_on(fcr0, tid) and cnt[tid - 1] < CAP
            if exp_pushed:
                cnt[tid - 1] += 1
            exp = {
                "tx_fifo": tid,
                "pushed": int(exp_pushed),
                "fdrq": int(tx_fdrq(cnt, fcr0, fcr1)),
                "irq": int(tx_irq(cnt, fcr0, fcr1)),
                "cnt1": cnt[0], "cnt2": cnt[1],
            }
        elif op == "tx-shift":
            fcr1 = d["fcr1"]
            tid = tx_id(fcr1)
            exp_popped = cnt[tid - 1] > 0
            if exp_popped:
                cnt[tid - 1] -= 1
            exp = {
                "tx_fifo": tid,
                "popped": int(exp_popped),
                "cnt1": cnt[0], "cnt2": cnt[1],
            }
        elif op in ("rx", "pop"):
            fcr1 = d["fcr1"]
            rid = rx_id(fcr1)
            if op == "rx":
                cnt[rid - 1] += 1
            else:
                cnt[rid - 1] = max(0, cnt[rid - 1] - 1)
            exp = {"rx_fifo": rid, "cnt1": cnt[0], "cnt2": cnt[1]}
        else:
            mism.append(("unknown-op", op))
            exp = {}
        for k, v in exp.items():
            if d.get(k) != v:
                mism.append((op, k, d.get(k), v))
        if mism:
            bad.append((line.strip()[:180], mism[:4]))
    return sum(ops.values()), bad, ops


def static_checks(rep):
    c = open(DF_C, encoding="utf-8").read()
    h = open(DF_H, encoding="utf-8").read()
    n = read_source(NIKONC, encoding="utf-8")
    m = open(MESON, encoding="utf-8").read()
    de = open(DEVENV, encoding="utf-8").read()
    de_en = open(DEVENV_EN, encoding="utf-8").read()

    anchors_c = [
        "bool d300_uart_df_tx_push(", "bool d300_uart_df_tx_pop(",
        "bool d300_uart_df_tx_fdrq(", "bool d300_uart_df_tx_irq(",
        "bool d300_uart_df_tx_cleared_on_fcr0(", "void d300_uart_df_tx_policy(",
        "d300_uart_df_tx_fe_mask(", "d300_uart_df_tx_fcl_mask(",
        "FR-UART-DUALFIFO-TEST tx fcr0 policy FAIL",
    ]
    miss = [a for a in anchors_c if a not in c]
    rep.check("静态:d300_uart_dualfifo.c 9 处 TX 调度锚点齐全", not miss, miss)
    rep.check("静态:d300_uart_dualfifo.h 宏/策略结构齐全",
              all(x in h for x in ["D300_UART_DF_FCR0_FE1", "D300_UART_DF_FCR0_FE2",
                                    "D300_UART_DF_FCR1_FSEL", "D300_UART_DF_FCR1_FTIE",
                                    "D300UartDfTxPolicy", "d300_uart_df_tx_policy("]))
    rep.check("静态:nikon_d300.c 三处 TX 接线",
              "op=tx-shift" in n and "op=tx " in n
              and "d300_uart_df_tx_push(" in n
              and "d300_uart_df_tx_pop(" in n
              and "d300_uart_df_tx_cleared_on_fcr0(" in n
              and "d300_uart_df_tx_policy(&u->df" in n)
    rep.check("静态:meson.build 已含 d300_uart_dualfifo.c", "'d300_uart_dualfifo.c'" in m)
    rep.check("静态:中英 env 文档同步 Round 95",
              "Round 95" in de and "Round 95" in de_en
              and "D300_A_UART_DUALFIFO" in de and "D300_A_UART_DUALFIFO" in de_en)
    rep.check("静态:自检 16 组（10..16 为 TX 调度）",
              "/* 16. FCR0 联合策略门控" in c and "/* 10. FSEL=0" in c)

    # 独立 Python 规格重放：FSEL 路由 / FE 门控 / FDRQ / FTIE&&FDRQ / FCR0 策略
    rep.check("静态:FR80 FSEL 路由 TX/RX 编号相反",
              tx_id(0x00) == 1 and rx_id(0x00) == 2
              and tx_id(0x01) == 2 and rx_id(0x01) == 1)
    cnt = [2, 1]  # FIFO1 入队 2 字节、FIFO2 入队 1 字节
    rep.check("静态:FSEL=0 + FE1=1 FDRQ=1、FTIE=0 无中断、FTIE=1 有中断",
              tx_fdrq(cnt, 0x03, 0x00) and not tx_irq(cnt, 0x03, 0x00)
              and tx_irq(cnt, 0x03, 0x02))
    rep.check("静态:FSEL=1 + FE2=1 路由到 FIFO2 且 FDRQ/中断成立",
              tx_fdrq(cnt, 0x03, 0x01) and tx_irq(cnt, 0x03, 0x07))
    cnt_f2only = [0, 1]
    rep.check("静态:FSEL 切换反事实（FIFO1 空 → 切 FSEL=0 后 FDRQ=0）",
              not tx_fdrq(cnt_f2only, 0x03, 0x00)
              and not tx_irq(cnt_f2only, 0x03, 0x02))
    rep.check("静态:FEx=0 门控反事实（FE1=0 + FSEL=0 → FDRQ=0；FE2=1 + FSEL=1 → FDRQ=1）",
              not tx_fdrq(cnt, 0x02, 0x00) and tx_fdrq(cnt, 0x02, 0x01))
    rep.check("静态:FCL 仅清选中 TX FIFO 的 FCR0 策略（10 例真值表）",
              [tx_cleared_on_fcr0(f0, f1) for f0, f1 in
               [(0x0F, 0x01), (0x0F, 0x00), (0x07, 0x00), (0x07, 0x01),
                (0x0B, 0x01), (0x0B, 0x00), (0x01, 0x01), (0x01, 0x00),
                (0x02, 0x00), (0x02, 0x01)]]
              == [True, True, True, False, True, False, True, False, True, False])
    rep.info("SPEC", "FR80 Table 24-9/24-12/24-46 TX 侧独立调度与 FCR0/FCR1 联合策略")


def dynamic_checks(rep):
    # 1) 自检 PASS
    log_st, _ = run_case({"D300_A_UART_DUALFIFO": "1",
                          "D300_A_UART_DUALFIFO_SELFTEST": "1"}, wait_s=3.0)
    tests = TEST_RE.findall(log_st)
    rep.check("动态:自检 FR-UART-DUALFIFO-TEST PASS fails=0",
              len(tests) == 1 and tests[0] == ("PASS", "0"), tests)

    # 2) 真实 UART1 流量 + DUALFIFO=1 + _LOG=1，逐行独立状态机重放
    log_on, tx_bytes = run_case({
        "D300_A_UART_TX": "1",
        "D300_A_UART_DUALFIFO": "1",
        "D300_A_UART_DUALFIFO_LOG": "1",
        "D300_A_UART_DUALFIFO_SELFTEST": "1",
    }, wait_s=4.5, with_u1=True)
    n_lines, bad, ops = replay_state_lines(log_on)
    rep.check("动态:UART1 自然流量产生 05 00 EEPROM 命令（非 0）",
              b"\x05\x00" in tx_bytes, tx_bytes[:16].hex())
    rep.check("动态:DUALFIFO-STATE 行覆盖 op=tx/tx-shift/fcr0/rx/pop 五类",
              all(ops.get(k, 0) > 0 for k in ("tx", "tx-shift", "fcr0", "rx", "pop")), ops)
    rep.check(f"动态:{n_lines} 条 DUALFIFO-STATE 行按独立状态机重放 0 失配",
              n_lines >= 40 and not bad, bad[:4])
    rep.info("DYNAMIC", f"ops={json.dumps(ops)} tx_bytes={tx_bytes[:24].hex()}")

    # 3) 默认关零回归反事实
    log_off, tx_off = run_case({
        "D300_A_UART_DUALFIFO_LOG": "1",
        "D300_A_UART_DUALFIFO_SELFTEST": "1",
    }, wait_s=4.5, with_u1=True)
    off_lines = DF_RE.findall(log_off)
    off_tests = TEST_RE.findall(log_off)
    rep.check("动态:默认关 0 条 DUALFIFO-STATE / 0 自检（零改动反事实）",
              len(off_lines) == 0 and len(off_tests) == 0
              and b"\x05\x00" in tx_off,
              {"df_lines": len(off_lines), "tests": off_tests})


def main():
    if not os.path.isfile(QEMU) or not os.path.isfile(FWA):
        print("MISSING QEMU or firmware", file=sys.stderr)
        return 2
    if not hasattr(socket, "AF_UNIX"):
        print("AF_UNIX required (run under WSL/Linux)", file=sys.stderr)
        return 2
    rep = Reporter()
    print("== 静态核验 ==")
    static_checks(rep)
    print("== 动态核验（真实 d300-a QEMU + UART1 socket）==")
    dynamic_checks(rep)
    print(f"RESULT: {rep.passed} PASS / {rep.failed} FAIL")
    ART.mkdir(parents=True, exist_ok=True)
    JSON_OUT.write_text(json.dumps({
        "round": 95,
        "source": "Cypress/Infineon MB91610 FR80 Hardware Manual Ch.24 (002-04478 Rev.*A)",
        "passed": rep.passed, "failed": rep.failed,
        "checks": rep.records,
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0 if rep.failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
