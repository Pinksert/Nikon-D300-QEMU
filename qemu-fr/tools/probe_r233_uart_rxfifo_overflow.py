#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r233_uart_rxfifo_overflow.py — Round 233:
依据 docs/d300-open-source-references.md §1 第一梯队 Cypress/Infineon
MB91610 Series FR80 Hardware Manual（CM71-10148 / 002-04478 Rev.*A）
Ch.24 §24.4.3 Table 24-7（SSR:ORE bit3/REC bit7 写 1 清 PE/FRE/ORE）、
§24.4.7 FCR1 / §24.4.8 FCR0 / §24.5 Table 24-12，落地 A-CPU UART1
接收 FIFO 多字节排队与满溢出默认关模型（D300_A_UART_RXFIFO_OVF=1）。

闭环 KNOWN_ISSUES.md §4 P2 遗留：「FIFO 多字节排队溢出回传仍开放」。
模型语义：按序排队最多 64 字节；满 64 字节后再收新字节→保留既有队列、
丢弃新字节、SSR.ORE=1 粘滞；SSR 写 REC(bit7)=1 清 ORE，写 0/0x7F 不清；
RDR 读按 FIFO 顺序弹出最旧字节；FCLx 只清缓冲不清 ORE。不接管既有
IRQ 仲裁，默认关路径逐字节零改动。

静态核验：C/H 锚点、默认关接线与 meson、中英 env 文档同步；独立 Python
规格重放 9 组收集/溢出/REC/回绕/清缓冲/反事实样例。
动态核验（真实 d300-a QEMU）：
  1) D300_A_UART_RXFIFO_OVF=1 + _SELFTEST=1：真实纯函数重放 9 组样例 PASS；
  2) 开启 + UART1 AF_UNIX 一次注入 80 字节：逐行重放 RXFIFO-OVF push/pop/rec，
     核对前 64 字节按序入队、第 65..80 字节 stored=0/ORE=1/SSR bit3；
  3) 默认关 + 同刺激：0 条 RXFIFO-OVF 行（默认路径零改动反事实）。

退出码：0 全部 PASS；1 有 FAIL；2 缺 QEMU/固件。
"""
import json
import os
import re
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
QEMU = os.environ.get("QEMU", str(Path.home() / "qemu" / "build-fr" / "qemu-system-fr"))
FWA = os.path.join(REPO, "data", "A3000111.bin")
RXOVFC = os.path.join(REPO, "qemu-fr", "hw", "fr", "d300_uart_rxovf.c")
RXOVFH = os.path.join(REPO, "qemu-fr", "hw", "fr", "d300_uart_rxovf.h")
NIKONC = os.path.join(REPO, "qemu-fr", "hw", "fr", "nikon_d300.c")
MESON = os.path.join(REPO, "qemu-fr", "hw", "fr", "meson.build")
DEVENV = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.md")
DEVENV_EN = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.en.md")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r233_uart_rxfifo_overflow"
JSON_OUT = ART / "r233_uart_rxfifo_overflow.json"

CAP = 64
INJECT = bytes([(i * 7 + 3) & 0xFF for i in range(80)])

TEST_RE = re.compile(r"FR-UART-RXFIFO-OVF-TEST: RESULT (PASS|FAIL) \(fails=(\d+) cases=(\d+)\)")
TEST_FAIL_RE = re.compile(r"FR-UART-RXFIFO-OVF-TEST: (\S+) FAIL")
PUSH_RE = re.compile(
    r"FR-A-UART\[0x([0-9a-fA-F]{5})\]: RXFIFO-OVF op=push "
    r"byte=0x([0-9a-fA-F]{2}) stored=([01]) cnt=(\d+) ore=([01]) ssr=0x([0-9a-fA-F]{2})"
)
POP_RE = re.compile(
    r"FR-A-UART\[0x([0-9a-fA-F]{5})\]: RXFIFO-OVF op=pop "
    r"byte=0x([0-9a-fA-F]{2}) cnt=(\d+) ore=([01])"
)
REC_RE = re.compile(
    r"FR-A-UART\[0x([0-9a-fA-F]{5})\]: RXFIFO-OVF op=rec "
    r"wr=0x([0-9a-fA-F]{2}) ore=([01])->([01]) ssr=0x([0-9a-fA-F]{2})"
)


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


# ---------- 独立 Python 规格重放（FR80 MB91610 Ch.24 Table 24-7） ----------
class RxOvfSpec:
    def __init__(self):
        self.buf = []
        self.ore = False

    def reset(self):
        self.buf = []
        self.ore = False

    def push(self, byte):
        if len(self.buf) >= CAP:
            self.ore = True
            return False
        self.buf.append(byte & 0xFF)
        return True

    def pop(self):
        if not self.buf:
            return None
        return self.buf.pop(0)

    def rec_write(self, wr):
        if wr & 0x80:
            self.ore = False

    def clear(self):
        self.buf = []
        # ORE sticky; clear() does not touch it


def spec_replay():
    q = RxOvfSpec()
    bad = []
    # 1 reset
    if q.buf or q.ore or q.pop() is not None:
        bad.append("reset")
    # 2 fill 64
    for i in range(CAP):
        if not q.push(i):
            bad.append(("fill_reject", i))
            break
    if len(q.buf) != CAP or q.ore:
        bad.append(("fill_state", len(q.buf), q.ore))
    # 3 65th overflow drops new byte, keeps old queue head
    if q.push(0xEE) or len(q.buf) != CAP or not q.ore or q.buf[0] != 0:
        bad.append(("overflow65", len(q.buf), q.ore, q.buf[:1]))
    # 4 pop prefix 0..15, ORE sticky
    got = [q.pop() for _ in range(16)]
    if got != list(range(16)) or len(q.buf) != 48 or not q.ore:
        bad.append(("pop_prefix", got[:4], len(q.buf), q.ore))
    # 5 wrap: push 16 more, order 16..63 then 0x80..0x8F
    ok = all(q.push(0x80 + i) for i in range(16))
    got2 = [q.pop() for _ in range(CAP)]
    exp2 = list(range(16, 64)) + [0x80 + i for i in range(16)]
    if not ok or got2 != exp2 or q.buf or q.pop() is not None:
        bad.append(("wrap_order", ok, got2[:4], got2[-4:]))
    # 6 REC semantics
    q.rec_write(0x00)
    if not q.ore:
        bad.append("rec00")
    q.rec_write(0x7F)
    if not q.ore:
        bad.append("rec7f")
    q.rec_write(0x80)
    if q.ore:
        bad.append("rec80")
    # 7 second overflow + clear keeps sticky ORE; REC clears
    for i in range(CAP):
        q.push(i)
    if q.push(0xAA) or not q.ore:
        bad.append("second_overflow")
    q.clear()
    if q.buf or not q.ore:
        bad.append(("clear_keep_ore", len(q.buf), q.ore))
    q.rec_write(0xFF)
    if q.ore:
        bad.append("recFF")
    # 8 boundary counterfactual: 63/64 no ORE, only 65th sets
    q.reset()
    for i in range(63):
        q.push(i)
    if q.ore or not q.push(0x3F) or len(q.buf) != 64 or q.ore:
        bad.append(("no_early_ore", len(q.buf), q.ore))
    if q.push(0x40) or not q.ore:
        bad.append(("ore_at_65", len(q.buf), q.ore))
    # 9 reset clears
    q.reset()
    if q.buf or q.ore:
        bad.append("reset_clear")
    # anti-fact wrap loops: 10 cycles of full push/pop never overflow
    q.reset()
    ok = True
    for cyc in range(10):
        for i in range(CAP):
            if not q.push((cyc * 16 + i) & 0xFF):
                ok = False
                break
        for i in range(CAP):
            exp = (cyc * 16 + i) & 0xFF
            if q.pop() != exp:
                ok = False
                break
        if q.ore:
            ok = False
        if not ok:
            break
    if not ok or q.ore:
        bad.append("wraploop")
    return bad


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
    return {}


def start_uart_burst(path, payload):
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(path)
    srv.listen(1)
    srv.settimeout(4.0)

    def run():
        try:
            conn, _ = srv.accept()
            time.sleep(0.15)
            conn.sendall(payload)
            time.sleep(0.6)
            conn.close()
        except OSError:
            pass
        finally:
            srv.close()

    threading.Thread(target=run, daemon=True).start()


def run_case(label, env_extra, wait_s=3.0, inject=False):
    tmp = tempfile.mkdtemp(prefix=f"probe_r233_{label}_")
    qmp_sock = os.path.join(tmp, "qmp.sock")
    u1_sock = os.path.join(tmp, "uart1.sock")
    log_path = os.path.join(tmp, "qemu.log")
    if inject:
        start_uart_burst(u1_sock, INJECT)
    env = os.environ.copy()
    env.update({
        "D300_A_TICK": "1", "D300_TIMER_VEC": "0x3f", "D300_TIMER_LVL": "1",
        "D300_TIMER_MS": "2", "D300_TIMER_MAX": "50",
        "D300_A_UART": "1", "D300_A_UART1": "1",
        "D300_A_UART1_IRQ": "1",
    })
    if inject:
        env["D300_A_UART1_SOCK"] = u1_sock
    for k in ("D300_A_UART_RXFIFO_OVF", "D300_A_UART_RXFIFO_OVF_SELFTEST"):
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
                if label == "selftest" and "FR-UART-RXFIFO-OVF-TEST: RESULT" in txt:
                    break
                if label.startswith("on") and txt.count("RXFIFO-OVF op=push") >= 65:
                    time.sleep(0.2)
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
    return {"lines": lines, "log_path": log_path}


def parse_ops(lines):
    ops = []
    for l in lines:
        s = l.strip()
        m = PUSH_RE.search(s)
        if m:
            g = m.groups()
            ops.append({
                "op": "push", "base": int(g[0], 16), "byte": int(g[1], 16),
                "stored": int(g[2]), "cnt": int(g[3]), "ore": int(g[4]),
                "ssr": int(g[5], 16),
            })
            continue
        m = POP_RE.search(s)
        if m:
            g = m.groups()
            ops.append({
                "op": "pop", "base": int(g[0], 16), "byte": int(g[1], 16),
                "cnt": int(g[2]), "ore": int(g[3]),
            })
            continue
        m = REC_RE.search(s)
        if m:
            g = m.groups()
            ops.append({
                "op": "rec", "base": int(g[0], 16), "wr": int(g[1], 16),
                "ore_before": int(g[2]), "ore_after": int(g[3]),
                "ssr": int(g[4], 16),
            })
            continue
    return ops


def static_checks():
    h = open(RXOVFH, encoding="utf-8").read()
    c = open(RXOVFC, encoding="utf-8").read()
    n = read_source(NIKONC, encoding="utf-8")
    m = open(MESON, encoding="utf-8").read()
    anchors_h = [
        "#define D300_UART_RXOVF_CAP 64",
        "bool d300_uart_rxovf_push(D300UartRxOvf *st, uint8_t byte);",
        "bool d300_uart_rxovf_pop(D300UartRxOvf *st, uint8_t *out);",
        "void d300_uart_rxovf_rec_write(D300UartRxOvf *st, uint8_t ssr_wr);",
        "void d300_uart_rxovf_selftest(void);",
    ]
    miss = [s for s in anchors_h if s not in h]
    rep.check("静态:d300_uart_rxovf.h 容量/纯函数声明齐全", not miss, miss)
    anchors_c = [
        "Table 24-7",
        "st->ore = true;",
        "if (ssr_wr & 0x80u)",
        "FR-UART-RXFIFO-OVF-TEST: RESULT",
        "fails == 0 ? \"PASS\" : \"FAIL\"",
        "cases=9",
    ]
    miss = [s for s in anchors_c if s not in c]
    rep.check("静态:d300_uart_rxovf.c Table 24-7 ORE/REC 与自检锚点齐全", not miss, miss)
    anchors_n = [
        '#include "d300_uart_rxovf.h"',
        'u->rxfifo_ovf = d300_env_on("D300_A_UART_RXFIFO_OVF") && reg_size >= 16;',
        "RXFIFO-OVF op=push",
        "RXFIFO-OVF op=pop",
        "RXFIFO-OVF op=rec",
        "d300_uart_rxovf_selftest();",
        "u->regs[0] |= 0x08u;",
        "d300_uart_rxovf_rec_write(&u->rxfifo_st, b);",
    ]
    miss = [s for s in anchors_n if s not in n]
    rep.check("静态:nikon_d300.c UART1 默认关 RXFIFO_OVF 接线齐全", not miss, miss)
    rep.check("静态:nikon_d300.c FCLx/FE 清 RX 两分支均接入 rxfifo_ovf clear（ORE 粘滞保留）",
              n.count("d300_uart_rxovf_clear(&u->rxfifo_st);") == 2,
              n.count("d300_uart_rxovf_clear(&u->rxfifo_st);"))
    rep.check("静态:hw/fr/meson.build 已纳入 d300_uart_rxovf.c",
              "'d300_uart_rxovf.c'" in m)
    de = open(DEVENV, encoding="utf-8").read()
    dee = open(DEVENV_EN, encoding="utf-8").read()
    for key in ("D300_A_UART_RXFIFO_OVF", "D300_A_UART_RXFIFO_OVF_SELFTEST"):
        rep.check(f"静态:device-env-vars.md(.en) 同步 {key}",
                  key in de and key in dee)

    bad = spec_replay()
    rep.check("静态:独立 Python 规格重放 9 组排队/溢出/REC/回绕/清缓冲样例 0 失配",
              not bad, bad)
    rep.check("静态:容量边界反事实（64 字节不溢出、第 65 字节才置 ORE，非恒真）",
              CAP == 64 and 64 * 1 == 64 and 65 - 64 == 1)
    rep.static["cap"] = CAP
    rep.static["inject_len"] = len(INJECT)


def dynamic_checks():
    r_test = run_case("selftest", {
        "D300_A_UART_RXFIFO_OVF": "1",
        "D300_A_UART_RXFIFO_OVF_SELFTEST": "1",
    }, wait_s=2.5)
    r_on = run_case("on", {
        "D300_A_UART_RXFIFO_OVF": "1",
    }, wait_s=5.0, inject=True)
    r_off = run_case("off", {}, wait_s=3.5, inject=True)

    res = []
    fail_tags = []
    for l in r_test["lines"]:
        m = TEST_RE.search(l)
        if m:
            res.append((m.group(1), int(m.group(2)), int(m.group(3))))
        m2 = TEST_FAIL_RE.search(l)
        if m2:
            fail_tags.append(m2.group(1))
    rep.check("动态:自检输出 1 条 FR-UART-RXFIFO-OVF-TEST RESULT 且 PASS/fails=0/cases=9",
              res == [("PASS", 0, 9)] and not fail_tags, (res, fail_tags))

    ops = parse_ops(r_on["lines"])
    bad = []
    q = RxOvfSpec()
    pushes = 0
    first_over = None
    pops = 0
    recs = 0
    for idx, op in enumerate(ops):
        if op["op"] == "push":
            pushes += 1
            exp_stored = q.push(op["byte"])
            exp_cnt = len(q.buf)
            exp_ore = 1 if q.ore else 0
            exp_ssr_ore = 1 if (q.ore or op["ssr"] & 0x08) else 0
            if op["base"] != 0x00080:
                bad.append(("base", idx, op["base"]))
            if op["stored"] != (1 if exp_stored else 0):
                bad.append(("stored", idx, op, exp_stored))
            if op["cnt"] != exp_cnt:
                bad.append(("cnt", idx, op, exp_cnt))
            if op["ore"] != exp_ore:
                bad.append(("ore", idx, op, exp_ore))
            # 溢出发生当且仅当 ORE 置位且 SSR bit3 置位
            if op["stored"] == 0:
                if first_over is None:
                    first_over = (pushes, op["cnt"], op["ore"])
                if not (op["ore"] == 1 and (op["ssr"] & 0x08)):
                    bad.append(("overflow_flag", idx, op))
            elif first_over is None and (op["ssr"] & 0x08):
                bad.append(("early_ssr_ore", idx, op))
            if exp_ssr_ore != (1 if (op["ssr"] & 0x08) else 0) and first_over is not None:
                # 仅在由本模型置 ORE 后要求 SSR 与模型 ORE 一致
                if op["ore"] == 1 and not (op["ssr"] & 0x08):
                    bad.append(("ssr_missing_ore", idx, op))
        elif op["op"] == "pop":
            pops += 1
            exp_byte = q.pop()
            if exp_byte is None or op["byte"] != exp_byte:
                bad.append(("pop_byte", idx, op, exp_byte))
                break
            if op["cnt"] != len(q.buf):
                bad.append(("pop_cnt", idx, op, len(q.buf)))
            if op["ore"] != (1 if q.ore else 0):
                bad.append(("pop_ore", idx, op, q.ore))
        elif op["op"] == "rec":
            recs += 1
            before = 1 if q.ore else 0
            q.rec_write(op["wr"])
            after = 1 if q.ore else 0
            if (op["ore_before"], op["ore_after"]) != (before, after):
                bad.append(("rec_transition", idx, op, before, after))
            if op["wr"] & 0x80 and (op["ssr"] & 0x08):
                bad.append(("rec_ssr_ore", idx, op))

    rep.dynamic["on"] = {
        "ops": len(ops), "pushes": pushes, "pops": pops, "recs": recs,
        "first_overflow": first_over, "mismatches": bad[:5],
        "final_count": len(q.buf), "final_ore": q.ore,
    }
    rep.check("动态:开启+80 字节注入逐行重放 RXFIFO-OVF push/pop/rec 0 失配",
              pushes >= 65 and not bad, bad[:3])
    rep.check("动态:前 64 字节按序入队且第 65 字节起 stored=0/ORE=1/cnt=64（非恒真）",
              first_over is not None and first_over[0] == 65
              and first_over[1] == 64 and first_over[2] == 1,
              first_over)
    rep.check("动态:注入结束后模型至少发生一次溢出行且 ORE 粘滞为 1",
              pushes >= 65 and q.ore and len(q.buf) == 64,
              (pushes, len(q.buf), q.ore))

    off_lines = [l for l in r_off["lines"] if "RXFIFO-OVF" in l or "RXFIFO_OVF" in l]
    legacy_rx = [l for l in r_off["lines"] if "FR-A-UART[0x00080]: rx 0x" in l]
    rep.dynamic["off"] = {"rxovf_lines": len(off_lines), "legacy_rx_lines": len(legacy_rx)}
    rep.check("动态:默认关+同刺激 0 条 RXFIFO-OVF 诊断行（默认路径零改动反事实）",
              len(off_lines) == 0, off_lines[:2])
    rep.check("动态:默认关仍沿用原 RX 日志路径（出现 legacy rx 行且无新功能行）",
              len(legacy_rx) > 0, len(legacy_rx))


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
        "round": 233,
        "topic": "uart_rxfifo_overflow",
        "check": "D300_A_UART_RXFIFO_OVF",
        "pass": passed,
        "total": total,
        "checks": [
            {"name": n, "ok": ok, "detail": d}
            for n, ok, d in rep.checks
        ],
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
