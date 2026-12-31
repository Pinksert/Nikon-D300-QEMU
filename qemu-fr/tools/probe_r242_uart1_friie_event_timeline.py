#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r242_uart1_friie_event_timeline.py — Round 242:
依据 docs/d300-open-source-references.md §1 第一梯队 Cypress/Infineon
MB91610 Series FR80 Hardware Manual（CM71-10148 / 002-04478 Rev.*A）
Ch.24 §24.4.7 FCR1:FRIIE / §24.14.2 / §24.21.11 Table 24-47，落地 A-CPU
UART1 接收空闲连续事件时间线默认关模型（D300_A_UART_FRIIE_TIMELINE=1）。

在 Round 82 瞬时谓词之上补齐「RX 到达 -> 8 时钟空闲 -> RDR 读 -> FCR 禁能/
清除 -> RIE 门控」跨事件粘滞状态：RDRF 置位保持、空 FIFO 读清除并重启空闲
计数、非空读保持、禁能/清 FIFO 归零；输出 FRII-TIMELINE 日志供逐事件核验。
不改变 rx_buf/寄存器/IRQ 仲裁，默认关路径逐字节零改动。

静态核验：C/H 锚点、默认关接线、中英 env 文档同步；独立 Python 规格重放
13 组时间线边界样例（含 7/8 时钟边界、粘滞/清除、禁能、FRIIE=0 反事实）。
动态核验（真实 d300-a QEMU）：
  1) TIMELINE=1 + _SELFTEST=1：真实 C 纯函数自检 18/18 PASS；
  2) TIMELINE=1 + UART1 AF_UNIX 注入 48 字节：FRII-TIMELINE 逐行状态一致性、
     rx 重置 idle=0 与 evcnt 递进、irq=rie&rdrf 不变量；RDR 空清/非空粘滞及
     FCR/FRIIE 边界由 C 自检 18 项与独立 Python 规格重放确定性覆盖；
  3) 默认关 + 同刺激：0 条 FRII-TIMELINE 行且 legacy rx 行仍在（反事实）。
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
FRIIH = os.path.join(REPO, "qemu-fr", "hw", "fr", "d300_uart_frii.h")
FRIIC = os.path.join(REPO, "qemu-fr", "hw", "fr", "d300_uart_frii.c")
NIKONC = os.path.join(REPO, "qemu-fr", "hw", "fr", "nikon_d300.c")
DEVENV = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.md")
DEVENV_EN = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.en.md")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r242_uart1_friie_event_timeline"
JSON_OUT = ART / "r242_uart1_friie_event_timeline.json"

INJECT = bytes([(i * 13 + 5) & 0xFF for i in range(48)])
TEST_RE = re.compile(
    r"FR-UART-FRII-TIMELINE-TEST: RESULT (PASS|FAIL) \(fails=(\d+) cases=(\d+)\)")
TEST_FAIL_RE = re.compile(r"FR-UART-FRII-TIMELINE-TEST: (\S+) FAIL")
TL_RE = re.compile(
    r"FR-A-UART\[0x([0-9a-fA-F]{5})\]: FRII-TIMELINE ev=(\w+) "
    r"fcr1=0x([0-9a-fA-F]{2}) fcr0=0x([0-9a-fA-F]{2}) target=(\d+) "
    r"cnt=(\d+) idle=(\d+) rie=([01]) en=([01]) rdrf=([01]) irq=([01]) "
    r"evcnt=(\d+)")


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


# ---------- 独立 Python 规格重放（连续事件时间线） ----------
class FriiTlSpec:
    def __init__(self, fcr0=0x0f, fcr1=0x0c, target=8, rx_cnt=0, rie=True):
        self.fcr0 = fcr0
        self.fcr1 = fcr1
        self.target = target
        self.rx_cnt = rx_cnt
        self.rie = rie
        self.idle = 0
        self.rdrf = False
        self.enabled = False
        self._eval()

    def enabled_rx(self):
        mask = 0x01 if (self.fcr1 & 1) else 0x02
        return (self.fcr0 & mask) != 0

    def _eval(self):
        self.enabled = self.enabled_rx()
        if not self.enabled:
            self.idle = 0
            self.rdrf = False
        else:
            match = self.target > 0 and self.rx_cnt == self.target
            idle_hit = bool(self.fcr1 & 0x08) and self.rx_cnt < self.target \
                and self.idle >= 8
            if match or idle_hit:
                self.rdrf = True
        self.irq = self.rie and self.rdrf

    def tick(self, n):
        if n > 0 and self.enabled:
            self.idle = min(255, self.idle + n)
            self._eval()

    def rx(self, cnt):
        self.rx_cnt = cnt
        self.idle = 0
        self._eval()

    def rdr(self, cnt):
        self.rx_cnt = cnt
        if cnt == 0:
            self.rdrf = False
            self.idle = 0
        elif (self.fcr1 & 0x08) and self.idle < 8:
            self.idle = 0
        self._eval()

    def config(self, fcr0, fcr1, target, cnt, clear):
        self.fcr0, self.fcr1, self.target = fcr0, fcr1, target
        self.rx_cnt = 0 if clear else cnt
        if clear or not self.enabled_rx():
            self.idle = 0
            self.rdrf = False
        self._eval()


def spec_replay():
    bad = []
    # 1 init / 7 -> 8 时钟边界
    s = FriiTlSpec()
    if not (s.enabled and s.idle == 0 and not s.rdrf and not s.irq):
        bad.append("init")
    s.tick(7)
    if s.idle != 7 or s.rdrf or s.irq:
        bad.append(("tick7", s.idle, s.rdrf, s.irq))
    s.tick(1)
    if s.idle != 8 or not s.rdrf or not s.irq:
        bad.append(("tick8", s.idle, s.rdrf, s.irq))
    # 2 RIE 门控
    s.rie = False
    s._eval()
    if not s.rdrf or s.irq:
        bad.append(("rie0", s.rdrf, s.irq))
    s.rie = True
    s._eval()
    if not s.irq:
        bad.append("rie1")
    # 3 空 FIFO 读清 RDRF 并重启 idle
    s.rdr(0)
    if s.rdrf or s.irq or s.idle != 0:
        bad.append(("empty_rdr", s.rdrf, s.irq, s.idle))
    # 4 相等匹配与非恒真（3 不触发 / 4 触发）
    s.config(0x0f, 0x0c, 4, 0, True)
    s.rx(1); s.rx(2); s.rx(3)
    if s.rdrf or s.irq:
        bad.append("before4")
    s.rx(4)
    if not (s.rdrf and s.irq):
        bad.append("match4")
    # 5 非空读粘滞，读到空才清
    s.rdr(3)
    if not (s.rdrf and s.irq and s.rx_cnt == 3):
        bad.append(("nonempty_sticky", s.rdrf, s.irq))
    s.rdr(0)
    if s.rdrf or s.irq or s.idle != 0:
        bad.append("to_empty_clear")
    # 6 计数中读 RDR 清 0 重计
    s.config(0x0f, 0x0c, 8, 0, True)
    s.rx(1); s.tick(3); s.rdr(0)
    if s.idle != 0 or s.rdrf:
        bad.append(("rdr_resets_idle3", s.idle, s.rdrf))
    # 7 idle>=8 后非空读保持 8
    s.config(0x0f, 0x0c, 8, 1, False)
    s.tick(8); s.rdr(1)
    if s.idle != 8 or not s.rdrf:
        bad.append(("rdr_keeps_idle8", s.idle, s.rdrf))
    # 8 FIFO 禁能清 idle/RDRF/IRQ
    s.config(0x0d, 0x0c, 8, 1, False)
    if s.enabled or s.idle != 0 or s.rdrf or s.irq:
        bad.append(("disable", s.enabled, s.idle, s.rdrf, s.irq))
    # 9 反事实 FRIIE=0 idle12 不置位
    s = FriiTlSpec(0x0f, 0x04, 8, 1, True)
    s.tick(12)
    if s.rdrf or s.irq or s.idle != 12:
        bad.append(("frii_off", s.rdrf, s.irq, s.idle))
    # 10 clear 复位
    s = FriiTlSpec(0x0f, 0x0c, 4, 4, True)
    if not s.rdrf:
        bad.append("clear_pre")
    s.config(0x0f, 0x0c, 4, 0, True)
    if s.rx_cnt != 0 or s.rdrf or s.irq:
        bad.append("clear_post")
    # 11 10 轮满读循环无漂移/无误置
    s.config(0x0f, 0x0c, 8, 0, True)
    ok = True
    for _ in range(10):
        for i in range(1, 9):
            s.rx(i)
        if not (s.rdrf and s.irq):
            ok = False
            break
        for cnt in range(7, 0, -1):
            s.rdr(cnt)
            if not s.rdrf:
                ok = False
        s.rdr(0)
        if s.rdrf or s.irq:
            ok = False
            break
    if not ok:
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
    tmp = tempfile.mkdtemp(prefix=f"probe_r242_{label}_")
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
    for k in ("D300_A_UART_FRIIE_TIMELINE", "D300_A_UART_FRIIE_TIMELINE_SELFTEST"):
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
                if label == "selftest" and "FR-UART-FRII-TIMELINE-TEST: RESULT" in txt:
                    break
                if label == "on" and txt.count("FRII-TIMELINE ev=rx") >= len(INJECT):
                    time.sleep(0.35)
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


def parse_timeline(lines):
    out = []
    for l in lines:
        m = TL_RE.search(l.strip())
        if not m:
            continue
        g = m.groups()
        out.append({
            "base": int(g[0], 16), "ev": g[1],
            "fcr1": int(g[2], 16), "fcr0": int(g[3], 16),
            "target": int(g[4]), "cnt": int(g[5]), "idle": int(g[6]),
            "rie": int(g[7]), "en": int(g[8]), "rdrf": int(g[9]),
            "irq": int(g[10]), "evcnt": int(g[11]),
        })
    return out


def static_checks():
    h = open(FRIIH, encoding="utf-8").read()
    c = open(FRIIC, encoding="utf-8").read()
    n = read_source(NIKONC, encoding="utf-8")
    anchors_h = [
        "typedef struct D300UartFriiTimeline",
        "void d300_uart_frii_tl_init(D300UartFriiTimeline *tl,",
        "void d300_uart_frii_tl_config(D300UartFriiTimeline *tl,",
        "void d300_uart_frii_tl_rx(D300UartFriiTimeline *tl, int rx_cnt);",
        "void d300_uart_frii_tl_tick(D300UartFriiTimeline *tl, int delta_clocks);",
        "void d300_uart_frii_tl_rdr(D300UartFriiTimeline *tl, int rx_cnt);",
        "void d300_uart_frii_tl_selftest(void);",
    ]
    miss = [s for s in anchors_h if s not in h]
    rep.check("静态:d300_uart_frii.h 连续时间线结构与纯函数声明齐全", not miss, miss)
    anchors_c = [
        "frii_tl_eval",
        "tl->idle_clocks = 0;",
        "tl->rdrf = false;",
        "d300_uart_frii_tl_selftest",
        "FR-UART-FRII-TIMELINE-TEST: RESULT",
        "RESULT %s (fails=%d cases=%d)",
        "fails == 0 ? \"PASS\" : \"FAIL\"",
    ]
    miss = [s for s in anchors_c if s not in c]
    rep.check("静态:d300_uart_frii.c 时间线状态机与 18 项自检锚点齐全", not miss, miss)
    anchors_n = [
        "D300_A_UART_FRIIE_TIMELINE",
        "FRII-TIMELINE ev=",
        "d300_a_uart_frii_tl_on_rx",
        "d300_a_uart_frii_tl_on_rdr",
        "d300_a_uart_frii_tl_on_fcr",
        "d300_uart_frii_tl_selftest();",
        "u->frii_timeline = d300_env_on(\"D300_A_UART_FRIIE_TIMELINE\")",
    ]
    miss = [s for s in anchors_n if s not in n]
    rep.check("静态:nikon_d300.c UART1 时间线默认关接线齐全", not miss, miss)
    de = open(DEVENV, encoding="utf-8").read()
    dee = open(DEVENV_EN, encoding="utf-8").read()
    for key in ("D300_A_UART_FRIIE_TIMELINE", "D300_A_UART_FRIIE_TIMELINE_SELFTEST"):
        rep.check(f"静态:device-env-vars.md(.en) 同步 {key}",
                  key in de and key in dee)
    bad = spec_replay()
    rep.check("静态:独立 Python 规格重放 11 组时间线边界样例 0 失配", not bad, bad)
    s7 = FriiTlSpec()
    s7.tick(7)
    c7 = (s7.idle, s7.rdrf, s7.irq)
    s7.tick(1)
    c8 = (s7.idle, s7.rdrf, s7.irq)
    s_off = FriiTlSpec(0x0f, 0x04, 8, 1, True)
    s_off.tick(12)
    coff = (s_off.rdrf, s_off.irq)
    s_empty = FriiTlSpec()
    s_empty.tick(8)
    before_clear = (s_empty.rdrf, s_empty.irq)
    s_empty.rdr(0)
    after_clear = (s_empty.rdrf, s_empty.irq, s_empty.idle)
    rep.check("静态:边界反事实（7 时钟不触发/8 触发、FRIIE=0 不触发、空读清位，非恒真）",
              c7 == (7, False, False) and c8 == (8, True, True)
              and coff == (False, False)
              and before_clear == (True, True)
              and after_clear == (False, False, 0),
              (c7, c8, coff, before_clear, after_clear))
    rep.static["inject_len"] = len(INJECT)


def dynamic_checks():
    r_test = run_case("selftest", {
        "D300_A_UART_FRIIE_TIMELINE": "1",
        "D300_A_UART_FRIIE_TIMELINE_SELFTEST": "1",
    }, wait_s=2.5)
    r_on = run_case("on", {"D300_A_UART_FRIIE_TIMELINE": "1"},
                    wait_s=5.0, inject=True)
    r_off = run_case("off", {}, wait_s=4.0, inject=True)

    res = []
    fail_tags = []
    pass_tags = []
    for l in r_test["lines"]:
        m = TEST_RE.search(l)
        if m:
            res.append((m.group(1), int(m.group(2)), int(m.group(3))))
        m2 = TEST_FAIL_RE.search(l)
        if m2:
            fail_tags.append(m2.group(1))
        elif "FR-UART-FRII-TIMELINE-TEST:" in l and l.rstrip().endswith(" PASS"):
            pass_tags.append(l.split(":")[-1].strip())
    rep.check("动态:自检输出 1 条 RESULT 且 PASS/fails=0/cases=18、0 FAIL 标签",
              res == [("PASS", 0, 18)] and not fail_tags, (res, fail_tags))
    rep.check("动态:自检逐项 PASS 行 18 条", len(pass_tags) == 18, len(pass_tags))

    evs = parse_timeline(r_on["lines"])
    bad = []
    if not evs or evs[0]["ev"] != "init":
        bad.append(("first_not_init", evs[0] if evs else None))
    prev = None
    rx_ev = 0
    rdr_ev = 0
    for idx, e in enumerate(evs):
        if e["base"] != 0x00080:
            bad.append(("base", idx, hex(e["base"])))
        if e["irq"] != (1 if (e["rie"] and e["rdrf"]) else 0):
            bad.append(("irq_invariant", idx, e))
        if e["en"] == 0 and (e["idle"] != 0 or e["rdrf"] != 0 or e["irq"] != 0):
            bad.append(("disabled_state", idx, e))
        if e["rdrf"] == 0 and e["irq"] != 0:
            bad.append(("rdrf0_irq1", idx, e))
        if e["ev"] == "rx":
            rx_ev += 1
            if e["idle"] != 0:
                bad.append(("rx_idle_not_zero", idx, e))
        elif e["ev"] == "rdr":
            rdr_ev += 1
            if e["cnt"] == 0 and (e["rdrf"] != 0 or e["idle"] != 0):
                bad.append(("empty_rdr_state", idx, e))
        if prev is not None:
            d = e["evcnt"] - prev["evcnt"]
            if d < 0 or d > 1:
                bad.append(("evcnt_jump", idx, prev["evcnt"], e["evcnt"]))
            if e["ev"] in ("rx", "rdr") and d != 1:
                bad.append(("evcnt_not_inc", idx, e["ev"], prev["evcnt"], e["evcnt"]))
            if e["ev"] not in ("rx", "rdr") and d != 0:
                bad.append(("evcnt_changed", idx, e["ev"], prev["evcnt"], e["evcnt"]))
            if e["ev"] == "rx" and prev["cnt"] < 64 and e["cnt"] != prev["cnt"] + 1:
                bad.append(("rx_cnt_not_inc", idx, prev["cnt"], e["cnt"]))
            if e["ev"] == "rdr":
                if prev["cnt"] > 0 and e["cnt"] != prev["cnt"] - 1:
                    bad.append(("rdr_cnt_not_dec", idx, prev["cnt"], e["cnt"]))
                if prev["cnt"] == 0 and e["cnt"] != 0:
                    bad.append(("rdr_empty_cnt", idx, prev["cnt"], e["cnt"]))
        prev = e
    rep.dynamic["on"] = {
        "events": len(evs), "rx": rx_ev, "rdr": rdr_ev,
        "first": evs[0] if evs else None, "last": evs[-1] if evs else None,
        "mismatches": [str(x) for x in bad[:5]],
    }
    rep.check("动态:开启+48 字节注入至少 init+48 rx 且 evcnt 逐字节递增",
              len(evs) >= 1 + len(INJECT) and rx_ev >= len(INJECT) and not bad,
              (len(evs), rx_ev, rdr_ev))
    rep.check("动态:逐事件状态不变量与计数递进 0 失配（en/rdrf/irq/evcnt）",
              not bad, bad[:3])
    rep.check("动态:反事实非恒真（关闭并行 0 行；开启计数跨 0..48 且唯一状态>=3）",
              len({e["cnt"] for e in evs}) >= 3
              and max(e["cnt"] for e in evs) == len(INJECT)
              and len({(e["cnt"], e["rdrf"], e["irq"]) for e in evs}) >= 3,
              (len({e["cnt"] for e in evs}),
               max(e["cnt"] for e in evs) if evs else -1))

    off_lines = [l for l in r_off["lines"] if "FRII-TIMELINE" in l]
    legacy_rx = [l for l in r_off["lines"] if "FR-A-UART[0x00080]: rx 0x" in l]
    rep.dynamic["off"] = {"timeline_lines": len(off_lines),
                          "legacy_rx_lines": len(legacy_rx)}
    rep.check("动态:默认关+同刺激 0 条 FRII-TIMELINE 行（默认路径零改动反事实）",
              len(off_lines) == 0, off_lines[:2])
    rep.check("动态:默认关仍沿用原 RX 日志路径（legacy rx 行存在）",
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
        "round": 242,
        "topic": "uart1_friie_event_timeline",
        "check": "D300_A_UART_FRIIE_TIMELINE",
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
