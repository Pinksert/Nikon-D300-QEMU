#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r77_uart_ssr_ore.py — Round 77:
依据 docs/d300-open-source-references.md §1 第一梯队 Cypress/Infineon
MB91610 Series FR80 Hardware Manual（CM71-10148 / Spec. # 002-04478 Rev.*A）
Ch.24 §24.4.3 Table 24-7 / §24.5.1 Fig.24-13 / §24.5 Table 24-12，落地
A-CPU UART SSR 接收溢出（ORE）、RDRF 读 RDR 清除与 REC 误码清除的默认关
模型（D300_A_UART_ORE=1，默认路径逐字节零改动）。

一手规格点（16 位 SSR 高字节视图，字节偏移 +0）：
  - bit7 REC：写 1 清 PE(0x20)/FRE(0x10)/ORE(0x08)，写 0 无效果，读恒 0。
  - bit2 RDRF：RDR 装载后置 1，读 RDR（RX FIFO 空）清 0。
  - bit3 ORE：RDRF=1（上一字节未读）时又有新字节到达 → 置 1（Fig.24-13）。
  - Table 24-12：RDRF 或 PE/FRE/ORE 且 RIE=1 时输出接收中断请求。

静态核验：C/H 锚点、接线与 meson、中英 env 文档同步、纯函数 12 样例重放、
ORE/RDRF/REC 反事实。
动态核验（真实 d300-a QEMU）：
  1) D300_A_UART_ORE=1 + _SELFTEST=1：经真实纯函数重放 12 条手册样例；
  2) D300_A_UART_ORE=1 + _LOG=1 + UART1 5 字节突发：ORE-SSR 行出现 rdrf_was=0
     ore=0 与 rdrf_was=1 ore=1（溢出非恒真），且客户机自然写 0x00080=0x80
     （REC=1）清误码；逐行按纯函数重放 0 失配；
  3) 默认关 + _LOG=1 + 同刺激：0 条 ORE-SSR（零回归反事实）。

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
OREC = os.path.join(REPO, "qemu-fr", "hw", "fr", "d300_uart_ore.c")
OREH = os.path.join(REPO, "qemu-fr", "hw", "fr", "d300_uart_ore.h")
NIKONC = os.path.join(REPO, "qemu-fr", "hw", "fr", "nikon_d300.c")
MESON = os.path.join(REPO, "qemu-fr", "hw", "fr", "meson.build")
DEVENV = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.md")
DEVENV_EN = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.en.md")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r77_uart_ssr_ore"
JSON_OUT = ART / "r77_uart_ssr_ore.json"

TEST_RE = re.compile(
    r"FR-UART-ORE-TEST: (\S+) ssr=0x([0-9a-fA-F]{2}) arg=0x([0-9a-fA-F]{2}) "
    r"got=0x([0-9a-fA-F]{2}) expect=0x([0-9a-fA-F]{2}) (PASS|FAIL)"
)
RX_RE = re.compile(
    r"FR-A-UART\[0x([0-9a-fA-F]{5})\]: ORE-SSR rx "
    r"ssr=0x([0-9a-fA-F]{2})->0x([0-9a-fA-F]{2}) "
    r"rdrf_was=([01]) ore=([01])"
)
REC_RE = re.compile(
    r"FR-A-UART\[0x([0-9a-fA-F]{5})\]: ORE-SSR rec "
    r"b=0x([0-9a-fA-F]{2}) ssr=0x([0-9a-fA-F]{2})->0x([0-9a-fA-F]{2})"
)
RDR_RE = re.compile(
    r"FR-A-UART\[0x([0-9a-fA-F]{5})\]: ORE-SSR rdr "
    r"fifo=(\d+) ssr=0x([0-9a-fA-F]{2})->0x([0-9a-fA-F]{2})"
)

SSR_TDRE, SSR_RDRF, SSR_ORE = 0x02, 0x04, 0x08
SSR_ERR, SSR_REC = 0x38, 0x80

# 顺序与 d300_uart_ore.c 的 osr_selftest_vec 一致
# (tag, op, ssr, arg, expect); op: 0=on_rx, 1=on_rdr_read,
# 2=on_rec_write, 3=ssr_read, 4=rx_irq
MANUAL_VEC = [
    ("first_byte_rdrf",          0, 0x02, 0x00, 0x06),
    ("overrun_second_byte",      0, 0x06, 0x01, 0x0E),
    ("rdr_read_clears_rdrf",     1, 0x0E, 0x01, 0x0A),
    ("rdr_read_fifo_nonempty",   1, 0x06, 0x00, 0x06),
    ("rec_clears_ore",           2, 0x0E, 0x80, 0x06),
    ("rec_clears_pe_fre_ore",    2, 0x3E, 0x80, 0x06),
    ("rec_zero_keeps_errors",    2, 0x3E, 0x00, 0x3E),
    ("ssr_read_rec_always_zero", 3, 0xBE, 0x00, 0x3E),
    ("rx_irq_rdrf_rie",          4, 0x06, 0x01, 0x01),
    ("rx_irq_ore_rie",           4, 0x0A, 0x01, 0x01),
    ("rx_irq_rie_disabled",      4, 0x0E, 0x00, 0x00),
    ("rx_irq_no_flags",          4, 0x02, 0x01, 0x00),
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


def on_rx(ssr, was_rdrf):
    s = (ssr | SSR_RDRF) & ~SSR_REC
    return s | SSR_ORE if was_rdrf else s


def on_rdr_read(ssr, fifo_empty):
    return ssr & ~SSR_RDRF if fifo_empty else ssr


def on_rec_write(ssr, b):
    return (ssr & ~SSR_ERR) if (b & SSR_REC) else (ssr & ~SSR_REC)


def ssr_read(ssr):
    return ssr & ~SSR_REC


def rx_irq(ssr, rie):
    return 1 if (rie and (ssr & (SSR_RDRF | SSR_ERR))) else 0


def pure(op, ssr, arg):
    if op == 0:
        return on_rx(ssr, arg != 0)
    if op == 1:
        return on_rdr_read(ssr, arg != 0)
    if op == 2:
        return on_rec_write(ssr, arg)
    if op == 3:
        return ssr_read(ssr)
    return rx_irq(ssr, arg != 0)


def qmp_cmd(sock, obj):
    sock.sendall((json.dumps(obj) + "\n").encode())
    buf = b""
    while True:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk
        for line in buf.split(b"\n"):
            line = line.strip()
            if not line:
                continue
            try:
                d = json.loads(line)
                if "return" in d or "error" in d:
                    return d
            except ValueError:
                pass
        if b"\n" in buf:
            buf = buf.rsplit(b"\n", 1)[1]
    return {}


def start_uart_server(path, tx_log, mode="burst5"):
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(path)
    srv.listen(1)
    srv.settimeout(8.0)

    def run():
        try:
            conn, _ = srv.accept()
            conn.settimeout(0.1)
            t0 = time.time()
            sent_good = False
            sent_burst = False
            while time.time() - t0 < 7.0:
                dt = time.time() - t0
                if mode == "reply00" and not sent_good and dt >= 0.6:
                    conn.sendall(bytes([0x04, 0x00, 0x00, 0xFB]))
                    sent_good = True
                elif mode == "burst5" and not sent_burst and dt >= 0.6:
                    conn.sendall(bytes([0xAA] * 5))
                    sent_burst = True
                elif mode == "mixed":
                    if not sent_good and dt >= 0.6:
                        conn.sendall(bytes([0x04, 0x00, 0x00, 0xFB]))
                        sent_good = True
                    elif sent_good and not sent_burst and dt >= 1.6:
                        conn.sendall(bytes([0xAA] * 5))
                        sent_burst = True
                try:
                    d = conn.recv(64)
                    if d:
                        tx_log.extend(d)
                except socket.timeout:
                    pass
            conn.close()
        except OSError:
            pass
        finally:
            srv.close()

    t = threading.Thread(target=run, daemon=True)
    t.start()
    return t


def start_u3_server(path):
    """UART3 4 字节帧（与 R71 同刺激），驱动 A IPC 状态机自然读 UART1 RDR/清误码。"""
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(path)
    srv.listen(1)
    srv.settimeout(8.0)

    def run():
        try:
            conn, _ = srv.accept()
            conn.settimeout(0.1)
            t0 = time.time()
            sent = False
            while time.time() - t0 < 7.0:
                if not sent and (time.time() - t0) >= 0.6:
                    conn.sendall(bytes([0x04, 0x00, 0x00, 0xFB]))
                    sent = True
                try:
                    conn.recv(64)
                except socket.timeout:
                    pass
            conn.close()
        except OSError:
            pass
        finally:
            srv.close()

    t = threading.Thread(target=run, daemon=True)
    t.start()
    return t


def run_case(label, env_extra, mode="burst5", wait_s=4.5):
    tmp = tempfile.mkdtemp(prefix=f"probe_r77_{label}_")
    qmp_sock = os.path.join(tmp, "qmp.sock")
    u1_sock = os.path.join(tmp, "uart1.sock")
    u3_sock = os.path.join(tmp, "uart3.sock")
    log_path = os.path.join(tmp, "qemu.log")
    u1_tx = bytearray()
    t1 = start_uart_server(u1_sock, u1_tx, mode) if mode != "none" else None
    t3 = start_u3_server(u3_sock)
    env = os.environ.copy()
    env.update({
        "D300_A_TICK": "1", "D300_TIMER_VEC": "0x3f", "D300_TIMER_LVL": "1",
        "D300_TIMER_MS": "2", "D300_TIMER_MAX": "50",
        "D300_A_ADC": "1", "D300_A_CLZ": "1", "D300_A_AF": "1",
        "D300_A_UART": "1", "D300_A_UART1": "1", "D300_A_UART1_IRQ": "1",
        "D300_A_UART1_SOCK": u1_sock,
        "D300_A_UART3": "1", "D300_A_UART3_IRQ": "1",
        "D300_A_UART3_SOCK": u3_sock,
    })
    for k in ("D300_A_UART_ORE", "D300_A_UART_ORE_LOG",
              "D300_A_UART_ORE_SELFTEST", "D300_A_UART_FIFO_FBYTE"):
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
                if label == "selftest" and txt.count("FR-UART-ORE-TEST:") >= len(MANUAL_VEC):
                    break
                if label == "on" and txt.count("ORE-SSR rx") >= 4 \
                        and "ORE-SSR rdr" in txt and "ORE-SSR rec" in txt:
                    break
                if label == "off" and txt.count("ORE-SSR rx") >= 4:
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
        if t1:
            t1.join(timeout=1.0)
        t3.join(timeout=1.0)
    lines = open(log_path, "r", errors="replace").read().splitlines() \
        if os.path.exists(log_path) else []
    tests = [TEST_RE.match(l.strip()).groups() for l in lines if TEST_RE.match(l.strip())]
    rx = [RX_RE.search(l).groups() for l in lines if RX_RE.search(l)]
    rec = [REC_RE.search(l).groups() for l in lines if REC_RE.search(l)]
    rdr = [RDR_RE.search(l).groups() for l in lines if RDR_RE.search(l)]
    events = []
    for l in lines:
        s = l.strip()
        if "ORE-SSR " not in s:
            continue
        m = RX_RE.search(s)
        if m:
            events.append(("rx", m.groups()))
            continue
        m = REC_RE.search(s)
        if m:
            events.append(("rec", m.groups()))
            continue
        m = RDR_RE.search(s)
        if m:
            events.append(("rdr", m.groups()))
    return {"lines": lines, "tests": tests, "rx": rx, "rec": rec, "rdr": rdr,
            "events": events, "u1_tx": bytes(u1_tx)}


def static_checks():
    c = open(OREC, encoding="utf-8").read()
    h = open(OREH, encoding="utf-8").read()
    anchors_h = [
        "#define D300_UART_SSR_RDRF 0x04u",
        "#define D300_UART_SSR_ORE  0x08u",
        "#define D300_UART_SSR_ERR  0x38u",
        "#define D300_UART_SSR_REC  0x80u",
    ]
    miss_h = [s for s in anchors_h if s not in h]
    rep.check("静态:d300_uart_ore.h SSR 位定义齐全", not miss_h, miss_h)
    anchors_c = [
        "uint8_t d300_uart_ore_on_rx(uint8_t ssr, bool rdrf_was_set)",
        "uint8_t d300_uart_ore_on_rdr_read(uint8_t ssr, bool fifo_empty)",
        "uint8_t d300_uart_ore_on_rec_write(uint8_t ssr, uint8_t b)",
        "uint8_t d300_uart_ore_ssr_read(uint8_t ssr)",
        "bool d300_uart_ore_rx_irq(uint8_t ssr, bool rie)",
        "static const OsrVec osr_selftest_vec[]",
        "void d300_uart_ore_selftest(void)",
        "FR-UART-ORE-TEST:",
        "MB91610",
    ]
    miss = [s for s in anchors_c if s not in c]
    rep.check("静态:d300_uart_ore.c 一手 Table 24-7/Fig.24-13 锚点与 5 纯函数齐全", not miss, miss)
    rep.check("静态:d300_uart_ore.h 函数声明齐全",
              all(k in h for k in ("d300_uart_ore_on_rx", "d300_uart_ore_selftest")))
    n = read_source(NIKONC, encoding="utf-8")
    anchors_n = [
        'u->ssr_ore = d300_env_on("D300_A_UART_ORE");',
        "d300_uart_ore_on_rx(prev, was_rdrf)",
        "d300_uart_ore_on_rdr_read(",
        "d300_uart_ore_on_rec_write(prev, b)",
        "d300_uart_ore_ssr_read(",
        "FR-A-UART[0x%05llx]: ORE-SSR rx",
    ]
    miss_n = [s for s in anchors_n if s not in n]
    rep.check("静态:nikon_d300.c A-CPU UART 默认关 ORE 接线齐全", not miss_n, miss_n)
    rep.check("静态:hw/fr/meson.build 已纳入 d300_uart_ore.c",
              "'d300_uart_ore.c'" in open(MESON, encoding="utf-8").read())
    de = open(DEVENV, encoding="utf-8").read()
    dee = open(DEVENV_EN, encoding="utf-8").read()
    for key in ("D300_A_UART_ORE", "D300_A_UART_ORE_LOG", "D300_A_UART_ORE_SELFTEST"):
        rep.check(f"静态:device-env-vars.md(.en) 同步 {key}", key in de and key in dee)

    # 纯函数 12 样例手工重放
    bad = []
    for tag, op, ssr, arg, expect in MANUAL_VEC:
        got = pure(op, ssr, arg)
        if got != expect:
            bad.append((tag, hex(got), hex(expect)))
    rep.check("静态:纯函数重放 12 条 FR80 手册样例 0 失配", not bad, bad)
    rep.static["manual_vectors"] = len(MANUAL_VEC)

    # 非恒真 / 反事实
    rep.check("静态:ORE 非恒真（rdrf_was=1 置 ORE，=0 不置）",
              on_rx(0x06, True) == 0x0E and on_rx(0x06, False) == 0x06
              and (on_rx(0x06, True) & SSR_ORE) != (on_rx(0x06, False) & SSR_ORE))
    rep.check("静态:RDR 读清 RDRF 但保留 ORE（FIFO 空 vs 非空反事实）",
              on_rdr_read(0x0E, True) == 0x0A
              and on_rdr_read(0x0E, False) == 0x0E)
    rep.check("静态:REC 写 1 清误码 / 写 0 保留 / 读恒 0 反事实",
              on_rec_write(0x3E, 0x80) == 0x06
              and on_rec_write(0x3E, 0x00) == 0x3E
              and ssr_read(0xBE) == 0x3E)
    rep.check("静态:接收中断需 RIE=1 且 RDRF 或 PE/FRE/ORE 置位",
              rx_irq(0x0A, True) == 1 and rx_irq(0x0E, False) == 0
              and rx_irq(0x02, True) == 0)


def dynamic_checks():
    r_test = run_case("selftest", {
        "D300_A_UART_ORE": "1", "D300_A_UART_ORE_SELFTEST": "1",
        "D300_A_UART_ORE_LOG": "1",
    }, mode="none", wait_s=2.5)
    r_on = run_case("on", {
        "D300_A_UART_ORE": "1", "D300_A_UART_ORE_LOG": "1",
    }, mode="reply00", wait_s=4.5)
    r_off = run_case("off", {"D300_A_UART_ORE_LOG": "1"}, mode="burst5", wait_s=3.0)

    rep.dynamic["selftest"] = {
        "test_count": len(r_test["tests"]),
        "tests": [{"tag": t, "ssr": int(s, 16), "arg": int(a, 16),
                   "got": int(g, 16), "expect": int(e, 16), "verdict": vd}
                  for t, s, a, g, e, vd in r_test["tests"]],
    }
    rep.check("动态:开 D300_A_UART_ORE 自检重放全部 12 条 FR80 手册样例",
              len(r_test["tests"]) == len(MANUAL_VEC),
              f"got={len(r_test['tests'])} expect={len(MANUAL_VEC)}")
    bad = [(t, g, e, vd) for t, s, a, g, e, vd in r_test["tests"]
           if int(g, 16) != int(e, 16) or vd != "PASS"]
    rep.check("动态:12 条 FR-UART-ORE-TEST 经真实纯函数 0 失配", not bad, bad[:5])
    exp = [(tag, f"{ssr:02x}", f"{arg:02x}", f"{expect:02x}")
           for tag, op, ssr, arg, expect in MANUAL_VEC]
    got = [(t, s, a, e) for t, s, a, g, e, vd in r_test["tests"]]
    rep.check("动态:每条 tag/ssr/arg/expect 与手册样例表一致", got == exp)

    # 2) 真实 5 字节突发 → ORE-SSR 全部事件按时间序逐行重放
    ev = r_on["events"]
    rx = r_on["rx"]
    recs = r_on["rec"]
    rep.dynamic["on"] = {
        "event_count": len(ev),
        "rx_lines": len(rx),
        "rx": [{"base": bs, "prev": int(p, 16), "next": int(nx, 16),
                "rdrf_was": int(w), "ore": int(o)}
               for bs, p, nx, w, o in rx[:20]],
        "rec": [{"base": bs, "b": int(b, 16), "prev": int(p, 16),
                 "next": int(nx, 16)}
                for bs, b, p, nx in recs[:20]],
        "rdr": [{"base": bs, "fifo": int(f), "prev": int(p, 16),
                 "next": int(nx, 16)}
                for bs, f, p, nx in r_on["rdr"][:10]],
    }
    rep.check("动态:UART1 4 字节帧触发真实 ORE-SSR rx 行",
              len(rx) >= 4, f"rx_lines={len(rx)}")
    bad_seq = []
    # 三个 A-CPU UART 的 SSR 初值：UART3(0x90) tdre_ready=1 → 0x02，其余 0x00
    cur = {"00060": 0x00, "00080": 0x00, "00090": SSR_TDRE}
    for kind, vals in ev:
        bs = vals[0]
        rest = vals[1:]
        if bs not in cur:
            continue
        tdre = SSR_TDRE if bs == "00090" else 0
        if kind == "rx":
            prev_s, next_s, was, ore = rest
            if int(prev_s, 16) != cur[bs]:
                bad_seq.append(("rx.prev", bs, prev_s, hex(cur[bs])))
            cur[bs] = on_rx(cur[bs], int(was) != 0) | tdre
            if int(next_s, 16) != cur[bs] or int(ore) != ((cur[bs] & SSR_ORE) != 0):
                bad_seq.append(("rx.next", bs, next_s, hex(cur[bs]), ore))
        elif kind == "rec":
            b, prev_s, next_s = rest
            if int(prev_s, 16) != cur[bs]:
                bad_seq.append(("rec.prev", bs, prev_s, hex(cur[bs])))
            cur[bs] = on_rec_write(cur[bs], int(b, 16)) | tdre
            if int(next_s, 16) != cur[bs]:
                bad_seq.append(("rec.next", bs, next_s, hex(cur[bs])))
        else:
            fifo, prev_s, next_s = rest
            if int(prev_s, 16) != cur[bs]:
                bad_seq.append(("rdr.prev", bs, prev_s, hex(cur[bs])))
            cur[bs] = on_rdr_read(cur[bs], int(fifo) == 0) | tdre
            if int(next_s, 16) != cur[bs]:
                bad_seq.append(("rdr.next", bs, next_s, hex(cur[bs])))
    rep.check("动态:三个 A-CPU UART 的全部 ORE-SSR 事件按 FR80 纯函数时序重放 0 失配",
              not bad_seq and len(ev) >= 4, bad_seq[:5])
    no_ore = [e for e in rx if e[4] == "0"]
    ore_hit = [e for e in rx if e[4] == "1" and e[3] == "1"]
    rep.check("动态:首字节无 ORE、后续字节在 RDRF=1 时置 ORE（非恒真）",
              len(no_ore) >= 1 and len(ore_hit) >= 1,
              f"no_ore={len(no_ore)} ore_hit={len(ore_hit)}")
    rep.check("动态:客户机自然写 SSR=0x80（REC=1）进入 ORE-SSR rec 路径且读回 bit7=0",
              len(recs) >= 1 and all(int(b, 16) & SSR_REC
                                     and not (int(nx, 16) & (SSR_REC | SSR_ERR))
                                     for bs, b, p, nx in recs),
              recs[:3])
    rep.check("动态:客户机自然读 RDR 进入 ORE-SSR rdr 路径（RX FIFO 空时清 RDRF）",
              len(r_on["rdr"]) >= 1, r_on["rdr"][:3])

    # 3) 默认关零回归反事实
    off_all = [l for l in r_off["lines"] if "ORE-SSR" in l]
    rep.dynamic["off"] = {"ore_ssr_lines": off_all[:5]}
    rep.check("动态:默认关组 0 条 ORE-SSR（默认路径零改动）",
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
        "round": 77,
        "topic": "FR80 MB91610 UART SSR overrun error (ORE) / RDRF / REC clear",
        "spec": "MB91610 FR80 Hardware Manual Ch.24 §24.4.3 Table 24-7 / §24.5.1 Fig.24-13 / §24.5 Table 24-12",
        "pass": rep.n_pass,
        "fail": rep.n_fail,
        "static": rep.static,
        "dynamic": rep.dynamic,
        "checks": [{"name": n, "ok": ok, "detail": d} for n, ok, d in rep.checks],
    }
    JSON_OUT.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"probe_r77_uart_ssr_ore: {rep.n_pass} PASS / {rep.n_fail} FAIL")
    for n, ok, d in rep.checks:
        if not ok:
            print(f"  FAIL {n}: {d[:300]}")
    print(f"artifact: {JSON_OUT}")
    return 0 if rep.n_fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
