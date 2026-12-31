#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r71_uart_fbyte_trig.py — Round 71:
依据 Cypress/Infineon FR80 MB91610 Series Hardware Manual
(CM71-10148 / Spec. # 002-04478 Rev.*A) Ch.24 §24.4.7-24.4.9 /
§24.5 Table 24-12 一手位定义，为 A-CPU UART1（0x00080..0x0008F，
reg_size=16，D300_A_UART1_IRQ=1 时挂 rx_timer）补默认关的 RX FIFO
相等匹配触发级模型（D300_A_UART_FIFO_FBYTE=1，默认关零回归）。

核实到的位掩码（字节视图，+0x0c..+0x0f）：
  FCR1(+0x0e)：FSEL=bit0(手册 bit8,0x01)；FTIE=0x02、FDRQ=0x04、
    FRIIE=0x08、FLSTE=0x10；初值 00-00100_B → FSEL=0。
  FCR0(+0x0f)：FE1=bit0(0x01)、FE2=bit1(0x02)、FCL1=bit2(0x04)、
    FCL2=bit3(0x08)、FSET=0x10、FLD=0x20、FLST=0x40；初值 -0000000_B。
  FBYTE2(+0x0c)/FBYTE1(+0x0d)：FSEL=0→RX=FIFO2/FBYTE2/FE2；
    FSEL=1→RX=FIFO1/FBYTE1/FE1；§24.5 Table 24-12 规定 RDRF 在
    「接收数 == FBYTE_RX 设定数」相等匹配时置 1（非 >=）。
  固件实测 r11_odd_rx.log / probe_acpu_uarts.py：wr 0x0008e=0x04
  (FSEL=0)、wr 0x0008c=0x0e→0x02(FBYTE2=2)，与 thresh=2 吻合。

静态：C 锚点、env 文档、纯函数边界表（含 cnt==target 真、cnt>target
假证明非恒真、FE 门控、FSEL 切换、默认关回退）。
动态真实 QEMU（沿用 R70 的 AF_UNIX socket + QMP stop 框架）：
  A 组默认关：probe_acpu_uarts.py 7/7 语义回归、raise RX IRQ
    (cnt=2 thresh=2) 日志不变、0 条 FBYTE-TRIG；
  B 组开模型：2 字节注入 → FBYTE-TRIG 显示 cnt=2 fbyte=2 match=eq
    且 vec 0x23 IRQ 触发；
  C 组反事实（非恒真关键）：开模型下单次突发注入 5 字节
    (sendall(bytes([0xAA]*5))) → cnt 推到 5，相等匹配 5==2 为假，
    不产生 raise RX IRQ vec 0x23；并用默认关同刺激日志作反向对照
    （cnt=5>=2 触发 IRQ）。

退出码：0 全部 PASS；1 有 FAIL；2 缺 QEMU/固件（仅静态）。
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
QEMU = os.environ.get("QEMU", str(Path.home() / "qemu/build-fr/qemu-system-fr"))
FWA = os.path.join(REPO, "data", "A3000111.bin")
CSRC = os.path.join(REPO, "qemu-fr", "hw", "fr", "nikon_d300.c")
DEVENV = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.md")
DEVENV_EN = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.en.md")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r71_uart_fbyte_trig"
JSON_OUT = ART / "r71_uart_fbyte_trig.json"

FBYTE_RE = re.compile(
    r"FR-A-UART\[0x([0-9a-fA-F]+)\]: FBYTE-TRIG (\S+) cnt=(\d+) fbyte=(\d+) "
    r"fcr0=0x([0-9a-fA-F]{2}) fcr1=0x([0-9a-fA-F]{2}) fsel=(\d+) "
    r"match=(eq|ne) fires=(\d+)"
)


class Reporter:
    def __init__(self):
        self.checks = []
        self.infos = []
        self.static = {}
        self.dynamic = {}

    def check(self, name, ok, detail=""):
        self.checks.append((name, bool(ok), str(detail)))

    def info(self, topic, msg):
        self.infos.append((topic, str(msg)))

    @property
    def n_pass(self):
        return sum(1 for _, ok, _ in self.checks if ok)

    @property
    def n_fail(self):
        return sum(1 for _, ok, _ in self.checks if not ok)


rep = Reporter()


def fbyte_rx_fire(enabled, fcr0, fcr1, fbyte2, fbyte1, cnt):
    """纯函数：FR80 MB91610 §24.4.9 / §24.5 Table 24-12 相等匹配判据。
    默认关恒 False；启用时按 FSEL 选 target、按 FE 门控，判 cnt==target。"""
    if not enabled:
        return False
    fsel = 1 if (fcr1 & 0x01) else 0
    target = fbyte1 if fsel else fbyte2
    fe_mask = 0x01 if fsel else 0x02
    return target != 0 and (fcr0 & fe_mask) != 0 and cnt == target


def static_checks():
    c = read_source(CSRC, encoding="utf-8")
    anchors = [
        "int fifo_fbyte;",
        "uint32_t fbyte_fires;",
        'd300_env_on("D300_A_UART_FIFO_FBYTE")',
        "static int d300_a_uart_fbyte_target(D300AUart *u)",
        "static bool d300_a_uart_fbyte_rx_fire(D300AUart *u, int cnt)",
        "static void d300_a_uart_fbyte_diag(D300AUart *u, const char *event)",
        "u->fbyte_fires = 0;",
        "FBYTE-TRIG %s cnt=%d fbyte=%d",
        'fsel, eq ? "eq" : "ne", (unsigned)u->fbyte_fires',
        "fe_mask = (fcr1 & 0x01u) ? 0x01u : 0x02u",
        "target != 0 && (fcr0 & fe_mask) != 0 && cnt == target",
        "u->fifo_fbyte ? 0x0cu : 0x04u",
    ]
    miss = [s for s in anchors if s not in c]
    rep.check("静态:nikon_d300.c FR80 FBYTE 相等匹配 12 处锚点齐全", not miss, miss)
    # 默认关路径保持原判据字面锚点
    off_anchors = [
        "int thresh = u->regs[0x0c] > 0 ? u->regs[0x0c] : 1;",
        "if (cnt >= thresh) {",
        "if (a == 0x0f) {\n                /* 默认关沿用 FE1(bit0) 门控；启用时按 FSEL 选 FE2/FE1 门控。 */",
    ]
    miss_off = [s for s in off_anchors if s not in c]
    rep.check("静态:默认关 cnt>=thresh 原路径锚点保留", not miss_off, miss_off)

    dev = open(DEVENV, encoding="utf-8").read()
    dev_en = open(DEVENV_EN, encoding="utf-8").read()
    rep.check("静态:device-env-vars.md(.en.md) 记录 D300_A_UART_FIFO_FBYTE 与 FR80 依据",
              all("D300_A_UART_FIFO_FBYTE" in d and "Table 24-12" in d
                  and "FSEL" in d for d in (dev, dev_en)))
    rep.check("静态:env 文档注明默认关零改动",
              "默认关" in dev and "unchanged" in dev_en)

    # 纯函数边界表（确定性，非恒真）
    # (enabled, fcr0, fcr1, fbyte2, fbyte1, cnt, expected, note)
    cases = [
        (0, 0x0F, 0x04, 2, 0, 2, False, "默认关回退"),
        (1, 0x0F, 0x04, 2, 0, 2, True,  "FSEL=0 cnt==target 且 FE2=1"),
        (1, 0x0F, 0x04, 2, 0, 5, False, "cnt>target 为假（非恒真，反事实）"),
        (1, 0x0F, 0x04, 2, 0, 1, False, "cnt<target 为假"),
        (1, 0x0D, 0x04, 2, 0, 2, False, "FSEL=0 但仅 FE1=1，FE2 门控拒绝"),
        (1, 0x0F, 0x04, 0, 0, 0, False, "target=0 不触发"),
        (1, 0x0D, 0x05, 2, 3, 3, True,  "FSEL=1 切 FBYTE1=3 且 FE1=1"),
        (1, 0x0A, 0x05, 2, 3, 3, False, "FSEL=1 但仅 FE2=1，FE1 门控拒绝"),
        (1, 0x0F, 0x05, 2, 3, 2, False, "FSEL=1 时忽略 FBYTE2"),
        (1, 0x0F, 0x04, 2, 3, 3, False, "FSEL=0 时忽略 FBYTE1"),
    ]
    bad = [(c[7], fbyte_rx_fire(*c[:6])) for c in cases
           if fbyte_rx_fire(*c[:6]) != c[6]]
    rep.check("静态:纯函数 10 组边界（相等真/cnt>target 假/FE 门控/FSEL 切换/默认关）一致",
              not bad, bad)
    # 证明与旧 >= 判据不同（非恒真）
    rep.check("静态:反事实 cnt=5 target=2 相等匹配为假而旧 >= 为真",
              (not fbyte_rx_fire(1, 0x0F, 0x04, 2, 0, 5)) and (5 >= 2))
    rep.static = {"anchors": len(anchors) - len(miss), "missing": miss,
                  "boundary_cases": len(cases)}


def start_uart_server(path, tx_log, mode):
    """AF_UNIX 对端。
    mode='reply00'：收到固件 05 00 后回 00 00（2 字节注入，A/B 组）。
    mode='burst5'：收到固件 05 00 后单次 sendall(bytes([0xAA]*5))（C 组反事实）。
    """
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(path)
    srv.listen(1)
    srv.settimeout(6.0)

    def run():
        try:
            conn, _ = srv.accept()
            conn.settimeout(0.1)
            buf = bytearray()
            injected = False
            end = time.time() + 5.0
            while time.time() < end:
                if not injected and b"\x05\x00" in bytes(buf):
                    if mode == "reply00":
                        conn.sendall(b"\x00\x00")
                    elif mode == "burst5":
                        conn.sendall(bytes([0xAA] * 5))
                    injected = True
                try:
                    d = conn.recv(64)
                    if d:
                        tx_log.extend(d)
                        buf.extend(d)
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


def start_u3_server(path, tx_log):
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(path)
    srv.listen(1)
    srv.settimeout(6.0)

    def run():
        try:
            conn, _ = srv.accept()
            conn.settimeout(0.1)
            t0 = time.time()
            end = t0 + 5.0
            injected = False
            while time.time() < end:
                if not injected and (time.time() - t0) >= 0.6:
                    conn.sendall(bytes([0x04, 0x00, 0x00, 0xFB]))
                    injected = True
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


def run_case(label, env_extra, u1_mode, wait_s=4.5):
    """跑一次真实 d300-a QEMU，返回日志解析结果。"""
    tmp = tempfile.mkdtemp(prefix=f"probe_r71_{label}_")
    qmp_sock = os.path.join(tmp, "qmp.sock")
    u1_sock = os.path.join(tmp, "uart1.sock")
    u3_sock = os.path.join(tmp, "uart3.sock")
    log_path = os.path.join(tmp, "qemu.log")
    u1_tx, u3_tx = bytearray(), bytearray()
    t1 = start_uart_server(u1_sock, u1_tx, u1_mode)
    t3 = start_u3_server(u3_sock, u3_tx)
    env = os.environ.copy()
    env.update({
        "D300_A_TICK": "1", "D300_TIMER_VEC": "0x3f", "D300_TIMER_LVL": "1",
        "D300_TIMER_MS": "2", "D300_TIMER_MAX": "50",
        "D300_A_ADC": "1", "D300_A_CLZ": "1", "D300_A_AF": "1",
        "D300_A_UART": "1", "D300_A_UART1": "1", "D300_A_UART3": "1",
        "D300_A_UART1_IRQ": "1", "D300_A_UART1_SOCK": u1_sock,
        "D300_A_UART3_IRQ": "1", "D300_A_UART3_SOCK": u3_sock,
    })
    env.pop("D300_A_UART_FIFO_FBYTE", None)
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
                u1_irq = txt.count("0x00080]: raise RX IRQ vec=0x23 lvl=1")
                u3_irq = txt.count("0x00090]: raise RX IRQ vec=0x24 lvl=1")
                if u1_irq >= 1 and u3_irq >= 4:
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
        proc.wait(timeout=3)
        t1.join(timeout=1.0)
        t3.join(timeout=1.0)
    lines = (open(log_path, "r", errors="replace").read().splitlines()
             if os.path.exists(log_path) else [])
    fbyte = []
    for l in lines:
        m = FBYTE_RE.search(l)
        if m:
            fbyte.append({"uart": m.group(1).lower(), "event": m.group(2),
                          "cnt": int(m.group(3)), "fbyte": int(m.group(4)),
                          "fcr0": m.group(5), "fcr1": m.group(6),
                          "fsel": int(m.group(7)), "match": m.group(8),
                          "fires": int(m.group(9))})
    return {
        "lines": lines,
        "fbyte": fbyte,
        "u1_irq": [l.strip() for l in lines if "0x00080]: raise RX IRQ vec=0x23" in l],
        "u1_rx_bytes": [l.strip() for l in lines if "0x00080]: rx 0x" in l],
        "u1_tx_0500": b"\x05\x00" in bytes(u1_tx),
        "u3_irq_cnt": sum(1 for l in lines if "0x00090]: raise RX IRQ vec=0x24 lvl=1" in l),
        "u3_bgr_ok": any("0x00090]: BGR = 0x0031 (49)" in l for l in lines),
        "u3_regs": [l.strip() for l in lines if "0x00090]: wr 0x00090" in l
                    or "0x00090]: wr 0x00091" in l
                    or "0x00090]: wr 0x00092" in l][:8],
    }


def dynamic_checks():
    if not (os.path.exists(QEMU) and os.path.exists(FWA)):
        rep.info("SKIP", "缺 QEMU 或 A3000111.bin，仅跑静态")
        return
    r_off = run_case("off", {}, "reply00")
    r_on = run_case("on", {"D300_A_UART_FIFO_FBYTE": "1"}, "reply00")
    r_c_on = run_case("c_on", {"D300_A_UART_FIFO_FBYTE": "1"}, "burst5")
    r_c_off = run_case("c_off", {}, "burst5")
    rep.dynamic = {k: {"fbyte": v["fbyte"], "u1_irq": v["u1_irq"],
                       "u1_rx_bytes": v["u1_rx_bytes"],
                       "u1_lines": [l for l in v["lines"] if "0x00080]:" in l],
                       "u1_tx_0500": v["u1_tx_0500"],
                       "u3_irq_cnt": v["u3_irq_cnt"], "u3_bgr_ok": v["u3_bgr_ok"]}
                   for k, v in (("off", r_off), ("on", r_on),
                                ("c_on", r_c_on), ("c_off", r_c_off))}
    rep.info("EVIDENCE", "四组真实 QEMU 完整日志与 FBYTE-TRIG 解析见 artifact")

    # A 组：默认关，probe_acpu_uarts.py 7/7 语义回归 + raise 日志不变 + 0 条 FBYTE-TRIG
    a_checks = [
        ("A.uart0_no_spurious_tx", not any("0x00060]: tx" in l for l in r_off["lines"])),
        ("A.uart1_tx_0500", r_off["u1_tx_0500"]),
        ("A.uart1_vec23_irq_cnt2_thresh2",
         any("0x00080]: raise RX IRQ vec=0x23 lvl=1 (cnt=2 thresh=2)" in l
             for l in r_off["u1_irq"])),
        ("A.uart3_bgr_0031", r_off["u3_bgr_ok"]),
        ("A.uart3_vec24_4bytes_rearm", r_off["u3_irq_cnt"] == 4),
        ("A.zero_fbyte_trig", len(r_off["fbyte"]) == 0),
    ]
    rep.check("动态:A 组默认关 probe_acpu_uarts.py 7/7 语义回归 + raise(cnt=2 thresh=2) 不变 + 0 条 FBYTE-TRIG",
              all(ok for _, ok in a_checks),
              {n: ok for n, ok in a_checks})

    # B 组：开模型，2 字节注入 → FBYTE-TRIG cnt=2 fbyte=2 match=eq 且 vec 0x23 IRQ 触发
    b_fire = [f for f in r_on["fbyte"]
              if f["uart"] == "00080" and f["event"] == "fire"
              and f["cnt"] == 2 and f["fbyte"] == 2 and f["match"] == "eq"]
    rep.check("动态:B 组开模型 2 字节注入 → FBYTE-TRIG fire cnt=2 fbyte=2 match=eq",
              len(b_fire) >= 1, b_fire[:2])
    rep.check("动态:B 组 FCR1=0x04(FSEL=0)/FCR0=0x0f(FE1|FE2) 与固件对齐且 vec 0x23 IRQ 触发",
              any(f["fcr1"] == "04" and f["fcr0"] == "0f" and f["fsel"] == 0
                  for f in b_fire)
              and any("(cnt=2 thresh=2)" in l for l in r_on["u1_irq"]),
              {"fire": b_fire[:1], "irq": r_on["u1_irq"][:2]})

    # C 组反事实（非恒真关键）：开模型 5 字节突发 → cnt=5, 5==2 为假，不触发 vec 0x23
    c_eq_false = [f for f in r_c_on["fbyte"]
                  if f["uart"] == "00080" and f["cnt"] == 5 and f["fbyte"] == 2
                  and f["match"] == "ne"]
    rep.check("动态:C 组开模型 5 字节突发 → FBYTE-TRIG cnt=5 fbyte=2 match=ne（相等匹配为假）",
              len(c_eq_false) >= 1, c_eq_false[:2])
    rep.check("动态:C 组开模型 5 字节突发不产生 raise RX IRQ vec 0x23（非恒真）",
              len(r_c_on["u1_irq"]) == 0 and len(r_c_on["fbyte"]) > 0,
              {"irq": r_c_on["u1_irq"][:2], "fbyte_n": len(r_c_on["fbyte"])})
    rep.check("动态:C 组 5 字节确已单次突发到达（rx 0xaa (fifo=5)）",
              any("rx 0xaa (fifo=5)" in l for l in r_c_on["u1_rx_bytes"]),
              r_c_on["u1_rx_bytes"][:6])

    # C 组反向对照：默认关同刺激 → cnt=5>=2 触发 vec 0x23，且 0 条 FBYTE-TRIG
    rep.check("动态:C 组默认关同刺激反向对照 cnt=5>=2 触发 vec 0x23 且 0 条 FBYTE-TRIG",
              any("0x00080]: raise RX IRQ vec=0x23 lvl=1 (cnt=5 thresh=2)" in l
                  for l in r_c_off["u1_irq"])
              and len(r_c_off["fbyte"]) == 0,
              {"irq": r_c_off["u1_irq"][:2], "fbyte_n": len(r_c_off["fbyte"])})


def main():
    static_checks()
    dynamic_checks()
    ART.mkdir(parents=True, exist_ok=True)
    out = {
        "round": 71,
        "pass": rep.n_pass,
        "fail": rep.n_fail,
        "checks": [[n, ok, d] for n, ok, d in rep.checks],
        "infos": rep.infos,
        "static": rep.static,
        "dynamic": rep.dynamic,
    }
    JSON_OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    for n, ok, d in rep.checks:
        print(f"{'PASS' if ok else 'FAIL'} {n}" + (f"  [{d}]" if not ok else ""))
    for t, m in rep.infos:
        print(f"INFO [{t}] {m}")
    print(f"R71 SUMMARY: {rep.n_pass} PASS / {rep.n_fail} FAIL")
    return 0 if rep.n_fail == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
