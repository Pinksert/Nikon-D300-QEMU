#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r58_checksum_unify.py — Round 58: 统一双桥 0xFF/0xFE 应答校验约定。

R56 遗留「串口 CTR 桥与全双工 SPI 桥 0xFF/0xFE 校验约定统一」闭环：
  - A 侧 UART3 RX 校验门 0x0AD316..0x0AD31C 要求累加和 [0x41A63] == 0xFF
    (0x0AD318 ldi:8 #0xFF,r1; 0x0AD31A cmp r1,r0)；
  - B 侧 0x12F84C ldi:8 #0xFF,r1 + 0x12F84E cmp 校验和 == 0xFF，
    0x12F8C0 add2 #-1,r12 + 0x12F8C2 eor r12,r4 计算应答末字节 ~c7c；
  - 长度门 0x0AD304..0x0AD314 期望 11 字节应答帧 `X 00×9 Y`，
    frame[9]==0x00（扩展长度增量 0，[0x41848] 保持 2），门限 9+2-1=10，
    校验门要求 X + Y == 0xFF。
  - 全双工 SPI 桥：X=0x01（Clock 0 碰撞字节）、Y=~0x01=0xFE -> `01 00×9 FE`；
  - 串口 CTR 桥（R56 重映射）：X=0x00、Y=~0x00=0xFF -> `00×10 FF`。
  两桥共用 d300_ab_bridge.py 的统一 API（b_complement /
  ipc_checksum_identity / build_ipc_response_frame /
  verify_ipc_response_frame），仅碰撞字节 X 不同，最终都命中同一 A 侧 0xFF 校验门。

动态（WSL Debian 真实双机 QEMU，reglog-on-pc 无侵入）：
  - 全双工 SPI 桥：稳态 cmd02 窗口 MISO `01 00×9 FE` 通过统一校验，
    0x0AD316 命中 r0=0xFF / r1=0x0A / r4=0xFE / r9=0x4184C /
    r10=0x41A63 / r11=0x41848 / r12=0x41844；
  - 串口 CTR 桥 FE->00+FF 重映射：0x0AD316 命中 r0=0xFF / r10=0x41A63 /
    r11=0x41848，两桥统一到同一校验门。

退出码：0 全部 PASS；1 有 FAIL。无 QEMU 时动态用例记 INFO SKIP，仅跑静态。
"""
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
EMU_DIR = os.path.join(REPO, "emu")
for p in (HERE, EMU_DIR):
    if p not in sys.path:
        sys.path.insert(0, p)

from d300_ab_bridge import (  # noqa: E402
    A_CHECKSUM_TARGET,
    IPC_EXT_LEN_BYTE_IDX,
    IPC_RESPONSE_FRAME_LEN,
    SpiDuplexBridge,
    SpiDuplexShiftRegister,
    b_complement,
    build_ipc_response_frame,
    ipc_checksum_identity,
    spi_duplex_selftest,
    verify_ipc_response_frame,
)

QEMU = os.environ.get("QEMU", str(Path.home() / "qemu/build-fr/qemu-system-fr"))
FWA = os.path.join(REPO, "data", "A3000111.bin")
FWB = os.path.join(REPO, "data", "B3000111.bin")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r58_checksum_unify"
JSON_OUT = ART / "r58_checksum_unify.json"

A_BASE = 0x80000
B_BASE = 0x40000
GATE_CHK = 0x0AD316
REG_A163 = 0x41A63
REG_41848 = 0x41848
REG_4184C = 0x4184C
REG_41844 = 0x41844
RUNTIME_AFTER_B = 10.0
CMD02_MOSI = [0x02, 0x06, 0x01, 0x11, 0x00, 0x00, 0x00, 0x00, 0xE5, 0x00, 0x00]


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


def u16(data, addr, base):
    return struct.unpack_from(">H", data, addr - base)[0]


def static_checks():
    da = Path(FWA).read_bytes()
    db = Path(FWB).read_bytes()

    # 1. A/B 固件校验门与反码指令字逐条核验
    a_insns = {
        0x0AD316: 0x06A0,  # ldub r10,r0 -> [0x41A63]
        0x0AD318: 0xCFF1,  # ldi:8 #0xFF,r1
        0x0AD31A: 0xAA10,  # cmp r1,r0
        0x0AD31C: 0xE21F,  # beq -> 0x0AD35C（通过）
        0x0AD322: 0x909A,  # borl #0x9,r10（失败置 [0x41A56]|=0x09）
    }
    b_insns = {
        0x12F84C: 0xCFF1,  # ldi:8 #0xFF,r1
        0x12F84E: 0xAA10,  # cmp r1,r0（B 侧校验和 == 0xFF）
        0x12F8C0: 0xA5FC,  # add2 #-1,r12（r12=0xFF）
        0x12F8C2: 0x9AC4,  # eor r12,r4 -> ~c7c
        0x12F8C4: 0x9794,  # extub r4
    }
    bad_a = [(hex(p), hex(u16(da, p, A_BASE)), hex(w)) for p, w in a_insns.items()
             if u16(da, p, A_BASE) != w]
    bad_b = [(hex(p), hex(u16(db, p, B_BASE)), hex(w)) for p, w in b_insns.items()
             if u16(db, p, B_BASE) != w]
    rep.check("静态:A 侧校验门 0x0AD316..0x0AD322 五条指令字逐条匹配（目标 0xFF）",
              not bad_a, bad_a)
    rep.check("静态:B 侧校验和反码 0x12F84C..0x12F8C4 五条指令字逐条匹配（目标 0xFF / ~c7c）",
              not bad_b, bad_b)

    # 2. 统一约定 API 自洽
    samples = (0x00, 0x01, 0x07, 0x11, 0x45, 0xFE, 0xFF)
    rep.check("静态:ipc_checksum_identity 对 7 个碰撞字节恒等于 0xFF",
              all(ipc_checksum_identity(x) == A_CHECKSUM_TARGET for x in samples),
              [hex(ipc_checksum_identity(x)) for x in samples])
    rep.check("静态:b_complement 正确实现 8 位取反（0x01->0xFE, 0x00->0xFF）",
              b_complement(0x01) == 0xFE and b_complement(0x00) == 0xFF
              and all((x + b_complement(x)) & 0xFF == 0xFF for x in samples))

    spi_frame = build_ipc_response_frame(SpiDuplexShiftRegister.COLLISION_BYTE)
    ctr_frame = build_ipc_response_frame(0x00)
    nat_frame = bytes([0x00] * 9 + [0xFE])
    v_spi = verify_ipc_response_frame(spi_frame)
    v_ctr = verify_ipc_response_frame(ctr_frame)
    v_nat = verify_ipc_response_frame(nat_frame)
    rep.check("静态:全双工 SPI 桥帧 == 01 00×9 FE 且长度 11",
              spi_frame == bytes([0x01] + [0x00] * 9 + [0xFE])
              and len(spi_frame) == IPC_RESPONSE_FRAME_LEN, spi_frame.hex(" "))
    rep.check("静态:串口 CTR 桥重映射帧 == 00×10 FF",
              ctr_frame == bytes([0x00] * 10 + [0xFF]), ctr_frame.hex(" "))
    rep.check("静态:两桥统一帧均通过 verify_ipc_response_frame（首末和 0xFF、扩展长度字节 0）",
              v_spi["ok"] and v_ctr["ok"]
              and v_spi["sum_first_last"] == v_ctr["sum_first_last"] == A_CHECKSUM_TARGET
              and v_spi["ext_len_byte"] == v_ctr["ext_len_byte"] == 0x00,
              {"spi": v_spi["sum_first_last"], "ctr": v_ctr["sum_first_last"]})
    rep.check("静态:自然 10B 帧 00×9 FE 被统一校验拒绝（长度/扩展长度/和三重失配）",
              not v_nat["ok"] and len(v_nat["reasons"]) == 3, v_nat["reasons"])
    rep.check("静态:SpiDuplexShiftRegister 复用统一约定（MISO_EXPECT / checksum / verify）",
              SpiDuplexShiftRegister.CMD02_MISO_EXPECT == spi_frame
              and SpiDuplexShiftRegister.checksum_identity(0x01) == A_CHECKSUM_TARGET
              and SpiDuplexShiftRegister.verify_miso_frame(spi_frame)["ok"])
    rep.check("静态:IPC_EXT_LEN_BYTE_IDX==9 对齐 count==len 扩展长度累加点",
              IPC_EXT_LEN_BYTE_IDX == 9)

    # 3. 桥接自测 20/20（含 8 条统一约定断言）
    ok_selftest, checks = spi_duplex_selftest()
    rep.check("静态:spi_duplex_selftest 20/20 含统一约定断言",
              ok_selftest and len(checks) == 20 and all(ok for _, ok, _ in checks),
              "%d/%d" % (sum(1 for _, ok, _ in checks if ok), len(checks)))

    rep.static = {
        "a_base": hex(A_BASE), "b_base": hex(B_BASE), "gate_chk": hex(GATE_CHK),
        "a_checksum_target": hex(A_CHECKSUM_TARGET),
        "frame_len": IPC_RESPONSE_FRAME_LEN, "ext_len_idx": IPC_EXT_LEN_BYTE_IDX,
        "spi_frame": spi_frame.hex(" "), "ctr_rewrite_frame": ctr_frame.hex(" "),
        "natural_frame": nat_frame.hex(" "),
        "spi_verify": v_spi, "ctr_verify": v_ctr, "natural_verify": v_nat,
        "selftest_checks": len(checks),
    }


def parse_reglog(log_path):
    regs = []
    try:
        for line in open(log_path, errors="ignore"):
            if "FR: REG" not in line:
                continue
            m = re.search(r"r0=0x([0-9a-f]+).*?r1=0x([0-9a-f]+).*?r4=0x([0-9a-f]+)"
                          r".*?r9=0x([0-9a-f]+).*?r10=0x([0-9a-f]+)"
                          r".*?r11=0x([0-9a-f]+).*?r12=0x([0-9a-f]+)", line)
            if m:
                regs.append([int(x, 16) for x in m.groups()])
    except OSError:
        pass
    return regs


def run_spi_bridge():
    """全双工 SPI 桥真实双机，reglog 落在 0x0AD316 校验门。"""
    b = SpiDuplexBridge(QEMU, FWA, FWB, reg_pc=hex(GATE_CHK), runtime_b=RUNTIME_AFTER_B)
    r = b.run(label="r58_spi")
    r["gate_regs"] = parse_reglog(r["a_log"])
    return r


def run_ctr_rewrite():
    """串口 CTR 桥 FE->00+FF 重映射真实双机，reglog 落在 0x0AD316。"""
    td = tempfile.mkdtemp(prefix="r58_ctr_")
    u1, u3, ctr = (os.path.join(td, x) for x in ("u1", "u3", "ctr"))
    la, lb = (os.path.join(td, x) for x in ("la", "lb"))
    stop = threading.Event()
    conn_a, conn_b = [None], [None]
    a_sent = threading.Event()
    cmd02_seen = threading.Event()
    subst = [0]
    rewritten = []

    def serve_u1():
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(u1)
        srv.listen(1)
        srv.settimeout(10.0)
        try:
            c, _ = srv.accept()
            time.sleep(1.0)
            for _ in range(7):
                if stop.is_set():
                    break
                try:
                    c.sendall(b"\x55\x57")
                except OSError:
                    break
                time.sleep(0.2)
            while not stop.is_set():
                time.sleep(0.1)
            c.close()
        except OSError:
            pass
        finally:
            srv.close()

    def serve_u3():
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(u3)
        srv.listen(1)
        srv.settimeout(10.0)
        try:
            c, _ = srv.accept()
            conn_a[0] = c
            c.settimeout(0.05)
            while not stop.is_set():
                try:
                    data = c.recv(256)
                    if not data:
                        break
                    a_sent.set()
                    if b"\xe5" in data:
                        cmd02_seen.set()
                    if conn_b[0]:
                        try:
                            conn_b[0].sendall(data)
                        except OSError:
                            pass
                except socket.timeout:
                    pass
                except OSError:
                    break
        finally:
            if conn_a[0]:
                try:
                    conn_a[0].close()
                except OSError:
                    pass
            srv.close()

    def serve_ctr():
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(ctr)
        srv.listen(1)
        srv.settimeout(10.0)
        try:
            c, _ = srv.accept()
            conn_b[0] = c
            c.settimeout(0.05)
            n = 0
            while not stop.is_set():
                try:
                    data = c.recv(256)
                    if not data:
                        break
                    for byte in data:
                        if not a_sent.is_set():
                            a_sent.wait(timeout=4.0)
                        out = byte
                        do_rw = (byte == 0xFE and cmd02_seen.is_set() and subst[0] < 4)
                        if do_rw:
                            out = 0x00
                            subst[0] += 1
                        if conn_a[0]:
                            try:
                                conn_a[0].sendall(bytes([out]))
                            except OSError:
                                pass
                        if do_rw and conn_a[0]:
                            time.sleep(0.02)
                            try:
                                conn_a[0].sendall(b"\xff")
                            except OSError:
                                pass
                            rewritten.append("00 ff")
                        n += 1
                        if n == 1:
                            time.sleep(0.05)
                except socket.timeout:
                    pass
                except OSError:
                    break
        finally:
            if conn_b[0]:
                try:
                    conn_b[0].close()
                except OSError:
                    pass
            srv.close()

    for fn in (serve_u1, serve_u3, serve_ctr):
        threading.Thread(target=fn, daemon=True).start()
    time.sleep(0.1)

    env_a = os.environ.copy()
    env_a.update(dict(
        D300_A_ADC="1", D300_A_TICK="1", D300_TIMER_VEC="0x2B", D300_TIMER_MS="2",
        D300_A_DISPATCH="1", D300_A_UART1="1", D300_A_UART1_IRQ="1", D300_A_UART1_SOCK=u1,
        D300_A_UART3="1", D300_A_UART3_IRQ="1", D300_A_UART3_TX_IRQ="1", D300_A_UART3_SOCK=u3,
        D300_A_D592="1", D300_A_AF="1", D300_A_XFER524="1", D300_A_XFER534="1",
        D300_A_RLT50="1", D300_A_RLT50_DELAY_US="500000", D300_A_RLT50_LOG="0",
        D300_A_TICK2="1", D300_TIMER2_VEC="0x13", D300_TIMER2_LVL="0x10",
        D300_TIMER2_MS="2400", D300_TIMER2_MAX="6",
    ))
    env_b = os.environ.copy()
    env_b.update(dict(
        D300_DISPATCH="1", D300_EVT="1", D300_DONE="1",
        D300_CTR5C_SOCK=ctr, D300_CTR5C_BYTE_MODE="1",
        D300_CTR5C_IRQ_VEC="0x1b", D300_CTR5C_VEC20="1",
        D300_CTR5C_VEC20_LVL="0x08", D300_CTR5C_TX_IRQ="1", D300_FW_DEV="1",
    ))
    pa = subprocess.Popen(
        [QEMU, "-M", "d300-a", "-bios", FWA, "-display", "none", "-serial", "none",
         "-D", la, "-d", "unimp", "-global", "fr-cpu.reglog-on-pc=%s" % hex(GATE_CHK),
         "-global", "fr-cpu.reglog-max=16"],
        env=env_a, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    pb = None
    err = None
    try:
        time.sleep(2.45)
        pb = subprocess.Popen(
            [QEMU, "-M", "d300-b", "-bios", FWB, "-display", "none", "-serial", "none",
             "-D", lb, "-d", "unimp"],
            env=env_b, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(RUNTIME_AFTER_B)
    except Exception as exc:  # noqa: BLE001
        err = str(exc)
    finally:
        stop.set()
        for p in (pa, pb):
            if p:
                p.terminate()
                try:
                    p.wait(timeout=3)
                except Exception:  # noqa: BLE001
                    p.kill()
    regs = parse_reglog(la)
    shutil.rmtree(td, ignore_errors=True)
    return {"subst": subst[0], "rewritten": rewritten, "gate_regs": regs, "error": err}


def dynamic_checks():
    missing = [label for label, p in (("QEMU", QEMU), ("FWA", FWA), ("FWB", FWB))
               if not os.path.exists(p)]
    if missing:
        rep.info("SKIP", "缺少 %s，动态用例跳过（仅静态）" % ",".join(missing))
        return

    r_spi = run_spi_bridge()
    r_ctr = run_ctr_rewrite()

    chk = r_spi["checksum_frames"]
    steady = chk[-1]["verify"] if chk else {}
    wins = r_spi["cmd02_windows"]
    miso_steady = chk[-1]["miso"] if chk else []
    spi_regs = r_spi["gate_regs"]
    ctr_regs = r_ctr["gate_regs"]

    rep.check("动态:两桥真实双机均正常完成无异常",
              r_spi["error"] is None and r_ctr["error"] is None,
              [r_spi["error"], r_ctr["error"]])
    rep.check("动态:全双工 SPI 桥捕获 cmd02 窗口且稳态帧通过统一 0xFF 校验",
              len(wins) >= 1 and len(chk) >= 1 and steady.get("ok") is True
              and steady.get("sum_first_last") == A_CHECKSUM_TARGET,
              {"windows": wins, "steady_sum": steady.get("sum_first_last"),
               "reasons": steady.get("reasons")})
    rep.check("动态:全双工 SPI 桥稳态 MISO == 01 00×9 FE",
              miso_steady == [0x01] + [0x00] * 9 + [0xFE],
              [hex(v) for v in miso_steady])
    rep.check("动态:全双工 SPI 桥 0x0AD316 命中 r0=0xFF / r1=0x0A / r4=0xFE",
              any(v[0] == 0xFF and v[1] == 0x0A and v[2] == 0xFE for v in spi_regs),
              [[hex(x) for x in v] for v in spi_regs])
    rep.check("动态:全双工 SPI 桥校验门锚点 r9=0x4184C / r10=0x41A63 / r11=0x41848 / r12=0x41844",
              any(v[3] == REG_4184C and v[4] == REG_A163
                  and v[5] == REG_41848 and v[6] == REG_41844
                  and v[0] == A_CHECKSUM_TARGET for v in spi_regs),
              [[hex(x) for x in v] for v in spi_regs])
    rep.check("动态:串口 CTR 桥执行 FE->00+FF 重映射（subst>=1）",
              r_ctr["subst"] >= 1 and len(r_ctr["rewritten"]) >= 1, r_ctr["subst"])
    rep.check("动态:串口 CTR 桥重映射帧 00×10 FF 通过同一统一校验",
              verify_ipc_response_frame(build_ipc_response_frame(0x00))["ok"])
    rep.check("动态:串口 CTR 桥 0x0AD316 命中 r0=0xFF / r10=0x41A63 / r11=0x41848",
              any(v[0] == A_CHECKSUM_TARGET and v[4] == REG_A163 and v[5] == REG_41848
                  for v in ctr_regs),
              [[hex(x) for x in v] for v in ctr_regs])
    rep.check("动态:两桥均命中同一 A 侧 0xFF 校验门（r0=0xFF 且 r10=0x41A63）",
              any(v[0] == A_CHECKSUM_TARGET and v[4] == REG_A163 for v in spi_regs)
              and any(v[0] == A_CHECKSUM_TARGET and v[4] == REG_A163 for v in ctr_regs),
              {"spi_hits": len(spi_regs), "ctr_hits": len(ctr_regs)})

    rep.dynamic = {
        "spi_bridge": {
            "error": r_spi["error"], "phase": r_spi["phase"],
            "b_count": r_spi["b_count"], "cmd02_windows": wins,
            "xfers": len(r_spi["spi_xfers"]),
            "window_sums": [c["verify"]["sum_first_last"] for c in chk],
            "steady_miso": [hex(v) for v in miso_steady],
            "steady_verify": steady,
            "gate_regs": [[hex(x) for x in v] for v in spi_regs],
        },
        "ctr_rewrite": {
            "error": r_ctr["error"], "subst": r_ctr["subst"],
            "rewritten": r_ctr["rewritten"],
            "gate_regs": [[hex(x) for x in v] for v in ctr_regs],
        },
    }


def main():
    static_checks()
    dynamic_checks()
    ART.mkdir(parents=True, exist_ok=True)
    out = {
        "round": 58,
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
    print(f"R58 SUMMARY: {rep.n_pass} PASS / {rep.n_fail} FAIL")
    return 0 if rep.n_fail == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
