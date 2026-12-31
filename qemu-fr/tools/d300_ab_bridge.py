#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""d300_ab_bridge.py —— Nikon D300 双 CPU（d300-a + d300-b）双进程启动与 IPC 桥接骨架。

背景：
  d300-a（A3000111.bin）与 d300-b（B3000111/112.bin）在低端 RAM（0x1000..0x3FFFF）
  和 ROM（0x80000..0xFFFFF）物理地址空间直接重叠，不能简单共用单核 system_memory。
  本工具在两个独立的 qemu-system-fr 进程中同时启动 A-CPU 与 B-CPU，分别挂接
  GDB RSP 调试端口与本地 Unix Domain Socket 帧总线，为后续把 d300_fwpeer.c 替身
  替换为真实 A↔B IPC 帧转发提供最小可运行骨架。

用法：
  QEMU=/path/to/qemu-system-fr \
    FWA=/path/to/A3000111.bin \
    FWB=/path/to/B3000112.bin \
    python3 qemu-fr/tools/d300_ab_bridge.py [--smoke-secs 1.5]

  # Round 50 1 字节全双工 SPI 移位寄存器桥接（需已重编的 D300_A_UART3_TX_ANY_RX 开关）
  python3 qemu-fr/tools/d300_ab_bridge.py --spi-duplex

  # 纯 Python 移位寄存器状态机自测（无需 QEMU）
  python3 qemu-fr/tools/d300_ab_bridge.py --spi-selftest
"""
import argparse
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
from collections import deque
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)



from d300_ab_proto import *  # noqa: F401,F403,E402


class SpiDuplexBridge:
    """把 R50 已验证的 1B 全双工 SPI 移位寄存器桥接提升为可复用组件。

    管理三个 Unix socket（A UART1 / A UART3 / B CTR5C），将 SpiDuplexShiftRegister
    接入真实 A/B 双机；phase 切入 "spi" 后持续由 A 时钟驱动移位，不再退回透明
    代理，从而解决 cmd 0x02 后 B 续发 cmd 0x01 时 A 停拍的问题，为 cmd 0x03+
    持续交互提供时钟通路。

    依赖已构建的 qemu-system-fr（含 D300_A_UART3_TX_ANY_RX=1 开关）与 A/B 固件；
    纯逻辑部分见 SpiDuplexShiftRegister / spi_duplex_selftest。
    """

    def __init__(self, qemu, fwa, fwb, runtime_a=2.45, runtime_b=9.5, reg_pc="0x0AD316",
                 watch_a=None, watch_b=None, spi_clock_ms=None,
                 a_rx_first_override=None, a_rx_response_first_override=None,
                 a_globals=None, b_globals=None, miso_fifo=False,
                 b_tx_irq_spi_gate=False,
                 a_uart1_late_pairs=0, a_uart1_late_start_s=40.0,
                 a_uart1_late_period_s=2.0, a_debug=None, a_dfilter=None,
                 a_uart1_late_burst=1, a_uart1_custom_script=None,
                 a_uart1_preload_pause=False):
        self.qemu = qemu
        self.fwa = fwa
        self.fwb = fwb
        self.runtime_a = runtime_a
        self.runtime_b = runtime_b
        self.reg_pc = reg_pc
        # 可选 D300_WATCH* 观测点注入（默认 None，不改变默认运行路径）；
        # 分别传给 A/B 两侧，便于给各自指定独立 D300_WATCH_LOG。
        self.watch_a = dict(watch_a) if watch_a else None
        self.watch_b = dict(watch_b) if watch_b else None
        # 主动时钟节拍（毫秒）：默认 None = 仅被动响应 A 的时钟；
        # 给定后 spi 阶段由桥接按节拍主动向 A 送当前 MISO latch，驱动
        # D300_A_UART3_TX_ANY_RX=1 重新武装 A 的 TX，避免 A 停拍死锁。
        self.spi_clock_ms = spi_clock_ms
        # Round 59 反事实：把 c01 阶段转发给 A 的首字节替换为指定值（0..255），
        # 用于验证 A 侧 [0x41A5D]（=RX 缓冲 [0x41952] 首字节）对下一命令的支配关系；
        # 默认 None = 完全不改写，保持默认运行路径零改动。
        self.a_rx_first_override = a_rx_first_override
        # Round 60 时机分离反事实：c01 协商阶段完全不动（保住 8 字节握手与 cmd 0x02 窗口），
        # 仅在 spi 阶段识别完整 11 字节应答帧 `01 00×9 FE` 后，把帧首字节 (X) 与末字节
        # (Y=~X) 一起重映射为 `X' 00×9 (~X')`，维持 frame[9]==0 且 X'+Y'==0xFF 的统一校验约定。
        # 例如 0x03 -> `03 00×9 FC`，用于验证 B->A 应答帧首字节=3 能否在保住 cmd 0x02
        # 验收的同时令 A 侧 [0x41A5D]/[0x41A5E] 装载 cmd 0x03；默认 None 零改动。
        self.a_rx_response_first_override = a_rx_response_first_override
        # Round 62 可选 -global 注入（默认 None = 完全不改 QEMU 命令行）：
        # 用于把上游触发/帧重映射落实到 C 设备模型后做真实双机反事实验证。
        self.a_globals = list(a_globals) if a_globals else []
        self.b_globals = list(b_globals) if b_globals else []
        # Round 110 方案 A：spi 阶段 B 突发字节 FIFO 缓冲开关（默认 False 零改动）
        self.miso_fifo = bool(miso_fifo)
        # Round 111 方案 B：B-CPU spi 阶段停自时钟 tx_timer、改由 A 的 SPI RX 字节
        # 逐拍驱动 vec=0x1B 移位（默认 False 零改动，需已重编带 SPI_GATE 旋钮的 QEMU）
        self.b_tx_irq_spi_gate = bool(b_tx_irq_spi_gate)
        # Round 159 诊断注入口（默认 0 = 零改动）：初始 7 对 UART1 字节发完后，
        # 在 a_uart1_late_start_s 秒起每 a_uart1_late_period_s 秒再向 A 侧
        # UART1 RX socket 送一对 "\x55\x57"；用于验证「0x8ECA8 之后再来一次
        # vec 0x23（RDR/FCR0 门控）⇒ 槽 0x3F074=0x8ED40 ⇒ D592 重武装」的时序。
        self.a_uart1_late_pairs = int(a_uart1_late_pairs or 0)
        self.a_uart1_late_start_s = float(a_uart1_late_start_s)
        self.a_uart1_late_period_s = float(a_uart1_late_period_s)
        # Round 256 可选：每次晚期发送 tick 连续发送 burst 对 "\x55\x57"（默认 1 逐字节零改动），
        # 用于在 50 ms sleep 粒度下提供持续外部 UART1 字节流而不改变字节内容与先后顺序。
        self.a_uart1_late_burst = max(1, int(a_uart1_late_burst or 1))
        # Round 258 可选：自定义外部 UART1 socket 发送脚本（元素为 (相对连接后秒数偏移, bytes) 升序列表）。
        # 默认 None 时完全走原有 7 对早期字节 + 晚期对字节分支，逐字节零改动；非 None 时只向 UART1
        # 外部 socket 按脚本时序写外部串口字节（绝不写 RAM、不注 IRQ/flag），用于发送带真实校验和的外部协议帧。
        self.a_uart1_custom_script = a_uart1_custom_script
        # Round 260 可选：配合 a_uart1_custom_script 在启动 A 时加 -S 暂停 CPU，待脚本首帧（offset<=0）
        # 真正写入 UART1 socket 后再经 HMP `cont` 放行，消除宿主调度导致的外部字节到达竞态；默认 False 零改动。
        self.a_uart1_preload_pause = bool(a_uart1_preload_pause)
        # Round 168 只读观测（默认 None = 原 -d unimp 零改动）：允许探针增强 A
        # 侧日志项/地址过滤（例如 -d unimp,exec + -dfilter 取函数内 TB 序列）。
        self.a_debug = a_debug
        self.a_dfilter = a_dfilter

    def run(self, label="spi_duplex"):
        td = tempfile.mkdtemp(prefix=f"d300_ab_spi_{label}_")
        u1 = os.path.join(td, "u1.sock")
        u3 = os.path.join(td, "u3.sock")
        ctr = os.path.join(td, "ctr.sock")
        la = os.path.join(td, "a.log")
        lb = os.path.join(td, "b.log")
        stop = threading.Event()
        a_sent_00 = threading.Event()
        b_tx_ev = threading.Event()
        u1_preloaded = threading.Event()
        lock = threading.Lock()
        conn_a, conn_b = [None], [None]
        sr = SpiDuplexShiftRegister(cmd_b=0x01, miso_fifo=self.miso_fifo)
        auto_clocks = [0]  # 主动时钟模式下桥接主动送 MISO 的次数
        # 只读观测：桥接实际发给 A 的字节流（c01 协商 / spi 应答），
        # 用于对拍 A 侧 RX 缓冲首字节 [0x41952] -> [0x41A5D] 的来源；零行为改动。
        a_rx_stream = []

        def serve_u1():
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(u1)
            srv.listen(1)
            srv.settimeout(10.0)
            try:
                c, _ = srv.accept()
                t_acc = time.time()
                if self.a_uart1_custom_script is not None:
                    for offset_s, payload in self.a_uart1_custom_script:
                        if stop.is_set():
                            break
                        due = t_acc + float(offset_s)
                        while not stop.is_set() and time.time() < due:
                            time.sleep(min(0.005, max(0.0005, due - time.time())))
                        if stop.is_set():
                            break
                        try:
                            c.sendall(bytes(payload))
                            if offset_s <= 0.0:
                                u1_preloaded.set()
                        except OSError:
                            break
                    while not stop.is_set():
                        time.sleep(0.1)
                    c.close()
                    return
                time.sleep(1.0)
                for _ in range(7):
                    if stop.is_set():
                        break
                    try:
                        c.sendall(b"\x55\x57")
                    except OSError:
                        break
                    time.sleep(0.2)
                for i in range(self.a_uart1_late_pairs):
                    if stop.is_set():
                        break
                    due = t_acc + self.a_uart1_late_start_s + i * self.a_uart1_late_period_s
                    while not stop.is_set() and time.time() < due:
                        time.sleep(0.05)
                    if stop.is_set():
                        break
                    try:
                        c.sendall(b"\x55\x57" * self.a_uart1_late_burst)
                    except OSError:
                        break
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
                c.settimeout((self.spi_clock_ms / 1000.0) if self.spi_clock_ms else 0.05)
                while not stop.is_set():
                    try:
                        data = c.recv(256)
                        if not data:
                            break
                        for byte in data:
                            if byte == 0x00:
                                a_sent_00.set()
                            with lock:
                                phase = sr.phase
                                miso = sr.pop_miso() if sr.miso_fifo else sr.miso_latch
                            b_tx_ev.clear()
                            if conn_b[0]:
                                try:
                                    conn_b[0].sendall(bytes([byte]))
                                except OSError:
                                    pass
                            if phase == "spi":
                                b_tx_ev.wait(timeout=0.05)
                                with lock:
                                    next_miso = ((sr.miso_q[0] if sr.miso_q else sr.miso_latch)
                                                 if sr.miso_fifo else sr.miso_latch)
                                    sr.xfers.append({
                                        "mosi": byte, "miso": miso, "next": next_miso,
                                    })
                                # Round 60 时机分离：仅 spi 阶段对发给 A 的字节做帧首/末字节
                                # 同步重映射，c01 协商阶段完全不动。X=0x01 碰撞字节 -> X'，
                                # Y=~0x01=0xFE 校验字节 -> ~X'，维持 X'+Y'==0xFF、frame[9]==0。
                                tx_miso = miso
                                if self.a_rx_response_first_override is not None:
                                    x1 = self.a_rx_response_first_override & 0xFF
                                    if miso == SpiDuplexShiftRegister.COLLISION_BYTE:
                                        tx_miso = x1
                                    elif miso == b_complement(SpiDuplexShiftRegister.COLLISION_BYTE):
                                        tx_miso = b_complement(x1)
                                try:
                                    c.sendall(bytes([tx_miso]))
                                    a_rx_stream.append(("spi", tx_miso))
                                except OSError:
                                    pass
                    except socket.timeout:
                        # 主动时钟模式：A 停拍时由桥接按节拍送当前 MISO latch，
                        # 借 TX_ANY_RX 重新武装 A 的 UART3 TX，推进 cmd 0x03+。
                        if self.spi_clock_ms:
                            with lock:
                                phase = sr.phase
                                miso = sr.pop_miso() if sr.miso_fifo else sr.miso_latch
                                xfer_n = len(sr.xfers)
                            # 只在首个 11 时钟 cmd 0x02 窗口完成后才补拍，
                            # 避免打乱已验证的 c01->spi 与 cmd 0x02 精确时序。
                            if phase == "spi" and xfer_n >= len(SpiDuplexShiftRegister.CMD02_MOSI):
                                tx_miso = miso
                                if self.a_rx_response_first_override is not None:
                                    x1 = self.a_rx_response_first_override & 0xFF
                                    if miso == SpiDuplexShiftRegister.COLLISION_BYTE:
                                        tx_miso = x1
                                    elif miso == b_complement(SpiDuplexShiftRegister.COLLISION_BYTE):
                                        tx_miso = b_complement(x1)
                                try:
                                    c.sendall(bytes([tx_miso]))
                                    a_rx_stream.append(("auto", tx_miso))
                                    auto_clocks[0] += 1
                                except OSError:
                                    break
                        continue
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
                while not stop.is_set():
                    try:
                        data = c.recv(256)
                        if not data:
                            break
                        for byte in data:
                            if not a_sent_00.is_set():
                                a_sent_00.wait(timeout=4.0)
                            with lock:
                                sr.b_count += 1
                                n = sr.b_count
                                was_spi = sr.phase == "spi"
                            if not was_spi:
                                # 与 R50 一致：先按切换前的 c01 阶段把该字节转发给 A，
                                # 第 8 字节送达后才切入 spi（该字节正是 A 发起 cmd 0x02 的触发）。
                                # Round 59 反事实：可选替换 c01 首字节以验证 [0x41A5D] 对下一命令的支配。
                                tx_byte = ((self.a_rx_first_override & 0xFF)
                                           if (n == 1 and self.a_rx_first_override is not None)
                                           else byte)
                                if conn_a[0]:
                                    try:
                                        conn_a[0].sendall(bytes([tx_byte]))
                                        a_rx_stream.append(("c01", tx_byte))
                                    except OSError:
                                        pass
                                if n == 1:
                                    time.sleep(0.05)
                                if n == 8:
                                    with lock:
                                        sr.miso_latch = 0x00
                                        sr.phase = "spi"
                            else:
                                with lock:
                                    if sr.miso_fifo:
                                        sr.miso_q.append(byte & 0xFF)
                                        sr.miso_latch = sr.miso_q[0]
                                    else:
                                        sr.miso_latch = byte & 0xFF
                                b_tx_ev.set()
                    except socket.timeout:
                        continue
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
            D300_A_UART3="1", D300_A_UART3_IRQ="1", D300_A_UART3_TX_IRQ="1",
            D300_A_UART3_TX_ANY_RX="1", D300_A_UART3_SOCK=u3,
            D300_A_D592="1", D300_A_AF="1", D300_A_XFER524="1", D300_A_XFER534="1",
            D300_A_RLT50="1", D300_A_RLT50_DELAY_US="500000", D300_A_RLT50_LOG="0",
            D300_A_TICK2="1", D300_TIMER2_VEC="0x13", D300_TIMER2_LVL="0x10",
            D300_TIMER2_MS="2400", D300_TIMER2_MAX="6",
        ))
        if self.watch_a:
            env_a.update(self.watch_a)
        env_b = os.environ.copy()
        env_b.update(dict(
            D300_DISPATCH="1", D300_EVT="1", D300_DONE="1",
            D300_CTR5C_SOCK=ctr, D300_CTR5C_BYTE_MODE="1",
            D300_CTR5C_IRQ_VEC="0x1b", D300_CTR5C_VEC20="1",
            D300_CTR5C_VEC20_LVL="0x08", D300_CTR5C_TX_IRQ="1", D300_FW_DEV="1",
        ))
        if self.b_tx_irq_spi_gate:
            env_b["D300_CTR5C_TX_IRQ_SPI_GATE"] = "1"
        if self.watch_b:
            env_b.update(self.watch_b)

        mon_preload = os.path.join(td, "preload_mon.sock")
        a_pause_args = (["-S", "-monitor", f"unix:{mon_preload},server,nowait"]
                        if self.a_uart1_preload_pause else [])
        pa = subprocess.Popen(
            [self.qemu, "-M", "d300-a", "-bios", self.fwa, "-display", "none", "-serial", "none",
             "-D", la, "-d", self.a_debug or "unimp"] + (
                 ["-dfilter", self.a_dfilter] if self.a_dfilter else []) + [
             "-global", f"fr-cpu.reglog-on-pc={self.reg_pc}",
             "-global", "fr-cpu.reglog-max=16"] + self.a_globals + a_pause_args,
            env=env_a, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL)
        pb = None
        err = None
        try:
            if self.a_uart1_preload_pause:
                if not u1_preloaded.wait(timeout=8.0):
                    raise RuntimeError("a_uart1_preload_pause: timeout waiting for UART1 first payload")
                deadline = time.time() + 5.0
                while True:
                    try:
                        ms = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                        ms.settimeout(2.0)
                        ms.connect(mon_preload)
                        buf = b""
                        end = time.time() + 2.0
                        while b"(qemu)" not in buf and time.time() < end:
                            buf += ms.recv(4096)
                        ms.sendall(b"cont\n")
                        buf = b""
                        end = time.time() + 2.0
                        while b"(qemu)" not in buf and time.time() < end:
                            buf += ms.recv(4096)
                        ms.close()
                        break
                    except OSError:
                        if time.time() >= deadline:
                            raise
                        time.sleep(0.01)
            time.sleep(self.runtime_a)
            pb = subprocess.Popen(
                [self.qemu, "-M", "d300-b", "-bios", self.fwb, "-display", "none", "-serial", "none",
                 "-D", lb, "-d", "unimp"] + self.b_globals,
                env=env_b, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL)
            time.sleep(self.runtime_b)
        except Exception as exc:  # noqa: BLE001
            err = f"运行异常: {exc}"
        finally:
            stop.set()
            for p in (pa, pb):
                if p:
                    p.terminate()
                    try:
                        p.wait(timeout=3)
                    except Exception:  # noqa: BLE001
                        p.kill()
        wins = sr.find_cmd02_windows()
        # Round 58：对每个完整 cmd02 窗口的 11 字节 MISO 应用双桥统一 0xFF/0xFE 校验约定
        chk_frames = [
            {"start": w, "miso": [x["miso"] for x in sr.xfers[w:w + len(SpiDuplexShiftRegister.CMD02_MOSI)]],
             "verify": verify_ipc_response_frame(
                 [x["miso"] for x in sr.xfers[w:w + len(SpiDuplexShiftRegister.CMD02_MOSI)]])}
            for w in wins
            if len(sr.xfers[w:w + len(SpiDuplexShiftRegister.CMD02_MOSI)]) == len(SpiDuplexShiftRegister.CMD02_MOSI)
        ]
        result = {
            "label": label, "error": err,
            "phase": sr.phase, "b_count": sr.b_count,
            "cmd02_windows": wins,
            "checksum_frames": chk_frames,
            "c01_decode": decode_c01_payload(bytes(b for ph, b in a_rx_stream if ph == "c01")),
            "spi_xfers": sr.xfers, "auto_clocks": auto_clocks[0],
            "a_rx_stream": a_rx_stream,
            "a_log": la, "b_log": lb,
            "watch_a_log": (self.watch_a or {}).get("D300_WATCH_LOG"),
            "watch_b_log": (self.watch_b or {}).get("D300_WATCH_LOG"),
        }
        return result


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--smoke-secs", type=float, default=1.2)
    ap.add_argument("--uart-a", action="store_true", help="启用 A-CPU RealOS + UART0 (GPS) Unix Socket 桥接")
    ap.add_argument("--uart3-a", action="store_true", help="启用 A-CPU RealOS + UART3 (0x00090..97, vec 0x24) Unix Socket 桥接")
    ap.add_argument("--ctr5c-b", action="store_true", help="启用 B-CPU 0x5C003000 IPC Unix Socket 帧口（默认不挂完成 IRQ）")
    ap.add_argument("--byte-mode", action="store_true", help="启用 B-CPU RealOS + D300_EVT=1 + D300_CTR5C_BYTE_MODE=1（逐字节 RX -> 原生 vec 0x1B / 0x12FDB4）")
    ap.add_argument("--spi-duplex", action="store_true", help="启用 Round 50 的 1 字节全双工 SPI 移位寄存器桥接（D300_A_UART3_TX_ANY_RX=1，cmd 0x02 自然通过并持续供时钟）")
    ap.add_argument("--spi-selftest", action="store_true", help="仅运行 SpiDuplexShiftRegister 纯 Python 自测（不依赖 QEMU）")
    ap.add_argument("--spi-response-first", type=lambda s: int(s, 0), default=None, metavar="0xNN",
                    help="Round 62：配合 --spi-duplex 透传 C 侧 D300_A_IPC_RESP_FIRST（1..255），"
                         "令 A UART3 RX 把应答帧 01 00x9 FE 重映射为 0xNN 00x9 (~0xNN)")
    ap.add_argument("--spi-response-log", action="store_true",
                    help="Round 64：配合 --spi-response-first 打开 D300_A_IPC_RESP_LOG=1，"
                         "在 A 日志打印 IPC-REMAP frame#N 映射帧计数")
    ap.add_argument("--spi-trace-c01", action="store_true",
                    help="Round 94：配合 --spi-duplex 打印解码后的 B 侧 C01 载荷与 A slot1 0xAA 比对摘要")
    args = ap.parse_args()

    if args.spi_selftest:
        ok, checks = spi_duplex_selftest()
        for name, passed, detail in checks:
            print(f"{'PASS' if passed else 'FAIL'} {name}" + (f"  [{detail}]" if detail and not passed else ""))
        print(f"SPI-DUPLEX SELFTEST: {sum(1 for _, p, _ in checks if p)}/{len(checks)} PASS")
        return 0 if ok else 1

    repo = Path(HERE).resolve().parents[1]
    qemu = os.environ.get("QEMU", str(Path.home() / "qemu/build-fr/qemu-system-fr"))
    fwa = os.environ.get("FWA", str(repo / "data/A3000111.bin"))
    fwb = os.environ.get("FWB", str(repo / "data/B3000112.bin"))

    for label, path in [("QEMU", qemu), ("FWA", fwa), ("FWB", fwb)]:
        if not os.path.exists(path):
            print(f"缺少 {label}: {path}")
            return 2

    if args.spi_duplex:
        watch_a = {}
        if args.spi_response_first is not None:
            if not (1 <= args.spi_response_first <= 255):
                print("FAIL --spi-response-first 需为 1..255")
                return 2
            watch_a["D300_A_IPC_RESP_FIRST"] = "0x%02x" % args.spi_response_first
            if args.spi_response_log:
                watch_a["D300_A_IPC_RESP_LOG"] = "1"
        bridge = SpiDuplexBridge(qemu, fwa, fwb, watch_a=watch_a or None)
        res = bridge.run(label="main")
        if watch_a:
            a_txt = open(res["a_log"], errors="replace").read()
            remaps = [l.strip() for l in a_txt.splitlines() if "IPC-REMAP frame#" in l]
            print("A/B IPC-REMAP: env=%s frames=%d first=%s" % (
                watch_a, len(remaps), remaps[0] if remaps else "-"))
        wins = res["cmd02_windows"]
        xfers = res["spi_xfers"]
        miso = [x["miso"] for x in xfers[wins[-1]:wins[-1] + len(SpiDuplexShiftRegister.CMD02_MOSI)]] if wins else []
        if args.spi_trace_c01:
            print(f"[C01-TRACE] {res.get('c01_decode')}")
        print(f"A/B SPI-DUPLEX: alive={res['error'] is None} phase={res['phase']} "
              f"b_count={res['b_count']} xfers={len(xfers)} cmd02_windows={len(wins)} "
              f"last_cmd02_miso={[hex(v) for v in miso]}")
        chk = res["checksum_frames"]
        steady = chk[-1]["verify"] if chk else None
        # 首个 cmd02 窗口处于 c01->spi 流水线填充期、尚未稳态；稳态窗口为最后一个
        print("A/B CHECKSUM-UNIFY: windows=%d steady_0xFF=%s steady_sum=%s all_window_sums=%s" % (
            len(chk), bool(steady and steady["ok"]),
            (steady["sum_first_last"] if steady else None),
            [c["verify"]["sum_first_last"] for c in chk]))
        if res["error"]:
            print(f"FAIL SPI-DUPLEX: {res['error']}")
            return 2
        if not wins:
            print("INCOMPLETE [NO_CMD02]：窗口内未捕获完整 11 时钟 cmd 0x02（需已重编的 D300_A_UART3_TX_ANY_RX 开关）")
            return 2
        print("PASS [SPI-DUPLEX]：1B 全双工 SPI 移位寄存器桥接完成 cmd 0x02 并持续供时钟")
        return 0

    tmp = tempfile.mkdtemp(prefix="d300_ab_")
    bus_sock = os.path.join(tmp, "ab_ipc.sock")
    mon_a = os.path.join(tmp, "mon_a.sock")
    mon_b = os.path.join(tmp, "mon_b.sock")
    log_a = os.path.join(tmp, "a.log")
    log_b = os.path.join(tmp, "b.log")
    port_a = free_port()
    port_b = free_port()

    bus = IpcBus(bus_sock)
    pa = pb = None
    try:
        bus.start()
        proxy_ok = proxy_selftest()
        env_a = None
        enable_uart3_a = args.uart3_a or args.byte_mode
        if args.uart_a or enable_uart3_a:
            env_a = {
                "D300_A_TICK": "1",
                # vec 0x3F (0x0FE776) 在未具备合法切换帧时会经 reti 跑飞至 RAM 数据表 0x0459A0；
                # 改用事件分发器 vec 0x2B (0x080588)，配合下方 D300_A_ADC=1 避免 0x09C97A 死等。
                "D300_TIMER_VEC": "0x2b",
                "D300_TIMER_LVL": "1",
                "D300_TIMER_MS": "2",
                # 默认不限拍：MAX=50 在 100ms 虚拟时间后停拍，A-CPU 协议任务不再被
                # 调度（实测会掩盖 RX ISR 之后的自然处理路径）。可用环境变量覆盖。
                "D300_TIMER_MAX": os.environ.get("D300_AB_A_TIMER_MAX", "0"),
                "D300_A_ADC": "1",
                "D300_A_CLZ": "1",
                "D300_A_AF": "1",
            }
            if args.uart_a:
                env_a["D300_A_UART"] = "1"
                env_a["D300_A_UART_SOCK"] = bus_sock
            if enable_uart3_a:
                env_a["D300_A_UART3"] = "1"
                env_a["D300_A_UART3_IRQ"] = "1"
                env_a["D300_A_UART3_SOCK"] = bus_sock
        pa = start_cpu(qemu, "d300-a", fwa, mon_a, log_a, port_a, extra_env=env_a)
        env_b = None
        if args.byte_mode:
            env_b = {
                "D300_DISPATCH": "1",
                "D300_EVT": "1",
                "D300_DONE": "1",
                "D300_CTR5C_SOCK": bus_sock,
                "D300_CTR5C_BYTE_MODE": "1",
            }
        elif args.ctr5c_b:
            env_b = {"D300_CTR5C_SOCK": bus_sock}
        pb = start_cpu(qemu, "d300-b", fwb, mon_b, log_b, port_b, extra_env=env_b)

        time.sleep(args.smoke_secs)

        ok_a = pa.poll() is None
        ok_b = pb.poll() is None
        pc_a = parse_pc(hmp_cmd(mon_a, "info registers")) if ok_a else None
        pc_b = parse_pc(hmp_cmd(mon_b, "info registers")) if ok_b else None

        # Test verified D300 A-CPU IPC frame codec on Unix socket bus (0x0ACFA0)
        bus._codec_test_active = True
        good_frame = encode_ab_frame(0x04, b"")  # 3B: 04 00 FB
        good_frame_ok = bus.send_frame(good_frame) == b"FRAME_OK:\x04\x00"
        bad_frame = good_frame[:-1] + bytes([(good_frame[-1] ^ 0x01)])
        bad_frame_rejected = bus.send_frame(bad_frame) == b"FRAME_BAD_CKSUM"
        # Also verify UART3 4-byte reference frame checksum matches 0x0ACFA0 rule
        u3_ref_ok = ab_checksum(b"\x04\x00\x00") == 0xFB
        bus._codec_test_active = False
        ok_bus = proxy_ok and good_frame_ok and bad_frame_rejected and u3_ref_ok

        print(f"A-CPU (d300-a, {Path(fwa).name}): alive={ok_a} pc={hex(pc_a) if pc_a is not None else None}")
        print(f"B-CPU (d300-b, {Path(fwb).name}): alive={ok_b} pc={hex(pc_b) if pc_b is not None else None}")
        uart_bytes = b"".join(f for f in bus.frames if f not in (b"PING_AB_BRIDGE", good_frame, bad_frame))
        print(f"IPC Bus [PROXY/CODEC]: ok={ok_bus} proxy={proxy_ok} good={good_frame.hex()}->{good_frame_ok} bad_rej={bad_frame_rejected} u3_ref={u3_ref_ok} uart_bytes={uart_bytes.hex()}")
        if args.uart_a:
            uart_regs = hmp_cmd(mon_a, "xp/8bx 0x00060") if ok_a else ""
            reg_line = next((l.strip() for l in uart_regs.splitlines() if "0000000000000060:" in l), None)
            print(f"A-CPU UART0 0x00060..67:  {reg_line}")
        if enable_uart3_a:
            u3_regs = hmp_cmd(mon_a, "xp/8bx 0x00090") if ok_a else ""
            u3_line = next((l.strip() for l in u3_regs.splitlines() if "0000000000000090:" in l), None)
            u3_isr = hmp_cmd(mon_a, "xp/1wx 0x3f078") if ok_a else ""
            isr_line = next((l.strip() for l in u3_isr.splitlines() if "000000000003f078:" in l), None)
            print(f"A-CPU UART3 0x00090..97:  {u3_line}")
            print(f"A-CPU UART3 ISR 0x3F078:  {isr_line}")
        if (args.uart_a or enable_uart3_a) and bus.frames:
            print(f"IPC frame log ({len(bus.frames)}):       {[f.hex() for f in bus.frames]}")
        byte_mode_ok = True
        if args.byte_mode:
            fwd_hex = b"".join(bus.forwarded).hex()
            lines_b = Path(log_b).read_text(errors="replace").splitlines() if Path(log_b).exists() else []
            lines_a = Path(log_a).read_text(errors="replace").splitlines() if Path(log_a).exists() else []
            b_rx = [l.strip() for l in lines_b
                    if "D300-CTR5C: IPC RX" in l or "FR-EVT: RX" in l]
            a_rx = [l for l in lines_a if "FR-A-UART[0x00090]: rx " in l]
            a_tx = [l for l in lines_a if "FR-A-UART[0x00090]: tx " in l]
            a_conn = any("connected" in l for l in lines_a)
            print(f"Byte-mode fwd ({len(bus.forwarded)}):     {fwd_hex}")
            print(f"A-CPU UART3 sock:          connected={a_conn} rx_bytes={len(a_rx)} tx_bytes={len(a_tx)}")
            print(f"B-CPU vec 0x1B RX hits:   {len(b_rx)}")
            byte_mode_ok = len(bus.forwarded) > 0 and len(b_rx) > 0

        passed = ok_a and ok_b and ok_bus and pc_a is not None and pc_b is not None
        if not passed:
            print("FAIL：双 CPU 自检未通过")
            return 1
        if args.byte_mode and not byte_mode_ok:
            print("INCOMPLETE [NO_REAL_AB_TRAFFIC]：--byte-mode 窗口内未捕获真实 A→B 转发字节或 B 端 vec 0x1B RX 命中")
            return 2
        print("PASS [CODEC/SKELETON]：双 CPU 并行启动 + 透明代理自检 + 0x0ACFA0 帧编解码/校验负对照通过（尚未接通 A↔B 双向固件应答）")
        return 0
    finally:
        for proc in (pa, pb):
            if proc and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except Exception:
                    proc.kill()
        bus.stop()


if __name__ == "__main__":
    raise SystemExit(main())
