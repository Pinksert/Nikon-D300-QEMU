#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r269_cmd0d_live_ab_bridge_handoff.py — Round 269（P1 §1）

子缺口（承接 R268 下一步① 与 R262 的 `cmd 0x0D` RX/bit14/bit14→`cmd 0x0E`/Task 2 链）：
在**真实 A 进程（`d300-a` + `A3000111.bin`）与真实 B 进程（`d300-b` + `B3000111.bin`）**经
`d300_ab_bridge.SpiDuplexBridge` 纯透传（`miso_fifo=False`、零字节重映射、零协议帧注入）桥接时，
B 侧用 R268 的真实 FAT32/CRC 生产链产生 `cmd 0x0D`（tid7 纯函数跳板只做入口替身），观测：
  1) B→A 线上真实 `cmd 0x0D` 帧（mode 1 `0D 01 80 71` / mode 2 `0D 01 40 B1`）到达 A 并被 A 的真实
     RX/分派链接收：`0xAD0B0`（`r4=cmd`）含 `cmd 0x0D`、payload 写入 `0x3F9A2`、`0x9EB62` 真实置位
     `0x3F8C7` bit14（`0x40`，R262 D3 中 0 命中的点）；
  2) A 侧后续真实执行 `cmd 0x0E` 链 `0x880CA`（`sta_tsk(2,0)` SVC `0xE9`）并启动 A Task 2（在
     Task 2 入口专项运行中 `0x89632` 命中，或在主运行中以 `0x880CA` + `0xAD0B0 r4=14` 验证）；
  3) A 真实回发 `cmd 0x0E` 应答帧（mode 1 `0E 03 80 00 00 6E` / mode 2 `0E 03 40 00 00 AE`），
     B 的真实 RX 拷贝函数（PC `0x12E45A`）把首字节写入 `D44B`，并真实调用 B 的 RX 回调 `0x12EE6A`；
  4) 反向唤醒闭环（mode 2 主证）：B 的 mode 2 生产者 `0x17AF0A` 在 `wai_flg(3,0x4000)`
     （SVC `0xD2`，无超时，PC `0x17B158`）里真实阻塞多秒（HMP 被动采样 `tid7` 状态 `0x100004` 且
     `D44B=0`），在 A 的真实应答到达、回调执行 `set_flg(3,0x4000)`（`0x12EE90` SVC `0xD0`）之后，
     B 从 `wai_flg` 自然返回（`0x17B15A` 命中）——严格按同一 `b.log` 行序断言因果顺序。

严格边界（防止误读为 P1 已自然打通）：
  - **零 C/H 改动、零新增 env、零客户机门变量/mode/D442/0x843E/flag 内存写入、零协议字节改写/注入**。
  - 显式替身/模型配置：tid7 纯函数入口跳板替代物理按键/菜单入口；外部 CF FAT32 镜像与 `D300_CF_CIS22=1`
    元组；默认关模型 `D300_TIMER_TICK`（2ms 定时器，`D300_TIMER_LVL=0x12` 对齐 ICR08 `0x12`）、
    `D300_FW_STAGE`、临时 scratch `D300_FLASH`（镜像位于临时目录，B 触发文件与自身固件同字节）、
    `D300_EXPEED`/`D300_EXPEED_BUS_OTHER` 与桥接 `D300_FW_DEV`/`SPI_GATE_NATURAL`；`D300_FW_PEER` 强制关。
  - mode 1 的 `0x17AE82` 有 500 个 OS tick（`[0x68000114]`，`0x40492` 读取）超时预算：在 Python socket
    桥接下 A 的全链应答实测晚于该窗口到达，故 mode 1 的 `0x17AE82` 返回 `r4=0` 并干净返回（跳板 DONE
    到达、未进入不返回的 Flash 例程）。
  - mode 2 的 `0x17AF0A` 被真实应答的 `flag 3 0x4000` 唤醒后，因 `D44B=0x40` 不含低 3 位退出位
    （`0x17B00E` mask `0x04`、`0x17B02E` mask `0x01`、`0x17B07C` mask `0x02`）再次进入 `wai_flg` 阻塞，
    说明后续多阶段 A↔B 握手阶段尚未闭合——P1 §1 仍保持 `[OPEN]`。

退出码：0 全 PASS；1 有 FAIL；2 环境缺失。
"""
from __future__ import annotations

import json
import os
import re
import shutil
import socket
import struct
import sys
import threading
import time
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(REPO / "emu"))

import fr_dis  # noqa: E402
import fr_emu  # noqa: E402
import probe_natural_fat32 as pnf  # noqa: E402
import probe_r268_cmd0d_fs_crc_producer_chain as r268  # noqa: E402
import probe_r262_cmd0d_rx_contract_b_producer_gates_and_bit14_chain as r262  # noqa: E402
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402

QEMU = r268.QEMU
FWA = r268.FWA
FWB = r268.FWB
B_BASE = 0x40000
A_BASE = 0x80000

ART_DIR = REPO / "results" / "analysis" / "artifacts" / "r269_cmd0d_live_ab_bridge_handoff"
ART_JSON = ART_DIR / "r269_cmd0d_live_ab_bridge_handoff.json"

A_TCB_TID2 = 0x45A28
A_TASK2_ENTRY = 0x89632
B_TID7_TCB = 0x68000244

REG_RE = re.compile(r"FR: REG pc=0x([0-9a-fA-F]+) (.*?) steps=(\d+)")
STW_RE = re.compile(
    r"FR-STW: pc=0x([0-9a-fA-F]+) addr=0x([0-9a-fA-F]+) size=(\d+) "
    r"old=0x([0-9a-fA-F]+) new=0x([0-9a-fA-F]+) steps=(\d+)"
)
KV_RE = re.compile(r"r(\d+)=0x([0-9a-fA-F]+)")

NOTES: list = []
RESULTS: list = []
METRICS: dict = {}


def check(name, cond, detail=""):
    ok = bool(cond)
    RESULTS.append({"name": name, "pass": ok, "detail": str(detail)})
    print(("PASS " if ok else "FAIL ") + name + ((" | " + str(detail)) if detail else ""), flush=True)
    return ok


class Hmp:
    """线程安全 HMP 客户端：先读提示符再发命令，读到下一提示符即返回（避免首包截断）。"""

    def __init__(self, path, timeout=6.0):
        self.lock = threading.Lock()
        self.s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.s.settimeout(timeout)
        self.s.connect(path)
        self.buf = b""
        self._until_prompt()

    def _until_prompt(self):
        dl = time.time() + 6.0
        while time.time() < dl:
            idx = self.buf.find(b"(qemu)")
            if idx >= 0:
                end = idx + len(b"(qemu)")
                out = self.buf[:end]
                self.buf = self.buf[end:].lstrip(b" \r\n")
                return out.decode("utf-8", errors="replace")
            d = self.s.recv(65536)
            if not d:
                break
            self.buf += d
        return self.buf.decode("utf-8", errors="replace")

    def cmd(self, text):
        with self.lock:
            self.s.sendall((text + "\n").encode("utf-8"))
            return self._until_prompt()

    def close(self):
        try:
            self.s.close()
        except OSError as exc:
            NOTES.append("hmp close: %s" % str(exc)[:60])


def hmp_read(h, work, addr, size, tag):
    fn = Path(work) / ("pm_%s_%x_%x.bin" % (tag, addr, time.time_ns() % 10**12))
    h.cmd('pmemsave 0x%x 0x%x "%s"' % (addr, size, fn))
    for _ in range(20):
        if fn.exists() and fn.stat().st_size == size:
            break
        time.sleep(0.02)
    data = fn.read_bytes()
    try:
        fn.unlink()
    except OSError as exc:
        NOTES.append("pmem unlink: %s" % str(exc)[:60])
    if len(data) != size:
        raise RuntimeError("pmemsave short read at %#x: %d != %d" % (addr, len(data), size))
    return data


def hmp_u32(h, work, addr, tag):
    return struct.unpack(">I", hmp_read(h, work, addr, 4, tag))[0]


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def pure_payload_gate(p):
    """A 侧 `0x9EAF2` payload 门纯函数（R262 A3：`p & 0xC0 != 0` 才可能置 bit14）。"""
    return (p & 0xC0) != 0


def run_a_9eaf2_oracle(arom, p, init_c7=0):
    """零桩执行 A ROM `0x9EAF2`（纯叶函数，无 SVC/外部 call），返回 c7 末值与是否执行 0x9EB62。"""
    m = fr_emu.Mem()
    m.load_rom(A_BASE, arom)
    m.wr(0x3F8ED, 1, 0x20)  # 使 `0x9EB06 btsth #2`（mask 0x20）条件不依赖 r4 提前退出
    m.wr(0x3F8C7, 1, init_c7)
    m.wr(0x3F9A2, 1, p)
    m.wr(0x3F9A3, 1, 0)
    m.wr(0x3F5D5, 1, 0)
    c = fr_emu.Fr(m, fr_emu.TABLE)
    c.pc = 0x9EAF2
    c.r[15] = 0x4F000
    c.dr[2] = 0x4F000
    c.dr[1] = 0x00F00000
    c.r[4] = 0
    c.delay = None
    hit = 0
    st = 0
    while st < 2000 and c.pc != 0x00F00000 and not c.halted:
        pc = c.pc
        c.step()
        st += 1
        if pc == 0x9EB62:
            hit += 1
    return {"c7": m.rd(0x3F8C7, 1), "hit_9eb62": hit, "done": c.pc == 0x00F00000 and not c.halted}


def b_zero_stub_cb_oracle(brom, d44e, d44b):
    """B `0x12EE6A` 零桩 Oracle：内部无 `call`，仅 SVC 记录并跳过。"""
    o = r268.RomOracle(brom)
    m = o.m
    m.wr(0x9F58D44E, 1, d44e)
    m.wr(0x9F58D44B, 1, d44b)
    m.wr(0x9F58D44C, 1, 0x11)
    m.wr(0x9F58D44D, 1, 0x22)
    m.wr(0x7000000A, 1, 0)
    r = o.run(0x12EE6A, r4=0x11)
    return {
        "ok": r["ok"],
        "svcs": [[hex(pc), hex(s), hex(a), hex(b)] for pc, s, a, b in r["svcs"]],
        "port_70000a": m.rd(0x7000000A, 1),
        "d87b": m.rd(0x9F58D87B, 1),
    }


def find_frames(stream_bytes, max_l=0x40):
    """在字节流中按 `[cmd, L, payload(L), chk]` 且全帧累加和 `& 0xFF == 0xFF` 解码帧。"""
    out = []
    n = len(stream_bytes)
    i = 0
    while i + 3 <= n:
        cmd = stream_bytes[i]
        ln = stream_bytes[i + 1]
        if 1 <= ln <= max_l and cmd != 0 and i + 3 + ln <= n:
            frame = bytes(stream_bytes[i:i + 3 + ln])
            if sum(frame) & 0xFF == 0xFF:
                out.append((i, frame))
                i += 3 + ln
                continue
        i += 1
    return out


def fat_path_hex(name):
    return r268.fat_path_hex(name).hex()


def r262_wa():
    wa = dict(r262.p147.ZERO_W_A)
    wa.update({
        "D300_A_D582": "1", "D300_A_DMA208": "1", "D300_A_DMA208_DELAY_US": "20000",
        "D300_A_FRT_BE": "1", "D300_A_FRT_BE_LOG": "1", "D300_A_FRT_BE_PERIOD_US": "1000",
        "D300_A_SER560": "1", "D300_A_SER560_LOG": "1", "D300_A_SER560_DELAY_US": "200",
        "D300_A_EXTINT": "1", "D300_A_EXTINT_DRV": "1", "D300_A_EXTINT_DRV_MASK": "0x08",
        "D300_A_EXTINT_DRV_HALF_US": "1000",
        "D300_A_UART3_TX_IRQ": "0", "D300_A_TICK2": "0", "D300_TIMER2_MAX": "0",
        "D300_A_FRT_BE_LATCH": "1",
    })
    return wa


def parse_b_events(lb, b_regpcs, filter_d44=True):
    """按单一 b.log 文件行序返回 REG/STW 事件列表（同一线程序列即真实发生顺序）。"""
    order = []
    reg_hits = {p: [] for p in b_regpcs}
    stws = []
    if not lb or not os.path.exists(lb):
        return order, reg_hits, stws
    with open(lb, encoding="utf-8", errors="replace") as f:
        for ln in f:
            m = REG_RE.search(ln)
            if m:
                pc = int(m.group(1), 16)
                if pc in reg_hits:
                    kv = {int(k): int(v, 16) for k, v in KV_RE.findall(m.group(2))}
                    row = {"kind": "REG", "pc": pc, "r4": kv.get(4, -1), "r5": kv.get(5, -1),
                           "r12": kv.get(12, -1), "r0": kv.get(0, -1)}
                    reg_hits[pc].append(row)
                    order.append(row)
                continue
            ms = STW_RE.search(ln)
            if ms:
                pc, addr = int(ms.group(1), 16), int(ms.group(2), 16)
                size, old, new, st = (int(ms.group(i), 16) for i in (3, 4, 5, 6))
                if filter_d44 and not (0x9F58D44B <= addr <= 0x9F58D44E):
                    continue
                row = {"kind": "STW", "pc": pc, "addr": addr, "size": size, "old": old, "new": new, "steps": st}
                stws.append(row)
                if not filter_d44 or (pc != 0x40384):
                    order.append(row)
    return order, reg_hits, stws


def parse_a_events(la, a_regpcs, stw_target=None):
    reg_hits = {p: [] for p in a_regpcs}
    stw_rows = []
    if not la or not os.path.exists(la):
        return reg_hits, stw_rows
    with open(la, encoding="utf-8", errors="replace") as f:
        for ln in f:
            m = REG_RE.search(ln)
            if m:
                pc = int(m.group(1), 16)
                if pc in reg_hits:
                    kv = {int(k): int(v, 16) for k, v in KV_RE.findall(m.group(2))}
                    reg_hits[pc].append({"r4": kv.get(4, -1), "steps": int(m.group(3))})
            elif stw_target is not None and "FR-STW:" in ln:
                ms = STW_RE.search(ln)
                if ms:
                    pc, addr, size = int(ms.group(1), 16), int(ms.group(2), 16), int(ms.group(3))
                    if pc != 0x80518 and addr <= stw_target < addr + size:
                        val = (int(ms.group(5), 16) >> (8 * (addr + size - 1 - stw_target))) & 0xFF
                        old_v = (int(ms.group(4), 16) >> (8 * (addr + size - 1 - stw_target))) & 0xFF
                        stw_rows.append({"pc": pc, "addr": addr, "old": old_v, "new": val})
    return reg_hits, stw_rows


def run_live_bridge_case(tag, cf_files, inject=True, min_tick=3500, max_wait=24.0,
                         b_regpcs=(0x17AE82, 0x17ACEE, 0x12EE90), stop_mode="cb90",
                         cis22=True, b_work=None):
    """在真实双进程桥接跑一例。全程单线程被动 HMP 采样 + 增量日志扫描，不在挂载后注入任何 RAM/flag。"""
    work = Path(tempfile.mkdtemp(prefix="r269_%s_" % tag, dir=b_work))
    fat_img = work / "fat.img"
    r268.build_image(fat_img, cf_files)

    tramp, done_pc = r268.build_pure_tramp(((0x17A60E, None), (0x17AC50, 0)))
    pb_port = free_port()
    amon = str(work / "amon.sock")
    bmon = str(work / "bmon.sock")

    wb = {
        "D300_CF": "1", "D300_CF_IMG": str(fat_img), "D300_CF_RW": "1",
        "D300_FW_STAGE": "1", "D300_SER50_IRQ": "1",
        "D300_TIMER_TICK": "1", "D300_TIMER_MS": "2", "D300_TIMER_LVL": "0x12",
        "D300_TIMER_MAX": "200000",
        "D300_FW_DEV": "1", "D300_CTR5C_SPI_GATE_NATURAL": "1",
        "D300_FLASH": "1", "D300_FLASH_IMG": str(work / "flash.img"),
        "D300_EXPEED": "1", "D300_EXPEED_BUS_OTHER": "1",
        "D300_CF_CIS22": "1" if cis22 else "0",
        "D300_FW_PEER": "0", "D300_FW_PEER_LOG": "0", "D300_B_TICK48": "0",
    }
    wa = r262_wa()
    a_regpcs = (0xAD0B0, 0x9EB62, 0x880CA)

    ag = []
    for i, pc in enumerate(a_regpcs, start=1):
        key = "fr-cpu.reglog-on-pc" if i == 1 else "fr-cpu.reglog-on-pc%d" % i
        ag += ["-global", "%s=0x%X" % (key, pc)]
    ag += [
        "-global", "fr-cpu.reglog-max=200000",
        "-global", "fr-cpu.stw-addr=0x3F8C6", "-global", "fr-cpu.stw-len=2",
        "-global", "fr-cpu.stw-max=20000",
        "-monitor", "unix:%s,server,nowait" % amon,
    ]
    bg = ["-S"]
    for i, pc in enumerate(b_regpcs, start=1):
        key = "fr-cpu.reglog-on-pc" if i == 1 else "fr-cpu.reglog-on-pc%d" % i
        bg += ["-global", "%s=0x%X" % (key, pc)]
    bg += [
        "-global", "fr-cpu.reglog-max=200000",
        "-global", "fr-cpu.stw-addr=0x9F58D44B", "-global", "fr-cpu.stw-len=4",
        "-global", "fr-cpu.stw-max=200000",
        "-gdb", "tcp:127.0.0.1:%d" % pb_port,
        "-monitor", "unix:%s,server,nowait" % bmon,
    ]

    # runtime_b 按 min_tick 预计到达时间 + 监控窗口 + 快照宽限 + 收尾余量估算，保证快照时 QEMU 仍在运行
    est_settle_wall = max(0.6, min_tick / 470.0) + 2.0
    runtime_b = est_settle_wall + max_wait + 14.0

    br = SpiDuplexBridge(
        str(QEMU), str(FWA), str(FWB), runtime_a=2.45, runtime_b=runtime_b,
        reg_pc="0xAD0B0", miso_fifo=False, spi_clock_ms=None,
        a_globals=ag, b_globals=bg, watch_a=wa, watch_b=wb,
        a_uart1_late_pairs=12, a_uart1_late_start_s=12.0, a_uart1_late_period_s=2.0,
    )
    box = {}
    th = threading.Thread(target=lambda: box.setdefault("res", br.run(label="r269_%s" % tag)), daemon=True)
    t_thread0 = time.time()
    th.start()

    hb = None
    gb = None
    settle = {}
    hijack = {"tries": 0}
    passive = {}
    samples = []
    snap_a = {}
    snap_b = {}
    b_extra_snap = {}

    try:
        t0 = time.time()
        while not os.path.exists(bmon) and time.time() - t0 < 15:
            time.sleep(0.05)
        time.sleep(0.2)
        hb = Hmp(bmon)
        gb = pnf.Gdb(pb_port, timeout=10.0)
        gb.cont()
        b_boot_s = time.time()
        time.sleep(0.45)

        for _ in range(240):
            time.sleep(0.35)
            tk_v = hmp_u32(hb, work, 0x68000114, "st")
            if tk_v >= min_tick:
                fs_v = hmp_read(hb, work, 0x9F5AF21C + 0x33, 1, "st")[0]
                d442_v = hmp_read(hb, work, 0x9F58D442, 1, "st")[0]
                f7_v = hmp_u32(hb, work, 0x68000920, "st")
                settle = {
                    "fs": fs_v, "d442": d442_v, "f7": hex(f7_v), "tick": tk_v,
                    "ok": fs_v == 3 and (bool(d442_v & 0x20) == cis22) and (bool(f7_v & 0x2) or not cis22),
                    "wall_after_boot_s": round(time.time() - b_boot_s, 3),
                }
                break

        ld_b = None
        for _ in range(60):
            ds = sorted(Path(work_root_global).glob("d300_ab_spi_r269_%s_*" % tag),
                        key=lambda p: p.stat().st_mtime, reverse=True)
            if ds and (Path(ds[0]) / "b.log").exists():
                ld_b = Path(ds[0]) / "b.log"
                break
            time.sleep(0.05)
        pos = ld_b.stat().st_size if ld_b and ld_b.exists() else 0

        t_hij = time.time()
        if inject and settle.get("ok"):
            tries, prev_st = r268.hijack_blocked_task(gb, B_TID7_TCB, 6, tramp)
            hijack = {"tries": tries, "prev_state": prev_st}
            gb.cont()

        # 单线程被动监控：增量读 B 日志标记 + 周期 HMP 采样
        last_hmp = 0.0
        cb_seen_s = None
        wai_ret_seen_s = None
        d87b_at_wake = None
        last_pc_poll = 0.0
        flash_spin_s = None
        while time.time() - t_hij < max_wait:
            time.sleep(0.05)
            el = time.time() - t_hij
            if ld_b and ld_b.exists():
                sz = ld_b.stat().st_size
                if sz > 80 * 1024 * 1024:
                    passive["log_breaker"] = True
                    break
                if sz > pos:
                    with open(ld_b, "rb") as f:
                        f.seek(pos)
                        chunk = f.read(min(sz - pos, 4 * 1024 * 1024)).decode("utf-8", errors="replace")
                    pos = sz
                    low = chunk.lower()
                    if cb_seen_s is None and re.search(r"pc=0x0*12ee6a\b", low):
                        cb_seen_s = round(el, 3)
                    if cb_seen_s is None and re.search(r"pc=0x0*12ee90\b", low):
                        cb_seen_s = round(el, 3)
                    if wai_ret_seen_s is None and re.search(r"pc=0x0*17b15a\b", low):
                        wai_ret_seen_s = round(el, 3)
                        if stop_mode == "wai_wake":
                            # 立刻读一次 0x9F58D87B 与 D44B
                            try:
                                b_extra_snap["d87b_at_wake"] = hmp_read(hb, work, 0x9F58D87B, 1, "wk")[0]
                                b_extra_snap["d44_at_wake"] = hmp_read(hb, work, 0x9F58D44B, 4, "wk").hex()
                            except Exception as exc:
                                NOTES.append("wake extra read: %s" % str(exc)[:80])
            if el - last_hmp >= 1.0:
                last_hmp = el
                try:
                    d44 = hmp_read(hb, work, 0x9F58D44B, 4, "m").hex()
                    t7st = hmp_u32(hb, work, B_TID7_TCB + 8, "m")
                    samples.append({"t": round(el, 2), "d44": d44, "t7st": hex(t7st)})
                except Exception as exc:
                    NOTES.append("hmp sample: %s" % str(exc)[:80])
            if el - last_pc_poll >= 1.0:
                last_pc_poll = el
                try:
                    txt = hb.cmd("info registers")
                    m = re.search(r"PC=([0-9a-fA-F]+)", txt)
                    pc_now = int(m.group(1), 16) if m else -1
                    if 0x9F58BF88 <= pc_now <= 0x9F58BF8C and flash_spin_s is None:
                        flash_spin_s = round(el, 3)
                except Exception as exc:
                    NOTES.append("hmp pc poll: %s" % str(exc)[:80])

            # 早停规则
            if stop_mode == "cb90" and cb_seen_s is not None and el >= cb_seen_s + 2.5:
                break
            if stop_mode == "wai_wake" and wai_ret_seen_s is not None and el >= wai_ret_seen_s + 2.5:
                break
            if stop_mode == "crc_done":
                # 坏 CRC 组：跳板很快干净返回，DONE 标志由 HMP 被动读确认后再留 2s 观察期
                try:
                    done_v = hmp_u32(hb, work, 0x9F7F0204, "dn")
                    if done_v == 0xDEADBEEF:
                        if "done_first_seen_s" not in passive:
                            passive["done_first_seen_s"] = round(el, 3)
                        elif el >= passive["done_first_seen_s"] + 2.5:
                            break
                except Exception as exc:
                    NOTES.append("hmp done poll: %s" % str(exc)[:80])
            if not inject and el >= max_wait - 0.5:
                break

        passive.update({
            "wall_s": round(time.time() - t_hij, 3), "cb_seen_s": cb_seen_s,
            "wai_ret_seen_s": wai_ret_seen_s, "flash_spin_s": flash_spin_s,
        })

        rd_b = lambda a, n: hmp_read(hb, work, a, n, "finb")
        snap_b = {
            "d44b_4": rd_b(0x9F58D44B, 4).hex(),
            "mode": hmp_u32(hb, work, 0x9F59F8B8, "finb"),
            "path_hex": rd_b(0x9F59F90A, 64).split(b"\x00")[0].hex(),
            "slot_flag_5ad": rd_b(0x9F58D5AD, 1).hex(),
            "d87b": rd_b(0x9F58D87B, 1)[0],
            "t7_state": hex(hmp_u32(hb, work, B_TID7_TCB + 8, "finb")),
            "done": hex(hmp_u32(hb, work, 0x9F7F0204, "finb")),
            "b_pc": (lambda txt: (re.search(r"PC=([0-9a-fA-F]+)", txt) or [None, "none"])[1])(hb.cmd("info registers")),
        }
        ha = Hmp(amon)
        try:
            snap_a = {
                "3f8c6_2": hmp_read(ha, work, 0x3F8C6, 2, "fina").hex(),
                "3f9a2_2": hmp_read(ha, work, 0x3F9A2, 2, "fina").hex(),
                "3f8d1": hmp_read(ha, work, 0x3F8D1, 1, "fina")[0],
            }
        finally:
            ha.close()
    except Exception as exc:
        import traceback
        passive["fatal_error"] = traceback.format_exc()[-400:]
        NOTES.append("case %s fatal: %s" % (tag, str(exc)[:160]))
    finally:
        if hb is not None:
            hb.close()
        if gb is not None:
            try:
                gb.close()
            except Exception as exc:
                NOTES.append("gdb close: %s" % str(exc)[:80])
        budget = (runtime_b + 2.45 + 8.0) - (time.time() - t_thread0)
        th.join(timeout=max(20.0, budget))

    res = box.get("res", {})
    if res:
        la, lb = res.get("a_log", ""), res.get("b_log", "")
    else:
        ds = sorted(Path(work_root_global).glob("d300_ab_spi_r269_%s_*" % tag),
                    key=lambda p: p.stat().st_mtime, reverse=True)
        la = str(Path(ds[0]) / "a.log") if ds else ""
        lb = str(Path(ds[0]) / "b.log") if ds else ""

    b_order, b_reg, b_stws = parse_b_events(lb, b_regpcs)
    a_reg, a_stw_c7 = parse_a_events(la, a_regpcs, stw_target=0x3F8C7)

    spi = res.get("spi_xfers") or []
    miso_b = bytes(x["miso"] for x in spi)
    mosi_b = bytes(x["mosi"] for x in spi)
    miso_frames = find_frames(miso_b)
    mosi_frames = find_frames(mosi_b)
    a_rx_bytes = bytes(b for _, b in (res.get("a_rx_stream") or []))
    a_rx_frames = find_frames(a_rx_bytes)

    b_log_txt = Path(lb).read_text(encoding="utf-8", errors="replace") if lb and os.path.exists(lb) else ""

    out = {
        "tag": tag, "bridge_done": bool(res),
        "bridge": {"phase": res.get("phase"), "b_count": res.get("b_count"),
                   "cmd02_windows": len(res.get("cmd02_windows") or []),
                   "spi_xfers_n": len(spi), "error": res.get("error")} if res else None,
        "settle": settle, "hijack": hijack, "passive": passive, "samples": samples,
        "snap_a": snap_a, "snap_b": snap_b, "extra_snap": b_extra_snap,
        "b_reg": {hex(p): v for p, v in b_reg.items()},
        "b_order": b_order, "b_stws": b_stws,
        "a_reg": {hex(p): v for p, v in a_reg.items()},
        "a_stw_c7": a_stw_c7,
        "miso_frames_hex": [f.hex() for _, f in miso_frames],
        "mosi_frames_hex": [f.hex() for _, f in mosi_frames],
        "a_rx_frames_hex": [f.hex() for _, f in a_rx_frames],
        "fwpeer_log_lines": sum(1 for ln in b_log_txt.splitlines() if "FR-FWPEER" in ln),
        "tramp_done_pc": done_pc,
        "work": str(work), "la": la, "lb": lb,
    }
    # 清理大日志临时目录前先保留解析数据；临时根目录统一在 main 末尾清理
    return out


work_root_global = ""


def main():
    global work_root_global
    for p in (QEMU, FWA, FWB):
        if not Path(p).exists():
            print("ENV MISSING:", p, flush=True)
            sys.exit(2)

    # 工作目录放到 Linux 原生临时盘（不硬编码任何主机路径）
    work_root_global = tempfile.mkdtemp(prefix="r269_ab_")
    os.environ["TMPDIR"] = work_root_global
    tempfile.tempdir = work_root_global

    brom = FWB.read_bytes()
    arom = FWA.read_bytes()

    # ---------------- S: 静态锚点 ----------------
    u32b = lambda off: struct.unpack(">I", brom[off - B_BASE:off - B_BASE + 4])[0]
    ent13 = [u32b(0x1BC0F0 + 4 * i) for i in range(4)]
    ent14 = [u32b(0x1BC100 + 4 * i) for i in range(4)]
    check(
        "S1 B IPC 命令表 `0x1BC020` 16B/项：项 13（`0x1BC0F0`）=`(D44E, len=1, flag=1, cb=0x12E752)`，"
        "项 14（`0x1BC100`，即 `cmd 0x0E`）=`(D44B, len=3, flag=0, cb=0x12EE6A)`，确证 `0x1BC100` 是项 14 而非独立表基",
        ent13 == [0x9F58D44E, 1, 1, 0x12E752] and ent14 == [0x9F58D44B, 3, 0, 0x12EE6A],
        "ent13=%s ent14=%s" % ([hex(x) for x in ent13], [hex(x) for x in ent14]),
    )

    fr_dis.ANNOTATE = True

    def dis_map(rom, base, lo, hi):
        out = {}
        for line in fr_dis.disasm(rom, lo - base, hi - base, base):
            parts = line.split()
            if parts and parts[0]:
                try:
                    out[int(parts[0], 16)] = line
                except ValueError:
                    continue
        return out

    db_prod = dis_map(brom, B_BASE, 0x17AE82, 0x17AF0A)
    db_ac50 = dis_map(brom, B_BASE, 0x17ACE0, 0x17AD60)
    db_cb = dis_map(brom, B_BASE, 0x12EE6A, 0x12EEF4)
    db_m2 = dis_map(brom, B_BASE, 0x17AF0A, 0x17B170)
    check(
        "S2 B mode 1 生产者/握手锚点：`0x17AEAA borh #0x8`（`D44E|=0x80`）、poster 地址 `0x12E6F8` 装载于 `0x17AEAC` "
        "与延迟槽 `0x17AEB4` `r4=0xD`、时钟函数 `0x40492` 读 `[0x68000114]` tick、`0x1F4(500)` 超时界与 `0x56` "
        "`twai_flg`、mode 1 分支 `0x17ACEC` 调 `0x17AE82` 后 `0x17ACF0 beq -> 0x17ADEC`（`r4==0` 跳过 "
        "`0x17ACF4` 装载/`0x17ACFA` 调用的 `0x1203CC` 与 `0x17ACFC` 的 `0x14E614`）",
        "borh" in db_prod[0x17AEAA] and "#0x8" in db_prod[0x17AEAA]
        and "0x12E6F8" in db_prod[0x17AEAC] and "#0xd" in db_prod[0x17AEB4].lower()
        and "0x68000114" in dis_map(brom, B_BASE, 0x40492, 0x4049C)[0x40492]
        and "0x1f4" in db_prod[0x17AECC].lower() and "0xffffff56" in db_prod[0x17AEE0].lower()
        and "0x17ae82" in db_ac50[0x17ACEC].lower() and "0x17adec" in db_ac50[0x17ACF0].lower()
        and "0x1203cc" in db_ac50[0x17ACF4].lower() and "call" in db_ac50[0x17ACFA] and "0x14e614" in db_ac50[0x17ACFC].lower(),
        "acec=%s acf0=%s" % (db_ac50.get(0x17ACEC, ""), db_ac50.get(0x17ACF0, "")),
    )

    check(
        "S3 B 回调 `0x12EE6A` 与 mode 2 生产者 `0x17AF0A` 唤醒锚点：`0x12EE90` 为 `int #0x40`（前置 "
        "`r4=3, r5=0x4000, r12=0xD0` = `set_flg(3,0x4000)`）；`0x17AF2E borh #4`（`D44E|=0x40`）；"
        "`0x17B154` `r12=0xD2`（`wai_flg`）→ `0x17B158 int #0x40` → `0x17B15A nop`（无超时返回下一条）；"
        "退出位测试 `0x17B00E btstl #4`（mask 0x04）/`0x17B02E btstl #1`（mask 0x01）/`0x17B07C btstl #2`（mask 0x02）；"
        "mode 2 分支 `0x17AD38` 调 `0x17AF0A`",
        "int" in db_cb[0x12EE90] and "0x4000" in db_cb[0x12EE88] and "#0x3" in db_cb[0x12EE86]
        and "borh" in db_m2[0x17AF2E] and "int" in db_m2[0x17B158] and "#0xd2" in db_m2[0x17B154].lower()
        and "nop" in db_m2[0x17B15A] and "btstl" in db_m2[0x17B00E] and "btstl" in db_m2[0x17B02E]
        and "btstl" in db_m2[0x17B07C] and "0x17af0a" in db_ac50[0x17AD38].lower(),
        "cb90=%s m2_158=%s" % (db_cb.get(0x12EE90, ""), db_m2.get(0x17B158, "")),
    )

    da_a = dis_map(arom, A_BASE, 0x9EAF2, 0x9EB70)
    da_t2 = dis_map(arom, A_BASE, 0x880CA, 0x88100)
    da_tdr = dis_map(arom, A_BASE, 0xAD64E, 0xAD664)
    a_tid2_tcb = struct.unpack(">I", arom[0xFE010 - A_BASE + 28:0xFE010 - A_BASE + 32])[0]
    a_tid2_ent = struct.unpack(">I", arom[0xFE010 - A_BASE + 28 + 16:0xFE010 - A_BASE + 28 + 20])[0]
    check(
        "S4 A 侧锚点：任务表 `0xFE010` 项 tid2 TCB `0x45A28`、入口 `0x89632`；`0x9EAF2` payload 门 "
        "`0x9EAF6`/`0x9EAFE` 与 bit14 写 `0x9EB62 borh #4`（mask `0x40`）；`0x880CA` 在 `0x880F4` 装 `r4=2` "
        "`0x880FA` SVC `0xE9`（`sta_tsk(2,0)`）；TDR 写前忙等环 `0xAD652 btstl #2` 测 `[0x90]` TDRE（mask `0x02`）",
        a_tid2_tcb == A_TCB_TID2 and a_tid2_ent == A_TASK2_ENTRY
        and "borh" in da_a[0x9EB62] and "0x3F8C7" in da_a[0x9EB5E]
        and "#0x2" in da_t2[0x880F4] and "int" in da_t2[0x880FA] and "#0xe9" in da_t2[0x880F6].lower()
        and "btstl" in da_tdr[0xAD652] and "0x90" in da_tdr[0xAD64E],
        "tcb=%#x entry=%#x" % (a_tid2_tcb, a_tid2_ent),
    )

    # ---------------- P: 纯函数/模拟器一致性 ----------------
    f_m1_ba = bytes.fromhex("0d018071")
    f_m2_ba = bytes.fromhex("0d0140b1")
    f_m1_ab = bytes.fromhex("0e038000006e")
    f_m2_ab = bytes.fromhex("0e03400000ae")
    seq = f_m1_ba + f_m2_ba + f_m1_ab + f_m2_ab
    dec_seq = [f.hex() for _, f in find_frames(seq)]
    bad = bytearray(f_m1_ba)
    bad[-1] ^= 0x01
    dec_bad = find_frames(bytes(bad))
    check(
        "P1 纯帧解码器对合法帧 `[cmd,L,payload,chk]`（累加和 0xFF）逐帧正确还原，且校验和翻转 1 bit 的帧被拒绝",
        dec_seq == ["0d018071", "0d0140b1", "0e038000006e", "0e03400000ae"] and dec_bad == [],
        "dec=%s bad_n=%d" % (dec_seq, len(dec_bad)),
    )

    # 从 ROM 原字节取真实 btsth/btstl 机器码（逐字节写入测试内存执行），对 8 个 bit 逐一核对 Z 标志
    bit_cases = (("btsth", 4, 0x40, 0x9EAFE, True), ("btsth", 8, 0x80, 0x9EAF6, True),
                 ("btstl", 1, 0x01, 0x17B02E, False), ("btstl", 2, 0x02, 0x17B07C, False),
                 ("btstl", 4, 0x04, 0x17B00E, False))
    tt_ok = True
    for mn, imm, expect, pc0, is_a in bit_cases:
        rom_src = arom if is_a else brom
        base_src = A_BASE if is_a else B_BASE
        code = rom_src[pc0 - base_src:pc0 - base_src + 4]
        m = fr_emu.Mem()
        for off_i, byte_v in enumerate(code):
            m.wr(0x1000 + off_i, 1, byte_v)
        for bit_i in range(8):
            m.wr(0x6000, 1, 1 << bit_i)
            c = fr_emu.Fr(m, fr_emu.TABLE)
            c.pc = 0x1000
            for ri in range(16):
                c.r[ri] = 0x6000
            c.r[15] = 0x4F000
            c.dr[2] = 0x4F000
            c.step()
            z_expected = 0 if (expect & (1 << bit_i)) else 1
            if c.z != z_expected or c.pc != 0x1002:
                tt_ok = False
    check(
        "P2 位指令掩码真值表由 `fr_emu` 执行 ROM 原始机器码实证（5 条 `btsth`/`btstl` × 8 bit = 40 组全部 Z 标志吻合）："
        "`btsth #4→0x40`、`btsth #8→0x80`、`btstl #1→0x01`、`#2→0x02`、`#4→0x04`；故 `D44B=0x80`/`0x40` 均不含 mode 2 退出低 3 位",
        tt_ok and ((0x80 & (0x04 | 0x01 | 0x02)) == 0) and ((0x40 & (0x04 | 0x01 | 0x02)) == 0),
        "tt_ok=%s" % tt_ok,
    )

    o_vecs = [0x80, 0x40, 0xC0, 0x00, 0x10, 0x20]
    o_rows = [(p, run_a_9eaf2_oracle(arom, p), pure_payload_gate(p)) for p in o_vecs]
    check(
        "P3 A `0x9EAF2` 零桩真实指令 Oracle（6 组 payload）与纯模型 `(p & 0xC0) != 0` 完全一致："
        "`0x80`/`0x40`/`0xC0` 均执行 `0x9EB62` 并写 `0x3F8C7=0x40`，`0x00`/`0x10`/`0x20` 不写",
        all(r["done"] and r["c7"] == (0x40 if exp else 0) and (r["hit_9eb62"] == (1 if exp else 0))
            for _, r, exp in o_rows),
        "results=%s" % [(hex(p), r["c7"], r["hit_9eb62"]) for p, r, _ in o_rows],
    )

    # ---------------- O: B 回调 0x12EE6A 零桩 Oracle ----------------
    cb_all = [b_zero_stub_cb_oracle(brom, de, db_) for de, db_ in ((0x80, 0x80), (0x80, 0), (0x40, 0x40), (0x40, 0x80))]
    check(
        "O1 B 回调 `0x12EE6A` 零桩 ROM Oracle（4 组 `D44E/D44B`）全部执行完成且首个 SVC 恒为 "
        "`0x12EE90` 处 `set_flg(3,0x4000)`（SVC `0xD0`, r4=3, r5=0x4000）",
        all(c["ok"] and c["svcs"] and c["svcs"][0] == ["0x12ee90", "0xd0", "0x3", "0x4000"] for c in cb_all),
        "first_svcs=%s" % [c["svcs"][0] if c["svcs"] else None for c in cb_all],
    )
    c_m1_ok, c_m1_no = cb_all[0], cb_all[1]
    c_m2_40, c_m2_80 = cb_all[2], cb_all[3]
    check(
        "O2 回调条件副作用 Oracle：仅 `(D44E=0x80 且 D44B bit7=1)` 时额外置位 `0x7000000A` bit4（`0x10`）"
        "并发第二 SVC（`0x12EEA6` `0xEB`）；`D44E=0x40` 时 `D44B=0x40`（`0x04` 位 0）写 `0x9F58D87B=1`、"
        "`D44B=0x80` 时写 `0`——这些是 `D300_FW_PEER`/`setflg-on-pc` 替身缺失的真实硬件/内核副作用",
        c_m1_ok["port_70000a"] == 0x10 and len(c_m1_ok["svcs"]) == 2 and c_m1_ok["svcs"][1][0] == "0x12eea6"
        and c_m1_no["port_70000a"] == 0 and len(c_m1_no["svcs"]) == 1
        and c_m2_40["d87b"] == 1 and c_m2_80["d87b"] == 0,
        "m1_ok port=%#x nsvc=%d m2 d87b=%d/%d" % (c_m1_ok["port_70000a"], len(c_m1_ok["svcs"]), c_m2_40["d87b"], c_m2_80["d87b"]),
    )

    # ---------------- D: 真实双进程 A+B 桥接（严格串行） ----------------
    b_reg_d1 = (0x17AE82, 0x17ACEE, 0x12EE90)

    # D1 mode 1 正例
    d1 = run_live_bridge_case(
        "d1_m1_pos", [("B3000111", "BIN", brom)], inject=True, min_tick=3500, max_wait=25.0,
        b_regpcs=b_reg_d1, stop_mode="cb90", cis22=True, b_work=work_root_global,
    )
    METRICS["d1"] = {k: v for k, v in d1.items() if k not in ("b_order",)}
    d1["b_order_summary"] = [
        (e["kind"], hex(e["pc"]), hex(e.get("r4", e.get("new", 0))), hex(e.get("addr", 0))) for e in d1["b_order"]
    ]
    b_reg_d1_parsed = {k: v for k, v in d1["b_reg"].items()}
    # 重新解析 B log 得到精确顺序索引（d1 内存 b_reg 为 dict-of-rows）
    order_d1 = d1["b_order"]
    idx_prod1 = next((i for i, e in enumerate(order_d1) if e["kind"] == "REG" and e["pc"] == 0x17AE82), -1)
    idx_ret1 = next((i for i, e in enumerate(order_d1) if e["kind"] == "REG" and e["pc"] == 0x17ACEE), -1)
    idx_setflg1 = next((i for i, e in enumerate(order_d1) if e["kind"] == "REG" and e["pc"] == 0x12EE90), -1)

    a_ad0b0_r4_d1 = [r["r4"] for r in d1["a_reg"].get(hex(0xAD0B0), [])]
    a_c7_bit14_stw_d1 = [s for s in d1["a_stw_c7"] if s["pc"] == 0x9EB62 and (s["new"] & 0x40) and not (s["old"] & 0x40)]

    d44_bytes_d1 = bytes.fromhex(d1["snap_b"].get("d44b_4", "00000000"))
    check(
        "D1-a mode 1 正例双机桥健康与 B 侧真实 FAT/CRC/模式链完成并干净返回：bridge `phase=spi`、`b_count>=300`、"
        "`settle` FAT `fs=3`/`D442 bit5=1`/flag7 `0x2`、tid7 跳板劫持成功、B `mode==1`、路径为卷 A: 根目录 B3000111.BIN "
        "（hex 断言）、`D44E` bit7=1、跳板 `done=0xDEADBEEF`（证明 B 未进入不返回的 Flash 例程），且 `D300_FW_PEER` 日志 0 行",
        d1["bridge_done"] and bool(d1["bridge"]) and d1["bridge"]["phase"] == "spi" and d1["bridge"]["b_count"] >= 300
        and bool(d1["settle"].get("ok")) and d1["hijack"].get("tries", 0) >= 1
        and d1["snap_b"].get("mode") == 1 and d1["snap_b"].get("path_hex") == fat_path_hex("B3000111.BIN")
        and (d44_bytes_d1[3] & 0x80) != 0 and d1["snap_b"].get("done") == "0xdeadbeef"
        and d1["fwpeer_log_lines"] == 0,
        "bridge=%s mode=%s done=%s d44=%s" % (d1["bridge"], d1["snap_b"].get("mode"), d1["snap_b"].get("done"), d1["snap_b"].get("d44b_4")),
    )

    check(
        "D1-b 线上与 A RX 真实出现合法 `cmd 0x0D` 帧 `0D 01 80 71`（累加和 0xFF），且 A 的真实分发函数 `0xAD0B0` "
        "被以 `r4=0x0D`（13）调用——R262 D2 自然基线 23 种命令不含 13 的缺口在真实 B 源驱动下闭合",
        "0d018071" in d1["miso_frames_hex"] and "0d018071" in d1["a_rx_frames_hex"] and 13 in a_ad0b0_r4_d1,
        "miso_has=%s a_rx_has=%s n_ad0b0=%d" % ("0d018071" in d1["miso_frames_hex"], "0d018071" in d1["a_rx_frames_hex"], len(a_ad0b0_r4_d1)),
    )

    check(
        "D1-c A 侧 bit14 首次在真实 QEMU 由真实 B 帧驱动置位：`0x9EB62` reglog 命中 >=1，且 `stw` 抓到 PC `0x9EB62` "
        "把 `0x3F8C7` 从 bit6=0 写为 bit6=1（`0x40`，R262 D3 中 `0x9EB62` 恒 0 命中的断点闭合）",
        len(d1["a_reg"].get(hex(0x9EB62), [])) >= 1 and len(a_c7_bit14_stw_d1) >= 1,
        "reg_9eb62=%d stw_hits=%d" % (len(d1["a_reg"].get(hex(0x9EB62), [])), len(a_c7_bit14_stw_d1)),
    )

    check(
        "D1-d A 收到 `cmd 0x0D` 后真实执行下游 `cmd 0x0E` 链并回发真实应答帧给 B：`0xAD0B0` 出现 `r4=14`，"
        "`0x880CA`（`sta_tsk(2,0)` 调用者）命中 >=1，线上 `mosi` 解码出合法 `cmd 0x0E` 应答帧 `0E 03 80 00 00 6E`",
        14 in a_ad0b0_r4_d1 and len(d1["a_reg"].get(hex(0x880CA), [])) >= 1 and "0e038000006e" in d1["mosi_frames_hex"],
        "has14=%s n880ca=%d has0e=%s" % (14 in a_ad0b0_r4_d1, len(d1["a_reg"].get(hex(0x880CA), [])), "0e038000006e" in d1["mosi_frames_hex"]),
    )

    d44b_80_stw_d1 = [s for s in d1["b_stws"] if s["addr"] == 0x9F58D44B and s["pc"] == 0x12E45A and (s["new"] & 0x80)]
    setflg90_rows = [r for r in b_reg_d1_parsed.get(hex(0x12EE90), [])]
    check(
        "D1-e B 的真实 RX 与回调闭环收到 A 的 `cmd 0x0E` 应答：B 的真实拷贝指令 `0x12E45A` 把 `D44B` 写成 bit7=1（`0x80`），"
        "且回调 `0x12EE6A` 内的真实 `set_flg(3,0x4000)` SVC 指令 `0x12EE90` 被执行（reglog `r4=3, r5=0x4000`、`r12&0xFF=0xD0`）",
        len(d44b_80_stw_d1) >= 1 and len(setflg90_rows) >= 1
        and all(r["r4"] == 3 and r["r5"] == 0x4000 and (r["r12"] & 0xFF) == 0xD0 for r in setflg90_rows),
        "d44b_80_stw=%d setflg90_n=%d sample=%s" % (len(d44b_80_stw_d1), len(setflg90_rows), setflg90_rows[:1]),
    )

    check(
        "D1-f mode 1 剩余边界精确定位（硬断言实测值）：B 的 `0x17AE82` 在其 500 OS tick 超时预算内未等到 A 应答，"
        "在返回点 `0x17ACEE` 实测 `r4=0`（1 次），且日志行序严格满足 `0x17AE82` 进入 < `0x17ACEE` 超时返回 < "
        "`0x12EE90`（迟到的 `set_flg`）；未进入 Flash 终端自旋（与 D1-a 跳板 DONE 互证），P1 §1 仍 OPEN",
        len(d1["b_reg"].get(hex(0x17ACEE), [])) == 1 and d1["b_reg"][hex(0x17ACEE)][0]["r4"] == 0
        and idx_prod1 >= 0 and idx_ret1 > idx_prod1 and idx_setflg1 > idx_ret1
        and d1["passive"].get("flash_spin_s") is None,
        "idx prod/ret/setflg=%d/%d/%d flash_spin=%s" % (idx_prod1, idx_ret1, idx_setflg1, d1["passive"].get("flash_spin_s")),
    )

    # D2 mode 2 正例：B 阻塞在无超时 wai_flg，被 A 真实应答的 flag3 0x4000 唤醒
    d2 = run_live_bridge_case(
        "d2_m2_pos", [("A3000111", "BIN", arom)], inject=True, min_tick=180, max_wait=28.0,
        b_regpcs=(0x12EE6A, 0x12EE90, 0x17B15A), stop_mode="wai_wake", cis22=True, b_work=work_root_global,
    )
    METRICS["d2"] = {k: v for k, v in d2.items() if k not in ("b_order",)}
    order_d2 = d2["b_order"]
    idx_d44_40 = next((i for i, e in enumerate(order_d2)
                       if e["kind"] == "STW" and e["addr"] == 0x9F58D44B and e["pc"] == 0x12E45A and (e["new"] & 0x40)), -1)
    idx_cb2 = next((i for i, e in enumerate(order_d2) if e["kind"] == "REG" and e["pc"] == 0x12EE6A), -1)
    idx_sf2 = next((i for i, e in enumerate(order_d2) if e["kind"] == "REG" and e["pc"] == 0x12EE90), -1)
    idx_wake2 = next((i for i, e in enumerate(order_d2) if e["kind"] == "REG" and e["pc"] == 0x17B15A), -1)
    t_cb_approx = d2["passive"].get("cb_seen_s")
    pre_blocked = [s for s in d2["samples"] if s["t7st"] == "0x100004" and s["d44"] == "00000040"
                   and (t_cb_approx is None or s["t"] <= t_cb_approx)]
    d44_d2 = bytes.fromhex(d2["snap_b"].get("d44b_4", "00000000"))
    a_r4_d2 = [r["r4"] for r in d2["a_reg"].get(hex(0xAD0B0), [])]

    check(
        "D2-a mode 2 正例 B 真实阻塞在无超时 `wai_flg` 等待 A：FAT `mode==2`、路径为卷 A: 根目录 A3000111.BIN（hex 断言）、"
        "`D44E=0x40`；回调发生前至少 3 次被动 HMP 采样观测到 tid7 状态 `STATE_WAITING (0x100004)` 且 `D44B=0, D44E=0x40`",
        d2["settle"].get("ok") and d2["hijack"].get("tries", 0) >= 1
        and d2["snap_b"].get("mode") == 2 and d2["snap_b"].get("path_hex") == fat_path_hex("A3000111.BIN")
        and len(pre_blocked) >= 3 and d44_d2[3] == 0x40,
        "pre_blocked_n=%d mode=%s samples0=%s" % (len(pre_blocked), d2["snap_b"].get("mode"), d2["samples"][:2]),
    )
    check(
        "D2-b mode 2 的 B→A 真实 `cmd 0x0D`（payload `0x40`）帧 `0D 01 40 B1` 上线并驱动 A 的 `cmd 13` 分发、`0x9EB62` "
        "bit14 置位与 `0x880CA` `sta_tsk(2,0)` 调用点（R262 A3 `p40` 契约在真实双机上兑现）",
        "0d0140b1" in d2["miso_frames_hex"] and 13 in a_r4_d2
        and len(d2["a_reg"].get(hex(0x9EB62), [])) >= 1 and len(d2["a_reg"].get(hex(0x880CA), [])) >= 1,
        "miso40=%s r4_has13=%s" % ("0d0140b1" in d2["miso_frames_hex"], 13 in a_r4_d2),
    )
    check(
        "D2-c A 对 payload `0x40` 真实回发 `cmd 0x0E` 应答帧 `0E 03 40 00 00 AE`（payload 首字节回显 `0x40`），"
        "B 的真实 RX 拷贝 PC `0x12E45A` 将 `D44B` 写为 `0x40`",
        "0e03400000ae" in d2["mosi_frames_hex"] and idx_d44_40 >= 0,
        "has_0e40=%s idx_d44_40=%d" % ("0e03400000ae" in d2["mosi_frames_hex"], idx_d44_40),
    )
    check(
        "D2-d **反向 `flag 3 0x4000` 唤醒端到端闭合（真实 A→真实 B、零 flag/RAM 注入）**：同一 `b.log` 行序严格为 "
        "`0x12E45A` 写 `D44B=0x40`（索引 %d）→ `0x12EE6A` 回调入口（%d）→ `0x12EE90` 执行 `set_flg(3,0x4000)`（%d，`r4=3,r5=0x4000`）"
        "→ `0x17B15A` `wai_flg` SVC 之后第一条指令执行（%d，证明 B 的 `0x17AF0A` 从阻塞中被真实唤醒返回）" % (idx_d44_40, idx_cb2, idx_sf2, idx_wake2),
        -1 < idx_d44_40 < idx_cb2 < idx_sf2 < idx_wake2
        and all(r["r4"] == 3 and r["r5"] == 0x4000 for r in d2["b_reg"].get(hex(0x12EE90), [])),
        "indices=%s" % [idx_d44_40, idx_cb2, idx_sf2, idx_wake2],
    )
    check(
        "D2-e mode 2 剩余边界（硬断言）：唤醒后 `D44B` 保持 `0x40`（不含 `0x01/0x02/0x04` 退出/取消位），"
        "B 的 tid7 末态再次回到 `STATE_WAITING (0x100004)`（再次进入 `wai_flg` 等下一阶段 A 帧），"
        "末态未进入 Flash 终端自旋——证明这是多阶段握手的第一跳应答已通、后续阶段未闭合，P1 §1 仍 OPEN",
        d44_d2[0] == 0x40 and (d44_d2[0] & 0x07) == 0 and d2["snap_b"].get("t7_state") == "0x100004"
        and d2["passive"].get("flash_spin_s") is None and d2["passive"].get("wai_ret_seen_s") is not None,
        "d44b=%#x t7st=%s wai_ret_s=%s" % (d44_d2[0], d2["snap_b"].get("t7_state"), d2["passive"].get("wai_ret_seen_s")),
    )

    # D3 负对照：正文坏 CRC（大小/签名不变，CRC 余数非 0）在同一双机桥与同样跳板上拦截整条跨机链
    bad_fw = bytearray(brom)
    bad_fw[0x20000] ^= 0x01
    d3 = run_live_bridge_case(
        "d3_bad_crc", [("B3000111", "BIN", bytes(bad_fw))], inject=True, min_tick=180, max_wait=18.0,
        b_regpcs=(0x17AE82, 0x17ACEE, 0x12EE90), stop_mode="crc_done", cis22=True, b_work=work_root_global,
    )
    METRICS["d3"] = {k: v for k, v in d3.items() if k not in ("b_order",)}
    a_r4_d3 = [r["r4"] for r in d3["a_reg"].get(hex(0xAD0B0), [])]
    check(
        "D3-a 坏 CRC 单门对照：B 的选择层 `0x17A60E` 仍写 `mode==1`（证明坏包文件被正确选中，与 R268 分工结论一致），"
        "且跳板干净执行到 `done=0xDEADBEEF`、日志无 `D300_FW_PEER` 替身介入",
        d3["snap_b"].get("mode") == 1 and d3["snap_b"].get("done") == "0xdeadbeef" and d3["fwpeer_log_lines"] == 0,
        "mode=%s done=%s" % (d3["snap_b"].get("mode"), d3["snap_b"].get("done")),
    )
    check(
        "D3-b 坏 CRC 在执行层 CRC 门后精确拦截：B 的生产者 `0x17AE82` 与返回点 `0x17ACEE` reglog 均 **0 命中**，"
        "`D44E`（`D44B+3`）bit7 未置位（`0x80` 从未写入）",
        len(d3["b_reg"].get(hex(0x17AE82), [])) == 0 and len(d3["b_reg"].get(hex(0x17ACEE), [])) == 0
        and (bytes.fromhex(d3["snap_b"].get("d44b_4", "00000000"))[3] & 0x80) == 0,
        "n_ae82=%d n_acee=%d d44=%s" % (len(d3["b_reg"].get(hex(0x17AE82), [])), len(d3["b_reg"].get(hex(0x17ACEE), [])), d3["snap_b"].get("d44b_4")),
    )
    check(
        "D3-c 坏 CRC 下跨机全链静默：线上解码无 `cmd 0x0D` 帧，A 的 `0xAD0B0` `r4` 集合不含 `13`，"
        "A 的 `0x9EB62`（bit14）与 `0x880CA` 均 0 命中，B 的 `0x12EE90` `set_flg(3,0x4000)` 0 命中——"
        "证明 D1/D2 的 A 侧 bit14/Task 2 与 B 侧唤醒确由 B 的真实合格文件驱动",
        not any(h == "0d018071" for h in d3["miso_frames_hex"]) and 13 not in a_r4_d3
        and len(d3["a_reg"].get(hex(0x9EB62), [])) == 0 and len(d3["a_reg"].get(hex(0x880CA), [])) == 0
        and len(d3["b_reg"].get(hex(0x12EE90), [])) == 0,
        "miso_n=%d a_r4=%s" % (len(d3["miso_frames_hex"]), sorted(set(a_r4_d3))),
    )

    # D4 负对照：自然基线（真实有效 B3000111.BIN 在卡上 + 桥健康，但零入口触发）
    d4 = run_live_bridge_case(
        "d4_natural_baseline", [("B3000111", "BIN", brom)], inject=False, min_tick=180, max_wait=12.0,
        b_regpcs=(0x17AE82, 0x17ACEE, 0x12EE90), stop_mode="natural", cis22=True, b_work=work_root_global,
    )
    METRICS["d4"] = {k: v for k, v in d4.items() if k not in ("b_order",)}
    a_r4_d4 = [r["r4"] for r in d4["a_reg"].get(hex(0xAD0B0), [])]
    check(
        "D4-a 自然基线桥健康正对照：零跳板触发下双机 SPI 桥仍进入 `phase=spi` 并持续交换（`b_count>=150`），"
        "A 的 `0xAD0B0` 有 >=5 次自然命令分发（排除「链路死了所以全 0」）",
        d4["bridge_done"] and bool(d4["bridge"]) and d4["bridge"]["phase"] == "spi" and d4["bridge"]["b_count"] >= 150
        and len(a_r4_d4) >= 5,
        "phase=%s b_count=%s n_ad0b0=%d" % (d4["bridge"].get("phase") if d4["bridge"] else None,
                                           d4["bridge"].get("b_count") if d4["bridge"] else None, len(a_r4_d4)),
    )
    check(
        "D4-b 自然基线 B 侧不产 `cmd 0x0D`：尽管 CF 上有真实合法 `B3000111.BIN` 且 `fs=3`/`D442 bit5` 就绪，"
        "无入口触发时 B 的 `mode==0`、`0x17AE82`/`0x17ACEE`/`0x12EE90` 全 0 命中、跳板 DONE 槽为 0",
        d4["snap_b"].get("mode") == 0 and len(d4["b_reg"].get(hex(0x17AE82), [])) == 0
        and len(d4["b_reg"].get(hex(0x17ACEE), [])) == 0 and len(d4["b_reg"].get(hex(0x12EE90), [])) == 0
        and d4["snap_b"].get("done") == "0x0",
        "mode=%s done=%s" % (d4["snap_b"].get("mode"), d4["snap_b"].get("done")),
    )
    check(
        "D4-c 自然基线 A 侧与线上无 `cmd 0x0D`：A 的 `0xAD0B0` `r4` 集合不含 13、A `0x9EB62` bit14 0 命中，"
        "线上解码无 `0d018071` 帧——与 R262 D1–D3 自然基线一致并确认 R269 动态无背景假阳性",
        13 not in a_r4_d4 and len(d4["a_reg"].get(hex(0x9EB62), [])) == 0
        and "0d018071" not in d4["miso_frames_hex"] and "0d018071" not in d4["a_rx_frames_hex"],
        "a_r4_seen=%s" % sorted(set(a_r4_d4)),
    )

    ART_DIR.mkdir(parents=True, exist_ok=True)
    n_pass = sum(1 for r in RESULTS if r["pass"])
    n_fail = len(RESULTS) - n_pass
    artifact = {
        "round": 269, "pass": n_pass, "fail": n_fail, "results": RESULTS, "notes": NOTES[:80],
        "metrics": METRICS,
        "b_order_d1": METRICS["d1"].get("b_stws", [])[:40],
    }
    ART_JSON.write_text(json.dumps(artifact, indent=2, ensure_ascii=False), encoding="utf-8")
    print("ARTIFACT=" + str(ART_JSON), flush=True)
    print("TOTAL %d PASS / %d FAIL" % (n_pass, n_fail), flush=True)

    shutil.rmtree(work_root_global, ignore_errors=True)
    sys.exit(0 if n_fail == 0 else 1)


if __name__ == "__main__":
    main()
