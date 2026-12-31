#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r268_cmd0d_fs_crc_producer_chain.py — Round 268 P1 §1 探针

主题：从真实 FAT32 CF 文件到 `cmd 0x0D` 生产者与 poster 的端到端实证，
     并闭合 R266 遗留的 `pol_flg(7,2,2)` / `D442` bit5 / FS 门 `0x17AE04` / CRC `0x125A42` 细节。

证据分级（严格区分，绝不混称）：
  * S/P/O：纯静态 ROM 解码、纯函数、emu/fr_emu.py 真实 B ROM 指令级 Oracle（显式桩边界列出）。
  * D（真实 QEMU B-only 串行）：
      - D1 自然基线（默认关 CIS22 或开 CIS22 但无任何调用触发）：零注入，证明 `0x17A60E`/`0x17AC50` 自然不触发；
      - D2–D10 模型组合 + 入口跳板反事实：只使用仓库既有默认关模型 env
        （`D300_CF=1 D300_CF_CIS22=1 D300_CF_RW=1 D300_FW_STAGE=1` + 虚拟定时器），
        并在非磁盘 I/O 工作线程 tid 7（`STATE_WAITING` 时）用 SDRAM 跳板做纯函数 `call`
        触发 `0x17A60E`（目录扫描）与 `0x17AC50`（升级执行体）——替代未建模的物理按键/菜单进入动作。
        跳板里不含 `int #0x40`、不写 `D442`/`0x843E`/`mode`/`0x84A2`/任何 flag，不改上下文全局 `C`；
        mode/路径、CF 目录枚举、签名读取、7MB/512KB 文件读取、CRC16 与 poster 全部由真实固件指令完成。

输出：
  results/analysis/artifacts/r268_cmd0d_fs_crc_producer_chain/r268_cmd0d_fs_crc_producer_chain.json
"""
from __future__ import annotations

import json
import os
import random
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
EMU_DIR = REPO / "emu"
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(EMU_DIR))

import fr_dis  # noqa: E402
import fr_emu  # noqa: E402
from fr_emu_mem import sx  # noqa: E402
import probe_natural_fat32 as pnf  # noqa: E402

B_BASE = 0x40000
FWB = REPO / "data" / "B3000111.bin"
FWA = REPO / "data" / "A3000111.bin"
ART_DIR = REPO / "results" / "analysis" / "artifacts" / "r268_cmd0d_fs_crc_producer_chain"
ART_JSON = ART_DIR / "r268_cmd0d_fs_crc_producer_chain.json"

QEMU = Path(os.environ.get("QEMU", str(Path.home() / "qemu" / "build-fr" / "qemu-system-fr")))

# UI / CIS / mode / producer addresses (B3000111.bin, ROM base 0x40000)
BLOB_ROM, BLOB_RAM, BLOB_LEN = 0x26F534, 0x9F5AF7D8, 0x11C48
MODE_ADDR = 0x9F59F8B8
PATH_ADDR = 0x9F59F90A
DIRBUF_ADDR = 0x9F59F8A0
D442_ADDR = 0x9F58D442
G84A2_ADDR = 0x84A2
G843E_ADDR = 0x843E
CMD0D_ADDR = 0x9F58D44E
D44B_ADDR = 0x9F58D44B
SLOT_FLAG_ADDR = 0x9F58D5AD
FLAG7_OBJ = 0x68000918
FLAG7_WORD = FLAG7_OBJ + 8

# Trampoline on non-I/O task tid 7 (task table entry derived in main from ROM)
TRAMP_BASE = 0x9F7F0000
SLOT_BASE = 0x9F7F0300
DONE_ADDR = 0x9F7F0204
STATE_WAITING = 0x100004

CHECKS = []
CLEANUP_NOTES = []


def check(name, cond, detail=""):
    ok = bool(cond)
    CHECKS.append({"name": name, "ok": ok, "detail": detail})
    print("[%s] %s%s" % ("PASS" if ok else "FAIL", name, (" -- " + str(detail)[:360]) if detail else ""), flush=True)
    return ok


def u32(b):
    return struct.unpack(">I", b[:4])[0]


# ---------------------------------------------------------------- static helpers
def dec(rom, pc):
    return fr_dis.TABLE.decode(rom, pc - B_BASE)


def mnem(rom, pc):
    x = dec(rom, pc)
    return x[0] if x else None


def target(rom, pc):
    x = dec(rom, pc)
    return fr_dis.target_of(pc, x[2]) if x else None


def find_direct_calls(rom, tgt):
    pats = []
    for b0 in range(0xD0, 0xE0):
        for b1 in range(256):
            x = fr_dis.TABLE.decode(bytes([b0, b1]), 0)
            if x and x[0] in ("call", "call:d") and "rel12" in x[2]:
                pats.append((b0, b1, fr_dis.target_of(0, x[2])))
    out = []
    for b0, b1, d in pats:
        i = tgt - B_BASE - d
        if 0 <= i <= len(rom) - 2 and i % 2 == 0 and rom[i] == b0 and rom[i + 1] == b1:
            x = fr_dis.TABLE.decode(rom, i)
            if x and fr_dis.target_of(B_BASE + i, x[2]) == tgt:
                out.append(B_BASE + i)
    return sorted(set(out))


def fat_path_hex(name):
    return bytes([0x41, 0x3A, 0x5C]) + name.encode("ascii")


def pure_crc16(data, tab):
    crc = 0
    for b in data:
        crc = ((crc << 8) & 0xFFFF) ^ tab[((crc >> 8) & 0xFF) ^ b]
    return crc


def pure_funce_value(rec):
    """FUNCE(0x22) tuple compact 记录 [code, len, data0, data1] -> 0x843E 值（仅对 data0==2 良定义）。"""
    if len(rec) < 4 or rec[2] != 2:
        return None
    return 1 if (rec[3] & 4) != 0 else 0


def pure_wildcard(pat, name):
    if len(pat) != len(name):
        return False
    return all(p == "?" or p == c for p, c in zip(pat, name))


# ---------------------------------------------------------------- Oracle engine
class RomOracle:
    """B 固件函数级 Oracle：真实 FR 指令执行；桩在 call/call:d 处先执行延迟槽再写返回值。"""

    def __init__(self, rom):
        self.rom = rom
        self.m = fr_emu.Mem()
        self.m.load_rom(B_BASE, rom)
        for i, b in enumerate(rom[BLOB_ROM - B_BASE:BLOB_ROM - B_BASE + BLOB_LEN]):
            self.m.ram[BLOB_RAM + i] = b
        self.clock = 0

    def _call_target(self, pc, ins, c):
        if "rel12" in ins[2]:
            return (pc + 2 + sx(ins[2]["rel12"], 11) * 2) & 0xFFFFFFFF
        return c.r[ins[2]["ri"]] & 0xFFFFFFFF

    def run(self, entry, r4=0, r5=0, r6=0, r7=0, r13=0, max_steps=60000,
            stubs=None, svc_ret=None, wr_watch=None):
        stubs = stubs or {}
        svc_ret = svc_ret or {}
        m = self.m
        c = fr_emu.Fr(m, fr_emu.TABLE)
        c.r[15] = 0x9F800000
        c.dr[2] = 0x9F800000
        stop = 0x00F00000
        c.pc = entry
        c.r[4] = r4
        c.r[5] = r5
        c.r[6] = r6
        c.r[7] = r7
        c.r[13] = r13
        c.dr[1] = stop
        c.delay = None
        c.halted = False
        c.halt_reason = ""
        orig_wr = m.wr
        writes = []
        last_pc = [entry]

        def wrapped_wr(a, n, v, _pc=None):
            if wr_watch is None or (wr_watch[0] <= a < wr_watch[1]):
                writes.append((a, n, v, last_pc[0]))
            return orig_wr(a, n, v)

        m.wr = wrapped_wr
        posters = []
        svcs = []
        st = 0
        try:
            while st < max_steps and c.pc != stop and not c.halted:
                pc = c.pc
                if m.rd(pc, 2) == 0x1F40:
                    sno = c.r[12] & 0xFF
                    svcs.append((pc, sno, c.r[4], c.r[5]))
                    c.r[12] = svc_ret.get(sno, 0)
                    c.pc += 2
                    st += 1
                    continue
                ins = dec(self.rom, pc) if B_BASE <= pc < B_BASE + len(self.rom) else None
                if ins and ins[0] in ("call", "call:d"):
                    tgt = self._call_target(pc, ins, c)
                    if tgt in stubs:
                        kind = stubs[tgt]
                        if ins[0] == "call:d":
                            last_pc[0] = c.pc
                            c.pc = pc + ins[3]
                            c.delay = None
                            c.step()
                            st += 1
                            if c.delay is not None:
                                raise AssertionError("nested delayed insn in delay slot @%#x" % c.pc)
                        else:
                            c.pc = pc + ins[3]
                            st += 1
                        if kind == "clock":
                            self.clock += stubs.get("_clock_step", 100)
                            c.r[4] = self.clock
                        elif kind == "poster":
                            posters.append((pc, c.r[4]))
                            c.r[4] = 0
                        elif kind == "r5ret":
                            # return caller r5 low byte (like 0x1A1DD4 quirk helper, unused elsewhere)
                            c.r[4] = c.r[5]
                        else:
                            c.r[4] = 0
                        continue
                last_pc[0] = c.pc
                c.step()
                st += 1
        finally:
            m.wr = orig_wr
        return {
            "ok": c.pc == stop,
            "steps": st,
            "halt": c.halt_reason,
            "r4": c.r[4],
            "r12": c.r[12],
            "posters": posters,
            "svcs": svcs,
            "writes": writes,
        }


# ---------------------------------------------------------------- FAT32 image builder
SECTOR = pnf.SECTOR
CLUS_BYTES = pnf.CLUSTER_SECTORS * SECTOR
FAT1_LBA, FAT2_LBA, ROOT_LBA = pnf.FAT1_LBA, pnf.FAT2_LBA, pnf.ROOT_LBA
SPC = pnf.CLUSTER_SECTORS


def cluster_to_lba(clus):
    return ROOT_LBA + (clus - 2) * SPC


def build_image(path, files):
    """在全新 FAT32 镜像根目录放入指定文件（写 CF 磁盘镜像，不写客户机内存）。"""
    pnf.build_fat32_image(str(path), pnf.GEOM4)
    fat_map = {}
    next_clus = 5
    placements = []
    for name8, ext3, data in files:
        nclus = (len(data) + CLUS_BYTES - 1) // CLUS_BYTES
        c0 = next_clus
        for c in range(c0, c0 + nclus - 1):
            fat_map[c] = c + 1
        fat_map[c0 + nclus - 1] = 0x0FFFFFFF
        placements.append((name8, ext3, data, c0, len(data)))
        next_clus += nclus
    with open(str(path), "r+b") as f:
        for flba in (FAT1_LBA, FAT2_LBA):
            for clus, nxt in fat_map.items():
                f.seek(flba * SECTOR + clus * 4)
                f.write(struct.pack("<I", nxt))
        for idx, (name8, ext3, data, c0, sz) in enumerate(placements):
            f.seek(ROOT_LBA * SECTOR + idx * 32)
            f.write(pnf.make_dirent(name8, ext3, 0x20, c0, sz))
            f.seek(cluster_to_lba(c0) * SECTOR)
            f.write(data)


# ---------------------------------------------------------------- QEMU trampoline helpers
def build_pure_tramp(calls):
    """只含 ldi/call/st/自旋的纯函数跳板（不含任何 int #0x40、不写任何门变量）。"""
    b = bytearray()
    for i, (tgt, arg) in enumerate(calls):
        if arg is not None:
            b += b"\x9f\x84" + struct.pack(">I", arg)  # ldi:32 arg, r4
        b += b"\x9f\x8c" + struct.pack(">I", tgt)     # ldi:32 tgt, r12
        b += b"\x97\x1c"                              # call r12
        b += b"\x9f\x8c" + struct.pack(">I", SLOT_BASE + 4 * i)
        b += b"\x14\xc4"                              # st r12, r4 -> [slot] = r4
    b += bytes.fromhex("9f80deadbeef9f8c9f7f0204")
    done_pc = TRAMP_BASE + len(b)
    b += bytes.fromhex("14c0e0ff")                    # st done; bra *-2
    return bytes(b), done_pc


def g_write_mem(g, addr, data):
    for off in range(0, len(data), 16):
        chunk = data[off:off + 16]
        r = g.xfer(("M%x,%x:" % (addr + off, len(chunk))).encode() + chunk.hex().encode())
        if r != b"OK":
            raise RuntimeError("gdb M failed @%#x: %r" % (addr + off, r))


def g_write_u32(g, addr, val):
    g_write_mem(g, addr, struct.pack(">I", val))


def g_read_u32(g, addr):
    return struct.unpack(">I", g.read(addr, 4))[0]


def hijack_blocked_task(g, tcb, prio, tramp, max_tries=100):
    """仅在目标任务处于 RealOS STATE_WAITING（不在 CPU 上运行）时切换其保存上下文到跳板。"""
    rh = 0x68000008 + (prio - 1) * 8
    last_st = 0
    for k in range(max_tries):
        try:
            g.interrupt()
        except Exception as exc:  # 显式记录并继续重试，不静默吞错
            CLEANUP_NOTES.append("interrupt retry: %s" % str(exc)[:80])
            time.sleep(0.05)
            continue
        last_st = g_read_u32(g, tcb + 8)
        if last_st == STATE_WAITING:
            t_sp = g_read_u32(g, tcb + 0x18)
            tw0 = g_read_u32(g, tcb + 0x00)
            tw1 = g_read_u32(g, tcb + 0x04)
            if 0x9F000000 <= t_sp < 0xA0000000 and tw0 and tw1:
                g_write_mem(g, TRAMP_BASE, tramp)
                g_write_u32(g, tw1, tw0)
                g_write_u32(g, tw0 + 4, tw1)
                g_write_u32(g, tcb + 8, 1)
                g_write_u32(g, t_sp, TRAMP_BASE)
                g_write_u32(g, tcb, rh)
                g_write_u32(g, tcb + 4, rh)
                g_write_u32(g, rh, tcb)
                g_write_u32(g, rh + 4, tcb)
                g_write_u32(g, 0x68000004, g_read_u32(g, 0x68000004) | (0x80000000 >> (prio - 1)))
                g_write_mem(g, 0x44, b"\x01")
                return k + 1, last_st
        g.cont()
        time.sleep(0.02)
    return 0, last_st


def parse_guest_log(ld):
    regs = {}
    stw_rows = []
    ticks_max = 0
    log_lines = 0
    with open(ld, "r", encoding="utf-8", errors="replace") as f:
        for ln in f:
            log_lines += 1
            m = re.search(r"FR-STW: pc=0x([0-9a-fA-F]+) addr=0x([0-9a-fA-F]+) size=(\d+) old=0x([0-9a-fA-F]+) new=0x([0-9a-fA-F]+) steps=(\d+)", ln)
            if m:
                stw_rows.append(tuple(int(m.group(i), 16) for i in range(1, 7)))
                continue
            m2 = re.search(r"FR: REG pc=0x([0-9a-fA-F]+).*?r4=0x([0-9a-fA-F]+).*?steps=(\d+)", ln)
            if m2:
                pc = int(m2.group(1), 16)
                regs.setdefault(pc, []).append((int(m2.group(2), 16), int(m2.group(3))))
            if "FR-TICK:" in ln:
                mt = re.search(r"\(#(\d+)\)", ln)
                if mt:
                    ticks_max = max(ticks_max, int(mt.group(1)))
    return {"regs": regs, "stw": stw_rows, "ticks_max": ticks_max, "log_lines": log_lines}


def run_qemu_case(tag, files, cis22=True, inject=False, calls=((0x17A60E, None), (0x17AC50, 0)),
                  regpcs=(), tcb=0x68000244, prio=6, natural_seconds=10.0, post_stw_anchor=None,
                  post_stw_grace=2.5, max_wait=25.0, fixed_window=None):
    """单实例串行 QEMU；被动日志检测完成信号，结束时一次性中断只读取 RAM。

    返回的 dict 全为实测数值，不写任何非状态字段供 check 直接用。
    """
    work = Path(tempfile.mkdtemp(prefix="r268_q_"))
    try:
        img = work / "fat.img"
        build_image(img, files)
        ld = work / "qemu.log"
        mon = work / "m.sock"
        port = pnf.free_port()
        env = {k: v for k, v in os.environ.items() if not k.startswith("D300_")}
        env.update({
            "D300_CF": "1", "D300_CF_IMG": str(img), "D300_SER50_IRQ": "1", "D300_DISPATCH": "1",
            "D300_TIMER_TICK": "1", "D300_TIMER_MS": "2", "D300_TIMER_MAX": "60000",
            "D300_CF_RW": "1", "D300_FW_STAGE": "1",
        })
        if cis22:
            env["D300_CF_CIS22"] = "1"
        tramp, done_pc = build_pure_tramp(list(calls))
        all_regpcs = (list(regpcs[:3]) if (not inject or post_stw_anchor is not None or fixed_window is not None) else list(regpcs[:2]) + [done_pc])
        args = [
            str(QEMU), "-M", "d300-b", "-bios", str(FWB),
            "-S", "-gdb", "tcp:127.0.0.1:%d" % port,
            "-display", "none", "-serial", "none",
            "-monitor", "unix:%s,server,nowait" % mon,
            "-d", "unimp,guest_errors", "-D", str(ld),
        ]
        for i, pc in enumerate(all_regpcs[:3]):
            k = "fr-cpu.reglog-on-pc" + ("" if i == 0 else str(i + 1))
            args += ["-global", "%s=0x%X" % (k, pc)]
        args += [
            "-global", "fr-cpu.reglog-max=200000",
            "-global", "fr-cpu.stw-addr=0x%X" % CMD0D_ADDR,
            "-global", "fr-cpu.stw-len=1", "-global", "fr-cpu.stw-max=200000",
        ]
        p = subprocess.Popen(args, env=env, cwd=str(work), stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        err_chunks = []
        g = None
        snap = {}
        settle = {}
        hijack = {"tries": 0, "prev_state": 0}
        passive = {"done_seen": False, "reason": "not_run", "wall_s": 0.0}
        try:
            g = pnf.Gdb(port, timeout=15.0)
            g.cont()
            # 被动等待自然 CF 挂载与 CIS22 就绪（不调用 wait_natural_settled 的周期性 interrupt，避免干扰）
            t0 = time.time()
            while time.time() - t0 < 40.0:
                time.sleep(0.25)
                if p.poll() is not None:
                    break
                with open(ld, "rb") as f:
                    sz = f.tell()
                    f.seek(max(0, sz - 131072))
                    tail = f.read().decode("utf-8", errors="replace")
                ticks = [int(m.group(1)) for m in re.finditer(r"FR-TICK:.*\(#(\d+)\)", tail)]
                # 用日志尾部里程碑 PC 或 tick 数初筛后单次 gdb 只读核验
                if ticks and max(ticks) >= 800:
                    try:
                        g.interrupt()
                        fs_v = g.read(0x9F5AF21C + 0x33, 1)[0]
                        d442_v = g.read(D442_ADDR, 1)[0]
                        b843e_v = g.read(G843E_ADDR, 1)[0]
                        if fs_v == 3 and ((d442_v & 0x20) != 0) == bool(cis22):
                            settle = {"tick": max(ticks), "fs": fs_v, "d442": d442_v, "b843e": b843e_v}
                            g.cont()
                            break
                        g.cont()
                    except Exception as exc:
                        CLEANUP_NOTES.append("settle probe retry: %s" % str(exc)[:80])
                        try:
                            g.cont()
                        except Exception as exc2:
                            CLEANUP_NOTES.append("cont retry: %s" % str(exc2)[:80])
            if not settle:
                # fallback one last read snapshot for diagnostics
                try:
                    g.interrupt()
                    settle = {"tick": -1, "fs": g.read(0x9F5AF21C + 0x33, 1)[0], "d442": g.read(D442_ADDR, 1)[0], "b843e": g.read(G843E_ADDR, 1)[0]}
                    g.cont()
                except Exception as exc:
                    CLEANUP_NOTES.append("settle fallback: %s" % str(exc)[:80])
            if inject:
                tries, prev_st = hijack_blocked_task(g, tcb, prio, tramp)
                hijack = {"tries": tries, "prev_state": prev_st}
                g.cont()
                t1 = time.time()
                done_tag = ("pc=0x%08x" % done_pc).lower()
                anchor_tag = ("pc=0x%08x" % post_stw_anchor).lower() if post_stw_anchor else None
                anchor_seen_s = None
                reason = "timeout"
                done_seen = False
                scan_pos = 0
                while time.time() - t1 < max_wait:
                    time.sleep(0.2)
                    if fixed_window is not None:
                        if time.time() - t1 >= fixed_window:
                            reason = "fixed_window_done"
                            break
                        continue
                    sz = os.path.getsize(ld) if ld.exists() else 0
                    if sz > 45 * 1024 * 1024:
                        reason = "size_breaker"
                        break
                    if sz < scan_pos:
                        scan_pos = 0
                    with open(ld, "rb") as f:
                        f.seek(scan_pos)
                        chunk = f.read(sz - scan_pos).decode("utf-8", errors="replace").lower()
                    scan_pos = sz
                    if post_stw_anchor is None:
                        if done_tag in chunk:
                            done_seen = True
                            reason = "tramp_done_seen"
                            break
                    else:
                        if anchor_tag in chunk and anchor_seen_s is None:
                            anchor_seen_s = time.time() - t1
                        if anchor_seen_s is not None and time.time() - t1 >= anchor_seen_s + post_stw_grace:
                            done_seen = False
                            reason = "post_stw_grace_done"
                            break
                passive = {"done_seen": done_seen, "reason": reason, "wall_s": round(time.time() - t1, 3)}
            else:
                t1 = time.time()
                time.sleep(natural_seconds)
                passive = {"done_seen": False, "reason": "natural_window", "wall_s": round(time.time() - t1, 3)}
            g.interrupt()
            time.sleep(0.05)
            rd = lambda a, n: g.read(a, n)
            u8 = lambda a: rd(a, 1)[0]
            fw = FWB.read_bytes()
            stage_head = rd(0x80000000, 32)
            stage_tail = rd(0x80000000 + 0x6FFFE0, 32)
            stage_mid = rd(0x80000000 + 0x20000, 2)
            snap = {
                "mode": g_read_u32(g, MODE_ADDR),
                "path_hex": rd(PATH_ADDR, 64).split(b"\x00")[0].hex(),
                "ret_slots": [g_read_u32(g, SLOT_BASE + 4 * i) for i in range(len(calls))] if inject else [],
                "done": g_read_u32(g, DONE_ADDR) if inject else 0,
                "d442": u8(D442_ADDR),
                "b84": u8(G84A2_ADDR),
                "b843e": u8(G843E_ADDR),
                "b106b": u8(0x9F5A106B),
                "cmd_d44e": u8(CMD0D_ADDR),
                "d44b_e": rd(D44B_ADDR, 4).hex(),
                "slot_flag": u8(SLOT_FLAG_ADDR),
                "f7_word": g_read_u32(g, FLAG7_WORD),
                "stage_head_ok": stage_head == fw[:32],
                "stage_tail_ok": stage_tail == fw[-32:],
                "stage_mid_actual_hex": stage_mid.hex(),
            }
        except Exception as exc:
            passive = dict(passive, error=repr(exc))
        finally:
            if g is not None:
                try:
                    g.close()
                except Exception as exc:
                    CLEANUP_NOTES.append("gdb close: %s" % str(exc)[:80])
            p.terminate()
            try:
                p.wait(timeout=6)
            except Exception as exc:
                CLEANUP_NOTES.append("p.terminate wait: %s" % str(exc)[:80])
                p.kill()
                try:
                    p.wait(timeout=5)
                except Exception as exc2:
                    CLEANUP_NOTES.append("p.kill wait: %s" % str(exc2)[:80])
            time.sleep(0.2)
            err_bytes = b""
            if p.stderr is not None:
                try:
                    err_bytes = p.stderr.read(4096)
                except Exception as exc:
                    CLEANUP_NOTES.append("stderr read: %s" % str(exc)[:80])
            p.stderr.close() if p.stderr is not None else None
            stats = parse_guest_log(ld) if ld.exists() else {"regs": {}, "stw": [], "ticks_max": 0, "log_lines": 0}
            log_mb = round(ld.stat().st_size / 1048576.0, 3) if ld.exists() else -1
        out = {
            "tag": tag,
            "settle": settle,
            "hijack": hijack,
            "passive": passive,
            "snap": snap,
            "reg_hits": {hex(k): len(v) for k, v in sorted(stats["regs"].items())},
            "reg_r4_steps": {hex(k): v for k, v in sorted(stats["regs"].items())},
            "stw_d44e": [r for r in stats["stw"] if r[1] == CMD0D_ADDR],
            "ticks_max": stats["ticks_max"],
            "log_mb": log_mb,
            "stderr_tail": err_bytes.decode("utf-8", errors="replace")[-300:],
        }
        return out
    finally:
        shutil.rmtree(str(work), ignore_errors=True)


# ---------------------------------------------------------------- main
def main():
    t_start = time.time()
    if not QEMU.exists():
        print("QEMU not found: %s" % QEMU)
        return 2
    rom = FWB.read_bytes()
    fw_a = FWA.read_bytes()

    # ==================== S. 静态 ROM 证据 =================
    s1_ok = (
        dec(rom, 0x1A3602)[2].get("i20") == 0x1000
        and target(rom, 0x1A1B64) == 0x1A1C16
        and mnem(rom, 0x1A1CD8) == "stb" and dec(rom, 0x1A1CD8)[2].get("rj") == 0
        and dec(rom, 0x1A1CD6)[2].get("i8") == 0x3E
    )
    check("S1 CIS 缓冲指针 desc+4=base+0x1000、消费者 0x1A1C16 与写入口 0x1A1CD8(entry+0x3E) 锚点", s1_ok,
          "desc+4 由 0x1A3602 ldi:20 #0x1000 加基址得到；写 0x843E 用 r13=0x3E")

    s2_ok = (
        dec(rom, 0x1A1C92)[0] == "ldi:8" and dec(rom, 0x1A1C92)[2].get("i8") == 0x21
        and dec(rom, 0x1A1C9A)[0] == "ldi:8" and dec(rom, 0x1A1C9A)[2].get("i8") == 0x1A
        and dec(rom, 0x1A1CA0)[0] == "ldi:8" and dec(rom, 0x1A1CA0)[2].get("i8") == 0x22
        and target(rom, 0x1A1CA4) == 0x1A1CC0
        and dec(rom, 0x1A1DD8)[0] == "cmp" and dec(rom, 0x1A1DD8)[2].get("u4") == 2
        and dec(rom, 0x1A1DE2)[0] == "and"
    )
    check("S2 CIS tuple 分发码 0x21/0x1A/0x22 与 0x22 分支 (0x1A1CC0)、0x1A1DD4 比较常量核验", s2_ok,
          "0x22 命中跳 0x1A1CC0 -> 调 0x1A1DD4 -> 写 entry+0x3E")

    jt_m = [u32(rom[0x1CAD94 - B_BASE + 4 * i:0x1CAD94 - B_BASE + 4 * i + 4]) for i in range(4)]
    s3_ok = (
        len(jt_m) == 4 and all(0x17ACAA <= x <= 0x17ADC8 for x in jt_m)
        and target(rom, 0x17ACAA) == 0x17A71A
        and dec(rom, 0x17ACB8)[2].get("i32") == 0x700000
        and target(rom, 0x17ACBE) == 0x17AE04
        and dec(rom, 0x17ACD8)[2].get("i32") == 0x125A42 and mnem(rom, 0x17ACDE) == "call"
        and target(rom, 0x17ACE2) == 0x17ACEC
        and target(rom, 0x17ACEC) == 0x17AE82
        and dec(rom, 0x17ACFC)[2].get("i32") == 0x14E614 and mnem(rom, 0x17AD02) == "call"
    )
    check("S3 0x17AC50 mode 1 分支链 0x17A71A→0x17AE04(0x700000)→0x125A42→CRC==0 才调 0x17AE82→0x14E614 锚点", s3_ok,
          {"jump_table": [hex(x) for x in jt_m], "crc_pass_target": hex(target(rom, 0x17ACE2))})

    s4_ok = (
        dec(rom, 0x17AE0C)[2].get("i32") == 0x200000
        and dec(rom, 0x17AE12)[2].get("i32") == 0x15DC3A and mnem(rom, 0x17AE18) == "call"
        and dec(rom, 0x17AE1A)[2].get("i32") == PATH_ADDR
        and dec(rom, 0x17AE22)[2].get("i32") == 0x14F542 and mnem(rom, 0x17AE28) == "call:d"
        and dec(rom, 0x17AE34)[2].get("i32") == 0x80000000
        and dec(rom, 0x17AE3E)[2].get("i32") == 0x14F59A and mnem(rom, 0x17AE44) == "call:d"
        and dec(rom, 0x17AE50)[2].get("i32") == 0x14F56E and mnem(rom, 0x17AE56) == "call:d"
        and dec(rom, 0x17AE60)[2].get("i32") == 0x15DC7C and mnem(rom, 0x17AE66) == "call"
    )
    check("S4 FS 门 0x17AE04 对路径 0x9F59F90A 做 fs_open/读入 0x80000000/fs_close 并受 0x15DC3A/0x15DC7C 包裹", s4_ok,
          "0x17AE34 装入目的地址 0x80000000；0x17AE44 为 fs_read(0x14F59A)")

    s5_ok = (
        dec(rom, 0x17AEA4)[2].get("i32") == CMD0D_ADDR
        and mnem(rom, 0x17AEAA) == "borh" and dec(rom, 0x17AEAA)[2].get("u4") == 8
        and dec(rom, 0x17AEAC)[2].get("i32") == 0x12E6F8 and mnem(rom, 0x17AEB2) == "call:d"
        and dec(rom, 0x17AEB4)[2].get("i8") == 0xD
        and mnem(rom, 0x17AE9A) == "ldi:8" and dec(rom, 0x17AE9A)[2].get("i8") == 0
        and dec(rom, 0x17AEEA)[2].get("i32") == 0x40492 and mnem(rom, 0x17AEF0) == "call:d"
        and mnem(rom, 0x17AF00) == "ldi:8" and dec(rom, 0x17AF00)[2].get("i8") == 0
        and mnem(rom, 0x17AF2E) == "borh" and dec(rom, 0x17AF2E)[2].get("u4") == 4
        and dec(rom, 0x17AF30)[2].get("i32") == 0x12E6F8 and mnem(rom, 0x17AF36) == "call:d"
        and dec(rom, 0x17AF38)[2].get("i8") == 0xD
        and mnem(rom, 0x17B158) == "int"
    )
    check("S5 生产者锚点：mode 1/4 的 0x17AEAA 置 D44E bit7(0x80)、mode 2 的 0x17AF2E 置 bit6(0x40)，均经 poster 0x12E6F8(r4=0xD)", s5_ok,
          "0x17AEB4 / 0x17AF38 延迟槽均为 ldi:8 #0xD, r4；0x17AF0A 尾部经 SVC 0xD2 等 flag3")

    # 直接从 ROM 任务表 0x54C00 读 TCB/entry/prio（任务表语义核验）
    hdr_cnt, hdr_stride = struct.unpack_from(">HH", rom, 0x54BFC - B_BASE)
    tab = {}
    for i in range(hdr_cnt):
        off = 0x54C00 - B_BASE + i * hdr_stride
        w = struct.unpack_from(">7I", rom, off)
        tab[i + 1] = {"tcb": w[0], "prio": w[1] & 0xFFFF, "entry": w[4]}
    f7_entry = u32(rom[0x55214 - B_BASE:0x55214 - B_BASE + 4])
    f7_hdr = struct.unpack_from(">HH", rom, 0x551B0 - B_BASE)
    s6_ok = (
        tab[1]["entry"] == 0x150D1A and tab[1]["tcb"] == 0x6800013C
        and tab[7]["entry"] == 0x175192 and tab[7]["prio"] == 6 and tab[7]["tcb"] == 0x68000244
        and target(rom, 0x15C8E6) == 0x15CB52 and target(rom, 0x15C8EA) == 0x15C8F2
        and dec(rom, 0x15C8F2)[2].get("i32") == 0x15D21E
        and mnem(rom, 0x15D2DA) == "int"
        and f7_entry == FLAG7_OBJ and f7_hdr == (17, 16)
        and len(find_direct_calls(rom, 0x17A60E)) == 0
    )
    check("S6 任务表 tid1(0x150D1A 磁盘 I/O 线程)/tid7(TCB 0x68000244, prio 6)、flag 7 对象 0x68000918 与 0x15D21E 调用锚点", s6_ok,
          {"t1": tab[1], "t7": tab[7], "flag7_obj": hex(f7_entry), "17A60E_direct_calls": find_direct_calls(rom, 0x17A60E)})

    # ==================== P. 纯函数 =================
    tab_crc = [struct.unpack(">H", rom[0x1B8C90 - B_BASE + 2 * i:0x1B8C90 - B_BASE + 2 * i + 2])[0] for i in range(256)]
    poly_tab = []
    for i in range(256):
        c = i << 8
        for _ in range(8):
            c = ((c << 1) ^ 0x1021) & 0xFFFF if (c & 0x8000) else (c << 1) & 0xFFFF
        poly_tab.append(c)
    p1_ok = tab_crc == poly_tab and pure_crc16(b"\x00\x00", tab_crc) == 0
    crc_pos_vals = {}
    crc_flip_vals = {}
    for label, data in (("B111", FWB.read_bytes()), ("B112", (REPO / "data" / "B3000112.bin").read_bytes()), ("A111", fw_a)):
        crc_pos_vals[label] = pure_crc16(data, tab_crc)
        bad = bytearray(data)
        bad[0x20000] ^= 1
        crc_flip_vals[label] = pure_crc16(bad, tab_crc)
    p1_ok = (p1_ok and crc_pos_vals == {"B111": 0, "B112": 0, "A111": 0}
             and all(v != 0 for v in crc_flip_vals.values())
             and crc_flip_vals["B111"] == 0xE9B2 and crc_flip_vals["A111"] == 0x7B61)
    check("P1 CRC16/XMODEM 表(0x1B8C90)与 poly=0x1021 生成完全一致；三固件全长 CRC=0、正文翻转非 0（B111 翻转精确 0xE9B2）", p1_ok,
          {"full": crc_pos_vals, "flipped": {k: hex(v) for k, v in crc_flip_vals.items()}})

    funce_vec = [((0x22, 0x02, 0x02, 0x04), 1), ((0x22, 0x03, 0x02, 0x0C, 0x0F), 1),
                 ((0x22, 0x02, 0x02, 0x00), 0), ((0x22, 0x02, 0x02, 0x01), 0),
                 ((0x22, 0x02, 0x01, 0x04), None), ((0x22,), None)]
    p2_ok = all(pure_funce_value(list(rec)) == exp for rec, exp in funce_vec)
    check("P2 FUNCE 值纯函数（data0==2 且 data1&4!=0 → 1；data1&4==0 → 0；data0!=2 属未定义 r5 返回路径）", p2_ok, len(funce_vec))

    p3_ok = (
        pure_wildcard("B300????.BIN", "B3000111.BIN") is True
        and pure_wildcard("B300????.BIN", "B3001111.BIN") is True
        and pure_wildcard("A300????.BIN", "A3000111.BIN") is True
        and pure_wildcard("B300????.BIN", "B3X00111.BIN") is False
        and pure_wildcard("B300????.BIN", "B300011.BIN") is False
        and pure_wildcard("_WT4????.BIN", "B3000111.BIN") is False
        and pure_wildcard("A300????.BIN", "B3000111.BIN") is False
    )
    check("P3 通配符 0x17BA58 语义（'?' 仅匹配单字符，长度须相等；B300/A300 前缀互不混淆）", p3_ok, "6 个通配符正反例")

    # 模拟 0x17AE82 有界循环纯模型：每次循环在 0x17AEEA 读一次时钟（步进 step），起始 t0 读一次；
    # elapsed = clock_after_iter - t0，继续条件 elapsed < 500（0x17AF04? 用 bc 判定，O4 实跑核对）
    def sim_loop_ret(step):
        t0 = 0
        clock = 0
        loops = 0
        while (clock - t0) < 500:
            loops += 1
            clock += step
        return loops

    p4_ok = sim_loop_ret(100) == 5 and sim_loop_ret(250) == 2 and sim_loop_ret(600) == 1
    check("P4 0x17AE82 500ms 循环纯模型（while (now-t0) < 500）：步进 100/250/600 对应循环 5/2/1 次", p4_ok,
          {s: sim_loop_ret(s) for s in (50, 100, 250, 600)})

    # ==================== O. 真实 B ROM 指令级 Oracle =================
    # O1: 0x1A1DD4 在真实 ROM 上的真值表 + data0!=2 返回调用者 r5 的怪癖验证
    o1_mism = []
    r5_sentinel = 0x5A5A1234
    for b2 in (1, 2, 3):
        for b3 in (0, 1, 2, 4, 5, 8, 0x0C, 0x0F):
            o = RomOracle(rom)
            o.m.wr(0x9F100000 + 2, 1, b2)
            o.m.wr(0x9F100000 + 3, 1, b3)
            r = o.run(0x1A1DD4, r4=0x9F100000, r5=r5_sentinel)
            exp = (1 if (b3 & 4) else 0) if b2 == 2 else r5_sentinel
            if not r["ok"] or r["r4"] != exp:
                o1_mism.append((b2, b3, r["r4"], exp))
    check("O1 0x1A1DD4 真实 ROM 真值表（24 组）：data0==2 时按 (data1&4)!=0 返回 1/0；data0!=2 时原样返回调用者 r5（寄存器怪癖实证）",
          o1_mism == [], "mismatches=%s" % o1_mism)

    # O2: 完整 CIS 遍历 0x1A1C16 在真实 ROM 上的正负对照（通过 CIS 字节写入 desc+0x3E）
    # 从 d300_cf_ata.c 静态解析默认 CIS 字节（纯 Python 正则，不经 C 编译）
    cf_ata_txt = (REPO / "qemu-fr" / "hw" / "fr" / "d300_cf_ata.c").read_text(encoding="utf-8")
    m_cis = re.search(r"static const uint8_t cis\[\] = \{(.*?)\};", cf_ata_txt, re.S)
    body_txt = re.sub(r"/\*.*?\*/", "", m_cis.group(1), flags=re.S)
    cis_default = []
    for tok in body_txt.split(","):
        t = tok.strip()
        if not t:
            continue
        cis_default.append(ord(t[1]) if t.startswith("'") else int(t, 0))

    def cis_run(cis_bytes):
        o = RomOracle(rom)
        for i, b in enumerate(cis_bytes):
            o.m.wr(0x60001000 + i * 2, 1, b)
        o.m.wr(0x8400, 4, 0x60000000)
        o.m.wr(0x8404, 4, 0x60001000)
        o.m.wr(G843E_ADDR, 1, 0)
        r = o.run(0x1A1C16, r4=0, wr_watch=(G843E_ADDR, G843E_ADDR + 1))
        w_writes = [v for a, n, v, pc in r["writes"] if a == G843E_ADDR and n == 1]
        w_pcs = sorted(set(pc for a, n, v, pc in r["writes"] if a == G843E_ADDR and n == 1))
        return {"final_843e": o.m.rd(G843E_ADDR, 1), "w_vals": w_writes, "w_pcs": w_pcs, "ok": r["ok"], "steps": r["steps"]}

    r_cis_def = cis_run(cis_default)
    r_cis_pos = cis_run(cis_default[:-1] + [0x22, 0x02, 0x02, 0x04, 0xFF, 0x00])
    r_cis_san = cis_run(cis_default[:-1] + [0x22, 0x03, 0x02, 0x0C, 0x0F, 0xFF, 0x00])
    r_cis_neg = cis_run(cis_default[:-1] + [0x22, 0x02, 0x02, 0x00, 0xFF, 0x00])
    o2_ok = (
        r_cis_def["ok"] and r_cis_def["w_vals"] == [] and r_cis_def["final_843e"] == 0
        and r_cis_pos["ok"] and r_cis_pos["w_vals"] == [1] and r_cis_pos["w_pcs"] == [0x1A1CD8] and r_cis_pos["final_843e"] == 1
        and r_cis_san["final_843e"] == 1 and r_cis_san["w_pcs"] == [0x1A1CD8]
        and r_cis_neg["w_vals"] == [0] and r_cis_neg["final_843e"] == 0
    )
    check("O2 完整 CIS 遍历 0x1A1C16 真实 ROM：默认 CIS 不写 0x843E；模型 CIS22 与 SanDisk 02 0C 0F 经 0x1A1CD8 写 1；坏 02 00 写 0", o2_ok,
          {"def": r_cis_def, "pos": r_cis_pos, "san": r_cis_san, "neg": r_cis_neg})

    # O3: 0x125A42 CRC 真实 ROM 与纯函数在随机缓冲上差分
    rng = random.Random(268)
    o3_mism = 0
    for _ in range(6):
        buf = bytes(rng.randrange(256) for _ in range(1024))
        o = RomOracle(rom)
        for i, b in enumerate(buf):
            o.m.ram[0x80000000 + i] = b
        r = o.run(0x125A42, r4=len(buf), r5=0x80000000)
        if not r["ok"] or r["r4"] != pure_crc16(buf, tab_crc):
            o3_mism += 1
    check("O3 0x125A42 真实 ROM 循环在 6 组随机 1KB 缓冲上与纯 CRC16/XMODEM 逐位一致（返回余数在 r4）", o3_mism == 0,
          "mismatches=%d" % o3_mism)

    # O4: 0x17AE82 生产者 Oracle：时钟桩步进 100ms，twai_flg 返回非 0 超时码，poster 记录实参
    o = RomOracle(rom)
    o.m.wr(D44B_ADDR, 1, 0)
    o.m.wr(CMD0D_ADDR, 1, 0)
    r_prod = o.run(0x17AE82, stubs={0x40492: "clock", 0x12E6F8: "poster", "_clock_step": 100},
                   svc_ret={0x56: 0xFFFFFFAB}, max_steps=20000)
    o4_ok = (
        r_prod["ok"] and r_prod["r4"] == 0 and r_prod["posters"] == [(0x17AEB2, 0x0D)]
        and o.m.rd(CMD0D_ADDR, 1) == 0x80
        and sum(1 for _, sno, _, _ in r_prod["svcs"] if sno == 0x56) == sim_loop_ret(100)
    )
    check("O4 0x17AE82 生产者 Oracle：先发 poster(r4=0x0D) 并把 D44E 置 0x80；无对端时循环 twai_flg 5 次（500ms）后干净返回 r4=0",
          o4_ok, {"r4": r_prod["r4"], "posters": r_prod["posters"], "twai_cnt": sum(1 for _, s, _, _ in r_prod["svcs"] if s == 0x56), "steps": r_prod["steps"]})

    # O5: 0x15D21E 中 u8[0x9F5AFB31] 对 set_flg(7, 0x2) 的门控（SVC 记录桩）
    def run_15d21e(fb31):
        o = RomOracle(rom)
        o.m.wr(0x9F5AFB31, 1, fb31)
        o.m.wr(0x9F590603, 1, 0)
        o.m.wr(G843E_ADDR, 1, 0)
        helper_stubs = {t: "zero" for t in (0x15D840, 0x15D9D8, 0x15DA48, 0x15DDCC, 0x12181C, 0x153C72, 0x12636A, 0x1990A6, 0x14EEA6, 0x1A4516)}
        r = o.run(0x15D21E, stubs=helper_stubs, svc_ret={0xD0: 0, 0xCB: 0, 0xC9: 0}, max_steps=20000)
        set_flg7 = [(r4, r5) for _, sno, r4, r5 in r["svcs"] if sno == 0xD0 and r4 == 7]
        return r["ok"], set_flg7

    ok_z, sfl_z = run_15d21e(0)
    ok_n, sfl_n = run_15d21e(1)
    o5_ok = ok_z and ok_n and (7, 0x2) in sfl_z and (7, 0x2) not in sfl_n and all(b != 2 for _, b in sfl_n)
    check("O5 0x15D21E 门控 Oracle：u8[0x9F5AFB31]==0 才产生 set_flg(7,0x2)；!=0 时只发 set_flg(7,0x4)（解释 R266 pol_flg 门上游）",
          o5_ok, {"fb31_0": sfl_z, "fb31_1": sfl_n})

    # ==================== D. 真实 QEMU 串行动态 =================
    # 确认 tid7 TCB/prio 与任务表一致，使用实测表值
    tid7_tcb, tid7_prio = tab[7]["tcb"], tab[7]["prio"]
    fw_b = FWB.read_bytes()

    # D1: 自然基线（CIS22 开但无任何触发，10s 被动观察）
    d1 = run_qemu_case("d1_natural_baseline", [("B3000111", "BIN", fw_b)], cis22=True, inject=False,
                       regpcs=[0x17A60E, 0x17AC50, 0x40384], tcb=tid7_tcb, prio=tid7_prio, natural_seconds=10.0)
    d1_ok = (
        d1["settle"].get("fs") == 3 and (d1["settle"].get("d442", 0) & 0x20) != 0
        and d1["snap"].get("mode") == 0 and d1["snap"].get("cmd_d44e") == 0
        and d1["reg_hits"].get("0x17a60e", 0) == 0 and d1["reg_hits"].get("0x17ac50", 0) == 0
        and d1["reg_hits"].get("0x40384", 0) == 1
    )
    check("D1 自然基线（CIS22 模型开但零入口触发，10s）：mode=0、D44E=0、0x17A60E/0x17AC50 全 0 命中（0x40384 正对照命中）",
          d1_ok, {"settle": d1["settle"], "reg_hits": d1["reg_hits"], "mode": d1["snap"].get("mode")})

    # D2: 纯函数跳板正例 A（观测 FS 门入口实参 + CRC 返回点余数）
    d2 = run_qemu_case("d2_pos_fs_crc", [("B3000111", "BIN", fw_b)], cis22=True, inject=True,
                       regpcs=[0x17AE04, 0x17ACE0], tcb=tid7_tcb, prio=tid7_prio)
    d2_ok = (
        d2["passive"].get("done_seen") and d2["snap"].get("done") == 0xDEADBEEF
        and d2["snap"].get("mode") == 1 and d2["snap"].get("path_hex") == fat_path_hex("B3000111.BIN").hex()
        and d2["snap"]["ret_slots"][0] == 1
        and d2["reg_hits"].get("0x17ae04") == 1 and d2["reg_r4_steps"].get("0x17ae04", [(0,)])[0][0] == 0x700000
        and d2["reg_hits"].get("0x17ace0") == 1 and d2["reg_r4_steps"].get("0x17ace0", [(1,)])[0][0] == 0
        and d2["snap"].get("stage_head_ok") and d2["snap"].get("stage_tail_ok")
        and d2["snap"].get("cmd_d44e") == 0x80 and d2["snap"].get("slot_flag") == 0x80
        and (d2["snap"].get("f7_word", 0) & 2) != 0
    )
    check("D2 纯跳板（零 SVC/零 RAM 门注入）mode 1 正例：扫描写 mode=1 与路径→0x17AE04(0x700000)→CRC 余数 0→D44E=0x80、槽标志 0x80（flag 7 bit0x2 亦自然为 1）",
          d2_ok, {"passive": d2["passive"], "mode": d2["snap"].get("mode"), "path_hex": d2["snap"].get("path_hex"), "crc_r4": d2["reg_r4_steps"].get("0x17ace0"), "cmd": d2["snap"].get("cmd_d44e"), "f7": hex(d2["snap"].get("f7_word", 0))})

    # D3: 纯函数跳板正例 B（生产者入口 + poster r4=0xD 与 stw PC=0x17AEAA 的因果顺序）
    d3 = run_qemu_case("d3_pos_prod_poster", [("B3000111", "BIN", fw_b)], cis22=True, inject=True,
                       regpcs=[0x17AE82, 0x12E6F8], tcb=tid7_tcb, prio=tid7_prio)
    stw80 = [r for r in d3["stw_d44e"] if r[0] == 0x17AEAA and r[3] == 0 and r[4] == 0x80]
    prod_steps = [x[1] for x in d3["reg_r4_steps"].get("0x17ae82", [])]
    poster_d_after = []
    if prod_steps:
        p_min = min(prod_steps)
        poster_d_after = [r for r in d3["reg_r4_steps"].get("0x12e6f8", []) if r[0] == 0x0D and r[1] >= p_min]
    d3_ok = (
        d3["passive"].get("done_seen") and d3["reg_hits"].get("0x17ae82") == 1
        and len(stw80) >= 1 and len(poster_d_after) >= 1
        and d3["snap"].get("cmd_d44e") == 0x80 and d3["snap"].get("slot_flag") == 0x80
    )
    check("D3 mode 1 生产者与 poster 因果链：0x17AE82 命中 1 次，真实指令 0x17AEAA 把 D44E 从 0 写为 0x80（stw 实证），随后 poster 0x12E6F8 以 r4=0x0D 调用",
          d3_ok, {"stw_17aeaa": stw80[:3], "poster_cmd0d_hits": poster_d_after[:3], "poster_all_r4": [hex(x[0]) for x in d3["reg_r4_steps"].get("0x12e6f8", [])]})

    # D4: 纯函数跳板 mode 2 正例（A3000111.BIN，mode=2，0x17AF0A 发 0x40，poster 槽标志置位）
    d4 = run_qemu_case("d4_pos_mode2", [("A3000111", "BIN", fw_a)], cis22=True, inject=True,
                       regpcs=[0x17AE04, 0x17AF0A, 0x12E6F8], tcb=tid7_tcb, prio=tid7_prio,
                       post_stw_anchor=0x17AF2E, post_stw_grace=2.5, max_wait=22.0)
    stw40 = [r for r in d4["stw_d44e"] if r[0] == 0x17AF2E and r[4] == 0x40 and r[3] == 0]
    m2_steps = [x[1] for x in d4["reg_r4_steps"].get("0x17af0a", [])]
    poster_d_m2 = []
    if m2_steps:
        p_min2 = min(m2_steps)
        poster_d_m2 = [r for r in d4["reg_r4_steps"].get("0x12e6f8", []) if r[0] == 0x0D and r[1] >= p_min2]
    d4_ok = (
        d4["passive"].get("reason") in ("post_stw_grace_done", "timeout")
        and d4["snap"].get("mode") == 2 and d4["snap"].get("path_hex") == fat_path_hex("A3000111.BIN").hex()
        and d4["reg_hits"].get("0x17ae04") == 1 and d4["reg_r4_steps"].get("0x17ae04", [(0,)])[0][0] == 0x80002
        and d4["reg_hits"].get("0x17af0a") == 1 and len(stw40) >= 1 and len(poster_d_m2) >= 1
        and (d4["snap"].get("cmd_d44e", 0) & 0x40) != 0 and d4["snap"].get("slot_flag") == 0x80
        and d4["log_mb"] < 45.0
    )
    check("D4 mode 2 正例（A3000111.BIN）：扫描写 mode=2 与路径→0x17AE04(0x80002)→生产者 0x17AF0A→真实 0x17AF2E 写 D44E=0x40、poster 调用与槽标志 0x80（随后按设计停在 flag3 握手等待）",
          d4_ok, {"mode": d4["snap"].get("mode"), "path_hex": d4["snap"].get("path_hex"), "fs_arg": d4["reg_r4_steps"].get("0x17ae04"), "stw_17af2e": stw40[:2], "poster": poster_d_m2[:2]})

    # D5: 负例 — 默认 CIS 无 0x22 FUNCE tuple（D442 bit5 门）其余全同
    d5 = run_qemu_case("d5_neg_nocis22", [("B3000111", "BIN", fw_b)], cis22=False, inject=True,
                       regpcs=[0x17A61E, 0x17AE04], tcb=tid7_tcb, prio=tid7_prio)
    d5_ok = (
        d5["passive"].get("done_seen") and d5["snap"].get("b843e") == 0 and (d5["snap"].get("d442", 0) & 0x20) == 0
        and d5["reg_hits"].get("0x17a61e") == 1 and d5["reg_r4_steps"].get("0x17a61e", [(1,)])[0][0] == 0
        and d5["snap"].get("mode") == 0 and d5["snap"].get("cmd_d44e") == 0
        and d5["reg_hits"].get("0x17ae04", 0) == 0 and d5["snap"].get("slot_flag") == 0
    )
    check("D5 单变量负例（不设 D300_CF_CIS22，文件仍在卡上）：D442 bit5=0 导致 0x17A71A 预检失败 → mode=0、FS 门与生产者全 0",
          d5_ok, {"d442": d5["snap"].get("d442"), "843e": d5["snap"].get("b843e"), "precheck_r4": d5["reg_r4_steps"].get("0x17a61e")})

    # D6: 负例 — CIS22 开但空 FAT32 卡（无固件文件）
    d6 = run_qemu_case("d6_neg_emptycard", [], cis22=True, inject=True,
                       regpcs=[0x17B52E, 0x17AE04], tcb=tid7_tcb, prio=tid7_prio)
    d6_ok = (
        d6["passive"].get("done_seen") and (d6["snap"].get("d442", 0) & 0x20) != 0
        and d6["reg_hits"].get("0x17b52e", 0) == 0 and d6["reg_hits"].get("0x17ae04", 0) == 0
        and d6["snap"].get("mode") == 0 and d6["snap"].get("cmd_d44e") == 0
    )
    check("D6 单变量负例（CIS22 开、预检过，但 FAT32 卡上无 B300????.BIN）：通配符扫描不命中 setter → mode=0、无 cmd 0x0D",
          d6_ok, {"d442": d6["snap"].get("d442"), "setter_hits": d6["reg_hits"].get("0x17b52e", 0), "mode": d6["snap"].get("mode")})

    # D7: 负例 — 文件大小差 1 字节（0x6FFFFF），名字匹配但 size 门拒在 fs_open 前
    d7 = run_qemu_case("d7_neg_badsize", [("B3000111", "BIN", fw_b[:-1])], cis22=True, inject=True,
                       regpcs=[0x17B52E, 0x17B71A], tcb=tid7_tcb, prio=tid7_prio)
    d7_ok = (
        d7["passive"].get("done_seen") and d7["reg_hits"].get("0x17b52e") == 1
        and d7["reg_hits"].get("0x17b71a", 0) == 0
        and d7["snap"].get("mode") == 0 and d7["snap"].get("cmd_d44e") == 0
    )
    check("D7 单变量负例（文件名匹配但大小为 0x6FFFFF）：进 0x17B52E 但在 size 门被拒，0x17B71A(fs_open/签名) 0 命中，mode=0",
          d7_ok, {"setter_hits": d7["reg_hits"].get("0x17b52e"), "sig_inner_hits": d7["reg_hits"].get("0x17b71a", 0), "mode": d7["snap"].get("mode")})

    # D8: 负例 — 正文改 1 字节（CRC 门）：mode=1 照写、7MB FS 读取照跑并写入改动字节，但 CRC 非 0 不进生产者
    corrupt_b = bytearray(fw_b)
    corrupt_b[0x20000] ^= 0x01
    d8 = run_qemu_case("d8_neg_badcrc", [("B3000111", "BIN", bytes(corrupt_b))], cis22=True, inject=True,
                       regpcs=[0x17AE04, 0x17ACE0, 0x17AE82], tcb=tid7_tcb, prio=tid7_prio, fixed_window=6.0, max_wait=15.0)
    d8_exp_mid = corrupt_b[0x20000:0x20002].hex()
    d8_ok = (
        d8["snap"].get("done") == 0xDEADBEEF
        and d8["snap"].get("mode") == 1 and d8["snap"].get("path_hex") == fat_path_hex("B3000111.BIN").hex()
        and d8["reg_hits"].get("0x17ae04") == 1 and d8["reg_r4_steps"].get("0x17ae04", [(0,)])[0][0] == 0x700000
        and d8["snap"].get("stage_mid_actual_hex") == d8_exp_mid
        and d8["reg_hits"].get("0x17ace0") == 1 and d8["reg_r4_steps"].get("0x17ace0", [(0,)])[0][0] == 0xE9B2
        and d8["reg_hits"].get("0x17ae82", 0) == 0 and d8["snap"].get("cmd_d44e") == 0
        and d8["snap"].get("slot_flag") == 0
    )
    check("D8 单变量负例（正文偏移 0x20000 翻转 1 bit）：mode=1 照写、0x17AE04 真读 7MB 到 staging（改动字节已落盘），但 CRC 余数=0xE9B2≠0 使生产者 0x17AE82 0 命中、D44E 保持 0",
          d8_ok, {"crc_r4": d8["reg_r4_steps"].get("0x17ace0"), "mid_staged": d8["snap"].get("stage_mid_actual_hex"), "mid_expect": d8_exp_mid, "prod_hits": d8["reg_hits"].get("0x17ae82", 0)})

    # D9: mode 1 无对端下不进 Flash 例程的直接证明（reglog 盯 0x14E614 + 0x17AE82，跳板 DONE 在第 3 槽）
    d9 = run_qemu_case("d9_peerless_no_flash", [("B3000111", "BIN", fw_b)], cis22=True, inject=True,
                       regpcs=[0x14E614, 0x17AE82], tcb=tid7_tcb, prio=tid7_prio)
    d9_ok = (
        d9["passive"].get("done_seen") and d9["reg_hits"].get("0x17ae82") == 1
        and d9["reg_hits"].get("0x14e614", 0) == 0 and d9["snap"].get("cmd_d44e") == 0x80
    )
    check("D9 mode 1 无对端边界：生产者 0x17AE82 执行后超时返回，0x14E614(SDRAM Flash 擦写例程跳转) 0 命中，0x17AC50 干净返回（P1 握手仍 OPEN）",
          d9_ok, {"prod_hits": d9["reg_hits"].get("0x17ae82"), "flash_jump_hits": d9["reg_hits"].get("0x14e614", 0), "done_seen": d9["passive"].get("done_seen")})

    out_doc = {
        "round": 268,
        "title": "cmd 0x0D FS/CRC/producer end-to-end on real QEMU + FUNCE/pol_flg/FUNCE-oracle closures",
        "pass": sum(1 for c in CHECKS if c["ok"]),
        "fail": sum(1 for c in CHECKS if not c["ok"]),
        "total": len(CHECKS),
        "checks": CHECKS,
        "cleanup_notes": CLEANUP_NOTES,
        "dynamic": {
            "D1_natural_baseline": d1, "D2_pos_fs_crc": d2, "D3_pos_prod_poster": d3,
            "D4_pos_mode2": d4, "D5_neg_nocis22": d5, "D6_neg_emptycard": d6,
            "D7_neg_badsize": d7, "D8_neg_badcrc": d8, "D9_peerless_no_flash": d9,
        },
        "crc_full_values": crc_pos_vals,
        "crc_flipped_values": {k: hex(v) for k, v in crc_flip_vals.items()},
        "elapsed_s": round(time.time() - t_start, 2),
    }
    ART_DIR.mkdir(parents=True, exist_ok=True)
    ART_JSON.write_text(json.dumps(out_doc, ensure_ascii=False, indent=2), encoding="utf-8")
    print("SUMMARY: %d PASS / %d FAIL (total %d, %.1fs), artifact=%s" % (
        out_doc["pass"], out_doc["fail"], out_doc["total"], out_doc["elapsed_s"], ART_JSON), flush=True)
    return 0 if out_doc["fail"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
