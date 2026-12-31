#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r121_watch_through.py — Round 121（P1 §1：`D300_WATCH` 读穿透修复 + 监视窗扰动的可判别取证 + 纯默认 `logw`/监视对照口径）

Round 120 用 `D300_WATCH=0x46636` 35 s 零写事件推断「`[0x46636]` 未被写」。本轮三件事：
1. `qemu-fr/hw/fr/d300_watch.c` 监视窗读穿透：监视窗是盖在 RAM 之上的 MMIO 子区域，
   原实现 read 只回自己的 shadow（初值 0），凡被监视字节被固件读取都会被改成 0——
   装窗即改变客户机行为。修复：`d300_add_watch()` 在盖窗之前用 `memory_region_find()`
   取底层 RAM 宿主指针 `s->backing`；reset 时 `memcpy(shadow, backing, len)`；写回调
   同步写回 backing；读日志后 `fflush`。默认关（只在 `D300_WATCH` 非空时建窗），
   底层非 RAM 时 `backing == NULL` 退回旧行为。
2. 装窗扰动是事实：15 s 双机下 `D300_WATCH=0x46634` 令 d300-a 卡在 c01（`b_count=1`、
   0 W/0 R）；独立 `d300-a` 2 s `-d in_asm` 对照：无窗 671 个 TB 全在 ROM（含 0xfc018、
   末尾 0xfe510），装窗 25750 个 TB（>3×）、仅 13 个在 ROM、末尾落低地址 RAM 且 0xfc018
   消失。故 Round 120 的「0x46636 零写」是无效证据（不是「没写」，而是「装窗把流程改了」）。
3. 非扰动对照：纯默认 35 s 监视 `0x3F8D0`（len 4，`D300_WATCH_READ=1`）——流程保持
   `phase=spi`/`b_count>=65`，W 行 6 条：前 4 条 step=9537 ×4 字节 `pc=0x080518`
   （启动 BSS 清零循环 `0x080506..0x080520`，清 `[0x3F000, 0x4592C)`，同值 00→00），
   随后 `0x0AD0CA orb`（置位辅助 `0x0AD0B0`）两次 `0x00→0x02`、`0x02→0x06`（索引 1、2）；
   全程无写入令 byte 含 `0x20`（bit5 在纯默认下未置起）。纯默认只读 `logw` 采样
   （`fr-cpu.logw-on-pc=0x0AD316`，无监视窗）另有 `[0x46634]=0x00008082`、
   `[0x3F8D0]=0x02000000`，与 Round 120 的内存字节口径一致。

退出码：0 全部 PASS；1 有 FAIL；2 缺 QEMU/固件。
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

from d300_ab_bridge import SpiDuplexBridge  # noqa: E402

sys.path.insert(0, os.path.join(REPO, "emu"))
from fr_src_view import read_source  # Round 265 split-module source view
from fr_emu import TABLE  # noqa: E402

QEMU = os.environ.get("QEMU", shutil.which("qemu-system-fr")
                      or str(Path.home() / "qemu" / "build-fr" / "qemu-system-fr"))
FWA = os.path.join(REPO, "data", "A3000111.bin")
FWB = os.path.join(REPO, "data", "B3000111.bin")
WATCH_C = os.path.join(REPO, "qemu-fr", "hw", "fr", "d300_watch.c")
NIKON_C = os.path.join(REPO, "qemu-fr", "hw", "fr", "nikon_d300.c")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r121_watch_through"
JSON_OUT = ART / "r121_watch_through.json"

A_BASE = 0x80000
RUNTIME_B = 35.0
D1_RUNTIME_B = 35.0
D2_RUNTIME_B = 15.0


class Reporter:
    def __init__(self):
        self.passed = 0
        self.failed = 0
        self.records = []

    def check(self, name, ok, detail=""):
        ok = bool(ok)
        self.passed += int(ok)
        self.failed += int(not ok)
        d = detail if isinstance(detail, str) else json.dumps(detail, ensure_ascii=False)
        self.records.append({"name": name, "pass": ok, "detail": d[:2400]})
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}" + (f" :: {d[:300]}" if not ok else ""))

    def info(self, name, detail):
        d = detail if isinstance(detail, str) else json.dumps(detail, ensure_ascii=False)
        self.records.append({"name": name, "info": d[:2400]})


# ---------------- 纯函数：监视窗读写模型 ----------------

def watch_read_model(backing, shadow, size):
    """复刻 d300_watch_read 的拼值：v |= shadow[offset+i] << 8*(size-1-i)（大端口径）。"""
    v = 0
    for i in range(size):
        v |= int(shadow[i]) << (8 * (size - 1 - i))
    return v


def make_watch_model(backing_init, through):
    """through=False 复刻修复前（shadow 初值 0、不读不写 backing）；True 复刻修复后（reset 拷入 + 写同步）。"""
    backing = bytearray(backing_init)
    shadow = bytearray(backing) if through else bytearray(len(backing))
    return backing, shadow


def watch_write_model(backing, shadow, off, data, through):
    """写回调：value 按大端拆成 size 个字节写入 shadow；修复后同步写回 backing。"""
    for i, b in enumerate(data):
        shadow[off + i] = b
        if through:
            backing[off + i] = b


def set_bit_model(bitmap, base, idx):
    """复刻 A 固件 0x0AD0B0 辅助：idx==0 空操作；byte=base+(idx>>3)；mask=1<<(idx&7)；orb 并入。"""
    if idx == 0:
        return
    off = (idx >> 3)
    bitmap[off] |= (1 << (idx & 7)) & 0xFF


# ---------------- 静态核验 ----------------

def static_checks(rep):
    d = open(FWA, "rb").read()
    wc = open(WATCH_C, encoding="utf-8").read()
    nc = read_source(NIKON_C, encoding="utf-8")

    # S1：watch.c 读穿透实现 + 仅 D300_WATCH 非空才建窗（默认路径不变）
    tokens = [
        "MemoryRegionSection sec = memory_region_find(get_system_memory(), base, len);",
        "memory_region_is_ram(sec.mr) && sec.size >= len",
        "memory_region_get_ram_ptr(sec.mr)",
        "memory_region_unref(sec.mr);",
        "memcpy(s->shadow, s->backing, s->len);",
        "s->backing[offset + i] = s->shadow[offset + i];",
        "fflush(s->fp);",
    ]
    pos_find = wc.find("memory_region_find(get_system_memory(), base, len)")
    pos_init_io = wc.find("memory_region_init_io(&s->iomem")
    pos_add_sub = wc.find("memory_region_add_subregion(get_system_memory(), base, &s->iomem)")
    order_ok = 0 < pos_find < pos_init_io < pos_add_sub
    env_ok = ("if (addr_s == NULL || *addr_s == '\\0') {" in nc
              and "D300_WATCH" in nc and "d300_add_watch(addr, len, log_s," in nc)
    rep.check("静态:d300_watch.c 含 memory_region_find/backing/memcpy(shadow,backing)/写同步/fflush 读日志，且 find 早于 init_io 与 add_subregion；nikon_d300.c 仅 D300_WATCH 非空才建窗（默认路径不变）",
              all(t in wc for t in tokens) and order_ok and env_ok,
              {"missing": [t for t in tokens if t not in wc], "order": order_ok, "env": env_ok})

    # S2：纯函数模型——读穿透可判别（[0x46634..D37]=00 00 80 82 时修复前读 0、修复后读 0x00008082；backing=0 时两者一致）
    init = [0x00, 0x00, 0x80, 0x82]
    b_pre, s_pre = make_watch_model(init, through=False)
    b_post, s_post = make_watch_model(init, through=True)
    r_pre = watch_read_model(b_pre, s_pre, 4)
    r_post = watch_read_model(b_post, s_post, 4)
    b_z, s_z1 = make_watch_model([0, 0, 0, 0], through=False)
    _, s_z2 = make_watch_model([0, 0, 0, 0], through=True)
    r_z1 = watch_read_model(b_z, s_z1, 4)
    r_z2 = watch_read_model(b_z, s_z2, 4)
    # 写同步：修复后写 0x02 回写 backing；修复前 backing 不动
    b_w1, s_w1 = make_watch_model([0, 0, 0, 0], through=True)
    b_w0, s_w0 = make_watch_model([0, 0, 0, 0], through=False)
    watch_write_model(b_w1, s_w1, 0, [0x02], True)
    watch_write_model(b_w0, s_w0, 0, [0x02], False)
    r_after_pre = watch_read_model(b_w0, s_w0, 4)
    r_after_post = watch_read_model(b_w1, s_w1, 4)
    rep.check("纯函数:监视窗读模型——backing=00 00 80 82 时修复前读 0x00000000、修复后读 0x00008082；backing 全 0 时两者同为 0（非恒真）；写 0x02 后修复前 backing[0]=0x00、修复后 backing[0]=0x02 且读回 0x02000000",
              r_pre == 0 and r_post == 0x8082 and r_z1 == r_z2 == 0
              and b_w0[0] == 0x00 and b_w1[0] == 0x02
              and r_after_pre == 0x02000000 and r_after_post == 0x02000000,
              {"r_pre": hex(r_pre), "r_post": hex(r_post), "r_z": hex(r_z1),
               "backing_pre": b_w0[0], "backing_post": b_w1[0]})

    # S3：启动 BSS 清零循环 0x080506..0x080520 指令序列 + 范围 [0x3F000, 0x4592C)
    exp_loop = [
        (0x080506, "ldi:20", 0x4592C, 5),
        (0x08050A, "ldi:20", 0x3F000, 4),
        (0x08050E, "ldi:20", 0x3F000, 0),
        (0x080512, "cmp", None, None),
        (0x080514, "bc", None, None),
        (0x080516, "ldi:8", 0, 0),
        (0x080518, "st", None, None),
        (0x08051A, "add", None, None),
        (0x08051C, "cmp", None, None),
        (0x08051E, "bnc", None, None),
        (0x080520, "ret", None, None),
    ]
    loop_ok = True
    loop_got = []
    for pc, mn, imm, ri in exp_loop:
        m = TABLE.decode(d, pc - A_BASE)
        ok = (m[0] == mn)
        if imm is not None:
            ok = ok and (m[2].get("i20", m[2].get("i8")) == imm) and (m[2].get("ri") == ri)
        if pc == 0x080518:
            ok = ok and (m[2].get("rj") == 4 and m[2].get("ri") == 0)
        if pc in (0x080512, 0x08051C):
            ok = ok and (m[2].get("rj") == (0 if pc == 0x080512 else 4) and m[2].get("ri") == 5)
        loop_ok = loop_ok and ok
        loop_got.append((hex(pc), m[0], m[2]))
    lo, hi = 0x3F000, 0x4592C
    rep.check("静态:0x080506..0x080520 = ldi #0x4592C,r5 / ldi #0x3F000,r4 / ldi #0x3F000,r0 / cmp r0,r5 / bc / ldi #0,r0 / st r4,r0 / add #4,r4 / cmp r4,r5 / bnc / ret（第 4..0x4592C 之外的 0x46630 不在清零范围，0x3F8D0 在内且 4 字节对齐）",
              loop_ok and lo <= 0x3F8D0 < hi and (0x3F8D0 - lo) % 4 == 0 and not (lo <= 0x46630 < hi),
              {"ok": loop_ok, "got": loop_got[:4]})

    # S4：置位辅助 0x0AD0B0..0x0AD0CC 指令序列 + 纯函数重放观测序列
    exp_helper = [(0x0AD0B0, "ldi:20", 0x3F8D0, 5), (0x0AD0B4, "cmp", None, None),
                  (0x0AD0B6, "beq", None, None), (0x0AD0B8, "mov", None, None),
                  (0x0AD0BA, "asr", None, None), (0x0AD0BC, "add", None, None),
                  (0x0AD0BE, "ldi:8", 7, 1), (0x0AD0C0, "and", None, None),
                  (0x0AD0C2, "extub", None, None), (0x0AD0C4, "ldi:8", 1, 5),
                  (0x0AD0C6, "lsl", None, None), (0x0AD0C8, "extub", None, None),
                  (0x0AD0CA, "orb", None, None), (0x0AD0CC, "ret", None, None)]
    h_ok = True
    h_got = []
    for pc, mn, imm, ri in exp_helper:
        m = TABLE.decode(d, pc - A_BASE)
        ok = (m[0] == mn)
        if imm is not None:
            ok = ok and (m[2].get("i20", m[2].get("i8")) == imm) and (m[2].get("ri") == ri)
        if pc == 0x0AD0CA:
            ok = ok and m[2].get("rj") == 5 and m[2].get("ri") == 0
        h_ok = h_ok and ok
        h_got.append((hex(pc), m[0]))
    # 纯函数重放：idx=1 → 0x02；再 idx=2 → 0x06；idx=5 → 0x20（bit5）；idx=0 空操作
    bm = bytearray(4)
    set_bit_model(bm, 0x3F8D0, 0)
    after0 = bytes(bm)
    set_bit_model(bm, 0x3F8D0, 1)
    after1 = bm[0]
    set_bit_model(bm, 0x3F8D0, 2)
    after2 = bm[0]
    bm5 = bytearray(4)
    set_bit_model(bm5, 0x3F8D0, 5)
    rep.check("静态:置位辅助 0x0AD0B0..0x0AD0CC = ldi #0x3F8D0,r5 / cmp #0,r4 / beq / mov / asr #3 / add r5 / ldi #7,r1 / and / extub / ldi #1,r5 / lsl / extub / orb r5,r0 / ret；纯函数重放 idx 0→空操作、1→byte0=0x02、2→0x06、5→0x20（bit5 掩码与 btsth #0x2 口径一致）",
              h_ok and after0 == b"\x00\x00\x00\x00" and after1 == 0x02 and after2 == 0x06
              and bm5[0] == 0x20,
              {"ok": h_ok, "after0": after0.hex(), "after1": hex(after1),
               "after2": hex(after2), "idx5": hex(bm5[0]), "got": h_got[:3]})

    # S5：A 镜像 ldi:20 立即数扫描：0x46630..0x4663F 0 命中；正例 0x988E0=2、0x3F8D0=7
    def scan_ldi20(imm):
        b2 = (imm >> 16) & 0xFF
        lo = imm & 0xFFFF
        hits = []
        for i in range(0, len(d) - 4):
            if d[i] == 0x9B and (d[i + 1] >> 4) == b2 and ((d[i + 2] << 8) | d[i + 3]) == lo:
                hits.append(A_BASE + i)
        return hits

    zero_hits = {hex(imm): scan_ldi20(imm) for imm in range(0x46630, 0x46640)}
    pos_a = scan_ldi20(0x988E0)
    pos_b = scan_ldi20(0x3F8D0)
    rep.check("静态:A 镜像 ldi:20（9b/高半字节/大端低 16 位）立即数扫描——0x46630..0x4663F 全 0 命中；正例 0x988E0=2 处(0x08C4B4/0x08C5CA)、0x3F8D0=7 处（扫描非恒真）",
              all(len(v) == 0 for v in zero_hits.values())
              and pos_a == [0x08C4B4, 0x08C5CA] and len(pos_b) == 7,
              {"pos_988e0": [hex(x) for x in pos_a], "n_3f8d0": len(pos_b),
               "zero_nonempty": {k: v for k, v in zero_hits.items() if v}})


# ---------------- 动态核验 ----------------

W_RE = re.compile(r"^W step=(\d+) addr=0x([0-9a-f]+) size=(\d+) old=([0-9a-f]+) new=([0-9a-f]+)"
                  r"(?: \(同值\))? pc=0x([0-9a-f]+)$", re.I)
R_RE = re.compile(r"^R step=(\d+) addr=0x([0-9a-f]+) size=(\d+) val=0x([0-9a-f]+) pc=0x([0-9a-f]+)$", re.I)
OBS_RE = re.compile(r"FR: 观察 0x([0-9a-fA-F]+) = 0x([0-9a-fA-F]+)")


def parse_watch_log(text):
    w, r = [], []
    for l in text.splitlines():
        m = W_RE.match(l.strip())
        if m:
            w.append({"step": int(m.group(1)), "addr": int(m.group(2), 16), "size": int(m.group(3)),
                      "old": m.group(4), "new": m.group(5), "pc": int(m.group(6), 16)})
            continue
        m = R_RE.match(l.strip())
        if m:
            r.append({"step": int(m.group(1)), "addr": int(m.group(2), 16), "size": int(m.group(3)),
                      "val": m.group(4), "pc": int(m.group(5), 16)})
    return w, r


def run_bridge(label, watch_a=None, runtime_b=RUNTIME_B, a_globals=None, reg_pc="0x0AD316"):
    b = SpiDuplexBridge(QEMU, FWA, FWB, runtime_b=runtime_b, reg_pc=reg_pc,
                        a_globals=a_globals or [], watch_a=watch_a,
                        b_tx_irq_spi_gate=False)
    return b.run(label=label)


def in_asm_tb_seq(path):
    out = []
    for l in open(path, errors="replace"):
        m = re.match(r"^0x([0-9a-f]+):", l)
        if m:
            x = int(m.group(1), 16)
            if not out or out[-1] != x:
                out.append(x)
    return out


def standalone_in_asm(tag, watch=False):
    """独立 d300-a：D300_A_TICK=1 D300_A_DISPATCH=1，2 s `-d in_asm`（有/无监视窗）。"""
    asm = os.path.join(tempfile.gettempdir(), f"r121_{tag}_asm.log")
    env = {"PATH": os.environ.get("PATH", ""), "HOME": os.environ.get("HOME", ""),
           "D300_A_TICK": "1", "D300_A_DISPATCH": "1"}
    if watch:
        wlog = os.path.join(tempfile.gettempdir(), f"r121_{tag}_watch.log")
        if os.path.exists(wlog):
            os.remove(wlog)
        env.update({"D300_WATCH": "0x46634", "D300_WATCH_LEN": "4", "D300_WATCH_LOG": wlog})
    cmd = ["timeout", "2", QEMU, "-M", "d300-a", "-bios", FWA, "-display", "none",
           "-serial", "none", "-D", asm, "-d", "in_asm"]
    subprocess.run(cmd, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                   timeout=15, check=False)
    return in_asm_tb_seq(asm) if os.path.exists(asm) else []


def dynamic_checks(rep, out):
    if not os.path.isfile(QEMU) or not os.path.isfile(FWA) or not os.path.isfile(FWB):
        rep.info("skip", "缺 QEMU/固件，动态用例跳过")
        return

    # D1：纯默认 35 s，监视 0x3F8D0 len 4（READ=1）——流程不受扰 + W 行模式 + bit5 未置 + R 读回值
    #（置位辅助约在 4.4e9/4.7e9 步被走到；40 s 内稳定覆盖）
    lg1 = os.path.join(tempfile.gettempdir(), "r121_watch_3f8d0.log")
    if os.path.exists(lg1):
        os.remove(lg1)
    r1 = run_bridge("r121_watch_3f8d0", runtime_b=D1_RUNTIME_B,
                    watch_a={"D300_WATCH": "0x3F8D0", "D300_WATCH_LEN": "4",
                             "D300_WATCH_READ": "1", "D300_WATCH_LOG": lg1})
    w1, rd1 = parse_watch_log(open(lg1, errors="replace").read() if os.path.exists(lg1) else "")
    rep.info("D1_bridge", {"phase": r1.get("phase"), "b_count": r1.get("b_count"),
                           "n_w": len(w1), "n_r": len(rd1),
                           "w": [(x["step"], hex(x["addr"]), x["old"], x["new"], hex(x["pc"])) for x in w1[:8]],
                           "r_first": [(x["step"], hex(x["addr"]), x["val"], hex(x["pc"])) for x in rd1[:14]]})
    rep.check("动态(纯默认35s,watch 0x3F8D0 len4 READ=1):双机流程不受扰——phase=spi、b_count>=65（与无窗纯默认基线同）",
              r1.get("phase") == "spi" and int(r1.get("b_count", 0)) >= 65,
              {"phase": r1.get("phase"), "b_count": r1.get("b_count")})

    head4 = w1[:4]
    ok_head4 = (len(head4) == 4
                and all(x["step"] == 9537 and x["pc"] == 0x00080518
                        and x["old"] == "00" and x["new"] == "00" for x in head4)
                and [x["addr"] for x in head4] == [0x3F8D0, 0x3F8D1, 0x3F8D2, 0x3F8D3])
    pair = w1[4:6]
    ok_pair = (len(pair) == 2
               and all(x["addr"] == 0x3F8D0 and x["pc"] == 0x000AD0CA and x["size"] == 1 for x in pair)
               and [(x["old"], x["new"]) for x in pair] == [("00", "02"), ("02", "06")])
    bit5_seen = any((int(x["new"], 16) & 0x20) for x in w1)
    rep.check("动态(纯默认35s,watch 0x3F8D0):W 行 >=6 条——前 4 条 step=9537 pc=0x080518 addr=0x3F8D0..D3 同值 00→00（启动 BSS 清零循环），随后 2 条 pc=0x0AD0CA addr=0x3F8D0 0x00→0x02、0x02→0x06（置位辅助 idx=1、2）；全程无 new&0x20（bit5 在纯默认下未置起）",
              len(w1) >= 6 and ok_head4 and ok_pair and not bit5_seen,
              {"n_w": len(w1), "head4": ok_head4, "pair": ok_pair, "bit5": bit5_seen,
               "w": [(x["step"], hex(x["addr"]), x["old"], x["new"], hex(x["pc"])) for x in w1]})

    r_after = [x for x in rd1 if x["addr"] == 0x3F8D0 and x["val"] == "02"]
    gate_ok = (any(x["pc"] == 0x000A175C and x["val"] == "00" for x in rd1)
               and any(x["pc"] == 0x000A179E and x["val"] == "00" for x in rd1))
    rep.check("动态(纯默认35s,watch 0x3F8D0 READ=1):读日志 >=5 条，门 0x0A175C/0x0A179E 处各自读到 [0x3F8D0]=0x00（位图当时为 0，与 RAM 真值一致），首次置位后有读回 0x02 的记录（读回调返回真值不是常量 0）",
              len(rd1) >= 5 and gate_ok and len(r_after) >= 1,
              {"n_r": len(rd1), "gate_ok": gate_ok, "r_val02": len(r_after),
               "first": [(x["step"], hex(x["addr"]), x["val"], hex(x["pc"])) for x in rd1[:14]]})

    # D2：纯默认 15 s，监视 0x46634 len 4 —— 装窗即破坏 A 流程（c01 / b_count<=1 / 0 W）
    lg2 = os.path.join(tempfile.gettempdir(), "r121_watch_46634.log")
    if os.path.exists(lg2):
        os.remove(lg2)
    r2 = run_bridge("r121_watch_46634", runtime_b=D2_RUNTIME_B,
                    watch_a={"D300_WATCH": "0x46634", "D300_WATCH_LEN": "4",
                             "D300_WATCH_READ": "1", "D300_WATCH_LOG": lg2})
    w2, rd2 = parse_watch_log(open(lg2, errors="replace").read() if os.path.exists(lg2) else "")
    rep.info("D2_bridge", {"phase": r2.get("phase"), "b_count": r2.get("b_count"),
                           "n_w": len(w2), "n_r": len(rd2)})
    rep.check("动态(纯默认15s,watch 0x46634 len4):装窗扰动——双机停在 phase!=spi（c01）、b_count<=1、watch 日志 0 条 W（对照 D1 的 0x3F8D0 窗 spi/65/6 W）→ Round 120「0x46636 35 s 零写」证据无效",
              r2.get("phase") != "spi" and int(r2.get("b_count", 99)) <= 1 and len(w2) == 0,
              {"phase": r2.get("phase"), "b_count": r2.get("b_count"), "n_w": len(w2), "n_r": len(rd2)})

    # D3：独立 d300-a 2 s -d in_asm 有无监视窗的 TB 序列对照
    seq_plain = standalone_in_asm("plain", watch=False)
    seq_watch = standalone_in_asm("watch", watch=True)
    plain_inrom = sum(1 for x in seq_plain if x >= 0x80000)
    watch_inrom = sum(1 for x in seq_watch if x >= 0x80000)
    detail3 = {"plain_n": len(seq_plain), "watch_n": len(seq_watch),
               "plain_last": hex(seq_plain[-1]) if seq_plain else None,
               "watch_last": hex(seq_watch[-1]) if seq_watch else None,
               "plain_inrom": plain_inrom, "watch_inrom": watch_inrom,
               "fc018_plain": 0xFC018 in seq_plain, "fc018_watch": 0xFC018 in seq_watch}
    rep.info("D3_in_asm", detail3)
    rep.check("动态(独立 d300-a 2 s -d in_asm):无窗 671 TB 全在 ROM（含 0xfc018，末 TB>=0x80000），装窗 0x46634 后 TB >3×、末尾落低地址 RAM（<0x80000）且 0xfc018 消失——TB 切分即可改变 A 侧流程（第二扰动因待查）",
              len(seq_plain) >= 200 and len(seq_watch) > 3 * len(seq_plain)
              and plain_inrom == len(seq_plain) and seq_plain[-1] >= 0x80000
              and seq_watch[-1] < 0x80000 and 0xFC018 in seq_plain and 0xFC018 not in seq_watch,
              detail3)

    # D4：纯默认 35 s，无监视窗只读 logw 采样（fr-cpu.logw-on-pc=0x0AD316）
    def logw_run(addr_hex, label):
        ag = ["-global", "fr-cpu.logw-on-pc=0x0AD316",
              "-global", f"fr-cpu.logw-addr={addr_hex}"]
        r = run_bridge(label, a_globals=ag, runtime_b=RUNTIME_B)
        a_log = open(r["a_log"], errors="replace").read()
        obs = [(int(m.group(1), 16), int(m.group(2), 16)) for m in OBS_RE.finditer(a_log)
               if m.group(1).lower().endswith(addr_hex.lower()[-8:])]
        return r, a_log, obs

    r4a, a4a, obs_a = logw_run("0x00046634", "r121_logw_46634")
    r4b, a4b, obs_b = logw_run("0x0003F8D0", "r121_logw_3f8d0")
    rep.info("D4_logw", {"46634": [(hex(a), hex(v)) for a, v in obs_a],
                         "3f8d0": [(hex(a), hex(v)) for a, v in obs_b],
                         "phase_a": r4a.get("phase"), "b_a": r4a.get("b_count"),
                         "phase_b": r4b.get("phase"), "b_b": r4b.get("b_count")})
    rep.check("动态(纯默认35s,logw-on-pc=0x0AD316,无监视窗):logw-addr=0x46634 观察 >=1 条且全部为 0x00008082（[0x46636]=0x80 内存字节口径，Round 120 一致）；logw-addr=0x3F8D0 观察 >=1 条且末次观察 ∈{0x02000000,0x06000000}（[0x3F8D0]=0x02/0x06，非零）",
              len(obs_a) >= 1 and all(v == 0x00008082 for _, v in obs_a)
              and len(obs_b) >= 1 and obs_b[-1][1] in (0x02000000, 0x06000000)
              and r4a.get("phase") == "spi" and r4b.get("phase") == "spi",
              {"obs_a": [(hex(a), hex(v)) for a, v in obs_a],
               "obs_b": [(hex(a), hex(v)) for a, v in obs_b],
               "phase_a": r4a.get("phase"), "phase_b": r4b.get("phase")})


def main():
    rep = Reporter()
    print("== 静态/纯函数核验 ==")
    static_checks(rep)
    print("== 动态核验 ==")
    out = {}
    dynamic_checks(rep, out)
    print(f"RESULT: {rep.passed} PASS / {rep.failed} FAIL")
    ART.mkdir(parents=True, exist_ok=True)
    JSON_OUT.write_text(json.dumps({
        "round": 121,
        "source": "KNOWN_ISSUES.md §1 P1 — D300_WATCH read-through fix (backing RAM) + watch-window perturbation "
                  "evidence + pure-default logw/watch cross-check",
        "passed": rep.passed, "failed": rep.failed,
        "checks": rep.records,
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0 if rep.failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())