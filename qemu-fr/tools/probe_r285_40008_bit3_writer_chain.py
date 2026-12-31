#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r285_40008_bit3_writer_chain.py — Round 285（P1 §1）

闭合 R279/R280/R282/R283/R284 保留的 `[0x40008]` bit3 自然值来源：
1. 静态：A ROM 18 处 `ldi:20 #0x40008,rX` 引用均不是写指令；其中 11 处经
   `btstl/btsth #0x8` 直接测 bit3，2 处测 bit1，1 处测 bit2，1 处测 bit0；
   余下 3 处是 `0x92AC6`（r7/r2 死装载）、`0x9DBF4`（读字节复制到 `0x3F920`）、
   `0xDD0F0`（r8 传入 `0xE2F66`）。
2. 间接写者：
   - 启动清零循环 `0x80506..0x80520` 以 `0x80518 st r4,r0` 把 32 位 0 写入
     `[0x3F000,0x4592C]`（含端点，步长 4，共 6732 次），`0x40008` 在索引 1026
     被写成 0；
   - `0xDD0F0` 调用 `0xE2F66`，后者 `0xE2FDA ldub r8,r0`、`and 0xFFFFFF3F`、
     `or 0x40`、`0xE2FEC stb r8,r0` 把 `[0x40008]` 改写为 `(old & 0x3F) | 0x40`，
     只清 bit7、置 bit6，保留 bits0..5（含 bit3）。
3. 零桩真实 ROM Oracle：启动循环、`0xE2FDA..0xE2FEC` 0..255 全字节、位 3 读口
   `0x82E3E..0x82E44` 0..255 全字节，与纯函数 0 失配。
4. 真实 A+B 双进程桥只读动态：`stw [0x40008]` 记录实际写者与末值；B 末态复现。
纯只读取证，零 C/H 改动、零新增环境变量、零 RAM/flag/IRQ/协议帧注入。
"""
from __future__ import annotations

import json
import os
import re
import sys
import tempfile
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(REPO / "emu"))

import fr_dis  # noqa: E402
import fr_emu  # noqa: E402
import probe_r268_cmd0d_fs_crc_producer_chain as r268  # noqa: E402
import probe_r269_cmd0d_live_ab_bridge_handoff as r269  # noqa: E402
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402

QEMU = r268.QEMU
FWA = r268.FWA
FWB = r268.FWB
A_BASE = 0x80000
B_TID7_TCB = 0x68000244

ART_DIR = REPO / "results" / "analysis" / "artifacts" / "r285_40008_bit3_writer_chain"
ART_JSON = ART_DIR / "r285_40008_bit3_writer_chain.json"

NOTES: list = []
RESULTS: list = []
METRICS: dict = {}
WORK_ROOT = ""


def check(name, cond, detail=""):
    ok = bool(cond)
    RESULTS.append({"name": name, "pass": ok, "detail": str(detail)})
    print(("PASS " if ok else "FAIL ") + name + ((" | " + str(detail)) if detail else ""), flush=True)
    return ok


def dis_map(rom, base, lo, hi):
    out = {}
    for line in fr_dis.disasm(rom, lo - base, hi - base, base):
        parts = line.split()
        if parts:
            try:
                out[int(parts[0], 16)] = " ".join(line.lower().split())
            except ValueError:
                continue
    return out


def has(d, pc, *needles):
    line = d.get(pc, "")
    return bool(line) and all(" ".join(n.lower().split()) in line for n in needles)


# ---------------------------------------------------------------------------
# 纯函数边界
# ---------------------------------------------------------------------------
def boot_clear_model(start=0x3F000, end=0x4592C, target=0x40008, step=4):
    """0x80518 启动清零循环：r4=start..end（含端点），每次 st 32 位 0，r4+=4。"""
    stores = list(range(start, end + 1, step))
    hit = None
    if target in stores:
        hit = stores.index(target)
    return {
        "count": len(stores), "hit": hit,
        "first": stores[0] if stores else None,
        "last": stores[-1] if stores else None,
        "target_word": stores[hit] if hit is not None else None,
    }


def e2fec_model(v):
    """0xE2F66/0xE2FEC 对 [r8] 的字节回写：清 bit7、置 bit6、保留 bits0..5。"""
    return (((v & 0xFF) & 0x3F) | 0x40) & 0xFF


def reader_82e3e_model(v):
    """0x82E3E..0x82E44：btstl #0x8 测 bit3，1 去 0x82E46，0 去 0x82E54。"""
    return 0x82E46 if (v & 0x08) else 0x82E54


def provenance_model(initial, boot_hit=True, e2fec_called=True):
    v = 0 if boot_hit else (initial & 0xFF)
    if e2fec_called:
        v = e2fec_model(v)
    return (v, bool(v & 0x08))


# ---------------------------------------------------------------------------
# 零桩真实 ROM Oracle
# ---------------------------------------------------------------------------
def oracle_boot_clear(arom):
    mem = fr_emu.Mem()
    mem.load_rom(A_BASE, arom)
    sentinels = {0x40008: 0xAB, 0x3F000: 0xCD, 0x45928: 0xEF, 0x4592C: 0x22, 0x3EFFC: 0x11}
    for a, v in sentinels.items():
        mem.wr(a, 1, v)
    m = fr_emu.Fr(mem, fr_emu.TABLE)
    m.pc = 0x80506
    m.r[15] = 0x7F000
    stores = []
    steps = 0
    while steps < 100000:
        if m.pc == 0x80520:
            break
        if m.pc == 0x80518:
            stores.append({"index": len(stores), "addr": m.r[4], "val": m.r[0], "step": steps})
        m.step()
        steps += 1
    hit = [s for s in stores if s["addr"] == 0x40008]
    out = {
        "done": m.pc == 0x80520, "steps": steps, "stores": len(stores),
        "first_addr": stores[0]["addr"] if stores else -1,
        "last_addr": stores[-1]["addr"] if stores else -1,
        "hit_40008": hit,
        "bytes_after": {hex(a): mem.rd(a, 1) for a in sorted(sentinels)},
        "outside_3effc": mem.rd(0x3EFFC, 1),
    }
    return out


def oracle_e2fec(arom, v):
    mem = fr_emu.Mem()
    mem.load_rom(A_BASE, arom)
    mem.wr(0x40008, 1, v & 0xFF)
    m = fr_emu.Fr(mem, fr_emu.TABLE)
    m.pc = 0xE2FDA
    m.r[8] = 0x40008
    m.r[15] = 0x7F000
    steps = 0
    while m.pc != 0xE2FEE and steps < 20:
        m.step()
        steps += 1
    return {"done": m.pc == 0xE2FEE, "steps": steps,
            "out": mem.rd(0x40008, 1), "r0": m.r[0] & 0xFF}


def oracle_reader(arom, v):
    mem = fr_emu.Mem()
    mem.load_rom(A_BASE, arom)
    mem.wr(0x40008, 1, v & 0xFF)
    m = fr_emu.Fr(mem, fr_emu.TABLE)
    m.pc = 0x82E3E
    m.r[15] = 0x7F000
    for _ in range(3):
        m.step()
    return m.pc


# ---------------------------------------------------------------------------
# 静态与零桩 Oracle
# ---------------------------------------------------------------------------
def static_and_oracle_audit(arom):
    dm = {}
    lines = list(fr_dis.disasm(arom, 0, len(arom), A_BASE))
    for line in lines:
        p = int(line.split()[0], 16)
        dm[p] = " ".join(line.lower().split())
    refs = [(p, s) for p, s in dm.items() if "#0x40008" in s]
    ref_pcs = sorted(p for p, _ in refs)
    expected_pcs = sorted([
        0x82688, 0x827CE, 0x82A54, 0x82E3E, 0x83546, 0x83838,
        0x84376, 0x855BA, 0x8C734, 0x91F64, 0x92AC6, 0x94974,
        0x987AC, 0x987C4, 0x9A402, 0x9AE4A, 0x9DBF4, 0xDD0F0,
    ])
    all_ldi = all(has(dm, p, "ldi:20", "#0x40008") for p in ref_pcs)
    # 消费指令分类
    bit_sites = {}
    other_sites = []
    for p in ref_pcs:
        nxt = p + 4 if p != 0x92AC6 else p + 4
        # ldi:20 均为 4 字节；下一条指令从 p+4 开始
        line = dm.get(p + 4, "")
        if "btstl" in line or "btsth" in line:
            m = re.search(r"#0x([0-9a-f]+)", line)
            bit_sites[p + 4] = (line.split()[1], int(m.group(1), 16) if m else None)
        else:
            other_sites.append((p, p + 4, line))
    masks = {p: v for p, v in bit_sites.items()}
    bit3_sites = sorted(p for p, (_, m) in masks.items() if m == 0x8)
    bit2_sites = sorted(p for p, (_, m) in masks.items() if m == 0x4)
    bit1_sites = sorted(p for p, (_, m) in masks.items() if m == 0x2)
    bit0_sites = sorted(p for p, (_, m) in masks.items() if m == 0x1)
    other_oks = {
        "92ac6": has(dm, 0x92AC6, "ldi:20", "#0x40008", "r7")
                 and has(dm, 0x92ACA, "ldi:20", "#0x4000A", "r2"),
        "9dbf4": has(dm, 0x9DBF8, "ldub", "r12", "r0")
                 and has(dm, 0x9DBFA, "ldi:20", "#0x3F920", "r12")
                 and has(dm, 0x9DBFE, "stb", "r12", "r0"),
        "dd0f0": has(dm, 0xDD0F0, "ldi:20", "#0x40008", "r8")
                 and has(dm, 0xDD0F8, "st", "dr1")
                 and has(dm, 0xDD0FE, "ldi:20", "#0xE2F66", "r12")
                 and has(dm, 0xDD102, "call", "r12"),
    }
    ok1 = (ref_pcs == expected_pcs and all_ldi and len(bit3_sites) == 11
           and len(bit2_sites) == 1 and len(bit1_sites) == 2
           and len(bit0_sites) == 1 and len(other_sites) == 3
           and all(other_oks.values()))
    METRICS["static"] = {
        "refs_count": len(refs), "ref_pcs": [hex(p) for p in ref_pcs],
        "bit3_sites": [hex(p) for p in bit3_sites],
        "bit2_sites": [hex(p) for p in bit2_sites],
        "bit1_sites": [hex(p) for p in bit1_sites],
        "bit0_sites": [hex(p) for p in bit0_sites],
        "other_sites": [{"ref_pc": hex(a), "next_pc": hex(b), "next": c} for a, b, c in other_sites],
        "other_oks": other_oks,
    }
    check(
        "S1：A ROM 常量 `0x40008` 引用共 18 处，全部为 `ldi:20 #0x40008,rX` 装载而非写指令；"
        "下游 11 处 `btstl/btsth #8` 测 bit3、1 处测 bit2、2 处测 bit1、1 处测 bit0，"
        "另 3 处为 `0x92AC6`/`0x9DBF4`/`0xDD0F0`",
        ok1,
        "refs=%d bit3=%d bit2=%d bit1=%d bit0=%d other=%s" % (
            len(refs), len(bit3_sites), len(bit2_sites), len(bit1_sites),
            len(bit0_sites), {k: v for k, v in other_oks.items()}),
    )

    # 启动清零循环
    boot_anchors = (
        has(dm, 0x80506, "ldi:20", "#0x4592C", "r5")
        and has(dm, 0x8050A, "ldi:20", "#0x3F000", "r4")
        and has(dm, 0x8050E, "ldi:20", "#0x3F000", "r0")
        and has(dm, 0x80512, "cmp", "r0", "r5")
        and has(dm, 0x80514, "bc", "cc=4")
        and has(dm, 0x80516, "ldi:8", "#0x0", "r0")
        and has(dm, 0x80518, "st", "r4", "r0")
        and has(dm, 0x8051A, "add", "#0x4", "r4")
        and has(dm, 0x8051C, "cmp", "r4", "r5")
        and has(dm, 0x8051E, "bnc", "cc=5")
        and has(dm, 0x80520, "ret")
    )
    # E2F66 间接写者锚点
    e2_anchors = (
        has(dm, 0xE2F66, "st", "r8")
        and has(dm, 0xE2FDA, "ldub", "r8", "r0")
        and has(dm, 0xE2FDC, "ldi:32", "#0xFFFFFF3F", "r1")
        and has(dm, 0xE2FE2, "and", "r1", "r0")
        and has(dm, 0xE2FE4, "ldi:8", "#0x40", "r1")
        and has(dm, 0xE2FE6, "or", "r1", "r0")
        and has(dm, 0xE2FEC, "stb", "r8", "r0")
    )
    r7_r2_after = []
    for line in fr_dis.disasm(arom, 0x92AC6 - A_BASE, 0x92EC0 - A_BASE, A_BASE):
        p = int(line.split()[0], 16)
        if p in (0x92AC6, 0x92ACA):
            continue
        if re.search(r"\br[27]\b", line.lower()):
            r7_r2_after.append((hex(p), line.strip()))
    ok2 = boot_anchors and e2_anchors and not r7_r2_after
    METRICS["static_writers"] = {
        "boot_anchors": boot_anchors, "e2_anchors": e2_anchors,
        "r7_r2_after_entry": r7_r2_after,
    }
    check(
        "S2：间接写者已定位——启动清零循环 `0x80506..0x80520` 经 `0x80518 st r4,r0` 覆盖 "
        "`[0x3F000,0x4592C]`（32 位步长 4，含 0x40008）；`0xDD0F0` 把 `0x40008` 装入 r8 "
        "并 call `0xE2F66`，后者 `0xE2FDA ldub r8,r0`→`and 0xFFFFFF3F`→`or 0x40`→"
        "`0xE2FEC stb r8,r0` 回写 `(old & 0x3F) | 0x40`（保留 bit3）；`0x92AC6` 的 r7/r2 "
        "装载在 `0x92AC6..0x92EC0` 无后续引用，不构成写者",
        ok2,
        "boot=%s e2=%s r7_r2_after=%d" % (boot_anchors, e2_anchors, len(r7_r2_after)),
    )

    # O1 启动循环全量真实 ROM Oracle
    o1 = oracle_boot_clear(arom)
    m1 = boot_clear_model()
    expected_hit = m1["hit"]
    hit = o1["hit_40008"]
    o1_ok = (
        o1["done"] and o1["stores"] == m1["count"] == 6732
        and o1["first_addr"] == m1["first"] == 0x3F000
        and o1["last_addr"] == m1["last"] == 0x4592C
        and len(hit) == 1 and hit[0]["index"] == expected_hit == 1026
        and hit[0]["val"] == 0 and hit[0]["step"] == 5136
        and o1["bytes_after"]["0x40008"] == 0
        and o1["bytes_after"]["0x3f000"] == 0
        and o1["bytes_after"]["0x45928"] == 0
        and o1["bytes_after"]["0x4592c"] == 0
        and o1["bytes_after"]["0x3effc"] == 0x11
    )
    METRICS["oracle_boot"] = {"oracle": o1, "model": m1, "ok": o1_ok}
    check(
        "O1：真实 ROM 零桩执行 `0x80506..0x80520`：`0x80518` 共写 6732 个 32 位 0，"
        "覆盖 `0x3F000..0x4592C`（含端点），索引 1026（步 5136）恰命中 `0x40008` 写 0；"
        "哨兵 `0x40008/0x3F000/0x45928/0x4592C` 归零、区外 `0x3EFFC` 保持 `0x11`，与纯函数 0 失配",
        o1_ok, "stores=%d hit=%s bytes=%s" % (o1["stores"], hit, o1["bytes_after"]),
    )

    # O2 E2FDA..E2FEC 0..255 全字节真实 ROM Oracle
    bad2 = []
    bit3_preserved = True
    for v in range(256):
        r = oracle_e2fec(arom, v)
        exp = e2fec_model(v)
        if not r["done"] or r["out"] != exp or r["r0"] != exp:
            bad2.append({"in": v, "exp": exp, "got": r})
        if ((r["out"] >> 3) & 1) != ((v >> 3) & 1):
            bit3_preserved = False
    o2_ok = not bad2 and bit3_preserved
    METRICS["oracle_e2fec"] = {
        "n": 256, "bad": bad2[:8], "bit3_preserved": bit3_preserved,
        "samples": {hex(v): hex(e2fec_model(v)) for v in (0x00, 0x08, 0x40, 0x7F, 0x80, 0xFF)},
    }
    check(
        "O2：真实 ROM 零桩执行 `0xE2FDA..0xE2FEC` 全 256 字节输入：输出恒等于 "
        "`(old & 0x3F) | 0x40`，bit3 在全部 256 组保持原值（`0x00→0x40`、`0x08→0x48`、"
        "`0xFF→0x7F`）；0 失配",
        o2_ok, "bad=%d bit3_preserved=%s" % (len(bad2), bit3_preserved),
    )

    # O3 0x82E3E..0x82E44 全字节读口 Oracle
    bad3 = []
    for v in range(256):
        got = oracle_reader(arom, v)
        exp = reader_82e3e_model(v)
        if got != exp:
            bad3.append({"in": v, "exp": hex(exp), "got": hex(got)})
    o3_ok = not bad3 and oracle_reader(arom, 0x08) == 0x82E46 and oracle_reader(arom, 0x00) == 0x82E54
    METRICS["oracle_reader"] = {
        "n": 256, "bad": bad3[:8],
        "samples": {hex(v): hex(oracle_reader(arom, v)) for v in (0x00, 0x08, 0x40, 0x48, 0xFF)},
    }
    check(
        "O3：真实 ROM 零桩执行 `0x82E3E..0x82E44` 全 256 字节输入：`btstl #0x8` 恰在 bit3=1 时"
        "跳到 `0x82E46`，否则到 `0x82E54`（`0x00/0x40→0x82E54`、`0x08/0x48→0x82E46`）；0 失配",
        o3_ok, "bad=%d samples=%s" % (len(bad3), METRICS["oracle_reader"]["samples"]),
    )

    # P1 纯函数非恒真与反事实
    vec_targets = [(0x40008, True, 1026), (0x3F000, True, 0), (0x4592C, True, 6731),
                   (0x3EFFC, False, None), (0x45930, False, None)]
    prov_bad = []
    for tgt, eh, ei in vec_targets:
        r = boot_clear_model(target=tgt)
        if (r["hit"] is not None) != eh or (eh and r["hit"] != ei):
            prov_bad.append((hex(tgt), r, eh, ei))
    # 反事实：不带启动清零时初值 0x08 经 E2FEC 得 0x48(bit3=1)；带清零恒得 0x40(bit3=0)
    natural = provenance_model(0x08, boot_hit=True, e2fec_called=True)
    cf_no_boot = provenance_model(0x08, boot_hit=False, e2fec_called=True)
    cf_no_e2fec = provenance_model(0x08, boot_hit=False, e2fec_called=False)
    # 反事实掩码：若把 0x3F 换成 0x37（清 bit3），128 个输入结果改变
    mask_alt_diff = sum(1 for v in range(256) if ((((v & 0x37) | 0x40) & 0xFF) != e2fec_model(v)))
    p1_ok = (not prov_bad and natural == (0x40, False)
             and cf_no_boot == (0x48, True) and cf_no_e2fec == (0x08, True)
             and mask_alt_diff == 128)
    METRICS["pure"] = {
        "boot_vectors": {hex(t): boot_clear_model(target=t) for t, _, _ in vec_targets},
        "natural": natural, "cf_no_boot": cf_no_boot, "cf_no_e2fec": cf_no_e2fec,
        "mask_alt_diff": mask_alt_diff,
    }
    check(
        "P1：纯函数边界非恒真——启动循环对 5 个目标地址给出 3 命中/2 不命中且命中索引各异；"
        "自然 `0x08→启动清零 0→E2FEC 0x40→bit3=0`，反事实去掉启动清零得 `0x48→bit3=1`、"
        "去掉 E2FEC 得 `0x08→bit3=1`；若 E2FEC 掩码改清 bit3 会改变 128 组输入结果",
        p1_ok, "natural=%s cf_no_boot=%s mask_alt_diff=%d" % (
            natural, cf_no_boot, mask_alt_diff),
    )


# ---------------------------------------------------------------------------
# 真实 A+B 双进程桥接只读动态
# ---------------------------------------------------------------------------
def parse_a_reg_full(la, pcs):
    out = {p: [] for p in pcs}
    if not la or not os.path.exists(la):
        return out
    with open(la, encoding="utf-8", errors="replace") as f:
        for ln in f:
            m = r269.REG_RE.search(ln)
            if not m:
                continue
            pc = int(m.group(1), 16)
            if pc in out:
                kv = {int(k): int(v, 16) for k, v in r269.KV_RE.findall(m.group(2))}
                out[pc].append({
                    "steps": int(m.group(3)), "r0": kv.get(0, -1),
                    "r4": kv.get(4, -1), "r8": kv.get(8, -1), "r12": kv.get(12, -1),
                })
    return out


def parse_a_stw_target(la, tgt=0x40008):
    rows = []
    if not la or not os.path.exists(la):
        return rows
    with open(la, encoding="utf-8", errors="replace") as f:
        for ln in f:
            if "FR-STW:" not in ln:
                continue
            ms = r269.STW_RE.search(ln)
            if not ms:
                continue
            pc = int(ms.group(1), 16)
            addr = int(ms.group(2), 16)
            size = int(ms.group(3))
            old = int(ms.group(4), 16)
            new = int(ms.group(5), 16)
            steps = int(ms.group(6))
            if addr <= tgt < addr + size:
                shift = 8 * (tgt - addr)
                rows.append({
                    "pc": pc, "addr": addr, "size": size,
                    "old": (old >> shift) & 0xFF, "new": (new >> shift) & 0xFF,
                    "steps": steps,
                })
    return rows


def run_bridge_case(arom):
    work = Path(tempfile.mkdtemp(prefix="r285_case_", dir=WORK_ROOT))
    fat_img = work / "fat.img"
    r268.build_image(fat_img, [("A3000111", "BIN", arom)])
    tramp, done_pc = r268.build_pure_tramp(((0x17A60E, None), (0x17AC50, 0)))
    pb_port = r269.free_port()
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
        "D300_CF_CIS22": "1",
        "D300_FW_PEER": "0", "D300_FW_PEER_LOG": "0", "D300_B_TICK48": "0",
    }
    wa = r269.r262_wa()
    a_regpcs = (0xDD0F0, 0xE2FEC, 0x82E42)
    b_regpcs = (0x17B15A,)
    ag = []
    for i, pc in enumerate(a_regpcs, start=1):
        key = "fr-cpu.reglog-on-pc" if i == 1 else "fr-cpu.reglog-on-pc%d" % i
        ag += ["-global", "%s=0x%X" % (key, pc)]
    ag += [
        "-global", "fr-cpu.reglog-max=200000",
        "-global", "fr-cpu.stw-addr=0x40008", "-global", "fr-cpu.stw-len=1",
        "-global", "fr-cpu.stw-max=20000",
        "-monitor", "unix:%s,server,nowait" % amon,
    ]
    bg = ["-S", "-global", "fr-cpu.reglog-on-pc=0x17B15A",
          "-global", "fr-cpu.reglog-max=200000",
          "-global", "fr-cpu.stw-addr=0x9F58D44B", "-global", "fr-cpu.stw-len=4",
          "-global", "fr-cpu.stw-max=200000",
          "-gdb", "tcp:127.0.0.1:%d" % pb_port,
          "-monitor", "unix:%s,server,nowait" % bmon]
    min_tick = 180
    max_wait = 25.0
    est_settle_wall = max(0.6, min_tick / 470.0) + 2.0
    runtime_b = est_settle_wall + max_wait + 14.0
    label = "r285_natural"
    br = SpiDuplexBridge(
        str(QEMU), str(FWA), str(FWB), runtime_a=2.45, runtime_b=runtime_b,
        reg_pc="0xAD0B0", miso_fifo=False, spi_clock_ms=None,
        a_globals=ag, b_globals=bg, watch_a=wa, watch_b=wb,
        a_uart1_late_pairs=12, a_uart1_late_start_s=12.0, a_uart1_late_period_s=2.0,
    )
    box = {}
    th = threading.Thread(target=lambda: box.setdefault("res", br.run(label=label)), daemon=True)
    t_thread0 = time.time()
    th.start()
    hb = None
    gb = None
    settle = {}
    hijack = {"tries": 0}
    passive = {}
    snap_b = {}
    try:
        t0 = time.time()
        while not os.path.exists(bmon) and time.time() - t0 < 15:
            time.sleep(0.05)
        time.sleep(0.2)
        hb = r269.Hmp(bmon)
        gb = r269.pnf.Gdb(pb_port, timeout=10.0)
        gb.cont()
        b_boot_s = time.time()
        time.sleep(0.45)
        for _ in range(240):
            time.sleep(0.35)
            tk_v = r269.hmp_u32(hb, work, 0x68000114, "st")
            if tk_v >= min_tick:
                fs_v = r269.hmp_read(hb, work, 0x9F5AF21C + 0x33, 1, "st")[0]
                d442_v = r269.hmp_read(hb, work, 0x9F58D442, 1, "st")[0]
                f7_v = r269.hmp_u32(hb, work, 0x68000920, "st")
                settle = {
                    "fs": fs_v, "d442": d442_v, "f7": hex(f7_v), "tick": tk_v,
                    "ok": fs_v == 3 and bool(d442_v & 0x20) and bool(f7_v & 0x2),
                    "wall_after_boot_s": round(time.time() - b_boot_s, 3),
                }
                break
        ld_b = None
        for _ in range(60):
            ds = sorted(Path(WORK_ROOT).glob("d300_ab_spi_%s_*" % label),
                        key=lambda p: p.stat().st_mtime, reverse=True)
            if ds and (Path(ds[0]) / "b.log").exists():
                ld_b = Path(ds[0]) / "b.log"
                break
            time.sleep(0.05)
        pos = ld_b.stat().st_size if ld_b and ld_b.exists() else 0
        t_hij = time.time()
        if settle.get("ok"):
            tries, prev_st = r268.hijack_blocked_task(gb, B_TID7_TCB, 6, tramp)
            hijack = {"tries": tries, "prev_state": prev_st}
            gb.cont()
        loop_seen_s = None
        last_scan = 0.0
        while time.time() - t_hij < max_wait:
            time.sleep(0.05)
            el = time.time() - t_hij
            if ld_b and ld_b.exists() and el - last_scan >= 0.05:
                last_scan = el
                sz = ld_b.stat().st_size
                if sz > 80 * 1024 * 1024:
                    passive["log_breaker"] = True
                    break
                if sz > pos:
                    with open(ld_b, "rb") as f:
                        f.seek(pos)
                        chunk = f.read(min(sz - pos, 4 * 1024 * 1024)).decode("utf-8", "replace")
                    pos = sz
                    if loop_seen_s is None and re.search(r"pc=0x0*17b15a\b", chunk.lower()):
                        loop_seen_s = round(el, 3)
            if loop_seen_s is not None and el >= loop_seen_s + 0.25:
                break
        passive.update({"wall_s": round(time.time() - t_hij, 3),
                        "postwake_loop_seen_s": loop_seen_s})
        snap_b = {
            "d44b_4": r269.hmp_read(hb, work, 0x9F58D44B, 4, "finb").hex(),
            "mode": r269.hmp_u32(hb, work, 0x9F59F8B8, "finb"),
            "t7_state": hex(r269.hmp_u32(hb, work, B_TID7_TCB + 8, "finb")),
            "done": hex(r269.hmp_u32(hb, work, 0x9F7F0204, "finb")),
        }
    except Exception as exc:
        import traceback
        passive["fatal_error"] = traceback.format_exc()[-500:]
        NOTES.append("case %s fatal: %s" % (label, str(exc)[:160]))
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
        ds = sorted(Path(WORK_ROOT).glob("d300_ab_spi_%s_*" % label),
                    key=lambda p: p.stat().st_mtime, reverse=True)
        la = str(Path(ds[0]) / "a.log") if ds else ""
        lb = str(Path(ds[0]) / "b.log") if ds else ""
    a_reg = parse_a_reg_full(la, a_regpcs)
    a_stw = parse_a_stw_target(la)
    _, b_reg, b_stws = r269.parse_b_events(lb, b_regpcs)
    spi = res.get("spi_xfers") or []
    miso_b = bytes(x["miso"] for x in spi)
    mosi_b = bytes(x["mosi"] for x in spi)
    miso_frames = r269.find_frames(miso_b)
    mosi_frames = r269.find_frames(mosi_b)
    return {
        "bridge_done": bool(res),
        "bridge": {"phase": res.get("phase"), "b_count": res.get("b_count"),
                   "spi_xfers_n": len(spi), "error": res.get("error")} if res else None,
        "settle": settle, "hijack": hijack, "passive": passive,
        "snap_b": snap_b, "a_reg": {hex(p): v for p, v in a_reg.items()},
        "a_stw": a_stw, "b_reg": {hex(p): v for p, v in b_reg.items()},
        "b_stws": b_stws, "miso_frames_hex": [f.hex() for _, f in miso_frames],
        "mosi_frames_hex": [f.hex() for _, f in mosi_frames],
        "tramp_done_pc": done_pc,
    }


def dynamic_audit(arom):
    d = run_bridge_case(arom)
    METRICS["dynamic"] = d
    ar = d["a_reg"]
    rows = d["a_stw"]
    pcs = sorted(set(r["pc"] for r in rows))
    boot_rows = [r for r in rows if r["pc"] == 0x80518]
    e2_rows = [r for r in rows if r["pc"] == 0xE2FEC]
    other_rows = [r for r in rows if r["pc"] not in (0x80518, 0xE2FEC)]
    last = rows[-1] if rows else {}
    b44 = bytes.fromhex(d["snap_b"].get("d44b_4", "00000000"))
    n_wake = len(d["b_reg"].get(hex(0x17B15A), []))
    counts = {k: len(v) for k, v in ar.items()}

    ok_d1 = (
        d["bridge_done"] and d["bridge"] and d["bridge"]["phase"] == "spi"
        and d["settle"].get("ok") and d["hijack"].get("tries", 0) >= 1
        and len(boot_rows) == 1 and boot_rows[0]["new"] == 0
        and not other_rows
        and all(r["new"] == e2fec_model(r["old"]) for r in e2_rows)
        and all(((r["new"] >> 3) & 1) == 0 for r in rows)
        and bool(rows) and ((last.get("new", 0) >> 3) & 1) == 0
        and counts.get("0x82e42", 0) >= 1
    )
    check(
        "动态 D1：真实 A+B 双进程桥只读 `stw [0x40008]` 抓到写者 PC 仅为 `0x80518`（1 次写 0）"
        "与 `0xE2FEC`（若有，每次满足 `(old & 0x3F) | 0x40`）；无其他写者，且末值 bit3=0；"
        "桥 phase=spi、settle.ok、tid7 跳板命中",
        ok_d1,
        "rows=%d pcs=%s boot=%s e2=%d counts=%s bridge=%s" % (
            len(rows), [hex(x) for x in pcs], boot_rows, len(e2_rows),
            counts, d["bridge"]),
    )

    ok_d2 = (
        "0e03400000ae" in d["mosi_frames_hex"]
        and b44[:1] == b"\x40"
        and d["snap_b"].get("mode") == 2
        and d["snap_b"].get("t7_state") == "0x100004"
        and d["snap_b"].get("done") == "0x0"
        and n_wake >= 1
    )
    check(
        "动态 D2：零回归对照——线上应答仍 `0e03400000ae`，B `D44B..D44E=40 00 00 40`、"
        "`mode=2`、`t7_state=0x100004`、`done=0`、`0x17B15A` 唤醒命中 >=1 次，"
        "与 R273/R274 基线一致",
        ok_d2,
        "snap_b=%s wake_n=%d frames=%s" % (
            d["snap_b"], n_wake, d["mosi_frames_hex"][-2:][0] if len(d["mosi_frames_hex"]) >= 2 else None),
    )

    # 动态末值回灌读口模型（纯函数，不写真实 RAM）
    final_byte = last.get("new", 0)
    rev = reader_82e3e_model(final_byte)
    cf = reader_82e3e_model(final_byte | 0x08)
    check(
        "动态 D3 反事实（纯函数）：以桥末次写后的 `[0x40008]=0x%02X` 回灌读口模型得 "
        "`0x%X`（bit3=0 路径），只把 bit3 置 1 的 `0x%02X` 回灌得 `0x%X`（bit3=1 路径）——"
        "两者不同，读口模型非恒真；自然末值 bit3=0" % (
            final_byte, rev, final_byte | 0x08, cf),
        bool(rows) and final_byte in (0x00, 0x40) and rev == 0x82E54 and cf == 0x82E46,
        "final=0x%02X rev=0x%X cf=0x%X" % (final_byte, rev, cf),
    )
    return d


def main():
    global WORK_ROOT
    for p in (QEMU, FWA, FWB):
        if not Path(p).exists():
            print("ENV MISSING:", p, flush=True)
            sys.exit(2)
    WORK_ROOT = tempfile.mkdtemp(prefix="r285_ab_")
    os.environ["TMPDIR"] = WORK_ROOT
    tempfile.tempdir = WORK_ROOT
    fr_dis.ANNOTATE = True
    arom = FWA.read_bytes()
    static_and_oracle_audit(arom)
    dynamic_audit(arom)
    ART_DIR.mkdir(parents=True, exist_ok=True)
    n_pass = sum(1 for r in RESULTS if r["pass"])
    n_fail = len(RESULTS) - n_pass
    artifact = {
        "round": 285, "pass": n_pass, "fail": n_fail, "results": RESULTS,
        "notes": NOTES[:80], "metrics": METRICS,
    }
    ART_JSON.write_text(json.dumps(artifact, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("\nSUMMARY pass=%d fail=%d artifact=%s" % (n_pass, n_fail, ART_JSON), flush=True)
    sys.exit(0 if n_fail == 0 else 1)


if __name__ == "__main__":
    main()
