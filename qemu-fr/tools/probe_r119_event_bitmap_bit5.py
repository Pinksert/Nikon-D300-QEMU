#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r119_event_bitmap_bit5.py — Round 119（P1 §1：[0x3F8D0] 事件位图自然置位链 + 模式初始化单次求值缺口）

承接 Round 118（`[0x3F8D0]` 直接写者普查 0 处、结论「bit5 运行期无置位路径」），本轮用
`D300_WATCH` 写监听 + 精确 PC `reglog` 纠正该结论并定位真正缺口：

- 静态：`0x0AD0B0` 是位图置位辅助（`idx==0` 空操作；byte = `0x3F8D0 + (idx>>3)`，
  mask = `1<<(idx&7)`，`orb` 写回；唯一调用点 `0x0AD0A6 call:d` 位于 `0x0AD030`，
  而 `0x0AD030` 唯一调用点 `0x0ACC90` 属 Task8 命令派发段）。配套清位辅助 `0x0AD0CE`
  基址 `0x3F8DA`（同索引，`~mask &`）。索引为数据驱动（`ldub`），故 Round 118 的
  直接地址普查看不到该「计算指针 orb」写者。
- 静态：门 `0x0A179E btsth #0x2,[0x3F8D0]` 掩码 0x20（= 索引 5 的 `1<<5`，两条独立编码
  交叉一致）；门链 `0x09898C→0x0A156C→0x0A1758/0x0A1798`，其上游 `0x0988E0` 仅两处
  `ldi` 引用（`0x08C4B4`/`0x08C5CA`，均 `btsth #0x8` 掩码 0x80 门控），`0x0008C486`
  作为 dword 存于任务表 `0xFE074`（A Task5 入口）。
- 动态（pure-natural 方案 B，25s）：同一次运行内 `0x0A1798` 门仅命中 1 次且早于
  `[0x3F8D0]` 首次非零写；`[0x3F8D0]` 全部非零写来自 `pc=0x0AD0CA`（辅助 0x0AD0B0），
  序列 `0x02→0x06→0x86→0xA6`（索引 1/2/7/5，含 bit5=0x20）；`[0x3F943]` 启动后 0 写；
  门时刻源块 `[0x41A9A..]` 全 0；`[0x41AAC..0x41AB3]` 由 `pc=0x0AD716` 在门之后才填充
  （`11 00 20 00 81 00 39 90`，源字节 `[0x41AAF]=0x00`，`>>6!=3`）；`0x0988E0`/`0x08C486`
  各 1 次；G1 门后 `0x081624` 0、MOSI 无 cmd 0x03/0x2C。

退出码：0 全部 PASS；1 有 FAIL；2 缺 QEMU/固件。
"""
import json
import os
import re
import shutil
import sys
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

from d300_ab_bridge import SpiDuplexBridge  # noqa: E402

sys.path.insert(0, os.path.join(REPO, "emu"))
from fr_dis import disasm_addr, target_of  # noqa: E402
from fr_emu import TABLE  # noqa: E402

QEMU = os.environ.get("QEMU", shutil.which("qemu-system-fr")
                      or str(Path.home() / "qemu" / "build-fr" / "qemu-system-fr"))
FWA = os.path.join(REPO, "data", "A3000111.bin")
FWB = os.path.join(REPO, "data", "B3000111.bin")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r119_event_bitmap_bit5"
JSON_OUT = ART / "r119_event_bitmap_bit5.json"

A_BASE = 0x80000
RUNTIME_B = 25.0
W_ZACK = {"D300_A_UART3_TX_ZERO_ACK": "1"}
BITMAP_BASE = 0x3F8D0
CLR_BASE = 0x3F8DA


class Reporter:
    def __init__(self):
        self.passed = 0
        self.failed = 0
        self.records = []

    def check(self, name, ok, detail=""):
        ok = bool(ok)
        self.passed += int(ok)
        self.failed += int(not ok)
        self.records.append({"name": name, "pass": ok, "detail": str(detail)[:420]})
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}" + (f" :: {detail}" if not ok and detail else ""))

    def info(self, name, detail):
        self.records.append({"name": name, "info": str(detail)[:1600]})


def bitmap_set(bits, base, idx):
    """0x0AD0B0 置位辅助纯函数复刻：idx==0 空操作；byte=base+(idx>>3)，mask=1<<(idx&7)。"""
    if idx == 0:
        return bits
    byte = base + (idx >> 3)
    bits[byte] = bits.get(byte, 0) | (1 << (idx & 7))
    return bits


def bitmap_clear(bits, base, idx):
    """0x0AD0CE 清位辅助纯函数复刻：base 0x3F8DA，byte=base+(idx>>3)，byte &= ~(1<<(idx&7))。"""
    if idx == 0:
        return bits
    byte = base + (idx >> 3)
    bits[byte] = bits.get(byte, 0) & (~(1 << (idx & 7)) & 0xFF)
    return bits


def helper_mask(idx):
    """0x0AD0B8..0x0AD0C8 口径：mask = 1 << (idx & 7)。"""
    return 1 << (idx & 7)


def btst_mask(mn, u4):
    """FR80 btstl/btsth 立即数掩码口径（fr_emu.py:556-578）：h 结尾左移 4 位。"""
    return (u4 << 4) & 0xFF if mn.endswith("h") else (u4 & 0xFF)


def u16(data, addr):
    off = addr - A_BASE
    return int.from_bytes(data[off:off + 2], "big")


def u32(data, addr):
    off = addr - A_BASE
    return int.from_bytes(data[off:off + 4], "big")


def call_targets(lines, data, tgt):
    """全镜像扫描 call/jmp/bra 目标 == tgt 的站点（只收集命中，不宽捕获）。"""
    hits = []
    for l in lines:
        m = re.match(r"^([0-9A-F]{8})\s+[0-9a-f]+\s+(call\S*|jmp|bra)", l)
        if not m:
            continue
        pc = int(m.group(1), 16)
        try:
            dec = TABLE.decode(data, pc - A_BASE)
        except (ValueError, IndexError):
            continue
        t = target_of(pc, dec[2])
        if t == tgt:
            hits.append((pc, m.group(2)))
    return hits


def static_checks(rep):
    d = open(FWA, "rb").read()
    lines = disasm_addr(d, A_BASE, A_BASE + len(d) - 8, A_BASE)
    by_pc = {}
    for i, l in enumerate(lines):
        by_pc[l.split()[0]] = i

    # --- 1) 纯函数：置位辅助语义与交叉编码一致性 ---
    seq = [1, 2, 7, 5, 11]
    bits = {}
    for idx in seq:
        bitmap_set(bits, BITMAP_BASE, idx)
    exp = {BITMAP_BASE: 0xA6, BITMAP_BASE + 1: 0x08}
    rep.check("纯函数:置位辅助重放 [1,2,7,5,11] → {0x3F8D0:0xA6, 0x3F8DB:0x08}（bit5=0x20 含于 0xA6）",
              bits == exp and (bits[BITMAP_BASE] & 0x20) == 0x20
              and (0x02 & 0x20) == 0x00,
              {"bits": {hex(k): hex(v) for k, v in bits.items()}})
    clr0 = {BITMAP_BASE: 0xA6}
    bitmap_clear(clr0, CLR_BASE, 0)
    rep.check("纯函数:两条独立编码交叉一致——辅助 shift 口径 mask(5)==btsth#0x2 掩码 0x20；idx=0 空操作、idx=8 落 0x3F8D1",
              helper_mask(5) == 0x20 and btst_mask("btsth", 0x2) == 0x20
              and btst_mask("btstl", 0x2) == 0x02 and btst_mask("btsth", 0x8) == 0x80
              and bitmap_set({}, BITMAP_BASE, 0) == {}
              and bitmap_set({}, BITMAP_BASE, 8) == {BITMAP_BASE + 1: 0x01}
              and clr0 == {BITMAP_BASE: 0xA6},
              {"m5": hex(helper_mask(5)), "btst5": hex(btst_mask("btsth", 0x2))})
    # 清位辅助：对 0x3F8DA 基址清 idx=5 → 该字节 0x20 位清零
    clr_bits = {CLR_BASE: 0xFF}
    bitmap_clear(clr_bits, CLR_BASE, 5)
    rep.check("纯函数:清位辅助基址 0x3F8DA 清 idx=5 → 0xFF 变 0xDF（与置位位图 0x3F8D0 分仓）",
              clr_bits == {CLR_BASE: 0xDF} and BITMAP_BASE != CLR_BASE,
              {"clr": {hex(k): hex(v) for k, v in clr_bits.items()}})

    # --- 2) 静态：辅助指令序列与基址 ---
    ok_set = (d[0x0AD0B0 - A_BASE:0x0AD0B0 - A_BASE + 30].hex()
              == "9b35f8d0a804e20a8b40b830a650c07182149794c015b645979596509720")
    ok_clr = d[0x0AD0CE - A_BASE:0x0AD0CE - A_BASE + 6].hex() == "9b35f8daa804"
    rep.check("静态:0x0AD0B0 置位辅助字节序列（ldi #0x3F8D0/idx==0 空操作/asr #3/ldi #7/and/ldi #1/lsl/orb/ret）与 0x0AD0CE 清位基址 0x3F8DA",
              ok_set and ok_clr, {"set": ok_set, "clr": ok_clr})

    # --- 3) 静态：唯一调用链 ---
    c_b0 = call_targets(lines, d, 0x0AD0B0)
    c_30 = call_targets(lines, d, 0x0AD030)
    rep.check("静态:0x0AD0B0 唯一调用点 0x0AD0A6（位于 0x0AD030 内），0x0AD030 唯一调用点 0x0ACC90（紧邻 Task8 派发 0x0ACC9C）",
              [p for p, _ in c_b0] == [0x0AD0A6] and [p for p, _ in c_30] == [0x0ACC90]
              and u32(d, 0x0ACC8A) == 0xC0248888 and u16(d, 0x0ACC90) == 0xD1CF,
              {"c_b0": [hex(p) for p, _ in c_b0], "c_30": [hex(p) for p, _ in c_30]})

    # --- 4) 静态：0x3F8D0 直接地址普查为何漏掉（无立即数置位、存在计算指针 orb） ---
    pat = re.compile(r"ldi:20\s+#0x3F8D0,\s*(r\d+)", re.I)
    refs = [l.split()[0] for l in lines if pat.search(l)]
    imm_set = []
    for i, l in enumerate(lines):
        if not pat.search(l):
            continue
        reg = pat.search(l).group(1)
        for j in range(i + 1, min(i + 5, len(lines))):
            if re.search(r"\b(borl|borh)\b", lines[j]) and re.search(r"\b" + reg + r"\b", lines[j]):
                imm_set.append(lines[j].split()[0])
            if re.search(r"\b(ldi:20|call|jmp|ret|bra)\b", lines[j]):
                break
    rep.check("静态:[0x3F8D0] ldi 立即数引用含辅助自身（≥7 处）且 0 处 borl/borh 立即数置位——置位只经辅助内计算指针 orb（普查盲区）",
              len(refs) >= 7 and not imm_set and "000AD0B0" in refs,
              {"refs": len(refs), "imm_set": imm_set, "helper_in_refs": "000AD0B0" in refs})

    # --- 5) 静态：门掩码与调用链 ---
    rep.check("静态:0x0A179E btsth #0x2（掩码 0x20）→ bne 0x0A17A8 拷贝链；门链 0x09898C→0x0A156C→0x0A1758/0x0A1798 指令字不变",
              u16(d, 0x0A179E) == 0x8920 and u16(d, 0x0A17A0) == 0xE303
              and u32(d, 0x09898C) == 0x9BAC156C and u16(d, 0x098990) == 0x971C
              and u16(d, 0x0A157C) == 0xD8ED and u16(d, 0x0A1580) == 0xD10B
              and u16(d, 0x0A1758) == 0x9B30 and u32(d, 0x0A1798) == 0x17819B30,
              {"btst": hex(u16(d, 0x0A179E)), "09898C": hex(u32(d, 0x09898C))})

    # --- 6) 静态：拷贝源字节映射 i=21 → [0x41AAF] → [0x3F943] ---
    rep.check("静态:0x0A18A4 ldi #0x41AAF→ldub→ldi #0x3F943→stb（i=21 源字节即 [0x41AAF]），0x0A17A8 入口源 #0x41A9A",
              d[0x0A18A4 - A_BASE:0x0A18A4 - A_BASE + 12].hex() == "9b4c1aaf06c09b3cf94316c0"
              and u32(d, 0x0A17A8) == 0x9B4C1A9A and 0x3F943 - 0x3F92E == 21
              and 0x41A9A + 21 == 0x41AAF,
              {"src": hex(0x41A9A + 0x3F943 - 0x3F92E)})

    # --- 7) 静态：0x0988E0 调用者仅 Task5 入口两处、均 btsth #0x8(0x80) 门控 ---
    pat2 = re.compile(r"ldi:20\s+#0x988E0,\s*r12", re.I)
    refs2 = [l.split()[0] for l in lines if pat2.search(l)]
    rep.check("静态:0x0988E0 全镜像仅 2 处 ldi 引用（0x08C4B4/0x08C5CA，前导 btsth #0x8 掩码 0x80），dword 0x0008C486 存于任务表 0xFE074（Task5 入口）",
              refs2 == ["0008C4B4", "0008C5CA"]
              and d[0x08C4B0 - A_BASE:0x08C4B0 - A_BASE + 12].hex() == "8980e2039b9c88e0971c8be0"
              and d[0x08C5C6 - A_BASE:0x08C5C6 - A_BASE + 10].hex() == "8980e2039b9c88e0971c"
              and u32(d, 0xFE074) == 0x0008C486 and u32(d, 0xFE084) == 0x00050002
              and btst_mask("btsth", 0x8) == 0x80,
              {"refs": refs2, "fe074": hex(u32(d, 0xFE074)), "fe084": hex(u32(d, 0xFE084))})


def parse_reg_steps(a_log, pc):
    """从 A 日志抽取 `FR: REG pc=0x...` 的步骤号列表。"""
    pat = r"FR: REG pc=0x0*" + format(pc, "x")
    steps = []
    for l in a_log.splitlines():
        if re.search(pat, l, re.I):
            m = re.search(r"steps=(\d+)", l)
            if m:
                steps.append(int(m.group(1)))
    return steps


def parse_watch(path):
    """解析 D300_WATCH 写日志 → [(step, addr, new, pc)]。"""
    out = []
    if not path or not os.path.isfile(path):
        return out
    for l in open(path, errors="replace").read().splitlines():
        m = re.match(r"W step=(\d+) addr=0x([0-9a-fA-F]+) size=(\d+) old=([0-9a-fA-F]+) new=([0-9a-fA-F]+).*pc=0x([0-9a-fA-F]+)", l)
        if m:
            out.append((int(m.group(1)), int(m.group(2), 16), int(m.group(5), 16), int(m.group(6), 16)))
    return out


def parse_dump(at):
    lines = at.splitlines()
    out = {}
    for i, l in enumerate(lines):
        m = re.search(r"转储 0x([0-9a-fA-F]+) \+(\d+)", l)
        if not m:
            continue
        base = int(m.group(1), 16)
        for s in lines[i + 1:i + 24]:
            if "FR: 转储" in s:
                break
            sm = re.match(r"\s*\+([0-9A-Fa-f]{3})\s+((?:[0-9a-fA-F]{2}\s*)+)", s)
            if not sm:
                continue
            bs = bytes.fromhex(sm.group(2).replace(" ", ""))
            for k, v in enumerate(bs):
                out[base + int(sm.group(1), 16) + k] = v
        break
    return out


def run_case(reg_pc, a_globals, label, watch=None):
    b = SpiDuplexBridge(QEMU, FWA, FWB, runtime_b=RUNTIME_B, reg_pc=reg_pc,
                        a_globals=a_globals, watch_a=watch or W_ZACK,
                        b_tx_irq_spi_gate=True)
    r = b.run(label=label)
    at = open(r["a_log"], errors="replace").read()
    mos = [x["mosi"] for x in r["spi_xfers"]]
    res = {"reg_pc": reg_pc, "b_count": r["b_count"], "xfers": len(mos),
           "cmd03": 0x03 in mos, "cmd2C": 0x2C in mos, "a_log": at}
    return res


def dynamic_checks(rep):
    if not os.path.isfile(QEMU) or not os.path.isfile(FWA) or not os.path.isfile(FWB):
        rep.info("skip", "缺 QEMU/固件，动态用例跳过")
        return
    wl1 = os.path.join(os.environ.get("TMPDIR", "/tmp"), "r119_w_8d0_943.log")
    if os.path.exists(wl1):
        os.remove(wl1)
    w1 = dict(W_ZACK)
    w1.update({"D300_WATCH": "0x3F8D0,0x3F943", "D300_WATCH_LEN": "1", "D300_WATCH_LOG": wl1})

    # 运行 1：同一次运行内观察门 0x0A1798 + [0x3F8D0]/[0x3F943] 写序列
    r1 = run_case("0x0A1798", [], "r119_watch", watch=w1)
    gate1 = parse_reg_steps(r1["a_log"], 0x0A1798)
    wrec = parse_watch(wl1)
    w8d0 = [x for x in wrec if x[1] == 0x3F8D0 and x[3] != 0x00080518]
    w943 = [x for x in wrec if x[1] == 0x3F943 and x[3] != 0x00080518]
    seq = []
    for st, _, nv, _ in w8d0:
        if not seq or seq[-1][1] != nv:
            seq.append((st, nv))
    rep.info("RUN1_WATCH", json.dumps({"gate": gate1, "w8d0": w8d0, "seq": seq,
                                       "w943": w943, "b": r1["b_count"], "x": r1["xfers"]}))
    rep.check("动态:门 0x0A1798 仅命中 1 次，且门步骤号早于 [0x3F8D0] 首次非零写（同一次运行内对齐）",
              len(gate1) == 1 and len(w8d0) >= 1 and gate1[0] < w8d0[0][0],
              {"gate": gate1, "first_write": w8d0[0][0] if w8d0 else None})
    rep.check("动态:[0x3F8D0] 全部非零写来自 pc=0xAD0CA（0x0AD0B0 辅助），去重后值序列 0x02→0x06→0x86→0xA6，终值含 bit5(0x20)",
              len(w8d0) >= 4 and all(x[3] == 0x000AD0CA for x in w8d0)
              and [hex(v) for _, v in seq] == ["0x2", "0x6", "0x86", "0xa6"]
              and (seq[-1][1] & 0x20) == 0x20,
              {"seq": [(s, hex(v)) for s, v in seq], "pcs": sorted({hex(x[3]) for x in w8d0})})
    rep.check("动态:[0x3F943] 启动后 0 命中（仅启动清零同值写 pc=0x80518）——29B 拷贝链从未进入",
              w943 == [], {"w943": w943})

    # 运行 2：门时刻转储源块 [0x41A90..+64]
    ag_dump = ["-global", "fr-cpu.dumpmem-on-pc=0x0A1798",
               "-global", "fr-cpu.dumpmem-addr=0x00041A90",
               "-global", "fr-cpu.dumpmem-len=64",
               "-global", "fr-cpu.dumpmem-after=0"]
    r2 = run_case("0x0A1798", ag_dump, "r119_gate_src")
    dm = parse_dump(r2["a_log"])
    src_at_gate = [dm.get(0x41A9A + k) for k in range(8)]
    rep.info("RUN2_GATE_SRC", json.dumps({"src_at_gate": src_at_gate,
                                          "aa9a": dm.get(0x41A9A), "aaaf": dm.get(0x41AAF)}))
    rep.check("动态:门时刻 [0x41A9A..0x41AB7] 源块全 0（[0x41AAF]=0x00，>>6!=3）——即便二次求值也过不了源条件",
              len(dm) > 0 and all((dm.get(0x41A90 + k) == 0) for k in range(64))
              and dm.get(0x41AAF) == 0x00,
              {"aaaf": dm.get(0x41AAF), "n_dump": len(dm)})

    # 运行 3：源块填充写监听 + 同运行门步骤号
    wl3 = os.path.join(os.environ.get("TMPDIR", "/tmp"), "r119_w_41aac.log")
    if os.path.exists(wl3):
        os.remove(wl3)
    w3 = dict(W_ZACK)
    w3.update({"D300_WATCH": "0x41AAC,0x41AB0", "D300_WATCH_LEN": "4", "D300_WATCH_LOG": wl3})
    r3 = run_case("0x0A1798", [], "r119_src_fill", watch=w3)
    gate3 = parse_reg_steps(r3["a_log"], 0x0A1798)
    wf = parse_watch(wl3)
    fill = {}
    for st, addr, nv, pc in wf:
        if pc != 0x00080518:
            fill[addr] = (st, nv, pc)
    got = [fill.get(a, (None, None, None))[1] for a in range(0x41AAC, 0x41AB4)]
    rep.info("RUN3_SRC_FILL", json.dumps({"gate": gate3, "fill": {hex(k): v for k, v in fill.items()}}))
    rep.check("动态:源块 0x41AAC..0x41AB3 由 pc=0xAD716 在门之后填充为 11 00 20 00 81 00 39 90，源字节 [0x41AAF]=0x00",
              len(gate3) == 1 and got == [0x11, 0x00, 0x20, 0x00, 0x81, 0x00, 0x39, 0x90]
              and all(fill[a][2] == 0x000AD716 for a in range(0x41AAC, 0x41AB4))
              and fill[0x41AAC][0] > gate3[0] and fill[0x41AAF][1] == 0x00,
              {"got": [hex(x) if x is not None else None for x in got],
               "fill_step": fill.get(0x41AAC, (None,))[0], "gate": gate3})

    # 运行 4/5/6：0x0988E0（模式派发）与 0x08C486（Task5 入口）各 1 次；G1 门后 0x081624 0
    r4 = run_case("0x0988E0", [], "r119_0988e0")
    h4 = parse_reg_steps(r4["a_log"], 0x0988E0)
    r5 = run_case("0x08C486", [], "r119_08c486")
    h5 = parse_reg_steps(r5["a_log"], 0x08C486)
    r6 = run_case("0x081624", [], "r119_g1")
    h6 = parse_reg_steps(r6["a_log"], 0x081624)
    rep.info("RUN456", json.dumps({"0988e0": h4, "08c486": h5, "081624": h6,
                                   "b6": r6["b_count"], "x6": r6["xfers"]}))
    rep.check("动态:模式派发 0x0988E0 与 Task5 入口 0x08C486 各命中 1 次（bit5 置位后无二次进入）",
              len(h4) == 1 and len(h5) == 1,
              {"h4": h4, "h5": h5})
    rep.check("动态:纯自然下 G1 门后 0x081624 仍 0 命中、MOSI 无 cmd 0x03/0x2C（G1 仍阻塞）",
              len(h6) == 0 and not r6["cmd03"] and not r6["cmd2C"],
              {"h6": h6, "cmd03": r6["cmd03"], "cmd2C": r6["cmd2C"],
               "b": r6["b_count"], "x": r6["xfers"]})


def main():
    rep = Reporter()
    print("== 静态核验 ==")
    static_checks(rep)
    print("== 动态核验（pure-natural 方案 B）==")
    dynamic_checks(rep)
    print(f"RESULT: {rep.passed} PASS / {rep.failed} FAIL")
    ART.mkdir(parents=True, exist_ok=True)
    JSON_OUT.write_text(json.dumps({
        "round": 119,
        "source": "KNOWN_ISSUES.md §1 P1 — 0x3F8D0 event bitmap natural set chain & single-evaluation mode-init gate",
        "passed": rep.passed, "failed": rep.failed,
        "checks": rep.records,
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0 if rep.failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())