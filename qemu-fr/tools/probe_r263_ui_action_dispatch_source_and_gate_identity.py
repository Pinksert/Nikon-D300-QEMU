#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r263_ui_action_dispatch_source_and_gate_identity.py — Round 263 (P1 §1).

子缺口（承接 R262 报告结尾“下一步①”，不重复 R262 的 RX 契约/bit14 链）：
审计 R262 的表 `0x272488` 项 `(1,0x6075,1/3)` 的真实派发源与
`0x9F5BCF40`/`0x9F5BDA70` 指针等式门身份。本轮修正三点：
1) `0x272488` 不是独立表，而是 boot 从 ROM `0x26F534` 整块复制到 SDRAM
   `0x9F5AF7D8`（长度 `0x11C48`）的 1290 项大动作表中的索引 914 段；运行时
   `0x272488 -> 0x9F5B272C`，代码只直接引用 `0x9F5AFC54` 基址。
2) 4 个目标表项（idx 960/961/974/975）在复制资源块内恰好由两个 2 行 UI
   context 的行表引用：C1 `0x9F5BCF20`（screen 267，行表 `0x9F5BCF40`，
   row0=975→`0x21CB2C`、row1=974→`0x21CB2C`）与 C2 `0x9F5BDA50`
   （screen 261，行表 `0x9F5BDA70`，row0=960→`0x248D66`、row1=961→`0x248D66`）。
3) `0x9F5BCF40`/`0x9F5BDA70` 不是 context 对象基址，而是各自 context 的
   行描述符表基址（`C+0x1C`）；两包装函数按
   `rowptr = u32[C+0x1C] + ((extsh(u16[C+0x0E]) + extsh(u16[C+0x0C])) << 4)`
   与目标行表基址做指针等式比较：仅当 C 为其 context 且 S==0（row0）时
   通过比较并调用 `0x17AC50`；row1（S==1）被 `bne` 短路。

取证纪律：
- 不改 C/H 模型、不新增环境变量、不写客户机 RAM、不注入 IRQ/flag/假帧。
- 静态只读 `data/B3000111.bin`；真实 QEMU 动态部分仅 B-only 启动：
  * HMP `pmemsave` 只读导出复制后 SDRAM，逐字节对照 ROM；
  * `-d unimp -D` + `stw`/`reglog` 观测自然 B 启动（两轮重复），
    附加 boot PC `0x40384` reglog 正对照证明观测管線本身有效。
- 本轮为纯只读取证：未自然打通 P1，未写 RAM/IRQ/帧/合成中断。

退出码：0 全 PASS；1 有 FAIL；2 环境缺失。
"""
import json
import os
import re
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = Path(os.path.dirname(os.path.dirname(HERE)))
sys.path.insert(0, os.path.join(REPO, "emu"))
sys.path.insert(0, HERE)

import fr_dis  # noqa: E402

QEMU = os.environ.get("QEMU", str(Path.home() / "qemu" / "build-fr" / "qemu-system-fr"))
FWB = str(REPO / "data" / "B3000111.bin")

ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r263_ui_action_dispatch_source_and_gate_identity"
JSON_OUT = ART / "r263_ui_action_dispatch_source_and_gate_identity.json"

B_BASE = 0x40000
BLOB_ROM = 0x26F534
BLOB_RAM = 0x9F5AF7D8
BLOB_LEN = 0x11C48
TAB_ROM = 0x26F9B0
TAB_RAM = 0x9F5AFC54
TAB_N = 1290
TAB_SIZE = 12
SCR_ROM = 0x273628
SCR_RAM = 0x9F5B38CC
TARGET_IDX = (960, 961, 974, 975)
TARGET_IDX_SET = set(TARGET_IDX)
R262_SEG_ROM = 0x272488
R262_SEG_RAM = 0x9F5B272C
R262_SEG_LEN = 80 * 12
C1 = 0x9F5BCF20
C1_ROW = 0x9F5BCF40
C1_SCREEN = 267
C1_WRAP = 0x21CB2C
C2 = 0x9F5BDA50
C2_ROW = 0x9F5BDA70
C2_SCREEN = 261
C2_WRAP = 0x248D66
CALLBACK = 0x17AC50
NATURAL_C = 0x9F5A3118
STW_RE = re.compile(
    r"FR-STW: pc=0x([0-9a-fA-F]+) addr=0x([0-9a-fA-F]+) size=(\d+) "
    r"old=0x([0-9a-fA-F]+) new=0x([0-9a-fA-F]+) steps=(\d+)"
)
REG_FULL_RE = re.compile(r"FR: REG pc=0x([0-9a-fA-F]+).*?steps=(\d+)")


class Rep:
    def __init__(self):
        self.checks = []
        self.static = {}
        self.pure = {}
        self.dynamic = {}

    def check(self, name, ok, detail=None):
        self.checks.append({"name": name, "ok": bool(ok), "detail": detail})
        print("[%s] %s" % ("PASS" if ok else "FAIL", name), flush=True)


rep = Rep()


def u16(b, off):
    return struct.unpack_from(">H", b, off)[0]


def u32(b, off):
    return struct.unpack_from(">I", b, off)[0]


def s16(v):
    v &= 0xFFFF
    return v - 0x10000 if v & 0x8000 else v


def insns(rom, lo, hi):
    out = {}
    for line in fr_dis.disasm_addr(rom, lo, hi, B_BASE):
        parts = line.lower().split(None, 2)
        if len(parts) >= 3:
            try:
                out[int(parts[0], 16)] = " ".join(parts[2].split())
            except ValueError:
                continue
    return out


def has(d, pc, *needles):
    text = d.get(pc, "")
    return all(" ".join(n.lower().split()) in text for n in needles)


def rom_to_ram(addr):
    return BLOB_RAM + (addr - BLOB_ROM)


def ram_to_rom(addr):
    return BLOB_ROM + (addr - BLOB_RAM)


def scan_contexts(blob, base_ram):
    """复现 P1 资源块内静态 UI context 扫描条件（4B 对齐、布局过滤、行表在块内）。"""
    out = []
    for off in range(0, len(blob) - 0x20 + 1, 4):
        if u16(blob, off + 2) != 0xFFFF:
            continue
        n = u16(blob, off + 8)
        if n != u16(blob, off + 0x0A):
            continue
        if u32(blob, off + 0x0C) != 0:
            continue
        rt = u32(blob, off + 0x1C)
        if not (base_ram <= rt < base_ram + len(blob)) or ((rt - base_ram) % 4) != 0:
            continue
        ro = rt - base_ram
        if n == 0 or ro + n * 16 > len(blob):
            continue
        rows = [u16(blob, ro + i * 16 + 0x0A) for i in range(n)]
        out.append({
            "ram": base_ram + off, "rom": ram_to_rom(base_ram + off), "n": n,
            "rows": rows, "rowbase": rt, "screen": u32(blob, off + 0x10),
            "c0c": u16(blob, off + 0x0C), "c0e": u16(blob, off + 0x0E),
        })
    return out


def row_gate(c_rowbase, c0c, c0e, target):
    """包装函数指针等式门：C 的 rowptr == target（只依赖 C 字段与目标常量）。"""
    s = s16(c0c) + s16(c0e)
    rowptr = (c_rowbase + (s << 4)) & 0xFFFFFFFF
    return s, rowptr, rowptr == target


def action_route(rom, idx):
    a = TAB_ROM + idx * TAB_SIZE
    o = a - B_BASE
    return {
        "idx": idx, "rom": a, "ram": TAB_RAM + (a - TAB_ROM),
        "category": u16(rom, o), "action": u16(rom, o + 2), "flag": u16(rom, o + 4),
        "reserved": u16(rom, o + 6), "handler": u32(rom, o + 8),
    }


def screen_route(rom, idx):
    a = SCR_ROM + idx * 12
    o = a - B_BASE
    return {
        "idx": idx, "rom": a, "ram": SCR_RAM + (a - SCR_ROM),
        "flags": u32(rom, o), "init": u32(rom, o + 4), "step": u32(rom, o + 8),
    }


def static_checks():
    rom = Path(FWB).read_bytes()
    blob = rom[BLOB_ROM - B_BASE:BLOB_ROM - B_BASE + BLOB_LEN]
    d_boot = insns(rom, 0x403C2, 0x403E8)
    d_c1 = insns(rom, 0x21CB2C, 0x21CBE8)
    d_c2 = insns(rom, 0x248D66, 0x248E0E)

    rep.static["boot_copy"] = {
        "len_load": hex(0x11C48), "src": hex(0x26F534), "dst": hex(0x9F5AF7D8),
        "store_pcs": [0x403DC, 0x403E4],
        "ram_range": [hex(BLOB_RAM), hex(BLOB_RAM + BLOB_LEN)],
        "rom_range": [hex(BLOB_ROM), hex(BLOB_ROM + BLOB_LEN)],
        "ok": has(d_boot, 0x403C2, "ldi:32 #0x11c48, r13")
        and has(d_boot, 0x403CC, "ldi:32 #0x26f534, r1")
        and has(d_boot, 0x403D2, "ldi:32 #0x9f5af7d8, r0")
        and has(d_boot, 0x403DC, "st r0, r12")
        and has(d_boot, 0x403E4, "st r0, r12"),
    }
    rep.check("S1 boot copy ROM->SDRAM mapping anchors", rep.static["boot_copy"]["ok"])

    big_ok = len(blob) == BLOB_LEN
    base = action_route(rom, 0)
    tail = action_route(rom, TAB_N - 1)
    big_ok = big_ok and base["category"] == 1 and base["handler"] == 0x23CA5A
    big_ok = big_ok and tail["rom"] == 0x27361C and tail["ram"] == 0x9F5B38C0
    big_ok = big_ok and TAB_RAM + TAB_N * TAB_SIZE == SCR_RAM
    big_ok = big_ok and rom_to_ram(R262_SEG_ROM) == R262_SEG_RAM
    big_ok = big_ok and ram_to_rom(R262_SEG_RAM) == R262_SEG_ROM
    seg_ok = rom[R262_SEG_ROM - B_BASE:R262_SEG_ROM - B_BASE + R262_SEG_LEN] == \
        blob[R262_SEG_RAM - BLOB_RAM:R262_SEG_RAM - BLOB_RAM + R262_SEG_LEN]
    ref_counts = {
        "0x272488": rom.count(struct.pack(">I", 0x272488)),
        "0x9F5B272C": rom.count(struct.pack(">I", 0x9F5B272C)),
        "0x9F5AFC54": rom.count(struct.pack(">I", 0x9F5AFC54)),
    }
    rep.static["table_relocation"] = {
        "table_entries": TAB_N, "table_rom": [hex(TAB_ROM), hex(TAB_ROM + TAB_N * TAB_SIZE)],
        "table_ram": [hex(TAB_RAM), hex(SCR_RAM)], "seg_idx_start": (R262_SEG_ROM - TAB_ROM) // TAB_SIZE,
        "seg_idx_end": (R262_SEG_ROM + R262_SEG_LEN - TAB_ROM) // TAB_SIZE - 1,
        "seg_bytes_equal": seg_ok, "ref_counts": ref_counts,
    }
    rep.check("S2 big table 1290x12 and 0x272488 segment relocation",
              big_ok and seg_ok and ref_counts["0x272488"] == 0
              and ref_counts["0x9F5B272C"] == 0 and ref_counts["0x9F5AFC54"] > 0,
              rep.static["table_relocation"])

    routes = [action_route(rom, i) for i in TARGET_IDX]
    exp_f2 = {960: 3, 961: 1, 974: 1, 975: 3}
    exp_h = {960: C2_WRAP, 961: C2_WRAP, 974: C1_WRAP, 975: C1_WRAP}
    routes_ok = all(r["category"] == 1 and r["action"] == 0x6075 and r["flag"] == exp_f2[r["idx"]]
                    and r["reserved"] == 0 and r["handler"] == exp_h[r["idx"]] for r in routes)
    rep.static["target_actions"] = routes
    rep.check("S3 four target actions (1,0x6075,1/3) map to wrappers",
              routes_ok and [r["idx"] for r in routes] == list(TARGET_IDX))

    ctxs = scan_contexts(blob, BLOB_RAM)
    hits = [c for c in ctxs if TARGET_IDX_SET & set(c["rows"])]
    hit_by_pc = {c["ram"]: c for c in hits}
    c1 = hit_by_pc.get(C1)
    c2 = hit_by_pc.get(C2)
    c1_row_values = [u16(blob, C1_ROW - BLOB_RAM + i * 16 + 0x0A) for i in range(2)]
    c2_row_values = [u16(blob, C2_ROW - BLOB_RAM + i * 16 + 0x0A) for i in range(2)]
    ctx_ok = (
        len(ctxs) == 187 and len(hits) == 2
        and c1 is not None and c2 is not None
        and c1["rom"] == 0x27CC7C and c1["screen"] == C1_SCREEN and c1["rowbase"] == C1_ROW
        and c1["rows"] == [975, 974] and c1_row_values == [975, 974]
        and c2["rom"] == 0x27D7AC and c2["screen"] == C2_SCREEN and c2["rowbase"] == C2_ROW
        and c2["rows"] == [960, 961] and c2_row_values == [960, 961]
        and u32(blob, C1 - BLOB_RAM + 0x10) == 0x10B
        and u32(blob, C2 - BLOB_RAM + 0x10) == 0x105
    )
    rep.static["context_scan"] = {
        "valid_contexts": len(ctxs), "hits": [
            {"ram": hex(c["ram"]), "rom": hex(c["rom"]), "screen": c["screen"],
             "rowbase": hex(c["rowbase"]), "rows": c["rows"]} for c in hits],
        "c1_rows_raw": c1_row_values, "c2_rows_raw": c2_row_values,
    }
    rep.check("S4 static resource scan finds exactly two 2-row UI contexts", ctx_ok)

    neg = [c for c in ctxs if 0x24A4E6 in
           [action_route(rom, r)["handler"] for r in c["rows"]]]
    dialog_base = 0x9F5BDD50
    dialog_rows = [u16(blob, dialog_base - BLOB_RAM + i * 16 + 0x0A) for i in range(10)]
    rep.static["negative_context"] = {
        "context": "0x9F5BDD30", "screen": 0xD8, "rowbase": hex(dialog_base),
        "sample_rows": dialog_rows,
        "handlers": sorted({hex(action_route(rom, r)["handler"]) for r in dialog_rows}),
    }
    rep.check("S5 negative UI context (screen 216) does not hit target wrappers",
              dialog_rows == list(range(879, 889))
              and all(action_route(rom, r)["handler"] == 0x24A4E6 for r in dialog_rows)
              and len(neg) == 1 and neg[0]["ram"] == 0x9F5BDD30)

    scr261 = screen_route(rom, C2_SCREEN)
    scr267 = screen_route(rom, C1_SCREEN)
    scr_ok = (
        scr261["flags"] == 0xC0000000 and scr261["init"] == 0x24895E
        and scr261["step"] == 0x248980
        and scr267["flags"] == 0xC0000000 and scr267["init"] == 0x21C752
        and scr267["step"] == 0x21C774
        and rom_to_ram(scr261["rom"]) == 0x9F5B4508
        and rom_to_ram(scr267["rom"]) == 0x9F5B4550
    )
    rep.static["screen_entries"] = {"261": scr261, "267": scr267}
    rep.check("S6 screen method entries 261/267 match static screens", scr_ok)

    gate_ok = (
        has(d_c1, 0x21CB5E, "ldi:32 #0x9f5bcf40, r1")
        and has(d_c1, 0x21CB64, "cmp r1, r0") and has(d_c1, 0x21CB66, "bne")
        and has(d_c1, 0x21CBC6, "ldi:32 #0x17ac50, r12")
        and has(d_c1, 0x21CBCC, "call r12")
        and has(d_c2, 0x248D92, "ldi:32 #0x9f5bda70, r1")
        and has(d_c2, 0x248D98, "cmp r1, r0") and has(d_c2, 0x248D9A, "bne")
        and has(d_c2, 0x248E06, "ldi:32 #0x17ac50, r12")
        and has(d_c2, 0x248E0C, "call r12")
    )
    rep.static["wrapper_gates"] = {
        "0x21CB2C": {"compare_ldi": 0x21CB5E, "cmp": 0x21CB64, "bne": 0x21CB66,
                      "bne_target": 0x21CB68 + 128, "callback_call": 0x21CBCC,
                      "callback_ldi": 0x21CBC6},
        "0x248D66": {"compare_ldi": 0x248D92, "cmp": 0x248D98, "bne": 0x248D9A,
                      "bne_target": 0x248D9C + 114, "callback_call": 0x248E0C,
                      "callback_ldi": 0x248E06},
    }
    rep.check("S7 wrapper pointer-equality gates and callback call sites", gate_ok)

    # Pure-function rows: formulas, identity, non-tautology, dispatch table.
    c1_fields = (u32(blob, C1 - BLOB_RAM + 0x1C), u16(blob, C1 - BLOB_RAM + 0x0C),
                 u16(blob, C1 - BLOB_RAM + 0x0E))
    c2_fields = (u32(blob, C2 - BLOB_RAM + 0x1C), u16(blob, C2 - BLOB_RAM + 0x0C),
                 u16(blob, C2 - BLOB_RAM + 0x0E))

    def gate_for_row(c, target, row_i):
        rb, c0c, c0e = c
        return row_gate(rb, c0c, (c0e + row_i) & 0xFFFF, target)

    # Enumerate every 16-bit pair with signed sum zero (65536) plus non-zero edges.
    zero_mismatch = 0
    for a in range(0x10000):
        if a == 0x8000:
            continue
        b = (-s16(a)) & 0xFFFF
        s = s16(a) + s16(b)
        if s != 0 or ((C1_ROW + (s << 4)) & 0xFFFFFFFF) != C1_ROW:
            zero_mismatch += 1
    edge_pairs = [
        (0x0000, 0x0000, True), (0xFFFF, 0x0001, True), (0xFFFF, 0xFFFF, False),
        (0x0001, 0x0000, False), (0x8000, 0x0000, False), (0x7FFF, 0x0001, False),
    ]
    edge_ok = all((row_gate(C1_ROW, a, b, C1_ROW)[0] == (s16(a) + s16(b)))
                  and (row_gate(C1_ROW, a, b, C1_ROW)[2] is exp)
                  for a, b, exp in edge_pairs)

    gate_matrix = []
    for name, c, target, rows in (
        ("C1/screen267", c1_fields, C1_ROW, [975, 974]),
        ("C2/screen261", c2_fields, C2_ROW, [960, 961]),
    ):
        for ri, idx in enumerate(rows):
            s, rowptr, passed = gate_for_row(c, target, ri)
            gate_matrix.append({
                "context": name, "row": ri, "action_idx": idx,
                "handler": hex(exp_h[idx]), "s": s, "rowptr": hex(rowptr),
                "target": hex(target), "gate_pass": passed,
            })
    gate_truth = [g["gate_pass"] for g in gate_matrix]
    # Different context's rowbase must fail; row1 must fail; row0 must pass.
    cross_fails = 0
    for a in range(0x10000):
        if row_gate(C2_ROW, a & 0xFFFF, ((-s16(a)) & 0xFFFF), C1_ROW)[2]:
            cross_fails += 1
    neg_ctx = 0x9F5BDD50
    neg_rows = [row_gate(neg_ctx, 0, 0, C1_ROW)[2], row_gate(neg_ctx, 0, 0, C2_ROW)[2]]

    context_rowbases = [c["rowbase"] for c in ctxs]
    unique_rb_ok = (context_rowbases.count(C1_ROW) == 1
                    and context_rowbases.count(C2_ROW) == 1)
    pure_ok = (
        zero_mismatch == 0 and edge_ok and cross_fails == 0 and not any(neg_rows)
        and gate_truth == [True, False, True, False]
        and unique_rb_ok and gate_matrix[0]["s"] == 0 and gate_matrix[1]["s"] == 1
        and gate_matrix[2]["s"] == 0 and gate_matrix[3]["s"] == 1
    )
    rep.pure["gate"] = {
        "zero_sum_vectors": 65535, "zero_mismatch": zero_mismatch,
        "edge_pairs_ok": edge_ok, "cross_context_vectors": 65536,
        "cross_context_false_positive": cross_fails,
        "negative_context_gate": neg_rows,
        "rowbase_uniqueness": {"C1": context_rowbases.count(C1_ROW),
                               "C2": context_rowbases.count(C2_ROW)},
        "matrix": gate_matrix,
    }
    rep.check("P1 rowptr formula + 65535 zero-sum vectors + cross-context negatives",
              pure_ok)

    dispatch = []
    for name, c, target, rows in (
        ("C1/screen267", c1_fields, C1_ROW, [975, 974]),
        ("C2/screen261", c2_fields, C2_ROW, [960, 961]),
    ):
        for ri, idx in enumerate(rows):
            ar = action_route(rom, idx)
            s, rowptr, passed = gate_for_row(c, target, ri)
            dispatch.append({"context": name, "row": ri, "idx": idx,
                             "flag": ar["flag"], "handler": hex(ar["handler"]),
                             "gate_pass": passed})
    pass_f2 = sorted({d["flag"] for d in dispatch if d["gate_pass"]})
    fail_f2 = sorted({d["flag"] for d in dispatch if not d["gate_pass"]})
    neg_dispatch = [action_route(rom, r)["handler"] for r in dialog_rows]
    p2_ok = (
        len(dispatch) == 4
        and [d["idx"] for d in dispatch] == [975, 974, 960, 961]
        and pass_f2 == [3] and fail_f2 == [1]
        and set(neg_dispatch) == {0x24A4E6}
        and 0x24A4E6 not in (C1_WRAP, C2_WRAP)
    )
    rep.pure["dispatch"] = {"rows": dispatch, "pass_f2": pass_f2, "fail_f2": fail_f2,
                            "negative_dialog_handlers": sorted({hex(h) for h in neg_dispatch})}
    rep.check("P2 dispatch: row0(f2=3) passes gate, row1(f2=1) fails", p2_ok)

    # Identity: table base fields are row descriptor table base, not object base.
    ident_ok = (
        c1_fields[0] == C1_ROW and c2_fields[0] == C2_ROW
        and c1_fields[1:] == (0, 0) and c2_fields[1:] == (0, 0)
        and C1_ROW != C1 and C2_ROW != C2
        and action_route(rom, 975)["flag"] == 3 and action_route(rom, 960)["flag"] == 3
    )
    rep.pure["identity"] = {"C1": hex(C1), "C1_rowbase": hex(c1_fields[0]),
                            "C2": hex(C2), "C2_rowbase": hex(c2_fields[0])}
    rep.check("P3 identity: compared pointers are context+0x1C row table bases", ident_ok)


def qemu_monitor_boot_dump(tmpdir):
    sock = os.path.join(tmpdir, "mon.sock")
    log = os.path.join(tmpdir, "boot.log")
    env = os.environ.copy()
    env.update({"D300_DISPATCH": "1", "D300_EVT": "1", "D300_DONE": "1"})
    args = [
        QEMU, "-M", "d300-b", "-bios", FWB, "-display", "none", "-serial", "none",
        "-monitor", "unix:%s,server,nowait" % sock,
        "-D", log, "-d", "unimp",
        "-global", "fr-cpu.reglog-on-pc=0x40384",
        "-global", "fr-cpu.reglog-max=16",
    ]
    p = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         env=env, cwd=tmpdir)
    conn = None
    try:
        deadline = time.time() + 8.0
        while time.time() < deadline and not os.path.exists(sock):
            time.sleep(0.05)
        if not os.path.exists(sock):
            raise OSError("monitor socket not created")
        conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        conn.settimeout(0.2)
        while True:
            try:
                conn.connect(sock)
                break
            except OSError:
                if time.time() > deadline:
                    raise
                time.sleep(0.05)
        time.sleep(2.0)

        def read_prompt():
            buf = b""
            end = time.time() + 6.0
            while time.time() < end:
                try:
                    d = conn.recv(4096)
                except socket.timeout:
                    continue
                if not d:
                    break
                buf += d
                if b"(qemu)" in buf.replace(b"\r", b"\n"):
                    return buf
            return buf

        transcript = [read_prompt()]
        dumps = [
            ("tab.bin", R262_SEG_RAM, R262_SEG_LEN),
            ("big.bin", TAB_RAM, 12),
            ("c1.bin", C1, 0x40),
            ("c2.bin", C2, 0x40),
        ]
        for fname, addr, n in dumps:
            cmd = 'pmemsave 0x%X %d "%s"\n' % (addr, n, fname)
            conn.sendall(cmd.encode("ascii"))
            transcript.append(read_prompt())
            fpath = Path(tmpdir) / fname
            fend = time.time() + 3.0
            while time.time() < fend and not fpath.exists():
                time.sleep(0.02)
    finally:
        if conn is not None:
            conn.close()
        p.terminate()
        try:
            p.wait(timeout=6)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait(timeout=6)
    out = {}
    for fname, addr, n in dumps:
        out[fname] = (Path(tmpdir) / fname).read_bytes()
    log_text = Path(log).read_text(encoding="utf-8", errors="replace") if os.path.exists(log) else ""
    return out, log_text


def qemu_natural_b(tmpdir, name, runtime, pcs, stw_addr, stw_len):
    log = os.path.join(tmpdir, name + ".log")
    env = os.environ.copy()
    env.update({"D300_DISPATCH": "1", "D300_EVT": "1", "D300_DONE": "1"})
    args = [QEMU, "-M", "d300-b", "-bios", FWB, "-display", "none", "-serial", "none",
            "-D", log, "-d", "unimp"]
    for i, pc in enumerate(pcs):
        key = "fr-cpu.reglog-on-pc" + ("" if i == 0 else str(i + 1))
        args += ["-global", "%s=0x%X" % (key, pc)]
    args += [
        "-global", "fr-cpu.reglog-max=2000000",
        "-global", "fr-cpu.stw-addr=0x%X" % stw_addr,
        "-global", "fr-cpu.stw-len=%d" % stw_len,
        "-global", "fr-cpu.stw-max=400000",
    ]
    p = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         env=env, cwd=tmpdir)
    try:
        time.sleep(runtime)
    finally:
        p.terminate()
        try:
            p.wait(timeout=6)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait(timeout=6)
    if not os.path.exists(log):
        return []
    return Path(log).read_text(encoding="utf-8", errors="replace").splitlines()


def parse_stw(lines, addr):
    rows = []
    for line in lines:
        m = STW_RE.search(line)
        if not m:
            continue
        a = int(m.group(2), 16)
        if addr <= a < addr + 4:
            rows.append({"pc": int(m.group(1), 16), "addr": a, "size": int(m.group(3)),
                         "old": int(m.group(4), 16), "new": int(m.group(5), 16),
                         "steps": int(m.group(6))})
    return rows


def parse_reg_pcs(lines):
    out = set()
    for line in lines:
        m = REG_FULL_RE.search(line)
        if m:
            out.add(int(m.group(1), 16))
    return out


def dynamic_checks():
    if not os.path.exists(QEMU) or not os.path.exists(FWB):
        print("SKIP/ENV-MISSING qemu or firmware not found", flush=True)
        sys.exit(2)
    import tempfile
    rom = Path(FWB).read_bytes()
    blob = rom[BLOB_ROM - B_BASE:BLOB_ROM - B_BASE + BLOB_LEN]
    with tempfile.TemporaryDirectory(prefix="r263_") as td:
        dumps, boot_log = qemu_monitor_boot_dump(td)
        checks = {}
        for fname, rom_addr, n in (
            ("tab.bin", R262_SEG_ROM, R262_SEG_LEN),
            ("big.bin", TAB_ROM, 12),
            ("c1.bin", ram_to_rom(C1), 0x40),
            ("c2.bin", ram_to_rom(C2), 0x40),
        ):
            r = rom[rom_addr - B_BASE:rom_addr - B_BASE + n]
            checks[fname] = {"equal": dumps[fname] == r, "len": len(dumps[fname]),
                             "rom_addr": hex(rom_addr)}
        rep.dynamic["boot_dump"] = {
            "regions": checks,
            "boot_pc_0x40384_reglog_hit": 0x40384 in parse_reg_pcs(boot_log.splitlines()),
            "boot_log_lines": len(boot_log.splitlines()),
        }
        d1_ok = all(v["equal"] and v["len"] == n for v, (_, _, n) in zip(
            checks.values(),
            (("tab.bin", R262_SEG_ROM, R262_SEG_LEN), ("big.bin", TAB_ROM, 12),
             ("c1.bin", ram_to_rom(C1), 0x40), ("c2.bin", ram_to_rom(C2), 0x40))))
        d1_ok = d1_ok and rep.dynamic["boot_dump"]["boot_pc_0x40384_reglog_hit"]
        rep.check("D1 QEMU boot: copied SDRAM matches ROM and reglog positive control",
                  d1_ok, rep.dynamic["boot_dump"])

        pcs = (C1_WRAP, C2_WRAP, 0x40384)
        nat_res = []
        for run_i in (1, 2):
            lines = qemu_natural_b(td, "nat%d" % run_i, 12.0, pcs, NATURAL_C, 4)
            rows = parse_stw(lines, NATURAL_C)
            logged = parse_reg_pcs(lines)
            nat_res.append({
                "run": run_i, "log_lines": len(lines), "stw_rows": rows,
                "reglog_pcs": sorted(hex(x) for x in logged),
            })
        ok_each = []
        for nr in nat_res:
            rows = nr["stw_rows"]
            ok_each.append(
                len(rows) >= 1 and all(r["new"] == 0 and r["pc"] == 0x40384 for r in rows)
                and nr["reglog_pcs"] == ["0x40384"]
                and len(rows) < 400000
            )
        rep.dynamic["natural_b"] = {"runs": nat_res, "observed_pcs": [hex(x) for x in pcs]}
        rep.check("D2 natural B 12s x2: [0x9F5A3118] only boot write 0; reglog boot hit but 0 wrapper hits",
                  all(ok_each), rep.dynamic["natural_b"])


def main():
    static_checks()
    dynamic_checks()
    n_pass = sum(1 for c in rep.checks if c["ok"])
    n_fail = len(rep.checks) - n_pass
    out = {
        "round": 263,
        "known_issues": "§一.1 P1 (R262 next-step ①)",
        "p1_status": "OPEN",
        "scope": "pure read-only evidence; no C/H change; no RAM/IRQ/frame injection",
        "static": rep.static,
        "pure": rep.pure,
        "dynamic": rep.dynamic,
        "checks": rep.checks,
        "summary": {"pass": n_pass, "fail": n_fail, "total": len(rep.checks)},
    }
    ART.mkdir(parents=True, exist_ok=True)
    JSON_OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n",
                        encoding="utf-8")
    print("RESULT: %d PASS / %d FAIL" % (n_pass, n_fail), flush=True)
    sys.exit(0 if n_fail == 0 else 1)


if __name__ == "__main__":
    main()
