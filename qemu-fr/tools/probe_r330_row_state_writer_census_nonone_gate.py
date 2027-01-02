#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r330_row_state_writer_census_nonone_gate.py — Round 330（P1 §一.3）

承接 R329 遗留的下一步缺口：`u16[row+0x28]` 为何停在 1、是否存在非 1
写者。本轮对 B 段固件做一次完整的行状态写者普查，并静态/纯函数/动态三
层闭合两个可变写者的门控：

- B 段行子系统共有 10 个 `sth` 写 `u16[row+0x28]` 的站点（通过 r13=0x28
  + 行基址 `0x8400 + row*0x50` provenance 扫描，r13 重赋值后不计）。
- 其中 8 个写常量 1：`0x1A2CF8/0x1A2D78/0x1A2DA8/0x1A2DC8/0x1A2DDA/
  0x1A2EEE/0x1A2EFC/0x1A3CB4`。
- 仅 2 个写变量：`0x1A2CEA`（`0x1A2C86` 内）与 `0x1A2D6A`（`0x1A2D02`
  内），二者都把 `ldi:32 #0x9F5A34DC` 作为基址、以 `r13=#0x5E` 读
  `u16[0x9F5A353A]`，再 `extub r4` 取低字节。控制字节
  `u8[0x9F5A3552] & 0x01` 为 0 时二者都写 1；为 1 时：
  * C86：低字节为 0 或奇数写 1；非零偶数写低字节值（2..254）。
  * D02：低字节须等于 `u8[0x9F5A3553]`，否则写 1；相等且偶数时写该
    低字节值——无零检查，因此 v=0 且 eq=0 时会把状态写回 **0**。
- 因而任何对 `u16[row+0x28] > 1` 的贡献只可能来自这两个可变写者，且
  只能写 2..254 的偶数；常量为 1 的 8 个写者不可能制造 >1 或 0。
  既有 CF/CIS22/FAT32/TIMER_TICK 模型组合下实测全局源值/控制字节全 0，
  C86 走 fallback `0x1A2CF8` 写 1，D02/`0x1A2EB2` 未进入。

纯只读取证：零 C/H 改动、零新增环境变量、零 RAM/flag/IRQ/帧注入。
不把既有默认关 CF 器件模型组合表述为无模型自然打通。
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(REPO / "emu"))

import fr_dis  # noqa: E402
import probe_r269_cmd0d_live_ab_bridge_handoff as r269  # noqa: E402
import probe_r296_aux_row0_filler_branch_closure as r296  # noqa: E402
import probe_natural_fat32 as pnf  # noqa: E402

QEMU = os.environ.get("QEMU", str(Path.home() / "qemu" / "build-fr" / "qemu-system-fr"))
FWB = str(REPO / "data" / "B3000111.bin")
B_BASE = 0x40000
ROW_BASE = 0x8400
ROW_STRIDE = 0x50
ROW0_ADDR = 0x8420
ROW0_STATE = 0x8428
BOOT_PC = 0x40384

C86_ENTRY = 0x1A2C86
C86_SRC_LOAD = 0x1A2CC8
C86_SRC_SPILL = 0x1A2CCA
C86_VAR_STORE = 0x1A2CEA
C86_CONST_STORE = 0x1A2CF8
D02_ENTRY = 0x1A2D02
D02_SRC_LOAD = 0x1A2D44
D02_VAR_STORE = 0x1A2D6A
D02_CONST_STORE = 0x1A2D78
D82_ENTRY = 0x1A2D82
WRAP_ENTRY = 0x1A2EB2
FILL_ENTRY = 0x1A3C6C

GLOBAL_BASE = 0x9F5A34DC
GLOBAL_VALUE_OFF = 0x5E
GLOBAL_VALUE_ADDR = GLOBAL_BASE + GLOBAL_VALUE_OFF  # 0x9F5A353A
GLOBAL_CTRL_OFF = 0x76                              # 0x9F5A3552, bit0
GLOBAL_EQ_OFF = 0x77                                # 0x9F5A3553

WRITER_SITES = [0x1A2CEA, 0x1A2CF8, 0x1A2D6A, 0x1A2D78, 0x1A2DA8,
                0x1A2DC8, 0x1A2DDA, 0x1A2EEE, 0x1A2EFC, 0x1A3CB4]
CONST_SITES = [0x1A2CF8, 0x1A2D78, 0x1A2DA8, 0x1A2DC8, 0x1A2DDA,
               0x1A2EEE, 0x1A2EFC, 0x1A3CB4]
VAR_SITES = [0x1A2CEA, 0x1A2D6A]

CF_ENV = {
    "D300_CF": "1",
    "D300_CF_CIS22": "1",
    "D300_TIMER_TICK": "1",
    "D300_TIMER_MS": "2",
    "D300_TIMER_MAX": "2000",
}

RESULTS = []
METRICS = {}


def check(name, cond, detail=""):
    ok = bool(cond)
    RESULTS.append({"name": name, "pass": ok, "detail": str(detail)})
    print(("PASS " if ok else "FAIL ") + name + ((" | " + str(detail)) if detail else ""), flush=True)
    return ok


def decode_line(data, pc):
    fr_dis.ANNOTATE = True
    t, _ = fr_dis.line(data, pc - B_BASE, B_BASE)
    parts = t.split(None, 2)
    return " ".join(parts[2].split(";")[0].split()) if len(parts) == 3 else ""


def raw_line(data, pc):
    fr_dis.ANNOTATE = True
    t, _ = fr_dis.line(data, pc - B_BASE, B_BASE)
    return t


def branch_target(data, pc):
    m = re.search(r"->\s*0x([0-9a-fA-F]+)", raw_line(data, pc))
    return int(m.group(1), 16) if m else None


def disasm_between(data, start, end):
    out = []
    pc = start
    while pc < end:
        t, sz = fr_dis.line(data, pc - B_BASE, B_BASE)
        out.append(t)
        pc += sz
    return out


def scan_state_writers(data):
    """Return (store_pc, anchor_pc, store_text) for every row+0x28 sth writer.

    Scans all aligned ldi:8 #0x28,r13 encodings in B ROM, requires row base
    provenance (0x8400 immediate within preceding 400 bytes), walks forward
    until the next r13 overwrite, and accepts only sth via [r13+rX].
    """
    def ldi_28_r13(pc):
        t, sz = fr_dis.line(data, pc - B_BASE, B_BASE)
        return ("ldi:8" in t and "#0x28, r13" in t), sz

    pat = bytes.fromhex("c28d")
    found = []
    pos = 0
    while True:
        i = data.find(pat, pos)
        if i < 0:
            break
        pos = i + 1
        if i % 2:
            continue
        pc = B_BASE + i
        ok, sz = ldi_28_r13(pc)
        if not ok:
            continue
        lo = max(0, i - 400)
        if data.find((ROW_BASE).to_bytes(4, "big"), lo, i + 2) < 0:
            continue
        cur = pc + sz
        for _ in range(8):
            tt, ss = fr_dis.line(data, cur - B_BASE, B_BASE)
            if re.match(r"^(ldi|mov|add|add2)\b.*,\s*r13\b", tt):
                break
            if "sth" in tt and "[r13+" in tt:
                found.append((cur, pc, tt.strip()))
                break
            cur += ss
    return sorted(found)


def pure_c86(ctrl, value_u16):
    """Model 0x1A2C86 variable path / fallback at 0x1A2CEA vs 0x1A2CF8."""
    if (ctrl & 0x01) == 0:
        return 1
    v = value_u16 & 0xFF
    if v == 0 or (v & 1):
        return 1
    return v


def pure_d02(ctrl, value_u16, eq_byte):
    """Model 0x1A2D02 variable path / fallback at 0x1A2D6A vs 0x1A2D78.

    Unlike C86, D02 has no explicit v==0 check: v=0, eq=0, ctrl bit0=1
    falls through and stores 0.
    """
    if (ctrl & 0x01) == 0:
        return 1
    v = value_u16 & 0xFF
    if v != (eq_byte & 0xFF):
        return 1
    if v & 1:
        return 1
    return v


def static_audit(brom):
    sites = scan_state_writers(brom)
    store_pcs = [s[0] for s in sites]
    s1 = (store_pcs == sorted(WRITER_SITES) and len(sites) == 10
          and all("sth" in s[2] and "[r13+" in s[2] for s in sites))
    METRICS["S1"] = {"count": len(sites),
                     "sites": [hex(x) for x in store_pcs],
                     "excluded_r13_reassigned": ["0x1A3F8C", "0x1A42E8"]}
    check("S1：全 B ROM 行状态写者普查——按 r13=#0x28 + 行基址 provenance + r13 "
          "生命周期扫描，恰 10 个 sth 站点且集合与预期完全一致；"
          "`0x1A3F8C/0x1A42E8` 因中途 r13 重赋值为 #0x10A 不计入",
          s1, METRICS["S1"])

    # S2: constant vs variable classification by function-local decode.
    func_of = {
        0x1A2CEA: C86_ENTRY, 0x1A2CF8: C86_ENTRY,
        0x1A2D6A: D02_ENTRY, 0x1A2D78: D02_ENTRY,
        0x1A2DA8: D82_ENTRY, 0x1A2DC8: D82_ENTRY, 0x1A2DDA: D82_ENTRY,
        0x1A2EEE: WRAP_ENTRY, 0x1A2EFC: WRAP_ENTRY,
        0x1A3CB4: FILL_ENTRY,
    }
    const_ok = True
    var_ok = True
    details = {}
    for pc in CONST_SITES:
        seq = disasm_between(brom, func_of[pc], pc + 2)
        near = seq[-4:]
        ok = ("sth" in seq[-1] and "<- r0" in seq[-1]
              and any("ldi:8" in x and "#0x1, r0" in x for x in near[:-1]))
        const_ok = const_ok and ok
        details[hex(pc)] = "const1" if ok else near[-3:]
    for pc in VAR_SITES:
        seq = disasm_between(brom, func_of[pc], pc + 2)
        ok = ("sth" in seq[-1] and "<- r4" in seq[-1]
              and any("extub    r4" in x or "extub r4" in x for x in seq))
        var_ok = var_ok and ok
        details[hex(pc)] = "var_r4_after_extub" if ok else seq[-4:]
    s2 = const_ok and var_ok
    METRICS["S2"] = details
    check("S2：写者分类——8 个恒 1 写者（store 源为 r0 且邻近 `ldi:8 #0x1,r0`）"
          "与 2 个变量写者（`0x1A2CEA/0x1A2D6A` store 源为 r4 且函数内含 "
          "`extub r4`）全部对上",
          s2, details)

    # S3: C86 source provenance + predicate sequence.
    c86_expected = [
        (0x1A2CC6, "ldi:8 #0x5E, r13"),
        (0x1A2CC8, "lduh r11, r4"),
        (0x1A2CCA, "ldi:8 #0x76, r12"),
        (0x1A2CCC, "add r12, r8"),
        (0x1A2CCE, "btstl #0x1, r8"),
        (0x1A2CD2, "extub r4"),
        (0x1A2CD4, "cmp #0x0, r4"),
        (0x1A2CD8, "ldi:8 #0x1, r0"),
        (0x1A2CDA, "and r4, r0"),
        (0x1A2CEA, "sth r10, r4"),
        (0x1A2CF4, "ldi:8 #0x1, r0"),
        (0x1A2CF8, "sth r10, r0"),
    ]
    c86_ok = all(decode_line(brom, pc) == exp for pc, exp in c86_expected)
    c86_ok = c86_ok and (branch_target(brom, 0x1A2CD0) == 0x1A2CEC)
    c86_ok = c86_ok and (branch_target(brom, 0x1A2CD6) == 0x1A2CEC)
    c86_ok = c86_ok and (branch_target(brom, 0x1A2CDC) == 0x1A2CEE)
    c86_ok = c86_ok and (GLOBAL_BASE + GLOBAL_CTRL_OFF == 0x9F5A3552)
    c86_ok = c86_ok and (GLOBAL_VALUE_ADDR == 0x9F5A353A)
    # Confirm base ldi inside C86.
    c86_seq = disasm_between(brom, C86_ENTRY, C86_CONST_STORE + 2)
    c86_ok = c86_ok and any("ldi:32" in x and "#0x9F5A34DC, r11" in x for x in c86_seq)
    METRICS["S3"] = {"global_value_addr": hex(GLOBAL_VALUE_ADDR),
                     "ctrl_addr": hex(GLOBAL_BASE + GLOBAL_CTRL_OFF),
                     "predicate_seq_ok": c86_ok}
    check("S3：C86 变量路径门控——源为 `u16[0x9F5A34DC+0x5E]=u16[0x9F5A353A]`，"
          "控制为 `[0x9F5A3552]&0x01`，经 `extub`、零值检查与奇偶检查；"
          "奇数/0/门关走 `0x1A2CF8` 写 1，门开且低字节非零偶数走 `0x1A2CEA` 写低字节",
          c86_ok, METRICS["S3"])

    # S4: D02 source provenance + predicate sequence (no zero check).
    d02_expected = [
        (0x1A2D42, "ldi:8 #0x5E, r13"),
        (0x1A2D44, "lduh r11, r4"),
        (0x1A2D46, "ldi:8 #0x76, r0"),
        (0x1A2D48, "add r8, r0"),
        (0x1A2D4A, "btstl #0x1, r0"),
        (0x1A2D4E, "extub r4"),
        (0x1A2D50, "ldi:8 #0x77, r13"),
        (0x1A2D52, "ldub r8, r0"),
        (0x1A2D54, "cmp r4, r0"),
        (0x1A2D58, "ldi:8 #0x1, r0"),
        (0x1A2D5A, "and r4, r0"),
        (0x1A2D6A, "sth r10, r4"),
        (0x1A2D74, "ldi:8 #0x1, r0"),
        (0x1A2D78, "sth r10, r0"),
    ]
    d02_ok = all(decode_line(brom, pc) == exp for pc, exp in d02_expected)
    d02_ok = d02_ok and (branch_target(brom, 0x1A2D4C) == 0x1A2D6C)
    d02_ok = d02_ok and (branch_target(brom, 0x1A2D56) == 0x1A2D6C)
    d02_ok = d02_ok and (branch_target(brom, 0x1A2D5C) == 0x1A2D6E)
    d02_seq = disasm_between(brom, D02_ENTRY, D02_CONST_STORE + 2)
    d02_ok = d02_ok and any("ldi:32" in x and "#0x9F5A34DC, r11" in x for x in d02_seq)
    # No zero check between extub and variable store.
    seg = disasm_between(brom, 0x1A2D4E, 0x1A2D6C)
    d02_ok = d02_ok and not any("cmp      #0x0, r4" in x or "cmp #0x0, r4" in x for x in seg)
    METRICS["S4"] = {"eq_addr": hex(GLOBAL_BASE + GLOBAL_EQ_OFF),
                     "has_zero_check": False}
    check("S4：D02 变量路径门控——同源 `u16[0x9F5A353A]`、同控制位，但额外要求 "
          "`low8(value)==u8[0x9F5A3553]`；`0x1A2D4E..0x1A2D6C` 无 `cmp #0,r4` "
          "零检查，因此 v=0 且 eq=0 时会落入 `0x1A2D6A` 写 0",
          d02_ok, METRICS["S4"])


def pure_audit():
    # P1: exhaustive C86 low-byte behavior including high-byte independence.
    c86_counts = {"ctrl0_one": 0, "ctrl1_one": 0, "ctrl1_even_value": 0}
    c86_ok = True
    for ctrl in range(256):
        for v in range(256):
            got = pure_c86(ctrl, v | 0xAB00)
            base = pure_c86(ctrl, v)
            if got != base:
                c86_ok = False
            if (ctrl & 1) == 0:
                c86_counts["ctrl0_one"] += 1
                if got != 1:
                    c86_ok = False
            elif v == 0 or (v & 1):
                c86_counts["ctrl1_one"] += 1
                if got != 1:
                    c86_ok = False
            else:
                c86_counts["ctrl1_even_value"] += 1
                if got != v or got < 2 or got > 254:
                    c86_ok = False
    METRICS["P1"] = c86_counts
    check("P1：C86 纯函数穷举 256×256——门关 32768 组恒写 1；门开 32768 组中"
          "低字节 0/奇数 16512 组写 1，非零偶数 16256 组写低字节自身（2..254）；"
          "高字节不影响结果，永不写 0 或 >254",
          c86_ok and c86_counts == {"ctrl0_one": 32768, "ctrl1_one": 16512,
                                    "ctrl1_even_value": 16256},
          c86_counts)

    # P2: exhaustive D02 behavior (ctrl bit0, v, eq).
    d02_counts = {"ctrl0_one": 0, "eq_mismatch_one": 0,
                  "eq_match_odd_one": 0, "eq_match_even_write": 0,
                  "zero_writes": 0, "gt1_writes": 0}
    d02_ok = True
    for ctrl in (0, 1, 2, 3):
        for v in range(256):
            for eq in range(256):
                got = pure_d02(ctrl, v | 0xCD00, eq)
                if (ctrl & 1) == 0:
                    d02_counts["ctrl0_one"] += 1
                    if got != 1:
                        d02_ok = False
                elif eq != v:
                    d02_counts["eq_mismatch_one"] += 1
                    if got != 1:
                        d02_ok = False
                elif v & 1:
                    d02_counts["eq_match_odd_one"] += 1
                    if got != 1:
                        d02_ok = False
                else:
                    d02_counts["eq_match_even_write"] += 1
                    if got != v:
                        d02_ok = False
                    if got == 0:
                        d02_counts["zero_writes"] += 1
                    if got > 1:
                        d02_counts["gt1_writes"] += 1
    METRICS["P2"] = d02_counts
    check("P2：D02 纯函数穷举 4×256×256——门关 131072 组恒 1；门开 131072 组中 "
          "eq≠v 130560 组恒 1，eq=v 时奇数 256 组恒 1、偶数 256 组写回自身"
          "（含 v=0 写 0 共 2 组），其中 >1 共 254 组（2..254 偶数）",
          d02_ok and d02_counts == {
              "ctrl0_one": 131072, "eq_mismatch_one": 130560,
              "eq_match_odd_one": 256, "eq_match_even_write": 256,
              "zero_writes": 2, "gt1_writes": 254},
          d02_counts)

    # P3: explicit counterfactual matrix — non-tautology.
    cases = [
        ("c86_ctrl0_v2", pure_c86(0, 2), 1),
        ("c86_ctrl1_v2", pure_c86(1, 2), 2),
        ("c86_ctrl1_v3", pure_c86(1, 3), 1),
        ("c86_ctrl1_v0", pure_c86(1, 0), 1),
        ("c86_ctrl1_v0102", pure_c86(1, 0x0102), 2),
        ("d02_ctrl1_v0_eq0", pure_d02(1, 0, 0), 0),
        ("d02_ctrl1_v2_eq2", pure_d02(1, 2, 2), 2),
        ("d02_ctrl1_v2_eq0", pure_d02(1, 2, 0), 1),
        ("d02_ctrl1_v3_eq3", pure_d02(1, 3, 3), 1),
        ("d02_ctrl0_v0_eq0", pure_d02(0, 0, 0), 1),
    ]
    p3 = all(got == exp for _, got, exp in cases)
    METRICS["P3"] = {k: {"got": got, "expect": exp} for k, got, exp in cases}
    check("P3：反事实矩阵 10 组——同一输入改变控制位/低字节奇偶/eq 匹配/零值"
          "即切换写 0、写 1、写偶数或写低字节值，证明门控模型非恒真",
          p3, {k: got for k, got, _ in cases})

    # P4: combined possible state values from all 10 writers.
    vals = {1}
    for ctrl in (0, 1):
        for v in range(256):
            vals.add(pure_c86(ctrl, v))
            for eq in (0, 1, 2, 3, 0xFE):
                vals.add(pure_d02(ctrl, v, eq))
    expect_vals = {0, 1} | set(range(2, 255, 2))
    p4 = (vals == expect_vals
          and max(vals) == 254
          and all(not (v > 1 and (v & 1)) for v in vals))
    METRICS["P4"] = {"possible_values": sorted(vals),
                     "count": len(vals), "max": max(vals)}
    check("P4：10 写者合并值域——全系统可写入 u16[row+0x28] 的值仅为 "
          "{0,1}∪{2,4,...,254}（129 个值，最大 254）；不存在奇数 >1 或 >254 "
          "写者；>1 仅可能来自两个变量写者且远少于恒 1 写者",
          p4, {"count": len(vals), "max": max(vals)})


def run_case_mem(pcs, runtime, env_overrides, regions, mon=False):
    """Read-only QEMU run: reglog on up to 3 PCs + stw row range + HMP read."""
    td = tempfile.mkdtemp(prefix="r330_")
    log = os.path.join(td, "q.log")
    sock = os.path.join(td, "mon.sock")
    env = dict(os.environ)
    env.update(r296.NATURAL_ENV)
    env.update({k: str(v) for k, v in (env_overrides or {}).items()})
    args = [QEMU, "-M", "d300-b", "-bios", FWB, "-display", "none",
            "-serial", "none", "-D", log, "-d", "unimp",
            "-global", "fr-cpu.tick-every=10000"]
    for i, pc in enumerate(pcs):
        key = "fr-cpu.reglog-on-pc" + ("" if i == 0 else str(i + 1))
        args += ["-global", "%s=0x%X" % (key, pc)]
    args += ["-global", "fr-cpu.reglog-max=64",
             "-global", "fr-cpu.stw-addr=0x8420",
             "-global", "fr-cpu.stw-len=0x30",
             "-global", "fr-cpu.stw-max=400000"]
    if mon:
        args += ["-monitor", "unix:%s,server,nowait" % sock]
    p = subprocess.Popen(args, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, env=env, cwd=td)
    mems = {}
    h = None
    try:
        if mon:
            h = r296.open_hmp(sock)
        time.sleep(runtime)
        if mon:
            for addr, size, tag in regions:
                mems[tag] = r269.hmp_read(h, td, addr, size, tag)
    finally:
        p.terminate()
        try:
            p.wait(timeout=8)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait(timeout=8)
        if h is not None:
            h.close()
        lines = []
        if os.path.exists(log):
            with open(log, encoding="utf-8", errors="replace") as f:
                lines = f.readlines()
        shutil.rmtree(td, ignore_errors=True)
    regs, stws = r296.parse_log(lines)
    return {"regs": regs, "stws": stws, "mems": mems}


def group_by_pc(regs):
    out = {}
    for r in regs:
        out.setdefault(r["pc"], []).append(r)
    return out


def state_writes(stws):
    return [r for r in stws if r["addr"] <= ROW0_STATE < r["addr"] + r["size"]
            and r["old"] != r["new"]]


def dynamic_audit():
    env_ready = os.path.exists(QEMU) and os.path.exists(FWB)
    if not env_ready:
        check("D：环境缺失", env_ready, "QEMU/FWB missing")
        return

    # D0: default B-only baseline negative control.
    d0 = r296.run_case([BOOT_PC, C86_ENTRY, C86_CONST_STORE],
                       mon=False, runtime=8.0)
    g0 = group_by_pc(d0["regs"])
    h0 = {hex(pc): len(g0.get(pc, [])) for pc in (BOOT_PC, C86_ENTRY, C86_CONST_STORE)}
    sw0 = state_writes(d0["stws"])
    ok0 = (len(g0.get(BOOT_PC, [])) >= 1
           and len(g0.get(C86_ENTRY, [])) == 0
           and len(g0.get(C86_CONST_STORE, [])) == 0
           and not sw0)
    METRICS["D0"] = {"hits": h0, "state_writes": len(sw0)}
    check("D0：默认 B-only 基线 8 s（无 CF/CIS22 器件模型）——boot 正对照命中，"
          "`0x1A2C86` 与 `0x1A2CF8` 均 0 次，row0 状态无写；证明后续正例命中"
          "依赖显式器件模型组合而非恒真监控",
          ok0, METRICS["D0"])

    cf_td = tempfile.mkdtemp(prefix="r330_cf_")
    img = os.path.join(cf_td, "fat32.img")
    try:
        pnf.build_fat32_image(img, pnf.GEOM4)
        cf_env = dict(CF_ENV)
        cf_env.update({"D300_CF_IMG": img, "D300_CF_RW": "1"})

        # D1: C86 entry + post-load spill + fallback store; HMP reads globals+row0.
        d1 = run_case_mem([C86_ENTRY, C86_SRC_SPILL, C86_CONST_STORE],
                          runtime=12.0, env_overrides=cf_env,
                          regions=[(GLOBAL_BASE, 0x100, "glob"),
                                   (ROW0_ADDR, 0x30, "row")], mon=True)
        g1 = group_by_pc(d1["regs"])
        h1 = {hex(pc): len(g1.get(pc, [])) for pc in (
            C86_ENTRY, C86_SRC_SPILL, C86_CONST_STORE)}
        sw1 = state_writes(d1["stws"])
        glob = d1["mems"].get("glob")
        row = d1["mems"].get("row")
        c86_step = g1.get(C86_ENTRY, [{}])[0].get("steps", -1)
        cf8_step = g1.get(C86_CONST_STORE, [{}])[0].get("steps", -1)
        spill_regs = g1.get(C86_SRC_SPILL, [{}])[0].get("regs", {})
        glob_val = None
        ctrl_b0 = None
        eq_b = None
        row0 = None
        if glob is not None:
            glob_val = (glob[GLOBAL_VALUE_OFF] << 8) | glob[GLOBAL_VALUE_OFF + 1]
            ctrl_b0 = glob[GLOBAL_CTRL_OFF] & 0x01
            eq_b = glob[GLOBAL_EQ_OFF]
        if row is not None:
            row0 = {
                "u16_28": (row[0x08] << 8) | row[0x09],
                "b3e": row[0x1E],
                "b41": row[0x21],
            }
        ok1 = (len(g1.get(C86_ENTRY, [])) == 1
               and len(g1.get(C86_SRC_SPILL, [])) == 1
               and len(g1.get(C86_CONST_STORE, [])) == 1
               and 0 <= c86_step < cf8_step
               and spill_regs.get(4) == 0
               and glob_val == 0 and ctrl_b0 == 0 and eq_b == 0
               and len(sw1) == 1
               and sw1[0]["pc"] == C86_CONST_STORE
               and sw1[0]["addr"] == ROW0_STATE
               and sw1[0]["size"] == 2 and sw1[0]["old"] == 0 and sw1[0]["new"] == 1
               and not any(r["pc"] == C86_VAR_STORE for r in d1["stws"])
               and row0 == {"u16_28": 1, "b3e": 1, "b41": 0})
        METRICS["D1"] = {
            "hits": h1, "glob_val": glob_val, "ctrl_b0": ctrl_b0, "eq_b": eq_b,
            "spill_r4": spill_regs.get(4), "row0": row0,
            "state_writes": [(hex(r["pc"]), hex(r["addr"]), r["size"],
                              r["old"], r["new"]) for r in sw1],
        }
        check("D1：CF 模型组合 12 s——`0x1A2C86` 1 次且早于唯一 `0x1A2CF8`；"
              "`0x1A2CCA` 处 r4=0 与 HMP 全局 `u16[0x9F5A353A]=0、"
              "[0x9F5A3552]&1=0、[0x9F5A3553]=0` 一致；`stw` 恰一次 "
              "`PC=0x1A2CF8 addr=0x8428 size=2 0→1`，`0x1A2CEA` 0 写，终态 "
              "row0 state=1/3E=1/41=0",
              ok1, METRICS["D1"])

        # D2: D02 and wrapper not entered; only constant-1 path writes state.
        d2 = r296.run_case([C86_ENTRY, D02_ENTRY, WRAP_ENTRY],
                           mon=False, runtime=10.0, env_overrides=cf_env)
        g2 = group_by_pc(d2["regs"])
        h2 = {hex(pc): len(g2.get(pc, [])) for pc in (C86_ENTRY, D02_ENTRY, WRAP_ENTRY)}
        sw2 = state_writes(d2["stws"])
        ok2 = (len(g2.get(C86_ENTRY, [])) == 1
               and len(g2.get(D02_ENTRY, [])) == 0
               and len(g2.get(WRAP_ENTRY, [])) == 0
               and len(sw2) == 1
               and sw2[0]["pc"] == C86_CONST_STORE
               and sw2[0]["new"] == 1
               and not any(r["pc"] in (C86_VAR_STORE, D02_VAR_STORE,
                                       D02_CONST_STORE) for r in d2["stws"]))
        METRICS["D2"] = {
            "hits": h2,
            "state_writes": [(hex(r["pc"]), hex(r["addr"]), r["old"], r["new"])
                             for r in sw2],
        }
        check("D2：同组合 10 s——`0x1A2C86` 1 次，`0x1A2D02` 与 `0x1A2EB2` 均 0 次；"
              "row0 状态唯一有效写仍为 `0x1A2CF8` 0→1，`0x1A2CEA/0x1A2D6A/0x1A2D78` "
              "均未写，排除 D02 通路在本窗口触发的可能",
              ok2, METRICS["D2"])
    finally:
        shutil.rmtree(cf_td, ignore_errors=True)


def main():
    brom = Path(FWB).read_bytes() if os.path.exists(FWB) else b""
    if not brom:
        print("SKIP/ENV-MISSING firmware not found", flush=True)
        return 2
    pure_audit()
    static_audit(brom)
    dynamic_audit()
    art_dir = (REPO / "results" / "analysis" / "artifacts"
               / "r330_row_state_writer_census_nonone_gate")
    art_json = art_dir / "r330_row_state_writer_census_nonone_gate.json"
    art_dir.mkdir(parents=True, exist_ok=True)
    out = {
        "round": 330,
        "known_issues": "§一.3 P1 (B row state u16[row+0x28] writer census and non-1 gates; R329 residual item)",
        "p1_status": "OPEN",
        "scope": "pure function + read-only B ROM decode + existing default-off CF/CIS22/FAT32/TIMER_TICK "
                 "model combo QEMU reglog/stw/HMP; no C/H change; no new env; no RAM/flag/IRQ/frame injection",
        "metrics": METRICS,
        "checks": RESULTS,
        "summary": {
            "pass": sum(1 for x in RESULTS if x["pass"]),
            "fail": sum(1 for x in RESULTS if not x["pass"]),
            "total": len(RESULTS),
        },
    }
    art_json.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("SUMMARY pass=%d fail=%d total=%d" % (
        out["summary"]["pass"], out["summary"]["fail"], out["summary"]["total"]), flush=True)
    return 0 if out["summary"]["fail"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
