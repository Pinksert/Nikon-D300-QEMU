#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r331_global_fields_upstream_writer.py — Round 331（P1 §一.3）

承接 R330 遗留：定位共享全局区 `u16[0x9F5A353A]`、`u8[0x9F5A3552]`、
`u8[0x9F5A3553]`（即 `0x9F5A34DC+0x5E/+0x76/+0x77`）的写者与上游来源。

静态/纯函数/动态三层结论：
- 全 B 镜像无直接绝对地址 `0x9F5A353A/0x9F5A3552/0x9F5A3553` 的引用；
  只读基址 `0x9F5A34DC` 的字面引用恰 5 处（`0x1A2C86/0x1A2D02/
  0x1A2F08/0x1A3000/0x1A30BE`），全部通过 0x200 字节拷贝 + 16 位
  字节交换写入暂存区，没有对目标偏移的直接标量写。
- C86/D02/2F08/3000 用 `0x1B699A`（memmove/memcpy）从 r5 指向的
  0x200 字节源缓冲拷入基址后原地字节交换；`0x1A30BE` 调用
  `0x1A2840` 把描述符直接拷贝到基址后再字节交换。
- 源缓冲是 `0x1A1E80` 帧内 `r14-0x23C` 的 0x200 字节栈区：帧内
  0x1A1EA8 清零（512 字节写），随后 0x1A2914 以 256 个 `sth` 从
  `u32[row+0x10]` 指向的 0x200 字节描述符拷入；帧生命周期内对目标
  偏移 0x5E/0x76/0x77 的写只来自这两个站点，值均为 0。
- CF/CIS22/FAT32/TIMER_TICK 模型组合动态：row0 `+0x10=0x60002000`
  描述符目标字节全 0；暂存区写入点仅 boot 零清 `0x40384`、
  memcpy `0x1B69B4` 与字节交换 `0x1A2CB8`，目标偏移 old/new 全 0。
- 字节交换使 `staging[0x76]=desc[0x77]`、`staging[0x77]=desc[0x76]`；
  纯函数反事实证明交换本身会翻转控制/匹配/值门控结果（非恒真）。

纯只读取证：零 C/H 改动、零新增环境变量、零 RAM/flag/IRQ/帧注入；
不把默认关 CF 器件模型组合表述为无模型自然打通。
"""
from __future__ import annotations

import json
import os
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
BOOT_ZERO_PC = 0x40384
ROW_BASE = 0x8400
GLOBAL_BASE = 0x9F5A34DC
GLOBAL_VALUE_ADDR = GLOBAL_BASE + 0x5E
GLOBAL_CTRL_ADDR = GLOBAL_BASE + 0x76
GLOBAL_EQ_ADDR = GLOBAL_BASE + 0x77
TARGET_OFFS = (0x5E, 0x76, 0x77)

C86_ENTRY = 0x1A2C86
C86_BASE_LOAD = 0x1A2C94
C86_MEMCPY_CALL = 0x1A2CA8
C86_SWAP_STORE = 0x1A2CB8
C86_CONST_STORE = 0x1A2CF8
D02_ENTRY = 0x1A2D02
D02_BASE_LOAD = 0x1A2D10
D02_CONST_STORE = 0x1A2D78
F2F08_ENTRY = 0x1A2F08
F2F08_BASE_LOAD = 0x1A2F3A
F3000_ENTRY = 0x1A3000
F3000_BASE_LOAD = 0x1A3008
F30BE_ENTRY = 0x1A30BE
F30BE_BASE_LOAD = 0x1A30C6
MEMCPY_ENTRY = 0x1B699A
MEMCPY_STORE_PC = 0x1B69B4

FRAME_STM1 = 0x1A1E80
FRAME_ENTER = 0x1A1E84
FRAME_RET = 0x1A2238
FRAME_ZERO_STORE = 0x1A1EA8
FRAME_STACK_SIZE = 576
FRAME_BUF_FP_DELTA = -0x23C
FRAME_BUF_ADDR = 0x9F817434
FRAME_FP = 0x9F817670
DESC_COPY_STORE = 0x1A2914
DESC_COPY_LOOP = 0x1A2904
ROW_DESC_PTR_OFF = 0x10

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


def raw_line(data, pc):
    fr_dis.ANNOTATE = True
    t, _ = fr_dis.line(data, pc - B_BASE, B_BASE)
    return t


def decode_line(data, pc):
    t = raw_line(data, pc)
    parts = t.split(None, 2)
    return " ".join(parts[2].split(";")[0].split()) if len(parts) == 3 else ""


def disasm_range(data, start, end):
    out = []
    pc = start
    while pc < end:
        t, sz = fr_dis.line(data, pc - B_BASE, B_BASE)
        out.append((pc, t))
        pc += sz
    return out


def swap16(buf):
    out = bytearray(buf)
    for i in range(0, len(out) - 1, 2):
        out[i], out[i + 1] = out[i + 1], out[i]
    return bytes(out)


def staging_fields(desc):
    st = swap16(desc)
    value = (st[0x5E] << 8) | st[0x5F]
    ctrl = st[0x76] & 0x01
    eq = st[0x77]
    return value, ctrl, eq


def pure_c86(ctrl, value_u16):
    if (ctrl & 0x01) == 0:
        return 1
    v = value_u16 & 0xFF
    if v == 0 or (v & 1):
        return 1
    return v


def pure_d02(ctrl, value_u16, eq_byte):
    if (ctrl & 0x01) == 0:
        return 1
    v = value_u16 & 0xFF
    if v != (eq_byte & 0xFF):
        return 1
    if v & 1:
        return 1
    return v


def pure_audit():
    zero = bytes(0x200)
    v0, c0, e0 = staging_fields(zero)
    p1 = (v0 == 0 and c0 == 0 and e0 == 0
          and pure_c86(c0, v0) == 1 and pure_d02(c0, v0, e0) == 1)

    probe_desc = bytearray(0x200)
    probe_desc[0x5E] = 0x12
    probe_desc[0x5F] = 0x34
    probe_desc[0x76] = 0x01
    probe_desc[0x77] = 0x02
    sv, sc, se = staging_fields(probe_desc)
    st = swap16(probe_desc)
    p1 = p1 and (st[0x5E] == 0x34 and st[0x5F] == 0x12
                 and sv == 0x3412 and sc == 0x00 and se == 0x01)
    METRICS["P1"] = {"zero_fields": [v0, c0, e0],
                     "swap_map": {"staging_5e": st[0x5E], "staging_5f": st[0x5F],
                                  "staging_76": st[0x76], "staging_77": st[0x77]}}
    check("P1：纯函数字节交换模型——零描述符映射为 value=0/ctrl=0/eq=0 且 "
          "C86/D02 都走 fallback 写 1；样例 desc[0x5E,0x5F]=12,34、"
          "[0x76,0x77]=01,02 交换后 staging 目标字节为 34,12,02,01（大端 "
          "value=0x3412、ctrl=desc[0x77]&1=0、eq=desc[0x76]=1）",
          p1, METRICS["P1"])

    def blank():
        return bytearray(0x200)

    cases = []

    def run_case(name, desc):
        v, c, e = staging_fields(desc)
        cases.append((name, v, c, e, pure_c86(c, v), pure_d02(c, v, e)))

    d = blank(); d[0x77] = 1; d[0x5E] = 2; d[0x5F] = 0; d[0x76] = 0
    run_case("swap_flips_value_low", d)  # staging value low=desc[5E]=2 -> 2
    d = blank(); d[0x76] = 1; d[0x5E] = 2; d[0x5F] = 0
    run_case("swap_flips_ctrl", d)       # ctrl from desc[77]=0 -> c86 1
    d = blank(); d[0x77] = 1; d[0x5E] = 2; d[0x5F] = 0; d[0x76] = 2
    run_case("ctrl1_value2_eq2", d)      # value=2, ctrl=1, eq=2 -> c86/d02 2
    d = blank(); d[0x77] = 1; d[0x5E] = 0; d[0x5F] = 2; d[0x76] = 0
    run_case("ctrl1_value_high", d)      # staging value=(desc[5F]<<8)|desc[5E]=0x200
    d = blank(); d[0x77] = 1; d[0x5E] = 0; d[0x5F] = 2; d[0x76] = 2
    run_case("ctrl1_valuehigh_eq2", d)   # value=0x200 low=0 -> c86 1; d02 1
    d = blank(); d[0x77] = 1; d[0x5E] = 0; d[0x5F] = 2; d[0x76] = 4
    run_case("ctrl1_valuehigh_eq4", d)
    d = blank(); d[0x77] = 1; d[0x5E] = 0; d[0x5F] = 0; d[0x76] = 0
    run_case("ctrl1_v0_eq0", d)          # d02 writes 0, c86 fallback 1
    d = blank(); d[0x77] = 1; d[0x5E] = 4; d[0x5F] = 0; d[0x76] = 4
    run_case("ctrl1_v4_eq4", d)          # c86/d02 write 4

    expect = {
        "swap_flips_value_low": (2, 1, 0, 2, 1),
        "swap_flips_ctrl": (2, 0, 1, 1, 1),
        "ctrl1_value2_eq2": (2, 1, 2, 2, 2),
        "ctrl1_value_high": (0x0200, 1, 0, 1, 0),
        "ctrl1_valuehigh_eq2": (0x0200, 1, 2, 1, 1),
        "ctrl1_valuehigh_eq4": (0x0200, 1, 4, 1, 1),
        "ctrl1_v0_eq0": (0, 1, 0, 1, 0),
        "ctrl1_v4_eq4": (4, 1, 4, 4, 4),
    }
    ok = all((v, c, e, c8, d2) == expect[name]
             for name, v, c, e, c8, d2 in cases)
    METRICS["P2"] = {name: {"fields": [v, c, e], "c86": c8, "d02": d2}
                     for name, v, c, e, c8, d2 in cases}
    check("P2：反事实矩阵 8 组——同一描述符只改 0x5E/0x5F/0x76/0x77，"
          "经字节交换后可分别得到 c86/d02 输出 0/1/2/4；`swap_flips_value_low`"
          "与 `swap_flips_ctrl` 证明若不交换会得到相反门控，模型非恒真",
          ok, {k: {"fields": v["fields"], "c86": v["c86"], "d02": v["d02"]}
                for k, v in METRICS["P2"].items()})


def static_audit(brom):
    def find_literal(val):
        pat = val.to_bytes(4, "big")
        out, p = [], 0
        while True:
            i = brom.find(pat, p)
            if i < 0:
                break
            p = i + 1
            out.append(B_BASE + i)
        return out

    base_sites = find_literal(GLOBAL_BASE)
    func_ranges = [
        (C86_ENTRY, 0x1A2D02), (D02_ENTRY, 0x1A2D82),
        (F2F08_ENTRY, 0x1A2FF8), (F3000_ENTRY, 0x1A30BE),
        (F30BE_ENTRY, 0x1A3144),
    ]
    base_in_funcs = []
    for site in base_sites:
        pc = site - 2  # ldi:32 opcode starts 2 bytes before 32-bit immediate
        for lo, hi in func_ranges:
            if lo <= pc < hi:
                base_in_funcs.append((pc, lo))
                break
    direct_target_refs = {hex(v): len(find_literal(v)) for v in (
        GLOBAL_VALUE_ADDR, GLOBAL_CTRL_ADDR, GLOBAL_EQ_ADDR)}
    s1 = (len(base_sites) == 5
          and [x[0] for x in base_in_funcs] == [
              C86_BASE_LOAD, D02_BASE_LOAD, F2F08_BASE_LOAD,
              F3000_BASE_LOAD, F30BE_BASE_LOAD]
          and all(n == 0 for n in direct_target_refs.values()))
    METRICS["S1"] = {"base_sites": [hex(p) for p, _ in base_in_funcs],
                     "direct_target_refs": direct_target_refs}
    check("S1：全 B 镜像基址 `0x9F5A34DC` 字面引用恰 5 处且全部落在 "
          "`0x1A2C86/0x1A2D02/0x1A2F08/0x1A3000/0x1A30BE`；绝对目标地址 "
          "`0x9F5A353A/0x9F5A3552/0x9F5A3553` 的字面引用均为 0 处",
          s1, METRICS["S1"])

    # S2: verify copy/byteswap signatures in the five base-access functions.
    fn_req = {}
    for lo, hi in func_ranges:
        txts = [t for _, t in disasm_range(brom, lo, hi)]
        joined = "\n".join(txts)
        has_memcpy = "#0x1B699A" in joined
        has_2840 = "#0x1A2840" in joined
        has_200 = "#0x200" in joined
        has_100 = "#0x100" in joined
        has_swap_sth = any(("sth" in t and "[r4] <- r0" in t) for t in txts)
        fn_req[hex(lo)] = {
            "memcpy_1b699a": has_memcpy, "call_1a2840": has_2840,
            "len_0x200": has_200, "loop_0x100": has_100,
            "swap_sth": has_swap_sth,
        }
    ok4 = all(fn_req[hex(fn)]["memcpy_1b699a"]
              and fn_req[hex(fn)]["len_0x200"]
              and fn_req[hex(fn)]["loop_0x100"]
              and fn_req[hex(fn)]["swap_sth"]
              for fn in (C86_ENTRY, D02_ENTRY, F2F08_ENTRY, F3000_ENTRY))
    ok30be = (fn_req[hex(F30BE_ENTRY)]["call_1a2840"]
              and fn_req[hex(F30BE_ENTRY)]["loop_0x100"]
              and fn_req[hex(F30BE_ENTRY)]["swap_sth"])
    s2_ok = ok4 and ok30be
    METRICS["S2"] = fn_req
    check("S2：五函数均不是目标偏移的标量写者——C86/D02/2F08/3000 均含 "
          "`ldi #0x1B699A`+`len 0x200` 与 256 次 `sth` 字节交换循环；"
          "30BE 含 `#0x1A2840` 描述符拷贝 + 256 次字节交换循环",
          s2_ok, fn_req)

    # S3: frame buffer zero/copy anchors.
    anchors = {
        FRAME_STM1: "stm1     {r12,r13,r14,r15}",
        FRAME_ENTER: "enter    #576",
        FRAME_ZERO_STORE: "stb      r0, r12",
        DESC_COPY_STORE: "sth      r8, r0",
        FRAME_RET: "ret",
    }
    got = {}
    ok3 = True
    for pc, want in anchors.items():
        text = raw_line(brom, pc)
        got[hex(pc)] = text.strip()
        ok3 = ok3 and (want in text)
    # check row pointer load anchor and 0x1A1E80 call sites to 1A2D82 / 1A2F08.
    t2910 = raw_line(brom, 0x1A2910)
    t2912 = raw_line(brom, 0x1A2912)
    t220e = raw_line(brom, 0x1A220E)
    t21f4 = raw_line(brom, 0x1A21F4)
    t2914 = raw_line(brom, DESC_COPY_STORE)
    ok3 = (ok3 and "ld       r0, r0" in t2910
           and "lduh     r0, r0" in t2912
           and "call:d   r12" in t220e and "call:d   r12" in t21f4
           and "#0x1A2D82" in raw_line(brom, 0x1A2208)
           and "#0x1A2F08" in raw_line(brom, 0x1A21EE))
    METRICS["S3"] = {"anchors": got,
                     "desc_ptr_load": t2910.strip(),
                     "desc_copy_store": t2914.strip(),
                     "call_d82": t220e.strip(), "call_2f08": t21f4.strip()}
    check("S3：数据来源链静态锚点——0x1A1E80 分配 #576 帧、0x1A1EA8 清零 "
          "0x200 缓冲区、0x1A2910/2912/2914 从 `u32[row+0x10]` 指向的描述符 "
          "按 256 个 `sth` 拷入；同帧 0x1A220E 调用 D82、0x1A21EE 装载 2F08 "
          "后在 0x1A21F4 调用",
          ok3, METRICS["S3"])


def run_case(pcs, runtime, env_overrides, stw_addr, stw_len, regions=None,
             stw_max=200000):
    td = tempfile.mkdtemp(prefix="r331_")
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
    args += ["-global", "fr-cpu.reglog-max=32",
             "-global", "fr-cpu.stw-addr=0x%X" % stw_addr,
             "-global", "fr-cpu.stw-len=0x%X" % stw_len,
             "-global", "fr-cpu.stw-max=%d" % stw_max]
    if regions:
        args += ["-monitor", "unix:%s,server,nowait" % sock]
    p = subprocess.Popen(args, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, env=env, cwd=td)
    mems = {}
    h = None
    try:
        if regions:
            h = r296.open_hmp(sock)
        time.sleep(runtime)
        if regions and h is not None:
            for addr, size, tag in regions:
                mems[tag] = r269.hmp_read(h, td, addr, size, tag)
            row = mems.get("row")
            if row:
                ptr = int.from_bytes(row[ROW_DESC_PTR_OFF:ROW_DESC_PTR_OFF + 4], "big")
                mems["desc_ptr"] = ptr
                mems["desc"] = r269.hmp_read(h, td, ptr, 0x200, "desc")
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


def by_pc(regs):
    out = {}
    for r in regs:
        out.setdefault(r["pc"], []).append(r)
    return out


def dynamic_audit():
    env_ready = os.path.exists(QEMU) and os.path.exists(FWB)
    if not env_ready:
        check("D：环境缺失", env_ready, "QEMU/FWB missing")
        return

    # D0: default B-only baseline negative control.
    d0 = run_case([BOOT_ZERO_PC, C86_ENTRY, C86_CONST_STORE], runtime=8.0,
                  env_overrides=None, stw_addr=0x8420, stw_len=0x30,
                  regions=None)
    g0 = by_pc(d0["regs"])
    h0 = {hex(pc): len(g0.get(pc, [])) for pc in (BOOT_ZERO_PC, C86_ENTRY, C86_CONST_STORE)}
    ok0 = (len(g0.get(BOOT_ZERO_PC, [])) >= 1
           and len(g0.get(C86_ENTRY, [])) == 0
           and len(g0.get(C86_CONST_STORE, [])) == 0)
    METRICS["D0"] = {"hits": h0, "stws": len(d0["stws"])}
    check("D0：默认 B-only 基线 8 s（无 CF/CIS22 模型）——boot 正对照命中，"
          "`0x1A2C86` 与 `0x1A2CF8` 均 0 次，证明后续正例命中不恒真",
          ok0, METRICS["D0"])

    cf_td = tempfile.mkdtemp(prefix="r331_cf_")
    img = os.path.join(cf_td, "fat32.img")
    try:
        pnf.build_fat32_image(img, pnf.GEOM4)
        cf_env = dict(CF_ENV)
        cf_env.update({"D300_CF_IMG": img, "D300_CF_RW": "1"})

        # D1: frame buffer writer census + HMP row/descriptor/global reads.
        d1 = run_case([FRAME_ENTER, FRAME_RET, C86_ENTRY], runtime=12.0,
                      env_overrides=cf_env, stw_addr=FRAME_BUF_ADDR,
                      stw_len=0x200, regions=[
                          (GLOBAL_BASE, 0x100, "glob"),
                          (ROW_BASE, 0x50, "row")])
        g1 = by_pc(d1["regs"])
        entries = g1.get(FRAME_ENTER, [])
        rets = g1.get(FRAME_RET, [])
        c86s = g1.get(C86_ENTRY, [])
        t0 = entries[0]["steps"] if entries else -1
        t1 = rets[0]["steps"] if rets else -1
        c86_step = c86s[0]["steps"] if c86s else -1
        entry_fp = entries[0]["regs"].get(14) if entries else None
        frame_stws = [s for s in d1["stws"] if t0 <= s["steps"] <= t1] if t0 >= 0 and t1 >= 0 else []
        frame_pcs = sorted(set(s["pc"] for s in frame_stws))
        frame_counts = {}
        for s in frame_stws:
            key = hex(s["pc"])
            frame_counts[key] = frame_counts.get(key, 0) + 1
        target_hits = {}
        for off in TARGET_OFFS:
            hits = [s for s in frame_stws
                    if s["addr"] <= FRAME_BUF_ADDR + off < s["addr"] + s["size"]]
            target_hits[hex(off)] = [
                {"pc": hex(s["pc"]), "off": hex(s["addr"] - FRAME_BUF_ADDR),
                 "size": s["size"], "old": s["old"], "new": s["new"]}
                for s in hits
            ]
        glob = d1["mems"].get("glob")
        row = d1["mems"].get("row")
        desc = d1["mems"].get("desc")
        glob_vals = None
        if glob is not None:
            glob_vals = {
                "u16_5e": (glob[0x5E] << 8) | glob[0x5F],
                "b76": glob[0x76], "b77": glob[0x77],
            }
        desc_vals = None
        if desc is not None:
            desc_vals = {"len": len(desc), "b5e": desc[0x5E], "b5f": desc[0x5F],
                         "b76": desc[0x76], "b77": desc[0x77],
                         "nz": sum(1 for b in desc if b),
                         "nz_offsets": [hex(i) for i, b in enumerate(desc) if b]}
        row_vals = None
        if row is not None:
            row_vals = {"ptr": hex(int.from_bytes(row[0x10:0x14], "big"))}

        ok_frame = (len(entries) == 1 and len(rets) == 1 and len(c86s) == 1
                    and 0 <= t0 < c86_step < t1
                    and entry_fp == FRAME_FP
                    and entry_fp + FRAME_BUF_FP_DELTA == FRAME_BUF_ADDR)
        ok_frame = ok_frame and frame_pcs == [FRAME_ZERO_STORE, DESC_COPY_STORE]
        ok_frame = ok_frame and frame_counts.get(hex(FRAME_ZERO_STORE)) == 512
        ok_frame = ok_frame and frame_counts.get(hex(DESC_COPY_STORE)) == 256
        ok_frame = ok_frame and all(
            len(target_hits[hex(off)]) == 2
            and all(h["old"] == 0 and h["new"] == 0 for h in target_hits[hex(off)])
            and {h["pc"] for h in target_hits[hex(off)]} ==
            {hex(FRAME_ZERO_STORE), hex(DESC_COPY_STORE)}
            for off in TARGET_OFFS)
        METRICS["D1"] = {
            "hits": {hex(pc): len(g1.get(pc, [])) for pc in (
                FRAME_ENTER, FRAME_RET, C86_ENTRY)},
            "steps": {"entry": t0, "c86": c86_step, "ret": t1},
            "entry_fp": hex(entry_fp) if entry_fp is not None else None,
            "frame_stores": frame_counts,
            "target_hits": target_hits,
            "row": row_vals, "desc": desc_vals, "glob": glob_vals,
        }
        check("D1：CF 模型组合 12 s——0x1A1E80 帧内仅 0x1A1EA8(512 字节清零) "
              "与 0x1A2914(256 个 sth 描述符拷贝) 写 0x200 栈缓冲；目标偏移 "
              "0x5E/0x76/0x77 仅这两站点写且 old/new 全 0；C86 命中落在帧内；"
              "HMP row+0x10=0x60002000 描述符目标字节全 0、全局暂存区目标全 0",
              ok_frame, {
                  "hits": METRICS["D1"]["hits"],
                  "steps": METRICS["D1"]["steps"],
                  "frame_stores": frame_counts,
                  "row": row_vals, "desc": desc_vals, "glob": glob_vals,
              })

        ok_hmp = (row_vals is not None and row_vals["ptr"] == "0x60002000"
                  and desc_vals is not None and desc_vals["len"] == 512
                  and desc_vals["b5e"] == 0 and desc_vals["b5f"] == 0
                  and desc_vals["b76"] == 0 and desc_vals["b77"] == 0
                  and desc_vals["nz"] == 6
                  and glob_vals == {"u16_5e": 0, "b76": 0, "b77": 0})
        METRICS["D2_hmp"] = {"row": row_vals, "desc": desc_vals, "glob": glob_vals}
        check("D2：同组合 HMP 只读——row0+0x10 指针为 0x60002000；其 0x200 "
              "字节描述符 0x5E/0x5F/0x76/0x77 全 0（仅 6 个非零字节，均在低 "
              "偏移）；全局暂存区 u16[0x9F5A353A]=0、[0x9F5A3552]=0、"
              "[0x9F5A3553]=0",
              ok_hmp, METRICS["D2_hmp"])

        # D3: staging buffer store watch (boot zero + memcpy + byteswap).
        d3 = run_case([C86_ENTRY, D02_ENTRY, MEMCPY_ENTRY], runtime=12.0,
                      env_overrides=cf_env, stw_addr=GLOBAL_BASE,
                      stw_len=0x200, regions=None)
        g3 = by_pc(d3["regs"])
        stage_pcs = sorted(set(s["pc"] for s in d3["stws"]))
        stage_counts = {}
        for s in d3["stws"]:
            key = hex(s["pc"])
            stage_counts[key] = stage_counts.get(key, 0) + 1
        target_stage = {}
        for off in TARGET_OFFS:
            hits = [s for s in d3["stws"]
                    if s["addr"] <= GLOBAL_BASE + off < s["addr"] + s["size"]]
            target_stage[hex(off)] = [
                {"pc": hex(s["pc"]), "off": hex(s["addr"] - GLOBAL_BASE),
                 "size": s["size"], "old": s["old"], "new": s["new"],
                 "steps": s["steps"]}
                for s in hits
            ]
        late_ok = all(
            h["old"] == 0 and h["new"] == 0
            for off in TARGET_OFFS for h in target_stage[hex(off)]
            if h["pc"] in (hex(MEMCPY_STORE_PC), hex(C86_SWAP_STORE)))
        ok_stage = (len(g3.get(C86_ENTRY, [])) == 1
                    and len(g3.get(D02_ENTRY, [])) == 0
                    and len(g3.get(MEMCPY_ENTRY, [])) == 1
                    and stage_pcs == [BOOT_ZERO_PC, C86_SWAP_STORE, MEMCPY_STORE_PC]
                    and stage_counts.get(hex(BOOT_ZERO_PC)) == 128
                    and stage_counts.get(hex(MEMCPY_STORE_PC)) == 512
                    and stage_counts.get(hex(C86_SWAP_STORE)) == 256
                    and late_ok
                    and all(len(target_stage[hex(off)]) == 3 for off in TARGET_OFFS))
        METRICS["D3"] = {
            "hits": {hex(pc): len(g3.get(pc, [])) for pc in (
                C86_ENTRY, D02_ENTRY, MEMCPY_ENTRY)},
            "stage_store_counts": stage_counts,
            "target_hits": target_stage,
        }
        check("D3：同组合 12 s 全局暂存区写监控——仅 3 个站点写 0x9F5A34DC.."
              "+0x1FF：boot 零清 0x40384(128×4B)、memcpy 0x1B69B4(512×1B)、"
              "C86 字节交换 0x1A2CB8(256×2B)；目标偏移 old/new 全 0，D02 未进入",
              ok_stage, {
                  "hits": METRICS["D3"]["hits"],
                  "stage_store_counts": stage_counts,
                  "target_hits": {k: len(v) for k, v in target_stage.items()},
              })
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
               / "r331_global_fields_upstream_writer")
    art_json = art_dir / "r331_global_fields_upstream_writer.json"
    art_dir.mkdir(parents=True, exist_ok=True)
    out = {
        "round": 331,
        "known_issues": "§一.3 P1 (writer/source of global staging fields 0x9F5A353A/0x9F5A3552/0x9F5A3553; R330 residual)",
        "p1_status": "OPEN",
        "scope": "pure byteswap/gate model + read-only B ROM decode + existing default-off CF/CIS22/FAT32/TIMER_TICK model combo QEMU reglog/stw/HMP; no C/H change; no new env; no RAM/flag/IRQ/frame injection",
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
