#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r332_row_desc_pointer_upstream_census.py — Round 332（P1 §一.3）

承接 R331：R331 已把共享全局状态字段 `0x9F5A353A/0x9F5A3552/0x9F5A3553`
的上游闭合到 `u32[row+0x10]` 指向的 0x200 字节窗口经拷贝+16 位字节交换；
本轮定位 `u32[row+0x10]` 描述符指针本身的写者与取值来源（纯只读）：

- S1 行表初始化函数 `0x1A359C`（文面引用调用点 `0x1A1A72`/`0x1A1BF8`）在
  `u32[row]==0` 时初始化 row+0x00..+0x20：`+0x00=0x60000000`、
  `+0x04=0x60001000`、`+0x08=0x60002000`、`+0x0C=0x60000200`、
  `+0x10=row+0x08=0x60002000`、`+0x14=0x60000400`、`+0x18=0xDC0`、
  `+0x1C=0x46C`、`+0x20=0x98`；`+0x10` 写入点为 `0x1A3626`（先读
  `row+0x08`）。
- S2 选择器 `0x1A363A`（字面引用调用点 `0x1A1B50`）读取 `u8[0x84A1]`：
  等于 1 时 `row+0x10 <- row+0x0C`（写点 `0x1A3668`），否则
  `row+0x10 <- row+0x08`（写点 `0x1A3678`）。
- S3 两个候选指针 `0x60002000`/`0x60000200` 均落在 CF 模型窗口
  `0x60000000..+CF_MMIO_SIZE(0x4000)` 内；目标偏移 0x5E/0x76/0x77
  远高于 ATA taskfile 低偏移寄存器区。
- 动态（既有默认关 CF/CIS22/空白 FAT32/TIMER_TICK 组合，11 s 只读）：
  D1 对 row0 全 0x50 字节做 stw 普查，`row+0x10` 仅两个写点：
  `0x1A3626`（0→0x60002000，step 254105）与 `0x1A3678`
  （0x60002000→0x60002000，step 1175020，选择器走 `row+0x08` 分支）；
  D2 对窗口 `0x60002000..+0x1FF` 做 stw 普查，全部 CF 窗口写均落在
  低偏移 ATA taskfile（偏移 0..7），目标偏移 0x5E/0x76/0x77 命中 0 次，
  故 R331 的暂存区目标字节全 0 来自该 CF 窗口高位未写，而非仅描述符
  文件内容；D0 默认 B-only 8 s 对照证明 row 初始化与选择器在默认 B
  启动路径也自然运行（不依赖 CF 器件模型）。

纯只读取证：零 C/H 改动、零新增环境变量、零 RAM/flag/IRQ/帧注入；
不把默认关 CF 器件模型组合表述为无模型自然打通。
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
CF_H = REPO / "qemu-fr" / "hw" / "fr" / "d300_cf_internal.h"
B_BASE = 0x40000
BOOT_ROW_ZERO_PC = 0x403AE
ROW_BASE = 0x8400
CF_BASE = 0x60000000
CF_WINDOW_LO = 0x60002000
ROW_DESC_OFF = 0x10
TARGET_OFFS = (0x5E, 0x76, 0x77)

ROW_INIT_ENTRY = 0x1A359C
ROW_INIT_CALLERS = (0x1A1A72, 0x1A1BF8)
ROW_INIT_STORES = {
    0x00: 0x1A3600, 0x04: 0x1A360A, 0x08: 0x1A3614, 0x0C: 0x1A361E,
    0x10: 0x1A3626, 0x14: 0x1A3636, 0x18: 0x1A35CE, 0x1C: 0x1A35D6,
    0x20: 0x1A35E0,
}
ROW_INIT_VALUES = {
    0x00: 0x60000000, 0x04: 0x60001000, 0x08: 0x60002000,
    0x0C: 0x60000200, 0x10: 0x60002000, 0x14: 0x60000400,
    0x18: 0x00000DC0, 0x1C: 0x0000046C, 0x20: 0x00000098,
}
ROW_SELECT_ENTRY = 0x1A363A
ROW_SELECT_CALLER = 0x1A1B50
ROW_SELECT_GATE_PC = 0x1A365C
ROW_SELECT_BRANCH1_STORE = 0x1A3668
ROW_SELECT_BRANCH2_STORE = 0x1A3678
FRAME_ENTRY = 0x1A1E84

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
    return t.strip()


def norm_line(data, pc):
    return " ".join(raw_line(data, pc).split(";")[0].split())


def parse_cf_mmio_size():
    if not CF_H.exists():
        return None
    txt = CF_H.read_text(encoding="utf-8", errors="replace")
    m = re.search(r"#define\s+CF_MMIO_SIZE\s+(0x[0-9A-Fa-f]+|\d+)", txt)
    if not m:
        return None
    return int(m.group(1), 0)


def initial_row_fields(arg_ge0):
    """Pure model of 0x1A359C zero-row initialization for row index arg."""
    base = ROW_BASE + arg_ge0 * 0x50
    return {
        "row_base": base,
        "fields": {off: val for off, val in ROW_INIT_VALUES.items()},
        "gate_byte_24": 0,
    }


def select_row_ptr(gate_byte, p08, p0c):
    """Pure model of 0x1A363A selector: u8[0x84A1]==1 picks +0x0C else +0x08."""
    return p0c if (gate_byte & 0xFF) == 1 else p08


def window_target_hits(write_off, write_size, targets=TARGET_OFFS):
    return [t for t in targets if write_off <= t < write_off + write_size]


def pure_audit():
    init0 = initial_row_fields(0)
    init0_ok = (init0["row_base"] == ROW_BASE and init0["gate_byte_24"] == 0
                and init0["fields"] == ROW_INIT_VALUES
                and init0["fields"][0x10] == init0["fields"][0x08])
    init1 = initial_row_fields(1)
    init1_ok = init1["row_base"] == 0x8450 and init1["fields"] == ROW_INIT_VALUES
    METRICS["P1"] = {"init0": init0, "init1_base": hex(init1["row_base"])}
    check("P1：0x1A359C 行初始化纯模型——row0 九字段常量与动态观测一致"
          "（+0x00/+0x04/+0x08/+0x0C/+0x10/+0x14/+0x18/+0x1C/+0x20），"
          "且初值 +0x10 直接取自 +0x08=0x60002000；row1 基址步长 0x50=0x8450",
          init0_ok and init1_ok, {"row0": init0, "row1_base": hex(init1["row_base"])})

    # 256 gate bytes: only 1 selects +0x0C; all others select +0x08.
    picks = [select_row_ptr(g, 0x11111111, 0x22222222) for g in range(256)]
    n_p0c = sum(1 for x in picks if x == 0x22222222)
    n_p08 = sum(1 for x in picks if x == 0x11111111)
    matrix = {
        "gate0_row0": select_row_ptr(0, 0x60002000, 0x60000200),
        "gate1_row0": select_row_ptr(1, 0x60002000, 0x60000200),
        "gate2_row0": select_row_ptr(2, 0x60002000, 0x60000200),
        "custom_gate1": select_row_ptr(1, 0x11111111, 0x22222222),
        "custom_gate0": select_row_ptr(0, 0x11111111, 0x22222222),
    }
    p2_ok = (n_p0c == 1 and n_p08 == 255
             and matrix["gate0_row0"] == 0x60002000
             and matrix["gate1_row0"] == 0x60000200
             and matrix["gate2_row0"] == 0x60002000
             and matrix["custom_gate1"] == 0x22222222)
    METRICS["P2"] = {"n_p0c": n_p0c, "n_p08": n_p08, "matrix": matrix}
    check("P2：0x1A363A 选择器纯模型——穷举 256 个门控字节恰 1 个"
          "（gate==1）选 row+0x0C，其余 255 个选 row+0x08；反事实自定值矩阵"
          "证明上界/分支非恒真；row0 两候选指针为 0x60002000/0x60000200",
          p2_ok, METRICS["P2"])


def static_audit(brom):
    # S1 row initializer anchors and callers.
    init_checks = {}
    init_ok = True
    for pc in ROW_INIT_CALLERS:
        t = raw_line(brom, pc)
        init_checks[hex(pc)] = t
        init_ok = init_ok and "#0x1A359C" in t
    for pc, want in {
        0x1A35AE: "#0x8400",
        0x1A35C2: "#0x60000000",
        0x1A35E2: "#0x61000000",
        0x1A35C8: "#0x1C0",
        0x1A35CA: "lduh",
        0x1A35D0: "#0x2C",
        0x1A35D8: "#0x98",
        0x1A35FA: "ld",
        0x1A3620: "#0x8, r13",
        0x1A3622: "ld",
        0x1A3624: "#0x10, r13",
        0x1A3626: "st",
        0x1A362A: "#0x24, r13",
        0x1A362C: "stb",
    }.items():
        t = raw_line(brom, pc)
        init_checks[hex(pc)] = t
        init_ok = init_ok and (want in t)
    for off, pc in ROW_INIT_STORES.items():
        t = raw_line(brom, pc)
        init_checks[hex(pc)] = t
        init_ok = init_ok and ("st" in t)
    METRICS["S1"] = {"anchors": init_checks}
    check("S1：行初始化静态锚点——`0x1A1A72`/`0x1A1BF8` 装载 "
          "`#0x1A359C`，函数内 9 个 row 字段写点（`+0x00` 至 `+0x20`）；"
          "其中 `0x1A3620` 取 `#0x8` 偏移、`0x1A3622 ld` 读 row+0x08、"
          "`0x1A3624` 置 `#0x10` 偏移、`0x1A3626 st` 写 row+0x10",
          init_ok, init_checks)

    # S2 selector anchors and caller.
    sel_checks = {}
    sel_ok = "#0x1A363A" in raw_line(brom, ROW_SELECT_CALLER)
    sel_checks[hex(ROW_SELECT_CALLER)] = raw_line(brom, ROW_SELECT_CALLER)
    for pc, want in {
        0x1A363A: "#0x50, r0",
        0x1A363C: "mul",
        0x1A363E: "#0x8400",
        0x1A3656: "#0x84A1",
        0x1A365C: "ldub",
        0x1A365E: "#0x1, r0",
        0x1A3660: "bne",
        0x1A3662: "#0xC, r13",
        0x1A3664: "ld",
        0x1A3666: "#0x10, r13",
        0x1A3668: "st",
        0x1A3672: "#0x8, r13",
        0x1A3674: "ld",
        0x1A3676: "#0x10, r13",
        0x1A3678: "st",
        0x1A367E: "stb",
    }.items():
        t = raw_line(brom, pc)
        sel_checks[hex(pc)] = t
        sel_ok = sel_ok and (want in t)
    METRICS["S2"] = {"anchors": sel_checks}
    check("S2：选择器静态锚点——`0x1A1B50` 装载 `#0x1A363A`；"
          "`0x1A3656` 取 `#0x84A1`、`0x1A365C ldub`、`0x1A365E cmp #1`、"
          "`0x1A3660 bne`；gate==1 分支 `0x1A3662/64/66/68` 将 row+0x0C "
          "写入 row+0x10，否则 `0x1A3672/74/76/78` 将 row+0x08 写入 row+0x10",
          sel_ok, sel_checks)

    # S3 CF window range from QEMU header.
    mmio_size = parse_cf_mmio_size()
    cands = {
        "row_08_ptr": ROW_INIT_VALUES[0x08],
        "row_0c_ptr": ROW_INIT_VALUES[0x0C],
    }
    in_window = {k: (CF_BASE <= v < CF_BASE + (mmio_size or 0)) for k, v in cands.items()}
    target_addrs = {hex(v + off): True for v in cands.values() for off in TARGET_OFFS}
    s3_ok = (mmio_size == 0x4000 and all(in_window.values())
             and all(t > 0x0E for t in TARGET_OFFS)
             and all(CF_BASE <= int(a, 16) < CF_BASE + mmio_size for a in target_addrs))
    METRICS["S3"] = {"cf_mmio_size": hex(mmio_size) if mmio_size else None,
                     "candidates": {k: hex(v) for k, v in cands.items()},
                     "in_cf_window": in_window,
                     "target_absolute": sorted(target_addrs)}
    check("S3：CF 窗口静态范围——`d300_cf_internal.h` `CF_MMIO_SIZE=0x4000`，"
          "两候选指针 `0x60002000`/`0x60000200` 均在 CF 窗口内；目标偏移 "
          "0x5E/0x76/0x77 均大于 ATA taskfile 末偏移 0x0E，落在 MMIO 高位区",
          s3_ok, METRICS["S3"])


def run_case(pcs, runtime, env_overrides, stw_addr, stw_len, regions=None,
             stw_max=200000):
    td = tempfile.mkdtemp(prefix="r332_")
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
    if not (os.path.exists(QEMU) and os.path.exists(FWB)):
        RESULTS.append({"name": "D：环境缺失", "pass": False,
                        "detail": "QEMU/FWB missing"})
        print("FAIL D：环境缺失 | QEMU/FWB missing", flush=True)
        return

    # D0 default B-only control: row init + selector also run without CF model.
    d0 = run_case([BOOT_ROW_ZERO_PC, ROW_INIT_ENTRY, ROW_SELECT_ENTRY],
                  runtime=8.0, env_overrides=None, stw_addr=ROW_BASE,
                  stw_len=0x50, regions=None)
    g0 = by_pc(d0["regs"])
    p10 = [s for s in d0["stws"]
           if s["addr"] <= ROW_BASE + 0x10 < s["addr"] + s["size"]]
    p10_sig = [(hex(s["pc"]), s["old"], s["new"]) for s in p10]
    ok0 = (len(g0.get(BOOT_ROW_ZERO_PC, [])) >= 1
           and len(g0.get(ROW_INIT_ENTRY, [])) == 3
           and len(g0.get(ROW_SELECT_ENTRY, [])) == 1
           and p10_sig == [(hex(BOOT_ROW_ZERO_PC), 0, 0),
                           ("0x1a3626", 0, 0x60002000),
                           ("0x1a3678", 0x60002000, 0x60002000)])
    METRICS["D0"] = {"hits": {hex(pc): len(g0.get(pc, [])) for pc in (
        BOOT_ROW_ZERO_PC, ROW_INIT_ENTRY, ROW_SELECT_ENTRY)},
        "row10_writes": [{"pc": hex(s["pc"]), "old": s["old"],
                          "new": s["new"], "steps": s["steps"]} for s in p10],
        "stws": len(d0["stws"])}
    check("D0：默认 B-only 8 s 对照——`0x1A359C` 3 次、`0x1A363A` 1 次，"
          "row+0x10 写点同为 `0x403AE` 零清、`0x1A3626` 置 0x60002000、"
          "`0x1A3678` 重选 0x60002000；说明 row 描述符指针初始化与选择器"
          "在默认 B 启动路径即自然运行，不依赖 CF 器件模型",
          ok0, METRICS["D0"])

    cf_td = tempfile.mkdtemp(prefix="r332_cf_")
    img = os.path.join(cf_td, "fat32.img")
    try:
        pnf.build_fat32_image(img, pnf.GEOM4)
        cf_env = dict(CF_ENV)
        cf_env.update({"D300_CF_IMG": img, "D300_CF_RW": "1"})

        # D1 row0 0x50-byte store census + HMP final row.
        d1 = run_case([ROW_INIT_ENTRY, ROW_SELECT_ENTRY, FRAME_ENTRY],
                      runtime=11.0, env_overrides=cf_env, stw_addr=ROW_BASE,
                      stw_len=0x50, regions=[(ROW_BASE, 0x50, "row")])
        g1 = by_pc(d1["regs"])
        row_writes = {}
        for off in ROW_INIT_STORES:
            hits = [s for s in d1["stws"]
                    if s["addr"] <= ROW_BASE + off < s["addr"] + s["size"]]
            init_hits = [s for s in hits if s["pc"] in ROW_INIT_STORES.values()]
            row_writes[hex(off)] = [
                {"pc": hex(s["pc"]), "old": s["old"], "new": s["new"],
                 "size": s["size"], "steps": s["steps"]} for s in hits
            ]
        ptr_hits = [s for s in d1["stws"]
                    if s["addr"] <= ROW_BASE + ROW_DESC_OFF < s["addr"] + s["size"]]
        ptr_nonboot = [s for s in ptr_hits if s["pc"] != BOOT_ROW_ZERO_PC]
        ptr_summary = [{"pc": hex(s["pc"]), "old": s["old"], "new": s["new"],
                        "size": s["size"], "steps": s["steps"]} for s in ptr_hits]
        row = d1["mems"].get("row")
        hmp_fields = {}
        if row is not None:
            for off in ROW_INIT_STORES:
                hmp_fields[hex(off)] = int.from_bytes(row[off:off + 4], "big")
        expected_hmp = {hex(k): v for k, v in ROW_INIT_VALUES.items()}
        hmp_ok = (len(row) >= 0x24 and hmp_fields == expected_hmp
                  if row is not None else False)
        init_values_ok = all(
            any(s["pc"] == ROW_INIT_STORES[off] and s["new"] == ROW_INIT_VALUES[off]
                for s in d1["stws"]
                if s["addr"] <= ROW_BASE + off < s["addr"] + s["size"])
            for off in ROW_INIT_STORES)
        init_mismatches = {}
        for off in ROW_INIT_STORES:
            got = [{"pc": hex(s["pc"]), "old": s["old"], "new": s["new"]}
                   for s in d1["stws"]
                   if s["addr"] <= ROW_BASE + off < s["addr"] + s["size"]]
            if not any(s["pc"] == ROW_INIT_STORES[off]
                       and s["new"] == ROW_INIT_VALUES[off]
                       for s in d1["stws"]
                       if s["addr"] <= ROW_BASE + off < s["addr"] + s["size"]):
                init_mismatches[hex(off)] = {
                    "want_pc": hex(ROW_INIT_STORES[off]),
                    "want_new": ROW_INIT_VALUES[off],
                    "got": got,
                }
        ptr_ok = (len(ptr_hits) == 3 and len(ptr_nonboot) == 2
                  and ptr_hits[0]["pc"] == BOOT_ROW_ZERO_PC
                  and ptr_hits[0]["old"] == 0 and ptr_hits[0]["new"] == 0
                  and ptr_nonboot[0]["pc"] == 0x1A3626
                  and ptr_nonboot[0]["old"] == 0
                  and ptr_nonboot[0]["new"] == 0x60002000
                  and ptr_nonboot[1]["pc"] == 0x1A3678
                  and ptr_nonboot[1]["old"] == 0x60002000
                  and ptr_nonboot[1]["new"] == 0x60002000)
        ok1 = (len(g1.get(ROW_INIT_ENTRY, [])) == 3
               and len(g1.get(ROW_SELECT_ENTRY, [])) == 1
               and len(g1.get(FRAME_ENTRY, [])) == 1
               and ptr_ok and init_values_ok
               and hmp_ok)
        METRICS["D1"] = {
            "hits": {hex(pc): len(g1.get(pc, [])) for pc in (
                ROW_INIT_ENTRY, ROW_SELECT_ENTRY, FRAME_ENTRY)},
            "row10_writes": ptr_summary,
            "row_writes_by_off": {k: len(v) for k, v in row_writes.items()},
            "hmp_fields": {k: hex(v) for k, v in hmp_fields.items()},
            "init_values_ok": init_values_ok,
            "init_mismatches": init_mismatches,
            "ptr_ok": ptr_ok,
            "hmp_ok": hmp_ok,
        }
        check("D1：CF 模型组合 11 s row0 全字段写普查——`0x1A359C` 3 次、"
              "`0x1A363A` 1 次；row+0x10 除 boot 零清外仅 2 个写点 "
              "`0x1A3626`（0→0x60002000）与 `0x1A3678`（0x60002000→"
              "0x60002000，gate!=1 选 row+0x08 分支）；9 个字段初值与 HMP "
              "终态一致",
              ok1, {
                  "hits": METRICS["D1"]["hits"],
                  "row10_writes": ptr_summary,
                  "hmp_fields": METRICS["D1"]["hmp_fields"],
                  "init_mismatches": init_mismatches,
                  "ptr_ok": ptr_ok,
                  "init_values_ok": init_values_ok,
              })

        # D2 window 0x60002000..+0x1FF store census.
        d2 = run_case([ROW_SELECT_ENTRY, FRAME_ENTRY, ROW_INIT_ENTRY],
                      runtime=11.0, env_overrides=cf_env,
                      stw_addr=CF_WINDOW_LO, stw_len=0x200, regions=None)
        g2 = by_pc(d2["regs"])
        off_counts = {}
        off_max = -1
        for s in d2["stws"]:
            o = s["addr"] - CF_WINDOW_LO
            off_counts[o] = off_counts.get(o, 0) + 1
            off_max = max(off_max, o + s["size"] - 1)
        target_hits = {}
        for off in TARGET_OFFS:
            hits = [s for s in d2["stws"]
                    if s["addr"] <= CF_WINDOW_LO + off < s["addr"] + s["size"]]
            target_hits[hex(off)] = len(hits)
        ok2 = (len(d2["stws"]) > 0 and off_max <= 0x0E
               and all(n == 0 for n in target_hits.values())
               and len(g2.get(ROW_SELECT_ENTRY, [])) == 1
               and len(g2.get(FRAME_ENTRY, [])) == 1
               and len(g2.get(ROW_INIT_ENTRY, [])) == 3)
        METRICS["D2"] = {
            "hits": {hex(pc): len(g2.get(pc, [])) for pc in (
                ROW_SELECT_ENTRY, FRAME_ENTRY, ROW_INIT_ENTRY)},
            "stw_total": len(d2["stws"]),
            "write_offsets": {hex(k): v for k, v in sorted(off_counts.items())},
            "max_written_byte": hex(off_max),
            "target_hits": target_hits,
        }
        check("D2：CF 模型组合 11 s 窗口 `0x60002000..+0x1FF` 写普查——"
              "CF 窗口写仅落在 ATA taskfile 低偏移（最大写入字节 <=0x0E），"
              "目标偏移 0x5E/0x76/0x77 命中均 0，故 R331 暂存区目标字节全 0 "
              "与 CF 窗口高位未被写一致",
              ok2, {
                  "stw_total": METRICS["D2"]["stw_total"],
                  "max_written_byte": METRICS["D2"]["max_written_byte"],
                  "write_offsets": METRICS["D2"]["write_offsets"],
                  "target_hits": target_hits,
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
               / "r332_row_desc_pointer_upstream_census")
    art_json = art_dir / "r332_row_desc_pointer_upstream_census.json"
    art_dir.mkdir(parents=True, exist_ok=True)
    out = {
        "round": 332,
        "known_issues": "§一.3 P1 (upstream pointer u32[row+0x10] writers/selector and CF window target offsets; R331 residual)",
        "p1_status": "OPEN",
        "scope": "pure row-init/selector model + read-only B ROM decode + QEMU CF/CIS22/FAT32/TIMER_TICK combo stw/reglog/HMP; no C/H change; no new env; no RAM/flag/IRQ/frame injection",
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
