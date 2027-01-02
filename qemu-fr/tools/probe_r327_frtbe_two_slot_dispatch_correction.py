#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 327（P1 §一.1）：FRT_BE vec 0x3E 双回调槽 `[0x3F0E0]`/`[0x3F0E4]`
区分与 R208 槽位误读纠正（只读）。

背景与核心结论（A3000111.bin，A_BASE=0x80000，大端）：
  1. `0xAE08A`（Task1 G6 上游状态机入口）在固件中恰有 6 处 ldi:20 立即数
     引用：两处经 `0xAF436` 安装到 `[0x3F0E0]`（0xADEA4/0xAEB5C）、一处自身
     写入 `[0x3F050]`（0xAE0F6）、三处直接调用（0xAEC38/0xAECE0/0xAEDB2，
     最后一处是 call:d，延迟槽 0xAEDB8 stb r9,r0）。
  2. vec 0x3E ISR `0x8129C` 实际有**两个独立回调槽**：
       * 第一段：`0x812A6 ldi #0x3F0E0,r4`，B1 bit6+bit4 同时为 1 时
         `0x812C4 ld r4,r0` -> `0x812CC call r0` 调 `[0x3F0E0]`；
       * 第二段：`0x812AA ldi #0x3F0E4,r8`，B1 bit7+bit5 同时为 1 时
         `0x812E8 ld r8,r0` -> `0x812F0 call r0` 调 `[0x3F0E4]`。
     开机 `0xA7F7A..0xA7F82` 只把 `[0x3F0E4]` 装成 `0x0A92E8`；而
     `0xAF436` 把 `[0x3F0E0]` 装成 `0xAE08A`。R208 报告把第一段的
     `0x812CC call` 写成读取 `[0x3F0E4]`，并称 g4b 改写 `[0x3F0E4]=0xAE08A`；
     本轮证明这是两个槽的混读，g4b 不改写 `[0x3F0E4]`。
  3. 纯净路径（D300_A_D582=1 + DMA208 + B tick48，无 g4b）并不是“槽未登记”：
     watch `[0x3F0E0]` 已看到 `0xAF436 -> 0xAF462` 以完整 4 字节反复写入
     `0x000AE08A`（开机后 24 次级别），但 vec 0x3E ISR 入口 `0x8129C=0`，
     第一段两处门控/调用 PC `0x812B6=0`、`0x812BE=0`，说明自然路径缺的是
     FRT_BE vec 0x3E 中断事件本身，而不是回调槽未装。
  4. g4b 诊断注入下：`0x8129C>=1`、`0x812B6>=1`、`0x812BE>=1`，第一段槽
     `[0x3F0E0]` 被 `0xAF462` 反复写 0x000AE08A、被 `0xAF49C` 清 0；第二段
     调用 PC `0x812F0=0`，`[0x3F0E4]` watch 仅开机清零与 `0xA7F82` 写
     `0x000A92E8`，无任何 `0xAE08A` 写。即 g4b 补的是 B1 bit6/bit4 门控，
     让第一段把已安装的 `[0x3F0E0]=0xAE08A` 调起来，与 `[0x3F0E4]` 无关。
  5. P1 §一.1 自然启动缺口仍 [OPEN]：本轮只做只读纠正/缩小边界，不改 C/H、
     不加 env、不注入 RAM/flag/IRQ/帧，不把 g4b 诊断链表述为自然打通。

运行：
    python3 -u qemu-fr/tools/probe_r327_frtbe_two_slot_dispatch_correction.py
"""
import json
import os
import re
import shutil
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
for extra in (REPO / "emu", REPO / "qemu-fr" / "tools"):
    if str(extra) not in sys.path:
        sys.path.insert(0, str(extra))

import fr_dis  # noqa: E402
from fr_emu import TABLE  # noqa: E402
import probe_r147_flag9_1000_cmd05_g4_81700 as p147  # noqa: E402
import probe_r154_d582_vec1d_g6_writer2 as p154  # noqa: E402
import probe_r208_frtbe_ser560_chain as p208  # noqa: E402
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402

FW_A = REPO / "data" / "A3000111.bin"
BASE_A = 0x80000
ART = (REPO / "results" / "analysis" / "artifacts" /
       "r327_frtbe_two_slot_dispatch_correction")
OUT = ART / "r327_frtbe_two_slot_dispatch_correction.json"

HANDLER = 0xAE08A
ISR3E = 0x8129C
GATE_B6 = 0x812B6
GATE_BOTH = 0x812BE
SECOND_CALL = 0x812F0
SLOT0 = 0x3F0E0
SLOT4 = 0x3F0E4

REG_RE = re.compile(
    r"FR: REG pc=0x([0-9a-fA-F]+) ps=0x([0-9a-fA-F]+)(.*?)第\s*(\d+)\s*次\s*steps=(\d+)")
REG_ITEM_RE = re.compile(r"r(\d+)=0x([0-9a-fA-F]+)")
WATCH_RE = re.compile(
    r"^W step=(\d+) addr=0x([0-9a-fA-F]+) size=(\d+) old=([0-9a-fA-F]+) "
    r"new=([0-9a-fA-F]+)(?: \(同值\))? pc=0x([0-9a-fA-F]+)")


class Reporter:
    def __init__(self):
        self.checks = []
        self.info = []

    def check(self, name, ok, detail=""):
        ok = bool(ok)
        self.checks.append({"name": name, "ok": ok, "detail": str(detail)[:8000]})
        print("[%s] %s%s" % ("PASS" if ok else "FAIL", name,
                            (" :: " + str(detail)[:500]) if not ok else ""),
              flush=True)
        return ok

    def note(self, key, detail):
        self.info.append({"key": key, "detail": str(detail)[:4000]})


def _lines(lo, hi):
    fr_dis.ANNOTATE = True
    return [" ".join(x.lower().split())
            for x in fr_dis.disasm_addr(FW_A.read_bytes(), lo, hi, BASE_A)]


def _has(lines, pc, sub):
    pre = "%08x" % pc
    sub = " ".join(sub.lower().split())
    return any(x.startswith(pre) and sub in x for x in lines)


def scan_ldi20(targets):
    """全 ROM 顺序解码，收集 ldi:20 立即数落入 targets 的指令地址。"""
    fw = FW_A.read_bytes()
    hits = {t: [] for t in targets}
    p = 0
    n = len(fw)
    while p < n:
        r = TABLE.decode(fw, p)
        if not r:
            p += 2
            continue
        mnem, _b, vals, size, _w = r
        if mnem == "ldi:20":
            v = vals.get("i20")
            if isinstance(v, int) and v in hits:
                hits[v].append(BASE_A + p)
        p += size
    return hits


def frtbe_dispatch(b1, slot):
    """vec 0x3E ISR 第一段纯函数模型：B1 bit6(0x40)+bit4(0x10) 门控与槽值。"""
    if not (b1 & 0x40):
        return "skip_bit6"
    if not (b1 & 0x10):
        return "skip_bit4"
    if slot == 0:
        return "fallback"
    return "call:0x%X" % slot


def parse_watch(path):
    rows = []
    if not path.exists():
        return rows
    for line in path.read_text(errors="replace").splitlines():
        m = WATCH_RE.match(line.strip())
        if not m:
            continue
        rows.append({
            "step": int(m.group(1)),
            "addr": int(m.group(2), 16),
            "size": int(m.group(3)),
            "old": m.group(4).lower(),
            "new": m.group(5).lower(),
            "pc": int(m.group(6), 16),
        })
    return rows


def word_summary(rows, base):
    """把 base..base+3 的字节写事件按 step 汇聚为 32 位大端字。"""
    groups = {}
    writers = set()
    for e in rows:
        if base <= e["addr"] <= base + 3:
            off = e["addr"] - base
            g = groups.setdefault(e["step"], {"bytes": {}, "writers": set()})
            g["bytes"][off] = int(e["new"], 16)
            g["writers"].add("0x%x" % e["pc"])
            writers.add("0x%x" % e["pc"])
    words = []
    for step in sorted(groups):
        bs = groups[step]["bytes"]
        word = 0
        for off, b in bs.items():
            word |= b << (8 * (3 - off))
        words.append({
            "step": step,
            "word": "0x%08X" % word,
            "complete4": set(bs.keys()) == {0, 1, 2, 3},
            "bytes": {str(k): "%02x" % bs[k] for k in sorted(bs)},
            "writers": sorted(groups[step]["writers"]),
        })
    return {
        "n_word_events": len(words),
        "n_new_ae08a": sum(1 for w in words
                            if w["complete4"] and w["word"] == "0x000AE08A"),
        "n_new_zero": sum(1 for w in words
                           if w["complete4"] and w["word"] == "0x00000000"),
        "n_new_a92e8": sum(1 for w in words
                            if w["complete4"] and w["word"] == "0x000A92E8"),
        "writer_pcs": sorted(writers),
        "first_words": words[:8],
    }


def _reg_samples(text, pcs):
    counts = {pc: 0 for pc in pcs}
    first = {}
    for line in text.splitlines():
        m = REG_RE.search(line)
        if not m:
            continue
        pc = int(m.group(1), 16)
        if pc not in counts:
            continue
        counts[pc] += 1
        if pc not in first:
            regs = {"r%d" % int(k): "0x" + v.lower()
                    for k, v in REG_ITEM_RE.findall(m.group(3))}
            first[pc] = {"steps": int(m.group(5)), "regs": regs}
    return counts, first


def _strip_reglog(arg_list):
    pairs = list(zip(arg_list[0::2], arg_list[1::2]))
    keep = [x for pair in pairs
            if not (pair[1].startswith("fr-cpu.reglog-on-pc=")
                    or pair[1].startswith("fr-cpu.reglog-on-pc2=")
                    or pair[1].startswith("fr-cpu.reglog-on-pc3=")
                    or pair[1].startswith("fr-cpu.reglog-max="))
            for x in pair]
    return keep


def _run_case(label, mode, watch_addr, pcs, runtime):
    td = tempfile.mkdtemp(prefix="r327_")
    wlog = Path(td) / "watch.log"
    try:
        wb = dict(p147.ZERO_W_B)
        wb.pop("D300_TIMER_TICK", None)
        wb.pop("D300_CF", None)
        wb["D300_B_TICK48"] = "1"
        wa = dict(p147.ZERO_W_A)
        wa.update({"D300_A_D582": "1", "D300_A_DMA208": "1",
                   "D300_A_DMA208_DELAY_US": "20000",
                   "D300_WATCH": "0x%X" % watch_addr,
                   "D300_WATCH_LEN": "4",
                   "D300_WATCH_LOG": str(wlog)})
        base = (p208._clean_globals(pcs[0]) if mode == "clean"
                else p154._a_globals(pcs[0], "g4b"))
        ag = _strip_reglog(base)
        for i, pc in enumerate(pcs):
            key = "fr-cpu.reglog-on-pc" + ("" if i == 0 else str(i + 1))
            ag += ["-global", "%s=0x%X" % (key, pc)]
        ag += ["-global", "fr-cpu.reglog-max=100000"]
        b = SpiDuplexBridge(
            p154.QEMU, p154.FWA, str(REPO / "data" / "B3000111.bin"),
            runtime_b=runtime, reg_pc="0x%X" % pcs[0], a_globals=ag,
            watch_a=wa, watch_b=wb, a_debug="unimp")
        r = b.run(label=label)
        time.sleep(0.4)
        text = Path(r["a_log"]).read_text(errors="replace") if r.get("a_log") else ""
        counts, first = _reg_samples(text, pcs)
        rows = parse_watch(wlog)
        ws = word_summary(rows, watch_addr)
        keep_first = {hex(k): {"steps": v["steps"], "regs": v["regs"]}
                      for k, v in first.items()}
        return {
            "label": label, "mode": mode, "watch_addr": "0x%X" % watch_addr,
            "runtime_s": runtime, "phase": r.get("phase"),
            "error": r.get("error"), "b_count": r.get("b_count"),
            "pc_counts": {hex(k): v for k, v in counts.items()},
            "first": keep_first,
            "slot": ws,
        }
    finally:
        shutil.rmtree(td, ignore_errors=True)


def static_checks(rep, out):
    ins_dispatch = _lines(0x8129C, 0x81300)
    ins_install = _lines(0xAF450, 0xAF4A6)
    ins_boot = _lines(0xA7F70, 0xA7F8A)
    ins_generic = _lines(0xE1B94, 0xE1BA6)
    ins_ade = _lines(0xADE9C, 0xADEB6)
    ins_aeb = _lines(0xAEB58, 0xAEB6C)
    ins_aec = _lines(0xAEC34, 0xAEC40)
    ins_aece = _lines(0xAECDC, 0xAECE8)
    ins_aed = _lines(0xAEDA8, 0xAEDBA)

    refs = scan_ldi20({HANDLER, SLOT0, SLOT4, 0xA92E8})
    out["ldi20_refs"] = {hex(k): [hex(x) for x in v]
                         for k, v in sorted(refs.items())}

    s1 = (
        refs[HANDLER] == [0xADEA4, 0xAE0F6, 0xAEB5C, 0xAEC38, 0xAECE0, 0xAEDB2]
        and refs[SLOT0] == [0x812A6, 0xAF45E, 0xAF498, 0xE1B9E]
        and refs[0xA92E8] == [0xA7F7A]
        and 0x812AA in refs[SLOT4]
        and 0xA7F7E in refs[SLOT4]
    )
    rep.check("静态 S1：全 ROM ldi:20 扫描 0xAE08A 恰 6 处引用"
              "（0xADEA4/0xAE0F6/0xAEB5C/0xAEC38/0xAECE0/0xAEDB2）；"
              "0x3F0E0 恰 4 处（派发 0x812A6、安装 0xAF45E、清槽 0xAF498、"
              "通用写 0xE1B9E）；0xA92E8 只有开机 0xA7F7A 一处；0x3F0E4 "
              "同时被派发 0x812AA 与开机 0xA7F7E 引用", s1,
              {"refs": out["ldi20_refs"]})
    out["s1_ldi20_refs"] = {"ok": bool(s1)}

    s2 = (
        _has(ins_dispatch, 0x812A6, "ldi:20 #0x3f0e0, r4")
        and _has(ins_dispatch, 0x812AA, "ldi:20 #0x3f0e4, r8")
        and _has(ins_dispatch, 0x812B2, "btsth #0x4, r0")
        and _has(ins_dispatch, 0x812BA, "btsth #0x1, r0")
        and _has(ins_dispatch, 0x812C4, "ld r4, r0")
        and _has(ins_dispatch, 0x812CC, "call r0")
        and _has(ins_dispatch, 0x812E8, "ld r8, r0")
        and _has(ins_dispatch, 0x812F0, "call r0")
    )
    rep.check("静态 S2：vec 0x3E ISR 0x8129C 分两段：第一段 r4=0x3F0E0、"
              "0x812C4 ld r4,r0 -> 0x812CC call r0；第二段 r8=0x3F0E4、"
              "0x812E8 ld r8,r0 -> 0x812F0 call r0；R208 把第一段 0x812CC "
              "写成读取 [0x3F0E4] 是两个槽混读", s2)
    out["s2_two_slot_dispatch"] = {"ok": bool(s2)}

    s3 = (
        _has(ins_install, 0xAF45E, "ldi:20 #0x3f0e0, r12")
        and _has(ins_install, 0xAF462, "st r12, r4")
        and _has(ins_install, 0xAF498, "ldi:20 #0x3f0e0, r12")
        and _has(ins_install, 0xAF49C, "st r12, r0")
        and _has(ins_generic, 0xE1B9E, "ldi:20 #0x3f0e0, r12")
        and _has(ins_generic, 0xE1BA2, "st r12, r4")
        and _has(ins_boot, 0xA7F7A, "ldi:20 #0xa92e8, r0")
        and _has(ins_boot, 0xA7F7E, "ldi:20 #0x3f0e4, r12")
        and _has(ins_boot, 0xA7F82, "st r12, r0")
    )
    rep.check("静态 S3：0xAF436 路径 0xAF462 写 [0x3F0E0]=r4、0xAF49C 清 0，"
              "另有通用写 0xE1BA2；开机 0xA7F7A/0xA7F7E/0xA7F82 只把 "
              "0x0A92E8 写入 [0x3F0E4]；两槽各自安装、无静态交叉写",
              s3)
    out["s3_install_and_clear"] = {"ok": bool(s3)}

    s4 = (
        _has(ins_ade, 0xADEA4, "ldi:20 #0xae08a, r4")
        and _has(ins_ade, 0xADEA8, "ldi:20 #0xaf436, r12")
        and _has(ins_ade, 0xADEAC, "call:d r12")
        and _has(ins_aeb, 0xAEB5C, "ldi:20 #0xae08a, r4")
        and _has(ins_aeb, 0xAEB64, "lduh r12, r5")
        and _has(ins_aeb, 0xAEB66, "ldi:20 #0xaf436, r12")
        and _has(ins_aeb, 0xAEB6A, "call r12")
        and _has(ins_aec, 0xAEC38, "ldi:20 #0xae08a, r12")
        and _has(ins_aec, 0xAEC3C, "call r12")
        and _has(ins_aece, 0xAECE0, "ldi:20 #0xae08a, r12")
        and _has(ins_aece, 0xAECE4, "call r12")
        and _has(ins_aed, 0xAEDB2, "ldi:20 #0xae08a, r12")
        and _has(ins_aed, 0xAEDB6, "call:d r12")
        and _has(ins_aed, 0xAEDB8, "stb r9, r0")
    )
    rep.check("静态 S4：0xAE08A 两条安装路径（0xADEAC call:d 0xAF436、"
              "0xAEB66/0xAEB6A 以 r5=[0x44CEA] 调 0xAF436）；三条直接调用"
              "（0xAEC3C、0xAECE4 为 call；0xAEDB6 为 call:d，延迟槽 "
              "0xAEDB8 stb r9,r0）", s4)
    out["s4_install_and_direct_calls"] = {"ok": bool(s4)}

    o0 = frtbe_dispatch(0x00, HANDLER)
    o1 = frtbe_dispatch(0x40, HANDLER)
    o2 = frtbe_dispatch(0x10, HANDLER)
    o3 = frtbe_dispatch(0x50, 0)
    o4 = frtbe_dispatch(0x50, HANDLER)
    o5 = frtbe_dispatch(0x50, 0x0A92E8)
    s5 = (
        o0 == "skip_bit6"
        and o1 == "skip_bit4"
        and o2 == "skip_bit6"
        and o3 == "fallback"
        and o4 == "call:0xAE08A"
        and o5 == "call:0xA92E8"
        and len({o0, o1, o2, o3, o4, o5}) == 5
    )
    rep.check("纯函数/反事实 S5：frtbe dispatch 模型区分 B1 bit6 缺、bit4 缺、"
              "双门通过且槽空走 fallback、槽非空 call 目标；六组输入五种"
              "输出，随门控位与槽值变化而非恒真", s5,
              {"outputs": [o0, o1, o2, o3, o4, o5]})
    out["s5_dispatch_model"] = {"ok": bool(s5)}


def dynamic_checks(rep, out):
    print("== 动态：clean/g4b 双槽 + 4 字节 watch（只读 reglog + watch） ==",
          flush=True)
    env_ok = os.path.exists(p154.QEMU) and os.path.exists(p154.FWA)
    if not env_ok:
        rep.check("动态环境：qemu-system-fr 与 data/A3000111.bin 存在", env_ok,
                  {"qemu": p154.QEMU, "fwa": p154.FWA})
        return
    pcs_main = [ISR3E, GATE_B6, GATE_BOTH]
    pcs_slot4 = [ISR3E, GATE_BOTH, SECOND_CALL]
    results = {}
    with ThreadPoolExecutor(max_workers=3) as ex:
        futs = {
            "D1_clean_slot0": ex.submit(
                _run_case, "D1_clean_slot0", "clean", SLOT0, pcs_main, 45.0),
            "D2_g4b_slot0": ex.submit(
                _run_case, "D2_g4b_slot0", "g4b", SLOT0, pcs_main, 45.0),
            "D3_g4b_slot4": ex.submit(
                _run_case, "D3_g4b_slot4", "g4b", SLOT4, pcs_slot4, 45.0),
        }
        for k, f in futs.items():
            results[k] = f.result()
    out["dynamic"] = results
    for k, r in results.items():
        rep.note(k, {kk: r[kk] for kk in
                     ("phase", "error", "b_count", "pc_counts", "slot")})

    d1 = results["D1_clean_slot0"]
    s1 = d1["slot"]
    d1_ok = (
        d1["error"] is None and d1["phase"] == "spi"
        and d1["pc_counts"].get(hex(ISR3E), 0) == 0
        and d1["pc_counts"].get(hex(GATE_B6), 0) == 0
        and d1["pc_counts"].get(hex(GATE_BOTH), 0) == 0
        and s1["n_new_ae08a"] >= 1
        and s1["n_new_zero"] >= 1
        and "0xaf462" in s1["writer_pcs"]
        and "0x80518" in s1["writer_pcs"]
        and "0xaf49c" not in s1["writer_pcs"]
    )
    rep.check("动态 D1（纯净路径 45 s，watch [0x3F0E0] len4）：vec 0x3E ISR "
              "入口 0x8129C=0、门控/调用 PC 0x812B6/0x812BE=0；但槽已由 "
              "0xAF462 以完整 4 字节反复写入 0x000AE08A（另有开机 0x80518 "
              "清零），无 0xAF49C 清槽；矛盾定位到中断事件未到而非槽未装",
              d1_ok, {"phase": d1["phase"], "error": d1["error"],
                      "b_count": d1["b_count"],
                      "pc_counts": d1["pc_counts"], "slot": s1})

    d2 = results["D2_g4b_slot0"]
    s2 = d2["slot"]
    d2_ok = (
        d2["error"] is None and d2["phase"] == "spi"
        and d2["pc_counts"].get(hex(ISR3E), 0) >= 1
        and d2["pc_counts"].get(hex(GATE_B6), 0) >= 1
        and d2["pc_counts"].get(hex(GATE_BOTH), 0) >= 1
        and s2["n_new_ae08a"] >= 1
        and s2["n_new_zero"] >= 1
        and "0xaf462" in s2["writer_pcs"]
        and "0xaf49c" in s2["writer_pcs"]
    )
    rep.check("动态 D2（g4b 45 s，watch [0x3F0E0] len4）：0x8129C>=1、"
              "0x812B6>=1、0x812BE>=1，第一段双门通过；槽由 0xAF462 写 "
              "0x000AE08A 且由 0xAF49C 清 0，均为完整 4 字节事件",
              d2_ok, {"phase": d2["phase"], "error": d2["error"],
                      "b_count": d2["b_count"],
                      "pc_counts": d2["pc_counts"], "slot": s2})

    d3 = results["D3_g4b_slot4"]
    s3 = d3["slot"]
    d3_ok = (
        d3["error"] is None and d3["phase"] == "spi"
        and d3["pc_counts"].get(hex(ISR3E), 0) >= 1
        and d3["pc_counts"].get(hex(GATE_BOTH), 0) >= 1
        and d3["pc_counts"].get(hex(SECOND_CALL), 0) == 0
        and s3["n_new_ae08a"] == 0
        and s3["n_new_a92e8"] >= 1
        and all(w["complete4"] for w in s3["first_words"])
        and set(s3["writer_pcs"]) == {"0x80518", "0xa7f82"}
    )
    rep.check("动态 D3（g4b 45 s，watch [0x3F0E4] len4）：第二段调用 PC "
              "0x812F0=0；[0x3F0E4] 仅开机 0x80518 清零与 0xA7F82 写完整 "
              "0x000A92E8，全程无 0xAE08A 写；证明 R208 所称“g4b 改写 "
              "[0x3F0E4]=0xAE08A”不成立，g4b 只驱动第一段 [0x3F0E0]",
              d3_ok, {"phase": d3["phase"], "error": d3["error"],
                      "b_count": d3["b_count"],
                      "pc_counts": d3["pc_counts"], "slot": s3})


def main():
    rep = Reporter()
    out = {"round": 327,
           "scope": "FRT_BE vec 0x3E two callback slots [0x3F0E0]/[0x3F0E4] "
                    "separation and R208 slot misattribution correction; "
                    "clean path slot installed but vec 0x3E ISR never enters "
                    "(read-only)"}
    static_checks(rep, out)
    dynamic_checks(rep, out)
    out["checks"] = rep.checks
    out["info"] = rep.info
    out["summary"] = {
        "total": len(rep.checks),
        "passed": sum(1 for c in rep.checks if c["ok"]),
        "failed": sum(1 for c in rep.checks if not c["ok"]),
    }
    ART.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
    print("SUMMARY: %d PASS / %d FAIL -> %s" %
          (out["summary"]["passed"], out["summary"]["failed"], OUT), flush=True)
    return 0 if out["summary"]["failed"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
