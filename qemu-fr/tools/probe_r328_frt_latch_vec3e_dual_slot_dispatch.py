#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 328（P1 §一.1）：FRT 硬件 pending `[0xB1].bit6/bit7` 与 vec 0x3E
双回调槽在既有 latch 模型下的只读对照，纠正 R327 的“FRT IRQ 事件缺失”表述。

背景与核心结论（A3000111.bin，A_BASE=0x80000，大端）：
  1. R238/R239 已把 `[0xB1]` 的 bit6/bit7 落定为 FRT 比较通道 A/B 的硬件
     匹配 pending 标志：`d300_a_frt_be.c` latch 模式在 `(b1 & 0x10) && cnt==cmpA`
     时置 `b1 |= 0x40`，在 `(b1 & 0x20) && cnt==cmpB` 时置 `b1 |= 0x80`，
     随后请求 vec 0x3E 中断；legacy 分支不写 `b1`。
  2. vec 0x3E ISR `0x8129C` 的两段各自做硬件 pending + 软件使能双门、
     `bandh` 清对应的 pending 位，再从两个独立回调槽派发：
       * Half A：bit6+bit4 -> `bandh #0xb` 清 bit6 -> `[0x3F0E0]`；
       * Half B：bit7+bit5 -> `bandh #0x7` 清 bit7 -> `[0x3F0E4]`。
  3. R327 的“clean 45 s 已装 `[0x3F0E0]=0xAE08A` 但 `0x8129C=0`，自然缺口
     收敛到 vec 0x3E IRQ 事件本身与 `[0xB1]` 外部门控”是在**未启用
     `D300_A_FRT_BE`** 的对照配置下观察到的；R327 探针全文 0 次出现该 env。
     本轮用同一底座做 FRT 关 / FRT legacy / FRT latch 三相对照，证明：
       * FRT 关：无 vec 0x3E，`[0xB1]` 无 bit6/bit7 pending；
       * FRT legacy：恰 1 次 vec 0x3E，但不置 bit6/bit7，两槽都不派发；
       * FRT latch：5 次 vec 0x3E，`[0xB1]` 出现含 bit6/bit7 的 pending，
         两段双门通过，`0x812CC` 调 `[0x3F0E0]=0xAE08A`、`0x812F0` 依次调
         `[0x3F0E4]=0xA92E8` 与后续 `0xA9616`。
  4. 因此 `[0xB1].bit6/bit7` 不是无模型的“外部锁存位”，而是已落地的 FRT
     硬件 pending；R327 的自然缺口表述应改为：诊断 latch 模型已闭合
     FRT pending→vec 0x3E→双槽→Task1 G6 链，剩余 P1 边界是真机 FRT 计数
     时钟频率/周期与 `D300_A_FRT_BE_LATCH` 为默认关诊断旋钮（不宣称自然打通）。

运行：
    python3 -u qemu-fr/tools/probe_r328_frt_latch_vec3e_dual_slot_dispatch.py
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
import probe_r124_cmd05_payload_chain as p124  # noqa: E402
import probe_r147_flag9_1000_cmd05_g4_81700 as p147  # noqa: E402
import probe_r154_d582_vec1d_g6_writer2 as p154  # noqa: E402
import probe_r155_task4_fe01_flag7_2000_blocker as p155  # noqa: E402
import probe_r208_frtbe_ser560_chain as p208  # noqa: E402
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402
from fr_src_view import read_source  # noqa: E402

FW_A = REPO / "data" / "A3000111.bin"
BASE_A = 0x80000
FRTBE_C = REPO / "qemu-fr" / "hw" / "fr" / "d300_a_frt_be.c"
FRTBE_H = REPO / "qemu-fr" / "hw" / "fr" / "d300_a_frt_be.h"
NIKON_C = REPO / "qemu-fr" / "hw" / "fr" / "nikon_d300.c"
R327_PROBE = (REPO / "qemu-fr" / "tools" /
              "probe_r327_frtbe_two_slot_dispatch_correction.py")
ART = (REPO / "results" / "analysis" / "artifacts" /
       "r328_frt_latch_vec3e_dual_slot_dispatch")
OUT = ART / "r328_frt_latch_vec3e_dual_slot_dispatch.json"

ISR3E = 0x8129C
GATE_A = 0x812B2
ACK_A = 0x812C2
ACK_B = 0x812E6
FIRST_CALL = 0x812CC
SECOND_CALL = 0x812F0
SLOT0 = 0x3F0E0
SLOT4 = 0x3F0E4
TASK6_RET = 0xA7FC8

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


def latch_pending(b1, cnt, cmp_a, cmp_b):
    """纯函数：FRT latch 模式一个 tick 的 pending 置位与 IRQ 判定。"""
    ma = bool(b1 & 0x10) and cnt == cmp_a
    mb = bool(b1 & 0x20) and cnt == cmp_b
    if ma:
        b1 |= 0x40
    if mb:
        b1 |= 0x80
    return {"b1": b1, "irq": ma or mb, "ma": ma, "mb": mb}


def vec3e_dispatch(b1):
    """纯函数：vec 0x3E ISR 两段双门、清 pending、两槽派发真值表。"""
    calls = []
    if (b1 & 0x40) and (b1 & 0x10):
        calls.append("slot_e0")
        b1 &= ~0x40
    if (b1 & 0x80) and (b1 & 0x20):
        calls.append("slot_e4")
        b1 &= ~0x80
    return {"calls": calls, "b1_after": b1}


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
        "n_new_a9616": sum(1 for w in words
                           if w["complete4"] and w["word"] == "0x000A9616"),
        "writer_pcs": sorted(writers),
        "first_words": words[:8],
    }


def _strip_reglog(arg_list):
    pairs = list(zip(arg_list[0::2], arg_list[1::2]))
    keep = [x for pair in pairs
            if not (pair[1].startswith("fr-cpu.reglog-on-pc=")
                    or pair[1].startswith("fr-cpu.reglog-on-pc2=")
                    or pair[1].startswith("fr-cpu.reglog-on-pc3=")
                    or pair[1].startswith("fr-cpu.reglog-max=")
                    or pair[1].startswith("fr-cpu.stw-"))
            for x in pair]
    return keep


def _run_case(label, runtime, pcs, extra_wa, stw_b1=False, watch_addr=None):
    td = tempfile.mkdtemp(prefix="r328_")
    wlog = Path(td) / "watch.log"
    try:
        wb = dict(p147.ZERO_W_B)
        wb.pop("D300_TIMER_TICK", None)
        wb.pop("D300_CF", None)
        wb["D300_B_TICK48"] = "1"
        wa = dict(p147.ZERO_W_A)
        wa.update({"D300_A_D582": "1", "D300_A_DMA208": "1",
                   "D300_A_DMA208_DELAY_US": "20000",
                   "D300_A_SER560": "1", "D300_A_SER560_LOG": "1",
                   "D300_A_SER560_DELAY_US": "200"})
        wa.update(extra_wa)
        if watch_addr is not None:
            wa.update({"D300_WATCH": "0x%X" % watch_addr,
                       "D300_WATCH_LEN": "4",
                       "D300_WATCH_LOG": str(wlog)})
        ag = _strip_reglog(p208._clean_globals(pcs[0]))
        for i, pc in enumerate(pcs):
            key = "fr-cpu.reglog-on-pc" + ("" if i == 0 else str(i + 1))
            ag += ["-global", "%s=0x%X" % (key, pc)]
        ag += ["-global", "fr-cpu.reglog-max=200000"]
        if stw_b1:
            ag += ["-global", "fr-cpu.stw-addr=0xB1",
                   "-global", "fr-cpu.stw-len=1",
                   "-global", "fr-cpu.stw-max=50000"]
        r = None
        for _ in range(2):
            b = SpiDuplexBridge(
                p154.QEMU, p154.FWA, str(REPO / "data" / "B3000111.bin"),
                runtime_b=runtime, reg_pc="0x%X" % pcs[0],
                a_globals=ag, watch_a=wa, watch_b=wb)
            r = b.run(label=label)
            if (r.get("phase") == "spi" and r.get("error") is None
                    and Path(r["a_log"]).is_file()):
                break
        time.sleep(0.3)
        lines = (Path(r["a_log"]).read_text(encoding="utf-8", errors="replace")
                 .splitlines() if r.get("a_log") else [])
        per = {pc: [] for pc in pcs}
        keep_regs = (0x0, 0x4, 0x5, 0x6, 0x7, 0x8, 0x9, 0xC)
        for line in lines:
            m = p124.REG_RE.search(line)
            if not m:
                continue
            pc = int(m.group(1), 16)
            if pc not in per:
                continue
            kv = {int(k): int(v, 16) for k, v in p124.REG_KV.findall(m.group(3))}
            regs = {"r%d" % k: hex(kv[k]) for k in keep_regs if k in kv}
            per[pc].append((int(m.group(5)), regs))
        stw = ([e for e in p155._stw_events(lines) if e["addr"] == 0xB1]
               if stw_b1 else [])
        b1_old = sorted({hex(e["old"]) for e in stw})
        b1_new = sorted({hex(e["new"]) for e in stw})
        watch = None
        if watch_addr is not None:
            watch = word_summary(parse_watch(wlog), watch_addr)
        return {
            "label": label,
            "runtime_s": runtime,
            "phase": r.get("phase"),
            "error": r.get("error"),
            "b_count": r.get("b_count"),
            "latch_banner": sum(1 for l in lines
                                if "FR-A-FRTLATCH: latch mode enabled" in l),
            "latch_vec_n": sum(1 for l in lines if "FR-A-FRTLATCH: vec" in l),
            "legacy_frtbe_vec_n": sum(1 for l in lines
                                      if "FR-A-FRTBE: vec" in l),
            "pc_counts": {hex(p): len(per[p]) for p in pcs},
            "first": {hex(p): (per[p][0][1] if per[p] else None) for p in pcs},
            "r0_values": {hex(p): sorted({v.get("r0") for _, v in per[p]
                                          if v.get("r0")}) for p in pcs},
            "b1_n": len(stw),
            "b1_old": b1_old,
            "b1_new": b1_new,
            "b1_pcs": sorted({"0x%x" % e["pc"] for e in stw}),
            "watch": watch,
        }
    finally:
        shutil.rmtree(td, ignore_errors=True)


def static_checks(rep, out):
    frt_src = read_source(FRTBE_C, encoding="utf-8")
    frt_hdr = FRTBE_H.read_text(encoding="utf-8", errors="replace")
    nik_src = read_source(NIKON_C, encoding="utf-8")
    legacy = frt_src[frt_src.index("if (d->armed"):]
    s1 = (
        'd->latch_mode = d300_env_on("D300_A_FRT_BE_LATCH");' in nik_src
        and "#define D300_A_FRT_BE_CMP_A 0x0000A8" in frt_hdr
        and "#define D300_A_FRT_BE_B1    0x0000B1" in frt_hdr
        and "if (d->latch_mode) {" in nik_src
        and "bool ma = (d->b1 & 0x10u) && cnt == cmp_a;" in frt_src
        and "bool mb = (d->b1 & 0x20u) && cnt == cmp;" in frt_src
        and frt_src.count("d->b1 |= 0x40u;") == 1
        and frt_src.count("d->b1 |= 0x80u;") == 1
        and "if (ma || mb) {" in frt_src
        and "fr_request_irq(d->env, d->vec, d->level);" in frt_src
        and "d->b1 |=" not in legacy
    )
    rep.check("静态 S1（C 模型契约）：默认关 `D300_A_FRT_BE_LATCH` 仅挂在 "
              "`D300_A_FRT_BE` 主开关下，注册 0xA8/0xB1 窗口；latch 模式 "
              "`ma=(b1&0x10)&&cnt==cmpA` 置 `b1|=0x40`、`mb=(b1&0x20)&&"
              "cnt==cmpB` 置 `b1|=0x80` 并请求 vec 0x3E；legacy 分支完全不写 "
              "`b1`，仅保留原单次裸 IRQ 行为", s1)
    out["s1_c_latch_contract"] = {"ok": bool(s1)}

    ins = _lines(0x8129C, 0x812F6)
    s2 = (
        _has(ins, 0x812A6, "ldi:20 #0x3f0e0, r4")
        and _has(ins, 0x812B2, "btsth #0x4, r0")
        and _has(ins, 0x812BA, "btsth #0x1, r0")
        and _has(ins, 0x812C2, "bandh #0xb, r0")
        and _has(ins, 0x812C4, "ld r4, r0")
        and _has(ins, 0x812CC, "call r0")
        and _has(ins, 0x812AA, "ldi:20 #0x3f0e4, r8")
        and _has(ins, 0x812D6, "btsth #0x8, r0")
        and _has(ins, 0x812DE, "btsth #0x2, r0")
        and _has(ins, 0x812E6, "bandh #0x7, r0")
        and _has(ins, 0x812E8, "ld r8, r0")
        and _has(ins, 0x812F0, "call r0")
    )
    rep.check("静态 S2（vec 0x3E ISR 应答/双槽）：Half A 先 `bandh #0xb` "
              "清 bit6，再 `ld [0x3F0E0]`→`0x812CC call`；Half B 先 "
              "`bandh #0x7` 清 bit7，再 `ld [0x3F0E4]`→`0x812F0 call`；"
              "两半段各自消费自己的 pending 后派发", s2)
    out["s2_isr_ack_and_slots"] = {"ok": bool(s2)}

    c1 = latch_pending(0x22, 0x0314, 0x0000, 0x0314)
    c2 = latch_pending(0x11, 0x0FFA, 0x0FFA, 0x0314)
    c3 = latch_pending(0x33, 0x0500, 0x0500, 0x0500)
    c4 = latch_pending(0x01, 0x0000, 0x0000, 0x0000)
    c5 = latch_pending(0x22, 0x0100, 0x0000, 0x2100)
    s3 = (
        c1 == {"b1": 0xA2, "irq": True, "ma": False, "mb": True}
        and c2 == {"b1": 0x51, "irq": True, "ma": True, "mb": False}
        and c3 == {"b1": 0xF3, "irq": True, "ma": True, "mb": True}
        and c4 == {"b1": 0x01, "irq": False, "ma": False, "mb": False}
        and c5 == {"b1": 0x22, "irq": False, "ma": False, "mb": False}
    )
    rep.check("纯函数/反事实 S3：`latch_pending` 真值表——仅 B 使能置 bit7、"
              "仅 A 使能置 bit6、双使能同时匹配置 0xC0、无使能不置位、"
              "16 位精确相等不因低 13 位别名误匹配；五组输入输出随条件"
              "变化而非恒真", s3,
              {"c1": c1, "c2": c2, "c3": c3, "c4": c4, "c5": c5})
    out["s3_latch_pending_model"] = {"ok": bool(s3)}

    d1 = vec3e_dispatch(0x00)
    d2 = vec3e_dispatch(0x50)
    d3 = vec3e_dispatch(0xA0)
    d4 = vec3e_dispatch(0xF0)
    d5 = vec3e_dispatch(0x40)
    d6 = vec3e_dispatch(0xC0)
    s4 = (
        d1 == {"calls": [], "b1_after": 0x00}
        and d2 == {"calls": ["slot_e0"], "b1_after": 0x10}
        and d3 == {"calls": ["slot_e4"], "b1_after": 0x20}
        and d4 == {"calls": ["slot_e0", "slot_e4"], "b1_after": 0x30}
        and d5 == {"calls": [], "b1_after": 0x40}
        and d6 == {"calls": [], "b1_after": 0xC0}
        and d2 != d3 and d1 != d2 and d5 != d2
    )
    rep.check("纯函数/反事实 S4：`vec3e_dispatch` 复算 ISR 双半段——"
              "0x50 只派 slot_e0 且清 bit6、0xA0 只派 slot_e4 且清 bit7、"
              "0xF0 两槽各一次且清成 0x30、有 pending 无使能（0x40/0xC0）"
              "不派发；输入改变输出与残余位随之变化", s4,
              {"d1": d1, "d2": d2, "d3": d3, "d4": d4,
               "d5": d5, "d6": d6})
    out["s4_vec3e_dispatch_model"] = {"ok": bool(s4)}

    p327_text = R327_PROBE.read_text(encoding="utf-8")
    s5 = (
        "D300_A_FRT_BE" not in p327_text
        and "D300_A_FRT_BE" not in p147.ZERO_W_A
        and "D300_A_FRT_BE" not in p147.ZERO_W_B
    )
    rep.check("静态/反事实 S5（R327 对照配置审计）：R327 探针全文 0 次出现 "
              "`D300_A_FRT_BE`，其 A/B 基础 watch 字典也不含该键；因此 R327 "
              "D1 的 `0x8129C=0` 是 FRT 模型关闭对照，不能推出“vec 0x3E "
              "IRQ 事件不可达/外部门控”", s5)
    out["s5_r327_config_omission"] = {"ok": bool(s5)}


def dynamic_checks(rep, out):
    print("== 动态：FRT 关 / legacy / latch 三相只读对照（40 s） ==",
          flush=True)
    env_ok = os.path.exists(p154.QEMU) and os.path.exists(p154.FWA)
    if not env_ok:
        rep.check("动态环境：qemu-system-fr 与 data/A3000111.bin 存在",
                  env_ok, {"qemu": p154.QEMU, "fwa": p154.FWA})
        return
    legacy_wa = {"D300_A_FRT_BE": "1", "D300_A_FRT_BE_LOG": "1",
                 "D300_A_FRT_BE_PERIOD_US": "1000"}
    latch_wa = dict(legacy_wa)
    latch_wa["D300_A_FRT_BE_LATCH"] = "1"
    specs = {
        "D0_off": ("D0_off", 40.0, [ISR3E, FIRST_CALL, TASK6_RET], {}, True, None),
        "D1_legacy": ("D1_legacy", 40.0, [ISR3E, FIRST_CALL, SECOND_CALL],
                      legacy_wa, True, None),
        "D2_latch_dispatch": ("D2_latch_dispatch", 40.0,
                              [ISR3E, FIRST_CALL, SECOND_CALL],
                              latch_wa, True, None),
        "D3_latch_gate_ack": ("D3_latch_gate_ack", 40.0,
                              [GATE_A, ACK_A, ACK_B], latch_wa, True, None),
        "D4_latch_slot0": ("D4_latch_slot0", 40.0,
                           [FIRST_CALL, 0xAF462, 0xAF49C],
                           latch_wa, False, SLOT0),
        "D5_latch_slot4": ("D5_latch_slot4", 40.0,
                           [SECOND_CALL, 0xA92E8, 0xA9616],
                           latch_wa, False, SLOT4),
    }
    results = {}
    with ThreadPoolExecutor(max_workers=4) as ex:
        futs = {k: ex.submit(_run_case, *spec) for k, spec in specs.items()}
        for k, f in futs.items():
            results[k] = f.result()
    out["dynamic"] = results
    for k, r in results.items():
        rep.note(k, {kk: r[kk] for kk in
                     ("phase", "error", "b_count", "latch_banner",
                      "latch_vec_n", "legacy_frtbe_vec_n", "pc_counts",
                      "b1_old", "b1_new", "watch")})

    d0 = results["D0_off"]
    d0_ok = (
        d0["phase"] == "spi" and d0["error"] is None
        and d0["latch_banner"] == 0 and d0["latch_vec_n"] == 0
        and d0["legacy_frtbe_vec_n"] == 0
        and d0["pc_counts"] == {hex(ISR3E): 0, hex(FIRST_CALL): 0,
                                hex(TASK6_RET): 0}
        and d0["b1_n"] >= 1
        and all((int(x, 16) & 0xC0) == 0
                for x in d0["b1_old"] + d0["b1_new"])
    )
    rep.check("动态 D0（FRT 关 40 s 对照）：无 latch/legacy vec 日志，"
              "`0x8129C/0x812CC/0xA7FC8` 全 0；`[0xB1]` 写入中被观测到的 "
              "old/new 值均不含 bit6(0x40)/bit7(0x80)，证明没有 FRT 模型"
              "就没有硬件 pending；复现 R327 D1 的 `0x8129C=0` 条件",
              d0_ok, {"phase": d0["phase"], "error": d0["error"],
                      "b_count": d0["b_count"],
                      "pc_counts": d0["pc_counts"],
                      "b1_old": d0["b1_old"], "b1_new": d0["b1_new"]})

    d1 = results["D1_legacy"]
    d1_ok = (
        d1["phase"] == "spi" and d1["error"] is None
        and d1["legacy_frtbe_vec_n"] == 1 and d1["latch_vec_n"] == 0
        and d1["latch_banner"] == 0
        and d1["pc_counts"] == {hex(ISR3E): 1, hex(FIRST_CALL): 0,
                                hex(SECOND_CALL): 0}
        and all((int(x, 16) & 0xC0) == 0
                for x in d1["b1_old"] + d1["b1_new"])
    )
    rep.check("动态 D1（FRT legacy 40 s）：恰 1 条 `FR-A-FRTBE: vec`，"
              "`0x8129C=1` 但 `0x812CC=0/0x812F0=0`；`[0xB1]` old/new "
              "仍无 bit6/bit7，说明 legacy 模型只发裸 IRQ、不产生硬件 "
              "pending，ISR 两段双门都被挡住（与 R238 契约一致）",
              d1_ok, {"phase": d1["phase"], "error": d1["error"],
                      "b_count": d1["b_count"],
                      "legacy_vec": d1["legacy_frtbe_vec_n"],
                      "pc_counts": d1["pc_counts"],
                      "b1_old": d1["b1_old"], "b1_new": d1["b1_new"]})

    d2 = results["D2_latch_dispatch"]
    f0_vals = {int(x, 16) for x in d2["r0_values"].get(hex(FIRST_CALL), [])}
    s0_vals = {int(x, 16) for x in d2["r0_values"].get(hex(SECOND_CALL), [])}
    d2_ok = (
        d2["phase"] == "spi" and d2["error"] is None
        and d2["latch_banner"] == 1 and d2["legacy_frtbe_vec_n"] == 0
        and d2["latch_vec_n"] >= 4
        and d2["pc_counts"].get(hex(ISR3E), 0) >= 4
        and d2["pc_counts"].get(hex(FIRST_CALL), 0) >= 2
        and d2["pc_counts"].get(hex(SECOND_CALL), 0) >= 2
        and 0xAE08A in f0_vals
        and 0xA92E8 in s0_vals
        and any(int(x, 16) & 0x40 for x in d2["b1_old"])
        and any(int(x, 16) & 0x80 for x in d2["b1_old"])
        and all((int(x, 16) & 0xC0) == 0 for x in d2["b1_new"])
    )
    rep.check("动态 D2（FRT latch 40 s 派发）：latch 横幅 1 条、vec 日志"
              "及 `0x8129C` >=4，`0x812CC`>=2 且首调用 r0=0xAE08A，"
              "`0x812F0`>=2 且读槽值含 0xA92E8；`[0xB1]` old 值出现 "
              "bit6/bit7 pending，而 CPU 新写入值均清掉 pending；两槽"
              "都被 ISR 自然分派", d2_ok,
              {"phase": d2["phase"], "error": d2["error"],
               "latch_vec": d2["latch_vec_n"],
               "pc_counts": d2["pc_counts"],
               "r0_first": d2["r0_values"].get(hex(FIRST_CALL)),
               "r0_second": d2["r0_values"].get(hex(SECOND_CALL)),
               "b1_old": d2["b1_old"], "b1_new": d2["b1_new"]})

    d3 = results["D3_latch_gate_ack"]
    d3_ok = (
        d3["phase"] == "spi" and d3["error"] is None
        and d3["pc_counts"].get(hex(GATE_A), 0) >= 2
        and d3["pc_counts"].get(hex(ACK_A), 0) >= 2
        and d3["pc_counts"].get(hex(ACK_B), 0) >= 2
        and any(int(x, 16) & 0x40 for x in d3["b1_old"])
        and any(int(x, 16) & 0x80 for x in d3["b1_old"])
        and d3["r0_values"].get(hex(GATE_A)) == ["0xb1"]
    )
    rep.check("动态 D3（latch 门控/应答 PC）：Half A 门 `0x812B2`>=2 且 "
              "r0=0xB1，Half A 清 bit6 `0x812C2`>=2，Half B 清 bit7 "
              "`0x812E6`>=2；`[0xB1]` old 值同时出现 bit6 与 bit7，"
              "证明两段 `bandh` 消费的是 FRT 硬件 pending，不是脚本注入",
              d3_ok, {"phase": d3["phase"], "error": d3["error"],
                      "pc_counts": d3["pc_counts"],
                      "r0_gate": d3["r0_values"].get(hex(GATE_A)),
                      "b1_old": d3["b1_old"]})

    d4 = results["D4_latch_slot0"]
    s4 = d4["watch"]
    d4_ok = (
        d4["phase"] == "spi" and d4["error"] is None
        and d4["pc_counts"].get(hex(FIRST_CALL), 0) >= 2
        and s4 is not None and s4["n_new_ae08a"] >= 1
        and s4["n_new_zero"] >= 1
        and "0xaf462" in s4["writer_pcs"]
        and "0xaf49c" in s4["writer_pcs"]
        and "0x80518" in s4["writer_pcs"]
        and 0xAE08A in {int(x, 16) for x in
                        d4["r0_values"].get(hex(FIRST_CALL), [])}
    )
    rep.check("动态 D4（latch 40 s，watch `[0x3F0E0]` len4）：`0x812CC`"
              ">=2 且 r0=0xAE08A；槽字事件含由 0xAF462 写完整 "
              "`0x000AE08A`、0x80518 开机清 0、0xAF49C 清槽；证明 Half A "
              "派发到的是已安装的 0xAE08A 回调，而非空槽回退",
              d4_ok, {"phase": d4["phase"], "error": d4["error"],
                      "pc_counts": d4["pc_counts"],
                      "slot": s4})

    d5 = results["D5_latch_slot4"]
    s5 = d5["watch"]
    s5_vals = {int(x, 16) for x in d5["r0_values"].get(hex(SECOND_CALL), [])}
    d5_ok = (
        d5["phase"] == "spi" and d5["error"] is None
        and d5["pc_counts"].get(hex(SECOND_CALL), 0) >= 2
        and d5["pc_counts"].get(hex(0xA92E8), 0) >= 1
        and d5["pc_counts"].get(hex(0xA9616), 0) >= 1
        and s5 is not None
        and s5["n_new_a92e8"] >= 1 and s5["n_new_a9616"] >= 1
        and 0xA92E8 in s5_vals and 0xA9616 in s5_vals
        and "0xa7f82" in s5["writer_pcs"]
    )
    rep.check("动态 D5（latch 40 s，watch `[0x3F0E4]` len4）：`0x812F0`"
              ">=2 且 r0 读槽依次覆盖 0xA92E8 与 0xA9616；`0xA92E8` 与 "
              "`0xA9616` 回调体各 >=1，槽字事件出现开机 0xA7F82 写 "
              "`0x000A92E8` 及后续 `0x000A9616`；证明 Half B 动态换槽链"
              "同样由 FRT hardware pending 驱动",
              d5_ok, {"phase": d5["phase"], "error": d5["error"],
                      "pc_counts": d5["pc_counts"],
                      "r0_second": d5["r0_values"].get(hex(SECOND_CALL)),
                      "slot": s5})


def main():
    rep = Reporter()
    out = {
        "round": 328,
        "scope": "FRT hardware pending [0xB1].bit6/bit7 and vec 0x3E dual-slot "
                 "dispatch under existing default-off latch model; correction "
                 "of R327 FRT-off control statement (read-only)",
    }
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
    OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2),
                   encoding="utf-8")
    print("SUMMARY: %d PASS / %d FAIL -> %s" %
          (out["summary"]["passed"], out["summary"]["failed"], OUT), flush=True)
    return 0 if out["summary"]["failed"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
