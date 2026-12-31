#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 165: A 侧 Task6 case1 的 vec 0x25 / vec 0x11 回调槽注册与反事实触发验证。

R162 已证自然路径下 Task6 只由 Task1 的 stacd=1 占据；本轮补清它卡在
0xA7FC6 wai_flg(4,0x780,2) 时的另一个自然唤醒候选：
  - Task6 在 0xA7F52 call 0xA81A6，向 [0x3F07C] 写 0xA93AE（vec 0x25 slot）并向
    [0x3F020] 写 0xA9560（vec 0x11 slot）；
  - 向量表 0xFFF68 -> 0x80DDA（vec 0x25 ISR，取 [0x3F07C] 调用）、
    0xFFFB8 -> 0x809F0（vec 0x11 ISR，取 [0x3F020] 调用）；
  - 0xA93AE 内有两处 set_flg(4,0x400)（0xA93FA/0xA9444）与两处 set_flg(4,0x80)
    （0xA9474/0xA953E）；0xA9560 本身不调用 set_flg，只清 [0x3F020]/[0x3F0E4]，
    而 0xA963A 才 set_flg(4,0x200)（安装于 Task6 0x80 分支 0xA8022，见 R144/R146）。
  - QEMU/bridge 默认 A 侧 IRQ 源（tick 0x2B、tick2 0x13、RLT 0x19、UART1 0x23、
    UART3 RX 0x24 / TX 0x13、D582 0x1D、D592 0x1E、DMA208 0x21）均不含 0x25/0x11。

静态 7 + 动态 7（D0..D6）+ 汇总 1；90 s、17 运行（7 baseline reglog + 2 stw +
5 反事实 vec 0x25 reglog + 3 反事实 vec 0x11 reglog），并发 6。
沿用 R154/R159/R162 g4b 配置（D300_A_D582=1）并剔除 setflg-on-pc/id/bits；
反事实仅把 D300_TIMER2_VEC 从默认 0x13 改为 0x25/0x11（D300_TIMER2_MS=6000,
MAX=1），是显式环境变量注入，不是自然双固件联动；不改 QEMU C/默认 env。
"""
import json
import struct
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
for extra in (REPO / "emu", REPO / "qemu-fr" / "tools"):
    if str(extra) not in sys.path:
        sys.path.insert(0, str(extra))

import probe_r129_step_state_machine as p129
import probe_r147_flag9_1000_cmd05_g4_81700 as p147
import probe_r154_d582_vec1d_g6_writer2 as p154
import probe_r155_task4_fe01_flag7_2000_blocker as p155
from d300_ab_bridge import SpiDuplexBridge
from fr_src_view import read_source  # Round 265 split-module source view

RUNTIME = 90.0
ART = REPO / "results/analysis/artifacts/r165_task6_case1_vec25_vec11_wake_sources"
JSON_OUT = ART / "r165_task6_case1_vec25_vec11_wake_sources.json"
SRC_FW = REPO / "data/A3000111.bin"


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
        self.records.append({"name": name, "pass": ok, "detail": d[:4000]})
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}" + (f" :: {d[:280]}" if not ok else ""))


def _one(label, pc, stw=None, inject=None):
    wb = dict(p147.ZERO_W_B)
    wb.update(p154.TICK_ENV)
    wa = dict(p147.ZERO_W_A)
    wa["D300_A_D582"] = "1"
    if inject == "vec25":
        wa.update({"D300_TIMER2_VEC": "0x25", "D300_TIMER2_LVL": "0x10",
                   "D300_TIMER2_MS": "6000", "D300_TIMER2_MAX": "1"})
    elif inject == "vec11":
        wa.update({"D300_TIMER2_VEC": "0x11", "D300_TIMER2_LVL": "0x10",
                   "D300_TIMER2_MS": "6000", "D300_TIMER2_MAX": "1"})
    raw_ag = p154._a_globals(pc, "g4b")
    ag = []
    i = 0
    while i < len(raw_ag):
        if raw_ag[i] == "-global" and (
            raw_ag[i + 1].startswith("fr-cpu.setflg-on-pc=")
            or raw_ag[i + 1].startswith("fr-cpu.setflg-id=")
            or raw_ag[i + 1].startswith("fr-cpu.setflg-bits=")
        ):
            i += 2
            continue
        ag.append(raw_ag[i])
        i += 1
    if stw:
        ag = ag + [
            "-global", f"fr-cpu.stw-addr=0x{stw[0]:X}",
            "-global", f"fr-cpu.stw-len={stw[1]}",
            "-global", "fr-cpu.stw-max=60000",
        ]
    b = SpiDuplexBridge(p154.QEMU, p154.FWA, str(REPO / "data" / "B3000111.bin"),
                        runtime_b=RUNTIME, reg_pc="0x0AD316",
                        a_globals=ag, watch_a=wa, watch_b=wb)
    r = b.run(label=label)
    lines = open(r["a_log"], errors="replace").read().splitlines()
    hits = p155._reg_hits(lines)
    ev = p155._stw_events(lines) if stw else []
    return {
        "phase": r.get("phase"), "error": r.get("error"), "b_count": r.get("b_count"),
        "hits": hits, "stw": ev,
    }


def static_checks(rep, out):
    fw = SRC_FW.read_bytes()
    sites = p129.load_sites(fw, 0x80000)
    by_pc = {pc: (mn, f, sz) for pc, mn, f, sz in sites}
    pcs = sorted(by_pc)

    def is_i(pc, mn, **kw):
        if pc not in by_pc:
            return False
        m, f, _ = by_pc[pc]
        return m == mn and all(f.get(k) == v for k, v in kw.items())

    def t(pc):
        m, f, sz = by_pc[pc]
        return p129.rel_target(pc, sz, f)

    # S1: Task6 case1 -> 0xA81A6 -> vec slots
    s1 = (
        t(0xA7F52) == 0xA81A6
        and is_i(0xA8218, "ldi:20", ri=0, i20=0xA93AE)
        and is_i(0xA821C, "ldi:20", ri=12, i20=0x3F07C)
        and is_i(0xA8220, "st")
        and is_i(0xA8222, "ldi:20", ri=0, i20=0xA9560)
        and is_i(0xA8226, "ldi:20", ri=12, i20=0x3F020)
        and is_i(0xA822A, "st")
    )
    rep.check("静态 S1：Task6 0xA7F52 call 0xA81A6；0xA81A6 在 0xA8218/1C/20 写 "
              "[0x3F07C]=0xA93AE（vec 0x25 槽），在 0xA8222/26/2A 写 [0x3F020]=0xA9560（vec 0x11 槽）",
              s1, {"A7F52_t": hex(t(0xA7F52)) if t(0xA7F52) else None})
    out["s1_registration"] = {"ok": bool(s1), "callsite": "0xA7F52", "vec25_slot": "0x3F07C",
                              "vec25_handler": "0xA93AE", "vec11_slot": "0x3F020",
                              "vec11_handler": "0xA9560"}

    # S2: vector table + dispatch ISR
    v11 = struct.unpack_from(">I", fw, 0xFFFB8 - 0x80000)[0]
    v25 = struct.unpack_from(">I", fw, 0xFFF68 - 0x80000)[0]
    s2 = (
        v11 == 0x809F0 and v25 == 0x80DDA
        and is_i(0x809FA, "ldi:20", ri=4, i20=0x3F020)
        and is_i(0x80A0C, "call")
        and is_i(0x80DE2, "ldi:20", ri=4, i20=0x3F07C)
        and is_i(0x80DF0, "call")
    )
    rep.check("静态 S2：向量表 [0xFFFB8]=0x809F0（vec 0x11）与 [0xFFF68]=0x80DDA（vec 0x25）；"
              "两 ISR 分别从 [0x3F020]@0x809FA、[0x3F07C]@0x80DE2 取回调并在 0x80A0C/0x80DF0 call",
              s2, {"vec11": hex(v11), "vec25": hex(v25)})
    out["s2_vector_dispatch"] = {"vec11": "0x809F0", "vec25": "0x80DDA"}

    # S3: 0xA93AE writers
    s3 = (
        is_i(0xA93F0, "ldi:8", ri=4, i8=4)
        and is_i(0xA93F2, "ldi:20", ri=5, i20=0x400)
        and is_i(0xA93F6, "ldi:8", ri=12, i8=0xD0)
        and is_i(0xA93FA, "int", u8=0x40)
        and is_i(0xA943A, "ldi:8", ri=4, i8=4)
        and is_i(0xA943C, "ldi:20", ri=5, i20=0x400)
        and is_i(0xA9440, "ldi:8", ri=12, i8=0xD0)
        and is_i(0xA9444, "int", u8=0x40)
        and is_i(0xA946C, "ldi:8", ri=4, i8=4)
        and is_i(0xA946E, "ldi:8", ri=5, i8=0x80)
        and is_i(0xA9470, "ldi:8", ri=12, i8=0xD0)
        and is_i(0xA9474, "int", u8=0x40)
        and is_i(0xA9536, "ldi:8", ri=4, i8=4)
        and is_i(0xA9538, "ldi:8", ri=5, i8=0x80)
        and is_i(0xA953A, "ldi:8", ri=12, i8=0xD0)
        and is_i(0xA953E, "int", u8=0x40)
    )
    rep.check("静态 S3：0xA93AE 内含 4 个 flag4 写者——set_flg(4,0x400)@0xA93FA/0xA9444、"
              "set_flg(4,0x80)@0xA9474/0xA953E（均为 r4=4、r12=0xD0、int #0x40）",
              s3, {"writers": ["0xA93FA=0x400", "0xA9444=0x400", "0xA9474=0x80", "0xA953E=0x80"]})
    out["s3_callback_writers"] = ["0xA93FA:0x400", "0xA9444:0x400", "0xA9474:0x80", "0xA953E:0x80"]

    # S4: 0xA9560 vs 0xA963A
    no_int = not any(by_pc[pc][0] == "int" and 0xA9560 <= pc < 0xA95F0 for pc in pcs)
    s4 = (
        is_i(0xA9578, "ldi:20", ri=12, i20=0x3F0E4)
        and is_i(0xA957C, "st")
        and is_i(0xA9586, "ldi:20", ri=12, i20=0x3F020)
        and is_i(0xA958A, "st")
        and no_int
        and is_i(0xA9642, "ldi:20", ri=12, i20=0x3F020)
        and is_i(0xA9646, "st")
        and is_i(0xA9648, "ldi:8", ri=4, i8=4)
        and is_i(0xA964A, "ldi:20", ri=5, i20=0x200)
        and is_i(0xA964E, "ldi:8", ri=12, i8=0xD0)
        and is_i(0xA9652, "int", u8=0x40)
    )
    rep.check("静态 S4：vec 0x11 初始 handler 0xA9560 全程无 set_flg（仅清 [0x3F0E4]/[0x3F020]）；"
              "0xA963A 清 [0x3F020] 后 set_flg(4,0x200)@0xA9652",
              s4, {"0xA9560_no_setflg": bool(no_int)})
    out["s4_vec11_contrast"] = {"0xA9560": "no_set_flg", "0xA963A": "set_flg(4,0x200)@0xA9652"}

    # S5: 0x80 branch installs 0xA9616/0xA963A
    s5 = (
        is_i(0xA802E, "ldi:20", ri=11, i20=0x3F020)
        and is_i(0xA80E8, "ldi:20", ri=0, i20=0xA9616)
        and is_i(0xA80EC, "ldi:20", ri=12, i20=0x3F0E4)
        and is_i(0xA80F0, "st")
        and is_i(0xA8108, "ldi:20", ri=0, i20=0xA963A)
        and is_i(0xA810C, "st")
        and is_i(0xA9626, "ldi:20", ri=12, i20=0x3F0E4)
        and is_i(0xA962A, "st")
        and is_i(0xA962C, "ldi:8", ri=4, i8=4)
        and is_i(0xA962E, "ldi:20", ri=5, i20=0x200)
        and is_i(0xA9632, "ldi:8", ri=12, i8=0xD0)
        and is_i(0xA9636, "int", u8=0x40)
    )
    rep.check("静态 S5：Task6 0x80 分支（0xA8022）装 [0x3F0E4]=0xA9616（0xA80E8..0xA80F0）与 "
              "[0x3F020]=0xA963A（0xA8108..0xA810C）；0xA9616 清槽后 set_flg(4,0x200)@0xA9636",
              s5, {"A9616": "0xA9636", "A963A": "0xA9652"})
    out["s5_80_branch_handlers"] = {"slot_3F0E4": "0xA9616", "slot_3F020": "0xA963A"}

    # S6: default A-side IRQ vectors have no 0x11/0x25
    bridge_src = read_source((REPO / "qemu-fr/tools/d300_ab_bridge.py"), errors="replace")
    c_src = read_source((REPO / "qemu-fr/hw/fr/nikon_d300.c"), errors="replace")
    defaults = {
        "tick": 'D300_TIMER_VEC="0x2B"' in bridge_src,
        "tick2": 'D300_TIMER2_VEC="0x13"' in bridge_src,
        "rlt50": ": 0x19u;" in c_src,
        "uart1": "uart1->rx_vec = 0x23u" in c_src,
        "uart3_rx": "uart3->rx_vec = 0x24u" in c_src,
        "d582": "fr_request_irq(d->env, 0x1D, 0x10)" in c_src,
        "d592": "fr_request_irq(d->env, 0x1E, 0x10)" in c_src,
        "dma208": "fr_request_irq(d->env, 0x21, 0x10)" in c_src,
    }
    s6 = all(defaults.values())
    rep.check("静态 S6：QEMU/bridge 默认 A 侧 IRQ 源清单为 tick=0x2B、tick2=0x13、RLT=0x19、"
              "UART1=0x23、UART3_RX=0x24、D582=0x1D、D592=0x1E、DMA208=0x21，均非 0x11/0x25",
              s6, defaults)
    out["s6_default_vectors"] = defaults

    # S7: immediate refs uniqueness
    refs_93ae = {pc for pc in pcs if 0xA93AE in by_pc[pc][1].values()}
    refs_9560 = {pc for pc in pcs if 0xA9560 in by_pc[pc][1].values()}
    s7 = refs_93ae == {0xA8218} and refs_9560 == {0xA8222, 0xA940E}
    rep.check("静态 S7：0xA93AE 全镜像唯一立即数引用=0xA8218（Task6 注册）；0xA9560 引用=0xA8222"
              "（Task6 注册）与 0xA940E（0xA93AE 内恢复 [0x3F020]）",
              s7, {"refs_93ae": [hex(x) for x in sorted(refs_93ae)],
                   "refs_9560": [hex(x) for x in sorted(refs_9560)]})
    out["s7_refs"] = {"0xA93AE": ["0xA8218"], "0xA9560": ["0xA8222", "0xA940E"]}


def dynamic_checks(rep, out):
    base_pcs = [
        ("b_A7F52", 0xA7F52), ("b_A7FC6", 0xA7FC6), ("b_A7FC8", 0xA7FC8),
        ("b_80DDA", 0x80DDA), ("b_809F0", 0x809F0), ("b_A93AE", 0xA93AE),
        ("b_A9560", 0xA9560),
    ]
    jobs = [(lab, pc, None, None) for lab, pc in base_pcs]
    jobs += [("b_stw3F07C", 0, (0x3F07C, 4), None),
             ("b_stw3F020", 0, (0x3F020, 4), None)]
    jobs += [
        ("x25_80DDA", 0x80DDA, None, "vec25"),
        ("x25_A93AE", 0xA93AE, None, "vec25"),
        ("x25_A9444", 0xA9444, None, "vec25"),
        ("x25_A9474", 0xA9474, None, "vec25"),
        ("x25_A7FC8", 0xA7FC8, None, "vec25"),
    ]
    jobs += [
        ("x11_809F0", 0x809F0, None, "vec11"),
        ("x11_A9560", 0xA9560, None, "vec11"),
        ("x11_A7FC8", 0xA7FC8, None, "vec11"),
    ]

    results = {}
    with ThreadPoolExecutor(max_workers=6) as ex:
        futs = {ex.submit(_one, lab, pc, stw, inj): lab for lab, pc, stw, inj in jobs}
        for f in as_completed(futs):
            lab = futs[f]
            try:
                results[lab] = f.result()
            except Exception as e:
                results[lab] = {"phase": "EXC", "error": repr(e), "b_count": None,
                                "hits": [], "stw": []}

    trim = {}
    for lab, _, _, _ in jobs:
        r = results[lab]
        trim[lab] = {
            "phase": r["phase"], "error": r["error"], "b_count": r["b_count"],
            "nhits": len(r["hits"]),
            "hits": [{"steps": h["steps"],
                      "regs": {str(k): hex(v) for k, v in h["regs"].items()
                               if k in (4, 5, 6, 7, 8, 12)}} for h in r["hits"][:3]],
            "stw": [{"pc": hex(e["pc"]), "addr": hex(e["addr"]), "size": e["size"],
                     "old": hex(e["old"]), "new": hex(e["new"]), "steps": e["steps"]}
                    for e in r["stw"] if e["new"] != 0 or e["old"] != 0][:80],
        }
    out["runs"] = trim

    def cnt(lab):
        return len(results[lab]["hits"])

    def h0(lab):
        hs = results[lab]["hits"]
        return hs[0] if hs else {}

    bad = [lab for lab, _, _, _ in jobs
           if results[lab]["phase"] != "spi" or results[lab]["error"] is not None]
    rep.check("动态 D0：17 个 90 s 运行（7 baseline reglog + 2 stw + 5 反事实 vec0x25 + "
              "3 反事实 vec0x11，并发 6）全部 phase=spi、error=None",
              not bad, {"bad": bad})
    out["run_phases"] = {lab: results[lab]["phase"] for lab, _, _, _ in jobs}

    b_cnt = {lab: cnt(lab) for lab, _ in base_pcs}
    d1 = (b_cnt["b_A7F52"] >= 1 and b_cnt["b_A7FC6"] >= 1
          and b_cnt["b_A7FC8"] == 0)
    rep.check("动态 D1：baseline 中 0xA7F52（call 0xA81A6 注册）≥1、0xA7FC6（wai_flg(4,0x780,2)）≥1、"
              "0xA7FC8（等待返回）0 → Task6 case1 确实完成槽注册并阻塞在 0x780 等待",
              d1, {"counts": b_cnt})
    out["baseline_counts"] = b_cnt

    d2 = (b_cnt["b_80DDA"] == 0 and b_cnt["b_809F0"] == 0
          and b_cnt["b_A93AE"] == 0 and b_cnt["b_A9560"] == 0)
    rep.check("动态 D2：baseline 90 s 内 0x80DDA=0、0x809F0=0、0xA93AE=0、0xA9560=0 → "
              "自然运行无 vec 0x25/vec 0x11 受理，也无对应回调执行",
              d2, {"counts": {k: b_cnt[k] for k in ("b_80DDA", "b_809F0", "b_A93AE", "b_A9560")}})

    ev1 = results["b_stw3F07C"]["stw"]
    s1 = [e for e in ev1 if e["addr"] == 0x3F07C and e["pc"] == 0xA8220
          and e["size"] == 4 and e["old"] == 0 and e["new"] == 0xA93AE]
    after1 = [e for e in ev1 if s1 and e["steps"] > s1[0]["steps"] and e["addr"] == 0x3F07C]
    ev2 = results["b_stw3F020"]["stw"]
    s2 = [e for e in ev2 if e["addr"] == 0x3F020 and e["pc"] == 0xA822A
          and e["size"] == 4 and e["old"] == 0 and e["new"] == 0xA9560]
    after2 = [e for e in ev2 if s2 and e["steps"] > s2[0]["steps"] and e["addr"] == 0x3F020]
    d3 = len(s1) == 1 and not after1 and len(s2) == 1 and not after2
    rep.check("动态 D3：stw [0x3F07C] 唯一置位写者=0xA8220（0→0xA93AE）、stw [0x3F020] 唯一置位写者="
              "0xA822A（0→0xA9560），且 baseline 此后无清除写者",
              d3, {"slot25": ev1, "slot11": ev2, "after1": after1, "after2": after2})
    out["stw_slot_events"] = {
        "3F07C": [{"pc": hex(e["pc"]), "old": hex(e["old"]), "new": hex(e["new"]),
                   "steps": e["steps"]} for e in ev1],
        "3F020": [{"pc": hex(e["pc"]), "old": hex(e["old"]), "new": hex(e["new"]),
                   "steps": e["steps"]} for e in ev2],
    }

    d4 = (cnt("x25_80DDA") == 1 and cnt("x25_A93AE") == 1 and cnt("x25_A9444") == 1)
    r_a9444 = h0("x25_A9444").get("regs", {})
    d4 = d4 and r_a9444.get(4) == 4 and r_a9444.get(5) == 0x400
    rep.check("动态 D4：反事实 vec 0x25 单次注入下 0x80DDA=1、0xA93AE=1、0xA9444=1，且 0xA9444 "
              "寄存器 r4=4、r5=0x400 → ISR 槽调用进入 0xA93AE 的 set_flg(4,0x400) 分支",
              d4, {"counts": {"80DDA": cnt("x25_80DDA"), "A93AE": cnt("x25_A93AE"),
                              "A9444": cnt("x25_A9444")}, "regs": {k: hex(v) for k, v in r_a9444.items()}})
    out["inject_vec25"] = {"80DDA": cnt("x25_80DDA"), "A93AE": cnt("x25_A93AE"),
                           "A9444": cnt("x25_A9444"), "A9474": cnt("x25_A9474"),
                           "A7FC8": cnt("x25_A7FC8")}

    r_a7fc8 = h0("x25_A7FC8").get("regs", {})
    d5 = (cnt("x25_A9474") == 0 and cnt("x25_A7FC8") == 1
          and r_a7fc8.get(5) == 4 and r_a7fc8.get(6) == 0x780 and r_a7fc8.get(7) == 2)
    rep.check("动态 D5：vec 0x25 注入下 0xA9474=0（未走 0x80 分支），0xA7FC8=1 且寄存器 "
              "r5=4/r6=0x780/r7=2（wai_flg 返回现场）→ flag4 0x400 唤醒 0xA7FC6，Task6 离开 0x780 等待；"
              "baseline 同 PC 为 0",
              d5, {"A9474": cnt("x25_A9474"), "A7FC8": cnt("x25_A7FC8"),
                   "regs_A7FC8": {k: hex(v) for k, v in r_a7fc8.items()}})

    d6 = (cnt("x11_809F0") == 1 and cnt("x11_A9560") == 1 and cnt("x11_A7FC8") == 0)
    rep.check("动态 D6：反事实 vec 0x11 单次注入下 0x809F0=1、0xA9560=1、0xA7FC8=0 → "
              "vec 0x11 初始 handler 0xA9560 被执行但不置 flag4 0x200，Task6 仍不离开等待",
              d6, {"counts": {"809F0": cnt("x11_809F0"), "A9560": cnt("x11_A9560"),
                              "A7FC8": cnt("x11_A7FC8")}})
    out["inject_vec11"] = {"809F0": cnt("x11_809F0"), "A9560": cnt("x11_A9560"),
                           "A7FC8": cnt("x11_A7FC8")}


def main():
    rep = Reporter()
    out = {}
    print("== Round 165 static checks ==")
    static_checks(rep, out)
    print("== Round 165 dynamic (g4b + D582；baseline 9 运行 + 反事实 8 运行；90 s；并发 6) ==")
    dynamic_checks(rep, out)
    before_summary = rep.passed
    rep.check("汇总：Round 165 静态 7 + 动态 7（D0..D6）= 14 项检查全部执行，且 0 FAIL",
              rep.failed == 0 and before_summary == 14, {"passed": rep.passed, "failed": rep.failed})
    out["checks"] = rep.records
    out["passed"] = rep.passed
    out["failed"] = rep.failed
    ART.mkdir(parents=True, exist_ok=True)
    JSON_OUT.write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"round165: {rep.passed} PASS / {rep.failed} FAIL -> {JSON_OUT}")
    return 0 if rep.failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())