#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 160: 去掉 setflg-on-pc=0x81720 后的 G4b（Task1 0x81720 wai_flg(4,0x800,2)）自然性诊断。

Round 159 前置结论：g4b 配置（D300_A_D582=1）下 Task1 会走到 0x81720 等 flag4 0x800，
而 R152 指出 0x81720 唯一静态写者是 Task6 case2 的 0xA6D16 set_flg(4,0x800)。用户
Round 160 静态分析假设 Task6 case2 路径可能卡在 0xA89EE 的 7 个短轮询循环之一，并建议
在去掉 setflg-on-pc=0x81720 时给 0xA6CB2/0xA6CC4/0xA6CDC/0xA6D16 打 reglog。

本轮实测给出更前置的阻断点：
  - Task6（0xA6A30）在早期（step ~1.9e8）已被 0x822A2 sta_tsk(6,1) 以 stacd=1 启动，
    入口 r4=1，走 case1 路径后永久阻塞在 0xA7FC6 wai_flg(4,0x780,2)；
  - 后期 Task1 在 0x816D2 sta_tsk(6,2) 因 Task6 处于非 DORMANT 状态返回 E_OBJ
    （0x816D4 处 r12=0xFFFFFFC1），Task6 case2 路径（0xA6CB2/0xA6CC4/0xA6CDC/0xA6D16）
    在 90 s 内全部 0 命中，从未进入 0xA89EE；
  - Task1 随后在 0x81720 wai_flg(4,0x800,2) 阻塞，形成「Task1 等 0x800 / Task6 等 0x780」
    的完整双端等待；stw flag4 pattern 0x45C70 全程未见任何 0x800 置位。
静态 7 + 动态 12 + 汇总 1；动态 12 个 90 s 运行（10 reglog + 2 stw），并发 6。
沿用 R154/R159 g4b 配置（D300_A_D582=1）并从 a_globals 中剔除 setflg-on-pc/id/bits；
未改默认 env、未改 QEMU 模型、未做 RAM poke。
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

RUNTIME = 90.0
ART = REPO / "results/analysis/artifacts/r160_task6_stacd1_blocks_g4b_case2"
JSON_OUT = ART / "r160_task6_stacd1_blocks_g4b_case2.json"
SRC_FW = REPO / "data/A3000111.bin"
R25_MD = REPO / "results/analysis/r25_task8_dispatch.md"
R96_PY = REPO / "qemu-fr/tools/probe_r96_itron_abi.py"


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


def _one(label, pc, stw=None):
    wb = dict(p147.ZERO_W_B)
    wb.update(p154.TICK_ENV)
    wa = dict(p147.ZERO_W_A)
    wa["D300_A_D582"] = "1"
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


def _h0(res, lab):
    hs = res[lab]["hits"]
    return hs[0] if hs else {}


def _hregs(res, lab):
    h = _h0(res, lab)
    return h.get("regs", {}) if h else {}


def static_checks(rep, out):
    fw = SRC_FW.read_bytes()
    sites = p129.load_sites(fw, 0x80000)
    by_pc = {pc: (mn, f, sz) for pc, mn, f, sz in sites}

    def is_i(pc, mn, **kw):
        if pc not in by_pc:
            return False
        m, f, _ = by_pc[pc]
        if m != mn:
            return False
        return all(f.get(k) == v for k, v in kw.items())

    def tgt(pc):
        m, f, sz = by_pc[pc]
        return p129.rel_target(pc, sz, f)

    # S1 任务表
    def rec(k):
        return struct.unpack_from(">7I", fw, 0xFE004 + k * 0x1C - 0x80000)

    r1, r6 = rec(1), rec(6)
    s1 = (r1[0] == 0x8133A and r1[1] == 0x462EC and r1[3] == 0x45A28
          and r6[0] == 0xA6A30 and r6[1] == 0x467D0 and r6[3] == 0x45B04)
    rep.check("静态 S1：任务表基 0xFE004、步距 0x1C：task1 记录基 0xFE020（entry=0x8133A/stack=0x462EC/"
              "TCB=0x45A28），task6 记录基 0xFE0AC（entry=0xA6A30/stack=0x467D0/TCB=0x45B04）",
              s1, {"task1": [hex(x) for x in r1], "task6": [hex(x) for x in r6]})
    out["s1_task_table"] = {"ok": bool(s1), "task1": [hex(x) for x in r1], "task6": [hex(x) for x in r6]}

    # S2 Task1 sta_tsk(6,2) + 0x45571 bit7 + 系统调用表
    r25 = R25_MD.read_text(encoding="utf-8", errors="replace")
    r96 = R96_PY.read_text(encoding="utf-8", errors="replace")
    s2 = (is_i(0x816BC, "ldi:8", ri=4, i8=4) and is_i(0x816BE, "ldi:32", ri=5, i32=0xFFFFF7FF)
          and is_i(0x816C4, "ldi:8", ri=12, i8=0xD1) and is_i(0x816C8, "int", u8=0x40)
          and is_i(0x816CA, "ldi:8", ri=4, i8=6) and is_i(0x816CC, "ldi:8", ri=5, i8=2)
          and is_i(0x816CE, "ldi:8", ri=12, i8=0xE9) and is_i(0x816D0, "extsb")
          and is_i(0x816D2, "int", u8=0x40)
          and is_i(0x816D4, "ldi:20", ri=0, i20=0x45571)
          and is_i(0x816D8, "borh", u4=8)
          and '`0xE9` | `sys_sta_tsk`' in r25 and 'E_OBJ' in r96 and '0xFFFFFFC1' in r96)
    rep.check("静态 S2：Task1 0x816BC..0x816D4：clr_flg(4,~0x800)→0x816CA r4=6/r5=2/r12=0xE9/0x816D2 int"
              "（sys_sta_tsk(6,2)）→0x816D4 ldi [0x45571]→0x816D8 borh #8（置 bit7）；r25 表 0xE9=sys_sta_tsk，"
              "r96 表 0xFFFFFFC1=E_OBJ",
              s2)
    out["s2_task1_sta_tsk6_2"] = {"ok": bool(s2)}

    # S3 Task1 G4b wait
    s3 = (is_i(0x8170A, "ldi:20", ri=0, i20=0x45571) and is_i(0x8170E, "btsth", u4=8)
          and is_i(0x81710, "beq") and is_i(0x81712, "mov")
          and is_i(0x81714, "ldi:8", ri=5, i8=4)
          and is_i(0x81716, "ldi:20", ri=6, i20=0x800)
          and is_i(0x8171A, "ldi:8", ri=7, i8=2)
          and is_i(0x8171C, "ldi:8", ri=12, i8=0xD2)
          and is_i(0x81720, "int", u8=0x40) and is_i(0x81722, "st"))
    rep.check("静态 S3：Task1 在 [0x45571] bit7 置位后 0x81712..0x81720 发 wai_flg(4,0x800,2)"
              "（r5=4/r6=0x800/r7=2/r12=0xD2），返回点 0x81722 st r4,r13",
              s3)
    out["s3_task1_wai_flag4_800"] = {"ok": bool(s3)}

    # S4 Task6 entry dispatch & 0xA7FC6 wait
    s4 = (is_i(0xA6A52, "cmp", u4=3) and is_i(0xA6A54, "bne")
          and is_i(0xA6B04, "cmp", u4=4) and is_i(0xA6B06, "bne")
          and is_i(0xA6BC6, "cmp", u4=1) and is_i(0xA6BC8, "bne")
          and tgt(0xA6A54) == 0xA6B04 and tgt(0xA6B06) == 0xA6BC6 and tgt(0xA6BC8) == 0xA6CB2
          and is_i(0xA6CB2, "cmp", u4=2) and is_i(0xA6CB4, "bne") and tgt(0xA6CB4) == 0xA6D1A
          and is_i(0xA7FB8, "ldi:20", ri=6, i20=0x780) and is_i(0xA7FBC, "ldi:8", ri=12, i8=0xD2)
          and is_i(0xA7FC0, "ldi:8", ri=5, i8=4) and is_i(0xA7FC2, "ldi:8", ri=7, i8=2)
          and is_i(0xA7FC6, "int", u8=0x40))
    rep.check("静态 S4：Task6 入口 0xA6A30 按 r4 依次 cmp #3→#4→#1→#2（0xA6A52/0xA6B04/0xA6BC6/0xA6CB2，"
              "bne 目标 0xA6B04/0xA6BC6/0xA6CB2/0xA6D1A）；r4=1 进入 case1，r4=2 才进入 0xA6CB6；"
              "0xA7FB8..0xA7FC6 为 wai_flg(4,0x780,2)（r5=4/r6=0x780/r7=2/r12=0xD2）",
              s4)
    out["s4_task6_dispatch"] = {"ok": bool(s4)}

    # S5 Task6 case2 chain
    s5 = (is_i(0xA6CC0, "ldi:20", ri=12, i20=0xA89EE) and is_i(0xA6CC4, "call")
          and is_i(0xA6CD2, "ldi:8", ri=4, i8=4) and is_i(0xA6CD4, "ldi:20", ri=5, i20=0x2000)
          and is_i(0xA6CD8, "ldi:8", ri=12, i8=0xD0) and is_i(0xA6CDC, "int", u8=0x40)
          and is_i(0xA6D02, "ldi:8", ri=4, i8=6) and is_i(0xA6D04, "ldi:8", ri=5, i8=1)
          and is_i(0xA6D06, "ldi:8", ri=12, i8=0xE5) and is_i(0xA6D0A, "int", u8=0x40)
          and is_i(0xA6D0C, "ldi:8", ri=4, i8=4) and is_i(0xA6D0E, "ldi:20", ri=5, i20=0x800)
          and is_i(0xA6D12, "ldi:8", ri=12, i8=0xD0) and is_i(0xA6D16, "int", u8=0x40)
          and tgt(0xA6D18) == 0xA6E0A
          and is_i(0xA6E10, "ldi:8", ri=12, i8=0xEB) and is_i(0xA6E14, "int", u8=0x40))
    rep.check("静态 S5：Task6 case2 0xA6CB2 cmp #2→0xA6CC0 ldi 0xA89EE/0xA6CC4 call→0xA6CDC set_flg(4,0x2000)"
              "→0xA6D02..0xA6D0A chg_pri(6,1)（r12=0xE5）→0xA6D0C..0xA6D16 set_flg(4,0x800)（r5=0x800/r12=0xD0）"
              "→0xA6D18 bra 0xA6E0A→0xA6E14 int 0xEB(sys_ext_tsk)",
              s5)
    out["s5_task6_case2_chain"] = {"ok": bool(s5)}

    # S6 0xA89EE 函数族无 int 0x40
    ints = [pc for pc, mn, f, sz in sites
            if 0xA89EE <= pc < 0xA8DEB and mn == "int" and f.get("u8") == 0x40]
    s6 = (not ints and is_i(0xA89EE, "stm1") and is_i(0xA8A5E, "ret")
          and is_i(0xA8A98, "stm1") and is_i(0xA8B9E, "ret")
          and is_i(0xA8C34, "stm1") and is_i(0xA8DEA, "ret"))
    rep.check("静态 S6：0xA89EE 及其子函数族 [0xA89EE,0xA8DEB)（0xA8A5E/0xA8B9E/0xA8DEA 以 ret 结束）"
              "0 处 int #0x40，即 0xA89EE 内部不可能有 RealOS 等待 syscall",
              s6, f"int40={[hex(x) for x in ints]}")
    out["s6_a89ee_no_syscall"] = {"ok": bool(s6), "int40": [hex(x) for x in ints]}

    # S7 sta_tsk(6,1)/sta_tsk(6,2) 静态清单
    sta61, sta62 = [], []
    for i, (pc, mn, f, sz) in enumerate(sites):
        if mn == "int" and f.get("u8") == 0x40:
            pre = p129.ldi_pre(sites, i, 12)
            r12 = pre.get(12)
            r12s = r12 - 256 if r12 is not None and r12 >= 128 else r12
            if r12s == -23 and pre.get(4) == 6:
                if pre.get(5) == 1:
                    sta61.append(pc)
                elif pre.get(5) == 2:
                    sta62.append(pc)
    s7 = (sta61 == [0x822A2, 0x8A850] and sta62 == [0x816D2, 0x81AB2, 0x8A87E]
          and is_i(0x8229C, "ldi:8", ri=4, i8=6) and is_i(0x8229E, "ldi:8", ri=5, i8=1)
          and is_i(0x82298, "ldi:8", ri=12, i8=0xE9) and is_i(0x822A2, "int", u8=0x40))
    rep.check("静态 S7：全镜像 sys_sta_tsk 静态普查：sta_tsk(6,1) 只有 0x822A2、0x8A850；sta_tsk(6,2) 只有 "
              "0x816D2、0x81AB2、0x8A87E；0x822A2 位于 0x82298..0x822A2（r12=0xE9/r4=6/r5=1/int）",
              s7, {"sta61": [hex(x) for x in sta61], "sta62": [hex(x) for x in sta62]})
    out["s7_sta_tsk6_sites"] = {"ok": bool(s7), "sta61": [hex(x) for x in sta61],
                                "sta62": [hex(x) for x in sta62]}


def dynamic_checks(rep, out):
    jobs = [
        ("a816d2", 0x816D2, None),
        ("a816d4", 0x816D4, None),
        ("a6a30", 0xA6A30, None),
        ("a7fc6", 0xA7FC6, None),
        ("a6cb2", 0xA6CB2, None),
        ("a6cc4", 0xA6CC4, None),
        ("a6cdc", 0xA6CDC, None),
        ("a6d16", 0xA6D16, None),
        ("a81720", 0x81720, None),
        ("a822a2", 0x822A2, None),
        ("stw_flag4", 0xA6D16, (0x45C70, 0x10)),
        ("stw_45571", 0xA6D16, (0x45571, 1)),
    ]
    results = {}
    with ThreadPoolExecutor(max_workers=6) as ex:
        futs = {ex.submit(_one, lab, pc, stw): lab for lab, pc, stw in jobs}
        for f in as_completed(futs):
            lab = futs[f]
            try:
                results[lab] = f.result()
            except Exception as e:
                results[lab] = {"phase": "EXC", "error": repr(e), "b_count": None,
                                "hits": [], "stw": []}

    trim = {}
    for lab, _, _ in jobs:
        r = results[lab]
        trim[lab] = {
            "phase": r["phase"], "error": r["error"], "b_count": r["b_count"],
            "nhits": len(r["hits"]),
            "hits": [{"steps": h["steps"],
                      "regs": {str(k): hex(v) for k, v in h["regs"].items()
                               if k in (4, 5, 6, 7, 12)}} for h in r["hits"][:3]],
            "stw": [{"pc": hex(e["pc"]), "addr": hex(e["addr"]), "old": hex(e["old"]),
                     "new": hex(e["new"]), "steps": e["steps"]}
                    for e in r["stw"] if e["new"] != 0 or e["old"] != 0][:60],
        }
    out["runs"] = trim

    def cnt(lab):
        return len(results[lab]["hits"])

    # 所有运行均 SPI 正常完成
    bad = [lab for lab, _, _ in jobs if results[lab]["phase"] != "spi" or results[lab]["error"] is not None]
    rep.check("动态 D0：12 个 90 s 运行（10 reglog + 2 stw，并发 6）全部 phase=spi、error=None（未改默认 env/模型）",
              not bad, {"bad": bad})

    regs_d2 = _hregs(results, "a816d2")
    d1 = (cnt("a816d2") >= 1 and regs_d2.get(4) == 6 and regs_d2.get(5) == 2
          and (regs_d2.get(12, 0) & 0xFF) == 0xE9)
    rep.check("动态 D1：reglog 0x816D2 命中≥1（r4=6/r5=2/r12 low=0xE9）→ Task1 确实发出 sta_tsk(6,2)",
              d1, {"hits": cnt("a816d2"), "regs": {k: hex(v) for k, v in regs_d2.items()}})

    regs_d2b = _hregs(results, "a816d4")
    d2 = (cnt("a816d4") >= 1 and regs_d2b.get(12) == 0xFFFFFFC1)
    rep.check("动态 D2：reglog 0x816D4 命中≥1 且 r12=0xFFFFFFC1（E_OBJ）→ sta_tsk(6,2) 返回 E_OBJ，"
              "Task6 已非 DORMANT，case2 未被创建",
              d2, {"hits": cnt("a816d4"), "regs": {k: hex(v) for k, v in regs_d2b.items()}})

    regs_t6 = _hregs(results, "a6a30")
    d3 = (cnt("a6a30") >= 1 and regs_t6.get(4) == 1)
    rep.check("动态 D3：reglog 0xA6A30（Task6 入口）命中≥1 且 r4=1（不是 2）→ Task6 首次/唯一启动的 stacd=1",
              d3, {"hits": cnt("a6a30"), "regs": {k: hex(v) for k, v in regs_t6.items()}})

    regs_src = _hregs(results, "a822a2")
    d4 = (cnt("a822a2") >= 1 and regs_src.get(4) == 6 and regs_src.get(5) == 1
          and (regs_src.get(12, 0) & 0xFF) == 0xE9)
    rep.check("动态 D4：reglog 0x822A2 命中≥1（r4=6/r5=1/r12 low=0xE9）→ Task6 stacd=1 由 0x822A2 发出"
              "（静态另一处 0x8A850 未列运行；与 0xA6A30 入口 r4=1 互证）",
              d4, {"hits": cnt("a822a2"), "regs": {k: hex(v) for k, v in regs_src.items()}})

    regs_w = _hregs(results, "a7fc6")
    d5 = (cnt("a7fc6") >= 1 and regs_w.get(5) == 4 and regs_w.get(6) == 0x780
          and regs_w.get(7) == 2 and (regs_w.get(12, 0) & 0xFF) == 0xD2)
    rep.check("动态 D5：reglog 0xA7FC6 命中≥1（r5=4/r6=0x780/r7=2/r12=0xD2）→ Task6 stacd=1 实例"
              "阻塞在 wai_flg(4,0x780,2)",
              d5, {"hits": cnt("a7fc6"), "regs": {k: hex(v) for k, v in regs_w.items()}})

    d6 = cnt("a6cb2") == 0
    rep.check("动态 D6：reglog 0xA6CB2（Task6 case2 cmp #2）0 命中 → case2 从未被调度进入",
              d6, {"hits": cnt("a6cb2")})
    d7 = cnt("a6cc4") == 0
    rep.check("动态 D7：reglog 0xA6CC4（case2 call 0xA89EE）0 命中 → 不是卡在 0xA89EE 的短轮询循环",
              d7, {"hits": cnt("a6cc4")})
    d8 = cnt("a6cdc") == 0
    rep.check("动态 D8：reglog 0xA6CDC（case2 set_flg(4,0x2000)）0 命中",
              d8, {"hits": cnt("a6cdc")})
    d9 = cnt("a6d16") == 0
    rep.check("动态 D9：reglog 0xA6D16（case2 set_flg(4,0x800)）0 命中 → 0x81720 的唯一静态写者从未执行",
              d9, {"hits": cnt("a6d16")})

    regs_g4 = _hregs(results, "a81720")
    d10 = (cnt("a81720") >= 1 and regs_g4.get(5) == 4 and regs_g4.get(6) == 0x800
           and regs_g4.get(7) == 2 and (regs_g4.get(12, 0) & 0xFF) == 0xD2)
    rep.check("动态 D10：reglog 0x81720 命中≥1（r5=4/r6=0x800/r7=2/r12=0xD2）→ Task1 到达并阻塞在 "
              "G4b wai_flg(4,0x800,2) 入口",
              d10, {"hits": cnt("a81720"), "regs": {k: hex(v) for k, v in regs_g4.items()}})

    ev_f4 = [e for e in results["stw_flag4"]["stw"] if e["addr"] == 0x45C70]
    set800 = [e for e in ev_f4 if (e["new"] & 0x800) and not (e["old"] & 0x800)]
    any800 = [e for e in ev_f4 if (e["new"] & 0x800)]
    set2000 = [e for e in ev_f4 if (e["new"] & 0x2000) and not (e["old"] & 0x2000)]
    d11 = (results["stw_flag4"]["phase"] == "spi" and not any800)
    rep.check("动态 D11：stw flag4 pattern 0x45C70 全程无任何 0x800 置位事件（0->0x2000 事件存在但来自其他写者）"
              "→ Task1 的 G4b 等待自然条件下无法被满足",
              d11, {"events": len(ev_f4), "set2000": len(set2000), "any800": len(any800),
                    "sample": [hex(e["new"]) for e in ev_f4[:8]]})

    ev_45571 = [e for e in results["stw_45571"]["stw"]
                if e["addr"] == 0x45571 and e["new"] == 0x80]
    d12 = (results["stw_45571"]["phase"] == "spi" and len(ev_45571) >= 1
           and any(e["pc"] == 0x816D8 for e in ev_45571))
    rep.check("动态 D12：stw [0x45571] 由 0x816D8 写 old=0→new=0x80 → Task1 走了 G4b 闸门分支并置 bit7",
              d12, {"events": [hex(e["pc"]) for e in ev_45571[:4]]})

    out["summary"] = {
        "a816d4_r12": hex(regs_d2b.get(12, 0)),
        "a6a30_r4": regs_t6.get(4),
        "flag4_events": trim["stw_flag4"]["stw"],
        "flag4_set800": len(set800),
    }


def main():
    rep = Reporter()
    out = {}
    print("== Round 160 static checks ==")
    static_checks(rep, out)
    print("== Round 160 dynamic (g4b + D582；剔除 setflg-on-pc；90 s；12 运行；并发 6) ==")
    dynamic_checks(rep, out)
    before_summary = rep.passed
    rep.check("汇总：Round 160 静态 7 + 动态 13（D0..D12）= 20 项检查全部执行，且 0 FAIL",
              rep.failed == 0 and before_summary == 20, {"passed": rep.passed, "failed": rep.failed})
    out["checks"] = rep.records
    out["passed"] = rep.passed
    out["failed"] = rep.failed
    ART.mkdir(parents=True, exist_ok=True)
    JSON_OUT.write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"round160: {rep.passed} PASS / {rep.failed} FAIL -> {JSON_OUT}")
    return 0 if rep.failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
