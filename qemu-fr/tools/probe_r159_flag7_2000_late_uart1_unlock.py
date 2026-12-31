#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 159: 顺着 R158 的 gap 1（flag7 0x2000 自然写者 0x8E954/0x8ECFE/0x8ED3C），
用「0x8ECA8 之后补送 A UART1 RX 字节」这一默认关闭的诊断注入（a_uart1_late_pairs=0 零改动），
把 writer B（0x8ECCC→0x8ECFE set_flg(7,0x2000)）第一次自然跑通，并实测：
  - 每对延迟字节 → vec 0x23 → 0x8ED40（槽 0x3F074）→ 0x8EC34(0x12,0x8ECCC) 重武装 D592
    → 0.2 ms 后 vec 0x1E → 0x8ECCC → 0x8ECFE set_flg(7,0x2000)；
  - Task4 从 0x8EB7A wai_flg(7,0x2000,2) 返回（0x8EB9E 命中 15）→ 0x96AA4 → 0x8C562
    并有一次到达 0x8C5EC/0x8C600 set_flg(1,0x8000)/0x8C60A ext_tsk；
  - Task1 从 0x8C79C wai_flg(1,0x8000,2) 返回，走完 0x81972→0x81980 wai_flg(9,0x100,2)
    →0x81984 clr_flg(9,~0x100)→0x8136C call 0x8199A(→0x819B8/0x819BE/0x819C4/0x819DE)
    →0x813D6→0x813F2 int 0xEB(sys_ext_tsk)→0x813FE ret（0 hit，任务自终止）。
静态 6 + 动态 8 + 汇总 1；动态 20 个 90 s 运行（4 基线 + 14 延迟注入 reglog + 2 stw），并发 6。
沿用 R154/R155 g4b 配置（D300_A_D582=1）与 R158 桥接器默认 env（已含 D300_A_D592=1、
D300_A_UART1_IRQ=1）；未改默认 env、未改 QEMU 模型、未做 RAM poke、未新增合成 B 字节。
"""
import json
import re
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
for extra in (REPO / "emu", REPO / "qemu-fr" / "tools"):
    if str(extra) not in sys.path:
        sys.path.insert(0, str(extra))

import probe_r124_cmd05_payload_chain as p124
import probe_r129_step_state_machine as p129
import probe_r147_flag9_1000_cmd05_g4_81700 as p147
import probe_r154_d582_vec1d_g6_writer2 as p154
import probe_r155_task4_fe01_flag7_2000_blocker as p155
from d300_ab_bridge import SpiDuplexBridge
from fr_src_view import read_source  # Round 265 split-module source view

RUNTIME = 90.0
LATE = 15
START = 40.0
PERIOD = 2.0
ART = REPO / "results/analysis/artifacts/r159_flag7_2000_late_uart1_unlock"
JSON_OUT = ART / "r159_flag7_2000_late_uart1_unlock.json"
SRC_FW = REPO / "data/A3000111.bin"
BRIDGE_SRC = REPO / "qemu-fr/tools/d300_ab_bridge.py"
NIKON_SRC = REPO / "qemu-fr/hw/fr/nikon_d300.c"
VEC_RE = re.compile(r"受理中断 vec=0x([0-9a-fA-F]+).*steps=(\d+)")
U1_RE = re.compile(r"FR-A-UART\[0x00080\]: raise RX IRQ vec=0x23 lvl=1 \(cnt=(\d+) thresh=(\d+)\)")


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


def _vec_counts(lines):
    vc = {}
    for ln in lines:
        m = VEC_RE.search(ln)
        if m:
            k = m.group(1).lower()
            vc[k] = vc.get(k, 0) + 1
    return vc


def _one(label, pc, late=LATE, stw=None):
    wb = dict(p147.ZERO_W_B)
    wb.update(p154.TICK_ENV)
    wa = dict(p147.ZERO_W_A)
    wa["D300_A_D582"] = "1"
    ag = p154._a_globals(pc, "g4b")
    if stw:
        ag = ag + [
            "-global", f"fr-cpu.stw-addr=0x{stw[0]:X}",
            "-global", f"fr-cpu.stw-len={stw[1]}",
            "-global", "fr-cpu.stw-max=60000",
        ]
    b = SpiDuplexBridge(p154.QEMU, p154.FWA, str(REPO / "data" / "B3000111.bin"),
                        runtime_b=RUNTIME, reg_pc="0x0AD316",
                        a_globals=ag, watch_a=wa, watch_b=wb,
                        a_uart1_late_pairs=late,
                        a_uart1_late_start_s=START, a_uart1_late_period_s=PERIOD)
    r = b.run(label=label)
    lines = open(r["a_log"], errors="replace").read().splitlines()
    hits = p155._reg_hits(lines)
    ev = p155._stw_events(lines) if stw else []
    u1 = [int(m.group(1)) for m in (U1_RE.search(ln) for ln in lines) if m]
    vc = _vec_counts(lines)
    return {
        "phase": r.get("phase"), "error": r.get("error"), "b_count": r.get("b_count"),
        "hits": hits, "stw": ev,
        "u1_irq": len(u1), "vec": {k: vc.get(k, 0) for k in ("23", "1e", "1d", "12")},
    }


def _reg_hits_trim(hits):
    return [{
        "steps": h["steps"],
        "regs": {str(k): hex(v) for k, v in h["regs"].items() if k in (4, 5, 6, 7, 12)},
    } for h in hits[:3]]


def _stw_trim(ev):
    return [{
        "pc": hex(e["pc"]), "addr": hex(e["addr"]), "old": hex(e["old"]),
        "new": hex(e["new"]), "steps": e["steps"],
    } for e in ev if e["new"] != 0 or e["old"] != 0][:60]


def dynamic_checks(rep, out):
    # (label, pc, late, stw)
    jobs = []
    for pc in (0x8ECFE, 0x8ED40, 0x8C600, 0x8199A):
        jobs.append((f"base_{pc:x}", pc, 0, None))
    for pc in (0x8ED40, 0x8ECFE, 0x8EB9E, 0x96AA4, 0x8C562, 0x8C5EC, 0x8C600, 0x8C60A,
               0x8C79C, 0x8199A, 0x819DE, 0x81378, 0x813D6, 0x813F2):
        jobs.append((f"late_{pc:x}", pc, LATE, None))
    jobs.append(("stw_flag1", 0x8ECFE, LATE, (0x45C40, 0x10)))
    jobs.append(("stw_flag7", 0x8ECFE, LATE, (0x45CA0, 0x10)))

    results = {}
    with ThreadPoolExecutor(max_workers=6) as ex:
        futs = {ex.submit(_one, lab, pc, late, stw): lab for lab, pc, late, stw in jobs}
        for f in as_completed(futs):
            lab = futs[f]
            try:
                results[lab] = f.result()
            except Exception as e:
                results[lab] = {"phase": "EXC", "error": repr(e), "b_count": None,
                                "hits": [], "stw": [], "u1_irq": 0,
                                "vec": {"23": 0, "1e": 0, "1d": 0, "12": 0}}

    def cnt(lab):
        return len(results[lab]["hits"])

    def h0(lab, idx=0):
        hs = results[lab]["hits"]
        return hs[idx]["regs"] if idx < len(hs) else {}

    # D1 baseline：无延迟字节时 writer B 分支全程 0 命中
    d1 = (cnt("base_8ecfe") == 0 and cnt("base_8ed40") == 0
          and cnt("base_8c600") == 2 and cnt("base_8199a") == 0
          and results["base_8ecfe"]["vec"]["23"] == 7)
    rep.check("动态 D1（基线：a_uart1_late_pairs=0，90 s）：0x8ECFE=0、0x8ED40=0、0x8C600=2（仅开机前两次）、"
              "0x8199A=0；vec 0x23 受理 7 次（桥接器初始 7 对 UART1 字节）→ 无延迟字节时 writer B 永不执行",
              d1, {"8ecfe": cnt("base_8ecfe"), "8ed40": cnt("base_8ed40"), "8c600": cnt("base_8c600"),
                   "8199a": cnt("base_8199a"), "vec": results["base_8ecfe"]["vec"]})

    # D2 延迟字节→writer B 15 次
    v23 = results["late_8ecfe"]["vec"]["23"]
    u1 = results["late_8ecfe"]["u1_irq"]
    d2 = (cnt("late_8ed40") == LATE and cnt("late_8ecfe") == LATE
          and u1 == 7 + LATE and v23 == 7 + LATE)
    rep.check("动态 D2（a_uart1_late_pairs=15，40 s 起每 2 s 一对，90 s）：0x8ED40=15、0x8ECFE=15；"
              "同一运行 UART1 RX IRQ 日志 22 行（7 初始 + 15 延迟）、vec 0x23 受理 22 次 → "
              "每个延迟字节对都走通 vec 0x23→0x8ED40→D592→vec 0x1E→0x8ECCC→0x8ECFE set_flg(7,0x2000)",
              d2, {"8ed40": cnt("late_8ed40"), "8ecfe": cnt("late_8ecfe"), "u1_irq": u1, "vec23": v23,
                   "last_8ecfe": _reg_hits_trim(results["late_8ecfe"]["hits"][-1:])})

    # D3 Task4 从 0x8EB7A 返回并继续
    d3 = (cnt("late_8eb9e") == LATE and cnt("late_96aa4") == LATE and cnt("late_8c562") == LATE
          and h0("late_8c562").get(5) == 6 and h0("late_8c562").get(6) == 0x80
          and h0("late_8c562").get(7) == 2)
    rep.check("动态 D3：Task4 从 0x8EB7A 返回——0x8EB9E ret=15、0x96AA4=15、0x8C562 wai_flg(6,0x80,2)=15；"
              "0x8C562 样本 r5=6/r6=0x80/r7=2，与 0x8EB2C 返回后 0x8C524 call 0x96AA4→0x8C562 的静态序列一致"
              " → 每次置位都唤醒了一次 Task4 等待",
              d3, {"8eb9e": cnt("late_8eb9e"), "96aa4": cnt("late_96aa4"), "8c562": cnt("late_8c562"),
                   "regs_8c562": {hex(k): hex(v) for k, v in h0("late_8c562").items() if k in (5, 6, 7)}})

    # D4 Task4 尾段一次通过
    hc = results["late_8c600"]["hits"]
    late_hit = hc[-1]["steps"] if hc else 0
    early = hc[0]["steps"] if hc else 0
    d4 = (cnt("late_8c5ec") == 3 and cnt("late_8c600") == 3 and cnt("late_8c60a") == 3
          and len(hc) == 3 and late_hit > early * 5
          and h0("late_8c600", 2).get(4) == 1 and h0("late_8c600", 2).get(5) == 0x8000)
    rep.check("动态 D4：0x8C5EC=3、0x8C600=3、0x8C60A=3（前 2 次为开机 0x8082/0x8085，第 3 次为延迟注入窗口）；"
              "0x8C600 第 3 次命中 r4=1/r5=0x8000 即 set_flg(1,0x8000)，随后 0x8C60A int 0xEB 自终止；"
              "步数对比证明第 3 次远晚于前两次（>5×）",
              d4, {"8c5ec": cnt("late_8c5ec"), "8c600": cnt("late_8c600"), "8c60a": cnt("late_8c60a"),
                   "steps_8c600": [h["steps"] for h in hc],
                   "regs_8c600_3rd": {hex(k): hex(v) for k, v in h0("late_8c600", 2).items() if k in (4, 5, 12)}})

    # D5 Task1 越过 0x8C79C 并走完主函数→ext_tsk
    r_f2 = h0("late_813f2")
    d5 = (cnt("late_8c79c") == 1 and cnt("late_8199a") == 1 and cnt("late_819de") == 1
          and cnt("late_81378") == 1 and cnt("late_813d6") == 1 and cnt("late_813f2") == 1
          and (r_f2.get(12, 0) & 0xFF) == 0xEB)
    rep.check("动态 D5：Task1 在 90 s 内 0x8C79C 仅 1 次（原始等待，未再次阻塞），0x8199A=1、0x819DE=1、"
              "0x81378=1、0x813D6=1、0x813F2=1 且 r12 低 8 位=0xEB（sys_ext_tsk）→ Task1 越过第二次 0x8C712 "
              "等待后走完主函数 0x8133A 并自终止（0x813FE ret=0）",
              d5, {"8c79c": cnt("late_8c79c"), "8199a": cnt("late_8199a"), "819de": cnt("late_819de"),
                   "81378": cnt("late_81378"), "813d6": cnt("late_813d6"), "813f2": cnt("late_813f2"),
                   "r12_813f2": hex(r_f2.get(12, 0))})

    # D6 stw flag7 pattern word
    ev7 = results["stw_flag7"]["stw"]
    a7 = [e for e in ev7 if e["addr"] == 0x45CA0]
    set7 = [e for e in a7 if (e["new"] & 0x2000) and not (e["old"] & 0x2000)]
    clr7 = [e for e in a7 if (e["old"] & 0x2000) and not (e["new"] & 0x2000)]
    d6 = (len(set7) >= LATE and len(clr7) >= LATE
          and all(e["pc"] == 0xFED42 for e in set7) and all(e["pc"] == 0xFEDD6 for e in clr7)
          and cnt("stw_flag7") == LATE)
    rep.check("动态 D6（stw 0x45CA0 + reglog 0x8ECFE，同一延迟注入运行）：flag7 位模式字 0x45CA0 被内核 "
              "0xFED42 set_flg 置入 0x2000 至少 15 次、被 0xFEDD6 clr_flg 清掉至少 15 次（每次 0x8ECFE 后"
              " 置位→Task4 等待被满足后清除），直接证明 writer B 自然写入了 flag7 0x2000",
              d6, {"stw_total": len(ev7), "a7": len(a7), "set": len(set7), "clr": len(clr7),
                   "pc_set": sorted({hex(e["pc"]) for e in set7}),
                   "pc_clr": sorted({hex(e["pc"]) for e in clr7})})
    out["stw_flag7_events"] = _stw_trim(a7)

    # D7 stw flag1 pattern word
    ev1 = results["stw_flag1"]["stw"]
    a1 = [e for e in ev1 if e["addr"] == 0x45C40]
    late_set = [e for e in a1 if e["pc"] == 0xFED42 and (e["new"] & 0x8000) and not (e["old"] & 0x8000)
                and e["steps"] > 10 ** 10]
    d7 = (len(late_set) >= 1 and cnt("stw_flag1") == LATE
          and any(e["old"] == 0x4220 and e["new"] == 0xC220 for e in a1))
    rep.check("动态 D7（stw 0x45C40 + reglog 0x8ECFE，同一延迟注入运行）：flag1 位模式字 0x45C40 在延迟注入"
              "窗口（step>1e10）被内核 0xFED42 以 old=0x4220→new=0xC220 置入 0x8000，即 0x8C600 "
              "set_flg(1,0x8000) 第 3 次自然发生，正是它解除了 Task1 的 0x8C79C wai_flg(1,0x8000,2)",
              d7, {"stw_total": len(ev1), "a1": len(a1), "late_set": len(late_set),
                   "sample": _stw_trim(late_set)[:3]})
    out["stw_flag1_events"] = _stw_trim(a1)

    # D8 global health
    all_ok = all(v["phase"] == "spi" and v["error"] is None for v in results.values())
    bcounts = [v["b_count"] for v in results.values() if isinstance(v.get("b_count"), int)]
    d8 = all_ok and len(bcounts) == len(results) and len(results) == 20
    rep.check("动态 D8 全局：20 个运行（4 基线 + 14 延迟注入 reglog + 2 stw）全部 phase=spi、error=None，"
              "b_count 均有效",
              d8, {"runs": len(results), "phases": sorted({str(v["phase"]) for v in results.values()}),
                   "b_count_min": min(bcounts) if bcounts else None,
                   "b_count_max": max(bcounts) if bcounts else None})

    out["runs"] = {}
    for lab in sorted(results):
        v = results[lab]
        out["runs"][lab] = {
            "phase": v["phase"], "error": v["error"], "b_count": v["b_count"],
            "hits": len(v["hits"]), "stw": len(v["stw"]),
            "u1_irq": v["u1_irq"], "vec": v["vec"],
            "steps_first": [h["steps"] for h in v["hits"][:2]],
            "steps_last": [h["steps"] for h in v["hits"][-1:]],
            "regs_sample": _reg_hits_trim(v["hits"][:1]),
        }
    out["b_count_range"] = [min(bcounts), max(bcounts)] if bcounts else None


def static_checks(rep, out):
    fw = SRC_FW.read_bytes()
    sa = p129.load_sites(fw, 0x80000)
    d = {pc: (mn, f, sz) for pc, mn, f, sz in sa}

    def ins(pc):
        return d.get(pc, (None, {}, 0))

    def is_i(pc, mn, **kw):
        m, f, _sz = ins(pc)
        return m == mn and all(f.get(k) == v for k, v in kw.items())

    def tgt(pc):
        v = d.get(pc)
        if not v or not v[0].startswith(("call", "bra", "b")):
            return None
        try:
            return p129.rel_target(pc, v[2], v[1])
        except Exception:
            return None

    btxt = read_source(BRIDGE_SRC, encoding="utf-8", errors="replace")
    s1 = ('D300_A_UART1="1", D300_A_UART1_IRQ="1"' in btxt
          and 'D300_A_D592="1"' in btxt
          and 'a_uart1_late_pairs=0' in btxt
          and 'a_uart1_late_start_s=40.0' in btxt
          and 'a_uart1_late_period_s=2.0' in btxt
          and 'for _ in range(7):' in btxt
          and 'for i in range(self.a_uart1_late_pairs):' in btxt)
    rep.check("静态 S1：桥接器 env_a 默认已含 D300_A_UART1=1/D300_A_UART1_IRQ=1/D300_A_D592=1（用户担心的"
              "「D592 未打开」在 R158/R159 的桥接器默认 env 中并不成立）；本轮新增诊断注入参数 "
              "a_uart1_late_pairs=0/a_uart1_late_start_s=40.0/a_uart1_late_period_s=2.0 默认全为 0/默认值"
              "（range(0) 零改动），初始 7 对字节循环保持 for _ in range(7)",
              s1)
    out["s1_bridge_defaults"] = {"ok": bool(s1)}

    s2 = (is_i(0x8EB7A, "int", u8=0x40) and is_i(0x8EB88, "bne")
          and tgt(0x8EB8A) == 0x8EC6C
          and is_i(0x8EB8C, "ldi:20", ri=5, i20=0xC000)
          and is_i(0x8EB90, "ldi:8", ri=12, i8=0xD0)
          and is_i(0x8EB92, "ldi:8", ri=4, i8=2)
          and is_i(0x8EB96, "int", u8=0x40) and is_i(0x8EB9E, "ret"))
    rep.check("静态 S2：0x8EB7A 返回后进入 0x8EB88 bne（step[r0]≠8 跳过 0x8EB8A call 0x8EC6C 的第二次等待），"
              "走 0x8EB8C r5=0xC000 / 0x8EB90 r12=0xD0 / 0x8EB92 r4=2 / 0x8EB96 int = set_flg(2,0xC000)"
              " 并在 0x8EB9E ret 返回 Task4 调用者",
              s2)
    out["s2_8eb_after_wake"] = {"ok": bool(s2)}

    s3 = (is_i(0x8C524, "ldi:20", i20=0x96AA4) and is_i(0x8C528, "call")
          and is_i(0x8C558, "ldi:8", ri=5, i8=6) and is_i(0x8C55A, "ldi:8", ri=6, i8=0x80)
          and is_i(0x8C55C, "ldi:8", ri=7, i8=2) and is_i(0x8C562, "int", u8=0x40)
          and is_i(0x8C5EC, "ldi:8", ri=12, i8=0xE5) and is_i(0x8C5F4, "int", u8=0x40)
          and is_i(0x8C5F6, "ldi:20", ri=5, i20=0x8000) and is_i(0x8C5FA, "ldi:8", ri=12, i8=0xD0)
          and is_i(0x8C5FC, "ldi:8", ri=4, i8=1) and is_i(0x8C600, "int", u8=0x40)
          and is_i(0x8C604, "ldi:8", ri=12, i8=0xEB) and is_i(0x8C60A, "int", u8=0x40)
          and is_i(0x8C60C, "leave") and is_i(0x8C612, "ret"))
    rep.check("静态 S3：Task4 调用 0x8EB2C 返回后 0x8C524/0x8C528 call 0x96AA4；0x8C558..0x8C562 为 "
              "wai_flg(6,0x80,2)；0x8C5EC r12=0xE5 / 0x8C5F4 int（sta_tsk(4,1)）→0x8C5F6 r5=0x8000/"
              "0x8C5FA r12=0xD0/0x8C5FC r4=1/0x8C600 int（set_flg(1,0x8000)）→0x8C604 r12=0xEB/"
              "0x8C60A int（sys_ext_tsk）→0x8C60C leave/0x8C612 ret",
              s3)
    out["s3_task4_caller_tail"] = {"ok": bool(s3)}

    s4 = (is_i(0x81972, "ldi:20", ri=6, i20=0x100)
          and is_i(0x81976, "ldi:8", ri=12, i8=0xD2) and is_i(0x81978, "mov", ri=4)
          and is_i(0x8197A, "ldi:8", ri=5, i8=9) and is_i(0x8197C, "ldi:8", ri=7, i8=2)
          and is_i(0x81980, "int", u8=0x40)
          and is_i(0x81984, "ldi:32", ri=5, i32=0xFFFFFEFF) and is_i(0x8198C, "ldi:8", ri=4, i8=9)
          and is_i(0x8198E, "extsb") and is_i(0x81990, "int", u8=0x40) and is_i(0x81996, "ret:d")
          and tgt(0x8136C) == 0x8199A and tgt(0x8136E) == 0x819EA
          and is_i(0x81378, "cmp", u4=1) and is_i(0x813D6, "ldi:8", ri=4, i8=0)
          and is_i(0x813EE, "add", u4=1) and is_i(0x813F0, "bandl", u4=7)
          and is_i(0x813F2, "ldi:8", ri=12, i8=0xEB) and is_i(0x813F4, "extsb")
          and is_i(0x813F6, "int", u8=0x40) and is_i(0x813FC, "ldm1") and is_i(0x813FE, "ret")
          and is_i(0x819B0, "ldi:20", ri=5, i20=0x101) and is_i(0x819B8, "int", u8=0x40)
          and is_i(0x819BE, "call") and is_i(0x819C4, "call")
          and is_i(0x819DE, "ldi:20", ri=0, i20=0x3F40C))
    rep.check("静态 S4：Task1 越过 0x8C79C 后依次 0x81972/0x81980 wai_flg(9,0x100,2)→0x81984 r5=0xFFFFFEFF/"
              "0x81990 clr_flg(9,~0x100)→0x81996 ret:d 返回主函数；主函数 0x8136C call 0x8199A、0x8136E call:d "
              "0x819EA、0x81378 cmp→0x813D6→0x813EE/0x813F0→0x813F2 r12=0xEB/0x813F4 extsb/0x813F6 int（sys_ext_tsk）→"
              "0x813FE ret；0x8199A 内 0x819B0 sta_tsk(9,0x101)→0x819B8 int、0x819BE/0x819C4 调用与 0x819DE [0x3F40C] 尾段",
              s4)
    out["s4_task1_post_wait"] = {"ok": bool(s4)}

    ntxt = read_source(NIKON_SRC, encoding="utf-8", errors="replace")
    s5 = ('uart1->rx_vec = 0x23u;' in ntxt and 'd300_env_on("D300_A_UART1_IRQ")' in ntxt
          and 'u->regs[0x0f] & 0x01u' in ntxt
          and 'u->regs[0x0c] > 0 ? u->regs[0x0c] : 1' in ntxt
          and '!u->rx_pending_irq' in ntxt and '50000LL' in ntxt
          and 'raise RX IRQ vec=0x%02x lvl=%u (cnt=%d thresh=%d)' in ntxt)
    rep.check("静态 S5：QEMU UART 模型 uart1（0x00080, reg_size=16）在 D300_A_UART1_IRQ=1 时 rx_vec=0x23u/rx_lvl=1u，"
              "d300_a_uart_rx_cb 每 50 µs 轮询且需 !rx_pending_irq && (regs[0x0f]&0x01) && cnt>=thresh(regs[0x0c]或1) "
              "才请求 vec 0x23 并打印含 cnt/thresh 的 RX IRQ 日志 → 解释了「0x8ECA8 之后无新字节 ⇒ 0 次 vec 0x23」",
              s5)
    out["s5_uart1_model_gate"] = {"ok": bool(s5)}

    # 全镜像里 0x8133A 主函数的 0x813F2 int 0xEB 是该函数唯一出口；且 0x8C486 入口 0x8C60A 也以 ext_tsk 结束
    s6 = (is_i(0x813FC, "ldm1") and is_i(0x813FE, "ret")
          and is_i(0x813F2, "ldi:8", ri=12, i8=0xEB)
          and is_i(0x8C60A, "int", u8=0x40)
          and '| `0xEB` | `sys_ext_tsk` |' in (REPO / "results/analysis/r25_task8_dispatch.md").read_text(
              encoding="utf-8", errors="replace"))
    rep.check("静态 S6：r25_task8_dispatch.md 的 syscall 表给出 0xEB=sys_ext_tsk；0x813F2 r12=0xEB/0x813F4 int 位于"
              " Task1 主函数 0x8133A 尾部（0x813EE add #1,r9→0x813F0 bandl #7,r9→0x813FC ldm1→0x813FE ret），"
              "0x8C60A 亦为 Task4 的 sys_ext_tsk 出口",
              s6)
    out["s6_ext_tsk"] = {"ok": bool(s6)}


def main():
    rep = Reporter()
    out = {}
    print("== Round 159 static checks ==")
    static_checks(rep, out)
    print("== Round 159 dynamic (g4b + 桥接器默认 D592/UART1_IRQ；90 s；20 运行；并发 6) ==")
    dynamic_checks(rep, out)
    before_summary = rep.passed
    rep.check("汇总：Round 159 静态 6 + 动态 8 = 14 项功能检查全部执行，且 0 FAIL",
              rep.failed == 0 and before_summary == 14, {"passed": rep.passed, "failed": rep.failed})
    out["checks"] = rep.records
    out["passed"] = rep.passed
    out["failed"] = rep.failed
    ART.mkdir(parents=True, exist_ok=True)
    JSON_OUT.write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"round159: {rep.passed} PASS / {rep.failed} FAIL -> {JSON_OUT}")
    return 0 if rep.failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())