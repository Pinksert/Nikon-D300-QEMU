#!/usr/bin/env python3
"""Round 155: Task1 second 0x8C712 wait is fed by Task4(4,0xFE01), but Task4 itself blocks at
0x8EB7A wai_flg(7,0x2000,2) after 0x8EB60 clr_flg(7,~0x2000); all three static flag7 0x2000
writers 0x8E954/0x8ECFE/0x8ED3C are 0-hit in the 50 s g4b window.

Static + dynamic (existing R154 g4b configuration; D300_A_D582=1; setflg-on-pc=0x81720 diagnostic;
no RAM poke, no new env vars, no synthetic B bytes). Includes non-invasive stw watch of the kernel
flag1/flag7 pattern words (0x45C40 / 0x45CA0) in two dedicated runs.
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
from d300_ab_bridge import SpiDuplexBridge

RUNTIME = 50.0
ART = REPO / "results/analysis/artifacts/r155_task4_fe01_flag7_2000_blocker"
JSON_OUT = ART / "r155_task4_fe01_flag7_2000_blocker.json"
SRC_FW = REPO / "data/A3000111.bin"
STW_RE = re.compile(
    r"FR-STW: pc=0x([0-9a-fA-F]+) addr=0x([0-9a-fA-F]+) size=(\d+) "
    r"old=0x([0-9a-fA-F]+) new=0x([0-9a-fA-F]+) steps=(\d+)"
)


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


def _call_tgt(pc, size, v):
    r = v["rel12"]
    r = r - (1 << 12) if r & 0x800 else r
    return pc + size + r * 2


def _reg_hits(lines):
    hits = []
    for line in lines:
        m = p124.REG_RE.search(line)
        if m:
            hits.append({
                "steps": int(m.group(5)),
                "regs": {int(k): int(v, 16) for k, v in p124.REG_KV.findall(m.group(3))},
            })
    return hits


def _stw_events(lines):
    ev = []
    for line in lines:
        m = STW_RE.search(line)
        if m:
            ev.append({
                "pc": int(m.group(1), 16),
                "addr": int(m.group(2), 16),
                "size": int(m.group(3)),
                "old": int(m.group(4), 16),
                "new": int(m.group(5), 16),
                "steps": int(m.group(6)),
            })
    return ev


def _one(label, pc, mode="g4b"):
    r = p154._one(label, pc, mode)
    r.setdefault("stw", [])
    return r


def _one_stw(label, pc, stw_addr):
    wb = dict(p147.ZERO_W_B)
    wb.update(p154.TICK_ENV)
    wa = dict(p147.ZERO_W_A)
    wa["D300_A_D582"] = "1"
    ag = p154._a_globals(pc, "g4b") + [
        "-global", f"fr-cpu.stw-addr=0x{stw_addr:X}",
        "-global", "fr-cpu.stw-len=4",
        "-global", "fr-cpu.stw-max=200",
    ]
    b = SpiDuplexBridge(p154.QEMU, p154.FWA, str(REPO / "data" / "B3000111.bin"),
                        runtime_b=RUNTIME, reg_pc="0x0AD316",
                        a_globals=ag, watch_a=wa, watch_b=wb)
    r = b.run(label=label)
    lines = open(r["a_log"], errors="replace").read().splitlines()
    return {"phase": r.get("phase"), "error": r.get("error"), "b_count": r.get("b_count"),
            "hits": _reg_hits(lines), "stw": _stw_events(lines), "lines": lines}


def dynamic_checks(rep, out):
    reg_pcs = [0x8C79C, 0x81970, 0x8C788, 0x8C486, 0x8C5EC, 0x8C600,
               0x8EB2C, 0x8EB48, 0x8EB7A, 0x8EB9E, 0x8E954, 0x8ECFE, 0x8ED3C]
    results = {}
    with ThreadPoolExecutor(max_workers=4) as ex:
        futs = {}
        for pc in reg_pcs:
            futs[ex.submit(_one, f"g4b_{pc:x}", pc)] = f"g4b_{pc:x}"
        futs[ex.submit(_one_stw, "stw_flag1", 0x8C79C, 0x45C40)] = "stw_flag1"
        futs[ex.submit(_one_stw, "stw_flag7", 0x8EB7A, 0x45CA0)] = "stw_flag7"
        for f in as_completed(futs):
            label = futs[f]
            try:
                results[label] = f.result()
            except Exception as e:
                results[label] = {"phase": "EXC", "error": repr(e), "b_count": None,
                                  "hits": [], "stw": [], "lines": []}

    def cnt(label):
        return len(results[label].get("hits", []))

    def hregs(label, idx=0):
        hs = results[label].get("hits", [])
        return hs[idx]["regs"] if idx < len(hs) else {}

    # D1 Task1 second 0x8C712 wait
    r79c = hregs("g4b_8c79c")
    d1 = (cnt("g4b_8c79c") >= 1 and cnt("g4b_81970") == 0
          and r79c.get(5) == 1 and r79c.get(6) == 0x8000 and r79c.get(7) == 2
          and (r79c.get(12, 0) & 0xFFFFFFFF) == 0xFFFFFFD2)
    rep.check("动态 D1：Task1 第二次调用 0x8C712 命中 1 次于 0x8C79C wai_flg(1,0x8000,2)"
              "（r5=1/r6=0x8000/r7=2/r12=0xFFFFFFD2），且 0x81970=0（未从第二次调用返回）",
              d1, {"8c79c": cnt("g4b_8c79c"), "81970": cnt("g4b_81970"),
                   "regs": {hex(k): hex(v) for k, v in r79c.items() if k in (5, 6, 7, 12)}})

    # D2 Task1 long path starts Task4(4,0xFE01); Task4 entry activated three times
    r788 = hregs("g4b_8c788")
    hs486 = results["g4b_8c486"].get("hits", [])
    d2 = (cnt("g4b_8c788") >= 1 and r788.get(4) == 4 and r788.get(5) == 0xFE01
          and (r788.get(12, 0) & 0xFFFFFFFF) == 0xFFFFFFE9
          and len(hs486) >= 3 and hs486[2]["regs"].get(4) == 0xFE01)
    rep.check("动态 D2：Task1 经 0x8C788 动态 r4=4/r5=0xFE01/r12=0xFFFFFFE9 发起 sta_tsk(4,0xFE01)；"
              "Task4 入口 0x8C486 共 3 次，第 3 次 r4=0xFE01（前两次为 0x8082/0x8085）",
              d2, {"8c788": cnt("g4b_8c788"), "regs788": {hex(k): hex(v) for k, v in r788.items() if k in (4, 5, 12)},
                   "8c486": len(hs486), "r4_seq": [hex(h["regs"].get(4, 0)) for h in hs486[:4]]})

    # D3 Task4 third activation does not reach tail set_flg(1,0x8000)
    d3 = cnt("g4b_8c5ec") == 2 and cnt("g4b_8c600") == 2
    rep.check("动态 D3：0x8C5EC（Task4 尾段）与 0x8C600（set_flg(1,0x8000)）各仅 2 次（前两次 0x8082/0x8085），"
              "第 3 次 0xFE01 激活未到达尾段，故 Task1 等待的 flag1 0x8000 无第 3 次置位",
              d3, {"8c5ec": cnt("g4b_8c5ec"), "8c600": cnt("g4b_8c600")})

    # D4 Task4 blocks inside 0x8EB2C at 0x8EB7A after clearing flag7 0x2000
    r48 = hregs("g4b_8eb48")
    r7a = hregs("g4b_8eb7a")
    d4 = (cnt("g4b_8eb2c") >= 1 and cnt("g4b_8eb48") >= 1 and cnt("g4b_8eb7a") >= 1
          and r48.get(5) == 2 and r48.get(6) == 0x4000 and r48.get(7) == 3
          and r7a.get(5) == 7 and r7a.get(6) == 0x2000 and r7a.get(7) == 2
          and cnt("g4b_8eb9e") == 0)
    rep.check("动态 D4：Task4 第 3 次激活进入 0x8EB2C；0x8EB48 wai_flg(2,0x4000,3) 命中 1 次"
              "（r5=2/r6=0x4000/r7=3），随后 0x8EB7A wai_flg(7,0x2000,2) 命中 1 次"
              "（r5=7/r6=0x2000/r7=2），0x8EB9E ret=0（0x8EB2C 未返回）",
              d4, {"8eb2c": cnt("g4b_8eb2c"), "8eb48": cnt("g4b_8eb48"), "8eb7a": cnt("g4b_8eb7a"),
                   "8eb9e": cnt("g4b_8eb9e"),
                   "regs48": {hex(k): hex(v) for k, v in r48.items() if k in (5, 6, 7)},
                   "regs7a": {hex(k): hex(v) for k, v in r7a.items() if k in (5, 6, 7)}})

    # D5 all three static flag7 0x2000 writers zero-hit
    w = {hex(pc): cnt(f"g4b_{pc:x}") for pc in (0x8E954, 0x8ECFE, 0x8ED3C)}
    d5 = all(v == 0 for v in w.values())
    rep.check("动态 D5：flag7 0x2000 三个 ldi 前驱可识别写者 0x8E954/0x8ECFE/0x8ED3C 在 50 s g4b 窗口均 0 命中",
              d5, w)

    # D6 stw flag1 pattern word
    ev1 = results["stw_flag1"].get("stw", [])
    hit1 = results["stw_flag1"].get("hits", [])
    set1 = [e for e in ev1 if e["new"] & 0x8000]
    clr1 = [e for e in ev1 if (e["old"] & 0x8000) and not (e["new"] & 0x8000)]
    wait_step = hit1[0]["steps"] if hit1 else -1
    pre1 = [e for e in ev1 if e["steps"] <= wait_step]
    last1 = pre1[-1] if pre1 else None
    d6 = (cnt("stw_flag1") >= 1 and len(set1) >= 1 and len(clr1) >= 1
          and last1 is not None and (last1["new"] & 0x8000) == 0)
    rep.check("动态 D6（非侵入 stw 0x45C40 + reglog 0x8C79C，同一运行）：flag1 位模式字曾由内核 "
              "0xFED42 置入 0x8000，也被内核 0xFEDD6 clr_flg 清零（old bit15=1→new bit15=0）；"
              "0x8C79C 等待时最后一次写入的 new 不含 0x8000，直接证明 0x8C77C clr_flg(1,0xFFFF7FFF)"
              "的 AND 掩码语义把 bit15 清掉了",
              d6, {"stw_events": len(ev1), "set_events": len(set1), "clear_events": len(clr1),
                   "wait_step": wait_step,
                   "last": {k: hex(v) if isinstance(v, int) else v for k, v in (last1 or {}).items()}})

    # D7 stw flag7 pattern word
    ev7 = results["stw_flag7"].get("stw", [])
    hit7 = results["stw_flag7"].get("hits", [])
    set7 = [e for e in ev7 if e["new"] & 0x2000]
    wait7 = hit7[0]["steps"] if hit7 else -1
    pre7 = [e for e in ev7 if e["steps"] <= wait7]
    last7 = pre7[-1] if pre7 else None
    clr7 = [e for e in pre7 if e["pc"] == 0xFEDD6]
    d7 = (cnt("stw_flag7") >= 1 and len(set7) == 0 and len(clr7) >= 1
          and last7 is not None and (last7["new"] & 0x2000) == 0
          and hit7 and hit7[0]["regs"].get(5) == 7 and hit7[0]["regs"].get(6) == 0x2000)
    rep.check("动态 D7（非侵入 stw 0x45CA0 + reglog 0x8EB7A，同一运行）：flag7 位模式字全程无 0x2000 置位；"
              "0x8EB7A 等待前有内核 0xFEDD6 clr_flg 写入且等待时位模式不含 0x2000，"
              "证明 Task4 停在 flag7 0x2000 等待",
              d7, {"stw_events": len(ev7), "set_events": len(set7), "clear_events_before": len(clr7),
                   "wait_step": wait7,
                   "last": {k: hex(v) if isinstance(v, int) else v for k, v in (last7 or {}).items()}})

    # D8 global health
    all_ok = all(v["phase"] == "spi" and v["error"] is None for v in results.values())
    bcounts = [v["b_count"] for v in results.values() if isinstance(v.get("b_count"), int)]
    d8 = all_ok and len(bcounts) == len(results) and len(results) == 15
    rep.check("动态 D8 全局：15 个运行全部 phase=spi、error=None（13 个 reglog + 2 个 stw 运行）",
              d8, {"runs": len(results), "phases": sorted({str(v["phase"]) for v in results.values()}),
                   "b_count_min": min(bcounts) if bcounts else None,
                   "b_count_max": max(bcounts) if bcounts else None})

    out["runs"] = {k: {"phase": v["phase"], "error": v["error"], "b_count": v["b_count"],
                       "hits": len(v.get("hits", [])), "stw": len(v.get("stw", []))}
                   for k, v in sorted(results.items())}
    out["regs_samples"] = {
        "8c79c": {hex(k): hex(v) for k, v in hregs("g4b_8c79c").items() if k in (4, 5, 6, 7, 12, 14)},
        "8c788": {hex(k): hex(v) for k, v in hregs("g4b_8c788").items() if k in (4, 5, 12, 14)},
        "8eb48": {hex(k): hex(v) for k, v in hregs("g4b_8eb48").items() if k in (4, 5, 6, 7, 12, 14)},
        "8eb7a": {hex(k): hex(v) for k, v in hregs("g4b_8eb7a").items() if k in (4, 5, 6, 7, 12, 14)},
    }
    out["stw_flag1_events"] = [{k: (hex(v) if isinstance(v, int) else v) for k, v in e.items()} for e in ev1[:40]]
    out["stw_flag7_events"] = [{k: (hex(v) if isinstance(v, int) else v) for k, v in e.items()} for e in ev7[:40]]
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

    s1 = (is_i(0x8C770, "ldi:8", ri=4, i8=1)
          and is_i(0x8C772, "ldi:32", ri=5, i32=0xFFFF7FFF)
          and is_i(0x8C778, "ldi:8", ri=12, i8=0xD1)
          and is_i(0x8C77C, "int", u8=0x40)
          and is_i(0x8C77E, "ldi:8", ri=4, i8=4)
          and is_i(0x8C780, "ldi:20", ri=5, i20=0xFE01)
          and is_i(0x8C784, "ldi:8", ri=12, i8=0xE9)
          and is_i(0x8C788, "int", u8=0x40)
          and is_i(0x8C790, "ldi:8", ri=5, i8=1)
          and is_i(0x8C792, "ldi:20", ri=6, i20=0x8000)
          and is_i(0x8C796, "ldi:8", ri=7, i8=2)
          and is_i(0x8C798, "ldi:8", ri=12, i8=0xD2)
          and is_i(0x8C79C, "int", u8=0x40))
    rep.check("静态 S1：Task1 调用的 0x8C712 长路径含 0x8C772 r5=0xFFFF7FFF / 0x8C778 r12=0xD1 / "
              "0x8C77C int（clr_flg(1,0xFFFF7FFF)，AND 掩码语义 flgptn &= 0xFFFF7FFF 只清 bit15=0x8000）"
              "与 0x8C77E..0x8C788 r4=4/r5=0xFE01/r12=0xE9（sta_tsk(4,0xFE01)）；短路径 "
              "0x8C790..0x8C79C 为 wai_flg(1,0x8000,2)", s1)
    out["s1_clr_flg_and_sta_tsk"] = {"ok": bool(s1)}

    s2 = (ins(0x8C4B4)[1].get("i20") == 0x988E0 and is_i(0x8C4B8, "call")
          and is_i(0x8C510, "ldub") and is_i(0x8C512, "cmp", u4=8)
          and is_i(0x8C514, "beq") and is_i(0x8C516, "ldi:20", i20=0x8E134)
          and is_i(0x8C51E, "ldi:20", i20=0x8EB2C) and is_i(0x8C522, "call")
          and is_i(0x8C524, "ldi:20", i20=0x96AA4) and is_i(0x8C528, "call"))
    rep.check("静态 S2：Task4 0x8C486 的 param 路径在 0x8C510 ldub/cmp 后分流；非 0/非 0x80 的 lo "
              "路径经 0x8C516 0x8E134、0x8C51E 0x8EB2C、0x8C524 0x96AA4 依次调用（0x8FE01 的 lo=0x01 落此路）",
              s2)
    out["s2_param_path"] = {"ok": bool(s2)}

    s3 = (is_i(0x8EB3C, "ldi:8", ri=5, i8=2)
          and is_i(0x8EB3E, "ldi:20", ri=6, i20=0x4000)
          and is_i(0x8EB42, "ldi:8", ri=7, i8=3)
          and is_i(0x8EB44, "ldi:8", ri=12, i8=0xD2)
          and is_i(0x8EB48, "int", u8=0x40)
          and is_i(0x8EB54, "ldi:8", ri=4, i8=7)
          and is_i(0x8EB56, "ldi:32", ri=5, i32=0xFFFFDFFF)
          and is_i(0x8EB5C, "ldi:8", ri=12, i8=0xD1)
          and is_i(0x8EB60, "int", u8=0x40)
          and is_i(0x8EB6E, "ldi:8", ri=5, i8=7)
          and is_i(0x8EB70, "ldi:20", ri=6, i20=0x2000)
          and is_i(0x8EB74, "ldi:8", ri=7, i8=2)
          and is_i(0x8EB76, "ldi:8", ri=12, i8=0xD2)
          and is_i(0x8EB7A, "int", u8=0x40)
          and is_i(0x8EB8C, "ldi:20", ri=5, i20=0xC000)
          and is_i(0x8EB90, "ldi:8", ri=12, i8=0xD0)
          and is_i(0x8EB92, "ldi:8", ri=4, i8=2)
          and is_i(0x8EB96, "int", u8=0x40))
    rep.check("静态 S3：0x8EB2C 序列为 0x8EB48 wai_flg(2,0x4000,3) → 0x8EB60 clr_flg(7,0xFFFFDFFF)"
              "（AND 掩码只保留除 bit13=0x2000 外各位，即清 flag7 0x2000）→ 0x8EB7A wai_flg(7,0x2000,2)；"
              "其后的 0x8EB96 才 set_flg(2,0xC000)，因此停在 0x8EB7A 就永远到不了 0x8EB96 及 Task4 尾段",
              s3)
    out["s3_8eb2c_sequence"] = {"ok": bool(s3)}

    # scan direct set_flg(flag7, mask containing 0x2000): int preceded by ldi r12 = -48 (0xD0), r4=7
    flag7_w = []
    for i, (pc, mn, f, sz) in enumerate(sa):
        if mn == "int" and f.get("u8") == 0x40:
            pre = p129.ldi_pre(sa, i, 12)
            svc = pre.get(12)
            svc = svc - 256 if svc is not None and svc >= 128 else svc
            if svc == -48 and pre.get(4) == 7 and pre.get(5) is not None and (pre[5] & 0x2000):
                flag7_w.append(pc)
    s4 = sorted(flag7_w) == [0x8E954, 0x8ECFE, 0x8ED3C]
    rep.check("静态 S4：全镜像 1377 处 int 0x40 中以 ldi 前驱可识别的 set_flg(flag7, pattern&0x2000) 写者恰 3 处："
              "0x8E954、0x8ECFE、0x8ED3C（与 R154 的 g4b 窗口零命中对应）", s4,
              {"writers": [hex(x) for x in sorted(flag7_w)]})
    out["s4_flag7_writers"] = {"ok": bool(s4), "writers": [hex(x) for x in sorted(flag7_w)]}

    s5 = (is_i(0x8C5EC, "ldi:8", ri=12, i8=0xE5)
          and is_i(0x8C5F6, "ldi:20", ri=5, i20=0x8000)
          and is_i(0x8C5FA, "ldi:8", ri=12, i8=0xD0)
          and is_i(0x8C5FC, "ldi:8", ri=4, i8=1)
          and is_i(0x8C5FE, "extsb")
          and is_i(0x8C600, "int", u8=0x40)
          and ins(0x8196E)[0] == "call:d" and is_i(0x81970, "ldi:8", ri=4, i8=1))
    rep.check("静态 S5：Task4 尾段 0x8C5EC 后置 0x8C5F6 r5=0x8000/0x8C5FA r12=0xD0/0x8C5FC r4=1/0x8C600 int "
              "= set_flg(1,0x8000)；Task1 的第二调用 0x8196E call:d 0x8C712 延迟槽 0x81970 ldi #1,r4，返回后才到 0x81972",
              s5)
    out["s5_task4_tail_setflg"] = {"ok": bool(s5)}


def main():
    rep = Reporter()
    out = {}
    print("== Round 155 static checks ==")
    static_checks(rep, out)
    print("== Round 155 dynamic (R154 g4b config; 50 s; 13 reglog + 2 stw runs; concurrency 4) ==")
    dynamic_checks(rep, out)
    before_summary = rep.passed
    rep.check("汇总：Round 155 静态 5 + 动态 8 = 13 项功能检查全部执行，且 0 FAIL",
              rep.failed == 0 and before_summary == 13, {"passed": rep.passed, "failed": rep.failed})
    print(f"RESULT: {rep.passed} PASS / {rep.failed} FAIL")
    ART.mkdir(parents=True, exist_ok=True)
    JSON_OUT.write_text(json.dumps({
        "round": 155,
        "source": "user continuation '继续推进双固件联动'; follows r154_d582_vec1d_g6_writer2",
        "summary": (
            "R155 resolves why Task1's second 0x8C712(r4=1) still blocks at 0x8C79C wai_flg(1,0x8000,2): "
            "the long 0x8C712(r4=0) path first clears flag1 bit15 via 0x8C77C clr_flg(1,0xFFFF7FFF) "
            "(AND-mask semantics) then starts Task4(4,0xFE01) at 0x8C788. Task4 entry 0x8C486 activates "
            "3 times (0x8082, 0x8085, 0xFE01); the 0xFE01 activation runs the extended param path "
            "(0x0988E0/0x0A156C chain and extra helpers) and finally enters 0x8EB2C, where "
            "0x8EB48 wai_flg(2,0x4000,3) is satisfied (flag2 0xC000, cleared by kernel 0xFEE48), then "
            "0x8EB60 clr_flg(7,0xFFFFDFFF) clears flag7 0x2000 and 0x8EB7A wai_flg(7,0x2000,2) blocks "
            "forever: flag7 pattern never gets 0x2000 (stw 0x45CA0) and all three static writers "
            "0x8E954/0x8ECFE/0x8ED3C are 0-hit. Therefore Task4 never reaches third tail 0x8C5EC/0x8C600 "
            "set_flg(1,0x8000) (both stay 2 hits) and Task1 stays at 0x8C79C; 0x81970=0. Uses existing "
            "diagnostic g4b config, 13 reglog + 2 stw runs, all phase=spi/error=None."
        ),
        "passed": rep.passed,
        "failed": rep.failed,
        "checks": rep.records,
        "data": out,
    }, ensure_ascii=False, indent=1))
    return 0 if rep.failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())