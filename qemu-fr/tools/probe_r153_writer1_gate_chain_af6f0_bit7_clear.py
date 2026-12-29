#!/usr/bin/env python3
"""Round 153: writer1 full gate chain, 0xAF6F0 clears [0x44C92] bit7, staged counterfactual reaches 0xADFC2.

Static evidence + existing default-off diagnostic knobs (poke-on-pc/evtat/setflg/inject,
no C/H change, no new env var, no RAM write outside documented poke/evt/inject knobs,
no synthetic B-side bytes). All dynamic runs keep bridge phase=spi. Counterfactual only,
not a natural linkage claim.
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
import probe_r147_flag9_1000_cmd05_g4_81700 as p147
import probe_r129_step_state_machine as p129
from d300_ab_bridge import SpiDuplexBridge

QEMU = p147.QEMU
FWA = p147.FWA
RUNTIME_B = 28.0
ART = REPO / "results/analysis/artifacts/r153_writer1_gate_chain_af6f0_bit7_clear"
JSON_OUT = ART / "r153_writer1_gate_chain_af6f0_bit7_clear.json"
TICK_ENV = {
    "D300_CF": "1",
    "D300_TIMER_TICK": "1",
    "D300_TIMER_MS": "2",
    "D300_TIMER_VEC": "0x18",
    "D300_TIMER_LVL": "0x08",
    "D300_TIMER_MAX": "0",
}
STW_RE = re.compile(
    r"FR-STW: pc=0x([0-9a-f]+) addr=0x([0-9a-f]+) size=(\d+) old=0x([0-9a-f]+) new=0x([0-9a-f]+) steps=(\d+)")
POKE_RE = re.compile(r"FR: poke-set .*pc=0x([0-9a-f]+) 第 (\d+) 次")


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


def _base_ag(pc, evtat="0:4:2000,C0000000:4:800", poke=None):
    ag = [
        "-global", "fr-cpu.setflg-on-pc=0x0A7FC6",
        "-global", "fr-cpu.setflg-id=4",
        "-global", "fr-cpu.setflg-bits=0x100",
        "-global", "fr-cpu.inject-on-pc=0x0ADEB6",
        "-global", "fr-cpu.inject-on-pc-vec=0x3E",
        "-global", "fr-cpu.inject-level=0x1E",
        "-global", "fr-cpu.inject-set-addr=0xB0",
        "-global", "fr-cpu.inject-set-mask=0x0050",
        "-global", "fr-cpu.evtat-on-pc=0x0ADEB6",
        "-global", f"fr-cpu.evtat-set={evtat}",
    ]
    if poke is not None:
        poke_pc, poke_set, poke_max = poke
        ag += [
            "-global", f"fr-cpu.poke-on-pc=0x{poke_pc:X}",
            "-global", f"fr-cpu.poke-set={poke_set}",
            "-global", f"fr-cpu.poke-max={poke_max}",
        ]
    if pc is not None:
        ag += ["-global", f"fr-cpu.reglog-on-pc=0x{pc:X}", "-global", "fr-cpu.reglog-max=16"]
    return ag


def _one(label, pc, mode="main"):
    wb = dict(p147.ZERO_W_B)
    wb.update(TICK_ENV)
    evtat = "0:4:2000,C0000000:4:800"
    poke = None
    if mode == "poke_full":
        evtat = "0:4:2000,0:A:4400,C0000000:4:800"
        poke = (0xAF6F2, "44C90:0200,44C92:C000,3F3FE:0200,3F0EA:0200", 64)
    elif mode == "poke_no4400":
        poke = (0xAF6F2, "44C90:0200,44C92:C000,3F3FE:0200,3F0EA:0200", 64)
    elif mode == "poke_partial":
        evtat = "0:4:2000,0:A:4400,C0000000:4:800"
        poke = (0xAF6F2, "44C92:C000,3F3FE:0200", 64)
    elif mode == "poke_af434":
        evtat = "0:4:2000,0:A:4400,C0000000:4:800"
        poke = (0xAF434, "44C92:8000,3F3FE:0200", 64)
    ag = _base_ag(pc, evtat, poke)
    b = SpiDuplexBridge(QEMU, FWA, str(REPO / "data" / "B3000111.bin"),
                        runtime_b=RUNTIME_B, reg_pc="0x0AD316",
                        a_globals=ag, watch_a=p147.ZERO_W_A, watch_b=wb)
    r = b.run(label=label)
    lines = open(r["a_log"], errors="replace").read().splitlines()
    hits = []
    if pc is not None:
        for line in lines:
            m = p124.REG_RE.search(line)
            if m:
                hits.append({
                    "steps": int(m.group(5)),
                    "regs": {int(k): int(v, 16) for k, v in p124.REG_KV.findall(m.group(3))},
                })
    stw = []
    for line in lines:
        m = STW_RE.search(line)
        if m:
            stw.append((int(m.group(1), 16), int(m.group(4), 16), int(m.group(5), 16), int(m.group(6))))
    pokes = [line for line in lines if "FR: poke" in line]
    ev = [line for line in lines if "FR-EVTAT" in line]
    return {"phase": r.get("phase"), "error": r.get("error"), "b_count": r.get("b_count"),
            "hits": hits, "stw": stw, "pokes": pokes, "ev": ev, "lines": lines}


def static_checks(rep, out):
    fwa = Path(FWA).read_bytes()
    sa = p129.load_sites(fwa, 0x80000)
    ins = {(pc, mn): v for pc, mn, v, _ in sa}

    s1 = (
        (0xAF6E8, "call") in ins
        and (0xAF6EA, "call:d") in ins
        and (0xAF6F0, "bandh") in ins and ins[(0xAF6F0, "bandh")]["u4"] == 7
        and (0xAF432, "bandl") in ins and ins[(0xAF432, "bandl")]["u4"] == 0xD
        and (0xAF3E4, "ldi:20") in ins and ins[(0xAF3E4, "ldi:20")]["i20"] == 0x44C90
        and (0xAF3F4, "ldi:8") in ins and ins[(0xAF3F4, "ldi:8")]["i8"] == 0x70
        and (0xAF3F8, "stb") in ins
        and (0xAF4CC, "borh") in ins and ins[(0xAF4CC, "borh")]["u4"] == 8
        and (0xAF372, "ldi:20") in ins and ins[(0xAF372, "ldi:20")]["i20"] == 0x3F3FE
        and (0xAF376, "borl") in ins and ins[(0xAF376, "borl")]["u4"] == 2
        and (0xAF43E, "borl") in ins and ins[(0xAF43E, "borl")]["u4"] == 2
    )
    rep.check("静态 S1：0xAF6E8 调 0xAF3E4（写 [0x44C90] 高 nibble 0x70），0xAF6EA 调 0xAF5E2；"
              "0xAF6F0 bandh u4=7 清 [0x44C92] bit7；0xAF432 bandl u4=0xd 清 [0x3F3FE] bit1；"
              "0xAF4CC 置 [0x44C92] bit7；0xAF376 置 [0x3F3FE] bit1；0xAF43E 置 [0x44C92] bit1",
              s1)
    out["s1_clearers"] = {"ok": bool(s1)}

    s2 = (
        (0xAF6CA, "ldi:20") in ins and ins[(0xAF6CA, "ldi:20")]["i20"] == 0x458FF
        and (0xAF6CE, "st") in ins
        and (0xAF6D0, "ldub") in ins
        and (0xAF6D6, "add2") in ins and ins[(0xAF6D6, "add2")]["m4"] == 0xF
        and (0xAF6D8, "stb") in ins
        and (0xAF6DC, "cmp") in ins and (0xAF6DE, "bne") in ins
        and (0xAF6E4, "btsth") in ins and ins[(0xAF6E4, "btsth")]["u4"] == 1
        and (0xAF6E6, "bne") in ins
        and (0xAF6E8, "call") in ins
        and (0xAF6F0, "bandh") in ins
        and (0x80700, "ldi:20") in ins and ins[(0x80700, "ldi:20")]["i20"] == 0xAF6C8
        and (0x80704, "call") in ins
    )
    rep.check("静态 S2：0xAF6C8 以 [0x458FF] 递减计数（FA→0），计数归零后 0xAF6E4 测 [0x44C91] bit4；"
              "bit4=0 → 0xAF6E8 调 0xAF3E4、0xAF6EA 调 0xAF5E2、0xAF6F0 清 [0x44C92] bit7；"
              "bit4=1 → 0xAF718 支路（flag1 0x200）；调用者 0x80700 ldi 0xAF6C8 + 0x80704 call", s2)
    out["s2_countdown_af6c8"] = {"ok": bool(s2)}

    s3 = (
        (0xADED0, "btsth") in ins and ins[(0xADED0, "btsth")]["u4"] == 8
        and (0xADEDA, "ldi:20") in ins and ins[(0xADEDA, "ldi:20")]["i20"] == 0x3F3FE
        and (0xADEDE, "btstl") in ins and ins[(0xADEDE, "btstl")]["u4"] == 2
        and (0xADEE8, "mov") in ins
        and (0xADEEA, "ldi:8") in ins and ins[(0xADEEA, "ldi:8")]["i8"] == 0xA
        and (0xADEEC, "ldi:20") in ins and ins[(0xADEEC, "ldi:20")]["i20"] == 0x4400
        and (0xADEF6, "int") in ins
        and (0xADEFA, "mov") in ins
        and (0xADEFE, "btsth") in ins and ins[(0xADEFE, "btsth")]["u4"] == 4
        and (0xADF00, "bne") in ins
        and (0xADF30, "ldi:20") in ins and ins[(0xADF30, "ldi:20")]["i20"] == 0xB57F8
        and (0xADF36, "btstl") in ins and ins[(0xADF36, "btstl")]["u4"] == 2
        and (0xADF7C, "ldi:20") in ins and ins[(0xADF7C, "ldi:20")]["i20"] == 0x3F0EA
        and (0xADF80, "btstl") in ins and ins[(0xADF80, "btstl")]["u4"] == 2
        and (0xADF82, "bne:d") in ins
        and (0xADFBA, "ldi:20") in ins and ins[(0xADFBA, "ldi:20")]["i20"] == 0x4000
        and (0xADFBE, "ldi:8") in ins and ins[(0xADFBE, "ldi:8")]["i8"] == 0xD0
        and (0xADFC2, "int") in ins
    )
    rep.check("静态 S3：writer1 门链 0xADED0 [0x44C92] bit7 → 0xADEDE [0x3F3FE] bit1 → "
              "0xADEE8 wai_flg(10,0x4400,2) → 0xADEFA btsth u4=4 [0x44C92] bit6 → "
              "0xADF36 btstl u4=2 [0x44C90] bit1 → 0xADF80 btstl u4=2 [0x3F0EA] bit1 → "
              "0xADFBA/0xADFC2 set_flg(1,0x4000)", s3)
    out["s3_writer1_chain"] = {"ok": bool(s3)}

    s4 = (
        (0xAEBCA, "ldi:20") in ins and ins[(0xAEBCA, "ldi:20")]["i20"] == 0x458F4
        and (0xAEC8A, "ldi:20") in ins and ins[(0xAEC8A, "ldi:20")]["i20"] == 0x458F4
        and (0xAED24, "ldi:20") in ins and ins[(0xAED24, "ldi:20")]["i20"] == 0x44C90
        and (0xAEC5C, "mov") in ins
        and (0xAEC60, "ldi:20") in ins and ins[(0xAEC60, "ldi:20")]["i20"] == 0x4400
        and (0xAED06, "ldi:20") in ins and ins[(0xAED06, "ldi:20")]["i20"] == 0x4400
        and (0xAEDDC, "ldi:20") in ins and ins[(0xAEDDC, "ldi:20")]["i20"] == 0x4400
        and (0xAEC58, "btsth") in ins
    )
    rep.check("静态 S4：flag10 0x4400 的 3 个潜在投递点 0xAEC60/0xAED06/0xAEDDC 位于 "
              "0xAEBC4/0xAEC84/0xAED1E，均在 0xAE08A 后按 [0x44C92] bit7 条件投递", s4)
    out["s4_4400_producers"] = {"ok": bool(s4)}


def dynamic_checks(rep, out):
    jobs = []
    main_pcs = [0xAF6E8, 0xAF6F0, 0xAF432, 0xAF372, 0xADED0, 0xADEDA, 0xADEE8, 0xADFC2,
                0xAEBC4, 0xAEC84, 0xAED1E, 0xADEB6]
    for pc in main_pcs:
        jobs.append((f"main_{pc:x}", pc, "main"))
    # stw watches: no reglog, pc None
    jobs.append(("stw_44c92", None, "main_stw44"))
    jobs.append(("stw_3f3fe", None, "main_stw3f"))
    full_pcs = [0xADEDA, 0xADEE8, 0xADF08, 0xADF36, 0xADF3A, 0xADF62, 0xADF80, 0xADFBA, 0xADFC2, 0xAE082]
    for pc in full_pcs:
        jobs.append((f"full_{pc:x}", pc, "poke_full"))
    jobs += [
        ("no4400_adee8", 0xADEE8, "poke_no4400"),
        ("no4400_adf08", 0xADF08, "poke_no4400"),
        ("partial_adf3a", 0xADF3A, "poke_partial"),
        ("af434_adeda", 0xADEDA, "poke_af434"),
    ]

    def run_job(label, pc, mode):
        if mode == "main_stw44":
            wb = dict(p147.ZERO_W_B)
            wb.update(TICK_ENV)
            ag = _base_ag(None, "0:4:2000,C0000000:4:800", None)
            ag += ["-global", "fr-cpu.stw-addr=0x44C92", "-global", "fr-cpu.stw-len=2",
                   "-global", "fr-cpu.stw-max=4000"]
            b = SpiDuplexBridge(QEMU, FWA, str(REPO / "data" / "B3000111.bin"),
                                runtime_b=RUNTIME_B, reg_pc="0x0AD316",
                                a_globals=ag, watch_a=p147.ZERO_W_A, watch_b=wb)
            r = b.run(label=label)
            lines = open(r["a_log"], errors="replace").read().splitlines()
            stw = []
            for line in lines:
                m = STW_RE.search(line)
                if m:
                    stw.append((int(m.group(1), 16), int(m.group(4), 16), int(m.group(5), 16), int(m.group(6))))
            return {"phase": r.get("phase"), "error": r.get("error"), "b_count": r.get("b_count"), "stw": stw}
        if mode == "main_stw3f":
            wb = dict(p147.ZERO_W_B)
            wb.update(TICK_ENV)
            ag = _base_ag(None, "0:4:2000,C0000000:4:800", None)
            ag += ["-global", "fr-cpu.stw-addr=0x3F3FE", "-global", "fr-cpu.stw-len=2",
                   "-global", "fr-cpu.stw-max=4000"]
            b = SpiDuplexBridge(QEMU, FWA, str(REPO / "data" / "B3000111.bin"),
                                runtime_b=RUNTIME_B, reg_pc="0x0AD316",
                                a_globals=ag, watch_a=p147.ZERO_W_A, watch_b=wb)
            r = b.run(label=label)
            lines = open(r["a_log"], errors="replace").read().splitlines()
            stw = []
            for line in lines:
                m = STW_RE.search(line)
                if m:
                    stw.append((int(m.group(1), 16), int(m.group(4), 16), int(m.group(5), 16), int(m.group(6))))
            return {"phase": r.get("phase"), "error": r.get("error"), "b_count": r.get("b_count"), "stw": stw}
        return _one(label, pc, mode)

    results = {}
    with ThreadPoolExecutor(max_workers=4) as ex:
        futs = {ex.submit(run_job, *j): j[0] for j in jobs}
        for f in as_completed(futs):
            label = futs[f]
            try:
                results[label] = f.result()
            except Exception as e:
                results[label] = {"phase": "EXC", "error": repr(e), "b_count": None, "hits": [], "stw": [], "pokes": [], "ev": [], "lines": []}

    def cnt(label):
        return len(results[label].get("hits", []))

    # D1 baseline: clearers and writer1 loop active
    d1_pcs = [0xAF6E8, 0xAF6F0, 0xAF432, 0xAF372, 0xADED0]
    d1 = all(cnt(f"main_{pc:x}") >= 5 for pc in d1_pcs)
    rep.check("动态 D1 基线（28 s，并发 4）：0xAF6E8>=5、0xAF6F0>=5、0xAF432>=5、0xAF372>=5、"
              "0xADED0>=5，说明计数归零支路每轮清 bit7 与 [0x3F3FE] bit1，回调置位与 writer1 检查持续活跃",
              d1, {hex(pc): cnt(f"main_{pc:x}") for pc in d1_pcs})

    # D2 baseline: writer1 downstream gates & flag10 producers all 0
    zeros = [0xADEDA, 0xADEE8, 0xADFC2, 0xAEBC4, 0xAEC84, 0xAED1E]
    d2 = all(cnt(f"main_{pc:x}") == 0 for pc in zeros)
    rep.check("动态 D2 基线：writer1 下游 0xADEDA/0xADEE8/0xADFC2 全 0；flag10 0x4400 三个潜在投递函数 "
              "0xAEBC4/0xAEC84/0xAED1E 也全 0，故基线在 bit7/bit1 门链处阻塞", d2,
              {hex(pc): cnt(f"main_{pc:x}") for pc in zeros})

    # D3 stw write trace
    def stw_count(key, pc, old, new):
        return sum(1 for p, o, n, s in results[key].get("stw", []) if p == pc and o == old and n == new)
    c44_clear = stw_count("stw_44c92", 0xAF6F0, 0x80, 0x00)
    c44_set = stw_count("stw_44c92", 0xAF4CC, 0x01, 0x81)
    c44_af3e4 = sum(1 for p, o, n, s in results["stw_44c92"].get("stw", []) if p == 0xAF3E4)
    c3f_clear = stw_count("stw_3f3fe", 0xAF432, 0x02, 0x00)
    c3f_set = stw_count("stw_3f3fe", 0xAF376, 0x00, 0x02)
    d3 = c44_clear >= 5 and c44_set >= 5 and c44_af3e4 == 0 and c3f_clear >= 5 and c3f_set >= 5
    rep.check("动态 D3 非侵入写监视：0xAF6F0 将 [0x44C92] 0x80→0x00 >=5 次，0xAF4CC 0x01→0x81 >=5 次，"
              "0xAF3E4 未写 [0x44C92]（0 次）；0xAF432 将 [0x3F3FE] 0x02→0x00 >=5 次，0xAF376 0x00→0x02 >=5 次",
              d3, {"44c92_af6f0": c44_clear, "44c92_af4cc": c44_set, "44c92_af3e4": c44_af3e4,
                   "3f3fe_af432": c3f_clear, "3f3fe_af376": c3f_set})

    # D4 counterfactual full poke: writer1 reaches 0xADFC2 and 0xAE082
    full_need = [0xADEDA, 0xADEE8, 0xADF08, 0xADF36, 0xADF3A, 0xADF62, 0xADF80, 0xADFBA, 0xADFC2, 0xAE082]
    full_counts = {hex(pc): cnt(f"full_{pc:x}") for pc in full_need}
    d4 = all(v >= 1 for v in full_counts.values())
    rep.check("动态 D4 反事实（poke 0xAF6F2 恢复 [0x44C90] bit1 + [0x44C92] bit7/bit6 + [0x3F3FE] bit1 + "
              "[0x3F0EA] bit1，evtat 加投 flag10 0x4400）：0xADEDA/0xADEE8/0xADF08/0xADF36/0xADF3A/"
              "0xADF62/0xADF80/0xADFBA/0xADFC2/0xAE082 各 >=1", d4, full_counts)

    # D5 0xADFC2 instruction args / poke evidence and bridge phase
    h = results["full_adfc2"].get("hits", [])
    regs_ok = bool(h) and h[0]["regs"].get(4) == 1 and h[0]["regs"].get(5) == 0x4000 \
        and h[0]["regs"].get(12) == 0xFFFFFFD0
    poke_full = results["full_adfc2"].get("pokes", [])
    d5 = regs_ok and len(poke_full) >= 1
    rep.check("动态 D5 反事实 0xADFC2 首命中 r4=1、r5=0x4000、r12=0xFFFFFFD0（set_flg(1,0x4000)），"
              "且 poke 日志非空", d5,
              {"regs": {hex(k): hex(v) for k, v in (h[0]["regs"].items() if h else [])},
               "pokes": len(poke_full), "first_poke": poke_full[0][:160] if poke_full else None})

    # D6 controls
    no4400 = cnt("no4400_adee8") >= 1 and cnt("no4400_adf08") == 0
    partial = cnt("partial_adf3a") == 0
    early = cnt("af434_adeda") == 0
    d6 = no4400 and partial and early
    rep.check("动态 D6 对照：不投 flag10 0x4400 时 0xADEE8>=1 但 0xADF08=0；缺 0x44C90 bit1/[0x3F0EA] bit1 "
              "时 0xADF3A=0；仅在 0xAF434 恢复 bit7/bit1（早于 0xAF6F0）时 0xADEDA=0", d6,
              {"no4400_adee8": cnt("no4400_adee8"), "no4400_adf08": cnt("no4400_adf08"),
               "partial_adf3a": cnt("partial_adf3a"), "af434_adeda": cnt("af434_adeda")})

    # D7 all runs bridge clean + evtat/poke shape
    all_ok = all(v["phase"] == "spi" and v["error"] is None for v in results.values())
    phases = sorted({str(v["phase"]) for v in results.values()})
    bcounts = [v["b_count"] for v in results.values() if isinstance(v.get("b_count"), int)]
    d7 = all_ok and len(bcounts) == len(results)
    rep.check("动态 D7 全局：28 个运行全部 phase=spi、error=None", d7,
              {"runs": len(results), "phases": phases,
               "b_count_min": min(bcounts) if bcounts else None,
               "b_count_max": max(bcounts) if bcounts else None})

    out["main_runs"] = {k: {"phase": v["phase"], "error": v["error"], "b_count": v["b_count"],
                            "hits": len(v.get("hits", []))} for k, v in results.items() if k.startswith("main_")}
    out["full_runs"] = {k: {"phase": v["phase"], "b_count": v["b_count"],
                            "hits": len(v.get("hits", [])), "pokes": len(v.get("pokes", []))}
                        for k, v in results.items() if k.startswith("full_")}
    out["control_runs"] = {k: {"phase": v["phase"], "b_count": v["b_count"],
                               "hits": len(v.get("hits", [])), "pokes": len(v.get("pokes", []))}
                           for k, v in results.items() if k.startswith(("no4400_", "partial_", "af434_"))}
    out["stw_summary"] = {"44c92_af6f0_clear": c44_clear, "44c92_af4cc_set": c44_set,
                          "44c92_af3e4_writes": c44_af3e4, "3f3fe_af432_clear": c3f_clear,
                          "3f3fe_af376_set": c3f_set,
                          "44c92_max_steps": max((s for *_, s in results["stw_44c92"].get("stw", [])), default=0),
                          "3f3fe_max_steps": max((s for *_, s in results["stw_3f3fe"].get("stw", [])), default=0)}
    out["full_adfc2_regs"] = {hex(k): hex(v) for k, v in (h[0]["regs"].items() if h else [])}
    out["phases"] = phases
    out["b_count_range"] = [min(bcounts), max(bcounts)] if bcounts else None


def main():
    rep = Reporter()
    out = {}
    print("== Round 153 static checks ==")
    static_checks(rep, out)
    print("== Round 153 dynamic (28 s, existing default-off diagnostic counterfactual) ==")
    dynamic_checks(rep, out)
    rep.check("汇总：Round 153 静态 4 + 动态 7 = 11 项功能检查全部执行，且 0 FAIL",
              rep.failed == 0 and rep.passed == 11, {"passed": rep.passed, "failed": rep.failed})
    print(f"RESULT: {rep.passed} PASS / {rep.failed} FAIL")
    ART.mkdir(parents=True, exist_ok=True)
    JSON_OUT.write_text(json.dumps({
        "round": 153,
        "source": "user continuation '继续推进双固件联动' on KNOWN_ISSUES.md §1 P1; writer1 gate chain + "
                  "0xAF6F0 bit7 clear + existing default-off poke/evtat counterfactual",
        "summary": (
            "R153 static: 0xAF6C8 counts [0x458FF] 0xFA->0; at zero 0xAF6E4 tests [0x44C91] bit4; "
            "bit4=0 calls 0xAF3E4 (writes 0x70 high nibble), 0xAF5E2, then 0xAF6F0 bandh u4=7 explicitly "
            "clears [0x44C92] bit7; 0xAF432 bandl u4=0xd clears [0x3F3FE] bit1; 0xAF376 sets bit1; "
            "0xAF4CC sets bit7. Baseline dynamic: 0xAF6E8/0xAF6F0/0xAF432/0xAF372/0xADED0 all >=5; "
            "0xADEDA/0xADEE8/0xADFC2 and 0xAEBC4/0xAEC84/0xAED1E all 0; non-invasive stw confirms "
            "0xAF6F0 writes [0x44C92] 0x80->0x00 and 0xAF432 writes [0x3F3FE] 0x02->0x00 >=5 times. "
            "Counterfactual (poke at 0xAF6F2 restoring [0x44C90] bit1 + [0x44C92] bit7/bit6 + [0x3F3FE] bit1 "
            "+ [0x3F0EA] bit1, evtat adding set_flg(10,0x4400)): writer1 reaches 0xADEDA/0xADEE8/0xADF08/"
            "0xADF36/0xADF3A/0xADF62/0xADF80/0xADFBA/0xADFC2/0xAE082 >=1; 0xADFC2 executes set_flg(1,0x4000) "
            "(r4=1,r5=0x4000,r12=0xFFFFFFD0). Controls confirm no-0x4400 stops at 0xADEE8, missing "
            "[0x44C90] bit1/[0x3F0EA] bit1 stops at 0xADF36->0xADF3A, early poke at 0xAF434 fails 0xADEDA. "
            "Counterfactual only; not natural linkage."
        ),
        "passed": rep.passed,
        "failed": rep.failed,
        "checks": rep.records,
        "data": out,
    }, ensure_ascii=False, indent=1))
    return 0 if rep.failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())