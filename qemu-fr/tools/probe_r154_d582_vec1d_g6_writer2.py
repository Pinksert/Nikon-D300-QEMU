#!/usr/bin/env python3
"""Round 154: default-off D300_A_D582 (A 0x580..0x58F / vec 0x1D) model, G6 writer2 unlocked,
Task1 passes G6 with G4b setflg diagnostic; writer1 still stops at 0xADEE8 / flag10 0x4400.

Static evidence + the user-supplied default-off patch integrated in qemu-fr/hw/fr/nikon_d300.c.
All dynamic runs use existing bridge knobs only (setflg/evtat/inject/reglog) plus D300_A_D582=1;
no RAM poke, no synthetic B-side bytes. Task1 G6 pass is diagnostic (setflg-on-pc=0x81720),
not a claim of fully natural dual-firmware linkage.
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
from fr_src_view import read_source  # Round 265 split-module source view

QEMU = p147.QEMU
FWA = p147.FWA
RUNTIME_D582 = 50.0
RUNTIME_OFF = 25.0
ART = REPO / "results/analysis/artifacts/r154_d582_vec1d_g6_writer2"
JSON_OUT = ART / "r154_d582_vec1d_g6_writer2.json"
SRC = REPO / "qemu-fr/hw/fr/nikon_d300.c"
BRIDGE_SRC = REPO / "qemu-fr/tools/d300_ab_bridge.py"
TICK_ENV = {
    "D300_CF": "1",
    "D300_TIMER_TICK": "1",
    "D300_TIMER_MS": "2",
    "D300_TIMER_VEC": "0x18",
    "D300_TIMER_LVL": "0x08",
    "D300_TIMER_MAX": "0",
}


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


def _a_globals(pc, mode):
    if mode == "g4b":
        setflg_pc, setflg_bits = 0x81720, 0x800
        evtat = "0:4:2000"
    else:
        setflg_pc, setflg_bits = 0x0A7FC6, 0x100
        evtat = "0:4:2000,C0000000:4:800"
    return [
        "-global", f"fr-cpu.setflg-on-pc=0x{setflg_pc:08X}",
        "-global", "fr-cpu.setflg-id=4",
        "-global", f"fr-cpu.setflg-bits=0x{setflg_bits:X}",
        "-global", "fr-cpu.inject-on-pc=0x0ADEB6",
        "-global", "fr-cpu.inject-on-pc-vec=0x3E",
        "-global", "fr-cpu.inject-level=0x1E",
        "-global", "fr-cpu.inject-set-addr=0xB0",
        "-global", "fr-cpu.inject-set-mask=0x0050",
        "-global", "fr-cpu.evtat-on-pc=0x0ADEB6",
        "-global", f"fr-cpu.evtat-set={evtat}",
        "-global", f"fr-cpu.reglog-on-pc=0x{pc:X}",
        "-global", "fr-cpu.reglog-max=16",
    ]


def _one(label, pc, mode):
    wb = dict(p147.ZERO_W_B)
    wb.update(TICK_ENV)
    wa = dict(p147.ZERO_W_A)
    if mode in ("g4b", "staged"):
        wa["D300_A_D582"] = "1"
    runtime = RUNTIME_OFF if mode == "off" else RUNTIME_D582
    b = SpiDuplexBridge(QEMU, FWA, str(REPO / "data" / "B3000111.bin"),
                        runtime_b=runtime, reg_pc="0x0AD316",
                        a_globals=_a_globals(pc, mode), watch_a=wa, watch_b=wb)
    r = b.run(label=label)
    lines = open(r["a_log"], errors="replace").read().splitlines()
    hits = []
    for line in lines:
        m = p124.REG_RE.search(line)
        if m:
            hits.append({
                "steps": int(m.group(5)),
                "regs": {int(k): int(v, 16) for k, v in p124.REG_KV.findall(m.group(3))},
            })
    d582 = [line for line in lines if "FR-A-D582" in line]
    ev = [line for line in lines if "FR-EVTAT" in line or "EVTAT" in line]
    return {"phase": r.get("phase"), "error": r.get("error"), "b_count": r.get("b_count"),
            "hits": hits, "d582_count": len(d582), "d582_first": d582[0] if d582 else None,
            "ev": ev[:10], "lines": lines}


def static_checks(rep, out):
    src = read_source(SRC, errors="replace")
    bridge = read_source(BRIDGE_SRC, errors="replace")
    s1 = all(s in src for s in (
        'D300_A_D582',
        'd300_env_on("D300_A_D582")',
        '0x580',
        '"d300-a.d582"',
        '200000LL',
        'fr_request_irq(d->env, 0x1D, 0x10)',
        '((d->regs[3] & 0x03u) == 0x03u) && (d->regs[5] & 0x10u)',
        'memory_region_add_subregion_overlap',
    ))
    rep.check("静态 S1：nikon_d300.c 集成默认关 D300_A_D582（d300_env_on 门控、0x580 起 16 B、"
              "0.2 ms 定时、触发条件 regs[3]&0x03==0x03 且 regs[5]&0x10、请求 vec 0x1D level 0x10、"
              "priority 3 overlap 映射）", s1, {"source": str(SRC.relative_to(REPO))})
    out["s1_source_present"] = {"ok": bool(s1)}

    fwa = Path(FWA).read_bytes()
    sa = p129.load_sites(fwa, 0x80000)
    ins = {(pc, mn): v for pc, mn, v, _ in sa}

    s2 = (
        (0x80C24, "stm0") in ins
        and (0x80C2E, "ldi:20") in ins and ins[(0x80C2E, "ldi:20")]["i20"] == 0x3F050
        and (0x80C32, "ldi:20") in ins and ins[(0x80C32, "ldi:20")]["i20"] == 0x585
        and (0x80C36, "bandl") in ins and ins[(0x80C36, "bandl")]["u4"] == 0xE
        and (0x80C38, "ld") in ins and (0x80C3A, "cmp") in ins
        and (0x80C3C, "beq") in ins and (0x80C40, "call") in ins
        and (0x80C44, "call") in ins
    )
    rep.check("静态 S2：vec 0x1D ISR 0x080C24 保存现场后取槽地址 0x3F050，0x080C32 ldi 0x585、"
              "0x080C36 bandl u4=0xE 清 [0x585] bit0，非空则 0x080C40 call 槽（0xAE08A 状态机），"
              "0x080C44 call rel12=888 清理并返回", s2)
    out["s2_vec1d_isr"] = {"ok": bool(s2)}

    s3 = (
        (0xAF558, "ldi:20") in ins and ins[(0xAF558, "ldi:20")]["i20"] == 0x583
        and (0xAF55C, "bandh") in ins
        and (0xAF564, "ldi:20") in ins and ins[(0xAF564, "ldi:20")]["i20"] == 0x582
        and (0xAF568, "sth") in ins
        and (0xAF56C, "ldi:20") in ins and ins[(0xAF56C, "ldi:20")]["i20"] == 0x585
        and (0xAF570, "stb") in ins
        and (0xDD40C, "ldi:20") in ins and ins[(0xDD40C, "ldi:20")]["i20"] == 0x583
        and (0xDD410, "borl") in ins and ins[(0xDD410, "borl")]["u4"] == 2
        and (0xDD412, "borl") in ins and ins[(0xDD412, "borl")]["u4"] == 1
        and (0xDD414, "ldi:20") in ins and ins[(0xDD414, "ldi:20")]["i20"] == 0x585
        and (0xDD418, "borh") in ins and ins[(0xDD418, "borh")]["u4"] == 1
        and (0xB809E, "ldi:20") in ins and ins[(0xB809E, "ldi:20")]["i20"] == 0x583
    )
    rep.check("静态 S3：固件写 0x580 区——0xAF558 读 [0x583] 并 0xAF564 向 0x582 写 16 位、"
              "0xAF56C/0xAF570 向 0x585 写 0x10；0xDD40C 将 [0x583] 置 bits1/0=0x03，"
              "0xDD414/0xDD418 将 [0x585] 置 bit4=0x10；0xB809E 也发 [0x583]=0x03",
              s3)
    out["s3_d582_writers"] = {"ok": bool(s3)}

    s4 = (
        (0xAE104, "ldub") in ins
        and (0xAE108, "cmp") in ins
        and (0xAE10A, "bne") in ins
        and (0xAE13A, "ldi:20") in ins and ins[(0xAE13A, "ldi:20")]["i20"] == 0x44C90
        and (0xAE150, "borh") in ins and ins[(0xAE150, "borh")]["u4"] == 4
        and (0xAE152, "ldi:20") in ins and ins[(0xAE152, "ldi:20")]["i20"] == 0x3F404
        and (0xAE156, "borh") in ins and ins[(0xAE156, "borh")]["u4"] == 8
        and (0x8062A, "btsth") in ins and ins[(0x8062A, "btsth")]["u4"] == 8
        and (0x8062C, "beq") in ins
        and (0x8062E, "ldi:20") in ins
        and (0x80632, "call") in ins
    )
    rep.check("静态 S4：0xAE08A 高 nibble==3 支路（0xAE108 cmp/bne）经 0xAE13A 置 [0x44C92] bit6、"
              "0xAE152/0xAE156 置 [0x3F404] bit7；writer2 0x8062A btsth u4=8 测 [0x3F404] bit7，"
              "bit7=1 时 0x8062E 调用写者2，0x80634 继续下一项", s4)
    out["s4_ae13a_writer2"] = {"ok": bool(s4)}

    s5 = 'D300_A_D582' not in bridge
    rep.check("静态 S5：d300_ab_bridge.py 中无 D300_A_D582 默认注入（默认关，基线 env 不变）；"
              "器件仅在 d300_env_on(\"D300_A_D582\") 时实例化", s5)
    out["s5_default_off"] = {"ok": bool(s5)}


def dynamic_checks(rep, out):
    jobs = []
    g4b_pcs = [0x80C24, 0xAE13A, 0xAE156, 0x8062A, 0x8062E,
               0x81720, 0x81732, 0x8195E, 0x81960, 0x8196E, 0x81970,
               0xADEDA, 0xADEE8, 0xADFC2, 0xAEBC4, 0xAEC84, 0xAED1E]
    for pc in g4b_pcs:
        jobs.append((f"g4b_{pc:x}", pc, "g4b"))
    for pc in (0x81720, 0x81732, 0x8195E):
        jobs.append((f"staged_{pc:x}", pc, "staged"))
    for pc in (0x80C24, 0xAE13A, 0x8062E, 0xADEDA, 0x8195E):
        jobs.append((f"off_{pc:x}", pc, "off"))

    results = {}
    with ThreadPoolExecutor(max_workers=4) as ex:
        futs = {ex.submit(_one, *j): j[0] for j in jobs}
        for f in as_completed(futs):
            label = futs[f]
            try:
                results[label] = f.result()
            except Exception as e:
                results[label] = {"phase": "EXC", "error": repr(e), "b_count": None,
                                  "hits": [], "d582_count": 0, "d582_first": None,
                                  "ev": [], "lines": []}

    def cnt(label):
        return len(results[label].get("hits", []))

    # D1 D582 vec 0x1D ISR + AE13A/AE156 fire and device repeats
    d1_pcs = [0x80C24, 0xAE13A, 0xAE156]
    d1_cnt = {hex(pc): cnt(f"g4b_{pc:x}") for pc in d1_pcs}
    d1_d582 = results["g4b_ae156"].get("d582_count", 0)
    d1_first = results["g4b_ae156"].get("d582_first") or ""
    d1 = (all(cnt(f"g4b_{pc:x}") >= 1 for pc in d1_pcs)
          and d1_d582 >= 100 and "vec 0x1D raised" in d1_first)
    rep.check("动态 D1（D300_A_D582=1，G4b setflg 诊断配置，50 s，并发 4）：vec 0x1D ISR 0x80C24>=1、"
              "状态机 0xAE13A>=1、0xAE156>=1；FR-A-D582 日志>=100 且含 'vec 0x1D raised'，"
              "说明 0x580 区事件经 vec 0x1D 真正进入 0xAE08A 高 nibble==3 支路（模型触发位保留导致反复重武装）",
              d1, {"counts": d1_cnt, "d582_count": d1_d582, "first": d1_first[:160]})

    # D2 writer2 pass gate
    d2_cnt = {hex(pc): cnt(f"g4b_{pc:x}") for pc in (0x8062A, 0x8062E)}
    d2 = all(v >= 1 for v in d2_cnt.values())
    rep.check("动态 D2：[0x3F404] bit7 被 0xAE156 置位后，writer2 守卫 0x8062A>=1 且写者入口 "
              "0x8062E>=1（G6 flag1 0x4000 写者2 首次自然进入）", d2, d2_cnt)

    # D3 Task1 passes G6 and calls second 0x8C712, stops inside it
    d3_pass = [0x81720, 0x81732, 0x8195E, 0x81960, 0x8196E]
    d3_cnt = {hex(pc): cnt(f"g4b_{pc:x}") for pc in d3_pass + [0x81970]}
    d3 = all(d3_cnt[hex(pc)] >= 1 for pc in d3_pass) and d3_cnt["0x81970"] == 0
    rep.check("动态 D3：Task1 在 setflg-on-pc=0x81720 投 flag4 0x800 后越过 G4b 0x81720、"
              "G5 0x81732、G6 0x8195E（wai_flg(1,0x4000,2) 返回 0x81960），并在 0x8196E 第二次调用 "
              "0x8C712；随后 0x81970=0（阻塞在第二次 0x8C712 内部，未返回主流程）", d3, d3_cnt)

    # D4 writer1 gate under D582
    d4_zero = [0xADEE8, 0xADFC2, 0xAEBC4, 0xAEC84, 0xAED1E]
    d4_cnt = {hex(0xADEDA): cnt("g4b_adeda")}
    d4_cnt.update({hex(pc): cnt(f"g4b_{pc:x}") for pc in d4_zero})
    d4 = d4_cnt["0xadeda"] >= 1 and all(d4_cnt[hex(pc)] == 0 for pc in d4_zero)
    rep.check("动态 D4：D582 让 writer1 越过 bit7 检查 0xADED0 到达 0xADEDA>=1，但仍未到 "
              "0xADEE8（wai_flg(10,0x4400,2)）与 0xADFC2（set_flg(1,0x4000)）；flag10 0x4400 三个"
              "潜在投递点 0xAEBC4/0xAEC84/0xAED1E 仍全 0", d4, d4_cnt)

    # D5 default-off control
    off_zero = [0x80C24, 0xAE13A, 0x8062E, 0xADEDA]
    off_cnt = {hex(pc): cnt(f"off_{pc:x}") for pc in off_zero + [0x8195E]}
    off_d582 = sum(results[f"off_{pc:x}"].get("d582_count", 0) for pc in off_zero + [0x8195E])
    d5 = (all(off_cnt[hex(pc)] == 0 for pc in off_zero)
          and off_cnt["0x8195e"] >= 1 and off_d582 == 0)
    rep.check("动态 D5 默认关对照（不设 D300_A_D582，R152 main 配置，25 s）：FR-A-D582=0、"
              "0x80C24/0xAE13A/0x8062E/0xADEDA 全 0，同时既有 R152 链仍到 0x8195E>=1（零回归）",
              d5, {"counts": off_cnt, "d582_lines": off_d582})

    # D6 D582 on but staged evtat (no G4b bypass)
    d6_cnt = {hex(pc): cnt(f"staged_{pc:x}") for pc in (0x81720, 0x81732, 0x8195E)}
    d6_d582 = results["staged_8195e"].get("d582_count", 0)
    d6 = (d6_cnt["0x81720"] >= 1 and d6_cnt["0x81732"] == 0
          and d6_cnt["0x8195e"] == 0 and d6_d582 >= 100)
    rep.check("动态 D6 对照（D300_A_D582=1 但保留 R152 staged evtat 0:4:2000,C0000000:4:800）："
              "Task1 到 0x81720>=1 后停在 G4b，0x81732=0、0x8195E=0；说明 D582 本身不投 G4b flag4 0x800，"
              "越过 G6 依赖 setflg-on-pc=0x81720 诊断", d6, {"counts": d6_cnt, "d582_lines": d6_d582})

    # D7 global health
    all_ok = all(v["phase"] == "spi" and v["error"] is None for v in results.values())
    phases = sorted({str(v["phase"]) for v in results.values()})
    bcounts = [v["b_count"] for v in results.values() if isinstance(v.get("b_count"), int)]
    d7 = all_ok and len(bcounts) == len(results) and len(results) == 25
    rep.check("动态 D7 全局：25 个运行全部 phase=spi、error=None（17 g4b + 3 staged + 5 off）", d7,
              {"runs": len(results), "phases": phases,
               "b_count_min": min(bcounts) if bcounts else None,
               "b_count_max": max(bcounts) if bcounts else None})

    out["runs"] = {k: {"phase": v["phase"], "error": v["error"], "b_count": v["b_count"],
                       "hits": len(v.get("hits", [])), "d582_count": v.get("d582_count", 0)}
                   for k, v in sorted(results.items())}
    out["phases"] = phases
    out["b_count_range"] = [min(bcounts), max(bcounts)] if bcounts else None
    out["d582_first_line"] = results["g4b_ae156"].get("d582_first")
    out["g4b_evtat_sample"] = results["g4b_ae156"].get("ev", [])
    out["staged_evtat_sample"] = results["staged_8195e"].get("ev", [])


def main():
    rep = Reporter()
    out = {}
    print("== Round 154 static checks ==")
    static_checks(rep, out)
    print("== Round 154 dynamic (D300_A_D582 default-off; 50 s g4b/staged, 25 s off; 25 runs) ==")
    dynamic_checks(rep, out)
    before_summary = rep.passed
    rep.check("汇总：Round 154 静态 5 + 动态 7 = 12 项功能检查全部执行，且 0 FAIL",
              rep.failed == 0 and before_summary == 12, {"passed": rep.passed, "failed": rep.failed})
    print(f"RESULT: {rep.passed} PASS / {rep.failed} FAIL")
    ART.mkdir(parents=True, exist_ok=True)
    JSON_OUT.write_text(json.dumps({
        "round": 154,
        "source": "user continuation '继续推进双固件联动' + attachment d300_g6_d582_patch_bundle.zip; "
                  "default-off D300_A_D582 (A 0x580..0x58F / vec 0x1D) integrated in nikon_d300.c",
        "summary": (
            "R154 integrates the supplied default-off D300_A_D582 model: A-side 0x580..0x58F 16-byte "
            "MMIO region (priority 3), trigger ((regs[3]&3)==3 && (regs[5]&0x10)), 0.2 ms timer, "
            "sets regs[5]|=1 and requests vec 0x1D level 0x10; ISR 0x080C24 clears [0x585] bit0 and "
            "calls slot 0x3F050 (0xAE08A). With D300_A_D582=1, 0x80C24 / 0xAE13A / 0xAE156 fire, "
            "writer2 guard 0x8062A and entry 0x8062E fire (G6 flag1 0x4000 writer2 unlocked); with "
            "setflg-on-pc=0x81720 (flag4 0x800) Task1 passes G4b/G5/G6 (0x81720/0x81732/0x8195E/0x81960) "
            "and calls 0x8C712 at 0x8196E, stopping before 0x81970. Writer1 reaches 0xADEDA>=1 but "
            "0xADEE8/0xADFC2 and flag10 0x4400 producers 0xAEBC4/0xAEC84/0xAED1E remain 0. Default-off "
            "control has FR-A-D582=0, all D582/writer2/writer1-new hits 0, and still reaches R152 G6 "
            "0x8195E>=1. Staged evtat + D582 control stops Task1 at G4b (0x81720>=1, 0x81732=0, "
            "0x8195E=0). All 25 runs phase=spi/error=None. G6 pass uses setflg diagnostic, not fully "
            "natural linkage."
        ),
        "passed": rep.passed,
        "failed": rep.failed,
        "checks": rep.records,
        "data": out,
    }, ensure_ascii=False, indent=1))
    return 0 if rep.failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())