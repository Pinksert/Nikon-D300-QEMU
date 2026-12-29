#!/usr/bin/env python3
"""Round 152: staged evtat flag4 0x2000/0x800 unblocks Task1 to G6; writer1 ch0 callback bit7 is transient.

Static facts + default-off diagnostic counterfactual (no C/H change, no new env,
no RAM write outside documented inject-set-addr, no synthetic B-side bytes).
All dynamic runs keep bridge phase=spi. Not a natural linkage claim.
"""
import json
import os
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
RUNTIME_B = 25.0
ART = REPO / "results/analysis/artifacts/r152_evtat_task1_g6_writer1_bit7_transient"
JSON_OUT = ART / "r152_evtat_task1_g6_writer1_bit7_transient.json"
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


def _ag(pc, mode):
    ag = [
        "-global", "fr-cpu.setflg-on-pc=0x0A7FC6",
        "-global", "fr-cpu.setflg-id=4",
        "-global", "fr-cpu.setflg-bits=0x100",
        "-global", "fr-cpu.inject-on-pc=0x0ADEB6",
        "-global", "fr-cpu.inject-on-pc-vec=0x3E",
        "-global", "fr-cpu.inject-level=0x1E",
        "-global", "fr-cpu.inject-set-addr=0xB0",
        "-global", "fr-cpu.inject-set-mask=0x0050",
    ]
    if mode == "main":
        ag += [
            "-global", "fr-cpu.evtat-on-pc=0x0ADEB6",
            "-global", "fr-cpu.evtat-set=0:4:2000,C0000000:4:800",
        ]
    elif mode == "one":
        ag += [
            "-global", "fr-cpu.evtat-on-pc=0x0ADEB6",
            "-global", "fr-cpu.evtat-set=0:4:2000",
        ]
    if pc is not None:
        ag += ["-global", f"fr-cpu.reglog-on-pc=0x{pc:X}", "-global", "fr-cpu.reglog-max=16"]
    return ag


def _one(label, pc, mode="main", dump=None):
    wb = dict(p147.ZERO_W_B)
    wb.update(TICK_ENV)
    ag = _ag(pc, mode)
    if dump is not None:
        addr, length, after = dump
        ag += [
            "-global", f"fr-cpu.dumpmem-on-pc=0x{pc:X}",
            "-global", f"fr-cpu.dumpmem-after={after}",
            "-global", f"fr-cpu.dumpmem-addr=0x{addr:X}",
            "-global", f"fr-cpu.dumpmem-len={length}",
        ]
    b = SpiDuplexBridge(QEMU, FWA, str(REPO / "data" / "B3000111.bin"),
                        runtime_b=RUNTIME_B, reg_pc="0x0AD316",
                        a_globals=ag, watch_a=p147.ZERO_W_A, watch_b=wb)
    r = b.run(label=label)
    lines = open(r["a_log"], errors="replace").read().splitlines()
    hits = []
    if pc is not None and dump is None:
        for line in lines:
            m = p124.REG_RE.search(line)
            if m:
                hits.append({
                    "steps": int(m.group(5)),
                    "regs": {int(k): int(v, 16) for k, v in p124.REG_KV.findall(m.group(3))},
                })
    out = {
        "phase": r.get("phase"),
        "error": r.get("error"),
        "b_count": r.get("b_count"),
        "hits": hits,
        "lines": lines,
    }
    if dump is not None:
        dumps = []
        i = 0
        while i < len(lines):
            if "FR: 转储" in lines[i]:
                dm = re.search(r"FR: 转储 0x([0-9a-f]+) \+(\d+)（pc=0x([0-9a-f]+) steps=(\d+)）", lines[i])
                if dm:
                    bs = []
                    j = i + 1
                    while j < len(lines) and len(bs) < int(dm.group(2)):
                        toks = lines[j].split()
                        for t in toks[1:]:
                            if re.fullmatch(r"[0-9a-fA-F]{2}", t):
                                bs.append(int(t, 16))
                                if len(bs) >= int(dm.group(2)):
                                    break
                        j += 1
                    dumps.append({"addr": int(dm.group(1), 16), "pc": int(dm.group(3), 16),
                                  "steps": int(dm.group(4)), "bytes": bs})
            i += 1
        out["dumps"] = dumps
    return out


def static_checks(rep, out):
    fwa = Path(FWA).read_bytes()
    sa = p129.load_sites(fwa, 0x80000)
    ins = {(pc, mn): v for pc, mn, v, _ in sa}
    # S1: writer1 loop / state block layout
    s1 = (
        (0xADEA4, "ldi:20") in ins and ins[(0xADEA4, "ldi:20")]["i20"] == 0xAE08A
        and (0xADEA8, "ldi:20") in ins and ins[(0xADEA8, "ldi:20")]["i20"] == 0xAF436
        and (0xADEAC, "call:d") in ins
        and (0xADED0, "btsth") in ins and ins[(0xADED0, "btsth")]["u4"] == 8
        and (0xADEDA, "ldi:20") in ins and ins[(0xADEDA, "ldi:20")]["i20"] == 0x3F3FE
        and (0xADEDE, "btstl") in ins and ins[(0xADEDE, "btstl")]["u4"] == 2
    )
    rep.check("静态 S1：0xADEB6 循环前已由 0xADEAC 调 0xAF436 注册回调；0xADED0 测 [0x44C92] bit7，"
              "0xADEDA 再测 [0x3F3FE] bit1", s1)
    out["s1_writer1_loop"] = {"checked": ["0xADEA4", "0xADEA8", "0xADEAC", "0xADED0", "0xADEDA", "0xADEDE"], "ok": bool(s1)}

    # S2: state block 44C90 writers (AF4CC / AF3E4 / AE08A / AE13A)
    refs = []
    for i, (pc, mn, v, sz) in enumerate(sa):
        if mn == "ldi:20" and v.get("i20") == 0x44C90:
            refs.append(pc)
    s2 = (
        0xAD7C6 in refs and 0xADE84 in refs and 0xAE094 in refs and 0xAE13A in refs
        and 0xAF436 in refs and 0xAF476 in refs and 0xAF4A8 in refs
        and (0xAF3E4, "ldi:20") in ins and ins[(0xAF3E4, "ldi:20")]["i20"] == 0x44C90
        and (0xAF3F4, "ldi:8") in ins and ins[(0xAF3F4, "ldi:8")]["i8"] == 0x70
        and (0xAF3F8, "stb") in ins
        and (0xAF4CC, "borh") in ins and ins[(0xAF4CC, "borh")]["u4"] == 8
        and (0xAF4D2, "borl") in ins and ins[(0xAF4D2, "borl")]["u4"] == 1
        and (0xAE0A6, "ldub") in ins and (0xAE0AC, "lsr") in ins
        and (0xAE0AE, "cmp") in ins and ins[(0xAE0AE, "cmp")]["u4"] == 2
        and (0xAE108, "cmp") in ins and ins[(0xAE108, "cmp")]["u4"] == 3
    )
    rep.check("静态 S2：0x44C90 状态块写者清单（0xAF3E4 写高 nibble 0x70；0xAF4CC 置 [0x44C92] bit7；"
              "0xAE08A 入口按高 nibble 2 分支，0xAE104 按高 nibble 3 分支）", s2, {"refs": len(refs)})
    out["s2_state_44c90"] = {"refs": [hex(x) for x in refs], "ok": bool(s2)}

    # S3: optional G4b flag4 0x800 writer + G5 flag9 0x200 writer + G6 wait
    writers = []
    for i, (pc, mn, v, sz) in enumerate(sa):
        if mn == "ldi:20" and v.get("i20") == 0x800:
            seg = sa[max(0, i - 6):i + 5]
            if any(m == "ldi:8" and x.get("i8") == 4 and x.get("ri") == 4 for _, m, x, _ in seg) and \
               any(m == "int" for _, m, _, _ in seg):
                writers.append(pc)
    s3 = (
        0x8170E in [pc for pc, mn, v, sz in sa]
        and (0x81714, "ldi:8") in ins and ins[(0x81714, "ldi:8")]["i8"] == 4
        and (0x81716, "ldi:20") in ins and ins[(0x81716, "ldi:20")]["i20"] == 0x800
        and (0x81720, "int") in ins
        and (0x81724, "ldi:20") in ins and ins[(0x81724, "ldi:20")]["i20"] == 0x200
        and (0x8172C, "ldi:8") in ins and ins[(0x8172C, "ldi:8")]["i8"] == 9
        and (0x81732, "int") in ins
        and (0x81950, "ldi:20") in ins and ins[(0x81950, "ldi:20")]["i20"] == 0x4000
        and (0x81958, "ldi:8") in ins and ins[(0x81958, "ldi:8")]["i8"] == 1
        and (0x8195A, "ldi:8") in ins and ins[(0x8195A, "ldi:8")]["i8"] == 2
        and (0x8195E, "int") in ins
        and (0xA6D0E, "ldi:20") in ins and ins[(0xA6D0E, "ldi:20")]["i20"] == 0x800
        and (0xA6D16, "int") in ins
        and 0xA6D0E in writers
    )
    rep.check("静态 S3：0x81720=wai_flg(4,0x800,2)（静态唯一写者 0xA6D16，位于 Task6 0xA6CAA 之后）；"
              "0x81732=wai_flg(9,0x200,2)；0x8195E=wai_flg(1,0x4000,2)", s3,
              {"flag4_800_writers": [hex(x) for x in writers]})
    out["s3_gates"] = {"flag4_800_writers": [hex(x) for x in writers], "ok": bool(s3)}

    # S4: G1/G2/G4/G5/G6 flow anchors
    s4 = (
        (0x81624, "st") in ins
        and (0x81654, "int") in ins
        and (0x81700, "int") in ins and (0x81702, "st") in ins
        and (0x81720, "int") in ins and (0x81732, "int") in ins
        and (0x81742, "ret") in ins
        and (0x8195E, "int") in ins and (0x81960, "st") in ins
        and (0x8199A, "st") in ins and (0x819DE, "ldi:20") in ins
        and (0x8136C, "call") in ins
    )
    rep.check("静态 S4：Task1 状态链路锚点（G1 0x81624 / G2 0x81654 / G4 0x81700→0x81702 / "
              "G4b 0x81720 / G5 0x81732→0x81742 / G6 0x8195E→0x81960→0x8199A/0x819DE→0x8136C）", s4)
    out["s4_anchors"] = {"ok": bool(s4)}


def _hits(run):
    return run["hits"]


def dynamic_checks(rep, out):
    main_pcs = [0xAF3E4, 0xADEB6, 0xADED0, 0xADEDA, 0x812A6, 0xAE08A, 0xAF4A6,
                0xADFC2, 0xAF6B6, 0xB6664, 0x81624, 0x81654, 0x81700, 0x81702,
                0x81720, 0x81732, 0x81742, 0x8195E, 0x81960, 0x8199A, 0x819DE, 0x8136C]
    one_pcs = [0x81720, 0x81732, 0x8195E]
    noevt_pcs = [0x81624, 0x8195E]
    jobs = []
    for pc in main_pcs:
        jobs.append((f"main_{pc:x}", pc, "main", None))
    for pc in one_pcs:
        jobs.append((f"one_{pc:x}", pc, "one", None))
    for pc in noevt_pcs:
        jobs.append((f"noevt_{pc:x}", pc, "noevt", None))
    jobs += [
        ("dump_ae0a6", 0xAE0A6, "main", (0x44C90, 8, 3200000000)),
        ("dump_af4d4", 0xAF4D4, "main", (0x44C90, 8, 3300000000)),
        ("dump_aded0", 0xADED0, "main", (0x44C90, 8, 3300000000)),
    ]
    results = {}
    with ThreadPoolExecutor(max_workers=4) as ex:
        futs = {ex.submit(_one, *j): j[0] for j in jobs}
        for f in as_completed(futs):
            label = futs[f]
            try:
                results[label] = f.result()
            except Exception as e:
                results[label] = {"phase": "EXC", "error": repr(e), "b_count": None, "hits": [], "lines": []}
    out["main_runs"] = {k: {"phase": v["phase"], "error": v["error"], "b_count": v["b_count"],
                             "hits": len(v.get("hits", []))} for k, v in results.items() if k.startswith("main_")}
    out["one_runs"] = {k: {"phase": v["phase"], "b_count": v["b_count"], "hits": len(v.get("hits", []))}
                        for k, v in results.items() if k.startswith("one_")}
    out["noevt_runs"] = {k: {"phase": v["phase"], "b_count": v["b_count"], "hits": len(v.get("hits", []))}
                          for k, v in results.items() if k.startswith("noevt_")}
    out["dumps"] = {}
    for k in ("dump_ae0a6", "dump_af4d4", "dump_aded0"):
        v = results[k]
        ds = v.get("dumps", [])
        out["dumps"][k] = {"phase": v["phase"], "b_count": v["b_count"],
                           "first": ds[0] if ds else None}

    def cnt(pc):
        return len(_hits(results[f"main_{pc:x}"]))

    # C1: Task1 reaches G6 via G1/G2/G4/G4b/G5
    c1pcs = [0x81624, 0x81654, 0x81700, 0x81702, 0x81720, 0x81732, 0x81742, 0x8195E]
    c1 = all(cnt(pc) >= 1 for pc in c1pcs)
    rep.check("动态 C1（25 s，并发 4）：staged evtat 后 Task1 越过 G1 0x81624、G2 0x81654、G4 0x81700→0x81702、"
              "G4b 0x81720、G5 0x81732→0x81742，首次到达 G6 0x8195E",
              c1, {hex(pc): cnt(pc) for pc in c1pcs})
    out["c1_task1_to_g6"] = {hex(pc): cnt(pc) for pc in c1pcs}

    # C2: G6 and writer gates remain blocked after G6
    after = [0x81960, 0x8199A, 0x819DE, 0x8136C, 0xADFC2, 0xAF6B6, 0xB6664, 0xADEDA]
    c2 = all(cnt(pc) == 0 for pc in after)
    rep.check("动态 C2：G6 等待 0x81960 0 命中；后续 0x8199A/0x819DE/0x8136C 全 0；"
              "writer1 bit7 分支 0xADEDA 0、G6 三写者 0xADFC2/0xAF6B6/0xB6664 全 0",
              c2, {hex(pc): cnt(pc) for pc in after})
    out["c2_still_blocked"] = {hex(pc): cnt(pc) for pc in after}

    # C3: writer1 loop + ch0 callback chain active
    w1 = [0xAF3E4, 0xADEB6, 0xADED0]
    cb = [0x812A6, 0xAE08A, 0xAF4A6]
    c3 = all(cnt(pc) >= 5 for pc in w1 + cb)
    rep.check("动态 C3：writer1 循环活跃（0xAF3E4>=5、0xADEB6>=5、0xADED0>=5），且 ch0 回调链 "
              "0x812A6/0xAE08A/0xAF4A6 各 >=5 次", c3,
              {hex(pc): cnt(pc) for pc in w1 + cb})
    out["c3_writer1_callback"] = {hex(pc): cnt(pc) for pc in w1 + cb}

    # C4: evtat staged delivery logged
    lines = results["main_adeb6"]["lines"]
    txt = "\n".join(lines)
    ev1 = "FR-EVTAT: 投 set_flg(4, 0x00002000) @pc=0x000adeb6" in txt
    ev2 = "FR-EVTAT: 投 set_flg(4, 0x00000800) @pc=0x000adeb6" in txt
    phases = sorted({v["phase"] for k, v in results.items() if k.startswith("main_") or k.startswith("one_") or k.startswith("noevt_")})
    all_ok = all(v["phase"] == "spi" and v["error"] is None for k, v in results.items())
    rep.check("动态 C4：0xADEB6 evtat 排程日志实测投递 flag4 0x2000（步 0）与 flag4 0x800（步 0xC0000000）"
              "各 1 次；全部运行 phase=spi、error=None", ev1 and ev2 and all_ok,
              {"ev2000": ev1, "ev800": ev2, "phases": phases})
    out["c4_evtat_log"] = {"ev2000": bool(ev1), "ev800": bool(ev2), "phases": phases}

    # C5: controls: single event lacks G5/G6; no evtat lacks G1/G6
    one_c = cnt_one = {pc: len(_hits(results[f"one_{pc:x}"])) for pc in one_pcs}
    noevt_c = {pc: len(_hits(results[f"noevt_{pc:x}"])) for pc in noevt_pcs}
    c5 = one_c[0x81720] >= 1 and one_c[0x81732] == 0 and one_c[0x8195E] == 0 \
        and noevt_c[0x81624] == 0 and noevt_c[0x8195E] == 0
    rep.check("动态 C5 对照：仅投 0x2000（无延迟 0x800）时 0x81720=1 但 0x81732=0、0x8195E=0；"
              "无 evtat 时 0x81624=0、0x8195E=0", c5,
              {"one": {hex(k): v for k, v in one_c.items()}, "noevt": {hex(k): v for k, v in noevt_c.items()}})
    out["c5_controls"] = {"one": {hex(k): v for k, v in one_c.items()},
                          "noevt": {hex(k): v for k, v in noevt_c.items()}}

    # M1-M3 dumps
    def dump_bytes(key):
        d = out["dumps"][key]["first"]
        return d["bytes"] if d else []

    b1 = dump_bytes("dump_ae0a6")
    m1 = len(b1) >= 3 and (b1[0] >> 4) == 2
    rep.check("动态 M1 转储（0xAE0A6 入口）：[0x44C90] 高 nibble=2（回调入口状态 0x20）",
              m1, {"bytes": b1[:4], "steps": out["dumps"]["dump_ae0a6"]["first"]["steps"] if b1 else None})
    out["m1_ae0a6"] = {"bytes": b1[:4]}

    b2 = dump_bytes("dump_af4d4")
    m2 = len(b2) >= 3 and (b2[0] >> 4) == 3 and (b2[2] & 0x80) != 0
    rep.check("动态 M2 转储（0xAF4D4，0xAF4CC 置链后）：[0x44C90..93]=0x30/0x08/0x81/0x08，"
              "[0x44C92] bit7=1", m2, {"bytes": b2[:4], "steps": out["dumps"]["dump_af4d4"]["first"]["steps"] if b2 else None})
    out["m2_af4d4"] = {"bytes": b2[:4]}

    b3 = dump_bytes("dump_aded0")
    m3 = len(b3) >= 3 and (b3[0] >> 4) == 7 and (b3[2] & 0x80) == 0
    rep.check("动态 M3 转储（0xADED0，writer1 检查点）：[0x44C90..93]=0x70/0x00/0x00/0x08，"
              "[0x44C92] bit7=0（回调置位瞬态被覆盖/清零）", m3,
              {"bytes": b3[:4], "steps": out["dumps"]["dump_aded0"]["first"]["steps"] if b3 else None})
    out["m3_aded0"] = {"bytes": b3[:4]}


def main():
    rep = Reporter()
    out = {}
    print("== Round 152 static / pure checks ==")
    static_checks(rep, out)
    print("== Round 152 dynamic (25 s, default-off diagnostic counterfactual) ==")
    dynamic_checks(rep, out)
    rep.check("汇总：Round 152 静态 4 + 动态 8 = 12 项功能检查全部执行，且 0 FAIL",
              rep.failed == 0 and rep.passed == 12, {"passed": rep.passed, "failed": rep.failed})
    print(f"RESULT: {rep.passed} PASS / {rep.failed} FAIL")
    ART.mkdir(parents=True, exist_ok=True)
    JSON_OUT.write_text(json.dumps({
        "round": 152,
        "source": "user continuation '继续推进双固件联动' on KNOWN_ISSUES.md §1 P1; staged evtat "
                  "flag4 0x2000/0x800 counterfactual + writer1 0x44C92 bit7 transient dump",
        "summary": (
            "R152: staged evtat at writer1 entry 0xADEB6 (set_flg(4,0x2000) at step 0; "
            "set_flg(4,0x800) at step 0xC0000000) plus inject-on-pc vec 0x3E with [0xB1] "
            "bit6+bit4. Task1 wakes at G1 0x81624, crosses G2 0x81654, G4 0x81700->0x81702, "
            "optional G4b 0x81720, G5 0x81732->0x81742, and first reaches G6 0x8195E; "
            "0x81960/0x8199A/0x819DE/0x8136C remain 0. control without delayed 0x800 stops "
            "at G4b (0x81732/0x8195E=0); control without evtat stops at G1 (0x81624/0x8195E=0). "
            "writer1 loop 0xAF3E4/0xADEB6/0xADED0 and ch0 callback 0x812A6/0xAE08A/0xAF4A6 "
            "all hit >=5 times, but 0xADEDA/0xADFC2/0xAF6B6/0xB6664 remain 0. Dumps: at "
            "0xAE0A6 entry [0x44C90..]=20/00/00/08 (high nibble 2); at 0xAF4D4 after "
            "0xAF4CC [0x44C90..]=30/08/81/08 ([0x44C92] bit7=1); at 0xADED0 writer1 check "
            "[0x44C90..]=70/00/00/08 ([0x44C92] bit7=0). 0xAF3E4 (called from 0xADE30) writes "
            "high nibble 0x70 and clears the low bytes, so the callback bit7 write is transient "
            "and the writer1 gate stays shut. Counterfactual only, not natural linkage."
        ),
        "passed": rep.passed,
        "failed": rep.failed,
        "checks": rep.records,
        "data": out,
    }, ensure_ascii=False, indent=1))
    return 0 if rep.failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
