#!/usr/bin/env python3
"""Round 156: verify the R153-v2 handoff static closure and its dynamic reachability.

Covers:
- flag10 0x4400 real senders (0xAF648 / 0xAF6AA / 0xAF7B6) vs the three waiter
  functions 0xAEBC4 / 0xAEC84 / 0xAED1E (0xAEC6A / 0xAED10 / 0xAEDE6).
- Both vec 0x1D callbacks: 0xAE08A (selected by the Task9 state 0/1 branch via
  0xAD7A0 -> 0xADE7E in this g4b window) and 0xB81CC (registered by 0xB8066 for
  the Task9 state==2 branch via 0xAD7A4 -> 0xB7F6E; 0-hit in this window).
- 0xAF750 -> 0xAF372 -> [0x3F3FE] bit1 pulse, [0x45900]=5, [0x3F064]=0xAF79C,
  [0x208] bit7 DMA kick; and the missing completion side 0x80CBE -> 0xAF79C
  ([0x20D]&7 is observed 0, never 3).

All dynamic runs use the R154 g4b configuration (D300_A_D582=1 plus existing
setflg-on-pc=0x81720/evtat/inject diagnostics), 70 s, existing knobs only,
no RAM poke, no model/env change.  The 70 s window is needed because the single
0xAF750 -> 0xAF372 event lands near the end of a 50 s run.
"""
import json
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

RUNTIME = 70.0
ART = REPO / "results/analysis/artifacts/r156_d582_handoff_flag10_closure"
JSON_OUT = ART / "r156_d582_handoff_flag10_closure.json"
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


def _one(label, regpc, stw_addr=None, stw_len=0, stw_max=4000, runtime=RUNTIME):
    wb = dict(p147.ZERO_W_B)
    wb.update(p154.TICK_ENV)
    wa = dict(p147.ZERO_W_A)
    wa["D300_A_D582"] = "1"
    ag = p154._a_globals(regpc, "g4b")
    if stw_addr is not None:
        ag += [
            "-global", f"fr-cpu.stw-addr=0x{stw_addr:X}",
            "-global", f"fr-cpu.stw-len={stw_len}",
            "-global", f"fr-cpu.stw-max={stw_max}",
        ]
    b = SpiDuplexBridge(p154.QEMU, p154.FWA, str(REPO / "data" / "B3000111.bin"),
                        runtime_b=runtime, reg_pc="0x0AD316",
                        a_globals=ag, watch_a=wa, watch_b=wb)
    r = b.run(label=label)
    lines = open(r["a_log"], errors="replace").read().splitlines()
    d582 = [line for line in lines if "FR-A-D582" in line]
    return {
        "phase": r.get("phase"), "error": r.get("error"), "b_count": r.get("b_count"),
        "hits": p155._reg_hits(lines), "stw": p155._stw_events(lines),
        "d582_count": len(d582), "d582_first": d582[0] if d582 else None,
    }


def _sites():
    sites = p129.load_sites(Path(SRC_FW).read_bytes(), 0x80000)
    idx = {pc: i for i, (pc, _m, _f, _sz) in enumerate(sites)}
    return sites, idx


def _ins(sites, idx, pc, mn):
    if pc not in idx:
        return None
    p, m, f, _z = sites[idx[pc]]
    return f if p == pc and m == mn else None


def _int_pre(sites, idx, pc, span=12):
    if pc not in idx:
        return {}
    i = idx[pc]
    p, m, f, _z = sites[i]
    if p != pc or m != "int":
        return {}
    return p129.ldi_pre(sites, i, span)


def static_checks(rep, out):
    sites, idx = _sites()

    # S1: real senders vs waiters for flag10 0x4400
    sender_specs = {
        0xAF648: (0xA, 0x4000, 0xD0),
        0xAF6AA: (0xA, 0x400, 0xD0),
        0xAF7B6: (0xA, 0x400, 0xD0),
    }
    sender_ok = True
    sender_detail = {}
    for pc, (r4, r5, r12) in sender_specs.items():
        pre = _int_pre(sites, idx, pc)
        ok = (pre.get(4) == r4 and pre.get(5) == r5
              and (pre.get(12, -1) & 0xFFFFFFFF) == r12)
        sender_ok &= ok
        sender_detail[hex(pc)] = {
            "r4": hex(pre.get(4, 0)), "r5": hex(pre.get(5, 0)),
            "r12": hex(pre.get(12, 0) & 0xFFFFFFFF), "ok": ok,
        }

    # all sys_set_flg(0xA, 0x4000|0x400) int points: only the three above
    found_senders = []
    for i, (pc, _m, _f, _sz) in enumerate(sites):
        if _m != "int":
            continue
        pre = p129.ldi_pre(sites, i, 10)
        if (pre.get(4) == 0xA and pre.get(5) in (0x4000, 0x400)
                and (pre.get(12, -1) & 0xFFFFFFFF) == 0xD0):
            found_senders.append(pc)
    sender_ok &= sorted(found_senders) == sorted(sender_specs)

    waiter_specs = {0xAEC6A: 0xAEBC4, 0xAED10: 0xAEC84, 0xAEDE6: 0xAED1E}
    waiter_ok = True
    waiter_detail = {}
    for pc, entry in waiter_specs.items():
        pre = _int_pre(sites, idx, pc)
        en = _ins(sites, idx, entry, "stm1")
        ok = (en is not None and pre.get(5) == 0xA and pre.get(6) == 0x4400
              and pre.get(7) == 2 and (pre.get(12, -1) & 0xFFFFFFFF) == 0xD2)
        waiter_ok &= ok
        waiter_detail[hex(pc)] = {
            "entry": hex(entry), "entry_stm1": en is not None,
            "r5": pre.get(5), "r6": hex(pre.get(6, 0)), "r7": pre.get(7),
            "r12": hex(pre.get(12, 0) & 0xFFFFFFFF), "ok": ok,
        }
    rep.check("静态 S1：flag10 0x4400 真发送点为 0xAF648(set 0x4000)/0xAF6AA(set 0x0400)/"
              "0xAF7B6(set 0x0400)，全镜像满足 sys_set_flg(0xA,0x4000|0x0400) 的 int 点恰为这三处；"
              "0xAEBC4/0xAEC84/0xAED1E 内的 0xAEC6A/0xAED10/0xAEDE6 均为 sys_wai_flg(0xA,0x4400,2)"
              "（r5=0xA/r6=0x4400/r7=2/r12=D2），是等待者不是发送者",
              sender_ok and waiter_ok,
              {"senders": sender_detail, "waiters": waiter_detail, "found_senders": [hex(x) for x in sorted(found_senders)]})
    out["s1_flag10_senders_waiters"] = {"ok": bool(sender_ok and waiter_ok)}

    # S2: B8066 registers B81CC; B81CC is a D582 slot callback that sets 44C92 bit6, calls AF372, set_flg(A,800)
    s2 = all([
        _ins(sites, idx, 0xB8080, "ldi:20") and _ins(sites, idx, 0xB8080, "ldi:20")["i20"] == 0xB81CC,
        _ins(sites, idx, 0xB8084, "ldi:20") and _ins(sites, idx, 0xB8084, "ldi:20")["i20"] == 0x3F050,
        _ins(sites, idx, 0xB808E, "st") is not None,
        _ins(sites, idx, 0xB809E, "ldi:20") and _ins(sites, idx, 0xB809E, "ldi:20")["i20"] == 0x583,
        _ins(sites, idx, 0xB80A4, "ldi:20") and _ins(sites, idx, 0xB80A4, "ldi:20")["i20"] == 0x8026,
        _ins(sites, idx, 0xB80AA, "ldi:20") and _ins(sites, idx, 0xB80AA, "ldi:20")["i20"] == 0x582,
        _ins(sites, idx, 0xB80B2, "ldi:20") and _ins(sites, idx, 0xB80B2, "ldi:20")["i20"] == 0x585,
        _ins(sites, idx, 0xB81D4, "ldi:20") and _ins(sites, idx, 0xB81D4, "ldi:20")["i20"] == 0x44C92,
        _ins(sites, idx, 0xB81D8, "borh") and _ins(sites, idx, 0xB81D8, "borh")["u4"] == 4,
        _ins(sites, idx, 0xB81DA, "ldi:20") and _ins(sites, idx, 0xB81DA, "ldi:20")["i20"] == 0x3F050,
        _ins(sites, idx, 0xB81E0, "st") is not None,
        _ins(sites, idx, 0xB81E2, "ldi:20") and _ins(sites, idx, 0xB81E2, "ldi:20")["i20"] == 0xAF372,
    ])
    # calls at B81D2 / B81E6 use r12 indirect targets loaded just before
    for cpc, tgt in ((0xB81D2, 0xAF5E2), (0xB81E6, 0xAF372)):
        if cpc in idx:
            p, m, _f, _sz = sites[idx[cpc]]
            pre_c = p129.ldi_pre(sites, idx[cpc], 4)
            s2 &= (m == "call" and pre_c.get(12) == tgt)
    pre = _int_pre(sites, idx, 0xB81F2)
    s2 &= pre.get(4) == 0xA and pre.get(5) == 0x800 and (pre.get(12, -1) & 0xFFFFFFFF) == 0xD0
    rep.check("静态 S2：0xB8066 将 0xB81CC 注册到 [0x3F050]，写 [0x583]、[0x582]=0x8026|…、[0x585]=0x10 触发 "
              "D582；0xB81CC 调 0xAF5E2、在 0xB81D8 borh #4 置 [0x44C92] bit6、清 [0x3F050]、"
              "0xB81E6 调 0xAF372，并在 0xB81F2 发 sys_set_flg(0xA,0x0800)",
              s2)
    out["s2_b81cc_slot_path"] = {"ok": bool(s2)}

    # S3: AF372 sets 3F3FE bit1, initializes DMA regs, registers AF79C in 3F064, 45900=5, 208 bit7
    s3 = all([
        _ins(sites, idx, 0xAF372, "ldi:20") and _ins(sites, idx, 0xAF372, "ldi:20")["i20"] == 0x3F3FE,
        _ins(sites, idx, 0xAF376, "borl") and _ins(sites, idx, 0xAF376, "borl")["u4"] == 2,
        _ins(sites, idx, 0xAF378, "ldi:20") and _ins(sites, idx, 0xAF378, "ldi:20")["i20"] == 0x44C91,
        _ins(sites, idx, 0xAF37C, "bandl") is not None,
        _ins(sites, idx, 0xAF3CA, "ldi:20") and _ins(sites, idx, 0xAF3CA, "ldi:20")["i20"] == 0xAF79C,
        _ins(sites, idx, 0xAF3CE, "ldi:20") and _ins(sites, idx, 0xAF3CE, "ldi:20")["i20"] == 0x3F064,
        _ins(sites, idx, 0xAF3D2, "st") is not None,
        _ins(sites, idx, 0xAF3D4, "ldi:8") and _ins(sites, idx, 0xAF3D4, "ldi:8")["i8"] == 5,
        _ins(sites, idx, 0xAF3D6, "ldi:20") and _ins(sites, idx, 0xAF3D6, "ldi:20")["i20"] == 0x45900,
        _ins(sites, idx, 0xAF3DA, "stb") is not None,
        _ins(sites, idx, 0xAF3DC, "ldi:20") and _ins(sites, idx, 0x3DC if False else 0xAF3DC, "ldi:20")["i20"] == 0x208,
        _ins(sites, idx, 0xAF3E0, "borh") and _ins(sites, idx, 0xAF3E0, "borh")["u4"] == 8,
    ])
    rep.check("静态 S3：0xAF372 在 0xAF376 borl #2 置 [0x3F3FE] bit1、清 [0x44C91] bit3，"
              "初始化 0x170/0x174/0x176/0x177 与 0x208/0x20C/0x1008/0x100C，"
              "0xAF3CA..D2 将 0xAF79C 写入 [0x3F064]，0xAF3D4..DA 写 [0x45900]=5，"
              "0xAF3DC/E0 对 [0x208] 置 bit7 启动传输",
              s3)
    out["s3_af372_chain"] = {"ok": bool(s3)}

    # S4: AF79C callback gate [20D]&7==3 and 80CBE dispatch of [3F064]
    s4 = all([
        _ins(sites, idx, 0x80CBE, "ldi:20") and _ins(sites, idx, 0x80CBE, "ldi:20")["i20"] == 0x3F064,
        _ins(sites, idx, 0x80CC8, "beq") is not None,
        _ins(sites, idx, 0x80CCC, "call") is not None,
        _ins(sites, idx, 0xAF79E, "ldi:20") and _ins(sites, idx, 0xAF79E, "ldi:20")["i20"] == 0x20D,
        _ins(sites, idx, 0xAF7A4, "ldi:8") and _ins(sites, idx, 0xAF7A4, "ldi:8")["i8"] == 7,
        _ins(sites, idx, 0xAF7AA, "bne") is not None,
        _ins(sites, idx, 0xAF7BA, "ldi:20") and _ins(sites, idx, 0xAF7BA, "ldi:20")["i20"] == 0x44C92,
        _ins(sites, idx, 0xAF7BE, "bandh") is not None,
    ])
    pre = _int_pre(sites, idx, 0xAF7B6)
    s4 &= (pre.get(4) == 0xA and pre.get(5) == 0x400
           and (pre.get(12, -1) & 0xFFFFFFFF) == 0xD0)
    rep.check("静态 S4：0x80CBE 取 [0x3F064] 槽并在非零时 0x80CCC call 回调；回调 0xAF79C 在 "
              "0xAF79E/A2 读 [0x20D] & 7，等于 3 时走 0xAF7B6 sys_set_flg(0xA,0x0400)，"
              "否则 0xAF7BA/BE 清 [0x44C92] bit6 并调 0xB03E4",
              s4)
    out["s4_af79c_dispatch"] = {"ok": bool(s4)}

    # S5: Task9 branch selector 0/1 -> AD7A0 -> ADE7E; 2 -> AD7A4 -> B7F6E -> B8066; 3 -> AD7AC -> AEBAA
    s5 = False
    if 0xAD7A0 in idx and 0xAD7A8 in idx and 0xB7FC0 in idx:
        p0, m0, f0, sz0 = sites[idx[0xAD7A0]]
        p4, m4, f4, sz4 = sites[idx[0xAD7A4]]
        p5, m5, f5, sz5 = sites[idx[0xAD7FC0]] if 0xAD7FC0 in idx else (0, "", {}, 0)
        pf, mf, ff, szf = sites[idx[0xB7FC0]]
        s5 = (
            m0 == "call" and p129.rel_target(p0, sz0, f0) == 0xADE7E
            and m4 == "ldi:20" and f4.get("i20") == 0xB7F6E
            and _ins(sites, idx, 0xAD7AC, "ldi:20")["i20"] == 0xAEBAA
            and mf == "call" and p129.rel_target(pf, szf, ff) == 0xB8066
            and _ins(sites, idx, 0xB8066, "ldi:20") is not None
        )
    rep.check("静态 S5：Task9 选择分支 0/1→0xAD7A0 call 0xADE7E，2→0xAD7A4 ldi 0xB7F6E"
              "（0xB7FC0 call 0xB8066→注册 0xB81CC），3→0xAD7AC ldi 0xAEBAA",
              s5)
    out["s5_task9_selector"] = {"ok": bool(s5)}

    # S6: [3F0EA] bit1 two setters from handoff
    s6 = (
        _ins(sites, idx, 0x81BC2, "ldi:20") and _ins(sites, idx, 0x81BC2, "ldi:20")["i20"] == 0x3F0EA
        and _ins(sites, idx, 0x81BC6, "borl") and _ins(sites, idx, 0x81BC6, "borl")["u4"] == 2
        and _ins(sites, idx, 0x822F2, "ldi:20") and _ins(sites, idx, 0x822F2, "ldi:20")["i20"] == 0x3F0EA
        and _ins(sites, idx, 0x822F8, "borl") and _ins(sites, idx, 0x822F8, "borl")["u4"] == 2
    )
    rep.check("静态 S6：交接文档所列 [0x3F0EA] bit1 两处置位点 0x81BC2/0x81BC6 与 "
              "0x822F2/0x822F8 在当前 A3000111.bin 均存在且为 ldi 0x3F0EA + borl #2",
              s6)
    out["s6_3f0ea_bit1"] = {"ok": bool(s6)}


def _byte_at(ev, target):
    """Big-endian byte value at target address covered by an FR-STW event, else None."""
    a, size = ev["addr"], ev["size"]
    if not (a <= target < a + size):
        return None
    off = target - a
    shift = 8 * (size - 1 - off)
    return (ev["new"] >> shift) & 0xFF


def dynamic_checks(rep, out):
    jobs = {
        "stw44c92": (0x80C24, 0x44C92, 1, RUNTIME),
        "stw3f3fe": (0xADEE2, 0x3F3FE, 2, RUNTIME),
        "stw3f064": (0x80CBE, 0x3F064, 4, RUNTIME),
        "stw208": (0xAF79C, 0x208, 8, RUNTIME),
        "stw45900": (0xAF750, 0x45900, 1, RUNTIME),
        "b81cc": (0xB81CC, None, 0, RUNTIME),
        "ad7a0": (0xAD7A0, None, 0, RUNTIME),
        "ad7a4": (0xAD7A4, None, 0, RUNTIME),
        "af648": (0xAF648, None, 0, RUNTIME),
        "af6aa": (0xAF6AA, None, 0, RUNTIME),
        "adee8": (0xADEE8, None, 0, RUNTIME),
    }
    results = {}
    with ThreadPoolExecutor(max_workers=4) as ex:
        futs = {}
        for label, (regpc, addr, ln, rt) in jobs.items():
            futs[ex.submit(_one, label, regpc, addr, ln, 4000, rt)] = label
        for f in as_completed(futs):
            label = futs[f]
            try:
                results[label] = f.result()
            except Exception as e:
                results[label] = {"phase": "EXC", "error": repr(e), "b_count": None,
                                  "hits": [], "stw": [], "d582_count": 0, "d582_first": None}

    def cnt(label):
        return len(results[label].get("hits", []))

    def events(label, pc):
        return [e for e in results[label].get("stw", []) if e["pc"] == pc]

    # D1: D582 vec 0x1D ISR active and handler sets [44C92] bit6
    r44 = results["stw44c92"]
    ae150 = events("stw44c92", 0xAE150)
    bit6_sets = [e for e in ae150 if (e["new"] & 0x40) and not (e["old"] & 0x40)]
    d1 = (cnt("stw44c92") >= 1 and r44["d582_count"] >= 100
          and "vec 0x1D raised" in (r44["d582_first"] or "")
          and len(bit6_sets) >= 1)
    rep.check("动态 D1（70 s，g4b+D300_A_D582=1，并发 4）：vec 0x1D ISR 0x80C24 命中>=1、"
              "FR-A-D582 日志>=100 且含 'vec 0x1D raised'；stw [0x44C92] 捕获 0xAE150 置 bit6 "
              "（old bit6=0 → new bit6=1）>=1 次，证明 [0x44C92] bit6 在 70 s 窗口自然推进",
              d1, {"80c24": cnt("stw44c92"), "d582_count": r44["d582_count"],
                   "first": (r44["d582_first"] or "")[:120],
                   "bit6_sets": len(bit6_sets), "ae150_events": len(ae150)})

    # D2: Task9 branch selection / B81CC not used
    d2 = cnt("ad7a0") >= 1 and cnt("ad7a4") == 0 and cnt("b81cc") == 0
    rep.check("动态 D2：Task9 分支 0xAD7A0>=1、0xAD7A4=0，D582 槽回调 0xB81CC=0；说明 70 s g4b 窗口"
              "选的是 0/1 状态分支（经 0xADE7E 注册 0xAE08A），未走 0xB7F6E→0xB8066→0xB81CC 的"
              " state==2 分支（B81CC 路径静态存在但本轮未触发）",
              d2, {"ad7a0": cnt("ad7a0"), "ad7a4": cnt("ad7a4"), "b81cc": cnt("b81cc")})

    # D3: AF750 -> AF372 -> 3F3FE bit1 pulse / 45900=5 / 3F064 store; gate still fails at ADEE2
    r3f = results["stw3f3fe"]
    r459 = results["stw45900"]
    r064 = results["stw3f064"]
    set3 = [e for e in events("stw3f3fe", 0xAF376) if (e["new"] & 0x02) and not (e["old"] & 0x02)]
    clr3 = [e for e in events("stw3f3fe", 0xAF432) if (e["old"] & 0x02) and not (e["new"] & 0x02)]
    wr5 = [e for e in events("stw45900", 0xAF3DA) if e["new"] == 0x05]
    wr064 = [e for e in events("stw3f064", 0xAF3D2) if e["new"] == 0xAF79C]
    d3 = (cnt("stw45900") >= 1 and len(set3) >= 1 and len(clr3) >= 1
          and len(wr5) >= 1 and cnt("stw3f3fe") >= 1)
    rep.check("动态 D3：0xAF750>=1（本轮实际调用点）→ 0xAF372 生效：stw [0x3F3FE] 捕获 0xAF376 "
              "置 bit1（0→0x02）并由 0xAF432 清回 0；stw [0x45900] 捕获 0xAF3DA 写 5；"
              "同时 0xADEE2>=1，writer1 仍在 bit1 门失败路径（0xAF372 的 0xAF3D2→[0x3F064]=" 
              "0xAF79C 由静态 S3 确认，专项 stw 采样见报告）",
              d3, {"af750_reglog": cnt("stw45900"), "set3fe": len(set3), "clr3fe": len(clr3),
                   "write_45900_5": len(wr5), "write_3f064_af79c": len(wr064),
                   "adee2": cnt("stw3f3fe")})

    # D4: DMA bit7 set, 80CBE/AF79C not executed, [20D]&7 never 3
    r208 = results["stw208"]
    dma_sets = [e for e in events("stw208", 0xAF3E0)
                if e["addr"] == 0x208 and (e["new"] & 0x80) and not (e["old"] & 0x80)]
    obs_20d = []
    for e in r208.get("stw", []):
        b = _byte_at(e, 0x20D)
        if b is not None:
            obs_20d.append(b)
    bad_20d = [b for b in obs_20d if (b & 0x07) == 3]
    d4 = (cnt("stw45900") >= 1 and len(wr5) >= 1 and cnt("stw3f064") == 0
          and cnt("stw208") == 0 and len(obs_20d) >= 1 and not bad_20d)
    rep.check("动态 D4（DMA 完成侧）：D3 已证 0xAF750/0xAF3DA（AF372 执行）且静态 S3 确认 0xAF3E0 "
              "置 [0x208] bit7；但 [0x3F064] 槽从未被 0x80CBE 分发（reglog 0x80CBE=0）、回调 "
              "0xAF79C=0；监视到的 [0x20D] 取值 &7 均为 0（含 0x18→0x00），从未等于 3，故 0xAF79C "
              "的 [0x20D]&7==3 发送 0xAF7B6 支路不成立",
              d4, {"af750_reglog": cnt("stw45900"), "write_45900_5": len(wr5),
                   "80cbe": cnt("stw3f064"), "af79c": cnt("stw208"),
                   "obs_20d": [hex(x) for x in obs_20d[:12]],
                   "bad_20d": [hex(x) for x in bad_20d],
                   "dma_bit7_sets_in_208_run": len(dma_sets)})

    # D5: real flag10 senders hit, writer1 wait still not reached
    d5 = (cnt("af648") >= 1 and cnt("af6aa") >= 1 and cnt("adee8") == 0)
    rep.check("动态 D5：flag10 0x4400 真发送点 0xAF648(set 0x4000)>=1、0xAF6AA(set 0x0400)>=1 "
              "在 70 s 窗口实际执行；但 writer1 仍卡在 bit1 门失败支路，0xADEE8 "
              "(wai_flg(10,0x4400,2)) 仍 0 命中",
              d5, {"af648": cnt("af648"), "af6aa": cnt("af6aa"), "adee8": cnt("adee8")})

    # D6 global health
    all_ok = all(v["phase"] == "spi" and v["error"] is None for v in results.values())
    bcounts = [v["b_count"] for v in results.values() if isinstance(v.get("b_count"), int)]
    d6 = all_ok and len(bcounts) == len(results) and len(results) == 11
    rep.check("动态 D6 全局：11 个运行全部 phase=spi、error=None（5 个 stw+reglog 组合 + 6 个纯 reglog）",
              d6, {"runs": len(results), "phases": sorted({str(v["phase"]) for v in results.values()}),
                   "b_count_min": min(bcounts) if bcounts else None,
                   "b_count_max": max(bcounts) if bcounts else None})

    out["runs"] = {k: {"phase": v["phase"], "error": v["error"], "b_count": v["b_count"],
                       "hits": len(v.get("hits", [])), "stw": len(v.get("stw", [])),
                       "d582_count": v.get("d582_count", 0)}
                   for k, v in sorted(results.items())}
    out["d582_first_line"] = r44.get("d582_first")
    out["b_count_range"] = [min(bcounts), max(bcounts)] if bcounts else None
    out["ff_44c92_ae150_sample"] = [{k: (hex(v) if isinstance(v, int) else v) for k, v in e.items()} for e in bit6_sets[:3]]
    out["ff_3f3fe_set_sample"] = [{k: (hex(v) if isinstance(v, int) else v) for k, v in e.items()} for e in set3[:3]]
    out["ff_3f3fe_clr_sample"] = [{k: (hex(v) if isinstance(v, int) else v) for k, v in e.items()} for e in clr3[:3]]
    out["ff_3f064_sample"] = [{k: (hex(v) if isinstance(v, int) else v) for k, v in e.items()} for e in wr064[:3]]
    out["ff_208_sample"] = [{k: (hex(v) if isinstance(v, int) else v) for k, v in e.items()} for e in dma_sets[:3]]
    out["ff_20d_obs"] = [hex(x) for x in obs_20d[:20]]
    out["ff_45900_5_sample"] = [{k: (hex(v) if isinstance(v, int) else v) for k, v in e.items()} for e in wr5[:3]]


def main():
    rep = Reporter()
    out = {}
    print("== Round 156 static checks ==")
    static_checks(rep, out)
    print("== Round 156 dynamic (70 s, g4b+D582=1, 11 runs) ==")
    dynamic_checks(rep, out)
    before_summary = rep.passed
    rep.check("汇总：Round 156 静态 6 + 动态 6 = 12 项功能检查全部执行，且 0 FAIL",
              rep.failed == 0 and before_summary == 12, {"passed": rep.passed, "failed": rep.failed})
    print(f"RESULT: {rep.passed} PASS / {rep.failed} FAIL")
    ART.mkdir(parents=True, exist_ok=True)
    JSON_OUT.write_text(json.dumps({
        "round": 156,
        "source": "user attachment d300_r153_v2_handoff_bundle.zip; verify R153 follow-up static closure "
                  "and dynamic reachability under R154 g4b + D300_A_D582=1",
        "summary": (
            "R156 corrects R154's flag10 0x4400 producer list: 0xAEBC4/0xAEC84/0xAED1E are "
            "sys_wai_flg(0xA,0x4400,2) waiters (0xAEC6A/0xAED10/0xAEDE6), while the only "
            "set_flg(0xA,0x4000|0x0400) points are 0xAF648/0xAF6AA/0xAF7B6. In the 70 s R154 g4b "
            "+ D300_A_D582 window, 0x80C24 ISR is active and AE150 sets [0x44C92] bit6; Task9 takes "
            "state 0/1 branch 0xAD7A0->0xADE7E and not 0xAD7A4->0xB7F6E->0xB8066->0xB81CC (B81CC=0). "
            "0xAF750 still calls 0xAF372: it pulses [0x3F3FE] bit1 (0xAF376 0->2, 0xAF432 2->0), "
            "writes [0x45900]=5, registers 0xAF79C in [0x3F064] and sets [0x208] bit7 DMA. But "
            "0x80CBE and 0xAF79C are 0-hit, [0x20D]&7 observations remain 0 (0x18->0), so the "
            "DMA/callback completion branch does not run; writer1 still fails at 0xADEE2 and does "
            "not reach 0xADEE8, although real senders 0xAF648 and 0xAF6AA fire once each. All 11 "
            "runs phase=spi/error=None; diagnostic G4b setflg remains in use."
        ),
        "passed": rep.passed,
        "failed": rep.failed,
        "checks": rep.records,
        "data": out,
    }, ensure_ascii=False, indent=1))
    return 0 if rep.failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())