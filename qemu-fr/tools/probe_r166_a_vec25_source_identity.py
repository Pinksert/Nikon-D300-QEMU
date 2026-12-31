#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 166: A 侧 vec 0x25 来源收敛——ICR21/任务排队上下文/现有 B 侧显示完成模型均非 A 源。

R165 已证 A 侧 Task6 case1 0xA7FC6 wai_flg(4,0x780,2) 可被 vec 0x25 的槽回调
0xA93AE（0xA9444 set_flg(4,0x400)）唤醒，但默认 A 侧 IRQ 源无 0x25。本轮沿
「定位 vec 0x25 外设/器件源」继续检查：
  - A 固件启动期 ICR 初始化（0x801FC.. 起）为 64 个 ICR 全量赋值，ICR21(0x455,
    vec 0x25)=0x1A，与相邻 UART1 vec 0x23(0x453)=0x1A、UART3 vec 0x24(0x454)=0x1A
    同级；vec 0x27(0x457)=0x1F 禁用，说明 vec 0x25 是固件预留的用户外设中断级。
  - A 向量表 [0xFFF68]=0x80DDA（A 专属槽分发 ISR），而 B3000111/B3000112 的
    同号向量 [0xEFF68]=0x042AD2（B 显示/OSD/EDMA 状态 ISR）。既有默认关
    D300_DISP_DONE_IRQ 的 d300_add_dispdone 只接在 d300_b_init，A 侧启动器不建
    0x40060000，因此该模型不可能为 A 产生 vec 0x25。
  - 0xA93AE 全程不访问任何外设 MMIO（无 0x60..0x9F UART、无 0x400xxxxx 窗口），
    只读写 A 低页 RAM [0x560] 与 Task6 队列 [0x4561C..0x45658]、槽 [0x3F0E4]/
    [0x3F020]/[0x3F07C]，再发 sys_set_flg；即它是 Task6 队列/事件消费端而非
    设备状态应答端。
  - 全镜像仅 5 条 ldi:20 引用 0x560：0xA81A8/0xA8274/0xA92F4/0xA93B8/0xA9560。
    0xA81A6 在 A822C/A822E 写 [0x560]=0x80、A8230/A8234 写 [0x561]=0x00；
    0xA93AE 在 0xA93E2 读 [0x560]→A93E4 掩 0xEF（清 bit4=0x10）→A93E8 写回→
    A93EA btstl #8；0xA9560 读同一字节作为队列状态。

动态（5 个 90 s 运行并行，并发 5；g4b 配置 + D300_A_D582=1 且剔除 setflg-on-pc/id/bits）：
  - baseline reglog 0x80DDA=0；stw [0x560] 仅 Task6 注册写 0x560<-0x80 与
    0x561<-0x00，无 bit4 置位；stw [0x4561C..+8] 仅 Task6 初始化写字段。
  - 反事实 D300_TIMER2_VEC=0x25（单次，MS=6000/MAX=1/LVL=0x10）下 0x80DDA=1，
    [0x560] 仍无变化，但队列出现 0xA93AE 消费写（0x4561D 0→0x10→0 与
    0x4561F 0x10→0x10）。
  - 在 A 侧显式开 D300_DISP_DONE_IRQ=1+D300_DISP_DONE_LOG=1 90 s，0x80DDA=0
    且无 FR-DISPDONE/vec=0x25 日志：B 侧显示模型不是 A vec 0x25 来源。

边界：本轮为只读取证 + 既有默认关诊断反事实，不改 C/H、不新增默认 env、不写
RAM；D300_TIMER2_VEC 是显式定时器注入，不是 A vec 0x25 的自然器件源，不代表
自然双固件打通。未跑全量 gate_all.sh。
"""
import json
import struct
import sys
from concurrent.futures import ThreadPoolExecutor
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
ART = REPO / "results/analysis/artifacts/r166_a_vec25_source_identity"
JSON_OUT = ART / "r166_a_vec25_source_identity.json"
SRC_FW = REPO / "data/A3000111.bin"
SRC_B = REPO / "data/B3000111.bin"
SRC_C = REPO / "qemu-fr/hw/fr/nikon_d300.c"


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


def _dedupe(ev):
    seen, out = set(), []
    for e in ev:
        k = (e.get("pc"), e.get("addr"), e.get("size"), e.get("old"), e.get("new"))
        if k not in seen:
            seen.add(k)
            out.append(e)
    return out


def _one(label, pc, stw=None, inject=None, extra_a=None):
    wb = dict(p147.ZERO_W_B)
    wb.update(p154.TICK_ENV)
    wa = dict(p147.ZERO_W_A)
    wa["D300_A_D582"] = "1"
    if extra_a:
        wa.update(extra_a)
    if inject == "vec25":
        wa.update({"D300_TIMER2_VEC": "0x25", "D300_TIMER2_LVL": "0x10",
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
                        runtime_b=RUNTIME, reg_pc=hex(pc),
                        a_globals=ag, watch_a=wa, watch_b=wb)
    r = b.run(label=label)
    lines = open(r["a_log"], errors="replace").read().splitlines()
    return {
        "phase": r.get("phase"), "error": r.get("error"), "b_count": r.get("b_count"),
        "hits": p155._reg_hits(lines),
        "stw": _dedupe(p155._stw_events(lines)) if stw else [],
        "disp_lines": sum("FR-DISPDONE" in ln or "vec=0x25" in ln or "vec=0x27" in ln
                          for ln in lines),
    }


def static_checks(rep, out):
    fw = SRC_FW.read_bytes()
    sites = p129.load_sites(fw, 0x80000)
    by_pc = {pc: (mn, f, sz) for pc, mn, f, sz in sites}

    def is_i(pc, mn, **kw):
        if pc not in by_pc:
            return False
        m, f, _ = by_pc[pc]
        return m == mn and all(f.get(k) == v for k, v in kw.items())

    # S1: ICR unpacked init table 0x440..0x47F, vec25 level 0x1A
    val = addr = None
    icr = {}
    for pc, mn, f, sz in sites:
        if 0x801F0 <= pc <= 0x80600:
            if mn == "ldi:8":
                val = f.get("i8")
            if mn == "ldi:20":
                addr = f.get("i20")
            if mn == "stb" and addr is not None and 0x440 <= addr <= 0x47F:
                icr[addr] = val
    s1 = (set(icr) == set(range(0x440, 0x470)) and icr.get(0x455) == 0x1A
          and icr.get(0x453) == 0x1A and icr.get(0x454) == 0x1A
          and icr.get(0x448) == 0x1A and icr.get(0x457) == 0x1F)
    rep.check("静态 S1：A 固件 0x801F0.. 展开初始化 48 个 ICR（0x440..0x46F，vec 0x10..0x3F；"
              "0x470..0x47F 未写保持复位），ICR21(0x455, vec 0x25)=0x1A，"
              "与 UART1 vec23(0x453)=0x1A/UART3 vec24(0x454)=0x1A 同级；vec27(0x457)=0x1F 禁用",
              s1, {"n": len(icr), "icr455": hex(icr.get(0x455, -1)),
                   "icr453": hex(icr.get(0x453, -1)), "icr454": hex(icr.get(0x454, -1)),
                   "icr457": hex(icr.get(0x457, -1))})
    out["s1_icr_table"] = {"entries": len(icr), "icr455_vec25": icr.get(0x455),
                           "icr453_vec23": icr.get(0x453), "icr454_vec24": icr.get(0x454),
                           "icr457_vec27": icr.get(0x457)}

    # S2: A vs B vec25 handlers differ
    va25 = struct.unpack_from(">I", fw, 0xFFF68 - 0x80000)[0]
    fb = SRC_B.read_bytes()
    vb25 = struct.unpack_from(">I", fb, 0xEFF68 - 0x40000)[0]
    s2 = (va25 == 0x80DDA and vb25 == 0x42AD2 and is_i(0x80DE2, "ldi:20", ri=4, i20=0x3F07C)
          and is_i(0x80DF0, "call"))
    rep.check("静态 S2：A3000111 vec25 槽 [0xFFF68]=0x80DDA（读槽 0x3F07C@0x80DE2 并 call@0x80DF0）；"
              "B3000111 同号槽 [0xEFF68]=0x042AD2（显示/OSD/EDMA ISR），A/B 同号不同源",
              s2, {"A": hex(va25), "B": hex(vb25)})
    out["s2_vec25_handlers"] = {"A": hex(va25), "B": hex(vb25)}

    # S3: 0xA93AE has no peripheral MMIO immediates
    imms = []
    for pc, mn, f, sz in sites:
        if 0xA93AE <= pc <= 0xA955E:
            for k in ("i20",):
                v = f.get(k)
                if isinstance(v, int):
                    imms.append((pc, v))
    bad_mmio = [(p, v) for p, v in imms
                if (0x60 <= v <= 0x9F) or (0x40000000 <= v <= 0x50000000)]
    def _data_like(v):
        return (v < 0x1000 or 0x4561C <= v <= 0x45658 or 0x3F000 <= v < 0x3F800
                or v >= 0x80000)
    s3 = (len(imms) > 10 and not bad_mmio and all(_data_like(v) for _, v in imms)
          and 0x560 in [v for _, v in imms] and 0x4561C in [v for _, v in imms])
    rep.check("静态 S3：0xA93AE 全程无外设 MMIO 立即数（无 0x60..0x9F / 0x400xxxxx），只访问 "
              "A 低页 [0x560]、Task6 队列 0x4561C..0x45658、槽 0x3F0E4/0x3F020 与 syscall 参数",
              s3, {"imms": len(imms), "bad": [(hex(p), hex(v)) for p, v in bad_mmio][:8]})
    out["s3_handler_mmio_free"] = {"imm_count": len(imms), "bad_mmio": len(bad_mmio)}

    # S4: only five ldi:20 references to 0x560
    refs = sorted(pc for pc, mn, f, sz in sites if mn == "ldi:20" and f.get("i20") == 0x560)
    s4 = refs == [0xA81A8, 0xA8274, 0xA92F4, 0xA93B8, 0xA9560]
    rep.check("静态 S4：全 A 镜像 ldi:20 引用 0x560 恰为 5 处：0xA81A8/0xA8274/0xA92F4/0xA93B8/0xA9560",
              s4, {"refs": [hex(x) for x in refs]})
    out["s4_560_refs"] = [hex(x) for x in refs]

    # S5: registration init writes [0x560]=0x80, [0x561]=0x00
    s5 = (is_i(0xA822C, "ldi:8", i8=0x80, ri=0) and is_i(0xA822E, "stb", rj=4, ri=0)
          and is_i(0xA8230, "ldi:8", i8=0x00, ri=0) and is_i(0xA8234, "stb", rj=4, ri=0))
    rep.check("静态 S5：0xA81A6 注册路径在 0xA822C/A822E 写 [0x560]=0x80，在 0xA8230/A8234 写 [0x561]=0x00"
              "（均以 r4=0x560 为基址）", s5, {"ok": s5})
    out["s5_init_values"] = {"0x560": "0x80", "0x561": "0x00"}

    # S6: 0xA93AE reads [0x560], masks 0xEF, writes back, tests bit3
    s6 = (is_i(0xA93B8, "ldi:20", ri=5, i20=0x560)
          and is_i(0xA93E2, "ldub", rj=5, ri=0)
          and is_i(0xA93E4, "ldi:8", i8=0xEF, ri=1)
          and is_i(0xA93E6, "and", rj=1, ri=0)
          and is_i(0xA93E8, "stb", rj=5, ri=0)
          and is_i(0xA93EA, "btstl", u4=8, ri=5))
    rep.check("静态 S6：0xA93AE 在 0xA93E2 读 [0x560]→0xA93E4 掩 0xEF（清 bit4=0x10）→0xA93E8 写回→"
              "0xA93EA btstl #8（测试队列 bit3），确认其为 Task6 软件事件/队列消费端",
              s6, {"ok": s6})

    # S7: D300_DISP_DONE_IRQ is wired only in d300_b_init
    src = read_source(SRC_C, errors="replace").splitlines(True)
    ia = ib = ic = -1
    for i, ln in enumerate(src):
        if "static void d300_a_init(" in ln:
            ia = i
        if "static void d300_b_init(" in ln:
            ib = i
        if "d300_add_dispdone(machine" in ln:
            ic = i
    s7 = ia > 0 and ib > ia and ic > ib
    rep.check("静态 S7：d300_add_dispdone 仅在 d300_b_init 之后调用（源码行 a_init<b_init<调用），"
              "A 侧初始化不建 0x40060000 显示完成模型", s7,
              {"a_init_line": ia + 1, "b_init_line": ib + 1, "disp_call_line": ic + 1})
    out["s7_dispdone_b_only"] = {"a_init": ia + 1, "b_init": ib + 1, "call": ic + 1}


def dynamic_checks(rep, out):
    jobs = [
        ("base_stw560", 0x80DDA, (0x560, 2), None, None),
        ("base_stw4561c", 0x80DDA, (0x4561C, 8), None, None),
        ("x25_stw560", 0x80DDA, (0x560, 2), "vec25", None),
        ("x25_stw4561c", 0x80DDA, (0x4561C, 8), "vec25", None),
        ("dispdone_a", 0x80DDA, None, None,
         {"D300_DISP_DONE_IRQ": "1", "D300_DISP_DONE_LOG": "1"}),
    ]
    res = {}
    with ThreadPoolExecutor(max_workers=5) as ex:
        futs = {lbl: ex.submit(_one, lbl, pc, stw, inj, exa)
                for lbl, pc, stw, inj, exa in jobs}
        for lbl, fut in futs.items():
            res[lbl] = fut.result()

    d0 = all(r["phase"] == "spi" and r["error"] is None for r in res.values())
    rep.check("动态 D0：5 个 90 s 运行全部 phase=spi、error=None（并发 5；g4b+D582 且剔除 setflg-on-pc/id/bits）",
              d0, {k: [v["phase"], v["error"], v["b_count"]] for k, v in res.items()})
    out["d0_runs"] = {k: {kk: v[kk] for kk in ("phase", "error", "b_count")}
                      for k, v in res.items()}

    e560 = res["base_stw560"]["stw"]
    d1 = (len(res["base_stw560"]["hits"]) == 0
          and [(e["pc"], e["addr"], e["old"], e["new"]) for e in e560]
          == [(0xA822E, 0x560, 0, 0x80), (0xA8234, 0x561, 0, 0x00)])
    rep.check("动态 D1：baseline reglog 0x80DDA=0；stw [0x560..0x561] 仅两条写：0xA822E 写 "
              "[0x560]=0x80、0xA8234 写 [0x561]=0x00，无 bit4(0x10) 置位",
              d1, {"hits": len(res["base_stw560"]["hits"]),
                   "stw": [(hex(e["pc"]), hex(e["addr"]), hex(e["old"]), hex(e["new"])) for e in e560]})
    out["d1_base_stw560"] = {"hits": len(res["base_stw560"]["hits"]), "stw": e560}

    e4 = res["base_stw4561c"]["stw"]
    vals = {(e["pc"], e["addr"], e["old"], e["new"]) for e in e4}
    d2 = (len(res["base_stw4561c"]["hits"]) == 0
          and (0xA6FE0, 0x4561F, 0, 0x10) in vals
          and (0xA7A82, 0x45622, 0, 0x01) in vals
          and (0xA7A8E, 0x45623, 0, 0x07) in vals
          and all(not (e["addr"] == 0x4561D and e["new"] != 0) for e in e4))
    rep.check("动态 D2：baseline reglog 0x80DDA=0；stw [0x4561C..+8] 仅 Task6 初始化字段"
              "（0xA6FE0→[0x4561F]=0x10、0xA7A82→[0x45622]=1、0xA7A8E→[0x45623]=7），"
              "无 [0x4561D] 写、无 vec25 消费动作",
              d2, {"hits": len(res["base_stw4561c"]["hits"]), "n": len(e4)})
    out["d2_base_stw4561c"] = {"hits": len(res["base_stw4561c"]["hits"]), "events": len(e4)}

    e560x = res["x25_stw560"]["stw"]
    d3 = (len(res["x25_stw560"]["hits"]) == 1
          and [(e["pc"], e["addr"], e["old"], e["new"]) for e in e560x]
          == [(0xA822E, 0x560, 0, 0x80), (0xA8234, 0x561, 0, 0x00)])
    rep.check("动态 D3：D300_TIMER2_VEC=0x25 单次注入下 0x80DDA=1；stw [0x560] 与 baseline 完全一致"
              "（0xA93AE 以 0x80&0xEF=0x80 写回不改值），说明 vec25 入口消费 [0x560] 但不制造 bit4",
              d3, {"hits": len(res["x25_stw560"]["hits"]),
                   "stw": [(hex(e["pc"]), hex(e["addr"]), hex(e["old"]), hex(e["new"])) for e in e560x]})
    out["d3_x25_stw560"] = {"hits": len(res["x25_stw560"]["hits"]), "stw": e560x}

    ex4 = res["x25_stw4561c"]["stw"]
    base_keys = {(e["pc"], e["addr"], e["old"], e["new"]) for e in e4}
    x_keys = {(e["pc"], e["addr"], e["old"], e["new"]) for e in ex4}
    added = sorted(x_keys - base_keys)
    expect_added = sorted([
        (0xA829C, 0x4561D, 0, 0x10),
        (0xA82C4, 0x4561D, 0x10, 0),
        (0xA9982, 0x4561F, 0x10, 0x10),
    ])
    d4 = (len(res["x25_stw4561c"]["hits"]) == 1
          and base_keys.issubset(x_keys) and added == expect_added)
    rep.check("动态 D4：vec25 注入后 stw [0x4561C..+8] 在 baseline 13 条初始化写之外恰新增 3 条消费写："
              "0xA829C [0x4561D] 0→0x10、0xA82C4 [0x4561D] 0x10→0、0xA9982 [0x4561F] 0x10→0x10",
              d4, {"hits": len(res["x25_stw4561c"]["hits"]),
                   "added": [(hex(a), hex(b), hex(c), hex(d)) for a, b, c, d in added]})
    out["d4_x25_stw4561c"] = {"hits": len(res["x25_stw4561c"]["hits"]),
                              "added": [[hex(a), hex(b), hex(c), hex(d)] for a, b, c, d in added]}

    d5 = (len(res["dispdone_a"]["hits"]) == 0 and res["dispdone_a"]["disp_lines"] == 0
          and res["dispdone_a"]["phase"] == "spi")
    rep.check("动态 D5：A 侧显式 D300_DISP_DONE_IRQ=1 + D300_DISP_DONE_LOG=1 运行 90 s：0x80DDA=0，"
              "FR-DISPDONE/vec=0x25/0x27 日志 0 行 → B 侧显示完成模型不为 A 产生 vec25",
              d5, {"hits": len(res["dispdone_a"]["hits"]),
                   "disp_lines": res["dispdone_a"]["disp_lines"],
                   "phase": res["dispdone_a"]["phase"]})
    out["d5_dispdone_on_a"] = {"hits": len(res["dispdone_a"]["hits"]),
                               "disp_lines": res["dispdone_a"]["disp_lines"]}
    out["runs"] = {k: {"phase": v["phase"], "error": v["error"], "b_count": v["b_count"],
                       "nhits": len(v["hits"]), "nstw": len(v["stw"])}
                   for k, v in res.items()}


def main():
    rep = Reporter()
    out = {"round": 166, "title": "A vec25 source identity (ICR/queue/B-side dispdone)",
           "runtime_s": RUNTIME}
    print("R166 static checks")
    static_checks(rep, out)
    print("R166 dynamic checks")
    dynamic_checks(rep, out)
    total = rep.passed + rep.failed
    ok = rep.failed == 0 and rep.passed == 13
    rep.check(f"汇总：Round 166 静态 7 + 动态 6 = 13 项检查全部执行且 0 FAIL（实得 {rep.passed} PASS / "
              f"{rep.failed} FAIL，总 {total}）", ok, {"passed": rep.passed, "failed": rep.failed})
    out["passed"] = rep.passed
    out["failed"] = rep.failed
    out["checks"] = rep.records
    out["summary"] = f"round166: {rep.passed} PASS / {rep.failed} FAIL"
    ART.mkdir(parents=True, exist_ok=True)
    JSON_OUT.write_text(json.dumps(out, ensure_ascii=False, indent=1))
    print(out["summary"], "->", JSON_OUT)
    return 0 if rep.failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())