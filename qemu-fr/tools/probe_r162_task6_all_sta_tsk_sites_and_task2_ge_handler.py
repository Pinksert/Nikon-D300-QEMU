#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 162: A 侧 Task6 全部 sys_sta_tsk(6,*) 启动点审计——全镜像 10 处（stacd=0/1/2/3/4）中，
  stacd=1 仅 0x822A2/0x8A850，stacd=2 仅 0x816D2/0x81AB2/0x8A87E。R161 已证 0x822A2 由 Task1
  启动定时回调链发出并占据 Task6，使 0x816D2 返回 E_OBJ；本轮补清剩下一处 Task1 后备点 0x81AB2
  （被 [0x45571] bit7 门控，自然 Path B 在 0x816D8 已置 1）与 Task2 命令表项 "GE"(index 14) 的
  0x8A838 顺序启动 handler（0x8A850 stacd=1 → wait flag4 0x2000 → 0x8A87E stacd=2）。
静态 7 + 动态 7（D0..D6）+ 汇总 1；90 s、20 运行（19 reglog + 1 stw），并发 6。
沿用 R154/R159 g4b 配置（D300_A_D582=1）并剔除 setflg-on-pc/id/bits；诊断组保留
setflg-on-pc=0x81720；不改默认 env/模型。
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
ART = REPO / "results/analysis/artifacts/r162_task6_all_sta_tsk_sites_and_task2_ge_handler"
JSON_OUT = ART / "r162_task6_all_sta_tsk_sites_and_task2_ge_handler.json"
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


def _one(label, pc, stw=None, keep_setflg=False):
    wb = dict(p147.ZERO_W_B)
    wb.update(p154.TICK_ENV)
    wa = dict(p147.ZERO_W_A)
    wa["D300_A_D582"] = "1"
    raw_ag = p154._a_globals(pc, "g4b")
    ag = []
    if keep_setflg:
        ag = list(raw_ag)
    else:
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
    pcs = sorted(by_pc)

    def is_i(pc, mn, **kw):
        if pc not in by_pc:
            return False
        m, f, _ = by_pc[pc]
        return m == mn and all(f.get(k) == v for k, v in kw.items())

    def t(pc):
        m, f, sz = by_pc[pc]
        return p129.rel_target(pc, sz, f)

    def word(va):
        return struct.unpack_from(">I", fw, va - 0x80000)[0]

    s1 = (word(0xFE020) == 0x8133A and word(0xFE03C) == 0x89632
          and word(0xFE0AC) == 0xA6A30)
    rep.check("静态 S1：A 侧任务表 0xFE020 Task1=0x8133A、0xFE03C Task2=0x89632、"
              "0xFE0AC Task6=0xA6A30（记录步长 0x1C）",
              s1, {"task1": hex(word(0xFE020)), "task2": hex(word(0xFE03C)),
                   "task6": hex(word(0xFE0AC))})
    out["s1_task_table"] = {"task1": hex(word(0xFE020)), "task2": hex(word(0xFE03C)),
                            "task6": hex(word(0xFE0AC))}

    def last_ldi8(pc, reg):
        i = pcs.index(pc)
        for j in range(i - 1, max(-1, i - 14), -1):
            p = pcs[j]
            mn, f, _ = by_pc[p]
            if mn in ("extsb", "extub", "extuh"):
                continue
            if f.get("ri") == reg:
                if mn == "ldi:8":
                    return f.get("i8")
                return None
        return None

    st_sites = []
    for pc in pcs:
        mn, f, _ = by_pc[pc]
        if mn == "int" and f.get("u8") == 64:
            r4 = last_ldi8(pc, 4)
            r5 = last_ldi8(pc, 5)
            r12 = last_ldi8(pc, 12)
            if r4 == 6 and r12 == 0xE9 and r5 is not None:
                st_sites.append((pc, r5))
    st1 = [pc for pc, v in st_sites if v == 1]
    st2 = [pc for pc, v in st_sites if v == 2]
    expect = [
        (0x816D2, 2), (0x81AB2, 2), (0x81C7C, 3), (0x8211C, 4), (0x822A2, 1),
        (0x8811E, 3), (0x8814C, 4), (0x8A850, 1), (0x8A87E, 2), (0xA972A, 0),
    ]
    s2 = (st1 == [0x822A2, 0x8A850] and st2 == [0x816D2, 0x81AB2, 0x8A87E]
          and sorted(st_sites) == expect)
    rep.check("静态 S2：全镜像 sys_sta_tsk(6,*) 恰 10 处——stacd=1 仅 0x822A2/0x8A850，"
              "stacd=2 仅 0x816D2/0x81AB2/0x8A87E；其余 stacd=0/3/4 五处",
              s2, {"stacd1": [hex(x) for x in st1], "stacd2": [hex(x) for x in st2],
                   "all": [[hex(p), v] for p, v in sorted(st_sites)]})
    out["s2_task6_sta_tsk_sites"] = {
        "stacd1": [hex(x) for x in st1], "stacd2": [hex(x) for x in st2],
        "all": [[hex(p), v] for p, v in sorted(st_sites)],
    }

    s3 = (
        is_i(0x81406, "ldi:20", ri=8, i20=0x3F0EA)
        and is_i(0x816A4, "mov", rj=8, ri=0)
        and is_i(0x816A6, "add", u4=1, ri=0)
        and is_i(0x816A8, "btstl", u4=4, ri=0)
        and is_i(0x816AA, "beq") and t(0x816AA) == 0x816BC
        and is_i(0x816AC, "ldi:20", ri=0, i20=0x3F411)
        and is_i(0x816B0, "btsth", u4=1, ri=0)
        and is_i(0x816B2, "bne") and t(0x816B2) == 0x816BC
        and is_i(0x816B4, "ldi:20", ri=0, i20=0x45571)
        and is_i(0x816B8, "bandh", u4=7, ri=0)
        and is_i(0x816BA, "bra") and t(0x816BA) == 0x816DA
        and is_i(0x816BC, "ldi:8", ri=4, i8=4)
        and is_i(0x816BE, "ldi:32", ri=5, i32=0xFFFFF7FF)
        and is_i(0x816C4, "ldi:8", ri=12, i8=0xD1)
        and is_i(0x816C6, "extsb")
        and is_i(0x816C8, "int", u8=0x40)
        and is_i(0x816CA, "ldi:8", ri=4, i8=6)
        and is_i(0x816CC, "ldi:8", ri=5, i8=2)
        and is_i(0x816CE, "ldi:8", ri=12, i8=0xE9)
        and is_i(0x816D0, "extsb")
        and is_i(0x816D2, "int", u8=0x40)
        and is_i(0x816D4, "ldi:20", ri=0, i20=0x45571)
        and is_i(0x816D8, "borh", u4=8, ri=0)
    )
    rep.check("静态 S3：Task1 0x81400 的 0x816A4..0x816D8 双分支——[0x3F0EB] bit3=0 或 "
              "[0x3F411] bit0=1 走 Path B：clr_flg(4,~0x800)→sta_tsk(6,2)@0x816D2→"
              "[0x45571] borh #8@0x816D8；否则 bandh #7 跳过 0x816D2/0x816D8",
              s3, {"branch_false": "0x816BC..0x816D8", "skip": "0x816B4..0x816DA"})
    out["s3_path_b"] = {"ok": bool(s3)}

    ref45571 = [pc for pc in pcs if by_pc[pc][1].get("i20") == 0x45571
                or by_pc[pc][1].get("i32") == 0x45571]
    s4 = (
        ref45571 == [0x816B4, 0x816D4, 0x8170A, 0x81A36]
        and is_i(0x8170A, "ldi:20", ri=0, i20=0x45571)
        and is_i(0x8170E, "btsth", u4=8, ri=0)
        and is_i(0x81710, "beq") and t(0x81710) == 0x81724
        and is_i(0x81A36, "ldi:20", ri=10, i20=0x45571)
        and is_i(0x81A98, "btsth", u4=8, ri=10)
        and is_i(0x81A9A, "bne") and t(0x81A9A) == 0x81AC8
        and is_i(0x81AC6, "borh", u4=8, ri=10)
    )
    rep.check("静态 S4：全镜像仅 4 条指令引用 [0x45571]（0x816B4/0x816D4/0x8170A/0x81A36）；"
              "唯一置 bit7 写者 0x816D8 borh #8，唯一清零/掩码 0x816B8 bandh #7；"
              "0x81A98 btsth #8 置位时 bne 0x81AC8 跳过 0x81AB2",
              s4, {"refs": [hex(x) for x in ref45571]})
    out["s4_45571_refs"] = [hex(x) for x in ref45571]

    s5 = (
        is_i(0x81366, "btstl", u4=4, ri=0)
        and is_i(0x81368, "bne") and t(0x81368) == 0x81374
        and is_i(0x8136A, "call") and t(0x8136A) == 0x818C4
        and is_i(0x8136C, "call") and t(0x8136C) == 0x8199A
        and is_i(0x8136E, "call:d") and t(0x8136E) == 0x819EA
        and is_i(0x81370, "ldi:8", ri=4, i8=0)
        and is_i(0x81372, "bra") and t(0x81372) == 0x81378
        and is_i(0x81374, "call:d") and t(0x81374) == 0x81A2C
        and is_i(0x81376, "ldi:8", ri=8, i8=1)
        and is_i(0x81378, "cmp", u4=1, ri=8)
        and is_i(0x81A2C, "stm1")
        and is_i(0x81A30, "enter")
        and is_i(0x81A32, "ldi:20", ri=9, i20=0x3F0EA)
        and is_i(0x81A36, "ldi:20", ri=10, i20=0x45571)
        and is_i(0x81A42, "ldi:20", ri=12, i20=0x3F410)
        and is_i(0x81A46, "stb")
        and is_i(0x81A4E, "ldi:8", ri=5, i8=9)
        and is_i(0x81A50, "ldi:20", ri=6, i20=0x100)
        and is_i(0x81A54, "ldi:8", ri=7, i8=2)
        and is_i(0x81A56, "ldi:8", ri=12, i8=0xD2)
        and is_i(0x81A5A, "int", u8=0x40)
        and is_i(0x81A7A, "ldi:8", ri=5, i8=9)
        and is_i(0x81A7C, "ldi:20", ri=6, i20=0x100)
        and is_i(0x81A80, "ldi:8", ri=7, i8=2)
        and is_i(0x81A82, "ldi:8", ri=12, i8=0xD2)
        and is_i(0x81A86, "int", u8=0x40)
        and is_i(0x81A98, "btsth", u4=8, ri=10)
        and is_i(0x81A9A, "bne") and t(0x81A9A) == 0x81AC8
        and is_i(0x81A9C, "ldi:8", ri=4, i8=4)
        and is_i(0x81A9E, "ldi:32", ri=5, i32=0xFFFFF7FF)
        and is_i(0x81AA4, "ldi:8", ri=12, i8=0xD1)
        and is_i(0x81AA8, "int", u8=0x40)
        and is_i(0x81AAA, "ldi:8", ri=4, i8=6)
        and is_i(0x81AAC, "ldi:8", ri=5, i8=2)
        and is_i(0x81AAE, "ldi:8", ri=12, i8=0xE9)
        and is_i(0x81AB2, "int", u8=0x40)
        and is_i(0x81AB8, "ldi:20", ri=6, i20=0x800)
        and is_i(0x81ABC, "ldi:8", ri=7, i8=2)
        and is_i(0x81ABE, "ldi:8", ri=12, i8=0xD2)
        and is_i(0x81AC2, "int", u8=0x40)
        and is_i(0x81AC6, "borh", u4=8, ri=10)
    )
    rep.check("静态 S5：Task1 主流程 0x81374 call:d 0x81A2C；0x81A2C 内先两次 "
              "wai_flg(9,0x100,2)，再 0x81A98 btsth #8([0x45571])；bit7=0 时才走 "
              "clr_flg(4,~0x800)→sta_tsk(6,2)@0x81AB2→wai_flg(4,0x800,2)@0x81AC2→borh #8@0x81AC6",
              s5, {"call": "0x81374->0x81A2C", "gate": "0x81A98/0x81A9A->0x81AC8"})
    out["s5_81a2c_path"] = {"ok": bool(s5)}

    rec_va = 0xE3C5C + 14 * 0xC
    s6 = (
        word(rec_va) == 0x47450000 and word(rec_va + 4) == 0x8A838
        and word(rec_va + 8) == 0
        and is_i(0x89632, "stm1")
        and is_i(0x89652, "call") and t(0x89652) == 0x898AA
        and is_i(0x898AA, "ldi:20", ri=12, i20=0x3FE66)
        and is_i(0x898B0, "ldub")
        and is_i(0x898B2, "ldi:8", ri=1, i8=12)
        and is_i(0x898B4, "mul")
        and is_i(0x898B6, "ldi:20", ri=12, i20=0xE3C5C)
        and is_i(0x898BC, "add")
        and is_i(0x898C0, "lduh")
        and is_i(0x898C4, "ld")
        and is_i(0x898C6, "call", ri=0)
    )
    rep.check("静态 S6：Task2 入口 0x89632→0x89652 call 0x898AA；分发器用字节 [0x3FE66]×12+"
              "0xE3C5C 查 12 B 表项并 call [entry+4]；表项 14(0xE3D04) code=0x4745(\"GE\") "
              "pointer=0x8A838",
              s6, {"entry14": hex(rec_va), "code": hex(word(rec_va)),
                   "ptr": hex(word(rec_va + 4))})
    out["s6_task2_table"] = {"entry_va": hex(rec_va), "code": hex(word(rec_va)),
                             "ptr": hex(word(rec_va + 4))}

    s7 = (
        is_i(0x8A838, "enter")
        and is_i(0x8A83A, "ldi:8", ri=4, i8=4)
        and is_i(0x8A83C, "ldi:32", ri=5, i32=0xFFFFDFFF)
        and is_i(0x8A842, "ldi:8", ri=12, i8=0xD1)
        and is_i(0x8A846, "int", u8=0x40)
        and is_i(0x8A848, "ldi:8", ri=4, i8=6)
        and is_i(0x8A84A, "ldi:8", ri=5, i8=1)
        and is_i(0x8A84C, "ldi:8", ri=12, i8=0xE9)
        and is_i(0x8A850, "int", u8=0x40)
        and is_i(0x8A85A, "ldi:20", ri=6, i20=0x2000)
        and is_i(0x8A85E, "ldi:8", ri=7, i8=2)
        and is_i(0x8A860, "ldi:8", ri=12, i8=0xD2)
        and is_i(0x8A864, "int", u8=0x40)
        and is_i(0x8A868, "ldi:8", ri=4, i8=4)
        and is_i(0x8A86A, "ldi:32", ri=5, i32=0xFFFFDFFF)
        and is_i(0x8A870, "ldi:8", ri=12, i8=0xD1)
        and is_i(0x8A874, "int", u8=0x40)
        and is_i(0x8A876, "ldi:8", ri=4, i8=6)
        and is_i(0x8A878, "ldi:8", ri=5, i8=2)
        and is_i(0x8A87A, "ldi:8", ri=12, i8=0xE9)
        and is_i(0x8A87E, "int", u8=0x40)
        and is_i(0x8A884, "ldi:20", ri=6, i20=0x2000)
        and is_i(0x8A888, "ldi:8", ri=7, i8=2)
        and is_i(0x8A88A, "ldi:8", ri=12, i8=0xD2)
        and is_i(0x8A88E, "int", u8=0x40)
        and is_i(0x8A892, "ldi:20", ri=0, i20=0x3FE6A)
        and is_i(0x8A896, "borl", u4=1, ri=0)
        and is_i(0x8A89A, "ret")
    )
    rep.check("静态 S7：Task2 \"GE\" handler 0x8A838 是完整顺序启动器——"
              "clr_flg(4,~0x2000)→sta_tsk(6,1)@0x8A850→wai_flg(4,0x2000,2)@0x8A864→"
              "clr_flg(4,~0x2000)→sta_tsk(6,2)@0x8A87E→wai_flg(4,0x2000,2)@0x8A88E→"
              "置 [0x3FE6A] bit0",
              s7, {"seq": ["0x8A850", "0x8A864", "0x8A87E", "0x8A88E"]})
    out["s7_ge_handler"] = {"ok": bool(s7)}


def dynamic_checks(rep, out):
    base_pcs = [
        ("b_816D2", 0x816D2), ("b_81AB2", 0x81AB2), ("b_81C7C", 0x81C7C),
        ("b_8211C", 0x8211C), ("b_822A2", 0x822A2), ("b_8811E", 0x8811E),
        ("b_8814C", 0x8814C), ("b_8A850", 0x8A850), ("b_8A87E", 0x8A87E),
        ("b_A972A", 0xA972A), ("b_816D8", 0x816D8), ("b_89632", 0x89632),
        ("b_8A838", 0x8A838),
    ]
    diag_pcs = [
        ("d_8136A", 0x8136A), ("d_818C4", 0x818C4), ("d_8196E", 0x8196E),
        ("d_81374", 0x81374), ("d_81A2C", 0x81A2C), ("d_81AB2", 0x81AB2),
    ]
    jobs = [(lab, pc, None, False) for lab, pc in base_pcs]
    jobs.append(("b_stw45571", 0, (0x45571, 1), False))
    jobs += [(lab, pc, None, True) for lab, pc in diag_pcs]

    results = {}
    with ThreadPoolExecutor(max_workers=6) as ex:
        futs = {ex.submit(_one, lab, pc, stw, keep): lab for lab, pc, stw, keep in jobs}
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
                               if k in (4, 5, 6, 7, 8, 10, 12)}} for h in r["hits"][:3]],
            "stw": [{"pc": hex(e["pc"]), "addr": hex(e["addr"]), "size": e["size"],
                     "old": hex(e["old"]), "new": hex(e["new"]), "steps": e["steps"]}
                    for e in r["stw"] if e["new"] != 0 or e["old"] != 0][:80],
        }
    out["runs"] = trim

    def cnt(lab):
        return len(results[lab]["hits"])

    bad = [lab for lab, _, _, _ in jobs
           if results[lab]["phase"] != "spi" or results[lab]["error"] is not None]
    rep.check("动态 D0：20 个 90 s 运行（13 baseline reglog + 1 stw + 6 诊断 reglog，并发 6）"
              "全部 phase=spi、error=None（未改默认 env/模型）",
              not bad, {"bad": bad})

    base_cnt = {lab: cnt(lab) for lab, _ in base_pcs if lab.startswith("b_") and lab not in
                ("b_816D8", "b_89632", "b_8A838")}
    exp_base = {lab: 0 for lab in base_cnt}
    exp_base["b_816D2"] = 1
    exp_base["b_822A2"] = 1
    d1 = (base_cnt == exp_base)
    rep.check("动态 D1：baseline 90 s 中 10 处 sta_tsk(6,*) 仅 0x816D2=1、0x822A2=1；"
              "其余 8 处全 0（含 0x81AB2/0x8A850/0x8A87E 与 stacd=0/3/4 五处）",
              d1, {"counts": base_cnt, "expected": exp_base})
    out["baseline_sta_tsk_counts"] = base_cnt

    r_816d2 = _hregs(results, "b_816D2")
    r_822a2 = _hregs(results, "b_822A2")
    d2 = (
        cnt("b_816D2") == 1 and r_816d2.get(4) == 6 and r_816d2.get(5) == 2
        and (r_816d2.get(12, 0) & 0xFF) == 0xE9
        and cnt("b_822A2") == 1 and r_822a2.get(4) == 6 and r_822a2.get(5) == 1
        and (r_822a2.get(12, 0) & 0xFF) == 0xE9
    )
    rep.check("动态 D2：baseline 命中 0x816D2/0x822A2 的寄存器均为 r4=6、r12 low=0xE9，"
              "r5 分别为 2/1 → 唯一实际发出的 stacd=2 与 stacd=1 调用确认",
              d2, {"816d2": {k: hex(v) for k, v in r_816d2.items()},
                   "822a2": {k: hex(v) for k, v in r_822a2.items()}})

    d3 = cnt("b_816D8") == 1 and cnt("b_89632") == 0 and cnt("b_8A838") == 0
    rep.check("动态 D3：baseline 中 0x816D8=1（Path B 执行 borh #8）；Task2 入口 0x89632=0、"
              "Task2 \"GE\" handler 0x8A838=0 → Task2 命令表路径在 90 s 内从未调度",
              d3, {"816D8": cnt("b_816D8"), "89632": cnt("b_89632"), "8A838": cnt("b_8A838")})

    ev = results["b_stw45571"]["stw"]
    setters = [e for e in ev if e["addr"] == 0x45571 and e["pc"] == 0x816D8
               and e["old"] == 0 and e["new"] == 0x80 and e["size"] == 1]
    after = [e for e in ev if setters and e["steps"] > setters[0]["steps"]
             and e["addr"] in (0x45570, 0x45571)]
    init_word = [e for e in ev if e["pc"] == 0x80518 and e["addr"] == 0x45570
                 and e["new"] == 0]
    d4 = len(setters) == 1 and not after and len(init_word) >= 1
    rep.check("动态 D4：stw [0x45571] 唯一置 0x80 写者为 0x816D8（old 0→new 0x80），"
              "此前 0x80518 对 [0x45570] 字清零，此后无任何清除写者 → bit7 保持 1",
              d4, {"events": ev, "setters": setters, "after": after,
                   "init_word": init_word})
    out["stw_45571_events"] = [
        {"pc": hex(e["pc"]), "addr": hex(e["addr"]), "size": e["size"],
         "old": hex(e["old"]), "new": hex(e["new"]), "steps": e["steps"]} for e in ev
    ]

    diag_cnt = {lab: cnt(lab) for lab, _ in diag_pcs}
    d5 = (diag_cnt["d_8136A"] == 1 and diag_cnt["d_818C4"] == 1
          and diag_cnt["d_8196E"] == 1)
    rep.check("动态 D5：诊断组 setflg-on-pc=0x81720 下 0x8136A=1、0x818C4=1、0x8196E=1 → "
              "Task1 越过 G4b 后确实进入 0x818C4，并在其中第二次 0x8C712 等待处（0x8196E）阻塞",
              d5, {"counts": diag_cnt})
    d6 = (diag_cnt["d_81374"] == 0 and diag_cnt["d_81A2C"] == 0
          and diag_cnt["d_81AB2"] == 0)
    rep.check("动态 D6：诊断组 0x81374=0、0x81A2C=0、0x81AB2=0 → 即便越过 G4b，"
              "Task1 仍卡在 0x818C4 内部，尚到不了 0x81A2C；其 0x81AB2 后备 sta_tsk(6,2) 无动态命中",
              d6, {"counts": diag_cnt})
    out["diag_counts"] = diag_cnt


def main():
    rep = Reporter()
    out = {}
    print("== Round 162 static checks ==")
    static_checks(rep, out)
    print("== Round 162 dynamic (g4b + D582；baseline 14 运行 + 诊断 6 运行；90 s；并发 6) ==")
    dynamic_checks(rep, out)
    before_summary = rep.passed
    rep.check("汇总：Round 162 静态 7 + 动态 7（D0..D6）= 14 项检查全部执行，且 0 FAIL",
              rep.failed == 0 and before_summary == 14, {"passed": rep.passed, "failed": rep.failed})
    out["checks"] = rep.records
    out["passed"] = rep.passed
    out["failed"] = rep.failed
    ART.mkdir(parents=True, exist_ok=True)
    JSON_OUT.write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"round162: {rep.passed} PASS / {rep.failed} FAIL -> {JSON_OUT}")
    return 0 if rep.failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())