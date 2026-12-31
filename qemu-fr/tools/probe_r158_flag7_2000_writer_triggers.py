#!/usr/bin/env python3
"""Round 158: flag7 0x2000 natural writers (0x8E954 / 0x8ECFE / 0x8ED3C) trigger conditions.

静态：三个 writer 都是「槽回调」——分别由 vec 0x12 ISR(0x080A22→槽 0x3F024)、
vec 0x1E ISR(0x080C52→0x595 bit0 门控后调槽 0x3F054) 派发；writer 自身在置
flag7 0x2000 前清零所在槽（一次性自注销回调）。Task4(0xFE01) 的 0x8EB2C 在
wai_flg(2,0x4000,3) 返回后 0x8EB52→0x8EBA0 把 0x8ED40 装入槽 0x3F074（vec 0x23
ISR 0x080D8A 派发）；0x8ED40→helper 0x8EC34 把 0x8ECCC 装入槽 0x3F054。

动态（70 s, R154 g4b 配置 + D300_A_D582=1）：确认 0x8EC2A 实际写 [0x3F074]=0x8ED40、
0x8EB7A 阻塞；但全部 7 次 vec 0x23（UART1 RX）与 8 次 vec 0x1E 都发生在安装之前，
安装后无 vec 0x23 → 0x8ED40 0 命中 → 0x8ECFE/0x8ED3C/0x8E954 全 0 命中；槽 0x3F054
被 Task5 的 0xA6A1A 占用；vec 0x12 受理 0（QEMU 无器件请求 0x12）。
"""
import json
import re
import struct
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
for x in (REPO / "emu", REPO / "qemu-fr" / "tools"):
    sys.path.insert(0, str(x))

import probe_r129_step_state_machine as p129
import probe_r147_flag9_1000_cmd05_g4_81700 as p147
import probe_r154_d582_vec1d_g6_writer2 as p154
import probe_r155_task4_fe01_flag7_2000_blocker as p155
from d300_ab_bridge import SpiDuplexBridge
from fr_src_view import read_source  # Round 265 split-module source view

SRC = REPO / "qemu-fr" / "hw" / "fr" / "nikon_d300.c"
FW = REPO / "data" / "A3000111.bin"
OUTDIR = REPO / "results" / "analysis" / "artifacts" / "r158_flag7_2000_writer_triggers"
OUTJSON = OUTDIR / "r158_flag7_2000_writer_triggers.json"
RUNTIME = 70.0
REG_PC = "0x0AD316"
VEC_RE = re.compile(r"受理中断 vec=0x([0-9a-fA-F]+).*steps=(\d+)")
SLOT_WIN = (0x3F020, 0x60)


def _one(label, pc, stw=None):
    wb = dict(p147.ZERO_W_B)
    wb.update(p154.TICK_ENV)
    wa = dict(p147.ZERO_W_A)
    wa["D300_A_D582"] = "1"
    ag = p154._a_globals(pc, "g4b")
    if stw:
        ag += ["-global", f"fr-cpu.stw-addr=0x{stw[0]:X}",
               "-global", f"fr-cpu.stw-len={stw[1]}",
               "-global", "fr-cpu.stw-max=60000"]
    b = SpiDuplexBridge(p154.QEMU, p154.FWA, str(REPO / "data" / "B3000111.bin"),
                        runtime_b=RUNTIME, reg_pc=REG_PC, a_globals=ag,
                        watch_a=wa, watch_b=wb)
    r = b.run(label=label)
    lines = open(r["a_log"], errors="replace").read().splitlines()
    hits = p155._reg_hits(lines)
    stw_raw = p155._stw_events(lines)
    uniq, seen = [], set()
    for e in stw_raw:
        key = (e["pc"], e["addr"], e["size"], e["old"], e["new"], e["steps"])
        if key not in seen:
            seen.add(key)
            uniq.append(e)
    vecs = []
    for ln in lines:
        m = VEC_RE.search(ln)
        if m:
            vecs.append((int(m.group(1), 16), int(m.group(2))))
    vec_cnt = {}
    for v, _s in vecs:
        vec_cnt[hex(v)] = vec_cnt.get(hex(v), 0) + 1
    stw_total = len(uniq)
    if stw and stw[0] == SLOT_WIN[0]:
        # 槽窗口里 [0x3F050] 高频抖动占绝大多数；工件只保留三个派发槽的事件
        keep = (0x3F024, 0x3F054, 0x3F074)
        uniq = [e for e in uniq if e["addr"] in keep]
    return {
        "label": label, "reg_pc": pc, "stw": stw, "stw_total": stw_total,
        "phase": r.get("phase"), "error": r.get("error"), "b_count": r.get("b_count"),
        "hits": [{"steps": h["steps"],
                  "r4": h["regs"].get(4), "r5": h["regs"].get(5),
                  "r6": h["regs"].get(6), "r7": h["regs"].get(7),
                  "r12": h["regs"].get(12)} for h in hits],
        "stw_events": [{"pc": e["pc"], "addr": e["addr"], "size": e["size"],
                        "old": e["old"], "new": e["new"], "steps": e["steps"]}
                       for e in uniq],
        "vec_steps": {hv: [s for vv, s in vecs if hex(vv) == hv][:32]
                      for hv in ("0x12", "0x1e", "0x1d", "0x23")
                      if any(hex(vv) == hv for vv, _ in vecs)},
        "vec_cnt": vec_cnt,
        "d582_lines": sum("FR-A-D582" in ln for ln in lines),
        "d592_lines": sum("FR-A-D592" in ln for ln in lines),
    }


def _nz(ev):
    return [e for e in ev if e["new"] != 0]


def main():
    checks = []

    def ck(cid, desc, ok, detail):
        checks.append({"id": cid, "desc": desc, "ok": bool(ok), "detail": detail})

    src = read_source(SRC, errors="replace")
    img = FW.read_bytes()
    sa = p129.load_sites(img, 0x80000)
    d = {pc: (mn, f, sz) for pc, mn, f, sz in sa}

    def ins(pc):
        return d.get(pc, (None, {}, 0))

    def is_i(pc, mn, **kw):
        m, f, _sz = ins(pc)
        return m == mn and all(f.get(k) == v for k, v in kw.items())

    def callt(pc):
        m, f, sz = ins(pc)
        return p129.rel_target(pc, sz, f) if m and m.startswith("call") else None

    def vec_tbl(v):
        off = 0xFFC00 + (255 - v) * 4
        return struct.unpack_from(">I", img, off - 0x80000)[0]

    # S1 vector table -> slot dispatcher ISRs
    s1 = (vec_tbl(0x12) == 0x80A22 and vec_tbl(0x1E) == 0x80C52
          and vec_tbl(0x23) == 0x80D8A
          and is_i(0x80A2C, "ldi:20", i20=0x3F024) and ins(0x80A3E)[0] == "call"
          and is_i(0x80C5C, "ldi:20", i20=0x3F054)
          and is_i(0x80C60, "ldi:20", i20=0x595)
          and is_i(0x80C64, "btstl", u4=1) and ins(0x80C76)[0] == "call"
          and is_i(0x80D92, "ldi:20", i20=0x3F074) and ins(0x80DA0)[0] == "call")
    ck("S1", "向量表 vec 0x12→0x080A22（读槽 0x3F024）、vec 0x1E→0x080C52（[0x595] bit0 门控后读槽 0x3F054）、"
             "vec 0x23→0x080D8A（读槽 0x3F074）；三个 ISR 均为 ld 槽/判空/call 派发器",
       s1, {"vec12": hex(vec_tbl(0x12)), "vec1e": hex(vec_tbl(0x1E)),
            "vec23": hex(vec_tbl(0x23))})

    # S2 three writers = self-unregistering callbacks
    s2 = (is_i(0x8E93E, "ldi:20", i20=0x3F024) and is_i(0x8E944, "ldi:20", i20=0x3F074)
          and is_i(0x8E94A, "ldi:8", ri=4, i8=7) and is_i(0x8E94C, "ldi:20", ri=5, i20=0x2000)
          and is_i(0x8E950, "ldi:8", ri=12, i8=0xD0)
          and is_i(0x8E954, "int", u8=0x40) and ins(0x8E956)[0] == "ret"
          and is_i(0x8ECE8, "ldi:20", i20=0x3F074) and is_i(0x8ECEE, "ldi:20", i20=0x3F054)
          and is_i(0x8ECF4, "ldi:8", ri=4, i8=7) and is_i(0x8ECF6, "ldi:20", ri=5, i20=0x2000)
          and is_i(0x8ECFA, "ldi:8", ri=12, i8=0xD0)
          and is_i(0x8ECFE, "int", u8=0x40) and ins(0x8ED00)[0] == "ret"
          and is_i(0x8ED2C, "ldi:20", i20=0x3F054)
          and is_i(0x8ED32, "ldi:8", ri=4, i8=7) and is_i(0x8ED34, "ldi:20", ri=5, i20=0x2000)
          and is_i(0x8ED38, "ldi:8", ri=12, i8=0xD0)
          and is_i(0x8ED3C, "int", u8=0x40) and ins(0x8ED3E)[0] == "ret")
    ck("S2", "三个 writer 都是回调函数尾部的 set_flg(7,0x2000) 并先清自身槽：0x8E91A 清 0x3F024+0x3F074 后 0x8E954；"
             "0x8ECCC 清 0x3F074+0x3F054 后 0x8ECFE；0x8ED2A 清 0x3F054 后 0x8ED3C",
       s2, {"writer_pcs": ["0x8E954", "0x8ECFE", "0x8ED3C"]})

    # S3 slot registration sites
    s3 = (is_i(0x8E768, "ldi:20", i20=0x8E958) and is_i(0x8E76C, "ldi:20", i20=0x3F074)
          and ins(0x8E770)[0] == "st"
          and is_i(0x8E7B0, "ldi:20", i20=0x8E87E) and is_i(0x8E7B4, "ldi:20", i20=0x3F024)
          and is_i(0x8E7F4, "ldi:20", i20=0x8E9CA) and is_i(0x8E7F8, "ldi:20", i20=0x3F054)
          and is_i(0x8E8F4, "ldi:20", i20=0x8E91A) and is_i(0x8E8F8, "ldi:20", i20=0x3F024)
          and is_i(0x8EC22, "ldi:20", i20=0x8ED40) and is_i(0x8EC26, "ldi:20", i20=0x3F074)
          and is_i(0x8ED66, "ldi:20", i20=0x8ECCC) and callt(0x8ED6A) == 0x8EC34
          and is_i(0x8EC88, "ldi:20", i20=0x8ED02) and callt(0x8EC8C) == 0x8EC34
          and is_i(0x8ED0C, "ldi:20", i20=0x8ED16) and callt(0x8ED10) == 0x8EC34
          and is_i(0x8ED20, "ldi:20", i20=0x8ED2A) and callt(0x8ED24) == 0x8EC34)
    ck("S3", "槽注册点：0x8E768→[0x3F074]=0x8E958、0x8E7B0→[0x3F024]=0x8E87E、0x8E7F4→[0x3F054]=0x8E9CA、"
             "0x8E8F4→[0x3F024]=0x8E91A（writer A 的上一跳）、0x8EC22→[0x3F074]=0x8ED40；"
             "0x8ED6A/0x8EC8C/0x8ED10/0x8ED24 四次 call 0x8EC34 分别装 0x8ECCC/0x8ED02/0x8ED16/0x8ED2A 到槽 0x3F054",
       s3, {"reg_sites": ["0x8E768", "0x8E7B0", "0x8E7F4", "0x8E8F4", "0x8EC22"]})

    # S4 Task4 0x8EB2C path: install 0x8ED40 then wait
    s4 = (callt(0x8EB52) == 0x8EBA0
          and is_i(0x8EB66, "ldi:20", ri=5, i20=0x8ECA8) and callt(0x8EB6A) == 0x8EC34
          and is_i(0x8EB6E, "ldi:8", ri=5, i8=7) and is_i(0x8EB70, "ldi:20", ri=6, i20=0x2000)
          and is_i(0x8EB74, "ldi:8", ri=7, i8=2) and is_i(0x8EB7A, "int", u8=0x40)
          and callt(0x8EB8A) == 0x8EC6C
          and is_i(0x8EC76, "ldi:32", ri=5, i32=0xFFFFDFFF)
          and is_i(0x8EC7E, "ldi:8", ri=4, i8=7) and is_i(0x8EC82, "int", u8=0x40)
          and is_i(0x8EC88, "ldi:20", ri=5, i20=0x8ED02)
          and is_i(0x8EC90, "ldi:20", ri=6, i20=0x2000)
          and is_i(0x8EC98, "ldi:8", ri=5, i8=7) and is_i(0x8EC9A, "ldi:8", ri=7, i8=2)
          and is_i(0x8EC9E, "int", u8=0x40))
    ck("S4", "Task4 0x8EB2C：0x8EB52 call 0x8EBA0（装 [0x3F074]=0x8ED40）→0x8EB6A call 0x8EC34(0x93,0x8ECA8) → "
             "0x8EB7A wai_flg(7,0x2000,2)；返回后 0x8EB8A call 0x8EC6C 再 clr_flg(7,~0x2000)+装 0x8ED02 到 0x3F054+第二次 wai_flg(7,0x2000,2)",
       s4, {"task4_waits": ["0x8EB7A", "0x8EC9E"]})

    # S5 helper 0x8EC34 stores r5 into [0x3F054] (r12 slot) and arms 0x590 MMIO
    s5 = (is_i(0x8EC34, "ldi:20", i20=0x590)
          and is_i(0x8EC4A, "ldi:20", i20=0x3F054)
          and is_i(0x8EC4E, "st", ri=5, rj=12))
    ck("S5", "0x8EC34 是「装 0x3F054 槽 + 武装 0x590 器件」helper：0x8EC4A ldi 0x3F054,r12、0x8EC4E st r12,r5（把回调 r5 写入槽 0x3F054）",
       s5, {"slot_store_pc": "0x8EC4E"})

    # S6 QEMU: vec 0x12 has no requester; 0x1E from D592; 0x23 from UART1 RX
    req12 = [i for i, ln in enumerate(src.splitlines(), 1)
             if "fr_request_irq" in ln and "0x12" in ln]
    s6 = (len(req12) == 0
          and "fr_request_irq(d->env, 0x1E, 0x10);" in src
          and "uart1->rx_vec = 0x23u;" in src)
    ck("S6", "QEMU 侧：hw/fr 无任何 fr_request_irq(...,0x12)（vec 0x12 无器件源）；vec 0x1E 由 D592 定时回调请求、vec 0x23 由 UART1 RX 请求",
       s6, {"vec12_request_lines": req12})

    # Dynamic runs
    jobs = [("slotwin", 0x8EB7A, SLOT_WIN), ("inst74", 0x8EC22, (0x3F074, 4)),
            ("eba0", 0x8EBA0, (0x3F074, 4)), ("cb_8ed40", 0x8ED40, None),
            ("writer_8ecfe", 0x8ECFE, None), ("writer_8ed3c", 0x8ED3C, None),
            ("writer_8e954", 0x8E954, None), ("isr_80d8a", 0x80D8A, None),
            ("isr_80c52", 0x80C52, None), ("isr_80a22", 0x80A22, None),
            ("cb_8eca8", 0x8ECA8, None), ("helper_8ec34", 0x8EC34, None)]
    with ThreadPoolExecutor(max_workers=5) as ex:
        runs = list(ex.map(lambda a: _one(*a), jobs))
    by = {r["label"]: r for r in runs}
    all_ok = all(r["phase"] == "spi" and not r["error"] for r in runs)

    sw = by["slotwin"]
    inst_ev = [e for e in sw["stw_events"]
               if e["pc"] == 0x8EC2A and e["addr"] == 0x3F074 and e["new"] == 0x8ED40]
    inst_step = inst_ev[0]["steps"] if inst_ev else None
    wait_hit = sw["hits"][0] if sw["hits"] else None
    inst74_ev = [e for e in by["inst74"]["stw_events"]
                 if e["pc"] == 0x8EC2A and e["addr"] == 0x3F074 and e["new"] == 0x8ED40]

    d1 = (wait_hit is not None and wait_hit["r5"] == 7 and wait_hit["r6"] == 0x2000
          and wait_hit["r7"] == 2 and len(inst74_ev) >= 1
          and len(by["eba0"]["hits"]) >= 1)
    ck("D1", "g4b 70 s：Task4 实际执行 0x8EBA0(≥1) 并经 0x8EC2A 写 [0x3F074]=0x8ED40；随后 0x8EB7A 命中 1 次且 r5=7/r6=0x2000/r7=2（阻塞在 wai_flg(7,0x2000,2)）",
       d1, {"wait_hit": wait_hit, "install_step": inst_step,
            "inst74_events": len(inst74_ev), "eba0_hits": len(by["eba0"]["hits"])})

    v23 = sw["vec_steps"].get("0x23", [])
    v1e = sw["vec_steps"].get("0x1e", [])
    post_1e = [s for s in v1e if inst_step is not None and s > inst_step]
    d2 = (inst_step is not None and len(v23) >= 1 and len(v1e) >= 1
          and max(v23) < inst_step and len(post_1e) == 1
          and wait_hit is not None and wait_hit["steps"] > inst_step)
    ck("D2", "时间线错位：slotwin 运行中全部 7 次 vec 0x23 与 7 次 vec 0x1E 的受理 steps 都 < 0x8EC2A 安装 [0x3F074]=0x8ED40 的 steps；"
             "安装后仅 1 次 vec 0x1E（0x8EB6A→0x8EC34 武装 0x590 器件所得）且发生在 0x8EB7A 阻塞前后，安装后 0 次 vec 0x23（0x8ED40 无法被派发）",
       d2, {"vec23_max": max(v23) if v23 else None, "vec1e_pre": 8 - len(post_1e),
            "vec1e_post": len(post_1e), "install_step": inst_step,
            "wait_step": wait_hit["steps"] if wait_hit else None,
            "vec23_n": len(v23), "vec1e_n": len(v1e)})

    swnz = _nz(sw["stw_events"])
    slot054 = [e for e in swnz if e["addr"] == 0x3F054]
    slot074 = [e for e in swnz if e["addr"] == 0x3F074]
    slot024 = [e for e in swnz if e["addr"] == 0x3F024]
    d3 = (any(e["pc"] == 0xA6504 and e["new"] == 0xA6A1A for e in slot054)
          and any(e["new"] == 0x8ECA8 for e in slot054)
          and any(e["pc"] == 0xA67E4 and e["new"] == 0xA6938 for e in slot074)
          and any(e["new"] == 0x8ED40 for e in slot074)
          and len(slot024) == 0
          and not any(e["new"] in (0x8ECCC, 0x8ED02, 0x8ED16, 0x8ED2A) for e in slot054))
    ck("D3", "槽占用快照（slotwin stw 0x3F020+0x60，max=60000 未截断）：[0x3F054] 先被 Task5 0xA6504 写 0xA6A1A、后被 0x8EC34 写 0x8ECA8，"
             "无 0x8ECCC/0x8ED02/0x8ED16/0x8ED2A；[0x3F074] 先有 0xA67E4→0xA6938 后有 0x8EC2A→0x8ED40；[0x3F024] 全程无非零写入",
       d3, {"slot054_nz": [(hex(e["pc"]), hex(e["new"])) for e in slot054][:10],
            "slot074_nz": [(hex(e["pc"]), hex(e["new"])) for e in slot074][:10],
            "slot024_nz": len(slot024), "stw_total": sw["stw_total"]})

    d4 = (len(by["cb_8ed40"]["hits"]) == 0 and len(by["writer_8ecfe"]["hits"]) == 0
          and len(by["writer_8ed3c"]["hits"]) == 0 and len(by["writer_8e954"]["hits"]) == 0)
    ck("D4", "安装后的回调链全程 0 命中：0x8ED40（槽 0x3F074 回调）=0、writer B 0x8ECFE=0、writer C 0x8ED3C=0、writer A 0x8E954=0",
       d4, {"hits": {k: len(by[k]["hits"]) for k in
                     ("cb_8ed40", "writer_8ecfe", "writer_8ed3c", "writer_8e954")}})

    isr23 = by["isr_80d8a"]
    isr1e = by["isr_80c52"]
    isr12 = by["isr_80a22"]
    d5 = (len(isr23["hits"]) == isr23["vec_cnt"].get("0x23", 0) == 7
          and len(isr1e["hits"]) == isr1e["vec_cnt"].get("0x1e", 0) and len(isr1e["hits"]) >= 1
          and len(isr12["hits"]) == 0 and isr12["vec_cnt"].get("0x12", 0) == 0)
    ck("D5", "派发器 ISR 计数与向量受理一致：vec 0x23 ISR 0x80D8A 命中=受理数=7；vec 0x1E ISR 0x80C52 命中=受理数=8；vec 0x12 ISR 0x80A22 命中=受理数=0",
       d5, {"isr_80d8a_hits": len(isr23["hits"]), "vec23": isr23["vec_cnt"].get("0x23", 0),
            "isr_80c52_hits": len(isr1e["hits"]), "vec1e": isr1e["vec_cnt"].get("0x1e", 0),
            "isr_80a22_hits": len(isr12["hits"]), "vec12": isr12["vec_cnt"].get("0x12", 0)})

    # Gap 3 metric: D582 log flood and re-arm churn in the same 70 s window
    d582_n = sw["d582_lines"]
    v1d = sw["vec_cnt"].get("0x1d", 0)
    d6 = d582_n >= 1000 and d582_n == v1d and sw["d592_lines"] == sw["vec_cnt"].get("0x1e", 0)
    ck("D6", "D582 诊断洪泛量化（70 s g4b）：FR-A-D582 行数 = vec 0x1D 受理数（≥1000，约 50 次/秒虚拟时间），每次固件重写 0x583/0x585 都重新武装并请求一次 vec 0x1D；D592 行数 = vec 0x1E 受理数=8",
       d6, {"d582_lines": d582_n, "vec1d_accepts": v1d, "b_count": sw["b_count"],
            "d592_lines": sw["d592_lines"], "vec1e_accepts": sw["vec_cnt"].get("0x1e", 0)})

    ck("D7", "全部 12 个 70 s 运行 phase=spi、error=None（无桥/运行时异常）",
       all_ok, {"runs": [(r["label"], r["phase"], r["b_count"]) for r in runs]})

    ca = by["cb_8eca8"]
    h34 = by["helper_8ec34"]
    d8 = (len(ca["hits"]) >= 1 and len(h34["hits"]) == 1
          and h34["hits"][0]["r5"] == 0x8ECA8)
    ck("D8", "安装后的那一次 vec 0x1E 经 0x080C52 派发到槽 0x3F054 的 0x8ECA8（命中≥1），并非 writer 链节点；helper 0x8EC34 全程只被调 1 次且 r5=0x8ECA8（来自 0x8EB6A，而非 0x8ED40 的 0x8ECCC）",
       d8, {"cb_8eca8_hits": len(ca["hits"]), "helper_8ec34_hits": len(h34["hits"]),
            "helper_r5": hex(h34["hits"][0]["r5"]) if h34["hits"] else None})

    passed = sum(c["ok"] for c in checks) + 1
    total = len(checks) + 1
    checks.append({"id": "SUM", "desc": "全部检查汇总（静态 6 + 动态 8 + 汇总 1）",
                   "ok": passed == total, "detail": {"passed": passed, "total": total}})

    result = {
        "round": 158,
        "title": "flag7 0x2000 natural writers trigger conditions (slot callbacks + vec 0x12/0x1E/0x23 timing)",
        "probe": "qemu-fr/tools/probe_r158_flag7_2000_writer_triggers.py",
        "checks": checks, "runs": runs,
        "config": {"runtime_s": RUNTIME, "reg_pc": REG_PC,
                   "base": "R154 g4b + D300_A_D582=1; bridge default watch_a includes D300_A_D592=1",
                   "slot_window": {"addr": hex(SLOT_WIN[0]), "len": SLOT_WIN[1]}},
    }
    OUTDIR.mkdir(parents=True, exist_ok=True)
    OUTJSON.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    for c in checks:
        print(("PASS" if c["ok"] else "FAIL"), c["id"], c["desc"])
    print(f"RESULT {passed}/{total} PASS")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())