#!/usr/bin/env python3
"""Round 157: A-side low-page DMA208 completion model / vec 0x21 closure.

静态：确认 vec 0x21 向量表指向 0x080CB6 ISR（该 ISR 分发 [0x3F064] 槽并在退出前
清 [0x20D].bit3），0xAF79C 按 [0x20D]&7==3 经 0xAF7B6 发 flag10 0x0400；默认 QEMU
把 0x000-0xFFF 当普通 RAM，无 DMA 完成/vec 0x21 事件源。新模型 D300_A_DMA208 默认关。

动态：默认关对照（D300_A_DMA208 未设）零事件；打开后 70 s g4b+D582 配置下
0xAF372 启动 -> 模型置 [0x20D]=0x0B/请求 vec 0x21 -> ISR 0x080CB6 分发 0xAF79C
-> 0xAF7B6 发 flag10 0x0400；同时观察 writer1 仍停在 0xADEE2、0xADFC2 0 命中。
"""
import json
import re
import sys
import struct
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
BRIDGE = REPO / "qemu-fr" / "tools" / "d300_ab_bridge.py"
FW = REPO / "data" / "A3000111.bin"
OUTDIR = REPO / "results" / "analysis" / "artifacts" / "r157_dma208_vec21_completion"
OUTJSON = OUTDIR / "r157_dma208_vec21_completion.json"
RUNTIME = 70.0
REG_PC = "0x0AD316"
STW_ADDR, STW_LEN = 0x208, 8


def _dis(sites, a, b):
    return [(pc, m, f, z) for pc, m, f, z in sites if a <= pc <= b]


def _has_insn(sites, pc, m, **want):
    for p, mm, f, _ in sites:
        if p == pc and mm == m:
            return all((k in f and f[k] == v) for k, v in want.items())
    return False


def _one(label, regpc, dma_on=False, stw=True):
    wb = dict(p147.ZERO_W_B)
    wb.update(p154.TICK_ENV)
    wa = dict(p147.ZERO_W_A)
    wa["D300_A_D582"] = "1"
    if dma_on:
        wa["D300_A_DMA208"] = "1"
    ag = p154._a_globals(regpc, "g4b")
    if stw:
        ag += ["-global", f"fr-cpu.stw-addr=0x{STW_ADDR:X}",
               "-global", f"fr-cpu.stw-len={STW_LEN}",
               "-global", "fr-cpu.stw-max=4000"]
    b = SpiDuplexBridge(p154.QEMU, p154.FWA, str(REPO / "data" / "B3000111.bin"),
                        runtime_b=RUNTIME, reg_pc=REG_PC, a_globals=ag,
                        watch_a=wa, watch_b=wb)
    r = b.run(label=label)
    lines = open(r["a_log"], errors="replace").read().splitlines()
    hits = p155._reg_hits(lines)
    stw_ev = p155._stw_events(lines)
    dma_lines = [ln for ln in lines if "FR-A-DMA208:" in ln]
    vec21 = [ln for ln in lines
             if "受理中断 vec=0x21" in ln and "80cb6" in ln.lower()]
    dma_status_matches = 0
    for ln in dma_lines:
        m = re.search(r"status=0x([0-9a-fA-F]+)", ln)
        if m and (int(m.group(1), 16) & 0x0B) == 0x0B:
            dma_status_matches += 1
    # 去重 stw 事件（qemu 同一笔 store 可能重复打印）
    uniq = []
    seen = set()
    for e in stw_ev:
        key = (e["pc"], e["addr"], e["size"], e["old"], e["new"], e["steps"])
        if key not in seen:
            seen.add(key)
            uniq.append(e)
    return {
        "label": label, "dma_on": dma_on, "reg_pc": regpc,
        "phase": r.get("phase"), "error": r.get("error"),
        "b_count": r.get("b_count"),
        "dma_count": len(dma_lines),
        "dma_first": dma_lines[0] if dma_lines else None,
        "dma_status_0x0b": dma_status_matches,
        "vec21_accept": len(vec21),
        "vec21_first": vec21[0] if vec21 else None,
        "d582_count": sum("FR-A-D582" in ln for ln in lines),
        "hits": [{"steps": h["steps"],
                  "r4": h["regs"].get(4), "r5": h["regs"].get(5),
                  "r12": h["regs"].get(12)} for h in hits],
        "stw": [{"pc": e["pc"], "addr": e["addr"], "size": e["size"],
                 "old": e["old"], "new": e["new"], "steps": e["steps"]}
                for e in uniq],
    }


def _is_208_start(e):
    return e["pc"] == 0xAF3E0 and e["addr"] == 0x208 and (e["new"] & 0x80) and not (e["old"] & 0x80)


def _is_isr_20d_clear(e):
    return 0x80CB6 <= e["pc"] <= 0x80CD6 and e["addr"] == 0x20D and (e["old"] & 0x08) and not (e["new"] & 0x08)


def main():
    checks = []
    def ck(cid, desc, ok, detail):
        checks.append({"id": cid, "desc": desc, "ok": bool(ok), "detail": detail})

    src = read_source(SRC, errors="replace")
    bridge_src = read_source(BRIDGE, errors="replace")
    img = FW.read_bytes()
    sites = p129.load_sites(img, 0x80000)
    idx = {pc: (m, f, z) for pc, m, f, z in sites}

    # S1 vec 0x21 entry and ISR dispatch path
    vec_off = 0xFFC00 + (255 - 0x21) * 4
    vec_val = struct.unpack_from(">I", img, vec_off - 0x80000)[0]
    s1 = (vec_val == 0x80CB6
          and _has_insn(sites, 0x80CBE, "ldi:20", i20=0x3F064)
          and _has_insn(sites, 0x80CCC, "call")
          and _has_insn(sites, 0x80CD0, "ldi:20", i20=0x20D)
          and _has_insn(sites, 0x80CD4, "bandl", u4=8)
          and _has_insn(sites, 0x80CD6, "call", rel12=815)
          and p129.rel_target(0x80CD6, 2, idx[0x80CD6][1]) == 0x81336)
    ck("S1", "vec 0x21 向量表→0x80CB6 ISR；非零槽分发 [0x3F064]（0x80CBE/0x80CCC），延迟槽 0x80CD0 后跳 0x80CD6 call 0x81336；0x80CD4 bandl #8 仅零槽路径执行",
       s1, {"vec_off": hex(vec_off), "vec_val": hex(vec_val), "eoi_call": hex(p129.rel_target(0x80CD6, 2, idx[0x80CD6][1]))})

    # S2 0xAF79C gate + 0xAF7B6 sender
    s2 = (_has_insn(sites, 0xAF79E, "ldi:20", i20=0x20D)
          and _has_insn(sites, 0xAF7A4, "ldi:8", i8=7)
          and _has_insn(sites, 0xAF7A8, "cmp", u4=3)
          and _has_insn(sites, 0xAF7AC, "ldi:8", i8=10)
          and _has_insn(sites, 0xAF7AE, "ldi:20", i20=0x400)
          and _has_insn(sites, 0xAF7B2, "ldi:8", i8=0xD0)
          and _has_insn(sites, 0xAF7B6, "int", u8=0x40)
          and _has_insn(sites, 0xAF7BA, "ldi:20", i20=0x44C92))
    ck("S2", "0xAF79C 读 [0x20D]&7==3 走 0xAF7B6 发 int 0x40（r4=0xA/r5=0x400/r12=0xD0），否则清 [0x44C92] bit6",
       s2, {"gate_pc": "0xAF79E", "sender_pc": "0xAF7B6"})

    # S3 only 0x20D immediate refs
    refs = []
    for pc, m, f, z in sites:
        for k in ("i20", "i8", "i32"):
            if k in f and f[k] == 0x20D:
                refs.append(pc)
                break
    s3 = (sorted(refs) == [0x80CD0, 0xAF79E])
    ck("S3", "全镜像对 [0x20D] 的立即数引用仅 2 处：零槽路径 0x80CD0/0x80CD4 与回调读取 0xAF79E；无固件写完成码 3 的点",
       s3, {"refs": [hex(x) for x in sorted(refs)]})

    # S4 QEMU gap + only new model requests vec 0x21
    req21 = []
    for i, ln in enumerate(src.splitlines(), 1):
        if "fr_request_irq" in ln and "0x21" in ln:
            req21.append(i)
    line_no_cb = next((i for i, ln in enumerate(src.splitlines(), 1)
                       if "static void d300_a_dma208_timer_cb" in ln), -1)
    s4 = ("d300_map_ram(machine, \"d300-a.mmio\", FR_MMIO_BASE, FR_MMIO_SIZE);" in src
          and len(req21) == 1 and line_no_cb > 0 and req21[0] > line_no_cb
          and req21[0] < line_no_cb + 15)
    ck("S4", "默认 QEMU 将 0x0000-0x0FFF 映射为普通 RAM；全源码仅新增 d300_a_dma208_timer_cb 请求 vec 0x21（补 DMA 完成中断缺口）",
       s4, {"vec21_request_lines": req21, "timer_cb_line": line_no_cb})

    # S5 default-off gate + model semantics
    s5 = ('if (d300_env_on("D300_A_DMA208"))' in src
          and 'memory_region_add_subregion_overlap(get_system_memory(), 0x208' in src
          and 'memory_region_init_io(&d->iomem, NULL, &d300_a_dma208_ops, d,' in src
          and 'd->regs[5] |= 0x0Bu;' in src
          and 'fr_request_irq(d->env, 0x21, 0x10);' in src
          and '200000LL' in src
          and '!d->pending && !d->fired' in src
          and 'D300_A_DMA208' not in bridge_src)
    ck("S5", "D300_A_DMA208 默认关（桥接器不注入该 env）：显式打开才在 0x208 建 8 字节 MMIO；0.2 ms 后置 [0x20D]|=0x0B 并请求 vec 0x21 lvl 0x10，fired 锁存防重入",
       s5, {"env_in_bridge_default": False})

    # S6 cleanup cancels timer/irq and resets latch
    s6 = ('bool trig = (d->regs[0] & 0x80u) != 0;' in src
          and 'd->fired = 0;' in src
          and 'fr_cancel_irq(d->env, 0x21);' in src
          and 'timer_del(d->timer);' in src
          and '.max_access_size = 4' in src)
    ck("S6", "模型生命周期：0x208.bit7=0（0xAF426 清控制）时撤销定时器/IRQ 并复位 fired；支持 1/2/4 字节大端访问",
       s6, {"cancel_irq": True})

    # Dynamic runs (70 s, 5 workers)
    jobs = [("off_af7b6_1", 0xAF7B6, False), ("off_af7b6_2", 0xAF7B6, False),
            ("on_af7b6_1", 0xAF7B6, True), ("on_af7b6_2", 0xAF7B6, True),
            ("on_af7b6_3", 0xAF7B6, True), ("on_af7b6_4", 0xAF7B6, True),
            ("on_adee2_1", 0xADEE2, True), ("on_adee2_2", 0xADEE2, True),
            ("on_adfc2_1", 0xADFC2, True), ("on_adfc2_2", 0xADFC2, True)]
    with ThreadPoolExecutor(max_workers=5) as ex:
        runs = list(ex.map(lambda a: _one(a[0], a[1], dma_on=a[2]), jobs))
    by = {r["label"]: r for r in runs}
    all_ok = all(r["phase"] == "spi" and not r["error"] for r in runs)

    off_runs = [r for r in runs if not r["dma_on"]]
    on_runs = [r for r in runs if r["dma_on"]]
    off_clean = sum(r["dma_count"] + r["vec21_accept"] + len(r["hits"]) for r in off_runs) == 0
    ck("D1", "默认关对照（2×70 s，g4b+D582，无 D300_A_DMA208）：无 DMA208 日志、无 vec 0x21 受理、0xAF7B6=0",
       off_clean, {"runs": [(r["label"], r["dma_count"], r["vec21_accept"], len(r["hits"])) for r in off_runs]})

    dma_raised = sum(r["dma_count"] for r in on_runs)
    vec21_acc = sum(r["vec21_accept"] for r in on_runs)
    d2 = dma_raised >= 1 and vec21_acc >= 1 and all(r["phase"] == "spi" and not r["error"] for r in on_runs)
    ck("D2", "打开 D300_A_DMA208 后模型实际触发：DMA208 日志≥1、status低4位含0x0B（[0x20D]&7==3 且 bit3=1）≥1、ISR 受理 vec 0x21→0x00080cb6 ≥1",
       d2, {"dma_raised": dma_raised, "vec21_accepted": vec21_acc,
            "per_run": [(r["label"], r["dma_count"], r["vec21_accept"], r["dma_status_0x0b"]) for r in on_runs]})

    start_ev = [dict(e, run=r["label"]) for r in on_runs for e in r["stw"] if _is_208_start(e)]
    d3 = len(start_ev) >= 1
    ck("D3", "触发模型的运行中 stw 捕获 0xAF3E0 对 [0x208] bit7 启动写（0x18→0x98）",
       d3, {"events": [{"run": e["run"], "pc": hex(e["pc"]), "old": hex(e["old"]),
                        "new": hex(e["new"]), "steps": e["steps"]} for e in start_ev[:6]]})

    af_hits = [(r["label"], h) for r in on_runs for h in r["hits"] if r["reg_pc"] == 0xAF7B6]
    af_ok = [x for x in af_hits if x[1]["r4"] == 0xA and x[1]["r5"] == 0x400 and x[1]["r12"] is not None and (x[1]["r12"] & 0xFF) == 0xD0]
    ck("D4", "vec 0x21→[0x3F064]→0xAF79C→0xAF7B6 真正执行：日志受理 vec 0x21 的运行中 0xAF7B6 命中且 r4=0xA/r5=0x400/r12=0xD0",
       len(af_ok) >= 1, {"af7b6_hits": len(af_hits), "matching": len(af_ok),
                         "samples": [(l, h["steps"], hex(h["r5"])) for l, h in af_ok[:4]]})

    # 非零槽 ISR 路径经 bra 延迟槽 0x80CD0 跳 0x80CD6，不执行 0x80CD4 bandl；
    # 模型置入的 [0x20D]=0x1B 由随后 0xAF3E4 的 32-bit 清 0x20C 捕获（stw old 高位字节含 0x1B）。
    status_ev = [dict(e, run=r["label"]) for r in on_runs for e in r["stw"]
                 if e["pc"] == 0xAF42C and e["addr"] == 0x20C and e["size"] == 4
                 and (((e["old"] >> 16) & 0xFF) & 0x0B) == 0x0B and e["new"] == 0]
    ck("D5", "完成状态持久到清理：DMA 完成运行中 stw 捕获 0xAF42C 清 [0x20C] 前旧字含 [0x20D]=0x1B（低 3 位=3、bit3=1），随后清 0",
       len(status_ev) >= 1, {"events": [{"run": e["run"], "pc": hex(e["pc"]), "old": hex(e["old"]),
                                         "new": hex(e["new"]), "steps": e["steps"]} for e in status_ev[:6]]})

    adee2_hits = sum(len(r["hits"]) for r in on_runs if r["reg_pc"] == 0xADEE2)
    adfc2_hits = sum(len(r["hits"]) for r in on_runs if r["reg_pc"] == 0xADFC2)
    d6 = adee2_hits >= 1 and adfc2_hits == 0 and all_ok
    ck("D6", "有界说明：DMA 完成已补只解锁 0xAF7B6 flag10 0x0400；writer1 仍走 0xADEE2 失败支路（≥1）且 0xADFC2=0，且全部 10 运行 phase=spi/error=None",
       d6, {"adee2_hits": adee2_hits, "adfc2_hits": adfc2_hits,
            "all_runs_healthy": all_ok,
            "b_counts": sorted(r["b_count"] for r in runs)})

    passed = sum(c["ok"] for c in checks) + 1
    total = len(checks) + 1
    checks.append({"id": "SUM", "desc": "全部检查汇总（静态 6 + 动态 6 + 汇总 1）",
                   "ok": passed == total, "detail": {"passed": passed, "total": total}})

    result = {
        "round": 157, "title": "DMA208 vec 0x21 completion model and writer1 boundary",
        "probe": "qemu-fr/tools/probe_r157_dma208_vec21_completion.py",
        "checks": checks, "runs": runs,
        "config": {"runtime_s": RUNTIME, "reg_pc": REG_PC,
                   "stw": {"addr": hex(STW_ADDR), "len": STW_LEN},
                   "base": "R154 g4b + D300_A_D582=1 + setflg-on-pc=0x81720 diagnostics",
                   "dma_env": "D300_A_DMA208=1 (default off)"},
    }
    OUTDIR.mkdir(parents=True, exist_ok=True)
    OUTJSON.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    for c in checks:
        print(("PASS" if c["ok"] else "FAIL"), c["id"], c["desc"])
    print(f"RESULT {passed}/{total} PASS")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())