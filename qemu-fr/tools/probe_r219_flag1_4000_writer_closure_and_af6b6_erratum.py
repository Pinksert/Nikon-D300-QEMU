#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 219（P1 §1，承接 R217）：Task 1 G6 `flag1 0x4000` 全镜像写者闭包与
R170「自然写者 `0xAF6B6`」归因勘误。

R217 证明 `/install` 链与 Task 1 G6 `0x8195E/0x820C4 wai_flg(1,0x4000,2)`
合流。本轮闭合 `flag1 0x4000` 的全部写者：

  * 全镜像仅 3 处 `sys_set_flg(1,0x4000)`（服务 `0xD0`）：
    `0xADFC2`（writer1 `0xADFB4 wai_flg(4,0x4,2)` 下游）、
    `0xAF6B6`（位于 `0xAF64C`）、`0xB6664`（位于 `0xB65E4`，
    门 `[0x458F0].bit7`）；纯底座 40 s 三者全 0 命中 → G6 等待对象饥饿。
  * **勘误 R170**：`0xAF64C` 唯一立即数/分支引用在 `0x8062E`，位于派发器
    `0x80588` 的 `btsth #0x8, r10`（掩码 `0x80`）门后；`r10` 由 `0x80596`
    装入常量指针 `0x3F404`，动态 20,920/20,920 次恒为 `0x3F404`，
    `0x3F404 & 0x80 = 0` → `0x8062E call 0xAF64C` 恒不执行，
    `0xAF6B6` 无法作为 `flag1 0x4000` 的自然写者。
  * 全镜像 `wai_flg(1,0x4000,2)` 恰 2 处：`0x8195E`/`0x820C4`（与 R217 一致）。

纯只读取证：不改 C/H/默认 env、不写自然 RAM、不伪造 IRQ/flag/poke、
不宣称自然打通，P1 仍 OPEN。

运行（须在支持 AF_UNIX 的 WSL/Linux Python 下）：
    python3 -u qemu-fr/tools/probe_r219_flag1_4000_writer_closure_and_af6b6_erratum.py
"""
import json
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
for extra in (REPO / "emu", REPO / "qemu-fr" / "tools"):
    if str(extra) not in sys.path:
        sys.path.insert(0, str(extra))

import fr_dis  # noqa: E402
import probe_r124_cmd05_payload_chain as p124  # noqa: E402
import probe_r147_flag9_1000_cmd05_g4_81700 as p147  # noqa: E402
import probe_r154_d582_vec1d_g6_writer2 as p154  # noqa: E402
import probe_r155_task4_fe01_flag7_2000_blocker as p155  # noqa: E402
import probe_r208_frtbe_ser560_chain as p208  # noqa: E402
import probe_r209_b1_bit6_external_latch_audit as p209  # noqa: E402
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402

FW = REPO / "data" / "A3000111.bin"
BASE = 0x80000
ART = REPO / "results" / "analysis" / "artifacts" / "r219_flag1_4000_writer_closure_and_af6b6_erratum"
OUT = ART / "r219_flag1_4000_writer_closure_and_af6b6_erratum.json"

SET_SITES = (0x0ADFC2, 0x0AF6B6, 0x0B6664)
WAI_SITES = (0x08195E, 0x0820C4)
DISPATCH = 0x080588
LOAD_R10 = 0x080596
BIT7_TEST = 0x08062A
CALL_AF64C = 0x08062E
FUNC_AF64C = 0x0AF64C
CONST_R10 = 0x0003F404
RUNTIME = 40.0


class Reporter:
    def __init__(self):
        self.checks = []
        self.info = []

    def check(self, name, ok, detail=""):
        ok = bool(ok)
        self.checks.append({"name": name, "ok": ok, "detail": str(detail)[:6000]})
        print("  [%s] %s%s" % ("PASS" if ok else "FAIL", name,
                              (" :: " + str(detail)[:300]) if not ok else ""), flush=True)
        return ok

    def note(self, key, detail):
        self.info.append({"key": key, "detail": str(detail)[:2000]})


def _disasm(lo, hi):
    fr_dis.ANNOTATE = True
    return [x.lower() for x in fr_dis.disasm_addr(FW.read_bytes(), lo, hi, BASE)]


def _has(lines, pc, needle):
    return any(x.startswith("%08x" % pc) and needle in x for x in lines)


def _svc_call_settings(idx, order):
    """扫描 int #0x40 服务点前 8 条立即数装载（set_flg r4/r5；wai_flg r5/r6/r7）。"""
    pos = {pc: i for i, pc in enumerate(order)}
    out = []
    for pc in order:
        m, v = idx[pc]
        if m == "int" and 0x40 in v.values():
            vals = {}
            for q in order[max(0, pos[pc] - 8):pos[pc] + 1]:
                mm, vv = idx[q]
                if mm.startswith("ldi") and "ri" in vv:
                    val = vv.get("i8", vv.get("i20"))
                    if val is not None:
                        vals[vv["ri"]] = val
            out.append((pc, vals))
    return out


def _r10_gate(r10):
    """纯函数：0x80616 `btsth #0x8,r10` 掩码 0x80 对 r10 的位测试。"""
    return (r10 & 0x80) != 0


def _run(label, runtime, reg_pcs, stw_addr, stw_len, frt=True, ser560=True,
         r10_sample_pc=None):
    wb = dict(p147.ZERO_W_B)
    wb.pop("D300_TIMER_TICK", None)
    wb.pop("D300_CF", None)
    wb["D300_B_TICK48"] = "1"
    wa = dict(p147.ZERO_W_A)
    wa.update({"D300_A_D582": "1", "D300_A_DMA208": "1",
               "D300_A_DMA208_DELAY_US": "20000"})
    if frt:
        wa.update({"D300_A_FRT_BE": "1", "D300_A_FRT_BE_LOG": "1",
                   "D300_A_FRT_BE_PERIOD_US": "1000"})
    if ser560:
        wa.update({"D300_A_SER560": "1", "D300_A_SER560_LOG": "1",
                   "D300_A_SER560_DELAY_US": "200"})
    ag = p208._clean_globals(reg_pcs[0])
    ag += ["-global", "fr-cpu.reglog-on-pc=0x%X" % reg_pcs[0],
           "-global", "fr-cpu.reglog-on-pc2=0x%X" % reg_pcs[1],
           "-global", "fr-cpu.reglog-on-pc3=0x%X" % reg_pcs[2],
           "-global", "fr-cpu.reglog-max=100000",
           "-global", "fr-cpu.stw-addr=0x%X" % stw_addr,
           "-global", "fr-cpu.stw-len=%d" % stw_len,
           "-global", "fr-cpu.stw-max=20000"]
    r = None
    for _ in range(2):
        b = SpiDuplexBridge(p154.QEMU, p154.FWA, str(REPO / "data" / "B3000111.bin"),
                            runtime_b=runtime, reg_pc="0x%X" % reg_pcs[0],
                            a_globals=ag, watch_a=wa, watch_b=wb)
        r = b.run(label=label)
        if (r.get("phase") == "spi" and r.get("error") is None
                and Path(r["a_log"]).is_file()):
            break
    lines = Path(r["a_log"]).read_text(encoding="utf-8", errors="replace").splitlines()
    regs, r10_vals = [], set()
    for line in lines:
        m = p124.REG_RE.search(line)
        if m:
            pc = int(m.group(1), 16)
            regs.append((pc, int(m.group(5))))
            if r10_sample_pc is not None and pc == r10_sample_pc:
                kv = {int(k): int(v, 16) for k, v in p124.REG_KV.findall(m.group(3))}
                r10_vals.add(hex(kv.get(10)))
    stw = sorted([e for e in p155._stw_events(lines)
                  if stw_addr <= e["addr"] < stw_addr + stw_len],
                 key=lambda e: e["steps"])
    return {"label": label, "phase": r.get("phase"), "error": r.get("error"),
            "b_count": r.get("b_count"),
            "frt_irq": [l for l in lines if "FR-A-FRTBE: vec" in l][:3],
            "reg_counts": {hex(p): sum(1 for pc, _ in regs if pc == p) for p in reg_pcs},
            "r10_vals": sorted(r10_vals),
            "r10_samples": len(r10_vals) and sum(1 for pc, _ in regs if pc == r10_sample_pc),
            "stw_vals": sorted({hex(e["new"]) for e in stw})[:16],
            "stw_sample": [{"addr": hex(e["addr"]), "new": hex(e["new"]),
                            "pc": hex(e["pc"]), "steps": e["steps"]} for e in stw[:8]]}


def static_checks(rep, out):
    print("== 静态：flag1 0x4000 写者/等待者闭包与 0xAF64C 常量地址门 ==", flush=True)
    data = FW.read_bytes()
    idx, order = p209._decode()
    svc = _svc_call_settings(idx, order)
    setters = [hex(pc) for pc, v in svc if v.get(12) == 0xD0 and v.get(4) == 1 and v.get(5) == 0x4000]
    waiters = [hex(pc) for pc, v in svc if v.get(12) == 0xD2 and v.get(5) == 1 and v.get(6) == 0x4000]
    out["static"] = {"setters": setters, "waiters": waiters}

    rep.check("静态 S0：A 镜像线性解码 233072 条（与 R129/R209/R216/R217 同口径）",
              len(order) == 233072, {"n": len(order)})

    rep.check("静态 S1：全镜像仅 3 处 `sys_set_flg(1,0x4000)`（服务 `0xD0`）："
              "`0xADFC2`/`0xAF6B6`/`0xB6664`；仅 2 处 `wai_flg(1,0x4000,2)`："
              "`0x8195E`/`0x820C4`（R217 G6）",
              setters == [hex(x) for x in SET_SITES]
              and waiters == [hex(x) for x in WAI_SITES],
              {"setters": setters, "waiters": waiters})

    # 0xAF64C / 0xAF6B6 全镜像直接引用与原始 4B 表项
    def refs(target):
        hits = []
        for pc in order:
            m, v = idx[pc]
            tg = fr_dis.target_of(pc, v)
            if tg == target:
                hits.append((hex(pc), m, "rel"))
            for k, x in v.items():
                if isinstance(x, int) and x == target:
                    hits.append((hex(pc), m, k))
        pat = target.to_bytes(4, "big")
        raw = []
        p = data.find(pat)
        while p >= 0:
            raw.append(hex(BASE + p))
            p = data.find(pat, p + 1)
        return hits, raw

    r_af64c, raw_af64c = refs(FUNC_AF64C)
    r_af6b6, raw_af6b6 = refs(SET_SITES[1])
    disp = _disasm(DISPATCH, 0x080644)
    out["static"]["af64c_refs"] = [r_af64c, raw_af64c, r_af6b6, raw_af6b6]
    out["static"]["dispatch"] = disp[:12] + [x for x in disp if x.startswith("0008061")
                                             or x.startswith("0008062") or x.startswith("0008063")]
    rep.check("静态 S2（勘误 R170）：`0xAF6B6` 位于 `0xAF64C`，后者全镜像仅 1 处引用"
              " `0x8062E`（0 处函数指针原始 4B 字）；`0x80588` 在 `0x80596` 装入"
              " 常量 `r10=0x3F404`，`0x8062A btsth #0x8,r10`（掩码 `0x80`）恒假"
              " → `0x8062E call 0xAF64C` 不可达，`0xAF6B6` 非 `flag1 0x4000` 自然写者",
              r_af64c == [("0x8062e", "ldi:20", "i20")] and raw_af64c == []
              and r_af6b6 == [] and raw_af6b6 == []
              and _has(disp, LOAD_R10, "#0x3f404, r10")
              and _has(disp, BIT7_TEST, "btsth    #0x8, r10")
              and _has(disp, CALL_AF64C, "#0xaf64c, r12")
              and not _r10_gate(CONST_R10)
              and _r10_gate(CONST_R10 | 0x80),
              {"refs": out["static"]["af64c_refs"],
               "gate_false": _r10_gate(CONST_R10), "gate_true": _r10_gate(CONST_R10 | 0x80)})

    w1 = _disasm(0x0ADFB4, 0x0ADFC6)
    b6 = _disasm(0x0B65F4, 0x0B6602)
    out["static"]["other_writers"] = {"adfc2": w1, "b6664": b6}
    rep.check("静态 S3：另两处 `flag1 0x4000` 写者均位于休眠门后："
              "`0xADFC2` 在 `0xADFB4 wai_flg(4,0x4,2)` 下游；"
              "`0xB6664` 所在 `0xB65E4` 受 `0xB65F8 btsth #0x8,[0x458F0]` 门控",
              _has(w1, 0x0ADFB4, "int      #0x40") and _has(w1, 0x0ADFB8, "#0x1, r4")
              and _has(w1, 0x0ADFBA, "#0x4000, r5")
              and _has(b6, 0x0B65F4, "#0x458f0, r0")
              and _has(b6, 0x0B65F8, "btsth    #0x8, r0"),
              out["static"]["other_writers"])


def dynamic_checks(rep, out):
    print("== 动态 40 s × 2 + 5 s 默认关（纯底座，无 g4b 注入）==", flush=True)
    cases = [
        ("r219_writers", RUNTIME, SET_SITES, 0x458F0, 4, True, True, None),
        ("r219_r10", RUNTIME, (DISPATCH, 0x0805DC, CALL_AF64C), 0x3F404, 8,
         True, True, 0x0805DC),
        ("r219_off", 5.0, (WAI_SITES[0], CALL_AF64C, SET_SITES[1]), 0x458F0, 4,
         False, False, None),
    ]
    with ThreadPoolExecutor(max_workers=3) as ex:
        runs = list(ex.map(lambda c: _run(*c), cases))
    writers, r10, off = runs
    out["runs"] = runs

    rep.check("动态 D1：三组全部 phase=spi / error=None，40 s 两组自然触发 FRT_BE vec 0x3E",
              all(x["phase"] == "spi" and x["error"] is None for x in runs)
              and all((x["b_count"] or 0) > 100 for x in (writers, r10))
              and all(len(x["frt_irq"]) >= 1 for x in (writers, r10)),
              [{"label": x["label"], "phase": x["phase"], "error": x["error"],
                "b_count": x["b_count"], "frt": x["frt_irq"]} for x in runs])

    rep.check("动态 D2：3 处 `sys_set_flg(1,0x4000)` 在纯底座 40 s 全 0 命中，"
              "G6 等待对象 `flag1 0x4000` 自然饥饿",
              all(v == 0 for v in writers["reg_counts"].values()),
              {"writer_counts": writers["reg_counts"], "458f0_vals": writers["stw_vals"]})

    rep.check("动态 D3：`0x80588` 派发器自然运行 >1000 次，"
              "`0x805DC` 全量采样 `r10` 恒为 `0x3F404`，"
              "`0x8062A` 位7 测试门后 `0x8062E call 0xAF64C` 恒 0",
              r10["reg_counts"][hex(DISPATCH)] > 1000
              and r10["r10_vals"] == ["0x3f404"]
              and r10["r10_samples"] > 1000
              and r10["reg_counts"][hex(0x0805DC)] > 1000
              and r10["reg_counts"][hex(CALL_AF64C)] == 0
              and not _r10_gate(CONST_R10),
              {"counts": r10["reg_counts"], "r10_vals": r10["r10_vals"],
               "r10_samples": r10["r10_samples"], "3f404_vals": r10["stw_vals"]})

    rep.check("动态 D4：5 s 全默认关对照 G6 `0x8195E`、`0x8062E`、`0xAF6B6` 全 0",
              off["phase"] == "spi" and off["error"] is None
              and all(v == 0 for v in off["reg_counts"].values()),
              {"off_counts": off["reg_counts"]})

    rep.note("boundary", "3 处 `sys_set_flg(1,0x4000)` 无纯底座自然写者；"
                         "R170 在诊断底座下观测到的 G6 放行非由 `0xAF6B6` 经 `0x8062E` 产生。"
                         "不外推真机 G6 源、不伪造 flag，P1 仍 OPEN。")


def main():
    rep = Reporter()
    out = {"round": 219,
           "base": "clean (no g4b inject) + D300_A_D582 + D300_A_DMA208 + D300_B_TICK48 + D300_A_FRT_BE + D300_A_SER560",
           "note": "纯只读取证；非自然打通"}
    static_checks(rep, out)
    dynamic_checks(rep, out)
    out["checks"] = rep.checks
    out["pass"] = sum(1 for c in rep.checks if c["ok"])
    out["total"] = len(rep.checks)
    out["info"] = rep.info
    ART.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("RESULT %d/%d PASS -> %s" % (out["pass"], out["total"], OUT), flush=True)
    return 0 if out["pass"] == out["total"] else 1


if __name__ == "__main__":
    sys.exit(main())
