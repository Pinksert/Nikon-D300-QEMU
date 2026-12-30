#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 220（P1 §1，承接 R219）：`0xADFC2` 所在回调 `0xAD430` 的
vec `0x19` 共享槽 `[0x3F040]` 窗口闭包与 R219 等待门归因精确化。

R219 将 `0xADFC2 sys_set_flg(1,0x4000)` 记为 `0xADFB4 wai_flg(4,0x4,2)`
下游写者。本轮精确化并闭合其真正上游：

  * `0xADFC2` 位于回调 `0xAD430`，由 `0xACEF2→0xAD408(r4=1)→0xAD67C`
    装入 vec `0x19` ISR `0x80B78` 的共享槽 `[0x3F040]`。
  * `0xAD430` 内部 `0xADF72 btsth #0xE,r0`（掩码 `0xE0`）查看
    `[0x458D9].bits5..7`（R213 `sel`）；`sel==0` 时 `0xADF7C` 以常量
    `r0=0x3F0EA` 覆盖，`0xADF80 btstl #0x2,r0` 恒真并 `bne:d` 至
    `0xADFBA`，**跳过** `0xADFB4 wai_flg(4,0x4,2)`，直接到
    `0xADFC2 set_flg(1,0x4000)`。故等待门并非 `0xADFC2` 的阻塞点。
  * `[0x3F040]` 是共享回调槽，动态仅取 `{0,0xACAFE,0xAD430,0xAD4F4}`；
    vec `0x19` 78 次自然触发全部落在 `0xACAFE`（74 次）与 `0xAD4F4`（4 次）
    安装窗口内，而 `0xAD430` 的 237 个安装窗口内 0 次 → `0xAD430`
    从未被派发，`0xADFC2` 0 命中。

纯只读取证：不改 C/H/默认 env、不写自然 RAM、不伪造 IRQ/flag/poke、
不宣称自然打通，P1 仍 OPEN。

运行（须在支持 AF_UNIX 的 WSL/Linux Python 下）：
    python3 -u qemu-fr/tools/probe_r220_ad430_vec19_slot_window_closure.py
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
ART = REPO / "results" / "analysis" / "artifacts" / "r220_ad430_vec19_slot_window_closure"
OUT = ART / "r220_ad430_vec19_slot_window_closure.json"

VEC19_ISR = 0x080B78
VEC19_CALL = 0x080B92
ICR19 = 0x449
SLOT = 0x3F040
CB_REGISTER = 0x0AD016
CB_HELPER = 0x0AD408
CB_INSTALL = 0x0AD67C
CB_AD430 = 0x0AD430
CB_CLEAR = 0x0AD6EA
PC_SEL_GATE = 0x0ADF72
PC_CONST_R0 = 0x0ADF7C
PC_WAI_SKIP = 0x0ADF80
PC_WAI_BRANCH = 0x0ADF82
PC_WAI_FLG4 = 0x0ADFB4
PC_SET_FLG1 = 0x0ADFC2
CONST_R0 = 0x3F0EA
SEL_BYTE_NATURAL = 0x4
RUNTIME = 40.0
SLOT_VALUES = (0xACAFE, 0xAD430, 0xAD4F4, 0xAD74C)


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


def _sel_blocks(sel_byte):
    """纯函数：0xADF72 `btsth #0xE,r0` 掩码 (0xE<<4)&0xFF = 0xE0。"""
    return (sel_byte & 0xE0) != 0


def _const_bypasses_wai(r0):
    """纯函数：0xADF80 `btstl #0x2,r0` 为真即分支跳过 0xADFB4 wai_flg。"""
    return (r0 & 2) != 0


def _windows(stw, isr_steps):
    """从按步排序的槽写入事件重建 `[0x3F040]` 值窗口并统计其内部 ISR 次数。"""
    by_val = {}
    cur, start = None, None
    stops = stw + [{"steps": 10 ** 18, "new": None}]
    for e in stops:
        val = e["new"]
        if val == cur:
            continue
        if cur is not None:
            key = hex(cur)
            n = sum(1 for t in isr_steps if start <= t < e["steps"])
            s = by_val.setdefault(key, {"windows": 0, "isr_inside": 0})
            s["windows"] += 1
            s["isr_inside"] += n
        cur, start = val, e["steps"]
    return by_val


def _run(label, runtime, reg_pcs, stw_addr=SLOT, stw_len=4,
         frt=True, ser560=True, correlate=False):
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
    regs, r0_vals = [], set()
    for line in lines:
        m = p124.REG_RE.search(line)
        if m:
            pc = int(m.group(1), 16)
            regs.append((pc, int(m.group(5))))
            if correlate and pc == VEC19_CALL:
                kv = {int(k): int(v, 16) for k, v in p124.REG_KV.findall(m.group(3))}
                r0_vals.add(hex(kv.get(0)))
    stw = sorted([e for e in p155._stw_events(lines)
                  if stw_addr <= e["addr"] < stw_addr + stw_len],
                 key=lambda e: e["steps"])
    isr_steps = [t for pc, t in regs if pc == VEC19_CALL] if correlate else []
    return {"label": label, "phase": r.get("phase"), "error": r.get("error"),
            "b_count": r.get("b_count"),
            "frt_irq": [l for l in lines if "FR-A-FRTBE: vec" in l][:3],
            "reg_counts": {hex(p): sum(1 for pc, _ in regs if pc == p) for p in reg_pcs},
            "stw_vals": sorted({hex(e["new"]) for e in stw})[:16],
            "stw_total": len(stw),
            "stw_sample": [{"addr": hex(e["addr"]), "new": hex(e["new"]),
                            "pc": hex(e["pc"]), "steps": e["steps"]} for e in stw[:8]],
            "windows": _windows([e for e in stw if e["addr"] == SLOT], isr_steps)
                       if correlate and stw_addr == SLOT else {},
            "isr_targets": sorted(r0_vals) if correlate else []}


def static_checks(rep, out):
    print("== 静态：vec 0x19 派发器、0xAD430 注册与 0xADFC2 门控 ==", flush=True)
    data = FW.read_bytes()
    idx, order = p209._decode()
    vec19 = int.from_bytes(data[0xFFF98 - BASE:0xFFF9C - BASE], "big")
    icr19 = _disasm(0x080236, 0x080246) + _disasm(0x0F824C, 0x0F825C)
    call_ad016 = _disasm(0x0AD010, 0x0AD022)
    isr = _disasm(0x080B78, 0x080B9A)
    reg = _disasm(0x0AD408, 0x0AD42A)
    inst = _disasm(0x0AD67C, 0x0AD6FC)
    cb = _disasm(0x0ADF6E, 0x0ADFC6)
    out["static"] = {"vec19": hex(vec19), "icr19": icr19, "isr": isr,
                     "register": reg, "call_ad016": call_ad016, "install": inst, "callback": cb}

    rep.check("静态 S0：A 镜像线性解码 233072 条（与 R129/R209/R216/R217/R219 同口径）",
              len(order) == 233072, {"n": len(order)})

    rep.check("静态 S1：A 向量 `0x19 → 0x080B78`，ICR `[0x449]=0x1A` 使能（冷/热两份初始化）；"
              "ISR 经共享槽 `[0x3F040]` 双重间接派发 `call r0`",
              vec19 == VEC19_ISR
              and any(x.startswith("00080236") and "#0x1a, r0" in x for x in icr19)
              and _has(icr19, 0x08023E, "#0x449, r12")
              and _has(icr19, 0x080242, "stb      r12, r0")
              and any(x.startswith("000f824c") and "#0x1a, r0" in x for x in icr19)
              and _has(icr19, 0x0F8254, "#0x449, r12")
              and _has(icr19, 0x0F8258, "stb      r12, r0")
              and _has(isr, 0x080B82, "#0x3f040, r4")
              and _has(isr, 0x080B8C, "ld       r4, r0")
              and _has(isr, 0x080B94, "call     r0"),
              {"vec19": hex(vec19), "icr19": icr19, "isr": isr})

    rep.check("静态 S2：`0xADFC2` 位于回调 `0xAD430`；`0xAD016` 以 `r4=1` 调"
              " `0xAD408`（r4≠2 → `0xAD430`，r4==2 → 空桩 `0xAD74C`），"
              " `0xAD67C` 将 r4 写入 `[0x3F040]`，r5=0 时 `0xAD6EA` 清槽",
              _has(call_ad016, 0x0AD014, "#0x1, r4")
              and _has(call_ad016, 0x0AD016, "-> 0x0ad408")
              and _has(reg, 0x0AD418, "#0xad74c, r4")
              and _has(reg, 0x0AD424, "#0xad430, r4")
              and _has(inst, 0x0AD67C, "#0x3f040, r6")
              and _has(inst, 0x0AD69C, "st       r6, r4")
              and _has(inst, 0x0AD6EA, "st       r6, r0")
              and _has(inst, 0x0AD6F8, "#0x3f040, r12"),
              {"call_ad016": call_ad016,
               "reg": [x for x in reg if any(x.startswith("%08x" % p)
                                             for p in (0x0AD418, 0x0AD424))],
               "install": [x for x in inst if any(x.startswith("%08x" % p)
                                                  for p in (0x0AD67C, 0x0AD69C, 0x0AD6EA, 0x0AD6F8))]})

    rep.check("静态 S3（精确化 R219）：`0xAD430` 内 `0xADF72 btsth #0xE,r0`"
              "（掩码 `0xE0`）判 `[0x458D9].bits5..7`；`sel==0` 后 `0xADF7C`"
              " 以常量 `r0=0x3F0EA` 覆盖，`0xADF80 btstl #0x2,r0` 恒真并"
              " `0xADF82 bne:d → 0xADFBA`，**跳过** `0xADFB4 wai_flg(4,0x4,2)`"
              " 直达 `0xADFC2 set_flg(1,0x4000)`（r4=1、r5=0x4000、r12=0xD0）",
              _has(cb, PC_SEL_GATE, "btsth    #0xe, r0")
              and _has(cb, PC_CONST_R0, "#0x3f0ea, r0")
              and _has(cb, PC_WAI_SKIP, "btstl    #0x2, r0")
              and _has(cb, PC_WAI_BRANCH, "-> 0x0adfba")
              and _has(cb, 0x0ADFBA, "#0x4000, r5")
              and _has(cb, 0x0ADFBE, "#0xd0, r12")
              and _has(cb, PC_SET_FLG1, "int      #0x40")
              and not _sel_blocks(SEL_BYTE_NATURAL)
              and _sel_blocks(SEL_BYTE_NATURAL | 0x20)
              and _const_bypasses_wai(CONST_R0)
              and not _const_bypasses_wai(CONST_R0 & ~2),
              {"cb": cb, "sel_gate": [_sel_blocks(v) for v in (0x04, 0x24, 0x64)],
               "const_gate": [_const_bypasses_wai(v) for v in (CONST_R0, CONST_R0 & ~2)]})

    def imm_refs(target):
        return [(hex(pc), idx[pc][0]) for pc in order
                if any(isinstance(x, int) and x == target for x in idx[pc][1].values())]

    counts = {hex(t): len(imm_refs(t)) for t in SLOT_VALUES}
    out["static"]["slot_value_refs"] = counts
    rep.check("静态 S4：`[0x3F040]` 候选回调全镜像立即数引用分布"
              " `0xACAFE`=9、`0xAD4F4`=1、`0xAD430`=1、`0xAD74C`=10（空桩）",
              counts == {"0xacafe": 9, "0xad4f4": 1, "0xad430": 1, "0xad74c": 10},
              counts)


def dynamic_checks(rep, out):
    print("== 动态 40 s × 2 + 5 s 全默认关（纯底座，无 g4b 注入）==", flush=True)
    cases = [
        ("r220_window", RUNTIME, (VEC19_ISR, VEC19_CALL, CB_AD430),
         SLOT, 4, True, True, True),
        ("r220_reg", RUNTIME, (CB_REGISTER, PC_SEL_GATE, PC_SET_FLG1),
         0x458D8, 8, True, True, False),
        ("r220_off", 5.0, (VEC19_CALL, CB_AD430, PC_SET_FLG1),
         SLOT, 4, False, False, False),
    ]
    with ThreadPoolExecutor(max_workers=3) as ex:
        runs = list(ex.map(lambda c: _run(*c), cases))
    win, reg, off = runs
    out["runs"] = runs

    w = win["windows"]
    d430 = w.get(hex(CB_AD430), {"windows": 0, "isr_inside": 0})
    d4f4 = w.get(hex(0x0AD4F4), {"windows": 0, "isr_inside": 0})
    dafe = w.get(hex(0x0ACAFE), {"windows": 0, "isr_inside": 0})
    total_isr = win["reg_counts"][hex(VEC19_CALL)]

    rep.check("动态 D1：三组全部 phase=spi / error=None，40 s 两组自然触发 FRT_BE vec 0x3E",
              all(x["phase"] == "spi" and x["error"] is None for x in runs)
              and all((x["b_count"] or 0) > 100 for x in (win, reg))
              and all(len(x["frt_irq"]) >= 1 for x in (win, reg)),
              [{"label": x["label"], "phase": x["phase"], "error": x["error"],
                "b_count": x["b_count"], "frt": x["frt_irq"]} for x in runs])

    rep.check("动态 D2：vec `0x19` ISR `0x080B78` 与 `0x080B92 call r0` 自然命中"
              " 78 次，目标 r0 仅 `{0xACAFE,0xAD4F4}`；`0xAD430` 恒 0 命中",
              win["reg_counts"][hex(VEC19_ISR)] > 0
              and win["reg_counts"][hex(VEC19_CALL)] == total_isr > 50
              and win["isr_targets"] == ["0xacafe", "0xad4f4"]
              and win["reg_counts"][hex(CB_AD430)] == 0,
              {"counts": win["reg_counts"], "targets": win["isr_targets"]})

    rep.check("动态 D3：`[0x3F040]` 全量槽写仅取 `{0,0xACAFE,0xAD430,0xAD4F4}`；"
              "窗口交叉统计证 `0xAD430` 安装窗口内 vec `0x19` 命中恒 0，"
              "全部 %d 次ISR 落在 `0xACAFE`(%d)/`0xAD4F4`(%d) 窗口" % (
                  total_isr, dafe["isr_inside"], d4f4["isr_inside"]),
              set(win["stw_vals"]) <= {"0x0", "0xacafe", "0xad430", "0xad4f4"}
              and d430["windows"] > 100 and d430["isr_inside"] == 0
              and dafe["windows"] > 0 and dafe["isr_inside"] > 0
              and d4f4["windows"] > 0 and d4f4["isr_inside"] > 0
              and dafe["isr_inside"] + d4f4["isr_inside"] == total_isr,
              {"windows": w, "stw_total": win["stw_total"], "total_isr": total_isr})

    rep.check("动态 D4：回调安装点 `0xAD016` 自然运行 >0 次，"
              "`[0x458D9]` 取 `0x4`（R213 `sel=0`，`0xADF72` 门自然放行"
              "且常量地址跳过 wai_flg），但 `0xADFC2` 仍 0 命中",
              reg["reg_counts"][hex(CB_REGISTER)] > 0
              and "0x4" in reg["stw_vals"]
              and not _sel_blocks(SEL_BYTE_NATURAL)
              and _const_bypasses_wai(CONST_R0)
              and reg["reg_counts"][hex(PC_SET_FLG1)] == 0,
              {"counts": reg["reg_counts"], "458d8_vals": reg["stw_vals"]})

    rep.check("动态 D5：5 s 全默认关对照 vec `0x19` 自然触发、`0xAD430` 与"
              " `0xADFC2` 仍全 0（与诊断模型无关）",
              off["phase"] == "spi" and off["error"] is None
              and off["reg_counts"][hex(VEC19_CALL)] > 0
              and off["reg_counts"][hex(CB_AD430)] == 0
              and off["reg_counts"][hex(PC_SET_FLG1)] == 0,
              {"off_counts": off["reg_counts"], "slot_vals": off["stw_vals"]})

    rep.note("boundary", "0xADFC2 阻塞不在 `0xADFB4 wai_flg(4,0x4,2)`（常量地址"
                         " `0x3F0EA` 恒跳过），而在回调 `0xAD430` 从未于 vec `0x19`"
                         " 共享槽 `[0x3F040]` 的触发窗口内安装；vec `0x19` 真机源"
                         " 与 `0xAD430` 窗口调度条件仍未定，P1 仍 OPEN。")


def main():
    rep = Reporter()
    out = {"round": 220,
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
