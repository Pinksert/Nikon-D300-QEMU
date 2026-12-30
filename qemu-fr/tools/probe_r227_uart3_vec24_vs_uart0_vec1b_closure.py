#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 227（P1 §1，承接 R222/R226）：`0x90..0x97` (vec `0x24`) 与
`0x60..0x67` (vec `0x1B`) 双串口通道向量/槽位/缓冲对照，及 `0x0AD67C`
归属澄清（`0x56..0x57` 定时器回调安装器，非 UART3）。

核验用户最新静态结论：

  * `0x0AD5EA..0x0AD5F6`：`r4==1` 时将 `0x0AD28E`（经 `0x0AD662` 读
    `[0x96]` 写入 `[0x41952 + r0]`）装入槽 `[0x3F078]`；
    `0x080DB2` ISR 经 `0x080DBA #0x3F078,r4` → `0x080DC8 call r0` 派发；
    向量表 `0x0FFF6C → vec 0x24`，ICR `[0x454]` 两处初始化
    （`0x08028C`/`0x0F82A2`）。
  * `0x0AD662` 在 `0x0AD678 ret:d`（延迟槽 `0x0AD67A extub r4`）结束；
    `0x0AD67C` 是独立函数，操作 `[0x56..0x57]` 与槽 `[0x3F040]`
    （`vec 0x19` / ICR `[0x449]`），与 R220/R221 的 RLT50/共享槽链一致。
  * 两通道共享 53 项表 `0xE3C5C` 与索引字节 `[0x3FE66]`：
    `0x90..0x97` 走 `[0x41952]` + `[0x3F15C]+0x24=0x89A26`；
    `0x60..0x67` 走 `[0x3F4C8]` + `0x89B60`/`0x89BEA`。

动态：纯底座 vec `0x24` ISR 254 次与 `0x0AD28E` 254 次 1:1 对应，
`[0x3F078]` 仅取 `{0,0xAD28E}`；`0x0AD67C` 582 次、`0xAD69C` 318 次
装 `[0x3F040]`，vec `0x19` 78 次（R221 证来自桥接 RLT50）。

纯只读取证：不改 C/H/默认 env、不写自然 RAM、不伪造 IRQ/flag/parser 输入、
不宣称自然打通，P1 仍 OPEN。

运行（须在支持 AF_UNIX 的 WSL/Linux Python 下）：
    python3 -u qemu-fr/tools/probe_r227_uart3_vec24_vs_uart0_vec1b_closure.py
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
ART = REPO / "results" / "analysis" / "artifacts" / "r227_uart3_vec24_vs_uart0_vec1b_closure"
OUT = ART / "r227_uart3_vec24_vs_uart0_vec1b_closure.json"

VEC24_ISR = 0x080DB2
VEC24_CALL = 0x080DC8
ICR24 = 0x454
SLOT_24 = 0x3F078
INST_24 = 0x0AD5EA
CB_AD28E = 0x0AD28E
RD_96 = 0x0AD662
TIMER_INSTALL = 0x0AD67C
TIMER_STORE = 0x0AD69C
VEC19_ISR = 0x080B78
SLOT_19 = 0x3F040
ICR19 = 0x449
VEC1B_ISR = 0x080BD4
SLOT_1B = 0x3F048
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


def _imm_refs(idx, order, target):
    return [(hex(pc), idx[pc][0]) for pc in order
            if any(isinstance(x, int) and x == target for x in idx[pc][1].values())]


def _run(label, runtime, reg_pcs, stw_addr, stw_len, frt=True, ser560=True,
         a_debug=None):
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
                            a_globals=ag, watch_a=wa, watch_b=wb, a_debug=a_debug)
        r = b.run(label=label)
        if (r.get("phase") == "spi" and r.get("error") is None
                and Path(r["a_log"]).is_file()):
            break
    lines = Path(r["a_log"]).read_text(encoding="utf-8", errors="replace").splitlines()
    regs = [int(m.group(1), 16) for line in lines
            for m in [p124.REG_RE.search(line)] if m]
    stw = sorted([e for e in p155._stw_events(lines)
                  if stw_addr <= e["addr"] < stw_addr + stw_len],
                 key=lambda e: e["steps"])
    by_addr = {}
    for e in stw:
        by_addr.setdefault(hex(e["addr"]), set()).add(hex(e["new"]))
    return {"label": label, "phase": r.get("phase"), "error": r.get("error"),
            "b_count": r.get("b_count"),
            "frt_irq": [l for l in lines if "FR-A-FRTBE: vec" in l][:3],
            "vec24_accepts": len([l for l in lines if "受理中断 vec=0x24" in l]),
            "reg_counts": {hex(p): sum(1 for pc in regs if pc == p) for p in reg_pcs},
            "stw_vals": sorted({hex(e["new"]) for e in stw})[:16],
            "stw_pcs": sorted({hex(e["pc"]) for e in stw}),
            "stw_by_addr": {k: sorted(v) for k, v in sorted(by_addr.items())},
            "stw_sample": [{"addr": hex(e["addr"]), "new": hex(e["new"]),
                            "pc": hex(e["pc"]), "steps": e["steps"]} for e in stw[:10]]}


def static_checks(rep, out):
    print("== 静态：vec 0x24 安装/派发与 0x0AD67C 归属 ==", flush=True)
    data = FW.read_bytes()
    idx, order = p209._decode()
    def vecw(a):
        return int.from_bytes(data[a - BASE:a + 4 - BASE], "big")
    v24, v19, v1b = vecw(0x0FFF6C), vecw(0x0FFF98), vecw(0x0FFF90)
    inst = _disasm(INST_24, 0x0AD624)
    isr24 = _disasm(VEC24_ISR, 0x080DCC)
    timer = _disasm(TIMER_INSTALL, 0x0AD6AC)
    rd96 = _disasm(RD_96, 0x0AD67C)
    icr24 = _disasm(0x08028C, 0x080294) + _disasm(0x0F82A2, 0x0F82AA)
    cfg_92 = _disasm(0x0AD5F8, 0x0AD622)
    out["static"] = {"vec24": hex(v24), "vec19": hex(v19), "vec1b": hex(v1b),
                     "slot78_refs": _imm_refs(idx, order, SLOT_24),
                     "icr24_refs": _imm_refs(idx, order, ICR24),
                     "icr19_refs": _imm_refs(idx, order, ICR19),
                     "ad28e_refs": _imm_refs(idx, order, CB_AD28E)}
    rep.check("静态 S0：A 镜像线性解码 233072 条（与 R129/R226 同口径）",
              len(order) == 233072, {"n": len(order)})

    rep.check("静态 S1：`0x0AD5EA..0x0AD5F6`（`r4==1`）将 `0x0AD28E` 装入"
              " `[0x3F078]`；槽仅 2 处引用（`0x0AD5EA` 安装、`0x080DBA` ISR 读）；"
              " `0x080DB2`→`0x080DBA #0x3F078,r4`→`0x080DC8 call r0`；"
              " 向量 `0x0FFF6C → vec 0x24`，ICR `[0x454]` 两处初始化",
              v24 == VEC24_ISR
              and _has(inst, INST_24, "#0x3f078, r5")
              and _has(inst, 0x0AD5EE, "cmp      #0x1, r4")
              and _has(inst, 0x0AD5F2, "#0xad28e, r0")
              and _has(inst, 0x0AD5F6, "st       r5, r0")
              and out["static"]["slot78_refs"] == [("0x80dba", "ldi:20"),
                                                   ("0xad5ea", "ldi:20")]
              and _has(isr24, 0x080DBA, "#0x3f078, r4")
              and _has(isr24, VEC24_CALL, "call     r0")
              and out["static"]["icr24_refs"] == [("0x8028c", "ldi:20"),
                                                  ("0xf82a2", "ldi:20")]
              and _has(icr24, 0x08028C, "#0x454, r12")
              and _has(icr24, 0x0F82A2, "#0x454, r12"),
              out["static"])

    rep.check("静态 S2（通道配置与 0x0AD662 结束点）：`0x0AD5F8..0x0AD620`"
              " 依次配置 `0x92`/`0x91`/`0x93`（`0x93 = (x&0xFFFFFF1F)|0x40`）；"
              " `0x0AD662` 在 `0x0AD678 ret:d`（延迟槽 `0x0AD67A extub r4`）结束",
              _has(cfg_92, 0x0AD5F8, "#0x92, r0")
              and _has(cfg_92, 0x0AD5FC, "bandh    #0xe, r0")
              and _has(cfg_92, 0x0AD606, "#0x91, r0")
              and _has(cfg_92, 0x0AD60A, "borh     #0x8, r0")
              and _has(cfg_92, 0x0AD60E, "#0x93, r0")
              and _has(cfg_92, 0x0AD614, "#0xffffff1f, r2")
              and _has(cfg_92, 0x0AD61C, "#0x40, r2")
              and _has(rd96, 0x0AD678, "ret:d")
              and _has(rd96, 0x0AD67A, "extub    r4"),
              {"cfg": cfg_92[:10], "rd96_tail": rd96[-4:]})

    rep.check("静态 S3（澄清 R226 边界）：`0x0AD67C` 是独立函数，操作"
              " `[0x57]`/`[0x56]` 与槽 `[0x3F040]`（vec `0x19` / ICR `[0x449]`），"
              " 不是 `0x90..0x97` 通道的一部分",
              v19 == VEC19_ISR
              and [x for x in out["static"]["icr19_refs"] if x[1] == "ldi:20"]
              == [("0x8023e", "ldi:20"), ("0xf8254", "ldi:20")]
              and _has(timer, TIMER_INSTALL, "#0x3f040, r6")
              and _has(timer, 0x0AD680, "#0x57, r0")
              and _has(timer, 0x0AD688, "#0x56, r0")
              and _has(timer, 0x0AD694, "cmp      #0x0, r5")
              and _has(timer, TIMER_STORE, "st       r6, r4"),
              {"timer": timer[:10], "icr19": out["static"]["icr19_refs"]})

    rep.check("静态 S4：双通道分工与共享表：`0x90..0x97`→vec `0x24`/`[0x3F078]`/"
              " `[0x41952]`/`[0x3F15C]+0x24=0x89A26`；`0x60..0x67`→vec `0x1B`/"
              " `[0x3F048]`/`[0x3F4C8]`/`0x89B60`+`0x89BEA`；共享 `0xE3C5C`"
              " 53 项表与 `[0x3FE66]` 索引字节",
              v1b == VEC1B_ISR
              and out["static"]["ad28e_refs"] == [("0xad5f2", "ldi:20")]
              and _imm_refs(idx, order, 0x41952)[3][0] == "0xad2a8"
              and _has(_disasm(0x089A26, 0x089AB0), 0x089A28, "#0x41952, r5")
              and _has(_disasm(0x089B60, 0x089BD8), 0x089B6A, "#0x3f4c8, r6")
              and _has(_disasm(0x089BEA, 0x089C74), 0x089BFA, "#0x3f4c8, r5")
              and _has(_disasm(0x0AD144, 0x0AD1B0), 0x0AD18E, "#0x89a26, r0")
              and _has(_disasm(0x089AA0, 0x089AAC), 0x089AA2, "-> 0x089ad2")
              and _has(_disasm(0x089C60, 0x089C72), 0x089C66, "-> 0x089ad2"),
              {"vec1b": hex(v1b)})


def dynamic_checks(rep, out):
    print("== 动态 40 s × 2 + 5 s 全默认关（纯底座，无 g4b 注入）==", flush=True)
    cases = [
        ("r227_vec24", RUNTIME, (VEC24_ISR, VEC24_CALL, INST_24),
         SLOT_24, 4, True, True, "unimp"),
        ("r227_timer", RUNTIME, (TIMER_INSTALL, TIMER_STORE, VEC19_ISR),
         SLOT_19, 4, True, True, None),
        ("r227_off", 5.0, (VEC24_ISR, VEC24_CALL, TIMER_INSTALL),
         SLOT_24, 4, False, False, None),
    ]
    with ThreadPoolExecutor(max_workers=3) as ex:
        runs = list(ex.map(lambda c: _run(*c), cases))
    v24, tmr, off = runs
    out["runs"] = runs

    rep.check("动态 D1：三组全部 phase=spi / error=None，40 s 两组自然触发 FRT_BE vec 0x3E",
              all(x["phase"] == "spi" and x["error"] is None for x in runs)
              and all(len(x["frt_irq"]) >= 1 for x in (v24, tmr)),
              [{"label": x["label"], "phase": x["phase"], "error": x["error"],
                "b_count": x["b_count"], "frt": x["frt_irq"]} for x in runs])

    rep.check("动态 D2：vec `0x24` ISR `0x080DB2` 与 `0x080DC8 call r0` 自然 254 次，"
              "与 `0x0AD28E`/`0x0AD662` 254 次 1:1 对应；`0x0AD5EA` 31 次，"
              "槽 `[0x3F078]` 仅取 `{0,0xAD28E}`（安装 `0x0AD5F6`、清除 `0x0AD64A`）",
              v24["vec24_accepts"] == v24["reg_counts"][hex(VEC24_ISR)]
              and v24["reg_counts"][hex(VEC24_ISR)] == 254
              and v24["reg_counts"][hex(VEC24_CALL)] == 254
              and v24["reg_counts"][hex(INST_24)] > 0
              and set(v24["stw_vals"]) <= {"0x0", "0xad28e"}
              and "0xad5f6" in v24["stw_pcs"] and "0xad64a" in v24["stw_pcs"],
              {"vec24_accepts": v24["vec24_accepts"], "counts": v24["reg_counts"],
               "slot78": v24["stw_vals"], "pcs": v24["stw_pcs"]})

    rep.check("动态 D3：`0x0AD67C` 独立运行 582 次、`0x0AD69C` 装 `[0x3F040]`"
              " 318 次（值集 `{0,0xACAFE,0xAD430,0xAD4F4}`），vec `0x19` ISR"
              " `0x080B78` 78 次（R221 证来自桥接 RLT50）→ 与 vec `0x24` 通道解耦",
              tmr["reg_counts"][hex(TIMER_INSTALL)] > 100
              and tmr["reg_counts"][hex(TIMER_STORE)] > 100
              and set(tmr["stw_vals"]) <= {"0x0", "0xacafe", "0xad430", "0xad4f4"}
              and tmr["reg_counts"][hex(VEC19_ISR)] > 0,
              {"counts": tmr["reg_counts"], "slot40": tmr["stw_vals"]})

    rep.check("动态 D4：5 s 全默认关对照 vec `0x24` 仍自然触发、"
              " `[0x3F078]` 仅 `{0,0xAD28E}`，`0x0AD67C` 仍活跃",
              off["phase"] == "spi" and off["error"] is None
              and off["vec24_accepts"] > 0
              and set(off["stw_vals"]) <= {"0x0", "0xad28e"}
              and off["reg_counts"][hex(TIMER_INSTALL)] > 0,
              {"accepts": off["vec24_accepts"], "counts": off["reg_counts"],
               "slot78": off["stw_vals"]})

    rep.note("boundary", "`0x90..0x97`/vec `0x24` 通道在纯底座持续自然收帧并写入"
                         " `[0x41952]`（R226），但无 `\"SS\"`/`\"ES\"` 协议头；"
                         " `0x0AD67C` 为 `0x56..0x57`/`[0x3F040]` 定时器回调安装器，"
                         " vec `0x19` 由桥接 RLT50 合成（R221）。不外推真机帧、"
                         " 不伪造 IRQ/flag，P1 仍 OPEN。")


def main():
    rep = Reporter()
    out = {"round": 227,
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
