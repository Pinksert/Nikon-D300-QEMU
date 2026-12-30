#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 216（P1 §1，承接 R214）：Task 4 入口 `stacd` 早退门与 `/install`
处理函数 `0x8EB2C` 可达性闭合。

R214 证明 `/install` 改写链 `0x8C50C -> 0x8EB2C -> 0x8EBA0 -> 0x8EC2A` 全 0
命中，且 `flag2 0x4000` 本身自然置位。本轮追 `0x8C50C` 所在函数：

  * `0x8C486` 是 RealOS Task 4 入口（任务描述表 `0xFE074`，tid=4/prio=4），
    入口参数 `stacd` 在 r4；`0x8C494..0x8C49E` 计算
    `r0 = (stacd & 0x3F) - 5` 并 `btsth #0x8`（掩码 `0x80`）判负：
    `(stacd & 0x3F) < 5` 时跳早退分支 `0x8C57E`，**完全绕过 `0x8C50C`
    与 `0x8EB2C`**；仅 `(stacd & 0x3F) >= 5 && stacd != 0` 走主路径并在
    `0x8C50C` 分派 `0x8EB2C`（`[0x3FF5F]==8` 只决定 `0x8E134` 与
    `0x8EB2C` 的先后，不是是否调用）。
  * 纯底座唯一自然启动 `sta_tsk(4, 0x8082)`（`0x8C7F4`）：`0x8082 & 0x3F = 2 < 5`
    → `0x8C49E` 见 `r8=2` → 早退分支 `0x8C5A0` → `0x8C600 set_flg(1,0x8000)`
    → `[0x3FF5F]=0` 返回；`0x8C50C`/`0x8EB2C` 0 命中。
  * `flag2 0x4000` 全镜像 3 处 `sys_set_flg(2,0x4000)`（`0x81442`/
    `0xA63A0`/`0xA63D6`），纯底座自然置位 2 次，排除 flag 饥饿。

纯只读取证：不改 C/H/默认 env、不写自然 RAM、不伪造 IRQ/flag/poke、
不宣称自然打通，P1 仍 OPEN。

运行（须在支持 AF_UNIX 的 WSL/Linux Python 下）：
    python3 -u qemu-fr/tools/probe_r216_task4_stacd_install_entry_gate.py
"""
import json
import re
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
ART = REPO / "results" / "analysis" / "artifacts" / "r216_task4_stacd_install_entry_gate"
OUT = ART / "r216_task4_stacd_install_entry_gate.json"

PC_T4 = 0x08C486
PC_GATE = 0x08C49E
PC_EARLY = 0x08C5A0
PC_MAIN = 0x08C50C
PC_SET17 = 0x08C600
PC_STA_8082 = 0x08C7F4
PC_INSTALL = 0x08EB2C
PC_SET2_4000 = (0x081442, 0x0A63A0, 0x0A63D6)
ADDR_3FF5F = 0x3FF5F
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


def _reg_events(lines):
    out = []
    for line in lines:
        m = p124.REG_RE.search(line)
        if not m:
            continue
        regs = {int(k): int(v, 16) for k, v in p124.REG_KV.findall(m.group(3))}
        out.append({"pc": int(m.group(1), 16), "steps": int(m.group(5)),
                    "regs": {k: regs.get(k) for k in (0, 4, 8, 9, 10, 14)}})
    return out


def _early_taken(stacd):
    """纯函数：0x8C494..0x8C49E 的 `btsth #0x8` 判 `(stacd&0x3F)-5` 位7。"""
    return ((((stacd & 0x3F) - 5) & 0xFFFFFFFF) & 0x80) != 0


def _can_call_install(stacd):
    """纯函数：`0x8C50C` 与早退门同时放行（stacd!=0 且 (stacd&0x3F)>=5）。"""
    return (stacd != 0) and not _early_taken(stacd)


def _run(label, runtime, reg_pcs, stw_addr=ADDR_3FF5F, stw_len=4,
         frt=True, ser560=True):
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
    regs = _reg_events(lines)
    stw = sorted([e for e in p155._stw_events(lines)
                  if stw_addr <= e["addr"] < stw_addr + stw_len],
                 key=lambda e: e["steps"])
    return {"label": label, "phase": r.get("phase"), "error": r.get("error"),
            "b_count": r.get("b_count"),
            "frt_irq": [l for l in lines if "FR-A-FRTBE: vec" in l][:3],
            "reg_counts": {hex(p): sum(1 for e in regs if e["pc"] == p) for p in reg_pcs},
            "reg_sample": [{"pc": hex(e["pc"]), "steps": e["steps"],
                            "regs": {hex(k): hex(v) if v is not None else None
                                     for k, v in e["regs"].items() if v is not None}}
                           for e in regs[:12]],
            "stw_vals": sorted({hex(e["new"]) for e in stw})[:16],
            "stw_sample": [{"addr": hex(e["addr"]), "old": hex(e["old"]),
                            "new": hex(e["new"]), "pc": hex(e["pc"]),
                            "steps": e["steps"]} for e in stw[:12]]}


def static_checks(rep, out):
    print("== 静态：Task 4 入口 stacd 早退门与 sta_tsk(4,*) 分派 ==", flush=True)
    data = FW.read_bytes()
    idx, order = p209._decode()

    hdr = int.from_bytes(data[0xFE00C - BASE:0xFE010 - BASE], "big")
    rec = [int.from_bytes(data[0xFE064 + 4 * k - BASE:0xFE068 + 4 * k - BASE], "big")
           for k in range(7)]
    out["static"] = {"task4_record": [hex(hdr), [hex(x) for x in rec]]}
    rep.check("静态 S1：`0x8C486` 是 RealOS Task 4 入口（表头 `0xFE00C=0x000C001C`、"
              "记录 `0xFE064`：w1=tid4/prio4、w4=`0x8C486`、w5=`0x46600`）",
              hdr == 0x000C001C and rec[1] == 0x00040004
              and rec[4] == PC_T4 and rec[5] == 0x00046600,
              out["static"]["task4_record"])

    gate = _disasm(PC_T4, 0x08C4A6)
    early = _disasm(0x08C57E, 0x08C614)
    main = _disasm(PC_MAIN, 0x08C53A)
    out["static"]["gate"] = gate
    out["static"]["early"] = early
    out["static"]["main"] = main
    rep.check("静态 S2：`0x8C494..0x8C49E` 以 `r0=(stacd&0x3F)-5`、`btsth #0x8`"
              "（掩码 `0x80`）判负：`(stacd&0x3F)<5` 走早退 `0x8C57E`，"
              "仅 `(stacd&0x3F)>=5` 落入 `0x8C50C` 主路径",
              _has(gate, 0x08C494, "#0x3f, r0") and _has(gate, 0x08C496, "and      r0, r8")
              and _has(gate, 0x08C49A, "add2     #-5, r0")
              and _has(gate, 0x08C49C, "btsth    #0x8, r0")
              and _has(gate, PC_GATE, "-> 0x08c57e"),
              {"gate": [x for x in gate if x.startswith("0008c49")]})

    rep.check("静态 S3：早退路径 `0x8C57E..0x8C612` 不调 `0x8EB2C`（仅按 r8 调 `0x8E134`，"
              "末尾 `0x8C600 set_flg(1,0x8000)` 并清 `[0x3FF5F]=0`）；"
              "主路径 `0x8C50C` 在 `[0x3FF5F]==8` 与 `!=8` 两分支均调 `0x8EB2C`（仅次序不同）",
              _has(early, PC_EARLY, "cmp      #0x0, r8")
              and _has(early, 0x08C5A4, "#0x8e134, r12")
              and _has(early, 0x08C602, "#0x0, r0")
              and _has(early, 0x08C606, "stb      r10, r0")
              and not any("#0x8eb2c" in x for x in early)
              and _has(main, PC_MAIN, "cmp      #0x0, r8")
              and _has(main, 0x08C512, "cmp      #0x8, r0")
              and _has(main, 0x08C51E, "#0x8eb2c, r12")
              and _has(main, 0x08C52C, "#0x8eb2c, r12"),
              {"early_install_refs": [x for x in early if "8eb2c" in x],
               "main": [x for x in main if "8eb2c" in x or "cmp" in x]})

    pos = {pc: i for i, pc in enumerate(order)}
    sta = []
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
            if vals.get(12) == 0xE9 and vals.get(4) == 4:
                sta.append((hex(pc), vals.get(5, 0)))
    out["static"]["sta_tsk4"] = [[pc, hex(v), _can_call_install(v)] for pc, v in sta]
    rep.check("静态 S4：全镜像 23 处 `sys_sta_tsk(4,stacd)`（服务 `0xE9`）；"
              "真值表非恒真——`0x8082`(低6位2) 早退、`0x6`/`0x30`/`0x31`/`0x832` 可达 `0x8EB2C`",
              len(sta) == 23
              and (hex(PC_STA_8082), 0x8082) in sta
              and not _can_call_install(0x8082) and _can_call_install(0x6)
              and _can_call_install(0x30) and _can_call_install(0x31)
              and _can_call_install(0x832) and not _can_call_install(0x0),
              {"n": len(sta), "truth": [(hex(v), _early_taken(v), _can_call_install(v))
                                        for _, v in sta[:8]]})

    sets = []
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
            if vals.get(12) == 0xD0 and vals.get(4) == 2 and vals.get(5) == 0x4000:
                sets.append(hex(pc))
    out["static"]["flag2_4000_setters"] = sets
    rep.check("静态 S5：全镜像仅 3 处 `sys_set_flg(2,0x4000)`（服务 `0xD0`）："
              "`0x81442`/`0xA63A0`/`0xA63D6` → `0x8EB48 wai_flg(2,0x4000,3)` 的等待对象存在自然写者",
              sets == [hex(x) for x in PC_SET2_4000], {"setters": sets})


def dynamic_checks(rep, out):
    print("== 动态 40 s × 2 + 5 s 默认关（纯底座，无 g4b 注入）==", flush=True)
    cases = [
        ("r215_stacd", RUNTIME, (PC_T4, PC_GATE, PC_MAIN), True, True),
        ("r215_flag2", RUNTIME, PC_SET2_4000, True, True),
        ("r215_off", 5.0, (PC_T4, PC_GATE, PC_MAIN), False, False),
    ]
    with ThreadPoolExecutor(max_workers=3) as ex:
        runs = list(ex.map(lambda c: _run(*c[:3], frt=c[3], ser560=c[4]), cases))
    stacd, flag2, off = runs
    out["runs"] = runs

    rep.check("动态 D1：三组全部 phase=spi / error=None，40 s 两组自然触发 FRT_BE vec 0x3E",
              all(r["phase"] == "spi" and r["error"] is None for r in runs)
              and all((r["b_count"] or 0) > 100 for r in (stacd, flag2))
              and all(len(r["frt_irq"]) >= 1 for r in (stacd, flag2)),
              [{"label": r["label"], "phase": r["phase"], "error": r["error"],
                "b_count": r["b_count"], "frt": r["frt_irq"]} for r in runs])

    e_t4 = [x for x in stacd["reg_sample"] if x["pc"] == hex(PC_T4)]
    e_gate = [x for x in stacd["reg_sample"] if x["pc"] == hex(PC_GATE)]
    rep.check("动态 D2：Task 4 入口 `0x8C486` 自然命中 1 次带 `stacd=0x8082`；"
              "`0x8C49E` 见 `r8=0x2`（`stacd&0x3F=2 < 5`），走早退分支；"
              "主路径 `0x8C50C`/`0x8EB2C` 0 命中",
              len(e_t4) == 1 and e_t4[0]["regs"].get("0x4") == hex(0x8082)
              and len(e_gate) == 1 and e_gate[0]["regs"].get("0x8") == "0x2"
              and stacd["reg_counts"][hex(PC_MAIN)] == 0
              and _early_taken(0x8082) and not _can_call_install(0x8082),
              {"entry": e_t4, "gate": e_gate, "counts": stacd["reg_counts"]})

    rep.check("动态 D3：`flag2 0x4000` 3 处自然写者中 `0x81442`=1、`0xA63D6`=1、"
              "`0xA63A0`=0，共 2 次 → 排除 `0x8EB48 wai_flg(2,0x4000,3)` flag 饥饿，"
              "阻塞严格位于 Task 4 入口 `stacd` 早退门",
              flag2["reg_counts"][hex(0x081442)] == 1
              and flag2["reg_counts"][hex(0x0A63A0)] == 0
              and flag2["reg_counts"][hex(0x0A63D6)] == 1,
              {"flag2_writers": flag2["reg_counts"], "samples": flag2["reg_sample"][:4]})

    rep.check("动态 D4：`[0x3FF5F]` 自然写值仅 `{0x0,0x3}`（从不等于 8）；"
              "结合静态 S3，该字节仅影响 `0x8E134` 与 `0x8EB2C` 次序，非 `/install` 门控",
              set(stacd["stw_vals"]).issubset({"0x0", "0x3"})
              and "0x3" in stacd["stw_vals"],
              {"vals": stacd["stw_vals"], "sample": stacd["stw_sample"][:6]})

    e_off = [x for x in off["reg_sample"] if x["pc"] == hex(PC_T4)]
    rep.check("动态 D5：5 s 全默认关对照 Task 4 入口同样 `stacd=0x8082`、"
              "主路径 `0x8C50C` 0 命中（完全自然启动参数）",
              off["phase"] == "spi" and off["error"] is None
              and len(e_off) == 1 and e_off[0]["regs"].get("0x4") == hex(0x8082)
              and off["reg_counts"][hex(PC_GATE)] == 1
              and off["reg_counts"][hex(PC_MAIN)] == 0,
              {"entry": e_off, "counts": off["reg_counts"]})

    rep.note("boundary", "23 处 sta_tsk(4,stacd) 中 0x8CFFC(0x6)/0x8CF3E(0x30)/"
                         "0x8CF7E(0x31)/0x8CFC0(0x832) 等可通过 stacd 门，但纯底座未自然到达；"
                         "真机何时以 (stacd&0x3F)>=5 启动 Task 4 仍未证，P1 仍 OPEN。")


def main():
    rep = Reporter()
    out = {"round": 216,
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
