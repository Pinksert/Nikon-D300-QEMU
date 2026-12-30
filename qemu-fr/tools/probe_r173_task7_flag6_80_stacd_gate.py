#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 173（P1 §1）：Task7 `[0x456D7]`=`stacd & 0x0F` 四路分派与 `flag6 0x80` 自然写者链

承接 R170 把 Task1 第一自然阻塞收敛为 `0x8C79C wai_flg(1,0x8000,2)` ←
`0x8C600 set_flg(1,0x8000)` ← Task4 `0x8C562 wai_flg(6,0x80,2)`。本轮用
`emu/fr_emu.py` 全镜像静态解码 + 既有默认关诊断底座的定向 QEMU 双机运行核验：

  - 纠正 KNOWN_ISSUES.md 旧表述：`[0x456D7]` 不是“∉{4,0xB,1,2} 才置 flag6 0x80”，
    而是四路分派 `==4→set_flg(6,0x80)`、`==0xB→0x40`、`==1→0x100`、`==2→0x20`，
    四者皆不等则 `bra` 跳过（不置位）；
  - Task7 入口 `0xA9A8A` 把 `(stacd & 0x0F)` 写入 `[0x456D7]`，退出 `0xA9B74` 清 0；
    全镜像 15 处 `sys_sta_tsk(7,*)` 中仅 `0x0AC9AA` 传 `stacd=0x24`（`&0xF=4`）
    可武装 `flag6 0x80`，而 Task1 `0x8193C` 传 `0x11`（`&0xF=1`）走 `0x100` 支路；
  - 动态确认自然 `0x0AC9AA`→`[0x456D7]=4`→`0xAA160 set_flg(6,0x80)`→`0xA9B74` 清 0
    闭环，以及 Task4 `0x8C562` 仅在 R159 延迟 UART1 注入下到达、其后 `0x8C600` 多出
    第 3 次 `set_flg(1,0x8000)`。

底座沿用 R170（g4b + `D300_A_D582=1` + `D300_A_DMA208=1` +
`D300_A_DMA208_DELAY_US=20000` + B `D300_CF=1`/`D300_TIMER_TICK=1`），
含 `setflg-on-pc=0x81720` 与 `inject-on-pc=0x0ADEB6` 等既有默认关诊断，
**不是自然双固件打通**；未改 C/H、未新增环境变量、未写自然 RAM 或伪造 IRQ/flag。

运行：
    python3 -u qemu-fr/tools/probe_r173_task7_flag6_80_stacd_gate.py
"""
import bisect
import json
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
for extra in (REPO / "emu", REPO / "qemu-fr" / "tools"):
    if str(extra) not in sys.path:
        sys.path.insert(0, str(extra))

import probe_r129_step_state_machine as p129  # noqa: E402
import probe_r147_flag9_1000_cmd05_g4_81700 as p147  # noqa: E402
import probe_r154_d582_vec1d_g6_writer2 as p154  # noqa: E402
import probe_r170_dma208_delay_writer1_phase as p170  # noqa: E402
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402

FW = REPO / "data" / "A3000111.bin"
FWB = REPO / "data" / "B3000111.bin"
ART = REPO / "results" / "analysis" / "artifacts" / "r173_task7_flag6_80_stacd_gate"
OUT = ART / "r173_task7_flag6_80_stacd_gate.json"
A_BASE = 0x80000
STACD_ADDR = 0x456D7
RUNTIME = 60.0


class Reporter:
    def __init__(self):
        self.checks = []

    def check(self, name, ok, detail=""):
        ok = bool(ok)
        self.checks.append({"name": name, "ok": ok, "detail": str(detail)[:4000]})
        print("  [%s] %s%s" % ("PASS" if ok else "FAIL", name,
                              (" :: " + str(detail)[:300]) if not ok else ""), flush=True)
        return ok


def _sites():
    return p129.load_sites(FW.read_bytes(), A_BASE)


def _idx(sites):
    return {s[0]: i for i, s in enumerate(sites)}


def _insn(sites, idx, pc, mnem, **want):
    i = idx.get(pc)
    if i is None or sites[i][1] != mnem:
        return False
    v = sites[i][2]
    return all((k in v and v[k] == val) for k, val in want.items())


def _stacd_sta_sites(sites):
    """严格枚举 sys_sta_tsk(7, stacd)：要求 r0=7 立即数 + r5=stacd 立即数 + r12=-23。"""
    out = []
    for i, (pc, m, v, sz) in enumerate(sites):
        if m != "int" or v.get("u8") != 64 or p129.svc_of_int(sites, i) != -23:
            continue
        pre = p129.ldi_pre(sites, i, 12)
        if pre.get(4) != 7:
            continue
        stacd = pre.get(5)
        if stacd is None:
            continue
        out.append((pc, stacd, stacd & 0x0F))
    return out


def _gate_quad(sites, idx, cmp_pcs, writer_pcs, default_pc, default_mnem):
    """核验 4 路 cmp/beq → set_flg(6, bit) 与默认旁路。"""
    bits = (0x80, 0x40, 0x100, 0x20)
    cmps = (4, 0xB, 1, 2)
    ok = True
    for cp, wp, cv, bv in zip(cmp_pcs, writer_pcs, cmps, bits):
        i = idx.get(cp)
        if i is None or sites[i][1] != "cmp" or sites[i][2].get("u4") != cv:
            ok = False
            continue
        # beq 在 cmp 之后且目标落在 writer 的 ldi 准备段
        j = i + 1
        if j >= len(sites) or sites[j][1] != "beq":
            ok = False
            continue
        tgt = p129.rel_target(sites[j][0], sites[j][3], sites[j][2])
        if tgt is None or not (wp - 12 <= tgt <= wp):
            ok = False
            continue
        pre = p129.ldi_pre(sites, idx[wp], 8)
        if pre.get(5) != bv or pre.get(4) != 6 or pre.get(12) != 208:
            ok = False
    if not _insn(sites, idx, default_pc, default_mnem):
        ok = False
    return ok


def static_checks(rep):
    sites = _sites()
    idx = _idx(sites)

    refs = [(p, m, v) for p, m, v, _sz in sites
            if any(k.startswith("i") and a == STACD_ADDR for k, a in v.items())]
    writes = [(p, m, v) for p, m, v, _sz in sites
              if m in ("stb", "sth", "st") and v.get("rj") == 12
              and p129.ldi_pre(sites, _idx(sites)[p], 4).get(12) == STACD_ADDR]
    rep.check("静态 S1：全镜像 [0x456D7] 恰 22 处 ldi:20 引用、仅 2 处直接写"
              "（入口 0xA9A8A 写 stacd&0x0F、退出 0xA9B74 清 0）",
              len(refs) == 22
              and [w[0] for w in writes] == [0xA9A8A, 0xA9B74]
              and _insn(sites, idx, 0xA9A82, "ldi:8", i8=15, ri=0)
              and _insn(sites, idx, 0xA9A84, "and", rj=0, ri=4)
              and _insn(sites, idx, 0xA9A86, "ldi:20", i20=STACD_ADDR, ri=12)
              and _insn(sites, idx, 0xA9A8A, "stb", rj=12, ri=4)
              and _insn(sites, idx, 0xA9B6E, "ldi:8", i8=0, ri=0)
              and _insn(sites, idx, 0xA9B70, "ldi:20", i20=STACD_ADDR, ri=12)
              and _insn(sites, idx, 0xA9B74, "stb", rj=12, ri=0),
              {"refs": len(refs), "writes": [hex(w[0]) for w in writes]})

    rep.check("静态 S2：0xAA140..0xAA160 与 0xAC454..0xAC476 是四路分派"
              "（4→flag6 0x80，0xB→0x40，1→0x100，2→0x20；全不等旁路不置位）",
              _gate_quad(sites, idx,
                         (0xAA140, 0xAA146, 0xAA14C, 0xAA152),
                         (0xAA160, 0xAA16C, 0xAA17A, 0xAA186),
                         0xAA188, "add")
              and _gate_quad(sites, idx,
                             (0xAC454, 0xAC45A, 0xAC460, 0xAC466),
                             (0xAC476, 0xAC482, 0xAC490, 0xAC49C),
                             0xAC4A0, "ldi:8")
              and _insn(sites, idx, 0xAA156, "bra")
              and p129.rel_target(0xAA156, sites[idx[0xAA156]][3], sites[idx[0xAA156]][2]) == 0xAA188
              and _insn(sites, idx, 0xAC46A, "bra:d")
              and p129.rel_target(0xAC46A, sites[idx[0xAC46A]][3], sites[idx[0xAC46A]][2]) == 0xAC4A0,
              "四路 cmp/目标或旁路解码不符（旧‘∉{4,0xB,1,2} 才置 0x80’表述已推翻）")

    sta7 = _stacd_sta_sites(sites)
    arm4 = [(pc, st) for pc, st, m in sta7 if m == 4]
    st11 = [(pc, st) for pc, st, m in sta7 if st == 0x11]
    computed_sta7 = [0x088970, 0x08A8C4]
    rep.check("静态 S3：全镜像 15 处 sys_sta_tsk(7,stacd)（13 处立即数 + 2 处 r5=0x40+r6 计算）"
              "中立即数仅 0x0AC9AA 的 stacd=0x24（&0xF=4）可武装 flag6 0x80；"
              "Task1 0x8193C 的 stacd=0x11（&0xF=1）走 0x100",
              len(sta7) == 13
              and arm4 == [(0x0AC9AA, 0x24)]
              and [pc for pc, _ in st11] == [0x8193C, 0x81FBC, 0x820A2]
              and all(p129.svc_of_int(sites, idx[pc]) == -23
                      and p129.ldi_pre(sites, idx[pc], 8).get(4) == 7
                      and p129.ldi_pre(sites, idx[pc], 8).get(0) == 0x40
                      and any(sites[j][1] == "add" and sites[j][2].get("rj") == 0
                              for j in range(idx[pc] - 4, idx[pc]))
                      for pc in computed_sta7),
              {"imm_count": len(sta7), "computed": computed_sta7,
               "arm4": arm4, "stacd_11": st11, "all": sta7})

    rep.check("静态 S4：0x0AC9AA 上游 0xAC996 pol_flg(6,0x1000,3) 返回 r4==0 才放行"
              "（0xAC99E cmp #0,r4 / 0xAC9A0 bne:d → 0xAC9B0 跳过）",
              _insn(sites, idx, 0xAC992, "ldi:8", i8=150, ri=12)
              and _insn(sites, idx, 0xAC996, "int", u8=64)
              and p129.svc_of_int(sites, idx[0xAC996]) == -106
              and p129.ldi_pre(sites, idx[0xAC996], 8).get(5) == 6
              and _insn(sites, idx, 0xAC99E, "cmp", u4=0, ri=4)
              and p129.rel_target(0xAC9A0, sites[idx[0xAC9A0]][3], sites[idx[0xAC9A0]][2]) == 0xAC9B0
              and _insn(sites, idx, 0xAC9A2, "ldi:8", i8=7, ri=4)
              and _insn(sites, idx, 0xAC9A4, "ldi:8", i8=36, ri=5)
              and _insn(sites, idx, 0xAC9AA, "int", u8=64)
              and p129.svc_of_int(sites, idx[0xAC9AA]) == -23,
              "0x0AC9AA 上游 pol_flg 门控不符")

    rep.check("静态 S5：0xA9B60 call 0xA9FDE（含 0xAA160）后 0xA9B74 清 [0x456D7]=0 "
              "并 0xA9B82 sys_ext_tsk 终止 Task7",
              _insn(sites, idx, 0xA9B60, "call")
              and p129.rel_target(0xA9B60, sites[idx[0xA9B60]][3], sites[idx[0xA9B60]][2]) == 0xA9FDE
              and _insn(sites, idx, 0xAA160, "int", u8=64)
              and p129.svc_of_int(sites, idx[0xAA160]) == -48
              and _insn(sites, idx, 0xA9B82, "int", u8=64)
              and p129.svc_of_int(sites, idx[0xA9B82]) == -21,
              "Task7 退出清位链不符")

    rep.check("静态 S6：Task4 0x8C562 wai_flg(6,0x80,2) → 0x8C600 set_flg(1,0x8000) "
              "与 Task1 0x8C79C wai_flg(1,0x8000,2) 解码一致",
              _insn(sites, idx, 0x8C562, "int", u8=64)
              and p129.svc_of_int(sites, idx[0x8C562]) == -46
              and p129.ldi_pre(sites, idx[0x8C562], 8).get(5) == 6
              and p129.ldi_pre(sites, idx[0x8C562], 8).get(6) == 0x80
              and _insn(sites, idx, 0x8C5F4, "int", u8=64)
              and p129.svc_of_int(sites, idx[0x8C5F4]) == -27
              and _insn(sites, idx, 0x8C600, "int", u8=64)
              and p129.svc_of_int(sites, idx[0x8C600]) == -48
              and p129.ldi_pre(sites, idx[0x8C600], 8).get(5) == 0x8000
              and _insn(sites, idx, 0x8C79C, "int", u8=64)
              and p129.ldi_pre(sites, idx[0x8C79C], 8).get(5) == 1
              and p129.ldi_pre(sites, idx[0x8C79C], 8).get(6) == 0x8000,
              "Task4/Task1 等待与置位链解码不符")


def _run(label, pc, stw, late):
    wb = dict(p147.ZERO_W_B)
    wb.update(p154.TICK_ENV)
    wa = dict(p147.ZERO_W_A)
    wa["D300_A_D582"] = "1"
    wa["D300_A_DMA208"] = "1"
    wa["D300_A_DMA208_DELAY_US"] = "20000"
    ag = p154._a_globals(pc, "g4b")
    if stw is not None:
        ag += ["-global", "fr-cpu.stw-addr=0x%X" % stw,
               "-global", "fr-cpu.stw-len=1", "-global", "fr-cpu.stw-max=4000"]
    for attempt in range(2):
        b = SpiDuplexBridge(p154.QEMU, p154.FWA, str(FWB),
                            runtime_b=RUNTIME, reg_pc=pc, a_globals=ag,
                            watch_a=wa, watch_b=wb,
                            a_uart1_late_pairs=(8 if late else 0),
                            a_uart1_late_start_s=40.0, a_uart1_late_period_s=2.0)
        r = b.run(label=label)
        if r.get("phase") == "spi" and r.get("error") is None and Path(r["a_log"]).is_file():
            break
    lines = Path(r["a_log"]).read_text(encoding="utf-8", errors="replace").splitlines()
    hits = p170.p155._reg_hits(lines)
    stw_ev = p170.p155._stw_events(lines) if stw is not None else []
    return {
        "label": label, "pc": hex(pc), "stw": (hex(stw) if stw is not None else None),
        "late_uart1": bool(late), "phase": r.get("phase"), "error": r.get("error"),
        "b_count": r.get("b_count"),
        "hits": [{"steps": h["steps"],
                  "regs": {k: h["regs"].get(k) for k in (0, 4, 5, 6, 7, 12)}} for h in hits],
        "stw_events": [{"pc": hex(e["pc"]), "addr": hex(e["addr"]),
                        "old": e["old"], "new": e["new"], "steps": e["steps"]} for e in stw_ev],
    }


def dynamic_checks(rep, out):
    cases = [
        ("aa160_stw_a", 0xAA160, STACD_ADDR, False),
        ("aa160_stw_b", 0xAA160, STACD_ADDR, False),
        ("ac9aa", 0x0AC9AA, None, False),
        ("8193c_stw", 0x8193C, STACD_ADDR, False),
        ("aa17a", 0xAA17A, None, False),
        ("8c562_late", 0x8C562, None, True),
        ("8c562_base", 0x8C562, None, False),
        ("8c600_late", 0x8C600, None, True),
        ("8c600_base", 0x8C600, None, False),
        ("8c79c_late", 0x8C79C, None, True),
    ]
    with ThreadPoolExecutor(max_workers=4) as ex:
        results = list(ex.map(lambda c: _run(*c), cases))
    out["runs"] = results
    by = {r["label"]: r for r in results}

    def _write(r, pc, old, new):
        return [e for e in r["stw_events"]
                if e["pc"] == hex(pc) and e["addr"] == hex(STACD_ADDR)
                and e["old"] == old and e["new"] == new]

    rep.check("动态 D1：2 次独立运行中均自然出现 0x0AC9AA→[0x456D7] 0→4→"
              "0xAA160 set_flg(6,0x80)（r0=4/r4=6/r5=0x80）→0xA9B74 清 4→0 闭环",
              all(
                  _write(by[k], 0xA9A8A, 0, 4)
                  and any(h["regs"][0] == 4 and h["regs"][4] == 6
                          and h["regs"][5] == 0x80 and h["regs"][12] == 0xFFFFFFD0
                          for h in by[k]["hits"])
                  and _write(by[k], 0xA9B74, 4, 0)
                  and any(0 <= (c["steps"] - h["steps"]) <= 1000
                          for h in by[k]["hits"]
                          for c in _write(by[k], 0xA9B74, 4, 0))
                  for k in ("aa160_stw_a", "aa160_stw_b")),
              {k: {"hits": by[k]["hits"], "stw": by[k]["stw_events"]}
               for k in ("aa160_stw_a", "aa160_stw_b")})

    rep.check("动态 D2：唯一武装站点 0x0AC9AA 自然执行 sta_tsk(7,0x24)"
              "（r4=7/r5=0x24/r12=0xFFFFFFE9）",
              any(h["regs"][4] == 7 and h["regs"][5] == 0x24
                  and h["regs"][12] == 0xFFFFFFE9 for h in by["ac9aa"]["hits"]),
              by["ac9aa"]["hits"])

    rep.check("动态 D3：Task1 0x8193C 自然执行 sta_tsk(7,0x11)（r5=0x11）"
              "并在其后 1000 步内使 0xA9A8A 写 [0x456D7] 0→1",
              any(h["regs"][4] == 7 and h["regs"][5] == 0x11
                  and h["regs"][12] == 0xFFFFFFE9
                  and any(w["pc"] == "0xa9a8a" and w["old"] == 0 and w["new"] == 1
                          and 0 <= w["steps"] - h["steps"] <= 1000
                          for w in by["8193c_stw"]["stw_events"])
                  for h in by["8193c_stw"]["hits"]),
              {"hits": by["8193c_stw"]["hits"], "stw": by["8193c_stw"]["stw_events"]})

    rep.check("动态 D4：[0x456D7]=1 分支 0xAA17A 自然执行 set_flg(6,0x100)"
              "（r0=1/r4=6/r5=0x100），证实 stacd=0x11 不置 0x80",
              any(h["regs"][0] == 1 and h["regs"][4] == 6
                  and h["regs"][5] == 0x100 and h["regs"][12] == 0xFFFFFFD0
                  for h in by["aa17a"]["hits"]),
              by["aa17a"]["hits"])

    rep.check("动态 D5：Task4 0x8C562 wai_flg(6,0x80,2) 仅在 R159 延迟 UART1 注入下到达"
              "（late≥1、base=0，r5=6/r6=0x80/r7=2）",
              len(by["8c562_late"]["hits"]) >= 1
              and all(h["regs"][5] == 6 and h["regs"][6] == 0x80 and h["regs"][7] == 2
                      and h["regs"][12] == 0xFFFFFFD2 for h in by["8c562_late"]["hits"])
              and len(by["8c562_base"]["hits"]) == 0,
              {"late": by["8c562_late"]["hits"], "base": by["8c562_base"]["hits"]})

    rep.check("动态 D6：0x8C600 set_flg(1,0x8000) 在延迟注入下多出第 3 次写"
              "（late≥3、base=2，均 r4=1/r5=0x8000），且 Task1 0x8C79C 命中",
              len(by["8c600_late"]["hits"]) >= 3
              and len(by["8c600_base"]["hits"]) == 2
              and all(h["regs"][4] == 1 and h["regs"][5] == 0x8000
                      and h["regs"][12] == 0xFFFFFFD0 for h in by["8c600_late"]["hits"])
              and len(by["8c79c_late"]["hits"]) >= 1,
              {"late": by["8c600_late"]["hits"], "base": by["8c600_base"]["hits"],
               "8c79c": by["8c79c_late"]["hits"]})

    rep.check("动态 D7：全部 %d 运行桥接保持 phase=spi/error=None" % len(results),
              all(r["phase"] == "spi" and r["error"] is None for r in results),
              [r["label"] for r in results if r["phase"] != "spi" or r["error"] is not None])

    rep.check("汇总：静态 6 + 动态 7 全通过",
              all(c["ok"] for c in rep.checks), "存在未通过项")


def main():
    ART.mkdir(parents=True, exist_ok=True)
    rep = Reporter()
    out = {"round": 173, "checks": rep.checks}
    print("== 静态全镜像解码核验 ==", flush=True)
    static_checks(rep)
    print("== 动态核验（60 s × 10，并发 4；R170 底座 + R159 可选延迟 UART1）==", flush=True)
    dynamic_checks(rep, out)
    out["checks"] = rep.checks
    out["summary"] = {"pass": sum(1 for c in rep.checks if c["ok"]),
                      "fail": sum(1 for c in rep.checks if not c["ok"])}
    OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    for c in rep.checks:
        print(("PASS  " if c["ok"] else "FAIL  ") + c["name"])
    print("RESULT: %d PASS / %d FAIL" % (out["summary"]["pass"], out["summary"]["fail"]))
    return 0 if out["summary"]["fail"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
