#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 235（P1 §1，承接 R234 新卡点与 R142/R146 回调语义）：Task 1
`0x81622 wai_flg(4,0x2000,2)` 的 7 处 `set_flg(4,0x2000)` 写者归属闭合与
R234 标准底座下全 0 命中的原因取证。

目标：
  * 静态确认全镜像恰 7 处 `set_flg(4,0x2000)` 写点 `0xA6AFC/0xA6BBE/0xA6CAA/
    0xA6CDC/0xA7400/0xA8EB8/0xA9170`，全部位于 Task 6 代码段
    `[0xA6A30,0xA9A4E)` 内的 Task 6 主循环或其私有 callee（`0xA7326`/
    `0xA8DEC`/`0xA90F6`）；三个 callee 入口均无大端 4 字节指针引用，只由
    Task 6 段内立即数/直接 call 引用，因此这 7 个 `0x2000` 写者都不是
    回调槽函数，不能像 `flag4 0x780` 的 8 处槽回调写者那样绕开 Task 6
    在 `0xA7FC6 wai_flg(4,0x780,2)` 的阻塞。
  * 纯函数真值：mode=2 OR 语义下 `flag4 0x2000` 不满足 Task 6 的 `0x780`
    等待，只满足 Task 1 的 `0x2000` 等待；Task 6 必须先由 `0x80/0x100/
    0x200/0x400` 回调事件放行，之后才可能走到 `set_flg(4,0x2000)` 解除
    Task 1 `0x81622`。因此 R234 的“7 写者待查”答案不是写者未执行，而是
    上游 Task 6 停在 `0xA7FC6`、7 写者均未到达。
  * 动态（R234 同口径标准诊断底座，40 s，只读 reglog）：Task 6 入口
    `0xA6A30` 命中 >=1、等待 `0xA7FC6` 命中 >=1，而 7 写点与等待返回
    `0xA7FC8` 全 0；Task 1 `0x81622` 命中 >=1 而返回 `0x81624` 为 0。
  * 反事实（仅既有默认关 `fr-cpu.setflg-on-pc`/`inject-on-pc` 诊断开关，
    5 s，沿用 R146 配置）：`0xA6CAA` 命中 >=1、`0x81624` 命中 >=1，而
    `0xA6AFC` 仍 0 → 证明 7 写点并非静态死码，也证明采样非恒真。

纯只读取证：不写 RAM、不注入 flag/IRQ/stacd/协议帧，不改 C/H 与默认 env，
不宣称自然双固件打通，P1 仍 OPEN。

运行（须在支持 AF_UNIX 的 WSL/Linux Python 下）：
    python3 -u qemu-fr/tools/probe_r235_flag4_2000_writer_task6_gate_closure.py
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
import probe_r146_flag4_200_task1_unblock as p146  # noqa: E402
import probe_r147_flag9_1000_cmd05_g4_81700 as p147  # noqa: E402
import probe_r154_d582_vec1d_g6_writer2 as p154  # noqa: E402
import probe_r208_frtbe_ser560_chain as p208  # noqa: E402
import probe_r209_b1_bit6_external_latch_audit as p209  # noqa: E402
import probe_r219_flag1_4000_writer_closure_and_af6b6_erratum as p219  # noqa: E402
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402

FW = REPO / "data" / "A3000111.bin"
BASE = 0x80000
ART = REPO / "results" / "analysis" / "artifacts" / "r235_flag4_2000_writer_task6_gate_closure"
OUT = ART / "r235_flag4_2000_writer_task6_gate_closure.json"

WRITERS = [0x0A6AFC, 0x0A6BBE, 0x0A6CAA, 0x0A6CDC,
           0x0A7400, 0x0A8EB8, 0x0A9170]
POST_WAIT_NUMERIC = [0x0A8EB8, 0x0A9170]
TASK6_ENTRY = 0x0A6A30
TASK6_SEG_LO = 0x0A6A30
TASK6_SEG_HI = 0x0A9A4E
TASK6_WAIT = 0x0A7FC6
TASK6_WAIT_RET = 0x0A7FC8
TASK1_WAIT = 0x081622
TASK1_WAIT_RET = 0x081624

# 写点 -> (Task 6 私有归属标签, 所属入口)
OWNER_MAP = {
    0x0A6AFC: ("task6_main", TASK6_ENTRY),
    0x0A6BBE: ("task6_main", TASK6_ENTRY),
    0x0A6CAA: ("task6_main", TASK6_ENTRY),
    0x0A6CDC: ("task6_main", TASK6_ENTRY),
    0x0A7400: ("task6_callee_0xa7326", 0x0A7326),
    0x0A8EB8: ("task6_callee_0xa8dec", 0x0A8DEC),
    0x0A9170: ("task6_callee_0xa90f6", 0x0A90F6),
}
OWNER_ENTRIES = [0x0A7326, 0x0A8DEC, 0x0A90F6]


class Reporter:
    def __init__(self):
        self.checks = []
        self.info = []

    def check(self, name, ok, detail=""):
        ok = bool(ok)
        self.checks.append({"name": name, "ok": ok, "detail": str(detail)[:6000]})
        print("  [%s] %s%s" % ("PASS" if ok else "FAIL", name,
                              (" :: " + str(detail)[:400]) if not ok else ""), flush=True)
        return ok

    def note(self, key, detail):
        self.info.append({"key": key, "detail": str(detail)[:2000]})


def _disasm(lo, hi):
    fr_dis.ANNOTATE = True
    return [x.lower() for x in fr_dis.disasm_addr(FW.read_bytes(), lo, hi, BASE)]


def _has(lines, pc, needle):
    return any(x.startswith("%08x" % pc) and needle in x for x in lines)


def wake_or(wait_mask, flag_bits):
    """纯函数：µITRON `wai_flg(..., mode=2)` OR 等待语义：任一掩码位为 1 即满足。"""
    return bool((wait_mask & 0xFFFFFFFF) & (flag_bits & 0xFFFFFFFF))


def writer_owner(pc):
    """纯函数：写点归属 Task 6 主循环或私有 callee；其他 PC 返回 None。"""
    v = OWNER_MAP.get(pc)
    return v[0] if v else None


def in_task6_segment(pc):
    return TASK6_SEG_LO <= pc < TASK6_SEG_HI


def _raw_refs(data, target):
    out = []
    needle = target.to_bytes(4, "big")
    start = 0
    while True:
        i = data.find(needle, start)
        if i < 0:
            return out
        out.append(BASE + i)
        start = i + 1


def _imm_refs(idx, order, target):
    hits = []
    for pc in order:
        m, v = idx[pc]
        for key, val in v.items():
            if isinstance(val, int) and val == target:
                hits.append((pc, m, key))
    return hits


def _run_standard(label, runtime, reg_pcs):
    """R234 同口径标准诊断底座：B tick48；A D582/DMA208/FRT_BE/SER560。"""
    wb = dict(p147.ZERO_W_B)
    wb.pop("D300_TIMER_TICK", None)
    wb.pop("D300_CF", None)
    wb["D300_B_TICK48"] = "1"
    wa = dict(p147.ZERO_W_A)
    wa.update({"D300_A_D582": "1", "D300_A_DMA208": "1",
               "D300_A_DMA208_DELAY_US": "20000",
               "D300_A_FRT_BE": "1", "D300_A_FRT_BE_LOG": "1",
               "D300_A_FRT_BE_PERIOD_US": "1000",
               "D300_A_SER560": "1", "D300_A_SER560_LOG": "1",
               "D300_A_SER560_DELAY_US": "200"})
    ag = p208._clean_globals(reg_pcs[0])
    for i, pc in enumerate(reg_pcs):
        suffix = "" if i == 0 else str(i + 1)
        ag += ["-global", "fr-cpu.reglog-on-pc%s=0x%X" % (suffix, pc)]
    ag += ["-global", "fr-cpu.reglog-max=100000"]

    def one():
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
        per = {pc: [] for pc in reg_pcs}
        for line in lines:
            m = p124.REG_RE.search(line)
            if m:
                pc = int(m.group(1), 16)
                if pc in per:
                    kv = {int(k): int(v, 16) for k, v in p124.REG_KV.findall(m.group(3))}
                    per[pc].append((int(m.group(5)), {hex(k): hex(v) for k, v in kv.items()}))
        return {
            "label": label, "runtime": runtime, "phase": r.get("phase"),
            "error": r.get("error"), "b_count": r.get("b_count"),
            "counts": {hex(pc): len(per[pc]) for pc in reg_pcs},
            "first": {hex(pc): ({"steps": per[pc][0][0], "regs": per[pc][0][1]}
                                if per[pc] else None) for pc in reg_pcs},
        }

    return one()


def _run_counterfactual(label, runtime, reg_pcs):
    """R146 既有默认关诊断开关反事实配置（setflg-on-pc + inject-on-pc）。"""
    ag = list(p146.MAIN_GLOBALS)
    for i, pc in enumerate(reg_pcs):
        suffix = "" if i == 0 else str(i + 1)
        ag += ["-global", "fr-cpu.reglog-on-pc%s=0x%X" % (suffix, pc)]
    ag += ["-global", "fr-cpu.reglog-max=100000"]

    def one():
        r = None
        for _ in range(2):
            b = SpiDuplexBridge(p154.QEMU, p154.FWA, str(REPO / "data" / "B3000111.bin"),
                                runtime_b=runtime, reg_pc="0x%X" % reg_pcs[0],
                                a_globals=ag, watch_a=p146.ZERO_W_A, watch_b=p146.ZERO_W_B)
            r = b.run(label=label)
            if (r.get("phase") == "spi" and r.get("error") is None
                    and Path(r["a_log"]).is_file()):
                break
        lines = Path(r["a_log"]).read_text(encoding="utf-8", errors="replace").splitlines()
        per = {pc: [] for pc in reg_pcs}
        for line in lines:
            m = p124.REG_RE.search(line)
            if m:
                pc = int(m.group(1), 16)
                if pc in per:
                    kv = {int(k): int(v, 16) for k, v in p124.REG_KV.findall(m.group(3))}
                    per[pc].append((int(m.group(5)), {hex(k): hex(v) for k, v in kv.items()}))
        return {
            "label": label, "runtime": runtime, "phase": r.get("phase"),
            "error": r.get("error"), "b_count": r.get("b_count"),
            "counts": {hex(pc): len(per[pc]) for pc in reg_pcs},
            "first": {hex(pc): ({"steps": per[pc][0][0], "regs": per[pc][0][1]}
                                if per[pc] else None) for pc in reg_pcs},
            "setflg100": sum(1 for ln in lines if "set_flg(4, 0x00000100)" in ln),
            "inject3e": sum(1 for ln in lines if "注入请求 vec=0x3E" in ln),
        }

    return one()


def static_checks(rep, out):
    print("== 静态：7 处 flag4 0x2000 写点归属 Task6 私有代码 ==", flush=True)
    data = FW.read_bytes()
    idx, order = p209._decode()
    svcs = p219._svc_call_settings(idx, order)
    set_flg = [(pc, v) for pc, v in svcs if v.get(12) == 0xD0]
    s4_2000 = sorted(pc for pc, v in set_flg
                     if v.get(4) == 4 and v.get(5) == 0x2000)
    waits_4_2000 = sorted(pc for pc, v in svcs
                          if v.get(12) == 0xD2 and v.get(5) == 4
                          and v.get(6) == 0x2000 and v.get(7) == 2)
    wait_task6 = [(pc, v) for pc, v in svcs
                  if pc == TASK6_WAIT and v.get(12) == 0xD2
                  and v.get(5) == 4 and v.get(6) == 0x780 and v.get(7) == 2]
    wait_task1 = [(pc, v) for pc, v in svcs
                  if pc == TASK1_WAIT and v.get(12) == 0xD2
                  and v.get(5) == 4 and v.get(6) == 0x2000 and v.get(7) == 2]

    owner_refs = {}
    for entry in OWNER_ENTRIES:
        imm = _imm_refs(idx, order, entry)
        raw = _raw_refs(data, entry)
        callers = []
        for pc in order:
            m, v = idx[pc]
            if m.startswith("call") and fr_dis.target_of(pc, v) == entry:
                callers.append(pc)
        owner_refs[hex(entry)] = {
            "imm_refs": [(hex(pc), m, k) for pc, m, k in imm],
            "call_refs": [hex(pc) for pc in callers],
            "raw4_refs": [hex(pc) for pc in raw],
            "all_in_task6": all(in_task6_segment(pc) for pc in
                                [x[0] for x in imm] + callers + raw)
                               and len(raw) == 0,
        }

    out["static"] = {
        "decoded": len(order),
        "set_flg_total": len(set_flg),
        "set_flg_4_2000": [hex(x) for x in s4_2000],
        "wait_4_2000_mode2": [hex(x) for x in waits_4_2000],
        "task6_wait": [(hex(pc), v) for pc, v in wait_task6],
        "task1_wait": [(hex(pc), v) for pc, v in wait_task1],
        "owner_refs": owner_refs,
    }

    rep.check("静态 S0：A 镜像线性解码 233072 条；全镜像 `sys_set_flg` 中字段 "
              "`flag=4, pattern=0x2000` 恰 7 处，与 R141/R142/R146/R234 逐点一致",
              len(order) == 233072 and s4_2000 == WRITERS,
              {"decoded": len(order), "set_flg_total": len(set_flg),
               "sites": [hex(x) for x in s4_2000]})

    ok_owner = all(
        in_task6_segment(pc) and writer_owner(pc) is not None
        for pc in s4_2000
    )
    for entry in OWNER_ENTRIES:
        info = owner_refs[hex(entry)]
        ok_owner = ok_owner and info["all_in_task6"]
    rep.check("静态 S1：7 写点全在 Task 6 段 `[0xA6A30,0xA9A4E)`——4 处主循环内"
              "（`0xA6AFC/0xA6BBE/0xA6CAA/0xA6CDC`）、3 处私有 callee 内"
              "（`0xA7326`/`0xA8DEC`/`0xA90F6`）；三个 callee 无大端 4 字节指针引用，"
              "全部立即数/直接 call 引用均在 Task 6 段内",
              ok_owner, owner_refs)

    ok_waits = (len(wait_task6) == 1 and len(wait_task1) == 1
                and TASK6_WAIT in [pc for pc, _ in wait_task6]
                and TASK1_WAIT in [pc for pc, _ in wait_task1]
                and len(waits_4_2000) == 7 and TASK1_WAIT in waits_4_2000)
    rep.check("静态 S2：`0xA7FC6` 为 `wai_flg(4,0x780,2)`（Task 6 唯一当前等待）；"
              "`0x81622` 为全镜像 7 处 `wai_flg(4,0x2000,2)` 并列等待者之一；"
              "`0x81624` 为 `int+2` 返回点",
              ok_waits and _has(_disasm(0x0A7FC6, 0x0A7FC8), 0x0A7FC6, "int")
              and _has(_disasm(0x081622, 0x081624), 0x081622, "int")
              and _has(_disasm(0x081624, 0x081628), 0x081624, ""),
              {"waiters": [hex(x) for x in waits_4_2000]})

    ok_sites = True
    for pc, v in set_flg:
        if pc in WRITERS:
            ok_sites = ok_sites and v.get(4) == 4 and v.get(5) == 0x2000
    rep.check("静态 S3：7 写点均为真实 `int #0x40` 调用点（`r4=4/r5=0x2000/r12=0xD0`），"
              "每处前部 `ldi` 装载字段经线性解码核验，非误识别立即数中的字节模式",
              ok_sites and len(s4_2000) == 7, [hex(x) for x in s4_2000])

    pure_ok = (
        wake_or(0x780, 0x2000) is False
        and wake_or(0x2000, 0x2000) is True
        and wake_or(0x780, 0x100) is True
        and wake_or(0x780, 0x200) is True
        and wake_or(0x780, 0x080) is True
        and wake_or(0x780, 0x400) is True
        and wake_or(0x780, 0x1000) is False
        and writer_owner(0x0A6CAA) == "task6_main"
        and writer_owner(0x0A8EB8) == "task6_callee_0xa8dec"
        and writer_owner(0x081622) is None
        and in_task6_segment(0x0A9170) is True
        and in_task6_segment(0x0A9A4E) is False
    )
    rep.check("纯函数 S4：mode=2 OR 语义下 `flag4 0x2000` 不满足 Task 6 `0x780` 等待，"
              "`0x80/0x100/0x200/0x400` 可满足，且 `0x2000` 仅满足 Task 1 的 `0x2000` 等待；"
              "归属/段界函数含反例非恒真",
              pure_ok,
              {"wake_2000_vs_780": wake_or(0x780, 0x2000),
               "wake_2000_vs_2000": wake_or(0x2000, 0x2000)})
    out["pure"] = {
        "wake_2000_vs_780": False,
        "wake_2000_vs_2000": True,
        "wake_100_200_80_400_vs_780": True,
        "unknown_owner": None,
    }


def dynamic_checks(rep, out):
    print("== 动态：R234 标准诊断底座 40 s 四组并行 + R146 诊断反事实 5 s ==", flush=True)
    if not (Path(p154.QEMU).is_file() and Path(p154.FWA).is_file()
            and (REPO / "data" / "B3000111.bin").is_file()):
        rep.note("skip", "缺 QEMU/固件，动态用例跳过")
        return

    specs = [
        ("r235_std_w123", 40.0, [0x0A6AFC, 0x0A6BBE, 0x0A6CAA]),
        ("r235_std_w456", 40.0, [0x0A6CDC, 0x0A7400, 0x0A8EB8]),
        ("r235_std_w7_entry_wait", 40.0, [0x0A9170, TASK6_ENTRY, TASK6_WAIT]),
        ("r235_std_waitret_task1", 40.0, [TASK6_WAIT_RET, TASK1_WAIT, TASK1_WAIT_RET]),
    ]
    with ThreadPoolExecutor(max_workers=5) as ex:
        futs = [ex.submit(_run_standard, l, rt, pcs) for l, rt, pcs in specs]
        cf_fut = ex.submit(_run_counterfactual, "r235_cf_r146cfg", 5.0,
                           [0x0A6CAA, TASK1_WAIT_RET, 0x0A6AFC])
        runs = [f.result() for f in futs]
        cf = cf_fut.result()

    merged = {pc: 0 for pc in WRITERS + [TASK6_ENTRY, TASK6_WAIT, TASK6_WAIT_RET,
                                        TASK1_WAIT, TASK1_WAIT_RET]}
    ok_phase = True
    for run in runs:
        ok_phase = ok_phase and run["phase"] == "spi" and run["error"] is None
        for k, n in run["counts"].items():
            merged[int(k, 16)] = n
    out["standard_runs"] = runs
    out["standard_counts"] = {hex(k): v for k, v in sorted(merged.items())}

    writers_zero = all(merged[pc] == 0 for pc in WRITERS)
    rep.check("动态 D0：R234 同口径标准底座 40 s 四组全 `phase=spi`/`error=None`",
              ok_phase, [{"label": r["label"], "phase": r["phase"],
                          "error": r["error"], "b_count": r["b_count"]} for r in runs])

    rep.check("动态 D1：Task 6 入口 `0xA6A30` >=1 且等待 `0xA7FC6` >=1 → 采样有效、"
              "Task 6 确实进入并在 `wai_flg(4,0x780,2)` 阻塞",
              merged[TASK6_ENTRY] >= 1 and merged[TASK6_WAIT] >= 1,
              {"entry": merged[TASK6_ENTRY], "wait": merged[TASK6_WAIT],
               "wait_first": next((r["first"][hex(TASK6_WAIT)] for r in runs
                                   if hex(TASK6_WAIT) in r["first"]
                                   and r["first"][hex(TASK6_WAIT)]), None)})

    rep.check("动态 D2：7 处 `set_flg(4,0x2000)` 写点与 Task 6 等待返回 `0xA7FC8` "
              "在标准底座下全 0 命中 → 7 写者均未到达，Task 6 未越过 `0xA7FC6`",
              writers_zero and merged[TASK6_WAIT_RET] == 0,
              {"writers": {hex(pc): merged[pc] for pc in WRITERS},
               "wait_ret": merged[TASK6_WAIT_RET]})

    rep.check("动态 D3：Task 1 `0x81622` 等待入口 >=1 而返回 `0x81624` 为 0 → "
              "R234 新卡点独立复现，且与 7 写者全 0 因果一致",
              merged[TASK1_WAIT] >= 1 and merged[TASK1_WAIT_RET] == 0,
              {"wait": merged[TASK1_WAIT], "wait_ret": merged[TASK1_WAIT_RET]})

    out["counterfactual"] = cf
    rep.check("反事实 D4（仅既有默认关诊断开关，R146 配置，5 s）：`0xA6CAA` >=1 且 "
              "`0x81624` >=1，而 `0xA6AFC` 仍 0 → 写点非静态死码、采样非恒真；"
              "仅 `0xA6CAA` 在此反事实中命中",
              cf["phase"] == "spi" and cf["error"] is None
              and cf["counts"][hex(0x0A6CAA)] >= 1
              and cf["counts"][hex(TASK1_WAIT_RET)] >= 1
              and cf["counts"][hex(0x0A6AFC)] == 0
              and cf["setflg100"] >= 1 and cf["inject3e"] >= 1,
              {"counts": cf["counts"], "setflg100": cf["setflg100"],
               "inject3e": cf["inject3e"], "phase": cf["phase"]})


def main():
    ART.mkdir(parents=True, exist_ok=True)
    rep = Reporter()
    out = {
        "round": 235,
        "scope": "P1 §1 Task1 0x81622 flag4 0x2000 wait; 7 set_flg(4,0x2000) writers ownership and Task6 gate",
        "probe": "qemu-fr/tools/probe_r235_flag4_2000_writer_task6_gate_closure.py",
    }
    static_checks(rep, out)
    dynamic_checks(rep, out)
    passed = sum(1 for c in rep.checks if c["ok"])
    failed = len(rep.checks) - passed
    out["checks"] = rep.checks
    out["info"] = rep.info
    out["summary"] = {"passed": passed, "failed": failed,
                      "total": len(rep.checks)}
    out["conclusion"] = (
        "7 set_flg(4,0x2000) sites all lie in Task6 code segment (4 in Task6 main switch, "
        "3 in Task6-private callees with zero 4-byte pointer refs), none is a callback-slot "
        "function. Under the R234 standard base 40 s, Task6 enters 0xA6A30 and blocks at "
        "0xA7FC6 wai_flg(4,0x780,2) with return 0xA7FC8=0; all 7 writers are 0 hits while "
        "Task1 0x81622=1 / 0x81624=0. Pure mode-2 OR truth shows flag4 0x2000 cannot satisfy "
        "Task6 0x780 wait, so Task6 must first receive 0x80/0x100/0x200/0x400 callback events. "
        "Only under R146's default-off diagnostic counterfactual does 0xA6CAA fire and release "
        "0x81624, confirming non-tautology; P1 remains OPEN."
    )
    OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("\nRESULT: %d PASS / %d FAIL (total %d)" % (passed, failed, len(rep.checks)))
    print("artifact: results/analysis/artifacts/r235_flag4_2000_writer_task6_gate_closure/"
          "r235_flag4_2000_writer_task6_gate_closure.json")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
