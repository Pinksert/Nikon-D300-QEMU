#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 234（P1 §1，承接 R225 与用户两条静态/40 s 动态取证）：Task 1
`0x81490 wai_flg(3,0x2000,2)` 的生产者链闭合、实际唤醒返回与唤醒后断点定位。

复核并推进用户结论：
  * flag3 `0x2000` 无字面量直接 `set_flg(3,0x2000)` 写者；全镜像 213 处
    `sys_set_flg`（`r12=0xD0`）中 `r4=3` 的写点恰为 `0x0A63AC`/`0x0A63E2`，
    均从 `[0x3FE48+0x0E]=[0x3FE56]` 计算掩码装载（`lduh r8,r5`，编码 `0x0185`）。
  * 邮箱 1 转发：`0x81760` 先 `clr_flg(3,~0x2000)`（`0x81774`），再写
    `[0x417DC+0x0E]=0x2000`（`0x8178C`/`0x81792`），`0x8179C` `snd_msg(1,0x417DC)`
    （全镜像 15 处 `0xC1` 中唯一在邻近窗口装载 `0x2000` 的 `int` 点）。
    **细节补充**：`0x81760` 的直接 `call` 调用点有 2 处（`0x8147C` 与 `0x81DAC`，
    后者在 Task 1 后续函数 `0x81D30` 内、其后亦 `0x81DC0 wai_flg(3,0x2000,2)`），
    并非仅 `0x8147C` 一处；二者共用同一 `0x8179C` 发送指令点。
  * 动态（标准 40 s 底座，`D300_A_D582/DMA208/FRT_BE/SER560 + D300_B_TICK48`）：
    - `0x0A63E2` 在桥接 A 步计数 ~1.10e9–4.21e9 处（绝对步随并发/宿主节拍波动，
      但对应墙钟约前 1–5 s 内）以 `r4=3,r5=0x2000` 置 `flag3.0x2000`；同运行很快
      （实测 ~943 步后）`0x081492`（`0x81490 int #0x40` 之后第一条指令，非进入 syscall
      的 `0x81490` 本身）自然执行，`r0=0x2000` —— `wai_flg(3,0x2000,2)` 确实返回！
      R225 挂 `0x81490` 只测到进入，且下游 `0x81366` 未达是后续 `0x81622` 卡点所致。
    - 返回后 Task 1 在 `0x81400` 内继续经 `0x817A0` 返回到 `0x8149C`、走到
      `0x81516`（`0xAD144` 安装链入口）并返回 `0x8157C wai_flg(9,0x400,2)`（`0x8157E`）。
    - 新的精确断点下移至 `0x81622 wai_flg(4,0x2000,2)`（flag 4、掩码 `0x2000`、OR 模式 2）：
      同一次运行中 `0x81622` 入口命中 1，而其返回点 `0x81624` 与全部后续分支的共同
      汇合后继 `0x81680` 均为 0；60 s 延长运行 `0x8173C`（leave）/`0x81362`/`0x8199A` 仍全 0。

纯只读取证：不写 RAM、不注入 flag/IRQ/stacd/协议帧，不改 C/H 与默认 env，P1 仍 OPEN。

运行（须在支持 AF_UNIX 的 WSL/Linux Python 下）：
    python3 -u qemu-fr/tools/probe_r234_task5_mailbox1_flag3_wakeup_downstream.py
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
import probe_r219_flag1_4000_writer_closure_and_af6b6_erratum as p219  # noqa: E402
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402

FW = REPO / "data" / "A3000111.bin"
BASE = 0x80000
ART = REPO / "results" / "analysis" / "artifacts" / "r234_task5_mailbox1_flag3_wakeup_downstream"
OUT = ART / "r234_task5_mailbox1_flag3_wakeup_downstream.json"

SET3_A = 0x0A63AC
SET3_B = 0x0A63E2
SND_MSG_INT = 0x08179C
WAI3_INT = 0x081490
WAI3_RET = 0x081492
WAI4_2000_INT = 0x081622
WAI4_2000_RET = 0x081624

# `0x81400..0x81744` 内全部 10 处 `wai_flg`（`r12=0xD2`）：(int PC, r5 flag, r6 mask, r7 mode)
WAI_TABLE_EXPECTED = [
    (0x081490, 3, 0x2000, 2),
    (0x08157C, 9, 0x400, 2),
    (0x08159E, 9, 0x40100, 0),
    (0x0815C6, 9, 0xE000, 2),
    (0x081622, 4, 0x2000, 2),
    (0x081654, 9, 0x1000, 2),
    (0x081680, 9, 0x100, 2),
    (0x081700, 9, 0x800, 2),
    (0x081720, 4, 0x800, 2),
    (0x081732, 9, 0x200, 2),
]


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


def post_int_pc(int_pc):
    """纯函数：`int #0x40`（编码 `1f40`，2 字节）返回后的下一条指令 PC。"""
    return int_pc + 2


def btsth_mem_bit7(mem_byte):
    """纯函数：`btsth #0x8` 对 `[reg]` 内存字节的掩码 `(0x8<<4)&0xFF = 0x80` 测试（Z 标志为假）。"""
    return (mem_byte & ((0x8 << 4) & 0xFF)) != 0


def task5_set3_route(bit15, msg_eq_2000, b7_mem):
    """纯函数：按 `0x0A637A..0x0A63E2` 反汇编重放 Task 5 到达的 set_flg(3,...) 分支。

    - `0xA637A bne -> 0xA63BE`：bit15=1 走 `0xA63BE`，随后无论 `0xA63C2 bne` 跳 `0xA63C6`
      还是不跳（执行 `0xA63C4 call 0xA6686` 后亦落入 `0xA63C6`），都到 `0xA63E2`。
    - bit15=0 落入 `0xA637C`：若 `[0x3FE56] != 0x2000`（`0xA6388 bne`）→ `0xA63C6` → `0xA63E2`；
      若相等则测 `btsth #0x8`（`[0x3FF99]` bit7）：为 0（`0xA638E beq` 成立）→ 跳 `0xA63B4`
      跳过两处 set3；为 1（不跳）→ `0xA63AC`。
    """
    if bit15:
        return "0xa63e2"
    if not msg_eq_2000:
        return "0xa63e2"
    if not btsth_mem_bit7(0x80 if b7_mem else 0x00):
        return "skip_both_set3"
    return "0xa63ac"


def _run_case(label, runtime, reg_pcs, stw_addr, stw_len, with_frt_ser=True):
    wb = dict(p147.ZERO_W_B)
    wb.pop("D300_TIMER_TICK", None)
    wb.pop("D300_CF", None)
    wb["D300_B_TICK48"] = "1"
    wa = dict(p147.ZERO_W_A)
    wa.update({"D300_A_D582": "1", "D300_A_DMA208": "1",
               "D300_A_DMA208_DELAY_US": "20000"})
    if with_frt_ser:
        wa.update({"D300_A_FRT_BE": "1", "D300_A_FRT_BE_LOG": "1",
                   "D300_A_FRT_BE_PERIOD_US": "1000",
                   "D300_A_SER560": "1", "D300_A_SER560_LOG": "1",
                   "D300_A_SER560_DELAY_US": "200"})
    ag = p208._clean_globals(reg_pcs[0])
    for i, pc in enumerate(reg_pcs):
        suffix = "" if i == 0 else str(i + 1)
        ag += ["-global", "fr-cpu.reglog-on-pc%s=0x%X" % (suffix, pc)]
    ag += ["-global", "fr-cpu.reglog-max=100000",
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
    per = {pc: [] for pc in reg_pcs}
    for line in lines:
        m = p124.REG_RE.search(line)
        if m:
            pc = int(m.group(1), 16)
            if pc in per:
                kv = {int(k): int(v, 16) for k, v in p124.REG_KV.findall(m.group(3))}
                per[pc].append((int(m.group(5)), {hex(k): hex(v) for k, v in kv.items()}))
    stw = sorted([e for e in p155._stw_events(lines)
                  if stw_addr <= e["addr"] < stw_addr + stw_len],
                 key=lambda e: e["steps"])
    stw_by = {}
    for e in stw:
        stw_by.setdefault(hex(e["addr"]), set()).add(hex(e["new"]))
    return {
        "label": label, "runtime": runtime, "phase": r.get("phase"),
        "error": r.get("error"), "b_count": r.get("b_count"),
        "frt_irq_n": sum(1 for l in lines if "FR-A-FRTBE: vec" in l),
        "counts": {hex(pc): len(per[pc]) for pc in reg_pcs},
        "steps_min": {hex(pc): (min(s for s, _ in per[pc]) if per[pc] else None)
                      for pc in reg_pcs},
        "first": {hex(pc): [{"steps": st, "regs": kv} for st, kv in per[pc][:2]]
                  for pc in reg_pcs},
        "last": {hex(pc): ({"steps": per[pc][-1][0], "regs": per[pc][-1][1]}
                           if per[pc] else None) for pc in reg_pcs},
        "stw_by_addr": {k: sorted(v) for k, v in sorted(stw_by.items())},
    }


def _t(run, pc):
    return run["steps_min"][hex(pc)]


def _regs(run, pc):
    return run["first"][hex(pc)][0]["regs"] if run["first"][hex(pc)] else {}


def static_checks(rep, out):
    print("== 静态：flag3 0x2000 生产者闭包、Task 5 分支纯函数与 0x81400 内部 10 处 wai ==", flush=True)
    data = FW.read_bytes()
    word = lambda a: int.from_bytes(data[a - BASE:a + 4 - BASE], "big")
    idx, order = p209._decode()
    svcs = p219._svc_call_settings(idx, order)

    t5 = _disasm(0x0A62FE, 0x0A63E6)
    snd = _disasm(0x081760, 0x08179E)
    blk = _disasm(0x081400, 0x08149E)
    tail = _disasm(0x081516, 0x081748)
    entry = _disasm(0x081360, 0x081370)
    alt = _disasm(0x081DA0, 0x081DC4)

    set_flg = [(pc, v) for pc, v in svcs if v.get(12) == 0xD0]
    s3_sites = sorted(pc for pc, v in set_flg if v.get(4) == 3)
    s2_sites = sorted(pc for pc, v in set_flg if v.get(4) == 2)
    lit_3_2000 = [hex(pc) for pc, v in set_flg if v.get(4) == 3 and v.get(5) == 0x2000]
    c1_sites = [pc for pc, v in svcs if v.get(12) == 0xC1]
    pos = {pc: i for i, pc in enumerate(order)}
    c1_with_2000 = []
    for pc in c1_sites:
        win = order[max(0, pos[pc] - 16):pos[pc]]
        if any(idx[q][0].startswith("ldi")
               and (idx[q][1].get("i20") == 0x2000 or idx[q][1].get("i8") == 0x2000)
               for q in win):
            c1_with_2000.append(pc)

    call_refs_81760 = []
    for pc in order:
        m, v = idx[pc]
        if m.startswith("call") and fr_dis.target_of(pc, v) == 0x081760:
            call_refs_81760.append(pc)

    wai_in_81400 = []
    for pc, v in svcs:
        if v.get(12) == 0xD2 and 0x081400 <= pc < 0x081744:
            wai_in_81400.append((pc, v.get(5), v.get(6), v.get(7)))

    out["static"] = {
        "set_flg_0xd0_total": len(set_flg), "set_flg_r4_3": [hex(x) for x in s3_sites],
        "set_flg_r4_2": [hex(x) for x in s2_sites], "c1_total": len(c1_sites),
        "c1_with_2000": [hex(x) for x in c1_with_2000],
        "call_refs_0x81760": [hex(x) for x in call_refs_81760],
        "wai_in_81400": [(hex(a), b, hex(c), d) for a, b, c, d in wai_in_81400],
    }

    rep.check("静态 S0：A 镜像线性解码 233072 条（与 R225/R219 同口径）",
              len(order) == 233072, {"n": len(order)})

    rep.check("静态 S1：Task 5 描述符 `0xFE084=0x50002`(tid5/prio2)、入口 `0xFE090=0xA62FE`；"
              "`0xA6324` `rcv_msg(r5=1,r12=0xC3)`、`0xA6358` `wai_flg(2,0x4000,2)`、"
              "`0xA6368` `clr_flg(2,0xFFFFBFFF)`、`0xA63A0`/`0xA63D6` 重武装 flag2 `0x4000`、"
              "`0xA63AC`/`0xA63E2` `set_flg(3,[0x3FE56])`（`r8=0x3FE48,r13=0xE`）与循环回跳",
              word(0x0FE084) == 0x00050002 and word(0x0FE090) == 0x000A62FE
              and _has(t5, 0x0A6304, "#0x3fe48, r8")
              and _has(t5, 0x0A6320, "#0x1, r5") and _has(t5, 0x0A6324, "int      #0x40")
              and _has(t5, 0x0A6352, "#0x2, r5") and _has(t5, 0x0A6358, "int      #0x40")
              and _has(t5, 0x0A635C, "#0xffffbfff, r5") and _has(t5, 0x0A6368, "int      #0x40")
              and _has(t5, 0x0A63A6, "lduh     r8, r5") and _has(t5, 0x0A63AC, "int      #0x40")
              and _has(t5, 0x0A63DC, "lduh     r8, r5") and _has(t5, 0x0A63E2, "int      #0x40")
              and _has(t5, 0x0A63E4, "-> 0x0a631a"),
              {"desc": [hex(word(0x0FE084)), hex(word(0x0FE090))]})

    rep.check("静态 S2：全镜像 213 处 `set_flg`(`0xD0`)，字面量 `set_flg(3,0x2000)` 0 处，"
              "`r4=3` 写点恰为 `0xA63AC`/`0xA63E2`，`r4=2` 写点恰 6 处；15 处 `0xC1` 中"
              "唯一邻近装载 `0x2000` 的是 `0x8179C`",
              len(set_flg) == 213 and not lit_3_2000
              and s3_sites == [SET3_A, SET3_B]
              and s2_sites == [0x081442, 0x08E6B8, 0x08EB1E, 0x08EB96, 0x0A63A0, 0x0A63D6]
              and len(c1_sites) == 15 and c1_with_2000 == [SND_MSG_INT],
              out["static"])

    rep.check("静态 S3：`0x81760` 先 `clr_flg(3,0xFFFFDFFF)` 后写 `[0x417DC+0xE]=0x2000` 再"
              " `0x8179C snd_msg(1,0x417DC)`；补充细节：其直接 `call` 引用为 2 处"
              "（`0x8147C` 与 `0x81DAC`），`0x81DAC` 所在路径随后也有 `0x81DC0 wai_flg(3,0x2000,2)`",
              _has(snd, 0x08176A, "#0xffffdfff, r5") and _has(snd, 0x081774, "int      #0x40")
              and _has(snd, 0x08178C, "#0x2000, r0") and _has(snd, 0x081792, "sth")
              and _has(snd, 0x081794, "#0x1, r4") and _has(snd, 0x081798, "#0xc1, r12")
              and sorted(call_refs_81760) == [0x08147C, 0x081DAC]
              and _has(alt, 0x081DB6, "#0x2000, r6") and _has(alt, 0x081DC0, "int      #0x40"),
              {"call_refs": [hex(x) for x in sorted(call_refs_81760)]})

    tt = [
        (task5_set3_route(True, True, True), "0xa63e2"),
        (task5_set3_route(True, True, False), "0xa63e2"),
        (task5_set3_route(True, False, True), "0xa63e2"),
        (task5_set3_route(True, False, False), "0xa63e2"),
        (task5_set3_route(False, False, True), "0xa63e2"),
        (task5_set3_route(False, True, True), "0xa63ac"),
        (task5_set3_route(False, True, False), "skip_both_set3"),
    ]
    rep.check("静态 S4（纯函数路由真值表）：Task 5 `0xA637A..0xA63E2` 在 bit15=1 时恒走"
              " `0xA63E2`（与用户 `0xA63AC=0,0xA63E2=1` 一致），bit15=0 时按 `0x2000` 比较与"
              " `[0x3FF99].bit7` 三分支区分（含 skip_both 反事实，非恒真）",
              all(got == exp for got, exp in tt) and len({exp for _, exp in tt}) == 3
              and btsth_mem_bit7(0x80) and not btsth_mem_bit7(0x7F),
              {"truth_table": tt})

    rep.check("静态 S5：`0x81400` 内含 10 处 `wai_flg`（首个 `0x81490` 为 flag3 `0x2000`，"
              "第五个 `0x81622` 为 flag4 `0x2000`），`int` 后下一条 PC=`int_pc+2`（`0x81490->0x81492`、"
              "`0x81622->0x81624`），尾部 `0x8173C leave`/`0x81742 ret` 与调用侧 `0x81362`/`0x81366`",
              wai_in_81400 == WAI_TABLE_EXPECTED
              and post_int_pc(0x081490) == 0x081492
              and post_int_pc(0x081622) == 0x081624
              and post_int_pc(0x081622) != 0x081622
              and _has(blk, WAI3_INT, "int      #0x40")
              and _has(blk, 0x081492, "st       r4, r13")
              and _has(tail, 0x08157C, "int      #0x40")
              and _has(tail, 0x081622, "int      #0x40")
              and _has(tail, 0x08173C, "leave")
              and _has(tail, 0x081742, "ret")
              and _has(entry, 0x081360, "-> 0x081400")
              and _has(entry, 0x081362, "mov      r9, r0")
              and _has(entry, 0x081366, "btstl    #0x4, r0"),
              {"wai_count": len(wai_in_81400)})


def dynamic_checks(rep, out):
    print("== 动态：标准 40 s 底座多点 reglog + 60 s 延长 + 5 s 反事实（纯只读）==", flush=True)
    cases = [
        ("wake40", 40.0, (WAI3_RET, SET3_B, SND_MSG_INT), 0x3FE48, 16, True),
        ("t5gate40", 40.0, (SET3_A, 0x0A6358, 0x0A6324), 0x3FE48, 16, True),
        ("mid40", 40.0, (0x08149C, 0x081516, 0x08157E), 0x3F0EA, 4, True),
        ("pin_block40", 40.0, (WAI4_2000_INT, WAI4_2000_RET, 0x081680), 0x3F0EA, 4, True),
        ("down40", 40.0, (0x08173C, 0x081362, 0x08199A), 0x417DC, 16, True),
        ("ext60down", 60.0, (0x08173C, 0x081362, 0x08199A), 0x3F0EA, 4, True),
        ("short5s", 5.0, (WAI3_INT, WAI3_RET, WAI4_2000_RET), 0x3F0EA, 4, True),
    ]
    with ThreadPoolExecutor(max_workers=3) as ex:
        runs = list(ex.map(lambda c: _run_case(*c), cases))
    wake, t5g, mid, pin, d40, e60, s5 = runs
    out["runs"] = runs
    by_label = {r["label"]: r for r in runs}
    out["timeline_summary"] = {
        "wake40_steps": {k: v for k, v in wake["steps_min"].items()},
        "wake_delay_after_set3_steps": (_t(wake, WAI3_RET) - _t(wake, SET3_B)
                                        if _t(wake, WAI3_RET) is not None and _t(wake, SET3_B) is not None
                                        else None),
        "mid40_steps": {k: v for k, v in mid["steps_min"].items()},
        "next_blocker": hex(WAI4_2000_INT),
    }

    rep.check("动态 D1：7 组运行全部 `phase=spi`、`error=None` 且 `b_count>=150`；6 组标准底座"
              " 触发 FRT_BE vec `0x3E`；60 s 组标称运行窗严格大于 40 s 组",
              all(r["phase"] == "spi" and r["error"] is None for r in runs)
              and all(r["b_count"] is not None and r["b_count"] >= 150 for r in runs)
              and all(r["frt_irq_n"] >= 1 for r in runs[:6])
              and e60["runtime"] > d40["runtime"],
              {"b_count": {r["label"]: r["b_count"] for r in runs},
               "frt": {r["label"]: r["frt_irq_n"] for r in runs[:6]}})

    d_wake = (_t(wake, SND_MSG_INT) is not None and _t(wake, SET3_B) is not None
              and _t(wake, WAI3_RET) is not None
              and _t(wake, SND_MSG_INT) < _t(wake, SET3_B) < _t(wake, WAI3_RET))
    dt = (_t(wake, WAI3_RET) - _t(wake, SET3_B)) if d_wake else None
    rep.check("动态 D2（R225 关键推进）：同一次运行内 `0x08179C snd_msg(1,0x417DC)` →"
              " `0x0A63E2 set_flg(3,0x2000)` → `0x081492`（`0x81490 wai_flg` 返回后第一条指令）"
              " 依次各命中 1 次且严格递增，`0xA63E2` 参数 `r4=3,r5=0x2000`，`0x81492` 带 `r0=0x2000`："
              "Task 1 的 `wai_flg(3,0x2000,2)` 自然返回（非永久阻塞）",
              wake["counts"] == {hex(WAI3_RET): 1, hex(SET3_B): 1, hex(SND_MSG_INT): 1}
              and d_wake and dt is not None and 0 < dt < 500000
              and _regs(wake, SET3_B).get("0x4") == "0x3"
              and _regs(wake, SET3_B).get("0x5") == "0x2000"
              and _regs(wake, SND_MSG_INT).get("0x4") == "0x1"
              and _regs(wake, SND_MSG_INT).get("0x5") == "0x417dc"
              and _regs(wake, WAI3_RET).get("0x0") == "0x2000",
              {"counts": wake["counts"], "steps": wake["steps_min"], "dt_steps": dt,
               "regs_81492": _regs(wake, WAI3_RET)})

    rep.check("动态 D3：消息载荷与 Task 5 路由互证：`wake40` 的 `[0x3FE50]` 含 `0x8000`（bit15=1）、"
              "`[0x3FE56]` 为 `0x2000`；独立运行 `t5gate40` 中 `0xA63AC=0`、`0xA6358=1`、"
              "`0xA6324 rcv_msg=2`（Task 5 回置后回到邮箱接收），与纯函数 bit15=1 路由 `0xa63e2` 一致",
              "0x8000" in wake["stw_by_addr"].get("0x3fe50", [])
              and "0x2000" in wake["stw_by_addr"].get("0x3fe56", [])
              and t5g["counts"].get("0xa63ac") == 0
              and t5g["counts"].get("0xa6358") == 1
              and t5g["counts"].get("0xa6324") == 2
              and task5_set3_route(True, True, True) == "0xa63e2",
              {"wake_stw": wake["stw_by_addr"], "t5g_counts": t5g["counts"]})

    rep.check("动态 D4：唤醒后 Task 1 在 `0x81400` 内继续推进——`0x8149C`（`call 0x817A0` 返回后）、"
              "`0x81516`（进入 `0xAD144` 安装块）与 `0x8157E`（`wai_flg(9,0x400,2)` 返回后）"
              "各命中 1 次且步数严格递增",
              mid["counts"] == {"0x8149c": 1, "0x81516": 1, "0x8157e": 1}
              and _t(mid, 0x08149C) < _t(mid, 0x081516) < _t(mid, 0x08157E),
              {"counts": mid["counts"], "steps": mid["steps_min"]})

    rep.check("动态 D5（唤醒后新精确断点，同运行直证）：`0x81622`（`wai_flg(4,0x2000,2)` 的"
              " `int` 入口，`r5=4,r6=0x2000,r7=2`）命中 1 次，而同一次运行中其返回点 `0x81624`"
              " 与所有后续分支的共同汇合后继 `0x81680` 均 0 命中 → 卡在 `0x81622 wai_flg(4,0x2000,2)`",
              pin["counts"].get("0x81622") == 1
              and pin["counts"].get("0x81624") == 0
              and pin["counts"].get("0x81680") == 0
              and _regs(pin, WAI4_2000_INT).get("0x5") == "0x4"
              and _regs(pin, WAI4_2000_INT).get("0x6") == "0x2000"
              and _regs(pin, WAI4_2000_INT).get("0x7") == "0x2",
              {"counts": pin["counts"], "steps": pin["steps_min"],
               "regs_81622": _regs(pin, WAI4_2000_INT)})

    rep.check("动态 D6：40 s 下 `0x81400` 尾部 `0x8173C leave`、返回 Task 1 的 `0x81362` 与"
              " `0x8199A` 全 0（阻断发生在 `0x81400` 内部 `0x81622` 而非 `0x81366` 门本身）；"
              "同时消息缓冲 `[0x417E4]`/`[0x417EA]` 仍含 `0x8000`/`0x2000`",
              d40["counts"] == {"0x8173c": 0, "0x81362": 0, "0x8199a": 0}
              and "0x8000" in d40["stw_by_addr"].get("0x417e4", [])
              and "0x2000" in d40["stw_by_addr"].get("0x417ea", []),
              {"counts": d40["counts"], "stw": d40["stw_by_addr"]})

    rep.check("动态 D7：60 s 延长标准底座下 `0x8173C`/`0x81362`/`0x8199A` 仍全 0 → 单纯延长墙钟到"
              " 60 s 不足以跨过 `0x81622 wai_flg(4,0x2000,2)`，其上游 flag4 `0x2000` 自然置位才是"
              " 新开放门（P1 仍 OPEN）",
              e60["runtime"] == 60.0 and e60["b_count"] is not None and e60["b_count"] >= 150
              and e60["counts"] == {"0x8173c": 0, "0x81362": 0, "0x8199a": 0},
              {"b40": d40["b_count"], "b60": e60["b_count"], "counts": e60["counts"]})

    rep.check("动态 D8（5 s 标准旋钮对照，证非恒真与非窗口假象）：同一 5 s 运行中 `0x81490` 入口"
              " 与返回后 `0x81492` 各命中 1 次但步差 >1e6（`wai_flg(3,0x2000,2)` 确为真实阻塞后唤醒），"
              " 而同运行 `0x81622` 的返回点 `0x81624` 已 0 命中 → 该卡点从 5 s 到 60 s 一致成立",
              s5["counts"] == {"0x81490": 1, "0x81492": 1, "0x81624": 0}
              and _t(s5, WAI3_RET) is not None and _t(s5, WAI3_INT) is not None
              and _t(s5, WAI3_RET) - _t(s5, WAI3_INT) > 1000000,
              {"counts": s5["counts"], "steps": s5["steps_min"],
               "blocked_steps": ((_t(s5, WAI3_RET) - _t(s5, WAI3_INT))
                                 if _t(s5, WAI3_RET) is not None and _t(s5, WAI3_INT) is not None else None)})

    rep.note("errata_r225_and_supplement",
             "1) R225 观测 `0x81490` 只测到进入 `int #0x40`（且当时 40 s 窗口未覆盖晚到的唤醒步），"
             "本探针以返回后 PC `0x81492` 证实 `wai_flg(3,0x2000,2)` 自然返回；"
             "2) `0x81760` 的直接 `call` 调用点为 2 处（`0x8147C` 与 `0x81DAC`），"
             "但二者共用唯一 `0x8179C snd_msg(1,0x417DC)` 指令点，40 s 内仅 `0x8147C` 路径到达；"
             "3) 唤醒后新卡点为 `0x81622 wai_flg(4,0x2000,2)`（flag4 `0x2000`），"
             "`0x81366`/`0x8136C`/`0x813B4`/`0x8199A` 仍在 `0x81400` 返回之后。")


def main():
    rep = Reporter()
    out = {"round": 234,
           "base": "clean (no g4b inject) + D300_A_D582 + D300_A_DMA208 + D300_B_TICK48 + D300_A_FRT_BE + D300_A_SER560",
           "note": "纯只读取证；不伪造 flag/IRQ/stacd/帧；P1 仍 OPEN"}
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
