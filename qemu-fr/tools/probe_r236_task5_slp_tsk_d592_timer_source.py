#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 236（P1 §1，承接 R234 与用户 `0x0A6368..0x0A63E4` 分析）：Task 5 在
`0x0A652A sys_slp_tsk()` 的 7 次循环睡眠、`0x590` 定时唤醒链与桥接默认 `D300_A_D592` 诊断源闭包。

核验用户结论并给出诊断源边界：
  * `0x0A63BE -> 0x0A64BC` 循环按 `[0x3FF98].bit0`（`btstl #0x1` 内存测位）调用 `0x0A64EA`：
    `0xA64EA` 先写 `[0x3F054] = 0x0A6A1A`（回调槽），再 `0x0A6510 sys_can_wup(5)`（`0xD8`）、
    置 `0x595` bit4（`borh #1` 掩码 `0x10`）与 `[0x592] |= 3`，随后 **`0x0A652A sys_slp_tsk()`**
    （`0xDA`），返回后首指令 `0x0A652C leave`；循环至 `r8==7` 走 `0x0A64DE` 置 `[0x3FF99].bit7`
    （`borh #0x8` 掩码 `0x80`）。
  * **诊断源关键事实**：`d300_ab_bridge.py` 的 `SpiDuplexBridge.run` 在 `env_a` 中**默认硬编码
    `D300_A_D592="1"`**（再 `env_a.update(self.watch_a)`）。该默认关 QEMU 模型在 `0x592/0x595`
    触发后经过 **200 µs `QEMU_CLOCK_VIRTUAL` 定时器**置 `0x595` bit0 并请求 **`vec 0x1E`**。
    向量槽按 `fr_ops.h` 倒序公式 `TBR + (255 - vec)*4`（`TBR=0xFFC00`）落在 `0xFFF84 -> 0x080C52`，
    ISR 门检/清 `0x595` bit0 后经 `0x080C76 call r0` 调 `[0x3F054]=0xA6A1A` → **`0x0A6A2C wup_tsk(5)`
    （`0xD9`）** 唤醒 Task 5。
  * 动态（40 s 桥接标准底座 vs `D300_A_D592="0"` 反事实）：默认下 `slp_tsk` 入 7 返 7、
    `0xA64DE` 1 次、D592 模型 raise 日志 7 条，ISR:回调:`wup_tsk` = 7:7:7 且 `0x080C76` 处
    `r0=0xA6A1A`；显式 `D300_A_D592=0` 后 Task 5 入睡 1 次不再返回、`0xA63E2=0`，Task 1 也只
    停在 `0x81490`（`0x81492=0`，连 R234 的 `0x81622` 都到不了）。故 R234 的 `0x81490` 唤醒
    与 `0x81622` 推进均依赖桥接注入的 `D300_A_D592` 虚拟器件诊断源（勘误 R234“底座不含 D592”表述）。

纯只读取证：不写 RAM、不注入 flag/IRQ/stacd/帧，不改 C/H 与仓库默认 env。P1 仍 OPEN。

运行（须在支持 AF_UNIX 的 WSL/Linux Python 下）：
    python3 -u qemu-fr/tools/probe_r236_task5_slp_tsk_d592_timer_source.py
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
import probe_r219_flag1_4000_writer_closure_and_af6b6_erratum as p219  # noqa: E402
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402
from fr_src_view import read_source  # Round 265 split-module source view

FW = REPO / "data" / "A3000111.bin"
BASE = 0x80000
BRIDGE_PY = REPO / "qemu-fr" / "tools" / "d300_ab_bridge.py"
NIKON_C = REPO / "qemu-fr" / "hw" / "fr" / "nikon_d300.c"
FR_OPS_H = REPO / "qemu-fr" / "target" / "fr" / "fr_ops.h"
ART = REPO / "results" / "analysis" / "artifacts" / "r236_task5_slp_tsk_d592_timer_source"
OUT = ART / "r236_task5_slp_tsk_d592_timer_source.json"

VEC1E_ISR = 0x080C52
CB_CALL = 0x080C76
WUP_INT = 0x0A6A2C
SLP_INT = 0x0A652A
SLP_RET = 0x0A652C
LOOP_EXIT_B7 = 0x0A64DE
TBR_BASE = 0xFFC00

ACCEPT_RE = re.compile(r"FR: 受理中断 vec=0x([0-9A-Fa-f]{2})\b.*?-> 0x([0-9a-fA-F]{8})")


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


def vec_slot_addr(vec, tbr=TBR_BASE):
    """纯函数：按 `fr_ops.h` `fr_eit_ex` 的倒序向量槽公式 `tbr + (255 - vec)*4`。"""
    return tbr + (255 - (vec & 0xFF)) * 4


def borh_mask(u4):
    """纯函数：`trans_borh` 对内存字节做 OR 的掩码 `(u4<<4)&0xFF`。"""
    return (u4 << 4) & 0xFF


def btstl_mask(u4):
    return u4 & 0xFF


def task5_sleep_loop(checks):
    """纯函数：模拟 `0xA64BC..0xA64E4` 循环在给定 `[0x3FF98].bit0` 检查序列下的行为。

    返回 `(slp_calls, hit_0xA64DE_set_bit7)`。每次循环先经 `0xA64C8` 检查决定是否调
    `0xA64EA`（内含一次 `slp_tsk`），再于 `0xA64D2` 检查并经 `blt`（`r8<7`）决定回跳或收尾。
    """
    it = iter(checks)
    r8 = 0
    slp = 0
    for _guard in range(64):
        b1 = next(it, 0)
        if b1:  # 0xA64CA beq 不跳 -> 0xA64CC call 0xA64EA，r8 += 1
            slp += 1
            r8 = (r8 + 1) & 0xFFFF
        b2 = next(it, 0)  # 0xA64D2 后测试（分支延迟槽含 `cmp #7, r8`）
        if b2 == 0:  # 0xA64D4 beq:d -> 0xA64DC 时 r8<7 则 blt 跳 0xA64E4 尾声
            if r8 < 7:
                return slp, False
        else:  # 不跳 -> 0xA64D8 blt（条件来自延迟槽 cmp #7,r8）回跳 0xA64C6
            if r8 < 7:
                continue
        # 到达 0xA64DA cmp #7,r8 -> 0xA64DC blt；r8>=7 不跳则落入 0xA64DE 置 bit7
        if r8 >= 7:
            return slp, True
    return slp, False


def _run_case(label, runtime, reg_pcs, stw_addr, stw_len, extra_wa=None):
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
    if extra_wa:
        wa.update(extra_wa)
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
    acc1e = [m for l in lines for m in [ACCEPT_RE.search(l)]
             if m and int(m.group(1), 16) == 0x1E]
    return {
        "label": label, "runtime": runtime, "extra_wa": extra_wa or {},
        "phase": r.get("phase"), "error": r.get("error"), "b_count": r.get("b_count"),
        "frt_irq_n": sum(1 for l in lines if "FR-A-FRTBE: vec" in l),
        "d592_raise_n": sum(1 for l in lines if "FR-A-D592: vec 0x1E raised" in l),
        "vec1e_accept_n": len(acc1e),
        "vec1e_accept_targets": sorted({m.group(2).lower() for m in acc1e}),
        "counts": {hex(pc): len(per[pc]) for pc in reg_pcs},
        "steps_min": {hex(pc): (min(s for s, _ in per[pc]) if per[pc] else None)
                      for pc in reg_pcs},
        "steps_max": {hex(pc): (max(s for s, _ in per[pc]) if per[pc] else None)
                      for pc in reg_pcs},
        "first": {hex(pc): [{"steps": st, "regs": kv} for st, kv in per[pc][:2]]
                  for pc in reg_pcs},
        "last": {hex(pc): ({"steps": per[pc][-1][0], "regs": per[pc][-1][1]}
                           if per[pc] else None) for pc in reg_pcs},
        "stw_by_addr": {k: sorted(v) for k, v in sorted(stw_by.items())},
    }


def static_checks(rep, out):
    print("== 静态：slp_tsk/can_wup/wup_tsk 服务号、循环语义、向量槽与桥接默认 D592 ==", flush=True)
    data = FW.read_bytes()
    word = lambda a: int.from_bytes(data[a - BASE:a + 4 - BASE], "big")
    idx, order = p209._decode()
    svcs = p219._svc_call_settings(idx, order)

    init7 = _disasm(0x0A63E6, 0x0A643C)
    c6blk = _disasm(0x0A636A, 0x0A6372)
    c86 = _disasm(0x0A6686, 0x0A66DA)
    loop = _disasm(0x0A64BC, 0x0A64EC)
    slpf = _disasm(0x0A64EA, 0x0A6530)
    isr = _disasm(VEC1E_ISR, 0x080C7E)
    cb = _disasm(0x0A6A1A, 0x0A6A30)

    slp_svcs = [hex(pc) for pc, v in svcs if v.get(12) == 0xDA and 0x0A6686 <= pc < 0x0A66DA]

    bridge_src = read_source(BRIDGE_PY, encoding="utf-8")
    pos_def = bridge_src.find('D300_A_D592="1"')
    pos_upd = bridge_src.find("env_a.update(self.watch_a)")
    pos_run = bridge_src.find("class SpiDuplexBridge")

    nik_c = read_source(NIKON_C, encoding="utf-8")
    ops_h = FR_OPS_H.read_text(encoding="utf-8")

    out["static"] = {
        "slp_tsk_in_0xA6686": slp_svcs,
        "vec1e_slot": hex(vec_slot_addr(0x1E)),
        "vec1e_slot_word": hex(word(vec_slot_addr(0x1E))),
        "bridge_d592_default_pos": pos_def,
        "bridge_watch_a_override_pos": pos_upd,
    }

    rep.check("静态 S0：A 镜像线性解码 233072 条（与 R234 同口径）",
              len(order) == 233072, {"n": len(order)})

    rep.check("静态 S1（三子函数阻塞属性核验）：`0xA63E6` 配置 `0x82`/`0x592`/`0x595`/`0x598`"
              " 且区间内 0 条 `int #0x40`（非阻塞）；`0xA636E` 为字节 `stb`（非 `sth`）写 `[0x3FF99]=0`；"
              "`0xA6686` 仅有一次 `can_wup`（`0xD8`）而无 `slp_tsk`（`0xDA`），写槽 `[0x3F074]`",
              sum(1 for l in init7 if "int      #0x40" in l) == 0
              and _has(init7, 0x0A641C, "#0x592, r12") and _has(init7, 0x0A6424, "#0x595, r12")
              and _has(init7, 0x0A642E, "#0x598, r12") and _has(init7, 0x0A643A, "ret")
              and _has(c6blk, 0x0A636C, "-> 0x0a63e6")
              and _has(c6blk, 0x0A636E, "stb") and not _has(c6blk, 0x0A636E, "sth")
              and _has(c86, 0x0A66C4, "#0xd8, r12") and _has(c86, 0x0A66C8, "int      #0x40")
              and not slp_svcs
              and _has(c86, 0x0A66CC, "#0xa687a, r0") and _has(c86, 0x0A66D4, "st"),
              {"slp_in_c86": slp_svcs})

    rep.check("静态 S2（`0xA64EA` 单次睡眠原语）：先装 `[0x3F054]=0xA6A1A` 回调槽，再"
              " `0xA6510 can_wup(5)`（`r12=0xD8`），置 `0x595` bit4（`borh #1` 掩码 `0x10`）与"
              " `[0x592]|=3`（`sth`），最后 `0xA652A slp_tsk`（`r12=0xDA`）且返回后下一条为"
              " `0xA652C leave`；服务号 `0xD8`/`0xD9`/`0xDA` 三者互异",
              _has(slpf, 0x0A64FC, "#0xa6a1a, r0") and _has(slpf, 0x0A6500, "#0x3f054, r12")
              and _has(slpf, 0x0A650A, "#0x5, r5") and _has(slpf, 0x0A650C, "#0xd8, r12")
              and _has(slpf, 0x0A6510, "int      #0x40")
              and _has(slpf, 0x0A6518, "borh     #0x1, r0")
              and _has(slpf, 0x0A651A, "#0x592, r12") and _has(slpf, 0x0A6524, "sth")
              and _has(slpf, 0x0A6526, "#0xda, r12") and _has(slpf, SLP_INT, "int      #0x40")
              and _has(slpf, SLP_RET, "leave")
              and borh_mask(0x1) == 0x10 and borh_mask(0x8) == 0x80
              and btstl_mask(0x1) == 0x01
              and len({0xD8, 0xD9, 0xDA}) == 3,
              {"slp_ret_pc": hex(SLP_RET)})

    rep.check("静态 S3（唤醒侧 ISR/回调/向量槽）：`fr_ops.h` 倒序槽公式 `0xFFC00+(255-vec)*4`"
              " 下 vec `0x1E` 槽=`0xFFF84` 且内容=`0x080C52`（vec `0x1B` 槽=`0xFFF90`→`0x080BD4`）；"
              "ISR `0x080C52` 门检/清 `0x595` bit0 并经 `0x080C76 call r0` 调 `[0x3F054]`；回调"
              " `0x0A6A1A` 以 `r4=5,r12=0xD9` 于 `0x0A6A2C` 执行 `wup_tsk(5)`",
              vec_slot_addr(0x1E) == 0xFFF84 and word(0xFFF84) == VEC1E_ISR
              and vec_slot_addr(0x1B) == 0xFFF90 and word(0xFFF90) == 0x080BD4
              and vec_slot_addr(0x1E) != vec_slot_addr(0x1B)
              and word(0xFFF24 + 4 * 0x1E) != VEC1E_ISR
              and "tbr + (255 - (vec & 0xFFu)) * 4u" in ops_h
              and _has(isr, 0x080C5C, "#0x3f054, r4") and _has(isr, 0x080C64, "btstl    #0x1, r0")
              and _has(isr, 0x080C6C, "bandl    #0xe, r0") and _has(isr, CB_CALL, "call     r0")
              and _has(cb, 0x0A6A26, "#0x5, r4") and _has(cb, 0x0A6A28, "#0xd9, r12")
              and _has(cb, WUP_INT, "int      #0x40"),
              {"slot": hex(vec_slot_addr(0x1E)), "val": hex(word(vec_slot_addr(0x1E)))})

    sim_full = task5_sleep_loop([1] * 20)
    sim_zero = task5_sleep_loop([0, 0])
    sim_early = task5_sleep_loop([1, 1, 1, 1, 0, 0])
    rep.check("静态 S4（`0xA64BC` 循环纯函数模拟，非恒真）：`[0x3FF98].bit0` 持续为 1 时恰好睡 7 次"
              "（`r8` 0→7）并在 `0xA64DE` 置 `[0x3FF99].bit7`；bit0 初始为 0 时 0 次睡眠且不走 `0xA64DE`；"
              "中途清除 bit0 则提前退出且置位标志为假",
              sim_full == (7, True) and sim_zero == (0, False) and sim_early == (2, False)
              and len({sim_full, sim_zero, sim_early}) == 3
              and _has(loop, 0x0A64C0, "#0x3ff98, r9") and _has(loop, 0x0A64C8, "btstl    #0x1, r9")
              and _has(loop, 0x0A64CC, "-> 0x0a64ea") and _has(loop, 0x0A64D8, "-> 0x0a64c6")
              and _has(loop, LOOP_EXIT_B7, "ldi:20   #0x3ff99, r0") and _has(loop, 0x0A64E2, "borh     #0x8, r0"),
              {"sim": [sim_full, sim_zero, sim_early]})

    rep.check("静态 S5（诊断源代码锚点）：桥接 `SpiDuplexBridge` 在 `env_a.update(self.watch_a)` 之前"
              "默认写 `D300_A_D592=\"1\"`（`watch_a` 可覆盖为 `\"0\"`）；QEMU `D300_A_D592` 模型为"
              " `+200000LL`（200 µs）`QEMU_CLOCK_VIRTUAL` 定时器触发 `fr_request_irq(..., 0x1E, 0x10)`"
              " 并输出 `FR-A-D592: vec 0x1E raised`",
              0 < pos_run < pos_def < pos_upd
              and "timer_mod(d->timer, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + 200000LL)" in nik_c
              and "fr_request_irq(d->env, 0x1E, 0x10)" in nik_c
              and "FR-A-D592: vec 0x1E raised" in nik_c,
              {"pos": [pos_run, pos_def, pos_upd]})


def dynamic_checks(rep, out):
    print("== 动态：桥接默认底座 40 s 多点采样 vs D300_A_D592=0 反事实（纯只读）==", flush=True)
    cases = [
        ("slp40", 40.0, (SLP_INT, SLP_RET, LOOP_EXIT_B7), 0x3FF98, 4, None),
        ("cb40", 40.0, (VEC1E_ISR, CB_CALL, WUP_INT), 0x3F054, 4, None),
        ("path40", 40.0, (0x0A64BC, 0x0A63C6, 0x0A63E2), 0x3FF98, 4, None),
        ("t1wake40", 40.0, (0x081490, 0x081492, 0x081622), 0x3F0EA, 4, None),
        ("d592off40", 40.0, (SLP_INT, SLP_RET, 0x0A63E2), 0x3FF98, 4, {"D300_A_D592": "0"}),
        ("d592off_t1", 40.0, (0x081490, 0x081492, 0x081622), 0x3F0EA, 4, {"D300_A_D592": "0"}),
    ]
    with ThreadPoolExecutor(max_workers=3) as ex:
        runs = list(ex.map(lambda c: _run_case(*c), cases))
    slp, cb, path, t1w, off1, off2 = runs
    out["runs"] = runs

    norm = [slp, cb, path, t1w]
    offs = [off1, off2]
    rep.check("动态 D1：6 组全部 `phase=spi`、`error=None`；4 组默认桥接底座有 FRT_BE 中断且 `b_count`"
              " 明显大于两组 `D300_A_D592=0` 反事实组（反事实下桥接推进塌陷）",
              all(r["phase"] == "spi" and r["error"] is None for r in runs)
              and all(r["frt_irq_n"] >= 1 for r in norm)
              and max(r["b_count"] for r in offs) < min(r["b_count"] for r in norm),
              {"b_count": {r["label"]: r["b_count"] for r in runs}})

    n_slp = slp["counts"][hex(SLP_INT)]
    n_ret = slp["counts"][hex(SLP_RET)]
    n_exit = slp["counts"][hex(LOOP_EXIT_B7)]
    rep.check("动态 D2：默认底座单次运行实测 `slp_tsk`（`0xA652A`，`r12=0xFFFFFFDA`）入睡与返回后"
              " `0xA652C` **次数相等（每次睡眠都被唤醒）**，次数为 7 且恰对应 `0xA64DE`（`r8==7` 出口）"
              " 命中 1 次；`FR-A-D592` 模型 raise 日志数与入睡次数一致；`[0x3FF99]` 被置 `0x80`、"
              "`[0x3FF98]` 写值 `0x57`（bit0=1）",
              n_slp == n_ret and n_slp == 7 and n_exit == 1
              and (task5_sleep_loop([1] * 20)[0] == n_slp)
              and slp["d592_raise_n"] == n_slp
              and slp["steps_max"][hex(SLP_RET)] is not None
              and slp["steps_min"][hex(LOOP_EXIT_B7)] is not None
              and slp["steps_max"][hex(SLP_RET)] < slp["steps_min"][hex(LOOP_EXIT_B7)]
              and "0x80" in slp["stw_by_addr"].get("0x3ff99", [])
              and "0x57" in slp["stw_by_addr"].get("0x3ff98", []),
              {"counts": slp["counts"], "d592_raise_n": slp["d592_raise_n"],
               "slp_min": slp["steps_min"][hex(SLP_INT)], "ret_max": slp["steps_max"][hex(SLP_RET)],
               "exit_step": slp["steps_min"][hex(LOOP_EXIT_B7)],
               "stw": slp["stw_by_addr"]})

    c_isr = cb["counts"][hex(VEC1E_ISR)]
    c_cb = cb["counts"][hex(CB_CALL)]
    c_wup = cb["counts"][hex(WUP_INT)]
    first_steps = [cb["first"][hex(p)][0]["steps"] for p in (VEC1E_ISR, CB_CALL, WUP_INT)]
    rep.check("动态 D3（同运行 1:1:1 唤醒链与向量目标）：ISR `0x080C52` : 回调间接调用 `0x080C76`"
              " : `wup_tsk` `0x0A6A2C` 次数全等（均 ≥5），且等于 D592 模型 raise 数与 `受理中断 vec=0x1E`"
              " 日志数、全部向量目标均为 `0x00080c52`；`0x080C76` 处 `r0=0xa6a1a`（来自槽 `[0x3F054]`），"
              " `0xA6A2C` 处 `r4=5,r12=0xFFFFFFD9`，首次事件三 PC 步数严格递增且间隔 <2000 步",
              c_isr == c_cb == c_wup and c_isr >= 5
              and cb["d592_raise_n"] == c_isr
              and cb["vec1e_accept_n"] == c_isr
              and cb["vec1e_accept_targets"] == ["00080c52"]
              and cb["first"][hex(CB_CALL)][0]["regs"].get("0x0") == "0xa6a1a"
              and cb["last"][hex(CB_CALL)]["regs"].get("0x0") == "0xa6a1a"
              and cb["first"][hex(WUP_INT)][0]["regs"].get("0x4") == "0x5"
              and cb["first"][hex(WUP_INT)][0]["regs"].get("0xc") == "0xffffffd9"
              and first_steps[0] < first_steps[1] < first_steps[2]
              and first_steps[2] - first_steps[0] < 2000,
              {"counts": cb["counts"], "vec1e_targets": cb["vec1e_accept_targets"],
               "first_steps": first_steps})

    rep.check("动态 D4（Task 5 循环收尾到 flag3 回置）：默认底座同运行依次经过 `0xA64BC` 入口 →"
              " 公共收尾 `0xA63C6` → `0xA63E2` 各 ≥1 次且步数严格递增，`0xA63C6` 与 `0xA63E2`"
              " 次数相等；`[0x3FF99]` 写值含 `0x80`",
              path["counts"][hex(0x0A64BC)] >= 1
              and path["counts"][hex(0x0A63C6)] == path["counts"][hex(0x0A63E2)]
              and path["counts"][hex(0xA63E2)] >= 1
              and path["steps_min"][hex(0x0A64BC)] < path["steps_min"][hex(0x0A63C6)]
              < path["steps_min"][hex(0x0A63E2)]
              and "0x80" in path["stw_by_addr"].get("0x3ff99", []),
              {"counts": path["counts"], "steps": path["steps_min"]})

    rep.check("动态 D5：默认桥接底座（未在 `watch_a` 显式传 `D300_A_D592`，由桥接默认注入 1）下"
              " Task 1 仍出现 `0x81490` 入口 → `0x81492` 返回 → 到达 `0x81622`（R234 后卡点），"
              " 证明 R234 现象可重复且处于桥接 `D300_A_D592` 默认开启环境",
              t1w["extra_wa"] == {} and t1w["d592_raise_n"] >= 1
              and t1w["counts"] == {"0x81490": 1, "0x81492": 1, "0x81622": 1}
              and t1w["steps_min"]["0x81490"] < t1w["steps_min"]["0x81492"],
              {"counts": t1w["counts"], "d592_raise_n": t1w["d592_raise_n"]})

    rep.check("动态 D6（反事实 1，`watch_a` 显式覆盖 `D300_A_D592=\"0\"`）：D592 模型 raise 日志归零"
              "（确证关闭），Task 5 进入 `0xA652A slp_tsk` ≥1 次但**返回 `0xA652C` = 0**、"
              "`0xA63E2 set_flg(3,...)` = 0，`[0x3FF99]` 从未写 `0x80` → `slp_tsk` 唯一唤醒源"
              "正是该 `0x590`/`D300_A_D592` 模型定时器",
              off1["extra_wa"].get("D300_A_D592") == "0"
              and off1["d592_raise_n"] == 0
              and off1["counts"].get("0xa652a") >= 1
              and off1["counts"].get("0xa652c") == 0
              and off1["counts"].get("0xa63e2") == 0
              and set(off1["stw_by_addr"].get("0x3ff99", [])) <= {"0x0"},
              {"counts": off1["counts"], "d592_raise_n": off1["d592_raise_n"],
               "stw": off1["stw_by_addr"]})

    rep.check("动态 D7（反事实 2，对 Task 1 上游影响）：同 `D300_A_D592=\"0\"` 下，Task 1 仍自然进入"
              " `0x81490 wai_flg(3,0x2000,2)`（=1），但返回点 `0x81492` = **0** 且后续 `0x81622` = **0**"
              " → R234 观测到的 `0x81490` 唤醒与 `0x81622` 推进均由桥接注入的 `D300_A_D592` 诊断定时器驱动",
              off2["counts"] == {"0x81490": 1, "0x81492": 0, "0x81622": 0},
              {"counts": off2["counts"], "steps": off2["steps_min"]})

    rep.check("动态 D8（跨组正反对照非恒真）：默认组 `t1wake40` 的 `0x81492` 与反事实组 `d592off_t1`"
              " 的 `0x81492` 形成 1 对 0 对照，且默认组 `0x81622` 与反事实组 `0x81622` 形成 1 对 0 对照"
              "（两个独立进程、同一镜像、唯一 `D300_A_D592` 变量不同）",
              t1w["counts"]["0x81492"] == 1 and off2["counts"]["0x81492"] == 0
              and t1w["counts"]["0x81622"] == 1 and off2["counts"]["0x81622"] == 0,
              {"on": t1w["counts"], "off": off2["counts"]})

    rep.note("diagnostic_source_boundary",
             "用户关于 0x0A652A sys_slp_tsk() 睡眠—定时器唤醒机制的分析完全成立（默认下恰 7 次睡眠、7 次经 "
             "vec 0x1E→0x080C52→0xA6A1A wup_tsk(5) 唤醒，r8 到 7 后走 0xA64DE 置 [0x3FF99].bit7 再走 0x0A63E2）。"
             "诊断源补充：该 0x590 定时唤醒由桥接 d300_ab_bridge.py 默认注入的 D300_A_D592=1 虚拟模型提供"
             "（200 µs QEMU_CLOCK_VIRTUAL 定时器→vec 0x1E），非无辅助自然硬件事件；D300_A_D592=0 时 Task 5 "
             "停在 0x0A652A、Task 1 停在 0x81490，连 R234 的 0x81622 都不可达。P1 仍 OPEN。")


def main():
    rep = Reporter()
    out = {"round": 236,
           "base_on": "bridge SpiDuplexBridge default env (incl D300_A_D592=1 by bridge default) + D300_A_D582/DMA208/FRT_BE/SER560 + D300_B_TICK48",
           "base_off": "same but watch_a overrides D300_A_D592='0'",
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
