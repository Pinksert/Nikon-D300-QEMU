#!/usr/bin/env python3
"""Round 239: P1 opt-in FRT latch-accurate model advances Task 1 through 0x81400 and G6 to 0x8C79C.

Model change under test: D300_A_FRT_BE_LATCH=1 (default off; nested inside D300_A_FRT_BE=1).
When LATCH is unset, R208 legacy FRT_BE behavior is completely unchanged.

Dynamic observation is pure read-only (reglog-on-pc and stw); no firmware flag/IRQ/slot injection.
P1 remains OPEN because latch mode is a virtual-clock diagnostic device model and the real FRT
input clock frequency and interrupt timing are not proven.
"""
import json
import sys
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "emu"))
sys.path.insert(0, str(REPO / "qemu-fr" / "tools"))
from fr_src_view import read_source  # Round 265 split-module source view

import fr_dis  # noqa: E402
import probe_r209_b1_bit6_external_latch_audit as p209  # noqa: E402
import probe_r219_flag1_4000_writer_closure_and_af6b6_erratum as p219  # noqa: E402
import probe_r124_cmd05_payload_chain as p124  # noqa: E402
import probe_r225_task1_8133a_wai_flg3_2000_closure as r225  # noqa: E402
import probe_r155_task4_fe01_flag7_2000_blocker as p155  # noqa: E402
import probe_r208_frtbe_ser560_chain as p208  # noqa: E402
import probe_r154_d582_vec1d_g6_writer2 as p154  # noqa: E402
import probe_r147_flag9_1000_cmd05_g4_81700 as p147  # noqa: E402
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402

fr_dis.ANNOTATE = True
BASE = 0x80000
DATA = (REPO / "data" / "A3000111.bin").read_bytes()
NITA = REPO / "qemu-fr" / "hw" / "fr" / "nikon_d300.c"
OUT_DIR = REPO / "results" / "analysis" / "artifacts" / "r239_frtbe_latch_model_task1_post_g6_advance"
OUT_JSON = OUT_DIR / "r239_frtbe_latch_model_task1_post_g6_advance.json"


def _disasm(lo, hi):
    return [x.lower() for x in fr_dis.disasm_addr(DATA, lo, hi, BASE)]


def _has(lines, pc, needle):
    pref = f"{pc:08x}"
    return any(l.startswith(pref) and needle in l for l in lines)


def latch_tick(b1, cnt, cmp_a, cmp_b):
    """Pure equivalent of D300AFrtBe latch-mode timer_cb body (one tick after cnt increment)."""
    cnt &= 0xFFFF
    ma = bool(b1 & 0x10) and cnt == (cmp_a & 0xFFFF)
    mb = bool(b1 & 0x20) and cnt == (cmp_b & 0xFFFF)
    if ma:
        b1 |= 0x40
    if mb:
        b1 |= 0x80
    irq = ma or mb
    return {"b1": b1, "irq": irq, "ma": ma, "mb": mb}


def b1_rmw(b1, mask_and):
    """MMIO 0xB1 RMW: read returns full b1 including HW pending, bandh ANDs mask, write stores result."""
    val_read = b1 & 0xFF
    val_written = val_read & mask_and
    return val_read, val_written  # (observed read value, new stored b1)


def _run_case(label, pcs, stw_addr=None, stw_len=0, extra_wa=None):
    wb = dict(p147.ZERO_W_B)
    wb.pop("D300_TIMER_TICK", None)
    wb.pop("D300_CF", None)
    wb["D300_B_TICK48"] = "1"
    wa = dict(p147.ZERO_W_A)
    wa.update({
        "D300_A_D582": "1", "D300_A_DMA208": "1", "D300_A_DMA208_DELAY_US": "20000",
        "D300_A_FRT_BE": "1", "D300_A_FRT_BE_LOG": "1", "D300_A_FRT_BE_PERIOD_US": "1000",
        "D300_A_SER560": "1", "D300_A_SER560_LOG": "1", "D300_A_SER560_DELAY_US": "200",
    })
    if extra_wa:
        wa.update(extra_wa)
    ag = p208._clean_globals(pcs[0])
    for i, pc in enumerate(pcs):
        key = "fr-cpu.reglog-on-pc" + ("" if i == 0 else str(i + 1))
        ag += ["-global", f"{key}=0x{pc:X}"]
    ag += ["-global", "fr-cpu.reglog-max=200000"]
    if stw_addr is not None:
        ag += ["-global", f"fr-cpu.stw-addr=0x{stw_addr:X}",
               "-global", f"fr-cpu.stw-len={stw_len}", "-global", "fr-cpu.stw-max=50000"]
    r = None
    for _ in range(2):
        b = SpiDuplexBridge(p154.QEMU, p154.FWA, str(r225.REPO / "data" / "B3000111.bin"),
                            runtime_b=40.0, reg_pc="0x%X" % pcs[0],
                            a_globals=ag, watch_a=wa, watch_b=wb)
        r = b.run(label=label)
        if r.get("phase") == "spi" and r.get("error") is None and Path(r["a_log"]).is_file():
            break
    lines = Path(r["a_log"]).read_text(encoding="utf-8", errors="replace").splitlines()
    per = {pc: [] for pc in pcs}
    keep_regs = (0x0, 0x4, 0x5, 0x6, 0x7, 0x9, 0xD, 0xC)
    for line in lines:
        m = p124.REG_RE.search(line)
        if m and int(m.group(1), 16) in per:
            kv = {int(k): int(v, 16) for k, v in p124.REG_KV.findall(m.group(3))}
            per[int(m.group(1), 16)].append((int(m.group(5)), {hex(k): hex(kv[k]) for k in keep_regs if k in kv}))
    stw = [e for e in p155._stw_events(lines) if stw_addr is not None and stw_addr <= e["addr"] < stw_addr + stw_len]
    b1_old = sorted(set(hex(e["old"]) for e in stw if e["addr"] == 0xB1))
    b1_new = sorted(set(hex(e["new"]) for e in stw if e["addr"] == 0xB1))
    latch_vec_lines = [l for l in lines if "FR-A-FRTLATCH: vec" in l]
    return {
        "label": label,
        "phase": r.get("phase"),
        "error": r.get("error"),
        "b_count": r.get("b_count"),
        "latch_banner": sum(1 for l in lines if "FR-A-FRTLATCH: latch mode enabled" in l),
        "latch_vec_n": len(latch_vec_lines),
        "latch_first3": latch_vec_lines[:3],
        "legacy_frtbe_vec_n": sum(1 for l in lines if "FR-A-FRTBE: vec" in l),
        "counts": {hex(p): len(per[p]) for p in pcs},
        "steps_min": {hex(p): (min(s for s, _ in per[p]) if per[p] else None) for p in pcs},
        "first": {hex(p): (per[p][0][1] if per[p] else None) for p in pcs},
        "b1_old": b1_old,
        "b1_new": b1_new,
    }


class Reporter:
    def __init__(self):
        self.checks = []

    def check(self, name, ok, detail):
        self.checks.append({"name": name, "ok": bool(ok), "detail": detail})
        print(f"[{'PASS' if ok else 'FAIL'}] {name}", flush=True)


def main():
    rep = Reporter()
    idx, order = p209._decode()
    svcs = p219._svc_call_settings(idx, order)
    nita = read_source(NITA, encoding="utf-8", errors="replace")

    # S1: latch_mode source isolation (default off; nested inside D300_A_FRT_BE; legacy untouched when off)
    w_pos = nita.index("static void d300_a_frtbe_write(")
    w_body = nita[w_pos:nita.index("static uint64_t d300_a_frtbe_cmp_read", w_pos)]
    t_pos = nita.index("static void d300_a_frtbe_timer_cb(")
    t_body = nita[t_pos:nita.index("static uint64_t d300_a_frtbe_read", t_pos)]
    rep.check("静态 S1（模型默认关与 legacy 隔离）：`D300_A_FRT_BE_LATCH` 只在 `if (d300_env_on(\"D300_A_FRT_BE\"))` "
              "块内读取，默认关；`0xA8`/`0xB1` 两个额外 MMIO 窗口仅在 `if (d->latch_mode)` 分支注册；"
              "`0xAA` 写在存完比较值后于 latch 模式提前 `return`，绕开 legacy `cmp[1]&0x20` 武装/停表逻辑；"
              "不启用 `LATCH` 时原 `timer_cb`/`write`/`reset` 逻辑保留",
              'd->latch_mode = d300_env_on("D300_A_FRT_BE_LATCH");' in nita
              and 'if (d->latch_mode) {' in t_body and 'if (d->latch_mode)' in w_body
              and 'return; /* latch mode arms via b1 software enable bits, counter free-runs */' in w_body
              and 'D300_A_FRT_BE_CMP_A' in nita and '#define D300_A_FRT_BE_CMP_A 0x0000A8' in nita
              and '#define D300_A_FRT_BE_B1    0x0000B1' in nita
              and 'd->b1 = (uint8_t)val;' in nita and 'return d->b1;' in nita
              and 'FR-A-FRTBE: vec 0x%02x #%u cnt=0x%04x cmp=0x%04x' in t_body,
              {})

    # S2: pure latch_tick truth table incl full-16-bit equality (no 0x1FFF wrap aliasing)
    t_cases = {
        "b_only": latch_tick(0x22, 0x0314, 0x0000, 0x0314),
        "b_disabled": latch_tick(0x02, 0x0314, 0x0000, 0x0314),
        "a_only": latch_tick(0x11, 0x0FFA, 0x0FFA, 0x0314),
        "wrap_alias_not_match": latch_tick(0x22, 0x0100, 0x0000, 0x2100),
        "both": latch_tick(0x33, 0x0500, 0x0500, 0x0500),
    }
    rep.check("静态 S2（模型匹配与 pending 纯函数真值表）：通道 B 使能且 16-bit `cnt==cmpB` 时置 bit7、不清其他位并触发 IRQ；"
              "仅清 `b1.bit5`（bit5=0）即抑制匹配；通道 A 独立置 bit6；采用 16-bit 全宽相等（`cnt=0x0100` 与 "
              "`cmp=0x2100` 不别名误匹配），两通道同时匹配可同时置位",
              t_cases["b_only"] == {"b1": 0xA2, "irq": True, "ma": False, "mb": True}
              and t_cases["b_disabled"] == {"b1": 0x02, "irq": False, "ma": False, "mb": False}
              and t_cases["a_only"] == {"b1": 0x51, "irq": True, "ma": True, "mb": False}
              and t_cases["wrap_alias_not_match"] == {"b1": 0x22, "irq": False, "ma": False, "mb": False}
              and t_cases["both"] == {"b1": 0xF3, "irq": True, "ma": True, "mb": True},
              t_cases)

    # S3: MMIO 0xB1 RMW handshake pure function (read full pending, ISR bandh clears only its pending bit)
    r1 = b1_rmw(0xA2, 0x7F)       # ISR Half B bandh #0x7 (mask 0x7F): reads 0xA2 (sees bit7!), writes 0x22
    r2 = b1_rmw(0xE3, 0xDF)       # subsequent software bandh #0xd (bit5 clear) while bit6 pending: bit6 preserved!
    r3 = b1_rmw(0x53, 0xBF)       # ISR Half A bandh #0xb (mask 0xBF): clears bit6, preserves bit4/bit0/bit1
    rep.check("静态 S3（`0xB1` MMIO RMW 应答语义）：MMIO 读返回含 pending 的完整字节（`0xA2`），ISR `bandh #0x7` 回写 `0x22`"
              "精确清掉 bit7 而保留软件位；后续软件 `bandh #0xd` 在 bit6 pending 时回写不会误清模型中未回写的位"
              "（RMW 读-改-写闭环成立）",
              r1 == (0xA2, 0x22) and r3 == (0x53, 0x13)
              and r2 == (0xE3, 0xC3),
              {"r1": r1, "r2": r2, "r3": r3})

    # S4: post-0x81400 path into 0x818C4 and G6 straight-line fall-through
    sv_818 = {pc: v for pc, v in svcs if 0x818C4 <= pc < 0x8199A}
    rep.check("静态 S4（Task 1 返回后进入 `0x818C4` 到 G6 的路径）：`0x81360 call 0x81400` 返回落 `0x81362`，"
              "`r0=r9+1`（`r9=0x3F0EA` → `0x3F0EB`），`0x81366 btstl #4` 测 `[0x3F0EB].bit2`（掩码 `0x04`）；"
              "为 0 时顺序经 `0x8136A call 0x818C4`；`0x818C4` 内 G6 `0x8195E`（`r5=1, r6=0x4000, r7=2`）返回后"
              "经 `0x81960` 直线落入 `0x81962`/`0x8196A` 两次 `call:d 0x8C712`（`0x81972` 才是第二次返回点）",
              _has(_disasm(0x81360, 0x81370), 0x81362, "mov") and _has(_disasm(0x81360, 0x81370), 0x81364, "add")
              and _has(_disasm(0x81360, 0x81370), 0x81366, "btstl    #0x4, r0")
              and _has(_disasm(0x81360, 0x81370), 0x8136A, "call")
              and 0x8195E in sv_818 and sv_818[0x8195E].get(12) == 0xD2
              and sv_818[0x8195E].get(5) == 1 and sv_818[0x8195E].get(6) == 0x4000
              and _has(_disasm(0x8195E, 0x81972), 0x81960, "st")
              and _has(_disasm(0x8195E, 0x81972), 0x81962, "ldi:20   #0x8c712, r12")
              and _has(_disasm(0x8195E, 0x81972), 0x8196E, "call:d   r12"),
              {})

    # S5: 0x8C712 internal 0x8C79C wai_flg(1,0x8000,2) and passing sta_tsk(4,0x8085), Task 7 descriptor
    sv_712 = {pc: v for pc, v in svcs if 0x8C712 <= pc < 0x8C900}
    w7 = int.from_bytes(DATA[0xFE0BC - BASE:0xFE0C0 - BASE], "big")
    e7 = int.from_bytes(DATA[0xFE0C8 - BASE:0xFE0CC - BASE], "big")
    rep.check("静态 S5（`0x8C712` 内部等待与 Task 7 参数）：`0x8C79C` 为 `wai_flg(1, 0x8000, 2)`（`r5=1, r6=0x8000, r7=2`，"
              "flag id 在 `r5`、掩码在 `r6`），同函数后段 `0x8C808` 与 `0x8C842 sta_tsk(4, 0x8085)`（`0x8085&0x3F=5` 可过 Task 4 门）"
              "位于另一段；Task 7 描述符 `0xFE0BC=0x70004`、入口 `0xFE0C8=0xA9A4E`",
              0x8C79C in sv_712 and sv_712[0x8C79C].get(12) == 0xD2
              and sv_712[0x8C79C].get(5) == 1 and sv_712[0x8C79C].get(6) == 0x8000 and sv_712[0x8C79C].get(7) == 2
              and 0x8C842 in sv_712 and sv_712[0x8C842].get(12) == 0xE9 and sv_712[0x8C842].get(5) == 0x8085
              and (0x8085 & 0x3F) == 5
              and w7 == 0x70004 and e7 == 0x0A9A4E,
              {"w7": hex(w7), "e7": hex(e7)})

    # S6: flag1 0x8000 unique literal set_flg writer 0x8C600 inside stage that waits flag6 0x80 then ext_tsk
    f1_8000 = [hex(pc) for pc, v in svcs if v.get(12) == 0xD0 and v.get(4) == 1 and v.get(5) is not None and (v.get(5) & 0x8000)]
    f1_none = [hex(pc) for pc, v in svcs if v.get(12) == 0xD0 and v.get(4) == 1 and v.get(5) is None]
    sv_w6 = {pc: v for pc, v in svcs if 0x8C5A0 <= pc < 0x8C610}
    d6 = _disasm(0x08C5BE, 0x08C612)
    rep.check("静态 S6（新卡点 `flag1 0x8000` 上游唯一写者）：`set_flg(1, ...)` 25 处字面量点中掩码含 `0x8000` 者"
              "恰 **1 处** `0x8C600`（`r5=0x8000` 且 `r5` 无未知项）；该写点位于先 `wai_flg(6, 0x80, 2)`"
              "（`0x8C5BE`，`r5=6, r6=0x80`）再发 `set_flg(1,0x8000)` 并立即 `sys_ext_tsk`（`0x8C60A`，服务号 `0xEB`）"
              "的阶段函数内 → 下一轮上游目标为 flag6 `0x80` 生产者",
              f1_8000 == ["0x8c600"] and len(f1_none) == 0
              and 0x8C5BE in sv_w6 and sv_w6[0x8C5BE].get(12) == 0xD2
              and sv_w6[0x8C5BE].get(5) == 6 and sv_w6[0x8C5BE].get(6) == 0x80
              and _has(d6, 0x08C600, "int      #0x40") and _has(d6, 0x08C60A, "int      #0x40"),
              {"f1_8000": f1_8000, "f1_none": f1_none})

    # Dynamic runs
    L = {"D300_A_FRT_BE_LATCH": "1"}
    cases = [
        ("isr", (0x08129C, 0x0812C2, 0x0812E6), 0xB1, 1, L),
        ("cb", (0x0812F0, 0x0A92E8, 0x0A9616), None, 0, L),
        ("task6", (0x0A7FC6, 0x0A7FC8, 0x0A6CAA), None, 0, L),
        ("task1_init", (0x081624, 0x08173C, 0x081362), None, 0, L),
        ("g6_c712", (0x081962, 0x08C79C, 0x08C79E), None, 0, L),
        ("legacy_default", (0x08129C, 0x0A7FC8, 0x0A9616), None, 0, {}),
        ("latch_only_off_master", (0x08129C, 0x0A7FC8, 0x0A92E8), None, 0,
         {"D300_A_FRT_BE": "0", "D300_A_FRT_BE_LATCH": "1"}),
    ]
    with ThreadPoolExecutor(max_workers=4) as ex:
        runs = list(ex.map(lambda c: _run_case(*c), cases))
    r_isr, r_cb, r_t6, r_t1, r_g6, r_leg, r_off = runs

    rep.check("动态 D1：7 组 40 s 运行全部 `phase=spi`、`error=None`、`b_count>=200`",
              all(r["phase"] == "spi" and r["error"] is None and (r["b_count"] or 0) >= 200 for r in runs),
              {"b_count": {r["label"]: r["b_count"] for r in runs}})

    rep.check("动态 D2（latch 模型多次匹配与 ISR 进入对应）：`isr` 组出现 latch 启用横幅、无 legacy `FR-A-FRTBE: vec` 行；"
              "`FR-A-FRTLATCH: vec` 匹配日志 >=4 条，ISR `0x08129C` 进入 >=4 次且不超过模型匹配日志数（位图锁存语义自洽）",
              r_isr["latch_banner"] >= 1 and r_isr["legacy_frtbe_vec_n"] == 0
              and r_isr["latch_vec_n"] >= 4
              and r_isr["counts"]["0x8129c"] >= 4
              and r_isr["counts"]["0x8129c"] <= r_isr["latch_vec_n"],
              {"latch_vec_n": r_isr["latch_vec_n"], "counts": r_isr["counts"], "first3": r_isr["latch_first3"]})

    b1_old_int = [int(v, 16) for v in r_isr["b1_old"]]
    b1_new_int = [int(v, 16) for v in r_isr["b1_new"]]
    rep.check("动态 D3（固件经 MMIO RMW 读到硬件 pending 位并由 ISR 自清）：`0x812E6`（Half B 清 bit7）>=2 次、"
              "`0x812C2`（Half A 清 bit6）>=1 次；`stw` 的 `old`（RMW 读出值）同时出现带 bit7（`0x80`）与 bit6（`0x40`）"
              "的字节，而 `new`（回写值）全部不含 bit6/bit7（`&0xC0 == 0`）→ 硬件置位→ISR 自清闭环真实发生",
              r_isr["counts"]["0x812e6"] >= 2 and r_isr["counts"]["0x812c2"] >= 1
              and any(v & 0x80 for v in b1_old_int) and any(v & 0x40 for v in b1_old_int)
              and len(b1_new_int) > 0 and all((v & 0xC0) == 0 for v in b1_new_int),
              {"b1_old": r_isr["b1_old"], "b1_new": r_isr["b1_new"], "counts": r_isr["counts"]})

    rep.check("动态 D4（Half B 回调经 ISR 间接调用真实执行）：`0x812F0`（`call [0x3F0E4]`）>=2 次，首次调用目标 "
              "`r0` 为固件槽函数 `0xA92E8` 且其后 <200 步内进入函数体；后继一次性回调 `0xA9616` 也被真实调用 >=1 次",
              r_cb["counts"]["0x812f0"] >= 2
              and r_cb["counts"]["0xa92e8"] >= 1 and r_cb["counts"]["0xa9616"] >= 1
              and r_cb["first"]["0x812f0"] and int(r_cb["first"]["0x812f0"]["0x0"], 16) == 0x0A92E8
              and 0 < r_cb["steps_min"]["0xa92e8"] - r_cb["steps_min"]["0x812f0"] < 200,
              {"counts": r_cb["counts"], "steps_min": r_cb["steps_min"], "first_r0": r_cb["first"]["0x812f0"]})

    rep.check("动态 D5（Task 6 `0x780` 唤醒并触发其私有 `flag4 0x2000` 写者）：Task 6 `0xA7FC6` 等待返回点 `0xA7FC8` "
              "命中 >=1 次且不超过进入次数（对照 legacy 为 0）；Task 6 私有 `set_flg(4, 0x2000)` 写者 `0xA6CAA` "
              "自然执行 >=1 次且 `r4=4, r5=0x2000`（R235 证非槽回调，只有主循环私有路径能写）",
              r_t6["counts"]["0xa7fc8"] >= 1 and r_t6["counts"]["0xa7fc8"] <= r_t6["counts"]["0xa7fc6"]
              and r_t6["counts"]["0xa6caa"] >= 1
              and int(r_t6["first"]["0xa6caa"]["0x4"], 16) == 4
              and int(r_t6["first"]["0xa6caa"]["0x5"], 16) == 0x2000,
              {"counts": r_t6["counts"], "first_6caa": r_t6["first"]["0xa6caa"]})

    s81624 = r_t1["steps_min"]["0x81624"]
    s8173c = r_t1["steps_min"]["0x8173c"]
    s81362 = r_t1["steps_min"]["0x81362"]
    rep.check("动态 D6（Task 1 过 `0x81622`、走完全部 `0x81400` 并返回入口）：同一运行中 `0x81624`（第 5 个 `wai` 返回点）、"
              "`0x8173C`（`0x81400` 收尾 `leave`）与 `0x81362`（返回 `0x8133A` 后首指令）全部命中，步数严格递增 "
              "`0x81624 < 0x8173C < 0x81362` 且 `leave` 后 <200 步内返回；返回处 `r9=0x3F0EA`",
              r_t1["counts"]["0x81624"] >= 1 and r_t1["counts"]["0x8173c"] >= 1 and r_t1["counts"]["0x81362"] >= 1
              and s81624 is not None and s81624 < s8173c < s81362 and (s81362 - s8173c) < 200
              and r_t1["first"]["0x81362"] and int(r_t1["first"]["0x81362"]["0x9"], 16) == 0x3F0EA,
              {"counts": r_t1["counts"], "steps_min": r_t1["steps_min"], "delta": (s81362 - s8173c) if s81362 else None})

    rep.check("动态 D7（越过 G6 后的新精确卡点 `0x8C79C wai_flg(1,0x8000,2)`）：`0x81962`（G6 `0x8195E` 直线后继，"
              "首次命中证明 G6 已返回）>=1 次且早于 `0x8C79C`；`0x8C79C` 命中 >=1 次且参数 `r5=1, r6=0x8000, r7=2`，"
              "但其返回后 PC `0x8C79E` 在 40 s 内为 **0** → 新断点精确定位在 flag1 `0x8000` 饥饿",
              r_g6["counts"]["0x81962"] >= 1 and r_g6["counts"]["0x8c79c"] >= 1 and r_g6["counts"]["0x8c79e"] == 0
              and r_g6["steps_min"]["0x81962"] < r_g6["steps_min"]["0x8c79c"]
              and int(r_g6["first"]["0x8c79c"]["0x5"], 16) == 1
              and int(r_g6["first"]["0x8c79c"]["0x6"], 16) == 0x8000
              and int(r_g6["first"]["0x8c79c"]["0x7"], 16) == 2,
              {"counts": r_g6["counts"], "steps_min": r_g6["steps_min"], "regs": r_g6["first"]["0x8c79c"]})

    rep.check("动态 D8（双反事实：默认 legacy 行为不变 + 仅开子旋钮不开主旋钮无效）："
              "`legacy_default`（仅 `FRT_BE=1`）无 latch 横幅，`0x8129C=1`、`0xA7FC8=0`、`0xA9616=0` 与 R208/R237 一致；"
              "`latch_only_off_master`（`FRT_BE=0` 但 `LATCH=1`）无任何 latch 行，`0x8129C`/`0xA7FC8`/`0xA92E8` 全 0 → "
              "新子旋钮不污染旧基线且不能脱离主开关独立产生 IRQ",
              r_leg["latch_banner"] == 0 and r_leg["latch_vec_n"] == 0
              and r_leg["counts"] == {"0x8129c": 1, "0xa7fc8": 0, "0xa9616": 0}
              and r_off["latch_banner"] == 0 and r_off["latch_vec_n"] == 0
              and r_off["counts"] == {"0x8129c": 0, "0xa7fc8": 0, "0xa92e8": 0},
              {"legacy": r_leg["counts"], "off_master": r_off["counts"]})

    npass = sum(1 for c in rep.checks if c["ok"])
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    OUT_JSON.write_text(json.dumps({"round": 239, "pass": npass, "total": len(rep.checks),
                                    "checks": rep.checks, "runs": runs}, ensure_ascii=False, indent=2),
                        encoding="utf-8")
    print(f"SUMMARY: {npass}/{len(rep.checks)} PASS -> {OUT_JSON}", flush=True)
    return 0 if npass == len(rep.checks) else 1


if __name__ == "__main__":
    sys.exit(main())
