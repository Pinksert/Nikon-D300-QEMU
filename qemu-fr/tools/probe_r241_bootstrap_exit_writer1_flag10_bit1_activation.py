#!/usr/bin/env python3
"""Round 241: P1 clarifies [0x3F0EA].bit3 normal-mode branch, Task 1 sys_ext_tsk exit, and writer1 revival.

Builds on R240 (same environment: opt-in diagnostic model D300_A_FRT_BE_LATCH=1 + external
UART1 late byte pairs on the bridge's external AF_UNIX serial socket; no C model edit,
no internal flag/slot/IRQ injection, pure read-only reglog-on-pc and stw observation).

Findings verified:
1. [0x3F0EA].bit3 setter 0x825AC belongs to slot1 C01 cmd1 callback 0x82572 ([0x3F160] slot):
   only set when [0x41A66..0x41A68] == 0xAA 0xAA 0xAA; else 0x825C6 clears bit3. R192 erratum
   established normal B3000111 Ver.1.11 sends ASCII "111" (0x31x3), so taking the false branch
   and clearing [0x3F0EA].bit3 is expected normal boot behavior (AA AA AA = special mode, must
   not be injected). Hence 0x8199A skipping 0x819D2 sta_tsk(2,0) via [0x3F0EA].bit3==0 is normal.
2. Task 1 entry 0x8133A is a one-shot bootstrap task: after 0x8199A returns it runs 0x819EA and
   calls sys_ext_tsk() at 0x813F6 (r12 = 0xFFFFFFEB, service 0xEB), exiting cleanly.
3. 0x8199A's sys_sta_tsk(10,0) and sys_sta_tsk(9,0x101) really run their task entries:
   Task 10 (0xBFAE6) entered with r4=stacd=0 and Task 9 (0xAD74E) with r4=stacd=0x101 -> sel=1
   -> Task 9 takes sel=1 branch to writer1 loop function 0xADE7E.
4. Writer1 loop (0xADE7E) wakes massively on flag10 waits (previously starved in R198/R207):
   0xADEC8 wai_flg(10,0x2800,2) and 0xADEF6 wai_flg(10,0x4400,2) both enter and return repeatedly.
   Its dormant inner writer 0xB57F8 (and indirect bit1 writer chain 0xB5846/0xB6984/0xB6A72) is
   called and stw proves [0x44C90].bit1 gets set (values 0x12/0x72 with writer PC 0xB6A72), allowing
   writer1 to pass the 0xADF38 [0x44C90].bit1 beq check and advance to 0xADF74 sel!=0 branch
   (jumps to 0xADFC6 because sel=1 != 0, skipping sel==0-only G6 writer 0xADFC2).
5. Remaining sta_tsk(2,0) sites (0x880FA/0x89A5C/0x89BD4) and Task 2 entry 0x89632 still 0 in 40 s.

P1 remains OPEN: external UART1 bytes and FRT latch model are diagnostic/external stimuli.
"""
import json
import sys
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "emu"))
sys.path.insert(0, str(REPO / "qemu-fr" / "tools"))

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
INSNS_C = REPO / "qemu-fr" / "target" / "fr" / "insns-impl.c"
R192_MD = REPO / "results" / "analysis" / "r192_41a66_aa_handshake_branch.md"
OUT_DIR = REPO / "results" / "analysis" / "artifacts" / "r241_bootstrap_exit_writer1_flag10_bit1_activation"
OUT_JSON = OUT_DIR / "r241_bootstrap_exit_writer1_flag10_bit1_activation.json"


def _disasm(lo, hi):
    return [x.lower() for x in fr_dis.disasm_addr(DATA, lo, hi, BASE)]


def _has(lines, pc, needle):
    pref = f"{pc:08x}"
    return any(l.startswith(pref) and needle in l for l in lines)


def slot1_bit3_branch(b0, b1, b2):
    """Pure model of 0x82590..0x825D4 branch on [0x41A66..0x41A68]."""
    if (b0, b1, b2) == (0xAA, 0xAA, 0xAA):
        return {"branch": "true_825AC", "bit3_after": True, "flag9_mask": 0x2000, "clear_3f160": False}
    return {"branch": "false_825C6", "bit3_after": False, "flag9_mask": 0x4000, "clear_3f160": True}


def task9_sel_byte(old_byte, stacd):
    """Bit-exact replica of 0xAD754..0xAD78A using insns-impl.c lsl2/lsr2 shifts (u4+16)."""
    r0 = stacd & 0xFF00
    # asr #8 on non-negative stacd (stacd < 0x10000 here) -> stacd >> 8, extub -> & 0xFF
    r0 = ((r0 >> 8) & 0xFF)
    r0 = ((r0 << (13 + 16)) & 0xFFFFFFFF)
    r0 = (r0 >> (8 + 16))  # lsr2 logical right
    r1 = old_byte & 0x1F
    r0 = (r0 | r1) & 0xFF
    # stb at 0xAD772 writes r0; then second merge uses new [0x458D9]
    b_new1 = r0
    r4_low = stacd & 0xFF
    r4_v = ((r4_low << (13 + 16)) & 0xFFFFFFFF) >> (11 + 16)
    r0_v = b_new1 & 0xE3  # ldi #0xe3, extsb -> low byte 0xE3
    return (r0_v | r4_v) & 0xFF


def task9_dispatch_target(sel):
    if sel in (0, 1):
        return 0x0ADE7E
    if sel == 2:
        return 0x0B7F6E
    if sel == 3:
        return 0x0AEBAA
    return None  # other sel skips to 0xAD7B2


def int8_sign_extend(v):
    v &= 0xFF
    return v - 0x100 if v & 0x80 else v


def _run_case(label, pcs, latch_on=True, stw_addr=None, stw_len=0):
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
    if latch_on:
        wa["D300_A_FRT_BE_LATCH"] = "1"
    ag = p208._clean_globals(pcs[0])
    for i, pc in enumerate(pcs):
        key = "fr-cpu.reglog-on-pc" + ("" if i == 0 else str(i + 1))
        ag += ["-global", f"{key}=0x{pc:X}"]
    ag += ["-global", "fr-cpu.reglog-max=200000"]
    if stw_addr is not None:
        ag += ["-global", f"fr-cpu.stw-addr=0x{stw_addr:X}",
               "-global", f"fr-cpu.stw-len={stw_len}", "-global", "fr-cpu.stw-max=200000"]
    late_kw = dict(a_uart1_late_pairs=6, a_uart1_late_start_s=5.0, a_uart1_late_period_s=4.0)
    r = None
    for _ in range(2):
        b = SpiDuplexBridge(p154.QEMU, p154.FWA, str(r225.REPO / "data" / "B3000111.bin"),
                            runtime_b=40.0, reg_pc="0x%X" % pcs[0],
                            a_globals=ag, watch_a=wa, watch_b=wb, **late_kw)
        r = b.run(label=label)
        if r.get("phase") == "spi" and r.get("error") is None and Path(r["a_log"]).is_file():
            break
    lines = Path(r["a_log"]).read_text(encoding="utf-8", errors="replace").splitlines()
    per = {pc: [] for pc in pcs}
    keep_regs = (0x0, 0x4, 0x5, 0x8, 0xC)
    for line in lines:
        m = p124.REG_RE.search(line)
        if m and int(m.group(1), 16) in per:
            kv = {int(k): int(v, 16) for k, v in p124.REG_KV.findall(m.group(3))}
            per[int(m.group(1), 16)].append((int(m.group(5)), {hex(k): hex(kv[k]) for k in keep_regs if k in kv}))
    stw = [e for e in p155._stw_events(lines) if stw_addr is not None and stw_addr <= e["addr"] < stw_addr + stw_len]
    stw_vals = sorted(set(e["new"] for e in stw if e["addr"] == 0x44C90))
    stw_pcs = sorted(set(e["pc"] for e in stw if e["addr"] == 0x44C90))
    return {
        "label": label,
        "phase": r.get("phase"),
        "error": r.get("error"),
        "b_count": r.get("b_count"),
        "counts": {hex(p): len(per[p]) for p in pcs},
        "steps_min": {hex(p): (min(s for s, _ in per[p]) if per[p] else None) for p in pcs},
        "first": {hex(p): (per[p][0][1] if per[p] else None) for p in pcs},
        "r4_events": {hex(p): [[s, int(rg.get("0x4", "0x0"), 16)] for s, rg in per[p][:20]] for p in pcs},
        "stw_vals_44c90": [hex(v) for v in stw_vals],
        "stw_pcs_44c90": [hex(p) for p in stw_pcs],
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
    svc_map = {pc: v for pc, v in svcs}
    insns_src = INSNS_C.read_text(encoding="utf-8", errors="replace")
    r192_txt = R192_MD.read_text(encoding="utf-8", errors="replace")

    # S1: [0x3F0EA].bit3 sole true-branch setter & false-branch clear inside 0x82572
    d825 = _disasm(0x82572, 0x825DA)
    t_aa = slot1_bit3_branch(0xAA, 0xAA, 0xAA)
    t_11 = slot1_bit3_branch(0x31, 0x31, 0x31)
    t_mix = slot1_bit3_branch(0xAA, 0xAA, 0x31)
    rep.check("静态 S1（`[0x3F0EA].bit3` 的唯一置位支与正常假支）：`0x82572` 调 `0x81858` 后连测 "
              "`[0x41A66..0x41A68]` 三字节是否均为 `0xAA`；全等才在 `0x825AC borl #0x8, r8` 置 bit3 并 "
              "`set_flg(9,0x2000)`，否则在 `0x825C6 bandl #0x7` 清 bit3、清槽 `[0x3F160]` 并发 `set_flg(9,0x4000)`；"
              "纯函数三例（`AA AA AA` / `'111'` / 部分 AA）结果互不相同且与指令语义一致",
              _has(d825, 0x82574, "#0x3f0ea, r8") and _has(d825, 0x825AC, "borl     #0x8, r8")
              and _has(d825, 0x825C6, "bandl    #0x7, r8")
              and sum(1 for l in d825 if "cmp      r1, r0" in l) == 3
              and "0x0aa" not in " ".join(d825) and "#0xaa, r1" in " ".join(d825)
              and svc_map.get(0x825BA, {}).get(12) == 0xD0 and svc_map[0x825BA].get(5) == 0x2000
              and svc_map.get(0x825D4, {}).get(12) == 0xD0 and svc_map[0x825D4].get(5) == 0x4000
              and _has(d825, 0x825C4, "st") and "#0x3f160, r12" in " ".join(d825)
              and t_aa == {"branch": "true_825AC", "bit3_after": True, "flag9_mask": 0x2000, "clear_3f160": False}
              and t_11["bit3_after"] is False and t_11["flag9_mask"] == 0x4000
              and t_mix == t_11 and t_aa != t_11,
              {"t_aa": t_aa, "t_11": t_11})

    # S2: slot1 table install & R192 AA AA AA non-injection guardrail
    d_ad = _disasm(0xAD14A, 0xAD158)
    d_a17 = _disasm(0xA1760, 0xA1784)
    rep.check("静态 S2（槽1 安装位置与 R192 禁注 `AA AA AA` 护栏）：`0xAD14E ldi #0x82572` 经偏移 `r13=4` 装入槽表"
              "槽 1 `[0x3F15C+4]=[0x3F160]`（即 `0x825C4` 假支清掉的同一槽）；`0xA1760` 是把 `[0x41A66..68]` "
              "拷往 `[0x3F8FB..FD]` 的读取/转存函数（不是写 `AA AA AA` 的源头）；R192 报告勘误明确写着正常版本"
              " `'111'` 走假支属预期且严禁硬塞 `AA AA AA`",
              _has(d_ad, 0xAD14E, "#0x82572, r0") and _has(d_ad, 0xAD152, "ldi:8    #0x4, r13")
              and _has(d_ad, 0xAD154, "st") and "#0x3f160" not in " ".join(d_ad)
              and all(f"#0x41a6{k}, r12" in " ".join(d_a17) for k in (6, 7, 8))
              and all(f"#0x3f8f{k}, r12" in " ".join(d_a17) for k in ("b", "c", "d"))
              and "不得在桥接器或仿真器中硬塞" in r192_txt
              and "预期行为" in r192_txt,
              {})

    # S3: Task 1 bootstrap sys_ext_tsk at 0x813F6 and 0x8199A order
    d_exit = _disasm(0x813EE, 0x813FA)
    d819 = _disasm(0x819A4, 0x819DA)
    rep.check("静态 S3（Task 1 一次性引导任务 `sys_ext_tsk` 语义）：`0x813F2 ldi:8 #0xeb, r12` 经 `extsb` 符号扩展为 "
              "`0xFFFFFFEB`（纯函数 `int8_sign_extend(0xEB)=-21`），`0x813F6` 执行 `int #0x40` 退出当前任务；"
              "`0x8199A` 内先 `sta_tsk(10,0)`（`0x819AC`）再 `sta_tsk(9,0x101)`（`0x819B8`），`0x819D2` 在 bit3 门之后",
              _has(d_exit, 0x813F2, "ldi:8    #0xeb, r12") and _has(d_exit, 0x813F4, "extsb")
              and _has(d_exit, 0x813F6, "int      #0x40")
              and (int8_sign_extend(0xEB) & 0xFFFFFFFF) == 0xFFFFFFEB
              and _has(d819, 0x819AC, "int      #0x40") and _has(d819, 0x819B8, "int      #0x40")
              and _has(d819, 0x819C6, "btstl    #0x8, r8")
              and svc_map[0x819AC].get(4) == 10 and svc_map[0x819B8].get(4) == 9 and svc_map[0x819B8].get(5) == 0x101,
              {})

    # S4: exact lsl2/lsr2 replica of [0x458D9] merge and Task 9 sel dispatch
    b_302 = task9_sel_byte(0x04, 0x302)
    b_101 = task9_sel_byte(0x04, 0x101)
    rep.check("静态 S4（Task 9 `stacd` → `[0x458D9]` 位段合并与五路分派纯函数）：按 C 源码 `lsl2`/`lsr2` 移位量 "
              "`u4+16` 逐指令复算，`stacd=0x302` 得 `[0x458D9]=0x68`（与 R215 一致，`sel=3`）；`stacd=0x101` 得 "
              "`bits5..7` 对应 `sel=1`，分派到 `0xAD7A0` 调用的 `0xADE7E`；`stacd=0x1` 得 `sel=0` 同样走 `0xADE7E`，"
              "`sel=2` 与 `sel=3` 目标各不相同（纯函数非恒真区分）",
              "fr_shift(ctx, a->ri, tcg_constant_i32(a->u4 + 16), 0);" in insns_src
              and "fr_shift(ctx, a->ri, tcg_constant_i32(a->u4 + 16), 1);" in insns_src
              and b_302 == 0x68 and (b_302 >> 5) == 3
              and (b_101 >> 5) == 1 and (task9_sel_byte(0x04, 0x1) >> 5) == 0
              and task9_dispatch_target(b_101 >> 5) == 0x0ADE7E
              and task9_dispatch_target(b_302 >> 5) == 0x0AEBAA
              and task9_dispatch_target(2) == 0x0B7F6E
              and task9_dispatch_target(5) is None,
              {"b_302": hex(b_302), "b_101": hex(b_101)})

    # S5: writer1 loop gates and 0xB6A72 bit1 setter
    d_w1 = _disasm(0xADEFA, 0xADF76)
    rep.check("静态 S5（writer1 循环内部门与 bit1 写者链）：`0xADEC8` 与 `0xADEF6` 均为 flag10 的 `wai_flg(...,mode=2)`"
              "（掩码分别 `0x2800` 与 `0x4400`）；醒来后 `0xADEFE btsth #0x4` 测 `[0x44C92]` bit6（掩码 `0x40`）"
              "门控 `0xADF08` 主体；`0xB698A ldi #0x44c90, r5` 后 `0xB6A72 borl #2, r5`（掩码 `0x02`）为 `[0x44C90].bit1` "
              "置位点；`0xADF72 btsth #0xE`（掩码 `0xE0` 测 `sel`）的 `bne` 跳向 `0xADFC6` 而非顺序 `0xADFC2`",
              svc_map.get(0xADEC8, {}).get(12) == 0xD2 and svc_map[0xADEC8].get(5) == 10 and svc_map[0xADEC8].get(6) == 0x2800
              and svc_map.get(0xADEF6, {}).get(12) == 0xD2 and svc_map[0xADEF6].get(5) == 10 and svc_map[0xADEF6].get(6) == 0x4400
              and _has(d_w1, 0xADEFE, "btsth    #0x4, r0") and _has(d_w1, 0xADF72, "btsth    #0xe, r0")
              and "-> 0x0adfc6" in "\n".join(d_w1)
              and _has(_disasm(0xB6986, 0xB698E), 0xB698A, "#0x44c90, r5")
              and _has(_disasm(0xB6A70, 0xB6A76), 0xB6A72, "borl     #0x2, r5"),
              {})

    # S6: exact static sta_tsk(2,...) set
    sta2 = sorted(hex(pc) for pc, v in svcs if v.get(12) == 0xE9 and v.get(4) == 2)
    sta2_0 = sorted(hex(pc) for pc, v in svcs if v.get(12) == 0xE9 and v.get(4) == 2 and v.get(5) == 0)
    rep.check("静态 S6（`sys_sta_tsk(2,0)` 站点全集精确一致）：全镜像 `r12=0xE9` 且 `r4=2` 的 `sta_tsk` 共 **4 处**，"
              "且 `r5` 全为 0（`0x819D2`/`0x880FA`/`0x89A5C`/`0x89BD4`），无第 5 处隐藏启动点",
              sta2 == ["0x819d2", "0x880fa", "0x89a5c", "0x89bd4"] and sta2 == sta2_0,
              {"sta2": sta2})

    # Dynamic runs
    cases = [
        ("leg_nolatch", (0x0ADE7E, 0x0ADEF6, 0x0813F6), False, None, 0),
        ("t1_exit", (0x0819EA, 0x0813F6, 0x0819D2), True, None, 0),
        ("task_entries", (0x0BFAE6, 0x0AD74E, 0x0BFB20), True, None, 0),
        ("t9_flag10_loop", (0x0ADEC8, 0x0ADECA, 0x0ADEF6), True, None, 0),
        ("w1_4400_bit1", (0x0ADEF6, 0x0ADEF8, 0x0B57F8), True, 0x44C90, 1),
        ("w1_bit1_pass", (0x0ADF38, 0x0ADF44, 0x0ADF74), True, None, 0),
        ("w1_sel_branch", (0x0ADFC6, 0x0ADFC2, 0x089632), True, None, 0),
    ]
    with ThreadPoolExecutor(max_workers=4) as ex:
        runs = list(ex.map(lambda c: _run_case(*c), cases))
    r_leg, r_ex, r_en, r_fl, r_w1, r_bp, r_sb = runs

    rep.check("动态 D1：7 组 40 s 运行全部 `phase=spi`、`error=None`、`b_count>=200`",
              all(r["phase"] == "spi" and r["error"] is None and (r["b_count"] or 0) >= 200 for r in runs),
              {"b_count": {r["label"]: r["b_count"] for r in runs}})

    rep.check("动态 D2（不开 `LATCH` 的严格反事实：Task 1 不退出且 writer1 高频等待环未激活）：`leg_nolatch` 组"
              "（即便发晚期 UART1 字节）`0xADEF6` 为 **0**、`0x813F6`（`sys_ext_tsk`）为 **0**，而 `0xADE7E` 仅开机 1 次"
              "（实测计数 <=2），与开启 `LATCH` 后的 100+ 次唤醒形成数量级反差",
              r_leg["counts"]["0xadef6"] == 0 and r_leg["counts"]["0x813f6"] == 0
              and 1 <= r_leg["counts"]["0xade7e"] <= 2,
              {"counts": r_leg["counts"]})

    s819ea, s813f6 = r_ex["steps_min"]["0x819ea"], r_ex["steps_min"]["0x813f6"]
    rep.check("动态 D3（Task 1 正常走完后 `sys_ext_tsk` 自我退出）：同一运行中 `0x8199A` 返回后的 `0x819EA` 先命中，"
              "随后 <1000 步内执行到 `0x813F6`（`int #0x40`）且寄存器 `r12` 为符号扩展的 `0xffffffeb`；"
              "而特殊模式 `0x819D2 sta_tsk(2,0)` 在该运行中为 0（正常假支跳过）",
              r_ex["counts"]["0x819ea"] >= 1 and r_ex["counts"]["0x813f6"] >= 1 and r_ex["counts"]["0x819d2"] == 0
              and s819ea is not None and 0 < s813f6 - s819ea < 1000
              and r_ex["first"]["0x813f6"] and r_ex["first"]["0x813f6"]["0xc"] == "0xffffffeb",
              {"counts": r_ex["counts"], "dt": (s813f6 - s819ea) if s819ea and s813f6 else None,
               "r12": (r_ex["first"]["0x813f6"] or {}).get("0xc")})

    t10_ev = r_en["r4_events"]["0xbfae6"]
    t9_ev = r_en["r4_events"]["0xad74e"]
    t10_r4_0_steps = [s for s, a in t10_ev if a == 0]
    t10_r4_5_steps = [s for s, a in t10_ev if a == 5]
    t9_r4_101_steps = [s for s, a in t9_ev if a == 0x101]
    rep.check("动态 D4（`0x8199A` 的 `sta_tsk` 真实拉起新任务实例）：Task 10 入口 `0xBFAE6` 既有早期 `stacd=5`（`r4=5`）"
              "命中，也有其后的 `r4=stacd=0` 命中（`min_s(r4=0) > min_s(r4=5)`）；Task 9 入口 `0xAD74E` 也有 `r4=stacd=0x101` "
              "命中；Task 10 `stacd=0` 循环头 `0xBFB20` 至少执行 1 次",
              len(t10_r4_5_steps) >= 1 and len(t10_r4_0_steps) >= 1 and min(t10_r4_0_steps) > min(t10_r4_5_steps)
              and len(t9_r4_101_steps) >= 1 and r_en["counts"]["0xbfb20"] >= 1,
              {"t10_ev": t10_ev, "t9_ev": t9_ev, "c_bfb20": r_en["counts"]["0xbfb20"]})

    c2800_in, c2800_out = r_fl["counts"]["0xadec8"], r_fl["counts"]["0xadeca"]
    rep.check("动态 D5（writer1 循环 flag10 `0x2800` 与 `0x4400` 等待活跃唤醒）：`0xADEC8`（`wai_flg(10,0x2800,2)`）"
              "入口命中 >=50 次且返回点 `0xADECA` 次数与之差不超过 2（真实反复睡眠唤醒，非穿透死循环）；"
              "`0xADEF6`（`wai_flg(10,0x4400,2)`）入口也命中 >=10 次（反事实 D2 中为 0）",
              c2800_in >= 50 and 0 <= c2800_in - c2800_out <= 2 and r_fl["counts"]["0xadef6"] >= 10,
              {"counts": r_fl["counts"]})

    stw_b1_vals = [int(v, 16) for v in r_w1["stw_vals_44c90"]]
    rep.check("动态 D6（writer1 醒来返回、调用 `0xB57F8` 并真实置位 `[0x44C90].bit1`）：`0xADEF8`（`0x4400` 等待返回点）"
              "命中 >=10 次且不超过入口；`0xB57F8` 被调用 >=1 次；`stw` 证明字节 `0x44C90` 被写入带 bit1（`0x02`）"
              "的值（如 `0x12`/`0x72`），且写者 PC 集合包含已核实的 `borl #2` 指令 `0xb6a72`",
              r_w1["counts"]["0xadef8"] >= 10 and 0 <= r_w1["counts"]["0xadef6"] - r_w1["counts"]["0xadef8"] <= 2
              and r_w1["counts"]["0xb57f8"] >= 1
              and any(v & 0x02 for v in stw_b1_vals) and "0xb6a72" in r_w1["stw_pcs_44c90"],
              {"counts": r_w1["counts"], "stw_vals": r_w1["stw_vals_44c90"], "b6a72_in_pcs": "0xb6a72" in r_w1["stw_pcs_44c90"]})

    s38, s44, s74 = r_bp["steps_min"]["0xadf38"], r_bp["steps_min"]["0xadf44"], r_bp["steps_min"]["0xadf74"]
    rep.check("动态 D7（`[0x44C90].bit1` 门已被越过并推进到 `sel` 分支）：`0xADF44`（仅当 `0xADF38 beq` 因 bit1=1 "
              "**未跳走**时才顺序到达的指令）命中 >=1 次；其后的直线汇合后继 `0xADF74`（`sel` 高 3 位 `bne` 分支）"
              "也命中 >=1 且最早执行步不早于 `0xADF44`",
              r_bp["counts"]["0xadf38"] >= 1 and r_bp["counts"]["0xadf44"] >= 1 and r_bp["counts"]["0xadf74"] >= 1
              and s38 is not None and s44 is not None and s74 is not None and s44 <= s74,
              {"counts": r_bp["counts"], "steps_min": r_bp["steps_min"]})

    rep.check("动态 D8（`sel!=0` 分支跳过专属 `sel==0` 写者且 Task 2 仍未启动）：`0xADF74 bne` 的目标 `0xADFC6` 命中 >=1，"
              "而顺序方向上的 `0xADFC2`（`set_flg(1,0x4000)` 写者之一）为 **0**（当前 `sel=1` 不走该子分支）；"
              "同时 Task 2 入口 `0x89632` 仍为 **0**（P1 Task 2 启动未达成）",
              r_sb["counts"]["0xadfc6"] >= 1 and r_sb["counts"]["0xadfc2"] == 0 and r_sb["counts"]["0x89632"] == 0,
              {"counts": r_sb["counts"]})

    npass = sum(1 for c in rep.checks if c["ok"])
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    OUT_JSON.write_text(json.dumps({"round": 241, "pass": npass, "total": len(rep.checks),
                                    "checks": rep.checks, "runs": runs}, ensure_ascii=False, indent=2),
                        encoding="utf-8")
    print(f"SUMMARY: {npass}/{len(rep.checks)} PASS -> {OUT_JSON}", flush=True)
    return 0 if npass == len(rep.checks) else 1


if __name__ == "__main__":
    sys.exit(main())
