#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 326（P1 §一.1，承接 R321/R154）：`[0x3F050]` 1 字节 watch 宽度伪影
纠正与 4 字节字观察下 Task1 G6 上游链的真实到达（只读）。

背景与核心结论（A3000111.bin，A_BASE=0x80000，大端）：
  1. R321 用 `D300_WATCH=0x3F050` + `D300_WATCH_LEN=1` 观测 32 位函数槽
     `u32[0x3F050]`，看到 0xAE100 `st r9,r0` 的日志只有首字节 `00→00`，
     并据此得出「0xAE0FE call r12 返回 0 覆盖了槽 / 双截断」。
     这两条截断结论都被本轮实证否定，根因是观察器宽度：
       * `qemu-fr/hw/fr/d300_watch.c` 的 `D300_WATCH_LEN=1` 窗口把
         32 位访问按 `impl.max_access_size=1` 拆成 4 次字节调用；偏移
         1..3 超过 `s->len - size` 时 read 返回 0、write 直接 return，
         因此 `0xAE100` 4 字节写只落第 0 字节（0x00），低 3 字节
         0A E0 8A 被丢弃；`0x80C38 ld r4,r0` 读回的 4 字节字也变成 0。
       * `0xAE0FE` 是 `call:d r12`（FR `trans_callrd`：RP=PC+4，延迟跳转），
         延迟槽 `0xAE100 st r9,r0` 在跳入 `0xAF4A6` **之前**执行，r0 是
         `0xAE0F6 ldi:20 #0xAE08A,r0` 装载的 0x000AE08A，不是 0xAF4A6
         返回的 r13；所以修复 watch 宽度后槽被正确登记为 0x000AE08A。
  2. `D300_WATCH_LEN=4` 覆盖整个 `[0x3F050..0x3F053]` 后，同一 g4b
     诊断配置下 `0xAE100` 写出的完整字为 0x000AE08A（四字节日志
     00/0A/E0/8A），随后 `0xAE104` 高 nibble==3 支路可稳定到达：
     0xAE08A 调用计数 >0、0xAE104 >0、`0xAE11E` 清槽 / `0xAF612` 清槽；
     `0xAF6B6 int #0x40`（r4=1、r5=0x4000）执行，`0x81960` 从
     `wai_flg(1,0x4000,2)` 返回并在 `0x8196A` 返回第一个 0x8C712；
     第二个 0x8C712 调用返回点 `0x81972=0`（仍在调用内部）。
     注意：0x81970 是第二处 `call:d` 的延迟槽，不是返回点，R154 D3
     以 `0x81970=0` 论证「未返回」也存在采样点误选；本轮以非延迟槽
     `0x8196A/0x81972` 复核。
  3. 纯净路径（D300_A_D582=1 + DMA208 + B tick48，无 g4b 注入）在
     4 字节 watch 下仍：正控 0x81758>=1、0xAE08A=0、0xAE104=0、槽仅
     开机 0x80518 清零。因此 P1 §一.1 自然启动缺口仍 [OPEN]；本轮只
     纠正 R321 的观察伪影，不把 g4b 诊断链表述为自然打通。

运行：
    python3 -u qemu-fr/tools/probe_r326_watch_width_3f050_correction.py
"""
import json
import os
import re
import shutil
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
for extra in (REPO / "emu", REPO / "qemu-fr" / "tools"):
    if str(extra) not in sys.path:
        sys.path.insert(0, str(extra))

import fr_dis  # noqa: E402
import probe_r147_flag9_1000_cmd05_g4_81700 as p147  # noqa: E402
import probe_r154_d582_vec1d_g6_writer2 as p154  # noqa: E402
import probe_r208_frtbe_ser560_chain as p208  # noqa: E402
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402

FW_A = REPO / "data" / "A3000111.bin"
BASE_A = 0x80000
ART = (REPO / "results" / "analysis" / "artifacts" /
       "r326_watch_width_3f050_correction")
OUT = ART / "r326_watch_width_3f050_correction.json"
WATCH_SRC = REPO / "qemu-fr" / "hw" / "fr" / "d300_watch.c"
CALL_SRC = REPO / "qemu-fr" / "target" / "fr" / "insns-impl.c"

SLOT = 0x3F050
STORE_PC = 0xAE100
HANDLER = 0xAE08A
STATE3 = 0xAE104
WRITER2 = 0xAF6B6
G6_RET = 0x81960
G6_CALL1_RET = 0x8196A
G6_CALL2_RET = 0x81972
BOOT_SLOT_PC = 0x80518
POS_CTRL = 0x81758

REG_RE = re.compile(
    r"FR: REG pc=0x([0-9a-fA-F]+) ps=0x([0-9a-fA-F]+)(.*?)第\s*(\d+)\s*次\s*steps=(\d+)")
REG_ITEM_RE = re.compile(r"r(\d+)=0x([0-9a-fA-F]+)")
WATCH_RE = re.compile(
    r"^W step=(\d+) addr=0x([0-9a-fA-F]+) size=(\d+) old=([0-9a-fA-F]+) "
    r"new=([0-9a-fA-F]+)(?: \(同值\))? pc=0x([0-9a-fA-F]+)")


class Reporter:
    def __init__(self):
        self.checks = []
        self.info = []

    def check(self, name, ok, detail=""):
        ok = bool(ok)
        self.checks.append({"name": name, "ok": ok, "detail": str(detail)[:8000]})
        print("[%s] %s%s" % ("PASS" if ok else "FAIL", name,
                            (" :: " + str(detail)[:500]) if not ok else ""),
              flush=True)
        return ok

    def note(self, key, detail):
        self.info.append({"key": key, "detail": str(detail)[:4000]})


def _lines(lo, hi):
    fr_dis.ANNOTATE = True
    return [" ".join(x.lower().split())
            for x in fr_dis.disasm_addr(FW_A.read_bytes(), lo, hi, BASE_A)]


def _has(lines, pc, sub):
    pre = "%08x" % pc
    sub = " ".join(sub.lower().split())
    return any(x.startswith(pre) and sub in x for x in lines)


def watch_byte_ops(shadow_len, shadow_init, offset, size, value=None):
    """复算 d300_watch.c 对 32 位访问按字节拆分后的守卫行为。

    QEMU 侧 valid.max=4 / impl.max=1：4 字节访问进入同一个 watch 回调后
    按字节拆成 offset..offset+size-1；每字节若 offset+i > shadow_len-1
    即 size > s->len || offset > s->len - size 触发越界分支。
    read：越界字节返回 0；write：越界字节直接丢弃（不写 shadow/backing）。
    """
    shadow = list(shadow_init)
    while len(shadow) < shadow_len:
        shadow.append(0)
    dropped = 0
    for i in range(size):
        off = offset + i
        in_bounds = 0 <= off < shadow_len
        # 按字节调用时每个子调用 size=1；守卫化为 off > shadow_len - 1。
        if in_bounds and off <= shadow_len - 1:
            if value is not None:
                shadow[off] = (value >> (8 * (size - 1 - i))) & 0xFF
        else:
            dropped += 1
    if value is not None:
        return shadow, dropped
    word = 0
    for i in range(size):
        off = offset + i
        b = shadow[off] if 0 <= off < shadow_len else 0
        word = (word << 8) | b
    return word


def parse_watch(path):
    rows = []
    if not path.exists():
        return rows
    for line in path.read_text(errors="replace").splitlines():
        m = WATCH_RE.match(line.strip())
        if not m:
            continue
        rows.append({
            "step": int(m.group(1)),
            "addr": int(m.group(2), 16),
            "size": int(m.group(3)),
            "old": m.group(4).lower(),
            "new": m.group(5).lower(),
            "pc": int(m.group(6), 16),
        })
    return rows


def slot_words(rows):
    """把 [0x3F050..0x3F053] 的字节写事件按 step 汇聚为 32 位大端字。"""
    groups = {}
    for e in rows:
        if SLOT <= e["addr"] <= SLOT + 3:
            off = e["addr"] - SLOT
            g = groups.setdefault(e["step"], {"bytes": {}})
            g["bytes"][off] = int(e["new"], 16)
    out = []
    for step in sorted(groups):
        bs = groups[step]["bytes"]
        word = 0
        for off, b in bs.items():
            word |= b << (8 * (3 - off))
        out.append({"step": step, "word": word,
                    "bytes": {str(k): "%02x" % bs[k] for k in sorted(bs)},
                    "complete4": set(bs.keys()) == {0, 1, 2, 3}})
    return out


def static_checks(rep, out):
    ins_ae = _lines(0xAE0E0, 0xAE162)
    ins_af = _lines(0xAF5E0, 0xAF61C)
    ins_80 = _lines(0x80C20, 0x80C4E)
    ins_g6 = _lines(0x8194C, 0x81976)

    call_src = " ".join(CALL_SRC.read_text(encoding="utf-8").split())
    watch_src = WATCH_SRC.read_text(encoding="utf-8")

    s1 = (
        _has(ins_ae, 0xAE0F6, "ldi:20 #0xae08a, r0")
        and _has(ins_ae, 0xAE0FA, "ldi:20 #0xaf4a6, r12")
        and _has(ins_ae, 0xAE0FE, "call:d r12")
        and _has(ins_ae, STORE_PC, "st r9, r0")
        and "tcg_gen_movi_i32(cpu_rp, ctx->base.pc_next + 4);" in call_src
        and "fr_jump_to(ctx, cpu_r[a->ri], true);" in call_src
        and "tcg_gen_mov_i32(cpu_pending_pc, tgt);" in call_src
        and "tcg_gen_movi_i32(cpu_pending_valid, 1);" in call_src
    )
    rep.check("静态 S1：0xAE0F6 装 r0=0xAE08A、0xAE0FA 装 r12=0xAF4A6、"
              "0xAE0FE call:d r12 的延迟槽 0xAE100 st r9,r0 在跳转前执行；"
              "trans_callrd 设 RP=PC+4 并走延迟跳转（pending_pc/valid），"
              "故槽写入值是 0x000AE08A 而非 0xAF4A6 返回的 r13", s1)
    out["s1_calld_slot"] = {"ok": bool(s1)}

    s2 = (
        "if (size > s->len || offset > s->len - size)" in watch_src
        and watch_src.count("return 0;") >= 2
        and ".max_access_size = 4," in watch_src
        and ".max_access_size = 1," in watch_src
        and _has(ins_80, 0x80C2E, "ldi:20 #0x3f050, r4")
        and _has(ins_80, 0x80C38, "ld r4, r0")
        and _has(ins_80, 0x80C3A, "cmp #0x0, r0")
        and _has(ins_80, 0x80C40, "call r0")
        and watch_byte_ops(1, [0], 0, 4, 0x000AE08A)[0] == [0x00]
        and watch_byte_ops(1, [0], 0, 4, 0x000AE08A)[1] == 3
        and watch_byte_ops(1, [0], 0, 4) == 0
        and watch_byte_ops(4, [0, 0, 0, 0], 0, 4, 0x000AE08A)[0]
            == [0x00, 0x0A, 0xE0, 0x8A]
        and watch_byte_ops(4, [0x00, 0x0A, 0xE0, 0x8A], 0, 4) == 0x000AE08A
    )
    rep.check("静态 S2：d300_watch.c 越界守卫 size>len||offset>len-size 的 "
              "read 返回 0 / write 丢弃；valid.max=4 而 impl.max=1，len=1 的 "
              "4 字节读写会丢低 3 字节（0xAE100 写入 0x000AE08A 只剩首字节 00，"
              "0x80C38 32 位读也返回 0）；len=4 保留完整 0x000AE08A",
              s2, {"len1_write": watch_byte_ops(1, [0], 0, 4, 0x000AE08A)[0],
                   "len1_read": watch_byte_ops(1, [0], 0, 4)})
    out["s2_watch_width_guard"] = {"ok": bool(s2)}

    s3 = (
        _has(ins_ae, STATE3, "ldub r8, r0")
        and _has(ins_ae, 0xAE106, "lsr #0x4, r0")
        and _has(ins_ae, 0xAE108, "cmp #0x3, r0")
        and _has(ins_ae, 0xAE11C, "ldi:8 #0x0, r0")
        and _has(ins_ae, 0xAE11E, "st r9, r0")
        and _has(ins_ae, 0xAE13A, "ldi:20 #0x44c90, r4")
        and _has(ins_ae, 0xAE152, "ldi:20 #0x3f404, r0")
        and _has(ins_ae, 0xAE156, "borh #0x8, r0")
        and _has(ins_af, 0xAF60E, "ldi:20 #0x3f050, r12")
        and _has(ins_af, 0xAF612, "st r12, r0")
    )
    rep.check("静态 S3：状态机 0xAE104 读状态高 nibble==3 后 0xAE11E 清 "
              "[0x3F050]、0xAE13A/0xAE156 置 [0x3F404].bit7；0xAF5E2 清理路径 "
              "0xAF612 也会清 [0x3F050]；槽清 0 是正常路径副作用而非登记失败",
              s3)
    out["s3_state3_and_clear"] = {"ok": bool(s3)}

    s4 = (
        _has(ins_g6, 0x81950, "ldi:20 #0x4000, r6")
        and _has(ins_g6, 0x81958, "ldi:8 #0x1, r5")
        and _has(ins_g6, 0x8195A, "ldi:8 #0x2, r7")
        and _has(ins_g6, 0x8195E, "int #0x40")
        and _has(ins_g6, G6_RET, "st r4, r13")
        and _has(ins_g6, 0x81966, "call:d r12")
        and _has(ins_g6, G6_CALL1_RET, "ldi:20 #0x8c712, r12")
        and _has(ins_g6, 0x8196E, "call:d r12")
        and _has(ins_g6, 0x81972, "ldi:20 #0x100, r6")
    )
    rep.check("静态 S4：Task1 G6 用 r4=1/r5=0x4000/r6=0x4000/r7=2 在 0x8195E "
              "int #0x40(wai_flg)，返回点 0x81960；随后 0x81966/0x8196E 两次 "
              "call:d 0x8C712，返回点分别是 0x8196A 与 0x81972（0x81970 是"
              "第二处 call:d 的延迟槽，不能当返回点）",
              s4)
    out["s4_task1_g6_sites"] = {"ok": bool(s4)}

    s5 = (
        watch_byte_ops(1, [0], 0, 4, 0x000AE08A)[0] != watch_byte_ops(4, [0, 0, 0, 0], 0, 4, 0x000AE08A)[0]
        and watch_byte_ops(1, [0], 0, 4) == 0
        and watch_byte_ops(4, [0, 0, 0, 0], 0, 4, 0x000AE08A)[0]
            != [0, 0, 0, 0]
    )
    rep.check("纯函数/反事实 S5：同一 32 位写 0x000AE08A，len=1 模型只剩 "
              "[0x00] 并丢 3 字节、读回 0；len=4 模型得 [0x00,0x0A,0xE0,0x8A] "
              "读回 0x000AE08A；断言随宽度变化而非恒真",
              s5)
    out["s5_counterfactual_width"] = {"ok": bool(s5)}


def _reg_samples(text, pcs):
    counts = {pc: 0 for pc in pcs}
    first = {}
    for line in text.splitlines():
        m = REG_RE.search(line)
        if not m:
            continue
        pc = int(m.group(1), 16)
        if pc not in counts:
            continue
        counts[pc] += 1
        if pc not in first:
            regs = {"r%d" % int(k): "0x" + v.lower()
                    for k, v in REG_ITEM_RE.findall(m.group(3))}
            first[pc] = {"steps": int(m.group(5)), "regs": regs,
                         "line": line.strip()[:600]}
    return counts, first


def _strip_reglog(arg_list):
    pairs = list(zip(arg_list[0::2], arg_list[1::2]))
    keep = [x for pair in pairs
            if not (pair[1].startswith("fr-cpu.reglog-on-pc=")
                    or pair[1].startswith("fr-cpu.reglog-on-pc2=")
                    or pair[1].startswith("fr-cpu.reglog-on-pc3=")
                    or pair[1].startswith("fr-cpu.reglog-max="))
            for x in pair]
    return keep


def _run_case(label, mode, wlen, pcs, runtime):
    td = tempfile.mkdtemp(prefix="r326_")
    wlog = Path(td) / "watch.log"
    try:
        wb = dict(p147.ZERO_W_B)
        wb.pop("D300_TIMER_TICK", None)
        wb.pop("D300_CF", None)
        wb["D300_B_TICK48"] = "1"
        wa = dict(p147.ZERO_W_A)
        wa.update({"D300_A_D582": "1", "D300_A_DMA208": "1",
                   "D300_A_DMA208_DELAY_US": "20000",
                   "D300_WATCH": "0x%X" % SLOT,
                   "D300_WATCH_LEN": str(wlen),
                   "D300_WATCH_LOG": str(wlog)})
        base = (p208._clean_globals(pcs[0]) if mode == "clean"
                else p154._a_globals(pcs[0], "g4b"))
        ag = _strip_reglog(base)
        for i, pc in enumerate(pcs):
            key = "fr-cpu.reglog-on-pc" + ("" if i == 0 else str(i + 1))
            ag += ["-global", "%s=0x%X" % (key, pc)]
        ag += ["-global", "fr-cpu.reglog-max=100000"]
        b = SpiDuplexBridge(
            p154.QEMU, p154.FWA, str(REPO / "data" / "B3000111.bin"),
            runtime_b=runtime, reg_pc="0x%X" % pcs[0], a_globals=ag,
            watch_a=wa, watch_b=wb, a_debug="unimp")
        r = b.run(label=label)
        time.sleep(0.4)
        text = Path(r["a_log"]).read_text(errors="replace") if r.get("a_log") else ""
        counts, first = _reg_samples(text, pcs)
        rows = parse_watch(wlog)
        words = slot_words(rows)
        keep_words = [{"step": w["step"], "word": "0x%08X" % w["word"],
                       "complete4": w["complete4"],
                       "bytes": w["bytes"]}
                      for w in words[:12]]
        # 摘要化 PC 采样：避免把整段 reglog 放进 artifact
        keep_first = {hex(k): {"steps": v["steps"], "regs": v["regs"]}
                      for k, v in first.items()}
        return {
            "label": label, "mode": mode, "watch_len": wlen,
            "runtime_s": runtime, "phase": r.get("phase"),
            "error": r.get("error"), "b_count": r.get("b_count"),
            "pc_counts": {hex(k): v for k, v in counts.items()},
            "first": keep_first,
            "slot_events": keep_words,
            "slot_n_words": len(words),
            "slot_new_ae08a": sum(1 for w in words if w["word"] == 0xAE08A),
            "slot_new_zero": sum(1 for w in words if w["word"] == 0),
            "slot_byte_addrs": sorted(set(
                "0x%X" % e["addr"] for e in rows
                if SLOT <= e["addr"] <= SLOT + 3)),
        }
    finally:
        shutil.rmtree(td, ignore_errors=True)


def dynamic_checks(rep, out):
    print("== 动态：watch 宽度对照（只读 reglog + watch） ==", flush=True)
    env_ok = os.path.exists(p154.QEMU) and os.path.exists(p154.FWA)
    if not env_ok:
        rep.check("动态环境：qemu-system-fr 与 data/A3000111.bin 存在", env_ok,
                  {"qemu": p154.QEMU, "fwa": p154.FWA})
        return
    results = {}
    with ThreadPoolExecutor(max_workers=2) as ex:
        futs = {
            "D1_clean_len4": ex.submit(_run_case, "D1_clean_len4", "clean", 4,
                                       [HANDLER, STATE3, POS_CTRL], 45.0),
            "D2_g4b_len1": ex.submit(_run_case, "D2_g4b_len1", "g4b", 1,
                                     [HANDLER, STATE3, WRITER2], 45.0),
        }
        for k, f in futs.items():
            results[k] = f.result()
    with ThreadPoolExecutor(max_workers=3) as ex:
        futs = {
            "D3_g4b_len4_slot": ex.submit(_run_case, "D3_g4b_len4_slot", "g4b", 4,
                                          [HANDLER, STATE3, WRITER2], 55.0),
            "D4_g4b_len4_g6": ex.submit(_run_case, "D4_g4b_len4_g6", "g4b", 4,
                                        [WRITER2, G6_RET, G6_CALL1_RET], 55.0),
            "D5_g4b_len4_calls": ex.submit(_run_case, "D5_g4b_len4_calls", "g4b", 4,
                                           [G6_RET, G6_CALL1_RET, G6_CALL2_RET], 55.0),
        }
        for k, f in futs.items():
            results[k] = f.result()
    out["dynamic"] = results
    for k, r in results.items():
        rep.note(k, {kk: r[kk] for kk in
                     ("phase", "error", "b_count", "pc_counts",
                      "slot_n_words", "slot_new_ae08a", "slot_new_zero",
                      "slot_byte_addrs")})

    d1 = results["D1_clean_len4"]
    d1_ok = (
        d1["error"] is None and d1["phase"] == "spi"
        and d1["pc_counts"].get(hex(POS_CTRL), 0) >= 1
        and d1["pc_counts"].get(hex(HANDLER), 0) == 0
        and d1["pc_counts"].get(hex(STATE3), 0) == 0
        and d1["slot_new_ae08a"] == 0
        and d1["slot_new_zero"] >= 1
    )
    rep.check("动态 D1（纯净路径 + len4，45 s）：正控 0x81758>=1，"
              "0xAE08A=0、0xAE104=0、槽无 0xAE08A 写，仅开机/清零 0 写；"
              "4 字节 watch 不制造 g4b 链",
              d1_ok, {k: d1[k] for k in
                      ("phase", "error", "b_count", "pc_counts",
                       "slot_n_words", "slot_new_ae08a", "slot_new_zero")})

    d2 = results["D2_g4b_len1"]
    d2_ok = (
        d2["error"] is None and d2["phase"] == "spi"
        and d2["pc_counts"].get(hex(HANDLER), 0) >= 1
        and d2["pc_counts"].get(hex(STATE3), 0) == 0
        and d2["pc_counts"].get(hex(WRITER2), 0) == 0
        and d2["slot_new_ae08a"] == 0
        and d2["slot_byte_addrs"] == ["0x3F050"]
    )
    rep.check("动态 D2（g4b + R321 同款 len1，45 s）：0xAE08A>=1（注入直调），"
              "但 0xAE104=0、0xAF6B6=0、槽无 0xAE08A 写且 watch 只覆盖字节 "
              "0x3F050；复现 R321 观察伪影，且与 D3 仅差 watch 宽度",
              d2_ok, {k: d2[k] for k in
                      ("phase", "error", "b_count", "pc_counts",
                       "slot_n_words", "slot_new_ae08a", "slot_new_zero",
                       "slot_byte_addrs")})

    d3 = results["D3_g4b_len4_slot"]
    d3_ok = (
        d3["error"] is None and d3["phase"] == "spi"
        and d3["pc_counts"].get(hex(HANDLER), 0) >= 1
        and d3["pc_counts"].get(hex(STATE3), 0) >= 1
        and d3["pc_counts"].get(hex(WRITER2), 0) >= 1
        and d3["slot_new_ae08a"] >= 1
        and d3["slot_new_zero"] >= 1
        and any(w["word"] == "0x000AE08A" and w["complete4"]
                for w in d3["slot_events"])
        and any(w["word"] == "0x00000000" and w["complete4"]
                for w in d3["slot_events"])
    )
    rep.check("动态 D3（g4b + len4，55 s）：0xAE08A>=1、0xAE104>=1、"
              "0xAF6B6=1；watch 记录完整 4 字节 00/0A/E0/8A -> 槽字 "
              "0x000AE08A，随后清 0；证明修复宽度后槽登记与状态机支路成立",
              d3_ok, {k: d3[k] for k in
                      ("phase", "error", "b_count", "pc_counts",
                       "slot_n_words", "slot_new_ae08a", "slot_new_zero")}
              | {"slot_events": d3["slot_events"][:8]})

    d4 = results["D4_g4b_len4_g6"]
    af_first = d4["first"].get(hex(WRITER2), {}).get("regs", {})
    d4_ok = (
        d4["error"] is None and d4["phase"] == "spi"
        and d4["pc_counts"].get(hex(WRITER2), 0) == 1
        and d4["pc_counts"].get(hex(G6_RET), 0) >= 1
        and d4["pc_counts"].get(hex(G6_CALL1_RET), 0) >= 1
        and int(af_first.get("r4", "0"), 16) == 0x1
        and int(af_first.get("r5", "0"), 16) == 0x4000
    )
    rep.check("动态 D4（g4b + len4，55 s）：0xAF6B6=1 且样本 r4=1/r5=0x4000 "
              "(set_flg(1,0x4000))；Task1 0x81960>=1 (wai_flg 返回)、"
              "0x8196A>=1 (首个 0x8C712 返回)，G6 上游链真实到达",
              d4_ok, {"phase": d4["phase"], "error": d4["error"],
                      "b_count": d4["b_count"], "pc_counts": d4["pc_counts"],
                      "af6b6_regs": af_first})

    d5 = results["D5_g4b_len4_calls"]
    d5_ok = (
        d5["error"] is None and d5["phase"] == "spi"
        and d5["pc_counts"].get(hex(G6_RET), 0) >= 1
        and d5["pc_counts"].get(hex(G6_CALL1_RET), 0) >= 1
        and d5["pc_counts"].get(hex(G6_CALL2_RET), 0) == 0
    )
    rep.check("动态 D5（g4b + len4，55 s）：非延迟槽返回点 0x81960>=1、"
              "0x8196A>=1、0x81972=0；首个 0x8C712 返回、第二个 0x8C712 "
              "在窗口内未返回 0x81972（不再把延迟槽 0x81970 当返回点）",
              d5_ok, {"phase": d5["phase"], "error": d5["error"],
                      "b_count": d5["b_count"], "pc_counts": d5["pc_counts"]})


def main():
    rep = Reporter()
    out = {"round": 326,
           "scope": "R321 watch-width artifact at [0x3F050] correction; "
                    "4-byte word observation reaches Task1 G6 chain under "
                    "existing g4b diagnostic (read-only)"}
    static_checks(rep, out)
    dynamic_checks(rep, out)
    out["checks"] = rep.checks
    out["info"] = rep.info
    out["summary"] = {
        "total": len(rep.checks),
        "passed": sum(1 for c in rep.checks if c["ok"]),
        "failed": sum(1 for c in rep.checks if not c["ok"]),
    }
    ART.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
    print("SUMMARY: %d PASS / %d FAIL -> %s" %
          (out["summary"]["passed"], out["summary"]["failed"], OUT), flush=True)
    return 0 if out["summary"]["failed"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
