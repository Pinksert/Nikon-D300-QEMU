#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r329_row_state_de82_gate_closure.py — Round 329（P1 §一.3）

承接 R296 留下的下一个精确入口门：B 段大行处理函数 `0x1A1E80` 在
`0x1A2200` 读取 `row+0x41`，仅当其为 0 时调用 `0x1A2D82`。本轮纯只读
闭合 `0x1A2200 -> 0x1A2D82` 的状态机分支与 `0x1A2DE6` 的不可达条件：
`0x1A2D82` 先调用 `0x1A2C86`，随后读取 `row+0x3E`；若该字节不等于 1，
把 `u16[row+0x28]` 写为 1；再读取 `u16[row+0x28]`，仅当它大于 1 时
才会调用 `0x1A2DE6`，否则跳到 `0x1A2DD6` 把状态再写为 1。既有默认关
CF 器件模型组合下实测 row0 恰走到 `0x1A2D82` 一次并写状态 1，但
`0x1A2DE6` 0 次，说明当前自然边界不是 `0x1A2DE6` 内部逻辑，而是
`u16[row+0x28] > 1` 这一状态前置条件未被触发。

纯只读取证：零 C/H 改动、零新增环境变量、零 RAM/flag/IRQ/帧注入。
不把既有 CF/CIS22/FAT32/TIMER_TICK 默认关模型组合表述为无模型自然打通。
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(REPO / "emu"))

import fr_dis  # noqa: E402
import probe_r296_aux_row0_filler_branch_closure as r296  # noqa: E402
import probe_natural_fat32 as pnf  # noqa: E402

FWB = str(REPO / "data" / "B3000111.bin")
B_BASE = 0x40000
BOOT_PC = 0x40384

GATE_LOAD = 0x1A2200
GATE_BRANCH = 0x1A2204
GATE_LDI = 0x1A2208
GATE_CALL = 0x1A220E
GATE_SKIP = 0x1A2214
D82_ENTRY = 0x1A2D82
D82_CALL_C86 = 0x1A2D8A
D82_LD_3E = 0x1A2D9E
D82_CMP_3E = 0x1A2DA0
D82_BR_3E = 0x1A2DA2
D82_STATE_LDI = 0x1A2DA4
D82_STATE_STH = 0x1A2DA8
D82_LD_STATE = 0x1A2DAC
D82_CMP_STATE = 0x1A2DAE
D82_BR_STATE = 0x1A2DB0
D82_CALL_DE6 = 0x1A2DB2
D82_SET_STATE_1 = 0x1A2DD6
D82_SET_STATE_1_STH = 0x1A2DDA
D82_C86_STATE_STH = 0x1A2CF8
DE6_ENTRY = 0x1A2DE6
DE6_CALL_37C8 = 0x1A2DF2
DE6_CALL_346C_A = 0x1A2DFC
DE6_CALL_346C_B = 0x1A2E0C
DE6_CALL_3CBA = 0x1A2E4A
ROW0_STATE = 0x8428
ROW0_BYTE3E = 0x843E
ROW0_BYTE41 = 0x8441

CF_ENV = {
    "D300_CF": "1",
    "D300_CF_CIS22": "1",
    "D300_TIMER_TICK": "1",
    "D300_TIMER_MS": "2",
    "D300_TIMER_MAX": "2000",
}

RESULTS = []
METRICS = {}


def check(name, cond, detail=""):
    ok = bool(cond)
    RESULTS.append({"name": name, "pass": ok, "detail": str(detail)})
    print(("PASS " if ok else "FAIL ") + name + ((" | " + str(detail)) if detail else ""), flush=True)
    return ok


def dis_line(data, pc):
    txt = fr_dis.disasm_addr(data, pc, pc + 8, B_BASE)
    return txt[0] if txt else ""


def decode(data, pc):
    line = dis_line(data, pc)
    parts = line.split(None, 2)
    if len(parts) != 3:
        return ""
    return " ".join(parts[2].split(";")[0].split())


def line_has_target(data, pc, target):
    m = re.search(r"->\s*0x([0-9a-fA-F]+)", dis_line(data, pc))
    return bool(m) and int(m.group(1), 16) == target


def pure_gate(b41, b3e, state):
    """Model 0x1A2200 skip gate plus 0x1A2D82 state machine.

    Returns dict:
      call_d82: 0x1A2200 gate invokes 0x1A2D82 iff row+0x41 == 0.
      call_c86: 0x1A2D82 always invokes 0x1A2C86 when entered.
      write_state_one_before_read: 0x1A2D9E..0x1A2DA8 forces state=1 when
          row+0x3E != 1.
      call_de6: 0x1A2DB2 is reached iff row+0x41==0, row+0x3E==1 and
          state (after the pre-check) > 1.
      final_state: state after 0x1A2D82's <=1 fallback (None when gate skips).
    """
    if b41 != 0:
        return {
            "call_d82": False,
            "call_c86": False,
            "write_state_one_before_read": False,
            "call_de6": False,
            "final_state": None,
        }
    call_c86 = True
    wrote_one = (b3e != 1)
    if wrote_one:
        state = 1
    call_de6 = (b3e == 1 and state > 1)
    final_state = state if call_de6 else 1
    return {
        "call_d82": True,
        "call_c86": call_c86,
        "write_state_one_before_read": wrote_one,
        "call_de6": call_de6,
        "final_state": final_state,
    }


def pure_audit():
    b41s = (0, 1, 0x80, 0xFF)
    b3es = (0, 1, 2, 0xFF)
    states = (0, 1, 2, 3, 0x100, 0xFFFF)
    n = 0
    call_d82_n = 0
    call_de6_n = 0
    wrote_one_n = 0
    de6_bad = []
    for b41 in b41s:
        for b3e in b3es:
            for state in states:
                n += 1
                out = pure_gate(b41, b3e, state)
                if out["call_d82"]:
                    call_d82_n += 1
                if out["call_c86"]:
                    assert out["call_d82"], (b41, b3e, state)
                if out["write_state_one_before_read"]:
                    wrote_one_n += 1
                if out["call_de6"]:
                    call_de6_n += 1
                    if not (b41 == 0 and b3e == 1 and state > 1):
                        de6_bad.append((b41, b3e, state))
                if not out["call_d82"]:
                    assert out["final_state"] is None
                else:
                    assert out["final_state"] >= 1
    examples = {
        "b41=0,b3e=1,state=2": pure_gate(0, 1, 2),
        "b41=0,b3e=1,state=1": pure_gate(0, 1, 1),
        "b41=0,b3e=2,state=3": pure_gate(0, 2, 3),
        "b41=1,b3e=1,state=3": pure_gate(1, 1, 3),
        "b41=0,b3e=0,state=0": pure_gate(0, 0, 0),
    }
    ok_examples = (
        examples["b41=0,b3e=1,state=2"]["call_de6"] is True
        and examples["b41=0,b3e=1,state=2"]["final_state"] == 2
        and examples["b41=0,b3e=1,state=1"]["call_de6"] is False
        and examples["b41=0,b3e=2,state=3"]["write_state_one_before_read"] is True
        and examples["b41=0,b3e=2,state=3"]["call_de6"] is False
        and examples["b41=0,b3e=2,state=3"]["final_state"] == 1
        and examples["b41=1,b3e=1,state=3"]["call_d82"] is False
        and examples["b41=1,b3e=1,state=3"]["final_state"] is None
        and examples["b41=0,b3e=0,state=0"]["final_state"] == 1
    )
    METRICS["P"] = {
        "total": n,
        "call_d82": call_d82_n,
        "call_de6": call_de6_n,
        "write_state_one_before_read": wrote_one_n,
        "de6_bad": de6_bad,
        "examples": examples,
    }
    check(
        "P1：纯函数枚举 96 组（b41×b3e×state）——`call_d82` 恰 24 组（仅 b41=0），"
        "`call_de6` 恰 4 组（b41=0 且 b3e=1 且 state>1），`wrote_state_one` 恰 18 组；"
        "无任何非 `b41=0 & b3e=1 & state>1` 组合误触 `0x1A2DE6`",
        n == 96 and call_d82_n == 24 and call_de6_n == 4
        and wrote_one_n == 18 and not de6_bad,
        "total=%d d82=%d de6=%d wrote1=%d bad=%s" % (
            n, call_d82_n, call_de6_n, wrote_one_n, de6_bad),
    )
    check(
        "P2：纯函数边界样例非恒真——(0,1,2) 才触发 DE6 且终态保持 2；"
        "(0,1,1) 不触发；(0,2,3) 先写 1 后终态 1；(1,1,3) 入口不调用 D82；"
        "(0,0,0) 归一到终态 1",
        ok_examples, "examples=%s" % (examples,),
    )


def static_audit(brom):
    s1 = (
        decode(brom, GATE_LOAD) == "ldub r8, r0"
        and "bne" in decode(brom, GATE_BRANCH)
        and line_has_target(brom, GATE_BRANCH, GATE_SKIP)
        and decode(brom, GATE_LDI) == "ldi:32 #0x1A2D82, r12"
        and "call:d r12" in decode(brom, GATE_CALL)
    )
    METRICS["S1"] = {
        "gate_load": decode(brom, GATE_LOAD),
        "gate_branch": decode(brom, GATE_BRANCH),
        "gate_branch_target_ok": line_has_target(brom, GATE_BRANCH, GATE_SKIP),
        "gate_ldi": decode(brom, GATE_LDI),
        "gate_call": decode(brom, GATE_CALL),
    }
    check(
        "S1：`0x1A2200` 先读 `[row+0x41]`，`bne` 非零跳过至 `0x1A2214`；"
        "零值时 `0x1A2208` 载入 `0x1A2D82` 并在 `0x1A220E call r12` 调用",
        s1, str(METRICS["S1"]),
    )

    s2 = (
        line_has_target(brom, D82_CALL_C86, 0x1A2C86)
        and decode(brom, D82_LD_3E) == "ldub r8, r0"
        and decode(brom, D82_CMP_3E) == "cmp #0x1, r0"
        and line_has_target(brom, D82_BR_3E, D82_LD_STATE)
        and decode(brom, D82_STATE_LDI) == "ldi:8 #0x28, r13"
        and decode(brom, D82_STATE_STH) == "sth r8, r0"
        and decode(brom, D82_LD_STATE) == "lduh r8, r0"
        and decode(brom, D82_CMP_STATE) == "cmp #0x1, r0"
        and line_has_target(brom, D82_BR_STATE, D82_SET_STATE_1)
        and line_has_target(brom, D82_CALL_DE6, DE6_ENTRY)
        and decode(brom, D82_SET_STATE_1) == "ldi:8 #0x1, r0"
        and decode(brom, D82_SET_STATE_1_STH) == "sth r8, r0"
    )
    METRICS["S2"] = {
        "call_c86_target_ok": line_has_target(brom, D82_CALL_C86, 0x1A2C86),
        "ld_3e": decode(brom, D82_LD_3E),
        "cmp_3e": decode(brom, D82_CMP_3E),
        "br_3e_target_ok": line_has_target(brom, D82_BR_3E, D82_LD_STATE),
        "state_ldi": decode(brom, D82_STATE_LDI),
        "state_sth": decode(brom, D82_STATE_STH),
        "ld_state": decode(brom, D82_LD_STATE),
        "cmp_state": decode(brom, D82_CMP_STATE),
        "br_state_target_ok": line_has_target(brom, D82_BR_STATE, D82_SET_STATE_1),
        "call_de6_target_ok": line_has_target(brom, D82_CALL_DE6, DE6_ENTRY),
        "set_state_1": decode(brom, D82_SET_STATE_1),
        "set_state_1_sth": decode(brom, D82_SET_STATE_1_STH),
    }
    check(
        "S2：`0x1A2D8A` 调 `0x1A2C86`；`0x1A2D9E` 读 `[row+0x3E]`，非 1 时"
        "`0x1A2DA8` 写 `u16[row+0x28]=1`；`0x1A2DAC` 读状态并与 1 比较，"
        "`ble` 跳 `0x1A2DD6` 写 1，大于 1 才在 `0x1A2DB2` 调 `0x1A2DE6`",
        s2, str(METRICS["S2"]),
    )

    de6_lines = []
    for pc in range(DE6_ENTRY, 0x1A2EB2, 2):
        line = dis_line(brom, pc)
        if line:
            de6_lines.append(line)
    de6_text = "\n".join(de6_lines)
    s3 = (
        "0x1A2DE6" in decode(brom, DE6_ENTRY) or decode(brom, DE6_ENTRY).startswith("stm1")
    ) and (
        "#0x1A37C8" in de6_text
        and "-> 0x1A346C" in de6_text
        and "#0x1A3CBA" in de6_text
        and decode(brom, 0x1A37C8) == "ret"
    )
    METRICS["S3"] = {
        "entry": decode(brom, DE6_ENTRY),
        "has_37c8": "#0x1A37C8" in de6_text,
        "has_346c": "-> 0x1A346C" in de6_text,
        "has_3cba": "#0x1A3CBA" in de6_text,
        "ret_37c8": decode(brom, 0x1A37C8),
        "call_37c8_pc": DE6_CALL_37C8,
        "call_346c_pc": (DE6_CALL_346C_A, DE6_CALL_346C_B),
        "call_3cba_pc": DE6_CALL_3CBA,
    }
    check(
        "S3：`0x1A2DE6` 函数体静态可解码到 `0x1A37C8`（入口立即 `ret`）、"
        "`0x1A346C` 两次调用与 `0x1A3CBA` 延迟循环引用；证明 DE6 不是空桩，"
        "当前 0 命中只能由前置状态门解释",
        bool(s3), str(METRICS["S3"]),
    )


def group_by_pc(regs):
    out = {}
    for r in regs:
        out.setdefault(r["pc"], []).append(r)
    return out


def state_writes(stws):
    return [r for r in stws if r["addr"] <= ROW0_STATE < r["addr"] + r["size"]
            and r["old"] != r["new"]]


def dynamic_audit():
    env_ready = os.path.exists(r296.QEMU) and os.path.exists(FWB)
    if not env_ready:
        check("D：环境缺失", env_ready, "QEMU/FWB missing")
        return

    # D0: plain B-only baseline should never enter row state machine.
    d0 = r296.run_case([BOOT_PC, D82_ENTRY, DE6_ENTRY], mon=False, runtime=8.0)
    g0 = group_by_pc(d0["regs"])
    h0 = {hex(pc): len(g0.get(pc, [])) for pc in (BOOT_PC, D82_ENTRY, DE6_ENTRY)}
    sw0 = state_writes(d0["stws"])
    ok0 = (
        len(g0.get(BOOT_PC, [])) >= 1
        and len(g0.get(D82_ENTRY, [])) == 0
        and len(g0.get(DE6_ENTRY, [])) == 0
        and not sw0
    )
    METRICS["D0"] = {"hits": h0, "state_writes": [(hex(x["pc"]), hex(x["addr"]),
                                                    x["old"], x["new"]) for x in sw0]}
    check(
        "D0：默认 B-only 基线 8 s（无 CF/CIS22 器件模型）——boot 正对照命中，"
        "`0x1A2D82` 与 `0x1A2DE6` 均 0 次且 row0 状态无写；"
        "证明后续命中依赖显式模型组合而非恒真监控",
        ok0, "hits=%s state_writes=%s" % (h0, METRICS["D0"]["state_writes"]),
    )

    cf_td = tempfile.mkdtemp(prefix="r329_cf_")
    img = os.path.join(cf_td, "fat32.img")
    try:
        pnf.build_fat32_image(img, pnf.GEOM4)
        cf_env = dict(CF_ENV)
        cf_env["D300_CF_IMG"] = img
        cf_env["D300_CF_RW"] = "1"

        # D1: caller gate + D82 entry + DE6 negative, with end-of-run memory.
        d1 = r296.run_case([GATE_LOAD, D82_ENTRY, DE6_ENTRY], mon=True,
                           runtime=12.0, env_overrides=cf_env)
        g1 = group_by_pc(d1["regs"])
        h1 = {hex(pc): len(g1.get(pc, [])) for pc in (GATE_LOAD, D82_ENTRY, DE6_ENTRY)}
        sw1 = state_writes(d1["stws"])
        mem1 = d1["mem"]
        if mem1 is not None:
            row0 = {
                "b23": mem1[0x03],
                "b25": mem1[0x05],
                "b26": mem1[0x06],
                "u16_28": (mem1[0x08] << 8) | mem1[0x09],
                "b3e": mem1[0x1E],
                "b41": mem1[0x21],
            }
        else:
            row0 = {"b23": -1, "b25": -1, "b26": -1, "u16_28": -1, "b3e": -1, "b41": -1}
        gate_step = g1.get(GATE_LOAD, [{}])[0].get("steps", -1)
        d82_step = g1.get(D82_ENTRY, [{}])[0].get("steps", -1)
        sw_ok = (
            len(sw1) == 1
            and sw1[0]["pc"] == D82_C86_STATE_STH
            and sw1[0]["addr"] == ROW0_STATE
            and sw1[0]["size"] == 2
            and sw1[0]["old"] == 0
            and sw1[0]["new"] == 1
            and sw1[0]["steps"] > d82_step
        )
        ok1 = (
            len(g1.get(GATE_LOAD, [])) == 1
            and len(g1.get(D82_ENTRY, [])) == 1
            and len(g1.get(DE6_ENTRY, [])) == 0
            and 0 <= gate_step < d82_step
            and sw_ok
            and mem1 is not None
            and row0["b25"] == 0x30 and row0["b26"] == 0x20
            and row0["u16_28"] == 1
            and row0["b3e"] == 1 and row0["b41"] == 0
        )
        METRICS["D1"] = {
            "hits": h1,
            "gate_steps": gate_step,
            "d82_steps": d82_step,
            "state_writes": [(hex(x["pc"]), hex(x["addr"]), x["size"],
                              x["old"], x["new"], x["steps"]) for x in sw1],
            "row0": row0,
            "mem_ok": mem1 is not None,
        }
        check(
            "D1：CF 模型组合 12 s——`0x1A2200` 1 次且早于唯一 `0x1A2D82` 1 次，"
            "`0x1A2DE6` 0 次；`stw` 恰一次 `PC=0x1A2CF8 addr=0x8428 size=2 0→1`，"
            "HMP 终态 row0 `[0x8425]=0x30、[0x8426]=0x20、u16[0x8428]=1、"
            "[0x843E]=1、[0x8441]=0`",
            ok1, "hits=%s state=%s row0=%s" % (
                h1, METRICS["D1"]["state_writes"],
                {k: hex(v) for k, v in row0.items()}),
        )

        # D2: internal state read/compare points and DE6 call not taken.
        d2 = r296.run_case([D82_C86_STATE_STH, D82_LD_STATE, D82_CALL_DE6],
                           mon=False, runtime=10.0, env_overrides=cf_env)
        g2 = group_by_pc(d2["regs"])
        h2 = {hex(pc): len(g2.get(pc, [])) for pc in (
            D82_C86_STATE_STH, D82_LD_STATE, D82_CALL_DE6)}
        sw2 = state_writes(d2["stws"])
        st_step = g2.get(D82_C86_STATE_STH, [{}])[0].get("steps", -1)
        ld_step = g2.get(D82_LD_STATE, [{}])[0].get("steps", -1)
        ok2 = (
            len(g2.get(D82_C86_STATE_STH, [])) == 1
            and len(g2.get(D82_LD_STATE, [])) == 1
            and len(g2.get(D82_CALL_DE6, [])) == 0
            and 0 <= st_step < ld_step
            and bool(sw2)
            and sw2[0]["pc"] == D82_C86_STATE_STH
            and sw2[0]["new"] == 1
        )
        METRICS["D2"] = {
            "hits": h2,
            "state_write_steps": st_step,
            "state_read_steps": ld_step,
            "state_writes": [(hex(x["pc"]), hex(x["addr"]), x["old"], x["new"])
                             for x in sw2],
        }
        check(
            "D2：同组合 10 s 内点核验——`0x1A2CF8` 写状态 1 恰 1 次且早于 "
            "`0x1A2DAC lduh row+0x28` 读状态 1 恰 1 次；`0x1A2DB2` 调 `0x1A2DE6` 0 次，"
            "闭环证明当前状态值停在 1 而非 >1",
            ok2, "hits=%s write_steps=%s read_steps=%s writes=%s" % (
                h2, st_step, ld_step, METRICS["D2"]["state_writes"]),
        )
    finally:
        shutil.rmtree(cf_td, ignore_errors=True)


def main():
    brom = Path(FWB).read_bytes() if os.path.exists(FWB) else b""
    if not brom:
        print("SKIP/ENV-MISSING firmware not found", flush=True)
        return 2
    pure_audit()
    static_audit(brom)
    dynamic_audit()
    art_dir = REPO / "results" / "analysis" / "artifacts" / "r329_row_state_de82_gate_closure"
    art_json = art_dir / "r329_row_state_de82_gate_closure.json"
    art_dir.mkdir(parents=True, exist_ok=True)
    out = {
        "round": 329,
        "known_issues": "§一.3 P1 (B row-processing state gate 0x1A2200 -> 0x1A2D82 -> 0x1A2DE6; R296 residual item)",
        "p1_status": "OPEN",
        "scope": "pure function + read-only B ROM decode + existing default-off CF/CIS22/FAT32/TIMER_TICK "
                 "model combo QEMU reglog/stw/HMP; no C/H change; no new env; no RAM/flag/IRQ/frame injection",
        "metrics": METRICS,
        "checks": RESULTS,
        "summary": {
            "pass": sum(1 for x in RESULTS if x["pass"]),
            "fail": sum(1 for x in RESULTS if not x["pass"]),
            "total": len(RESULTS),
        },
    }
    art_json.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("SUMMARY pass=%d fail=%d total=%d" % (
        out["summary"]["pass"], out["summary"]["fail"], out["summary"]["total"]), flush=True)
    return 0 if out["summary"]["fail"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
