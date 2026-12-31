#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ctrl4_diff.py —— 控制流四条（jmpd / callr / callrd / inte）差分工装。

## 设计依据（以 emu/fr_emu.py 实现为准，不照手册猜）

* `jmp(:d)`（`insns-meta.json` 的 name=`jmpd`）：
  - Oracle：`emu/fr_emu.py` `_do` 的 `if mn == "jmp:d":` 分支 ——
    把 `r[Ri]` 记进 `self.delay`，下一条（延迟槽 `pc+2`）先执行，然后 `pc = 目标`。
  - QEMU：`insns-impl.c::trans_jmpd` 走 `fr_jump_to(..., delay=true)`，
    目标写 `pending_pc`，延迟槽在下一个 TB 执行完再还账。
* `callr`（name=`callr`，助记符 `call @Ri`）：
  - Oracle：`_do` 里 `mn == "call"`，有 `ri` 无 `rel12`；
    `tgt = r[Ri]`，`_set_dr(1, pc + 2)`（写 **RP**，不压栈），`pc = tgt`。
  - QEMU：`trans_callr` 写 `cpu_rp = pc_next + 2`，`fr_jump_to(cpu_r[ri], false)`。
* `callrd`（name=`callrd`，助记符 `call:d @Ri`）：
  - Oracle：`mn == "call:d"`；`tgt = r[Ri]`，`_set_dr(1, pc + 4)`（延迟槽之后才回来），
    `self.delay = tgt`；延迟槽 `pc+2` 执行完后 `pc = tgt`。
  - QEMU：`trans_callrd` 写 `cpu_rp = pc_next + 4`，`fr_jump_to(..., delay=true)`。
* `inte`（2026-12-16 起两侧按手册 §7.92 真实现，不再停机）：
  - 手册 CM71-00101-5E §7.92 (p190) / §4.5.2 (p46)：无操作数 0x9F30；
    `SSP-=8`，栈上依次存 **PS**（+4）与 **PC+2**（栈顶 +0）；`ILM=4`、`S=0`、
    **I 不变**；`PC = (TBR+3D8H)`（倒序向量 #9）；无延迟槽。
  - Oracle：`fr_emu.py` 的 `inte` 调 `self.eit(9, 4, keep_i=True)`。
  - QEMU：`trans_inte` → `HELPER(fr_op_inte)` → `fr_eit_ex(..., 9, 4, ret_pc+2, false)`。
  - 本工装额外做两件事：(a) setup 用 `mov r0,DR0` 把 TBR 设到 stub 内，
    使向量 #9 槽（`TBR+0x3D8`）指向 handler `T`；固定布局：
        B: inte | B+2: 护栏 `bra .`（= 压栈的 PC+2）| B+4: handler
        B+4 `ld @(0,R15),r0`（栈顶 ret_pc）| B+6 `ld @(4,R15),r1`（栈上 PS）
        B+8: `bra .`（dump-at）| B+10: pad | B+12: 4 字节大端目标 T
    (b) 用例覆盖 S=0/1、I=0/1、ILM=0/0x1F/4/0x0A，语义自检断言
    PS（S=0/ILM=4/I 不变）、r15/SSP/USP、栈顶 ret_pc 与栈上 PS 全对。

## stub 机制（每条指令一份 stub，真实指令字节取自 data/B3000111.bin）

    setup: ldi:32+mov 写 PS/MDH/MDL；16 × ldi:32 写 r0..r15
           （其中 r[Ri] 改写为 stub 内目标地址 T）
    <目标指令 @ B>（固件真实字节）
    jmpd : B+2 延迟槽 addn（固件真实字节）；B+4 护栏 `bra .`；B+6 pad nop；T=B+8 `bra .`（dump-at）
    callr: B+2 护栏 `bra .`（= fallthrough = 预期 RP）；B+4/B+6 pad nop；
           T=B+8 `nop`（目标第一条，Oracle 执行它）；T+2=B+10 `bra .`（dump-at）
    callrd: B+2 延迟槽 addn；B+4 护栏 `bra .`（= fallthrough = 预期 RP）；B+6 pad nop；
           T=B+8 `nop`；T+2=B+10 `bra .`（dump-at）

* 护栏放在**真实 fall-through**（jmpd/callrd 是 `B+4`，callr 是 `B+2`）：
  如果跳转没发生 / 落点错，会卡在 `bra .` 自环上，永远到不了 `dump-at` ⇒ 超时 FAIL，
  不会顺着 pad nop 滑到预期 PC 假通过。
* 目标 T 处对 callr/callrd 先放 `nop`，`dump-at` 指 T+2，这样快照同时覆盖
  “已跳到 Rn”“RP 已写入”“目标第一条已执行”的状态；Oracle 用
  `run(stop_addrs=[T+2])` 同口径停在同一条之前。
* 三层判据缺一不可：
  a. QEMU 有 dump、非超时、`steps > 0`；
  b. dump 的 `pc == 预期 PC`；
  c. 与 Oracle 同 stub 跑出的 **34 字段**（pc + r0..r15 + PS 11 位 + DR 6 项）全等。

## 用法（WSL 里跑）

```bash
python3 tools/ctrl4_diff.py                    # jmpd/callr/callrd/inte 各 16 组
python3 tools/ctrl4_diff.py --demo jmpd        # 最小闭环（打印命令、布局、34 字段）
python3 tools/ctrl4_diff.py --cases 32
python3 tools/ctrl4_diff.py --negctl jmpd      # 区分力自测：预期 PC 故意写成护栏地址 → 必 FAIL
python3 tools/ctrl4_diff.py --negctl-guard jmpd # 护栏位置写错 → 布局自检必 FAIL
```

退出码：0 = 全部通过（或 negctl 按预期 FAIL）；1 = 有失配/自测失败；2 = 环境错误。
"""

import argparse
import json
import os
import random
import shutil
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
ROOT = os.path.dirname(SRC)
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(ROOT, "emu"))

import insn_diff as base                               # noqa: E402
import branch_diff as br                               # noqa: E402
_D300_WORK = os.environ.get("D300_WORK", os.path.join(os.path.expanduser("~"), "d300work"))

META = base.META
FW_PATH = base.FW_PATH
QEMU = base.QEMU
BASE = base.BASE
TBR = base.TBR
SSP_INIT = 0x0003F000                  # d300-b 复位 SSP（frbox D300B.ssp / boards）
WORK = os.environ.get("CTRL4_DIFF_WORK",
                      os.path.join(_D300_WORK, "ctrl4_diff"))

DEFAULT_NAMES = ["jmpd", "callr", "callrd", "inte"]
RUN_NAMES = ["jmpd", "callr", "callrd", "inte"]
M32 = 0xFFFFFFFF


def ctrl_info(fw, name):
    """返回该指令可用固件实例（按 word 去重）与元信息。"""
    e = META[name]
    mnem = e["mnemonic"]
    base_code = int(e["base"], 16)
    insts = []
    seen = set()
    total = 0
    for off, word, size, _vals in fw.instances(name):
        r = base.decode_word(fw.raw, off)
        if r is None:
            continue
        m, b, vals, sz, w = r
        if m != mnem or b != base_code:
            continue
        total += 1
        ri = vals.get("ri")
        if name != "inte" and ri is None:
            continue
        key = (word, size, ri)
        if key in seen:
            continue
        seen.add(key)
        insts.append({"off": off, "word": word, "size": size,
                      "ri": ri, "vals": dict(vals)})
    return {
        "name": name, "mnemonic": mnem, "base": base_code,
        "delayed": mnem.endswith(":d"),
        "sets_rp": name in ("callr", "callrd"),
        "insts": insts, "total_instances": total,
    }


def setup_pools(fw):
    """从固件扫真实 nop 与 addn（延迟槽用）。"""
    nop = None
    for off, word, size, _vals in fw.instances("nop"):
        r = base.decode_word(fw.raw, off)
        if r and r[0] == "nop":
            nop = {"word": word, "size": size}
            break
    delay = None
    for off, word, size, _vals in fw.instances("addn"):
        r = base.decode_word(fw.raw, off)
        if r and r[0] == "addn" and r[3] == 2:
            v = r[2]
            delay = {"word": word, "size": size,
                     "ri": v["ri"], "rj": v["rj"]}
            break
    if nop is None:
        raise SystemExit("固件里找不到 nop 实例")
    if delay is None:
        raise SystemExit("固件里找不到 2 字节 addn 实例（延迟槽用）")
    return nop, delay


class CtrlStubBuilder:
    """造一条控制流指令的 stub，并做布局/回读校验。"""

    def __init__(self, fw, nop, delay):
        self.fw = fw
        self.nop = nop
        self.delay = delay

    def _emit(self, b, checks, raw, want_mnem, want_base, tag):
        off = len(b)
        b.extend(raw)
        checks.append((off, want_mnem, want_base, tag))

    def _emit_nop(self, b, checks, tag):
        self._emit(b, checks,
                   self.fw.word_bytes(self.nop["word"], self.nop["size"]),
                   "nop", 0x9FA0, tag)

    def _emit_loop(self, b, checks, tag):
        self._emit(b, checks, base.encode("bra", {"label9": 0xFF}),
                   "bra", 0xE000, tag)

    def _emit_delay(self, b, checks):
        self._emit(b, checks,
                   self.fw.word_bytes(self.delay["word"], self.delay["size"]),
                   "addn", 0xA200,
                   "DELAY(addn r%d,r%d)" % (self.delay["rj"], self.delay["ri"]))

    def _emit_setup(self, b, checks, state, tbr=None):
        if tbr is not None:
            self._emit(b, checks,
                       base.encode("ldi32", {"ri": 0, "i32": tbr & M32}),
                       "ldi:32", 0x9F80, "ldi32->tbr")
            self._emit(b, checks,
                       base.encode("mov2dr", {"rs1": 0, "ri": 0}),
                       "mov", 0xB300, "mov r0,DR0(TBR)")
        for val, dr in ((state["ps"], "ps"), (state["mdh"], "mdh"),
                        (state["mdl"], "mdl")):
            self._emit(b, checks, base.encode("ldi32", {"ri": 0, "i32": val}),
                       "ldi:32", 0x9F80, "ldi32->%s" % dr)
            if dr == "ps":
                self._emit(b, checks, base.encode("mov2ps", {"ri": 0}),
                           "mov", 0x0710, "mov r0,PS")
            else:
                rs1 = 4 if dr == "mdh" else 5
                self._emit(b, checks, base.encode("mov2dr", {"rs1": rs1, "ri": 0}),
                           "mov", 0xB300, "mov r0,DR%d" % rs1)
        for i in range(16):
            self._emit(b, checks,
                       base.encode("ldi32", {"ri": i, "i32": state["r"][i]}),
                       "ldi:32", 0x9F80, "ldi32 r%d" % i)

    def layout_for(self, name, B):
        """给定目标指令地址 B，返回布局常量。"""
        if name == "jmpd":
            # B: jmpd, B+2: delay, B+4: guard, B+6: pad, T=B+8: bra .
            T = B + 8
            return {"branch_pc": B, "target_pc": T, "expected_pc": T,
                    "guard_pc": B + 4, "fallthrough_pc": B + 4,
                    "rp_expected": None}
        if name == "callr":
            # B: callr, B+2: guard, B+4/+6: pad, T=B+8: nop, T+2: bra .
            T = B + 8
            return {"branch_pc": B, "target_pc": T, "expected_pc": T + 2,
                    "guard_pc": B + 2, "fallthrough_pc": B + 2,
                    "rp_expected": (B + 2) & M32}
        if name == "callrd":
            # B: callrd, B+2: delay, B+4: guard, B+6: pad, T=B+8: nop, T+2: bra .
            T = B + 8
            return {"branch_pc": B, "target_pc": T, "expected_pc": T + 2,
                    "guard_pc": B + 4, "fallthrough_pc": B + 4,
                    "rp_expected": (B + 4) & M32}
        if name == "inte":
            # B: inte(2) | B+2: guard bra .(2)=ret_pc | T=B+4: handler
            #   T: ld @(0,R15),r0 ; T+2: ld @(4,R15),r1 ; T+4=B+8: bra .
            # 向量 #9 槽（TBR+0x3D8）放在 stub 内 B+12（先 pad 2 字节对齐）。
            T = B + 4
            vec_abs = B + 12
            return {"branch_pc": B, "target_pc": T, "expected_pc": B + 8,
                    "guard_pc": B + 2, "fallthrough_pc": B + 2,
                    "rp_expected": None, "ret_pc": (B + 2) & M32,
                    "vec_addr": vec_abs, "tbr": (vec_abs - 0x3D8) & M32}
        raise ValueError(name)

    def build(self, name, info, inst, state, target_value=None):
        if name not in RUN_NAMES:
            raise ValueError(name)
        # setup 长度固定：3*(6+2) + 16*6 = 120 字节（inte 另加 TBR 写 8 字节）
        probe_b = bytearray()
        ck = []
        self._emit_setup(probe_b, ck, state)
        setup_len = len(probe_b) + (8 if name == "inte" else 0)
        B = BASE + setup_len
        lay = self.layout_for(name, B)
        # 把目标寄存器的初值改成目标地址 T（用新 state 重新生成 setup）；
        # target_value 仅给 --guard-test 用（故意让 Rn 指向护栏/fall-through）。
        st = {"r": list(state["r"]), "ps": state["ps"],
              "mdh": state["mdh"], "mdl": state["mdl"]}
        tv = lay["target_pc"] if target_value is None else target_value
        if inst["ri"] is not None:
            st["r"][inst["ri"]] = tv & M32
        b = bytearray()
        checks = []
        if name == "inte":
            self._emit_setup(b, checks, st, tbr=lay["tbr"])
        else:
            self._emit_setup(b, checks, st)
        assert BASE + len(b) == B, (hex(BASE + len(b)), hex(B))

        self._emit(b, checks,
                   self.fw.word_bytes(inst["word"], inst["size"]),
                   info["mnemonic"], info["base"], "TARGET")

        T = lay["target_pc"]
        if name == "jmpd":
            assert BASE + len(b) == B + 2
            self._emit_delay(b, checks)
            assert BASE + len(b) == B + 4
            self._emit_loop(b, checks, "GUARD(fallthrough)")
            assert BASE + len(b) == B + 6
            self._emit_nop(b, checks, "PAD")
            assert BASE + len(b) == T
            self._emit_loop(b, checks, "LOOP(expected)=TARGET")
        elif name == "callr":
            assert BASE + len(b) == B + 2
            self._emit_loop(b, checks, "GUARD(fallthrough)=RP")
            assert BASE + len(b) == B + 4
            self._emit_nop(b, checks, "PAD")
            assert BASE + len(b) == B + 6
            self._emit_nop(b, checks, "PAD")
            assert BASE + len(b) == T
            self._emit_nop(b, checks, "TARGET-FIRST(nop)")
            assert BASE + len(b) == T + 2
            self._emit_loop(b, checks, "LOOP(expected)")
        elif name == "callrd":
            assert BASE + len(b) == B + 2
            self._emit_delay(b, checks)
            assert BASE + len(b) == B + 4
            self._emit_loop(b, checks, "GUARD(fallthrough)=RP")
            assert BASE + len(b) == B + 6
            self._emit_nop(b, checks, "PAD")
            assert BASE + len(b) == T
            self._emit_nop(b, checks, "TARGET-FIRST(nop)")
            assert BASE + len(b) == T + 2
            self._emit_loop(b, checks, "LOOP(expected)")
        elif name == "inte":
            assert BASE + len(b) == B + 2
            self._emit_loop(b, checks, "GUARD(fallthrough)=ret_pc")
            assert BASE + len(b) == B + 4
            assert BASE + len(b) == T
            self._emit(b, checks, base.encode("ldr15", {"udisp6": 0, "ri": 0}),
                       "ld", 0x0300, "HANDLER ld @(0,R15),r0(ret_pc)")
            assert BASE + len(b) == T + 2
            self._emit(b, checks, base.encode("ldr15", {"udisp6": 1, "ri": 1}),
                       "ld", 0x0300, "HANDLER ld @(4,R15),r1(PS)")
            assert BASE + len(b) == T + 4
            self._emit_loop(b, checks, "LOOP(expected)")
            assert BASE + len(b) == B + 10
            self._emit_nop(b, checks, "PAD")
            assert BASE + len(b) == B + 12
            assert B + 12 == lay["vec_addr"]
            b.extend(lay["target_pc"].to_bytes(4, "big"))

        stub = bytes(b)
        err = base.verify_stub(stub, checks)
        if err:
            return None, None, st, err
        lerr = self.check_layout(stub, checks, name, lay)
        if lerr:
            return None, None, st, lerr
        lay = dict(lay)
        lay["checks"] = checks
        lay["stub_len"] = len(stub)
        return stub, lay, st, None

    def check_layout(self, stub, checks, name, lay):
        """自检：护栏必须在真实 fall-through，预期 PC 必须是自环；可被 negctl-guard 触发。"""
        guard_loops = [off for off, mnem, b, tag in checks
                       if tag.startswith("GUARD") and mnem == "bra" and b == 0xE000]
        dict_checks = {off: (mnem, b, tag) for off, mnem, b, tag in checks}
        g_off = lay["guard_pc"] - BASE
        if guard_loops != [g_off]:
            return ("护栏位置不对：预期护栏在 0x%08X，实际 bra 自环在 %s"
                    % (lay["guard_pc"],
                       [("0x%08X" % (BASE + o)) for o in guard_loops] or "无"))
        if g_off not in dict_checks or not dict_checks[g_off][2].startswith("GUARD"):
            return "fall-through 0x%08X 上没有 GUARD bra ." % lay["guard_pc"]
        if g_off != lay["fallthrough_pc"] - BASE:
            return ("护栏被放在 0x%08X，但真实 fall-through 是 0x%08X"
                    % (lay["guard_pc"], lay["fallthrough_pc"]))
        e_off = lay["expected_pc"] - BASE
        if e_off not in dict_checks or dict_checks[e_off][0] != "bra":
            return "预期 PC 0x%08X 上不是 bra . 自环" % lay["expected_pc"]
        # 自环指令必须真是 `bra .`（label9=-1 → 目标=自身）
        r = base.decode_word(stub, e_off)
        if not r or r[0] != "bra" or r[1] != 0xE000:
            return "预期 PC 0x%08X 解码异常：%r" % (lay["expected_pc"], r)
        return None


def make_inte_state(rnd, k):
    """INTE 专用初态：轮转 S/I/ILM，S=0 时给 RAM 内合法 SSP（R15）。"""
    state_k = 1 if k == 0 else (0 if k == 1 else k)
    st = base.rand_state(rnd, state_k, mem_like=False)
    s_bit = k & 1
    i_bit = (k >> 1) & 1
    ilms = (0x00, 0x1F, 0x04, 0x0A)
    ps = (st["ps"] & ~0x30) | (s_bit << 5) | (i_bit << 4)
    ps = (ps & ~0x001F0000) | (ilms[k % len(ilms)] << 16)
    r = list(st["r"])
    if s_bit == 0:
        r[15] = 0x00002000 + 4 * rnd.randrange(0, 0xD000)
    st["r"] = r
    st["ps"] = ps & base.PS_MASK
    return st


def build_cases(args, fw, infos, nop, delay):
    rnd = random.Random(args.seed)
    builder = CtrlStubBuilder(fw, nop, delay)
    os.makedirs(WORK, exist_ok=True)
    stubdir = os.path.join(WORK, "stubs")
    if os.path.isdir(stubdir):
        shutil.rmtree(stubdir)
    os.makedirs(stubdir)

    cases = []
    skipped = []
    build_errs = []
    for name in args.names:
        info = infos[name]
        if name == "inte":
            # 编码固定无字段（0x9F30）：直接用 META 编码，回读校验由 build() 的
            # verify_stub 做（固件里 49 个 0x9F30 实例均为同一字，无可变操作数）。
            inst = {"word": int(META["inte"]["base"], 16) & 0xFFFF,
                    "size": 2, "ri": None, "vals": {}}
            for k in range(args.cases):
                state = make_inte_state(rnd, k)
                stub, lay, st, err = builder.build(name, info, inst, state)
                if err:
                    build_errs.append((name, k, err))
                    continue
                sp = os.path.join(stubdir, "%s_%02d.bin" % (name, k))
                with open(sp, "wb") as f:
                    f.write(stub)
                cases.append({
                    "name": name, "k": k, "stub": sp,
                    "inst": inst, "state": st, "layout": lay,
                    "inst_pc": lay["branch_pc"],
                    "expected_pc": lay["expected_pc"],
                    "guard_pc": lay["guard_pc"],
                    "fallthrough_pc": lay["fallthrough_pc"],
                    "target_pc": lay["target_pc"],
                    "ri": None,
                })
            continue
        if not info["insts"]:
            skipped.append((name, "固件里搜不到该指令的真实实例"))
            continue
        # 轮转实例，使不同固件 word / ri 都能覆盖到
        order = list(range(len(info["insts"])))
        rnd.shuffle(order)
        for k in range(args.cases):
            inst = info["insts"][order[k % len(order)]]
            state_k = 1 if k == 0 else (0 if k == 1 else k)
            state = base.rand_state(rnd, state_k, mem_like=False)
            stub, lay, st, err = builder.build(name, info, inst, state)
            if err:
                build_errs.append((name, k, err))
                continue
            sp = os.path.join(stubdir, "%s_%02d.bin" % (name, k))
            with open(sp, "wb") as f:
                f.write(stub)
            cases.append({
                "name": name, "k": k, "stub": sp,
                "inst": inst, "state": st, "layout": lay,
                "inst_pc": lay["branch_pc"],
                "expected_pc": lay["expected_pc"],
                "guard_pc": lay["guard_pc"],
                "fallthrough_pc": lay["fallthrough_pc"],
                "target_pc": lay["target_pc"],
                "ri": inst["ri"],
            })
    return builder, cases, skipped, build_errs


def describe_case(c):
    if c["ri"] is None:
        st = c["state"]
        return ("%s #%d 指令=0x%04X(%s，无操作数) @0x%08X T=0x%08X 预期PC=0x%08X "
                "护栏/ret_pc=0x%08X 初态 r15=0x%08X ps=0x%08X mdh=0x%08X mdl=0x%08X"
                % (c["name"], c["k"], c["inst"]["word"],
                   base.META[c["name"]]["mnemonic"], c["inst_pc"],
                   c["target_pc"], c["expected_pc"], c["guard_pc"],
                   st["r"][15], st["ps"], st["mdh"], st["mdl"]))
    return ("%s #%d 指令=0x%04X(%s ri=r%d) @0x%08X T=0x%08X 预期PC=0x%08X "
            "护栏=0x%08X 初态 r[%d]=0x%08X ps=0x%08X mdh=0x%08X mdl=0x%08X"
            % (c["name"], c["k"], c["inst"]["word"],
               base.META[c["name"]]["mnemonic"], c["ri"], c["inst_pc"],
               c["target_pc"], c["expected_pc"], c["guard_pc"], c["ri"],
               c["state"]["r"][c["ri"]], c["state"]["ps"],
               c["state"]["mdh"], c["state"]["mdl"]))


def semantic_checks(c, snap, ost):
    """在 34 字段之外，把本组要证的语义明确打出来（不通过则记为失配）。"""
    errs = []
    name = c["name"]
    lay = c["layout"]
    if snap["pc"] != c["expected_pc"] or ost["pc"] != c["expected_pc"]:
        errs.append("pc != 预期 0x%08X" % c["expected_pc"])
    if c["ri"] is not None:
        # 目标指令执行前 r[Ri] 已被 setup 设为 T；延迟槽 addn 若写到 r8 且 Ri==8
        # 可能是旧值/新值，不在这里强判 r[Ri]。
        pass
    if name in ("callr", "callrd"):
        rp_exp = lay["rp_expected"]
        if snap["dr"]["rp"] != rp_exp:
            errs.append("QEMU dr.rp=0x%08X != 预期 0x%08X"
                        % (snap["dr"]["rp"], rp_exp))
        if ost["dr"]["rp"] != rp_exp:
            errs.append("Oracle dr.rp=0x%08X != 预期 0x%08X"
                        % (ost["dr"]["rp"], rp_exp))
        if snap["dr"]["ssp"] != SSP_INIT or ost["dr"]["ssp"] != SSP_INIT:
            errs.append("SSP 变了：qemu=0x%08X oracle=0x%08X（初值 0x%08X）"
                        % (snap["dr"]["ssp"], ost["dr"]["ssp"], SSP_INIT))
        if snap["r"][15] != c["state"]["r"][15] or ost["r"][15] != c["state"]["r"][15]:
            errs.append("r15 变了：qemu=0x%08X oracle=0x%08X（初值 0x%08X）"
                        % (snap["r"][15], ost["r"][15], c["state"]["r"][15]))
    if name in ("jmpd", "callrd"):
        # 延迟槽 addn 的可识别副作用：r[delay.ri] += r[delay.rj]
        pass
    if name == "inte":
        old_ps = c["state"]["ps"] & base.PS_MASK
        old_s = (old_ps >> 5) & 1
        old_i = (old_ps >> 4) & 1
        old_r15 = c["state"]["r"][15] & M32
        exp_ps = (old_ps & ~((0x1F << 16) | 0x20)) | (4 << 16)
        if old_s == 0:
            exp_sp = (old_r15 - 8) & M32
            exp_ssp = SSP_INIT
            exp_usp = 0
        else:
            exp_sp = (SSP_INIT - 8) & M32
            exp_ssp = exp_sp
            exp_usp = old_r15
        ret_pc = lay["ret_pc"]
        items = [
            ("ps.word(q)", snap["ps"]["word"], exp_ps),
            ("ps.word(o)", ost["ps"]["word"], exp_ps),
            ("ps.i(q)", snap["ps"]["i"], old_i),
            ("ps.i(o)", ost["ps"]["i"], old_i),
            ("ps.s(q)", snap["ps"]["s"], 0),
            ("ps.s(o)", ost["ps"]["s"], 0),
            ("ps.ilm(q)", snap["ps"]["ilm"], 4),
            ("ps.ilm(o)", ost["ps"]["ilm"], 4),
            ("r15(q)", snap["r"][15], exp_sp),
            ("r15(o)", ost["r"][15], exp_sp),
            ("dr.ssp(q)", snap["dr"]["ssp"], exp_ssp),
            ("dr.ssp(o)", ost["dr"]["ssp"], exp_ssp),
            ("dr.usp(q)", snap["dr"]["usp"], exp_usp),
            ("dr.usp(o)", ost["dr"]["usp"], exp_usp),
            ("r0=栈顶ret_pc(q)", snap["r"][0], ret_pc),
            ("r0=栈顶ret_pc(o)", ost["r"][0], ret_pc),
            ("r1=栈上PS(q)", snap["r"][1], old_ps),
            ("r1=栈上PS(o)", ost["r"][1], old_ps),
            ("dr.tbr(q)", snap["dr"]["tbr"], lay["tbr"]),
            ("dr.tbr(o)", ost["dr"]["tbr"], lay["tbr"]),
        ]
        for what, got, want in items:
            if got != want:
                errs.append("%s=0x%08X != 0x%08X" % (what, got, want))
    return errs
