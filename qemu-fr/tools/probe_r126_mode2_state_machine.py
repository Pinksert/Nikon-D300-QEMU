#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r126_mode2_state_machine.py — Round 126（P1 §1：0x098924 模式判定函数的完整判定图、
mode2 谓词 `((b<<25)>>30)==3` 的语义更正与内联状态机（F 脉冲武装 / 锁存进位 L）；动态逐条证真）

Round 125 把「谁能重入 0x0A1798」钉到 Task5 派发段（0x08C486 内两处 call 0x0988E0 → 0x098924 →
0x09898C/0x098990 调度器 0x0A156C）。本轮把 0x098924（0x098924..0x0989C4 ret，73 条）本身拆完：

  - 谓词更正：0x09893E/0x09894E/0x098968/0x098974/0x0989B0 五处 `ldub @(r13,rj)` 读模式字节
    [0x3F99B]（r9=0x3F99A,+1）与 [0x41B07]（r10=0x41B06,+1），随后 `lsl2 #9`（<<25）+ `lsr2 #14`
    （>>30）。32 位截断下 `((b<<25)&0xFFFFFFFF)>>30 ≡ (b>>5)&3`，与 3 比较即 `(b & 0x60)==0x60`
    （0x60..0x7F ∪ 0xE0..0xFF 共 64 个值），**不是** `b>>6==3`（0xC0..0xFF）；两者在 0x60 / 0xC0
    上结论相反（对称差 64 值）。同一字节在 0x099410（0x098998 调用）里由 `btsth #6`（掩码 0x60）
    判「bit6&bit5 同时置起」，与该谓词一致。

  - 内联状态机（按解码指令符号执行，4 路无条件调用序列恒为
    [0x0A62D8, 0x0A156C, 0x0989C6, 0x099410]）：
      a := mode2([0x3F99B])，b := mode2([0x41B07])，L := [0x3F13D].bit5，F := [0x3FEBE].bit4
      * a==0：若 b 且 L → 0x098964 `borh #1` 把 F 置起（脉冲武装，仅供中间三次调用观察）；
        被调者返回后 0x0989BC `bandh #0xE` 必清 F（a==0 时 0x0989B8 beq 不跳）→ F 末值 0，L 不变；
      * a==1 且 b==0 且 F==1：0x098990 调用后 0x09899A `btstl #1` 读局部 [r14-1]=[0x4661B]，
        0x098986 置位局部 → 0x0989A6 `borh #2` 锁存 [0x3F13D]|=0x20（L←1）+ 0x0989AC 清 F；
      * 其余（a==1 且 (b==1 或 F==0)）：除入口 0x098930 初始化局部=0 外无任何写。
    CFG：73 节点全可达；去掉调用点 0x09898C 后 ret 0x0989C4 不可达（所有路径必过调度器调用），
    反事实把 0x098970 `bne rel9=0x0d` 改成 rel9=0x10（目标 0x098992 跳过 ldi+call）后 ret 可达 → 非恒真。

  - 动态（真实双机，方案 B + evtat G1+G2；默认关只读 stw/reglog/dumpmem）：
      D1 方案 B + reglog 0x098990 + dumpmem 0x3F99A：恰 2 次命中，寄存器 r8=0x3FEBA r9=0x3F99A
        r10=0x41B06 r13=1 r14=0x4661C r15=0x46618，转储 [0x3F99A..]=全 0（A=0）；
      D2 方案 B + reglog 0x098990 + dumpmem 0x41B06：B=0；
      D3 方案 B + reglog 0x098990 + stw 0x3FEBE len1：写仅 0x080518(BSS 4B 归零) + 0x0989BC 逐命中
        一条 old=0→new=0（清 F 且无武装/无进位清）——与 a=0,b=0 预测一致；无 0x098964 / 0x0989AC；
      D4 方案 B + reglog 0x098990 + stw 0x3F13D len1 max4096：0x0989A6（0x098924 的锁存写）0 次；写者仅 BSS、
        0x9C5E0（周期写 old==new）、0x9A28A（bandl #0xE=&0xFE 清 bit0，old&0xFE）、0x9B2F0（borh #2 自然置
        bit5 即 L，old|0x20；本窗口中在 hit1 与 hit2 之间把 L 从 0 置到 0x20）——后者是 L 的自然写者，但
        a=mode2(A)=0 时模型不读 L（a==0 分支只看 b 与 L 决定是否武装 F），故与本函数预测不冲突；
      D5 方案 B + reglog 0x0989A0（beq 消费 0x09899E btstl #1）：恰 2 次，每次 r0=0x4661B 且 ps.Z=1 → 局部 bit0=0，beq 跳过进位块；
      D6 方案 B + reglog 0x098990 + stw 0x3F99A len4：区域内只有 BSS 归零写 → [0x3F99B] 窗口内无自然
        写者（mode2 恒 0）；
      D7 方案 B + reglog 0x098990 + stw 0x41B06 len4：BSS + 两次命中之后 0x0AD716（B→A memcpy 循环）
        4 条 old0→new0 → [0x41B07] 在命中时与全窗口内恒 0；
      D8 base（无 SPI_GATE）+ reglog 0x098990 + dumpmem 0x3F99A：b_count<350 可区分；仍 2 次、A=0、
        寄存器一致 → 调用与谓词输入与诊断旋钮无关；
      D9 方案 B + reglog 0x09942C：0x099410 内 `btsth #6,r0` 处 r0=0x3F99B 且 ps.Z=1（bit6&bit5 为 0），
        与 0x099410 的同一谓词判定互相印证。

诚实边界：SPI_GATE/TX_ZERO_ACK/RXGATE/FRAME 仍为默认关诊断旋钮；G1/G2 仍由 evtat 注入。
动态只覆盖 (a=0,b=0,L=0,F=0) 这一格（自然状态），其余 15 格由符号执行与纯函数穷举给出；
未改 C/H、未新增环境变量、默认路径逐字节零改动、不伪造上游事件。未引入新的外部开源项目。

退出码：0 全部 PASS；1 有 FAIL。
"""
import json
import os
import sys
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

from d300_ab_bridge import SpiDuplexBridge  # noqa: E402,F401  (确保桥接模块可导入)
sys.path.insert(0, os.path.join(REPO, "emu"))
from fr_emu import TABLE, sx  # noqa: E402

import probe_r124_cmd05_payload_chain as p124  # noqa: E402

QEMU = os.environ.get("QEMU")
if not QEMU:
    import shutil
    QEMU = shutil.which("qemu-system-fr") or str(Path.home() / "qemu" / "build-fr" / "qemu-system-fr")
FWA = os.path.join(REPO, "data", "A3000111.bin")
FWB = os.path.join(REPO, "data", "B3000111.bin")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r126_mode2_state_machine"
JSON_OUT = ART / "r126_mode2_state_machine.json"

A_BASE = 0x80000
FN_LO = 0x098924
FN_HI = 0x0989C6          # 下一函数起始
FN_RET = 0x0989C4
CALLSITE_PC = 0x098990
G1_MODULE = 0x0A62D8
EVT_DISPATCH = 0x0989C6
GUARD_FN = 0x099410
MODE_A = 0x3F99B          # [r9=0x3F99A + r13=1]
MODE_B = 0x41B07          # [r10=0x41B06 + r13=1]
LATCH_B = 0x3F13D         # bit5 = 0x20
FLAG_B = 0x3FEBE          # bit4 = 0x10
LOCAL = 0x4661B           # [r14-1]，r14=0x4661C
FRAME_BASE = 0x4661C
FP15 = 0x46618
CALL_SEQ = [0x0A62D8, 0x0A156C, 0x0989C6, 0x099410]
M32 = 0xFFFFFFFF


class Reporter:
    def __init__(self):
        self.passed = 0
        self.failed = 0
        self.records = []

    def check(self, name, ok, detail=""):
        ok = bool(ok)
        self.passed += int(ok)
        self.failed += int(not ok)
        d = detail if isinstance(detail, str) else json.dumps(detail, ensure_ascii=False)
        self.records.append({"name": name, "pass": ok, "detail": d[:2400]})
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}" + (f" :: {d[:300]}" if not ok else ""))

    def info(self, name, detail):
        d = detail if isinstance(detail, str) else json.dumps(detail, ensure_ascii=False)
        self.records.append({"name": name, "info": d[:2400]})


# ---------------- 静态解码辅助 ----------------

def _fw(path):
    with open(path, "rb") as f:
        return f.read()


def dis(fw, base, addr):
    r = TABLE.decode(fw, addr - base)
    if not r:
        return None
    mnem, _b, vals, size, word = r
    return {"addr": addr, "mnem": mnem, "vals": vals, "size": size, "word": word}


def decode_fn(fw, base, lo, hi):
    out = []
    pc = lo
    while pc < hi:
        d = dis(fw, base, pc)
        if d is None:
            return out, pc
        out.append(d)
        if d["size"] <= 0:
            return out, pc
        pc += d["size"]
    return out, pc


def branch_target(d):
    """条件/无条件分支（含 :d 延迟型）目标：pc + 2 + sx(rel9,8)*2（translate.c trans_bra）。"""
    if "rel9" not in d["vals"]:
        return None
    return (d["addr"] + 2 + sx(d["vals"]["rel9"], 8) * 2) & M32


def call_target(d):
    if "rel12" in d["vals"]:
        return (d["addr"] + 2 + sx(d["vals"]["rel12"], 11) * 2) & M32
    return None


def is_branch(m):
    return m in ("bra", "bra:d", "beq", "beq:d", "bne", "bne:d", "bge", "bge:d",
                 "blt", "blt:d", "bgt", "bgt:d", "ble", "ble:d", "bhi", "bhi:d",
                 "bls", "bls:d", "bcc", "bcc:d", "bcs", "bcs:d", "bnc", "bnc:d",
                 "bnz", "bnz:d", "bvc", "bvc:d", "bvs", "bvs:d")


def writes_reg(d, reg):
    """该指令是否写 r<reg>（ri 为目的的普通指令；btst/cmp/stb/call/分支不写 ri）。"""
    m, v = d["mnem"], d["vals"]
    if m in ("cmp", "btstl", "btsth", "borh", "borl", "bandh", "stb", "st", "sth",
             "stm1", "stm0", "call", "call:d", "enter", "leave", "ret", "ret:d",
             "ldm1", "ldm0") or is_branch(m):
        return False
    return v.get("ri") == reg


# ---------------- 纯函数 ----------------

def mode2_shift(b):
    """`lsl2 #9` + `lsr2 #14` 的净效果：((b << 25) & 0xFFFFFFFF) >> 30。"""
    return (((b << 25) & M32) >> 30) == 3


def mode2_and(b):
    return (b & 0x60) == 0x60


def mode2_shift6(b):
    """反事实（旧假设）：b >> 6 == 3。"""
    return (b >> 6) == 3


def hi_mask(u4):
    """btsth/borh/bandh 的 4 位立即数：掩码 = (u4 << 4)（bandh 再 |0x0F）。"""
    return (u4 << 4) & 0xFF


def lo_mask(u4):
    return u4 & 0xFF


def bandh_mask(u4):
    return ((u4 << 4) | 0x0F) & 0xFF


def model_expect(A, B, latch, flag):
    """解析状态机（独立于指令的表述）→ (写序列 [(pc, addr)], 末态 (latch, flag, local))。

    约定：被调者按「立即返回」处理（只观测本函数内联写）。动态 D3/D6/D7 证窗口内
    [0x3FEBE]/[0x3F99B]/[0x41B07] 除本函数/BSS 外无其它写者；[0x3F13D] 另有外部写者
    0x9A28A（bandl #0xE 清 bit0）/0x9B2F0（borh #2 置 bit5，D4 实证会把 L 自然置起），
    故末态里的 L 只表示「本函数内联未改写 L」，不代表调用期间外部不置位。
    """
    a, b = mode2_and(A), mode2_and(B)
    L, F = (latch & 0x20) != 0, (flag & 0x10) != 0
    w = [(0x098930, LOCAL)]
    if not a:
        if b and L:
            w.append((0x098964, FLAG_B))
        w.append((0x0989BC, FLAG_B))
        return w, (latch & 0x20, 0, 0)
    if (not b) and F:
        w += [(0x09898A, LOCAL), (0x0989A6, LATCH_B), (0x0989AC, FLAG_B)]
        return w, (0x20, 0, 1)
    return w, (latch & 0x20, flag & 0x10, 0)


def sim_function(A, B, latch, flag, patch=None):
    """对 0x098924 的指令子集做符号执行（按 qemu insns-impl 语义）。

    仅覆盖本函数出现的助记符；被调者按「立即返回」处理并记录目标。
    patch: 可选的 {addr: (vals 覆盖 dict)}，用于反事实（如改 bne 目标）。
    返回 {"calls": [...], "wseq": [(pc, addr)], "end": {addr: val}, "steps": n}
    """
    fw = SIM_FW
    r = [0] * 16
    r[13] = 0
    r[14] = FRAME_BASE
    r[15] = FP15
    mem = {MODE_A: A, MODE_B: B, LATCH_B: latch & 0x20, FLAG_B: flag & 0x10, LOCAL: 0}
    pc = FN_LO
    z = 0
    calls = []
    wseq = []
    delay = None
    steps = 0
    while steps < 500:
        steps += 1
        if not (FN_LO <= pc < FN_HI):
            raise RuntimeError("pc out of function: 0x%08x" % pc)
        d = dis(fw, A_BASE, pc)
        if patch and pc in patch:
            vals = dict(d["vals"])
            vals.update(patch[pc])
            d = dict(d, vals=vals)
        m, v = d["mnem"], d["vals"]
        nxt = pc + d["size"]

        def exec_one(pc_, m_, v_, r_, mem_, z_):
            if m_ == "ldi:20":
                r_[v_["ri"]] = v_["i20"]
            elif m_ == "ldi:8":
                r_[v_["ri"]] = v_["i8"]
            elif m_ == "mov":
                r_[v_["ri"]] = r_[v_["rj"]]
            elif m_ == "add":
                r_[v_["ri"]] = (r_[v_["ri"]] + (r_[v_["rj"]] if "rj" in v_ else v_["u4"])) & M32
            elif m_ == "add2":
                r_[v_["ri"]] = (r_[v_["ri"]] + ((v_["m4"] - 16) & M32)) & M32
            elif m_ in ("lsl2", "lsr2"):
                amt = v_["u4"] + 16
                x = r_[v_["ri"]]
                r_[v_["ri"]] = ((x << amt) & M32) if m_ == "lsl2" else (x >> amt)
            elif m_ == "cmp":
                a_ = r_[v_["ri"]]
                b_ = r_[v_["rj"]] if "rj" in v_ else v_["u4"]
                z_ = 1 if ((a_ - b_) & M32) == 0 else 0
            elif m_ in ("btsth", "btstl"):
                mask = hi_mask(v_["u4"]) if m_ == "btsth" else lo_mask(v_["u4"])
                z_ = 1 if (mem_.get(r_[v_["ri"]], 0) & mask) == 0 else 0
            elif m_ in ("borh", "borl", "bandh"):
                if m_ == "borh":
                    mask = hi_mask(v_["u4"])
                elif m_ == "borl":
                    mask = lo_mask(v_["u4"])
                else:
                    mask = bandh_mask(v_["u4"])
                ad = r_[v_["ri"]]
                old = mem_.get(ad, 0)
                mem_[ad] = (old | mask) if m_ != "bandh" else (old & mask)
                wseq.append((pc_, ad))
            elif m_ == "ldub":
                ad = ((r_[13] + r_[v_["rj"]]) & M32) if d["vals"].get("base", 0x200) == 0x200 else r_[v_["rj"]]
                r_[v_["ri"]] = mem_.get(ad, 0)
            elif m_ == "stb":
                ad = (r_[14] + sx(v_["disp8"], 8)) & M32
                mem_[ad] = r_[v_["ri"]] & 0xFF
                wseq.append((pc_, ad))
            return z_

        if delay is not None:
            tgt = delay
            z = exec_one(pc, m, v, r, mem, z)
            pc = tgt
            delay = None
            continue

        if is_branch(m):
            tgt = branch_target(d)
            taken = True
            if m.startswith("beq"):
                taken = z == 1
            elif m.startswith("bne"):
                taken = z == 0
            elif not m.startswith("bra"):
                raise RuntimeError("unhandled cc %s @0x%08x" % (m, pc))
            if m.endswith(":d"):
                pc = nxt
                delay = tgt if taken else nxt + dis(fw, A_BASE, nxt)["size"]
            else:
                pc = tgt if taken else nxt
            continue
        if m in ("call", "call:d"):
            if "rel12" in v:
                calls.append(call_target(d))
            else:
                calls.append(r[v["ri"]])
            pc = nxt
            continue
        if m in ("ret", "ret:d"):
            break
        if m in ("st", "ld", "stm1", "ldm1", "enter", "leave"):
            pc = nxt
            continue
        z = exec_one(pc, m, v, r, mem, z)
        pc = nxt
    return {"calls": calls, "wseq": wseq,
            "end": {LATCH_B: mem.get(LATCH_B, 0), FLAG_B: mem.get(FLAG_B, 0), LOCAL: mem.get(LOCAL, 0)},
            "steps": steps}


SIM_FW = None


# ---------------- 静态/纯函数核验 ----------------

def static_checks(rep, st):
    fw = _fw(FWA)
    global SIM_FW
    SIM_FW = fw

    # S1 函数边界与指令数
    ins, endpc = decode_fn(fw, A_BASE, FN_LO, FN_HI)
    ok1 = (len(ins) == 73 and endpc == FN_HI
           and ins[0]["mnem"] == "stm1" and ins[1]["mnem"] == "st" and ins[1]["vals"].get("rs2") == 1
           and ins[2]["mnem"] == "enter"
           and ins[-1]["addr"] == FN_RET and ins[-1]["mnem"] == "ret")
    rep.check("静态 S1：0x098924..0x0989C5 顺序解码恰 73 条、末条为 0x0989C4 `ret`；序言 stm1; st rp（rs2=1）; enter",
              ok1, {"n": len(ins), "end": hex(endpc),
                    "first": [x["mnem"] for x in ins[:3]], "last": [hex(ins[-1]["addr"]), ins[-1]["mnem"]]})
    st["insn_count"] = len(ins)
    st["fn_bytes"] = ins[-1]["word"]

    # S2 分支清单与目标合法性
    addrs = {x["addr"] for x in ins}
    brs = [x for x in ins if is_branch(x["mnem"])]
    exp_tg = {0x09894A: 0x098968, 0x098956: 0x098966, 0x09895E: 0x098966,
              0x098970: 0x09898C, 0x09897C: 0x09898C, 0x098984: 0x09898C,
              0x0989A0: 0x0989AE, 0x0989B8: 0x0989BE}
    got_tg = {x["addr"]: branch_target(x) for x in brs}
    ok2 = (len(brs) == 8 and got_tg == exp_tg
           and all(t in addrs for t in got_tg.values())
           and [x["mnem"] for x in brs][0] == "beq:d")
    rep.check("静态 S2：函数内恰 8 条分支且目标全部落在函数内指令边界：0x09894A→0x098968(beq:d)、0x098956/0x09895E→0x098966、"
              "0x098970/0x09897C/0x098984→0x09898C、0x0989A0→0x0989AE、0x0989B8→0x0989BE",
              ok2, {"n": len(brs), "got": {hex(k): hex(v) for k, v in got_tg.items()}})
    st["branches"] = {hex(k): hex(v) for k, v in got_tg.items()}

    # S3 CFG：全可达 + 必过 0x09898C + 反事实
    def reachable(ins_list, entry, blocked=frozenset()):
        idx = {x["addr"]: i for i, x in enumerate(ins_list)}
        seen, stack = set(), [entry]
        while stack:
            pc = stack.pop()
            if pc in seen or pc in blocked or pc not in idx:
                continue
            seen.add(pc)
            d = ins_list[idx[pc]]
            m = d["mnem"]
            nxt = pc + d["size"]
            if m in ("ret", "ret:d"):
                continue
            if is_branch(m):
                t = branch_target(d)
                if m.endswith(":d"):
                    stack.append(t)
                    stack.append(nxt + ins_list[idx[nxt]]["size"])
                    if nxt in idx:
                        seen.add(nxt)
                else:
                    stack.append(t)
                    stack.append(nxt)
                continue
            stack.append(nxt)
        return seen

    reach_all = reachable(ins, FN_LO)
    reach_blk = reachable(ins, FN_LO, frozenset({0x09898C}))
    cf = []
    for d in ins:
        if d["addr"] == 0x098970:
            v = dict(d["vals"])
            v["rel9"] = 0x10
            cf.append(dict(d, vals=v))
        else:
            cf.append(d)
    cf_tgt = branch_target([d for d in cf if d["addr"] == 0x098970][0])
    reach_cf = reachable(cf, FN_LO, frozenset({0x09898C}))
    ok3 = (len(reach_all) == 73 and FN_RET not in reach_blk
           and cf_tgt == 0x098992 and FN_RET in reach_cf
           and 0x098990 != 0x098992 and CALLSITE_PC not in reach_cf)
    rep.check("静态 S3：CFG——入口 0x098924 可达全部 73 节点；屏蔽调用点 0x09898C 后 ret 0x0989C4 不可达（所有路径必过 0x09898C/0x098990 调度器调用）；"
              "反事实改 0x098970 rel9 0x0d→0x10（目标 0x098992）后 ret 可达且不再经过 0x098990/target → 非恒真",
              ok3, {"reach_all": len(reach_all), "ret_blocked": FN_RET in reach_blk,
                    "cf_tgt": hex(cf_tgt), "ret_cf": FN_RET in reach_cf})
    st["cfg"] = {"reach_all": len(reach_all), "ret_without_callsite": FN_RET in reach_blk,
                 "cf_ret_without_callsite": FN_RET in reach_cf}

    # S4 指针寄存器单次赋值
    wr = {reg: [x["addr"] for x in ins if writes_reg(x, reg)] for reg in (8, 9, 10)}
    r9v = dis(fw, A_BASE, 0x098932)
    r10v = dis(fw, A_BASE, 0x09892A)
    r8v = dis(fw, A_BASE, 0x098940)
    r8v2 = dis(fw, A_BASE, 0x0989BA)
    r13w = [x for x in ins if writes_reg(x, 13)]
    ok4 = (wr[9] == [0x098932] and wr[10] == [0x09892A] and wr[8] == [0x098940, 0x0989BA]
           and r9v["mnem"] == "ldi:20" and r9v["vals"]["i20"] == 0x3F99A and r9v["vals"]["ri"] == 9
           and r10v["mnem"] == "ldi:20" and r10v["vals"]["i20"] == 0x41B06 and r10v["vals"]["ri"] == 10
           and r8v["mnem"] == "ldi:20" and r8v["vals"]["i20"] == 0x3FEBA and r8v["vals"]["ri"] == 8
           and r8v2["mnem"] == "add" and r8v2["vals"].get("ri") == 8 and r8v2["vals"].get("u4") == 4
           and r8v2["addr"] > 0x0989B0
           and len(r13w) == 5 and all(x["mnem"] == "ldi:8" and x["vals"]["i8"] == 1 for x in r13w))
    rep.check("静态 S4：函数内 r9 仅 0x098932 ldi #0x3F99A、r10 仅 0x09892A ldi #0x41B06（各 1 次写）；r8 仅 2 次写——"
              "0x098940 ldi #0x3FEBA（末次 ldub 0x0989B0 之前）与 0x0989BA add #4,r8（尾段清 F 用，0x0989B0 之后）；"
              "r13 恰 5 处写且全部 ldi:8 #1（0x09893C/0x09894C/0x098966/0x098972/0x0989AE）",
              ok4, {"wr": {k: [hex(a) for a in v] for k, v in wr.items()},
                    "r13": [[hex(x["addr"]), x["mnem"], x["vals"].get("i8")] for x in r13w]})
    st["ptr_writes"] = {str(k): [hex(a) for a in v] for k, v in wr.items()}

    # S5 ldr13ub 站点与有效地址
    idx = {x["addr"]: i for i, x in enumerate(ins)}
    preds = {x["addr"]: set() for x in ins}
    for x in ins:
        a, s, m = x["addr"], x["size"], x["mnem"]
        nxt = a + s
        if m in ("ret", "ret:d"):
            continue
        if is_branch(m):
            t = branch_target(x)
            if m.endswith(":d"):
                preds[nxt].add(a)
                sl = nxt + ins[idx[nxt]]["size"]
                if t in preds:
                    preds[t].add(nxt)
                if sl in preds:
                    preds[sl].add(nxt)
            else:
                if t in preds:
                    preds[t].add(a)
                if nxt in preds:
                    preds[nxt].add(a)
        else:
            if nxt in preds:
                preds[nxt].add(a)
    sites = [x for x in ins if x["mnem"] == "ldub"]
    bases = [TABLE.decode(fw, x["addr"] - A_BASE)[1] for x in sites]
    ok_ld = (len(sites) == 5 and [x["addr"] for x in sites] == [0x09893E, 0x09894E, 0x098968, 0x098974, 0x0989B0]
             and all(b == 0x200 for b in bases))
    r13_ok = True
    eff = {}
    for s in sites:
        p = preds.get(s["addr"], set())
        good = bool(p)
        for pa in p:
            pd = ins[idx[pa]]
            if pd["mnem"] == "ldi:8" and pd["vals"].get("ri") == 13 and pd["vals"].get("i8") == 1:
                continue
            good = False
        r13_ok = r13_ok and good
        rj = s["vals"]["rj"]
        base_v = 0x3F99A if rj == 9 else (0x41B06 if rj == 10 else None)
        eff[s["addr"]] = None if base_v is None else base_v + 1
    ok5 = (ok_ld and r13_ok
           and all(eff[a] == MODE_A for a in (0x09893E, 0x098968, 0x0989B0))
           and all(eff[a] == MODE_B for a in (0x09894E, 0x098974)))
    rep.check("静态 S5：5 处 `ldub @(r13,rj)`（解码 base=0x200 即 ldr13ub）站点（0x09893E/0x09894E/0x098968/0x098974/0x0989B0）的每一条前驱路径上 r13==1"
              "（前驱为 ldi:8 #1,r13）；有效地址：rj=9 三处 == [0x3F99B]，rj=10 两处 == [0x41B07]",
              ok5, {"sites": [hex(x["addr"]) for x in sites], "r13_ok": r13_ok,
                    "eff": {hex(k): (hex(v) if v else None) for k, v in eff.items()}})
    st["ldub_sites"] = {hex(k): (hex(v) if v else None) for k, v in eff.items()}

    # S6 谓词纯函数
    bad = [b for b in range(256) if not (mode2_shift(b) == mode2_and(b) == (b & 0x60 == 0x60))]
    n_and = sum(1 for b in range(256) if mode2_and(b))
    n_s6 = sum(1 for b in range(256) if mode2_shift6(b))
    sym = [b for b in range(256) if mode2_and(b) != mode2_shift6(b)]
    ok6 = (not bad and n_and == 64 and n_s6 == 64 and len(sym) == 64
           and mode2_shift(0x60) is True and mode2_shift6(0x60) is False
           and mode2_shift(0xC0) is False and mode2_shift6(0xC0) is True
           and mode2_shift(0x7F) and mode2_shift(0xE0) and not mode2_shift(0x5F) and not mode2_shift(0x9F)
           and sorted(sym)[0] == 0x60 and sorted(sym)[-1] == 0xDF)
    rep.check("纯函数 S6：`((b<<25)&0xFFFFFFFF)>>30==3` ≡ `(b>>5)&3==3` ≡ `(b&0x60)==0x60`（256 值全等，真值 64 个："
              "0x60..0x7F ∪ 0xE0..0xFF）；与 `b>>6==3` 对称差 64 值（0x60..0xDF），在 b=0x60（真/假）与 b=0xC0（假/真）结论相反",
              ok6, {"bad": bad[:4], "n_and": n_and, "n_s6": n_s6, "sym_n": len(sym)})
    st["predicate"] = {"true_count": n_and, "symdiff_vs_shr6": len(sym),
                       "true_b60": mode2_shift(0x60), "true_bc0": mode2_shift(0xC0)}

    # S7 位操作掩码
    cases = {0x098964: ("borh", 0x10), 0x098982: ("btsth", 0x10), 0x0989A6: ("borh", 0x20),
             0x09899E: ("btstl", 0x01), 0x0989AC: ("bandh", 0xEF), 0x0989BC: ("bandh", 0xEF),
             0x09898A: ("borl", 0x01)}
    ok7 = True
    detail7 = {}
    for a, (mn, mask) in cases.items():
        d = dis(fw, A_BASE, a)
        u4 = d["vals"].get("u4")
        if d["mnem"] != mn or u4 is None:
            ok7 = False
            detail7[hex(a)] = d["mnem"]
            continue
        got = hi_mask(u4) if mn in ("borh", "btsth") else (bandh_mask(u4) if mn == "bandh" else lo_mask(u4))
        detail7[hex(a)] = [mn, hex(u4), hex(got)]
        ok7 = ok7 and got == mask
    rep.check("纯函数/静态 S7：位操作字形与掩码——0x098964 borh #1=0x10、0x098982 btsth #1=0x10、0x0989A6 borh #2=0x20、"
              "0x09899E btstl #1=0x01、0x09898A borl #1=0x01、0x0989AC/0x0989BC bandh #0xE=0xEF",
              ok7, detail7)

    # S8 符号执行 vs 解析模型（64 组：A,B ∈ {0x00,0x60,0xE0,0xC0}）
    combos = [0x00, 0x60, 0xE0, 0xC0]
    mism, calls_bad, arm_w, carry_w, plain_w = [], [], 0, 0, 0
    first_arm, first_carry = None, None
    for A in combos:
        for B in combos:
            for L in (0, 0x20):
                for F in (0, 0x10):
                    sim = sim_function(A, B, L, F)
                    w_exp, e_exp = model_expect(A, B, L, F)
                    e_sim = (sim["end"][LATCH_B], sim["end"][FLAG_B], sim["end"][LOCAL])
                    if sim["wseq"] != w_exp or e_sim != e_exp:
                        mism.append([hex(A), hex(B), L, F, [tuple(map(hex, x)) for x in sim["wseq"]],
                                     [tuple(map(hex, x)) for x in w_exp], e_sim, e_exp])
                    if sim["calls"] != CALL_SEQ:
                        calls_bad.append([hex(A), hex(B), L, F, sim["calls"]])
                    if (0x98964, FLAG_B) in sim["wseq"]:
                        arm_w += 1
                        first_arm = first_arm or [hex(A), hex(B), hex(L), hex(F)]
                    if (0x9898A, LOCAL) in sim["wseq"]:
                        carry_w += 1
                        first_carry = first_carry or [hex(A), hex(B), hex(L), hex(F)]
                    if len(sim["wseq"]) == 1:
                        plain_w += 1
    ok8 = (not mism and not calls_bad and arm_w == 8 and carry_w == 8 and plain_w == 24
           and first_arm == ["0x0", "0x60", "0x20", "0x0"] and first_carry == ["0x60", "0x0", "0x0", "0x10"])
    rep.check("纯函数 S8：符号执行 64 组 (A,B∈{0x00,0x60,0xE0,0xC0} × L × F) 的写序列与末态逐组 == 解析状态机；"
              "调用序列恒为 [0x0A62D8, 0x0A156C, 0x0989C6, 0x099410]（64/64）；写序列分布：脉冲武装 8 组（a=0,b=1,L=1，A/B 各 2 值×F 2 值）、"
              "锁存进位 8 组（a=1,b=0,F=1，与 L 无关）、仅入口写 24 组 → 非恒真",
              ok8, {"mism": mism[:2], "calls_bad": calls_bad[:2], "arm": arm_w, "carry": carry_w, "plain": plain_w})

    # S9 反事实谓词（b>>6==3）下状态转移的差异
    diffs = []
    for A in (0x60, 0xC0):
        for B in (0x00, 0x60):
            s_sim = sim_function(A, B, 0, 0)
            a_s6, b_s6 = mode2_shift6(A), mode2_shift6(B)
            pred_a_sim = len(s_sim["wseq"]) > 1
            # 旧谓词下对 (a=1,b=0,F=1) 应产生进位（3 条额外写），比较 F=1 情形
            s_sim_F = sim_function(A, B, 0, 0x10)
            old_carry = a_s6 and (not b_s6) and True
            diffs.append({"A": hex(A), "B": hex(B), "sim_carry": (0x9898A, LOCAL) in s_sim_F["wseq"],
                          "old_carry": old_carry})
    ok9 = all((d["sim_carry"] != d["old_carry"]) for d in diffs if d["A"] in ("0x60", "0xC0") and d["B"] == "0x0")
    ok9 = ok9 and any(d["sim_carry"] and not d["old_carry"] for d in diffs) \
        and any(d["old_carry"] and not d["sim_carry"] for d in diffs)
    rep.check("纯函数 S9：反事实谓词 b>>6==3 在 A=0x60（旧假/新真→新模型产生进位写）与 A=0xC0（旧真/新假→旧模型误报进位）上"
              "都与符号执行相反 → 谓词语义更正是可判别的，非恒真",
              ok9, diffs)
    st["counterfactual_pred"] = diffs

    # S10 0x099410 内对同一字节的 `btsth #6`（掩码 0x60）旁证
    g1 = dis(fw, A_BASE, 0x099410)
    g2 = dis(fw, A_BASE, 0x099428)
    g3 = dis(fw, A_BASE, 0x09942A)
    g4 = dis(fw, A_BASE, 0x09942C)
    g5 = dis(fw, A_BASE, 0x09942E)
    ok10 = (g1 and g1["mnem"] == "ldi:20" and g1["vals"].get("i20") == 0x3F99A and g1["vals"].get("ri") == 4
            and g2 and g2["mnem"] == "mov" and g2["vals"].get("rj") == 4 and g2["vals"].get("ri") == 0
            and g3 and g3["mnem"] == "add" and g3["vals"].get("ri") == 0 and g3["vals"].get("u4") == 1
            and g4 and g4["mnem"] == "btsth" and g4["vals"].get("ri") == 0 and g4["vals"].get("u4") == 6
            and hi_mask(g4["vals"]["u4"]) == 0x60
            and g5 and g5["mnem"] == "bne")
    rep.check("静态 S10：0x099410（0x098998 调用）首条 ldi #0x3F99A,r4；0x099428 mov r4,r0 / 0x09942A add #1,r0（r0=0x3F99B）/ "
              "0x09942C btsth #6,r0（掩码 0x60）——同一字节 [0x3F99B] 由另一函数用 `(b&0x60)==0x60` 判定的旁证",
              ok10, {"g4": g4})
    st["guard_btsth6"] = {"addr": 0x09942C, "mask": 0x60, "byte": hex(MODE_A)}


# ---------------- 动态 ----------------

def _run(label, gate=True, stw_addr=None, stw_len=0, stw_max=64, reg_pc=None, reg_max=8,
         runtime=46.0, dump=None):
    ag = list(p124.GL_G1G2)
    if stw_addr is not None:
        ag += ["-global", f"fr-cpu.stw-addr=0x{stw_addr:X}",
               "-global", f"fr-cpu.stw-len={stw_len}",
               "-global", f"fr-cpu.stw-max={stw_max}"]
    if reg_pc is not None:
        ag += ["-global", f"fr-cpu.reglog-on-pc={reg_pc}",
               "-global", f"fr-cpu.reglog-max={reg_max}"]
    if dump is not None:
        ag += ["-global", f"fr-cpu.dumpmem-on-pc={dump['pc']}",
               "-global", f"fr-cpu.dumpmem-after={dump['after']}",
               "-global", f"fr-cpu.dumpmem-addr=0x{dump['addr']:X}",
               "-global", f"fr-cpu.dumpmem-len={dump['len']}"]
    b = SpiDuplexBridge(QEMU, FWA, FWB, runtime_b=runtime, reg_pc="0x0AD316",
                        a_globals=ag, watch_a=p124.W_DIAG, b_tx_irq_spi_gate=gate)
    r = b.run(label=label)
    at = open(r["a_log"], errors="replace").read()
    stw, regs, dumps = [], [], []
    lines = at.splitlines()
    for i, line in enumerate(lines):
        m = p124.STW_RE.search(line)
        if m:
            stw.append({"pc": int(m.group(1), 16), "addr": int(m.group(2), 16),
                        "size": int(m.group(3)), "old": int(m.group(4), 16),
                        "new": int(m.group(5), 16), "steps": int(m.group(6))})
        m = p124.REG_RE.search(line)
        if m:
            regs.append({"pc": int(m.group(1), 16), "ps": int(m.group(2), 16),
                         "n": int(m.group(4)), "steps": int(m.group(5)),
                         "regs": {int(k): int(v, 16) for k, v in p124.REG_KV.findall(m.group(3))}})
        if "FR: 转储" in line and i + 1 < len(lines):
            import re
            dm = re.search(r"FR: 转储 0x([0-9a-f]+) \+(\d+)（pc=0x([0-9a-f]+) steps=(\d+)）", line)
            if dm:
                hexs = re.findall(r"\b([0-9a-f]{2})\b", lines[i + 1].split("+000")[-1])
                dumps.append({"addr": int(dm.group(1), 16), "pc": int(dm.group(3), 16),
                              "steps": int(dm.group(4)), "bytes": [int(x, 16) for x in hexs]})
    return {"phase": r.get("phase"), "b_count": int(r.get("b_count", 0)),
            "stw": stw, "regs": regs, "dumps": dumps}


def regs_ok(g):
    r = g["regs"]
    return (r.get(8) == 0x3FEBA and r.get(9) == 0x3F99A and r.get(10) == 0x41B06
            and r.get(13) == 1 and r.get(14) == FRAME_BASE and r.get(15) == FP15 and r.get(12) == 0x0A156C)


def dynamic_checks(rep, out):
    if not os.path.isfile(QEMU) or not os.path.isfile(FWA) or not os.path.isfile(FWB):
        rep.info("skip", "缺 QEMU/固件，动态用例跳过")
        return

    # D1 方案 B + reglog 0x098990 + dump 0x3F99A
    d1 = _run("r126_d1", gate=True, reg_pc=hex(CALLSITE_PC), reg_max=8,
              dump={"pc": hex(CALLSITE_PC), "after": 0, "addr": 0x3F99A, "len": 8})
    h1 = [g for g in d1["regs"] if g["pc"] == CALLSITE_PC]
    dm1 = d1["dumps"][0]["bytes"] if d1["dumps"] else []
    rep.info("D1", {"phase": d1["phase"], "b_count": d1["b_count"], "n": len(h1),
                    "steps": [g["steps"] for g in h1], "dump": [hex(x) for x in dm1],
                    "regs0": {k: hex(v) for k, v in (h1[0]["regs"].items() if h1 else [])}})
    rep.check("动态 D1（方案 B + G1G2 + reglog 0x098990 + dumpmem 0x3F99A@0x098990）：phase=spi、b_count>=350；调用点恰 2 次，"
              "每次 r8=0x3FEBA r9=0x3F99A r10=0x41B06 r12=0x0A156C r13=1 r14=0x4661C r15=0x46618（== 静态指针布局）；"
              "转储 [0x3F99A..]=全 0 → A=[0x3F99B]=0x00、mode2(A)=假",
              d1["phase"] == "spi" and d1["b_count"] >= 350 and len(h1) == 2 and all(regs_ok(g) for g in h1)
              and len(dm1) >= 2 and all(x == 0 for x in dm1),
              {"phase": d1["phase"], "b_count": d1["b_count"], "n": len(h1), "dump": dm1})
    out["d1"] = {"phase": d1["phase"], "b_count": d1["b_count"], "steps": [g["steps"] for g in h1],
                 "dump": dm1}

    # D2 方案 B + reglog 0x098990 + dump 0x41B06
    d2 = _run("r126_d2", gate=True, reg_pc=hex(CALLSITE_PC), reg_max=8,
              dump={"pc": hex(CALLSITE_PC), "after": 0, "addr": 0x41B06, "len": 8})
    h2 = [g for g in d2["regs"] if g["pc"] == CALLSITE_PC]
    dm2 = d2["dumps"][0]["bytes"] if d2["dumps"] else []
    rep.info("D2", {"phase": d2["phase"], "b_count": d2["b_count"], "n": len(h2),
                    "dump": [hex(x) for x in dm2]})
    rep.check("动态 D2（方案 B + G1G2 + reglog 0x098990 + dumpmem 0x41B06@0x098990）：调用点 2 次；转储 [0x41B06..]=全 0 "
              "→ B=[0x41B07]=0x00、mode2(B)=假；据此 (a,b)=(0,0)",
              d2["phase"] == "spi" and len(h2) == 2 and len(dm2) >= 2 and all(x == 0 for x in dm2),
              {"n": len(h2), "dump": dm2})
    out["d2"] = {"n": len(h2), "dump": dm2}

    # D3 方案 B + reglog 0x098990 + stw 0x3FEBE
    d3 = _run("r126_d3", gate=True, reg_pc=hex(CALLSITE_PC), reg_max=8,
              stw_addr=FLAG_B, stw_len=1, stw_max=64)
    h3 = [g for g in d3["regs"] if g["pc"] == CALLSITE_PC]
    fw3 = [x for x in d3["stw"] if x["addr"] == FLAG_B]
    f3_clear = [x for x in fw3 if x["pc"] == 0x0989BC]
    f3_arm = [x for x in fw3 if x["pc"] == 0x098964]
    f3_carry = [x for x in fw3 if x["pc"] == 0x0989AC]
    deltas3 = [c["steps"] - h["steps"] for h, c in zip(h3, f3_clear)] if len(h3) == len(f3_clear) else []
    rep.info("D3", {"phase": d3["phase"], "b_count": d3["b_count"], "stw": [(hex(x["pc"]), hex(x["addr"]), x["old"], x["new"], x["steps"]) for x in d3["stw"]],
                    "deltas": deltas3})
    rep.check("动态 D3（方案 B + reglog 0x098990 + stw 0x3FEBE len1 max64）：[0x3FEBE] 的写仅 0x080518（BSS 4B 归零）与 0x0989BC "
              "逐命中一条 old=0→new=0（命中后 0<Δ<1000 步）；无 0x098964（无脉冲武装）也无 0x0989AC（无进位清）——"
              "与 a=0,b=0 的预测逐项一致",
              d3["phase"] == "spi" and len(h3) == 2 and len(f3_clear) == 2 and not f3_arm and not f3_carry
              and all(x["old"] == 0 and x["new"] == 0 for x in f3_clear)
              and all(0 < d < 1000 for d in deltas3)
              and all(x["pc"] == 0x080518 for x in d3["stw"] if x["addr"] == FLAG_B and x["pc"] not in (0x0989BC,)),
              {"n_clear": len(f3_clear), "n_arm": len(f3_arm), "n_carry": len(f3_carry), "deltas": deltas3})
    out["d3"] = {"phase": d3["phase"], "b_count": d3["b_count"],
                 "stw": [(hex(x["pc"]), hex(x["addr"]), x["old"], x["new"], x["steps"]) for x in d3["stw"]],
                 "deltas": deltas3}

    # D4 方案 B + reglog 0x098990 + stw 0x3F13D len1 max4096
    # [0x3F13D] 的自然写者（本轮新发现）：0x9C5E0（周期写，old==new）、0x9A28A（bandl #0xE=&0xFE 清 bit0）、
    # 0x9B2F0（borh #2 置 bit5 → L=1）。0x0989A6（0x098924 的锁存写）必须 0 次。
    d4 = _run("r126_d4", gate=True, reg_pc=hex(CALLSITE_PC), reg_max=8,
              stw_addr=LATCH_B, stw_len=1, stw_max=4096)
    h4 = [g for g in d4["regs"] if g["pc"] == CALLSITE_PC]
    lw4 = [x for x in d4["stw"] if x["addr"] == LATCH_B]
    l4_other = [x for x in lw4 if x["pc"] not in (0x9C5E0, 0x080518)]
    l4_latch = [x for x in lw4 if x["pc"] == 0x0989A6]
    l4_9c = [x for x in lw4 if x["pc"] == 0x9C5E0]
    l4_9a = [x for x in lw4 if x["pc"] == 0x9A28A]
    l4_9b = [x for x in lw4 if x["pc"] == 0x9B2F0]

    def _val_at(step):
        v = 0
        for x in lw4:
            if x["steps"] < step:
                v = x["new"]
        return v

    rep.info("D4", {"phase": d4["phase"], "b_count": d4["b_count"], "n_hits": len(h4),
                    "hit_steps": [g["steps"] for g in h4], "n_stw": len(lw4),
                    "n_9c5e0": len(l4_9c),
                    "pc_9a28a": [(x["old"], x["new"], x["steps"]) for x in l4_9a],
                    "pc_9b2f0": [(x["old"], x["new"], x["steps"]) for x in l4_9b],
                    "other_pcs": sorted({hex(x["pc"]) for x in l4_other}),
                    "n_latch": len(l4_latch),
                    "L_at_hits": [_val_at(g["steps"]) for g in h4] if len(h4) == 2 else None,
                    "bss": [(hex(x["pc"]), hex(x["addr"]), x["old"], x["new"]) for x in lw4 if x["pc"] == 0x080518]})
    ok4 = (d4["phase"] == "spi" and len(h4) == 2 and len(lw4) > 0 and not l4_latch
           and all(x["pc"] in (0x9A28A, 0x9B2F0) for x in l4_other)
           and len(l4_9c) >= 50
           and all(x["old"] == x["new"] for x in l4_9c)
           and all(x["new"] == (x["old"] & 0xFE) for x in l4_9a)
           and all(x["new"] == (x["old"] | 0x20) for x in l4_9b))
    rep.check("动态 D4（方案 B + reglog 0x098990 + stw 0x3F13D len1 max4096）：窗口内 [0x3F13D] 的写者只有 0x080518(BSS)、0x9C5E0（周期写 old==new）、"
              "0x9A28A（bandl #0xE=&0xFE 清 bit0，old&0xFE 逐条符）、0x9B2F0（borh #2，old|0x20 逐条符）；无 0x0989A6（0x098924 的锁存写从未执行）；"
              "0x9B2F0 把 bit5（L）自然置起的时刻与两次命中的相对位置记入 artifact",
              ok4, {"n": len(lw4), "n_other": len(l4_other), "pcs": sorted({hex(x["pc"]) for x in l4_other}),
                    "n_latch": len(l4_latch),
                    "9b2f0": [(x["old"], x["new"], x["steps"]) for x in l4_9b]})
    out["d4"] = {"phase": d4["phase"], "b_count": d4["b_count"], "n_hits": len(h4),
                 "hit_steps": [g["steps"] for g in h4], "n_stw": len(lw4), "n_9c5e0": len(l4_9c),
                 "pc_9a28a": [(x["old"], x["new"], x["steps"]) for x in l4_9a],
                 "pc_9b2f0": [(x["old"], x["new"], x["steps"]) for x in l4_9b],
                 "other_pcs": sorted({hex(x["pc"]) for x in l4_other}),
                 "L_at_hits": [_val_at(g["steps"]) for g in h4] if len(h4) == 2 else None}

    # D5 方案 B + reglog 0x0989A0（btstl #1 的消费者 beq：post 态 ps.Z=btstl 对 [0x4661B].bit0 的测试结果）
    d5 = _run("r126_d5", gate=True, reg_pc="0x0989A0", reg_max=8)
    h5 = [g for g in d5["regs"] if g["pc"] == 0x0989A0]
    ok5 = (d5["phase"] == "spi" and len(h5) == 2
           and all(g["regs"].get(0) == LOCAL and g["regs"].get(14) == FRAME_BASE for g in h5)
           and all((g["ps"] & 4) == 4 for g in h5))
    rep.info("D5", {"phase": d5["phase"], "b_count": d5["b_count"], "n": len(h5),
                    "r0": [hex(g["regs"].get(0, 0)) for g in h5], "ps": [hex(g["ps"]) for g in h5]})
    rep.check("动态 D5（方案 B + reglog 0x0989A0，beq 消费 0x09899E btstl #1）：恰 2 次，每次 r0=0x4661B（=r14-1）且 ps.Z=1（ps&4）"
              "→ [0x4661B].bit0==0，beq 跳到 0x0989AE 跳过进位块（0x0989A2/0x0989A6/0x0989AC）",
              ok5, {"n": len(h5), "r0": [hex(g["regs"].get(0, 0)) for g in h5],
                    "ps": [hex(g["ps"]) for g in h5]})
    out["d5"] = {"n": len(h5), "r0": [hex(g["regs"].get(0, 0)) for g in h5],
                 "ps": [hex(g["ps"]) for g in h5], "steps": [g["steps"] for g in h5]}

    # D6 方案 B + reglog 0x098990 + stw 0x3F99A len4
    d6 = _run("r126_d6", gate=True, reg_pc=hex(CALLSITE_PC), reg_max=8,
              stw_addr=0x3F99A, stw_len=4, stw_max=64)
    h6 = [g for g in d6["regs"] if g["pc"] == CALLSITE_PC]
    w6 = d6["stw"]
    rep.info("D6", {"phase": d6["phase"], "b_count": d6["b_count"], "n_hits": len(h6),
                    "stw": [(hex(x["pc"]), hex(x["addr"]), x["size"], x["old"], x["new"], x["steps"]) for x in w6]})
    rep.check("动态 D6（方案 B + reglog 0x098990 + stw 0x3F99A len4 max64）：该 4B 区域的写仅 0x080518 的 BSS 归零（覆盖 0x3F998/"
              "0x3F99C 的 4B 字，old=new=0）；无任何运行期写者 → [0x3F99B]（mode2(A) 输入）全窗口恒 0",
              d6["phase"] == "spi" and len(h6) == 2 and len(w6) > 0
              and all(x["pc"] == 0x080518 and x["old"] == 0 and x["new"] == 0 for x in w6),
              {"n": len(w6), "pcs": sorted({hex(x["pc"]) for x in w6})})
    out["d6"] = {"n_hits": len(h6), "stw": [(hex(x["pc"]), hex(x["addr"]), x["size"], x["old"], x["new"], x["steps"]) for x in w6]}

    # D7 方案 B + reglog 0x098990 + stw 0x41B06 len4
    d7 = _run("r126_d7", gate=True, reg_pc=hex(CALLSITE_PC), reg_max=8,
              stw_addr=0x41B06, stw_len=4, stw_max=64)
    h7 = [g for g in d7["regs"] if g["pc"] == CALLSITE_PC]
    w7 = d7["stw"]
    w7_mc = [x for x in w7 if x["pc"] == 0xAD716]
    w7_bss = [x for x in w7 if x["pc"] == 0x080518]
    ok7 = (d7["phase"] == "spi" and len(h7) == 2 and len(w7_bss) > 0 and len(w7_mc) > 0
           and all(x["old"] == 0 and x["new"] == 0 for x in w7)
           and all(x["steps"] > h7[-1]["steps"] for x in w7_mc)
           and {x["addr"] for x in w7_mc} >= {0x41B07})
    rep.info("D7", {"phase": d7["phase"], "b_count": d7["b_count"], "n_hits": len(h7),
                    "stw": [(hex(x["pc"]), hex(x["addr"]), x["size"], x["old"], x["new"], x["steps"]) for x in w7],
                    "hit_steps": [g["steps"] for g in h7]})
    rep.check("动态 D7（方案 B + reglog 0x098990 + stw 0x41B06 len4 max64）：该区域写者只有 0x080518（BSS 归零）与 0xAD716（B→A memcpy 循环，"
              "落在两次 0x098990 命中之后），全部 old=0→new=0 且覆盖 0x41B07 → B=[0x41B07] 在命中时与全窗口恒 0",
              ok7, {"n": len(w7), "pcs": [(hex(x["pc"]), hex(x["addr"]), x["steps"]) for x in w7]})
    out["d7"] = {"n_hits": len(h7), "hit_steps": [g["steps"] for g in h7],
                 "stw": [(hex(x["pc"]), hex(x["addr"]), x["size"], x["old"], x["new"], x["steps"]) for x in w7]}

    # D8 base 负对照（无 SPI_GATE）
    d8 = _run("r126_d8", gate=False, reg_pc=hex(CALLSITE_PC), reg_max=8,
              dump={"pc": hex(CALLSITE_PC), "after": 0, "addr": 0x3F99A, "len": 8})
    h8 = [g for g in d8["regs"] if g["pc"] == CALLSITE_PC]
    dm8 = d8["dumps"][0]["bytes"] if d8["dumps"] else []
    rep.check("动态 D8（base 无 SPI_GATE + reglog 0x098990 + dumpmem 0x3F99A）：不扰动（phase=spi、0<b_count<350 与方案 B 375 可区分）；"
              "仍 2 次命中、寄存器同 D1、转储全 0 → 调用与谓词输入与 SPI_GATE 诊断旋钮无关",
              d8["phase"] == "spi" and 0 < d8["b_count"] < 350 and len(h8) == 2
              and all(regs_ok(g) for g in h8) and len(dm8) >= 2 and all(x == 0 for x in dm8),
              {"phase": d8["phase"], "b_count": d8["b_count"], "n": len(h8), "dump": dm8})
    out["d8"] = {"phase": d8["phase"], "b_count": d8["b_count"], "n": len(h8),
                 "steps": [g["steps"] for g in h8], "dump": dm8}

    # D9 方案 B + reglog 0x09942C（0x099410 内 btsth #6,r0）
    d9 = _run("r126_d9", gate=True, reg_pc="0x09942C", reg_max=16)
    h9 = [g for g in d9["regs"] if g["pc"] == 0x09942C]
    ok9 = (d9["phase"] == "spi" and len(h9) >= 2
           and all(g["regs"].get(0) == MODE_A for g in h9)
           and all((g["ps"] & 4) == 4 for g in h9))
    rep.info("D9", {"phase": d9["phase"], "b_count": d9["b_count"], "n": len(h9),
                    "r0": [hex(g["regs"].get(0, 0)) for g in h9], "ps": [hex(g["ps"]) for g in h9]})
    rep.check("动态 D9（方案 B + reglog 0x09942C）：0x099410 内 `btsth #6,r0` 站点至少命中 2 次（与两次 0x098998 调用相称），"
              "每次 r0=0x3F99B 且 ps.Z=1（bit6&bit5 为 0）→ 另一函数对同一字节给出相同谓词结论",
              ok9, {"n": len(h9), "r0": [hex(g["regs"].get(0, 0)) for g in h9],
                    "ps": [hex(g["ps"]) for g in h9]})
    out["d9"] = {"n": len(h9), "r0": [hex(g["regs"].get(0, 0)) for g in h9],
                 "ps": [hex(g["ps"]) for g in h9], "steps": [g["steps"] for g in h9]}


def main():
    rep = Reporter()
    st, out = {}, {}
    print("== 静态/纯函数核验 ==")
    static_checks(rep, st)
    print("== 动态核验（真实双机：0x098924 两次命中时的谓词输入/寄存器/写序列/局部进位位）==")
    dynamic_checks(rep, out)
    print(f"RESULT: {rep.passed} PASS / {rep.failed} FAIL")
    ART.mkdir(parents=True, exist_ok=True)
    JSON_OUT.write_text(json.dumps({
        "round": 126,
        "source": "KNOWN_ISSUES.md §1 P1 — 0x098924 mode-decision function (mode2 predicate "
                  "((b<<25)&0xFFFFFFFF)>>30==3 == (b&0x60)==0x60, pulse-arm F=[0x3FEBE].bit4, latch carry "
                  "L=[0x3F13D].bit5, call order [0x0A62D8,0x0A156C,0x0989C6,0x099410])",
        "passed": rep.passed, "failed": rep.failed,
        "checks": rep.records, "static": st, "dynamic": out,
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0 if rep.failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())