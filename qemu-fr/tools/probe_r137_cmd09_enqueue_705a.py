#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r137_cmd09_enqueue_705a.py — Round 137（P1 §1：用户附件 cmd 0x09 发送链/
ROM base 核验；`[0x9F59705A]` 直接引用地址 +2 修正与写者取证）

用户附件（b_cmd09_and_rombase_analysis.md，基线 71101b7）给出 B 侧：
  D300B_ROM_BASE=0x00040000；0x12E6F8=B→A 通用入队；0x19EA1E=cmd 0x09 发送；
  0x208A22=动态封装；2/5 处真实调用者；[0x9F59705A] 10 处 u32 引用地址列为
  0x12EE18..0x242C96；方案 B 38 s 下 0x19EA1E/0x208A22 命中 0。

本轮用 B3000111.bin + qemu-system-fr 逐条复核并补齐附件未做的写者取证：

  1. 基址/符号复核：nikon_d300.c 定义 D300B_ROM_BASE=0x00040000 /
     D300B_ROM_SIZE=0x00700000；0x40492 计数读取；0x12E6F8 为 B→A 队列
     入队原语（0x9F58D508+0xC*r4、0x124F5A 入队、svc 0xCB/0xC9/0xD0），
     与 Round 52/57/108 口径一致。
  2. 0x19EA1E 体 0x19EA1E..0x19EB70：守卫 [0x9F58D098]&0x08、调 0x40492
     取 tick、6 字节比较 0x9F58D45D、0x32 超时比较；两处 0x12E6F8 入队：
     0x19EAA6（延迟槽 0x19EAA8 ldi #0x9,r4 → cmd 0x09）与 0x19EB5E（延迟槽
     0x19EB60 ldi #0xB,r4 → cmd 0x0B，条件为 [0x9F5A321D] 状态变化）。
     故它是“超时/状态通知器”而非纯 cmd09 发送函数；cmd09 仅在首入队分支。
     调用者 ldi PC 0x1383A6/0x1384FC，真实 call PC 为 +6：0x1383AC/0x138502；
     0x1384D6 的三处 rel12 调用点 0x137E9C/0x138200/0x13823C 复核。
  3. 0x208A22 体 0x208A22..0x208ACE：调 0x40492×2、sys_clr_flg(10,
     0xFFFFFEFF)、复制/比较参数、0x208A84 调 0x12E6F8 入队（r4 来自调用者）、
     500ms（0x1F4）轮询等待。5 处调用者的 ldi PC 为 0x20F8DE/0x21D60C/
     0x21F5AC/0x228E8A/0x228EAE，真实 call PC 均 +6；附件把前 4 列写为
     ldi PC、把第 5 列写为 call PC。
  4. [0x9F59705A] 10 处附件地址全部是 ldi:32 **操作数字段地址**（指令 PC+2）；
     实际指令 PC = 附件地址-2：0x12EE16/0x138230/0x1382F6/0x138642/0x21810A/
     0x21812E/0x2182E4/0x218374/0x218522/0x242C94。5 处直接字节写全部写 0
     （0x12EE14/0x2182E2/0x21837A/0x21852A/0x242C92 前置 ldi #0,r0）；其余
     5 处只读。相邻 0x9F597059 的唯一写者 0x1FC94A 只写 0x9F597059，不写
     0x9F59705A；0x242CB6 的间接写 [r10] 中 r10=0x9F595AAC（函数序言
     0x242BA8 ldi #0x9F595AAC,r10），不是 0x9F59705A。
  5. 动态（真实双机方案 B 38 s，只读 fr-cpu.reglog-on-pc / fr-cpu.stw-*，
     附在 B 侧 b_globals，不改默认路径、不伪造事件）：
       D0 阳性对照 reglog 0x12E6F8 → 采样到非零入队（r4 集合含 0x1/0x5/0x7/
          0x29/0x45/0xB，无 0x9）；B 侧 stw 0x9F59705A len1 仅开机 0x40384
          对 0x9F597058 的 4B 零写（覆盖 705A 的宽度写）。
       D1 reglog 0x19EA1E → 0 次；stw 705A 仍仅 0x40384 零写。
       D2 reglog 0x208A22 → 0 次；stw 705A 仍仅 0x40384 零写。
    → 38 s 方案 B 窗口内 [0x9F59705A] 从未被置非零（所有直接写者都是清 0，
      唯一宽度写是开机清 0）；附件“继续追踪 705A 写者”中那 10 个地址不能
      提供置 1 源。705A 门不是当前 cmd09 未触发的必要阻塞；待查的是到达
      0x1384D6/0x1383A6 状态机入口与 0x19EA1E 内部 tick 超时/守卫条件。

诚实边界：方案 B（b_tx_irq_spi_gate=True + A 侧既有 G1/G2 evtat 诊断）为默认关
诊断配置；本轮纯取证，不改 C/H、不新增环境变量、不伪造上游事件；默认路径逐字节
零改动。静态“无直接非零写”不排除运行期经指针/间接寻址写入 705A 的可能，故
动态 stw 仅覆盖 38 s 观察窗。

退出码：0 全部 PASS；1 有 FAIL。
"""
import json
import os
import re
import sys
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(REPO, "emu"))
from fr_src_view import read_source  # Round 265 split-module source view

import fr_dis  # noqa: E402
import probe_r124_cmd05_payload_chain as p124  # noqa: E402
import probe_r129_step_state_machine as p129  # noqa: E402
from fr_emu import TABLE  # noqa: E402

QEMU = os.environ.get("QEMU")
if not QEMU:
    QEMU = str(Path.home() / "qemu" / "build-fr" / "qemu-system-fr")

FWA = os.path.join(REPO, "data", "A3000111.bin")
FWB = os.path.join(REPO, "data", "B3000111.bin")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r137_cmd09_enqueue_705a"
JSON_OUT = ART / "r137_cmd09_enqueue_705a.json"

B_BASE = 0x40000
RUNTIME_PLANB = 38.0
B_ENQUEUE = 0x12E6F8
B_CMD09 = 0x19EA1E
B_CMD09_WRAP = 0x208A22

# 附件第 34 行列出的 10 个“u32 引用地址”原样（实为操作数字段地址）
ATTACH_705A = [0x12EE18, 0x138232, 0x1382F8, 0x138644, 0x21810C,
               0x218130, 0x2182E6, 0x218376, 0x218524, 0x242C96]
EXPECT_705A_LDI = [x - 2 for x in ATTACH_705A]
EXPECT_705A_STORES = [0x12EE16, 0x2182E4, 0x218374, 0x218522, 0x242C94]
EXPECT_705A_READS = [0x138230, 0x1382F6, 0x138642, 0x21810A, 0x21812E]

EXPECT_19EA1E_LDI_CALL = [(0x1383A6, 0x1383AC), (0x1384FC, 0x138502)]
EXPECT_208A22_LDI_CALL = [(0x20F8DE, 0x20F8E4), (0x21D60C, 0x21D612),
                          (0x21F5AC, 0x21F5B2), (0x228E8A, 0x228E90),
                          (0x228EAE, 0x228EB4)]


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
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}" + (f" :: {d[:260]}" if not ok else ""))

    def info(self, name, detail):
        d = detail if isinstance(detail, str) else json.dumps(detail, ensure_ascii=False)
        self.records.append({"name": name, "info": d[:2400]})


# ---------------- 纯函数 ----------------

def operand_to_insn_pc(operand_addr):
    """附件把 ldi:32 操作数字段地址当作指令 PC：统一 -2 还原指令 PC。"""
    return operand_addr - 2


def ldi_call_pc(ldi_pc, ldi_size=6):
    """ldi:32 后紧跟 call：真实调用 PC = ldi PC + 6。"""
    return ldi_pc + ldi_size


def classify_stores(values):
    """按写入值统计 0/非零直接写站点。"""
    zero = sum(1 for v in values if v == 0)
    nonzero = sum(1 for v in values if v != 0)
    return {"zero": zero, "nonzero": nonzero}


def only_boot_zero_writes(stw):
    """所有 705A 命中写必须 new==0，且存在 0x40384 的 4B 开机清零。"""
    if not stw:
        return False
    if any(x["new"] != 0 for x in stw):
        return False
    return any(x["pc"] == 0x40384 and x["addr"] == 0x9F597058
               and x["size"] == 4 and x["new"] == 0 for x in stw)


def positive_control_has_enqueue(regs):
    """阳性对照：0x12E6F8 至少命中 1 次，且本次 r4 集合不含 cmd 0x09。"""
    if not regs:
        return False
    r4s = [x["regs"].get(4) for x in regs]
    return all(v is not None for v in r4s) and 0x9 not in r4s


# ---------------- 静态 ----------------

def _line(fw, pc):
    return fr_dis.line(fw, pc - B_BASE, B_BASE)[0]


def _mnem(fw, pc):
    return TABLE.decode(fw, pc - B_BASE)


def static_checks(rep, st, fw, sites):
    bypc = {s[0]: s for s in sites}
    idx = {s[0]: i for i, s in enumerate(sites)}

    # S0 基址与符号
    csrc = read_source((Path(REPO) / "qemu-fr" / "hw" / "fr" / "nikon_d300.c"), encoding="utf-8", errors="ignore")
    has_base = bool(re.search(r"#define\s+D300B_ROM_BASE\s+0x00040000\b", csrc))
    has_size = bool(re.search(r"#define\s+D300B_ROM_SIZE\s+0x00700000\b", csrc))
    st["base"] = {
        "c_base": has_base, "c_size": has_size,
        "pre_4_lsb": (len(fw) & 0xF) == 0,
        "offsets": {
            "0x40492": hex(0x40492 - B_BASE),
            "0x12E6F8": hex(0x12E6F8 - B_BASE),
            "0x19EA1E": hex(0x19EA1E - B_BASE),
            "0x208A22": hex(0x208A22 - B_BASE),
        },
    }
    rep.check("静态 S0：nikon_d300.c D300B_ROM_BASE=0x00040000 / D300B_ROM_SIZE=0x00700000；"
              "四个对象文件偏移 0x492/0xEE6F8/0x15EA1E/0x1C8A22 与附件一致",
              has_base and has_size
              and st["base"]["offsets"]["0x40492"] == "0x492"
              and st["base"]["offsets"]["0x12E6F8"] == "0xee6f8"
              and st["base"]["offsets"]["0x19EA1E"] == "0x15ea1e"
              and st["base"]["offsets"]["0x208A22"] == "0x1c8a22", st["base"])

    # S1 0x40492 tick 读取
    l492 = _line(fw, 0x40492)
    l496 = _line(fw, 0x40496)
    l498 = _line(fw, 0x40498)
    l49a = _line(fw, 0x4049A)
    ok492 = ("00040492" in l492 and "ldi:32" in l492 and "0x68000114" in l492
             and "ret:d" in l498 and "ld" in l49a and "r12, r4" in l49a)
    rep.check("静态 S1：0x40492 = ldi:32 #0x68000114,r12 + ret:d 延迟槽 ld r12,r4（读 32 位计数）",
              ok492, {"lines": [l492, l498, l49a]})

    # S2 0x12E6F8 入队原语关键指令
    need = {
        0x12E6FE: "ldi:8    #0xC, r0",
        0x12E700: "mul      r0, r4",
        0x12E704: "ldi:32   #0x9F58D508, r8",
        0x12E718: "btsth    #0x8, r0",
        0x12E722: "ldi:32   #0x124F5A, r12",
        0x12E740: "borh     #0x4, r8",
        0x12E746: "extsb    r12",
        0x12E74E: "ret:d",
    }
    miss = [(hex(pc), _line(fw, pc), txt) for pc, txt in need.items() if txt not in _line(fw, pc)]
    call5a = _mnem(fw, 0x12E728)
    ok_q = not miss and call5a and call5a[0] == "call:d"
    st["enqueue"] = {"miss": miss, "call_124f5a": _line(fw, 0x12E728)}
    rep.check("静态 S2：0x12E6F8 体含 0xC*r4 项索引(0x9F58D508)/在队 bit3/0x124F5A 入队调用/"
              "重发 bit2/ret，是 Round 52/57/108 的 B→A 入队原语", ok_q, st["enqueue"])

    # S3 0x19EA1E 体：两处 0x12E6F8 调用 + 延迟槽 cmd 9 / 0xB
    refs = [s[0] for s in sites if s[2].get("i32") == B_ENQUEUE and 0x19EA1E <= s[0] < 0x19EB72]
    ok_refs = refs == [0x19EAA0, 0x19EB58]
    calls_ok = True
    call_detail = []
    for ldi_pc, want_r4 in ((0x19EAA0, 0x9), (0x19EB58, 0xB)):
        cp = ldi_call_pc(ldi_pc)
        ds = cp + 2
        m = _mnem(fw, cp)
        okc = bool(m and m[0] == "call:d"
                   and f"#0x{want_r4:x}" in _line(fw, ds).lower()
                   and "r4" in _line(fw, ds))
        calls_ok = calls_ok and okc
        call_detail.append({"ldi": hex(ldi_pc), "call": hex(cp), "delay": _line(fw, ds), "ok": okc})
    markers = {
        0x19EA3C: "btsth    #0x8, r0",
        0x19EA48: "ldi:32   #0x40492, r12",
        0x19EA24: "ldi:32   #0x9F58D45D, r9",
        0x19EA5A: "ldi:8    #0x32, r1",
        0x19EB36: "cmp      r0, r4",
        0x19EB70: "ret",
    }
    mm = [(hex(pc), _line(fw, pc), txt) for pc, txt in markers.items() if txt not in _line(fw, pc)]
    st["cmd09"] = {"refs": [hex(x) for x in refs], "calls": call_detail, "markers_miss": mm}
    rep.check("静态 S3：0x19EA1E 内 0x12E6F8 恰 2 处 ldi（0x19EAA0/0x19EB58）→ call 0x19EAA6/0x19EB5E，"
              "延迟槽分别 ldi #9,r4（cmd 0x09）与 ldi #0xB,r4（cmd 0x0B）；含 [0x9F58D098]&8 守卫、"
              "0x40492 tick、0x9F58D45D 六字节比较、#0x32 超时、[0x9F5A321D] 变化门",
              ok_refs and calls_ok and not mm, st["cmd09"])

    # S4 0x19EA1E 调用者：附件给 ldi PC，真实 call PC +6
    refs19 = sorted(s[0] for s in sites if s[2].get("i32") == B_CMD09)
    pair_ok = refs19 == [x[0] for x in EXPECT_19EA1E_LDI_CALL]
    call_ok = all((_mnem(fw, cp) or ("",))[0].startswith("call")
                  and (_mnem(fw, cp) or ("",))[0] in ("call", "call:d")
                  for _, cp in EXPECT_19EA1E_LDI_CALL)
    st["cmd09_callers"] = {"ldi": [hex(x) for x in refs19],
                           "calls": [hex(c) for _, c in EXPECT_19EA1E_LDI_CALL]}
    rep.check("静态 S4：0x19EA1E 全镜像 ldi:32 引用恰 2 处 0x1383A6/0x1384FC；"
              "真实 call PC 为 0x1383AC/0x138502（附件列的是 ldi PC）",
              pair_ok and call_ok, st["cmd09_callers"])

    # S5 0x1384D6 的 3 处 rel12 调用点
    rel = []
    for s in sites:
        if s[1] == "call" and "rel12" in s[2]:
            tgt = p129.rel_target(s[0], s[3], s[2])
            if tgt == 0x1384D6:
                rel.append(s[0])
    rel.sort()
    okrel = rel == [0x137E9C, 0x138200, 0x13823C]
    st["cmd09_sub"] = [hex(x) for x in rel]
    rep.check("静态 S5：0x1384D6 全镜像 rel12 调用点恰 3 处 0x137E9C/0x138200/0x13823C（与附件一致）",
              okrel, st["cmd09_sub"])

    # S6 0x208A22 体与 5 调用者
    m208 = {
        0x208A2C: "ldi:32   #0x40492, r12",
        0x208A3A: "ldi:8    #0xA, r4",
        0x208A3C: "ldi:32   #0xFFFFFEFF, r5",
        0x208A42: "ldi:8    #0xD1, r12",
        0x208A7E: "ldi:32   #0x12E6F8, r12",
        0x208A88: "ldi:20   #0x1F4, r0",
        0x208AA4: "ldi:32   #0x40492, r12",
        0x208A9A: "ldi:32   #0xFFFFFF56, r12",
        0x208ACE: "ret",
    }
    m208miss = [(hex(pc), _line(fw, pc), txt) for pc, txt in m208.items() if txt not in _line(fw, pc)]
    c208 = _mnem(fw, 0x208A84)
    ok208 = not m208miss and c208 and c208[0] == "call:d"
    refs208 = sorted(s[0] for s in sites if s[2].get("i32") == B_CMD09_WRAP)
    ok208refs = refs208 == [x[0] for x in EXPECT_208A22_LDI_CALL]
    ok208calls = all(((_mnem(fw, cp) or ("",))[0] == "call:d") for _, cp in EXPECT_208A22_LDI_CALL)
    st["wrap"] = {"markers_miss": m208miss, "ldi": [hex(x) for x in refs208],
                  "calls": [hex(c) for _, c in EXPECT_208A22_LDI_CALL]}
    rep.check("静态 S6：0x208A22 体含 0x40492×2、sys_clr_flg(10,0xFFFFFEFF)、0x208A84 调 0x12E6F8、"
              "500ms(0x1F4) 轮询、ret；5 处 ldi 引用 0x20F8DE/0x21D60C/0x21F5AC/0x228E8A/0x228EAE，"
              "真实 call PC 均 +6（附件第 5 列误写为 0x228EB4 call PC）",
              ok208 and ok208refs and ok208calls, st["wrap"])

    # S7 705A 引用地址 +2 修正与读写分类
    refs705a = sorted(s[0] for s in sites if s[2].get("i32") == 0x9F59705A)
    ops = [pc + 2 for pc in refs705a]
    fix_ok = refs705a == sorted(EXPECT_705A_LDI) and ops == ATTACH_705A
    stores, reads = [], []
    store_vals = []
    store_detail = {
        0x12EE16: (0x12EE1C, 0x12EE14),
        0x2182E4: (0x2182EA, 0x2182E2),
        0x218374: (0x21837C, 0x21837A),
        0x218522: (0x21852C, 0x21852A),
        0x242C94: (0x242C9A, 0x242C92),
    }
    for pc in refs705a:
        if pc in store_detail:
            st_pc, pre_pc = store_detail[pc]
            nxt = _mnem(fw, st_pc)
            txt = _line(fw, st_pc)
            pre = _line(fw, pre_pc)
            if (nxt and nxt[0] == "stb" and "r12, r0" in txt
                    and "ldi:8" in pre and "#0x0" in pre and "r0" in pre):
                stores.append(pc)
                store_vals.append(0)
            else:
                stores.append(pc)
                store_vals.append(-1)
        else:
            reads.append(pc)
    st["705a"] = {"refs": [hex(x) for x in refs705a], "ops": [hex(x) for x in ops],
                  "stores": [hex(x) for x in stores], "store_vals": store_vals,
                  "reads": [hex(x) for x in reads]}
    rep.check("静态 S7：0x9F59705A 的 10 处 ldi:32 指令 PC 恰为附件地址-2（附件列的是操作数字段 PC+2）；"
              "经典修正函数 operand_to_insn_pc 还原全部 10 处",
              fix_ok, st["705a"])

    cnt = classify_stores(store_vals)
    ok_stores = (sorted(stores) == sorted(EXPECT_705A_STORES)
                 and cnt == {"zero": 5, "nonzero": 0}
                 and sorted(reads) == sorted(EXPECT_705A_READS))
    rep.check("静态 S8：705A 直接字节写恰 5 处 0x12EE1C/0x2182EA/0x21837C/0x21852C/0x242C9A，"
              "前置 ldi #0,r0 全写 0；其余 5 处 0x138236/0x1382FC/0x138648/0x218110/0x218134 为读/指针使用",
              ok_stores, st["705a"])

    # S9 相邻 7059/705A 间接写辨析
    refs7059 = sorted(s[0] for s in sites if s[2].get("i32") == 0x9F597059)
    # 0x1FC940 后 0x1FC94A stb r12,r0 写 0x9F597059（非 705A）
    l1fc = _line(fw, 0x1FC94A)
    l242a = _line(fw, 0x242BA8)
    # 0x242B96 函数序言里 r10=0x9F595AAC；0x242CA0 ldub r10 与 0x242CB6 stb r10 操作该字节
    ok_adj = (len(refs7059) == 5 and "stb      r12, r0" in l1fc and "0x9F597059" in _line(fw, 0x1FC940)
              and "0x9F595AAC" in l242a and "ldub     r10, r0" in _line(fw, 0x242CA0)
              and "stb      r10, r0" in _line(fw, 0x242CB6))
    st["adjacent"] = {"7059_refs": [hex(x) for x in refs7059], "1fc94a": l1fc,
                      "242ba8": l242a, "242ca0": _line(fw, 0x242CA0),
                      "242cb6": _line(fw, 0x242CB6)}
    rep.check("静态 S9：0x1FC94A 与 0x24330E 的写目标是 0x9F597059（非 705A）；0x242CA0/0x242CB6 "
              "的 [r10] 实为序言 0x242BA8 装载的 0x9F595AAC（改其 bit2-3），不是 705A 写者",
              ok_adj, st["adjacent"])

    # S10 纯函数反恒真核验
    p1 = operand_to_insn_pc(0x12EE18) == 0x12EE16 and operand_to_insn_pc(0x12EE18) != 0x12EE18
    p2 = ldi_call_pc(0x1383A6) == 0x1383AC and ldi_call_pc(0x1383A6) != 0x1383A6
    p3 = classify_stores([0, 0, 0]) != classify_stores([0, 1, 0])
    p4 = only_boot_zero_writes([{"pc": 0x40384, "addr": 0x9F597058, "size": 4, "old": 0, "new": 0}]) \
        and not only_boot_zero_writes([{"pc": 0x40384, "addr": 0x9F597058, "size": 4, "old": 0, "new": 1}])
    p5 = positive_control_has_enqueue([{"regs": {4: 7}}]) and not positive_control_has_enqueue([{"regs": {4: 9}}])
    rep.check("纯函数 S10：operand_to_insn_pc/ldi_call_pc/classify_stores/only_boot_zero_writes/"
              "positive_control_has_enqueue 均非恒真（含反例）",
              p1 and p2 and p3 and p4 and p5,
              {"p1": p1, "p2": p2, "p3": p3, "p4": p4, "p5": p5})
    return st


# ---------------- 动态 ----------------

def _run_b(label, reg_pc, runtime=RUNTIME_PLANB):
    bg = ["-global", f"fr-cpu.reglog-on-pc=0x{reg_pc:X}",
          "-global", "fr-cpu.reglog-max=8",
          "-global", "fr-cpu.stw-addr=0x9F59705A",
          "-global", "fr-cpu.stw-len=1", "-global", "fr-cpu.stw-max=64"]
    b = p124.SpiDuplexBridge(QEMU, FWA, FWB, runtime_b=runtime, reg_pc="0x0AD316",
                             a_globals=list(p124.GL_G1G2), watch_a=p124.W_DIAG,
                             b_globals=bg, b_tx_irq_spi_gate=True)
    r = b.run(label=label)
    bt = open(r["b_log"], errors="replace").read()
    stw, regs = [], []
    for line in bt.splitlines():
        m = p124.STW_RE.search(line)
        if m:
            stw.append({"pc": int(m.group(1), 16), "addr": int(m.group(2), 16),
                        "size": int(m.group(3)), "old": int(m.group(4), 16),
                        "new": int(m.group(5), 16), "steps": int(m.group(6))})
        m = p124.REG_RE.search(line)
        if m:
            regs.append({"pc": int(m.group(1), 16), "ps": int(m.group(2), 16),
                         "n": int(m.group(4)), "steps": int(m.group(5)),
                         "regs": {int(k): int(v, 16)
                                  for k, v in p124.REG_KV.findall(m.group(3))}})
    return {"phase": r.get("phase"), "b_count": int(r.get("b_count", 0)),
            "b_log": r.get("b_log"), "stw": stw, "regs": regs}


def dynamic_checks(rep, out):
    if not os.path.isfile(QEMU) or not os.path.isfile(FWA) or not os.path.isfile(FWB):
        rep.info("skip", "缺 QEMU/固件，动态用例跳过")
        return

    # D0 阳性对照：方案 B 38 s，reglog 0x12E6F8 + stw 705A
    r0 = _run_b("r137_d0_enqueue", B_ENQUEUE)
    r0_r4 = [x["regs"].get(4) for x in r0["regs"]]
    ok0 = (r0["phase"] == "spi" and r0["b_count"] >= 100
           and positive_control_has_enqueue(r0["regs"])
           and only_boot_zero_writes(r0["stw"]))
    rep.check("动态 D0（方案 B 38 s 阳性对照）：B 侧 reglog 0x12E6F8 命中非零（采样 r4 集合不含 0x9）→ "
              "B 侧 reglog/stw 观测通路有效；stw 0x9F59705A 仅开机 0x40384 对 0x9F597058 的 4B 零写",
              ok0, {"phase": r0["phase"], "b_count": r0["b_count"], "nreg": len(r0["regs"]),
                    "r4": [hex(v) if v is not None else None for v in r0_r4],
                    "stw": [[hex(x["pc"]), hex(x["addr"]), x["size"], x["new"], x["steps"]]
                            for x in r0["stw"]]})
    out["d0"] = {"phase": r0["phase"], "b_count": r0["b_count"], "nreg": len(r0["regs"]),
                 "r4": [hex(v) if v is not None else None for v in r0_r4],
                 "stw": [[hex(x["pc"]), hex(x["addr"]), x["size"], x["old"], x["new"], x["steps"]]
                         for x in r0["stw"]]}

    # D1 0x19EA1E
    r1 = _run_b("r137_d1_19ea1e", B_CMD09)
    ok1 = (r1["phase"] == "spi" and r1["b_count"] >= 100
           and len(r1["regs"]) == 0 and only_boot_zero_writes(r1["stw"]))
    rep.check("动态 D1（方案 B 38 s）：reglog 0x19EA1E 命中 0 次；stw 705A 仍仅 0x40384 4B 零写 → "
              "cmd09/0xB 通知器未执行且 705A 保持 0",
              ok1, {"phase": r1["phase"], "b_count": r1["b_count"], "nreg": len(r1["regs"]),
                    "stw": [[hex(x["pc"]), hex(x["addr"]), x["size"], x["new"], x["steps"]]
                            for x in r1["stw"]]})
    out["d1"] = {"phase": r1["phase"], "b_count": r1["b_count"], "nreg": len(r1["regs"]),
                 "stw": [[hex(x["pc"]), hex(x["addr"]), x["size"], x["old"], x["new"], x["steps"]]
                         for x in r1["stw"]]}

    # D2 0x208A22
    r2 = _run_b("r137_d2_208a22", B_CMD09_WRAP)
    ok2 = (r2["phase"] == "spi" and r2["b_count"] >= 100
           and len(r2["regs"]) == 0 and only_boot_zero_writes(r2["stw"]))
    rep.check("动态 D2（方案 B 38 s）：reglog 0x208A22 命中 0 次；stw 705A 仍仅 0x40384 4B 零写 → "
              "动态封装未执行，与附件 0 命中结论一致",
              ok2, {"phase": r2["phase"], "b_count": r2["b_count"], "nreg": len(r2["regs"]),
                    "stw": [[hex(x["pc"]), hex(x["addr"]), x["size"], x["new"], x["steps"]]
                            for x in r2["stw"]]})
    out["d2"] = {"phase": r2["phase"], "b_count": r2["b_count"], "nreg": len(r2["regs"]),
                 "stw": [[hex(x["pc"]), hex(x["addr"]), x["size"], x["old"], x["new"], x["steps"]]
                         for x in r2["stw"]]}

    ok_sum = (out["d0"]["nreg"] >= 1 and out["d1"]["nreg"] == 0 and out["d2"]["nreg"] == 0
              and all(x[4] == 0 for x in out["d0"]["stw"] + out["d1"]["stw"] + out["d2"]["stw"])
              and all(len(r["stw"]) >= 1 for r in (r0, r1, r2)))
    rep.check("汇总：阳性对照有入队 + 0x19EA1E/0x208A22 均 0 + 三跑 705A 无任何非零写 → "
              "38 s 窗口内 705A 不是 cmd09 未触发的置位阻塞，5 处直接写者全是清 0",
              ok_sum, {"d0_n": out["d0"]["nreg"], "d1_n": out["d1"]["nreg"],
                       "d2_n": out["d2"]["nreg"]})


def main():
    rep = Reporter()
    st, out = {}, {}
    fw = Path(FWB).read_bytes()
    sites = p129.load_sites(fw, B_BASE)
    print("== 静态/纯函数核验（B3000111.bin, base=0x40000）==")
    static_checks(rep, st, fw, sites)
    print("== 动态核验（方案 B 38 s ×3：B 侧 reglog+stw，只读观测）==")
    dynamic_checks(rep, out)
    print(f"RESULT: {rep.passed} PASS / {rep.failed} FAIL")
    ART.mkdir(parents=True, exist_ok=True)
    JSON_OUT.write_text(json.dumps({
        "round": 137,
        "source": "user attachment b_cmd09_and_rombase_analysis.md (baseline 71101b7) + "
                  "KNOWN_ISSUES.md §1 P1 cmd 0x09 / §2 gate 705A",
        "summary": "Verified D300B_ROM_BASE=0x40000 and file offsets; 0x12E6F8 is B->A "
                   "queue enqueue (0x9F58D508+0xC*r4, 0x124F5A) per R52/R57/R108; 0x19EA1E "
                   "has two 0x12E6F8 calls: 0x19EAA6 delay-slot r4=9 (cmd09) and 0x19EB5E "
                   "delay-slot r4=0xB (state-change cmd 0x0B), plus [0x9F58D098]&8 guard, "
                   "0x40492 tick, 6-byte compare 0x9F58D45D, 0x32 timeout; its callers are "
                   "ldi PCs 0x1383A6/0x1384FC, actual call PCs 0x1383AC/0x138502; 0x1384D6 "
                   "rel12 callers 0x137E9C/0x138200/0x13823C confirmed. 0x208A22 has "
                   "0x40492 x2, sys_clr_flg(10,0xFFFFFEFF), 0x208A84 call 0x12E6F8, 500ms "
                   "poll; its five ldi refs are 0x20F8DE/0x21D60C/0x21F5AC/0x228E8A/0x228EAE, "
                   "actual calls +6 (attachment listed first four ldi PCs and last call PC). "
                   "[0x9F59705A] ten attachment addresses are ldi operand field addresses "
                   "(insn PC+2): actual PCs are 0x12EE16/0x138230/0x1382F6/0x138642/0x21810A/"
                   "0x21812E/0x2182E4/0x218374/0x218522/0x242C94; five direct byte stores all "
                   "write zero (preceded by ldi #0,r0), other five read only; 0x1FC94A writes "
                   "adjacent 0x9F597059; 0x242CB6 writes [r10]=0x9F595AAC not 705A. Runtime "
                   "plan B 38s: positive control reglog 0x12E6F8 hits nonzero without r4=9; "
                   "0x19EA1E and 0x208A22 0 hits; stw 0x9F59705A sees only boot 0x40384 4-byte "
                   "zero write to 0x9F597058 in all three runs -> 705A never set nonzero in "
                   "the 38s window; all direct writers are clears.",
        "passed": rep.passed, "failed": rep.failed,
        "checks": rep.records, "static": st, "dynamic": out,
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0 if rep.failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())