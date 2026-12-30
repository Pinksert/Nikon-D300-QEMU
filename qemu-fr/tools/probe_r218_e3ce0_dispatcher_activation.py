#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 218（P1 §1，承接 R210/R213/R215/R216）：`0xE3CE0` 描述符（tag "ES"）
分派器激活条件与 `[0x3FE66]` 索引写者闭包。

R215 定位 `0x8A62E sta_tsk(9,0x302)` 位于 handler `0x8A5CC`，唯一原始 4B 引用是
命令描述符表项 11（`0xE3CE0` tag=`0x45530001` / handler=`0x8A5CC`），但未闭合
该表项如何被分派。本轮只读取证：

  * 描述符表 `0xE3C5C` 为 53 项 × 12B（idx 0..52，末项 `0xE3ECC`，`0xE3ED8` 4B
    零终止），旧报告 `0xE3CE4` 实为 idx 11 表项（`0xE3CE0`）的 `+4` handler 字段。
  * 选择器字节 `[0x3FE66]` 全镜像仅 1 处内存读（Task2 分发器 `0x898AA`）与
    2 处 `stb` 写（`0x89AAA`/`0x89C6E`），两处写者都紧跟 `call 0x89AD2`（按
    双字节 tag 扫描 53 项表）+ `extuh r4`，即索引只能来自协议解析器查表结果。
  * Task2 入口 `0x89632` 的 `0x89646..0x89656` 门：`[0x3F5D2]&1==1` 直接跳到
    `0x8965A` 跳过两个 reader；否则 `[0x3FE6A]&6==0` 调 reader1 `0x898AA`，
    任一 bit1/bit2 置位改调 reader2 `0x898CC`。
  * 全镜像 `sys_sta_tsk(2,0)` 恰 4 处：`0x819D2`/`0x880FA`/`0x89A5C`（解析器
    `0x89A26` 匹配 "SS" 后）/`0x89BD4`（解析器 `0x89BEA`），Task2 需先被启动。
  * 精确勘误 R210/R213「`[0x3F4CA]` 全镜像 0 处固件写入」：直接 `ldi #0x3F4CA`
    寻址确无写者，但 handler `0x8A5CC` 以 `r4=0x3F4C8, r13=2` 在
    `0x8A646 stb` 写 `[0x3F4CA]=5`（分支 `0x40 <= mode <= 0x5F`）；同时 handler
    自身按三档比较读取 `[0x3F4CA]`，仅 `0x20 <= mode <= 0x3F` 走 `0x8A62E`，
    与下游 `0xAEBAA` 分派器有效索引 `mode ∈ [1,0x20]` 交集只剩 `mode==0x20`。

纯只读取证：不改 C/H/默认 env、不写自然 RAM、不伪造 IRQ/flag/parser 输入、
不宣称自然打通。运行：
    python3 -u qemu-fr/tools/probe_r218_e3ce0_dispatcher_activation.py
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
import probe_r129_step_state_machine as p129  # noqa: E402
import probe_r147_flag9_1000_cmd05_g4_81700 as p147  # noqa: E402
import probe_r154_d582_vec1d_g6_writer2 as p154  # noqa: E402
import probe_r208_frtbe_ser560_chain as p208  # noqa: E402
import probe_r213_task9_458d9_gate_closure as p213  # noqa: E402
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402

FW = REPO / "data" / "A3000111.bin"
BASE = 0x80000
ART = REPO / "results" / "analysis" / "artifacts" / "r218_e3ce0_dispatcher_activation"
OUT = ART / "r218_e3ce0_dispatcher_activation.json"

TABLE_BASE = 0xE3C5C
TABLE_STRIDE = 12
TABLE_COUNT = 53
IDX_ES = 11
ENTRY_ES = TABLE_BASE + IDX_ES * TABLE_STRIDE      # 0xE3CE0
HANDLER_ES = 0x8A5CC
ADDR_INDEX = 0x3FE66
ADDR_GATE_5D2 = 0x3F5D2
ADDR_GATE_6A = 0x3FE6A
ADDR_MODE = 0x3F4CA
TASK2_ENTRY = 0x89632
READER1 = 0x898AA
READER2 = 0x898CC
LOOKUP = 0x89AD2
PARSER1 = 0x89A26
PARSER2 = 0x89BEA
FUNC_8982C = 0x8982C
RUNTIME = 40.0
REG_MAX = 64


class Reporter:
    def __init__(self):
        self.checks = []
        self.info = []

    def check(self, name, ok, detail=""):
        ok = bool(ok)
        self.checks.append({"name": name, "ok": ok, "detail": str(detail)[:6000]})
        print("  [%s] %s%s" % ("PASS" if ok else "FAIL", name,
                              (" :: " + str(detail)[:300]) if not ok else ""), flush=True)
        return ok

    def note(self, key, detail):
        self.info.append({"key": key, "detail": str(detail)[:2000]})


def _signed8(x):
    x &= 0xFF
    return x - 0x100 if x & 0x80 else x


def _gate(byte_5d2, byte_6a):
    """按 0x89646..0x89656 精确解码：返回 skip / reader1 / reader2。"""
    if byte_5d2 & 0x01:
        return "skip"
    if byte_6a & 0x06:
        return "reader2"
    return "reader1"


def _handler_route(mode):
    """按 0x8A5DC..0x8A614 三档有符号比较：仅 0x20..0x3F 到 0x8A62E。"""
    m = _signed8(mode)
    if m <= 0x1F:
        return "task10_4"
    if m <= 0x3F:
        return "task9_302"
    return "higher"


def _downstream_idx_valid(mode):
    """按 R210 0xAEBAA：idx = (0x20 - mode) & 0xFF，有效表 idx 0..31。"""
    idx = (0x20 - (mode & 0xFF)) & 0xFF
    return idx < 0x20


def _mode_joint(mode):
    """handler 0x8A5CC 的 sta_tsk(9,0x302) 路径 ∩ 下游 0xAEBAA 有效索引。"""
    return _handler_route(mode) == "task9_302" and _downstream_idx_valid(mode)


def _addr_closure(sites, addr):
    """精确基本块地址寄存器跟踪：区分 ldi / 内存读 / 写 / 位操作。

    仅把 m in (ld,lduh,ldub) 记为内存读（历史 helper 的 startswith('ld') 会把
    ldi 误计为读，本探针不沿用该口径）。
    """
    regs = {}
    ldis, reads, writes, bitops = [], [], [], []
    for pc, m, v, sz in sites:
        if m in ("ret", "ret:d", "reti"):
            regs = {}
            continue
        if m in ("call", "call:d", "int"):
            for r in range(6):
                regs.pop(r, None)
        areg = v.get("rj") if m in ("ld", "ldub", "lduh", "st", "stb", "sth") else v.get("ri")
        if areg is not None and regs.get(areg) == addr:
            if m in ("ld", "lduh", "ldub"):
                reads.append((pc, m))
            elif m in ("st", "stb", "sth"):
                writes.append((pc, m))
            elif m in ("borl", "bandl", "btstl", "borh", "bandh", "btsth",
                       "beorl", "beorh"):
                bitops.append((pc, m, v.get("u4")))
        if m == "ldi:20" and "ri" in v:
            regs[v["ri"]] = v.get("i20")
            if v.get("i20") == addr:
                ldis.append(pc)
        elif m == "ldi:32" and "ri" in v:
            regs[v["ri"]] = v.get("i32")
        elif m == "add" and "ri" in v:
            d4 = v.get("u4", 0)
            d4 = d4 if d4 < 8 else d4 - 16
            if v["ri"] in regs:
                regs[v["ri"]] += d4
            else:
                regs.pop(v["ri"], None)
        elif m == "mov" and "ri" in v:
            if v.get("rj") in regs:
                regs[v["ri"]] = regs[v["rj"]]
            else:
                regs.pop(v["ri"], None)
        elif m not in ("borl", "bandl", "btstl", "borh", "bandh", "btsth",
                       "beorl", "beorh") and "ri" in v:
            regs.pop(v["ri"], None)
    return ldis, reads, writes, bitops


def _decoded(data, addr):
    ins = fr_dis.TABLE.decode(data, addr - BASE) if hasattr(fr_dis, "TABLE") else None
    if ins is None:
        from fr_emu import TABLE  # local import keeps top-level imports minimal
        ins = TABLE.decode(data, addr - BASE)
    return ins


def _xrefs(sites, target):
    out = []
    for pc, m, v, sz in sites:
        if fr_dis.target_of(pc, v) == target:
            out.append((pc, m, "branch"))
        elif any(isinstance(x, int) and x == target for x in v.values()):
            out.append((pc, m, "imm"))
    return out


def static_checks(rep, out):
    print("== 静态：0xE3CE0 表项 / [0x3FE66] 闭包 / Task2 门与解析器链 ==", flush=True)
    data = FW.read_bytes()
    sites = p129.load_sites(data, BASE)
    by_pc = {s[0]: s for s in sites}
    out.setdefault("static", {})

    rep.check("静态 S0：A 镜像线性解码 233072 条（与 R129/R203/R211/R213/R215 同口径）",
              len(sites) == 233072, {"n": len(sites)})

    # 1) 51 项描述符表与 idx11 "ES"
    entries = []
    for i in range(TABLE_COUNT):
        a = TABLE_BASE + i * TABLE_STRIDE
        ws = [int.from_bytes(data[a - BASE + k:a - BASE + k + 4], "big")
              for k in (0, 4, 8)]
        entries.append({"idx": i, "addr": hex(a), "word0": ws[0],
                        "tag16": (ws[0] >> 16) & 0xFFFF, "flags": ws[0] & 0xFFFF,
                        "handler": ws[1], "extra": ws[2]})
    es = entries[IDX_ES]
    nxt = int.from_bytes(data[TABLE_BASE + TABLE_COUNT * TABLE_STRIDE - BASE:
                             TABLE_BASE + TABLE_COUNT * TABLE_STRIDE - BASE + 4], "big")
    out["static"]["table"] = {"count": TABLE_COUNT, "entry11": es,
                              "entry11_handler_slot": hex(ENTRY_ES + 4),
                              "entry53": entries[TABLE_COUNT - 1],
                              "terminator_word0": hex(nxt)}
    rep.check("静态 S1：ROM 表 `0xE3C5C` 53 项×12B（idx0..52，末项 0xE3ECC，"
              "`0xE3ED8` word0=0 终止；R44 旧口径 51 项漏计 idx51/52），idx11 记录起始 "
              "`0xE3CE0`（tag 高16位 0x4553=\"ES\"、flags=1、handler 字段 `0xE3CE4`=0x8A5CC、"
              "extra=0）；R215 的 `0xE3CE4` 是 handler 槽",
              len(entries) == TABLE_COUNT
              and entries[0]["addr"] == "0xe3c5c"
              and entries[52]["addr"] == "0xe3ecc"
              and entries[52]["word0"] == 0x99010000
              and entries[52]["handler"] == 0x8B1B8
              and entries[52]["extra"] == 0x00010000
              and nxt == 0
              and es["addr"] == "0xe3ce0"
              and es["word0"] == 0x45530001
              and es["tag16"] == 0x4553 and es["flags"] == 0x0001
              and es["handler"] == HANDLER_ES and es["extra"] == 0
              and ENTRY_ES + 4 == 0xE3CE4,
              {"entry11": es, "entry53": entries[52], "next": hex(nxt)})

    # 2) 表基址直接引用仅 reader1/reader2
    base_x = _xrefs(sites, TABLE_BASE)
    out["static"]["table_base_xrefs"] = [(hex(p), m, k) for p, m, k in base_x]
    rep.check("静态 S2：表基址 `0xE3C5C` 全镜像仅 2 处立即数引用："
              "reader1 `0x898B6`（派发）与 reader2 `0x89AD8`（tag 扫描）；无其它读者",
              base_x == [(0x898B6, "ldi:20", "imm"), (0x89AD8, "ldi:20", "imm")],
              out["static"]["table_base_xrefs"])

    # 3) reader1 精确结构
    r1_lines = fr_dis.disasm_addr(data, 0x898AA, 0x898CC, BASE)
    r1_txt = "\n".join(r1_lines)
    r1_ok = (by_pc[0x898AA][1] == "ldi:20" and by_pc[0x898AA][2].get("i20") == ADDR_INDEX
             and by_pc[0x898B0][1] == "ldub"
             and by_pc[0x898B2][1] == "ldi:8" and by_pc[0x898B2][2].get("i8") == 0xC
             and by_pc[0x898B4][1] == "mul"
             and by_pc[0x898B6][1] == "ldi:20" and by_pc[0x898B6][2].get("i20") == TABLE_BASE
             and by_pc[0x898C0][1] == "lduh"
             and by_pc[0x898C4][1] == "ld"
             and by_pc[0x898C6][1] == "call" and by_pc[0x898C6][2].get("ri") == 0)
    out["static"]["reader1"] = r1_lines
    rep.check("静态 S3：reader1 `0x898AA`：`ldub [0x3FE66]`→`×0xC`→`+0xE3C5C`→"
              "`lduh` 取 word0(tag/flags)→`ld` 取 +4 handler→`call r0`（无显式范围检查）",
              r1_ok and "ldub" in r1_txt and "call     r0" in r1_txt,
              out["static"]["reader1"])

    # 4) [0x3FE66] 全镜像闭包（修正读完/写者）
    ldis, reads, writes, bitops = _addr_closure(sites, ADDR_INDEX)
    out["static"]["3fe66"] = {
        "ldi": [hex(x) for x in ldis],
        "reads": [(hex(p), m) for p, m in reads],
        "writes": [(hex(p), m) for p, m in writes],
        "bitops": [(hex(p), m, u) for p, m, u in bitops],
    }
    rep.check("静态 S4：`[0x3FE66]` 全镜像精确闭包：3 处 `ldi:20`（`0x898AA`/`0x89AA6`/"
              "`0x89C6A`）、1 处内存读 `0x898B0 ldub`、恰 2 处 `stb` 写 `0x89AAA`/`0x89C6E`、"
              "0 处位操作；无第二读者或隐式写者",
              ldis == [0x898AA, 0x89AA6, 0x89C6A]
              and reads == [(0x898B0, "ldub")]
              and writes == [(0x89AAA, "stb"), (0x89C6E, "stb")]
              and bitops == [],
              out["static"]["3fe66"])

    # 5) 两处写者紧接 lookup(0x89AD2)+extuh r4
    lk_x = _xrefs(sites, LOOKUP)
    w1 = (by_pc[0x89AA2][1] == "call:d" and fr_dis.target_of(0x89AA2, by_pc[0x89AA2][2]) == LOOKUP
          and by_pc[0x89AA4][1] == "extuh" and by_pc[0x89AA4][2].get("ri") == 4
          and by_pc[0x89AAA][2].get("ri") == 4)
    w2 = (by_pc[0x89C66][1] == "call:d" and fr_dis.target_of(0x89C66, by_pc[0x89C66][2]) == LOOKUP
          and by_pc[0x89C68][1] == "extuh" and by_pc[0x89C68][2].get("ri") == 4
          and by_pc[0x89C6E][2].get("ri") == 4)
    out["static"]["lookup_xrefs"] = [(hex(p), m, k) for p, m, k in lk_x]
    rep.check("静态 S5：reader2 `0x89AD2` 全镜像仅 2 处代码调用 —— `0x89AA2`（解析器1 "
              "`0x89A26` 内）与 `0x89C66`（解析器2 `0x89BEA` 内）；两调用后均 "
              "`extuh r4` 并把 r4 低字节 `stb` 到 `[0x3FE66]`，即索引只来自 tag 查表返回",
              lk_x == [(0x89AA2, "call:d", "branch"), (0x89C66, "call:d", "branch")]
              and w1 and w2,
              {"xrefs": out["static"]["lookup_xrefs"], "w1": w1, "w2": w2})

    # 6) Task2 入口门精确结构与纯函数
    gate_ok = (by_pc[0x89638][1] == "ldi:20" and by_pc[0x89638][2].get("i20") == ADDR_GATE_5D2
               and by_pc[0x8963C][1] == "ldi:20" and by_pc[0x8963C][2].get("i20") == ADDR_GATE_6A
               and by_pc[0x89646][1] == "btstl" and by_pc[0x89646][2].get("ri") == 8
               and by_pc[0x89646][2].get("u4") == 0x1
               and fr_dis.target_of(0x89648, by_pc[0x89648][2]) == 0x8965A
               and by_pc[0x8964A][1] == "btstl" and by_pc[0x8964A][2].get("u4") == 0x2
               and fr_dis.target_of(0x8964C, by_pc[0x8964C][2]) == 0x89656
               and by_pc[0x8964E][1] == "btstl" and by_pc[0x8964E][2].get("u4") == 0x4
               and fr_dis.target_of(0x89650, by_pc[0x89650][2]) == 0x89656
               and fr_dis.target_of(0x89652, by_pc[0x89652][2]) == READER1
               and fr_dis.target_of(0x89656, by_pc[0x89656][2]) == READER2)
    truth = [(_gate(a, b), a, b)
             for a, b in ((0, 0), (1, 0), (0, 2), (0, 4), (1, 6), (0, 6))]
    out["static"]["gate"] = {"decoded_ok": gate_ok, "truth": truth}
    rep.check("静态 S6：Task2 入口 `0x89632` 门 `0x89646..0x89656` 精确解码："
              "`[0x3F5D2].bit0=1`→`0x8965A` 跳过 reader1/reader2；否则 "
              "`[0x3FE6A].bits1|2==0`→reader1 `0x898AA`，任一置位→reader2 `0x898CC`；"
              "纯函数 6 组向量非恒真（reader1 仅 (0,0) 一组）",
              gate_ok
              and [t[0] for t in truth] == ["reader1", "skip", "reader2", "reader2",
                                            "skip", "reader2"],
              out["static"]["gate"])

    # 7) Task2 入口/解析器/任务创建点 xrefs
    x_entry = _xrefs(sites, TASK2_ENTRY)
    x_p1 = _xrefs(sites, PARSER1)
    x_p2 = _xrefs(sites, PARSER2)
    sta2 = []
    for i, (pc, m, v, sz) in enumerate(sites):
        if m == "int" and v.get("u8") == 64 and p129.svc_of_int(sites, i) == -23:
            pre = p129.ldi_pre(sites, i, 12)
            if pre.get(4) == 2:
                sta2.append((pc, pre.get(5)))
    out["static"]["xrefs"] = {
        "task2_entry": [(hex(p), m, k) for p, m, k in x_entry],
        "parser1": [(hex(p), m, k) for p, m, k in x_p1],
        "parser2": [(hex(p), m, k) for p, m, k in x_p2],
        "sta_tsk_2": [(hex(p), st) for p, st in sta2],
    }
    rep.check("静态 S7：Task2 入口 `0x89632` 0 代码/立即数引用（仅任务表）；解析器1 "
              "`0x89A26` 唯一引用 `0xAD18E ldi:20`，解析器2 `0x89BEA` 唯一引用 "
              "`0x89850 ldi:20`（位于 Task2 前置函数 `0x8982C`）；`sys_sta_tsk(2,*)` "
              "恰 4 处 `0x819D2`/`0x880FA`/`0x89A5C`（解析器1 “SS” 分支）/`0x89BD4`，"
              "stacd 全 0",
              x_entry == []
              and x_p1 == [(0xAD18E, "ldi:20", "imm")]
              and x_p2 == [(0x89850, "ldi:20", "imm")]
              and sta2 == [(0x819D2, 0), (0x880FA, 0), (0x89A5C, 0), (0x89BD4, 0)],
              out["static"]["xrefs"])

    # 8) Task2 记录与表头字段
    rec = 0xFE028
    w2 = int.from_bytes(data[rec + 8 - BASE:rec + 12 - BASE], "big")
    entry = int.from_bytes(data[rec + 20 - BASE:rec + 24 - BASE], "big")
    stack = int.from_bytes(data[rec + 24 - BASE:rec + 28 - BASE], "big")
    out["static"]["task2_record"] = {"rec": hex(rec), "word2": hex(w2),
                                     "entry": hex(entry), "stack": hex(stack)}
    rep.check("静态 S8：任务2 描述记录 `0xFE028`：word2=`0x00020004`（tid2/prio4）、"
              "入口字 `0xFE03C`=`0x89632`、栈块 `0xFE040`=`0x46404`；stacd 由 4 处 "
              "`sta_tsk(2,0)` 固定为 0",
              w2 == 0x00020004 and entry == TASK2_ENTRY and stack == 0x46404,
              out["static"]["task2_record"])

    # 9) handler 0x8A5CC 读取/写 [0x3F4CA] 精确结构，纠正 R210/R213
    h_lines = fr_dis.disasm_addr(data, HANDLER_ES, 0x8A6A0, BASE)
    h_txt = "\n".join(h_lines)
    h_ok = (by_pc[0x8A5D6][1] == "ldi:20" and by_pc[0x8A5D6][2].get("i20") == 0x3F4C8
            and by_pc[0x8A5DA][1] == "ldi:8" and by_pc[0x8A5DA][2].get("i8") == 2
            and by_pc[0x8A5DC][1] == "ldub"
            and by_pc[0x8A60C][1] == "ldi:8" and by_pc[0x8A60C][2].get("i8") == 2
            and by_pc[0x8A60E][1] == "ldub"
            and by_pc[0x8A624][1] == "ldi:8" and by_pc[0x8A624][2].get("i8") == 9
            and by_pc[0x8A626][1] == "ldi:20" and by_pc[0x8A626][2].get("i20") == 0x302
            and fr_dis.target_of(0x8A62E, by_pc[0x8A62E][2]) is None
            and p129.svc_of_int(sites, next(i for i, s in enumerate(sites) if s[0] == 0x8A62E)) == -23
            and by_pc[0x8A646][1] == "stb" and by_pc[0x8A646][2].get("rj") == 4
            and by_pc[0x8A646][2].get("ri") == 0
            and by_pc[0x8A63E][1] == "cmp"
            and fr_dis.target_of(0x8A640, by_pc[0x8A640][2]) == 0x8A666)
    route = [(m, _handler_route(m)) for m in (0x00, 0x1F, 0x20, 0x3F, 0x40, 0x5F, 0x60, 0xFF)]
    joint_true = [m for m in range(256) if _mode_joint(m)]
    out["static"]["handler_3f4ca"] = {"lines": h_lines, "route": route,
                                      "joint_true": [hex(x) for x in joint_true]}
    rep.check("静态 S9：handler `0x8A5CC` 经派生地址 `[0x3F4C8+2]` 读/写 `[0x3F4CA]`："
              "三档有符号比较 `<=0x1F`→sta_tsk(10,4)、`0x20..0x3F`→`0x8A62E sta_tsk(9,0x302)`、"
              "`>=0x40`→另一路；其中 `0x8A646 stb` 在 `0x40..0x5F` 分支把 `[0x3F4CA]` 写 5，"
              "**勘误 R210/R213 的「0 处固件写入 / 纯外部模式字节」**（直接 `ldi #0x3F4CA` 口径确无写者）",
              h_ok and route[2] == (0x20, "task9_302") and route[3] == (0x3F, "task9_302")
              and route[1] == (0x1F, "task10_4") and route[4] == (0x40, "higher")
              and "stb" in h_txt and "0x3F4C8" in h_txt,
              out["static"]["handler_3f4ca"])

    # 10) 交集：mode==0x20 同时满足 handler 与下游 0xAEBAA
    rep.check("静态 S10：纯函数交集（非恒真）——handler `0x8A5CC` 的 `sta_tsk(9,0x302)` "
              "要求 `0x20<=mode<=0x3F`，下游 `0xAEBAA` 32 项表有效索引要求 "
              "`idx=(0x20-mode)&0xFF < 0x20`（即 `1<=mode<=0x20`），256 值中交集唯一 "
              "`mode==0x20`（此时 idx=0）",
              joint_true == [0x20]
              and _downstream_idx_valid(0x20) and not _downstream_idx_valid(0x00)
              and not _downstream_idx_valid(0x21)
              and _mode_joint(0x20) and not _mode_joint(0x1F) and not _mode_joint(0x21),
              {"joint_true": [hex(x) for x in joint_true],
               "idx_0x20": hex((0x20 - 0x20) & 0xFF),
               "idx_0x1f": hex((0x20 - 0x1F) & 0xFF)})

    # 11) 复核直接 0x3F4CA 地址闭包（说明旧口径遗漏派生写）
    direct_x = [(hex(s[0]), s[1]) for s in sites
                if any(isinstance(x, int) and x == ADDR_MODE for x in s[2].values())]
    out["static"]["direct_mode_refs"] = direct_x
    rep.check("静态 S11：直接 `ldi:20 #0x3F4CA` 寻址仍无 `st*`/位写成对出现；"
              "0x8A646 的写入使用 `0x3F4C8` 基址 + `r13=2`，因此旧「按地址字面量闭包」"
              "会漏记该固件写者，但不否定 R213 列出的 6 个直接消费者语义",
              len(direct_x) >= 7
              and all(m in ("ldi:20", "ldub", "ld", "lduh", "cmp", "ldi:8")
                      for _, m in direct_x),
              {"direct_refs_n": len(direct_x), "sample": direct_x[:24]})


def _run(label, runtime, reg_pcs, frt=True, ser560=True):
    wb = dict(p147.ZERO_W_B)
    wb.pop("D300_TIMER_TICK", None)
    wb.pop("D300_CF", None)
    wb["D300_B_TICK48"] = "1"
    wa = dict(p147.ZERO_W_A)
    wa.update({"D300_A_D582": "1", "D300_A_DMA208": "1",
               "D300_A_DMA208_DELAY_US": "20000"})
    if frt:
        wa.update({"D300_A_FRT_BE": "1", "D300_A_FRT_BE_LOG": "1",
                   "D300_A_FRT_BE_PERIOD_US": "1000"})
    if ser560:
        wa.update({"D300_A_SER560": "1", "D300_A_SER560_LOG": "1",
                   "D300_A_SER560_DELAY_US": "200"})
    ag = p208._clean_globals(reg_pcs[0])
    for j, pc in enumerate(reg_pcs):
        key = "reglog-on-pc" if j == 0 else "reglog-on-pc%d" % (j + 1)
        ag += ["-global", "fr-cpu.%s=0x%X" % (key, pc)]
    ag += ["-global", "fr-cpu.reglog-max=%d" % REG_MAX]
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
    evs = p213._reg_events(lines)
    return {"label": label, "phase": r.get("phase"), "error": r.get("error"),
            "b_count": r.get("b_count"),
            "frt_irq": [ln for ln in lines if "FR-A-FRTBE: vec" in ln][:3],
            "reg_pcs": [hex(p) for p in reg_pcs],
            "reg_counts": {hex(p): sum(1 for e in evs if e["pc"] == p) for p in reg_pcs},
            "reg_sample": [{"pc": hex(e["pc"]), "steps": e["steps"],
                            "regs": {hex(k): hex(v) if v is not None else None
                                     for k, v in e["regs"].items() if v is not None}}
                           for e in evs[:8]]}


def dynamic_checks(rep, out):
    print("== 动态 40 s × 5 + 5 s 默认关（纯底座，无 g4b 注入）==", flush=True)
    cases = [
        ("r218_task2", RUNTIME, (TASK2_ENTRY, 0x89652, 0x89656), True, True),
        ("r218_parser", RUNTIME, (PARSER1, PARSER2, LOOKUP), True, True),
        ("r218_writer", RUNTIME, (0x89AAA, 0x89C6E, HANDLER_ES), True, True),
        ("r218_create", RUNTIME, (0x819D2, 0x880FA, 0x89A5C), True, True),
        ("r218_ese", RUNTIME, (0x89BD4, 0x8A646, 0x8A62E), True, True),
        ("r218_off", 5.0, (TASK2_ENTRY, 0x89A5C, HANDLER_ES), False, False),
    ]
    with ThreadPoolExecutor(max_workers=6) as ex:
        runs = list(ex.map(lambda c: _run(*c), cases))
    t2, parser, writer, create, ese, off = runs
    out["runs"] = runs

    rep.check("动态 D1：6 组全部 phase=spi / error=None，b_count>50，40 s 五组自然触发 FRT_BE vec 0x3E",
              all(r["phase"] == "spi" and r["error"] is None for r in runs)
              and all((r["b_count"] or 0) > 50 for r in runs)
              and all(len(r["frt_irq"]) >= 1 for r in runs[:5]),
              [{"label": r["label"], "phase": r["phase"], "error": r["error"],
                "b_count": r["b_count"], "frt_irq": r["frt_irq"]} for r in runs])

    # 记录纯底座自然命中（预期全 0；若自然命中则记录其样本而非伪造）
    all_counts = {r["label"]: r["reg_counts"] for r in runs}
    rep.note("natural_counts", json.dumps(all_counts, ensure_ascii=False))
    rep.check("动态 D2：Task2 入口 `0x89632`、门后 reader1 调用 `0x89652`、alternate "
              "`0x89656` 在 40 s 与 5 s 默认关均 0 命中（Task2 未自然调度）",
              all(v == 0 for v in t2["reg_counts"].values())
              and all(v == 0 for v in off["reg_counts"].values()),
              {"task2": t2["reg_counts"], "off": off["reg_counts"]})

    rep.check("动态 D3：解析器1 `0x89A26`、解析器2 `0x89BEA`、tag 查表 `0x89AD2` 全 0 命中",
              all(v == 0 for v in parser["reg_counts"].values()),
              parser["reg_counts"])

    rep.check("动态 D4：`[0x3FE66]` 两处写者前驱 `0x89AAA`/`0x89C6E` 与 ES handler "
              "`0x8A5CC` 全 0 命中（索引从未被自然置成 11，handler 未进入）",
              all(v == 0 for v in writer["reg_counts"].values()),
              writer["reg_counts"])

    rep.check("动态 D5：4 处 `sta_tsk(2,0)` 站点 `0x819D2`/`0x880FA`/`0x89A5C`/`0x89BD4` "
              "全 0 命中；`0x8A646`（写 mode=5）与 `0x8A62E sta_tsk(9,0x302)` 亦 0 命中"
              "（Task2 从未启动，与 R215 的 0x8A62E 0 命中一致）",
              all(v == 0 for v in create["reg_counts"].values())
              and all(v == 0 for v in ese["reg_counts"].values()),
              {"create": create["reg_counts"], "ese": ese["reg_counts"]})

    rep.note("boundary", "纯只读取证：Task2/解析器/索引写者/handler 在纯底座 40 s 全 0；"
                         "未伪造 sta_tsk/parser 输入；已证 [0x3F4CA] 存在派生固件写者 "
                         "0x8A646 且 0x20 为 handler 与下游 0xAEBAA 唯一交集 mode，P1 仍 OPEN。")


def main():
    rep = Reporter()
    out = {"round": 218,
           "base": "clean (no g4b inject) + D300_A_D582 + D300_A_DMA208 + D300_B_TICK48 + D300_A_FRT_BE + D300_A_SER560",
           "note": "纯只读取证；非自然打通"}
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
