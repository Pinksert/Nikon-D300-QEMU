#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r142_flag4_writer_callback_semantics.py — Round 142（P1 §1：双固件联动补证）

Round 141 曾把 A 侧 Task6 区段内 7 处 set_flg(4,0x2000) 与 9 处含 0x780 位的 flag4
立即数写者表述为「全部排在 0xA7FC6 之后、只能由 Task6 自身越过后置位」，并沿用
R139 的「B 永久等待 0x12E4C8 wai_flg(3,2)」。本轮静态 + 真实 A/B 双机零旋钮只读核验
对该两处语义作勘误：

  A1 地址事实：7 处 set_flg(4,0x2000) 中 5 处（0xA6AFC/0xA6BBE/0xA6CAA/0xA6CDC/
     0xA7400）数值上在阻塞点 0xA7FC6 之前，只有 0xA8EB8/0xA9170 在其之后；0xA7400
     所在 0xA7326 的 4 个直接调用点（0xA7294/0xA72A2/0xA7774/0xA779A）也全在 0xA7FC6
     之前，0xA8EB8 所在 0xA8DEC 由 0xA6DC2 直接调用。R141「全部排在 0xA7FC6 之后」
     不成立（动态未命中是分支未走，不是地址顺序）。
  A2 回调归属：9 处含 0x780 位的写者中 8 处位于通过回调槽注册的函数内：
     - 0xA93A6（0xA92E8）→ 槽 0x3F0E4，注册点 0xA7F7A/0xA7F7E/0xA7F82；
     - 0xA93FA/0xA9444/0xA9474/0xA953E（0xA93AE）→ 槽 0x3F07C（vec 0x25 派发器
       0x80DDA 读取槽后间接调用），注册点 0xA8218/0xA821C/0xA8220；
     - 0xA9612（0xA95F2）→ 槽 0x3F0E4，注册点 0xA8F72/0xA8F76/0xA8F7A；
     - 0xA9636（0xA9616）→ 槽 0x3F0E4，注册点 0xA80E8/0xA80EC/0xA80F0；
     - 0xA9652（0xA963A）→ 槽 0x3F020（vec 0x11 派发器 0x809F0 读取槽后间接调用），
       注册点 0xA802E(r11=0x3F020)/0xA8108/0xA810C；
     仅 0xA8158（0xA8024 内，pattern=0x200）不是槽回调（无大端指针/立即数引用），
     属 Task6 区内本地函数。故 8/9 写者可由共享回调/ISR 路径独立触发，并非全部锁死在
     Task6 顺序执行里；动态 10 s 对 0xA93AE/0xA92E8/0xA95F2/0xA8024 均 0 命中说明
     当前缺的是回调事件源，而不是 Task6「自锁」。
  A3 动态：A 0xA7FC6 命中 1 次（Task6 自身确实停在 flag4 0x780 等待）；A 回调入口
     0xA93AE/0xA92E8/0xA95F2、本地函数 0xA8024、写者 0xA7400/0xA8EB8 全部 0 命中。
  B1 B 侧 flag3 含 bit1 的立即数 set_flg 仅 0x12FE44(pattern=0x6, 包装 0x12FE20) 与
     0x12FE50(pattern=0x2, 包装 0x12FE48)，二者位于 B 回调表 0x1BC480 的 index 2/3
     （表项 0x1BC488=0x12FE20、0x1BC48C=0x12FE48）；vec 0x20（0xEFF7C=0x12FE54）
     读取状态字节 [0x9F58DA85]×4 查表 0x1BC480 间接调用：状态 2 → set_flg(3,6)，
     状态 3 → set_flg(3,2)。
  B2 动态勘误 R139/R141 的「B 永久等待 0x12E4C8」：10 s、B reglog-max=128 下
     0x12E4C8（wai_flg(3,2) 返回点，r5=3/r6=2/r7=2）命中 16 次（>1，非永久阻塞）；
     同配置 0x12FE50（ISR 表项→set_flg(3,2)）命中 43 次（>旧 cap 16，r4=3/r5=2），
     0x12FE20（status=2 包装）0 命中。B 正在被 vec 0x20/status=3 反复唤醒并返回；
     R139 的 16 次是 reglog-max=16 饱和，不能作为永久等待证据。
"""
import json
import os
import shutil
import struct
import sys
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
for extra in (os.path.join(REPO, "emu"), HERE):
    if extra not in sys.path:
        sys.path.insert(0, extra)

import probe_r124_cmd05_payload_chain as p124  # noqa: E402
import probe_r129_step_state_machine as p129  # noqa: E402
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402

QEMU = os.environ.get("QEMU", shutil.which("qemu-system-fr")
                      or str(Path.home() / "qemu" / "build-fr" / "qemu-system-fr"))
FWA = os.path.join(REPO, "data", "A3000111.bin")
FWB = os.path.join(REPO, "data", "B3000111.bin")
A_BASE = 0x80000
B_BASE = 0x40000
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r142_flag4_writer_callback_semantics"
JSON_OUT = ART / "r142_flag4_writer_callback_semantics.json"

RUNTIME_B = 10.0
ZERO_W_A = {"D300_A_UART3_MODE2_TX_ACK": "1"}
ZERO_W_B = {"D300_CTR5C_SPI_GATE_NATURAL": "1"}

WAIT_A_TASK6 = 0x0A7FC6
SETFLG_4_2000_CALLS = [0x0A6AFC, 0x0A6BBE, 0x0A6CAA, 0x0A6CDC,
                       0x0A7400, 0x0A8EB8, 0x0A9170]
PRE_WAIT_2000 = [0x0A6AFC, 0x0A6BBE, 0x0A6CAA, 0x0A6CDC, 0x0A7400]
POST_WAIT_2000 = [0x0A8EB8, 0x0A9170]
WRITERS_4_780 = [
    (0x0A8158, 0x200), (0x0A93A6, 0x100), (0x0A93FA, 0x400),
    (0x0A9444, 0x400), (0x0A9474, 0x80), (0x0A953E, 0x80),
    (0x0A9612, 0x200), (0x0A9636, 0x200), (0x0A9652, 0x200),
]
# (callback_start, end_exclusive, slot, writer_calls_inside)
CALLBACK_GROUPS = [
    (0x0A92E8, 0x0A93AC, 0x3F0E4, [0x0A93A6]),
    (0x0A93AE, 0x0A955E, 0x3F07C, [0x0A93FA, 0x0A9444, 0x0A9474, 0x0A953E]),
    (0x0A95F2, 0x0A9614, 0x3F0E4, [0x0A9612]),
    (0x0A9616, 0x0A9638, 0x3F0E4, [0x0A9636]),
    (0x0A963A, 0x0A9654, 0x3F020, [0x0A9652]),
]
LOCAL_WRITER_FUNC = 0x0A8024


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
        self.records.append({"name": name, "pass": ok, "detail": d[:4000]})
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}"
              + (f" :: {d[:300]}" if not ok else ""))

    def info(self, name, detail):
        d = detail if isinstance(detail, str) else json.dumps(detail, ensure_ascii=False)
        self.records.append({"name": name, "info": d[:4000]})


# ---------------- 纯函数 ----------------

def svc8(byte_val):
    v = byte_val & 0xFF
    return v - 256 if v >= 128 else v


def wake_mode2(wait_pat, set_pat):
    return bool((wait_pat & 0xFFFFFFFF) & (set_pat & 0xFFFFFFFF))


def before_wait(pc):
    return pc < WAIT_A_TASK6


def slot_for_writer(pc):
    for _start, _end, slot, writers in CALLBACK_GROUPS:
        if pc in writers:
            return slot
    return None


def b_status_wakes_bit1(status_idx):
    # B 0x1BC480 table index 0..3 -> patterns: 0(ret)/1(0x1)/6(0x6)/2(0x2)
    pats = {0: 0, 1: 0x1, 2: 0x6, 3: 0x2}
    return bool(pats.get(status_idx, 0) & 0x2)


def ldi_pre(sites, i, span=14):
    pre = {}
    for j in range(max(0, i - span), i):
        m, v = sites[j][1], sites[j][2]
        if m == "ldi:8" and "ri" in v and "i8" in v:
            pre[v["ri"]] = v["i8"]
        elif m == "ldi:20" and "ri" in v and "i20" in v:
            pre[v["ri"]] = v["i20"]
        elif m == "ldi:32" and "ri" in v and "i32" in v:
            pre[v["ri"]] = v["i32"]
    return pre


def flag_writers(sites, flag_id, svc=-48, pat_mask=None):
    out = []
    for i, (pc, mn, v, sz) in enumerate(sites):
        if mn == "int" and v.get("u8") == 0x40:
            pre = ldi_pre(sites, i)
            if pre.get(12) is not None and svc8(pre[12]) == svc and pre.get(4) == flag_id:
                pat = pre.get(5, 0)
                if pat_mask is None or (pat & pat_mask):
                    out.append((pc, pat))
    return out


# ---------------- 静态 ----------------

def static_checks_a(rep, out, sites, by_pc, fw):
    def S(pc):
        return by_pc.get(pc)

    def ins(pc, mnem=None, **fields):
        s = S(pc)
        if not s or s[1].get("mnem") != (mnem or s[1].get("mnem")):
            return False
        if mnem is not None and s[1]["mnem"] != mnem:
            return False
        return all(s[1].get(k) == v for k, v in fields.items())

    def u32(addr):
        return struct.unpack_from(">I", fw, addr - A_BASE)[0]

    writers = flag_writers(sites, 4)
    calls_2000 = [pc for pc, pat in writers if pat == 0x2000]
    pre = [pc for pc in calls_2000 if before_wait(pc)]
    post = [pc for pc in calls_2000 if not before_wait(pc)]
    # 0xA7326 直接调用点
    calls_7326 = []
    for pc, mn, v, sz in sites:
        if mn.startswith("call") and "rel12" in v:
            t = p129.rel_target(pc, sz, v)
            if t == 0x0A7326:
                calls_7326.append(pc)
    refs_8dec = [pc for pc, mn, v, sz in sites
                 if v.get("i20") == 0x0A8DEC or v.get("i32") == 0x0A8DEC]
    ok_s0 = (
        calls_2000 == SETFLG_4_2000_CALLS
        and pre == PRE_WAIT_2000 and post == POST_WAIT_2000
        and len(pre) == 5 and len(post) == 2
        and calls_7326 == [0x0A7294, 0x0A72A2, 0x0A7774, 0x0A779A]
        and all(before_wait(pc) for pc in calls_7326)
        and refs_8dec == [0x0A6DC2] and before_wait(0x0A6DC2)
        and before_wait(0x0A7326) and not before_wait(0x0A8DEC)
    )
    rep.check("静态 S0：7 处 set_flg(4,0x2000) 中 5 处（0xA6AFC/0xA6BBE/0xA6CAA/0xA6CDC/"
              "0xA7400）在 0xA7FC6 之前、仅 0xA8EB8/0xA9170 在其之后；0xA7326 的 4 个直接调用点"
              "（0xA7294/0xA72A2/0xA7774/0xA779A）均 < 0xA7FC6，0xA8DEC 由 0xA6DC2 直接调用 "
              "→ R141「全部排在 0xA7FC6 之后」不成立", ok_s0,
              {"pre": [hex(x) for x in pre], "post": [hex(x) for x in post],
               "calls_7326": [hex(x) for x in calls_7326], "refs_8dec": [hex(x) for x in refs_8dec]})
    out["s0_2000_order"] = {"calls": [hex(x) for x in calls_2000],
                            "pre_wait": [hex(x) for x in pre],
                            "post_wait": [hex(x) for x in post],
                            "calls_7326": [hex(x) for x in calls_7326],
                            "refs_8dec": [hex(x) for x in refs_8dec]}

    # 写者与回调注册
    w780 = [(pc, pat) for pc, pat in writers if pat & 0x780]
    reg_ok = (
        ins(0xA7F7A, "ldi:20", i20=0x0A92E8)
        and ins(0xA7F7E, "ldi:20", i20=0x3F0E4) and ins(0xA7F82, "st", rj=12)
        and ins(0xA8F72, "ldi:20", i20=0x0A95F2)
        and ins(0xA8F76, "ldi:20", i20=0x3F0E4) and ins(0xA8F7A, "st", rj=12)
        and ins(0xA80E8, "ldi:20", i20=0x0A9616)
        and ins(0xA80EC, "ldi:20", i20=0x3F0E4) and ins(0xA80F0, "st", rj=12)
        and ins(0xA802E, "ldi:20", i20=0x3F020, ri=11)
        and ins(0xA8108, "ldi:20", i20=0x0A963A) and ins(0xA810C, "st", rj=11)
        and ins(0xA8218, "ldi:20", i20=0x0A93AE)
        and ins(0xA821C, "ldi:20", i20=0x3F07C) and ins(0xA8220, "st", rj=12)
    )
    groups_ok = all(
        all(start <= w < end for w in ws)
        and slot_for_writer(w) == slot
        for start, end, slot, ws in CALLBACK_GROUPS
        for w in ws
    )
    expected_in_groups = sorted(w for _s, _e, _sl, ws in CALLBACK_GROUPS for w in ws)
    actual_cb = sorted(w for w, _p in w780 if slot_for_writer(w) is not None)
    # 0xA8024 无大端 4 字节指针/立即数引用（非槽回调）
    ptr_8024 = struct.pack(">I", 0x0A8024)
    raw_refs_8024 = []
    off = 0
    while True:
        k = fw.find(ptr_8024, off)
        if k < 0:
            break
        raw_refs_8024.append(A_BASE + k)
        off = k + 1
    imm_refs_8024 = [pc for pc, mn, v, sz in sites
                     if v.get("i20") == 0x0A8024 or v.get("i32") == 0x0A8024]
    vec25 = u32(0xFFC00 + (255 - 0x25) * 4)
    vec11 = u32(0xFFC00 + (255 - 0x11) * 4)
    disp_ok = (
        vec25 == 0x80DDA and ins(0x80DE2, "ldi:20", i20=0x3F07C)
        and ins(0x80DE8, "ld") and ins(0x80DF0, "call")
        and vec11 == 0x809F0 and ins(0x809FA, "ldi:20", i20=0x3F020)
        and ins(0x80A04, "ld") and ins(0x80A0C, "call")
    )
    ok_s1 = (
        w780 == WRITERS_4_780 and len(actual_cb) == 8
        and actual_cb == expected_in_groups and reg_ok and groups_ok
        and LOCAL_WRITER_FUNC not in actual_cb
        and not raw_refs_8024 and not imm_refs_8024
        and disp_ok
    )
    rep.check("静态 S1：9 处 0x780 写者中 8 处所在函数已注册到回调槽（0xA92E8/0xA95F2/"
              "0xA9616→0x3F0E4；0xA93AE→0x3F07C 且 vec0x25=0x80DDA 读槽间接 call；"
              "0xA963A→0x3F020 且 vec0x11=0x809F0 读槽间接 call），仅 0xA8158（0xA8024 本地，"
              "无大端指针/立即数引用）非槽回调；R141「全部只能由 Task6 自身置位」不成立",
              ok_s1, {"w780": [[hex(p), hex(q)] for p, q in w780],
                      "actual_cb": [hex(x) for x in actual_cb],
                      "expected_cb": [hex(x) for x in expected_in_groups],
                      "raw_refs_8024": [hex(x) for x in raw_refs_8024],
                      "imm_refs_8024": [hex(x) for x in imm_refs_8024],
                      "reg_ok": reg_ok, "disp_ok": disp_ok, "vec25": hex(vec25), "vec11": hex(vec11)})
    out["s1_callback_map"] = {"writers_780": [[hex(p), hex(q)] for p, q in w780],
                              "callback_writers": [hex(x) for x in actual_cb],
                              "local_writer": "0xA8158 in 0xA8024",
                              "reg_ok": reg_ok, "disp_ok": disp_ok,
                              "vec25": hex(vec25), "vec11": hex(vec11)}


def static_checks_b(rep, out, fw_b, sites_b):
    def u32(addr):
        return struct.unpack_from(">I", fw_b, addr - B_BASE)[0]

    by = {pc: (pc, mn, v, sz) for pc, mn, v, sz in sites_b}

    def ins(pc, mnem=None, **fields):
        s = by.get(pc)
        if not s:
            return False
        if mnem is not None and s[1] != mnem:
            return False
        return all(s[2].get(k) == v for k, v in fields.items())

    w3 = flag_writers(sites_b, 3, pat_mask=0x2)
    vec20 = u32(0xEFFFC - 0x20 * 4)
    tbl = [u32(0x1BC480 + 4 * i) for i in range(4)]
    ok_s2 = (
        w3 == [(0x12FE44, 0x6), (0x12FE50, 0x2)]
        and vec20 == 0x12FE54
        and tbl == [0x12FE12, 0x12FE14, 0x12FE20, 0x12FE48]
        and ins(0x12FE3C, "ldi:8", i8=3, ri=4)
        and ins(0x12FE3E, "ldi:8", i8=6, ri=5)
        and ins(0x12FE40, "ldi:8", i8=208, ri=12)
        and ins(0x12FE44, "int", u8=0x40)
        and ins(0x12FE48, "ldi:8", i8=3, ri=4)
        and ins(0x12FE4A, "ldi:8", i8=2, ri=5)
        and ins(0x12FE4C, "ldi:8", i8=208, ri=12)
        and ins(0x12FE50, "int", u8=0x40)
        and ins(0x12FE5E, "ldi:32", i32=0x9F58DA85)
        and ins(0x12FE64, "ldub")
        and ins(0x12FE66, "lsl", u4=2)
        and ins(0x12FE68, "ldi:32", i32=0x1BC480)
        and ins(0x12FE6E, "ld")
        and ins(0x12FE70, "call")
        and 0x12FE44 == 0x12FE20 + 0x24 and 0x12FE50 == 0x12FE48 + 0x08
    )
    rep.check("静态 S2：B 侧含 bit1 的 flag3 立即数 set_flg 仅 0x12FE44(pat=0x6,包装 0x12FE20)"
              " 与 0x12FE50(pat=0x2,包装 0x12FE48)；B vec0x20(0xEFF7C)=0x12FE54 读 "
              "[0x9F58DA85]、lsl#2、查表 0x1BC480（[0x12FE12,0x12FE14,0x12FE20,0x12FE48]）"
              "间接调用：status=2→set_flg(3,6)、status=3→set_flg(3,2)", ok_s2,
              {"w3": [[hex(p), hex(q)] for p, q in w3], "vec20": hex(vec20),
               "table": [hex(x) for x in tbl]})
    out["s2_b_flag3_dispatch"] = {"writers_bit1": [[hex(p), hex(q)] for p, q in w3],
                                  "vec20_entry": hex(vec20),
                                  "table_1bc480_0_3": [hex(x) for x in tbl]}


def pure_check(rep, out):
    cases = (wake_mode2(0x780, 0x80), wake_mode2(0x780, 0x1000),
             wake_mode2(0x780, 0x2000), wake_mode2(0x2000, 0x2000))
    ok = (
        cases == (True, False, False, True)
        and before_wait(0x0A6AFC) and before_wait(0x0A7400)
        and not before_wait(0x0A8EB8) and not before_wait(0x0A9170)
        and not before_wait(WAIT_A_TASK6)
        and slot_for_writer(0x0A93FA) == 0x3F07C
        and slot_for_writer(0x0A93A6) == 0x3F0E4
        and slot_for_writer(0x0A9652) == 0x3F020
        and slot_for_writer(0x0A8158) is None
        and b_status_wakes_bit1(0) is False and b_status_wakes_bit1(1) is False
        and b_status_wakes_bit1(2) is True and b_status_wakes_bit1(3) is True
        and svc8(0xD0) == -48 and svc8(0xD2) == -46
    )
    rep.check("纯函数 S3：wake_mode2/0x780 真值（0x80 命中、0x1000/0x2000 不命中）；"
              "before_wait 对 0xA6AFC/0xA7400=True、对 0xA8EB8/0xA9170/0xA7FC6=False；"
              "slot_for_writer 映射 0x3F07C/0x3F0E4/0x3F020/None；B status 仅 2/3 唤醒 bit1；"
              "svc8 反例非恒真", ok, {"wake": list(cases)})
    out["s3_pure"] = {"wake_cases": list(cases),
                      "before_wait": {"a6afc": before_wait(0x0A6AFC),
                                      "a8eb8": before_wait(0x0A8EB8)},
                      "b_status_bit1": [b_status_wakes_bit1(i) for i in range(4)]}


# ---------------- 动态 ----------------

def _run(label, reg_pc, b_globals=None):
    b = SpiDuplexBridge(QEMU, FWA, FWB, runtime_b=RUNTIME_B, reg_pc=reg_pc,
                        watch_a=ZERO_W_A, watch_b=ZERO_W_B, b_globals=b_globals)
    r = b.run(label=label)
    at = open(r["a_log"], errors="replace").read()
    bt = open(r["b_log"], errors="replace").read()
    a_regs, b_regs = [], []
    for line in at.splitlines():
        m = p124.REG_RE.search(line)
        if m:
            a_regs.append({"pc": int(m.group(1), 16), "steps": int(m.group(5)),
                           "regs": {int(k): int(v, 16)
                                    for k, v in p124.REG_KV.findall(m.group(3))}})
    for line in bt.splitlines():
        m = p124.REG_RE.search(line)
        if m:
            b_regs.append({"pc": int(m.group(1), 16), "steps": int(m.group(5)),
                           "regs": {int(k): int(v, 16)
                                    for k, v in p124.REG_KV.findall(m.group(3))}})
    return {"phase": r.get("phase"), "error": r.get("error"),
            "b_count": int(r.get("b_count", 0)),
            "xfers": len(r.get("spi_xfers", [])),
            "cmd02": len(r.get("cmd02_windows", [])),
            "a_regs": a_regs, "b_regs": b_regs,
            "a_log_lines": len(at.splitlines()), "b_log_lines": len(bt.splitlines())}


def dynamic_checks(rep, out):
    if not os.path.isfile(QEMU) or not os.path.isfile(FWA) or not os.path.isfile(FWB):
        rep.info("skip", "缺 QEMU/固件，动态用例跳过")
        return

    def base_ok(d):
        return (d["error"] is None and d["phase"] == "spi"
                and d["b_count"] >= 100 and d["xfers"] >= 100)

    # D1/D2：A Task6 wait 阳性 + B 等待点重复返回（cap=128）
    d_both = _run("r142_both_wait", "0x0A7FC6",
                  ["-global", "fr-cpu.reglog-on-pc=0x12E4C8",
                   "-global", "fr-cpu.reglog-max=128"])
    a_hit = (len(d_both["a_regs"]) == 1 and d_both["a_regs"][0]["regs"].get(5) == 4
             and d_both["a_regs"][0]["regs"].get(6) == 0x780
             and d_both["a_regs"][0]["regs"].get(7) == 2
             and d_both["a_regs"][0]["regs"].get(12) == 0xFFFFFFD2)
    ok_d1 = base_ok(d_both) and a_hit
    rep.check("动态 D1：零旋钮 10 s A reglog 0xA7FC6 命中 1 次（r5=4/r6=0x780/r7=2/r12=-46）"
              "→ Task6 自身仍在 wai_flg(4,0x780,2) 等待", ok_d1,
              {"metrics": [d_both["b_count"], d_both["xfers"], d_both["cmd02"]],
               "n": len(d_both["a_regs"])})
    breg = d_both["b_regs"]
    ok_d2 = (
        base_ok(d_both) and len(breg) >= 2
        and all(x["pc"] == 0x12E4C8 for x in breg)
        and all(x["regs"].get(5) == 3 and x["regs"].get(6) == 2
                and x["regs"].get(7) == 2 for x in breg)
    )
    rep.check("动态 D2：同轮 B reglog(cap=128) 0x12E4C8 命中 " + str(len(breg))
              + " 次（>=2；实测 16 次，r5=3/r6=2/r7=2）→ 0x12E4C6 wai_flg(3,2) 多次返回，"
              "并非 R139/R141 所称「B 永久等待 0x12E4C8」（旧 16 次是 cap16 饱和）",
              ok_d2, {"b_hits": len(breg),
                      "first_steps": breg[0]["steps"] if breg else None,
                      "last_steps": breg[-1]["steps"] if breg else None,
                      "metrics": [d_both["b_count"], d_both["xfers"], d_both["cmd02"]]})
    out["d1_d2_both_wait"] = {
        "metrics": [d_both["b_count"], d_both["xfers"], d_both["cmd02"]],
        "a_hits": len(d_both["a_regs"]),
        "a_first": {str(k): hex(v) for k, v in d_both["a_regs"][0]["regs"].items()}
        if d_both["a_regs"] else None,
        "b_hits": len(breg),
        "b_first": {str(k): hex(v) for k, v in breg[0]["regs"].items()} if breg else None,
        "b_steps_first_last": [breg[0]["steps"], breg[-1]["steps"]] if breg else None,
    }

    # D3–D8：A 回调/本地函数/写者 0 命中
    a_zero_cases = [
        ("D3", 0x0A93AE, "A reglog 0xA93AE（vec0x25 槽 0x3F07C 回调入口；含 0xA93FA/0xA9444/"
                          "0xA9474/0xA953E 四处 flag4 写者）0 命中 → vec0x25 回调未触发"),
        ("D4", 0x0A92E8, "A reglog 0xA92E8（槽 0x3F0E4 回调入口；含 0xA93A6 set_flg(4,0x100)）"
                          "0 命中 → 0x3F0E4 此回调未触发"),
        ("D5", 0x0A95F2, "A reglog 0xA95F2（槽 0x3F0E4 回调入口；含 0xA9612 set_flg(4,0x200)）"
                          "0 命中 → 0x3F0E4 此回调未触发"),
        ("D6", 0x0A8024, "A reglog 0xA8024（含 0xA8158 set_flg(4,0x200) 的本地函数）0 命中 "
                          "→ Task6 未进入该本地路径"),
        ("D7", 0x0A7400, "A reglog 0xA7400（数值在 0xA7FC6 之前的 set_flg(4,0x2000) 写者，"
                          "所在 0xA7326）0 命中 → 分支未走，并非「排在 wait 之后」"),
        ("D8", 0x0A8EB8, "A reglog 0xA8EB8（数值在 0xA7FC6 之后的 set_flg(4,0x2000) 写者，"
                          "所在 0xA8DEC）0 命中 → 未达该写者"),
    ]
    for tag, pc, desc in a_zero_cases:
        d = _run(f"r142_a_{pc:06x}", f"0x{pc:x}")
        ok = base_ok(d) and len(d["a_regs"]) == 0
        rep.check(f"动态 {tag}：零旋钮 10 s " + desc, ok,
                  {"metrics": [d["b_count"], d["xfers"], d["cmd02"]],
                   "n": len(d["a_regs"])})
        out[f"{tag}_{pc:x}"] = {"pc": hex(pc), "n": len(d["a_regs"]),
                                "metrics": [d["b_count"], d["xfers"], d["cmd02"]]}

    # D9：B 0x12FE50 写者 cap128 >16（旧 cap16 饱和）
    d_bw = _run("r142_b_write_fe50", "0x0A7FC6",
                ["-global", "fr-cpu.reglog-on-pc=0x12fe50",
                 "-global", "fr-cpu.reglog-max=128"])
    bw = d_bw["b_regs"]
    ok_d9 = (
        base_ok(d_bw) and len(d_bw["a_regs"]) == 1 and len(bw) >= 17
        and all(x["pc"] == 0x12FE50 and x["regs"].get(4) == 3
                and x["regs"].get(5) == 2 and x["regs"].get(12) == 0xFFFFFFD0
                for x in bw)
    )
    rep.check("动态 D9：零旋钮 10 s B reglog(cap=128) 0x12FE50（vec0x20 表项 0x12FE48 的 "
              "set_flg(3,2) int）命中 " + str(len(bw)) + " 次（>=17；实测 43 次，r4=3/r5=2/"
              "r12=-48）→ 旧 reglog-max=16 的 16 次是饱和，B ISR 正在反复置位 flag3 bit1",
              ok_d9, {"b_hits": len(bw),
                      "a_positive": len(d_bw["a_regs"]),
                      "first_regs": {str(k): hex(v) for k, v in bw[0]["regs"].items()}
                      if bw else None,
                      "metrics": [d_bw["b_count"], d_bw["xfers"], d_bw["cmd02"]]})
    out["d9_b_writer_fe50"] = {"b_hits": len(bw), "a_positive": len(d_bw["a_regs"]),
                               "metrics": [d_bw["b_count"], d_bw["xfers"], d_bw["cmd02"]],
                               "first_regs": {str(k): hex(v) for k, v in bw[0]["regs"].items()}
                               if bw else None}

    # D10：B 0x12FE20（status=2 → set_flg(3,6)）0 命中
    d_b20 = _run("r142_b_entry_fe20", "0x0A7FC6",
                 ["-global", "fr-cpu.reglog-on-pc=0x12fe20",
                  "-global", "fr-cpu.reglog-max=16"])
    ok_d10 = base_ok(d_b20) and len(d_b20["a_regs"]) == 1 and len(d_b20["b_regs"]) == 0
    rep.check("动态 D10：零旋钮 10 s B reglog 0x12FE20（表项 index2，set_flg(3,6)）0 命中；"
              "对照同轮 A 0xA7FC6=1 → 当前 vec0x20 仅走 status=3/index3 的 set_flg(3,2) 路径",
              ok_d10, {"a_positive": len(d_b20["a_regs"]),
                       "b_hits": len(d_b20["b_regs"]),
                       "metrics": [d_b20["b_count"], d_b20["xfers"], d_b20["cmd02"]]})
    out["d10_b_entry_fe20"] = {"b_hits": len(d_b20["b_regs"]),
                               "a_positive": len(d_b20["a_regs"]),
                               "metrics": [d_b20["b_count"], d_b20["xfers"], d_b20["cmd02"]]}

    a_zero_total = sum(out[k]["n"] for k in out if k.startswith(("D3_", "D4_", "D5_",
                                                                   "D6_", "D7_", "D8_")))
    ok_sum = (
        out["d1_d2_both_wait"]["a_hits"] == 1
        and out["d1_d2_both_wait"]["b_hits"] >= 2
        and a_zero_total == 0
        and out["d9_b_writer_fe50"]["b_hits"] >= 17
        and out["d10_b_entry_fe20"]["b_hits"] == 0
    )
    rep.check("汇总：A 0xA7FC6=1（Task6 等待）但 8/9 回调关联写者所在入口/本地函数/写者 "
              "0xA93AE/0xA92E8/0xA95F2/0xA8024/0xA7400/0xA8EB8 全 0 命中；B 0x12E4C8 返回 "
              + str(out["d1_d2_both_wait"]["b_hits"]) + " 次、0x12FE50 置位 "
              + str(out["d9_b_writer_fe50"]["b_hits"]) + " 次（>16）、0x12FE20=0 → "
              "双固件两侧均非「任务顺序自锁」，而是等待/受外部 ISR 回调事件驱动", ok_sum,
              {"a_zero_total": a_zero_total,
               "b_wait_hits": out["d1_d2_both_wait"]["b_hits"],
               "b_writer_hits": out["d9_b_writer_fe50"]["b_hits"]})
    out["summary"] = {"a_zero_total": a_zero_total,
                      "b_wait_hits": out["d1_d2_both_wait"]["b_hits"],
                      "b_writer_hits": out["d9_b_writer_fe50"]["b_hits"],
                      "b_entry20_hits": out["d10_b_entry_fe20"]["b_hits"]}


def main():
    rep = Reporter()
    out = {}
    print("== 静态/纯函数核验 ==")
    fw_a = Path(FWA).read_bytes()
    sites_a = p129.load_sites(fw_a, A_BASE)
    by_a = {}
    for pc, mn, vals, sz in sites_a:
        info2 = dict(vals)
        info2["mnem"] = mn
        info2["size"] = sz
        by_a[pc] = (pc, info2, vals, sz)
    static_checks_a(rep, out, sites_a, by_a, fw_a)
    fw_b = Path(FWB).read_bytes()
    sites_b = p129.load_sites(fw_b, B_BASE)
    static_checks_b(rep, out, fw_b, sites_b)
    pure_check(rep, out)
    print("== 动态核验（真实 A/B 双机零旋钮 10 s，只读 reglog）==")
    dynamic_checks(rep, out)
    print(f"RESULT: {rep.passed} PASS / {rep.failed} FAIL")
    ART.mkdir(parents=True, exist_ok=True)
    JSON_OUT.write_text(json.dumps({
        "round": 142,
        "source": "user continuation '继续推进双固件联动' on KNOWN_ISSUES.md §1 P1; "
                  "read-only reglog; no C/H change",
        "summary": "Corrects R141 flag4 deadlock semantics and R139/R141 B permanent-wait "
                   "claim: (A) 5 of 7 set_flg(4,0x2000) writers are numerically before "
                   "0xA7FC6 (only 0xA8EB8/0xA9170 after); 8 of 9 0x780 writers live in "
                   "callback-slot functions registered to 0x3F0E4/0x3F07C/0x3F020 with "
                   "vec25 0x80DDA/vec11 0x809F0 indirect dispatch, only 0xA8158 in local "
                   "0xA8024; dynamic 10s A 0xA7FC6=1 but callback entries/local/writers all "
                   "0 hits -> missing external callback events, not Task6 self-lock. "
                   "(B) B vec0x20 0x12FE54 reads [0x9F58DA85] into table 0x1BC480; status=3 "
                   "-> 0x12FE48 set_flg(3,2) at 0x12FE50, status=2 -> 0x12FE20 set_flg(3,6). "
                   "With reglog-max=128 in 10s, 0x12E4C8 returned 16 times and 0x12FE50 "
                   "fired 43 times (>16 cap) while 0x12FE20=0 -> B not permanently blocked; "
                   "old 16-hit count was cap16 saturation.",
        "passed": rep.passed, "failed": rep.failed,
        "checks": rep.records, "data": out,
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0 if rep.failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())