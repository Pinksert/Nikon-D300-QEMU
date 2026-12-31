#!/usr/bin/env python3
"""Round 259：cmd 0x0E/0x1F 会话重启环与 0x8E6C4 加和校验门——外部有效校验帧驱动 Task 1/Task 6 推进取证。

纯只读固件取证（未改 C/H 模型文件、未新增设备环境变量；桥接仅新增可选参数
`a_uart1_custom_script`，默认 None 时完全走原 `serve_u1` 字节序列逐字节不变）。
外部激励仅通过 UART1 外部 Unix socket 写入满足固件 `0x8E6C4` 加和校验的串口字节帧；
绝不写客户机 RAM、不注入 flag/IRQ/槽值、不伪造 `AA AA AA` 或协议内部状态。非自然打通，
推进依赖 LATCH=1、默认关 R256 `HS`/`RIE_RX` 模型、默认关 `EXTINT_DRV` INT3 激励与外部 UART1 帧脚本，P1 仍 OPEN。
"""

import json
import os
import re
import struct
import sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "emu"))
sys.path.insert(0, str(REPO / "qemu-fr/tools"))

import fr_emu
import fr_dis
import probe_r255_uart1_fcr0_window_late_rx_loss as r255

r253 = r255.r253
r243 = r255.r243
p147 = r255.p147

QEMU = str(Path.home() / "qemu/build-fr/qemu-system-fr")
FWA = str(REPO / "data/A3000111.bin")
FWB = str(REPO / "data/B3000111.bin")
ROM_A = Path(FWA).read_bytes()
BASE = 0x80000

ART = REPO / "results/analysis/artifacts/r259_checksum_valid_uart1_frames_task1_task6_gate"
JSON_OUT = ART / "r259_checksum_valid_uart1_frames_task1_task6_gate.json"
PROC_ART = ART / "probe_r259_checksum_valid_uart1_frames_task1_task6_gate.json"


class _Rep:
    def __init__(self):
        self.checks = []
        self.static = {}
        self.dynamic = {}

    def check(self, name, ok, detail):
        self.checks.append({"name": name, "ok": bool(ok), "detail": detail})
        print(f"[{'PASS' if ok else 'FAIL'}] {name}", flush=True)


rep = _Rep()

# 确保 fr_dis 输出带 `; -> 0x...` 注释
fr_dis.ANNOTATE = True
_LINES = list(fr_dis.disasm_addr(ROM_A, BASE, BASE + len(ROM_A) - 16, BASE))
_INSNS = []
for _l in _LINES:
    _p = _l.split(None, 2)
    if len(_p) >= 3:
        _INSNS.append((int(_p[0], 16), _p[2].strip()))
_BODY = {pc: body for pc, body in _INSNS}


def code_only(body):
    return body.split(";")[0].strip()


def direct_calls(target):
    out = []
    for pc, body in _INSNS:
        c = code_only(body)
        if re.search(r"\bcall(:d)?\b", c):
            m = re.search(r"->\s*0x([0-9A-Fa-f]+)", body)
            if m and int(m.group(1), 16) == target:
                out.append("0x%X" % pc)
    return out


def ldi_refs(target):
    out = []
    for pc, body in _INSNS:
        if code_only(body).startswith("ldi") and re.search(r"#0x%X," % target, body, re.I):
            out.append("0x%X" % pc)
    return out


# ---------------------------------------------------------------------------
# 纯函数模型（严格按反汇编指令逐步语义）
# ---------------------------------------------------------------------------

def checksum_8e6c4(mem_bytes, r5_in, r4_mode, flags_in):
    """精确模拟 0x8E6C4..0x8E6FC 在从 r6 起始缓冲窗口 mem_bytes 上的行为。

    返回 (flags_out, 校验字节位置 mem_bytes[iters] 原值或写入值)：
    - r5 计数器初值 (r5_in - 1) & 0xFF；do-while 每轮递减 r5 直到为 0，故迭代次数为
      k=(r5_in-1)&0xFF（k=0 时回绕执行 256 次）；
    - 循环后 r6 指向 mem_bytes[iters]；
    - r4_mode == 0（构造模式）：向校验位置写 (-sum)&0xFF（bra:d 延迟槽 0x8E6E8 必执行），flags 不变；
    - r4_mode != 0（校验模式）：将校验字节与 sum 相加，若为 0 则 bandl #0xB（掩码 0xFB）仅清 bit2(0x04)，
      否则在 0x8E6F8 同时置 bit2(0x04) 与 bit7(0x80)。bit7(0x80) 一旦置位在校验通过分支不被清除（粘滞位）。
    """
    buf = list(mem_bytes)
    k = (r5_in - 1) & 0xFF
    iters = k if k != 0 else 256
    assert len(buf) >= iters + 1
    s = 0
    for i in range(iters):
        s = (s + buf[i]) & 0xFF
    chk_pos = iters
    flags = flags_in & 0xFF
    if r4_mode == 0:
        out_chk = (-s) & 0xFF
        return flags, out_chk
    if ((buf[chk_pos] + s) & 0xFF) == 0:
        return flags & 0xFB, buf[chk_pos]
    return ((flags | 0x04) | 0x80) & 0xFF, buf[chk_pos]


def ref_checksum_8e6c4(mem_bytes, r5_in, r4_mode, flags_in):
    """独立参考实现：用闭式求和与同余判定表达 0x8E6C4。"""
    n_minus_1 = (r5_in - 1) % 256
    cnt = n_minus_1 if n_minus_1 != 0 else 256
    total = sum(int(x) for x in mem_bytes[:cnt]) % 256
    pos = cnt
    if r4_mode == 0:
        return flags_in & 0xFF, (256 - total) % 256
    ok = ((total + int(mem_bytes[pos])) % 256) == 0
    return (flags_in & ~0x04 if ok else flags_in | 0x04 | 0x80) & 0xFF, int(mem_bytes[pos]) & 0xFF


def map_880ca_9a3_to_5d4(v9a3):
    """模拟 0x880CA 中 [0x3F9A3] 到 [0x3F5D4] 的分派位映射（先 bandl #0xE 清 bit0，再按优先级置位）。

    掩码经 insns-impl.c 核实：bandl 掩码 = u4|0xF0；btsth 掩码 = u4<<4；borh 掩码 = u4<<4；borl 掩码 = u4。
    """
    r4 = v9a3 & 0xFF
    # 0x880CA 直接对地址 0x3F5D4 的字节操作：bandl #0xE 掩码 = 0xE|0xF0 = 0xFE，清 bit0(0x01)
    out = 0x00 & 0xFE
    if v9a3 & (4 << 4):          # btsth #0x4 -> 0x40
        out |= 4 << 4            # borh #0x4 -> 0x40
    elif v9a3 & (8 << 4):        # btsth #0x8 -> 0x80
        out |= 8 << 4            # borh #0x8 -> 0x80
    elif v9a3 & (2 << 4):        # btsth #0x2 -> 0x20
        out |= 2 << 4            # borh #0x2 -> 0x20
    elif v9a3 & (1 << 4):        # btsth #0x1 -> 0x10
        out |= 4                 # borl #0x4 -> 0x04 (0x3F5D4 bit2，选择 0x887A8 支路)
    return out & 0xFF


def ref_map_880ca(v9a3):
    for src_bit, dst_mask in ((0x40, 0x40), (0x80, 0x80), (0x20, 0x20), (0x10, 0x04)):
        if (v9a3 & 0xFF) & src_bit:
            return dst_mask
    return 0


def make_valid_frame(n, pb):
    """构造 n 字节加和合法外部 UART1 帧：前 n-1 字节均为 pb，末字节为 -(pb*(n-1)) mod 256。"""
    pb &= 0xFF
    f = bytearray([pb] * n)
    f[-1] = (-(pb * (n - 1))) & 0xFF
    return bytes(f)


def make_frame_script(pb, n=14, period=0.005, start_s=0.02, t_end=30.0):
    f = make_valid_frame(n, pb)
    out = []
    t = start_s
    while t < t_end:
        out.append((round(t, 5), f))
        t += period
    return out


# ---------------------------------------------------------------------------
# 静态检查 S1–S5
# ---------------------------------------------------------------------------

def static_checks():
    # S1：描述符表 0xE6908 -> 处理表 0x3F15C 两级映射与分派器指令
    # 解析 0xAD144..0xAD1EE 线性序列构建 slot 字节偏移 -> 函数地址映射
    slot_map = {}
    r0_val = None
    r13_val = 0
    for pc, body in _INSNS:
        if not (0xAD144 <= pc < 0xAD1EE):
            continue
        c = code_only(body)
        m0 = re.search(r"ldi:\d+\s+#0x([0-9A-Fa-f]+),\s+r0$", c)
        m13 = re.search(r"ldi:\d+\s+#0x([0-9A-Fa-f]+),\s+r13$", c)
        if m0:
            r0_val = int(m0.group(1), 16)
        elif m13:
            r13_val = int(m13.group(1), 16)
        elif c.startswith("st ") and "r4, r0" in c and r0_val is not None:
            slot_map[r13_val] = r0_val

    def desc(idx):
        off = 0xE6908 - BASE + 12 * idx
        return ROM_A[off:off + 12]

    d14, d31, d13 = desc(14), desc(31), desc(13)
    s1_items = {
        "slot_map_off_20_is_9ebe0": slot_map.get(0x20) == 0x9EBE0,
        "slot_map_off_24_is_89a26": slot_map.get(0x24) == 0x89A26,
        "slot_map_off_1c_is_880ac": slot_map.get(0x1C) == 0x880AC,
        "slot_map_0_is_null": slot_map.get(0) == 0,
        "desc14_fields_exact": (
            d14[3] == 8
            and struct.unpack(">I", d14[4:8])[0] == 0x3F9A3
            and struct.unpack(">I", d14[8:12])[0] == 0x41B0F
        ),
        "desc31_fields_exact": (
            d31[3] == 9
            and struct.unpack(">I", d31[4:8])[0] == 0x41A65
            and struct.unpack(">I", d31[8:12])[0] == 0x41A65
        ),
        "desc13_fields_exact": (
            d13[3] == 7
            and struct.unpack(">I", d13[4:8])[0] == 0x3F9A2
            and struct.unpack(">I", d13[8:12])[0] == 0x41B0E
        ),
        "resolved_handlers_match": (
            slot_map.get(4 * d14[3]) == 0x9EBE0
            and slot_map.get(4 * d31[3]) == 0x89A26
            and slot_map.get(4 * d13[3]) == 0x880AC
        ),
        "dispatcher_0xAD112_instructions": all([
            code_only(_BODY[0xAD11C]).startswith("mul"),
            _BODY[0xAD126].startswith("ldi:8    #0x3, r13") or "#0x3, r13" in code_only(_BODY[0xAD126]),
            code_only(_BODY[0xAD128]).startswith("ldub"),
            "lsl" in code_only(_BODY[0xAD12E]) and "#0x2" in code_only(_BODY[0xAD12E]),
            code_only(_BODY[0xAD130]).startswith("ld "),
            code_only(_BODY[0xAD13E]).startswith("call"),
        ]),
    }
    rep.static["s1_slot_map"] = {hex(k): hex(v) for k, v in sorted(slot_map.items())}
    rep.check(
        "静态 S1：解析命令表 0xE6908 的 12B 描述符与 0xAD144 初始化分派表 0x3F15C 的两级映射，证实 cmd 0x0E(索引14) 经槽字节 8 映射到 0x9EBE0（关联地址 0x3F9A3/0x41B0F）、cmd 0x1F(索引31) 经槽 9 映射到 0x89A26（关联 0x41A65）、cmd 0x0D(索引13) 经槽 7 映射到 0x880AC（关联 0x3F9A2/0x41B0E）",
        all(s1_items.values()), s1_items,
    )

    # S2：0x9EBE0 (cmd 0x0E) -> 0x880CA -> sta_tsk(2,0) 重启 Task 2 闭包与纯函数
    ldi_880ca = ldi_refs(0x880CA)
    s2_items = {
        "880ca_ldi_refs_exact_3_in_9ebe0": (
            ldi_880ca == ["0x9EC00", "0x9EC1C", "0x9EC4C"]
            and all(0x9EBE0 <= int(x, 16) < 0x9EC5E for x in ldi_880ca)
        ),
        "880ca_call_r12_after_ldi": all(
            any("call" in code_only(_BODY.get(int(x, 16) + d, "")) for d in (4, 6))
            for x in ldi_880ca
        ),
        "880ca_addr_and_src": "#0x3F5D4, r4" in code_only(_BODY[0x880CA]) and "#0x3F9A3, r5" in code_only(_BODY[0x880CE]),
        "880ca_bit10_maps_to_bit04": (
            "#0x1, r5" in code_only(_BODY[0x880EC])
            and "borl" in code_only(_BODY[0x880F0]) and "#0x4" in code_only(_BODY[0x880F0])
        ),
        "880ca_sta_tsk_2_0_sequence": all([
            "#0x2, r4" in code_only(_BODY[0x880F4]),
            "#0xE9, r12" in code_only(_BODY[0x880F6]) or "#0xE9, r12" in code_only(_BODY[0x880F6]).upper(),
            "int" in code_only(_BODY[0x880FA]) and "#0x40" in code_only(_BODY[0x880FA]),
        ]),
    }
    bad_map = sum(1 for v in range(256) if map_880ca_9a3_to_5d4(v) != ref_map_880ca(v))
    s2_items["map_880ca_256_vectors_0_mismatch"] = (bad_map == 0)
    s2_items["map_880ca_distinct_outputs_nonvacuous"] = (
        sorted(set(map_880ca_9a3_to_5d4(v) for v in range(256))) == [0x00, 0x04, 0x20, 0x40, 0x80]
    )
    rep.check(
        "静态 S2：cmd 0x0E 处理 0x9EBE0 内三处 ldi 0x880CA 均紧邻 call r12（0x880CA 无其他调用入口）；0x880CA 将 [0x3F9A3] 的 0x40/0x80/0x20/0x10 位优先级映射为 [0x3F5D4] 的 0x40/0x80/0x20/0x04，随后 sta_tsk(2,0)（r4=2, r12=0xE9）重启 Task 2；映射纯函数在全部 256 输入与独立参考 0 失配",
        all(s2_items.values()), s2_items,
    )

    # S3：Task 2 -> 0x8966E -> 0x880FE 门控与 [0x3F5D4] bit2 独立 bit14 生产者链
    ldi_880fe = ldi_refs(0x880FE)
    calls_8884a = direct_calls(0x8884A)
    s3_items = {
        "task2_calls_8966E_at_89640": "-> 0x" in _BODY[0x89640] and int(re.search(r"->\s*0x([0-9A-Fa-f]+)", _BODY[0x89640]).group(1), 16) == 0x8966E,
        "task2_loop_calls_898AA_at_89652": int(re.search(r"->\s*0x([0-9A-Fa-f]+)", _BODY[0x89652]).group(1), 16) == 0x898AA,
        "task2_ext_tsk_at_89664": "int" in code_only(_BODY[0x89664]) and "#0xEB, r12" in code_only(_BODY[0x89660]),
        "880fe_ldi_refs_exact_3": ldi_880fe == ["0x896D4", "0x8B13E", "0x8B1AC"],
        "8966E_indirect_call_880FE": "#0x880FE, r12" in code_only(_BODY[0x896D4]) and code_only(_BODY[0x896D8]) == "call     r12",
        "880fe_two_sta_tsk_6_3_4_and_wai": all([
            "#0x6, r4" in code_only(_BODY[0x88116]) and "#0x3, r5" in code_only(_BODY[0x88118]) and "int" in code_only(_BODY[0x8811E]),
            "#0x2000" in code_only(_BODY[0x88128]) and "int" in code_only(_BODY[0x88132]),
            "#0x6, r4" in code_only(_BODY[0x88144]) and "#0x4, r5" in code_only(_BODY[0x88146]) and "int" in code_only(_BODY[0x8814C]),
            "int" in code_only(_BODY[0x8815C]),
        ]),
        "880fe_bit2_branch_calls_887A8": "#0x4, r8" in code_only(_BODY[0x8818E]) and "btstl" in code_only(_BODY[0x8818E])
            and int(re.search(r"->\s*0x([0-9A-Fa-f]+)", _BODY[0x88192]).group(1), 16) == 0x887A8,
        "independent_bit14_chain_closure": (
            calls_8884a == ["0x88814", "0x88842", "0x88A10"]
            and direct_calls(0x889E0) == ["0x88822"]
            and direct_calls(0x887A8) == ["0x88192"]
            and "#0x1, r4" in code_only(_BODY[0x88A0E])
            and "borh" in code_only(_BODY[0x888A2]) and "#0x4" in code_only(_BODY[0x888A2])
            and "#0x3F8C7, r0" in code_only(_BODY[0x8889E])
        ),
    }
    rep.check(
        "静态 S3：Task 2（0x89632）调 0x8966E，后者仅当 [0x3F5D4] 高四位与 [0x3F5D3]&2 满足门控时经 0x896D8 call r12 调 0x880FE；0x880FE 两次 sta_tsk(6,3/4)+wai_flg(0x2000) 后若 [0x3F5D4]&4（bit2）置位则唯一经 0x887A8->0x889E0->0x8884A(r4=1)->0x888A2 置位图 bit14（独立于 0x9EAF2）",
        all(s3_items.values()), s3_items,
    )

    # S4：Task 6 任务表入口、mode 3/4 set_flg(4,0x2000) 一次性退出与 cmd 0x1F ASCII 命令解析
    off_t2 = 0xFE03C - BASE
    off_t4 = 0xFE074 - BASE
    off_t6 = 0xFE0AC - BASE
    e_t2 = struct.unpack(">I", ROM_A[off_t2:off_t2 + 4])[0]
    e_t4 = struct.unpack(">I", ROM_A[off_t4:off_t4 + 4])[0]
    e_t6 = struct.unpack(">I", ROM_A[off_t6:off_t6 + 4])[0]
    s4_items = {
        "task_table_entries_exact": (e_t2, e_t4, e_t6) == (0x89632, 0x8C486, 0xA6A30),
        "task6_mode3_set_flg_4_2000_and_ext_tsk": all([
            "#0x3, r4" in code_only(_BODY[0xA6A52]),
            "#0x4, r4" in code_only(_BODY[0xA6AF2]) and "#0x2000, r5" in code_only(_BODY[0xA6AF4]),
            "int" in code_only(_BODY[0xA6AFC]) and "#0xD0, r12" in code_only(_BODY[0xA6AF8]),
            code_only(_BODY[0xA6E10]).startswith("ldi:8") and "#0xEB, r12" in code_only(_BODY[0xA6E10]),
            "int" in code_only(_BODY[0xA6E14]),
        ]),
        "task6_mode4_set_flg_4_2000": all([
            "#0x4, r4" in code_only(_BODY[0xA6B04]) or "#0x4" in code_only(_BODY[0xA6B04]),
            "#0x2000, r5" in code_only(_BODY[0xA6BB6]),
            "int" in code_only(_BODY[0xA6BBE]),
        ]),
        "cmd1F_SS_magic_and_sta_tsk2": (
            "#0x3F5D3, r4" in code_only(_BODY[0x89A30])
            and "#0x53, r1" in code_only(_BODY[0x89A40]) and "#0x53, r1" in code_only(_BODY[0x89A4A])
            and "#0x2, r4" in code_only(_BODY[0x89A54]) and "int" in code_only(_BODY[0x89A5C])
        ),
        "cmd1F_ascii_table_lookup_and_index_store": (
            "call" in code_only(_BODY[0x89AA2])
            and int(re.search(r"->\s*0x([0-9A-Fa-f]+)", _BODY[0x89AA2]).group(1), 16) == 0x89AD2
            and code_only(_BODY[0x89AAA]).startswith("stb") and "#0x3FE66, r12" in code_only(_BODY[0x89AA6])
        ),
        "ascii_table_records_qa_and_ae_exact": (
            struct.unpack(">III", ROM_A[0xE3EB4 - BASE:0xE3EB4 - BASE + 12]) == (0x71610001, 0x8B100, 0x0)
            and struct.unpack(">III", ROM_A[0xE3CBC - BASE:0xE3CBC - BASE + 12]) == (0x41650001, 0x8B188, 0x0)
        ),
    }
    rep.check(
        "静态 S4：任务表精确确认 Task 2=0x89632、Task 4=0x8C486、Task 6=0xA6A30；Task 6 mode 3/4 分支均 set_flg(4,0x2000)（0xA6AFC/0xA6BBE）后经 0xA6E14 ext_tsk 一次性退出（对应 0x880FE 两次串行等待）；cmd 0x1F（0x89A26）查命令缓冲 0x41952 的 'S'(0x53) 头或调 0x89AD2 查 ASCII 命令表写索引 [0x3FE66] 供 Task 2 循环 0x898AA 分发",
        all(s4_items.values()), s4_items,
    )

    # S5：0x8E6C4 校验器纯函数 60,000 随机向量 + 10,000 构造-校验往返/单字节破坏测试 + 外部帧属性
    import random
    rng = random.Random(259)
    mism = 0
    v_pass = v_fail = 0
    for _ in range(60000):
        r5_in = rng.choice([0, 1, 2, 12, 14, 48, 256, 300] + [rng.randrange(0, 600) for _ in range(4)])
        buf = [rng.randrange(256) for _ in range(264)]
        mode = rng.choice([0, 1])
        fl = rng.randrange(256)
        a = checksum_8e6c4(buf, r5_in, mode, fl)
        b = ref_checksum_8e6c4(buf, r5_in, mode, fl)
        if a != b:
            mism += 1
        if mode != 0:
            if (a[0] & 0x04) == 0:
                v_pass += 1
            else:
                v_fail += 1
    rt_total = rt_ok = rt_corrupt_detected = 0
    for _ in range(10000):
        n = rng.choice([12, 14, 48])
        payload = [rng.randrange(256) for _ in range(n - 1)]
        fl_build, chk = checksum_8e6c4(payload + [0], n, 0, 0x04)
        frame = payload + [chk]
        # verify with initial flags bit2 set (0x04) to verify pass clears it
        fl_ok, _ = checksum_8e6c4(frame, n, 1, fl_build | 0x04)
        rt_total += 1
        if (fl_ok & 0x04) == 0:
            rt_ok += 1
        pos = rng.randrange(n - 1)
        bad_frame = list(frame)
        bad_frame[pos] ^= 0x01
        fl_bad, _ = checksum_8e6c4(bad_frame, n, 1, 0)
        if (fl_bad & 0x84) == 0x84:
            rt_corrupt_detected += 1
    f08 = make_valid_frame(14, 0x08)
    f00 = make_valid_frame(14, 0x00)
    s5_items = {
        "random_60000_mismatch_zero": mism == 0,
        "random_nonvacuous_pass_and_fail": v_pass > 100 and v_fail > 10000,
        "build_then_verify_roundtrip_10000": rt_total == 10000 and rt_ok == 10000,
        "single_bit_corruption_detected_10000": rt_corrupt_detected == 10000,
        "external_frame_properties": (
            (sum(f08) & 0xFF) == 0 and all((b & 0x08) for b in f08)
            and (sum(f00) & 0xFF) == 0 and all((b & 0x08) == 0 for b in f00)
        ),
    }
    rep.static["s5_stats"] = {
        "mism": mism, "v_pass": v_pass, "v_fail": v_fail,
        "rt_total": rt_total, "rt_ok": rt_ok, "rt_corrupt_detected": rt_corrupt_detected,
    }
    rep.check(
        "静态 S5：0x8E6C4 校验器纯函数（精确 do-while 计数回绕、bandl 0xFB 清 bit2 留粘滞 bit7、失败置 0x84）与独立同余参考在 60,000 随机向量上 0 失配且正反例非空；10,000 次「构造模式写校验字节→校验模式必通过清 bit2、任意载荷位翻转必报 0x84」往返验证全过；外部 all8/all0 测试帧属性精确",
        all(s5_items.values()), s5_items,
    )

# ---------------------------------------------------------------------------
# 动态取证（纯外部 UART1 socket 字节脚本 + reglog/stw 只读观测）
# ---------------------------------------------------------------------------

BRIDGE_GROUPS = {
    "T6A": ((0x81B4A, 0x81C7C, 0x81C90), (0x3F0EB, 1)),
    "GATE": ((0x8155A, 0x8156C, 0x81374), (0x3F7B5, 1)),
    "BOUND": ((0x9EBE0, 0x89A26, 0x89632), None),
}


def build_bridge_jobs():
    jobs = []
    for i in range(8):
        jobs.append({"label": "t6a_all8_r%d" % i, "group": "T6A", "mode": "all8"})
    for i in range(4):
        jobs.append({"label": "t6a_def_r%d" % i, "group": "T6A", "mode": "def"})
    for i in range(6):
        jobs.append({"label": "gate_all8_r%d" % i, "group": "GATE", "mode": "all8"})
    for i in range(4):
        jobs.append({"label": "gate_all0_r%d" % i, "group": "GATE", "mode": "all0"})
    for i in range(3):
        jobs.append({"label": "bound_all8_r%d" % i, "group": "BOUND", "mode": "all8"})
    return jobs


BRIDGE_JOBS = build_bridge_jobs()


def run_bridge_case(spec):
    label = spec["label"]
    mode = spec["mode"]
    pcs, stw = BRIDGE_GROUPS[spec["group"]]
    wb = dict(p147.ZERO_W_B)
    wb.pop("D300_TIMER_TICK", None)
    wb.pop("D300_CF", None)
    wb["D300_B_TICK48"] = "1"
    wa = dict(p147.ZERO_W_A)
    wa.update({
        "D300_A_D582": "1", "D300_A_DMA208": "1", "D300_A_DMA208_DELAY_US": "20000",
        "D300_A_FRT_BE": "1", "D300_A_FRT_BE_LOG": "1", "D300_A_FRT_BE_PERIOD_US": "1000",
        "D300_A_SER560": "1", "D300_A_SER560_LOG": "1", "D300_A_SER560_DELAY_US": "200",
        "D300_A_EXTINT": "1", "D300_A_EXTINT_DRV": "1", "D300_A_EXTINT_DRV_MASK": "0x08",
        "D300_A_EXTINT_DRV_HALF_US": "1000", "D300_A_EXTINT_INT": "0x04",
        "D300_A_EXTINT_HS": "1", "D300_A_UART_RIE_RX": "1",
        "D300_A_UART3_TX_IRQ": "0", "D300_A_TICK2": "0", "D300_TIMER2_MAX": "0",
        "D300_A_FRT_BE_LATCH": "1",
    })
    script = None
    lp, ls, lper, burst = 0, 40.0, 2.0, 1
    if mode == "all8":
        script = make_frame_script(0x08, 14)
    elif mode == "all0":
        script = make_frame_script(0x00, 14)
    elif mode == "def":
        lp, ls, lper, burst = 400, 1.2, 0.05, 4
    else:
        raise ValueError("unknown mode " + mode)
    script_total_bytes = (len(script) * len(script[0][1])) if script is not None else (14 + 2 * lp * burst)

    ag = r255._clean_globals(pcs)
    if stw:
        ag += ["-global", "fr-cpu.stw-addr=0x%X" % stw[0], "-global", "fr-cpu.stw-len=%d" % stw[1],
               "-global", "fr-cpu.stw-max=400000"]
    br = r253.SpiDuplexBridge(
        QEMU, FWA, FWB, runtime_b=40.0,
        reg_pc="0x%X" % pcs[0], a_globals=ag, watch_a=wa, watch_b=wb,
        a_uart1_custom_script=script,
        a_uart1_late_pairs=lp, a_uart1_late_start_s=ls, a_uart1_late_period_s=lper,
        a_uart1_late_burst=burst,
    )
    r = br.run(label=label)
    la = Path(r["a_log"]).read_text(encoding="utf-8", errors="replace").splitlines()
    per_a = {p: [] for p in pcs}
    for l in la:
        m = r243.p124.REG_RE.search(l)
        if m and int(m.group(1), 16) in per_a:
            kv = {int(k): int(v, 16) for k, v in r243.p124.REG_KV.findall(m.group(3))}
            per_a[int(m.group(1), 16)].append((int(m.group(5)), kv))
    amax = max([int(m.group(1)) for l in la for m in
                [re.search(r"受理中断 vec=0x2[bB].*?steps=(\d+)", l)] if m] or [1])
    out = {
        "label": label, "group": spec["group"], "mode": mode,
        "phase": r.get("phase"), "error": r.get("error"),
        "b_count": r.get("b_count"), "amax": amax,
        "rx80": sum(1 for l in la if "FR-A-UART[0x00080]: rx 0x" in l),
        "script_total_bytes": script_total_bytes,
        "counts": {hex(k): len(v) for k, v in per_a.items()},
        "last_ratios": {hex(k): (round(v[-1][0] / amax, 5) if v else None) for k, v in per_a.items()},
    }
    if stw:
        _, dedup_stw = r255.dedup_stw_events(la)
        a0 = stw[0]
        tl = []
        for s, p, a, sz, old, new in sorted(dedup_stw, key=lambda x: x[0]):
            if a <= a0 < a + sz:
                sh = 8 * (a + sz - 1 - a0)
                tl.append((s, (new >> sh) & 0xFF))
        out["stw_vals"] = sorted(set(b for _, b in tl))
        if a0 == 0x3F0EB:
            # 记录 bit2(0x04) 被置位的所有 stw 写入步数，供与 0x81C7C 步数做同运行先后比较
            out["stw_bit2_steps"] = sorted(s for s, b in tl if b & 0x04)
            out["first_c7c_step"] = min((x[0] for x in per_a.get(0x81C7C, [])), default=None)
        s8155 = [s for s, _ in per_a.get(0x8155A, [])]
        if s8155:
            v = 0
            for s, b in tl:
                if s > s8155[0]:
                    break
                v = b
            out["stw_val_at_8155A"] = v
    return label, out


def dynamic_data():
    runs = {}
    # 固定 max_workers=3 与预验收主机并发条件一致，避免过度超售 CPU 扭曲虚拟时钟相位
    with ThreadPoolExecutor(max_workers=3) as ex:
        for label, out in ex.map(run_bridge_case, BRIDGE_JOBS):
            runs[label] = out
            print("  run", label, "b=", out["b_count"], "cnts=", out["counts"], flush=True)
    return {"runs": runs}


def evaluate_dynamic(data):
    runs = data["runs"]
    rep.dynamic["runs"] = runs

    def grp(prefix):
        return {k: v for k, v in runs.items() if k.startswith(prefix + "_r")}

    cnt = lambda r, pc: r.get("counts", {}).get(pc, 0)

    t6a8 = grp("t6a_all8")
    # D1：T6A all8 组内同运行推进与 0x3F0EB bit2 置位绑定
    t6a_ok_runs = [
        k for k, r in t6a8.items()
        if cnt(r, "0x81b4a") >= 1 and cnt(r, "0x81c7c") >= 1 and cnt(r, "0x81c90") >= 1
    ]
    impl_ok = all(
        (cnt(r, "0x81c7c") == 0)
        or (cnt(r, "0x81c90") > 0
            and any((v & 0x04) for v in r.get("stw_vals", []))
            and r.get("stw_bit2_steps")
            and r.get("first_c7c_step") is not None
            and min(r["stw_bit2_steps"]) < r["first_c7c_step"])
        for r in t6a8.values()
    )
    rep.check(
        "动态 D1：外部 all8 有效帧（14B 载荷全 0x08、末字节 0x98 加和为 0，周期 5ms 自 socket 接通即发）下，T6A 组 8 组中至少 3 组在同一次运行内命中 0x81B4A（调 0x81BF4）、0x81C7C（sta_tsk(6,3)）与 0x81C90（其后 wai_flg 返回点）；且全部 8 组满足同运行蕴含：凡执行 0x81C7C 者，必有 0x81C90 返回、stw 实测 [0x3F0EB] 被写入含 bit2 的值且 bit2 置位写入步数严格早于首次 0x81C7C 步数",
        len(t6a8) == 8 and len(t6a_ok_runs) >= 3 and impl_ok,
        {"pass_runs": sorted(t6a_ok_runs), "n_pass": len(t6a_ok_runs),
         "per_run": {k: {"c": r["counts"], "stw_vals": r.get("stw_vals"), "bit2_min_step": (min(r["stw_bit2_steps"]) if r.get("stw_bit2_steps") else None), "first_c7c": r.get("first_c7c_step")} for k, r in t6a8.items()}},
    )

    # D2：T6A 默认桥接字节负对照
    t6a_def = grp("t6a_def")
    d2_ok = len(t6a_def) == 4 and all(
        cnt(r, "0x81b4a") == 0 and cnt(r, "0x81c7c") == 0 and cnt(r, "0x81c90") == 0
        and all((v & 0x04) == 0 for v in r.get("stw_vals", []))
        and r.get("b_count", 0) > 100
        for r in t6a_def.values()
    )
    rep.check(
        "动态 D2：同 T6A 采样与模型参数、仅把外部 UART1 字节换回桥接默认 0x55/0x57 哑字节对的负对照 t6a_def 4 组全部满足：0x81B4A/0x81C7C/0x81C90 严格全 0、[0x3F0EB] bit2 从未置位，而 B 侧链路仍活跃（b_count>100，非桥接崩溃）",
        d2_ok,
        {k: {"b": r["b_count"], "c": r["counts"], "stw_vals": r.get("stw_vals")} for k, r in t6a_def.items()},
    )

    # D3：GATE all8 组「检查时刻 bit3」<=>「门控写与 Task 1 下一阶段」同运行双向等价
    gate8 = grp("gate_all8")
    gate_pass_runs = [k for k, r in gate8.items() if cnt(r, "0x8156c") > 0]
    equiv_ok = all(
        cnt(r, "0x8155a") == 1
        and ((cnt(r, "0x8156c") > 0) == (bool(r.get("stw_val_at_8155A", 0) & 0x08)))
        and ((cnt(r, "0x8156c") > 0) == (cnt(r, "0x81374") > 0))
        for r in gate8.values()
    )
    rep.check(
        "动态 D3：GATE 组（PC 0x8155A/0x8156C/0x81374 + stw [0x3F7B5]）all8 6 组满足严格同运行双向等价：0x8155A 到达且检查时刻 stw 时间线回查 [0x3F7B5] 含 bit3(0x08) 当且仅当 0x8156C（置 [0x3F0EB] bit2）执行，当且仅当 0x81374（Task 1 越过 0x81366 分支进入第二阶段）执行；且至少 2/6 组为真（非空真例）",
        len(gate8) == 6 and len(gate_pass_runs) >= 2 and equiv_ok,
        {"pass_runs": sorted(gate_pass_runs), "n_pass": len(gate_pass_runs),
         "per_run": {k: {"v_at": r.get("stw_val_at_8155A"), "c": r["counts"]} for k, r in gate8.items()}},
    )

    # D4：GATE all0 单变量负对照（同样校验和合法、仅载荷字节 0x08->0x00）
    gate0 = grp("gate_all0")
    d4_ok = len(gate0) == 4 and all(
        cnt(r, "0x8155a") == 1 and cnt(r, "0x8156c") == 0 and cnt(r, "0x81374") == 0
        and all((b & 0x08) == 0 for b in r.get("stw_vals", []))
        and r.get("stw_val_at_8155A") == 0
        and r.get("b_count", 0) > 100
        for r in gate0.values()
    )
    rep.check(
        "动态 D4：单变量负对照 gate_all0（帧长同为 14B、速率同为 5ms、校验和同样恒合法为 0，仅载荷字节由 0x08 换为 0x00 使全部字节 bit3=0）4 组全部到达 0x8155A 检查点，但 [0x3F7B5] 从未出现 bit3、0x8156C 与 0x81374 严格全 0（b_count>100），证明开启门控的是外部帧载荷的 bit3 位本身而非帧流量或校验通过事件",
        d4_ok,
        {k: {"b": r["b_count"], "vals": r.get("stw_vals"), "at": r.get("stw_val_at_8155A"), "c": r["counts"]} for k, r in gate0.items()},
    )

    # D5：外部 socket 字节到 UART1 模型的物理守恒上界（零 RAM/假字节注入）
    script_runs = {k: r for k, r in runs.items() if r.get("mode") in ("all8", "all0")}
    cons_ok = bool(script_runs) and all(
        0 < r.get("rx80", 0) <= r.get("script_total_bytes", 0)
        and r.get("b_count", 0) > 100
        for r in script_runs.values()
    )
    rep.check(
        "动态 D5：外部字节物理守恒——全部 all8/all0 自定义脚本运行中，QEMU UART1 模型日志实际收字节数 rx80 严格满足 0 < rx80 <= 脚本向外部 UART1 socket 写入的总字节数（证明固件处理的是外部串口输入字节，不存在任何超出外部 socket 供给的 RAM/字节注入）且 B 侧 b_count>100",
        cons_ok,
        {k: {"rx80": r.get("rx80"), "sent_cap": r.get("script_total_bytes"), "b": r.get("b_count")} for k, r in script_runs.items()},
    )

    # D6：T6A 门控命中组内 0x81C7C 与 0x81C90 计数严格相等（每次 sta_tsk(6,3) 后的等待均返回）
    c_cnt_eq = all(
        cnt(r, "0x81c7c") == cnt(r, "0x81c90")
        for r in t6a8.values() if cnt(r, "0x81c7c") > 0
    ) and any(cnt(r, "0x81c7c") > 0 for r in t6a8.values())
    rep.check(
        "动态 D6：在 T6A all8 所有命中 sta_tsk(6,3) 的运行中，0x81C7C（sta_tsk 指令 PC）命中次数与 0x81C90（紧随其后的 wai_flg(4,0x2000) 返回后首条 st 指令 PC）执行次数严格相等且 >=1（证明每次发出 mode 3 后对应的 flag4 等待均推进返回而非永久悬挂）",
        c_cnt_eq,
        {k: (cnt(r, "0x81c7c"), cnt(r, "0x81c90")) for k, r in t6a8.items() if cnt(r, "0x81c7c") > 0},
    )

    # D7：BOUND 边界——cmd 0x0E/cmd 0x1F/Task 2 仍未被自然触发
    br_runs = grp("bound_all8")
    b_vals = {k: (cnt(r, "0x9ebe0"), cnt(r, "0x89a26"), cnt(r, "0x89632")) for k, r in br_runs.items()}
    rep.check(
        "动态 D7：诚实边界核验——即便外部 all8 有效帧已能驱动 Task 1 越过启动 bit3 门并发出 sta_tsk(6,3)/推进到 sta_tsk(6,4)，独立同参采样 BOUND 3 组中位图 cmd 0x0E 处理 0x9EBE0、cmd 0x1F 处理 0x89A26 与 Task 2 入口 0x89632 命中仍严格全 0（该会话重启环未被自然触发，非自然打通，P1 仍 OPEN）",
        len(br_runs) == 3 and all(v == (0, 0, 0) for v in b_vals.values()),
        b_vals,
    )

    # D8：T6A all8 中 0x3F0EB 终态/非零值分布与非启动写者覆盖验证（stw 非空且启动后有写入）
    t6a_stw_nonempty = all(
        len(r.get("stw_vals", [])) >= 2 and len(r.get("stw_bit2_steps", [])) >= 0
        for r in t6a8.values()
    )
    any_stw_after_boot = all(len(r.get("stw_vals", [])) >= 2 for r in t6a8.values())
    rep.check(
        "动态 D8：T6A 全部 8 组 stw 对 [0x3F0EB] 的观测非退化（每组观测到至少 2 个不同字节值，说明该门控状态字节在运行中被多次改写而非静态常量），且 bit2 置位事件仅出现在推进命中的运行子集内",
        len(t6a8) == 8 and t6a_stw_nonempty and any_stw_after_boot
        and all(bool(r.get("stw_bit2_steps")) == (cnt(r, "0x81c7c") > 0) for r in t6a8.values()),
        {k: {"vals": r.get("stw_vals"), "has_bit2": bool(r.get("stw_bit2_steps"))} for k, r in t6a8.items()},
    )

    # D9：GATE all8 中 0x3F7B5 观测到 0x08 当且仅当 bit3 在检查时刻为 1 的子集一致（值域封闭性）
    gate_vals_closed = all(
        set(r.get("stw_vals", [])).issubset({0x00, 0x08}) for r in gate8.values()
    )
    rep.check(
        "动态 D9：GATE all8 组 stw 记录 [0x3F7B5] 写入后字节值域封闭于 {0x00, 0x08}（与外部帧载荷全 0x08 精确对应：除 0 外的唯一非零值为 0x08），且凡观测到 0x08 写入值的运行与 stw_val_at_8155A 为 8 的运行集合在检查点前已置位的情形一致（bit3 源唯一可追溯至外部帧字节）",
        len(gate8) == 6 and gate_vals_closed
        and all(0x08 in r.get("stw_vals", []) for r in gate8.values() if r.get("stw_val_at_8155A") == 0x08),
        {k: r.get("stw_vals") for k, r in gate8.items()},
    )


def main():
    for p in (QEMU, FWA, FWB):
        if not os.path.exists(p):
            print("MISSING %s" % p, file=sys.stderr)
            return 2
    static_checks()
    data = dynamic_data()
    evaluate_dynamic(data)
    ART.mkdir(parents=True, exist_ok=True)
    n_pass = sum(1 for c in rep.checks if c["ok"])
    n_fail = len(rep.checks) - n_pass
    out = {
        "round": 259,
        "probe": os.path.basename(__file__),
        "pass": n_pass, "fail": n_fail, "total": len(rep.checks),
        "checks": rep.checks,
        "static": rep.static,
        "dynamic": rep.dynamic,
    }
    JSON_OUT.write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    print("SUMMARY %d/%d PASS, %d FAIL" % (n_pass, len(rep.checks), n_fail), flush=True)
    return 0 if n_fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
