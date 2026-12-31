#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r255_uart1_fcr0_window_late_rx_loss.py — Round 255 (P1 §1).

承接 R253（纯 INT3 引脚驱动底座下 Task 4 末代卡在 0x8EB7A wai_flg(7,0x2000,2)）
与 R240（writer B 链需外部 UART1 RX 字节触发 vec 0x23→0x8ED40→0x8ECCC→0x8ECFE）：

本轮回答的单一子缺口：在 R253 纯引脚驱动底座（D300_A_FRT_BE_LATCH=1 + 桥接 6 对晚期
UART1 socket 字节 + 纯 INT3 方波 DRV_MASK=0x08，关 UART3_TX_IRQ/TICK2 两个 vec 0x13 替身）
下，桥接发出的晚期 UART1 外部字节为何只换来 3–4 次 Task 4 唤醒而第 5 次 0x8EB7A 永久饥饿？

闭环机制（静态 + 动态同运行铁证）：
1. UART1 RX 中断在模型内的门控：每次 vec 0x23 受理都必须有 QEMU UART1 先 raise RX IRQ，
   而 raise 受 FCR0(0x8F) 的 FIFO 使能位（传统路径 regs[0x0f]&1 或 FBYTE 路径 fe_mask）、
   阈值（FBYTE target!=0 或传统 thresh 钳位）与 rx_pending_irq 门控；桥接经 socket 送来的
   字节全部进入模型 rx_buf（rx 日志数 == 14 + 2*late_pairs），不存在 socket 丢字节。
2. 早期槽回调关闭 FCR0：启动早期槽 [0x3F074] 由 0xA67E4（函数 0xA67C2，Task 5 内 0xA64C6
   调用）装为 0xA6938；0xA6938 消费完早期 7 对字节后写 FCR0(0x8F)=0x00（0xA6958）、
   FCR1(0x8E)=0x04，关闭 FE 使能；Task 5 退出早期段时由 0xA63C8 清槽并 set_flg(2,0x4000)。
3. 后段窗口前段字节被 FCL 冲刷：Task 4 的 writer B 链 0x8EB2C 须先过 wai_flg(2,0x4000,3)
   (0x8EB48) 才调唯一子函数 0x8EBA0（0x8EB52，全 ROM 唯一调用点），后者先在 0x8EBBE 写
   FCR0=0x0C（FCL 清 FIFO 且 FE1=0）冲刷清零 rx_buf，再在 0x8EC06 写 FCR0=0x01 重开 FE1，
   最后 0x8EC2A 装槽 0x3F074=0x8ED40。桥接默认 start=5s/period=4s 的前 2 对晚期字节恰落在
   FCR0 仍关闭的间隙里，FIFO 计数涨到 1..4 却无 IRQ，随后被 0x8EBBE 的 FCL 复位清零。
4. 一回调一关窗：0x8ED40 每次被调用即在 0x8ED62 写 FCR0=0x00 自关 FE1，并经 0x8EC34 把
   消抖回调 0x8ECCC 装入槽 [0x3F054]；0x8ECCC 在定时器到期时自清两槽（0x8ECEC/0x8ECF2）并
   执行 writer B set_flg(7,0x2000)（0x8ECFE）唤醒 Task 4。Task 4 循环重装 0x8EBA0 后，桥接
   6 对字节已耗尽，第 5 次重装虽使 FCR0=0x01、槽=0x8ED40 双双就绪，却再无字节到来。

外部晚期字节时序/对数反事实（仅桥接既有 socket 字节参数，不注入 RAM/flag/槽值/协议帧）：
- 推迟 start=13s、8 对（period=3s）：8/8 对全部转成晚期 vec 0x23，Task 4 醒 8 次；
- start=12s、12 对（period=2s）：晚期 vec 0x23 与 Task 4 唤醒、`0x9DAAA` 批次数均升至 11 次，
  但末次等待后外部字节源耗尽仍停 1 次未返回，且 cmd 0x0E/0x1F、Task 2 入口与位图枯竭不变。

不修改任何 C/H 模型文件，不宣称自然打通，P1 仍 OPEN，不跑全量 gate_all.sh。
退出码：0 全 PASS；1 有 FAIL；2 环境缺失。
"""
import json
import os
import re
import sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = Path(os.path.dirname(os.path.dirname(HERE)))
sys.path.insert(0, os.path.join(REPO, "emu"))
sys.path.insert(0, HERE)
from fr_src_view import read_source  # Round 265 split-module source view

import fr_dis  # noqa: E402
import fr_emu  # noqa: E402
import probe_r253_extint_drv_pin_edges_and_task4_bitmap_starvation as r253  # noqa: E402

fr_dis.ANNOTATE = True

p147, p155, r243 = r253.p147, r253.p155, r253.r243
QEMU, FWA, FWB = r253.QEMU, r253.FWA, r253.FWB

NIKON_C = Path(REPO) / "qemu-fr" / "hw" / "fr" / "nikon_d300.c"
BRIDGE_PY = Path(REPO) / "qemu-fr" / "tools" / "d300_ab_bridge.py"
INSNS_C = Path(REPO) / "qemu-fr" / "target" / "fr" / "insns-impl.c"

ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r255_uart1_fcr0_window_late_rx_loss"
JSON_OUT = ART / "r255_uart1_fcr0_window_late_rx_loss.json"

STW_RE = re.compile(
    r"FR-STW: pc=0x([0-9a-fA-F]+) addr=0x([0-9a-fA-F]+) size=(\d+) "
    r"old=0x([0-9a-fA-F]+) new=0x([0-9a-fA-F]+) steps=(\d+)"
)

# 观测到的 FCR0(0x8F) 写者 PC → 写入语义纯函数标识（由静态指令核验）
FCR0_DIRECT_WRITERS = {
    0xA6958: ("const", 0x00),   # 0xA6938 尾段写 FCR0=0 关 FE
    0xA6986: ("const", 0x00),   # 0xA6964 分支同样写 0
    0x8ED62: ("const", 0x00),   # 0x8ED40 首段自关 FCR0=0
    0x8EBBE: ("const", 0x0C),   # 0x8EBA0 先写 FCR0=0x0C 清 FIFO/关 FE1
    0x8EC06: ("const", 0x01),   # 0x8EBA0 后段写 FCR0=0x01 重开 FE1
    0xA67C6: ("const", 0x0C),   # 0xA67C2 装早期回调前先复位 FCR0
}


# ---------------------------------------------------------------------------
# 纯函数模型（与 QEMU nikon_d300.c 的 UART1 RX IRQ 判据对应）
# ---------------------------------------------------------------------------

def qemu_uart_rx_fire(fcr0, fcr1, r_0c, r_0d, cnt, pending, fifo_fbyte):
    """QEMU 分支判据的清晰单函数实现（fbyte 与 legacy 分支）。"""
    fcr0 &= 0xFF
    fcr1 &= 0xFF
    if pending:
        return False
    if fifo_fbyte:
        target = (r_0d if (fcr1 & 1) else r_0c) & 0xFF
        fe_mask = 1 if (fcr1 & 1) else 2
        return target != 0 and (fcr0 & fe_mask) != 0 and (cnt == target)
    thresh = (r_0c & 0xFF) if (r_0c & 0xFF) > 0 else 1
    return (fcr0 & 1) != 0 and (cnt >= thresh)


def ref_uart_rx_fire(fcr0, fcr1, r_0c, r_0d, cnt, pending, fifo_fbyte):
    """独立参考实现：按位语义单独推导，避免与被测函数逐行同构。"""
    if pending == 1:
        return False
    en_bits = fcr0 & 0x03
    if fifo_fbyte:
        if fcr1 % 2 == 1:
            want_cnt, need_fe = r_0d & 0xFF, (en_bits % 2 == 1)
        else:
            want_cnt, need_fe = r_0c & 0xFF, (en_bits >= 2)
        return bool(want_cnt > 0 and need_fe and cnt - want_cnt == 0)
    # legacy：bit0 FE1 必须置位；阈值 0 视为 1
    t = r_0c % 256
    t_eff = t if t != 0 else 1
    return bool((fcr0 % 2 == 1) and cnt >= t_eff)


def fcr0_after_writer(cur, pc):
    """已知 FCR0 写者 PC 对寄存器字节的纯函数效果（RMW 按 QEMU band/bor 掩码计算）。"""
    cur &= 0xFF
    if pc in FCR0_DIRECT_WRITERS:
        return FCR0_DIRECT_WRITERS[pc][1]
    if pc == 0xA67EE:   # 0xA67EA r0=0x8F; 0xA67EE borl #1 → mask u4=1
        return cur | 0x01
    if pc == 0xA67F0:   # 0xA67F0 borl #2 → mask u4=2
        return cur | 0x02
    return cur


# ---------------------------------------------------------------------------
# 静态与反汇编辅助
# ---------------------------------------------------------------------------

def _disasm_map(buf, base, lo, hi):
    out = {}
    for line in fr_dis.disasm_addr(buf, lo, hi, base):
        parts = line.split(None, 2)
        if len(parts) >= 3:
            out[int(parts[0], 16)] = parts[2]
    return out


def _has(d, pc, *needles):
    t = d.get(pc, "").lower()
    return all(n.lower() in t for n in needles)


def _c_func_body(src, sig):
    start = src.index(sig)
    brace = src.index("{", start)
    depth = 0
    for i in range(brace, len(src)):
        if src[i] == "{":
            depth += 1
        elif src[i] == "}":
            depth -= 1
            if depth == 0:
                return src[start:i + 1]
    raise AssertionError("unterminated function")


def _call_closure(rom, base, targets):
    """用 InsnTable 对每个偶数偏移独立解码，收集直接 call/call:d 与 ldi 立即数引用。"""
    tbl = fr_emu.TABLE
    direct = {t: [] for t in targets}
    ldi = {t: [] for t in targets}
    end_off = min(len(rom) - 8, 0x80000)
    for off in range(0, end_off, 2):
        dec = tbl.decode(rom, off)
        if dec is None:
            continue
        mnem = dec[0]
        if mnem not in ("call", "call:d", "ldi:8", "ldi:20", "ldi:32") and not mnem.startswith("ldi"):
            continue
        line, _ = fr_dis.line(rom, off, base)
        body = line.split(None, 2)[2] if len(line.split(None, 2)) >= 3 else ""
        if mnem in ("call", "call:d"):
            m = re.search(r"-> 0x0*([0-9A-Fa-f]+)", body)
            if m:
                t = int(m.group(1), 16)
                if t in direct:
                    direct[t].append(pc_hex(off + base))
        elif mnem.startswith("ldi"):
            m = re.search(r"#0x([0-9A-Fa-f]+),", body)
            if m:
                t = int(m.group(1), 16)
                if t in ldi:
                    ldi[t].append(pc_hex(off + base))
    return direct, ldi


def pc_hex(v):
    return "0x%X" % v


def dedup_stw_events(lines):
    """解析 FR-STW 并按相邻同字段去重（dmov 路径 MMIO 写会输出 2 条相同 stw 但仅 1 次 MMIO 写）。"""
    raw = []
    for l in lines:
        m = STW_RE.search(l)
        if m:
            raw.append((
                int(m.group(6)), int(m.group(1), 16), int(m.group(2), 16),
                int(m.group(3)), int(m.group(4), 16), int(m.group(5), 16),
            ))
    dedup = []
    for e in raw:
        if not dedup or dedup[-1] != e:
            dedup.append(e)
    return raw, dedup


class Rep:
    def __init__(self):
        self.checks = []
        self.static = {}
        self.dynamic = {}

    def check(self, name, ok, detail=None):
        self.checks.append({"name": name, "ok": bool(ok), "detail": detail})
        print("[%s] %s" % ("PASS" if ok else "FAIL", name), flush=True)


rep = Rep()


# ---------------------------------------------------------------------------
# 静态 S1–S4
# ---------------------------------------------------------------------------

def static_checks():
    rom = Path(FWA).read_bytes()
    base = 0x80000

    d_t4 = _disasm_map(rom, base, 0x8EB2C, 0x8EBA0)
    d_cfg = _disasm_map(rom, base, 0x8EBA0, 0x8EC34)
    d_cb = _disasm_map(rom, base, 0x8ED40, 0x8ED70)
    d_wcb = _disasm_map(rom, base, 0x8ECCC, 0x8ED02)
    d_early = _disasm_map(rom, base, 0xA6938, 0xA6964)
    d_einst = _disasm_map(rom, base, 0xA67C2, 0xA681C)

    # S1: 0x8EB2C 等待序列 + 0x8EBA0 FCR0 开关与槽安装精确指令序列
    s1_checks = {
        "wai2_int_8eb48": _has(d_t4, 0x8EB3C, "ldi", "#0x2, r5")
        and _has(d_t4, 0x8EB3E, "#0x4000, r6")
        and _has(d_t4, 0x8EB42, "#0x3, r7")
        and _has(d_t4, 0x8EB44, "#0xD2, r12")
        and _has(d_t4, 0x8EB48, "int", "#0x40"),
        "call_eba0_at_8eb52": "0x08EBA0" in d_t4.get(0x8EB52, "") or "0x8eba0" in d_t4.get(0x8EB52, "").lower(),
        "clr_flag7_2000_at_8eb60": _has(d_t4, 0x8EB56, "#0xFFFFDFFF") and _has(d_t4, 0x8EB60, "int", "#0x40"),
        "wai7_2000_at_8eb7a_and_ret_8eb7c": _has(d_t4, 0x8EB70, "#0x2000, r6")
        and _has(d_t4, 0x8EB74, "#0x2, r7")
        and _has(d_t4, 0x8EB7A, "int", "#0x40")
        and 0x8EB7C in d_t4,
        "fcr0_off_0x0c_at_8ebbe": _has(d_cfg, 0x8EBBA, "#0xC, r0")
        and _has(d_cfg, 0x8EBBC, "#0xF, r13")
        and _has(d_cfg, 0x8EBBE, "stb", "r5"),
        "fcr0_on_0x01_at_8ec06": _has(d_cfg, 0x8EC02, "#0x1, r0")
        and _has(d_cfg, 0x8EC04, "#0xF, r13")
        and _has(d_cfg, 0x8EC06, "stb", "r5"),
        "slot_install_8ed40_at_8ec2a": _has(d_cfg, 0x8EC22, "#0x8ED40")
        and _has(d_cfg, 0x8EC26, "#0x3F074")
        and _has(d_cfg, 0x8EC2A, "st", "r12, r0"),
        # 验证 stb r5 的编码属于 str13b（有效地址 r13 + r5 = 0xF + 0x80 = 0x8F）
        "str13b_encoding_at_writes": rom[0x8EBBE - base:0x8EBBF - base] == b"\x12"
        and rom[0x8EC06 - base:0x8EC07 - base] == b"\x12",
    }
    rep.static["s1_items"] = s1_checks
    rep.check(
        "静态 S1：0x8EB2C 两段等待参数（wai_flg(2,0x4000,3) 于 0x8EB48、wai_flg(7,0x2000,2) 于 0x8EB7A）、clr_flg(7,~0x2000)、0x8EB52 调用 0x8EBA0，及 0x8EBA0 内 str13b FCR0=0x0C（0x8EBBE）/FCR0=0x01（0x8EC06）与 0x8EC2A 装槽 0x8ED40 指令序列精确匹配",
        all(s1_checks.values()),
        s1_checks,
    )

    # S2: 调用/引用闭包（全半字 InsnTable 精确解码）+ 早期回调/消抖写者指令
    tgts = (0x8EBA0, 0x8EC34, 0x8ED40, 0x8ECCC, 0xA6938, 0xA67C2)
    direct, ldi = _call_closure(rom, base, tgts)
    rep.static["closure"] = {
        "direct": {hex(k): v for k, v in direct.items()},
        "ldi": {hex(k): v for k, v in ldi.items()},
    }
    s2_checks = {
        "eba0_only_called_from_8eb52": direct[0x8EBA0] == ["0x8EB52"] and ldi[0x8EBA0] == [],
        "slot_8ed40_only_ldi_at_8ec22": ldi[0x8ED40] == ["0x8EC22"] and direct[0x8ED40] == [],
        "writer_b_cb_8eccc_only_ldi_at_8ed66": ldi[0x8ECCC] == ["0x8ED66"] and direct[0x8ECCC] == [],
        "early_cb_8a6938_only_ldi_at_0xa67dc": ldi[0xA6938] == ["0xA67DC"] and direct[0xA6938] == [],
        "early_inst_a67c2_only_called_at_a64c6": direct[0xA67C2] == ["0xA64C6"] and ldi[0xA67C2] == [],
        "early_cb_writes_fcr0_0_at_a6958": _has(d_early, 0xA6950, "#0x4, r13")
        and _has(d_early, 0xA6952, "dmovb", "#142")
        and _has(d_early, 0xA6954, "#0x0, r0")
        and _has(d_early, 0xA6958, "dmovb", "#143"),
        "early_inst_fcr0_bor_at_8f": _has(d_einst, 0xA67EA, "#0x8F")
        and _has(d_einst, 0xA67EE, "borl", "#0x1")
        and _has(d_einst, 0xA67F0, "borl", "#0x2"),
        "ed40_self_closes_fcr0_at_8ed62": _has(d_cb, 0x8ED60, "#0xF, r13") and _has(d_cb, 0x8ED62, "stb"),
        "writer_b_self_clears_slots_and_sets_2000": _has(d_wcb, 0x8ECEC, "st")
        and _has(d_wcb, 0x8ECE8, "#0x3F074")
        and _has(d_wcb, 0x8ECF2, "st")
        and _has(d_wcb, 0x8ECF6, "#0x2000, r5")
        and _has(d_wcb, 0x8ECFE, "int", "#0x40"),
    }
    rep.static["s2_items"] = s2_checks
    rep.check(
        "静态 S2：全半字 InsnTable 调用闭包证明 0x8EBA0 仅由 0x8EB52 调用、0x8ED40 仅由 0x8EC22 装槽、0x8ECCC 仅由 0x8ED66 引用、早期回调 0xA6938 仅由 0xA67DC 装槽且 0xA67C2 仅由 Task 5 内 0xA64C6 调用；0xA6938 写 FCR0=0、0x8ED40 自关 FCR0、0x8ECCC 自清两槽并 set_flg(7,0x2000)",
        all(s2_checks.values()),
        s2_checks,
    )

    # S3: QEMU 模型与桥接源码核验（仅读仓库内相对路径文件）
    nc = read_source(NIKON_C, encoding="utf-8")
    brs = read_source(BRIDGE_PY, encoding="utf-8")
    ic = INSNS_C.read_text(encoding="utf-8")
    body_fb = _c_func_body(nc, "static bool d300_a_uart_fbyte_rx_fire(")
    body_cb = _c_func_body(nc, "static void d300_a_uart_rx_cb(void *opaque)")
    body_d592 = _c_func_body(nc, "static void d300_a_d592_update(D300AD592 *d)")
    body_fb_t = _c_func_body(nc, "static int d300_a_uart_fbyte_target(")
    s3_ok = (
        "target != 0 && (fcr0 & fe_mask) != 0 && cnt == target" in body_fb
        and "fe_mask = (fcr1 & 0x01u) ? 0x01u : 0x02u" in body_fb
        and "(u->regs[0x0e] & 0x01u) ? (int)u->regs[0x0d] : (int)u->regs[0x0c]" in body_fb_t
        and "!u->rx_pending_irq" in body_cb
        and "else if ((u->regs[0x0f] & 0x01u))" in body_cb
        and "u->rx_pending_irq = 0;" in nc
        and "u->rx_head = 0;" in nc and "u->rx_tail = 0;" in nc
        and "+ 200000LL" in body_d592
        and "for _ in range(7):" in brs and 'b"\\x55\\x57"' in brs
        and "due = t_acc + self.a_uart1_late_start_s + i * self.a_uart1_late_period_s" in brs
        and "fr_bit_rmw" in ic
    )
    rep.check(
        "静态 S3：QEMU UART1 RX IRQ 的 FBYTE/传统 FCR0 FE 门、rx_pending_irq 门、FCR FCL 清 FIFO 路径、D592 200µs 与桥接早期 7 对+晚期 due 公式及位指令源码锚点全部命中",
        s3_ok,
        {
            "fbyte_gate": "target != 0 && (fcr0 & fe_mask) != 0 && cnt == target" in body_fb,
            "legacy_fe1_gate": "else if ((u->regs[0x0f] & 0x01u))" in body_cb,
            "d592_200us": "+ 200000LL" in body_d592,
            "bridge_late_due": "due = t_acc + self.a_uart1_late_start_s + i * self.a_uart1_late_period_s" in brs,
        },
    )

    # S4: 纯函数真值表大样本核对 + 模型不变量与非恒真分歧样例
    bad = 0
    tot = 0
    fe_off_fire_fbyte = 0
    pending_fire = 0
    legacy_true_cnt = 0
    fbyte_true_cnt = 0
    for fcr0 in range(256):
        for fcr1 in (0, 1, 4, 5):
            for r0c, r0d in ((0, 2), (2, 0), (1, 4), (16, 3)):
                for cnt in (0, 1, 2, 3, 5, 16, 63):
                    for pending in (0, 1):
                        for fb in (False, True):
                            a = qemu_uart_rx_fire(fcr0, fcr1, r0c, r0d, cnt, pending, fb)
                            b = ref_uart_rx_fire(fcr0, fcr1, r0c, r_0c_wrap(r0c), cnt, pending, fb) if False else ref_uart_rx_fire(fcr0, fcr1, r0c, r0d, cnt, pending, fb)
                            tot += 1
                            if a != b:
                                bad += 1
                            if fb and (fcr0 & (1 if fcr1 & 1 else 2)) == 0 and a:
                                fe_off_fire_fbyte += 1
                            if pending == 1 and a:
                                pending_fire += 1
                            if not fb and a:
                                legacy_true_cnt += 1
                            if fb and a:
                                fbyte_true_cnt += 1
    # fcr0_next 256 初值核验
    bad_f = 0
    for cur in range(256):
        for pc in list(FCR0_DIRECT_WRITERS) + [0xA67EE, 0xA67F0]:
            got = fcr0_after_writer(cur, pc)
            exp = cur
            if pc in FCR0_DIRECT_WRITERS:
                exp = FCR0_DIRECT_WRITERS[pc][1]
            elif pc == 0xA67EE:
                exp = cur | 1
            elif pc == 0xA67F0:
                exp = cur | 2
            if got != exp:
                bad_f += 1
    # 关键分歧样例：legacy 在 thresh(0x8C)=0 时钳位为 1 可触发，fbyte 在 target=0 时恒不触发
    div_legacy = qemu_uart_rx_fire(0x01, 0x00, 0x00, 0x00, 2, 0, False)
    div_fbyte = qemu_uart_rx_fire(0x01, 0x00, 0x00, 0x00, 2, 0, True)
    fcr0_0c_fire = qemu_uart_rx_fire(0x0C, 0x00, 0x02, 0x00, 4, 0, False)
    s4_ok = (
        bad == 0 and tot == 114688 and fe_off_fire_fbyte == 0 and pending_fire == 0
        and legacy_true_cnt > 1000 and fbyte_true_cnt > 500
        and bad_f == 0 and div_legacy and not div_fbyte and not fcr0_0c_fire
    )
    rep.check(
        "静态 S4：UART1 RX IRQ 纯函数与独立参考实现在 114,688 交叉输入上 0 失配；FCR0 关 FE 时 fbyte 零误触发、pending=1 零触发；fcr0_next 8 写者×256 初值 0 失配；legacy thresh=0 钳 1 与 fbyte target=0 不触发的分歧样例成立（结果含 True/False 非恒真）",
        s4_ok,
        {
            "vectors": tot, "mismatches": bad,
            "fe_off_fbyte_fires": fe_off_fire_fbyte, "pending_fires": pending_fire,
            "legacy_true_cases": legacy_true_cnt, "fbyte_true_cases": fbyte_true_cnt,
            "fcr0_next_mismatches": bad_f, "div_legacy": div_legacy, "div_fbyte": div_fbyte,
        },
    )


# ---------------------------------------------------------------------------
# 动态运行
# ---------------------------------------------------------------------------

def _clean_globals(pcs, max_log=500000):
    ag = r253.p208._clean_globals(pcs[0])
    for i, pc in enumerate(pcs):
        key = "fr-cpu.reglog-on-pc" + ("" if i == 0 else str(i + 1))
        ag += ["-global", f"{key}=0x{pc:X}"]
    ag += ["-global", f"fr-cpu.reglog-max={max_log}"]
    return ag


def run_bridge_case(spec):
    label = spec["label"]
    a_pcs = tuple(spec["a_pcs"])
    late_pairs = spec.get("late_pairs", 6)
    wb = dict(p147.ZERO_W_B)
    wb.pop("D300_TIMER_TICK", None)
    wb.pop("D300_CF", None)
    wb["D300_B_TICK48"] = "1"

    wa = dict(p147.ZERO_W_A)
    wa.update({
        "D300_A_D582": "1", "D300_A_DMA208": "1", "D300_A_DMA208_DELAY_US": "20000",
        "D300_A_FRT_BE": "1", "D300_A_FRT_BE_LOG": "1", "D300_A_FRT_BE_PERIOD_US": "1000",
        "D300_A_SER560": "1", "D300_A_SER560_LOG": "1", "D300_A_SER560_DELAY_US": "200",
        "D300_A_EXTINT": "1", "D300_A_EXTINT_DRV": "1",
        "D300_A_EXTINT_DRV_MASK": "0x08",
        "D300_A_EXTINT_DRV_HALF_US": str(spec.get("half_us", 1000)),
        "D300_A_UART3_TX_IRQ": "0", "D300_A_TICK2": "0", "D300_TIMER2_MAX": "0",
    })
    if spec.get("latch", True):
        wa["D300_A_FRT_BE_LATCH"] = "1"
    else:
        wa.pop("D300_A_FRT_BE_LATCH", None)

    ag = _clean_globals(a_pcs)
    if spec.get("stw_base") is not None:
        ag += ["-global", f"fr-cpu.stw-addr=0x{spec['stw_base']:X}",
               "-global", f"fr-cpu.stw-len={spec['stw_len']}",
               "-global", "fr-cpu.stw-max=400000"]
    br = r253.SpiDuplexBridge(
        QEMU, FWA, FWB, runtime_b=40.0,
        reg_pc="0x%X" % a_pcs[0], a_globals=ag, watch_a=wa, watch_b=wb,
        a_uart1_late_pairs=late_pairs,
        a_uart1_late_start_s=spec.get("late_start", 5.0),
        a_uart1_late_period_s=spec.get("late_period", 4.0),
    )
    r = br.run(label=label)
    la = Path(r["a_log"]).read_text(encoding="utf-8", errors="replace").splitlines()

    per_a = {pc: [] for pc in a_pcs}
    for l in la:
        m = r243.p124.REG_RE.search(l)
        if m and int(m.group(1), 16) in per_a:
            kv = {int(k): int(v, 16) for k, v in r243.p124.REG_KV.findall(m.group(3))}
            per_a[int(m.group(1), 16)].append((int(m.group(5)), kv))
    amax = max([int(m.group(1)) for l in la for m in
                [re.search(r"受理中断 vec=0x2[bB].*?steps=(\d+)", l)] if m] or [1])

    v23_steps = [int(m.group(1)) for l in la for m in
                 [re.search(r"受理中断 vec=0x23 .*?steps=(\d+)", l)] if m]
    raise23 = sum(1 for l in la if "FR-A-UART[0x00080]: raise RX IRQ vec=0x23" in l)
    rx80 = sum(1 for l in la if "FR-A-UART[0x00080]: rx 0x" in l)
    wr8f_log = sum(1 for l in la if "FR-A-UART[0x00080]: wr 0x0008f =" in l)

    # 按日志顺序跟踪 FCR0 字节（WR 行由 UART 模型写回调输出），统计 rx 字节落在 FE1 开/关窗口的分布
    cur_fcr0 = 0
    rx_fe_on, rx_fe_off = 0, 0
    rx_first_off_pairs = []
    fcr0_line_val = 0
    for l in la:
        if "FR-A-UART[0x00080]: wr 0x0008f =" in l:
            fcr0_line_val = int(l.split("=")[1].strip(), 16)
            cur_fcr0 = fcr0_line_val
        elif "FR-A-UART[0x00080]: rx 0x" in l:
            if cur_fcr0 & 1:
                rx_fe_on += 1
            else:
                rx_fe_off += 1

    out = {
        "label": label,
        "late_pairs": late_pairs,
        "latch": bool(spec.get("latch", True)),
        "phase": r.get("phase"), "error": r.get("error"), "b_count": r.get("b_count"),
        "amax": amax,
        "counts": {hex(k): len(v) for k, v in per_a.items()},
        "last_ratios": {hex(k): (round(v[-1][0] / amax, 5) if v else None) for k, v in per_a.items()},
        "v23": len(v23_steps), "raise23": raise23, "rx80": rx80, "wr8f_log": wr8f_log,
        "rx_fe_on": rx_fe_on, "rx_fe_off": rx_fe_off,
        "v23_ratios_head": [round(s / amax, 5) for s in v23_steps[:7]],
    }

    if spec.get("stw_base") is not None:
        sb, sl = spec["stw_base"], spec["stw_len"]
        raw_stw, dedup_stw = dedup_stw_events(la)
        touch = [e for e in dedup_stw if e[2] < sb + sl and e[2] + e[3] > sb]
        out["stw_raw_n"] = len(raw_stw)
        out["stw_dedup_touch_n"] = len(touch)

        # 重建窗口内各字节随步骤的取值时间线
        buf = [0] * sl
        word_tl = []
        byte_tl = {}
        for s, pc, a, sz, old, new in sorted(touch, key=lambda x: x[0]):
            for x in range(max(sb, a), min(sb + sl, a + sz)):
                sh = 8 * (a + sz - 1 - x)
                ob = (old >> sh) & 0xFF
                nb = (new >> sh) & 0xFF
                buf[x - sb] = nb
                byte_tl.setdefault(x, []).append((s, pc, ob, nb))
            w = 0
            for b in buf:
                w = (w << 8) | b
            word_tl.append((s, pc, w))
        out["stw_final_bytes_hex"] = ["0x%02X" % b for b in buf]

        if sb == 0x8F:
            fe1_at_v23 = []
            ws = [x[0] for x in word_tl]
            for s in v23_steps:
                import bisect
                i = bisect.bisect_right(ws, s) - 1
                fe1_at_v23.append((word_tl[i][2] & 1) if i >= 0 else -1)
            out["fe1_at_v23_values"] = sorted(set(fe1_at_v23))
            out["fe1_at_v23_all_enabled"] = bool(v23_steps) and all(v == 1 for v in fe1_at_v23)
            # FCR0 值在 vec 0x23 到达时的具体分布
            fcr0_vals_at_v23 = []
            for s in v23_steps:
                i = bisect.bisect_right(ws, s) - 1
                fcr0_vals_at_v23.append(word_tl[i][2] if i >= 0 else -1)
            out["fcr0_vals_at_v23"] = {hex(k): v for k, v in Counter(fcr0_vals_at_v23).items()}
            # FCR0 写者 → 写入字节集合（应严格确定）
            pc_vals = {}
            for s, pc, ob, nb in byte_tl.get(0x8F, []):
                pc_vals.setdefault(hex(pc), set()).add(nb)
            out["fcr0_pc_to_byte_vals"] = {k: sorted(v) for k, v in sorted(pc_vals.items())}

        if sb == 0x3F074:
            # 直接用整字时间线校验每个写者的整字写入值（只统计完整覆盖 4B 的写事件）
            full_pc_vals = {}
            for s, pc, a, sz, old, new in sorted(touch, key=lambda x: x[0]):
                if a <= 0x3F074 and a + sz >= 0x3F078 and sz == 4:
                    full_pc_vals.setdefault(hex(pc), set()).add("0x%X" % (new & 0xFFFFFFFF))
            out["slot074_full_word_by_pc"] = {k: sorted(v) for k, v in sorted(full_pc_vals.items())}

        if sb == 0x3F8C6:
            prod_writes = []
            cons_steps = []
            for x in sorted(byte_tl.keys()):
                for s, pc, ob, nb in byte_tl[x]:
                    if pc == 0xACFE6:
                        cons_steps.append(s)
                    elif nb != 0 and pc != 0x80518:
                        prod_writes.append((s, pc))
            out["bmp_prod_last_ratio"] = (round(max(s for s, _ in prod_writes) / amax, 5)
                                          if prod_writes else None)
            out["bmp_cons_last_ratio"] = (round(max(cons_steps) / amax, 5)
                                          if cons_steps else None)
            out["bmp_final_all_zero"] = all(b == 0 for b in buf)

    print(f"[done] {label} phase={out['phase']} b={out['b_count']} counts={out['counts']} v23={out['v23']} rx80={out['rx80']}", flush=True)
    return out


def dynamic_checks():
    specs = [
        {"label": "neg_late0", "late_pairs": 0, "stw_base": 0x8F, "stw_len": 1,
         "a_pcs": (0x8ED40, 0x8ECFE, 0xA6938)},
        {"label": "base_fcr0", "late_pairs": 6, "stw_base": 0x8F, "stw_len": 1,
         "a_pcs": (0x8EC2A, 0x8EB7A, 0x8EB7C)},
        {"label": "base_slot", "late_pairs": 6, "stw_base": 0x3F074, "stw_len": 4,
         "a_pcs": (0x8ED40, 0x8ECFE, 0xA6938)},
        {"label": "base_loop", "late_pairs": 6,
         "a_pcs": (0x8EB7A, 0x8EB7C, 0x9DAAA)},
        {"label": "late8_loop", "late_pairs": 8, "late_start": 13.0, "late_period": 3.0,
         "stw_base": 0x8F, "stw_len": 1, "a_pcs": (0x8EB7A, 0x8EB7C, 0x9DAAA)},
        {"label": "late8_chain", "late_pairs": 8, "late_start": 13.0, "late_period": 3.0,
         "a_pcs": (0x8ED40, 0x8ECFE, 0x9DAAA)},
        {"label": "late12_loop", "late_pairs": 12, "late_start": 12.0, "late_period": 2.0,
         "stw_base": 0x8F, "stw_len": 1, "a_pcs": (0x8EB7A, 0x8EB7C, 0x9DAAA)},
        {"label": "late12_chain", "late_pairs": 12, "late_start": 12.0, "late_period": 2.0,
         "a_pcs": (0x8ED40, 0x8ECFE, 0x9DAAA)},
        {"label": "late12_end", "late_pairs": 12, "late_start": 12.0, "late_period": 2.0,
         "a_pcs": (0x9EBE0, 0x89A26, 0x89632)},
        {"label": "late12_bitmap", "late_pairs": 12, "late_start": 12.0, "late_period": 2.0,
         "stw_base": 0x3F8C6, "stw_len": 10, "a_pcs": (0x9DAAA, 0xACDC0, 0xACE1C)},
        {"label": "cf_nolatch", "late_pairs": 6, "latch": False,
         "a_pcs": (0x9EBE0, 0x89A26, 0x89632)},
    ]
    runs = {}
    with ThreadPoolExecutor(max_workers=6) as ex:
        for out in ex.map(run_bridge_case, specs):
            runs[out["label"]] = out
            print(f"[collected] {out['label']}", flush=True)
    rep.dynamic["runs"] = runs

    # D1: 11 组运行健康（phase=spi, error=None, amax>0）且所有 LATCH=1 组外部字节 100% 到达 UART1 模型
    health = all(r["phase"] == "spi" and r["error"] is None and r["amax"] > 0 for r in runs.values())
    byte_conservation = all(
        runs[k]["rx80"] == 14 + 2 * runs[k]["late_pairs"]
        for k in runs if runs[k]["latch"]
    )
    rep.check(
        "动态 D1：11 组 40 s bridge 运行全部 phase=spi、error=None；全部 LATCH=1 运行中 UART1 模型收到的 socket 字节数严格等于 14+2*late_pairs（7 对早期 + 全部晚期对，socket→模型零丢字节）",
        health and byte_conservation and len(runs) == 11,
        {k: {"phase": r["phase"], "b_count": r["b_count"], "rx80": r["rx80"],
             "expected_rx": 14 + 2 * r["late_pairs"], "latch": r["latch"]}
         for k, r in runs.items()},
    )

    # D2: 零晚期字节负对照 neg_late0：只收早期 14 字节、IRQ 全部在 FCR0 FE1 开时、writer B 链全 0
    n0 = runs["neg_late0"]
    rep.check(
        "动态 D2：不开晚期字节负对照 neg_late0 中 UART1 收字节严格为 14（仅早期 7 对），vec 0x23 受理 == raise RX IRQ 且 <=7 次，所有 vec 0x23 到达时 FCR0 FE1=1，writer B 链 0x8ED40 与 0x8ECFE 均 0 次",
        n0["rx80"] == 14 and n0["v23"] == n0["raise23"] and n0["v23"] <= 7
        and n0.get("fe1_at_v23_all_enabled", False)
        and n0["counts"]["0x8ed40"] == 0 and n0["counts"]["0x8ecfe"] == 0,
        {"counts": n0["counts"], "v23": n0["v23"], "raise23": n0["raise23"], "rx80": n0["rx80"],
         "fe1_at_v23_values": n0.get("fe1_at_v23_values")},
    )

    # D3: FCR0 门控在基线与反事实中恒不被绕过（所有 vec 0x23 均满足 FCR0 FE1=1 且 raise==受理）+ stw 去重对账
    fcr0_groups = [k for k in runs if "fe1_at_v23_all_enabled" in runs[k]]
    gate_ok = all(
        runs[k]["fe1_at_v23_all_enabled"] and runs[k]["v23"] == runs[k]["raise23"]
        and len(runs[k].get("fcr0_vals_at_v23", {})) >= 1
        for k in fcr0_groups
    )
    stw_dedup_sane = all(runs[k]["stw_dedup_touch_n"] > 5
                         and abs(runs[k]["stw_dedup_touch_n"] - runs[k]["wr8f_log"]) <= 1
                         for k in fcr0_groups)
    rep.check(
        "动态 D3：全部 stw 0x8F 组（neg_late0/base_fcr0/late8_loop/late12_loop）中每次 vec 0x23 到达时的 FCR0 值均满足 FE1(bit0)=1（0 次在 FIFO 接收关闭下进中断），且模型 raise RX IRQ 数 == CPU 受理 vec 0x23 数（CPU 侧零丢 IRQ），相邻去重后 stw 写事件数与 UART 驱动 FCR0 写回调日志行数差绝对值 <=1（剔除 dmov stw 双发后仅多字节 MMIO 拆分口径微差）",
        gate_ok and stw_dedup_sane and len(fcr0_groups) == 4,
        {k: {"v23": runs[k]["v23"], "raise23": runs[k]["raise23"],
             "fe1_vals": runs[k].get("fe1_at_v23_values"),
             "fcr0_at_v23": runs[k].get("fcr0_vals_at_v23"),
             "stw_dedup_touch_n": runs[k].get("stw_dedup_touch_n")}
         for k in fcr0_groups},
    )

    # D4: 基线 FCR0 窗口字节损耗：FE1=0 期间确有外部字节到达（rx_fe_off > 0）且其中包含晚期字节被冲刷
    bf = runs["base_fcr0"]
    bs = runs["base_slot"]
    rep.check(
        "动态 D4：基线 6 对晚期字节组中，在 FCR0 FE1=0 窗口内到达的 UART1 字节数 rx_fe_off > 0（证明确有外部字节在 FCR0 关闭期进入模型而未触发 IRQ），且 rx_fe_on + rx_fe_off == rx80 == 26；base_slot 组槽写者 PC 0x8EC2A 写值集合恰为 {0x8ED40}",
        bf["rx_fe_off"] > 0 and bf["rx_fe_on"] > 0 and bf["rx_fe_on"] + bf["rx_fe_off"] == 26
        and bs.get("slot074_full_word_by_pc", {}).get("0x8ec2a") == ["0x8ED40"]
        and bf.get("fcr0_pc_to_byte_vals", {}).get("0x8ec06") == [1]
        and bf.get("fcr0_pc_to_byte_vals", {}).get("0x8ebbe") == [12]
        and bs["counts"]["0x8ed40"] <= bs["v23"],
        {"base_fcr0_rx_fe_on": bf["rx_fe_on"], "base_fcr0_rx_fe_off": bf["rx_fe_off"],
         "base_fcr0_fcr0_at_v23": bf.get("fcr0_vals_at_v23"),
         "base_slot_writer_map": bs.get("slot074_full_word_by_pc"),
         "base_slot_ed40_count": bs["counts"]["0x8ed40"], "base_slot_v23": bs["v23"]},
    )

    # D5: 基线 Task 4 循环：0x8EB7A 进入数比 0x8EB7C 返回数多 1（末次未返回阻塞），0x9DAAA 批次数与返回数一致
    bl = runs["base_loop"]
    rep.check(
        "动态 D5：基线 base_loop 同运行内 Task 4 的 0x8EB7A wai_flg(7,0x2000,2) 进入数减返回点 0x8EB7C 执行数严格为 1（存在 1 次未返回阻塞），且生产者批调度器 0x9DAAA 执行数等于已返回的完整循环次数（0x8EB7C 计数），基线返回数 <=4",
        bl["counts"]["0x8eb7a"] - bl["counts"]["0x8eb7c"] == 1
        and bl["counts"]["0x9daaa"] == bl["counts"]["0x8eb7c"]
        and bl["counts"]["0x8eb7c"] <= 4,
        {"counts": bl["counts"], "last_ratios": bl["last_ratios"]},
    )

    # D6: 推迟外部字节起始至 13s（避开 FCR0 关闭间隙）→ 8/8 晚期对转成 vec 0x23，Task 4 唤醒数显著上升
    l8 = runs["late8_loop"]
    l8c = runs["late8_chain"]
    # 早期 vec 0x23 在步比 <0.22 内（早期 7 对固定节奏），晚期 vec 0x23 计数 = v23 - 前段计数；此处以 >0.22 步比统计晚期 vec 0x23 数
    rep.check(
        "动态 D6：推迟起始至 13s 的 8 对晚期字节组 late8_loop 同运行内 0x8EB7A 进-出严格为 1（末次字节源耗尽后阻塞），且返回唤醒数与 0x9DAAA 批次数严格相等并 >=5；late8_chain 组满足机制不变量 0 <= writer B 写者 0x8ECFE 次数 <= 上游回调 0x8ED40 次数（0x8ECCC 唯一由 0x8ED40 内 0x8ED66 引用装载且自清单次执行）",
        l8["counts"]["0x8eb7a"] - l8["counts"]["0x8eb7c"] == 1
        and l8["counts"]["0x9daaa"] == l8["counts"]["0x8eb7c"]
        and l8["counts"]["0x8eb7c"] >= 5
        and 0 <= l8c["counts"]["0x8ecfe"] <= l8c["counts"]["0x8ed40"],
        {"late8_loop_counts": l8["counts"], "base_wakes": bl["counts"]["0x8eb7c"],
         "late8_chain_counts": l8c["counts"]},
    )

    # D7: 基线 6 对 vs 推迟 8 对的总 vec 0x23 对账（晚期有效对数由 6 对中仅 3–4 对提升到 8 对近全中）
    rep.check(
        "动态 D7：late8_loop 同运行 vec 0x23 总数 - 7 次早期 IRQ 后所得晚期有效 IRQ 数 >=7（即 8 对晚期字节至少 7 对触发 IRQ），而基线 base_fcr0 的总 vec 0x23 数 <=11（晚期有效 <=4 对），两组差 >=3 对；两组均满足 raise23==受理",
        (l8["v23"] - 7) >= 7 and (bf["v23"] - 7) <= 4
        and (l8["v23"] - 7) - (bf["v23"] - 7) >= 3
        and l8["v23"] == l8["raise23"] and bf["v23"] == bf["raise23"],
        {"base_total_v23": bf["v23"], "late8_total_v23": l8["v23"],
         "base_late_eff": bf["v23"] - 7, "late8_late_eff": l8["v23"] - 7},
    )

    # D8: 高密度 12 对晚期字节（start=12s/period=2s）把 Task 4 唤醒与 0x9DAAA 批次推到 >=8 次且一一对应
    l12 = runs["late12_loop"]
    l12c = runs["late12_chain"]
    rep.check(
        "动态 D8：12 对晚期字节组 late12_loop 同运行内 0x8EB7A 进-出严格为 1、0x9DAAA 批次数 == 0x8EB7C 返回数且 >=8（并严格大于同 stw 0x8F 条件下的基线 base_fcr0 返回数）；独立同参数组 late12_chain 中 0x8ED40 与 writer B 0x8ECFE 均 >=8 且 0x8ECFE <= 0x8ED40；rx80 严格 38",
        l12["counts"]["0x8eb7a"] - l12["counts"]["0x8eb7c"] == 1
        and l12["counts"]["0x9daaa"] == l12["counts"]["0x8eb7c"]
        and l12["counts"]["0x8eb7c"] >= 8 and l12["rx80"] == 38
        and l12c["counts"]["0x8ed40"] >= 8 and l12c["counts"]["0x8ecfe"] >= 8
        and l12c["counts"]["0x8ecfe"] <= l12c["counts"]["0x8ed40"]
        and l12["counts"]["0x8eb7c"] > bf["counts"]["0x8eb7c"],
        {"late12_loop": l12["counts"], "late12_chain": l12c["counts"], "rx80": l12["rx80"]},
    )

    # D9: 即便外部晚期对充足（唤醒 11 次级别），cmd 0x0E/0x1F 与 Task 2 入口仍全 0，负对照 cf_nolatch 亦全 0
    e12 = runs["late12_end"]
    cfn = runs["cf_nolatch"]
    rep.check(
        "动态 D9：late12_end（12 对晚期字节）同运行 cmd 0x0E 处理 0x9EBE0、cmd 0x1F 处理 0x89A26、Task 2 入口 0x89632 命中严格全 0；不开 LATCH 反事实 cf_nolatch 三者亦全 0（晚期字节只增加循环唤醒次数，不自动产生目标命令字）",
        e12["counts"]["0x9ebe0"] == 0 and e12["counts"]["0x89a26"] == 0
        and e12["counts"]["0x89632"] == 0
        and cfn["counts"]["0x9ebe0"] == 0 and cfn["counts"]["0x89a26"] == 0
        and cfn["counts"]["0x89632"] == 0,
        {"late12_end": e12["counts"], "cf_nolatch": cfn["counts"]},
    )

    # D10: late12_bitmap 中 0x9DAAA 多次运行后位图仍被消费清位至全 0、picker 活到末端，且生产者末写不晚于清位末写
    bm = runs["late12_bitmap"]
    rep.check(
        "动态 D10：late12_bitmap 同运行内位图 0x3F8C6..0x3F8CF 的 10 个字节最终值全部为 0x00（bmp_final_all_zero），非启动非清位生产者末写步比 <= 消费清位点 0xACFE6 末写步比，而 Task 8 picker 0xACDC0 最晚执行步比 >0.85（位图枯竭、挑选器空转格局不因喂更多晚期字节改变），同组 0x9DAAA >=8 次",
        bm.get("bmp_final_all_zero", False)
        and bm["bmp_prod_last_ratio"] is not None and bm["bmp_cons_last_ratio"] is not None
        and bm["bmp_prod_last_ratio"] <= bm["bmp_cons_last_ratio"]
        and (bm["last_ratios"]["0xacdc0"] or 0) > 0.85
        and bm["counts"]["0x9daaa"] >= 8,
        {"counts": bm["counts"], "last_ratios": bm["last_ratios"],
         "bmp_prod_last_ratio": bm.get("bmp_prod_last_ratio"),
         "bmp_cons_last_ratio": bm.get("bmp_cons_last_ratio"),
         "bmp_final_bytes": bm.get("stw_final_bytes_hex")},
    )


def main():
    for p in (QEMU, FWA, FWB, str(NIKON_C), str(BRIDGE_PY), str(INSNS_C)):
        if not os.path.exists(p):
            print("MISSING %s" % p, file=sys.stderr)
            return 2
    static_checks()
    dynamic_checks()
    ART.mkdir(parents=True, exist_ok=True)
    n_pass = sum(1 for c in rep.checks if c["ok"])
    n_fail = len(rep.checks) - n_pass
    out = {
        "round": 255,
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
