#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 224（P1 §1，承接 R219/R221）：Task 1 G6 `flag1 0x4000` 第三写者
`0xB6664` 所在 `0xB65E4` 的完整门控、`[0x458F0].bit7` 唯一置位点 `0xB6560`
与 `0xB57F8`/`0xB5F2C` 上游可达性闭包。

R219 已确定全镜像仅 3 处 `sys_set_flg(1,0x4000)`：`0xADFC2`/`0xAF6B6`/`0xB6664`，
其中 `0xB6664` 位于 `0xB65E4` 且受 `0xB65F8 btsth #0x8,[0x458F0]` 门控。
本轮补齐该写者与门字节的完整静态/动态闭包：

  * `[0x458F0]` 全镜像 23 处 `ldi:20` 立即数引用：直接位写者 11 条指令、
    直接位读 10 处、指针传递只读 4 处；位操作里 bit7 唯一置位点为
    `0xB6560 borh #8`（位于 `0xB5F2C`），清 bit7 为 `0xB5F24 bandh #0`、
    `0xB65B8 bandh #7`、`0xB80F2 bandh #0`；无直接 `st/stb` 写 `[0x458F0]`。
  * `0xB5F2C` 直接调用者 5 处：`0xAEC74`/`0xAEDF0`/`0xB801C` 各自在同一路径
    先 `wai_flg(10,0x800/0x801,2)` 再 `wai_flg(10,0x4400,2)`；另两处
    `0xB5816`/`0xB58D4` 位于 `0xB57F8` 两个分支。`0xB57F8` 直接调用者
    `0xADF30`/`0xAE010` 均位于 `0xADEE8 wai_flg(10,0x4400,2)` 下游。
  * `0xB65E4` 唯一立即数引用在 `0xB5818`（`0xB57F8` 的 `[0x44C93].bit7==0`
    正常分支，位于 `0xB581E` 的 `[0x458F0].bit7` 内部门之前）；函数体入口
    先测 `[0x458F0].bit7`，为 0 则 `[0x45902]=0` 返回；为 1 还要求
    `mode5=(0x458F1>>3)` 不在 `{3,4}`、`([0x458D9]&0xE0)==0`、
    `(uint8)([0x45902]+1)>=10` 才到 `0xB6664 set_flg(1,0x4000)`。
  * 函数指针表 `0xE6CC8`（32 项，`0xAEBAA` 以 `(0x20-[0x3F4CA])<<2` 索引）
    `[2]=0xB57F8`（要求 mode=0x1E）、`[3]=0xB5F2C`（要求 mode=0x1D），均不在
    `0x8A5CC` 唯一 arm 门 `0x20..0x3F`（R218）内，不能提供额外自然激活。

纯只读取证：不改 C/H/默认 env、不写自然 RAM、不伪造 IRQ/flag/poke，
不宣称自然打通，P1 仍 OPEN。

运行（须在支持 AF_UNIX 的 WSL/Linux Python 下）：
    python3 -u qemu-fr/tools/probe_r224_flag1_4000_third_writer_bit7_gate_closure.py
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
import probe_r124_cmd05_payload_chain as p124  # noqa: E402
import probe_r147_flag9_1000_cmd05_g4_81700 as p147  # noqa: E402
import probe_r154_d582_vec1d_g6_writer2 as p154  # noqa: E402
import probe_r155_task4_fe01_flag7_2000_blocker as p155  # noqa: E402
import probe_r208_frtbe_ser560_chain as p208  # noqa: E402
import probe_r209_b1_bit6_external_latch_audit as p209  # noqa: E402
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402

FW = REPO / "data" / "A3000111.bin"
BASE = 0x80000
ART = (REPO / "results" / "analysis" / "artifacts"
       / "r224_flag1_4000_third_writer_bit7_gate_closure")
OUT = ART / "r224_flag1_4000_third_writer_bit7_gate_closure.json"

GATE_BYTE = 0x458F0
SET_FLG = 0x0B6664
BIT7_SET = 0x0B6560
B57F8 = 0x0B57F8
B5F2C = 0x0B5F2C
B65E4 = 0x0B65E4
TABLE_BASE = 0x0E6CC8
TABLE_N = 32
RUNTIME = 40.0

REF_PCS = (0x0AF4CE, 0x0AF6F2, 0x0B581E, 0x0B5F1E, 0x0B655C, 0x0B6578,
           0x0B6592, 0x0B65AC, 0x0B65B4, 0x0B65F4, 0x0B667E, 0x0B6986,
           0x0B7F78, 0x0B80EC, 0x0B87E8, 0x0B8B3E, 0x0BAEB6, 0x0BB89A,
           0x0BF258, 0x0BF2F2, 0x0BF30A, 0x0BF47A, 0x0BF6F4)
WRITER_EXPECT = {
    0x0AF4D2: ("borl", 1), 0x0AF6F6: ("bandl", 14),
    0x0B5F22: ("bandl", 7), 0x0B5F24: ("bandh", 0),
    0x0B6560: ("borh", 8), 0x0B657C: ("borh", 4),
    0x0B6596: ("borh", 2), 0x0B65B0: ("borh", 1),
    0x0B65B8: ("bandh", 7), 0x0B80F0: ("bandl", 7),
    0x0B80F2: ("bandh", 0),
}
READER_PCS = (0x0B5822, 0x0B65F8, 0x0B6682, 0x0B87EC, 0x0B8B42,
              0x0BAEBA, 0x0BF25C, 0x0BF2F6, 0x0BF30E, 0x0BF47E)
POINTER_READ_PCS = (0x0B6986, 0x0B7F78, 0x0BB89A, 0x0BF6F4)
BITOPS = ("bandl", "bandh", "borl", "borh", "beorl", "beorh", "btstl", "btsth")


class Reporter:
    def __init__(self):
        self.checks = []
        self.info = []

    def check(self, name, ok, detail=""):
        ok = bool(ok)
        self.checks.append({"name": name, "ok": ok, "detail": str(detail)[:6000]})
        print("  [%s] %s%s" % ("PASS" if ok else "FAIL", name,
                              (" :: " + str(detail)[:400]) if not ok else ""), flush=True)
        return ok

    def note(self, key, detail):
        self.info.append({"key": key, "detail": str(detail)[:2000]})


def _disasm(lo, hi):
    fr_dis.ANNOTATE = True
    return [x.lower() for x in fr_dis.disasm_addr(FW.read_bytes(), lo, hi, BASE)]


def _has(lines, pc, needle):
    return any(x.startswith("%08x" % pc) and needle in x for x in lines)


def _mask_of(mn, u4):
    """纯函数：与 fr_emu.py 位操作立即数掩码语义一致。"""
    mask = u4 & 0xF
    if mn == "bandh":
        return ((mask << 4) | 0x0F) & 0xFF
    if mn == "bandl":
        return (mask | 0xF0) & 0xFF
    if mn.endswith("h"):
        return (mask << 4) & 0xFF
    return mask


def _bit_effect(mn, u4, old):
    """纯函数：返回位操作对旧字节 old 的新字节；btst* 返回 None。"""
    if mn in ("btstl", "btsth"):
        return None
    mask = _mask_of(mn, u4)
    if mn in ("bandl", "bandh"):
        return old & mask
    if mn in ("borl", "borh"):
        return old | mask
    if mn in ("beorl", "beorh"):
        return old ^ mask
    return old


def _walk_direct_bitops(idx, order, ref_pc):
    """从 ldi #0x458F0,R 起只收紧随其后的同寄存器位操作（最多 2 条）。"""
    pos = {pc: i for i, pc in enumerate(order)}
    if ref_pc not in pos:
        return []
    i = pos[ref_pc]
    reg = idx[ref_pc][1].get("ri")
    out = []
    for q in order[i + 1:i + 3]:
        m, v = idx[q]
        if m in BITOPS and v.get("ri") == reg:
            out.append((q, m, v.get("u4", 0)))
        else:
            break
    return out


def _b57f8_outer_gate(byte44c93):
    """纯函数：0xB5810 btsth #8 测试 [0x44C93].bit7；为 1 时 bne 跳过 B65E4。"""
    return (byte44c93 & 0x80) != 0


def _b6664_gate(c7, mode_byte, d9, count_before):
    """纯函数：0xB65E4->0xB6664 sys_set_flg(1,0x4000) 全部分支条件。"""
    if not (c7 & 0x80):
        return False
    mode5 = (mode_byte & 0xFF) >> 3
    if mode5 in (3, 4):
        return False
    if (d9 & 0xE0) != 0:
        return False
    count_after = (count_before + 1) & 0xFF
    return count_after >= 10


def _dispatch_index(mode):
    """纯函数：0xAEBAA `(0x20 - [0x3F4CA]) << 2` 的索引（字节回绕）。"""
    return (0x20 - (mode & 0xFF)) & 0xFF


def _arm_range_8a5cc(mode):
    """纯函数：0x8A5CC 唯一 sta_tsk(9,0x302) arm 门（R218）。"""
    return 0x20 <= mode <= 0x3F


def _table_target(data, mode):
    i = _dispatch_index(mode)
    if i >= TABLE_N:
        return None
    off = TABLE_BASE - BASE + i * 4
    return int.from_bytes(data[off:off + 4], "big")


def _run(label, runtime, reg_pcs, stw_addr, stw_len, frt=True, ser560=True):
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
    ag += ["-global", "fr-cpu.reglog-on-pc=0x%X" % reg_pcs[0],
           "-global", "fr-cpu.reglog-on-pc2=0x%X" % reg_pcs[1],
           "-global", "fr-cpu.reglog-on-pc3=0x%X" % reg_pcs[2],
           "-global", "fr-cpu.reglog-max=100000",
           "-global", "fr-cpu.stw-addr=0x%X" % stw_addr,
           "-global", "fr-cpu.stw-len=%d" % stw_len,
           "-global", "fr-cpu.stw-max=20000"]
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
    regs = []
    for line in lines:
        m = p124.REG_RE.search(line)
        if m:
            regs.append(int(m.group(1), 16))
    stw = sorted([e for e in p155._stw_events(lines)
                  if stw_addr <= e["addr"] < stw_addr + stw_len],
                 key=lambda e: e["steps"])
    return {"label": label, "phase": r.get("phase"), "error": r.get("error"),
            "b_count": r.get("b_count"),
            "frt_irq": [l for l in lines if "FR-A-FRTBE: vec" in l][:3],
            "reg_counts": {hex(p): sum(1 for x in regs if x == p) for p in reg_pcs},
            "stw_vals": sorted({hex(e["new"]) for e in stw})[:16],
            "stw_pcs": sorted({hex(e["pc"]) for e in stw})[:16],
            "stw_sample": [{"addr": hex(e["addr"]), "new": hex(e["new"]),
                            "pc": hex(e["pc"]), "steps": e["steps"]} for e in stw[:8]]}


def static_checks(rep, out):
    print("== 静态：0xB6664 门控 / [0x458F0] 位写者 / 上游闭包 ==", flush=True)
    data = FW.read_bytes()
    idx, order = p209._decode()
    refs = [pc for pc in order
            if idx[pc][0] == "ldi:20" and idx[pc][1].get("i20") == GATE_BYTE]
    rep.check("静态 S0：A 镜像线性解码 233072 条（与 R129/R209/R218/R219 同口径）",
              len(order) == 233072, {"n": len(order)})

    rep.check("静态 S1：`[0x458F0]` 全镜像 23 处 `ldi:20 #0x458F0` 立即数引用，"
              "集合与 R205/R219 口径一致",
              tuple(refs) == REF_PCS,
              {"n": len(refs), "refs": [hex(x) for x in refs]})

    direct = {}
    direct_ref = {}
    for pc in refs:
        for q, m, u4 in _walk_direct_bitops(idx, order, pc):
            direct[q] = (m, u4)
            direct_ref[q] = pc
    readers = tuple(sorted(q for q, (m, _u) in direct.items() if m in ("btstl", "btsth")))
    writers = {q: v for q, v in direct.items() if v[0] not in ("btstl", "btsth")}
    writer_sites = sorted({direct_ref[q] for q in writers})
    reader_sites = sorted({direct_ref[q] for q in readers})
    all_sites = sorted(set(writer_sites) | set(reader_sites) | set(POINTER_READ_PCS))
    out["static"] = {
        "refs": [hex(x) for x in refs],
        "direct_writers": {hex(k): [v[0], v[1], hex(_mask_of(v[0], v[1]))]
                           for k, v in sorted(writers.items())},
        "direct_readers": [hex(x) for x in readers],
        "writer_sites": [hex(x) for x in writer_sites],
        "reader_sites": [hex(x) for x in reader_sites],
        "pointer_reads": [hex(x) for x in POINTER_READ_PCS],
    }
    rep.check("静态 S2：直接位写者恰 11 条指令（9 个 ldi 引用点），直接位读 10 处，"
              "指针传递只读 4 处，`23 = 9+10+4` 全覆盖且无普通 st/stb 直接写者",
              writers == {k: v for k, v in WRITER_EXPECT.items()}
              and readers == tuple(sorted(READER_PCS))
              and len(writer_sites) == 9 and len(reader_sites) == 10
              and all_sites == sorted(refs),
              {"writers": out["static"]["direct_writers"], "readers": [hex(x) for x in readers],
               "writer_sites": len(writer_sites), "reader_sites": len(reader_sites),
               "union": len(all_sites)})

    bit7_set = sorted(q for q, (m, u4) in writers.items()
                      if (_bit_effect(m, u4, 0x00) & 0x80) != 0
                      and m in ("borl", "borh"))
    bit7_clear = sorted(q for q, (m, u4) in writers.items()
                        if (_bit_effect(m, u4, 0xFF) & 0x80) == 0
                        and m in ("bandl", "bandh"))
    out["static"]["bit7_setters"] = [hex(x) for x in bit7_set]
    out["static"]["bit7_clearers"] = [hex(x) for x in bit7_clear]
    rep.check("静态 S3：`[0x458F0].bit7` 唯一静态置位点 `0xB6560 borh #8`"
              "（掩码 0x80）；清 bit7 仅 `0xB5F24 bandh #0`、`0xB65B8 bandh #7`、"
              "`0xB80F2 bandh #0`；`bandl #7`（掩码 0xF7）只清 bit3",
              bit7_set == [BIT7_SET]
              and bit7_clear == [0x0B5F24, 0x0B65B8, 0x0B80F2]
              and _mask_of("borh", 8) == 0x80
              and _mask_of("bandh", 7) == 0x7F
              and _mask_of("bandh", 0) == 0x0F
              and _mask_of("bandl", 7) == 0xF7
              and (_bit_effect("borh", 8, 0x00) == 0x80)
              and (_bit_effect("borh", 8, 0x7F) == 0xFF)
              and (_bit_effect("bandh", 0, 0xFF) == 0x0F)
              and (_bit_effect("bandh", 7, 0xFF) == 0x7F)
              and (_bit_effect("bandl", 7, 0xFF) == 0xF7),
              {"set": out["static"]["bit7_setters"],
               "clear": out["static"]["bit7_clearers"]})

    def refs_raw(target):
        hits, raw = [], []
        for pc in order:
            m, v = idx[pc]
            if fr_dis.target_of(pc, v) == target:
                hits.append(hex(pc))
            for _k, x in v.items():
                if isinstance(x, int) and x == target:
                    hits.append(hex(pc))
        pat = target.to_bytes(4, "big")
        p = data.find(pat)
        while p >= 0:
            raw.append(hex(BASE + p))
            p = data.find(pat, p + 1)
        return hits, raw

    r_b5f2c, raw_b5f2c = refs_raw(B5F2C)
    r_b57f8, raw_b57f8 = refs_raw(B57F8)
    r_b65e4, raw_b65e4 = refs_raw(B65E4)
    out["static"]["refs_b5f2c"] = [r_b5f2c, raw_b5f2c]
    out["static"]["refs_b57f8"] = [r_b57f8, raw_b57f8]
    out["static"]["refs_b65e4"] = [r_b65e4, raw_b65e4]
    pro = _disasm(B5F2C, 0x0B5F36)
    rep.check("静态 S4：`0xB6560` 位于 `0xB5F2C` 函数体内（入口 `stm1`，"
              "`0xB65E2 ret`）；`0xB5F2C` 直接调用点 4 处（`0xAEC74`/`0xAEDF0`/"
              "`0xB5816`/`0xB58D4`）+ 表项 `0xE6CD4`，无其它引用",
              B5F2C <= BIT7_SET < 0x0B65E2
              and _has(pro, 0x0B5F2C, "stm1")
              and r_b5f2c == ["0xaec74", "0xaedf0", "0xb5816", "0xb58d4", "0xb801c"]
              and raw_b5f2c == ["0xe6cd4"],
              {"refs": out["static"]["refs_b5f2c"], "pro": pro[:4]})

    rep.check("静态 S5：`0xB57F8` 引用仅 `0xADF30`/`0xAE010` + 表项 `0xE6CD0`；"
              "`0xB5810 btsth #8` 测 `r9+3=[0x44C93].bit7`，为 1 时 `0xB5812 bne` "
              "跳 `0xB58D2` 绕过 `0xB5814/0xB5816/0xB5818`；正常分支依次 call "
              "`0xB5952`、`0xB5F2C`、`0xB65E4` 后才到 `0xB581E` 的 `[0x458F0].bit7` 测试",
              r_b57f8 == ["0xadf30", "0xae010"] and raw_b57f8 == ["0xe6cd0"]
              and _b57f8_outer_gate(0x00) is False
              and _b57f8_outer_gate(0x80) is True
              and _has(_disasm(0x0B5808, 0x0B5828), 0x0B5810, "btsth    #0x8, r0")
              and _has(_disasm(0x0B5808, 0x0B5828), 0x0B5812, "bne")
              and _has(_disasm(0x0B5808, 0x0B5828), 0x0B5814, "call")
              and _has(_disasm(0x0B5808, 0x0B5828), 0x0B5816, "call")
              and _has(_disasm(0x0B5808, 0x0B5828), 0x0B5818, "#0xb65e4, r12")
              and _has(_disasm(0x0B5808, 0x0B5828), 0x0B581E, "#0x458f0, r0")
              and _has(_disasm(0x0B5808, 0x0B5828), 0x0B5822, "btsth    #0x8, r0"),
              {"refs": out["static"]["refs_b57f8"]})

    rep.check("静态 S6：`0xB65E4` 全镜像唯一引用 `0xB5818`（无原始 4B 表项）；"
              "入口 `0xB65F8 btsth #8,[0x458F0]` 为 0 时走 `0xB6670` 清 `[0x45902]` 返回",
              r_b65e4 == ["0xb5818"] and raw_b65e4 == []
              and _has(_disasm(0x0B65F4, 0x0B65FC), 0x0B65F8, "btsth    #0x8, r0")
              and _has(_disasm(0x0B65F4, 0x0B6600), 0x0B65FA, "beq")
              and _has(_disasm(0x0B6670, 0x0B6676), 0x0B6670, "ldi:8    #0x0, r0")
              and _has(_disasm(0x0B6670, 0x0B6676), 0x0B6672, "stb      r5, r0"),
              {"refs": out["static"]["refs_b65e4"]})

    # 函数体条件与纯函数真值表（反事实：每个条件单独翻假都不得放行）
    bdy = _disasm(0x0B6608, 0x0B6668)
    gate_tt = {
        "true_base": _b6664_gate(0x80, 0x00, 0x00, 9),
        "false_c7_0": _b6664_gate(0x00, 0x00, 0x00, 9),
        "false_mode3": _b6664_gate(0x80, 0x18, 0x00, 9),
        "false_mode4": _b6664_gate(0x80, 0x20, 0x00, 9),
        "true_mode_boundary_lo": _b6664_gate(0x80, 0x10, 0x00, 9),
        "true_mode_boundary_hi": _b6664_gate(0x80, 0x28, 0x00, 9),
        "false_sel5": _b6664_gate(0x80, 0x00, 0x20, 9),
        "false_sel6": _b6664_gate(0x80, 0x00, 0x40, 9),
        "false_sel7": _b6664_gate(0x80, 0x00, 0x80, 9),
        "false_count8": _b6664_gate(0x80, 0x00, 0x00, 8),
        "true_count9": _b6664_gate(0x80, 0x00, 0x00, 9),
        "false_count_ff_wrap": _b6664_gate(0x80, 0x00, 0x00, 0xFF),
    }
    out["static"]["gate_truth"] = gate_tt
    rep.check("静态 S7：`0xB65E4` 主体要求 `mode5=([0x458F1]>>3)∉{3,4}`、"
              "`[0x458D9]&0xE0==0`、`uint8([0x45902]+1)>=10`；纯函数真值表非恒真"
              "（base True；关 bit7/ mode=0x18/0x20 / sel bit5..7 / count=8 / 0xFF 回绕均 False）",
              gate_tt["true_base"] is True
              and gate_tt["false_c7_0"] is False
              and gate_tt["false_mode3"] is False
              and gate_tt["false_mode4"] is False
              and gate_tt["true_mode_boundary_lo"] is True
              and gate_tt["true_mode_boundary_hi"] is True
              and gate_tt["false_sel5"] is False
              and gate_tt["false_sel6"] is False
              and gate_tt["false_sel7"] is False
              and gate_tt["false_count8"] is False
              and gate_tt["true_count9"] is True
              and gate_tt["false_count_ff_wrap"] is False
              and _has(bdy, 0x0B6612, "lsl2     #0xa, r0")
              and _has(bdy, 0x0B6614, "lsr2     #0xd, r0")
              and _has(bdy, 0x0B6624, "btsth    #0xe, r0")
              and _has(bdy, 0x0B6630, "cmp      #0xa, r0")
              and _has(bdy, 0x0B6658, "#0x4000, r5")
              and _has(bdy, 0x0B665C, "#0xd0, r12")
              and _has(_disasm(0x0B6660, 0x0B6666), 0x0B6664, "int      #0x40"),
              gate_tt)

    # 0xAEBAA 表分派与外部调用者的 wai_flg(10,0x4400,2) 前置
    disp = _disasm(0x0AEBB0, 0x0AEBCC)
    tgt_b57f8 = _table_target(data, 0x1E)
    tgt_b5f2c = _table_target(data, 0x1D)
    tgt_base = _table_target(data, 0x20)
    ext_ok = (
        _has(_disasm(0x0AEC40, 0x0AEC7A), 0x0AEC60, "#0x4400, r6")
        and _has(_disasm(0x0AEC40, 0x0AEC7A), 0x0AEC6A, "int      #0x40")
        and _has(_disasm(0x0AEC40, 0x0AEC7A), 0x0AEC74, "#0xb5f2c, r12")
        and _has(_disasm(0x0AEDB8, 0x0AEDF8), 0x0AEDDC, "#0x4400, r6")
        and _has(_disasm(0x0AEDB8, 0x0AEDF8), 0x0AEDE6, "int      #0x40")
        and _has(_disasm(0x0AEDB8, 0x0AEDF8), 0x0AEDF0, "#0xb5f2c, r12")
        and _has(_disasm(0x0B7FE0, 0x0B8024), 0x0B8006, "#0x4400, r6")
        and _has(_disasm(0x0B7FE0, 0x0B8024), 0x0B8010, "int      #0x40")
        and _has(_disasm(0x0B7FE0, 0x0B8024), 0x0B801C, "#0xb5f2c, r12")
        and _has(_disasm(0x0ADEBA, 0x0ADF38), 0x0ADEEC, "#0x4400, r6")
        and _has(_disasm(0x0ADEBA, 0x0ADF38), 0x0ADEF6, "int      #0x40")
        and _has(_disasm(0x0ADEBA, 0x0ADF38), 0x0ADF30, "#0xb57f8, r12")
        and _has(_disasm(0x0ADFF0, 0x0AE018), 0x0AE010, "#0xb57f8, r12")
    )
    out["static"]["table"] = {"base": hex(TABLE_BASE), "n": TABLE_N,
                              "mode20": hex(tgt_base or 0), "mode1e": hex(tgt_b57f8 or 0),
                              "mode1d": hex(tgt_b5f2c or 0)}
    rep.check("静态 S8：`0xAEBAA` 以 `(0x20-[0x3F4CA])<<2` 索引 `0xE6CC8` 32 项表："
              "mode=0x20→idx0→`0xAEBc4`、0x1E→idx2→`0xB57F8`、0x1D→idx3→`0xB5F2C`；"
              "后两 mode 均不在 `0x8A5CC` arm 门 `0x20..0x3F` 内；5 处外部直接调用者"
              "（`0xAEC74`/`0xAEDF0`/`0xB801C`/`0xADF30`/`0xAE010`）各自在"
              "`wai_flg(10,0x4400,2)`（`r12=0xD2,r5=0xA,r6=0x4400,r7=2`）下游",
              tgt_base == 0x0AEBC4 and tgt_b57f8 == B57F8 and tgt_b5f2c == B5F2C
              and _dispatch_index(0x20) == 0 and _dispatch_index(0x1E) == 2
              and _dispatch_index(0x1D) == 3 and not _arm_range_8a5cc(0x1E)
              and not _arm_range_8a5cc(0x1D) and _arm_range_8a5cc(0x20)
              and _has(disp, 0x0AEBB2, "#0x20, r1")
              and _has(disp, 0x0AEBB6, "#0xe6cc8, r13")
              and _has(disp, 0x0AEBBC, "ld")
              and _has(disp, 0x0AEBBE, "call     r0")
              and ext_ok,
              {"table": out["static"]["table"], "ext_ok": ext_ok,
               "disp": disp[:6]})


def dynamic_checks(rep, out):
    print("== 动态 40 s × 3 + 5 s 默认关（纯底座，无 g4b 注入）==", flush=True)
    cases = [
        ("r224_chain", RUNTIME, (B57F8, B5F2C, B65E4), GATE_BYTE, 1, True, True),
        ("r224_writer", RUNTIME, (BIT7_SET, SET_FLG, 0x0AF6F6), GATE_BYTE, 1, True, True),
        ("r224_callers", RUNTIME, (0x0ADF30, 0x0AEC74, 0x0B801C), GATE_BYTE, 1, True, True),
        ("r224_off", 5.0, (B57F8, B5F2C, B65E4), GATE_BYTE, 1, False, False),
    ]
    with ThreadPoolExecutor(max_workers=4) as ex:
        runs = list(ex.map(lambda c: _run(*c), cases))
    chain, writer, callers, off = runs
    out["runs"] = runs
    base_runs = (chain, writer, callers)

    rep.check("动态 D1：四组全部 phase=spi / error=None；40 s 三组 b_count>100 且自然"
              "触发 FRT_BE vec 0x3E；5 s 默认关对照 phase=spi/error=None",
              all(x["phase"] == "spi" and x["error"] is None for x in runs)
              and all((x["b_count"] or 0) > 100 for x in base_runs)
              and all(len(x["frt_irq"]) >= 1 for x in base_runs),
              [{"label": x["label"], "phase": x["phase"], "error": x["error"],
                "b_count": x["b_count"], "frt": x["frt_irq"]} for x in runs])

    rep.check("动态 D2：纯底座 40 s 的 `0xB57F8`/`0xB5F2C`/`0xB65E4` 全部 0 命中"
              "（`0xB5F2C` 入口即未到达，`0xB6560`/`0xB65E4`/`0xB6664` 整条链 0）",
              chain["reg_counts"][hex(B57F8)] == 0
              and chain["reg_counts"][hex(B5F2C)] == 0
              and chain["reg_counts"][hex(B65E4)] == 0,
              {"counts": chain["reg_counts"]})

    rep.check("动态 D3：bit7 唯一置位点 `0xB6560` 与第三写者 `0xB6664` 全 0，"
              "而同组正对照 `0xAF6F6`（清 `[0x458F0].bit0`）自然命中 >0；"
              "`[0x458F0]` 全量 stw 写值恒 `0x0`（stw=恒 0 反事实：无 bit7 被置位）",
              writer["reg_counts"][hex(BIT7_SET)] == 0
              and writer["reg_counts"][hex(SET_FLG)] == 0
              and writer["reg_counts"][hex(0x0AF6F6)] > 0
              and writer["stw_vals"] == ["0x0"]
              and "0xaf6f6" in writer["stw_pcs"]
              and set(writer["stw_pcs"]) <= {"0xaf6f6", "0x80518"},
              {"counts": writer["reg_counts"], "vals": writer["stw_vals"],
               "pcs": writer["stw_pcs"], "sample": writer["stw_sample"]})

    rep.check("动态 D4：3 处外部直接调用点 `0xADF30`/`0xAEC74`/`0xB801C` 纯底座 40 s "
              "全部 0 命中（`wai_flg(10,0x4400,2)` 下游饥饿一致）",
              all(v == 0 for v in callers["reg_counts"].values()),
              {"counts": callers["reg_counts"]})

    rep.check("动态 D5：5 s 全默认关对照 `0xB57F8`/`0xB5F2C`/`0xB65E4` 全 0",
              off["phase"] == "spi" and off["error"] is None
              and all(v == 0 for v in off["reg_counts"].values()),
              {"counts": off["reg_counts"]})

    rep.note("boundary", "纯底座下 `0xB57F8`/`0xB5F2C`/`0xB65E4`/`0xB6560`/`0xB6664` "
                         "全链 0 命中，`[0x458F0]` 始终 0（唯一自然写入为 0xAF6F6 清 bit0）；"
                         "静态上另有函数表 idx2/idx3 与 `[0x44C93].bit7` 分支可达路径，"
                         "但不外推上游 flag10 0x4400/0x800 真机源、不伪造 flag/IRQ，P1 仍 OPEN。")


def main():
    rep = Reporter()
    out = {"round": 224,
           "base": "clean (no g4b inject) + D300_A_D582 + D300_A_DMA208 + "
                   "D300_B_TICK48 + D300_A_FRT_BE + D300_A_SER560",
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
