#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r132_45571_bit7_state.py — Round 132（P1 §1：`[0x45571]` bit7 状态字节的静态全引用、
写者/消费者语义与运行期写者闭环）

Round 131 留下「[0x45571] 消费者」为开放项：0x816B8/0x816D8 已在调用者分支中静态出现（清/置 bit7），
但全镜像引用集合、两个消费点 0x8170A / 0x81A98 的门控语义以及运行期自然写者尚未闭合。本轮回答：

  - 全引用（静态）：全镜像线性解码 233072 条，立即数字段（i20/i32/i8）等于 0x45571 的站点恰 4 处，
    全部是 `ldi:20 #0x45571,rN`：
      0x816B4 `ldi:20 #0x45571,r0` + 0x816B8 `bandh #7,[r0]`（掩码 0x7F，清 bit7、保留低 7 位）→ bra 0x816DA；
      0x816D4 `ldi:20 #0x45571,r0` + 0x816D8 `borh #8,[r0]`（掩码 0x80，置 bit7）→ 汇合 0x816DA；
      0x8170A `ldi:20 #0x45571,r0` + 0x8170E `btsth #8,[r0]`（掩码 0x80）+ 0x81710 `beq -> 0x81724`；
      0x81A36 `ldi:20 #0x45571,r10`（同函数 0x81A32 ldi #0x3F0EA,r9；0x81A3A/3E call 0xAF2A2）+
        0x81A98 `btsth #8,r10`（掩码 0x80）+ 0x81A9A `bne -> 0x81AC8`；清除分支 0x81A9C..0x81AC4 末尾
        0x81AC6 `borh #8,r10` 自置 bit7。0xAF2A2 函数体不写 r9/r10，故 r10 跨调用保持 0x45571。
  - 消费者 A（0x8170A..0x81732）：bit7=1 时先执行 0x81712..0x81720 的 `wai_flg(4,0x800,2)`
    （svc -46，r5=4/r6=0x800/r7=2），bit7=0 时 beq 直接跳 0x81724；随后两条路径都汇合到
    0x81724..0x81732 的无条件 `wai_flg(9,0x200,2)` 与 0x81734 call 0xC0C9A。
  - 消费者 B（0x81A98..0x81AC8）：bit7=1 时 bne 直接跳 0x81AC8（call 0x8C658，跳过恢复分支）；
    bit7=0 时先执行 clr_flg(4,~0x800)（0x81AA8 svc -47）+ sta_tsk(6,2)（0x81AB2 svc -23）+
    wai_flg(4,0x800,2)（0x81AC2 svc -46），再 0x81AC6 `borh #8,r10` 自置 bit7 后到 0x81AC8。
  - 纯函数：由反汇编真实掩码派生的 op_mask 与 bit7_apply 对 256 值验证 clear=val&0x7F（128 值改变）、
    set=val|0x80（128 值改变）、clear∘set=val&0x7F、set∘clear=val|0x80；消费者 A take_wait4(bit7)
    与消费者 B take_err(!bit7) 互补（各 128/256），与动态初值 0x00 / 写后 0x80 组合给出非恒真分支。
  - 动态（真实双机，只读 `fr-cpu.stw-*`/`reglog-*`/`dumpmem-*`，默认关诊断旋钮）：
      D1 方案 B（既有 G1+G2，85 s，b_count>=60）：`stw 0x45571 len1` 恰 2 条——0x080518 BSS 清 0
        （4B @0x45570，old=0/new=0）+ 0x0816D8（1B @0x45571，old=0x00 -> new=0x80，置 bit7）；
        无 0x816B8/0x81AC6 写；reglog 0x8170A 0 次（即使延长到 85 s，消费者 A 仍未到达：0x9DC94 未返回）。
      D2 纯默认（35 s，b_count>=60）：`stw 0x45571` 仅 0x080518 BSS 清 0，无 0x816D8 → 写者非恒真；
        reglog 0x8170A 0 次。
      D3 方案 B（46 s）：reglog 0x0816D8 恰 1 次且 r0=0x45571，dumpmem [0x45571] == 0x80
        → 写后值 0x80 与 D1 stw 的 old=0x00/new=0x80 互证（同 PC dumpmem 为写后采样）。
      D4 方案 B（46 s）：reglog 0x81A98 0 次（Task1 状态 1 宿主 0x81AE2 未激活，消费者 B 未达）。

诚实边界：0x45571 的消费者 A 唯一自然入口 0x8170A 被 0x9DC94 长调用挡在 85 s 窗口外；消费者 B 属
Task1 状态 1 宿主 0x81AE2，当前自然外设事件源未建立；两消费者的分支语义已由静态+纯函数闭合，但尚未
出现自然运行期命中。未改 C/H、未新增环境变量、默认路径逐字节零改动、不引入新的外部开源项目。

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

from d300_ab_bridge import SpiDuplexBridge  # noqa: E402
import probe_r124_cmd05_payload_chain as p124  # noqa: E402
import probe_r129_step_state_machine as p129  # noqa: E402

QEMU = os.environ.get("QEMU")
if not QEMU:
    QEMU = str(Path.home() / "qemu" / "build-fr" / "qemu-system-fr")
FWA = os.path.join(REPO, "data", "A3000111.bin")
FWB = os.path.join(REPO, "data", "B3000111.bin")
A_BASE = 0x80000
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r132_45571_bit7_state"
JSON_OUT = ART / "r132_45571_bit7_state.json"
RUNTIME = 46.0
STATE = 0x45571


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


# ---------------- 静态/纯函数 ----------------

def op_mask(mnem, u4):
    """由 fr_dis 文本派生的 4 位立即数位操作掩码（高半字节 = (u4<<4)，低半字节 = u4）。"""
    if mnem in ("btsth", "borh", "beorh"):
        return (u4 & 0xF) << 4
    if mnem == "bandh":
        return ((u4 & 0xF) << 4) | 0x0F
    if mnem in ("btstl", "borl"):
        return u4 & 0xF
    if mnem == "bandl":
        return (u4 & 0xF) | 0xF0
    return None


def bit7_clear(val, u4=7):
    return val & op_mask("bandh", u4)


def bit7_set(val, u4=8):
    return (val | op_mask("borh", u4)) & 0xFF


def consumer_a_takes_wait4(val, u4=8):
    """0x8170E btsth #8,[0x45571] / 0x81710 beq 0x81724：bit7=1 则先过 0x81712..0x81722。"""
    return (val & op_mask("btsth", u4)) != 0


def consumer_b_takes_err(val, u4=8):
    """0x81A98 btsth #8,r10 / 0x81A9A bne 0x81AC8：bit7=0 才走 0x81A9C..0x81AC4 恢复分支。"""
    return (val & op_mask("btsth", u4)) == 0


def static_checks(rep, st):
    fw = p129._fw(FWA)
    sites = p129.load_sites(fw, A_BASE)
    idx = {s[0]: i for i, s in enumerate(sites)}
    rep.check("静态 S0：A 镜像线性解码 233072 条", len(sites) == 233072, {"n": len(sites)})

    # S1：全镜像指令立即数字段等于 0x45571 的站点
    hits = []
    for s in sites:
        for k in ("i20", "i32", "i8"):
            if s[2].get(k) == STATE:
                hits.append((s[0], s[1], k))
    exp_pcs = [0x816B4, 0x816D4, 0x8170A, 0x81A36]
    ok1 = ([h[0] for h in hits] == exp_pcs and all(h[1] == "ldi:20" and h[2] == "i20" for h in hits))
    rep.check("静态 S1：全镜像立即数（i20/i32/i8）等于 0x45571 的站点恰 4 处且全为 ldi:20，"
              "地址 = [0x816B4, 0x816D4, 0x8170A, 0x81A36]", ok1,
              {"hits": [(hex(a), m, k) for a, m, k in hits]})
    st["refs"] = [(hex(a), m, k) for a, m, k in hits]

    # S2：0x816B4/B8 清 bit7 写者
    def g(pc):
        return sites[idx[pc]]
    s_b4, s_b8, s_ba = g(0x816B4), g(0x816B8), g(0x816BA)
    m_b8 = op_mask(s_b8[1], s_b8[2].get("u4", 0))
    ok2 = (s_b4[1] == "ldi:20" and s_b4[2].get("i20") == STATE and s_b4[2].get("ri") == 0
           and s_b8[1] == "bandh" and s_b8[2].get("ri") == 0 and m_b8 == 0x7F
           and s_ba[1] == "bra" and p129.rel_target(s_ba[0], s_ba[3], s_ba[2]) == 0x816DA)
    rep.check("静态 S2：0x816B4 ldi #0x45571,r0 + 0x816B8 bandh #7（掩码 0x7F，清 bit7 保低 7 位）"
              " + 0x816BA bra -> 0x816DA", ok2, {"mask": hex(m_b8) if m_b8 is not None else None})

    # S3：0x816D4/D8 置 bit7 写者
    s_d4, s_d8, s_da = g(0x816D4), g(0x816D8), g(0x816DA)
    m_d8 = op_mask(s_d8[1], s_d8[2].get("u4", 0))
    ok3 = (s_d4[1] == "ldi:20" and s_d4[2].get("i20") == STATE and s_d4[2].get("ri") == 0
           and s_d8[1] == "borh" and s_d8[2].get("ri") == 0 and m_d8 == 0x80
           and s_da[1] == "btstl" and s_da[2].get("ri") == 8)
    rep.check("静态 S3：0x816D4 ldi #0x45571,r0 + 0x816D8 borh #8（掩码 0x80，置 bit7）"
              " 后汇合 0x816DA btstl #2,[r8=0x3F0EA]", ok3,
              {"mask": hex(m_d8) if m_d8 is not None else None})

    # S4：消费者 A 0x8170A..0x81732
    s_10a, s_10e, s_110 = g(0x8170A), g(0x8170E), g(0x81710)
    m_10e = op_mask(s_10e[1], s_10e[2].get("u4", 0))
    t_110 = p129.rel_target(s_110[0], s_110[3], s_110[2])
    i_win = idx[0x81720]
    pre_w4 = p129.ldi_pre(sites, i_win, 10)
    svc_w4 = p129.svc_of_int(sites, i_win)
    i_u9 = idx[0x81732]
    pre_u9 = p129.ldi_pre(sites, i_u9, 10)
    svc_u9 = p129.svc_of_int(sites, i_u9)
    ok4 = (s_10a[1] == "ldi:20" and s_10a[2].get("i20") == STATE and s_10a[2].get("ri") == 0
           and s_10e[1] == "btsth" and s_10e[2].get("ri") == 0 and m_10e == 0x80
           and s_110[1] == "beq" and t_110 == 0x81724
           and svc_w4 == -46 and pre_w4.get(5) == 4 and pre_w4.get(6) == 0x800 and pre_w4.get(7) == 2
           and svc_u9 == -46 and pre_u9.get(5) == 9 and pre_u9.get(6) == 0x200 and pre_u9.get(7) == 2)
    rep.check("静态 S4：消费者 A 0x8170A ldi #0x45571,r0 + 0x8170E btsth #8（掩码 0x80）+ 0x81710 beq -> 0x81724；"
              "bit7=1 路径的 0x81720 = wai_flg(4,0x800,2)（svc -46），汇合后 0x81732 = wai_flg(9,0x200,2）",
              ok4, {"beq_target": hex(t_110) if t_110 is not None else None, "svc_w4": svc_w4,
                    "r5/r6/r7_w4": [pre_w4.get(5), pre_w4.get(6), pre_w4.get(7)],
                    "svc_u9": svc_u9, "r5/r6/r7_u9": [pre_u9.get(5), pre_u9.get(6), pre_u9.get(7)]})

    # S5：消费者 B 0x81A32/36 + 0xAF2A2 不写 r9/r10 + 0x81A98..0x81AC8
    s_a32, s_a36, s_a3a, s_a3e = g(0x81A32), g(0x81A36), g(0x81A3A), g(0x81A3E)
    i_af = idx[0xAF2A2]
    af_body, touched = [], []
    while True:
        s = sites[i_af]
        af_body.append(s[0])
        if s[2].get("ri") in (9, 10):
            touched.append((hex(s[0]), s[1], s[2]))
        if s[1] in ("ret", "ret:d"):
            break
        i_af += 1
    s_a98, s_a9a, s_ac6, s_ac8 = g(0x81A98), g(0x81A9A), g(0x81AC6), g(0x81AC8)
    m_a98 = op_mask(s_a98[1], s_a98[2].get("u4", 0))
    t_a9a = p129.rel_target(s_a9a[0], s_a9a[3], s_a9a[2])
    pre_c = p129.ldi_pre(sites, idx[0x81AA8], 10)
    svc_c = p129.svc_of_int(sites, idx[0x81AA8])
    pre_s = p129.ldi_pre(sites, idx[0x81AB2], 8)
    svc_s = p129.svc_of_int(sites, idx[0x81AB2])
    pre_w = p129.ldi_pre(sites, idx[0x81AC2], 10)
    svc_w = p129.svc_of_int(sites, idx[0x81AC2])
    s_ac_c = g(0x81ACC)
    ok5 = (s_a32[1] == "ldi:20" and s_a32[2].get("i20") == 0x3F0EA and s_a32[2].get("ri") == 9
           and s_a36[1] == "ldi:20" and s_a36[2].get("i20") == STATE and s_a36[2].get("ri") == 10
           and s_a3a[1] == "ldi:20" and s_a3a[2].get("i20") == 0xAF2A2
           and s_a3e[1] == "call" and s_a3e[2].get("ri") == 12 and touched == []
           and s_a98[1] == "btsth" and s_a98[2].get("ri") == 10 and m_a98 == 0x80
           and s_a9a[1] == "bne" and t_a9a == 0x81AC8
           and svc_c == -47 and pre_c.get(4) == 4 and pre_c.get(5) == 0xFFFFF7FF
           and svc_s == -23 and pre_s.get(4) == 6 and pre_s.get(5) == 2
           and svc_w == -46 and pre_w.get(5) == 4 and pre_w.get(6) == 0x800 and pre_w.get(7) == 2
           and s_ac6[1] == "borh" and s_ac6[2].get("ri") == 10
           and op_mask(s_ac6[1], s_ac6[2].get("u4", 0)) == 0x80
           and s_ac8[1] == "ldi:20" and s_ac8[2].get("i20") == 0x8C658
           and s_ac_c[1] == "call")
    rep.check("静态 S5：0x81A32 r9=0x3F0EA / 0x81A36 r10=0x45571 / 0x81A3E call 0xAF2A2（体 "
              f"{len(af_body)} 条、写 r9/r10 0 处）；0x81A98 btsth #8,r10（掩码 0x80）+ bne -> 0x81AC8；"
              "清除分支 = clr_flg(4,~0x800) + sta_tsk(6,2) + wai_flg(4,0x800,2) + 0x81AC6 borh #8,r10，"
              "汇合 0x81AC8 call 0x8C658", ok5,
              {"af_body": len(af_body), "af_touched": touched, "bne_target": hex(t_a9a) if t_a9a else None,
               "svc": [svc_c, svc_s, svc_w], "r4/r5_clr": [pre_c.get(4), hex(pre_c.get(5, 0))]})
    st["af_body_len"] = len(af_body)
    st["af_touched_r9r10"] = len(touched)

    # S6：纯函数掩码/写者/消费者真值
    clr_changed = [v for v in range(256) if bit7_clear(v) != v]
    set_changed = [v for v in range(256) if bit7_set(v) != v]
    low_mism = [v for v in range(256) if bit7_clear(v) != (v & 0x7F) or bit7_clear(v) >> 7]
    set_mism = [v for v in range(256) if bit7_set(v) != (v | 0x80) or not (bit7_set(v) & 0x80)]
    comp_mism = [v for v in range(256) if bit7_set(bit7_clear(v)) != (v | 0x80)
                 or bit7_clear(bit7_set(v)) != (v & 0x7F)]
    ok6 = (op_mask("bandh", 7) == 0x7F and op_mask("borh", 8) == 0x80 and op_mask("btsth", 8) == 0x80
           and len(clr_changed) == 128 and len(set_changed) == 128
           and not low_mism and not set_mism and not comp_mism)
    rep.check("纯函数 S6：op_mask(bandh#7)=0x7F / op_mask(borh#8)=0x80 / op_mask(btsth#8)=0x80；256 值真值 "
              "clear=v&0x7F（128 值改变）、set=v|0x80（128 值改变）、set(clear(v))=v|0x80、"
              "clear(set(v))=v&0x7F 全一致 → 非恒真", ok6,
              {"clr_changed": len(clr_changed), "set_changed": len(set_changed)})

    a_true = [v for v in range(256) if consumer_a_takes_wait4(v)]
    b_true = [v for v in range(256) if consumer_b_takes_err(v)]
    ok7 = (len(a_true) == 128 and len(b_true) == 128
           and all(consumer_a_takes_wait4(v) != consumer_b_takes_err(v) for v in range(256))
           and consumer_a_takes_wait4(0x80) and not consumer_a_takes_wait4(0x00)
           and consumer_b_takes_err(0x00) and not consumer_b_takes_err(0x80)
           and not consumer_b_takes_err(bit7_set(0x00)))
    rep.check("纯函数 S7：消费者 A take_wait4(bit7) 与消费者 B take_err(!bit7) 对 256 值互补（各 128/256）；"
              "初值 0x00 -> A 跳过 wait4、B 进恢复分支（随后自置 0x80）；写后 0x80 -> A 进 wait4、B 跳过恢复分支",
              ok7, {"a_true": len(a_true), "b_true": len(b_true)})
    st["truth"] = {"clr_changed": len(clr_changed), "set_changed": len(set_changed),
                   "a_true": len(a_true), "b_true": len(b_true)}


# ---------------- 动态 ----------------

def _run(label, planb=True, stw_addr=None, stw_len=0, stw_max=64, reg_pc=None, reg_max=8,
         dump=None, runtime=RUNTIME):
    ag = list(p124.GL_G1G2) if planb else []
    if stw_addr is not None:
        ag += ["-global", f"fr-cpu.stw-addr=0x{stw_addr:X}",
               "-global", f"fr-cpu.stw-len={stw_len}",
               "-global", f"fr-cpu.stw-max={stw_max}"]
    if reg_pc is not None:
        ag += ["-global", f"fr-cpu.reglog-on-pc=0x{reg_pc:X}",
               "-global", f"fr-cpu.reglog-max={reg_max}"]
    if dump is not None:
        ag += ["-global", f"fr-cpu.dumpmem-on-pc=0x{dump['pc']:X}",
               "-global", "fr-cpu.dumpmem-after=0",
               "-global", f"fr-cpu.dumpmem-addr=0x{dump['addr']:X}",
               "-global", f"fr-cpu.dumpmem-len={dump['len']}"]
    b = SpiDuplexBridge(QEMU, FWA, FWB, runtime_b=runtime, reg_pc="0x0AD316",
                        a_globals=ag, watch_a=p124.W_DIAG, b_tx_irq_spi_gate=planb)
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
            dm = re.search(r"FR: 转储 0x([0-9a-f]+) \+(\d+)（pc=0x([0-9a-f]+) steps=(\d+)）", line)
            if dm:
                hexs = re.findall(r"\b([0-9a-f]{2})\b", lines[i + 1].split("+000")[-1])
                dumps.append({"addr": int(dm.group(1), 16), "pc": int(dm.group(3), 16),
                              "steps": int(dm.group(4)), "bytes": [int(x, 16) for x in hexs]})
    return {"phase": r.get("phase"), "b_count": int(r.get("b_count", 0)),
            "stw": stw, "regs": regs, "dumps": dumps}


def dynamic_checks(rep, out):
    if not os.path.isfile(QEMU) or not os.path.isfile(FWA) or not os.path.isfile(FWB):
        rep.info("skip", "缺 QEMU/固件，动态用例跳过")
        return

    # D1 方案 B 85 s：stw 0x45571 len1 + reglog 0x8170A
    r = _run("r132_d1", True, stw_addr=STATE, stw_len=1, stw_max=64,
             reg_pc=0x8170A, reg_max=8, dump={"pc": 0x8170A, "addr": STATE, "len": 1}, runtime=85.0)
    w = r["stw"]
    nonbss = [x for x in w if x["pc"] != 0x080518]
    ok1 = (r["phase"] == "spi" and r["b_count"] >= 60 and len(w) == 2
           and w[0]["pc"] == 0x080518 and w[0]["addr"] == 0x45570 and w[0]["size"] == 4
           and w[0]["old"] == 0 and w[0]["new"] == 0
           and len(nonbss) == 1 and nonbss[0]["pc"] == 0x0816D8
           and nonbss[0]["addr"] == STATE and nonbss[0]["size"] == 1
           and nonbss[0]["old"] == 0x00 and nonbss[0]["new"] == 0x80
           and nonbss[0]["steps"] > w[0]["steps"]
           and all(x["pc"] not in (0x0816B8, 0x081AC6) for x in w)
           and len(r["regs"]) == 0 and len(r["dumps"]) == 0)
    rep.check("动态 D1（方案 B G1+G2，85 s，b_count>=60）：stw 0x45571 len1 恰 2 条—0x080518 BSS "
              "4B@0x45570 0->0 + 0x0816D8 1B@0x45571 old=0x00 new=0x80（bit7 置起）；无 0x816B8/0x81AC6 写；"
              "reglog 0x8170A 0 次（消费者 A 在 85 s 内未到达）", ok1,
              {"phase": r["phase"], "b_count": r["b_count"],
               "stw": [(hex(x["pc"]), hex(x["addr"]), x["size"], x["old"], x["new"], x["steps"]) for x in w],
               "n_reg": len(r["regs"]), "n_dump": len(r["dumps"])})
    out["d1"] = {"phase": r["phase"], "b_count": r["b_count"],
                 "stw": [(hex(x["pc"]), hex(x["addr"]), x["size"], x["old"], x["new"], x["steps"]) for x in w],
                 "n_8170a": len(r["regs"]), "n_dump": len(r["dumps"])}

    # D2 纯默认 35 s：stw 0x45571 len1 + reglog 0x8170A
    r = _run("r132_d2", False, stw_addr=STATE, stw_len=1, stw_max=64,
             reg_pc=0x8170A, reg_max=8, runtime=35.0)
    w = r["stw"]
    ok2 = (r["phase"] == "spi" and r["b_count"] >= 60 and len(w) == 1
           and w[0]["pc"] == 0x080518 and w[0]["addr"] == 0x45570 and w[0]["size"] == 4
           and w[0]["old"] == 0 and w[0]["new"] == 0
           and all(x["pc"] != 0x0816D8 for x in w) and len(r["regs"]) == 0)
    rep.check("动态 D2（纯默认 35 s，b_count>=60）：stw 0x45571 仅 0x080518 BSS 4B 0->0，无 0x0816D8 "
              "→ 置 bit7 写者是方案 B 下才出现的非恒真事件；reglog 0x8170A 0 次", ok2,
              {"phase": r["phase"], "b_count": r["b_count"],
               "stw": [(hex(x["pc"]), hex(x["addr"]), x["size"], x["old"], x["new"]) for x in w],
               "n_reg": len(r["regs"])})
    out["d2"] = {"phase": r["phase"], "b_count": r["b_count"],
                 "stw": [(hex(x["pc"]), hex(x["addr"]), x["size"], x["old"], x["new"]) for x in w],
                 "n_8170a": len(r["regs"])}

    # D3 方案 B 46 s：reglog 0x816D8 + dump [0x45571]
    r = _run("r132_d3", True, reg_pc=0x816D8, reg_max=8,
             dump={"pc": 0x816D8, "addr": STATE, "len": 1})
    h = r["regs"]
    dump_b = r["dumps"][0]["bytes"] if r["dumps"] else []
    ok3 = (r["phase"] == "spi" and r["b_count"] >= 60 and len(h) == 1
           and h[0]["pc"] == 0x816D8 and h[0]["regs"].get(0) == STATE
           and dump_b == [0x80])
    rep.check("动态 D3（方案 B 46 s）：reglog 0x0816D8 恰 1 次且 r0=0x45571；dumpmem [0x45571] == 0x80 "
              "（写后值）与 D1 stw old=0x00/new=0x80 互证", ok3,
              {"phase": r["phase"], "b_count": r["b_count"], "n": len(h),
               "r0": [hex(x["regs"].get(0, 0)) for x in h],
               "dump": [hex(x) for x in dump_b]})
    out["d3"] = {"phase": r["phase"], "b_count": r["b_count"], "n": len(h),
                 "r0": [x["regs"].get(0) for x in h], "dump": dump_b}

    # D4 方案 B 46 s：reglog 0x81A98
    r = _run("r132_d4", True, reg_pc=0x81A98, reg_max=8)
    ok4 = r["phase"] == "spi" and r["b_count"] >= 60 and len(r["regs"]) == 0
    rep.check("动态 D4（方案 B 46 s）：reglog 0x081A98 0 次 —— 消费者 B 所在 Task1 状态 1 宿主 0x81AE2 "
              "未激活，自然运行期未到达", ok4,
              {"phase": r["phase"], "b_count": r["b_count"], "n": len(r["regs"])})
    out["d4"] = {"phase": r["phase"], "b_count": r["b_count"], "n_81a98": len(r["regs"])}

    ok_sum = (out["d1"]["n_8170a"] == 0 and out["d2"]["n_8170a"] == 0
              and out["d3"]["n"] == 1 and out["d3"]["dump"] == [0x80]
              and out["d4"]["n_81a98"] == 0
              and len(out["d1"]["stw"]) == 2 and len(out["d2"]["stw"]) == 1)
    rep.check("纯函数汇总：D1/D2 的 stw 写序（方案 B 2 条含 0x0816D8 0x00->0x80；纯默认仅 BSS 1 条）"
              "与 D3 dump=0x80、D1/D2/D4 消费者 0 命中共同满足静态模型（写者=0x816D8，消费者 A/B 运行期未达）",
              ok_sum, {"d1_stw": len(out["d1"]["stw"]), "d2_stw": len(out["d2"]["stw"]),
                       "d3_n": out["d3"]["n"], "d4_n": out["d4"]["n_81a98"]})


def main():
    rep = Reporter()
    st, out = {}, {}
    print("== 静态/纯函数核验 ==")
    static_checks(rep, st)
    print("== 动态核验（方案 B 85/46 s + 纯默认 35 s，只读 stw/reglog/dumpmem）==")
    dynamic_checks(rep, out)
    print(f"RESULT: {rep.passed} PASS / {rep.failed} FAIL")
    ART.mkdir(parents=True, exist_ok=True)
    JSON_OUT.write_text(json.dumps({
        "round": 132,
        "source": "KNOWN_ISSUES.md §1 P1 — [0x45571] bit7 state byte: full immediate references (4 ldi:20 sites "
                  "0x816B4/0x816D4/0x8170A/0x81A36), writer masks (0x816B8 bandh #7 clear -> 0x7F; 0x816D8 borh #8 "
                  "set -> 0x80; 0x81AC6 borh #8 via r10), consumer A 0x8170A btsth #8 -> wai_flg(4,0x800,2) gate, "
                  "consumer B 0x81A98 btsth #8 -> clr_flg/sta_tsk(6,2)/wai_flg(4,0x800,2) recovery then self-set; "
                  "runtime plan B 85 s stw 0x45571 = BSS 0x080518 + 0x0816D8 0x00->0x80 only, pure default only "
                  "BSS; consumers A/B 0 hits (0x9DC94 not returned within 85 s; Task1 state 1 host 0x81AE2 inactive)",
        "passed": rep.passed, "failed": rep.failed,
        "checks": rep.records, "static": st, "dynamic": out,
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0 if rep.failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())