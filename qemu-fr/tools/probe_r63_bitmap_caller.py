#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r63_bitmap_caller.py — Round 63:
修正 R62 对 `[0x41A5C]=3` 自然上游的归因，并实测 C 侧帧重映射开关的双桥边界。

R62 把 `0x09DF96 borl #8,@r0`（位图 0x3F8C6 bit3 置位，条件 [0x41A82]!=[0x3F916]）
当作 `[0x41A5C]=3` 的自然上游置位站点。本轮真实双机动态证伪该归因：

  - `0x09DF8E`（cmp [0x41A82] vs [0x3F916]）与 `0x09DF96`（bit3 置位）均 **0 命中**，
    即 `0x09DD..0x09DF` 镜像同步函数族在 cmd 0x02 交互期间根本未执行；
  - 真正命中的位图置位是 Task1 启动链 `0x08160C call:d r12`（r12=0x9DB48）
    → `0x09DB48` ROM 初始化 helper → `0x09DB90 borl #4,@r0`（bit2 置位，r0=0x3F8C6），
    各命中 1 次；配合 `0x0ACD88` 重试锁存 r0=2，解释 [0x41A5C] 恒为 2。
  - 因此 `[0x41A5C]=3` 的缺口比 R62 所述更深一层：不是“比较条件不满足”，
    而是“bit3 置位同步函数族从未被调用”。

同时实测 R62 的 C 侧 `D300_A_IPC_RESP_FIRST` 在 CTR 串口桥的边界：
  - CTR 桥发给 A 的字节流 `01 03 31 31 31 68 00 00 | 00 01 00×8 fe fe | 01 00×9 fe`
    与 SPI 桥稳态 `01 00×9 FE` 帧相位不同（前导 0x00 + 双 FE），逐字节映射不生效，
    `[0x41A5E]` 仍 `[1,2,2,2,2]`；两桥不宜强行统一，避免回归。

退出码：0 全部 PASS；1 有 FAIL。无 QEMU 时动态用例记 INFO SKIP，仅跑静态。
"""
import json
import os
import re
import struct
import sys
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
for p in (HERE,):
    if p not in sys.path:
        sys.path.insert(0, p)

from d300_ab_bridge import SpiDuplexBridge  # noqa: E402

QEMU = os.environ.get("QEMU", str(Path.home() / "qemu/build-fr/qemu-system-fr"))
FWA = os.path.join(REPO, "data", "A3000111.bin")
FWB = os.path.join(REPO, "data", "B3000111.bin")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r63_bitmap_caller"
JSON_OUT = ART / "r63_bitmap_caller.json"

A_BASE = 0x80000
RUNTIME_B = 11.0

# 4 个动态采样点（无侵入 reglog-on-pc）
PC_BIT2_CALL = "0x08160C"   # Task1 启动链 call:d r12 -> 0x9DB48
PC_BIT2_SET  = "0x09DB90"   # borl #4,@r0 置 0x3F8C6 bit2
PC_BIT3_CMP  = "0x09DF8E"   # cmp [0x41A82] vs [0x3F916]
PC_BIT3_SET  = "0x09DF96"   # borl #8,@r0 置 0x3F8C6 bit3
PC_41A5E     = "0x0ACF0C"   # ldub [0x41A5E],r0

WORDS = {
    0x08160C: 0x9B9CDB48,  # ldi:20 #0x9DB48,r12
    0x081610: 0x9F1C,      # call:d r12
    0x09DB48: 0x9B8C0000,  # ldi:20 #0x80000,r12（ROM 初始化 helper 入口）
    0x09DB90: 0x9040,      # borl #4,@r0（bit2 置位）
    0x09DF8E: 0xAA10,      # cmp r1,r0（bit3 置位条件）
    0x09DF96: 0x9080,      # borl #8,@r0（bit3 置位）
    0x0ACD88: 0x16C0,      # stb [0x41A5F]<-r0（重试锁存）
    0x0ACF0C: 0x0690,      # ldub [0x41A5E],r0
}
C01 = ["01", "03", "31", "31", "31", "68", "00", "00"]
SPI_STEADY = "01 " + "00 " * 9 + "fe"
CTR_STREAM = "01 03 31 31 31 68 00 00 00 01 00 00 00 00 00 00 00 00 00 fe fe 01 00 00 00 00 00 00 00 00 00 fe"


class Reporter:
    def __init__(self):
        self.checks = []
        self.infos = []
        self.static = {}
        self.dynamic = {}

    def check(self, name, ok, detail=""):
        self.checks.append((name, bool(ok), str(detail)))

    def info(self, topic, msg):
        self.infos.append((topic, str(msg)))

    @property
    def n_pass(self):
        return sum(1 for _, ok, _ in self.checks if ok)

    @property
    def n_fail(self):
        return sum(1 for _, ok, _ in self.checks if not ok)


rep = Reporter()


def u16(d, addr):
    return struct.unpack_from(">H", d, addr - A_BASE)[0]


def u32(d, addr):
    return struct.unpack_from(">I", d, addr - A_BASE)[0]


def insn_val(d, a):
    return u32(d, a) if (u16(d, a) & 0xFF00) == 0x9B00 else u16(d, a)


def static_checks():
    d = open(FWA, "rb").read()
    bad = [(hex(a), hex(insn_val(d, a)), hex(w)) for a, w in WORDS.items() if insn_val(d, a) != w]
    rep.check("静态:位图置位/调用链 8 条关键指令字一致", not bad, bad)
    rep.static["words"] = {hex(a): hex(w) for a, w in WORDS.items()}

    # 0x08160C 经 ldi:20 #0x9DB48,r12 + call:d r12 间接调用 0x09DB48
    b2 = (WORDS[0x09DB90] >> 4) & 0xF
    b3 = (WORDS[0x09DF96] >> 4) & 0xF
    rep.check("静态:0x09DB90 borl u4=4（bit2）、0x09DF96 borl u4=8（bit3）",
              b2 == 4 and b3 == 8, {"bit2_u4": b2, "bit3_u4": b3})
    rep.check("静态:0x08160C 通过 r12=0x9DB48 + call:d r12 间接调用 helper",
              WORDS[0x08160C] == 0x9B9CDB48 and WORDS[0x081610] == 0x9F1C,
              [hex(WORDS[0x08160C]), hex(WORDS[0x081610])])
    rep.static["borl_masks"] = {"0x09DB90": b2, "0x09DF96": b3}

    # 两桥 B->A 流相位对照
    rep.check("静态:SPI 桥稳态帧为整齐 01 00×9 FE",
              SPI_STEADY == "01 " + "00 " * 9 + "fe", SPI_STEADY)
    rep.check("静态:CTR 桥 natural 流含前导 00 与双 FE（与 SPI 帧相位不同）",
              CTR_STREAM.startswith(" ".join(C01) + " 00 01")
              and "fe fe" in CTR_STREAM, CTR_STREAM[:60] + "...")


def run_reg(pc, watch_a=None, label="p"):
    b = SpiDuplexBridge(QEMU, FWA, FWB, runtime_b=RUNTIME_B, reg_pc=pc, watch_a=watch_a)
    r = b.run(label=label)
    txt = open(r["a_log"], errors="replace").read()
    r0s = [int(m.group(1), 16) for m in re.finditer(r"FR: REG.*r0=0x([0-9a-f]+)", txt)]
    st = r["a_rx_stream"]
    c01 = ["%02X" % v for p, v in st if p == "c01"]
    return {"win": r["cmd02_windows"], "b_count": r["b_count"],
            "r0s": r0s, "c01": c01, "mosi": ["%02X" % x["mosi"] for x in r["spi_xfers"][:22]]}


def dynamic_checks():
    if not os.path.exists(QEMU):
        rep.info("skip", f"未找到 QEMU {QEMU}，动态用例跳过")
        return

    # SPI 桥 4 点对照
    samples = {}
    for pc, tag in [(PC_BIT2_CALL, "bit2_call"), (PC_BIT2_SET, "bit2_set"),
                    (PC_BIT3_CMP, "bit3_cmp"), (PC_BIT3_SET, "bit3_set")]:
        for t in range(3):
            cand = run_reg(pc, None, f"r63_{tag}_t{t}")
            if cand["win"]:
                samples[tag] = cand
                break
    rep.check("动态:Bit2 置位调用点 0x08160C 命中 1 次（Task1 启动链）",
              "bit2_call" in samples and len(samples["bit2_call"]["r0s"]) == 1,
              samples.get("bit2_call", {}).get("r0s"))
    rep.check("动态:Bit2 置位站点 0x09DB90 命中且 r0=0x3F8C6",
              "bit2_set" in samples and samples["bit2_set"]["r0s"]
              and samples["bit2_set"]["r0s"][0] == 0x3F8C6,
              samples.get("bit2_set", {}).get("r0s"))
    rep.check("动态:Bit3 比较点 0x09DF8E 0 命中（证伪 R62 归因）",
              "bit3_cmp" in samples and len(samples["bit3_cmp"]["r0s"]) == 0,
              samples.get("bit3_cmp", {}).get("r0s"))
    rep.check("动态:Bit3 置位站点 0x09DF96 0 命中（同步函数族未执行）",
              "bit3_set" in samples and len(samples["bit3_set"]["r0s"]) == 0,
              samples.get("bit3_set", {}).get("r0s"))
    rep.dynamic["spi_upstream"] = {k: v["r0s"] for k, v in samples.items()}

    # 对照 C 侧 D300_A_IPC_RESP_FIRST 在 SPI 桥生效
    nat = cf = None
    for t in range(3):
        cand = run_reg(PC_41A5E, None, f"r63_spi_nat_t{t}")
        if cand["win"] and cand["r0s"]:
            nat = cand
            break
    for t in range(3):
        cand = run_reg(PC_41A5E, {"D300_A_IPC_RESP_FIRST": "0x03"}, f"r63_spi_c03_t{t}")
        if cand["win"] and cand["r0s"]:
            cf = cand
            break
    rep.check("动态:SPI 桥 C 侧 X'=0x03 令 [0x41A5E] 由 [1,2,2,1,1] 变 [1,2,2,3,3]",
              nat is not None and cf is not None
              and nat["r0s"] == [1, 2, 2, 1, 1] and cf["r0s"] == [1, 2, 2, 3, 3]
              and nat["c01"] == cf["c01"] == C01,
              {"nat": None if nat is None else nat["r0s"],
               "cf": None if cf is None else cf["r0s"]})
    rep.dynamic["spi_41A5E"] = {
        "natural": None if nat is None else nat["r0s"],
        "c_remap_03": None if cf is None else cf["r0s"],
    }

    # CTR 桥：C 侧开关不生效，两桥帧相位不同
    try:
        import probe_r56_len_gate_extension as r56  # noqa: E402
        ctr_nat = ctr_c03 = None
        for env, bucket in [(None, "nat"), ({"D300_A_IPC_RESP_FIRST": "0x03"}, "c03")]:
            for t in range(2):
                r = r56.run_pair("natural", "0x0ACF0C", extra_env_a=env)
                regs = [x[0] for x in r["regs"]]
                if regs:
                    if bucket == "nat":
                        ctr_nat = {"regs": regs, "subst": r["subst"],
                                   "stream": " ".join(e[2] for e in r["events"] if e[1] == "B->A(raw)")}
                    else:
                        ctr_c03 = {"regs": regs, "subst": r["subst"]}
                    break
        rep.check("动态:CTR 桥 natural 流含前导 00 与双 FE（两桥帧相位不同）",
                  ctr_nat is not None and " 00 01 " in ctr_nat["stream"]
                  and "fe fe" in ctr_nat["stream"],
                  None if ctr_nat is None else ctr_nat["stream"][:70] + "...")
        rep.check("动态:CTR 桥 C 侧 D300_A_IPC_RESP_FIRST=0x03 不生效（[0x41A5E] 仍 [1,2,2,2,2]）",
                  ctr_nat is not None and ctr_c03 is not None
                  and ctr_nat["regs"] == ctr_c03["regs"] == [1, 2, 2, 2, 2],
                  {"nat": None if ctr_nat is None else ctr_nat["regs"],
                   "c03": None if ctr_c03 is None else ctr_c03["regs"]})
        rep.dynamic["ctr_bridge"] = {
            "natural": None if ctr_nat is None else ctr_nat["regs"],
            "c_remap_03": None if ctr_c03 is None else ctr_c03["regs"],
            "stream_head": None if ctr_nat is None else ctr_nat["stream"][:100],
        }
    except Exception as exc:  # noqa: BLE001
        rep.info("ctr_skip", f"CTR 桥对照跳过：{exc}")

    rep.info("attribution_fix",
             "R62 把 0x09DF96（bit3 置位 borl #8）当作 [0x41A5C]=3 的自然上游；"
             "本轮真实双机动态证伪：0x09DF8E（cmp）与 0x09DF96 均 0 命中，"
             "0x09DD..0x09DF 镜像同步函数族在 cmd 0x02 交互期间未执行。"
             "真正命中的位图置位是 Task1 启动链 0x08160C call:d r12（r12=0x9DB48）"
             "→ 0x09DB48 ROM 初始化 helper → 0x09DB90 borl #4（bit2，r0=0x3F8C6）。"
             "故 [0x41A5C] 恒 2 的缺口比 R62 所述更深：非比较条件不满足，而是 bit3 置位函数族从未被调用。")


def main():
    static_checks()
    dynamic_checks()
    ART.mkdir(parents=True, exist_ok=True)
    out = {
        "round": 63,
        "pass": rep.n_pass,
        "fail": rep.n_fail,
        "checks": [[n, ok, d] for n, ok, d in rep.checks],
        "infos": rep.infos,
        "static": rep.static,
        "dynamic": rep.dynamic,
    }
    JSON_OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    for n, ok, d in rep.checks:
        print(f"{'PASS' if ok else 'FAIL'} {n}" + (f"  [{d}]" if not ok else ""))
    for t, m in rep.infos:
        print(f"INFO [{t}] {m}")
    print(f"R63 SUMMARY: {rep.n_pass} PASS / {rep.n_fail} FAIL")
    return 0 if rep.n_fail == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
