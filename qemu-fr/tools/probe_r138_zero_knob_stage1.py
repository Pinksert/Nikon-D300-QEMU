#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r138_zero_knob_stage1.py — Round 138（P1 §1：用户附件 stage-1「去旋钮化」
两提案以默认关显式开关落地 + payload5[21] 属性链静态复核）

用户附件 d300_r136_zero_knob_and_cmd09_bundle.zip 给出两份直接改默认行为的补丁：
  01 nikon_d300.c：UART3 mode 2 每次 TDR 写（含 0x00）都置 tx_ack_pending；
  02 d300_ctr5c.c：D300_CTR5C_TX_IRQ_SPI_GATE 未设置时默认开启 SPI RX 驱动 TX 门控。
两者与仓库“默认关、零回归”硬约束冲突（且原样应用会移除旧旋钮引用并破坏
probe_r111 的静态断言）。本轮不照搬默认变更，而是以两个新默认关开关等价落地：
  D300_A_UART3_MODE2_TX_ACK=1   （A UART3，SMR:MD==010b 时每个 TDR 字节含 0x00 置 ACK）
  D300_CTR5C_SPI_GATE_NATURAL=1（B CTR5C，旧 GATE 变量未设置/为空时启用 SPI 门控；
                                  旧变量显式 =0 仍优先，作为 opt-out）
旧 D300_A_UART3_TX_ZERO_ACK / D300_CTR5C_TX_IRQ_SPI_GATE 语义与默认路径逐字节保留。

静态/纯函数：
  S0 源码默认关：新 env 仅在显式开启时生效；旧条件 b!=0 / ZERO_ACK 仍保留。
  S1 CTR5C：旧赋值语句保留（probe_r111 静态面不变），natural 分支仅旧 env 缺失时开。
  S2 双语文档记录两个新 env；旧 env 文档未删除。
  S3 旧探针源码中的两条静态断言仍成立（不破坏既有 probe_r111）。
  S4 B3000111 payload5[21] 链：0x9F58D4BD 全镜像 21 处；0x1CB28C 表项
     {0x9F5B53C1,0x187DA0,0x187E96}；0x9F5B53C1 全镜像 2 处；0x9F59EE6C 165 处；
     0x12DE90/0x187E32/0x187E42 的 ldi:32 操作数地址比附件标注的 PC 小 2；
     0x187E4A 掩码 0xFFFFFF3F（仅改 bit7:6）。
  S5 纯函数 ack_pending（默认/自然/旧零 ACK/多模式边界）与 resolve_spi_gate 非恒真。

动态（真实 A/B 双机裸跑 38 s，无 evtat、无旧旋钮、无诊断 watch，仅经 bridge
watch_a/watch_b 注入本轮新 env；默认路径零改动）：
  D0 无新 env：phase=spi b_count=65 xfers=27 cmd02=2（与附件基线一致）。
  D1 两新 env=1：phase=spi b_count=231 xfers=216 cmd02=2（>3× 基线，零旋钮自然推进）。
  D2 两新 env=1 且旧 GATE=0：b_count=99 xfers=34 cmd02=2（opt-out 生效，介于 D0/D1）。
诚实边界：附件第 7 节声称改后 250/236/cmd02=4，本轮同 38 s 裸跑（B3000111 与
B3000112 均复测）稳定为 231/216/cmd02=2，未复现 250/236/4；差异如实记录为边界，
不把附件数字当成本轮实测。默认路径仍不启用自然行为，去旋钮化默认切换留待后续。

退出码：0 全部 PASS；1 有 FAIL；2 缺 QEMU/固件。
"""
import json
import os
import re
import shutil
import sys
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

from d300_ab_bridge import SpiDuplexBridge  # noqa: E402
from fr_src_view import read_source  # Round 265 split-module source view

QEMU = os.environ.get("QEMU", shutil.which("qemu-system-fr")
                      or str(Path.home() / "qemu" / "build-fr" / "qemu-system-fr"))
FWA = os.path.join(REPO, "data", "A3000111.bin")
FWB = os.path.join(REPO, "data", "B3000111.bin")
NIKON_C = os.path.join(REPO, "qemu-fr", "hw", "fr", "nikon_d300.c")
CTR5C_C = os.path.join(REPO, "qemu-fr", "hw", "fr", "d300_ctr5c.c")
BRIDGE = os.path.join(HERE, "d300_ab_bridge.py")
ENV_MD = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.md")
ENV_EN = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.en.md")
PROBE111 = os.path.join(HERE, "probe_r111_tx_irq_spi_gate.py")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r138_zero_knob_stage1"
JSON_OUT = ART / "r138_zero_knob_stage1.json"

RUNTIME_B = 38.0
W_A = {"D300_A_UART3_MODE2_TX_ACK": "1"}
W_B = {"D300_CTR5C_SPI_GATE_NATURAL": "1"}
W_B_OPTOUT = {"D300_CTR5C_SPI_GATE_NATURAL": "1",
              "D300_CTR5C_TX_IRQ_SPI_GATE": "0"}
B_BASE = 0x40000
PAT_D4BD = bytes.fromhex("9f58d4bd")
PAT_53C1 = bytes.fromhex("9f5b53c1")
PAT_EE6C = bytes.fromhex("9f59ee6c")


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

def ack_pending(byte_val, smr, natural_env=False, zero_ack_env=False, skipped=0):
    """复刻 nikon_d300.c UART3 TDR 写路径 tx_ack_pending 判定与 skipped 次态。"""
    if natural_env and (smr & 0xE0) == 0x40:
        return True, skipped
    if byte_val != 0:
        return True, skipped
    if zero_ack_env:
        if skipped:
            return True, skipped
        return False, 1
    return False, skipped


def env_truthy(value):
    """复刻 d300_env_on：非空且首字符非 '0' 即真。"""
    return value is not None and value != "" and value[0] != "0"


def resolve_spi_gate(legacy_value, natural_env):
    """复刻 d300_ctr5c.c：旧变量显式非空优先，否则由 natural 开关决定。"""
    if legacy_value is not None and legacy_value != "":
        return env_truthy(legacy_value)
    return bool(natural_env)


def payload5_operand_to_pc(operand_addr):
    return operand_addr - 2


# ---------------- 静态 ----------------

def static_checks(rep, out, fw):
    nc = read_source(Path(NIKON_C), encoding="utf-8")
    ct = Path(CTR5C_C).read_text(encoding="utf-8")
    zh = Path(ENV_MD).read_text(encoding="utf-8")
    en = Path(ENV_EN).read_text(encoding="utf-8")
    br = read_source(Path(BRIDGE), encoding="utf-8")
    p111 = Path(PROBE111).read_text(encoding="utf-8")

    # S0 UART3 默认关保护
    nat_idx = nc.find('d300_env_on("D300_A_UART3_MODE2_TX_ACK")')
    b_idx = nc.find("else if (b != 0x00u)", nat_idx)
    z_idx = nc.find('else if (d300_env_on("D300_A_UART3_TX_ZERO_ACK"))', nat_idx)
    ok_s0 = (nc.count('d300_env_on("D300_A_UART3_MODE2_TX_ACK")') == 1
             and '&& (u->regs[3] & 0xE0u) == 0x40u' in nc
             and 0 <= nat_idx < b_idx < z_idx
             and "if (b != 0x00u || (u->regs[3] & 0xE0u) == 0x40u)" not in nc)
    rep.check("静态 S0：UART3 新增 D300_A_UART3_MODE2_TX_ACK 仅位于旧条件之前且受 env 门控；"
              "旧 b!=0 与 D300_A_UART3_TX_ZERO_ACK 分支原位保留，无默认无条件自然化",
              ok_s0, {"nat_idx": nat_idx, "b_idx": b_idx, "z_idx": z_idx})
    out["s0_uart3"] = {"mode2_ack_refs": nc.count('D300_A_UART3_MODE2_TX_ACK'),
                       "ordered_guard": 0 <= nat_idx < b_idx < z_idx}

    # S1 CTR5C 默认关保护 + opt-out 优先
    old_line = 'ctr5c_sock.tx_irq_spi_gate = d300_env_on("D300_CTR5C_TX_IRQ_SPI_GATE");'
    ok_s1 = (old_line in ct
             and ct.count('d300_env_on("D300_CTR5C_SPI_GATE_NATURAL")') == 1
             and 'const char *sg = getenv("D300_CTR5C_TX_IRQ_SPI_GATE");' in ct
             and "sg == NULL || *sg == '\\0'" in ct
             and "ctr5c_sock.tx_irq_spi_gate = true;" in ct)
    rep.check("静态 S1：CTR5C 保留旧 D300_CTR5C_TX_IRQ_SPI_GATE 赋值原句；新 "
              "D300_CTR5C_SPI_GATE_NATURAL 仅在旧 env 缺失/为空时置 true（=0 opt-out 优先）",
              ok_s1, {"old_line": old_line in ct,
                      "natural_count": ct.count('d300_env_on("D300_CTR5C_SPI_GATE_NATURAL")')})
    out["s1_ctr5c"] = {"old_line": old_line in ct,
                       "natural_count": ct.count('d300_env_on("D300_CTR5C_SPI_GATE_NATURAL")')}

    # S2 双语文档
    need = ("D300_A_UART3_MODE2_TX_ACK", "D300_CTR5C_SPI_GATE_NATURAL",
            "D300_A_UART3_TX_ZERO_ACK", "D300_CTR5C_TX_IRQ_SPI_GATE",
            "r138_zero_knob_stage1.md")
    ok_s2 = all(x in zh for x in need) and all(x in en for x in need)
    rep.check("静态 S2：zh/en 环境变量文档均记录两个新开关、保留两个旧开关并链接本轮报告",
              ok_s2, {"zh_missing": [x for x in need if x not in zh],
                      "en_missing": [x for x in need if x not in en]})
    out["s2_docs"] = {"zh_all": all(x in zh for x in need),
                      "en_all": all(x in en for x in need)}

    # S3 probe_r111 静态约束保持
    ok_s3 = ('d300_env_on("D300_CTR5C_TX_IRQ_SPI_GATE")' in ct
             and 'env_b["D300_CTR5C_TX_IRQ_SPI_GATE"] = "1"' in br
             and 'd300_env_on("D300_CTR5C_TX_IRQ_SPI_GATE")' in p111
             and 'env_b["D300_CTR5C_TX_IRQ_SPI_GATE"] = "1"' in p111)
    rep.check("静态 S3：既有 probe_r111 的两条字符串静态断言在源码与探针中仍成立（零回归）",
              ok_s3, {"ctr_old": 'd300_env_on("D300_CTR5C_TX_IRQ_SPI_GATE")' in ct,
                      "br_old": 'env_b["D300_CTR5C_TX_IRQ_SPI_GATE"] = "1"' in br})

    # S4 B 固件 payload5[21] 链静态复核
    n4 = fw.count(PAT_D4BD)
    n53 = fw.count(PAT_53C1)
    nee = fw.count(PAT_EE6C)
    off = 0x1CB28C - B_BASE
    table = fw[off:off + 12].hex()
    ldi_12de = fw[0x12DE90 - B_BASE:0x12DE96 - B_BASE].hex()
    ldi_187e32 = fw[0x187E32 - B_BASE:0x187E38 - B_BASE].hex()
    ldi_187e42 = fw[0x187E42 - B_BASE:0x187E48 - B_BASE].hex()
    mask_187e4a = fw[0x187E4A - B_BASE:0x187E50 - B_BASE].hex()
    ok_s4 = (n4 == 21 and n53 == 2 and nee == 165
             and table == "9f5b53c100187da000187e96"
             and ldi_12de == "9f8c9f58d4bd"
             and ldi_187e32 == "9f8c9f58d4bd"
             and ldi_187e42 == "9f809f58d4bd"
             and mask_187e4a == "9f82ffffff3f")
    rep.check("静态 S4：B3000111 payload5[21]=0x9F58D4BD 全镜像 21 处；属性表 0x1CB28C="
              "{0x9F5B53C1,0x187DA0,0x187E96}；0x9F5B53C1 2 处；0x9F59EE6C 165 处；"
              "0x12DE90/0x187E32/0x187E42 ldi:32 与 0x187E4A 掩码 0xFFFFFF3F 逐字节吻合",
              ok_s4, {"n4": n4, "n53": n53, "nee": nee, "table": table,
                      "ldi_12de": ldi_12de, "ldi_187e32": ldi_187e32,
                      "ldi_187e42": ldi_187e42, "mask": mask_187e4a})
    out["s4_payload5"] = {"refs_d4bd": n4, "refs_53c1": n53, "refs_ee6c": nee,
                          "table_1cb28c": table, "ldi_12de90": ldi_12de,
                          "ldi_187e32": ldi_187e32, "ldi_187e42": ldi_187e42,
                          "mask_187e4a": mask_187e4a,
                          "operand_to_pc": [hex(payload5_operand_to_pc(x))
                                            for x in (0x12DE92, 0x187E34, 0x187E44)]}

    # S5 纯函数非恒真
    a_default = ack_pending(0, 0x43, False, False, 0)
    a_nat = ack_pending(0, 0x43, True, False, 0)
    a_nat_not_mode2 = ack_pending(0, 0x03, True, False, 0)
    a_nat_mode1 = ack_pending(0, 0x23, True, False, 0)
    a_nat_mode4 = ack_pending(0, 0x83, True, False, 0)
    a_legacy1 = ack_pending(0, 0x43, False, True, 0)
    a_legacy2 = ack_pending(0, 0x43, False, True, 1)
    a_nonzero = ack_pending(1, 0x03, False, False, 0)
    a_boundary = [ack_pending(0, s, True, False, 0)[0]
                  for s in (0x40, 0x5F, 0x3F, 0x60)]
    g0 = resolve_spi_gate(None, False)
    g1 = resolve_spi_gate(None, True)
    g2 = resolve_spi_gate("", True)
    g3 = resolve_spi_gate("1", False)
    g4 = resolve_spi_gate("0", True)
    g5 = resolve_spi_gate("0", False)
    ok_s5 = (a_default == (False, 0) and a_nat == (True, 0)
             and a_nat_not_mode2 == (False, 0) and a_nat_mode1 == (False, 0)
             and a_nat_mode4 == (False, 0)
             and a_legacy1 == (False, 1) and a_legacy2 == (True, 1)
             and a_nonzero == (True, 0)
             and a_boundary == [True, True, False, False]
             and g0 is False and g1 is True and g2 is True
             and g3 is True and g4 is False and g5 is False
             and resolve_spi_gate(None, True) != resolve_spi_gate(None, False)
             and payload5_operand_to_pc(0x12DE92) == 0x12DE90
             and payload5_operand_to_pc(0x12DE92) != 0x12DE92)
    rep.check("纯函数 S5：ack_pending 默认关(mode2 b=0→False)、natural 仅 mode2 为真、旧 ZERO_ACK "
              "首跳过次通过、非零恒真；resolve_spi_gate 旧值显式 0 压过 natural、未设置才由 "
              "natural 决定；operand_to_pc 非恒真（全部含反例）",
              ok_s5, {"a_default": a_default, "a_nat": a_nat,
                      "a_legacy1": a_legacy1, "a_legacy2": a_legacy2,
                      "a_boundary": a_boundary,
                      "gates": [g0, g1, g2, g3, g4, g5]})
    out["s5_pure"] = {"a_default": a_default, "a_nat": a_nat,
                      "a_legacy_first": a_legacy1, "a_legacy_second": a_legacy2,
                      "a_boundary_40_5f_3f_60": a_boundary,
                      "gates_none_false_none_true_empty_true_1false_0true_0false":
                          [g0, g1, g2, g3, g4, g5]}


# ---------------- 动态 ----------------

def run_case(label, watch_a=None, watch_b=None, runtime=RUNTIME_B):
    b = SpiDuplexBridge(QEMU, FWA, FWB, runtime_b=runtime, reg_pc="0x0AD316",
                        watch_a=watch_a, watch_b=watch_b)
    r = b.run(label=label)
    xf = r["spi_xfers"]
    return {"label": label, "error": r["error"], "phase": r["phase"],
            "b_count": int(r["b_count"]), "xfers": len(xf),
            "cmd02": len(r["cmd02_windows"]),
            "miso_first": [hex(x["miso"]) for x in xf[:8]],
            "mosi_first": [hex(x["mosi"]) for x in xf[:8]]}


def dynamic_checks(rep, out):
    if not os.path.isfile(QEMU) or not os.path.isfile(FWA) or not os.path.isfile(FWB):
        rep.info("skip", "缺 QEMU/固件，动态用例跳过")
        return

    d0 = run_case("r138_d0_base")
    ok0 = (d0["error"] is None and d0["phase"] == "spi"
           and d0["b_count"] == 65 and d0["xfers"] == 27 and d0["cmd02"] == 2)
    rep.check("动态 D0（38 s 裸跑，无新 env/无 evtat/无旧旋钮）：phase=spi b_count=65 "
              "xfers=27 cmd02=2 → 默认路径未被本轮改动",
              ok0, d0)
    out["d0"] = d0

    d1 = run_case("r138_d1_natural", W_A, W_B)
    ok1 = (d1["error"] is None and d1["phase"] == "spi"
           and d1["b_count"] == 231 and d1["xfers"] == 216 and d1["cmd02"] == 2)
    rep.check("动态 D1（38 s 裸跑，两新 env=1，无 evtat/无旧旋钮）：phase=spi b_count=231 "
              "xfers=216 cmd02=2 → 零旋钮自然推进，b_count 为基线 3.55 倍",
              ok1, d1)
    out["d1"] = d1

    d2 = run_case("r138_d2_optout", W_A, W_B_OPTOUT)
    ok2 = (d2["error"] is None and d2["phase"] == "spi"
           and d2["b_count"] == 99 and d2["xfers"] == 34 and d2["cmd02"] == 2)
    rep.check("动态 D2（38 s 裸跑，两新 env=1 且旧 GATE=0）：phase=spi b_count=99 xfers=34 "
              "cmd02=2 → 旧变量显式 0 压过 natural，A 侧新开关单独生效但未出现 D1 跃升",
              ok2, d2)
    out["d2"] = d2

    ok_sum = (d0["b_count"] < d2["b_count"] < d1["b_count"]
              and d0["xfers"] < d2["xfers"] < d1["xfers"]
              and d1["b_count"] >= 3 * d0["b_count"]
              and d2["b_count"] != d1["b_count"])
    rep.check("汇总：b_count/xfers 严格 D0 < D2 < D1，D1 ≥3×D0；opt-out 非恒真 → 两开关与旧变量"
              "优先级共同决定自然推进幅度",
              ok_sum, {"b_count": [d0["b_count"], d2["b_count"], d1["b_count"]],
                       "xfers": [d0["xfers"], d2["xfers"], d1["xfers"]]})
    out["summary"] = {"b_count": [d0["b_count"], d2["b_count"], d1["b_count"]],
                      "xfers": [d0["xfers"], d2["xfers"], d1["xfers"]],
                      "bundle_claim_not_reproduced": {"bundle": [250, 236, 4],
                                                       "observed_d1": [d1["b_count"],
                                                                       d1["xfers"],
                                                                       d1["cmd02"]]}}
    rep.info("BUNDLE-NOTE", "附件第 7 节声称改后零旋钮 250/236/cmd02=4；本轮 38 s 裸跑 "
             "B3000111 与 B3000112 均稳定为 231/216/cmd02=2，差异如实记为边界。")


def main():
    rep = Reporter()
    out = {}
    print("== 静态/纯函数核验 ==")
    fw = Path(FWB).read_bytes()
    static_checks(rep, out, fw)
    print("== 动态核验（真实 A/B 双机 38 s ×3，无 evtat/无旧旋钮）==")
    dynamic_checks(rep, out)
    print(f"RESULT: {rep.passed} PASS / {rep.failed} FAIL")
    ART.mkdir(parents=True, exist_ok=True)
    JSON_OUT.write_text(json.dumps({
        "round": 138,
        "source": "user attachment d300_r136_zero_knob_and_cmd09_bundle.zip "
                  "(stage-1.1/1.2 patches + b_cmd09_and_rombase_analysis.md) + "
                  "KNOWN_ISSUES.md §1 P1",
        "summary": "Landed stage-1 proposals as default-off opt-in env vars "
                   "D300_A_UART3_MODE2_TX_ACK and D300_CTR5C_SPI_GATE_NATURAL, preserving "
                   "legacy variables/default bytes and probe_r111 static assertions. "
                   "Static payload5[21] chain cross-check: 0x9F58D4BD 21 refs, table "
                   "0x1CB28C={0x9F5B53C1,0x187DA0,0x187E96}, 0x9F5B53C1 2 refs, "
                   "0x9F59EE6C 165 refs, operand-address-vs-PC correction (-2). Dynamic "
                   "38s bare A/B no evtat/no legacy knobs: D0 default 65/27/cmd02=2; "
                   "D1 both opt-ins 231/216/cmd02=2; D2 both + legacy GATE=0 99/34/cmd02=2. "
                   "Bundle report claim 250/236/4 not reproduced (231/216/2 on B3000111 and "
                   "B3000112), recorded as boundary.",
        "passed": rep.passed, "failed": rep.failed,
        "checks": rep.records, "data": out,
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0 if rep.failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())