#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 170: D300_A_DMA208 完成延迟旋钮与 writer1 / Task1 G6 相位核验（P1 §1）

承接 R157 结论：D300_A_DMA208 的 0.2 ms 固定延迟令 [0x3F3FE] bit1 窗口仅约 5.4k 步，
writer1 检查点 0xADEDA/0xADEE8 与之相位错位。本轮把完成延迟做成默认关可调参数
D300_A_DMA208_DELAY_US（默认 200 us，逐字节保持 R157 基线），定量验证：

  - 延迟旋钮是否线性扩大 [0x3F3FE] bit1（0xAF376 置位 → 0xAF432 清除）窗口；
  - 仅扩大 bit1 窗口能否让 writer1 过 0xADEE8 wai_flg(10,0x4400,2) 与
    0xADFC2 set_flg(1,0x4000)（R157 相位假说证伪/证实）；
  - 在 g4b + D300_A_D582=1 + D300_A_DMA208=1 底座上，G6 0x8195E
    wai_flg(1,0x4000,2) 的真实自然写者是谁，以及放行后 Task1 到达的下一等待点。

类型：默认关模型参数化 + 既有默认关诊断反事实取证；不改默认 env、不写自然 RAM、
不新增合成 IRQ/flag。运行：
    python3 -u qemu-fr/tools/probe_r170_dma208_delay_writer1_phase.py
"""
import json
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
for extra in (REPO / "emu", REPO / "qemu-fr" / "tools"):
    if str(extra) not in sys.path:
        sys.path.insert(0, str(extra))

import probe_r129_step_state_machine as p129
import probe_r147_flag9_1000_cmd05_g4_81700 as p147
import probe_r154_d582_vec1d_g6_writer2 as p154
import probe_r155_task4_fe01_flag7_2000_blocker as p155
from d300_ab_bridge import SpiDuplexBridge
from fr_src_view import read_source  # Round 265 split-module source view

SRC = REPO / "qemu-fr" / "hw" / "fr" / "nikon_d300.c"
BRIDGE = REPO / "qemu-fr" / "tools" / "d300_ab_bridge.py"
DOC_ZH = REPO / "qemu-fr" / "docs" / "device-env-vars.md"
DOC_EN = REPO / "qemu-fr" / "docs" / "device-env-vars.en.md"
FW = REPO / "data" / "A3000111.bin"
ART = REPO / "results" / "analysis" / "artifacts" / "r170_dma208_delay_writer1_phase"
OUT = ART / "r170_dma208_delay_writer1_phase.json"
RUNTIME = 70.0
REG_PC = "0x0AD316"


class Reporter:
    def __init__(self):
        self.checks = []

    def check(self, name, ok, detail=""):
        ok = bool(ok)
        self.checks.append({"name": name, "ok": ok, "detail": str(detail)[:4000]})
        print("  [%s] %s%s" % ("PASS" if ok else "FAIL", name,
                              (" :: " + str(detail)[:260]) if not ok else ""), flush=True)
        return ok


def clamp_delay_us(raw):
    """与 C 侧 d300_a_init 中 D300_A_DMA208_DELAY_US 解析等价的纯函数。"""
    if raw is None or raw == "":
        return 200
    try:
        v = int(str(raw), 0)
    except ValueError:
        return 200
    return max(1, min(1000000, v))


def _decode():
    return p129.load_sites(FW.read_bytes(), 0x80000)


def _insn(sites, pc, mnem, **want):
    for p, m, v, _sz in sites:
        if p == pc and m == mnem:
            return all((k in v and v[k] == val) for k, val in want.items())
    return False


def static_checks(rep):
    src = read_source(SRC, encoding="utf-8", errors="replace")
    bridge = read_source(BRIDGE, encoding="utf-8", errors="replace")
    sites = _decode()

    rep.check("静态 S1：nikon_d300.c 含 D300_A_DMA208_DELAY_US 默认 200us、"
              "1..1000000 钳位与 timer_mod(+d->delay_ns)，默认路径零改动",
              all(s in src for s in (
                  'int64_t delay_ns;',
                  'getenv("D300_A_DMA208_DELAY_US")',
                  '? strtoll(ds, NULL, 0) : 200;',
                  'if (us > 1000000)',
                  'd->delay_ns = us * 1000LL;',
                  'qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + d->delay_ns',
              )), "缺失 DMA208 延迟旋钮实现片段")

    rep.check("静态 S2：中英文 device-env-vars 均记录 D300_A_DMA208_DELAY_US，"
              "桥接器默认 watch_a 未打开 D300_A_DMA208",
              ('D300_A_DMA208_DELAY_US' in DOC_ZH.read_text(encoding="utf-8")
               and 'D300_A_DMA208_DELAY_US' in DOC_EN.read_text(encoding="utf-8")
               and 'D300_A_DMA208' not in bridge.split("env_a = os.environ.copy()", 1)[1].split("env_b =", 1)[0]),
              "文档或桥接器默认环境检查失败")

    rep.check("静态 S3：[0x3F3FE] bit1 置/清锚点 0xAF376 borl u4=2、"
              "0xAF432 bandl u4=13 与 writer1 检查点 0xADEDE btstl u4=2、"
              "0xADEF6 int #0x40（wai_flg(0xA,0x4400,2)）、0xADFC2 int #0x40 均为有效解码",
              _insn(sites, 0xAF376, "borl", u4=0x2)
              and _insn(sites, 0xAF432, "bandl", u4=0xD)
              and _insn(sites, 0xADEDE, "btstl", u4=0x2)
              and _insn(sites, 0xADEF6, "int", u8=0x40)
              and _insn(sites, 0xADFC2, "int", u8=0x40),
              "bit1 或 writer1 锚点解码不符")

    rep.check("静态 S4：Task1 G6 0x8195E 为 wai_flg(1,0x4000,2)，"
              "0x81960 为其返回点；0x8C79C 为 wai_flg(1,0x8000,2)",
              _insn(sites, 0x8195E, "int", u8=0x40)
              and _insn(sites, 0x81960, "st")
              and _insn(sites, 0x8C79C, "int", u8=0x40),
              "G6/后续等待点解码不符")

    rep.check("纯函数 P1：D300_A_DMA208_DELAY_US 解析非恒真"
              "（空→200、-1→1、2000→2000、2000000→1000000）",
              (clamp_delay_us(None), clamp_delay_us("-1"),
               clamp_delay_us("2000"), clamp_delay_us("2000000"))
              == (200, 1, 2000, 1000000), "纯函数边界不符")


def _uniq_stw(events):
    out, seen = [], set()
    for e in events:
        key = (e["pc"], e["addr"], e["size"], e["old"], e["new"], e["steps"])
        if key not in seen:
            seen.add(key)
            out.append(e)
    return out


def run_one(label, delay_us, reg_pc, stw=False):
    wb = dict(p147.ZERO_W_B)
    wb.update(p154.TICK_ENV)
    wa = dict(p147.ZERO_W_A)
    wa["D300_A_D582"] = "1"
    wa["D300_A_DMA208"] = "1"
    if delay_us is not None:
        wa["D300_A_DMA208_DELAY_US"] = str(delay_us)
    ag = p154._a_globals(reg_pc, "g4b")
    if stw:
        ag += ["-global", "fr-cpu.stw-addr=0x3F3FE",
               "-global", "fr-cpu.stw-len=1", "-global", "fr-cpu.stw-max=4000"]
    b = SpiDuplexBridge(p154.QEMU, p154.FWA, str(REPO / "data" / "B3000111.bin"),
                        runtime_b=RUNTIME, reg_pc=REG_PC, a_globals=ag,
                        watch_a=wa, watch_b=wb)
    r = b.run(label=label)
    lines = open(r["a_log"], encoding="utf-8", errors="replace").read().splitlines()
    hits = p155._reg_hits(lines)
    stw_ev = _uniq_stw(p155._stw_events(lines)) if stw else []
    bit1_set = [e["steps"] for e in stw_ev
                if e["addr"] == 0x3F3FE and e["pc"] == 0xAF376
                and (e["new"] & 2)]
    bit1_clr = [e["steps"] for e in stw_ev
                if e["addr"] == 0x3F3FE and e["pc"] == 0xAF432
                and not (e["new"] & 2)]
    windows = []
    for s in bit1_set:
        after = [c for c in bit1_clr if c > s]
        if after:
            windows.append(after[0] - s)
    return {
        "label": label, "delay_us": delay_us, "reg_pc": hex(reg_pc),
        "phase": r.get("phase"), "error": r.get("error"),
        "b_count": r.get("b_count"),
        "hits": [{"steps": h["steps"], "r5": h["regs"].get(5)} for h in hits],
        "dma_count": sum(1 for ln in lines if "FR-A-DMA208:" in ln),
        "bit1_windows": windows,
    }


def dynamic_checks(rep, out):
    cases = []
    # [0xAF750 -> 0xAF372] 启动在 70 s 窗内稀疏（R157 实测 5/8），每档跑 6 个副本以降低单档零命中概率
    for delay in (200, 2000, 20000):
        for i in range(6):
            cases.append(("w%d_%d" % (delay, i + 1), delay, 0xAF7B6, True))
    cases += [
        ("w1_200", 200, 0xADEE8, False),
        ("w1_20000_adee8", 20000, 0xADEE8, False),
        ("w1_100000_adfc2", 100000, 0xADFC2, False),
        ("g6w_200", 200, 0xAF6B6, False),
        ("g6w_20000", 20000, 0xAF6B6, False),
        ("g6pass_20000_a", 20000, 0x81960, False),
        ("g6pass_20000_b", 20000, 0x81960, False),
        ("g6pass_20000_c", 20000, 0x81960, False),
        ("tail_20000_a", 20000, 0x8C79C, False),
        ("tail_20000_b", 20000, 0x8C79C, False),
        ("tail_20000_c", 20000, 0x8C79C, False),
    ]
    with ThreadPoolExecutor(max_workers=6) as ex:
        results = list(ex.map(lambda c: run_one(*c), cases))
    out["runs"] = results
    by = {r["label"]: r for r in results}

    wins = {}
    trig = {}
    for delay in (200, 2000, 20000):
        rs = [by["w%d_%d" % (delay, i + 1)] for i in range(6)]
        wins[delay] = sorted(w for r in rs for w in r["bit1_windows"])
        trig[delay] = sum(1 for r in rs if r["hits"])
    # 每档取各副本的中位数，规避单次调度异常/并发主机抖动导致的步数离群值
    med = {}
    for d, v in wins.items():
        n = len(v)
        med[d] = v[n // 2] if n % 2 else (v[n // 2 - 1] + v[n // 2]) / 2
    out["bit1_windows_median"] = {str(k): int(v) for k, v in med.items()}
    out["bit1_windows_all"] = {str(k): v for k, v in wins.items()}
    out["dma208_trigger_runs"] = trig
    rep.check("动态 D1：D300_A_DMA208_DELAY_US 单调扩大 [0x3F3FE] bit1 窗口中位数"
              "（200us < 2000us < 20000us 且 20000us/200us >= 20 倍；每档 6 副本取中位数）",
              all(len(wins[d]) >= 1 for d in (200, 2000, 20000))
              and med[200] < med[2000] < med[20000]
              and med[20000] >= 20 * med[200],
              {"median_windows": out["bit1_windows_median"],
               "trigger_runs_of_6": trig})

    w1 = [by[k] for k in ("w1_200", "w1_20000_adee8", "w1_100000_adfc2")]
    rep.check("动态 D2：200us/20000us/100000us 三档下 writer1 均未过 "
              "0xADEE8/0xADFC2（仅扩大 bit1 窗口不足以解锁 writer1，R157 相位假说被证伪）",
              all(len(r["hits"]) == 0 for r in w1),
              {r["label"]: len(r["hits"]) for r in w1})

    rep.check("动态 D3：0xAF6B6 set_flg(1,0x4000) 在 200us/20000us 底座下自然执行"
              "（r5=0x4000），为 Task1 G6 的自然写者",
              all(any(h["r5"] == 0x4000 for h in by[k]["hits"])
                  for k in ("g6w_200", "g6w_20000")),
              {k: by[k]["hits"] for k in ("g6w_200", "g6w_20000")})

    rep.check("动态 D4：20ms 档中 Task1 G6 返回点 0x81960 与后续 Task1 等待 "
              "0x8C79C 可自然命中（不再合成 flag1 0x4000）",
              any(by[k]["hits"] for k in ("g6pass_20000_a", "g6pass_20000_b", "g6pass_20000_c"))
              and any(by[k]["hits"] for k in ("tail_20000_a", "tail_20000_b", "tail_20000_c")),
              {r["label"]: r["hits"] for r in results if r["label"].startswith(("g6pass", "tail"))})

    rep.check("动态 D5：全部 %d 运行桥接保持 phase=spi/error=None" % len(results),
              all(r["phase"] == "spi" and r["error"] is None for r in results),
              [r["label"] for r in results if r["phase"] != "spi" or r["error"] is not None])

    rep.check("汇总：静态/纯函数 5 + 动态 5 全通过",
              all(c["ok"] for c in rep.checks), "存在未通过项")


def main():
    ART.mkdir(parents=True, exist_ok=True)
    rep = Reporter()
    out = {"round": 170, "checks": rep.checks}
    print("== 静态/纯函数核验 ==", flush=True)
    static_checks(rep)
    print("== 动态核验（70 s × 23，并发 6；g4b + D582 + DMA208 底座）==", flush=True)
    dynamic_checks(rep, out)
    out["checks"] = rep.checks
    out["summary"] = {"pass": sum(1 for c in rep.checks if c["ok"]),
                      "fail": sum(1 for c in rep.checks if not c["ok"])}
    OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    for c in rep.checks:
        print(("PASS  " if c["ok"] else "FAIL  ") + c["name"])
    print("RESULT: %d PASS / %d FAIL" % (out["summary"]["pass"], out["summary"]["fail"]))
    return 0 if out["summary"]["fail"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
