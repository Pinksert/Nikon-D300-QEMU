#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r171_icr_pending_rearb.py — Round 171 (P2 §4 ICR 剩余边界):
对 FR60 ICR 改写时“已挂起请求按新级别重仲裁”做默认关、可复现的设备级核验。
一手依据：docs/d300-open-source-references.md §1 第一梯队 Infineon/Cypress
FR60/MB91460 Interrupts AN205263 §2.1.1.1 / §2.3 Table 1（ICR 决定外设级别、
16..30 使能、31 禁用、Table 7 写 <16 钳到 16）与固件自然 ICR 取值。

本轮把 R89 已在 `d300_icr_write` 中实现但未单测的 pending re-arbitration
拆成纯函数 `d300_icr_rearb_action()`，新增默认关：
  - `D300_ICU_ICR_REARB_LOG=1`    仅记录真实 `FR-ICU: REARB ...` 行；
  - `D300_ICU_ICR_REARB_SELFTEST=1` 5 条纯函数矩阵 + CPU 绑定后 4 条经真实
    `d300_icr_write` 的 live 样例（保存/恢复 CPU 与 ICR 状态）。
两者均须配 `D300_ICR=1` + `D300_ICU_ICR_LEVELS=1`；默认路径零改动。

核验结构：静态锚点 + Python 独立 oracle 纯函数矩阵 + 真实 QEMU 对照
（d300-a/d300-b、REARB_LOG、关闭/仅 LEVELS 反事实、R75 自检回归）。
退出码：0 全部 PASS；1 有 FAIL；2 缺 QEMU/固件。
"""
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
QEMU = os.environ.get("QEMU", str(Path.home() / "qemu/build-fr/qemu-system-fr"))
FW_A = os.path.join(REPO, "data", "A3000111.bin")
FW_B = os.path.join(REPO, "data", "B3000112.bin")
ICRC = os.path.join(REPO, "qemu-fr", "hw", "fr", "d300_icr.c")
DEVENV = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.md")
DEVENV_EN = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.en.md")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r171_icr_pending_rearb"
JSON_OUT = ART / "r171_icr_pending_rearb.json"

TEST_RE = re.compile(
    r"FR-ICU-REARB-TEST: (\S+) pending=(\d) raw=0x([0-9a-fA-F]{2}) "
    r"stored=0x([0-9a-fA-F]{2}) level=(\d+) action=(\w+) expect=(\w+) (PASS|FAIL)"
)
LOG_RE = re.compile(
    r"FR-ICU: REARB ICR(\d\d)\(0x([0-9a-fA-F]{3})\) vec=0x([0-9a-fA-F]{2}) "
    r"new=0x([0-9a-fA-F]{2}) level=(\d+) action=(update|cancel|none) "
    r"pending=(\d) updates=(\d+) cancels=(\d+)"
)
ICR_RE = re.compile(
    r"FR-ICR: ICR(\d\d)\(0x([0-9a-fA-F]{3})\) vec=0x([0-9a-fA-F]{2}) "
    r"<- 0x([0-9a-fA-F]{2}) => 0x([0-9a-fA-F]{2}) level=(\d+) (enabled|disabled)"
)
R75_RE = re.compile(
    r"FR-ICU-TEST: (\S+) vec=0x([0-9a-fA-F]{2}) sw=(\d+) got=(\d+) "
    r"expect=(\d+) (PASS|FAIL)"
)

LEVEL_MIN = 16
LEVEL_DISABLE = 31

# Python 独立 oracle（不读取 C 常量），基于 AN205263 Table 1/7：
# 写 <16 钳到 16；31 禁用；挂起时 enabled -> update / disabled -> cancel；
# 未挂起一律 none。顺序与 C rearb_selftest_vec 一致。
PURE_ORACLE = [
    ("pending_enabled_update", 1, 0x1E, 0x1E, 30, "update"),
    ("pending_disable_cancel", 1, 0x1F, 0x1F, 31, "cancel"),
    ("idle_enabled_none",      0, 0x17, 0x17, 23, "none"),
    ("idle_disable_none",      0, 0x1F, 0x1F, 31, "none"),
    ("pending_clamp_update",   1, 0x0F, 0x10, 16, "update"),
]


class Reporter:
    def __init__(self):
        self.checks = []
        self.static = {}
        self.dynamic = {}

    def check(self, name, ok, detail=""):
        self.checks.append((name, bool(ok), str(detail)))

    @property
    def n_pass(self):
        return sum(1 for _, ok, _ in self.checks if ok)

    @property
    def n_fail(self):
        return sum(1 for _, ok, _ in self.checks if not ok)


rep = Reporter()


def icr_store(raw):
    level = raw & 0x1F
    return LEVEL_MIN if level < LEVEL_MIN else level


def rearb_action(pending, stored):
    if not pending:
        return "none"
    return "update" if (stored & 0x1F) != LEVEL_DISABLE else "cancel"


def run_case(label, env_extra, wait_s=2.0, machine="d300-a",
             fw=None, stop_marker=None):
    tmp = tempfile.mkdtemp(prefix=f"probe_r171_{label}_")
    log_path = os.path.join(tmp, "qemu.log")
    env = os.environ.copy()
    env.update(env_extra)
    proc = subprocess.Popen(
        [QEMU, "-M", machine, "-nographic", "-monitor", "none", "-serial", "none",
         "-d", "unimp", "-D", log_path, "-bios", fw or FW_A],
        env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        dl = time.time() + wait_s
        while time.time() < dl:
            if os.path.exists(log_path):
                txt = open(log_path, "r", errors="replace").read()
                if stop_marker and stop_marker in txt:
                    time.sleep(0.15)
                    break
            time.sleep(0.05)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)
    lines = open(log_path, "r", errors="replace").read().splitlines() \
        if os.path.exists(log_path) else []
    parsed = {
        "tests": [TEST_RE.match(l.strip()).groups() for l in lines
                  if TEST_RE.match(l.strip())],
        "logs": [LOG_RE.match(l.strip()).groups() for l in lines
                 if LOG_RE.match(l.strip())],
        "icr": [ICR_RE.match(l.strip()).groups() for l in lines
                if ICR_RE.match(l.strip())],
        "r75": [R75_RE.match(l.strip()).groups() for l in lines
                if R75_RE.match(l.strip())],
        "live_lines": [l.strip() for l in lines
                       if l.strip().startswith("FR-ICU-REARB-LIVE:")],
        "all_fail": [l.strip() for l in lines
                     if "FAIL" in l and ("FR-ICU-REARB" in l or "FR-ICU-TEST" in l)],
    }
    return parsed


def static_checks():
    c = open(ICRC, encoding="utf-8").read()
    anchors = [
        "typedef enum D300IcrRearbAction",
        "D300_ICR_REARB_NONE",
        "D300_ICR_REARB_UPDATE",
        "D300_ICR_REARB_CANCEL",
        "static D300IcrRearbAction d300_icr_rearb_action(bool pending, uint8_t stored)",
        "D300IcrRearbAction act = d300_icr_rearb_action(pending, stored);",
        "if (act == D300_ICR_REARB_UPDATE)",
        "else if (act == D300_ICR_REARB_CANCEL)",
        "s->rearb_updates++",
        "s->rearb_cancels++",
        'd300_env_on("D300_ICU_ICR_REARB_LOG")',
        'd300_env_on("D300_ICU_ICR_REARB_SELFTEST")',
        "FR-ICU: REARB ICR%02u",
        "FR-ICU-REARB-TEST:",
        "FR-ICU-REARB-LIVE:",
        "d300_icr_rearb_selftest_pure(s)",
        "d300_icr_rearb_selftest_live(d300_icr_active)",
        "saved_pend = env->irq_pend[0x18]",
        "saved_lvl = env->irq_lvl[0x18]",
        "saved_irq_req = cs->interrupt_request",
        "saved_exit = cs->exit_request",
        "saved_decr = cs->neg.icount_decr.u32",
        "s->rearb_updates = saved_updates",
        "s->rearb_cancels = saved_cancels",
    ]
    miss = [s for s in anchors if s not in c]
    rep.check("静态:d300_icr.c 重仲裁纯函数/日志/live 自检/状态恢复锚点齐全",
              not miss, miss)
    old_uncond = re.search(
        r"if \(lvl == ICR_LEVEL_DISABLE\) \{\s*fr_cancel_irq\(s->env, vec\);",
        c)
    rep.check("静态:旧无条件 cancel 分支已被 pending 感知 action 取代",
              old_uncond is None and
              "d300_icr_rearb_action(pending, stored)" in c)
    rep.static["anchors_checked"] = len(anchors)

    de = open(DEVENV, encoding="utf-8").read()
    dee = open(DEVENV_EN, encoding="utf-8").read()
    for key in ("D300_ICU_ICR_REARB_LOG", "D300_ICU_ICR_REARB_SELFTEST",
                "r171_icr_pending_rearb.md"):
        rep.check(f"静态:device-env-vars.md(.en) 同步 {key}",
                  key in de and key in dee)

    # Python oracle 纯函数矩阵与额外反例，确保非恒真
    oracle_rows = []
    bad = []
    for tag, pending, raw, exp_stored, exp_lvl, exp_act in PURE_ORACLE:
        stored = icr_store(raw)
        lvl = stored & 0x1F
        act = rearb_action(pending, stored)
        oracle_rows.append((tag, pending, raw, stored, lvl, act))
        if (stored, lvl, act) != (exp_stored, exp_lvl, exp_act):
            bad.append((tag, stored, lvl, act))
    acts = {r[5] for r in oracle_rows}
    rep.check("静态:独立 oracle 5 条边界一致且覆盖 update/cancel/none 三类",
              not bad and acts == {"update", "cancel", "none"}, bad)
    rep.static["oracle"] = oracle_rows


def dynamic_checks():
    base_selftest = {
        "D300_ICR": "1",
        "D300_ICU_ICR_LEVELS": "1",
        "D300_ICU_ICR_REARB_SELFTEST": "1",
        "D300_ICU_ICR_REARB_LOG": "1",
    }
    a = run_case("selftest_a", dict(base_selftest), wait_s=2.5,
                 machine="d300-a", stop_marker="pending_clamp raw=0x0f")
    rep.dynamic["selftest_a"] = {
        "test_lines": ["|".join(t) for t in a["tests"]],
        "live_lines": a["live_lines"],
        "rearb_log_count": len(a["logs"]),
        "rearb_logs": ["|".join(x) for x in a["logs"][:4]],
        "icr08_writes": [x[3] for x in a["icr"] if x[0] == "08"][-8:],
        "icr_writes": len(a["icr"]),
        "fail_lines": a["all_fail"],
    }

    got_tests = [tuple([t[0], int(t[1]), int(t[2], 16), int(t[3], 16),
                        int(t[4]), t[5], t[6], t[7]]) for t in a["tests"]]
    exp_tests = [tuple([r[0], r[1], r[2], r[3], r[4], r[5], r[5], "PASS"])
                 for r in PURE_ORACLE]
    rep.check("动态:d300-a REARB-TEST 5 条逐字段等于独立 oracle 且全 PASS",
              got_tests == exp_tests and not a["all_fail"],
              got_tests if got_tests != exp_tests else a["all_fail"])

    live_ok = len(a["live_lines"]) == 4
    want_live = [
        "pending_update raw=0x1a stored=0x1a lvl=26 updates=1 expect_lvl=26 PASS",
        "pending_cancel raw=0x1f stored=0x1f pend=0 cancels=1 expect_pend=0 PASS",
        "idle_none raw=0x17 stored=0x17 lvl=26 updates=1 cancels=1 expect_no_change PASS",
        "pending_clamp raw=0x0f stored=0x10 lvl=16 updates=2 expect_lvl=16 PASS",
    ]
    for w in want_live:
        if not any(w in l for l in a["live_lines"]):
            live_ok = False
    rep.check("动态:d300-a 真实 d300_icr_write live 自检 4/4 状态值精确匹配",
              live_ok, a["live_lines"])

    actions = [x[5] for x in a["logs"][:3]]
    pends = [x[6] for x in a["logs"][:3]]
    icr08_new = [x[3] for x in a["icr"] if x[0] == "08"]
    rep.check("动态:REARB_LOG 在 live 写路径产出 update→cancel→update 三条且 pending=1",
              actions == ["update", "cancel", "update"]
              and pends == ["1", "1", "1"]
              and icr08_new[:4] == ["1a", "1f", "17", "0f"],
              {"actions": actions, "pending": pends, "icr08": icr08_new[:6]})
    rep.check("动态:live 自检后启动仍正常写 ICR 且 0 FAIL 行",
              len(a["icr"]) >= 10 and not a["all_fail"],
              {"icr_writes": len(a["icr"]), "fail": a["all_fail"]})

    b = run_case("selftest_b", dict(base_selftest), wait_s=2.5,
                 machine="d300-b", fw=FW_B,
                 stop_marker="pending_clamp raw=0x0f")
    rep.check("动态:d300-b 同样重放 5 纯函数 + 4 live 且 0 FAIL",
              len(b["tests"]) == 5 and len(b["live_lines"]) == 4
              and all(t[7] == "PASS" for t in b["tests"])
              and not b["all_fail"],
              {"tests": len(b["tests"]), "live": len(b["live_lines"]),
               "fail": b["all_fail"]})

    gated = run_case("gated_no_levels", {
        "D300_ICR": "1",
        "D300_ICU_ICR_REARB_SELFTEST": "1",
        "D300_ICU_ICR_REARB_LOG": "1",
    }, wait_s=1.5)
    rep.check("动态:反事实未开 D300_ICU_ICR_LEVELS 时 0 条 REARB-TEST/LIVE/REARB 日志",
              not gated["tests"] and not gated["live_lines"] and not gated["logs"],
              {"tests": len(gated["tests"]), "live": len(gated["live_lines"]),
               "logs": len(gated["logs"])})

    levels_only = run_case("levels_only", {
        "D300_ICR": "1",
        "D300_ICU_ICR_LEVELS": "1",
        "D300_ICU_ICR_REARB_LOG": "1",
    }, wait_s=1.5)
    rep.check("动态:反事实仅开 LEVELS+LOG 时 0 条自检输出且正常 ICR 写保留",
              not levels_only["tests"] and not levels_only["live_lines"]
              and len(levels_only["icr"]) >= 10,
              {"tests": len(levels_only["tests"]),
               "live": len(levels_only["live_lines"]),
               "icr": len(levels_only["icr"])})

    off = run_case("off_default", {}, wait_s=1.5)
    rep.check("动态:默认关（未开 D300_ICR）0 条 FR-ICR/FR-ICU-REARB 输出",
              not off["tests"] and not off["live_lines"]
              and not off["logs"] and not off["icr"],
              {"icr": len(off["icr"]), "tests": len(off["tests"])})

    r75 = run_case("r75_regression", {
        "D300_ICR": "1",
        "D300_ICU_ICR_LEVELS": "1",
        "D300_ICU_ICR_LEVELS_SELFTEST": "1",
    }, wait_s=2.0, machine="d300-b", fw=FW_B, stop_marker="reserved_vec50_pass")
    rep.check("动态:既有 R75 ICU 自检 10/10 PASS 且 0 REARB 输出（零回归）",
              len(r75["r75"]) == 10
              and all(t[5] == "PASS" for t in r75["r75"])
              and not r75["tests"] and not r75["live_lines"],
              {"r75": len(r75["r75"]),
               "r75_fail": [t for t in r75["r75"] if t[5] != "PASS"]})


def main():
    print("=== probe_r171_icr_pending_rearb (Round 171, P2 §4 ICR) ===")
    static_checks()
    dynamic_checks()
    rep.check("汇总:全部核验 0 FAIL", rep.n_fail == 0,
              f"pass={rep.n_pass} fail={rep.n_fail}")
    for name, ok, detail in rep.checks:
        print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f" :: {detail}" if detail and not ok else ""))
    print(f"SUMMARY: {rep.n_pass} PASS / {rep.n_fail} FAIL")
    ART.mkdir(parents=True, exist_ok=True)
    payload = {
        "round": 171,
        "title": "ICR pending re-arbitration selftest and observability",
        "known_issues": "§4 P2 ICR remaining boundary; §一.1 state",
        "summary": {"pass": rep.n_pass, "fail": rep.n_fail},
        "checks": [{"name": n, "ok": ok, "detail": d} for n, ok, d in rep.checks],
        "static": rep.static,
        "dynamic": rep.dynamic,
    }
    JSON_OUT.write_text(json.dumps(payload, ensure_ascii=False, indent=2),
                        encoding="utf-8")
    if rep.n_fail:
        return 1
    return 0


if __name__ == "__main__":
    if not os.path.exists(QEMU):
        print(f"SKIP: QEMU not found: {QEMU}")
        sys.exit(2)
    if not os.path.exists(FW_A) or not os.path.exists(FW_B):
        print("SKIP: firmware images not found")
        sys.exit(2)
    sys.exit(main())