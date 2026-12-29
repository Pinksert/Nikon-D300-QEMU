#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r143_vec3e_slot3f0e4_dispatcher.py — Round 143（P1 §1：双固件联动补证）

承接 Round 142：槽 0x3F0E4 的 3 个回调（0xA92E8/0xA95F2/0xA9616）在零旋钮 10 s 内
0 命中；R141/R142 只确认 0x3F07C 由 vec0x25 派发、0x3F020 由 vec0x11 派发，未给出
0x3F0E4 的调用者。本轮静态 + 真实 A/B 双机零旋钮只读核验：

  S0 A 向量表 vec0x3E 表项（0xFFC00+(255-0x3E)*4=0xFFF04）= 0x0008129C，该处为
     stm0/stm1 ... reti@0x81300 的 ISR；相邻 vec0x3D=0x81236。
  S1 ISR 0x8129C 内 0x812A6 令 r4=0x3F0E0、0x812AA 令 r8=0x3F0E4，0x812AE 读低
     DirectPage 0xB1 做 btsth 门；第一分支 0x812C4 ld r0,[r4] + 0x812CC call @r0
     （槽 0x3F0E0），第二分支 0x812E8 ld r0,[r8] + 0x812F0 call @r0（槽 0x3F0E4）。
  S2 全镜像 15 处 0x3F0E4 立即数引用中，仅 0x812AA 后接同寄存器 ld + call（0x812F0）；
     其余 14 处均为 st/RMW 写者 → 0x812F0 是 0x3F0E4 唯一间接 call 消费点，其宿主
     即 A vec0x3E ISR 0x8129C。
  S3 QEMU qemu-fr/hw/fr/*.c 无 fr_request_irq(..., 0x3E,...) 字面量请求（模型不投递
     vec0x3E；R22 候选向量清单 0x11/0x12/0x25/0x26 漏列 vec0x3E）。
  D1 零旋钮 10 s：A reglog 0x8129C 0 命中，同轮 B reglog(cap128) 0x12E4C8 返回>=2 次
     → B 侧仍在 vec0x20/status3 循环，A vec0x3E ISR 从未进入。
  D2 零旋钮 10 s：A 0x812F0（槽 0x3F0E4 间接 call）0 命中。
  D3 零旋钮 10 s：A 0x812D2（0x3F0E4 分支入口）0 命中。
  D4 零旋钮 10 s：A 0x812CC（0x3F0E0 槽 call）0 命中（同 ISR 另一槽亦未派发）。
  D5 阳性对照：A 0xA7FC6 命中 1 次（r5=4/r6=0x780/r7=2）+ B 0x12E4C8 返回>=2 次。
"""
import json
import os
import re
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
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r143_vec3e_slot3f0e4_dispatcher"
JSON_OUT = ART / "r143_vec3e_slot3f0e4_dispatcher.json"

RUNTIME_B = 10.0
ZERO_W_A = {"D300_A_UART3_MODE2_TX_ACK": "1"}
ZERO_W_B = {"D300_CTR5C_SPI_GATE_NATURAL": "1"}

VEC_A_3E_ENTRY = 0x0FFF04
ISR_3E = 0x0008129C
ISR_SLOT3F0E4_CALL = 0x000812F0
EXPECTED_3F0E4_REFS = [
    0x000812AA, 0x000A7F7E, 0x000A80EC, 0x000A8138, 0x000A8184,
    0x000A8F76, 0x000A931C, 0x000A9396, 0x000A93C4, 0x000A9578,
    0x000A9602, 0x000A9626, 0x000F37C6, 0x000F87D2, 0x000FB7C6,
]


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

def a_vec_slot(v):
    return 0xFFC00 + (255 - (v & 0xFF)) * 4


def b_vec_slot(v):
    return 0xEFFFC - (v & 0xFF) * 4


def is_slot_reader_ref(pc):
    return pc == 0x000812AA


def refs_3f0e4(sites):
    return sorted(pc for pc, _mn, v, _sz in sites
                  if v.get("i20") == 0x3F0E4 or v.get("i32") == 0x3F0E4)


def _ld_then_call_after(sites, ref_pc, reg_ri, max_ins=40):
    idx = {s[0]: i for i, s in enumerate(sites)}
    i = idx[ref_pc]
    saw_ld = False
    for j in range(i + 1, min(len(sites), i + max_ins)):
        pc, mn, v, sz = sites[j]
        if mn == "ld" and v.get("rj") == reg_ri and v.get("ri") == 0:
            saw_ld = True
        elif saw_ld and mn == "call" and v.get("ri") == 0:
            return pc
    return None


# ---------------- 静态 ----------------

def static_checks(rep, out, fw, sites, by_pc):
    def ins(pc, mnem, **fields):
        s = by_pc.get(pc)
        if not s or s[1].get("mnem") != mnem:
            return False
        return all(s[1].get(k) == v for k, v in fields.items())

    vec3e = struct.unpack_from(">I", fw, VEC_A_3E_ENTRY - A_BASE)[0]
    vec3d = struct.unpack_from(">I", fw, a_vec_slot(0x3D) - A_BASE)[0]
    ok_s0 = (
        a_vec_slot(0x3E) == 0xFFF04 and a_vec_slot(0x3D) == 0xFFF08
        and vec3e == ISR_3E and vec3d == 0x00081236
        and ins(0x8129C, "stm0") and ins(0x8129E, "stm1")
        and ins(0x8129A, "reti") and ins(0x81300, "reti")
        and 0x8129C < 0x8129E < 0x812A6 < 0x81300
    )
    rep.check("静态 S0：A vec0x3E 表项 0xFFF04=0x0008129C，0x8129C 为 stm0/stm1…reti@0x81300 "
              "的 ISR；相邻 vec0x3D(0xFFF08)=0x00081236", ok_s0,
              {"vec3e": hex(vec3e), "vec3d": hex(vec3d)})
    out["s0_vec3e"] = {"slot": hex(a_vec_slot(0x3E)), "entry": hex(vec3e),
                       "vec3d_entry": hex(vec3d)}

    ok_s1 = (
        ins(0x812A6, "ldi:20", i20=0x3F0E0, ri=4)
        and ins(0x812AA, "ldi:20", i20=0x3F0E4, ri=8)
        and ins(0x812AE, "ldi:20", i20=0xB1, ri=0)
        and ins(0x812B2, "btsth", u4=4, ri=0)
        and ins(0x812BA, "btsth", u4=1, ri=0)
        and ins(0x812C4, "ld", rj=4, ri=0)
        and ins(0x812C6, "cmp")
        and ins(0x812CC, "call", ri=0)
        and ins(0x812D2, "ldi:20", i20=0xB1, ri=0)
        and ins(0x812D6, "btsth", u4=8, ri=0)
        and ins(0x812DE, "btsth", u4=2, ri=0)
        and ins(0x812E8, "ld", rj=8, ri=0)
        and ins(0x812EA, "cmp")
        and ins(0x812F0, "call", ri=0)
        and ins(0x81300, "reti")
    )
    rep.check("静态 S1：ISR 0x8129C 内 r4=0x3F0E0（0x812A6）、r8=0x3F0E4（0x812AA），"
              "以 [0xB1] btsth 为门；第一分支 0x812C4 ld r0,[r4] + 0x812CC call @r0（槽 0x3F0E0），"
              "第二分支 0x812E8 ld r0,[r8] + 0x812F0 call @r0（槽 0x3F0E4）", ok_s1,
              {"call_3f0e0": "0x812CC", "call_3f0e4": "0x812F0"})
    out["s1_dispatcher"] = {"slot_3f0e0_call": "0x812CC", "slot_3f0e4_call": "0x812F0",
                            "gate_byte": "0xB1"}

    refs = refs_3f0e4(sites)
    call_site = _ld_then_call_after(sites, 0x812AA, 8)
    # 其余 14 处引用后首条访存指令为 st（立即写者/RMW 写者），无 ld+call 消费点
    idx = {s[0]: i for i, s in enumerate(sites)}
    others_write_only = True
    other_details = []
    for pc in refs:
        if pc == 0x812AA:
            continue
        i = idx[pc]
        nxt = [sites[j] for j in range(i + 1, min(len(sites), i + 14))]
        first_mem = next(((q[0], q[1]) for q in nxt if q[1] in ("st", "stb", "sth", "ld",
                                                                 "ldub", "lduh")), None)
        if not first_mem or first_mem[1] not in ("st", "stb", "sth"):
            others_write_only = False
        other_details.append([hex(pc), first_mem[1] if first_mem else None])
    ok_s2 = (
        refs == EXPECTED_3F0E4_REFS and len(refs) == 15
        and call_site == ISR_SLOT3F0E4_CALL
        and is_slot_reader_ref(0x812AA) and others_write_only
    )
    rep.check("静态 S2：全镜像立即数 0x3F0E4 引用恰 15 处（0x812AA + 14 处写者），仅 "
              "0x812AA 后接同寄存器 ld + call @r0（0x812F0）；其余 14 处首条访存均为 st/stb/sth "
              "→ 0x812F0 是槽 0x3F0E4 唯一间接 call 消费点，宿主即 vec0x3E ISR 0x8129C",
              ok_s2, {"refs": [hex(x) for x in refs], "call_site": hex(call_site) if call_site else None,
                      "others_write_only": others_write_only, "ot": other_details})
    out["s2_refs"] = {"count": len(refs), "refs": [hex(x) for x in refs],
                      "slot_3f0e4_call_site": hex(call_site) if call_site else None,
                      "others_write_only": others_write_only}

    hw_dir = Path(REPO) / "qemu-fr" / "hw" / "fr"
    req_hits = []
    literal_3e = []
    for src in sorted(hw_dir.glob("*.c")):
        txt = src.read_text(errors="replace")
        for m in re.finditer(r"fr_request_irq\s*\([^;]*?\)", txt, re.S):
            body = m.group(0)
            if re.search(r"0x3[eE]\b", body):
                req_hits.append([src.name, body.replace("\n", " ")[:120]])
        for m in re.finditer(r"^\s*#define\s+\w*(?:VEC|IRQ)\w*\s+\(?0x3[eE]\b", txt, re.M | re.I):
            literal_3e.append([src.name, m.group(0).strip()])
    ok_s3 = (len(req_hits) == 0 and len(literal_3e) == 0)
    rep.check("静态 S3：qemu-fr/hw/fr/*.c 无 fr_request_irq(...,0x3E) 字面量请求、无 VEC/IRQ "
              "0x3E 宏 → 当前 QEMU 模型没有任何 vec0x3E 请求源（R22 候选向量仅列 0x11/0x12/0x25/0x26，"
              "漏列 0x3F0E4 实际派发向量 vec0x3E）", ok_s3,
              {"req_hits": req_hits, "define_hits": literal_3e})
    out["s3_model_src"] = {"request_3e_hits": req_hits, "define_3e_hits": literal_3e}

    v25 = struct.unpack_from(">I", fw, a_vec_slot(0x25) - A_BASE)[0]
    v11 = struct.unpack_from(">I", fw, a_vec_slot(0x11) - A_BASE)[0]
    ok_s4 = (
        a_vec_slot(0x3E) == 0xFFF04 and a_vec_slot(0x3D) == 0xFFF08
        and a_vec_slot(0x25) == 0xFFF68 and a_vec_slot(0x11) == 0xFFFB8
        and v25 == 0x80DDA and v11 == 0x809F0
        and b_vec_slot(0x20) == 0xEFF7C
        and a_vec_slot(0x3E) != a_vec_slot(0x3D)
        and is_slot_reader_ref(0x812AA) and not is_slot_reader_ref(0xA931C)
    )
    rep.check("纯函数 S4：a_vec_slot(0x3E)=0xFFF04 / (0x3D)=0xFFF08 / (0x25)=0xFFF68 /"
              " (0x11)=0xFFFB8，且表项值 [0xFFF68]=0x80DDA / [0xFFFB8]=0x809F0；"
              "b_vec_slot(0x20)=0xEFF7C；非恒真反例 0xA931C 非槽读者", ok_s4,
              {"a3e": hex(a_vec_slot(0x3E)), "a3d": hex(a_vec_slot(0x3D)),
               "v25": hex(v25), "v11": hex(v11), "b20": hex(b_vec_slot(0x20))})
    out["s4_pure"] = {"a3e": hex(a_vec_slot(0x3E)), "a3d": hex(a_vec_slot(0x3D)),
                      "a25_slot": hex(a_vec_slot(0x25)), "a25_val": hex(v25),
                      "a11_slot": hex(a_vec_slot(0x11)), "a11_val": hex(v11),
                      "b20": hex(b_vec_slot(0x20))}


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
            "a_regs": a_regs, "b_regs": b_regs}


def dynamic_checks(rep, out):
    if not os.path.isfile(QEMU) or not os.path.isfile(FWA) or not os.path.isfile(FWB):
        rep.info("skip", "缺 QEMU/固件，动态用例跳过")
        return

    def base_ok(d):
        return (d["error"] is None and d["phase"] == "spi"
                and d["b_count"] >= 50 and d["xfers"] >= 40)

    d1 = _run("r143_vec3e_entry", "0x8129C",
              ["-global", "fr-cpu.reglog-on-pc=0x12E4C8",
               "-global", "fr-cpu.reglog-max=128"])
    breg = d1["b_regs"]
    ok_d1 = (base_ok(d1) and len(d1["a_regs"]) == 0 and len(breg) >= 2
             and all(x["pc"] == 0x12E4C8 and x["regs"].get(5) == 3
                     and x["regs"].get(6) == 2 and x["regs"].get(7) == 2
                     for x in breg))
    rep.check("动态 D1：零旋钮 10 s A reglog 0x8129C（vec0x3E ISR 入口）0 命中；同轮 B "
              "reglog(cap128) 0x12E4C8 返回 " + str(len(breg)) + " 次（>=2）→ B 侧 vec0x20/"
              "status3 循环仍在跑，而 A vec0x3E ISR 从未进入", ok_d1,
              {"a_hits": len(d1["a_regs"]), "b_hits": len(breg),
               "metrics": [d1["b_count"], d1["xfers"], d1["cmd02"]]})
    out["d1_vec3e_entry"] = {"a_hits": len(d1["a_regs"]), "b_hits": len(breg),
                             "metrics": [d1["b_count"], d1["xfers"], d1["cmd02"]],
                             "b_first": {str(k): hex(v) for k, v in breg[0]["regs"].items()}
                             if breg else None}

    for tag, pc, desc in [
        ("D2", 0x812F0, "A reglog 0x812F0（槽 0x3F0E4 间接 call @r0 点）0 命中 → 0x3F0E4 "
                        "回调 0xA92E8/0xA95F2/0xA9616 从未被 vec0x3E ISR 派发"),
        ("D3", 0x812D2, "A reglog 0x812D2（0x3F0E4 分支入口）0 命中 → ISR 未走到槽 0x3F0E4 门"),
        ("D4", 0x812CC, "A reglog 0x812CC（槽 0x3F0E0 间接 call @r0 点）0 命中 → 同 ISR "
                        "另一槽 0x3F0E0 亦未派发"),
    ]:
        d = _run(f"r143_a_{pc:06x}", f"0x{pc:x}")
        ok = base_ok(d) and len(d["a_regs"]) == 0
        rep.check(f"动态 {tag}：零旋钮 10 s " + desc, ok,
                  {"n": len(d["a_regs"]), "metrics": [d["b_count"], d["xfers"], d["cmd02"]]})
        out[f"{tag}_{pc:x}"] = {"pc": hex(pc), "n": len(d["a_regs"]),
                                "metrics": [d["b_count"], d["xfers"], d["cmd02"]]}

    d5 = _run("r143_pos_a_7fc6", "0x0A7FC6",
              ["-global", "fr-cpu.reglog-on-pc=0x12E4C8",
               "-global", "fr-cpu.reglog-max=128"])
    a5 = d5["a_regs"]
    ok_d5 = (base_ok(d5) and len(a5) == 1 and a5[0]["regs"].get(5) == 4
             and a5[0]["regs"].get(6) == 0x780 and a5[0]["regs"].get(7) == 2
             and len(d5["b_regs"]) >= 2)
    rep.check("动态 D5：阳性对照零旋钮 10 s A 0xA7FC6 命中 1 次（r5=4/r6=0x780/r7=2），"
              "同轮 B 0x12E4C8 返回 " + str(len(d5["b_regs"])) + " 次（>=2）→ 挂点/双机采样有效；"
              "相对照 D1–D4 的 vec0x3E 派发链全 0 命中", ok_d5,
              {"a_hits": len(a5), "b_hits": len(d5["b_regs"]),
               "metrics": [d5["b_count"], d5["xfers"], d5["cmd02"]]})
    out["d5_positive_control"] = {"a_hits": len(a5), "b_hits": len(d5["b_regs"]),
                                   "metrics": [d5["b_count"], d5["xfers"], d5["cmd02"]],
                                   "a_first": {str(k): hex(v) for k, v in a5[0]["regs"].items()}
                                   if a5 else None}

    ok_sum = (
        out["d1_vec3e_entry"]["a_hits"] == 0
        and out["d1_vec3e_entry"]["b_hits"] >= 2
        and out["D2_812f0"]["n"] == 0 and out["D3_812d2"]["n"] == 0
        and out["D4_812cc"]["n"] == 0
        and out["d5_positive_control"]["a_hits"] == 1
        and out["d5_positive_control"]["b_hits"] >= 2
    )
    rep.check("汇总：A vec0x3E ISR 入口 0x8129C / 槽 0x3F0E4 call 0x812F0 / 分支 0x812D2 / "
              "槽 0x3F0E0 call 0x812CC 全 0 命中，而阳性对照 A 0xA7FC6=1、B 0x12E4C8>=2 → "
              "槽 0x3F0E4 的 3 个回调缺的不是注册而是 vec0x3E 事件源；QEMU 无 vec0x3E 请求且 "
              "无 DirectPage 0xB1 模型；B 仍在 vec0x20/status3 循环", ok_sum,
              {"a_vec3e_zero": True, "b_active": out["d1_vec3e_entry"]["b_hits"],
               "a_positive": out["d5_positive_control"]["a_hits"]})
    out["summary"] = {"vec3e_entry_hits": out["d1_vec3e_entry"]["a_hits"],
                      "slot3f0e4_call_hits": out["D2_812f0"]["n"],
                      "slot3f0e0_call_hits": out["D4_812cc"]["n"],
                      "b_active_hits": out["d1_vec3e_entry"]["b_hits"],
                      "a_positive_7fc6_hits": out["d5_positive_control"]["a_hits"]}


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
    static_checks(rep, out, fw_a, sites_a, by_a)
    print("== 动态核验（真实 A/B 双机零旋钮 10 s，只读 reglog）==")
    dynamic_checks(rep, out)
    print(f"RESULT: {rep.passed} PASS / {rep.failed} FAIL")
    ART.mkdir(parents=True, exist_ok=True)
    JSON_OUT.write_text(json.dumps({
        "round": 143,
        "source": "user continuation '继续推进双固件联动' on KNOWN_ISSUES.md §1 P1; "
                  "read-only reglog; no C/H change",
        "summary": "Locates the unique dispatcher of shared callback slot 0x3F0E4: A vec0x3E "
                   "entry 0xFFF04=0x8129C (stm0/stm1...reti@0x81300); inside ISR r4=0x3F0E0 "
                   "(0x812A6), r8=0x3F0E4 (0x812AA), gate reads [0xB1] via btsth; first branch "
                   "0x812C4 ld + 0x812CC call @r0 (slot 0x3F0E0), second branch 0x812E8 ld + "
                   "0x812F0 call @r0 (slot 0x3F0E4). All 15 immediate refs to 0x3F0E4: only "
                   "0x812AA is a read-dispatch; other 14 are stores. QEMU hw/fr has no "
                   "fr_request_irq(...,0x3E) or vec0x3E literal and no 0xB1 MMIO model. "
                   "Dynamic zero-knob 10s: A 0x8129C/0x812F0/0x812D2/0x812CC all 0 hits while "
                   "positive A 0xA7FC6=1 and B 0x12E4C8 >=2 (cap128) -> B vec0x20/status3 loop "
                   "still active; A 0x3F0E4 callbacks are registered but never dispatched "
                   "because vec0x3E event source is absent.",
        "passed": rep.passed, "failed": rep.failed,
        "checks": rep.records, "data": out,
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0 if rep.failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())