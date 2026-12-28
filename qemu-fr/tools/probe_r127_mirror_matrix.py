#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r127_mirror_matrix.py — Round 127（P1 §1：调度器 0x0A156C 的 17 块镜像拷贝矩阵、
[0x3F99B] 的唯一静态写者 0x0A1BD2 与门位 idx 11=[0x3F8D1].bit3；动态证真）

Round 126 把 0x098924 的谓词与内联状态机钉死：a=mode2([0x3F99B])、b=mode2([0x41B07])，本启动窗口
a=b=F=0，并遗留「谁自然写 A 模式字节 [0x3F99B] / B 模式字节 [0x41B07]」。本轮把 0x098924 调用的
调度器 0x0A156C（dispatch）整块拆开：

  - **17 块镜像矩阵**：0x0A156C 序言清 [0x3F8EB..0x3F8ED] 三个「完成标记」字节，随后无条件依次执行
    9 个 `call rel12`（0x0A1758, 0x0A1798, 0x0A1A32, 0x0A1B26, 0x0A1BD2, 0x0A1C40, 0x0A1C68,
    0x0A1C90, 0x0A1D0C）+ 8 个 `ldi #imm,r12; call r12`（0x0A1DB4, 0x0A1DDC, 0x0A1E0A, 0x0A1E82,
    0x0A1EC2, 0x0A1F68, 0x0A1F90, 0x0A20B8）。每块首条 `ldi #0x3F8Dx,r0; btstl/btsth; beq/bne` 以
    事件位图 0x3F8D0.. 的一位为门（gate，执行条件均为该位为 1），命中后逐字节把 B 侧源数组 0x41Axx..
    拷到 A 侧工作数组 0x3F9xx..（ldub/stb 经 r12），再置两个完成标记位（[0x3F24D..F] 与
    [0x3F8EA..ED] 各一）并 `band` 清掉自己的门位。17 块共 104 字节拷贝；矩阵门位集合
    {1,5,7,9,11,13,16,18,19,23,30,33,41,43,49,51,69}（idx = (byte-0x3F8D0)*8 + bitpos(mask)）。
    direct7（0x0A1F90）另带一个两段式前级：门 [0x3F8EA].bit0 命中时改写 [0x41CA7] 为 (x&0xFC)|1、
    置 [0x3F8D6].bit3 并改 [0x3F8EA] 为 (x&0xEF)|0x02。

  - **[0x3F99B] 的唯一静态写者**：callee5 0x0A1BD2（0x0A1BD2..0x0A1C3E ret，38 条）门 = [0x3F8D1]
    bit3（`btstl #0x8`，掩码 0x08，即位图 idx 11），5 对拷贝 0x41B06..0x41B0A → 0x3F99A..0x3F99E；
    其中 0x0A1BFC ldi #0x41B07,r12 / 0x0A1C00 ldub / 0x0A1C02 ldi #0x3F99B,r12 / 0x0A1C06 stb r12,r0
    是 [0x3F99B] 的唯一直接写点。块内还有前置条件分支：([0x3F99C]&0x04)==0 且 ([0x41B08]&0x04)!=0
    时 [0x3F8E9]|=0x40；尾段 [0x3F24F]|=0x10（0x0A1C30）、[0x3F8ED]|=0x10（0x0A1C36）、
    [0x3F8D1]&=0xF7（0x0A1C3C 清己门）。
    全镜像线性扫描：`ldi:20 #0x3F99B` 站点中只有 0x0A1C02 的下一条是 `stb`（写点 0x0A1C06），其余为
    ldub/位测试/其它；`ldi:20 #0x41B07` 全镜像仅 1 处且下一条为 ldub → [0x41B07] 无直接写点，只有
    运行期 B→A memcpy（0x0AD716）间接写入。

  - **位图置位辅助 0x0AD0B0（0x0AD0B0..0x0AD0CC）**：ldi #0x3F8D0,r5; idx>>3; add; mask=1<<(idx&7);
    `orb`（0x0AD0CA）。idx 11 → 字节 0x3F8D1、掩码 0x08。0x0AD0B0 的调用属于既有 0x0AD030→0x0ACC90
    链（见 r119）。

  - **动态（真实双机，方案 B，默认关只读 stw/reglog/dumpmem）**：
      D1 reglog 0x0A1BD6（`btstl #0x8,r0`）+ dumpmem 0x3F8D0 len16@0x098990：0x0A1BD6 恰 2 次，每次
         r0=0x3F8D1 且 ps.Z=1（bit3=0）；首次 0x098990 时 16 个门字节全 0 → 首次调度器入口所有门关闭；
      D2 reglog 0x0A1C02（ldi #0x3F99B,r12）：0 次命中 → 拷贝块从未进入；
      D3 stw 0x3F8D1 len1 + reglog 0x0A1BD6：写只有 BSS（0x080518 4B 归零）与 0x0AD0CA 0x00→0x08，
         且该 0x0AD0CA 写的步号晚于两次 0x0A1BD6 命中 → 门位在调度器最后一次访问之后才被自然置起；
      D4 reglog 0x0AD0CA（max64）：每次 r5==1<<(r4&7) 且 r0=0x3F8D0+(idx>>3)；存在 r0=0x3F8D1、r5=0x08
         （idx 11）；观测索引含 1,3,5,7,11,41,69（与矩阵门位交集非空）——门位自然置起链存在；
      D5 stw 0x41B06 len4 + reglog 0x0A1BD6：恰 2 次命中，随后 0x0AD716 memcpy 4 条 0x00→0x00 落
         0x41B06..0x41B09（步号晚于两次命中）→ 源字节也晚于调度器最后一次访问才到达，且为 0；
      D6 base（无 SPI_GATE）+ reglog 0x0A1BD6：b_count 可区分（<350 vs 375），仍 2 次、bit3=0。

  - **纯函数**：按表重放镜像矩阵：门全 0 → 0 拷贝；只置 idx 11 → 5 拷贝（含 [0x3F99B]←[0x41B07]）；
    源字节 0x60/0xE0 → mode2([0x3F99B]) 真，0x20/0xC0 → 假（与 r126 谓词交叉）；按 D1 实际门字节
    （全 0）+ D5 实际源字节（全 0）重放 → 0 拷贝，即便强行置 idx 11 也只得到 [0x3F99B]=0x00。

诚实边界：SPI_GATE 仍为默认关诊断旋钮，G1/G2 仍由 evtat 注入（沿用 r124–r126 方案 B）；未改 C/H、
未新增环境变量、默认路径逐字节零改动、不伪造上游事件。未引入新的外部开源项目。
本窗口仍缺「调度器在门位置起之后再次被自然调用（重入）」与「0x41B06.. 载荷被填为非零/高两位置起」。

退出码：0 全部 PASS；1 有 FAIL。
"""
import json
import os
import sys
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(REPO, "emu"))

from fr_emu import TABLE, sx  # noqa: E402
import probe_r126_mode2_state_machine as p126  # noqa: E402

QEMU = os.environ.get("QEMU")
if not QEMU:
    import shutil
    QEMU = shutil.which("qemu-system-fr") or str(Path.home() / "qemu" / "build-fr" / "qemu-system-fr")
FWA = os.path.join(REPO, "data", "A3000111.bin")
FWB = os.path.join(REPO, "data", "B3000111.bin")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r127_mirror_matrix"
JSON_OUT = ART / "r127_mirror_matrix.json"

A_BASE = 0x80000
DISP = 0x0A156C
DISP_TAIL = 0x0A15CE
BITMAP = 0x3F8D0
HELPER_SET = 0x0AD0B0
MODEA = 0x3F99B
MODEB = 0x41B07

# (name, entry, gate_byte, gate_mask, n_pairs, src_base, dst_base, offsets)
# offsets=None 表示连续 0..n-1；callee9 为选择性拷贝（跳过 0x41B26/0x41B28/0x41B29）
UNIT_OFFS = None
EXPECTED = [
    ("callee1", 0x0A1758, 0x3F8D0, 0x02, 3, 0x41A66, 0x3F8FB, UNIT_OFFS),
    ("callee2", 0x0A1798, 0x3F8D0, 0x20, 33, 0x41A9A, 0x3F92E, UNIT_OFFS),
    ("callee3", 0x0A1A32, 0x3F8D0, 0x80, 18, 0x41ADC, 0x3F970, UNIT_OFFS),
    ("callee4", 0x0A1B26, 0x3F8D1, 0x02, 6, 0x41B00, 0x3F994, UNIT_OFFS),
    ("callee5", 0x0A1BD2, 0x3F8D1, 0x08, 5, 0x41B06, 0x3F99A, UNIT_OFFS),
    ("callee6", 0x0A1C40, 0x3F8D1, 0x20, 1, 0x41B0E, 0x3F9A2, UNIT_OFFS),
    ("callee7", 0x0A1C68, 0x3F8D2, 0x01, 1, 0x41B12, 0x3F9A6, UNIT_OFFS),
    ("callee8", 0x0A1C90, 0x3F8D2, 0x04, 8, 0x41B1C, 0x3F9B0, UNIT_OFFS),
    ("callee9", 0x0A1D0C, 0x3F8D2, 0x08, 7, 0x41B24, 0x3F9B8, [0, 1, 3, 6, 7, 8, 9]),
    ("direct1", 0x0A1DB4, 0x3F8D2, 0x80, 1, 0x41B58, 0x3F9EC, UNIT_OFFS),
    ("direct2", 0x0A1DDC, 0x3F8D3, 0x40, 1, 0x41BD9, 0x3F9EF, UNIT_OFFS),
    ("direct3", 0x0A1E0A, 0x3F8D4, 0x02, 1, 0x41BDA, 0x3F9F0, UNIT_OFFS),
    ("direct4", 0x0A1E82, 0x3F8D5, 0x02, 3, 0x41C61, 0x3FA52, UNIT_OFFS),
    ("direct5", 0x0A1EC2, 0x3F8D5, 0x08, 11, 0x41C67, 0x3FA58, UNIT_OFFS),
    ("direct6", 0x0A1F68, 0x3F8D6, 0x02, 1, 0x41CA3, 0x3FA94, UNIT_OFFS),
    ("direct7", 0x0A1F90, 0x3F8D6, 0x08, 1, 0x41CA7, 0x3FA98, UNIT_OFFS),
    ("direct8", 0x0A20B8, 0x3F8D8, 0x02, 3, 0x41CB1, 0x3FA9E, UNIT_OFFS),
]
CALLEES = [e[1] for e in EXPECTED[:9]]
DIRECTS = [e[1] for e in EXPECTED[9:]]


def offs_of(e):
    return e[7] if e[7] is not None else list(range(e[4]))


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


# ---------------- 解码辅助 ----------------

def _fw(path):
    with open(path, "rb") as f:
        return f.read()


def dis(fw, base, addr):
    r = TABLE.decode(fw, addr - base)
    if not r:
        return None
    mnem, _b, vals, size, word = r
    return {"addr": addr, "mnem": mnem, "vals": vals, "size": size, "word": word}


def decode_until_ret(fw, base, start, limit):
    out = []
    pc = start
    while pc < limit:
        d = dis(fw, base, pc)
        if not d:
            break
        out.append(d)
        pc += d["size"]
        if d["mnem"] == "ret":
            break
    return out


def branch_target(d):
    if "rel9" in d["vals"]:
        return (d["addr"] + 2 + sx(d["vals"]["rel9"], 8) * 2) & 0xFFFFFFFF
    return None


def call_target(d):
    # call rel12：打印为 op5=0, *N（N 为字节偏移）；直接以 rel12 字段计算
    v = d["vals"]
    if "rel12" in v:
        return (d["addr"] + 2 + sx(v["rel12"], 11) * 2) & 0xFFFFFFFF
    return None


def norm_mask(mnem, u4):
    if mnem in ("borl", "btstl"):
        return u4 & 0xFF
    if mnem in ("borh", "btsth"):
        return (u4 << 4) & 0xFF
    if mnem == "bandl":
        return (u4 | 0xF0) & 0xFF
    if mnem == "bandh":
        return ((u4 << 4) | 0x0F) & 0xFF
    return None


def bitpos(mask):
    if mask == 0 or (mask & (mask - 1)) != 0:
        return None
    return mask.bit_length() - 1


def bitmap_idx(byte_addr, mask):
    """事件位图 0x3F8D0 基址下的位索引（0x0AD0B0 语义）。"""
    bp = bitpos(mask)
    if byte_addr < BITMAP or bp is None:
        return None
    return (byte_addr - BITMAP) * 8 + bp


def set_flag_model(idx):
    """复刻 0x0AD0B0 0x0AD0B0..0x0AD0CC：返回 (byte_addr, mask)；idx==0 时返回 None。"""
    if idx == 0:
        return None
    return BITMAP + (idx >> 3), 1 << (idx & 7)


def parse_block(fw, base, entry, limit):
    """解析一个镜像块：返回 gate（主门）、aux_gates（非位图门）、pairs、tails、ins。"""
    ins = decode_until_ret(fw, base, entry, limit)
    gate = None
    aux = []
    pairs = []
    i = 0
    while i < len(ins):
        d = ins[i]
        if (d["mnem"] == "ldi:20" and d["vals"].get("ri") == 0 and i + 2 < len(ins)
                and ins[i + 1]["mnem"] in ("btstl", "btsth")
                and ins[i + 1]["vals"].get("rj") != 0 or True):
            pass
        i += 1
    # 主门：ldi #0x3F8D0..0x3F8DA,r0 → btstl/btsth → beq/bne（分支目标是块尾 ret 或体内）
    for i in range(len(ins) - 2):
        d = ins[i]
        if (d["mnem"] == "ldi:20" and d["vals"].get("ri") == 0
                and BITMAP <= d["vals"]["i20"] <= BITMAP + 0x0A
                and ins[i + 1]["mnem"] in ("btstl", "btsth")
                and ins[i + 2]["mnem"] in ("beq", "bne")):
            m = norm_mask(ins[i + 1]["mnem"], ins[i + 1]["vals"]["u4"])
            br = ins[i + 2]
            gate = {"byte": d["vals"]["i20"], "mnem": ins[i + 1]["mnem"], "u4": ins[i + 1]["vals"]["u4"],
                    "mask": m, "br": br["mnem"], "br_target": branch_target(br), "ldi_addr": d["addr"]}
            break
    # 辅助门（非位图字节，如 direct7 的 0x3F8EA bit0）
    for i in range(len(ins) - 1):
        d = ins[i]
        if (d["mnem"] == "ldi:20" and d["vals"].get("ri") == 0
                and not (BITMAP <= d["vals"]["i20"] <= BITMAP + 0x0A)
                and ins[i + 1]["mnem"] in ("btstl", "btsth")):
            aux.append({"byte": d["vals"]["i20"], "mnem": ins[i + 1]["mnem"],
                        "mask": norm_mask(ins[i + 1]["mnem"], ins[i + 1]["vals"]["u4"]),
                        "addr": d["addr"]})
    # 拷贝对：ldi #src,r12 → ldub r12,r0 → ldi #dst,r12 → stb r12,r0
    i = 0
    while i + 3 < len(ins):
        d = ins[i]
        if (d["mnem"] == "ldi:20" and d["vals"].get("ri") == 12
                and ins[i + 1]["mnem"] == "ldub" and ins[i + 1]["vals"].get("rj") == 12
                and ins[i + 2]["mnem"] == "ldi:20" and ins[i + 2]["vals"].get("ri") == 12
                and ins[i + 3]["mnem"] == "stb" and ins[i + 3]["vals"].get("rj") == 12):
            pairs.append({"src": d["vals"]["i20"], "dst": ins[i + 2]["vals"]["i20"],
                          "ldi": d["addr"], "stb": ins[i + 3]["addr"]})
            i += 4
            continue
        i += 1
    # 尾段位操作（ldi #addr,r0 → bor/band）
    tails = []
    for i in range(len(ins) - 1):
        d = ins[i]
        n = ins[i + 1]
        if d["mnem"] == "ldi:20" and d["vals"].get("ri") == 0 and n["mnem"] in ("borl", "borh", "bandl", "bandh"):
            tails.append({"mnem": n["mnem"], "byte": d["vals"]["i20"],
                          "mask": norm_mask(n["mnem"], n["vals"]["u4"]), "addr": n["addr"]})
    return {"ins": ins, "gate": gate, "aux": aux, "pairs": pairs, "tails": tails}


def simulate_mirror(gates, mem):
    """按 EXPECTED 表重放 17 块镜像矩阵。

    gates: {byte_addr: value}；mem: {addr: byte}（读缺省 0）。
    返回 {"copies": [(src,dst,val)], "cleared": [byte...], "marks": [(byte,mask)], "aux_set": [...]}
    """
    g = dict(gates)
    m = dict(mem)
    copies, cleared, marks, aux_set = [], [], [], []
    for e in EXPECTED:
        name, entry, gb, gm, n, src, dst = e[:7]
        if g.get(gb, 0) & gm:
            if name == "direct7":
                aux = g.get(0x3F8EA, 0) & 0x01
                if aux:
                    v = (m.get(0x41CA7, 0) & 0xFC) | 0x01
                    m[0x41CA7] = v
                    g[0x3F8D6] = g.get(0x3F8D6, 0) | 0x08
                    g[0x3F8EA] = (g.get(0x3F8EA, 0) & 0xEF) | 0x02
                    aux_set.append((0x41CA7, v))
                    if not (g.get(0x3F8D6, 0) & 0x08):
                        continue
            for k in offs_of(e):
                v = m.get(src + k, 0)
                m[dst + k] = v
                copies.append((src + k, dst + k, v))
            g[gb] = g.get(gb, 0) & (~gm & 0xFF)
            cleared.append(gb)
    return {"copies": copies, "cleared": cleared, "marks": marks, "aux_set": aux_set, "mem": m, "gates": g}


def scan_ldi_sites(fw, base, target):
    """线性扫 2 字节对齐指令流，收集 ldi:20 #target 及下一条指令；返回 [(ldi_addr, next_mnem, next_vals)]。"""
    n = len(fw)
    off = 0
    res = []
    while off + 2 <= n:
        r = TABLE.decode(fw, off)
        if not r:
            off += 2
            continue
        mnem, _b, vals, size, _w = r
        if size <= 0:
            off += 2
            continue
        if mnem == "ldi:20" and vals.get("i20") == target:
            r2 = TABLE.decode(fw, off + size) if off + size + 2 <= n else None
            nxt = (r2[0], r2[2]) if r2 else (None, {})
            res.append((base + off, vals.get("ri"), nxt[0], nxt[1]))
        off += size
    return res


def static_checks(rep, st):
    fw = _fw(FWA)

    # ---- S1 调度器 17 路派发顺序 + 序言/尾段 ----
    whole = decode_until_ret(fw, A_BASE, DISP, DISP_TAIL + 0x40)
    whole = [d for d in whole if d["addr"] < DISP_TAIL]
    head = [d for d in whole if d["addr"] < 0x0A15C0]
    rel_calls, reg_calls, ldi_regs = [], [], []
    for i, d in enumerate(head):
        if d["mnem"] == "call" and call_target(d) is not None:
            rel_calls.append(call_target(d))
        if d["mnem"] == "call" and d["vals"].get("ri") == 12 and i > 0:
            prev = head[i - 1]
            if prev["mnem"] == "ldi:20" and prev["vals"].get("ri") == 12:
                ldi_regs.append((prev["vals"]["i20"], d["addr"]))
                reg_calls.append(prev["vals"]["i20"])
    ok = (rel_calls == CALLEES[1:] and reg_calls == DIRECTS and reg_calls == [x[0] for x in ldi_regs])
    # call:d 目标（首块 0x0A1758 由 call:d 进入）
    cd = [d for d in head if d["mnem"] == "call:d"]
    cd_tgt = [(d["addr"], d["vals"].get("rel12")) for d in cd]
    ok = ok and len(cd) == 1 and cd[0]["addr"] == 0x0A157C and call_target(cd[0]) == 0x0A1758
    # 序言清 [0x3F8EB..ED]
    stb_clear = [(d["addr"], d["vals"]) for d in head if d["mnem"] == "stb" and d["addr"] <= 0x0A157A]
    pro = [(hex(d["addr"]), dict(d["vals"])) for d in head[:6]]
    # 尾段门：[0x3F0EA] bit1
    tail = [d for d in whole if d["addr"] >= 0x0A15C0]
    t_ok = (len(tail) >= 5 and tail[0]["mnem"] == "ldi:20" and tail[0]["vals"]["i20"] == 0x3F0EA
            and tail[1]["mnem"] == "btstl" and norm_mask("btstl", tail[1]["vals"]["u4"]) == 0x02
            and tail[2]["mnem"] == "beq" and branch_target(tail[2]) == 0x0A15CA
            and tail[3]["mnem"] == "call" and call_target(tail[3]) == DISP_TAIL)
    rep.check("静态 S1：调度器 0x0A156C 头部无条件派发 9 个调用（首块 0x0A157C call:d → 0x0A1758，随后 8 个 call rel12 == CALLEES[1:]）"
              "+ 8 个 ldi #imm,r12; call r12（== DIRECTS，imm 与顺序逐一相符）；尾段 0x0A15C0.. 以 [0x3F0EA] bit1"
              "（btstl #2，掩码 0x02）为门、命中才 call 0x0A15CE",
              ok and t_ok, {"rel_calls": [hex(x) for x in rel_calls], "reg_calls": [hex(x) for x in reg_calls],
                            "cd": cd_tgt, "tail": [hex(d["addr"]) for d in tail]})
    st["dispatch"] = {"callees": [hex(x) for x in rel_calls], "directs": [hex(x) for x in reg_calls],
                      "tail_gate": "0x3F0EA.bit1",
                      "prologue_clear_stb": [(hex(a), {k: hex(v) for k, v in vv.items()}) for a, vv in stb_clear],
                      "head_first6": pro}

    # ---- S2 17 块解析 == EXPECTED ----
    limits = [e[1] for e in EXPECTED[1:]] + [0x0A2200]
    parsed = []
    all_ok = True
    tails_uniform = True
    detail_rows = []
    for e, lim in zip(EXPECTED, limits):
        name, entry, gb, gm, n, src, dst = e[:7]
        offs = offs_of(e)
        b = parse_block(fw, A_BASE, entry, lim)
        g = b["gate"]
        aux_ok = True
        if name == "callee5":
            aux_ok = [(a["byte"], a["mask"]) for a in b["aux"]] == [(0x3F99C, 0x04), (0x41B08, 0x04)]
        if name == "direct7":
            aux_ok = any(a["byte"] == 0x3F8EA and a["mask"] == 0x01 for a in b["aux"])
        row_ok = (g is not None and g["byte"] == gb and g["mask"] == gm
                  and len(b["pairs"]) == n
                  and [p["src"] for p in b["pairs"]] == [src + k for k in offs]
                  and [p["dst"] for p in b["pairs"]] == [dst + k for k in offs]
                  and aux_ok
                  and b["ins"][-1]["mnem"] == "ret")
        # 清己门 + 两个完成标记（[0x3F24D..F] 与 [0x3F8EA..ED]）
        clr = [t for t in b["tails"] if t["mnem"].startswith("band") and t["byte"] == gb
               and t["mask"] == ((~gm) & 0xFF)]
        mk1 = [t for t in b["tails"] if t["mnem"].startswith("bor") and t["byte"] in (0x3F24D, 0x3F24E, 0x3F24F)]
        mk2 = [t for t in b["tails"] if t["mnem"].startswith("bor") and t["byte"] in (0x3F8EA, 0x3F8EB, 0x3F8EC, 0x3F8ED)]
        uni = bool(row_ok and clr and mk1 and mk2)
        tails_uniform = tails_uniform and uni
        all_ok = all_ok and row_ok
        parsed.append({"name": name, "entry": hex(entry), "n_ins": len(b["ins"]), "gate": g,
                       "n_pairs": len(b["pairs"]), "aux": b["aux"],
                       "tails": [(t["mnem"], hex(t["byte"]), hex(t["mask"]), hex(t["addr"])) for t in b["tails"]]})
        detail_rows.append((name, row_ok, len(b["pairs"]), uni))
    total_pairs = sum(e[4] for e in EXPECTED)
    rep.check("静态 S2：17 块（9 callee + 8 direct）逐个解析 == EXPECTED 表（门字节+掩码、拷贝对数 n、源/目的基址与逐对偏移"
              "——16 块连续、callee9 选择性偏移 [0,1,3,6,7,8,9] 跳过 0x41B26/0x41B28/0x41B29；aux 门：callee5=[0x3F99C&4,0x41B08&4]、"
              "direct7 含 0x3F8EA&1；末条 ret）：合计 104 字节；每块尾部都有「band(己门字节, ~门掩码) 清己门」+"
              "「bor 进 [0x3F24D..F] 之一」+「bor 进 [0x3F8EA..ED] 之一」三类位操作",
              all_ok and tails_uniform, {"rows": [(n, ok, n_, u) for n, ok, n_, u in detail_rows]})
    st["blocks"] = parsed
    st["total_pairs"] = total_pairs

    # ---- S3 门位索引集合 ----
    idxs = [bitmap_idx(e[2], e[3]) for e in EXPECTED]
    exp_idx = [1, 5, 7, 9, 11, 13, 16, 18, 19, 23, 30, 33, 41, 43, 49, 51, 65]
    sets = set_flag_model(11)
    ok3 = (idxs == exp_idx and len(set(idxs)) == 17 and sets == (0x3F8D1, 0x08)
           and set_flag_model(1) == (0x3F8D0, 0x02) and set_flag_model(7) == (0x3F8D0, 0x80)
           and set_flag_model(41) == (0x3F8D5, 0x02) and set_flag_model(65) == (0x3F8D8, 0x02))
    rep.check("静态 S3：门位索引 idx=(byte-0x3F8D0)*8+bitpos(mask) 依次为 "
              "[1,5,7,9,11,13,16,18,19,23,30,33,41,43,49,51,65]，17 个互不相同；0x0AD0B0 语义 idx→(字节,掩码) 对 idx=11 "
              "得 (0x3F8D1,0x08)，与 callee5 门一致；idx=1/7/41/65 分别落在 callee1/callee3/direct4/direct8 的门上",
              ok3, {"idxs": idxs, "idx11": [hex(x) for x in sets]})
    st["gate_idx"] = {e[0]: i for e, i in zip(EXPECTED, idxs)}

    # ---- S4 callee5（0x0A1BD2）详解 ----
    b5 = parse_block(fw, A_BASE, 0x0A1BD2, 0x0A1C40)
    ins5 = b5["ins"]
    want_seq = [(0x0A1BD2, "ldi:20"), (0x0A1BD6, "btstl"), (0x0A1BD8, "beq"), (0x0A1BDA, "ldi:20"),
                (0x0A1BDE, "btstl"), (0x0A1BE0, "bne"), (0x0A1BE2, "ldi:20"), (0x0A1BE6, "btstl"),
                (0x0A1BE8, "beq"), (0x0A1BEA, "ldi:20"), (0x0A1BEE, "borh"),
                (0x0A1BF0, "ldi:20"), (0x0A1BF4, "ldub"), (0x0A1BF6, "ldi:20"), (0x0A1BFA, "stb"),
                (0x0A1BFC, "ldi:20"), (0x0A1C00, "ldub"), (0x0A1C02, "ldi:20"), (0x0A1C06, "stb"),
                (0x0A1C2C, "ldi:20"), (0x0A1C30, "borh"), (0x0A1C32, "ldi:20"), (0x0A1C36, "borh"),
                (0x0A1C38, "ldi:20"), (0x0A1C3C, "bandl"), (0x0A1C3E, "ret")]
    got_seq = [(d["addr"], d["mnem"]) for d in ins5]
    seq_ok = all(x in got_seq for x in want_seq) and len(ins5) == 38
    # 具体语义
    d_ldi_b = dis(fw, A_BASE, 0x0A1BFC)
    d_stb = dis(fw, A_BASE, 0x0A1C06)
    d_pre1 = dis(fw, A_BASE, 0x0A1BDA)
    d_pre2 = dis(fw, A_BASE, 0x0A1BDE)
    d_pre3 = dis(fw, A_BASE, 0x0A1BE2)
    d_pre4 = dis(fw, A_BASE, 0x0A1BE6)
    d_pre5 = dis(fw, A_BASE, 0x0A1BEA)
    d_pre6 = dis(fw, A_BASE, 0x0A1BEE)
    sem_ok = (d_ldi_b["vals"]["i20"] == MODEB and d_stb["vals"]["rj"] == 12 and d_stb["vals"]["ri"] == 0
              and d_pre1["vals"]["i20"] == 0x3F99C and norm_mask("btstl", d_pre2["vals"]["u4"]) == 0x04
              and branch_target(dis(fw, A_BASE, 0x0A1BE0)) == 0x0A1BF0
              and d_pre3["vals"]["i20"] == 0x41B08 and norm_mask("btstl", d_pre4["vals"]["u4"]) == 0x04
              and branch_target(dis(fw, A_BASE, 0x0A1BE8)) == 0x0A1BF0
              and d_pre5["vals"]["i20"] == 0x3F8E9 and norm_mask("borh", d_pre6["vals"]["u4"]) == 0x40)
    pair_b = [p for p in b5["pairs"] if p["dst"] == MODEA]
    ok4 = (seq_ok and sem_ok and len(b5["pairs"]) == 5 and len(pair_b) == 1
           and pair_b[0]["src"] == MODEB and pair_b[0]["stb"] == 0x0A1C06 and pair_b[0]["ldi"] == 0x0A1BFC
           and any(t["byte"] == 0x3F24F and t["mask"] == 0x10 and t["addr"] == 0x0A1C30 for t in b5["tails"])
           and any(t["byte"] == 0x3F8ED and t["mask"] == 0x10 and t["addr"] == 0x0A1C36 for t in b5["tails"])
           and any(t["byte"] == 0x3F8D1 and t["mask"] == 0xF7 and t["addr"] == 0x0A1C3C for t in b5["tails"]))
    rep.check("静态 S4：callee5 0x0A1BD2..0x0A1C3E（38 条）门 [0x3F8D1].bit3；5 对 0x41B06..0x41B0A→0x3F99A..0x3F99E，"
              "[0x3F99B]←[0x41B07] 的 ldub 在 0x0A1C00 / stb 在 0x0A1C06（ldi 0x0A1BFC）；前置分支 "
              "([0x3F99C]&4)==0 且 ([0x41B08]&4)!=0 → [0x3F8E9]|=0x40；尾段 [0x3F24F]|=0x10(0x0A1C30)、"
              "[0x3F8ED]|=0x10(0x0A1C36)、[0x3F8D1]&=0xF7(0x0A1C3C)",
              ok4, {"n_ins": len(ins5), "pairs": b5["pairs"], "tails": b5["tails"]})
    st["callee5"] = {"n_ins": len(ins5), "pairs": b5["pairs"],
                     "tails": [(t["mnem"], hex(t["byte"]), hex(t["mask"]), hex(t["addr"])) for t in b5["tails"]],
                     "gate": b5["gate"]}

    # ---- S5 全镜像直接写点扫描 ----
    sites_a = scan_ldi_sites(fw, A_BASE, MODEA)
    sites_b = scan_ldi_sites(fw, A_BASE, MODEB)
    sites_ctl = scan_ldi_sites(fw, A_BASE, 0x3F99A)
    stores_a = [(a, ri, nm, nv) for (a, ri, nm, nv) in sites_a if nm == "stb" and nv.get("rj") == ri]
    stores_b = [(a, ri, nm, nv) for (a, ri, nm, nv) in sites_b if nm == "stb" and nv.get("rj") == ri]
    stores_ctl = [(a, ri, nm, nv) for (a, ri, nm, nv) in sites_ctl if nm == "stb" and nv.get("rj") == ri]
    from collections import Counter
    cnt_a = Counter(nm for (_a, _r, nm, _v) in sites_a)
    # 反事实：扫描器必须能发现已知写点；对 0x3F99A 应命中 0x0A1BF0 ldi（下一条 ldub）→ 按同规则 0x0A1BF6 为 stb 的 ldi 是 0x0A1BF4
    ok5 = (len(stores_a) == 1 and stores_a[0][0] == 0x0A1C02 and stores_a[0][1] == 12
           and len(stores_b) == 0 and len(sites_b) == 1 and sites_b[0][2] == "ldub"
           and len(stores_ctl) == 1 and stores_ctl[0][0] == 0x0A1BF6)
    rep.check("静态 S5：全镜像线性扫描 ldi:20 — #0x3F99B 共 %d 站，下一条为 stb(同寄存器) 的只有 0x0A1C02（写点 0x0A1C06）；"
              "#0x41B07 仅 1 站且下一条 ldub → 无直接写点；对照 #0x3F99A 命中 0x0A1BF6（写点 0x0A1BFA）证明扫描器非空转"
              % len(sites_a),
              ok5, {"n_a": len(sites_a), "next_a": dict(cnt_a), "stores_a": [hex(x[0]) for x in stores_a],
                    "n_b": len(sites_b), "stores_ctl": [hex(x[0]) for x in stores_ctl]})
    st["scan"] = {"n_3f99b": len(sites_a), "next_3f99b": dict(cnt_a),
                  "store_3f99b": [hex(x[0]) for x in stores_a], "n_41b07": len(sites_b),
                  "store_41b07": [hex(x[0]) for x in stores_b],
                  "store_3f99a_ctl": [hex(x[0]) for x in stores_ctl]}

    # ---- S6 位图置位辅助 0x0AD0B0 ----
    h = decode_until_ret(fw, A_BASE, HELPER_SET, 0x0AD0CE)
    seq = [(d["addr"], d["mnem"]) for d in h]
    want_h = [(0x0AD0B0, "ldi:20"), (0x0AD0B4, "cmp"), (0x0AD0B6, "beq"), (0x0AD0B8, "mov"),
              (0x0AD0BA, "asr"), (0x0AD0BC, "add"), (0x0AD0BE, "ldi:8"), (0x0AD0C0, "and"),
              (0x0AD0C2, "extub"), (0x0AD0C4, "ldi:8"), (0x0AD0C6, "lsl"), (0x0AD0C8, "extub"),
              (0x0AD0CA, "orb"), (0x0AD0CC, "ret")]
    ok6 = (seq == want_h and h[0]["vals"]["i20"] == BITMAP
           and h[0]["vals"]["ri"] == 5
           and h[3]["vals"].get("ri") == 0 and h[3]["vals"].get("rj") == 4
           and h[4]["vals"].get("u4") == 3 and h[4]["vals"].get("ri") == 0
           and h[5]["vals"].get("ri") == 0 and h[5]["vals"].get("rj") == 5
           and h[6]["vals"].get("i8") == 7 and h[7]["vars" if False else "vals"].get("ri") == 4
           and h[9]["vals"].get("i8") == 1 and h[9]["vals"]["ri"] == 5
           and h[10]["vals"].get("ri") == 5 and h[10]["vals"].get("rj") == 4
           and h[12]["mnem"] == "orb" and h[12]["vals"].get("ri") == 0 and h[12]["vals"].get("rj") == 5
           and all(set_flag_model(i) == (BITMAP + (i >> 3), 1 << (i & 7)) for i in range(1, 80)))
    rep.check("静态 S6：置位辅助 0x0AD0B0..0x0AD0CC 共 14 条：ldi #0x3F8D0,r5; 字节=基址+(idx>>3)（asr #3 + add r5,r0）；"
              "掩码=1<<(idx&7)（and #7,r4; ldi #1,r5; lsl r4,r5）；0x0AD0CA orb r5,r0 → 模型 set_flag(idx)=(0x3F8D0+(idx>>3), 1<<(idx&7))，"
              "idx=11 → (0x3F8D1, 0x08)",
              ok6, {"seq": [(hex(a), m) for a, m in seq]})
    st["set_helper"] = {"seq": [(hex(a), m) for a, m in seq]}

    # ---- S7 与 0x099410 条件字节的交叉 ----
    cond = [0x3F99A, 0x3F99B, 0x3F99C, 0x3F9B0, 0x3F9A6, 0x3F9A2, 0x3F8EA]
    dst_all = set()
    for e in EXPECTED:
        gb, gm, src, dst = e[2], e[3], e[5], e[6]
        for k in offs_of(e):
            dst_all.add(dst + k)
    aux_bytes = {0x3F8EA}
    in_dst = [c for c in cond if c in dst_all]
    ok7 = (in_dst == [0x3F99A, 0x3F99B, 0x3F99C, 0x3F9B0, 0x3F9A6, 0x3F9A2]
           and cond[-1] in aux_bytes
           and [c for c in cond if c not in dst_all and c not in aux_bytes] == []
           and 0x3F99B in dst_all and 0x41B07 not in dst_all)
    rep.check("静态 S7：Round 126 列出的 0x099410 其余条件字节中，[0x3F99A]/[0x3F99B]/[0x3F99C]/[0x3F9B0]/[0x3F9A6]/[0x3F9A2] "
              "恰好全部落在镜像矩阵目的区（分别是 callee5/5/5/callee8/callee7/callee6 的目的字节），[0x3F8EA] 是 direct7 的辅助门字节",
              ok7, {"cond": [hex(c) for c in cond], "in_dst": [hex(c) for c in in_dst], "dstall_n": len(dst_all)})
    st["cond_cross"] = {"in_dst": [hex(c) for c in in_dst], "aux": ["0x3F8EA"]}

    # ---- S8 纯函数：镜像矩阵按表重放 ----
    zeros = {BITMAP + k: 0 for k in range(16)}
    r0 = simulate_mirror(zeros, {})
    r1 = simulate_mirror({**zeros, 0x3F8D1: 0x08}, {})
    r2 = simulate_mirror({**zeros, 0x3F8D1: 0x08}, {0x41B07: 0x60})
    r3 = simulate_mirror({**zeros, 0x3F8D1: 0x08}, {0x41B07: 0x20})
    r4 = simulate_mirror({**zeros, 0x3F8D1: 0x08}, {0x41B07: 0xE0})
    r5 = simulate_mirror({**zeros, 0x3F8D1: 0x08}, {0x41B07: 0xC0})
    r6 = simulate_mirror({**zeros, 0x3F8D0: 0xA6, 0x3F8D1: 0x02 | 0x08, 0x3F8D2: 0x8C}, {})
    r7 = simulate_mirror({**zeros, 0x3F8D1: 0x08}, {0x41B06: 0, 0x41B07: 0, 0x41B08: 0, 0x41B09: 0, 0x41B0A: 0})
    ok8 = (len(r0["copies"]) == 0 and r0["cleared"] == []
           and len(r1["copies"]) == 5 and r1["cleared"] == [0x3F8D1]
           and [c[1] for c in r1["copies"]] == [0x3F99A + k for k in range(5)]
           and [c[0] for c in r1["copies"]] == [0x41B06 + k for k in range(5)]
           and r1["gates"].get(0x3F8D1) == 0x00
           and r2["mem"].get(MODEA) == 0x60 and p126.mode2_and(r2["mem"][MODEA]) is True
           and r3["mem"].get(MODEA) == 0x20 and p126.mode2_and(r3["mem"][MODEA]) is False
           and r4["mem"].get(MODEA) == 0xE0 and p126.mode2_and(r4["mem"][MODEA]) is True
           and r5["mem"].get(MODEA) == 0xC0 and p126.mode2_and(r5["mem"][MODEA]) is False
           and len(r7["copies"]) == 5 and all(c[2] == 0 for c in r7["copies"])
           and r7["mem"].get(MODEA) == 0x00
           and r6["gates"].get(0x3F8D0) == 0x04 and r6["gates"].get(0x3F8D1) == 0x00 and r6["gates"].get(0x3F8D2) == 0x00)
    # r6：0x3F8D0=0xA6 → 门 idx 1,2,5,7（callee1,2,3 命中，bit2 无门）；0x3F8D1=0x0A → idx 9,11（callee4,5）；0x3F8D2=0x8C → bit2,3,7（callee8,9,direct1）
    cnt6 = len(r6["copies"])
    ok8 = ok8 and cnt6 == (3 + 33 + 18 + 6 + 5 + 8 + 7 + 1)
    rep.check("纯函数 S8：按表重放镜像矩阵——门全 0 → 0 拷贝；只置 [0x3F8D1].bit3 → 恰 5 拷贝（0x41B06..0x41B0A→0x3F99A..0x3F99E，"
              "写后门位自清）；源 [0x41B07]=0x60/0xE0 → 目的 [0x3F99B] 为 0x60/0xE0 且 mode2 真，0x20/0xC0 → 假；"
              "门字节 (0xA6,0x0A,0x8C) → 8 块命中合计 %d 字节（0xA6 的 bit2=0x04 在矩阵中无对应块，重放后保留）" % cnt6,
              ok8, {"r1": len(r1["copies"]), "r6": cnt6})
    st["simulate"] = {"all_zero": len(r0["copies"]), "bit11_only": len(r1["copies"]),
                      "gates_A6_0A_8C": cnt6,
                      "dst_for_60": hex(r2["mem"].get(MODEA, 0)), "dst_for_c0": hex(r5["mem"].get(MODEA, 0))}


def dynamic_checks(rep, out):
    if not os.path.isfile(QEMU) or not os.path.isfile(FWA) or not os.path.isfile(FWB):
        rep.info("skip", "缺 QEMU/固件，动态用例跳过")
        return

    def run(label, **kw):
        return p126._run(label, **kw)

    # D1 reglog 0x0A1BD6 + dumpmem 0x3F8D0 len16 @0x098990
    d1 = run("r127_d1", gate=True, reg_pc="0x0A1BD6", reg_max=8,
             dump={"pc": "0x098990", "after": 0, "addr": 0x3F8D0, "len": 16})
    h1 = [g for g in d1["regs"] if g["pc"] == 0x0A1BD6]
    dm1 = d1["dumps"][0]["bytes"] if d1["dumps"] else []
    ok1 = (d1["phase"] == "spi" and len(h1) == 2
           and all(g["regs"].get(0) == 0x3F8D1 for g in h1)
           and all((g["ps"] & 4) == 4 for g in h1)
           and len(dm1) >= 8 and all(x == 0 for x in dm1[:16]))
    rep.info("D1", {"phase": d1["phase"], "b_count": d1["b_count"], "n": len(h1),
                    "steps": [g["steps"] for g in h1], "ps": [hex(g["ps"]) for g in h1],
                    "dump": [hex(x) for x in dm1]})
    rep.check("动态 D1（方案 B + reglog 0x0A1BD6 + dumpmem 0x3F8D0 len16@0x098990）：callee5 的 btstl #8 站点恰 2 次，"
              "每次 r0=0x3F8D1 且 ps.Z=1（bit3=0 → 门关：5 对拷贝不执行）；首次 0x098990 时 16 个门字节 0x3F8D0..DF 全 0 "
              "→ 调度器首次进入时 17 块的门全关",
              ok1, {"n": len(h1), "dump": dm1})
    out["d1"] = {"phase": d1["phase"], "b_count": d1["b_count"], "steps": [g["steps"] for g in h1],
                 "ps": [hex(g["ps"]) for g in h1], "dump": dm1}

    # D2 reglog 0x0A1C02（ldi #0x3F99B,r12）→ 0 次
    d2 = run("r127_d2", gate=True, reg_pc="0x0A1C02", reg_max=8)
    h2 = [g for g in d2["regs"] if g["pc"] == 0x0A1C02]
    rep.check("动态 D2（方案 B + reglog 0x0A1C02）：0x0A1C02（写 [0x3F99B] 前的 ldi）0 次命中 → callee5 的拷贝块与 "
              "0x0A1C06 写点全窗口从未执行",
              d2["phase"] == "spi" and len(h2) == 0, {"phase": d2["phase"], "b_count": d2["b_count"], "n": len(h2)})
    out["d2"] = {"phase": d2["phase"], "b_count": d2["b_count"], "n": len(h2)}

    # D3 stw 0x3F8D1 len1 + reglog 0x0A1BD6
    d3 = run("r127_d3", gate=True, reg_pc="0x0A1BD6", reg_max=8, stw_addr=0x3F8D1, stw_len=1, stw_max=64)
    h3 = [g for g in d3["regs"] if g["pc"] == 0x0A1BD6]
    w3 = d3["stw"]
    w3_other = [x for x in w3 if x["pc"] != 0x080518]
    ok3 = (d3["phase"] == "spi" and len(h3) == 2
           and all((g["ps"] & 4) == 4 for g in h3)
           and len(w3_other) == 1 and w3_other[0]["pc"] == 0x0AD0CA
           and w3_other[0]["addr"] == 0x3F8D1 and w3_other[0]["old"] == 0x00 and w3_other[0]["new"] == 0x08
           and w3_other[0]["steps"] > h3[-1]["steps"])
    rep.info("D3", {"phase": d3["phase"], "b_count": d3["b_count"], "hit_steps": [g["steps"] for g in h3],
                    "stw": [(hex(x["pc"]), hex(x["addr"]), x["old"], x["new"], x["steps"]) for x in w3]})
    rep.check("动态 D3（方案 B + reglog 0x0A1BD6 + stw 0x3F8D1 len1 max64）：[0x3F8D1] 的写只有 BSS（0x080518 4B 归零）"
              "与 0x0AD0CA 一条 0x00→0x08；该写步号严格晚于两次 0x0A1BD6 命中（两次访问时 bit3=0）→ 门位 idx 11 在调度器"
              "最后一次自然访问之后才被置起",
              ok3, {"n_hits": len(h3), "stw": [(hex(x["pc"]), hex(x["addr"]), x["old"], x["new"], x["steps"]) for x in w3]})
    out["d3"] = {"phase": d3["phase"], "b_count": d3["b_count"], "hit_steps": [g["steps"] for g in h3],
                 "stw": [(hex(x["pc"]), hex(x["addr"]), x["old"], x["new"], x["steps"]) for x in w3]}

    # D4 reglog 0x0AD0CA max64
    d4 = run("r127_d4", gate=True, reg_pc="0x0AD0CA", reg_max=64)
    h4 = [g for g in d4["regs"] if g["pc"] == 0x0AD0CA]
    seq4 = []
    bad4 = []
    for g in h4:
        r = g["regs"]
        r0v, r4v, r5v = r.get(0, 0), r.get(4, 0), r.get(5, 0)
        if r5v == 0 or (r5v & (r5v - 1)) != 0 or r4v != bitpos(r5v) or not (BITMAP <= r0v <= BITMAP + 9):
            bad4.append((hex(r0v), r4v, hex(r5v)))
        else:
            seq4.append((r0v - BITMAP) * 8 + r4v)
    hit11 = [g for g in h4 if g["regs"].get(0) == 0x3F8D1 and g["regs"].get(5) == 0x08 and g["regs"].get(4) == 3]
    ok4 = (d4["phase"] == "spi" and len(h4) >= 10 and not bad4 and len(hit11) >= 1
           and set(seq4) >= {1, 3, 5, 7, 11, 41})
    rep.info("D4", {"phase": d4["phase"], "b_count": d4["b_count"], "n": len(h4), "idx_seq": seq4, "bad": bad4})
    rep.check("动态 D4（方案 B + reglog 0x0AD0CA max64）：每次 r5 均为 2 的幂且 r4==log2(r5)、r0=0x3F8D0+(idx>>3)；"
              "存在 r0=0x3F8D1、r4=3、r5=0x08 的命中（位图 idx 11 = callee5 门）；观测索引序列含 {1,3,5,7,11,41}，"
              "其中 11/41 分别对应 callee5/direct4 的门位 → 门位自然置起链存在",
              ok4, {"n": len(h4), "seq": seq4, "bad": bad4[:4]})
    out["d4"] = {"phase": d4["phase"], "b_count": d4["b_count"], "n": len(h4), "idx_seq": seq4, "bad": bad4[:4],
                 "hit11_steps": [g["steps"] for g in hit11]}

    # D5 stw 0x41B06 len4 + reglog 0x0A1BD6
    d5 = run("r127_d5", gate=True, reg_pc="0x0A1BD6", reg_max=8, stw_addr=0x41B06, stw_len=4, stw_max=32)
    h5 = [g for g in d5["regs"] if g["pc"] == 0x0A1BD6]
    w5 = d5["stw"]
    w5_mc = [x for x in w5 if x["pc"] == 0xAD716]
    w5_bss = [x for x in w5 if x["pc"] == 0x080518]
    ok5 = (d5["phase"] == "spi" and len(h5) == 2 and all((g["ps"] & 4) == 4 for g in h5)
           and len(w5_bss) >= 1 and len(w5_mc) == 4
           and {x["addr"] for x in w5_mc} == {0x41B06, 0x41B07, 0x41B08, 0x41B09}
           and all(x["old"] == 0 and x["new"] == 0 for x in w5_mc)
           and all(x["steps"] > h5[-1]["steps"] for x in w5_mc)
           and all(x["pc"] in (0x080518, 0xAD716) for x in w5))
    rep.info("D5", {"phase": d5["phase"], "b_count": d5["b_count"], "hit_steps": [g["steps"] for g in h5],
                    "hit_ps": [hex(g["ps"]) for g in h5],
                    "stw": [(hex(x["pc"]), hex(x["addr"]), x["old"], x["new"], x["steps"]) for x in w5]})
    rep.check("动态 D5（方案 B + reglog 0x0A1BD6 + stw 0x41B06 len4 max32）：0x0A1BD6 2 次（bit3=0）；[0x41B06..09] 的写"
              "只有 BSS 归零与 0x0AD716 memcpy 4 条 0→0，全部落在两次命中之后（含 [0x41B07]）→ 镜像源字节晚于调度器"
              "最后一次访问才到达且为 0",
              ok5, {"n_hits": len(h5), "stw": [(hex(x["pc"]), hex(x["addr"]), x["steps"]) for x in w5]})
    out["d5"] = {"phase": d5["phase"], "b_count": d5["b_count"], "hit_steps": [g["steps"] for g in h5],
                 "hit_ps": [hex(g["ps"]) for g in h5],
                 "stw": [(hex(x["pc"]), hex(x["addr"]), x["old"], x["new"], x["steps"]) for x in w5]}

    # D6 base 负对照
    d6 = run("r127_d6", gate=False, reg_pc="0x0A1BD6", reg_max=8)
    h6 = [g for g in d6["regs"] if g["pc"] == 0x0A1BD6]
    ok6 = (d6["phase"] == "spi" and 0 < d6["b_count"] < 350 and len(h6) == 2
           and all(g["regs"].get(0) == 0x3F8D1 for g in h6) and all((g["ps"] & 4) == 4 for g in h6))
    rep.check("动态 D6（base 无 SPI_GATE + reglog 0x0A1BD6）：不扰动（phase=spi、0<b_count<350，与方案 B 375 可区分），"
              "仍 2 次命中、r0=0x3F8D1、ps.Z=1 → 调度器无条件派发 callee5 且门关闭与 SPI_GATE 诊断旋钮无关",
              ok6, {"phase": d6["phase"], "b_count": d6["b_count"], "n": len(h6),
                    "ps": [hex(g["ps"]) for g in h6]})
    out["d6"] = {"phase": d6["phase"], "b_count": d6["b_count"], "n": len(h6),
                 "ps": [hex(g["ps"]) for g in h6], "steps": [g["steps"] for g in h6]}


def main():
    rep = Reporter()
    st, out = {}, {}
    print("== 静态/纯函数核验 ==")
    static_checks(rep, st)
    print("== 动态核验（真实双机：17 块镜像矩阵的门位 / callee5 / 0x0AD0CA 位图置位链 / 0x41B06 载荷时序）==")
    dynamic_checks(rep, out)
    print(f"RESULT: {rep.passed} PASS / {rep.failed} FAIL")
    ART.mkdir(parents=True, exist_ok=True)
    JSON_OUT.write_text(json.dumps({
        "round": 127,
        "source": "KNOWN_ISSUES.md §1 P1 — dispatcher 0x0A156C 17-block staged mirror matrix "
                  "(0x3F8D0.. event bitmap gates, 0x41Axx/0x41Bxx.. -> 0x3F9xx.., 104 bytes), unique static "
                  "writer of [0x3F99B] = callee5 0x0A1BD2 (gate idx 11 = [0x3F8D1].bit3, stb at 0x0A1C06), "
                  "set_flag helper 0x0AD0B0, natural idx-11 set by 0x0AD0CA after the last dispatcher visit",
        "passed": rep.passed, "failed": rep.failed,
        "checks": rep.records, "static": st, "dynamic": out,
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0 if rep.failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
