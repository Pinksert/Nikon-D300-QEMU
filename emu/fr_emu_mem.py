# -*- coding: utf-8 -*-
"""
FR30/FR60/FR80 指令级解释器（函数级仿真台核心）
================================================
用途：不跑整机，只把 D300 A 固件里某个函数拿来单跑，配合 MMIO 打桩做可控实验。

指令表来源：binutils 的 cpu/fr30.cpu + opcodes/fr30-opc.c（CGEN 生成物）
语义依据：fr30.cpu 里的 (dni ...) / define-pmacro 定义
  · 目标操作数一律是「最后一个操作数」（如 `add Rj,Ri` = Ri ← Ri + Rj）
  · 延迟分支：带 :d 的分支，其后一条指令必定先执行
  · 位测试立即数是「掩码」不是位号：btstl #8 = bit3，btsth #4 = 0x40 = bit6

地址空间（D300 A 段）：
  ROM  = 0x00080000 .. +524290   （A3000110/111.bin，只读）
  MMIO = 0x00000000 .. 0x00001000（默认读 0、写丢弃，全部记日志）
  其余 = RAM（稀疏，初值 0）
"""
import os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
M32 = 0xFFFFFFFF


def sx(v, bits):
    """按 bits 位宽做符号扩展"""
    if v & (1 << (bits - 1)):
        return v - (1 << bits)
    return v


# ---------------------------------------------------------------- 指令表
# FR80/FR81 专有、binutils 的 fr30 指令表里没有的三条位检索指令。
# 依据：NikonEmulator 的 FrInstructionSet.java 明确标注 "FR80/FR81 only"，
# 且 D300 固件 0x00040E20 处真的执行到 SRCH1（IRQ 0x3F 的处理程序里）。
FR80_ONLY = {0x97C0: "srch0", 0x97D0: "srch1", 0x97E0: "srchc"}


def _norm(n):
    n = n.lower()
    for p in ("f_", "f-"):
        if n.startswith(p):
            n = n[2:]
            break
    return n.replace("_", "-")


class InsnTable:
    def __init__(self, cpu_file, opc_file):
        cpu = open(cpu_file, "r", encoding="utf-8", errors="replace").read()
        opc = open(opc_file, "r", encoding="utf-8", errors="replace").read()
        self.fields = {}
        for m in re.finditer(r'^\((?:dnf|df|dnop)\s+(\S+)\s+"[^"]*"\s*\([^)]*\)\s+(\d+)\s+(\d+)',
                             cpu, re.M):
            self.fields[m.group(1)] = (int(m.group(2)), int(m.group(3)))
        self.multi = {}
        for m in re.finditer(r'^\(dnmf\s+(\S+)\s+"[^"]*"\s*\([^)]*\)\s+\w+\s*\n\s*\(([^)]*)\)',
                             cpu, re.M):
            self.multi[m.group(1)] = m.group(2).split()
        self.field_by_norm = {_norm(k): k for k in self.fields}
        self.field_by_norm.update({_norm(k): k for k in self.multi})
        self.ifmt = {}
        for m in re.finditer(r'static const CGEN_IFMT (ifmt_\w+) ATTRIBUTE_UNUSED = \{\s*'
                             r'(\d+),\s*(\d+),\s*(0x[0-9a-fA-F]+),\s*\{(.*?)\}\s*\};', opc, re.S):
            self.ifmt[m.group(1)] = (int(m.group(3)), int(m.group(4), 16),
                                     re.findall(r'F \((\w+)\)', m.group(5)))
        self.idx = {}
        for m in re.finditer(r'/\*\s*([a-z0-9:_.\-]+)(?:\s+([^*]*?))?\s*\*/\s*\{\s*\{[^}]*\},\s*'
                             r'\{(.*?)\},\s*&\s*(ifmt_\w+),\s*\{([^}]*)\}\s*\}', opc, re.S):
            mnem, fm, base = m.group(1), m.group(4), m.group(5)
            if fm not in self.ifmt:
                continue
            bitsize, mask, fs = self.ifmt[fm]
            b = int(re.findall(r'0x([0-9a-fA-F]+)', base)[0], 16)
            key = (bitsize, mask, b)
            if key not in self.idx:          # 同一编码的别名只留第一条
                self.idx[key] = (mnem, fs)
        self.keys = sorted(self.idx.keys(), key=lambda k: (-k[0], -bin(k[1]).count("1")))

    def fval(self, w, key, bitsize):
        if key in self.multi:
            v = 0
            for p in self.multi[key]:
                st, ln = self.fields[p]
                v = (v << ln) | ((w >> (bitsize - st - ln)) & ((1 << ln) - 1))
            return v
        st, ln = self.fields[key]
        return (w >> (bitsize - st - ln)) & ((1 << ln) - 1)

    def decode(self, data, off):
        """-> (mnem, base, vals, size, word) 或 None"""
        for bitsize in (48, 32, 16):
            nb = bitsize // 8
            if off + nb > len(data):
                continue
            w = int.from_bytes(data[off:off + nb], "big")
            w16 = (w >> (bitsize - 16)) & 0xFFFF
            for k in self.keys:
                if k[0] != bitsize:
                    continue
                if (w16 & k[1]) == k[2]:
                    mnem, fs = self.idx[k]
                    vals = {}
                    for f in fs:
                        fk = self.field_by_norm.get(_norm(f))
                        if fk:
                            vals[_norm(f)] = self.fval(w, fk, bitsize)
                    return mnem, k[2], vals, nb, w
        if off + 2 <= len(data):
            w16 = int.from_bytes(data[off:off + 2], "big")
            if (w16 & 0xFFF0) in FR80_ONLY:
                return FR80_ONLY[w16 & 0xFFF0], 0x97C0, {"ri": w16 & 0xF}, 2, w16
        return None


# ---------------------------------------------------------------- 内存
class Mem:
    def __init__(self):
        self.rom = b""
        self.rom_base = 0
        self.rom_end = 0
        self.ram = {}                 # addr -> int(0..255)
        self.mmio_end = 0x1000        # 低于此地址视为外设
        self.io_reads = {}            # addr -> 次数
        self.io_writes = []           # (addr, size, val)
        self.io_value = {}            # addr -> 强制返回值（打桩用）
        self.io_after = {}            # addr -> (次数阈值, 到阈值后返回的值)  轮询逃生阀
        self.watch = set()
        self.access_log = []          # (kind, addr, size, val, pc)
        self.all_writes = []          # 全部写操作（含 RAM），(addr, size, val, pc)

    def load_rom(self, base, data):
        self.rom, self.rom_base, self.rom_end = data, base, base + len(data)

    def _raw(self, a):
        if self.rom_base <= a < self.rom_end:
            return self.rom[a - self.rom_base]
        if a in self.ram:
            return self.ram[a]
        return 0

    def rd(self, a, n, pc=0):
        a &= M32
        if a < self.mmio_end:                       # 外设
            self.io_reads[a] = self.io_reads.get(a, 0) + 1
            if a in self.io_after:
                thr, val = self.io_after[a]
                if self.io_reads[a] >= thr:
                    v = val
                elif a in self.io_value:
                    v = self.io_value[a]
                else:
                    v = 0
            else:
                v = self.io_value.get(a, 0)
            if a in self.watch:
                self.access_log.append(("R", a, n, v, pc))
            return v & M32
        v = 0
        for i in range(n):
            v = (v << 8) | self._raw(a + i)
        if a in self.watch:
            self.access_log.append(("R", a, n, v, pc))
        return v

    def wr(self, a, n, v, pc=0):
        a &= M32
        v &= M32
        if a < self.mmio_end:
            self.io_writes.append((a, n, v, pc))
            if a in self.watch:
                self.access_log.append(("W", a, n, v, pc))
            return
        if self.rom_base <= a < self.rom_end:
            self.io_writes.append((a, n, v, pc))     # 写 ROM：记下来但不改
            return
        for i in range(n):
            self.ram[(a + i) & M32] = (v >> (8 * (n - 1 - i))) & 0xFF
        self.all_writes.append((a, n, v, pc))
        if a in self.watch:
            self.access_log.append(("W", a, n, v, pc))


class Unimpl(Exception):
    pass


# ---------------------------------------------------------------- CPU
