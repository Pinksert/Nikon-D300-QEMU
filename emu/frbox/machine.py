# -*- coding: utf-8 -*-
"""机器模型：内存映射 + 复位向量 + 运行循环（QEMU MachineClass 的简化版）。

D300 不是「一个 CPU + 一份固件」，而是至少 A（IO 协处理）+ B（主控）两套独立
处理器子系统，各有自己的固件、自己的向量表、自己的 RAM。因此这里建**两台机器**
而不是一台：

    d300-a   ROM 0x00080000 起 512KB+2   RAM 0x00001000–0x0007FFFF   TBR 0x000FFC00
    d300-b   ROM 0x00040000 起 7MB       RAM 0x00001000–0x0003FFFF   TBR 0x000EFC00

这些数字不是猜的，来源都在固件自身：
  * ROM 基址与长度 = 镜像文件大小（A 524290 = 0x80002，B 7340032 = 0x700000）
  * TBR = 向量表所在（A 段槽 0x000FFFFC 读到复位入口 0x000FC000；B 段槽 0x000EFFFC 读到 0x00040000）
  * RAM 上界 = 固件真正写过的高地址（A 段写到 0x0007F81C 一带，B 段栈用了 0x0003F000）
"""

import os

from fr_emu import Fr, TABLE

from .bus import AddressSpace
from .autospin import SpinBreaker
from .device import DirectPage
from .dev_clk import attach as attach_clk
from .dev_serial import SerialIf
from .dev_timer import ReloadTimer
from .dev_xfer import attach as attach_xfer
from .dev_dispatch import attach as attach_dispatch
from .dev_prio import attach as attach_prio
from .icu import Icu
from .trace import Trace


from .machine_hooks import MachineHooksMixin, _fw_dir, crc16_xmodem


FW_DIR = _fw_dir()

MACHINES = {}


def register(cls):
    MACHINES[cls.name] = cls
    return cls



class Machine(MachineHooksMixin):
    name = "machine"
    desc = ""
    rom_base = 0
    rom_size = 0
    ram_base = 0x00001000
    ram_size = 0
    tbr = 0
    ssp = 0
    default_firmware = ""
    cycles_per_tick = 256
    clk_lock_ticks = 8                   # 时钟寄存器 0x482 位7 就绪所需 tick 数
    # 额外区域：[(基址, 长度, 名字)]，给「固件实际访问到、但我们一开始没建模」的窗口留口子
    extra_ram = []
    # 额外 ROM：[(基址, 长度, 名字)]，全 0xFF（擦除态）填充 —— 给「镜像没提取到、
    # 但固件会去扫」的窗口留口子（V23：0x740000 起的标定/参数区）。load() 会
    # 清掉所有 ROM 区再装主镜像，所以这里挂的每条都要在 load() 之后重挂。
    extra_rom = []
    # 硬件自由运行计数器基址（0 = 不建）。V23：B 段 0x5C003000 窗口,
    # +0x34 计数器,任务 2 的「等走字」循环靠它出坑。
    hw_counter_base = 0
    # 计数器每个 tick 走几个字（V24：可标定速率）。rate=1 是 V23 的默认口径；
    # 改它只改「等多久」（延时长度），不改程序路径（实测见 dev_hwcnt.py）。
    hw_counter_rate = 1
    # B↔EXPEED 位串行从机（V28）：0 = 不建。建了之后 0x7000000A 的读
    # 会返回器件驱动的 DATA 位，而不是「未映射读回 0」。
    expeed_base = 0
    expeed_regs = None        # {寄存器号: bytes}，None = 全 0
    expeed_read_len = 5       # 应答字节数（无手册依据；取值不影响主机读到什么）
    # 0x50000000 三通道位串行控制块（V45）：0 = 不建。
    # 建了之后 +04/+06… 如实回读配置，+05 只回状态位（CLK/DATA 不回读），
    # 并解出固件通过 16 个时钟发出去的 16 位字。见 dev_ctrl50.py。
    ctrl50_base = 0
    ctrl50_status_cfg = 0     # 反事实实验用：+04 的 bit1/bit6（默认 0 = 空闲）
    ctrl50_status_cmd = 0     # 反事实实验用：+05 的 bit6/bit7（默认 0 = 无应答）
    ctrl50_status_rdy = 0     # 反事实实验用：+01 的 bit0（默认 0 = 未置起；置 1 多走一条清位）
    # 0x40000000 窗口（V46）：0 = 不建。建了之后整块是「可回读的寄存器面」，
    # +0xF8 的两次读-改-写能叠出 0x3B3B，批量下载口（+0x10200）的字节留档。
    # 见 dev_ctrl40.py。
    ctrl40_base = 0
    ctrl40_size = None        # None = 用设备默认的 0x1000000
    # 0x60000000 / 0x61000000 双通道控制器（V46）：基址元组，空 = 不建。
    # 每通道 0x4000 寄存器面，+0x100 整字节由器件驱动，**bit2–3 是状态字段，
    # == 3 才算就绪**（默认 0 = 未就绪，与 V44 未映射读回 0 等价）。见 dev_dual60.py。
    dual60_bases = ()
    dual60_status = 0         # 反事实实验用：+0x100 整字节（0x0C ⇒ 字段 3 = 就绪）
    known_windows = []
    # ---- 中断 ----
    # 48 个 ICR 紧接在直接页 0x440 起，vec 0x10 对应 0x440，一一对应（A/B 两段都实测到）
    icr_base = 0x00000440
    # 回调槽区：只有 A 段是「每个 ISR stub 里 ldi 写死自己的槽」，见 irq_table()
    slot_bank = None
    fallback_vec = None                  # 未使用向量的兜底目标

    def __init__(self, trace=None, serial_console=False, clk_lock_ticks=None,
                 autospin=False, autospin_threshold=3000, xfer=False,
                 dispatch=False):
        self.trace = trace or Trace()
        self.serial_console = serial_console
        self.autospin_enabled = bool(autospin)
        self.autospin_threshold = autospin_threshold
        if clk_lock_ticks is not None:
            self.clk_lock_ticks = clk_lock_ticks
        self.bus = AddressSpace(self.name)
        self.dp = DirectPage(self)
        self.serial = SerialIf(self, tx_sink=self._serial_tx)
        self.timer = ReloadTimer(self)
        self.icu = Icu(self)
        # xfer=False（默认）：0x0AF/0x174/0x524 走影子存储，三处忙等会一直等 ——
        # 这是 V2–V9 所有基线的前提，默认保留。
        # xfer=True：把这三处建模成「置启动位→轮询完成位」的寄存器，
        # 忙等会正常结束（原生 REALOS 跑任务时必需）。见 dev_xfer.py。
        self.xfer = attach_xfer(self) if xfer else None
        # dispatch=False（默认）：写直接页 0x44 只是落到影子内存，调度请求没人受理 ——
        # 这是 V2–V10 的前提，默认保留。
        # dispatch=True：把 0x44 建模成「请求调度」寄存器，写 1 就挂一条 vec 0x3F 的
        # 中断，固件自己的调度器才会被调用。见 dev_dispatch.py。
        self.dispatch = attach_dispatch(self) if dispatch else None
        # prio=False（默认）：0x3F4/0x3FC 走影子存储，调度器读回来的优先级恒为 0。
        # prio=True：建模成硬件优先级编码器（见 dev_prio.py）。
        self.prio = attach_prio(self) if dispatch else None
        self.devices = [self.dp, self.serial, self.timer]
        if self.xfer is not None:
            self.devices.append(self.xfer)
        if self.dispatch is not None:
            self.devices.append(self.dispatch)
        if self.prio is not None:
            self.devices.append(self.prio)
        self.itron = None
        self.cpu = None
        self.step_count = 0
        self.fw_path = None
        self.fw_crc_ok = None
        self.fw_crc_read = 0
        self.fw_crc_calc = 0
        self.spin = None                 # (基准 PC, 步数) 自旋检测结果
        self._spin_base = None
        self._spin_count = 0
        self.spin_window = 0x100
        self.spin_limit = 200000
        self.pokes = []                  # [(addr, size, val)] 复位后写入（模拟「外设已就绪」）
        self.task_boot = None            # (entry, sp, arg) 手工启动任务留下的记录
        self.fault = None                # (pc, 原因) 取指落到不可执行区
        self.blocked = None              # μITRON 阻塞记录（见 frbox/itron.py）
        self.exited = None               # 任务自己调 sys_ext_tsk 退出的记录
        self.kernel = None               # 挂上的 μITRON 半主机内核
        self.int_hook = None             # 被动观察 int #0x40 的钩子（见 attach_int_hook）
        self.flow = None                 # 服务调用流水（见 attach_flow / frbox.flow）
        self.event = None                # 完成位+中断事件源（见 enable_events / frbox.dev_evt）
        self.cov = None                  # 覆盖率（见 enable_cov / frbox.cover，V15）
        self.msg = None                  # 信箱源（见 enable_msgs / frbox.mailbox，V17）
        self.cb = None                   # 回调槽（见 enable_callbacks / frbox.callback，V18）
        self.isr2b = None                # INT 0x2B 驱动（见 enable_isr2b / frbox.isr2b，V19）
        self.irq2b_clock = None          # INT 0x2B 周期时钟（见 enable_auto_irq2b / frbox.dev_irq2b，V21）
        self.tick18_clock = None         # INT 0x18 系统节拍（见 enable_auto_tick18 / frbox.dev_tick18，V54）
        self.spin_breaker = SpinBreaker(self, threshold=autospin_threshold)
        for d in self.devices:
            d.trace = self.trace
        self._build()
        self.reset()

    # ------------------------------------------------------------------ 构建
    def _map_extra_rom(self):
        for base, size, name in self.extra_rom:
            self.bus.map_rom(base, b"\xFF" * size, name)

    def _build(self):
        self.bus.map_io(0x0000, 0x1000, self.dp, "direct-page")
        self.bus.map_ram(self.ram_base, self.ram_size, "ram")
        self.bus.load_rom(self.rom_base, b"\xFF" * self.rom_size)
        self._map_extra_rom()
        self.hw_counter = None
        if self.hw_counter_base:
            from .dev_hwcnt import FreeRunCounter
            self.hw_counter = FreeRunCounter(self, base=self.hw_counter_base,
                                            rate=self.hw_counter_rate)
            self.bus.map_io(self.hw_counter_base, 0x100, self.hw_counter,
                            self.hw_counter.name)
            self.devices.append(self.hw_counter)
        self.expeed = None
        if self.expeed_base:
            from .dev_expeed import ExpeedLink
            self.expeed = ExpeedLink(self, base=self.expeed_base,
                                     regs=self.expeed_regs,
                                     read_len=self.expeed_read_len)
            self.bus.map_io(self.expeed_base, 0x100, self.expeed,
                            self.expeed.name)
            self.devices.append(self.expeed)
        self.ctrl50 = None
        if self.ctrl50_base:
            from .dev_ctrl50 import attach as attach_ctrl50
            self.ctrl50 = attach_ctrl50(
                self, base=self.ctrl50_base,
                status_cfg=self.ctrl50_status_cfg,
                status_cmd=self.ctrl50_status_cmd,
                status_rdy=self.ctrl50_status_rdy)
        self.ctrl40 = None
        if self.ctrl40_base:
            from .dev_ctrl40 import attach as attach_ctrl40
            self.ctrl40 = attach_ctrl40(self, base=self.ctrl40_base,
                                        size=self.ctrl40_size)
            # attach 内部已 append 到 self.devices（V/F5：不再重复 append）
        self.dual60 = []
        if self.dual60_bases:
            from .dev_dual60 import attach as attach_dual60
            self.dual60 = attach_dual60(self, bases=self.dual60_bases,
                                        status=self.dual60_status)
            # attach 内部已 append 到 self.devices
        for base, size, name in self.extra_ram:
            self.bus.map_ram(base, size, name)
        self.dp.attach(0x10, 0x18, self.timer)
        self.dp.attach(0x60, 0x68, self.serial)
        # 0x480–0x48F：时钟/复位控制寄存器组，位7 由硬件置位（见 dev_clk.py 的注释）
        self.clk = attach_clk(self, lock_ticks=self.clk_lock_ticks)
        # 只有两条线有实证，其余留空——推断的绑定要显式加。
        # V56 注释更正：下面括号里的 0x0012FDB4 / 0x0012FE54 是 **B 段**向量表的
        # 入口（B 段 TBR=0x000EFC00 实测 vec 0x1B=0x0012FDB4），不是 A 段的。
        # A 段 TBR=0x000FFC00，同两个向量的实测入口是
        #   vec 0x1B → 0x00080BD4，vec 0x20 → 0x00080C88
        # （48 个向量全量注入见 results/frbox/isr-injection.txt，39/48 正确 reti）。
        # 这里只改注释、不动 bind() 的实参，A/B 两段 43,446 / 191,520 步基线不变。
        self.icu.bind(0x1B, 0x1B, 8, "串口，实测（B 段 ISR 0x0012FDB4）")
        self.icu.bind(0x20, 0x20, 8, "EXT9，实测（B 段 ISR 0x0012FE54）")
        self.serial.irq_line = 0x1B
        # F1：串口中断线接进 ICU 的线绑定表（0x1B → vec 0x1B 已 bind）。
        # timer 无实证绑定：irq_line=None、irq 保持 None，欠载时静默 no-op。
        self.serial.irq = self.icu.raise_line
        self.timer.irq_line = None

    # ------------------------------------------------------------------ 复位
    def reset(self):
        self.cpu = Fr(self.bus, TABLE)
        c = self.cpu
        c.dr[0] = self.tbr
        c.dr[2] = self.ssp
        c.r[15] = self.ssp
        c.s = 0
        c.i = 0
        c.ilm = 0x1F                 # 复位默认屏蔽全部中断，等固件自己放开
        if self.itron is not None:
            c.svc_hook = self.itron
        if self.kernel is not None:      # 后挂的生效；load()/reset() 之后要保住
            c.svc_hook = self.kernel
        if self.int_hook is not None:    # 被动观察钩子同样不能在换 CPU 后丢
            c.int_hook = self.int_hook
        if self.cov is not None:         # 覆盖率缓冲区换 CPU 后要重绑
            self.cov.bind(c)
        for d in self.devices:
            d.reset()
        self.icu.reset()
        self.step_count = 0
        self.spin = None
        self.fault = None
        self.blocked = None
        self.exited = None
        self.task_boot = None
        self._spin_base = None
        self._spin_count = 0
        self.spin_breaker.reset()
        # F15：手动挂接的 mailbox/callback/isr2b 不在 devices 里，复位时单独清
        # 它们的运行态（配置字段保留）；未挂接时无影响。
        if self.msg is not None:
            self.msg.reset()
        if self.cb is not None:
            self.cb.reset()
        if self.isr2b is not None:
            self.isr2b.reset()
        # F14：复位清总线审计计数与全部 RAM 内容（与新建机器口径一致），
        # 随后重放 poke，再指向新 CPU。
        self.bus.reset_audit()
        for r in self.bus.regions:
            if r.kind == "ram":
                r.buf[:] = bytes(len(r.buf))
        self.entry = self.vector(0x00)
        c.pc = self.entry
        for a, s, v in self.pokes:
            self.bus.wr(a, s, v)
        return c

    def poke(self, addr, size, val):
        """往总线写一个值：可打未建模寄存器的影子存储，也可打真实设备寄存器"""
        self.pokes.append((addr, size, val))
        self.bus.wr(addr, size, val)
        return self

    # ------------------------------------------------------------------ 固件
    def load(self, path=None):
        path = path or self.default_firmware
        if not path or not os.path.exists(path):
            raise FileNotFoundError(f"固件不存在：{path}")
        data = open(path, "rb").read()
        self.fw_path = path
        payload, crc = data[:-2], int.from_bytes(data[-2:], "big")
        calc = crc16_xmodem(payload)
        self.fw_crc_read, self.fw_crc_calc = crc, calc
        self.fw_crc_ok = crc == calc
        if not self.fw_crc_ok:
            self.trace.log("guest", f"CRC16 不符：文件 0x{crc:04X} / 计算 0x{calc:04X}")
        self.bus.load_rom(self.rom_base, data)
        self._map_extra_rom()          # load_rom 会清掉全部 ROM 区,extra_rom 重挂
        if self.hw_counter is not None:
            # 设备在 __init__ 的 _build() 里就建好了；允许调用方在 create()
            # 之后改 hw_counter_rate 再 load()（V24 速率标定就用这条路）。
            self.hw_counter.set_rate(self.hw_counter_rate)
        if len(data) != self.rom_size + 2 and len(data) != self.rom_size:
            self.trace.log("guest", f"镜像大小 {len(data)} 与机器配置 {self.rom_size + 2} 不符")
        self.reset()
        return self

    def attach_itron(self, seg=None):
        """挂上表驱动 μITRON 层：INT #0x40 当成立即返回的服务调用"""
        from fr_itron import ItronStub
        seg = seg or ("A" if self.name.endswith("a") else "B")
        self.itron = ItronStub(seg=seg, verbose=False)
        self.cpu.svc_hook = self.itron
        return self.itron

    # ------------------------------------------------------- μITRON 半主机
    def attach_flow(self, force=False):
        """挂服务调用流水记录器（frbox.flow），返回它本身。幂等。"""
        if self.flow is not None and not force:
            return self.flow
        from .flow import Flow
        self.flow = Flow(self)
        return self.flow

    def attach_int_hook(self, fn):
        """挂一个被动观察 `int #0x40` 的钩子（不拦截执行）。

        与 `attach_kernel` / `attach_itron` 的区别是**不改语义**：钩子看一眼就放行，
        `int` 照原样走真向量表。V12 用它记录「谁在第几步、用哪些参数调了哪个服务」，
        从而在不挂内核的情况下读出固件自己的任务在等什么。
        """
        self.int_hook = fn
        if self.cpu is not None:
            self.cpu.int_hook = fn
        return fn

    def attach_kernel(self, nflags=17, auto_event=False):
        """挂上会阻塞的 μITRON 半主机（事件标志 + 睡眠/退出）。

        与 attach_itron 的区别：attach_itron 查询的是固件里的服务表、
        所有服务都「立刻成功」；attach_kernel 会真的把任务停住。
        两者互斥，后挂的生效。
        """
        from .itron import ItronKernel
        self.kernel = ItronKernel(nflags=nflags, trace=self.trace, machine=self,
                                  auto_event=auto_event)
        self.cpu.svc_hook = self.kernel
        self.blocked = None
        return self.kernel

    def flag_set(self, fid, bits):
        """外部事件注入：等价于硬件把事件标志某几位置 1"""
        if self.kernel is None:
            self.attach_kernel()
        v = self.kernel.flag_set(fid, bits)
        return v

    def flag_clear(self, fid, bits=None):
        if self.kernel is None:
            self.attach_kernel()
        return self.kernel.flag_clr(fid, 0xFFFFFFFF if bits is None else bits)

    def resume(self):
        """从被阻塞的那条 int 指令重新执行（标志应已满足）"""
        if self.kernel is None or self.blocked is None:
            return None
        rec = self.kernel.resume(self.cpu)
        self.blocked = None
        return rec

    # ------------------------------------------------------------------ 运行
    def on_irq(self, vec, level):
        if self.cpu is not None:
            self.cpu.request_irq(vec, level)

    def vector(self, n):
        return self.bus.rd(self.tbr + (255 - (n & 0xFF)) * 4, 4)

    # ------------------------------------------------------------ 中断表
    def _stub_slots(self, addr, n=18):
        """扫一个 ISR stub 的前 n 条指令，取出它自己写死的回调槽地址。

        A 段的 39 个真 ISR 是同一个模板（V8 实测）：

            stm0 #0xFF / stm1 #0x0C     ; 存 r0–r7 + r12,r13
            st r4,@-r15 / st r5,@-r15 / st r1,@-r15
            ldi:20 0x0003F0xx, r4       ; ← 本 stub 的回调槽，编译器按 stub 顺序分配
            ld @r4, r0
            cmp r0,#0 ; beq 用默认
            call @r0                    ; 有回调就进应用区
            ldi:20 0x00081336, r12      ; 槽空则调纯 ret
            call @r12
            reti

        所以槽地址不是向量的线性函数，必须从代码里读出来。
        """
        if not self.slot_bank:
            return []
        lo, hi = self.slot_bank
        out = []
        data = self.fetch_bytes(addr, 6 * n)
        off = 0
        for _ in range(n):
            ins = TABLE.decode(data, off)
            if ins is None:
                break
            mnem, _base, vals, size, _w = ins
            if mnem.startswith("ldi"):
                for v in vals.values():
                    if isinstance(v, int) and lo <= v < hi and v % 4 == 0:
                        out.append(v)
            off += size
        return out

    def irq_table(self, vecs=None):
        """解析向量表：vec / ICR 原始值 / 级别 / ISR 目标 / 回调槽 / 当前回调。"""
        vecs = range(0x10, 0x40) if vecs is None else vecs
        rows = []
        for v in vecs:
            isr = self.vector(v)
            icr = self.bus.rd(self.icr_base + (v - 0x10), 1)
            slots = self._stub_slots(isr) if isr > 0x1000 else []
            cbs = [self.bus.rd(s, 4) for s in slots]
            if self.fallback_vec is not None and isr == self.fallback_vec:
                kind = "unused"
            elif slots:
                kind = "stub"
            else:
                kind = "special"
            rows.append({"vec": v, "icr": icr, "level": icr & 0x1F, "isr": isr,
                         "slots": slots, "callbacks": cbs, "kind": kind})
        return rows

    def irq_level(self, vec):
        """读固件自己写进 ICR 的级别（低 5 位）；0 = 还没配置。

        A 段实测：init 阶段把 48 个 ICR 全写了一遍，级别落在 0x12–0x1F，
        同时 stilm 到 0x10。按「数值大 = 优先级高」的模型，这批全部可受理；
        若按相反约定则一条都不该响 —— 固件自己的取值就是这条模型的旁证。
        """
        # V97：ICR 只有 48 个（vec 0x10-0x3F），与 irq_table() 的 (v-0x10) 同口径。
        # 原实现 (vec-0x10)&0x3F 对 vec<0x10 负索引回绕到 0x30-0x3F，读到别的向量 ICR。
        if not (0x10 <= vec <= 0x3F):
            return 0
        return self.bus.rd(self.icr_base + (vec - 0x10), 1) & 0x1F

    def raise_irq(self, vec, level=None):
        """按 ICR 里的级别请求一条中断；返回实际使用的级别。"""
        lvl = self.irq_level(vec) if level is None else (level & 0x1F)
        if not lvl:
            lvl = 0x1F                   # ICR 还没配置时给最高级，便于实验
        self.icu.raise_vec(vec, lvl)
        return lvl

    def irq_return(self, vec, max_steps=20000, home=None, level=None):
        """注入一条中断并跑到 reti 回原位，返回观测记录。

        判据（与 exp_allisr.py 的 48 向量验证一致）：回到注入时的 PC 且 r15 复原。
        """
        c = self.cpu
        home = c.pc if home is None else home
        sp0 = c.r[15]
        isr = self.vector(vec)
        lvl = self.raise_irq(vec, level)
        pcs = []
        back = None
        for i in range(max_steps):
            if c.halted:
                break
            c.step()
            self.step_count += 1
            pcs.append(c.pc)
            if c.pc == home and i > 0:
                back = i
                break
        return {"vec": vec, "level": lvl, "isr": isr, "home": home,
                "steps": len(pcs), "back": back, "sp_restored": c.r[15] == sp0,
                "pcs": pcs, "halted": c.halted}

    def exec_region(self, pc):
        """PC 落在哪个可执行区；None = 不可取指（ROM 之外、或落进 IO 直接页）。"""
        r = self.bus.find(pc)
        if r is None or r.kind not in ("rom", "ram"):
            return None
        return r

    def run(self, max_steps=100000, stop_pcs=(), spin_guard=True, fault_guard=True):
        c = self.cpu
        stop = set(stop_pcs)
        done = 0
        for _ in range(max_steps):
            if c.halted:
                break
            if self.blocked is not None:
                break
            if stop and c.pc in stop:
                break
            pc0 = c.pc
            if fault_guard and self.exec_region(pc0) is None:
                self.fault = (pc0, "取指落在不可执行区")
                if self.trace is not None:
                    self.trace.log("guest", f"故障：PC=0x{pc0:08X} 不是可执行地址")
                break
            if self.trace.has("in_asm"):
                self._log_asm(pc0)
            if spin_guard:
                if self._spin_base is None or abs(pc0 - self._spin_base) > self.spin_window:
                    self._spin_base, self._spin_count = pc0, 1
                else:
                    self._spin_count += 1
                    limit = (self.spin_breaker.threshold if self.autospin_enabled
                             else self.spin_limit)
                    if self._spin_count >= limit:
                        broke = (self.autospin_enabled
                                 and self.spin_breaker.break_spin(pc0))
                        if not broke:
                            self.spin = (self._spin_base, self._spin_count)
                            if self.trace is not None:
                                self.trace.log("exec", f"检测到自旋：0x{pc0:08X} 附近连续执行 "
                                                       f"{self._spin_count} 步未离开")
                            break
                        self._spin_base, self._spin_count = pc0, 1
            c.step()
            self.step_count += 1
            done += 1
            if self.cycles_per_tick and self.step_count % self.cycles_per_tick == 0:
                for d in self.devices:
                    d.tick(self.cycles_per_tick)
        return done

    def step(self, n=1):
        c = self.cpu
        for _ in range(n):
            if c.halted:
                break
            pc0 = c.pc
            if self.trace.has("in_asm"):
                self._log_asm(pc0)
            c.step()
            self.step_count += 1
            if self.cycles_per_tick and self.step_count % self.cycles_per_tick == 0:
                for d in self.devices:
                    d.tick(self.cycles_per_tick)

    # ------------------------------------------------------------ 任务启动



# ---------------------------------------------------------------------- 机器
@register
class D300A(Machine):
    name = "d300-a"
    desc = "D300 A 段（IO 协处理，512KB 固件）"
    rom_base = 0x00080000
    rom_size = 0x00080000
    ram_base = 0x00001000
    ram_size = 0x0007F000
    tbr = 0x000FFC00
    ssp = 0x0007F000
    default_firmware = os.path.join(FW_DIR, "A3000111.bin")
    cycles_per_tick = 256
    slot_bank = (0x0003F018, 0x0003F0E8)   # A 段回调槽区，实测 0x3F018–0x3F0E4
    fallback_vec = 0x000FE250              # 8 个未用向量 → 兜底桩 → 0x81338 bra -1


@register
class D300B(Machine):
    name = "d300-b"
    desc = "D300 B 段（主控，7MB 固件）"
    rom_base = 0x00040000
    rom_size = 0x00700000
    ram_base = 0x00001000
    ram_size = 0x0003F000
    tbr = 0x000EFC00
    ssp = 0x0003F000
    default_firmware = os.path.join(FW_DIR, "B3000111.bin")
    cycles_per_tick = 256
    # 0x50000000 三通道位串行控制块（V45）：固件在这里做了 80 笔写、58 次读，
    # 全是「软件打时钟」的位串行 —— bit5 时钟 / bit3 数据 / bit6-7 状态，
    # 三组基址 0x100/0x200/0x300。V44 之前这一整段「未映射 ⇒ 读恒 0」。
    # 建模后：+04/+06/+07/+09/+0A 如实回读，+05 只回状态位（默认 0 = 空闲，
    # 与未映射等价），并把每次 16 时钟的载荷解出来。+01 的 bit0 也是一位状态位：
    # 固件 `btstl` 测它、置起就 `bandl` 清掉（一次性的检测，不是轮询循环）——
    # 置 1 只会多走一条指令，让 boot 从 191,520 步变成 191,521 步到空闲，路径不变。
    ctrl50_base = 0x50000000
    # 0x40000000 窗口（V46）：1650 笔写 / 4 次读。拆开是「寄存器实例
    # （0x40040000 / 0x40040800 / 0x40040900，值 0x280/0x1E0/0x140 这类时序参数；
    # 另有 0x4000D000 / 0x401C0000 各 2 笔）
    # + 一个必须可读的 16 位寄存器 +0xF8（两次读-改-写叠出 0x3B3B / 0x1D1D）
    # + 批量下载口 +0x10200（6 张 16 位曲线表、1541 项 = 3082 字节，逐字节来自 ROM）」。
    # 建模后：写进去的值能读回、RMW 叠得对、下载口字节留档；读侧口径不变（没人读结果）。
    ctrl40_base = 0x40000000
    # 0x60000000 / 0x61000000 双通道控制器（V46）：16 笔写 / 5 次读，两个通道跑
    # 同一段代码（0x1A36BC 初始化、0x1A36DA 查状态）。+0x100 的 **bit2–3 是状态
    # 字段**（`lsl2 #12` + `lsr2 #14` 取出来、`cmp #3`），调用点 0x15CB76 拿返回值
    # 做 cmp/bne —— 这是 V45 之后**唯一还会影响控制流的未映射读**。
    # 基址来自 0x8400 描述符表（任务 2 在开机装配里填）。
    dual60_bases = (0x60000000, 0x61000000)
    # 依据（V43 把「未映射访问审计」从头做了一遍，见 results/frbox/bpool.txt）：
    #   * 写入 0x9F58C000 起 1307 次、0x9F5AA000–0x9F5AF000 五页共 5120 次（步长 4）
    #   * 早先静态分析里串口 ISR 读 0x9F58DA86、EXT9 ISR 读 0x9F58DA85
    #   * **0x9F69xxxx 整段是固件自己的数据结构**：缓冲区池头 0x9F69CE98 /
    #     0x9F69CEB4 / 0x9F69CEE4 / 0x9F69CEFC，三个 8.6KB 节点 0x9F696844 /
    #     0x9F698A60 / 0x9F69AC7C。V41/V42 那 11 次「取缓冲区返回 0」就是
    #     因为这段没映射（写被丢、读恒 0）—— 真因见 KNOWN_ISSUES #171。
    #   * 按 64KB 分桶实测（V43，同一份固件跑 70 万步）：用到 0x9F58–0x9F6C
    #     与 0x9F77–0x9F7E 两簇，上界 0x9F7Dxxx。
    # 所以 ram-sdram 必须一直铺到任务栈区（0x9F800000）为止 —— 1MB 会在
    # 0x9F680000 截断，正好把池切在外面。给 2.5MB（0x9F580000+0x00280000）。
    #
    # V44 补的第二块（**在 ram-sdram 下面**）：0x9F550000 + 0x30000。
    #   * 0x9F553620–0x9F5A0CDC 是固件的**双向链表节点区** —— 3003 个节点，
    #     每个 0x14（20）字节，三条链（头 0x9F5A0CC0/CC8/CD0）各 1001 个。
    #     建链的循环在 0x19ACF2：`ldi:20 #0x3E8`（1000 次）、步长 `add r8,#0x14`。
    #   * V42/V43 一直只给到 0x9F580000，这一整段**在断口之下、没人建过
    #     存储器** —— 固件建链时那 6,000 笔写全被丢弃、读恒返回 0，
    #     链表是断的（同一个病根，见 KNOWN_ISSUES #171 / #174）。
    #   * 补上后：未映射写 7,933 → 1,933、未映射读 3,012 → 12，
    #     三条链各数出 1001 个节点，双向一致性 1001/1001 配对。
    #     剩下的 1,933 笔全在外设窗口（0x40/0x6F/0x50/0x60/0x61/0x5C0020xx），
    #     那些该做设备模型、不该用 RAM 铺。
    extra_ram = [(0x9F580000, 0x00280000, "ram-sdram"),
                 # 显示/OSD 缓冲区（framebuffer）：0x9F370000–0x9F54FFFF。
                 # 绘制例程 0x1629E4 写 0x9F3E2B20(0x4B000)/0x9F42DB20(0x12C00)/
                 # 0x9F440720；0x1F 区另引用 0x9F372320/0x9F3BD320。F2 已补
                 # 成 ram-vram（与 QEMU 侧 nikon_d300.c 同步，长度 0x1E0000）。
                 (0x9F370000, 0x001E0000, "ram-vram"),
                 # 链表节点区（V44 实测定性）：0x9F550000–0x9F57FFFF。
                 # 固件在 0x19ACF2 循环建 1000 个 20 字节节点、三条链各一条，
                 # 节点区首尾相接正好 3003 × 0x14 = 0x9EBC 字节，
                 # 从 0x9F553620 排到 0x9F5A0CDC。上界取到 ram-sdram 起点，
                 # 让两块 RAM 连续不重叠。
                 (0x9F550000, 0x00030000, "ram-nodes"),
                 # 0x68000xxx 窗口（V22 实测定性）：REALOS 的内核对象区 ——
                 # TCB 链表（0x6800013C 起步长 0x2C）+ 当前任务用户栈
                 # （空闲任务栈 0x68000B98）。派发序列读 [TCB+0x18]（下一任务
                 # 保存的用户栈指针）；未映射时读回 0 → USP=0 → 派发链塌掉。
                 # 按 64KB 建。V25 扩到 128KB：任务 4（入口 0x126454）在
                 # 0x1A4F9A 把 ROM 0x25F534 起的一段表拷到 0x68010000，
                 # 实测写到 0x6801DE84（14242 次 4 字节写）—— 64KB 时全被吞。
                 (0x68000000, 0x00020000, "ram-kernel"),
                 # 任务用户栈区（V22 实测定性）：任务表 28 条的栈顶全在
                 # 0x9F8002A4–0x9F8222A4。之前只给了 0x9F58xxxx 那 1MB，
                 # 任务栈的写入全被吞、读回全 0 —— sys_sta_tsk「成功」但帧
                 # 落不了地、派发读回 0 就跳 0。按 256KB 建，覆盖最高栈顶
                 # 0x9F8222A4 之下的全部区域（栈向下生长，不会越出上界）。
                 (0x9F800000, 0x00040000, "ram-taskstack")]
    # ROM 之外的擦除态 flash（V23 实测定性）：任务 2 的开机装配会扫
    # 0x740000（指针表 0x1C2A98[0]）和 0x750000（[1]）两块半字表 ——
    # 0xAA55=记录头、0xFFFF=终止符。我们的 7MB 镜像正好到 0x740000 截止
    # （尾部 FFFF 填充 + CRC），这两块是镜像没提取到的标定/参数区。按
    # 擦除态（全 0xFF）建模：扫描立刻命中终止符干净退出 —— 「无记录」
    # 也是合法的机器状态。
    extra_rom = [(0x740000, 0x00100000, "flash-erased")]
    # 0x5C003000 硬件定时器（V23）：+0x30 周期 0x813、+0x38 控制域
    # （0x120C8E 初始化写入）、+0x34 自由运行计数器（0x125A0A 的
    # 「读两次等走字」循环在等它）。
    hw_counter_base = 0x5C003000
    # B↔EXPEED 位串行（V28 建模）：0x70000002 = CS(bit2)、0x7000000A = CLK(bit1)
    # /DATA(bit2)。整场固件只碰这两个偏移（实测写入 8 + 242 次）。
    # 之前未映射 → 读回恒 0 → 主机采样到的数据位永远是 0。
    expeed_base = 0x70000000
    # 0x68000xxx 窗口（V22 实测定性）：boot 期间固件往 0x68000000–0x6800B984
    # 写了 3746 次；REALOS 把 TCB 链表和任务用户栈都放在这里 ——
    #   * TCB@0x6800060C：+0x00 自指链、+0x10 优先级、+0x18 保存的用户栈指针
    #     （0x4152A 写入 0x68000B98）、+0x24 任务表回指 0x54F10
    #   * 派发序列与 A 段 0xFE4E6 逐字相同：r14=[0x54F10]（下一任务 TCB）→
    #     [0x68000000]=r14 → r0=[TCB+0x18] → mov r0,USP → orccr #0x20 切用户栈 →
    #     r0=[USP]（任务入口）→ 压系统栈 → ldm 恢复 → retI 进任务。
    # 之前未映射时 [TCB+0x18] 读回 0 → USP=0 → 整条链塌了。
    # 按 64KB 建（覆盖全部观测写入 0x68000000–0x6800B984）。
    known_windows = [
        (0x50000000, "外设窗口：复位代码向 0x50000000 写 1，随后读 0x50000001/0x50000008"),
        (0x4000D000, "外设窗口：写 0x4000D210/0x4000D240/0x4000D310…（0x0/0x8 交替，像通道使能）"),
        (0x40000000, "别名窗口：0x4002xxxx–0x401Fxxxx 之间有约 70 次散写，写进去不报错、读回不影响流程"),
        (0x9F800000, "零星 4 次写，未建模"),
    ]


def machine_names():
    return sorted(MACHINES)


def create(name, **kw):
    key = name.lower().replace("_", "-")
    if key not in MACHINES:
        raise KeyError(f"没有机器 {name}，可选：{', '.join(machine_names())}")
    return MACHINES[key](**kw)
