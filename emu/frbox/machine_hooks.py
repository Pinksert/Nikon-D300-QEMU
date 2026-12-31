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



def _fw_dir():
    """固件目录：环境变量 FRBOX_FW_DIR → 仓库 data/ → 仓库同级 D300Update/。

    这个顺序是刻意定的：仓库里带 `data/A3000111.bin` 时 clone 下来就能跑，
    不用任何设置；想用别处的解包产物时再指 `FRBOX_FW_DIR`。
    """
    env = os.environ.get("FRBOX_FW_DIR")
    if env and os.path.isdir(env):
        return env
    # 往上找三层就够了：无论 frbox 落在 emu/frbox 还是直接在工作区根下，
    # 只要某一层同时没有 data/ 和 D300Update/，就继续往上一层。
    here = os.path.dirname(os.path.abspath(__file__))
    for _ in range(5):
        up2 = os.path.dirname(here)
        if up2 == here:
            break
        for cand in (os.path.join(up2, "data"),           # 仓库自带的 data/
                     os.path.join(up2, "D300Update")):    # 解包产物直接放仓库里
            if os.path.isdir(cand):
                return cand
        here = up2
    return os.path.join(up2, "data")


def crc16_xmodem(data):
    crc = 0
    for b in data:
        crc ^= b << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return crc


class MachineHooksMixin:
    """Machine 的内核钩子、任务/反汇编与诊断方法集合（自 machine.py 拆分）。"""

    def enable_xfer(self):
        """打开 0x0AF/0x174/0x524 的「启动位→完成位」建模（见 dev_xfer.py）。

        默认关闭是为了保住 V2–V9 的基线：那三处忙等在真机上会结束，在我们原来的
        模型里永远不会 —— 「卡住」本身就是那些实验要观察的现象。
        """
        if self.xfer is not None:
            return self.xfer
        self.xfer = attach_xfer(self)
        self.xfer.trace = self.trace
        self.devices.append(self.xfer)
        return self.xfer

    def enable_events(self, **kw):
        """挂「完成位 + 中断」事件源（见 dev_evt.py）。默认关闭以保住旧基线。"""
        if self.event is not None:
            return self.event
        from .dev_evt import attach as attach_evt
        self.event = attach_evt(self, **kw)
        self.event.trace = self.trace
        return self.event

    def enable_bits(self, **kw):
        """挂「事件位图 + 中断」源（见 dev_bits.py，V14）。

        V13 的 `enable_events` 只管一个状态位（0x80/bit3）；这一路管的是软件位图
        `0x41A56` —— 五个回调槽里有三个靠它判定「有没有事件」。位图位要**成组**
        置（bit4+bit8）才推得动 vec 0x19 那条链，参见 probe/exp_evt_matrix.py。
        """
        from .dev_bits import attach as attach_bits
        dev = attach_bits(self, **kw)
        dev.trace = self.trace
        return dev

    def enable_msgs(self, **kw):
        """挂一个信箱源（见 mailbox.py，V17）。

        与 `enable_bits` / `enable_events` 的区别是：那两条都是**伪造状态位**再打中断，
        这一条是**借固件自己的内核**执行一次 `snd_msg` —— 消息挂链、等待方唤醒
        全由固件代码完成，我们只当一个「外部来了一条消息」的设备。

        A 段 1.11 只有一个信箱（id 1 ↔ 控制块 0x466E4），全段唯一的 `rcv_msg`
        在 0x0A6324（任务 5）。投递入口是 `Machine.msg.send()`。
        """
        from .mailbox import attach as attach_msg
        return attach_msg(self, **kw)

    def enable_callbacks(self):
        """挂上两个回调槽（见 callback.py，V18）。

        A 段有一对「登记—倒计时—派发」链：全局单槽存一个代码指针 + 一个倒计时，
        每 tick 计数减 1，减到 0 才 `call [槽]`。两套槽的派发器分别在 0x8223A /
        0x822CE，唯一的引用点都在 `0x80588` 那张位分派表里。

        ⚠️ V19 更正：`0x80588` **不是主循环**，它是 INT 0x2B 的处理函数
        （见 isr2b.py）。它静态上没有 `call` 引用是对的 —— 它不是被调用的，
        是被中断进来的。要让它跑，用 `Machine.enable_isr2b()`，而不是 `cb.tick()`：
        后者是「手动替它转一圈」，前者是「把那根中断线接上」。
        """
        from .callback import attach as attach_cb
        return attach_cb(self)

    def enable_isr2b(self):
        """接上 INT 0x2B（见 isr2b.py，V19）。

        `0x80588` = 向量表第 0xD4 项 → INT 0x2B。它是 A 段的位分派器：逐位测
        `0x3F402`–`0x3F40F` 这 14 个待办标志字节，命中就调对应处理函数。
        接上之后两个回调槽会自己往前走，不用再手动 tick。
        """
        from .isr2b import attach as attach_irq
        return attach_irq(self)

    def enable_auto_irq2b(self, period=1024):
        """给 INT 0x2B 配一个周期时钟（见 dev_irq2b.py，V21）。

        V19/V20 的 `--irq2b N` 是手动一次一次拉线；这一层把线挂到设备时基上，
        `m.run()` / `fast N` 里中断自己来 —— 包括在任务代码里、内核里被拉起来。
        周期是模型参数（真机频率未知，V20 已声明），实验里做频率扫描用。
        同一向量已有待决请求时时钟会合并，不会把 cpu.irq_pending 灌满。
        """
        if self.irq2b_clock is not None:
            return self.irq2b_clock
        if self.isr2b is None:
            self.enable_isr2b()
        from .dev_irq2b import attach as attach_clk
        dev = attach_clk(self, period=period)
        dev.trace = self.trace
        return dev

    def enable_auto_tick18(self, period=1024):
        """给 INT 0x18 配一个周期时钟（见 dev_tick18.py，V54）。

        这是 V54 实证定位到的内核系统节拍向量：向量表槽 0x000EFF9C → ISR
        0x04046E → `0x04047C ldi:32 #0x040A44` / `0x040482 call r12`，
        内核 tick 处理自己递增 0x68000110 并递减延时队列。本方法只补
        「硬件周期性拉线」，不碰内核数据结构（与 btick 反事实补全严格区分）。

        ⚠️ 周期是模型参数，真机频率/器件身份未证（KI#191）。默认不启用。
        """
        if self.tick18_clock is not None:
            return self.tick18_clock
        from .dev_tick18 import attach as attach_clk
        return attach_clk(self, period=period)

    def enable_cov(self, label=""):
        """打开覆盖率记录（见 cover.py，V15）。reset() 之后仍然有效。"""
        from .cover import attach as attach_cov
        cov = attach_cov(self, label)
        self.cov = cov
        return cov

    def call_function(self, entry, r4=0, r5=0, r6=0, r7=0, max_steps=100000,
                      ret_pc=None, restore=True):
        """像 `call` 那样把 `entry` 当普通子程序跑一遍，回来时把寄存器复原（V18）。

        跟 `realos.kernel_call` 是同一套思路，区别只有一个：

        * `kernel_call` 走 `eit(0x40)` → 陷阱入口 → 内核分发表（**系统调用**）；
        * `call_function` 直接设 RP 跳进去（**普通子程序**），不经过内核。

        FR 的返回地址放在专用寄存器 RP（dr[1]）里、不压栈（见 fr_emu 的 call 实现），
        所以这里只要把 RP 设成停机桩 `ret_pc`，跑完再复原全部寄存器即可。

        ⚠️ 三条边界：
          ① 这是「替固件调用一个函数」，不是「固件自己跑到这里」——
             调进来的函数看到的是当前任务的栈和寄存器现场，报告里不能写成
             「相机执行了这个回调」；
          ② `entry` 若是 `call r0` 这类间接调用的目标，调用方必须先确认指针非 0，
             否则会跳到 0 地址跑飞；
          ③ 默认 `restore=True` 复原现场，好让探针能连续调多个入口做对照。

        返回 `{"steps":…, "ret":…, "halted":…, "pc":…}`。
        """
        c = self.cpu
        safe = ret_pc if ret_pc is not None else 0x00081338   # `bra -1` 停机桩
        saved = (list(c.r), list(c.dr), c.ps, c.pc, c.delay, c.halted)
        c.r[4], c.r[5], c.r[6], c.r[7] = r4, r5, r6, r7
        c.dr[1] = safe
        c.pc = entry & 0xFFFFFFFF
        c.halted = False
        n = 0
        while n < max_steps and not c.halted:
            c.step()
            n += 1
            self.step_count += 1
            if c.pc == safe and n > 1:
                break
        out = {"steps": n, "ret": c.dr[1], "halted": c.halted,
               "pc": c.pc, "r0": c.r[0]}
        if restore:
            c.r[:], c.dr[:], c.ps, c.pc, c.delay, c.halted = saved
        return out

    def enable_dispatch(self):
        """打开直接页 0x44 的「请求调度」建模（见 dev_dispatch.py）。

        默认关闭同样是保住旧基线：不开它时，内核把任务挂进等待队列之后
        调度器永远不会被叫醒，任务就这么继续跑下去 —— V2–V10 观察到的
        「没有任务切换」正是这个现象。
        """
        if self.dispatch is not None:
            return self.dispatch
        self.dispatch = attach_dispatch(self)
        self.dispatch.trace = self.trace
        self.devices.append(self.dispatch)
        if self.prio is None:
            self.prio = attach_prio(self)
            self.prio.trace = self.trace
            self.devices.append(self.prio)
        return self.dispatch

    def boot_realos(self, task_id=1, max_steps=600000):
        """让固件自己的 REALOS 调度 `task_id` 号任务（V10）。

        与 `boot_task` 的区别是本质性的：`boot_task` 是**绕过调度器**手工造上下文，
        这里是把固件从复位一路跑到它自己的派发点，只在派发那一条指令前改一个寄存器。
        上下文、TCB、系统调用全部由固件完成。

        前提：不要挂 `attach_kernel()` / `attach_itron()` —— 那两条会截住 `int #0x40`，
        真内核就进不去了。
        """
        from .realos import prepare
        self.enable_xfer()
        self.enable_dispatch()
        if self.kernel is not None or self.itron is not None:
            self.trace.log("exec", "boot_realos：已挂 μITRON 钩子，先摘掉再跑真内核")
            self.kernel = None
            self.itron = None
            self.cpu.svc_hook = None
        return prepare(self, task_id, max_steps=max_steps)

    def boot_task(self, entry, sp=None, arg=0, stop_pc=None, max_steps=400000,
                  rp=None, from_table=False):
        """手工启动一个任务：跳过 REALOS 调度器，直接构造初始上下文跳进去。

        背景（V7）：A 段复位链第三跳 0x804FA 是纯 `ret`（1.02/1.03/1.10/1.11
        四版一致），main 的第二条 call 0x80520 也是纯 `ret` —— 内核对象建好、
        状态 0、从未 sta_tsk。所以正常启动一定在 main 返回后 reti 弹 PC=0。

        entry  任务函数入口（A 段任务 1 = 0x0008133A）
        sp     初始栈指针。V9 起推荐 ``sp=None`` + ``from_table=True``：栈顶从
               任务表里取（任务 1 = 0x000462EC）。注意 0x0004616C 不是任务栈顶，
               它是任务表头部那个基准字段。但实测栈顶初值**不影响结局**（任务的
               压栈/弹栈是平衡的，栈顶只决定那 4 个字节的落点），见 KNOWN_ISSUES 29。
        arg    传进 r4 的参数（任务函数第一句通常是 mov r4,r8）
        stop_pc  先跑到这个 PC 再跳（默认 None = 不铺垫；A 段建议 0x00080506）
        rp     初始 RP —— **这是决定任务能否正常返回的那个参数**。任务收尾是
               `ld @r15+,rp; ret`，返回地址就是进函数时压进栈的这个 RP。
               None 则保持当前值，而当前值通常是引导阶段最后一次 call 留下的
               （实测 0x00080500），于是任务「返回」到一段不相干的代码里。
               A 段推荐 0x00081338（固件自带的 `bra -1` 停机占位）。
        """
        c = self.cpu
        if stop_pc is not None:
            self.run(max_steps=max_steps, stop_pcs={stop_pc}, spin_guard=False)
        if from_table:
            for rec in self.task_table():
                if rec["entry"] == entry:
                    sp = rec["sp"]
                    break
        if sp is not None:
            c.r[15] = sp
        if rp is not None:
            c.dr[1] = rp & 0xFFFFFFFF
        c.pc = entry
        c.r[4] = arg
        c.r[5] = 0
        c.halted = False
        self.blocked = None
        self.exited = None
        self.task_boot = (entry, c.r[15], arg)
        if self.trace.has("guest"):
            self.trace.log("guest", f"boot_task entry=0x{entry:08X} "
                                    f"sp=0x{c.r[15]:08X} arg=0x{arg:X} "
                                    f"rp=0x{c.dr[1]:08X}")
        return self.task_boot

    # REALOS 任务表：头部 16 字节 + 8 条 0x1C 字节的记录
    TASK_TABLE = 0x000FE000
    TASK_REC = 0x1C
    TASK_REC0 = 0x000FE010
    TASK_COUNT = 8

    def task_table(self):
        """解析 A 段任务表（0xFE000 头部 + 0xFE010 起 13 条 × 0x1C）

        头部：
          +0x00 任务数（8）—— 这是**用户任务数**，不是记录总数
          +0x04 0x0004616C  ← 不是任何任务的栈顶，见 boot_task 的说明
          +0x08 0xFFFFFFFF
          +0x0C 0x000C001C

        记录（每 0x1C 字节，实际 13 条，见 realos.records()）：
          +0x00 TCB 指针（相邻两条差 0x2C，即 TCB 大小）
          +0x04 任务号 << 16 | 属性（0x01 / 0x02 / 0x03 / 0x04 / 0x06 / 0x09）
          +0x08 保留（全 0）
          +0x0C 状态：0x80000000 = 已激活，0 = 未启动
          +0x10 入口地址
          +0x14 栈顶
          +0x18 保留（全 0）

        ⚠️ V9 及之前这里只解 8 条（信了表头那个数），于是任务 9–12 和空闲任务 0
        全被漏掉 —— "tsk_id 9/10 在任务表里找不到" 那个悬案就是这么来的。V10 起
        改由 `realos.records()` 统一解析，`index` 仍从 1 开始以保住既有输出格式。
        """
        from .realos import records
        if not hasattr(self, "bus"):
            return []
        out = []
        for r in records(self):
            d = dict(r)
            d["index"] = r["index"] + 1
            out.append(d)
        return out

    # ------------------------------------------------------------------ 视图
    def fetch_bytes(self, addr, n):
        r = self.bus.find(addr)
        if r is not None and r.kind in ("rom", "ram") and addr + n <= r.end:
            o = addr - r.base
            return bytes((r.data if r.kind == "rom" else r.buf)[o:o + n])
        return self.bus.rd(addr, n).to_bytes(n, "big")

    def disasm_at(self, addr, n=1):
        """在 monitor 里用：反汇编 n 条"""
        data = self.fetch_bytes(addr, 16 * n)
        out, off, a = [], 0, addr
        for _ in range(n):
            ins = TABLE.decode(data, off)
            if ins is None:
                out.append(f"0x{a:08X}: <无法解码>")
                break
            mnem, _base, vals, size, w = ins
            ops = ", ".join(f"{k}={v if not isinstance(v, int) else hex(v)}"
                            for k, v in vals.items())
            out.append(f"0x{a:08X}: {w:0{size * 2}X}  {mnem} {ops}".rstrip())
            a += size
            off += size
        return "\n".join(out)

    def _log_asm(self, pc):
        ins = TABLE.decode(self.fetch_bytes(pc, 10), 0)
        if ins is None:
            self.trace.log("in_asm", f"0x{pc:08X}: <无法解码>")
            return
        mnem, _base, vals, size, w = ins
        ops = ", ".join(f"{k}={v if not isinstance(v, int) else hex(v)}" for k, v in vals.items())
        self.trace.log("in_asm", f"0x{pc:08X}: {w:0{size * 2}X}  {mnem} {ops}")

    def info(self):
        c = self.cpu
        lines = [
            f"机器      {self.name}  —— {self.desc}",
            f"固件      {self.fw_path or '（未加载）'}"
            + (f"   CRC16 {'OK' if self.fw_crc_ok else 'BAD'}"
               f"（文件 0x{self.fw_crc_read:04X} / 计算 0x{self.fw_crc_calc:04X}）"
               if self.fw_crc_ok is not None else ""),
            f"复位入口  0x{self.entry:08X}   （向量 0x00 槽 = TBR+0x3FC = 0x{self.tbr + 0x3FC:08X}）",
            f"当前 PC   0x{c.pc:08X}   已执行 {self.step_count:,} 步",
            f"TBR       0x{self.tbr:08X}    SSP 0x{c.dr[2]:08X}   ILM {c.ilm}   I={c.i}",
        ]
        if c.halted:
            lines.append(f"已停机    {c.halt_reason}")
        if self.fault:
            pc, why = self.fault
            lines.append(f"故障      PC=0x{pc:08X}  {why}")
        if self.spin:
            base, cnt = self.spin
            lines.append(f"自旋      PC 在 0x{base:08X}±0x{self.spin_window:X} 内连续 {cnt:,} 步未离开")
        if self.spin_breaker.hits:
            lines.append(f"自旋消除  {self.spin_breaker.summary()}")
        if self.blocked is not None:
            from .itron import ItronKernel
            tag = "已退出" if self.exited is not None else "阻塞  "
            lines.append(f"{tag}    " + ItronKernel.describe(self.blocked)
                         + f"   @ PC=0x{self.blocked['pc']:08X}")
            if self.exited is None:
                lines.append("          用 flag set <id>=<bits> 注入外部事件，再 resume 继续")
        return "\n".join(lines)

    def diagnose(self):
        """一份「为什么跑不下去」的报告：内存树 + 未映射审计 + 外设审计 + 设备状态"""
        out = [self.info(), "", self.bus.mtree(), "", self.bus.audit(), "", self.bus.io_audit()]
        if self.known_windows:
            out.append("")
            out.append("已知但未建模的窗口（看过访问痕迹，语义不明）：")
            for base, note in self.known_windows:
                out.append(f"  0x{base:08X}  {note}")
        unknown = self.dp.unknown_reads
        if unknown:
            top = sorted(unknown.items(), key=lambda x: -x[1])[:10]
            out.append("")
            out.append(f"直接页未建模寄存器：{len(unknown)} 个 / {sum(unknown.values())} 次读")
            out.append("  " + "  ".join(f"0x{a:03X}×{c}" for a, c in top))
        if self.dp.unknown_writes:
            wr = {}
            for off, size, v in self.dp.unknown_writes:
                wr[off] = wr.get(off, 0) + 1
            top = sorted(wr.items(), key=lambda x: -x[1])[:10]
            out.append(f"直接页未建模写：{len(self.dp.unknown_writes)} 次")
            out.append("  " + "  ".join(f"0x{a:03X}×{c}" for a, c in top))
        out.append("")
        for d in self.devices:
            out.append("  " + d.info())
        if self.itron is not None:
            out.append("")
            out.append("μITRON 服务调用：")
            out.append(self.itron.report(12))
        return "\n".join(out)

    def stats(self):
        s = dict(self.bus.stats())
        s.update({
            "steps": self.step_count,
            "pc": self.cpu.pc,
            "halted": self.cpu.halted,
            "irq_taken": len(self.cpu.irq_log),
            "serial_tx": self.serial.tx_count,
            "timer_underflow": self.timer.underflows,
            "dp_unknown_read_addr": len(self.dp.unknown_reads),
            "dp_unknown_read_times": sum(self.dp.unknown_reads.values()),
            "dp_unknown_write_times": len(self.dp.unknown_writes),
            "spin_pc": f"0x{self.spin[0]:08X}" if self.spin else "-",
        })
        return s

    def _serial_tx(self, data):
        if self.serial_console:
            self.trace.out.write(data.decode("latin-1"))
            self.trace.out.flush()
