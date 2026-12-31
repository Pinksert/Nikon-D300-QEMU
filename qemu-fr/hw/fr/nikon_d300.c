/*
 * Nikon D300 板级模型（阶段 1：只做内存映射与固件装载）
 *
 * 地址事实来自 emu/frbox/machine.py:1-20 的模型表和 959-990 行的机器参数：
 *
 *   d300-a  ROM 0x00080000 起 512KB+2   RAM 0x00001000–0x0007FFFF
 *           TBR 0x000FFC00   SSP 0x0007F000
 *   d300-b  ROM 0x00040000 起 7MB       RAM 0x00001000–0x0003FFFF
 *           TBR 0x000EFC00   SSP 0x0003F000
 *           + 0x68000000 64KB 内核对象区（TCB 链 + 当前任务用户栈）
 *           + 0x9F800000 256KB 任务用户栈区（28 条任务栈顶在其内）
 *
 * ROM 区自阶段 3 起是**只读**的（memory_region_init_rom）：固件对它写入
 * 会落到 unassigned（-d guest_errors 能看到）。装载仍走 address_space_write_rom()，
 * 那条路径与本文件以外的 rom_reset() 是同一实现——对 is_ram 的区域直接
 * memcpy 到 ram_ptr，所以能写进只读 ROM，也保证 CPU 复位读向量时内容已就位
 * （rom_add_file_fixed 要等 qemu_devices_reset()，会晚于 fr_cpu_realize）。
 */

#include "qemu/osdep.h"
#include <glib/gstdio.h>
#include "qemu/log.h"
#include "qemu/error-report.h"   /* warn_report() / error_report() */
#include "qapi/error.h"
#include "hw/boards.h"
#include "hw/loader.h"
#include "hw/qdev-properties.h"
#include "exec/address-spaces.h"
#include "sysemu/reset.h"
#include "qemu/timer.h"

#include "d300_ui.h"
#include "d300_ser50.h"
#include "d300_ctr5c.h"
#include "d300_watch.h"
#include "d300_evt.h"
#include "d300_dev5c.h"
#include "d300_disp.h"
#include "d300_icr.h"
#include "d300_extint.h"
#include "d300_tbr.h"
#include "d300_uart_ore.h"
#include "d300_uart_tx.h"
#include "d300_uart_fmt.h"
#include "d300_uart_fcr.h"
#include "d300_uart_dualfifo.h"
#include "d300_uart_rxovf.h"
#include "d300_uart_txfifo_bind.h"
#include "d300_uart_smr.h"
#include "d300_uart_frii.h"
#include "d300_uart_rtx.h"
#include "d300_uart_wave.h"
#include "d300_uart_wavetiming.h"
#include "d300_uart_rxtiming.h"
#include "d300_uart_rxline.h"
#include "d300_uart_rxwave.h"
#include "d300_uart_scr.h"
#include "d300_uart_sync.h"
#include "d300_uart_sync_sck.h"
#include "d300_uart3_ipc.h"
#include "d300_uart3_frame.h"
#include "d300_uart3_rxgate.h"
#include "d300_rlt_csr.h"
#include "d300_rlt_uf.h"
#include "d300_itron_flg.h"
#include "d300_itron_abi.h"
#include "d300_dim.h"
#include "d300_done.h"
#include "d300_expeed.h"
#include "d300_iolog.h"
#include "d300_env.h"
#include "d300_dual60.h"
#include "d300_cf.h"
#include "d300_lcd.h"
#include "d300_flash.h"
#include "d300_fwpeer.h"
#include "d300_key.h"

/* NEED_CPU_H 由构建系统给出（meson 的 -DNEED_CPU_H），
 * 这里包含的是 target/fr/cpu.h（-I target/fr）。 */
#include "cpu.h"

#define FR_MMIO_BASE   0x00000000
#define FR_MMIO_SIZE   0x00001000
#define FR_RAM_BASE    0x00001000

#define D300A_ROM_BASE 0x00080000
#define D300A_ROM_SIZE 0x80002
#define D300A_RAM_SIZE 0x0007F000
#define D300A_TBR      0x000FFC00
#define D300A_SSP      0x0007F000

#define D300B_ROM_BASE 0x00040000
#define D300B_ROM_SIZE 0x00700000
/*
 * 实际芯片为 8MB（SST39VF6401B，CFI 0x27=0x17）：低 7MB 是固件区
 * （0x40000..0x740000），上 1MB 是记录区（0x740000..0x840000，
 * 0x1203CC/0x14E8F2/0x14FFB0 的记录落盘目标）。D300_FLASH=1 时 flash 模型
 * 按整颗 8MB 建立（同一命令状态机，读写擦跨两区一致）；默认不建模型时
 * 保持 7MB 只读 ROM + 上 1MB 擦除态只读区（与 Oracle 口径一致）。
 */
#define D300B_FLASH_FULL_SIZE 0x00800000
#define D300B_RAM_SIZE 0x0003F000
#define D300B_TBR      0x000EFC00
#define D300B_SSP      0x0003F000

/* 界面数据（阶段 3）：描述符表 70 条 × 16B + 文案池，都在固件 ROM 里 */
#define D300B_DESC_BASE 0x001BC020
#define D300B_POOL_BASE 0x003A7FC0
#define D300B_POOL_END  0x003AD000

/*
 * 镜像只到 0x00740000（7MB）。再往上是**擦除态 flash**：任务的装配过程会扫
 * 0x740000 / 0x750000 两块半字表（0xAA55 = 记录头、0xFFFF = 终止符）。
 * frbox 按"全 0xFF、只读"建模（machine.py:1056 的 extra_rom），QEMU 早先没建，
 * 这里读回 0x00 —— 实测在注入中断后的第 99 条 ldub 上暴露：r12 期望 0xFF
 * 实得 0x00，下游 r1/ps.c/ps.n 全跟着错。
 * D300_FLASH=1 时 0x740000..0x840000 由 d300_flash 的 8MB 可写模型覆盖
 * （同一芯片命令集），不再另建只读擦除态区。
 */
#define D300B_FLASH_BASE 0x00740000
#define D300B_FLASH_SIZE 0x00100000

#define D300B_KERN_BASE 0x68000000
/*
 * 128KB，不是 64KB（docs §63）：任务 4 的入口 0x126454 会在 0x1A4F9A 把 ROM
 * 0x25F534 起的 64KB 表拷到 0x68010000，实测写到 0x6801DE84 —— 64KB 时后半段
 * 全落进未映射区被吞掉。oracle 侧同样按 0x20000 建（frbox machine.py:1041 的
 * V25 记录），这里对齐。
 */
#define D300B_KERN_SIZE 0x00020000
#define D300B_USTK_BASE 0x9F800000
#define D300B_USTK_SIZE 0x00040000

/*
 * 0x9F580000 起 2.5MB SDRAM。上界 0x9F800000 正好接上 ustk 区。
 * 固件的 PTP 会话上下文（0x9F59EE68 那个权限门就在里面）、事件队列、
 * 描述符池全在这一块。oracle 侧建的是同一块（machine.py:1029 的
 * extra_ram "ram-sdram"），QEMU 早先漏了：所有写入落 unassigned 被丢弃、
 * 读回恒 0，于是「谁把门置位」这个问题在 QEMU 里根本观察不到。
 */
/*
 * 链表节点区（docs §64）：固件在 0x19ACF2 循环建 1000 个 20 字节节点、三条链，
 * 实测从 0x9F553620 排到 0x9F5A0CDC —— 起点在 SDRAM 下界（0x9F580000）**之前**，
 * 192KB 全落在未映射区里，写入被吞、读回 0。oracle 侧同样按 0x30000 建
 * （frbox machine.py 的 extra_ram "ram-nodes"）。
 */
#define D300B_NODES_BASE 0x9F550000
#define D300B_NODES_SIZE 0x00030000

/*
 * 0x9F370000 起 1.875MB 显示/OSD 缓冲区区（framebuffer）。
 *
 * 早先没建（`0x9F58` 以下只铺到 nodes 0x9F550000），因为 boot/等待窗口从没碰过
 * 这一带。2026-12-15 用 call-on-pc 从空闲点直接调 0x1FB472（ui_events.md §3.2）
 * 跑进了绘制例程 0x1629E4：它把像素写进三个 0x280 步长的缓冲区 ——
 *   0x9F3E2B20（0x4B000 = 640×480） / 0x9F42DB20（0x12C00 = 320×240）
 *   / 0x9F440720，另外 0x1F 区还引用 0x9F372320 / 0x9F3BD320。
 * 同一次运行用 `-d guest_errors` 数出 **100,102 笔**未映射访问落在
 * 0x9F3E2B20..0x9F44805C（其中 write4 46,747 / read4 46,748 / write1 6,607）——
 * 全部被 unassigned 丢弃，等于「CPU 画出来的帧缓冲被模型吞了」。
 * 按这些常量取整到 64KB：0x9F370000 + 0x1E0000，上界正好接 nodes 区的 0x9F550000。
 */
#define D300B_VRAM_BASE 0x9F370000
#define D300B_VRAM_SIZE 0x001E0000

#define D300B_SDRAM_BASE 0x9F580000
#define D300B_SDRAM_SIZE 0x00280000

/*
 * ---- boot stub（替身，**不是**原始 bootloader 字节）----
 *
 * 背景：0x00000000–0x0003FFFF 这段 boot 区拿不到（PTP 探测结论见
 * results/ptp/ptp_probe_report.md），所以 QEMU 现在是"跳过 boot、直接把 PC
 * 设成固件入口"。这样能跑，但复位路径是假的：TBR 一开始就是固件自己的
 * 0xEFC00，等于假设 boot 已经做完了一切。
 *
 * 这个 stub 把那段假设**显式化**：复位向量指向一段 16 字节的桩，它只做
 * 两件事 —— 把 TBR 设成固件期望的 0xEFC00，然后跳到 0x40000。它不是
 * 逆向结果，是我们自己写的替身；价值在于
 *   ① 复位链变成 复位 → 向量 → 桩 → 固件，可被 trace 逐条看到；
 *   ② 将来真拿到 boot 区，把它放到同一位置即可替换，机器模型不用改；
 *   ③ 用 parity 证明"多走这一跳"对 35 字段快照零影响。
 *
 * 桩放在擦除态 flash 里 0x7F0000（TBR）处：那里固件不读，且远离它扫描的
 * 0x740000 / 0x750000 两块记录区。向量表占 0x7F0000–0x7F03FF，代码从
 * 0x7F0400 起。开法：D300_BOOT_STUB=1。
 */
#define D300_STUB_TBR    0x007F0000
#define D300_STUB_ENTRY  (D300_STUB_TBR + 0x400)
#define D300_STUB_FW     0x00040000

static const uint8_t d300_boot_stub[] = {
    0x9F, 0x80, 0x00, 0x0E, 0xFC, 0x00,   /* ldi:32 #0x000EFC00, r0  */
    0xB3, 0x00,                            /* mov    r0, TBR          */
    0x9F, 0x80, 0x00, 0x04, 0x00, 0x00,   /* ldi:32 #0x00040000, r0  */
    0x97, 0x00,                            /* jmp    @r0              */
};

/*
 * D300_COLD_RESET=1：把 d300-a / d300-b 的 RAM 区登记下来，复位时清零，
 * 模拟真机断电/上电后 SRAM/SDRAM 内容丢失。默认关闭（既有 parity 复位语义
 * 不变）；flash 模型的 7MB 在 d300_flash.c 里单独处理（保留 shadow，不在此
 * 清单）。d300-b 常规 7 块（mmio/ram/kern/ustk/nodes/vram/sdram），开
 * D300_FW_STAGE 再加 fwstage 共 8 块；d300-a 登记 mmio + ram 共 2 块。
 *
 * 清单是进程级静态数组，只适用于「一个 QEMU 进程只建一台机器」：A/B 双核
 * 桥接本来就是两个独立进程（d300_ab_bridge.py），不会在同一进程里混装。
 * d300-a 与 d300-b 各自在 init 末尾按同一开关注册同一个回调。
 */
#define D300_COLD_RAM_MAX 32
static uint8_t *d300_cold_ptr[D300_COLD_RAM_MAX];
static gsize d300_cold_len[D300_COLD_RAM_MAX];
static int d300_cold_n;

static void d300_cold_reset(void *opaque)
{
    int i;

    (void)opaque;
    for (i = 0; i < d300_cold_n; i++) {
        memset(d300_cold_ptr[i], 0, d300_cold_len[i]);
    }
    if (d300_env_on("D300_COLD_RESET_LOG")) {
        qemu_log_mask(LOG_UNIMP,
                      "D300: 冷复位清零 %d 块 RAM（flash shadow 保留）\n",
                      d300_cold_n);
    }
}

static void d300_map_ram(MachineState *machine, const char *name,
                         hwaddr base, hwaddr size)
{
    MemoryRegion *mr = g_new(MemoryRegion, 1);

    /*
     * 必须用 _nomigrate 变体：memory_region_init_ram() 末尾会做
     *   owner_dev = DEVICE(owner);  vmstate_register_ram(mr, owner_dev);
     * 它要求 owner 是 DeviceState（QEMU 源码注释原话："This will assert
     * if owner is neither NULL nor a DeviceState"）。MachineState 只是
     * Object，传进去就是启动时那条
     *   qdev-core.h:77:DEVICE: Object ... is not an instance of type device
     * 直接 abort。
     *
     * 这台机器不支持迁移，RAM 不需要 vmstate 命名，所以 owner 传 NULL、
     * 走 nomigrate。
     */
    memory_region_init_ram_nomigrate(mr, NULL, name, size, &error_fatal);
    memory_region_add_subregion(get_system_memory(), base, mr);
    if (d300_env_on("D300_COLD_RESET") && d300_cold_n < D300_COLD_RAM_MAX) {
        d300_cold_ptr[d300_cold_n] = memory_region_get_ram_ptr(mr);
        d300_cold_len[d300_cold_n] = memory_region_size(mr);
        d300_cold_n++;
    }
}

/*
 * ---- 时钟/复位寄存器组（直接页 0x480–0x48F）----
 *
 * A 段启动时在 0x00080044 干了这套动作（见 frbox/dev_clk.py 的注释）：
 *   [0x482] = 0x08  ← 位3 = 启动 PLL
 *   [0x483] = 0xA5, 0x5A  ← 两键写保护
 *   [0x484] = 0x34 → 0x36
 *   然后 0x80078 起死等 [0x482] 的位7（btsth #8 + beq 自旋）。
 * 位7 只有硬件会置，所以不建模就永远停在这儿。
 *
 * 时序照 frbox 的 ClockReset：
 *   - 写 0x482 且位3=1 → armed，count = lock_ticks(8)，位7 可写忽略
 *   - machine 每 cycles_per_tick(256) 步给设备 tick 一次，count-- 到 0 时置位7
 *
 * QEMU 侧没有"每 N 步"的设备回调，所以用 insn_count（translate.c 每指令自增）
 * 反推 tick 次数，在读 0x482 时惰性结算——bit7 只能被读观察到，等价。
 *
 * 步数口径：translate.c 的 insn_count 在每条指令**执行完之后**才自增，
 * 与 frbox 的 step_count（c.step() 之后 ++、% 256 == 0 时 tick）完全同口径，
 * 所以直接
 *   ticks_now = insn_count / 256
 * 就够，不再需要任何偏移修正。
 */
#define D300_CLK_BASE  0x480
#define D300_CLK_SIZE  0x10
#define D300_CLK_TICKS 8
#define D300_CLK_CYC   256

typedef struct D300Clk {
    uint8_t reg[D300_CLK_SIZE];
    uint64_t last_tick;     /* 已结算到第几个 tick 边界 */
    int count;              /* 剩余 tick 数 */
    bool armed;
    unsigned locks;
} D300Clk;

static uint64_t d300_clk_read(void *opaque, hwaddr off, unsigned size)
{
    D300Clk *s = opaque;
    CPUState *cs;
    CPUArchState *env;
    uint64_t now;

    if (off >= D300_CLK_SIZE) {
        return 0;
    }

    if (off == 2 && s->armed) {                 /* 0x482 */
        cs = qemu_get_cpu(0);
        env = cs ? cpu_env(cs) : NULL;
        if (env) {
            now = env->insn_count / D300_CLK_CYC;
            while (s->last_tick < now && s->armed) {
                s->last_tick++;
                if (--s->count <= 0) {
                    s->armed = false;
                    s->reg[2] |= 0x80;          /* 位7 = PLL 就绪 */
                    s->locks++;
                }
            }
        }
    }
    return s->reg[off];
}

static uint64_t env_insn_count(void)
{
    CPUState *cs = qemu_get_cpu(0);
    CPUArchState *env = cs ? cpu_env(cs) : NULL;

    return env ? env->insn_count : 0;
}

static void d300_clk_write(void *opaque, hwaddr off, uint64_t val,
                           unsigned size)
{
    D300Clk *s = opaque;
    CPUState *cs;
    CPUArchState *env;

    if (off >= D300_CLK_SIZE) {
        return;
    }
    if (d300_env_on("D300_CLK_DEBUG")) {
        fprintf(stderr, "CLKDBG w off=%u val=%02x insn=%" PRIu64 "\n",
                (unsigned)off, (unsigned)(val & 0xFF), env_insn_count());
    }
    if (off == 3) {                             /* 0x483：两键写保护，只回读 */
        s->reg[3] = val & 0xFF;
        return;
    }
    if (off == 2) {                             /* 0x482 */
        s->reg[2] = val & 0x7F;                 /* 位7 只读，写忽略 */
        if (val & 0x08) {
            s->armed = true;
            s->count = D300_CLK_TICKS;
            cs = qemu_get_cpu(0);
            env = cs ? cpu_env(cs) : NULL;
            s->last_tick = env ? env->insn_count / D300_CLK_CYC : 0;
        }
        return;
    }
    s->reg[off] = val & 0xFF;
}

static const MemoryRegionOps d300_clk_ops = {
    .read = d300_clk_read,
    .write = d300_clk_write,
    .impl.min_access_size = 1,
    .impl.max_access_size = 1,
    .valid.min_access_size = 1,
    .valid.max_access_size = 4,
    .endianness = DEVICE_BIG_ENDIAN,
};

static void d300_clk_reset(void *opaque)
{
    D300Clk *s = opaque;

    memset(s->reg, 0, sizeof(s->reg));
    s->last_tick = 0;
    s->count = 0;
    s->armed = false;
    s->locks = 0;
}

static void d300_add_clk(MachineState *machine)
{
    D300Clk *s = g_new0(D300Clk, 1);
    MemoryRegion *mr = g_new(MemoryRegion, 1);

    /* 直接页 0x480 这段在 RAM 之后加入，同容器内后加的优先 */
    memory_region_init_io(mr, NULL, &d300_clk_ops, s, "d300.clk",
                          D300_CLK_SIZE);
    memory_region_add_subregion(get_system_memory(), D300_CLK_BASE, mr);
    qemu_register_reset(d300_clk_reset, s);
}

/*
 * ---- A 侧 0x0050..0x0057 16 位重载定时器最小模型（RLT50，vec 0x19，默认关） ----
 *
 * 静态证据（data/A3000111.bin，TBR 0xFFC00）：
 *   - 0x0AD67C（按 subtype 选重装值）在 0x0AD6B6/0x0AD6C0/0x0AD6CA/0x0AD6D4
 *     对 0x04E1/0x1869/0x61A7/0xC34F 执行 dmovh @0x0050；0x0050 即 TMRLR，
 *     四个常数 1:5:20:40（1,250/6,250/25,000/50,000 拍）。
 *   - 0x0AD684..0x0AD6E4 对 0x0056/0x0057（TMCSR）做 RMW：清 CNTE(0x02)、
 *     清 bit2，再依次 borl #8/#2/#1 → INTE(0x08)|CNTE(0x02)|TRG(0x01)=0x0B。
 *   - init 尾部 0x0AD1F8/0x0AD1FC/0x0AD20A 注册回调 0x0ACBDA（vec 0x13）与
 *     0x0ACAFE（vec 0x19）；0x0ACAFE 命中 0x41A56 bit7=0 分支后经 0x0AD67C
 *     subtype=2 按 0x1869 重新武装（6,250,000ns ≈ 6.25ms）。注册槽：
 *     0x0AD58E（vec 0x13）用 0x3F028，0x0AD67C（vec 0x19）用 0x3F040。
 *
 * 模型口径（替身，非真机周期精确建模）：
 *   - 0x0050..0x0057 8 字节窗口：TMRLR=0x0050..0x0051，TMCSR=0x0056..0x0057；
 *     大端影子字节供 RMW 回读。默认关（D300_A_RLT50 未开）时不建窗口，
 *     保持既有 mmio RAM 语义（逐位不变）。
 *   - 按 FR30 重载定时器手册：写 TRG(bit0)=1 且 CNTE(bit1)=1 时武装一次
 *     （单次到期，不自动重载）；TRG 写 1 后自清（regs[7] &= ~0x01），避免
 *     固件重装前 bandl #0xD 清 CNTE 后 TRG 仍为 1、borl #1 无法再触发。
 *     到期时若 INTE(0x08)=1 则请求 vec/lvl；CNTE 清 0 则取消。
 *   - 默认 cycle_ns=(TMRLR+1)*1000（1 拍 = 1µs；0x1869 → 6,250,000ns）；
 *     D300_A_RLT50_DELAY_US>0 时用固定微秒数覆盖（诊断加速用）。
 *   - D300_A_RLT50_VEC 默认 0x19，D300_A_RLT50_LVL 默认 0x10；
 *     D300_A_RLT50_LOG=1 记录每次读写；武装/触发事件始终记 LOG_UNIMP。
 */
#define D300_A_RLT50_BASE 0x0050
#define D300_A_RLT50_SIZE 8

typedef struct D300ARlt50 {
    MemoryRegion iomem;
    CPUArchState *env;
    uint8_t regs[D300_A_RLT50_SIZE];
    uint8_t vec;
    uint8_t level;
    int64_t forced_ns;        /* >0：固定周期覆盖（_DELAY_US） */
    QEMUTimer *timer;
    bool pending;
    bool log_all;
    bool csr_decode;      /* Round 88：TMCSR 位定义/CSL 分频诊断（默认关） */
    uint64_t pclk_hz;     /* Round 88：外设时钟 Φ 显式旋钮（默认 16MHz） */
    bool uf_model;        /* Round 100：下溢 UF/RELD/CSL 联动状态机（默认关） */
    uint32_t reads;
    uint32_t writes;
    uint32_t arms;
    uint32_t fires;
} D300ARlt50;

static uint16_t d300_a_rlt50_tmrlr(const D300ARlt50 *s)
{
    return (uint16_t)(((uint16_t)s->regs[0] << 8) | s->regs[1]);
}

static uint16_t d300_a_rlt50_tmcsr(const D300ARlt50 *s)
{
    return (uint16_t)(((uint16_t)s->regs[6] << 8) | s->regs[7]);
}

static void d300_a_rlt50_set_tmcsr(D300ARlt50 *s, uint16_t v)
{
    s->regs[6] = (uint8_t)(v >> 8);
    s->regs[7] = (uint8_t)(v & 0xFF);
}

static void d300_a_rlt50_timer_cb(void *opaque)
{
    D300ARlt50 *s = opaque;
    uint16_t cs;

    s->pending = false;
    cs = d300_a_rlt50_tmcsr(s);
    if (!(cs & 0x0002u)) {
        return;
    }
    s->fires++;
    if (s->uf_model) {
        /* Round 100：FR80 Ch.20 下溢置 UF、one-shot 清 CNTE / reload 重装、中断 = INTE&&UF */
        uint16_t ncs = d300_rlt_uf_on_underflow(cs);
        bool irq = d300_rlt_uf_irq_pending(ncs);

        d300_a_rlt50_set_tmcsr(s, ncs);
        if (irq && s->env) {
            fr_request_irq(s->env, s->vec, s->level);
        }
        if (d300_rlt_uf_reload_continue(ncs)) {
            int64_t ns = d300_rlt_uf_arm_ns(s->pclk_hz, ncs,
                                            d300_a_rlt50_tmrlr(s), s->forced_ns);
            if (ns > 0) {
                timer_mod(s->timer, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + ns);
                s->pending = true;
            }
        }
        qemu_log_mask(LOG_UNIMP,
                      "FR-A-RLT50: RLT-UF UNDERFLOW cs=0x%04x->0x%04x "
                      "uf=%d cn=%d reld=%d csl=%d irq=%d fires=%u vec=0x%02x\n",
                      cs, ncs, (int)d300_rlt_uf(ncs), (int)d300_rlt_cnte(ncs),
                      (int)d300_rlt_reld(ncs), d300_rlt_csl_mode(ncs),
                      (int)irq, s->fires, s->vec);
        return;
    }
    if (cs & 0x0008u) {
        if (s->env) {
            fr_request_irq(s->env, s->vec, s->level);
        }
        qemu_log_mask(LOG_UNIMP,
                      "FR-A-RLT50: TMRLR=0x%04x fire #%u → vec=0x%02x lvl=0x%02x\n",
                      d300_a_rlt50_tmrlr(s), s->fires, s->vec, s->level);
    } else {
        qemu_log_mask(LOG_UNIMP,
                      "FR-A-RLT50: TMRLR=0x%04x underflow #%u (INTE=0, no IRQ)\n",
                      d300_a_rlt50_tmrlr(s), s->fires);
    }
}

static uint64_t d300_a_rlt50_read(void *opaque, hwaddr off, unsigned size)
{
    D300ARlt50 *s = opaque;
    uint64_t v = 0;
    unsigned i;

    if (off >= D300_A_RLT50_SIZE) {
        return 0;
    }
    if (off + size > D300_A_RLT50_SIZE) {
        size = (unsigned)(D300_A_RLT50_SIZE - off);
    }
    for (i = 0; i < size; i++) {
        v = (v << 8) | s->regs[off + i];
    }
    s->reads++;
    if (s->log_all) {
        qemu_log_mask(LOG_UNIMP,
                      "FR-A-RLT50: rd 0x%04llx = 0x%0*llx (size=%u)\n",
                      (unsigned long long)(D300_A_RLT50_BASE + off),
                      (int)(size * 2), (unsigned long long)v, size);
    }
    return v;
}

static void d300_a_rlt50_write(void *opaque, hwaddr off, uint64_t val,
                               unsigned size)
{
    D300ARlt50 *s = opaque;
    unsigned i;
    uint16_t old_cs = d300_a_rlt50_tmcsr(s);
    bool touched_tmrlr = false;
    bool touched_tmcsr = false;

    if (off >= D300_A_RLT50_SIZE) {
        return;
    }
    if (off + size > D300_A_RLT50_SIZE) {
        size = (unsigned)(D300_A_RLT50_SIZE - off);
    }
    for (i = 0; i < size; i++) {
        uint8_t b = (uint8_t)(val >> (8 * (size - 1 - i)));
        s->regs[off + i] = b;
        if (off + i <= 1) {
            touched_tmrlr = true;
        }
        if (off + i >= 6) {
            touched_tmcsr = true;
        }
    }
    /* Round 100：FR80 Ch.20 UF 为 W0C——写 0 清、写 1 保持，软件写 1 不能置下溢标志 */
    if (s->uf_model && touched_tmcsr) {
        d300_a_rlt50_set_tmcsr(
            s, d300_rlt_uf_write_tmcsr(old_cs, d300_a_rlt50_tmcsr(s)));
    }
    s->writes++;
    if (s->log_all) {
        qemu_log_mask(LOG_UNIMP,
                      "FR-A-RLT50: wr 0x%04llx size=%u → TMRLR=0x%04x "
                      "TMCSR=0x%04x\n",
                      (unsigned long long)(D300_A_RLT50_BASE + off), size,
                      d300_a_rlt50_tmrlr(s), d300_a_rlt50_tmcsr(s));
    }
    if (touched_tmrlr) {
        qemu_log_mask(LOG_UNIMP, "FR-A-RLT50: TMRLR <- 0x%04x\n",
                      d300_a_rlt50_tmrlr(s));
    }
    if (touched_tmcsr) {
        uint16_t cs = d300_a_rlt50_tmcsr(s);

        /* Round 88：FR80 MB91610 Ch.20 TMCSR 位定义/CSL 分频诊断（默认关零改动） */
        if (s->csr_decode) {
            uint32_t div = d300_rlt_csl_div(cs);
            uint64_t tick = d300_rlt_tick_ns(s->pclk_hz, cs,
                                             d300_a_rlt50_tmrlr(s));
            qemu_log_mask(LOG_UNIMP,
                          "FR-A-RLT50: RLT-CSR cs=0x%04x csl=%d div=%u "
                          "reld=%d trg=%d cn=%d inte=%d uf=%d "
                          "clk=%llu tick_ns=%llu "
                          "outl=%d gate=%d tmo=%d\n",
                          cs, d300_rlt_csl_mode(cs), div,
                          (int)d300_rlt_reld(cs), (int)d300_rlt_trg(cs),
                          (int)d300_rlt_cnte(cs), (int)d300_rlt_inte(cs),
                          (int)d300_rlt_uf(cs),
                          (unsigned long long)s->pclk_hz,
                          (unsigned long long)tick,
                          (int)d300_rlt_outl(cs), (int)d300_rlt_gate(cs),
                          d300_rlt_tmo_level(cs, d300_rlt_cnte(cs), false));
        }

        /* Round 100：下溢 UF/RELD/CSL 联动写路径诊断与中断撤销（默认关零改动） */
        if (s->uf_model) {
            int64_t arm_ns = d300_rlt_uf_arm_ns(
                s->pclk_hz, cs, d300_a_rlt50_tmrlr(s), s->forced_ns);
            qemu_log_mask(LOG_UNIMP,
                          "FR-A-RLT50: RLT-UF wr cs=0x%04x uf=%d reld=%d "
                          "cn=%d inte=%d csl=%d div=%u tmrlr=0x%04x "
                          "arm_ns=%lld irq=%d\n",
                          cs, (int)d300_rlt_uf(cs), (int)d300_rlt_reld(cs),
                          (int)d300_rlt_cnte(cs), (int)d300_rlt_inte(cs),
                          d300_rlt_csl_mode(cs), d300_rlt_csl_div(cs),
                          d300_a_rlt50_tmrlr(s), (long long)arm_ns,
                          (int)d300_rlt_uf_irq_pending(cs));
            if (!d300_rlt_uf_irq_pending(cs) && s->env) {
                fr_cancel_irq(s->env, s->vec);
            }
        }

        if (cs & 0x0001u) {
            /* TRG 写 1 自清：保证每次重装都能重新武装 */
            cs &= (uint16_t)~0x0001u;
            d300_a_rlt50_set_tmcsr(s, cs);
            if (cs & 0x0002u) {
                int64_t ns = s->uf_model
                    ? d300_rlt_uf_arm_ns(s->pclk_hz, cs,
                                         d300_a_rlt50_tmrlr(s), s->forced_ns)
                    : (s->forced_ns > 0
                       ? s->forced_ns
                       : ((int64_t)d300_a_rlt50_tmrlr(s) + 1) * 1000LL);
                timer_mod(s->timer,
                          qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + ns);
                s->pending = true;
                s->arms++;
                qemu_log_mask(LOG_UNIMP,
                              "FR-A-RLT50: arm %lldns → vec=0x%02x lvl=0x%02x "
                              "(#%u)\n",
                              (long long)ns, s->vec, s->level, s->arms);
            } else {
                if (s->pending) {
                    timer_del(s->timer);
                    s->pending = false;
                }
                qemu_log_mask(LOG_UNIMP,
                              "FR-A-RLT50: TRG with CNTE=0 → stop\n");
            }
        } else if (!(cs & 0x0002u) && s->pending) {
            timer_del(s->timer);
            s->pending = false;
            qemu_log_mask(LOG_UNIMP, "FR-A-RLT50: CNTE cleared → disarm\n");
        }
    }
}

static const MemoryRegionOps d300_a_rlt50_ops = {
    .read = d300_a_rlt50_read,
    .write = d300_a_rlt50_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 2 },
    .impl = { .min_access_size = 1, .max_access_size = 2 },
};

static void d300_a_rlt50_reset(void *opaque)
{
    D300ARlt50 *s = opaque;

    if (s->timer) {
        timer_del(s->timer);
    }
    if (s->pending && s->env) {
        fr_cancel_irq(s->env, s->vec);
    }
    memset(s->regs, 0, sizeof(s->regs));
    s->pending = false;
    qemu_log_mask(LOG_UNIMP,
                  "FR-A-RLT50: reset (vec=0x%02x lvl=0x%02x)\n",
                  s->vec, s->level);
}

/* Round 100：经真实 RLT50 写/到期回调重放 FR80 Ch.20 状态机样例。
 * 使用独立 QEMUTimer 与 env=NULL 的局部影子，绝不污染客户机 CPU 或生产定时器。 */
static void d300_a_rlt50_uf_dev_selfcheck(const D300ARlt50 *proto)
{
    D300ARlt50 t = *proto;
    QEMUTimer *own = timer_new_ns(QEMU_CLOCK_VIRTUAL, d300_a_rlt50_timer_cb, &t);

    t.env = NULL;
    t.timer = own;
    t.uf_model = true;
    memset(t.regs, 0, sizeof(t.regs));
    t.pending = false;
    qemu_log_mask(LOG_UNIMP, "FR-A-RLT50: RLT-UF SELFCHECK-START\n");
    /* one-shot：TMRLR=0x1869，TMCSR=0x0B（INTE|CNTE|TRG）→ 自清 0x0A、arm 781250ns */
    d300_a_rlt50_write(&t, 0, 0x1869, 2);
    d300_a_rlt50_write(&t, 6, 0x000B, 2);
    d300_a_rlt50_timer_cb(&t);               /* 下溢 0x0A→0x0C，UF=1、CNTE=0、irq=1 */
    d300_a_rlt50_write(&t, 6, 0x0008, 2);    /* W0C 写 0 清 UF → 0x08、irq=0 */
    /* reload：TMCSR=0x1B（RELD|INTE|CNTE|TRG）→ 自清 0x1A，下溢 0x1A→0x1E 重装 */
    d300_a_rlt50_write(&t, 6, 0x001B, 2);
    d300_a_rlt50_timer_cb(&t);
    /* CSL=5（PCLK/64）：TMCSR=0x0C00|0x0A，arm 25000000ns（CSL=0 的 32 倍） */
    d300_a_rlt50_write(&t, 6, 0x0C0A, 2);
    qemu_log_mask(LOG_UNIMP, "FR-A-RLT50: RLT-UF SELFCHECK-END\n");
    timer_del(own);
    timer_free(own);
}

static void d300_add_a_rlt50(MachineState *machine, CPUArchState *env)
{
    D300ARlt50 *s = g_new0(D300ARlt50, 1);
    const char *vs = getenv("D300_A_RLT50_VEC");
    const char *ls = getenv("D300_A_RLT50_LVL");
    const char *ds = getenv("D300_A_RLT50_DELAY_US");
    const char *cs = getenv("D300_A_RLT_CLK_HZ");

    (void)machine;
    s->env = env;
    s->vec = (vs && vs[0]) ? (uint8_t)strtoul(vs, NULL, 0) : 0x19u;
    s->level = (ls && ls[0]) ? (uint8_t)strtoul(ls, NULL, 0) : 0x10u;
    s->forced_ns = (ds && ds[0]) ? strtoll(ds, NULL, 0) * 1000LL : 0;
    if (s->forced_ns < 0) {
        s->forced_ns = 0;
    }
    s->log_all = d300_env_on("D300_A_RLT50_LOG");
    /* Round 88：TMCSR 位定义/CSL 分频诊断（默认关）+ Φ 旋钮（默认 16MHz） */
    s->csr_decode = d300_env_on("D300_A_RLT_CSR");
    {
        unsigned long long hz = (cs && cs[0]) ? strtoull(cs, NULL, 0) : 16000000ULL;
        s->pclk_hz = hz ? hz : 16000000ULL;
    }
    if (d300_env_on("D300_A_RLT_CSR_SELFTEST")) {
        d300_rlt_csr_selfcheck();
    }
    /* Round 100：FR80 Ch.20 下溢 UF/RELD/CSL 联动状态机（默认关） */
    s->uf_model = d300_env_on("D300_A_RLT_UF");
    if (s->uf_model && d300_env_on("D300_A_RLT_UF_SELFTEST")) {
        d300_rlt_uf_selfcheck();
        d300_a_rlt50_uf_dev_selfcheck(s);
    }
    s->timer = timer_new_ns(QEMU_CLOCK_VIRTUAL, d300_a_rlt50_timer_cb, s);
    memory_region_init_io(&s->iomem, NULL, &d300_a_rlt50_ops, s,
                          "d300-a.rlt50", D300_A_RLT50_SIZE);
    memory_region_add_subregion_overlap(get_system_memory(), D300_A_RLT50_BASE,
                                        &s->iomem, 2);
    qemu_register_reset(d300_a_rlt50_reset, s);
    qemu_log_mask(LOG_UNIMP,
                  "FR-A-RLT50: 0x0050..0x0057 TMRLR/TMCSR 已建模 "
                  "(vec=0x%02x lvl=0x%02x delay=%lldns log=%d)\n",
                  s->vec, s->level, (long long)s->forced_ns, (int)s->log_all);
}

/*
 * ---- 0x40070000 B 侧外设（vec 0x37 / 0x38）最小替身（默认关） ----
 *
 * 静态证据（data/B3000112.bin，TBR 0xEFC00）：
 *   - 向量表：0xEFF20 → ISR 0x172E9E（vec 0x37），0xEFF1C → ISR 0x172F2A
 *     （vec 0x38）；两个 ISR 都调共享 helper 0x4049E，再按锚块 0x9F59EF50
 *     状态 2/3 迁移。
 *   - helper 0x4049E：前置门控直页 0x4F bit1；通过后写 +0x12=0xC0、
 *     +0x0E=0x2083、直页 0x482=0x23。
 *   - 启动期半字初始化表（0x40178..0x4023E）：+02=0x25A、+04=0x400、
 *     +06=0、+08=0、+0A=0x5052、+0C=0x80、+10=0x6A00、+12=0x0808、
 *     +14=0x1FFF、+16=0xFFFF、+18=0x8081、+1A=0x554F、+1C=0x7640、
 *     +1E=0x8888、+20=0x409、+22=0x8888、+24=0x9078、+0E=0x0083。
 *   - 驱动轮询（0x136030 / 0x1A506A / 0x1A52AA / 0x1A53BA / 0x1A540E /
 *     0x1A7368 / 0x1A747C）：RMW 置 +0x12 bit7（0x80）或 bit15（0x8000），
 *     随后轮询该位直到设备自动清 0。
 *
 * 模型口径（替身，非真机建模）：
 *   - 半字寄存器影子，写入值可读回（RMW 需要回读）；
 *   - +0x12 bit7 上升沿 → 第一路完成，到期清 bit7 并请求 vec 0x37；
 *     +0x12 bit15 上升沿 → 第二路完成，到期清 bit15 并请求 vec 0x38。
 *     两路 bit ↔ vec 的对应是静态近似（ISR 结构只证明两路并存，未逐位绑定）；
 *   - 忙位由设备在完成时自动清（W1C 还是自动清静态不可区分，记为近似）；
 *   - 完成延迟由 D300_B_DEV700_DELAY（微秒，默认 0=立即）装载虚拟时钟定时器；
 *   - 外设身份（传输/DMA/传感定时）静态不能定性，本模型不猜。
 *
 * 默认关：D300_B_DEV700 未开时不建这块窗口，0x40070000 保持既有
 * 未映射读 0 / 写被吞掉的行为，与既有基线逐位一致。
 */
#define D300_DEV700_BASE   0x40070000
#define D300_DEV700_SIZE   0x100
#define D300_DEV700_REG12  0x12
#define D300_DEV700_CH7    0x0080u   /* +0x12 bit7：第一路忙/启动位 */
#define D300_DEV700_CH15   0x8000u   /* +0x12 bit15：第二路忙/完成位 */

typedef struct D300Dev700State {
    MemoryRegion iomem;
    CPUArchState *env;
    uint8_t regs[D300_DEV700_SIZE];
    uint16_t pending;            /* 已武装、等待到期清除的忙位 */
    uint8_t vec37;
    uint8_t vec38;
    uint8_t level;
    int64_t delay_ns;
    QEMUTimer *timer;
    uint32_t reads;
    uint32_t writes;
    bool log_all;
} D300Dev700State;

static uint16_t dev700_reg16(const D300Dev700State *s, hwaddr off)
{
    return (uint16_t)((s->regs[off] << 8) | s->regs[off + 1]);
}

static void dev700_set_reg16(D300Dev700State *s, hwaddr off, uint16_t v)
{
    s->regs[off] = (uint8_t)(v >> 8);
    s->regs[off + 1] = (uint8_t)(v & 0xFF);
}

static void dev700_timer_cb(void *opaque)
{
    D300Dev700State *s = opaque;
    uint16_t bits = s->pending;
    uint16_t cur;

    if (!bits) {
        return;
    }
    s->pending = 0;
    /* 完成：清对应忙位（自动清；W1C/自动清静态不可区分，记为近似） */
    cur = dev700_reg16(s, D300_DEV700_REG12);
    cur &= (uint16_t)~bits;
    dev700_set_reg16(s, D300_DEV700_REG12, cur);

    if ((bits & D300_DEV700_CH7) && s->env) {
        fr_request_irq(s->env, s->vec37, s->level);
    }
    if ((bits & D300_DEV700_CH15) && s->env) {
        fr_request_irq(s->env, s->vec38, s->level);
    }
    if (s->log_all) {
        qemu_log_mask(LOG_UNIMP,
                      "FR-DEV700: 完成 bits=0x%04X → vec37=0x%02X vec38=0x%02X "
                      "lvl=0x%02X\n", bits, s->vec37, s->vec38, s->level);
    }
}

static uint64_t dev700_read(void *opaque, hwaddr off, unsigned size)
{
    D300Dev700State *s = opaque;
    uint64_t v = 0;
    unsigned i;

    if (off + size > D300_DEV700_SIZE) {
        return 0;
    }
    for (i = 0; i < size; i++) {
        v = (v << 8) | s->regs[off + i];
    }
    s->reads++;
    if (s->log_all) {
        qemu_log_mask(LOG_UNIMP,
                      "FR-DEV700: 读 off=0x%02X size=%u -> 0x%0*" PRIx64 "\n",
                      (unsigned)off, size, (int)(size * 2), v);
    }
    return v;
}

static void dev700_write(void *opaque, hwaddr off, uint64_t val, unsigned size)
{
    D300Dev700State *s = opaque;
    uint16_t old16 = dev700_reg16(s, D300_DEV700_REG12);
    uint16_t new16, rising;
    unsigned i;

    if (off + size > D300_DEV700_SIZE) {
        return;
    }
    s->writes++;
    for (i = 0; i < size; i++) {
        s->regs[off + i] =
            (uint8_t)((val >> (8 * (size - 1 - i))) & 0xFF);
    }
    /* 只对 +0x12 半字的忙位上升沿武装完成定时器 */
    if (off <= D300_DEV700_REG12 && off + size > D300_DEV700_REG12) {
        new16 = dev700_reg16(s, D300_DEV700_REG12);
        rising = (uint16_t)((new16 & ~old16) &
                            (D300_DEV700_CH7 | D300_DEV700_CH15));
        if (rising) {
            s->pending |= rising;
            timer_mod(s->timer,
                      qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + s->delay_ns);
            if (s->log_all) {
                qemu_log_mask(LOG_UNIMP,
                              "FR-DEV700: 武装 bits=0x%04X（+0x12=0x%04X，"
                              "delay=%" PRId64 "ns）\n",
                              rising, new16, s->delay_ns);
            }
        }
    }
}

static const MemoryRegionOps d300_dev700_ops = {
    .read = dev700_read,
    .write = dev700_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4 },
    .impl = { .min_access_size = 1, .max_access_size = 4 },
};

static void dev700_reset(void *opaque)
{
    D300Dev700State *s = opaque;

    timer_del(s->timer);
    memset(s->regs, 0, sizeof(s->regs));
    s->pending = 0;
    s->reads = 0;
    s->writes = 0;
}

static void d300_add_dev700(MachineState *machine, CPUArchState *env)
{
    D300Dev700State *s = g_new0(D300Dev700State, 1);
    const char *v;

    s->env = env;
    s->vec37 = 0x37;
    s->vec38 = 0x38;
    /* 级别取自固件 ICR 0x467/0x468（动态快照实测 0x18），可用 LVL 覆盖 */
    s->level = 0x18;
    v = getenv("D300_B_DEV700_VEC");
    if (v && *v) {
        s->vec37 = s->vec38 = (uint8_t)strtoul(v, NULL, 0);
    }
    v = getenv("D300_B_DEV700_LVL");
    if (v && *v) {
        s->level = (uint8_t)strtoul(v, NULL, 0);
    }
    v = getenv("D300_B_DEV700_DELAY");
    s->delay_ns = (v && *v) ? (int64_t)strtoull(v, NULL, 0) * 1000LL : 0;
    s->log_all = d300_env_on("D300_B_DEV700_LOG");
    s->timer = timer_new_ns(QEMU_CLOCK_VIRTUAL, dev700_timer_cb, s);

    memory_region_init_io(&s->iomem, NULL, &d300_dev700_ops, s,
                          "d300-b.dev700", D300_DEV700_SIZE);
    memory_region_add_subregion(get_system_memory(), D300_DEV700_BASE,
                                &s->iomem);
    qemu_register_reset(dev700_reset, s);
    qemu_log_mask(LOG_UNIMP,
                  "FR-DEV700: 0x%08" HWADDR_PRIx " 最小替身已建模 "
                  "（vec37=0x%02X vec38=0x%02X lvl=0x%02X delay=%" PRId64 "us）\n",
                  (hwaddr)D300_DEV700_BASE, s->vec37, s->vec38, s->level,
                  (int64_t)(s->delay_ns / 1000LL));
}

/*
 * R185：B 侧低页 0x48..0x4F 最小事件源替身（默认关 D300_B_TICK48=1）。
 *
 * 固件一手实证锚点（B3000111.bin，详见 results/analysis/r185_b_tick48_vec18_model.md）：
 *   - 内核早期初始化 0x040450..0x040460：
 *       [0x448] = 0x12（vec 0x18 的 ICR08 级别）；
 *       [0x48]  = 0x80E8（0x04045C dmovh dir9=0x24，半字直接页 0x48）；
 *       [0x4E]  = 0x1B  （0x040460 dmovh dir9=0x27，半字直接页 0x4E）。
 *   - vec 0x18 ISR 0x04046E..0x04048E：
 *       0x040478 ldi:8 #0x1A,r13 + 0x04047A dmovh dir9=0x27 → 写 [0x4E]=0x1A
 *       （清 bit0、保留 bit1/bit3/bit4）后 call 0x040A44（tick 计数与延时队列）。
 *       ⚠️ R180 报告曾把该条 dmovh 写成“无 MMIO 应答”，dir9*2=0x4E 实为 MMIO 写。
 *   - 共享 helper：0x4049E 测字节 [0x4F]（0x4E 半字的低字节）的 0x02 掩码；
 *     0x404AC 写 [0x4E]=0 后配置 0x40070000 块（与 R23-B dev700 链共享低字节）。
 *
 * 模型口径（最小替身，非真机器件定性）：
 *   - 0x48..0x4F 共 8 字节半字/字节影子寄存器，大端，写入可读回（保证 0x4F bit1 回读）；
 *   - 写 [0x4E] 低字节使 bit0（0x01）置位（如固件 0x1B）→ 武装/重装载周期定时器；
 *   - ISR 应答写 0x1A 仅清 bit0、bit1/3/4 仍在 → 不拆周期定时器（由下一次周期继续投递）；
 *   - 写 0x00 使低字节 0x1B 掩码全清（如 0x404AC）→ 停表 timer_del；
 *   - 到期只调 fr_request_irq(vec, lvl)（默认 vec=0x18 / lvl=0x12，与 ICR08 一致；
 *     若同时开 D300_ICU_ICR_LEVELS=1 则由 ICR 钩子动态覆盖级别），不写客户机 RAM。
 *
 * 明确边界（KI#191 仍 OPEN）：
 *   - 周期由 D300_B_TICK48_PERIOD_US 显式指定（默认 5000 us，钳位 100..10000000 us），
 *     不拿 0x80E8=33000 当已证实的频率/分频值；
 *   - 0x48/0x4E 的真实硅器件身份、0x4049E/0x404AC 共享路径硬件关系未证，本模型不猜；
 *   - 默认关时不建窗口，0x48..0x4F 仍是 d300-b.mmio 普通 RAM，行为逐字节不变。
 */
#define D300_B_TICK48_BASE  0x000048
#define D300_B_TICK48_SIZE  0x08
#define D300_B_TICK48_CTRL  0x06    /* 0x4E 在窗口内的偏移（0x4E-0x48=6，低字节在 +7 即 0x4F） */
#define D300_B_TICK48_MASK  0x1Bu   /* bit0 武装位 + bit1/3/4 保持位 */

typedef struct D300BTick48State {
    MemoryRegion iomem;
    CPUArchState *env;
    uint8_t regs[D300_B_TICK48_SIZE];
    uint8_t vec;
    uint8_t level;
    bool armed;
    bool log_all;
    int64_t period_ns;
    QEMUTimer *timer;
    uint64_t ticks;
    uint32_t writes;
} D300BTick48State;

static void b_tick48_timer_cb(void *opaque)
{
    D300BTick48State *s = opaque;

    if (!s->armed || !s->env) {
        return;
    }
    s->ticks++;
    fr_request_irq(s->env, s->vec, s->level);
    timer_mod(s->timer, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + s->period_ns);
    if (s->log_all && (s->ticks <= 5 || (s->ticks % 500) == 0)) {
        qemu_log_mask(LOG_UNIMP,
                      "FR-B-TICK48: tick #%llu → vec=0x%02X lvl=0x%02X\n",
                      (unsigned long long)s->ticks, s->vec, s->level);
    }
}

static uint64_t b_tick48_read(void *opaque, hwaddr off, unsigned size)
{
    D300BTick48State *s = opaque;
    uint64_t v = 0;
    unsigned i;

    if (off + size > D300_B_TICK48_SIZE) {
        return 0;
    }
    for (i = 0; i < size; i++) {
        v = (v << 8) | s->regs[off + i];
    }
    if (s->log_all && s->ticks <= 5) {
        qemu_log_mask(LOG_UNIMP, "FR-B-TICK48: read off=0x%X size=%u -> 0x%llx\n",
                      (unsigned)off, size, (unsigned long long)v);
    }
    return v;
}

static void b_tick48_write(void *opaque, hwaddr off, uint64_t val, unsigned size)
{
    D300BTick48State *s = opaque;
    uint8_t lo;
    unsigned i;

    if (off + size > D300_B_TICK48_SIZE) {
        return;
    }
    s->writes++;
    for (i = 0; i < size; i++) {
        s->regs[off + i] = (uint8_t)((val >> (8 * (size - 1 - i))) & 0xFF);
    }
    if (off > D300_B_TICK48_CTRL + 1 || off + size <= D300_B_TICK48_CTRL + 1) {
        return;
    }
    lo = s->regs[D300_B_TICK48_CTRL + 1];
    if (lo & 0x01u) {
        s->armed = true;
        timer_mod(s->timer,
                  qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + s->period_ns);
        if (s->log_all) {
            qemu_log_mask(LOG_UNIMP,
                          "FR-B-TICK48: arm ctrl_lo=0x%02X period=%" PRId64 "us\n",
                          lo, (int64_t)(s->period_ns / 1000));
        }
    } else if ((lo & D300_B_TICK48_MASK) == 0 && s->armed) {
        s->armed = false;
        timer_del(s->timer);
        if (s->log_all) {
            qemu_log_mask(LOG_UNIMP,
                          "FR-B-TICK48: stop ctrl_lo=0x%02X ticks=%llu\n",
                          lo, (unsigned long long)s->ticks);
        }
    }
}

static const MemoryRegionOps d300_b_tick48_ops = {
    .read = b_tick48_read,
    .write = b_tick48_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 2 },
    .impl = { .min_access_size = 1, .max_access_size = 2 },
};

static void d300_b_tick48_reset(void *opaque)
{
    D300BTick48State *s = opaque;

    timer_del(s->timer);
    memset(s->regs, 0, sizeof(s->regs));
    s->armed = false;
    s->ticks = 0;
    s->writes = 0;
}

static void d300_add_b_tick48(MachineState *machine, CPUArchState *env)
{
    D300BTick48State *s = g_new0(D300BTick48State, 1);
    const char *v;
    int64_t us = 5000;

    s->env = env;
    s->vec = 0x18;
    s->level = 0x12;
    v = getenv("D300_B_TICK48_VEC");
    if (v && *v) {
        s->vec = (uint8_t)strtoul(v, NULL, 0);
    }
    v = getenv("D300_B_TICK48_LVL");
    if (v && *v) {
        s->level = (uint8_t)strtoul(v, NULL, 0);
    }
    v = getenv("D300_B_TICK48_PERIOD_US");
    if (v && *v) {
        us = strtoll(v, NULL, 0);
    }
    if (us < 100) {
        us = 100;
    }
    if (us > 10000000) {
        us = 10000000;
    }
    s->period_ns = us * 1000LL;
    s->log_all = d300_env_on("D300_B_TICK48_LOG");
    s->timer = timer_new_ns(QEMU_CLOCK_VIRTUAL, b_tick48_timer_cb, s);

    memory_region_init_io(&s->iomem, NULL, &d300_b_tick48_ops, s,
                          "d300-b.tick48", D300_B_TICK48_SIZE);
    memory_region_add_subregion_overlap(get_system_memory(), D300_B_TICK48_BASE,
                                        &s->iomem, 3);
    qemu_register_reset(d300_b_tick48_reset, s);
    qemu_log_mask(LOG_UNIMP,
                  "FR-B-TICK48: 0x48..0x4F 最小替身已建模（vec=0x%02X lvl=0x%02X "
                  "period=%" PRId64 "us，周期为模型参数非真机标定）\n",
                  s->vec, s->level, (int64_t)(s->period_ns / 1000));
}

/*
 * 只读 ROM 区。memory_region_init_rom() 建的是"只读 RAM"：
 *   - is_ram 为真 → address_space_write_rom() 可以 memcpy 进去（灌固件用）
 *   - 客户机写入 → 落到 unassigned，-d guest_errors 会报出来
 * 实测（frbox oracle）A/B 两段跑到验收断点都是 0 次写 ROM，所以这条边界
 * 不会改变现有 35/35 的结果；一旦固件真去写，会立刻在日志里暴露。
 */
static void d300_map_rom(MachineState *machine, const char *name,
                         hwaddr base, hwaddr size)
{
    MemoryRegion *mr = g_new(MemoryRegion, 1);

    memory_region_init_rom(mr, NULL, name, size, &error_fatal);
    memory_region_add_subregion(get_system_memory(), base, mr);
}

/*
 * 擦除态 flash：只读区 + 全 0xFF 预填。
 * memory_region_init_rom() 建的是只读 RAM（is_ram 为真），所以
 * address_space_write_rom() 能在建立时把 0xFF 写进去，而客户机写仍然被拒。
 */
static void d300_map_erased_flash(MachineState *machine, const char *name,
                                  hwaddr base, hwaddr size)
{
    MemoryRegion *mr = g_new(MemoryRegion, 1);
    uint8_t *fill = g_malloc(size);

    memset(fill, 0xFF, size);
    memory_region_init_rom(mr, NULL, name, size, &error_fatal);
    memory_region_add_subregion(get_system_memory(), base, mr);
    address_space_write_rom(&address_space_memory, base,
                            MEMTXATTRS_UNSPECIFIED, fill, size);
    g_free(fill);
}

static void d300_load_firmware(MachineState *machine, const char *default_fw,
                               hwaddr rom_base, hwaddr rom_size)
{
    bool explicit_fw = machine->firmware != NULL;
    const char *fw = machine->firmware;
    gchar *data = NULL;
    gsize len = 0;
    GError *err = NULL;
    MemTxResult res;

    if (fw == NULL) {
        fw = default_fw;
        if (fw == NULL || !g_file_test(fw, G_FILE_TEST_EXISTS)) {
            warn_report("D300: 未指定 -bios，也没有找到默认固件 %s；CPU 将执行全 0",
                        default_fw ? default_fw : "(null)");
            return;
        }
    }

    if (!g_file_get_contents(fw, &data, &len, &err)) {
        error_report("D300: 无法读取固件 %s：%s", fw, err->message);
        g_clear_error(&err);
        if (explicit_fw) {
            exit(1);
        }
        return;
    }
    if (len > rom_size) {
        warn_report("D300: 固件 %s 有 %" G_GSIZE_FORMAT " 字节，ROM 区只有 %"
                    PRIu64 "，截断装载", fw, len, (uint64_t)rom_size);
        len = rom_size;
    }

    /*
     * 直接写进内存，而不是 load_image_targphys()/rom_add_file_fixed()。
     *
     * 后者只是把一个 ROM blob 挂进队列，真正的字节要等 qemu_devices_reset()
     * 里的 rom_reset() 才落盘。而 CPU 在 fr_cpu_realize() 里就会 reset 一次并
     * 从 TBR+0xFFC 读复位向量 —— 那一刻内存里还是全 0，PC 于是被设成 0，
     * 整个启动链就跑飞了（in_asm 日志里第一条 TB 是 IN: 0x00000000）。
     *
     * 阶段 1 本来就把 ROM 区建成可写 RAM，直接写既符合当前模型，也让
     * "装固件 → 读向量 → 取指" 的顺序是确定的。阶段 3 换成真正的 ROM
     * 设备时，这里再改回 rom_add_file_fixed + 显式 rom_reset。
     */
    res = address_space_write_rom(&address_space_memory, rom_base,
                                  MEMTXATTRS_UNSPECIFIED, data, len);
    g_free(data);
    if (res != MEMTX_OK) {
        error_report("D300: 写入固件到 0x%08" HWADDR_PRIx " 失败（MemTxResult=%d）",
                     (hwaddr)rom_base, (int)res);
        if (explicit_fw) {
            exit(1);
        }
        return;
    }

    qemu_log_mask(LOG_UNIMP,
                  "D300: 固件 %s 已装载到 0x%08" HWADDR_PRIx "（%" G_GSIZE_FORMAT
                  " 字节，直接写入 RAM 区）\n",
                  fw, (hwaddr)rom_base, len);
}

static FRCPU *d300_create_cpu(MachineState *machine, uint32_t tbr, uint32_t ssp)
{
    FRCPU *cpu = FR_CPU(object_new(TYPE_FR_CPU));

    qdev_prop_set_uint32(DEVICE(cpu), "tbr", tbr);
    qdev_prop_set_uint32(DEVICE(cpu), "ssp", ssp);
    object_property_add_child(OBJECT(machine), "cpu", OBJECT(cpu));
    qdev_realize(DEVICE(cpu), NULL, &error_fatal);
    return cpu;
}

/*
 * 调试用写入监视（实现见 d300_watch.c）。
 *
 * 只在环境变量 D300_WATCH 给了地址时才建，所以默认运行路径完全不变：
 *
 *   D300_WATCH=0x9F59EE68 D300_WATCH_LOG=/tmp/gate.log \
 *     ./qemu-system-fr -M d300-b ...
 *
 * 必须在地图建完之后调用 —— 它靠"后加入者优先"盖在 SDRAM 之上。
 */
static void d300_setup_watch(void)
{
    const char *addr_s = getenv("D300_WATCH");
    const char *len_s = getenv("D300_WATCH_LEN");
    const char *log_s = getenv("D300_WATCH_LOG");
    const char *rd_s = getenv("D300_WATCH_READ");
    hwaddr len = 4;
    char *copy, *tok;

    if (addr_s == NULL || *addr_s == '\0') {
        return;
    }
    if (len_s != NULL && *len_s != '\0') {
        len = (hwaddr)strtoull(len_s, NULL, 0);
    }
    copy = g_strdup(addr_s);
    tok = strtok(copy, ",");
    while (tok != NULL) {
        hwaddr addr = (hwaddr)strtoull(tok, NULL, 0);
        d300_add_watch(addr, len, log_s,
                       rd_s != NULL && *rd_s != '\0' && *rd_s != '0');
        tok = strtok(NULL, ",");
    }
    g_free(copy);
}

/*
 * 把 boot stub 与它的复位向量写进擦除态 flash。
 *
 * 必须在 d300_create_cpu() **之前**调用：fr_cpu_realize() 里就会复位一次并从
 * TBR+0x3FC 读向量，晚一步 PC 就取到 0xFFFFFFFF。
 */
static void d300_install_boot_stub(void)
{
    uint8_t vec[4];
    uint32_t entry = D300_STUB_ENTRY;
    MemTxResult r1, r2;

    r1 = address_space_write_rom(&address_space_memory, D300_STUB_ENTRY,
                                 MEMTXATTRS_UNSPECIFIED,
                                 d300_boot_stub, sizeof(d300_boot_stub));
    vec[0] = entry >> 24;
    vec[1] = entry >> 16;
    vec[2] = entry >> 8;
    vec[3] = entry;
    r2 = address_space_write_rom(&address_space_memory, D300_STUB_TBR + 0x3FC,
                                 MEMTXATTRS_UNSPECIFIED, vec, sizeof(vec));
    if (r1 != MEMTX_OK || r2 != MEMTX_OK) {
        error_report("D300: boot stub 写入失败（%d/%d）", (int)r1, (int)r2);
        exit(1);
    }
    warn_report("D300: boot stub 已启用 —— TBR=0x%08X，桩在 0x%08X，"
                "跳到 0x%08X（替身，不是原始 bootloader）",
                D300_STUB_TBR, D300_STUB_ENTRY, D300_STUB_FW);
}

typedef struct D300ATick {
    CPUArchState *env;
    QEMUTimer *timer;
    unsigned vec;
    unsigned lvl;
    int64_t ns;
    int max;
    int count;
} D300ATick;

static void d300_a_tick_cb(void *opaque)
{
    D300ATick *t = opaque;
    if (t->max > 0 && t->count >= t->max) {
        return;
    }
    t->count++;
    qemu_log_mask(LOG_UNIMP, "FR-A-TICK: vec=0x%02X lvl=%u (#%d)\n",
                  t->vec, t->lvl, t->count);
    fr_request_irq(t->env, t->vec, t->lvl);
    if (t->max <= 0 || t->count < t->max) {
        timer_mod(t->timer, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + t->ns);
    }
}

typedef struct D300AAdc {
    MemoryRegion iomem;
    uint8_t reg;
} D300AAdc;

static uint64_t d300_a_adc_read(void *opaque, hwaddr off, unsigned size)
{
    D300AAdc *a = opaque;
    (void)off;
    (void)size;
    return a->reg;
}

static void d300_a_adc_write(void *opaque, hwaddr off, uint64_t val,
                             unsigned size)
{
    D300AAdc *a = opaque;
    (void)off;
    (void)size;
    a->reg = (uint8_t)val;
    if (a->reg & 0x02) {
        a->reg |= 0x40; /* 完成位 bit6 置 1（仅 D300_A_ADC=1 启用） */
    }
}

static const MemoryRegionOps d300_a_adc_ops = {
    .read = d300_a_adc_read,
    .write = d300_a_adc_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 1 },
};

typedef struct D300AClz {
    MemoryRegion iomem;
    uint32_t val;
} D300AClz;

static uint64_t d300_a_clz_read(void *opaque, hwaddr off, unsigned size)
{
    D300AClz *c = opaque;
    (void)size;
    if (off == 0) {
        return c->val;
    }
    if (off == 8) {
        return c->val ? (uint32_t)__builtin_clz(c->val) : 32u;
    }
    return 0;
}

static void d300_a_clz_write(void *opaque, hwaddr off, uint64_t val,
                             unsigned size)
{
    D300AClz *c = opaque;
    (void)size;
    if (off == 0) {
        c->val = (uint32_t)val;
    }
}

static const MemoryRegionOps d300_a_clz_ops = {
    .read = d300_a_clz_read,
    .write = d300_a_clz_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 4, .max_access_size = 4 },
};

typedef struct D300AUart {
    MemoryRegion iomem;
    hwaddr base;
    hwaddr reg_size; /* 6 for UART0 (0x60..0x65), 16 for UART1 (0x80..0x8F) */
    uint8_t dr_off;  /* 3 for UART0 DR (+3), 7 for UART1 TDR/RDR (+6..+7 BE) */
    uint8_t regs[16]; /* +0:SSR, +1:ESCR, +2:SCR, +3:DR(UART0)/SMR(UART1), +4..5:BGR, +6..7:TDR/RDR(UART1), +C..F:FIFO */
    int sock_fd;     /* optional Unix domain socket (-1 when disabled) */
    /* Optional FIFO RX IRQ support (default-off via D300_A_UART1_IRQ=1) */
    CPUArchState *env;
    uint8_t rx_vec;
    uint8_t rx_lvl;
    QEMUTimer *rx_timer;
    uint8_t rx_buf[64];
    int rx_head;
    int rx_tail;
    int rx_pending_irq;
    int tx_since_fcr;
    int tdre_ready;  /* optional SSR.TDRE (0x02) ready bit (D300_A_UART3=1) */
    /* Optional TX IRQ support (default-off via D300_A_UART3_TX_IRQ=1) */
    uint8_t tx_vec;
    uint8_t tx_lvl;
    int tx_irq_en;
    int tx_any_rx;
    int tx_ack_pending;
    QEMUTimer *tx_timer;
    /* Round 62: IPC 应答帧首末字节成对重映射（默认关，D300_A_IPC_RESP_FIRST）。
     * 把 R60/R61 在 Python 桥接层的时机分离重映射落实到 A UART3 RX 设备模型：
     * c01 协商 8 字节 `01 03 31 31 31 68 00 00` 逐字节原样透传（零延迟、零破坏），
     * 握手完成后与 R60 桥接 spi 阶段逐字节等价：0x01->X'、0xFE->~X'，
     * 使应答帧 `01 00×9 FE` 变为 `X' 00×9 (~X')`，维持 X'+Y'==0xFF 统一校验约定。
     * 默认 ipc_resp_x=0 完全不走映射，默认路径逐字节零改动。 */
    uint8_t ipc_resp_x;   /* 重映射后的帧首字节 X'；0=关闭（默认） */
    int ipc_c01_pos;      /* c01 握手匹配进度 0..8，8=已进入 spi 应答阶段 */
    /* Round 64: 可选映射帧日志（默认关，D300_A_IPC_RESP_LOG=1）。
     * 仅当 ipc_resp_x!=0 且 ipc_resp_log!=0 时，每完成一帧 0x01->X' / 0xFE->~X'
     * 打印一行 `IPC-REMAP frame#N`，使验证 C 侧映射无需侵入式 reglog-on-pc。 */
    int ipc_resp_log;
    uint32_t ipc_resp_frames;
    /* Round 68: FR60 一手 BGR 分频时序（默认关，D300_A_UART_BGR_TIMING=1）。
     * 依据文档汇总的 Infineon FR60 MB91460/91470 硬件手册 USART 章：
     * BGR(+4..+5) 是 16 位重载计数器，精确波特率 b = Φ / (v + 1)，
     * 其中 v=BGR 重载值、Φ=外设机器时钟（D300_A_UART_CLK_HZ，默认 16MHz）。
     * v=0 停止重载计数器；异步模式因内部过采样建议 v>=4。
     * 默认 bgr_timing=0 时仅保留原 BGR 日志、定时器时长逐字节零改动。 */
    int bgr_timing;
    uint64_t clk_hz;
    uint16_t bgr;
    /* Round 70: FR60 手册 AN205225 §2.3.6 / MB91460 Ch.32 异步过采样下限。
     * 异步模式因内部 5 倍过采样，BGR 重载值 v 不得过小（AN205225 最小分频
     * 比 5 → v>=4；MB91460 建议分频比 4 → v>=3）；v=0 停重载计数器。
     * 默认关（bgr_oversample=0）：不改变 R68 分频行为，逐字节零改动。
     * 仅当 bgr_timing=1 且 bgr_oversample=1 时，v!=0 且 v<bgr_min_v 判为
     * 异步过采样非法，d300_a_uart_bps 返回 0（回退固定定时器时长）。 */
    int bgr_oversample;
    uint32_t bgr_min_v;
    /* Round 71: FR80 MB91610 Ch.24 §24.4.7-24.4.9 / §24.5 Table 24-12
     * RX FIFO 相等匹配触发级（默认关，D300_A_UART_FIFO_FBYTE=1）。
     * 依据 Cypress/Infineon FR80 Family MB91610 Series Hardware Manual
     * (CM71-10148 / Spec. # 002-04478 Rev.*A) 一手位定义：
     *   FCR1(+0x0e, 16 位高半字节 bit12..8 映射到字节 bit4..0)：
     *     FSEL=bit0(手册 bit8,0x01)：0→TX=FIFO1/RX=FIFO2；1→TX=FIFO2/RX=FIFO1。
     *   FCR0(+0x0f, 低半字节 bit7..0)：
     *     FE1=bit0(0x01)、FE2=bit1(0x02)、FCL1=bit2(0x04)、FCL2=bit3(0x08)、
     *     FSET=bit4(0x10)、FLD=bit5(0x20)、FLST=bit6(0x40)。
     *   FBYTE2(+0x0c)/FBYTE1(+0x0d)：写=触发接收中断的传送数，读=有效数据数。
     *   §24.5 Table 24-12：RDRF 在「接收数 == FBYTE_RX 设定数」相等匹配时置 1，
     *     而非 >=。FSEL=0→RX=FIFO2/FBYTE2/FE2，FSEL=1→RX=FIFO1/FBYTE1/FE1。
     * 默认 fifo_fbyte=0 完全沿用原 `cnt>=thresh` 路径，逐字节零改动。 */
    int fifo_fbyte;
    uint32_t fbyte_fires; /* 相等匹配触发计数（reset 清） */
    /* Round 77: FR80 MB91610 Ch.24 §24.4.3 / §24.5.1 SSR ORE/RDRF/REC 误码
     * 模型（默认关 D300_A_UART_ORE=1）。u->regs[0] 为 SSR 高字节视图：
     * bit2 RDRF、bit3 ORE、bit4 FRE、bit5 PE、bit7 REC(写 1 清误码、读恒 0)。
     * 默认 0 完全沿用原 SSR 路径，逐字节零改动。 */
    int ssr_ore;
    /* Round 78: FR80 MB91610 Ch.24 §24.4.3 / §24.5.3 SSR 发送侧 TDRE/TBI
     * 模型（默认关 D300_A_UART_TX=1）。u->regs[0] 为 SSR 高字节视图：
     * bit1 TDRE、bit0 TBI；写 TDR 时二者清 0，一帧后 TDRE=1/TBI=1。
     * 默认 ssr_tx=0 完全沿用原发送路径，逐字节零改动。 */
    int ssr_tx;
    int tx_shift_pending;
    int64_t tx_done_ns;
    /* Round 79: FR80 ESCR/SMR 帧格式解码（默认关 D300_A_UART_FRAME_FMT=1）。
     * 仅 UART1(reg_size>=16，ESCR=+1/SMR=+3) 由寄存器推导帧位数，
     * 替代原硬编码 10 位帧；默认 ssr_fmt=0 逐字节零改动。 */
    int ssr_fmt;
    /* Round 80: FR80 FCR0/FCR1 FIFO 清零与使能控制（默认关
     * D300_A_UART_FCR_CTRL=1）。仅 UART1(reg_size>=16，FCR1=+0x0e/
     * FCR0=+0x0f) 按 FSEL 选 FE2/FE1 门控与 FCL2/FCL1 清零；
     * 默认 fcr_ctrl=0 逐字节沿用原 FCR0 写路径、零改动。 */
    int fcr_ctrl;
    /* Round 81: FR80 SMR 工作模式/时钟/位序解码（默认关
     * D300_A_UART_SMR_MODE=1）。仅 UART1(SMR=+3) 诊断输出；
     * 默认 smr_mode=0 逐字节零改动。 */
    int smr_mode;
    /* Round 82: FR80 FCR1:FRIIE 8 时钟接收空闲检测（默认关
     * D300_A_UART_FRIIE=1）。仅 UART1(reg_size>=16) 在 FCR/FBYTE 写路径
     * 输出 FRII-STATE 诊断；frii_last_ns 记录最近接收活动虚拟时刻，
     * 读 RDR / 禁能 FIFO 清 0 重计；默认 frii=0 逐字节零改动。 */
    int frii;
    int64_t frii_last_ns;
    /* Round 242: FRIIE 连续事件时间线（默认关 D300_A_UART_FRIIE_TIMELINE=1） */
    int frii_timeline;
    D300UartFriiTimeline frii_tl;
    int64_t frii_tl_last_ns;
    /* Round 83: FR80 FCR0:FSET/FLD/FLST 与 FCR1:FLSTE/FDRQ/FTIE/FSEL
     * 发送 FIFO 指针保存/重载/重传丢失模型（默认关 D300_A_UART_RTX=1）。
     * 仅 UART1(reg_size>=16) 在 FCR/TDR 写路径输出 RTX-STATE 诊断并推进
     * 指针快照：rtx_rp/rtx_wp 为 6 位发送 FIFO 读/写指针，rtx_saved_rp 为
     * FSET 保存点，rtx_flst 为 FLST 数据丢失标志；默认 rtx=0 零改动。 */
    int rtx;
    int rtx_rp;
    int rtx_wp;
    int rtx_saved_rp;
    int rtx_saved_valid;
    bool rtx_flst;
    /* Round 84: FR80 逐位 TX NRZ 波形引擎（默认关 D300_A_UART_WAVE=1）。
     * 仅 UART1(reg_size>=16) 在 TDR 写路径按 SMR/ESCR/data 输出 WAVE-STATE
     * 诊断；默认 wave==0 逐字节零改动、无新定时器/IRQ。 */
    int wave;
    /* Round 85: FR80 逐位 RX NRZ 波形采样与 PE/FRE 误码检测引擎（默认关
     * D300_A_UART_RXWAVE=1）。仅 UART1(reg_size>=16) 在 RX 字节路径输出
     * RXWAVE-STATE 诊断；默认 rxwave==0 逐字节零改动、无新定时器/IRQ。 */
    int rxwave;
    /* Round 190: FR80 自主逐位 TX 虚拟时钟定时引擎（默认关
     * D300_A_UART_WAVE_TIMING=1）。仅 UART1(reg_size>=16) 且 TDR 写时按
     * BGR 波特率与 Round 84 波形规划连续电平段，由独立 QEMUTimer 推进
     * 并输出 WAVE-TIMING 诊断；默认 wave_timing==0 无新定时器/IRQ、零改动。 */
    int wave_timing;
    QEMUTimer *wt_timer;
    D300UartWaveTiming wt;
    int wt_idx;
    int64_t wt_start_ns;
    bool wt_active;
    /* Round 199: FR80 自主逐位 RX 虚拟时钟采样定时引擎（默认关
     * D300_A_UART_RX_TIMING=1）。仅 UART1(reg_size>=16) 且 RX 字节到达时
     * 按 BGR 波特率与 Round 85 逐位采样口径规划逐位中点采样点，由独立
     * QEMUTimer 推进并输出 RX-TIMING 诊断；默认 rx_timing==0 无定时器零改动。 */
    int rx_timing;
    QEMUTimer *rt_timer;
    D300UartRxTiming rt;
    int rt_idx;
    int64_t rt_start_ns;
    bool rt_active;
    /* Round 204: FR80 连续异步 RX 线路模型（起始边沿检测/毛刺抑制/时钟容差，
     * 默认关 D300_A_UART_RX_LINE=1）。仅 UART1(reg_size>=16) RX 字节路径
     * 构虚拟连续线路并输出 RX-LINE 诊断；默认 rx_line==0 不执行、零改动。 */
    int rx_line;
    int32_t rl_clk_ppm;
    int64_t rl_clock_ns;
    uint32_t rl_frames;
    /* Round 86: FR80 SCR 控制位解码与中断使能聚合（默认关
     * D300_A_UART_SCR=1）。仅 UART1(reg_size>=16) 在 SCR(+2) 写路径输出
     * SCR-STATE 诊断；不接管既有中断仲裁；默认 scr==0 逐字节零改动。 */
    int scr;
    int rie_rx;  /* Round 256: 非 FIFO SCR.RIE RX 模型（默认关 D300_A_UART_RIE_RX） */
    /* Round 102: FR80 时钟同步 mode 2 位串行移位编解码与 SCKE/SOE/BDS 门控
     * （默认关 D300_A_UART_SYNC=1）。仅 UART1(reg_size>=16) 在 TDR 写路径输出
     * SYNC-STATE 诊断；默认 sync==0 逐字节零改动、无新定时器/IRQ。 */
    int sync;
    /* Round 245: FR80 CSIO/FBYTE 帧预算与 SCK 脉冲诊断（默认关
     * D300_A_UART_SYNC_SCK=1）。仅 UART1 TDR 写路径输出 SYNC-SCK 诊断行；
     * 默认 sync_sck==0 逐字节零改动、无新定时器/IRQ。 */
    int sync_sck;
    /* Round 103: FR80 UART3（A↔B IPC 链路 0x90..0x97）寄存器配置与 11 字节帧
     * 契约解码（默认关 D300_A_UART3_IPC=1）。仅 UART3(base==0x90) 在
     * SMR/ESCR/SCR/BGR 写路径输出 IPC3-CFG 诊断；默认 uart3_ipc==0 零改动。 */
    int uart3_ipc;
    /* Round 104: UART3 字节级 11 字节帧滑动窗口与 0x0AD316 校验门诊断
     * （默认关 D300_A_UART3_FRAME=1）。仅 UART3(base==0x90) 在 RX 逐字节
     * 路径聚合、满 11 字节输出 IPC3-FRAME 诊断；默认 uart3_frame==0 零改动。 */
    int uart3_frame;
    D300Uart3Frame uart3_frame_st;
    /* Round 105: UART3 固件 0x0AD304..0x0AD322 长度门/校验门 RAM 状态机
     * （默认关 D300_A_UART3_RXGATE=1）。仅 UART3(base==0x90) 在 RX 逐字节
     * 路径只读客户机 RAM 输出 IPC3-RXGATE 诊断；默认 uart3_rxgate==0 零改动。 */
    int uart3_rxgate;
    /* Round 92: FR80 UART 双 FIFO 独立物理缓冲 (FIFO1/FIFO2)，默认关
     * D300_A_UART_DUALFIFO=1；仅 UART1(reg_size>=16) 启用时生效。 */
    int dualfifo;
    D300UartDualFifo df;
    /* Round 212: FR80 UART TX FIFO 逐字节与移位寄存器电平绑定（默认关
     * D300_A_UART_TXFIFO_BIND=1，需 DUALFIFO=1 且 UART1）；仅诊断输出
     * TXFIFO-BIND，不改变 FIFO 弹出结果/IRQ/RAM/字节流；默认零改动。 */
    int txfifo_bind;
    int64_t txb_clock_ns;
    /* Round 233: FR80 UART 接收 FIFO 多字节排队与满溢出模型（默认关
     * D300_A_UART_RXFIFO_OVF=1，仅 UART1 reg_size>=16）；满 64B 后新字节
     * 丢弃并置 SSR.ORE，SSR 写 REC(bit7)=1 清 ORE；默认零改动。 */
    int rxfifo_ovf;
    D300UartRxOvf rxfifo_st;
} D300AUart;

/* 零延迟单字节映射，结果写 out[0]，恒返回 1。
 * 默认关（ipc_resp_x==0）恒 out[0]=rx，零行为改动。 */
static int d300_a_uart_ipc_remap(D300AUart *u, uint8_t rx, uint8_t out[1])
{
    static const uint8_t c01[8] = {0x01, 0x03, 0x31, 0x31, 0x31, 0x68, 0x00, 0x00};
    const uint8_t X = 0x01, Y = 0xFE; /* R58 统一应答帧 01 00×9 FE */

    if (u->ipc_resp_x == 0) {
        out[0] = rx;
        return 1;
    }
    if (u->ipc_c01_pos < 8) { /* c01 协商阶段：原样透传，同时跟踪握手进度 */
        if (rx == c01[u->ipc_c01_pos]) {
            u->ipc_c01_pos++;
        } else if (rx == c01[0]) {
            u->ipc_c01_pos = 1;
        } else {
            u->ipc_c01_pos = 0;
        }
        out[0] = rx;
        return 1;
    }
    /* spi 应答阶段：与 R60 桥接层逐字节等价的帧首/末字节重映射 */
    if (rx == X) {
        out[0] = u->ipc_resp_x;
    } else if (rx == Y) {
        out[0] = (uint8_t)(~u->ipc_resp_x & 0xFFu);
        /* Round 64：帧末 0xFE->~X' 计一帧映射；仅 D300_A_IPC_RESP_LOG=1 打印。 */
        u->ipc_resp_frames++;
        if (u->ipc_resp_log) {
            qemu_log_mask(LOG_UNIMP,
                          "FR-A-UART[0x%05llx]: IPC-REMAP frame#%u "
                          "0x%02x->0x%02x 0x%02x->0x%02x (X'+Y'=0xFF)\n",
                          (unsigned long long)u->base, u->ipc_resp_frames,
                          X, u->ipc_resp_x, Y, out[0]);
        }
    } else {
        out[0] = rx;
    }
    return 1;
}

/* FR60 手册 AN205225 §2.3.6：异步模式 5 倍过采样要求 BGR 重载值 v >= 4
 * （等价最小分频比 5）；v=0 停重载计数器。返回 1 表示可作为异步分频使用。
 * 默认关（bgr_oversample==0）恒视为合法，不改变 R68 行为。 */
static bool d300_a_uart_bgr_oversample_ok(D300AUart *u, uint32_t v)
{
    if (!u->bgr_oversample || v == 0) {
        return true;
    }
    return v >= u->bgr_min_v;
}

/* FR60 手册：精确波特率 b = Φ / (v + 1)，v=BGR 重载值、Φ=外设机器时钟。
 * v=0 时重载计数器停止；默认关（bgr_timing==0）或未配置时钟返回 0，
 * 表示沿用原固定定时器时长（默认路径逐字节零改动）。
 * Round 70：启用 bgr_oversample 且 v < bgr_min_v 时判异步过采样非法，
 * 同样返回 0 回退固定时长（不等同于 v=0 停计数器）。 */
static uint64_t d300_a_uart_bps(D300AUart *u)
{
    uint32_t v = u->bgr;
    if (!u->bgr_timing || v == 0 || u->clk_hz == 0
        || !d300_a_uart_bgr_oversample_ok(u, v)) {
        return 0;
    }
    return u->clk_hz / (uint64_t)(v + 1);
}

/* 异步帧时长（ns，四舍五入）。默认 10 位帧（1 start + 8 data + 1 stop）；
 * 默认关 D300_A_UART_FRAME_FMT=1 时仅 UART1（reg_size>=16，ESCR=+1/SMR=+3）
 * 按 FR80 Table 24-6/24-8 推导 7..14 位帧，非法数据长度回退 10 位。
 * bps==0 时返回 0，调用方据此回退到既有固定时长。 */
static int64_t d300_a_uart_frame_ns(D300AUart *u)
{
    uint64_t bps = d300_a_uart_bps(u);
    uint64_t frame_bits = 10ULL;

    if (bps == 0) {
        return 0;
    }
    if (u->ssr_fmt && u->reg_size >= 16) {
        int bits = d300_uart_fmt_frame_bits(u->regs[3], u->regs[1]);
        if (bits > 0) {
            frame_bits = (uint64_t)bits;
        }
    }
    return (int64_t)((frame_bits * 1000000000ULL + bps / 2) / bps);
}

static int d300_a_uart_rx_count(D300AUart *u)
{
    if (u->rxfifo_ovf && u->reg_size >= 16) {
        return d300_uart_rxovf_count(&u->rxfifo_st);
    }
    if (u->dualfifo && u->reg_size >= 16) {
        return d300_uart_df_count(&u->df, d300_uart_df_rx_id(u->regs[0x0e]));
    }
    return (u->rx_tail - u->rx_head + (int)sizeof(u->rx_buf)) % (int)sizeof(u->rx_buf);
}

/* Round 256：非 FIFO RIE RX 开启时同步 SSR.RDRF 为当前 RX 非空状态（不写其他位、不写 RAM）。 */
static void d300_a_uart_rie_rx_refresh_rdrf(D300AUart *u)
{
    if (!u->rie_rx || u->reg_size < 16 ||
        d300_uart_fcr_rx_enabled(u->regs[0x0f], u->regs[0x0e])) {
        return;
    }
    u->regs[0] = d300_uart_rie_rx_ssr_rdrf(u->regs[0],
                                          d300_a_uart_rx_count(u), 1);
}

/* FR80 MB91610 Ch.24：FCR1(+0x0e):FSEL 选 RX FIFO 与 FBYTE 寄存器；
 * FSEL=0→RX=FIFO2/FBYTE2(+0x0c)/FE2(bit1)；FSEL=1→RX=FIFO1/FBYTE1(+0x0d)/FE1(bit0)。
 * 默认关（fifo_fbyte==0）或 reg_size<16 返回 0，调用方逐字节沿用原路径。 */
static int d300_a_uart_fbyte_target(D300AUart *u)
{
    if (!u->fifo_fbyte || u->reg_size < 16) {
        return 0;
    }
    return (u->regs[0x0e] & 0x01u) ? (int)u->regs[0x0d] : (int)u->regs[0x0c];
}

/* 确定性纯函数：FR80 MB91610 §24.4.9 / §24.5 Table 24-12 接收中断相等匹配判据。
 * 启用时按 FSEL 选 target、按 FE 门控对应 FIFO，判 target != 0 && cnt == target；
 * 默认关（fifo_fbyte==0）恒返回 false（调用方完全沿用原 cnt>=thresh 路径）。
 * 非恒真：cnt > target 时返回 false，与旧 >= 判据刻意区分。 */
static bool d300_a_uart_fbyte_rx_fire(D300AUart *u, int cnt)
{
    uint8_t fcr0, fcr1;
    int target, fe_mask;

    if (!u->fifo_fbyte || u->reg_size < 16) {
        return false;
    }
    fcr1 = u->regs[0x0e];
    fcr0 = u->regs[0x0f];
    target = d300_a_uart_fbyte_target(u);
    fe_mask = (fcr1 & 0x01u) ? 0x01u : 0x02u; /* FSEL=1→FE1, FSEL=0→FE2 */
    return target != 0 && (fcr0 & fe_mask) != 0 && cnt == target;
}

/* FBYTE-TRIG 诊断行：仅在启用新模型时由 +0x0c..+0x0f 写/读与 RX 触发输出。
 * 严禁在默认关路径调用，保证默认路径逐字节零改动。 */
static void d300_a_uart_fbyte_diag(D300AUart *u, const char *event)
{
    uint8_t fcr0 = u->regs[0x0f];
    uint8_t fcr1 = u->regs[0x0e];
    int fsel = (fcr1 & 0x01u) ? 1 : 0;
    int fbyte = fsel ? (int)u->regs[0x0d] : (int)u->regs[0x0c];
    int cnt = d300_a_uart_rx_count(u);
    bool eq = d300_a_uart_fbyte_rx_fire(u, cnt);

    qemu_log_mask(LOG_UNIMP,
                  "FR-A-UART[0x%05llx]: FBYTE-TRIG %s cnt=%d fbyte=%d "
                  "fcr0=0x%02x fcr1=0x%02x fsel=%d match=%s fires=%u\n",
                  (unsigned long long)u->base, event, cnt, fbyte, fcr0, fcr1,
                  fsel, eq ? "eq" : "ne", (unsigned)u->fbyte_fires);
}

/* Round 82：FR80 MB91610 §24.14.2 / §24.21.11 Table 24-47 FRIIE 8 时钟
 * 接收空闲诊断行。仅在启用新模型（u->frii）时由 UART1 FCR/FBYTE 写路径
 * 调用，输出纯函数全部输入与结果，供探针逐行确定性重放；默认关路径不调用。 */
static void d300_a_uart_frii_diag(D300AUart *u, const char *event)
{
    uint8_t fcr0 = u->regs[0x0f];
    uint8_t fcr1 = u->regs[0x0e];
    int fsel = d300_uart_fcr_rx_fifo(fcr1);
    int target = fsel ? (int)u->regs[0x0d] : (int)u->regs[0x0c];
    int cnt = d300_a_uart_rx_count(u);
    int64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    uint64_t bps = d300_a_uart_bps(u);
    int64_t bit_ns = (bps > 0) ? (1000000000LL / (int64_t)bps) : 10000LL;
    int64_t dt = now - u->frii_last_ns;
    int idle_clocks = (dt > 0 && bit_ns > 0) ? (int)(dt / bit_ns) : 0;
    bool en = d300_uart_fcr_rx_enabled(fcr0, fcr1);
    bool frii_en = d300_uart_frii_enabled(fcr1);
    bool match = d300_uart_frii_match_rdrf(cnt, target);
    bool idle_rdrf = d300_uart_frii_idle_rdrf(fcr1, cnt, target, idle_clocks);
    bool rdrf = d300_uart_frii_rdrf(fcr1, cnt, target, idle_clocks);

    if (idle_clocks > 255) {
        idle_clocks = 255; /* 诊断行上限钳位，纯函数判 >=8 不受影响 */
    }
    /* 接收中断 SCR:RIE 位偏移沿用固件实测、未在本模型强行接管；
     * rx_irq 纯函数由 selftest 显式 rie 输入确定性覆盖，诊断行仅记录 RDRF 置位。 */
    qemu_log_mask(LOG_UNIMP,
                  "FR-A-UART[0x%05llx]: FRII-STATE %s fcr1=0x%02x fcr0=0x%02x "
                  "cnt=%d target=%d idle=%d en=%d frii=%d match=%d "
                  "idle_rdrf=%d rdrf=%d\n",
                  (unsigned long long)u->base, event, fcr1, fcr0,
                  cnt, target, idle_clocks, en ? 1 : 0, frii_en ? 1 : 0,
                  match ? 1 : 0, idle_rdrf ? 1 : 0, rdrf ? 1 : 0);
}

/* Round 242：FRIIE 连续事件时间线诊断。仅在 u->frii_timeline 时调用；
 * 用虚拟时钟差推进空闲计数，输出全部状态供探针逐事件重放；不改数据路径。 */
static void d300_a_uart_frii_tl_advance(D300AUart *u)
{
    int64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    uint64_t bps = d300_a_uart_bps(u);
    int64_t bit_ns = (bps > 0) ? (1000000000LL / (int64_t)bps) : 10000LL;
    int64_t dt = now - u->frii_tl_last_ns;
    int clocks = (dt > 0 && bit_ns > 0) ? (int)(dt / bit_ns) : 0;

    if (clocks > 255) {
        clocks = 255;
    }
    d300_uart_frii_tl_tick(&u->frii_tl, clocks);
    u->frii_tl_last_ns = now;
}

static void d300_a_uart_frii_tl_emit(D300AUart *u, const char *event)
{
    qemu_log_mask(LOG_UNIMP,
                  "FR-A-UART[0x%05llx]: FRII-TIMELINE ev=%s fcr1=0x%02x "
                  "fcr0=0x%02x target=%d cnt=%d idle=%d rie=%d en=%d "
                  "rdrf=%d irq=%d evcnt=%u\n",
                  (unsigned long long)u->base, event,
                  u->frii_tl.fcr1, u->frii_tl.fcr0, u->frii_tl.target,
                  u->frii_tl.rx_cnt, u->frii_tl.idle_clocks,
                  u->frii_tl.rie ? 1 : 0, u->frii_tl.rx_enabled ? 1 : 0,
                  u->frii_tl.rdrf ? 1 : 0, u->frii_tl.irq ? 1 : 0,
                  u->frii_tl.events);
}

static void d300_a_uart_frii_tl_on_rx(D300AUart *u)
{
    d300_a_uart_frii_tl_advance(u);
    d300_uart_frii_tl_rx(&u->frii_tl, d300_a_uart_rx_count(u));
    u->frii_tl_last_ns = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    d300_a_uart_frii_tl_emit(u, "rx");
}

static void d300_a_uart_frii_tl_on_rdr(D300AUart *u)
{
    d300_a_uart_frii_tl_advance(u);
    d300_uart_frii_tl_rdr(&u->frii_tl, d300_a_uart_rx_count(u));
    d300_a_uart_frii_tl_emit(u, "rdr");
}

static void d300_a_uart_frii_tl_on_fcr(D300AUart *u, hwaddr a, uint8_t b)
{
    uint8_t fcr0 = u->regs[0x0f];
    uint8_t fcr1 = u->regs[0x0e];
    int fsel = d300_uart_fcr_rx_fifo(fcr1);
    int target = fsel ? (int)u->regs[0x0d] : (int)u->regs[0x0c];
    bool clear = (a == 0x0f)
        && (b & (u->fifo_fbyte ? 0x0cu : 0x04u)) != 0;
    bool rie = d300_uart_scr_rie(u->regs[2]);

    d300_a_uart_frii_tl_advance(u);
    d300_uart_frii_tl_config(&u->frii_tl, fcr0, fcr1, target,
                             d300_a_uart_rx_count(u), clear);
    d300_uart_frii_tl_set_rie(&u->frii_tl, rie);
    d300_a_uart_frii_tl_emit(u, a == 0x0f ? "fcr0" : "fcr1");
}

/* Round 83：FR80 MB91610 §24.4.7 Table 24-9 / §24.4.8 Table 24-23 /
 * §24.21.10 Table 24-46 FSET/FLD/FLST 发送 FIFO 重传控制诊断行。
 * 仅在启用新模型（u->rtx）时由 UART1 FCR/TDR 写路径调用，输出纯函数
 * 全部输入与结果，供探针逐行确定性重放；默认关路径不调用。 */
static void d300_a_uart_rtx_diag(D300AUart *u, const char *event)
{
    uint8_t fcr1 = u->regs[0x0e];
    uint8_t fcr0 = u->regs[0x0f];

    qemu_log_mask(LOG_UNIMP,
                  "FR-A-UART[0x%05llx]: RTX-STATE %s fcr1=0x%02x fcr0=0x%02x "
                  "tx_fifo=%d fe_on=%d flste=%d fdrq=%d tx_irq=%d "
                  "fset=%d fld=%d flst_wr=%d sv=%d rp=%d wp=%d srp=%d "
                  "clr_flst=%d clr_fcl=%d flst=%d rp_out=%d\n",
                  (unsigned long long)u->base, event, fcr1, fcr0,
                  d300_uart_rtx_tx_fifo(fcr1),
                  d300_uart_rtx_tx_fe_on(fcr0, fcr1) ? 1 : 0,
                  d300_uart_rtx_flste_enabled(fcr1) ? 1 : 0,
                  d300_uart_rtx_fdrq(fcr1) ? 1 : 0,
                  d300_uart_rtx_tx_irq(fcr1) ? 1 : 0,
                  (fcr0 & D300_UART_FCR0_FSET) ? 1 : 0,
                  (fcr0 & D300_UART_FCR0_FLD) ? 1 : 0,
                  (fcr0 & D300_UART_FCR0_FLST) ? 1 : 0,
                  u->rtx_saved_valid, u->rtx_rp, u->rtx_wp, u->rtx_saved_rp,
                  d300_uart_rtx_flst_clr(fcr0, u->rtx_flst) ? 1 : 0,
                  d300_uart_rtx_flst_clr_on_fcl(fcr0, fcr1,
                                                u->rtx_flst) ? 1 : 0,
                  u->rtx_flst ? 1 : 0, u->rtx_rp);
}

/* Round 84：FR80 MB91610 §24.5.3 Fig.24-16/17 / §24.4.2 Table 24-6 /
 * §24.4.4 Table 24-8 / §24.6 Fig.24-21 逐位 TX NRZ 波形诊断行。
 * 仅在启用新模型（u->wave）且 UART1 TDR 写路径调用，输出纯函数全部输入与
 * 逐位波形，供探针逐行确定性重放；默认关路径不调用。 */
static void d300_a_uart_wave_diag(D300AUart *u, uint8_t data)
{
    uint8_t smr = u->regs[3];
    uint8_t escr = u->regs[1];
    char bits[96];

    d300_uart_wave_render(smr, escr, data, bits, sizeof(bits));
    qemu_log_mask(LOG_UNIMP,
                  "FR-A-UART[0x%05llx]: WAVE-STATE smr=0x%02x escr=0x%02x "
                  "data=0x%02x len=%d idle=%d start=%d stop=%d inv=%d msb=%d "
                  "bits=[%s]\n",
                  (unsigned long long)u->base, smr, escr, data,
                  d300_uart_wave_len(smr, escr),
                  d300_uart_wave_idle(escr), d300_uart_wave_start(escr),
                  d300_uart_wave_stop(escr),
                  d300_uart_wave_inv(escr) ? 1 : 0,
                  d300_uart_wave_msb_first(smr) ? 1 : 0, bits);
}

/* Round 190：FR80 MB91610 Ch.24 §24.5.3 Fig.24-16/17 / §24.4.2 Table 24-6 /
 * §24.4.4 Table 24-8 / §24.6 Fig.24-21 / §24.4.8 自主逐位 TX 定时引擎。
 * 仅在 D300_A_UART_WAVE_TIMING=1 且 UART1 TDR 写路径调用；按 BGR 波特率
 * 规划连续电平段并由 QEMUTimer 在虚拟时钟段边界推进，默认关无新定时器。 */
static void d300_a_uart_wavetiming_cancel(D300AUart *u)
{
    if (u->wt_timer) {
        timer_del(u->wt_timer);
    }
    u->wt_active = false;
    u->wt_idx = 0;
    u->wt_start_ns = 0;
}

static void d300_a_uart_wavetiming_cb(void *opaque)
{
    D300AUart *u = opaque;
    int64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    int next_idx;

    if (!u->wt_active) {
        return;
    }
    next_idx = u->wt_idx + 1;
    if (next_idx < u->wt.nruns) {
        const D300UartWaveSeg *s = &u->wt.seg[next_idx];
        int64_t due = u->wt_start_ns + s->offset_ns;
        int64_t end_due = due + s->duration_ns;

        u->wt_idx = next_idx;
        qemu_log_mask(LOG_UNIMP,
                      "FR-A-UART[0x%05llx]: WAVE-TIMING SEG idx=%d off=%lld "
                      "dur=%lld due=%lld now=%lld lvl=%u\n",
                      (unsigned long long)u->base, next_idx,
                      (long long)s->offset_ns, (long long)s->duration_ns,
                      (long long)due, (long long)now, (unsigned)s->level);
        timer_mod(u->wt_timer, end_due);
    } else {
        int64_t due = u->wt_start_ns + u->wt.frame_ns;

        qemu_log_mask(LOG_UNIMP,
                      "FR-A-UART[0x%05llx]: WAVE-TIMING END idx=%d off=%lld "
                      "due=%lld now=%lld\n",
                      (unsigned long long)u->base, next_idx,
                      (long long)u->wt.frame_ns, (long long)due,
                      (long long)now);
        u->wt_active = false;
    }
}

static void d300_a_uart_wavetiming_start(D300AUart *u, uint8_t data)
{
    D300UartWaveTiming plan;
    const D300UartWaveSeg *s0;
    uint64_t bps;
    int64_t bit_ns;
    int nruns;
    int64_t now;

    if (!u->wave_timing || !u->wt_timer || u->reg_size < 16) {
        return;
    }
    if (u->wt_active) {
        timer_del(u->wt_timer);
        u->wt_active = false;
    }
    bps = d300_a_uart_bps(u);
    if (bps == 0) {
        qemu_log_mask(LOG_UNIMP,
                      "FR-A-UART[0x%05llx]: WAVE-TIMING SKIP data=0x%02x "
                      "bgr=0x%04x bps=0\n",
                      (unsigned long long)u->base, data, (unsigned)u->bgr);
        return;
    }
    bit_ns = d300_uart_wavetiming_bit_ns(bps);
    nruns = d300_uart_wavetiming_build(u->regs[3], u->regs[1], data,
                                       bit_ns, &plan);
    if (nruns <= 0) {
        qemu_log_mask(LOG_UNIMP,
                      "FR-A-UART[0x%05llx]: WAVE-TIMING SKIP data=0x%02x "
                      "bgr=0x%04x bps=%llu bit_ns=%lld invalid\n",
                      (unsigned long long)u->base, data, (unsigned)u->bgr,
                      (unsigned long long)bps, (long long)bit_ns);
        return;
    }
    now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    u->wt = plan;
    u->wt_idx = 0;
    u->wt_start_ns = now;
    u->wt_active = true;
    qemu_log_mask(LOG_UNIMP,
                  "FR-A-UART[0x%05llx]: WAVE-TIMING PLAN data=0x%02x "
                  "smr=0x%02x escr=0x%02x bgr=0x%04x clk=%llu bps=%llu "
                  "bit_ns=%lld bits=%d runs=%d edges=%d frame_ns=%lld "
                  "start=%lld\n",
                  (unsigned long long)u->base, data, u->regs[3], u->regs[1],
                  (unsigned)u->bgr, (unsigned long long)u->clk_hz,
                  (unsigned long long)bps, (long long)bit_ns, u->wt.nbits,
                  u->wt.nruns, d300_uart_wavetiming_edges(&u->wt),
                  (long long)u->wt.frame_ns, (long long)now);
    s0 = &u->wt.seg[0];
    qemu_log_mask(LOG_UNIMP,
                  "FR-A-UART[0x%05llx]: WAVE-TIMING SEG idx=0 off=%lld "
                  "dur=%lld due=%lld now=%lld lvl=%u\n",
                  (unsigned long long)u->base, (long long)s0->offset_ns,
                  (long long)s0->duration_ns, (long long)now,
                  (long long)now, (unsigned)s0->level);
    timer_mod(u->wt_timer, now + s0->duration_ns);
}

/* Round 199：FR80 MB91610 Ch.24 §24.5.1 Fig.24-13 / §24.4.2 Table 24-6 /
 * §24.4.4 Table 24-8 / §24.4.8 BGR 自主逐位 RX 采样定时引擎。仅在
 * D300_A_UART_RX_TIMING=1 且 UART1 RX 字节路径调用；按 BGR 波特率在每帧
 * 逐位中点规划虚拟时钟采样点并由 QEMUTimer 推进，默认关无新定时器。 */
static void d300_a_uart_rxtiming_cancel(D300AUart *u)
{
    if (u->rt_timer) {
        timer_del(u->rt_timer);
    }
    u->rt_active = false;
    u->rt_idx = 0;
    u->rt_start_ns = 0;
}

static void d300_a_uart_rxtiming_cb(void *opaque)
{
    D300AUart *u = opaque;
    int64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);

    if (!u->rt_active) {
        return;
    }
    if (u->rt_idx < u->rt.nbits) {
        int idx = u->rt_idx;
        int64_t due = u->rt_start_ns + u->rt.sample_ns[idx];

        qemu_log_mask(LOG_UNIMP,
                      "FR-A-UART[0x%05llx]: RX-TIMING SAMPLE idx=%d off=%lld "
                      "due=%lld now=%lld lvl=%u\n",
                      (unsigned long long)u->base, idx,
                      (long long)u->rt.sample_ns[idx], (long long)due,
                      (long long)now, (unsigned)u->rt.bits[idx]);
        u->rt_idx++;
        if (u->rt_idx < u->rt.nbits) {
            timer_mod(u->rt_timer,
                      u->rt_start_ns + u->rt.sample_ns[u->rt_idx]);
        } else {
            timer_mod(u->rt_timer, u->rt_start_ns + u->rt.frame_ns);
        }
    } else {
        uint16_t dec = 0;
        uint8_t err = 0;
        int64_t due = u->rt_start_ns + u->rt.frame_ns;

        (void)d300_uart_rxtiming_eval(u->rt.smr, u->rt.escr, u->rt.bits,
                                      &dec, &err);
        qemu_log_mask(LOG_UNIMP,
                      "FR-A-UART[0x%05llx]: RX-TIMING END idx=%d off=%lld "
                      "due=%lld now=%lld data=0x%03x err=0x%02x\n",
                      (unsigned long long)u->base, u->rt_idx,
                      (long long)u->rt.frame_ns, (long long)due,
                      (long long)now, (unsigned)dec, (unsigned)err);
        u->rt_active = false;
    }
}

static void d300_a_uart_rxtiming_start(D300AUart *u, uint8_t data)
{
    D300UartRxTiming plan;
    uint64_t bps;
    int64_t bit_ns;
    int nbits;
    int64_t now;

    if (!u->rx_timing || !u->rt_timer || u->reg_size < 16) {
        return;
    }
    if (u->rt_active) {
        int64_t off = u->rt_idx < u->rt.nbits
            ? u->rt.sample_ns[u->rt_idx] : u->rt.frame_ns;
        timer_del(u->rt_timer);
        qemu_log_mask(LOG_UNIMP,
                      "FR-A-UART[0x%05llx]: RX-TIMING ABORT idx=%d off=%lld "
                      "data=0x%02x\n",
                      (unsigned long long)u->base, u->rt_idx, (long long)off,
                      data);
        u->rt_active = false;
    }
    bps = d300_a_uart_bps(u);
    if (bps == 0) {
        qemu_log_mask(LOG_UNIMP,
                      "FR-A-UART[0x%05llx]: RX-TIMING SKIP data=0x%02x "
                      "bgr=0x%04x bps=0\n",
                      (unsigned long long)u->base, data, (unsigned)u->bgr);
        return;
    }
    bit_ns = d300_uart_rxtiming_bit_ns(bps);
    nbits = d300_uart_rxtiming_build(u->regs[3], u->regs[1], data,
                                     bit_ns, &plan);
    if (nbits <= 0) {
        qemu_log_mask(LOG_UNIMP,
                      "FR-A-UART[0x%05llx]: RX-TIMING SKIP data=0x%02x "
                      "bgr=0x%04x bps=%llu bit_ns=%lld invalid\n",
                      (unsigned long long)u->base, data, (unsigned)u->bgr,
                      (unsigned long long)bps, (long long)bit_ns);
        return;
    }
    now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    u->rt = plan;
    u->rt_idx = 0;
    u->rt_start_ns = now;
    u->rt_active = true;
    qemu_log_mask(LOG_UNIMP,
                  "FR-A-UART[0x%05llx]: RX-TIMING PLAN data=0x%02x "
                  "smr=0x%02x escr=0x%02x bgr=0x%04x clk=%llu bps=%llu "
                  "bit_ns=%lld bits=%d frame_ns=%lld sample0=%lld last=%lld "
                  "start=%lld\n",
                  (unsigned long long)u->base, data, u->rt.smr, u->rt.escr,
                  (unsigned)u->bgr, (unsigned long long)u->clk_hz,
                  (unsigned long long)bps, (long long)bit_ns, u->rt.nbits,
                  (long long)u->rt.frame_ns,
                  (long long)u->rt.sample_ns[0],
                  (long long)u->rt.last_sample_ns, (long long)now);
    timer_mod(u->rt_timer, now + u->rt.sample_ns[0]);
}

/* Round 204：FR80 MB91610 Ch.24 §24.5.1 Fig.24-13 / §24.4.2 Table 24-6 /
 * §24.4.4 Table 24-8 / §24.4.8 BGR 连续异步 RX 线路诊断模型。仅在
 * D300_A_UART_RX_LINE=1 且 UART1 RX 字节路径调用；把每个 RX 字节展开为
 * 「1 bit 空闲 + 逐位电平帧」的虚拟连续线路，检测空闲→起始边沿、以
 * min_active=bit_ns/2 抑制短毛刺，并按接收端位周期（含 CLK_PPM 偏差）
 * 逐位中点采样解码；默认关不调用、无日志、零改动。 */
static void d300_a_uart_rxline_diag(D300AUart *u, uint8_t data)
{
    D300UartRxLine line;
    D300UartRxLineRx rx;
    uint64_t bps;
    int64_t bit_ns;
    int64_t min_active_ns;
    int64_t frame_abs;
    int64_t edge_abs;
    int64_t total_abs;
    int nsegs;
    int rc;
    int pos;
    uint32_t idx;

    if (!u->rx_line || u->reg_size < 16) {
        return;
    }
    bps = d300_a_uart_bps(u);
    if (bps == 0) {
        qemu_log_mask(LOG_UNIMP,
                      "FR-A-UART[0x%05llx]: RX-LINE SKIP data=0x%02x "
                      "bgr=0x%04x bps=0\n",
                      (unsigned long long)u->base, data, (unsigned)u->bgr);
        return;
    }
    bit_ns = d300_uart_wavetiming_bit_ns(bps);
    nsegs = d300_uart_rxline_build(u->regs[3], u->regs[1], data, bit_ns,
                                   bit_ns, &line);
    if (nsegs <= 0) {
        qemu_log_mask(LOG_UNIMP,
                      "FR-A-UART[0x%05llx]: RX-LINE SKIP data=0x%02x "
                      "smr=0x%02x escr=0x%02x bit_ns=%lld invalid\n",
                      (unsigned long long)u->base, data, u->regs[3],
                      u->regs[1], (long long)bit_ns);
        return;
    }
    min_active_ns = bit_ns / 2;
    memset(&rx, 0, sizeof(rx));
    rc = d300_uart_rxline_receive(&line, 0, min_active_ns, u->rl_clk_ppm, &rx);
    idx = u->rl_frames;
    total_abs = u->rl_clock_ns + line.total_ns;
    qemu_log_mask(LOG_UNIMP,
                  "FR-A-UART[0x%05llx]: RX-LINE PLAN idx=%u data=0x%02x "
                  "smr=0x%02x escr=0x%02x bgr=0x%04x clk=%llu bps=%llu "
                  "bit_ns=%lld idle_ns=%lld segs=%d total_ns=%lld "
                  "idle_lvl=%u start_lvl=%u min_active=%lld ppm=%d "
                  "start=%lld\n",
                  (unsigned long long)u->base, idx, data, u->regs[3],
                  u->regs[1], (unsigned)u->bgr,
                  (unsigned long long)u->clk_hz, (unsigned long long)bps,
                  (long long)bit_ns, (long long)bit_ns, nsegs,
                  (long long)line.total_ns, (unsigned)line.idle_level,
                  (unsigned)line.start_level, (long long)min_active_ns,
                  (int)u->rl_clk_ppm, (long long)u->rl_clock_ns);
    if (!rx.start_found) {
        qemu_log_mask(LOG_UNIMP,
                      "FR-A-UART[0x%05llx]: RX-LINE NOSTART idx=%u "
                      "data=0x%02x start=%lld total=%lld\n",
                      (unsigned long long)u->base, idx, data,
                      (long long)u->rl_clock_ns, (long long)total_abs);
    } else if (rc <= 0) {
        edge_abs = u->rl_clock_ns + rx.edge_ns;
        qemu_log_mask(LOG_UNIMP,
                      "FR-A-UART[0x%05llx]: RX-LINE REJECT idx=%u "
                      "data=0x%02x edge=%lld rejected=%d start=%lld\n",
                      (unsigned long long)u->base, idx, data,
                      (long long)edge_abs, (int)rx.start_rejected,
                      (long long)u->rl_clock_ns);
    } else {
        edge_abs = u->rl_clock_ns + rx.edge_ns;
        frame_abs = (int64_t)rc * bit_ns;
        for (pos = 0; pos < rc; pos++) {
            qemu_log_mask(LOG_UNIMP,
                          "FR-A-UART[0x%05llx]: RX-LINE SAMPLE idx=%u "
                          "pos=%d off=%lld lvl=%u\n",
                          (unsigned long long)u->base, idx, pos,
                          (long long)rx.sample_ns[pos],
                          (unsigned)rx.samples[pos]);
        }
        qemu_log_mask(LOG_UNIMP,
                      "FR-A-UART[0x%05llx]: RX-LINE FRAME idx=%u "
                      "data_in=0x%02x edge=%lld start_sample=%lld "
                      "frame_ns=%lld rx_bit_ns=%lld data=0x%03x err=0x%02x "
                      "nbits=%d start=%lld total=%lld\n",
                      (unsigned long long)u->base, idx, data,
                      (long long)edge_abs,
                      (long long)(edge_abs + rx.sample_ns[0]),
                      (long long)frame_abs, (long long)rx.rx_bit_ns,
                      (unsigned)rx.data, (unsigned)rx.err, rc,
                      (long long)u->rl_clock_ns, (long long)total_abs);
    }
    u->rl_clock_ns = total_abs;
    u->rl_frames++;
}

/* Round 102：FR80 MB91610 §24.4.2 Table 24-6 / §24.4.4 Table 24-8 /
 * §24.5.2 时钟同步 mode 2 位串行移位诊断行。仅在启用新模型（u->sync）且
 * UART1 TDR 写路径调用，输出纯函数全部输入与逐位移出位串/SCK 脉冲数供探针
 * 确定性重放；默认关路径不调用。 */
static void d300_a_uart_sync_diag(D300AUart *u, uint8_t data)
{
    uint8_t smr = u->regs[3];
    uint8_t escr = u->regs[1];
    char seq[16];
    int n = d300_uart_sync_shift(smr, escr, data, seq, sizeof(seq));

    qemu_log_mask(LOG_UNIMP,
                  "FR-A-UART[0x%05llx]: SYNC-STATE smr=0x%02x escr=0x%02x "
                  "data=0x%02x role=%d active=%d bits=%d sck=%d seq=[%s]\n",
                  (unsigned long long)u->base, smr, escr, data,
                  d300_uart_sync_role(smr),
                  d300_uart_sync_tx_active(smr) ? 1 : 0,
                  d300_uart_sync_frame_bits(smr, escr),
                  d300_uart_sync_sck_pulses(smr, escr), n > 0 ? seq : "-");
}

/* Round 245：FR80 MB91610 §24.4.7-24.4.9 FCR1/FCR0/FBYTE 与 §24.5.2 CSIO
 * operation 帧预算/SCK 脉冲诊断行；仅在启用 u->sync_sck 且 UART1 TDR 写路径
 * 调用，输出纯函数全部输入与 frames/bits/pulses/edges 供探针重放；默认关零改动。 */
static void d300_a_uart_sync_sck_diag(D300AUart *u, uint8_t data)
{
    D300UartSyncSckPlan plan;
    uint8_t smr = u->regs[3];
    uint8_t escr = u->regs[1];
    uint8_t fcr0 = u->regs[0x0f];
    uint8_t fcr1 = u->regs[0x0e];
    uint8_t fbyte1 = u->regs[0x0d];
    uint8_t fbyte2 = u->regs[0x0c];

    d300_uart_sync_sck_plan(smr, escr, fcr0, fcr1, fbyte1, fbyte2, &plan);
    qemu_log_mask(LOG_UNIMP,
                  "FR-A-UART[0x%05llx]: SYNC-SCK data=0x%02x smr=0x%02x "
                  "escr=0x%02x fcr0=0x%02x fcr1=0x%02x role=%d fifo=%d "
                  "fe=%d fbyte=%d frames=%d bits=%d pulses=%d edges=%d\n",
                  (unsigned long long)u->base, data, smr, escr, fcr0, fcr1,
                  plan.role, plan.tx_fifo, plan.fe, plan.fbyte,
                  plan.frames, plan.bits, plan.pulses, plan.edges);
}

/* Round 85：FR80 MB91610 §24.5.1 Fig.24-13 / §24.4.3 Table 24-7 /
 * §24.4.4 Table 24-8 / §24.6 Fig.24-21 逐位 RX NRZ 采样与 PE/FRE 诊断行。
 * 用 Round 84 逐位波形引擎按当前 SMR/ESCR/data 生成 0/1 逻辑电平序列，
 * 再以 RX 采样纯函数做去反相/位序重组/校验与停止位核验；仅启用新模型
 * （u->rxwave）且 UART1 RX 字节路径调用，输出纯函数全部输入与结果供探针
 * 逐行确定性重放；默认关路径不调用。 */
static void d300_a_uart_rxwave_diag(D300AUart *u, uint8_t data)
{
    uint8_t smr = u->regs[3];
    uint8_t escr = u->regs[1];
    int len = d300_uart_wave_len(smr, escr);
    uint8_t bits[16] = { 0 };
    uint8_t err, ssr;
    uint16_t dec;
    int pos;

    if (len <= 0 || len > (int)sizeof(bits)) {
        return;
    }
    for (pos = 0; pos < len; pos++) {
        bits[pos] = d300_uart_wave_bit(smr, escr, data, pos);
    }
    err = d300_uart_rxwave_errors(smr, escr, bits);
    dec = d300_uart_rxwave_decode(smr, escr, bits);
    ssr = d300_uart_rxwave_ssr_on_frame(u->regs[0], smr, escr, bits,
                                        (u->regs[0] & D300_UART_SSR_RDRF) != 0);
    qemu_log_mask(LOG_UNIMP,
                  "FR-A-UART[0x%05llx]: RXWAVE-STATE smr=0x%02x escr=0x%02x "
                  "data=0x%02x ssr_in=0x%02x len=%d start_ok=%u parity_ok=%u "
                  "stop_ok=%u err=0x%02x decoded=0x%03x ssr=0x%02x\n",
                  (unsigned long long)u->base, smr, escr, data, u->regs[0],
                  len,
                  d300_uart_rxwave_start_ok(escr, bits) ? 1 : 0,
                  d300_uart_rxwave_parity_ok(smr, escr, bits) ? 1 : 0,
                  d300_uart_rxwave_stop_ok(smr, escr, bits) ? 1 : 0,
                  err, (unsigned)dec, ssr);
}

/* Round 83：按当前 FCR0/FCR1 与指针快照推进 RTX 状态（仅 FCR0 写路径调用）。
 * Table 24-46：FSET=1 保存读指针；写 1 到 FLST 或对应 FCLx 复位 FLST；
 * FLD=1 且 FLST=0 且发送 FIFO 禁能时重载读指针。 */
static void d300_a_uart_rtx_on_fcr0(D300AUart *u, uint8_t fcr0)
{
    uint8_t fcr1 = u->regs[0x0e];

    if (fcr0 & D300_UART_FCR0_FSET) {
        u->rtx_saved_rp = u->rtx_rp;
        u->rtx_saved_valid = 1;
    }
    u->rtx_flst = d300_uart_rtx_flst_clr(fcr0, u->rtx_flst);
    u->rtx_flst = d300_uart_rtx_flst_clr_on_fcl(fcr0, fcr1, u->rtx_flst);
    u->rtx_rp = d300_uart_rtx_fld_reload(
        fcr0, u->rtx_flst, d300_uart_rtx_tx_fe_on(fcr0, fcr1),
        u->rtx_saved_valid != 0, u->rtx_saved_rp, u->rtx_rp);
}

/* Round 105：只读客户机 A 侧 RAM 的大端 16 位变量（不改写、不伪造）。 */
static bool d300_uart3_rxgate_read16(uint32_t addr, uint16_t *out)
{
    uint8_t buf[2];

    if (address_space_read(&address_space_memory, addr,
                           MEMTXATTRS_UNSPECIFIED, buf, 2) != MEMTX_OK) {
        return false;
    }
    *out = (uint16_t)(((uint16_t)buf[0] << 8) | (uint16_t)buf[1]);
    return true;
}

/* Round 105：UART3 逐字节 RX 路径只读观测固件长度门/校验门 RAM 状态。
 * 仅诊断输出，不改客户机 RAM/UART3 寄存器/定时器/IRQ、不伪造上游事件。 */
static void d300_a_uart3_rxgate_diag(D300AUart *u, uint8_t b)
{
    uint16_t len = 0, w41848 = 0, count = 0, flags = 0, target;
    uint8_t abuf[1];
    uint8_t accum;
    bool last_add = false;
    int eval;

    if (!d300_uart3_rxgate_read16(D300_UART3_RXGATE_LEN_ADDR, &len)
        || !d300_uart3_rxgate_read16(D300_UART3_RXGATE_W41848_ADDR, &w41848)
        || !d300_uart3_rxgate_read16(D300_UART3_RXGATE_COUNT_ADDR, &count)
        || !d300_uart3_rxgate_read16(D300_UART3_RXGATE_FLAGS_ADDR, &flags)) {
        return;
    }
    if (address_space_read(&address_space_memory,
                           D300_UART3_RXGATE_ACCUM_ADDR,
                           MEMTXATTRS_UNSPECIFIED, abuf, 1) != MEMTX_OK) {
        return;
    }
    accum = abuf[0];
    target = d300_uart3_rxgate_len_target(len, w41848);
    eval = d300_uart3_rxgate_eval(len, w41848, count, accum, &last_add);
    qemu_log_mask(LOG_UNIMP,
                  "FR-A-UART[0x%05llx]: IPC3-RXGATE rx=0x%02x len=%u "
                  "w41848=0x%04x count=%u accum=0x%02x flags=0x%04x "
                  "target=%u len_pass=%d cksum_pass=%d eval=%d last_add=%d\n",
                  (unsigned long long)u->base, (unsigned)b,
                  (unsigned)len, (unsigned)w41848, (unsigned)count,
                  (unsigned)accum, (unsigned)flags, (unsigned)target,
                  d300_uart3_rxgate_len_pass(count, target) ? 1 : 0,
                  d300_uart3_rxgate_cksum_pass(accum) ? 1 : 0,
                  eval, last_add ? 1 : 0);
}

/* Round 233: cap non-blocking drain per poll when rxfifo_ovf bypasses rx_buf limit. */
#define D300_A_UART_RXOVF_POLL_BUDGET 256

static void d300_a_uart_rx_poll(D300AUart *u)
{
    uint8_t rx;
    int rxovf_budget = D300_A_UART_RXOVF_POLL_BUDGET;
    while (u->sock_fd >= 0 && (u->rxfifo_ovf
                              ? (rxovf_budget-- > 0)
                              : (d300_a_uart_rx_count(u) < (int)sizeof(u->rx_buf) - 2))) {
        ssize_t n = recv(u->sock_fd, &rx, 1, MSG_DONTWAIT);
        if (n != 1) {
            break;
        }
        uint8_t b;
        d300_a_uart_ipc_remap(u, rx, &b);
        if (u->uart3_frame) {
            /* Round 104：逐字节滑窗聚合 11 字节帧并核验 0x0AD316 校验门。
             * 仅诊断输出，不改 rx_buf/寄存器/IRQ、不伪造上游事件。 */
            bool full = d300_uart3_frame_push(&u->uart3_frame_st, b);
            if (full && d300_env_on("D300_A_UART3_FRAME_LOG")) {
                const D300Uart3Frame *fs = &u->uart3_frame_st;
                int gate = d300_uart3_frame_gate(fs->win);
                qemu_log_mask(LOG_UNIMP,
                              "FR-A-UART[0x%05llx]: IPC3-FRAME frame=%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x "
                              "gate=%d frames=%llu pass=%llu fail=%llu\n",
                              (unsigned long long)u->base,
                              fs->win[0], fs->win[1], fs->win[2], fs->win[3],
                              fs->win[4], fs->win[5], fs->win[6], fs->win[7],
                              fs->win[8], fs->win[9], fs->win[10],
                              gate, (unsigned long long)fs->frames,
                              (unsigned long long)fs->pass,
                              (unsigned long long)fs->fail);
            }
        }
        if (u->uart3_rxgate && d300_env_on("D300_A_UART3_RXGATE_LOG")) {
            /* Round 105：只读观测固件 [0x41848]/[0x41A56] 等 RAM 状态，
             * 用纯函数重放 0x0AD304..0x0AD322 长度门/校验门。 */
            d300_a_uart3_rxgate_diag(u, b);
        }
        if (u->rxwave && u->reg_size >= 16
            && d300_env_on("D300_A_UART_RXWAVE_LOG")) {
            d300_a_uart_rxwave_diag(u, b);
        }
        if (u->ssr_ore) {
            /* FR80 Table 24-7 / Fig.24-13：RDRF=1 时又来新字节 → ORE=1。 */
            uint8_t prev = u->regs[0];
            bool was_rdrf = (prev & D300_UART_SSR_RDRF) != 0;
            u->regs[0] = d300_uart_ore_on_rx(prev, was_rdrf);
            if (d300_env_on("D300_A_UART_ORE_LOG")) {
                qemu_log_mask(LOG_UNIMP,
                              "FR-A-UART[0x%05llx]: ORE-SSR rx ssr=0x%02x->0x%02x "
                              "rdrf_was=%u ore=%u\n",
                              (unsigned long long)u->base, prev, u->regs[0],
                              (unsigned)was_rdrf,
                              (unsigned)((u->regs[0] & D300_UART_SSR_ORE) != 0));
            }
        }
        if (u->rxfifo_ovf && u->reg_size >= 16) {
            /* Round 233：多字节排队与满溢出（默认关）。满 64B 丢弃新字节
             * 并置 SSR.ORE；不清既有队列、不接管 IRQ 仲裁。 */
            bool stored = d300_uart_rxovf_push(&u->rxfifo_st, b);
            if (!stored) {
                u->regs[0] |= 0x08u; /* SSR.ORE (Table 24-7 bit3) */
            }
            qemu_log_mask(LOG_UNIMP,
                          "FR-A-UART[0x%05llx]: RXFIFO-OVF op=push "
                          "byte=0x%02x stored=%d cnt=%d ore=%d ssr=0x%02x\n",
                          (unsigned long long)u->base, b, stored ? 1 : 0,
                          d300_uart_rxovf_count(&u->rxfifo_st),
                          d300_uart_rxovf_ore(&u->rxfifo_st) ? 1 : 0,
                          u->regs[0]);
        } else if (u->dualfifo && u->reg_size >= 16) {
            int rx_id = d300_uart_df_rx_id(u->regs[0x0e]);
            (void)d300_uart_df_push(&u->df, rx_id, b);
            if (d300_env_on("D300_A_UART_DUALFIFO_LOG")) {
                qemu_log_mask(LOG_UNIMP,
                              "FR-A-UART[0x%05llx]: DUALFIFO-STATE op=rx "
                              "fcr1=0x%02x rx_fifo=%d byte=0x%02x cnt1=%d cnt2=%d\n",
                              (unsigned long long)u->base, u->regs[0x0e], rx_id, b,
                              d300_uart_df_count(&u->df, 1),
                              d300_uart_df_count(&u->df, 2));
            }
        } else {
            u->rx_buf[u->rx_tail] = b;
            u->rx_tail = (u->rx_tail + 1) % (int)sizeof(u->rx_buf);
        }
        d300_a_uart_rie_rx_refresh_rdrf(u);
        if (u->frii) {
            u->frii_last_ns = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
        }
        if (u->frii_timeline) {
            d300_a_uart_frii_tl_on_rx(u);
        }
        qemu_log_mask(LOG_UNIMP, "FR-A-UART[0x%05llx]: rx 0x%02x (fifo=%d)\n",
                      (unsigned long long)u->base, b, d300_a_uart_rx_count(u));
        d300_a_uart_rxtiming_start(u, b);
        d300_a_uart_rxline_diag(u, b);
        if (u->tx_timer && u->tx_irq_en && u->tx_ack_pending) {
            if ((u->tx_any_rx || b == 0x00u) && (u->regs[0x02] & 0x10u)) {
                int64_t delay = d300_a_uart_frame_ns(u);
                timer_mod(u->tx_timer, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) +
                          (delay > 0 ? delay : 2000000LL));
            } else if (b != 0x00u) {
                u->tx_ack_pending = 0;
                timer_del(u->tx_timer);
            }
        }
    }
}

static void d300_a_uart_rx_cb(void *opaque)
{
    D300AUart *u = opaque;
    d300_a_uart_rx_poll(u);
    d300_a_uart_rie_rx_refresh_rdrf(u);
    if (u->env && u->reg_size >= 16 && !u->rx_pending_irq) {
        int cnt = d300_a_uart_rx_count(u);
        if (u->fifo_fbyte) {
            if (d300_a_uart_fbyte_rx_fire(u, cnt)) {
                int thresh = d300_a_uart_fbyte_target(u);
                u->rx_pending_irq = 1;
                u->fbyte_fires++;
                d300_a_uart_fbyte_diag(u, "fire");
                qemu_log_mask(LOG_UNIMP, "FR-A-UART[0x%05llx]: raise RX IRQ vec=0x%02x lvl=%u (cnt=%d thresh=%d)\n",
                              (unsigned long long)u->base, u->rx_vec, u->rx_lvl, cnt, thresh);
                fr_request_irq(u->env, u->rx_vec, u->rx_lvl);
            } else if (cnt > 0) {
                d300_a_uart_fbyte_diag(u, "poll");
            }
        } else if ((u->regs[0x0f] & 0x01u)) {
            int thresh = u->regs[0x0c] > 0 ? u->regs[0x0c] : 1;
            if (cnt >= thresh) {
                u->rx_pending_irq = 1;
                qemu_log_mask(LOG_UNIMP, "FR-A-UART[0x%05llx]: raise RX IRQ vec=0x%02x lvl=%u (cnt=%d thresh=%d)\n",
                              (unsigned long long)u->base, u->rx_vec, u->rx_lvl, cnt, thresh);
                fr_request_irq(u->env, u->rx_vec, u->rx_lvl);
            }
        } else if (u->rie_rx) {
            if (d300_uart_rie_rx_irq(u->regs[0x0f], u->regs[0x0e],
                                     u->regs[0x02], u->regs[0x00], u->rie_rx)) {
                u->rx_pending_irq = 1;
                qemu_log_mask(LOG_UNIMP,
                              "FR-A-UART[0x%05llx]: raise RX IRQ vec=0x%02x lvl=%u "
                              "(rie non-fifo cnt=%d ssr=0x%02x scr=0x%02x)\n",
                              (unsigned long long)u->base, u->rx_vec, u->rx_lvl,
                              d300_a_uart_rx_count(u), u->regs[0], u->regs[2]);
                fr_request_irq(u->env, u->rx_vec, u->rx_lvl);
            }
        }
    } else if (u->env && u->reg_size < 16 && (u->regs[0x02] & 0x02u) && !u->rx_pending_irq) {
        int cnt = d300_a_uart_rx_count(u);
        if (cnt > 0) {
            u->rx_pending_irq = 1;
            u->regs[0] |= 0x04u; /* RDRF */
            qemu_log_mask(LOG_UNIMP, "FR-A-UART[0x%05llx]: raise RX IRQ vec=0x%02x lvl=%u (cnt=%d)\n",
                          (unsigned long long)u->base, u->rx_vec, u->rx_lvl, cnt);
            fr_request_irq(u->env, u->rx_vec, u->rx_lvl);
        }
    }
    if (u->rx_timer) {
        timer_mod(u->rx_timer, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + 50000LL);
    }
}

static void d300_a_uart_tx_cb(void *opaque)
{
    D300AUart *u = opaque;
    if (u->env && u->tx_irq_en && u->tx_ack_pending && (u->regs[0x02] & 0x10u)) {
        qemu_log_mask(LOG_UNIMP,
                      "FR-A-UART[0x%05llx]: raise TX IRQ vec=0x%02x lvl=%u (ack)\n",
                      (unsigned long long)u->base, u->tx_vec, u->tx_lvl);
        fr_request_irq(u->env, u->tx_vec, u->tx_lvl);
    }
}

/* Round 78：FR80 SSR 发送侧 TDRE/TBI 状态推进（默认关 u->ssr_tx==0 不调用）。
 * 写 TDR 时记录 tx_shift_pending=1 与 tx_done_ns=now+frame_ns；
 * 一帧后在 SSR 读时按 §24.5.3 Fig.24-16 置 TDRE=1（shift start），
 * 再按 Table 24-7 置 TBI=1（TDRE=1 且发送结束空闲）。无新定时器、无伪造 IRQ。 */
static void d300_a_uart_tx_log(D300AUart *u, const char *tag, uint8_t prev)
{
    if (d300_env_on("D300_A_UART_TX_LOG")) {
        qemu_log_mask(LOG_UNIMP,
                      "FR-A-UART[0x%05llx]: TX-SSR %s ssr=0x%02x->0x%02x\n",
                      (unsigned long long)u->base, tag, prev, u->regs[0]);
    }
}

static void d300_a_uart_tx_advance(D300AUart *u)
{
    if (u->tx_shift_pending &&
        qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) >= u->tx_done_ns) {
        uint8_t prev = u->regs[0];
        u->regs[0] = d300_uart_tx_on_shift_start(u->regs[0]);
        u->tx_shift_pending = 0;
        if (u->rtx) {
            /* 一字节开始移出 → 发送 FIFO 读指针前进（6 位环形）。 */
            u->rtx_rp = (u->rtx_rp + 1) & 0x3f;
            if (d300_env_on("D300_A_UART_RTX_LOG")) {
                d300_a_uart_rtx_diag(u, "shift");
            }
        }
        if (u->dualfifo && u->reg_size >= 16) {
            /* Round 95 / Round 212：移位启动从 FSEL 选中的 TX FIFO 弹一字节。 */
            uint8_t fcr1 = u->regs[0x0e];
            uint8_t txb = 0;
            bool popped;
            D300UartTxbPlan plan;

            memset(&plan, 0, sizeof(plan));
            if (u->txfifo_bind) {
                uint64_t bps = d300_a_uart_bps(u);
                int64_t bit_ns = d300_uart_wavetiming_bit_ns(bps);
                int64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
                int64_t start = now > u->txb_clock_ns ? now : u->txb_clock_ns;
                int rc = d300_uart_txb_shift_plan(&u->df, fcr1, u->regs[3],
                                                  u->regs[1], bit_ns, start,
                                                  &plan);
                popped = rc != 0;
                txb = popped ? plan.data : 0;
                if (rc == 2) {
                    u->txb_clock_ns = plan.end_ns;
                    qemu_log_mask(LOG_UNIMP,
                                  "FR-A-UART[0x%05llx]: TXFIFO-BIND op=shift "
                                  "fifo=%d byte=0x%02x smr=0x%02x "
                                  "escr=0x%02x popped=1 q_before=%d "
                                  "q_after=%d bps=%llu bit_ns=%lld bits=%d "
                                  "frame_ns=%lld start_ns=%lld end_ns=%lld "
                                  "levels=[%s]\n",
                                  (unsigned long long)u->base,
                                  plan.fifo_id, (unsigned)plan.data,
                                  u->regs[3], u->regs[1],
                                  plan.queue_before, plan.queue_after,
                                  (unsigned long long)bps,
                                  (long long)plan.bit_ns, plan.nbits,
                                  (long long)plan.frame_ns,
                                  (long long)plan.start_ns,
                                  (long long)plan.end_ns, plan.levels);
                } else if (rc == 1) {
                    qemu_log_mask(LOG_UNIMP,
                                  "FR-A-UART[0x%05llx]: TXFIFO-BIND op=shift "
                                  "fifo=%d byte=0x%02x smr=0x%02x "
                                  "escr=0x%02x popped=1 q_before=%d "
                                  "q_after=%d bps=%llu bit_ns=%lld valid=0\n",
                                  (unsigned long long)u->base,
                                  plan.fifo_id, (unsigned)plan.data,
                                  u->regs[3], u->regs[1],
                                  plan.queue_before, plan.queue_after,
                                  (unsigned long long)bps,
                                  (long long)bit_ns);
                } else {
                    qemu_log_mask(LOG_UNIMP,
                                  "FR-A-UART[0x%05llx]: TXFIFO-BIND op=shift "
                                  "fifo=%d popped=0 bits=0\n",
                                  (unsigned long long)u->base, plan.fifo_id);
                }
            } else {
                popped = d300_uart_df_tx_pop(&u->df, fcr1, &txb);
            }
            if (d300_env_on("D300_A_UART_DUALFIFO_LOG")) {
                qemu_log_mask(LOG_UNIMP,
                              "FR-A-UART[0x%05llx]: DUALFIFO-STATE op=tx-shift "
                              "fcr1=0x%02x tx_fifo=%d popped=%d byte=0x%02x "
                              "cnt1=%d cnt2=%d\n",
                              (unsigned long long)u->base, fcr1,
                              d300_uart_df_tx_id(fcr1), popped ? 1 : 0, txb,
                              d300_uart_df_count(&u->df, 1),
                              d300_uart_df_count(&u->df, 2));
            }
        }
        d300_a_uart_tx_log(u, "shift", prev);
    }
    if (!u->tx_shift_pending) {
        uint8_t prev = u->regs[0];
        uint8_t idle = d300_uart_tx_on_tx_complete(u->regs[0], false);
        if (idle != u->regs[0]) {
            u->regs[0] = idle;
            d300_a_uart_tx_log(u, "idle", prev);
        }
    }
}

static uint64_t d300_a_uart_read(void *opaque, hwaddr off, unsigned size)
{
    D300AUart *u = opaque;
    uint64_t v = 0;
    unsigned i;

    if (u->ssr_tx) {
        d300_a_uart_tx_advance(u);
    }
    for (i = 0; i < size && (off + i) < u->reg_size; i++) {
        hwaddr a = off + i;
        if (a == 0 && u->tdre_ready) {
            uint8_t ssr = u->ssr_ore
                ? d300_uart_ore_ssr_read((uint8_t)(u->regs[0] | 0x02u))
                : (uint8_t)(u->regs[0] | 0x02u); /* TDRE=1 */
            if (u->rx_timer && u->reg_size < 16) {
                d300_a_uart_rx_poll(u);
                if (d300_a_uart_rx_count(u) > 0) {
                    ssr |= 0x04u; /* RDRF */
                }
            }
            v = (v << 8) | ssr;
            continue;
        }
        if (u->rx_timer && u->reg_size >= 16 && (a == 0x0c ||
            (u->fifo_fbyte && a == 0x0d))) {
            d300_a_uart_rx_poll(u);
            v = (v << 8) | (uint8_t)d300_a_uart_rx_count(u);
            if (u->fifo_fbyte) {
                d300_a_uart_fbyte_diag(u, "rd");
            }
            continue;
        }
        if (a == u->dr_off && u->sock_fd >= 0) {
            if (u->rx_timer) {
                d300_a_uart_rx_poll(u);
                if (d300_a_uart_rx_count(u) > 0) {
                    if (u->rxfifo_ovf && u->reg_size >= 16) {
                        uint8_t popb = 0;
                        if (d300_uart_rxovf_pop(&u->rxfifo_st, &popb)) {
                            u->regs[a] = popb;
                        }
                        qemu_log_mask(LOG_UNIMP,
                                      "FR-A-UART[0x%05llx]: RXFIFO-OVF op=pop "
                                      "byte=0x%02x cnt=%d ore=%d\n",
                                      (unsigned long long)u->base, u->regs[a],
                                      d300_uart_rxovf_count(&u->rxfifo_st),
                                      d300_uart_rxovf_ore(&u->rxfifo_st) ? 1 : 0);
                    } else if (u->dualfifo && u->reg_size >= 16) {
                        uint8_t popb = 0;
                        int rx_id = d300_uart_df_rx_id(u->regs[0x0e]);
                        if (d300_uart_df_pop(&u->df, rx_id, &popb)) {
                            u->regs[a] = popb;
                        }
                        if (d300_env_on("D300_A_UART_DUALFIFO_LOG")) {
                            qemu_log_mask(LOG_UNIMP,
                                          "FR-A-UART[0x%05llx]: DUALFIFO-STATE op=pop "
                                          "fcr1=0x%02x rx_fifo=%d byte=0x%02x cnt1=%d cnt2=%d\n",
                                          (unsigned long long)u->base, u->regs[0x0e], rx_id,
                                          u->regs[a],
                                          d300_uart_df_count(&u->df, 1),
                                          d300_uart_df_count(&u->df, 2));
                        }
                    } else {
                        u->regs[a] = u->rx_buf[u->rx_head];
                        u->rx_head = (u->rx_head + 1) % (int)sizeof(u->rx_buf);
                    }
                    if (u->frii) {
                        /* §24.14.2：8 时钟计数期间读 RDR → 计数清 0 重计。 */
                        uint8_t fcr1 = u->regs[0x0e];
                        int64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
                        uint64_t bps = d300_a_uart_bps(u);
                        int64_t bit_ns = (bps > 0) ? (1000000000LL / (int64_t)bps) : 10000LL;
                        int64_t dt = now - u->frii_last_ns;
                        int idle = (dt > 0 && bit_ns > 0) ? (int)(dt / bit_ns) : 0;
                        if (idle > 255) {
                            idle = 255;
                        }
                        if (d300_uart_frii_cnt_on_rdr(fcr1, idle) == 0) {
                            u->frii_last_ns = now;
                        }
                    }
                    if (u->reg_size < 16) {
                        u->rx_pending_irq = 0;
                        if (u->ssr_ore) {
                            uint8_t prev = u->regs[0];
                            u->regs[0] = d300_uart_ore_on_rdr_read(
                                prev, d300_a_uart_rx_count(u) == 0);
                            if (d300_env_on("D300_A_UART_ORE_LOG")) {
                                qemu_log_mask(LOG_UNIMP,
                                              "FR-A-UART[0x%05llx]: ORE-SSR rdr "
                                              "fifo=%d ssr=0x%02x->0x%02x\n",
                                              (unsigned long long)u->base,
                                              d300_a_uart_rx_count(u),
                                              prev, u->regs[0]);
                            }
                        } else if (d300_a_uart_rx_count(u) == 0) {
                            u->regs[0] &= (uint8_t)~0x04u;
                        }
                    }
                }
                if (u->rie_rx && u->reg_size >= 16 &&
                    !d300_uart_fcr_rx_enabled(u->regs[0x0f], u->regs[0x0e])) {
                    u->regs[0] = d300_uart_rie_rx_ssr_rdrf(
                        u->regs[0], d300_a_uart_rx_count(u), 1);
                    u->rx_pending_irq = 0;
                }
                if (u->frii_timeline) {
                    d300_a_uart_frii_tl_on_rdr(u);
                }
            } else {
                uint8_t rx;
                ssize_t n = recv(u->sock_fd, &rx, 1, MSG_DONTWAIT);
                if (n == 1) {
                    u->regs[a] = rx;
                    qemu_log_mask(LOG_UNIMP, "FR-A-UART[0x%05llx]: rx 0x%02x\n", (unsigned long long)u->base, rx);
                }
            }
        }
        if (a == 0 && u->ssr_ore) {
            v = (v << 8) | d300_uart_ore_ssr_read(u->regs[0]);
            continue;
        }
        v = (v << 8) | u->regs[a];
    }
    return v;
}

static void d300_a_uart_rxfifo_ovf_on_ssr_write(D300AUart *u, uint8_t b)
{
    /* Round 233：SSR.REC(bit7)=1 清 RX FIFO 溢出 ORE；写 0 保留，
     * 并始终以内部粘滞 ORE 回写 u->regs[0].bit3，避免与 legacy 分支失步。 */
    bool ore_before = d300_uart_rxovf_ore(&u->rxfifo_st);
    d300_uart_rxovf_rec_write(&u->rxfifo_st, b);
    if (d300_uart_rxovf_ore(&u->rxfifo_st)) {
        u->regs[0] |= 0x08u;
    } else {
        u->regs[0] &= (uint8_t)~0x08u;
    }
    qemu_log_mask(LOG_UNIMP,
                  "FR-A-UART[0x%05llx]: RXFIFO-OVF op=rec "
                  "wr=0x%02x ore=%d->%d ssr=0x%02x\n",
                  (unsigned long long)u->base, b,
                  ore_before ? 1 : 0,
                  d300_uart_rxovf_ore(&u->rxfifo_st) ? 1 : 0,
                  u->regs[0]);
}

static void d300_a_uart_write(void *opaque, hwaddr off, uint64_t val,
                              unsigned size)
{
    D300AUart *u = opaque;
    unsigned i;
    for (i = 0; i < size && (off + i) < u->reg_size; i++) {
        hwaddr a = off + i;
        uint8_t b = (uint8_t)(val >> (8 * (size - 1 - i)));
        if (a == 0) {
            uint8_t ssr_wr_prev = u->regs[0];
            /* SSR: FR80 Table 24-7 —— REC(bit7) 写 1 清 PE/FRE/ORE(0x38)，
             * 写 0 无效果、读恒 0；默认关沿用既有写法逐字节零改动。 */
            if (u->ssr_ore) {
                uint8_t prev = u->regs[0];
                u->regs[0] = d300_uart_ore_on_rec_write(prev, b);
                if (u->tdre_ready) {
                    u->regs[0] |= 0x02u;
                }
                if (d300_env_on("D300_A_UART_ORE_LOG")) {
                    qemu_log_mask(LOG_UNIMP,
                                  "FR-A-UART[0x%05llx]: ORE-SSR rec b=0x%02x "
                                  "ssr=0x%02x->0x%02x\n",
                                  (unsigned long long)u->base, b, prev,
                                  u->regs[0]);
                }
            } else if (b & 0x80) {
                u->regs[0] = (uint8_t)((u->regs[0] & ~0x38u) | (b & 0x80u));
            } else {
                u->regs[0] = b;
            }
            if (u->tdre_ready && !u->ssr_ore) {
                u->regs[0] |= 0x02u;
            }
            if (u->rxfifo_ovf && u->reg_size >= 16) {
                d300_a_uart_rxfifo_ovf_on_ssr_write(u, b);
            }
            if (u->ssr_tx && d300_env_on("D300_A_UART_TX_LOG")) {
                /* Round 78：SSR 写路径也纳入日志，便于逐行时序重放。 */
                qemu_log_mask(LOG_UNIMP,
                              "FR-A-UART[0x%05llx]: TX-SSR ssr "
                              "b=0x%02x ssr=0x%02x->0x%02x\n",
                              (unsigned long long)u->base, b,
                              ssr_wr_prev, u->regs[0]);
            }
        } else {
            uint8_t prev = u->regs[a];
            u->regs[a] = b;
            (void)prev;
            if (a == 0x02 && u->tx_timer && u->tx_irq_en && (b & 0x10u) == 0) {
                u->tx_ack_pending = 0;
                timer_del(u->tx_timer);
            }
            if (a == 0x02 && u->scr && u->reg_size >= 16
                && d300_env_on("D300_A_UART_SCR_LOG")) {
                /* Round 86：FR80 MB91610 SCR 控制位解码诊断（默认关）。
                 * 仅记录手册口径的纯函数解码与中断使能聚合，不改动既有
                 * tx_irq_en/u->regs[2] 路径，逐字节零回归。 */
                uint8_t ssr_now = u->regs[0];
                uint8_t flags = (uint8_t)((d300_uart_scr_upcl(b) ? 0x01u : 0)
                    | (d300_uart_scr_rxe(b) ? 0x02u : 0)
                    | (d300_uart_scr_txe(b) ? 0x04u : 0)
                    | (d300_uart_scr_rie(b) ? 0x08u : 0)
                    | (d300_uart_scr_tie(b) ? 0x10u : 0)
                    | (d300_uart_scr_tbie(b) ? 0x20u : 0));
                uint8_t irq = (uint8_t)((d300_uart_scr_rx_irq(b, ssr_now) ? 0x01u : 0)
                    | (d300_uart_scr_tx_irq(b, ssr_now) ? 0x02u : 0)
                    | (d300_uart_scr_idle_irq(b, ssr_now) ? 0x04u : 0));
                qemu_log_mask(LOG_UNIMP,
                              "FR-A-UART[0x%05llx]: SCR-STATE scr=0x%02x "
                              "ssr=0x%02x flags=0x%02x irq=0x%02x\n",
                              (unsigned long long)u->base, b, ssr_now,
                              flags, irq);
            }
            if (a == 0x02 && u->frii_timeline && u->reg_size >= 16) {
                d300_a_uart_frii_tl_advance(u);
                d300_uart_frii_tl_set_rie(&u->frii_tl,
                                          d300_uart_scr_rie(b));
                d300_a_uart_frii_tl_emit(u, "scr");
            }
            if (a == 0x0f && u->dualfifo && u->reg_size >= 16) {
                uint8_t fcr1 = u->regs[0x0e];
                uint8_t clr_mask = d300_uart_df_apply_fcr0(&u->df, b, fcr1);
                int rx_id = d300_uart_df_rx_id(fcr1);
                int tx_id = d300_uart_df_tx_id(fcr1);
                bool tx_clr = d300_uart_df_tx_cleared_on_fcr0(b, fcr1);
                D300UartDfTxPolicy pol;
                if ((rx_id == 1 && (clr_mask & 0x01u)) ||
                    (rx_id == 2 && (clr_mask & 0x02u))) {
                    u->rx_pending_irq = 0;
                    u->tx_since_fcr = 0;
                }
                if (tx_clr) {
                    u->tx_since_fcr = 0;
                }
                d300_uart_df_tx_policy(&u->df, b, fcr1, &pol);
                if (u->txfifo_bind) {
                    if (tx_clr) {
                        u->txb_clock_ns = 0;
                    }
                    qemu_log_mask(LOG_UNIMP,
                                  "FR-A-UART[0x%05llx]: TXFIFO-BIND op=flush "
                                  "fcr0=0x%02x fcr1=0x%02x tx_fifo=%d "
                                  "tx_clr=%d cnt1=%d cnt2=%d\n",
                                  (unsigned long long)u->base, b, fcr1,
                                  tx_id, tx_clr ? 1 : 0,
                                  d300_uart_df_count(&u->df, 1),
                                  d300_uart_df_count(&u->df, 2));
                }
                if (d300_env_on("D300_A_UART_DUALFIFO_LOG")) {
                    qemu_log_mask(LOG_UNIMP,
                                  "FR-A-UART[0x%05llx]: DUALFIFO-STATE op=fcr0 "
                                  "fcr0=0x%02x fcr1=0x%02x clr_mask=0x%02x "
                                  "tx_fifo=%d tx_clr=%d fdrq=%d irq=%d "
                                  "cnt1=%d cnt2=%d\n",
                                  (unsigned long long)u->base, b, fcr1, clr_mask,
                                  tx_id, tx_clr ? 1 : 0, pol.tx_fdrq ? 1 : 0,
                                  pol.tx_irq ? 1 : 0,
                                  d300_uart_df_count(&u->df, 1),
                                  d300_uart_df_count(&u->df, 2));
                }
            }
            if (a == 0x0f && u->fcr_ctrl && u->reg_size >= 16) {
                /* Round 80：FR80 FCR1:FSEL 选当前 RX FIFO 对应的 FE/FCL 位。
                 * 仅选中 FIFO 的 FEx=0 或 FCLx=1 复位单 rx_buf 与挂起中断；
                 * 另一 FIFO 的 FCLx=1 不清当前 RX（反事实非恒真）。 */
                uint8_t fcr1 = u->regs[0x0e];
                bool en = d300_uart_fcr_rx_enabled(b, fcr1);
                bool clr = d300_uart_fcr_rx_clear_on_write(b, fcr1);
                if (!en || clr) {
                    u->rx_head = 0;
                    u->rx_tail = 0;
                    u->rx_pending_irq = 0;
                    u->tx_since_fcr = 0;
                    if (u->rxfifo_ovf) {
                        d300_uart_rxovf_clear(&u->rxfifo_st);
                    }
                }
                if (d300_env_on("D300_A_UART_FCR_CTRL_LOG")) {
                    qemu_log_mask(LOG_UNIMP,
                                  "FR-A-UART[0x%05llx]: FCR-CTRL fcr0=0x%02x "
                                  "fcr1=0x%02x rx_fifo=%d fe=%d clr=%d en=%d\n",
                                  (unsigned long long)u->base, b, fcr1,
                                  d300_uart_fcr_rx_fifo(fcr1), en ? 1 : 0,
                                  clr ? 1 : 0, en ? 1 : 0);
                }
            } else if (a == 0x0f) {
                /* 默认关沿用 FE1(bit0) 门控；启用时按 FSEL 选 FE2/FE1 门控。 */
                uint8_t fe_mask = u->fifo_fbyte
                    ? ((u->regs[0x0e] & 0x01u) ? 0x01u : 0x02u)
                    : 0x01u;
                if ((b & fe_mask) == 0) {
                    u->rx_pending_irq = 0;
                }
                if (a == 0x0f && (b & (u->fifo_fbyte ? 0x0cu : 0x04u))) {
                    /* 默认关 FCL1(bit2)；启用时 FCL1|FCL2(bit3) 均复位单 rx_buf。 */
                    u->rx_head = 0;
                    u->rx_tail = 0;
                    u->rx_pending_irq = 0;
                    u->tx_since_fcr = 0;
                    if (u->rxfifo_ovf) {
                        d300_uart_rxovf_clear(&u->rxfifo_st);
                    }
                }
            }
            if (a == 0x0c || (u->fifo_fbyte && a == 0x0d)) {
                u->tx_since_fcr = 0;
            }
            if (u->frii && a == 0x0f && u->reg_size >= 16) {
                /* §24.14.2：接收 FIFO 禁能 → 空闲计数器清 0。 */
                uint8_t fcr1 = u->regs[0x0e];
                int64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
                uint64_t bps = d300_a_uart_bps(u);
                int64_t bit_ns = (bps > 0) ? (1000000000LL / (int64_t)bps) : 10000LL;
                int64_t dt = now - u->frii_last_ns;
                int idle = (dt > 0 && bit_ns > 0) ? (int)(dt / bit_ns) : 0;
                if (idle > 255) {
                    idle = 255;
                }
                if (d300_uart_frii_cnt_on_disable(b, fcr1, idle) == 0) {
                    u->frii_last_ns = now;
                }
            }
            if (u->fifo_fbyte && a >= 0x0c && a <= 0x0f) {
                d300_a_uart_fbyte_diag(u, "wr");
            }
            if (u->frii && u->reg_size >= 16 && a >= 0x0c && a <= 0x0f
                && d300_env_on("D300_A_UART_FRIIE_LOG")) {
                d300_a_uart_frii_diag(u, "wr");
            }
            if (u->frii_timeline && u->reg_size >= 16
                && a >= 0x0c && a <= 0x0f) {
                d300_a_uart_frii_tl_on_fcr(u, a, b);
            }
            if (u->rtx && u->reg_size >= 16 && a >= 0x0c && a <= 0x0f) {
                if (a == 0x0f) {
                    d300_a_uart_rtx_on_fcr0(u, b);
                }
                if (d300_env_on("D300_A_UART_RTX_LOG")) {
                    d300_a_uart_rtx_diag(u, a == 0x0f ? "fcr0" : "fcr");
                }
            }
            if (a == u->dr_off) {
                qemu_log_mask(LOG_UNIMP, "FR-A-UART[0x%05llx]: tx 0x%02x (pc=0x%08x)\n",
                              (unsigned long long)u->base, b, u->env ? u->env->pc : 0);
                if (u->dualfifo && u->reg_size >= 16) {
                    /* Round 95：TDR 写按 FCR1:FSEL 入队选中 TX FIFO，
                     * FCR0:FEx=1 才允许入队；FDRQ/发送中断按 Table 24-12 推导。 */
                    uint8_t fcr0 = u->regs[0x0f];
                    uint8_t fcr1 = u->regs[0x0e];
                    bool pushed = d300_uart_df_tx_push(&u->df, fcr0, fcr1, b);
                    D300UartDfTxPolicy pol;
                    d300_uart_df_tx_policy(&u->df, fcr0, fcr1, &pol);
                    if (u->txfifo_bind) {
                        qemu_log_mask(LOG_UNIMP,
                                      "FR-A-UART[0x%05llx]: TXFIFO-BIND "
                                      "op=enqueue fifo=%d byte=0x%02x "
                                      "fcr0=0x%02x fcr1=0x%02x pushed=%d "
                                      "cnt1=%d cnt2=%d\n",
                                      (unsigned long long)u->base, pol.tx_id,
                                      (unsigned)b, fcr0, fcr1, pushed ? 1 : 0,
                                      d300_uart_df_count(&u->df, 1),
                                      d300_uart_df_count(&u->df, 2));
                    }
                    if (d300_env_on("D300_A_UART_DUALFIFO_LOG")) {
                        qemu_log_mask(LOG_UNIMP,
                                      "FR-A-UART[0x%05llx]: DUALFIFO-STATE op=tx "
                                      "fcr0=0x%02x fcr1=0x%02x tx_fifo=%d pushed=%d "
                                      "byte=0x%02x fdrq=%d irq=%d cnt1=%d cnt2=%d\n",
                                      (unsigned long long)u->base, fcr0, fcr1,
                                      pol.tx_id, pushed ? 1 : 0, b,
                                      pol.tx_fdrq ? 1 : 0, pol.tx_irq ? 1 : 0,
                                      d300_uart_df_count(&u->df, 1),
                                      d300_uart_df_count(&u->df, 2));
                    }
                }
                if (u->rtx && u->reg_size >= 16) {
                    /* Table 24-46：FLSTE=1 且写指针命中 FSET 保存点时写 FIFO
                     * → FLST=1（重传数据丢失）；写指针环形前进。 */
                    uint8_t fcr1 = u->regs[0x0e];
                    if (d300_uart_rtx_flst_on_tdr(fcr1, u->rtx_saved_valid != 0,
                                                  u->rtx_wp, u->rtx_saved_rp)) {
                        u->rtx_flst = true;
                    }
                    u->rtx_wp = (u->rtx_wp + 1) & 0x3f;
                    if (d300_env_on("D300_A_UART_RTX_LOG")) {
                        d300_a_uart_rtx_diag(u, "tdr");
                    }
                }
                if (u->wave && u->reg_size >= 16
                    && d300_env_on("D300_A_UART_WAVE_LOG")) {
                    d300_a_uart_wave_diag(u, b);
                }
                if (u->wave_timing) {
                    d300_a_uart_wavetiming_start(u, b);
                }
                if (u->sync && u->reg_size >= 16
                    && d300_env_on("D300_A_UART_SYNC_LOG")) {
                    d300_a_uart_sync_diag(u, b);
                }
                if (u->sync_sck && u->reg_size >= 16) {
                    d300_a_uart_sync_sck_diag(u, b);
                }
                if (u->ssr_tx) {
                    /* Table 24-7 / §24.5.3：写 TDR 清 TDRE/TBI、清发送中断请求。 */
                    uint8_t tx_prev = u->regs[0];
                    int64_t frame_ns = d300_a_uart_frame_ns(u);
                    u->regs[0] = d300_uart_tx_on_tdr_write(tx_prev);
                    u->tx_shift_pending = 1;
                    u->tx_done_ns = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL)
                        + (frame_ns > 0 ? frame_ns : 10000LL);
                    if (d300_env_on("D300_A_UART_TX_LOG")) {
                        d300_a_uart_tx_log(u, "tdr", tx_prev);
                    }
                }
                if (u->sock_fd >= 0) {
                    ssize_t ignored = send(u->sock_fd, &b, 1, MSG_DONTWAIT | MSG_NOSIGNAL);
                    (void)ignored;
                }
                int64_t frame_ns = d300_a_uart_frame_ns(u);
                int64_t rx_delay = frame_ns > 0 ? frame_ns : 10000LL;
                if (u->rx_timer && u->reg_size >= 16) {
                    int thresh = u->fifo_fbyte
                        ? (d300_a_uart_fbyte_target(u) > 0 ? d300_a_uart_fbyte_target(u) : 1)
                        : (u->regs[0x0c] > 0 ? u->regs[0x0c] : 1);
                    u->tx_since_fcr++;
                    if (u->tx_since_fcr >= thresh) {
                        u->rx_pending_irq = 0;
                        timer_mod(u->rx_timer, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + rx_delay);
                    }
                } else if (u->rx_timer && u->reg_size < 16) {
                    u->rx_pending_irq = 0;
                    timer_mod(u->rx_timer, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + rx_delay);
                }
                if (u->tx_timer && u->tx_irq_en) {
                    static int c01_zero_skipped;
                    /*
                     * Round 138 default-off natural mode 2 option: FR80 Ch.24
                     * clock-synchronous mode 2 (SMR:MD2..0 == 010b) shifts a
                     * byte for every TDR write, including 0x00; the upstream
                     * stage-1 proposal stays behind an explicit opt-in so the
                     * default path remains byte-for-byte unchanged.
                     */
                    if (d300_env_on("D300_A_UART3_MODE2_TX_ACK")
                        && (u->regs[3] & 0xE0u) == 0x40u) {
                        u->tx_ack_pending = 1;
                    } else if (b != 0x00u) {
                        u->tx_ack_pending = 1;
                    } else if (d300_env_on("D300_A_UART3_TX_ZERO_ACK")) {
                        if (c01_zero_skipped) {
                            u->tx_ack_pending = 1;
                        } else {
                            c01_zero_skipped = 1;
                        }
                    }
                }
            }
        }
        qemu_log_mask(LOG_UNIMP, "FR-A-UART[0x%05llx]: wr 0x%05llx = 0x%02x\n",
                      (unsigned long long)u->base, (unsigned long long)(u->base + a), u->regs[a]);
        if (u->ssr_fmt && u->reg_size >= 16 && (a == 1 || a == 3)
            && d300_env_on("D300_A_UART_FRAME_FMT_LOG")) {
            uint8_t smr = u->regs[3], escr = u->regs[1];
            qemu_log_mask(LOG_UNIMP,
                          "FR-A-UART[0x%05llx]: FRAME-FMT a=0x%02x "
                          "smr=0x%02x escr=0x%02x data=%d stop=%d "
                          "parity=%s frame_bits=%d\n",
                          (unsigned long long)u->base, (unsigned)a, smr, escr,
                          d300_uart_fmt_data_bits(escr),
                          d300_uart_fmt_stop_bits(smr, escr),
                          d300_uart_fmt_parity_en(smr, escr)
                              ? (d300_uart_fmt_parity_odd(escr) ? "odd" : "even")
                              : "off",
                          d300_uart_fmt_frame_bits(smr, escr));
        }
        if (u->smr_mode && u->reg_size >= 16 && a == 3
            && d300_env_on("D300_A_UART_SMR_MODE_LOG")) {
            uint8_t smr = u->regs[3];
            int mode = d300_uart_smr_mode(smr);
            qemu_log_mask(LOG_UNIMP,
                          "FR-A-UART[0x%05llx]: SMR-MODE smr=0x%02x "
                          "mode=%d valid=%d sync=%d msb=%d clk=%d oe=%d\n",
                          (unsigned long long)u->base, smr, mode,
                          d300_uart_smr_mode_valid(mode) ? 1 : 0,
                          d300_uart_smr_sync(mode) ? 1 : 0,
                          d300_uart_smr_msb_first(smr) ? 1 : 0,
                          d300_uart_smr_clk_out(smr) ? 1 : 0,
                          d300_uart_smr_out_en(smr) ? 1 : 0);
        }
    }
    if (off <= 5 && (off + size) >= 6) {
        uint16_t bgr = (uint16_t)(((uint16_t)u->regs[4] << 8) | u->regs[5]);
        u->bgr = bgr;
        qemu_log_mask(LOG_UNIMP, "FR-A-UART[0x%05llx]: BGR = 0x%04x (%u)\n",
                      (unsigned long long)u->base, bgr, bgr);
        if (u->bgr_timing) {
            qemu_log_mask(LOG_UNIMP,
                          "FR-A-UART[0x%05llx]: BGR-TIMING v=%u clk=%llu "
                          "bps=%llu frame_ns=%lld (FR60 b=Phi/(v+1)) oversample=%s\n",
                          (unsigned long long)u->base, (unsigned)bgr,
                          (unsigned long long)u->clk_hz,
                          (unsigned long long)d300_a_uart_bps(u),
                          (long long)d300_a_uart_frame_ns(u),
                          d300_a_uart_bgr_oversample_ok(u, bgr) ? "ok" : "invalid");
        }
    }
    if (u->uart3_ipc && d300_env_on("D300_A_UART3_IPC_LOG")
        && off <= 5 && (off + size) >= 2) {
        /* Round 103：FR80 UART3（A↔B IPC 链路）寄存器配置与帧契约解码诊断。
         * 仅诊断输出、不接管 UART3 寄存器/定时器/IRQ、不伪造上游事件；
         * 默认 uart3_ipc==0 逐字节零改动。 */
        uint8_t smr = u->regs[3], escr = u->regs[1], scr = u->regs[2];
        uint16_t bgr = (uint16_t)(((uint16_t)u->regs[4] << 8) | u->regs[5]);
        qemu_log_mask(LOG_UNIMP,
                      "FR-A-UART[0x%05llx]: IPC3-CFG smr=0x%02x escr=0x%02x "
                      "scr=0x%02x bgr=0x%04x role=%d bits=%d bps=%llu "
                      "flags=0x%02x cksum=%d\n",
                      (unsigned long long)u->base, smr, escr, scr, bgr,
                      d300_uart3_ipc_role(smr),
                      d300_uart3_ipc_frame_bits(smr, escr),
                      (unsigned long long)d300_uart3_ipc_bps(bgr, u->clk_hz),
                      d300_uart3_ipc_scr_flags(scr),
                      d300_uart3_ipc_frame_cksum_ok(0x01u, 0xFEu) ? 1 : 0);
    }
}

static const MemoryRegionOps d300_a_uart_ops = {
    .read = d300_a_uart_read,
    .write = d300_a_uart_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 2 },
};

/*
 * ---- A 段（-M d300-a）默认关闭外设的复位支持 ----
 *
 * 背景：D300_A_TICK / D300_A_UART1_IRQ / D300_A_UART3_IRQ 创建的 QEMUTimer
 * 不会随 monitor `system_reset` 自动取消。旧的 tick/rx 定时器若跨复位继续
 * 触发，会把旧 IRQ 投给刚从头执行的新固件，UART 也会把复位前的 FIFO /
 * rx_pending_irq / 寄存器状态带进新启动。
 *
 * 生命周期与多实例安全：
 *   - 定时器/设备结构体都由 g_new0 分配、由 MemoryRegion 长期持有，本文件
 *     从不释放它们；因此静态表里保存的指针在进程存活期间始终有效，复位
 *     回调不会拿到悬空指针。
 *   - 回调只在 d300_a_init 末尾注册一次（d300_a_reset_registered 防重复）；
 *     极端情况下重复 init 只会把新分配的对象追加进静态表，旧指针因从不
 *     free 仍然安全，旧回调也不会重复注册。
 *   - 静态表容量远大于实际对象数（最多 1 个 tick + 3 个 UART），溢出只告警。
 *   - D592/D582/DMA208 三个默认关事件器件各自在创建处用
 *     qemu_register_reset 注册专属复位回调，取消定时器/挂起 IRQ 并清零
 *     regs、pending、fired，不并入围转 rlt50/dev700 的静态表。
 *
 * 复位语义（system_reset / qemu_devices_reset，默认开关关闭时对象不存在，
 * 对既有基线零影响；d300-b 完全不走这里）：
 *   TICK：timer_del 取消旧拍；count 归零（D300_TIMER_MAX 预算重新开始）；
 *         若有已锁存 tick IRQ 则 fr_cancel_irq；随后按原配置从复位时刻重新
 *         武装第一拍（+D300_TIMER_MS）。MAX=0 仍表示无限续拍。
 *   UART：timer_del 取消 rx_timer；若 rx_pending_irq 已请求过 IRQ 则先
 *         fr_cancel_irq；清空 rx_buf / rx_head / rx_tail / rx_pending_irq /
 *         tx_since_fcr；regs 恢复初始模型（全 0，UART3 的 TDRE=1 → SSR=0x02）；
 *         保留 base/reg_size/dr_off/sock_fd/env/rx_vec/rx_lvl/tdre_ready 等
 *         配置；若原配置带 rx_timer（*_IRQ=1）则按初始相位重新武装。
 *   冷复位：D300_COLD_RESET=1 时 d300_a_init 也注册 d300_cold_reset，清零
 *         通过 d300_map_ram 登记的 d300-a.mmio / d300-a.ram（0x1000..0x7FFFF）。
 */
#define D300_A_TICK_MAX 8
#define D300_A_UART_MAX 8
static D300ATick *d300_a_ticks[D300_A_TICK_MAX];
static int d300_a_tick_n;
static D300AUart *d300_a_uarts[D300_A_UART_MAX];
static int d300_a_uart_n;
static bool d300_a_reset_registered;

static D300AUart *d300_a_uart_add(hwaddr base, hwaddr reg_size, uint8_t dr_off,
                                  const char *name, const char *sock_env)
{
    D300AUart *u = g_new0(D300AUart, 1);
    const char *sp = sock_env ? getenv(sock_env) : NULL;
    u->base = base;
    u->reg_size = reg_size;
    u->dr_off = dr_off;
    u->sock_fd = -1;
    /* Round 68：FR60 一手 BGR 分频时序，默认关；Φ 显式模型旋钮默认 16MHz。 */
    u->bgr_timing = d300_env_on("D300_A_UART_BGR_TIMING");
    {
        const char *cs = getenv("D300_A_UART_CLK_HZ");
        unsigned long long hz = (cs && cs[0]) ? strtoull(cs, NULL, 0) : 16000000ULL;
        u->clk_hz = hz ? hz : 16000000ULL;
    }
    /* Round 70：FR60 异步过采样下限门控，默认关；v>=4（AN205225 §2.3.6）。 */
    u->bgr_oversample = d300_env_on("D300_A_UART_BGR_OVERSAMPLE");
    {
        const char *ms = getenv("D300_A_UART_BGR_MIN_V");
        unsigned long mv = (ms && ms[0]) ? strtoul(ms, NULL, 0) : 4UL;
        u->bgr_min_v = (mv >= 1 && mv <= 65535) ? (uint32_t)mv : 4U;
    }
    /* Round 71：FR80 MB91610 RX FIFO 相等匹配触发级，默认关。 */
    u->fifo_fbyte = d300_env_on("D300_A_UART_FIFO_FBYTE");
    /* Round 77：FR80 SSR 接收溢出/误码清除模型，默认关 D300_A_UART_ORE=1。 */
    u->ssr_ore = d300_env_on("D300_A_UART_ORE");
    /* Round 78：FR80 SSR 发送侧 TDRE/TBI 模型，默认关 D300_A_UART_TX=1。 */
    u->ssr_tx = d300_env_on("D300_A_UART_TX");
    /* Round 79：FR80 ESCR/SMR 帧格式解码，默认关 D300_A_UART_FRAME_FMT=1。 */
    u->ssr_fmt = d300_env_on("D300_A_UART_FRAME_FMT");
    /* Round 80：FR80 FCR0/FCR1 FIFO 清零与使能控制，默认关 D300_A_UART_FCR_CTRL=1。 */
    u->fcr_ctrl = d300_env_on("D300_A_UART_FCR_CTRL");
    /* Round 81：FR80 SMR 工作模式/时钟/位序解码，默认关 D300_A_UART_SMR_MODE=1。 */
    u->smr_mode = d300_env_on("D300_A_UART_SMR_MODE");
    /* Round 82：FR80 FRIIE 8 时钟接收空闲检测，默认关 D300_A_UART_FRIIE=1。 */
    u->frii = d300_env_on("D300_A_UART_FRIIE");
    u->frii_last_ns = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    /* Round 242：FRIIE 连续事件时间线，默认关 D300_A_UART_FRIIE_TIMELINE=1。 */
    u->frii_timeline = d300_env_on("D300_A_UART_FRIIE_TIMELINE")
        && reg_size >= 16;
    if (u->frii_timeline) {
        int fsel = d300_uart_fcr_rx_fifo(u->regs[0x0e]);
        int target = fsel ? (int)u->regs[0x0d] : (int)u->regs[0x0c];
        d300_uart_frii_tl_init(&u->frii_tl, u->regs[0x0f],
                               u->regs[0x0e], target, 0,
                               d300_uart_scr_rie(u->regs[2]));
        u->frii_tl_last_ns = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
        d300_a_uart_frii_tl_emit(u, "init");
    }
    /* Round 83：FR80 FSET/FLD/FLST 发送 FIFO 重传控制，默认关 D300_A_UART_RTX=1。 */
    u->rtx = d300_env_on("D300_A_UART_RTX");
    /* Round 84：FR80 逐位 TX NRZ 波形引擎，默认关 D300_A_UART_WAVE=1。 */
    u->wave = d300_env_on("D300_A_UART_WAVE");
    /* Round 190：FR80 自主逐位 TX 虚拟时钟定时引擎，默认关
     * D300_A_UART_WAVE_TIMING=1；仅 UART1(reg_size>=16) 分配定时器。 */
    u->wave_timing = d300_env_on("D300_A_UART_WAVE_TIMING");
    if (u->wave_timing && reg_size >= 16) {
        u->wt_timer = timer_new_ns(QEMU_CLOCK_VIRTUAL,
                                   d300_a_uart_wavetiming_cb, u);
    }
    /* Round 199：FR80 自主逐位 RX 虚拟时钟采样定时引擎，默认关
     * D300_A_UART_RX_TIMING=1；仅 UART1(reg_size>=16) 分配定时器。 */
    u->rx_timing = d300_env_on("D300_A_UART_RX_TIMING");
    if (u->rx_timing && reg_size >= 16) {
        u->rt_timer = timer_new_ns(QEMU_CLOCK_VIRTUAL,
                                   d300_a_uart_rxtiming_cb, u);
    }
    /* Round 204：FR80 连续异步 RX 线路模型，默认关 D300_A_UART_RX_LINE=1；
     * 仅 UART1(reg_size>=16) 启用，无定时器。可选 D300_A_UART_RX_LINE_CLK_PPM
     * 指定接收端时钟偏差（ppm，钳位 ±500000）。 */
    u->rx_line = d300_env_on("D300_A_UART_RX_LINE");
    if (u->rx_line && reg_size >= 16) {
        const char *ps = getenv("D300_A_UART_RX_LINE_CLK_PPM");
        long long ppm = (ps && ps[0]) ? strtoll(ps, NULL, 0) : 0;

        if (ppm < -500000) {
            ppm = -500000;
        } else if (ppm > 500000) {
            ppm = 500000;
        }
        u->rl_clk_ppm = (int32_t)ppm;
    }
    /* Round 85：FR80 逐位 RX NRZ 采样与 PE/FRE 误码检测，默认关 D300_A_UART_RXWAVE=1。 */
    u->rxwave = d300_env_on("D300_A_UART_RXWAVE");
    /* Round 86：FR80 SCR 控制位解码与中断使能聚合，默认关 D300_A_UART_SCR=1。 */
    u->scr = d300_env_on("D300_A_UART_SCR");
    /* Round 256：FR80 UART1 非 FIFO SCR.RIE 接收中断模型，默认关 D300_A_UART_RIE_RX=1（仅 UART1 reg_size>=16 生效）。 */
    u->rie_rx = d300_env_on("D300_A_UART_RIE_RX") && reg_size >= 16;
    /* Round 102：FR80 时钟同步 mode 2 位串行移位编解码，默认关 D300_A_UART_SYNC=1。 */
    u->sync = d300_env_on("D300_A_UART_SYNC");
    /* Round 245：FR80 CSIO/FBYTE 帧预算与 SCK 脉冲诊断，默认关 D300_A_UART_SYNC_SCK=1。 */
    u->sync_sck = d300_env_on("D300_A_UART_SYNC_SCK");
    /* Round 103：FR80 UART3（A↔B IPC 链路）寄存器配置与帧契约解码，
     * 默认关 D300_A_UART3_IPC=1；仅 UART3（base==0x90）且 env 打开时诊断。 */
    u->uart3_ipc = (base == 0x00090u) && d300_env_on("D300_A_UART3_IPC");
    u->uart3_frame = (base == 0x00090u) && d300_env_on("D300_A_UART3_FRAME");
    if (u->uart3_frame) {
        d300_uart3_frame_reset(&u->uart3_frame_st);
    }
    /* Round 105：UART3 长度门/校验门 RAM 状态机，默认关 D300_A_UART3_RXGATE=1。 */
    u->uart3_rxgate = (base == 0x00090u)
        && d300_env_on("D300_A_UART3_RXGATE");
    /* Round 92：FR80 双 FIFO 独立物理缓冲，默认关 D300_A_UART_DUALFIFO=1。 */
    u->dualfifo = d300_env_on("D300_A_UART_DUALFIFO");
    d300_uart_df_reset_all(&u->df);
    /* Round 233：FR80 接收 FIFO 多字节排队与满溢出，默认关
     * D300_A_UART_RXFIFO_OVF=1，仅 UART1(reg_size>=16) 生效。 */
    u->rxfifo_ovf = d300_env_on("D300_A_UART_RXFIFO_OVF") && reg_size >= 16;
    d300_uart_rxovf_reset(&u->rxfifo_st);
    /* Round 212：TX FIFO 逐字节与移位寄存器电平绑定（默认关
     * D300_A_UART_TXFIFO_BIND=1，需 DUALFIFO=1 且 UART1）。 */
    u->txfifo_bind = d300_env_on("D300_A_UART_TXFIFO_BIND")
        && u->dualfifo && reg_size >= 16;
    if (sp && sp[0]) {
        int fd = socket(AF_UNIX, SOCK_STREAM, 0);
        if (fd >= 0) {
            struct sockaddr_un sun;
            memset(&sun, 0, sizeof(sun));
            sun.sun_family = AF_UNIX;
            strncpy(sun.sun_path, sp, sizeof(sun.sun_path) - 1);
            if (connect(fd, (struct sockaddr *)&sun, sizeof(sun)) == 0) {
                int fl = fcntl(fd, F_GETFL, 0);
                if (fl >= 0) {
                    fcntl(fd, F_SETFL, fl | O_NONBLOCK);
                }
                u->sock_fd = fd;
                qemu_log_mask(LOG_UNIMP, "FR-A-UART[0x%05llx]: connected %s\n",
                              (unsigned long long)base, sp);
            } else {
                close(fd);
            }
        }
    }
    memory_region_init_io(&u->iomem, NULL, &d300_a_uart_ops, u, name, reg_size);
    memory_region_add_subregion_overlap(get_system_memory(), base, &u->iomem, 2);
    if (d300_a_uart_n < D300_A_UART_MAX) {
        d300_a_uarts[d300_a_uart_n++] = u;
    } else {
        warn_report("D300: A 段 UART 数量超过复位登记上限 %d", D300_A_UART_MAX);
    }
    return u;
}

static void d300_a_tick_reset(D300ATick *t)
{
    if (t->timer) {
        timer_del(t->timer);
    }
    if (t->env) {
        fr_cancel_irq(t->env, t->vec);
    }
    t->count = 0;
    qemu_log_mask(LOG_UNIMP,
                  "FR-A-TICK: reset (vec=0x%02X lvl=%u max=%d count=0 next=%lldms)\n",
                  t->vec, t->lvl, t->max, (long long)(t->ns / 1000000LL));
    if (t->timer) {
        timer_mod(t->timer, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + t->ns);
    }
}

static void d300_a_uart_reset(D300AUart *u)
{
    int pending = u->rx_pending_irq;

    if (u->rx_timer) {
        timer_del(u->rx_timer);
    }
    if (u->tx_timer) {
        timer_del(u->tx_timer);
    }
    /* Round 190：取消自主逐位 TX 定时器，清活动态（不删对象/不改配置）。 */
    d300_a_uart_wavetiming_cancel(u);
    /* Round 199：取消自主逐位 RX 采样定时器，清活动态（不删对象/不改配置）。 */
    d300_a_uart_rxtiming_cancel(u);
    /* Round 204：连续 RX 线路累计时间/帧计数归零（不删配置）。 */
    u->rl_clock_ns = 0;
    u->rl_frames = 0;
    if (pending && u->env) {
        fr_cancel_irq(u->env, u->rx_vec);
    }
    memset(u->regs, 0, sizeof(u->regs));
    memset(u->rx_buf, 0, sizeof(u->rx_buf));
    d300_uart_df_reset_all(&u->df);
    d300_uart_rxovf_reset(&u->rxfifo_st);
    u->txb_clock_ns = 0;
    u->rx_head = 0;
    u->rx_tail = 0;
    u->rx_pending_irq = 0;
    u->tx_since_fcr = 0;
    u->bgr = 0;
    u->ipc_c01_pos = 0;
    u->ipc_resp_frames = 0;
    u->fbyte_fires = 0;
    u->tx_shift_pending = 0;
    u->tx_done_ns = 0;
    u->tx_ack_pending = 0;
    if (u->tdre_ready) {
        u->regs[0] |= 0x02u; /* 初始模型：SSR.TDRE=1（仅 UART3） */
    }
    if (u->rx_timer) {
        timer_mod(u->rx_timer,
                  qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + 500000LL);
    }
    qemu_log_mask(LOG_UNIMP,
                  "FR-A-UART[0x%05llx]: reset (fifo flushed, pending=%d->0, "
                  "SSR=0x%02x, rearm=%s)\n",
                  (unsigned long long)u->base, pending, u->regs[0],
                  u->rx_timer ? "yes" : "no");
}

static void d300_a_reset(void *opaque)
{
    int i;

    (void)opaque;
    for (i = 0; i < d300_a_tick_n; i++) {
        d300_a_tick_reset(d300_a_ticks[i]);
    }
    for (i = 0; i < d300_a_uart_n; i++) {
        d300_a_uart_reset(d300_a_uarts[i]);
    }
}

typedef struct D300AAf {
    MemoryRegion iomem;
    uint8_t reg;
} D300AAf;

static uint64_t d300_a_af_read(void *opaque, hwaddr off, unsigned size)
{
    D300AAf *a = opaque;
    (void)off;
    (void)size;
    return a->reg;
}

static void d300_a_af_write(void *opaque, hwaddr off, uint64_t val,
                            unsigned size)
{
    D300AAf *a = opaque;
    (void)off;
    (void)size;
    a->reg = (uint8_t)val;
    if (a->reg & 0x02) {
        a->reg |= 0x80; /* 完成位 bit7 置 1（仅 D300_A_AF=1 启用） */
    }
}

static const MemoryRegionOps d300_a_af_ops = {
    .read = d300_a_af_read,
    .write = d300_a_af_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 1 },
};

/* ---- R18：A 侧 0x524 / 0x534「启动位→完成位」握手近似模型（默认关）----
 * 形态与既有 D300_A_AF(0xAF, bit1→bit7)、D300_A_ADC(0x174, bit1→bit6) 同构：
 * 固件 `BORL #2,@reg` 置命令位 bit1(0x02)，随后 `BTSTH #4,@reg` 轮询完成位
 * bit6(0x40)；模型在检测到 bit1 写 1 时立即置 bit6 完成位，不造伪中断/伪事件。
 *
 * ⚠️ 同构握手模式近似模型，默认关，非硅级身份确认：寄存器名、外设型号与真实
 *    完成条件（外部器件/DMA/中断）未逆向确认，仅依据「谁被轮询、哪一位被置起
 *    来启动」建模；对照 emu/frbox/dev_xfer.py（Oracle 同口径假设表）。
 */
typedef struct D300AXfer {
    MemoryRegion iomem;
    uint8_t reg;
    uint8_t done_mask;
} D300AXfer;

static uint64_t d300_a_xfer_read(void *opaque, hwaddr off, unsigned size)
{
    D300AXfer *a = opaque;
    (void)off;
    (void)size;
    return a->reg;
}

static void d300_a_xfer_write(void *opaque, hwaddr off, uint64_t val,
                               unsigned size)
{
    D300AXfer *a = opaque;
    (void)off;
    (void)size;
    a->reg = (uint8_t)val;
    if (a->reg & 0x02) {
        a->reg |= a->done_mask; /* 命令位 bit1 已置：置完成位（近似，bit6=0x40） */
    }
}

static const MemoryRegionOps d300_a_xfer_ops = {
    .read = d300_a_xfer_read,
    .write = d300_a_xfer_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 1 },
};


/* ---- R13：A 侧 0x590-0x59F 事件器件（默认关，D300_A_D592=1）----
 * 固件 0xA64EA 写 0x592|=3、置 0x595 bit4 后睡 0xA652A；本器件在 0.2ms
 * 后置 0x595 bit0 并请求 vec 0x1E（lvl 0x10），vec 0x1E ISR 0x080C52
 * btstl #1 @0x595 门控清 bit0 后 call 槽 0x3F054→wup_tsk(5)。
 */
typedef struct D300AD592 {
    MemoryRegion iomem;
    uint8_t regs[16];
    CPUArchState *env;
    QEMUTimer *timer;
    int pending;
} D300AD592;

static void d300_a_d592_timer_cb(void *opaque)
{
    D300AD592 *d = opaque;
    d->pending = 0;
    d->regs[5] |= 0x01u;
    if (d->env) {
        fr_request_irq(d->env, 0x1E, 0x10);
    }
    qemu_log_mask(LOG_UNIMP, "FR-A-D592: vec 0x1E raised regs[5]=0x%02x\n", d->regs[5]);
}

static void d300_a_d592_update(D300AD592 *d)
{
    bool trig = ((d->regs[3] & 0x03u) == 0x03u) && (d->regs[5] & 0x10u);
    if (trig && !d->pending) {
        d->pending = 1;
        timer_mod(d->timer, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + 200000LL);
    } else if (!trig) {
        if (d->pending) {
            timer_del(d->timer);
            d->pending = 0;
        }
        if (d->env && !(d->regs[5] & 0x01u)) {
            fr_cancel_irq(d->env, 0x1E);
        }
    }
}

static uint64_t d300_a_d592_read(void *opaque, hwaddr off, unsigned size)
{
    D300AD592 *d = opaque;
    uint64_t v = 0;
    unsigned i;
    for (i = 0; i < size; i++) {
        v = (v << 8) | ((off + i < 16) ? d->regs[off + i] : 0);
    }
    return v;
}

static void d300_a_d592_write(void *opaque, hwaddr off, uint64_t val, unsigned size)
{
    D300AD592 *d = opaque;
    unsigned i;
    for (i = 0; i < size; i++) {
        if (off + i < 16) {
            d->regs[off + i] = (uint8_t)(val >> (8 * (size - 1 - i)));
        }
    }
    d300_a_d592_update(d);
}

static const MemoryRegionOps d300_a_d592_ops = {
    .read = d300_a_d592_read,
    .write = d300_a_d592_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 2 },
};

static void d300_a_d592_reset(void *opaque)
{
    D300AD592 *d = opaque;

    if (d->timer) {
        timer_del(d->timer);
    }
    if (d->env && (d->pending || (d->regs[5] & 0x01u))) {
        fr_cancel_irq(d->env, 0x1E);
    }
    memset(d->regs, 0, sizeof(d->regs));
    d->pending = 0;
}

/* ---- G6：A 侧 0x580-0x58F 事件器件（默认关，D300_A_D582=1，对称于 R13 D300_A_D592）----
 * 固件 0xAF558/0xB809E/0xDD40C 写 0x583(regs[3]) bits1/0=3、置 0x585(regs[5]) bit4=1；
 * 本器件在 0.2ms 后置 0x585 bit0 并请求 vec 0x1D（lvl 0x10），
 * vec 0x1D ISR 0x080C24 清 0x585 bit0 后 call 槽 0x3F050（0x0AE08A）。
 */
typedef struct D300AD582 {
    MemoryRegion iomem;
    uint8_t regs[16];
    CPUArchState *env;
    QEMUTimer *timer;
    int pending;
    bool log_quiet; /* R164: D300_A_D582_LOG_QUIET=1 suppresses per-event FR-A-D582 LOG_UNIMP (default off) */
} D300AD582;

static void d300_a_d582_timer_cb(void *opaque)
{
    D300AD582 *d = opaque;
    d->pending = 0;
    d->regs[5] |= 0x01u;
    if (d->env) {
        fr_request_irq(d->env, 0x1D, 0x10);
    }
    if (!d->log_quiet) {
        qemu_log_mask(LOG_UNIMP, "FR-A-D582: vec 0x1D raised regs[5]=0x%02x\n", d->regs[5]);
    }
}

static void d300_a_d582_update(D300AD582 *d)
{
    bool trig = ((d->regs[3] & 0x03u) == 0x03u) && (d->regs[5] & 0x10u);
    if (trig && !d->pending) {
        d->pending = 1;
        timer_mod(d->timer, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + 200000LL);
    } else if (!trig) {
        if (d->pending) {
            timer_del(d->timer);
            d->pending = 0;
        }
        if (d->env && !(d->regs[5] & 0x01u)) {
            fr_cancel_irq(d->env, 0x1D);
        }
    }
}

static uint64_t d300_a_d582_read(void *opaque, hwaddr off, unsigned size)
{
    D300AD582 *d = opaque;
    uint64_t v = 0;
    unsigned i;
    for (i = 0; i < size; i++) {
        v = (v << 8) | ((off + i < 16) ? d->regs[off + i] : 0);
    }
    return v;
}

static void d300_a_d582_write(void *opaque, hwaddr off, uint64_t val, unsigned size)
{
    D300AD582 *d = opaque;
    unsigned i;
    for (i = 0; i < size; i++) {
        if (off + i < 16) {
            d->regs[off + i] = (uint8_t)(val >> (8 * (size - 1 - i)));
        }
    }
    d300_a_d582_update(d);
}

static const MemoryRegionOps d300_a_d582_ops = {
    .read = d300_a_d582_read,
    .write = d300_a_d582_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 2 },
};

static void d300_a_d582_reset(void *opaque)
{
    D300AD582 *d = opaque;

    if (d->timer) {
        timer_del(d->timer);
    }
    if (d->env && (d->pending || (d->regs[5] & 0x01u))) {
        fr_cancel_irq(d->env, 0x1D);
    }
    memset(d->regs, 0, sizeof(d->regs));
    d->pending = 0;
}

/* ---- R200: A-side 0x560..0x567 byte-level serial echo engine (default off: D300_A_SER560=1) ----
 * Verified contract from A3000111.bin (R182/R189/R200):
 *   0x0A8212..0x0A8242: installs [0x3F07C]=0xA93AE (vec 0x25, ICR21=0x17) and
 *     [0x3F020]=0xA9560 (vec 0x11); initializes [0x560]=0x80, [0x561]=0x00,
 *     [0x564..0x565]=[0x41836], [0x562]|=0x80.
 *   0x0A93AE: clears [0x560].bit4 (&=0xEF), tests [0x560].bit3 (0x08):
 *     - bit3==1 -> ERROR/NACK: sets [0x560].bit7, set_flg(4, 0x400), skips RX read.
 *     - bit3==0 -> normal echo: reads lduh [0x566], compares against [0x4562C+idx-1];
 *       match completes TX -> set_flg(4, 0x80) and arms [0xAA]=[0xBE]+0x7A2.
 */
typedef struct D300ASer560 {
    MemoryRegion iomem;
    uint8_t regs[8];
    CPUArchState *env;
    QEMUTimer *timer;
    int pending;
    int64_t delay_ns;
    bool nack_mode;
    bool log_on;
    uint32_t irq_count;
} D300ASer560;

static void d300_a_ser560_timer_cb(void *opaque)
{
    D300ASer560 *d = opaque;
    d->pending = 0;
    if (d->nack_mode) {
        d->regs[0] |= 0x08u; /* bit3 = ERROR/NACK -> flag4 0x400 */
    } else {
        d->regs[0] &= (uint8_t)~0x08u;
        d->regs[0] |= 0x10u; /* bit4 cleared by 0x0A93E4 */
    }
    d->irq_count++;
    if (d->env) {
        fr_request_irq(d->env, 0x25, 0x17);
    }
    if (d->log_on && d->irq_count <= 32) {
        qemu_log_mask(LOG_UNIMP,
                      "FR-A-SER560: vec 0x25 #%u regs[0]=0x%02x data=0x%02x%02x nack=%d\n",
                      d->irq_count, d->regs[0], d->regs[6], d->regs[7], d->nack_mode ? 1 : 0);
    }
}

static uint64_t d300_a_ser560_read(void *opaque, hwaddr off, unsigned size)
{
    D300ASer560 *d = opaque;
    uint64_t v = 0;
    unsigned i;
    for (i = 0; i < size; i++) {
        v = (v << 8) | ((off + i < 8) ? d->regs[off + i] : 0);
    }
    return v;
}

static void d300_a_ser560_write(void *opaque, hwaddr off, uint64_t val, unsigned size)
{
    D300ASer560 *d = opaque;
    unsigned i;
    bool touched_data = false;

    for (i = 0; i < size; i++) {
        if (off + i < 8) {
            d->regs[off + i] = (uint8_t)(val >> (8 * (size - 1 - i)));
            if (off + i == 6 || off + i == 7) {
                touched_data = true;
            }
        }
    }
    if (off == 0 && !(d->regs[0] & 0x18u) && d->env) {
        fr_cancel_irq(d->env, 0x25);
    }
    if (touched_data && d->timer && !d->pending) {
        d->pending = 1;
        timer_mod(d->timer, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + d->delay_ns);
        if (d->log_on && d->irq_count < 32) {
            qemu_log_mask(LOG_UNIMP,
                          "FR-A-SER560: TX off=%u val=0x%04" PRIx64 " regs[2]=0x%02x\n",
                          (unsigned)off, val, d->regs[2]);
        }
    }
}

static const MemoryRegionOps d300_a_ser560_ops = {
    .read = d300_a_ser560_read,
    .write = d300_a_ser560_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 2 },
};

static void d300_a_ser560_reset(void *opaque)
{
    D300ASer560 *d = opaque;

    if (d->timer) {
        timer_del(d->timer);
    }
    if (d->env) {
        fr_cancel_irq(d->env, 0x25);
    }
    memset(d->regs, 0, sizeof(d->regs));
    d->pending = 0;
    d->irq_count = 0;
}

/* ---- R208: A-side FRT ch.BE free-run + compare-match timer (default off: D300_A_FRT_BE=1) ----
 * Verified contract from A3000111.bin (user boot-order trace + disassembly):
 *   0x0A7F98..0x0A7FB4: [0xAA] = [0xBE] + [0x41834] (0x28/0x112/0x271);
 *     0x0A7FA8 borh #0x2 @[0xAB] sets the start bit, [0xB0].bit1 armed.
 *   0x0A7FC6: Task6 enters wai_flg(4, 0x780, 2).
 *   0x0A92E8: vec 0x3E ch1 callback installed at [0x3F0E4]; reads [0xBE],
 *     rearms [0xAA] = [0xBE] + 0x7A2, writes TX byte, set_flg(4, 0x100).
 *   ICR for vec 0x3E is [0x46E] = 0x1A (level 26, enabled).
 * Minimal model: [0xBE..0xBF] 16-bit big-endian free-running counter,
 * [0xAA..0xAB] 16-bit compare register; writing the start bit [0xAB].bit5
 * (mask 0x20 from `borh #0x2`) arms a virtual-clock periodic counter, and
 * (cnt & 0x1FFF) == (cmp & 0x1FFF) requests A vec 0x3E (level 0x1A).
 * No guest RAM writes except the two registed windows; no self-issued IRQ;
 * reset does not call fr_cancel_irq (shared vector safety).
 */
#define D300_A_FRT_BE_CMP  0x0000AA
#define D300_A_FRT_BE_CNT  0x0000BE
/* R239: opt-in latch-accurate dual compare channels (requires D300_A_FRT_BE=1
 * and D300_A_FRT_BE_LATCH=1; default off -> legacy R208 behavior unchanged).
 * Ch.A cmp @0xA8, SW en b1 bit4 (0x10), HW pending b1 bit6 (0x40).
 * Ch.B cmp @0xAA, SW en b1 bit5 (0x20), HW pending b1 bit7 (0x80).
 * MMIO b1 read returns full b1 (incl HW pending) and write stores written byte,
 * so firmware RMW (ISR bandh ack / software borh/bandh) behaves exactly. */
#define D300_A_FRT_BE_CMP_A 0x0000A8
#define D300_A_FRT_BE_B1    0x0000B1
#define D300_A_FRT_BE_MASK 0x1FFFu
#define D300_A_FRT_BE_ARM  0x20u   /* [0xAB].bit5 set by borh #0x2 */

typedef struct D300AFrtBe {
    MemoryRegion iomem_cmp;
    MemoryRegion iomem_cnt;
    MemoryRegion iomem_cmp_a;
    MemoryRegion iomem_b1;
    CPUArchState *env;
    QEMUTimer *timer;
    uint8_t cmp[2];
    uint8_t cmp_a[2];
    uint8_t cnt[2];
    uint8_t b1;
    uint8_t vec;
    uint8_t level;
    bool armed;
    bool latch_mode;
    bool log_on;
    int64_t period_ns;
    uint64_t ticks;
    uint32_t irq_count;
    uint32_t match_a_count;
    uint32_t match_b_count;
} D300AFrtBe;

static uint16_t d300_a_frtbe_be16(const uint8_t b[2])
{
    return (uint16_t)(((uint16_t)b[0] << 8) | b[1]);
}

static void d300_a_frtbe_put16(uint8_t b[2], uint16_t v)
{
    b[0] = (uint8_t)(v >> 8);
    b[1] = (uint8_t)(v & 0xFFu);
}

static void d300_a_frtbe_timer_cb(void *opaque)
{
    D300AFrtBe *d = opaque;
    uint16_t cnt;
    uint16_t cmp;

    d->ticks++;
    cnt = (uint16_t)(d300_a_frtbe_be16(d->cnt) + 1u);
    d300_a_frtbe_put16(d->cnt, cnt);
    cmp = d300_a_frtbe_be16(d->cmp);
    if (d->latch_mode) {
        uint16_t cmp_a = d300_a_frtbe_be16(d->cmp_a);
        bool ma = (d->b1 & 0x10u) && cnt == cmp_a;
        bool mb = (d->b1 & 0x20u) && cnt == cmp;
        if (ma) {
            d->b1 |= 0x40u;
            d->match_a_count++;
        }
        if (mb) {
            d->b1 |= 0x80u;
            d->match_b_count++;
        }
        if (ma || mb) {
            d->irq_count++;
            if (d->env) {
                fr_request_irq(d->env, d->vec, d->level);
            }
            if (d->log_on && d->irq_count <= 128) {
                qemu_log_mask(LOG_UNIMP,
                              "FR-A-FRTLATCH: vec 0x%02x #%u cnt=0x%04x cmpA=0x%04x cmpB=0x%04x b1=0x%02x ma=%d mb=%d\n",
                              d->vec, d->irq_count, cnt, cmp_a, cmp, d->b1, ma, mb);
            }
        }
        timer_mod(d->timer, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + d->period_ns);
        return;
    }
    if (d->armed && (cnt & D300_A_FRT_BE_MASK) == (cmp & D300_A_FRT_BE_MASK)) {
        d->armed = false;
        d->irq_count++;
        if (d->env) {
            fr_request_irq(d->env, d->vec, d->level);
        }
        if (d->log_on && d->irq_count <= 32) {
            qemu_log_mask(LOG_UNIMP,
                          "FR-A-FRTBE: vec 0x%02x #%u cnt=0x%04x cmp=0x%04x\n",
                          d->vec, d->irq_count, cnt, cmp);
        }
    }
    timer_mod(d->timer, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + d->period_ns);
}

static uint64_t d300_a_frtbe_read(void *opaque, hwaddr off, unsigned size, bool is_cnt)
{
    D300AFrtBe *d = opaque;
    const uint8_t *p = is_cnt ? d->cnt : d->cmp;
    uint64_t v = 0;
    unsigned i;
    for (i = 0; i < size; i++) {
        v = (v << 8) | ((off + i < 2) ? p[off + i] : 0);
    }
    return v;
}

static void d300_a_frtbe_write(void *opaque, hwaddr off, uint64_t val,
                               unsigned size, bool is_cnt)
{
    D300AFrtBe *d = opaque;
    unsigned i;
    if (is_cnt) {
        return; /* free-running counter: firmware reads only */
    }
    for (i = 0; i < size; i++) {
        if (off + i < 2) {
            d->cmp[off + i] = (uint8_t)(val >> (8 * (size - 1 - i)));
        }
    }
    if (d->latch_mode) {
        return; /* latch mode arms via b1 software enable bits, counter free-runs */
    }
    if (d->cmp[1] & D300_A_FRT_BE_ARM) {
        if (!d->armed) {
            d->armed = true;
            if (d->timer) {
                timer_mod(d->timer,
                          qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + d->period_ns);
            }
        }
    } else if (d->armed) {
        d->armed = false;
        if (d->timer) {
            timer_del(d->timer);
        }
    }
}

static uint64_t d300_a_frtbe_cmp_read(void *opaque, hwaddr off, unsigned size)
{
    return d300_a_frtbe_read(opaque, off, size, false);
}

static void d300_a_frtbe_cmp_write(void *opaque, hwaddr off, uint64_t val, unsigned size)
{
    d300_a_frtbe_write(opaque, off, val, size, false);
}

static uint64_t d300_a_frtbe_cnt_read(void *opaque, hwaddr off, unsigned size)
{
    return d300_a_frtbe_read(opaque, off, size, true);
}

static void d300_a_frtbe_cnt_write(void *opaque, hwaddr off, uint64_t val, unsigned size)
{
    d300_a_frtbe_write(opaque, off, val, size, true);
}

static const MemoryRegionOps d300_a_frtbe_cmp_ops = {
    .read = d300_a_frtbe_cmp_read,
    .write = d300_a_frtbe_cmp_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 2 },
};

static const MemoryRegionOps d300_a_frtbe_cnt_ops = {
    .read = d300_a_frtbe_cnt_read,
    .write = d300_a_frtbe_cnt_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 2 },
};

static uint64_t d300_a_frtbe_cmp_a_read(void *opaque, hwaddr off, unsigned size)
{
    D300AFrtBe *d = opaque;
    uint64_t v = 0;
    unsigned i;
    for (i = 0; i < size; i++) {
        v = (v << 8) | ((off + i < 2) ? d->cmp_a[off + i] : 0);
    }
    return v;
}

static void d300_a_frtbe_cmp_a_write(void *opaque, hwaddr off, uint64_t val, unsigned size)
{
    D300AFrtBe *d = opaque;
    unsigned i;
    for (i = 0; i < size; i++) {
        if (off + i < 2) {
            d->cmp_a[off + i] = (uint8_t)(val >> (8 * (size - 1 - i)));
        }
    }
}

static const MemoryRegionOps d300_a_frtbe_cmp_a_ops = {
    .read = d300_a_frtbe_cmp_a_read,
    .write = d300_a_frtbe_cmp_a_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 2 },
};

static uint64_t d300_a_frtbe_b1_read(void *opaque, hwaddr off, unsigned size)
{
    D300AFrtBe *d = opaque;
    return d->b1;
}

static void d300_a_frtbe_b1_write(void *opaque, hwaddr off, uint64_t val, unsigned size)
{
    D300AFrtBe *d = opaque;
    d->b1 = (uint8_t)val;
}

static const MemoryRegionOps d300_a_frtbe_b1_ops = {
    .read = d300_a_frtbe_b1_read,
    .write = d300_a_frtbe_b1_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 1 },
};

static void d300_a_frtbe_reset(void *opaque)
{
    D300AFrtBe *d = opaque;
    if (d->timer) {
        timer_del(d->timer);
    }
    memset(d->cmp, 0, sizeof(d->cmp));
    memset(d->cmp_a, 0, sizeof(d->cmp_a));
    memset(d->cnt, 0, sizeof(d->cnt));
    d->b1 = 0;
    d->armed = false;
    d->ticks = 0;
    d->irq_count = 0;
    d->match_a_count = 0;
    d->match_b_count = 0;
    if (d->latch_mode && d->timer) {
        timer_mod(d->timer, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + d->period_ns);
    }
}

/* ---- R157：A 侧低页 0x208-0x20F DMA 启动/完成模型（默认关，D300_A_DMA208=1）----
 * 固件 0xAF372 写 0x208.bit7（控制）与 0x20C=0x04180002（命令）启动 DMA，
 * 并注册 [0x3F064]=0xAF79C 回调；真实硬件完成时把 0x20D 低 3 位写成 3、
 * 置完成位 bit3，并请求 vec 0x21（ISR 0x080CB6）：
 *   0x080CBE call [0x3F064] -> 0xAF79C 检查 [0x20D]&7==3 -> 0xAF7B6 set_flg(0xA,0x0400)
 *   0x080CD0 bandl [0x20D],#8 清完成位 bit3 后 call 0x081336 退出中断。
 * QEMU 默认把 0x0000-0x0FFF 映射为普通 RAM，既不会置状态位也不会请求 vec 0x21；
 * 本器件仅在显式打开时模拟 0.2 ms 完成，且同一轮启动只触发一次（由清零 0x208.bit7 复位）。
 */
typedef struct D300ADma208 {
    MemoryRegion iomem;
    uint8_t regs[8];
    CPUArchState *env;
    QEMUTimer *timer;
    int pending;
    int fired;
    int64_t delay_ns; /* 完成延迟：默认 200us；D300_A_DMA208_DELAY_US 可覆盖（默认关模型调参） */
} D300ADma208;

static void d300_a_dma208_timer_cb(void *opaque)
{
    D300ADma208 *d = opaque;
    d->pending = 0;
    d->fired = 1;
    d->regs[5] |= 0x0Bu; /* 0x20D: 低 3 位完成码=3，bit3=完成中断标志 */
    if (d->env) {
        fr_request_irq(d->env, 0x21, 0x10);
    }
    qemu_log_mask(LOG_UNIMP,
                  "FR-A-DMA208: vec 0x21 raised status=0x%02x\n", d->regs[5]);
}

static void d300_a_dma208_update(D300ADma208 *d)
{
    bool trig = (d->regs[0] & 0x80u) != 0;
    if (trig) {
        if (!d->pending && !d->fired) {
            d->pending = 1;
            timer_mod(d->timer,
                      qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + d->delay_ns);
        }
    } else {
        if (d->pending) {
            timer_del(d->timer);
            d->pending = 0;
        }
        d->fired = 0;
        if (d->env) {
            fr_cancel_irq(d->env, 0x21);
        }
    }
}

static uint64_t d300_a_dma208_read(void *opaque, hwaddr off, unsigned size)
{
    D300ADma208 *d = opaque;
    uint64_t v = 0;
    unsigned i;
    for (i = 0; i < size; i++) {
        v = (v << 8) | ((off + i < sizeof(d->regs)) ? d->regs[off + i] : 0);
    }
    return v;
}

static void d300_a_dma208_write(void *opaque, hwaddr off, uint64_t val,
                                unsigned size)
{
    D300ADma208 *d = opaque;
    unsigned i;
    for (i = 0; i < size; i++) {
        if (off + i < sizeof(d->regs)) {
            d->regs[off + i] = (uint8_t)(val >> (8 * (size - 1 - i)));
        }
    }
    d300_a_dma208_update(d);
}

static const MemoryRegionOps d300_a_dma208_ops = {
    .read = d300_a_dma208_read,
    .write = d300_a_dma208_write,
    .endianness = DEVICE_BIG_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4 },
};

static void d300_a_dma208_reset(void *opaque)
{
    D300ADma208 *d = opaque;

    if (d->timer) {
        timer_del(d->timer);
    }
    if (d->env && (d->pending || (d->regs[5] & 0x08u))) {
        fr_cancel_irq(d->env, 0x21);
    }
    memset(d->regs, 0, sizeof(d->regs));
    d->pending = 0;
    d->fired = 0;
}

static void d300_a_init(MachineState *machine)
{
    FRCPU *cpu;

    d300_map_ram(machine, "d300-a.mmio", FR_MMIO_BASE, FR_MMIO_SIZE);
    if (d300_env_on("D300_A_ADC")) {
        D300AAdc *a = g_new0(D300AAdc, 1);
        memory_region_init_io(&a->iomem, NULL, &d300_a_adc_ops, a,
                              "d300-a.adc174", 1);
        memory_region_add_subregion_overlap(get_system_memory(), 0x00174,
                                            &a->iomem, 2);
    }
    if (d300_env_on("D300_A_CLZ")) {
        D300AClz *c = g_new0(D300AClz, 1);
        memory_region_init_io(&c->iomem, NULL, &d300_a_clz_ops, c,
                              "d300-a.clz3f4", 12);
        memory_region_add_subregion_overlap(get_system_memory(), 0x003f4,
                                            &c->iomem, 2);
    }
    D300AUart *uart0 = NULL;
    D300AUart *uart1 = NULL;
    D300AUart *uart3 = NULL;
    if (d300_env_on("D300_A_UART")) {
        uart0 = d300_a_uart_add(0x00060, 8, 7, "d300-a.uart60", "D300_A_UART_SOCK");
    }
    if (d300_env_on("D300_A_UART1")) {
        uart1 = d300_a_uart_add(0x00080, 16, 7, "d300-a.uart80", "D300_A_UART1_SOCK");
    }
    if (d300_env_on("D300_A_UART3")) {
        uart3 = d300_a_uart_add(0x00090, 8, 7, "d300-a.uart90", "D300_A_UART3_SOCK");
        uart3->tdre_ready = 1;
        uart3->regs[0] |= 0x02u; /* SSR.TDRE=1 */
        /* Round 62：默认关；设 D300_A_IPC_RESP_FIRST=0xNN（1..255）时把
         * A UART3 RX 收到的 11 字节应答帧 01 00×9 FE 重映射为 NN 00×9 (~NN)，
         * 使 [0x41A5D]/[0x41A5E] 装载 cmd 0xNN，而 c01 协商与 cmd 0x02 验收保真。 */
        const char *rx_s = getenv("D300_A_IPC_RESP_FIRST");
        if (rx_s && rx_s[0]) {
            unsigned long xv = strtoul(rx_s, NULL, 0);
            if (xv >= 1 && xv <= 255) {
                uart3->ipc_resp_x = (uint8_t)xv;
                uart3->ipc_resp_log = d300_env_on("D300_A_IPC_RESP_LOG");
                qemu_log_mask(LOG_UNIMP,
                              "FR-A-UART[0x00090]: IPC resp frame remap X'=0x%02x "
                              "(01 00x9 FE -> %02x 00x9 %02x) log=%d\n",
                              uart3->ipc_resp_x, uart3->ipc_resp_x,
                              (unsigned)(~uart3->ipc_resp_x & 0xFFu),
                              uart3->ipc_resp_log);
            }
        }
    }
    /* Round 77：设备级一次性自检（D300_A_UART_ORE_SELFTEST=1），
     * 经真实纯函数重放 12 条 FR80 Table 24-7/24-12/Fig.24-13 样例。 */
    if (d300_env_on("D300_A_UART_ORE") && d300_env_on("D300_A_UART_ORE_SELFTEST")) {
        d300_uart_ore_selftest();
    }
    /* Round 78：设备级一次性自检（D300_A_UART_TX_SELFTEST=1），
     * 经真实纯函数重放 14 条 FR80 Table 24-7/24-12/Fig.24-16/17 样例。 */
    if (d300_env_on("D300_A_UART_TX") && d300_env_on("D300_A_UART_TX_SELFTEST")) {
        d300_uart_tx_selftest();
    }
    /* Round 79：设备级一次性自检（D300_A_UART_FRAME_FMT_SELFTEST=1），
     * 经真实纯函数重放 20 条 FR80 Table 24-6/24-8/Fig.24-20 样例。 */
    if (d300_env_on("D300_A_UART_FRAME_FMT")
        && d300_env_on("D300_A_UART_FRAME_FMT_SELFTEST")) {
        d300_uart_fmt_selftest();
    }
    /* Round 80：设备级一次性自检（D300_A_UART_FCR_CTRL_SELFTEST=1），
     * 经真实纯函数重放 20 条 FR80 Table 24-3/§24.4.7-24.4.8 样例。 */
    if (d300_env_on("D300_A_UART_FCR_CTRL")
        && d300_env_on("D300_A_UART_FCR_CTRL_SELFTEST")) {
        d300_uart_fcr_selftest();
    }
    /* Round 81：设备级一次性自检（D300_A_UART_SMR_MODE_SELFTEST=1），
     * 经真实纯函数重放 30 条 FR80 Table 24-6 样例。 */
    if (d300_env_on("D300_A_UART_SMR_MODE")
        && d300_env_on("D300_A_UART_SMR_MODE_SELFTEST")) {
        d300_uart_smr_selftest();
    }
    /* Round 82：设备级一次性自检（D300_A_UART_FRIIE_SELFTEST=1），
     * 经真实纯函数重放 29 条 FR80 §24.14.2 / Table 24-47 样例。 */
    if (d300_env_on("D300_A_UART_FRIIE")
        && d300_env_on("D300_A_UART_FRIIE_SELFTEST")) {
        d300_uart_frii_selftest();
    }
    /* Round 242：设备级一次性自检（D300_A_UART_FRIIE_TIMELINE_SELFTEST=1），
     * 经真实连续时间线纯函数重放 18 条空闲/匹配/清除边界样例。 */
    if (d300_env_on("D300_A_UART_FRIIE_TIMELINE")
        && d300_env_on("D300_A_UART_FRIIE_TIMELINE_SELFTEST")) {
        d300_uart_frii_tl_selftest();
    }
    /* Round 83：设备级一次性自检（D300_A_UART_RTX_SELFTEST=1），
     * 经真实纯函数重放 38 条 FR80 Table 24-9 / 24-23 / 24-46 样例。 */
    if (d300_env_on("D300_A_UART_RTX")
        && d300_env_on("D300_A_UART_RTX_SELFTEST")) {
        d300_uart_rtx_selftest();
    }
    /* Round 84：设备级一次性自检（D300_A_UART_WAVE_SELFTEST=1），
     * 经真实纯函数重放 8 条 FR80 Fig.24-16/17/20/21 逐位波形样例。 */
    if (d300_env_on("D300_A_UART_WAVE")
        && d300_env_on("D300_A_UART_WAVE_SELFTEST")) {
        d300_uart_wave_selftest();
    }
    /* Round 190：设备级一次性自检（D300_A_UART_WAVE_TIMING_SELFTEST=1），
     * 经真实纯函数重放 8 条 FR80 逐位定时/停止位连续电平段样例。 */
    if (d300_env_on("D300_A_UART_WAVE_TIMING")
        && d300_env_on("D300_A_UART_WAVE_TIMING_SELFTEST")) {
        d300_uart_wavetiming_selftest();
    }
    /* Round 199：设备级一次性自检（D300_A_UART_RX_TIMING_SELFTEST=1），
     * 经真实纯函数重放 8 条干净帧 + 2 条 PE/FRE 反事实采样定时样例。 */
    if (d300_env_on("D300_A_UART_RX_TIMING")
        && d300_env_on("D300_A_UART_RX_TIMING_SELFTEST")) {
        d300_uart_rxtiming_selftest();
    }
    /* Round 204：设备级一次性自检（D300_A_UART_RX_LINE_SELFTEST=1），
     * 经真实纯函数重放 8 条帧 + 双帧连续 + 毛刺过滤 + 3 条反事实样例。 */
    if (d300_env_on("D300_A_UART_RX_LINE")
        && d300_env_on("D300_A_UART_RX_LINE_SELFTEST")) {
        d300_uart_rxline_selftest();
    }
    /* Round 85：设备级一次性自检（D300_A_UART_RXWAVE_SELFTEST=1），
     * 经真实纯函数重放 14 条 FR80 Fig.24-13 / Table 24-7/24-8 接收误码样例。 */
    if (d300_env_on("D300_A_UART_RXWAVE")
        && d300_env_on("D300_A_UART_RXWAVE_SELFTEST")) {
        d300_uart_rxwave_selftest();
    }
    /* Round 86：设备级一次性自检（D300_A_UART_SCR_SELFTEST=1），
     * 经真实纯函数重放 16 条 FR80 Table 24-3/24-18/24-7 控制位样例。 */
    if (d300_env_on("D300_A_UART_SCR")
        && d300_env_on("D300_A_UART_SCR_SELFTEST")) {
        d300_uart_scr_selftest();
    }
    /* Round 256：设备级一次性自检（D300_A_UART_RIE_RX_SELFTEST=1，纯函数，不注 IRQ）。 */
    if (d300_env_on("D300_A_UART_RIE_RX_SELFTEST")) {
        d300_uart_rie_rx_selftest();
    }
    /* Round 92：双 FIFO 独立物理缓冲一次性自检。 */
    if (d300_env_on("D300_A_UART_DUALFIFO")
        && d300_env_on("D300_A_UART_DUALFIFO_SELFTEST")) {
        d300_uart_df_selftest();
    }
    /* Round 233：接收 FIFO 多字节排队/满溢出/ORE/REC 一次性自检。 */
    if (d300_env_on("D300_A_UART_RXFIFO_OVF")
        && d300_env_on("D300_A_UART_RXFIFO_OVF_SELFTEST")) {
        d300_uart_rxovf_selftest();
    }
    /* Round 212：TX FIFO 逐字节与移位寄存器电平绑定一次性自检。 */
    if (d300_env_on("D300_A_UART_TXFIFO_BIND")
        && d300_env_on("D300_A_UART_TXFIFO_BIND_SELFTEST")) {
        d300_uart_txb_selftest();
    }
    /* Round 102：设备级一次性自检（D300_A_UART_SYNC_SELFTEST=1），
     * 经真实纯函数重放 18 条 FR80 Table 24-6/24-8 时钟同步样例。 */
    if (d300_env_on("D300_A_UART_SYNC")
        && d300_env_on("D300_A_UART_SYNC_SELFTEST")) {
        d300_uart_sync_selftest();
    }
    /* Round 245：CSIO/FBYTE SCK 帧预算一次性自检（D300_A_UART_SYNC_SCK_SELFTEST=1）。 */
    if (d300_env_on("D300_A_UART_SYNC_SCK")
        && d300_env_on("D300_A_UART_SYNC_SCK_SELFTEST")) {
        d300_uart_sync_sck_selftest();
    }
    /* Round 103：设备级一次性自检（D300_A_UART3_IPC_SELFTEST=1），
     * 经真实纯函数重放 20 条 FR80 UART3 IPC 配置与 11 字节帧契约样例。 */
    if (d300_env_on("D300_A_UART3_IPC")
        && d300_env_on("D300_A_UART3_IPC_SELFTEST")) {
        d300_uart3_ipc_selftest();
    }
    /* Round 104：设备级一次性自检（D300_A_UART3_FRAME_SELFTEST=1），
     * 经真实纯函数重放 10 条帧契约样例 + 1 组连续滑窗样例。 */
    if (d300_env_on("D300_A_UART3_FRAME")
        && d300_env_on("D300_A_UART3_FRAME_SELFTEST")) {
        d300_uart3_frame_selftest();
    }
    /* Round 105：设备级一次性自检（D300_A_UART3_RXGATE_SELFTEST=1），
     * 经真实纯函数重放 10 条长度门/校验门样例 + 7 条末字节累加/失败位置位样例。 */
    if (d300_env_on("D300_A_UART3_RXGATE")
        && d300_env_on("D300_A_UART3_RXGATE_SELFTEST")) {
        d300_uart3_rxgate_selftest();
    }
    /* Round 87：默认关 µITRON 事件标志语义核对（target/fr 纯函数），
     * 经真实纯函数重放 18 条 TOPPERS/ASP + RealOS 一手规格/反事实样例。 */
    if (d300_env_on("D300_ITRON_FLG")
        && d300_env_on("D300_ITRON_FLG_SELFTEST")) {
        d300_itron_flg_selftest();
    }
    /* Round 96：默认关 µITRON 3.0 syscall ABI / ErrorCode 核对（target/fr），
     * 经真实纯函数重放 nikon-firmware-tools 一手常量与 23 条错误码往返。 */
    if (d300_env_on("D300_ITRON_ABI")
        && d300_env_on("D300_ITRON_ABI_SELFTEST")) {
        d300_itron_abi_selftest();
    }
    if (d300_env_on("D300_A_AF")) {
        D300AAf *a = g_new0(D300AAf, 1);
        memory_region_init_io(&a->iomem, NULL, &d300_a_af_ops, a,
                              "d300-a.af00af", 1);
        memory_region_add_subregion_overlap(get_system_memory(), 0x000af,
                                            &a->iomem, 2);
    }
    /* R18：0x000524 握手位（0x0CE132 BORL #2,@r8 / 0x0CE134 BTSTH #4,@r8）。
     * 默认关；仅探针/明确排查时以 D300_A_XFER524=1 开启。 */
    if (d300_env_on("D300_A_XFER524")) {
        D300AXfer *a = g_new0(D300AXfer, 1);
        a->done_mask = 0x40;
        memory_region_init_io(&a->iomem, NULL, &d300_a_xfer_ops, a,
                              "d300-a.xfer524", 1);
        memory_region_add_subregion_overlap(get_system_memory(), 0x00524,
                                            &a->iomem, 2);
    }
    /* R18：0x000534 握手位（0x0CA89C BORL #2,@r9 / 0x0CA89E BTSTH #4,@r9）。
     * 默认关；仅在 0x524 放行后确认固件卡到 0x534 轮询时以 D300_A_XFER534=1 开启。 */
    if (d300_env_on("D300_A_XFER534")) {
        D300AXfer *a = g_new0(D300AXfer, 1);
        a->done_mask = 0x40;
        memory_region_init_io(&a->iomem, NULL, &d300_a_xfer_ops, a,
                              "d300-a.xfer534", 1);
        memory_region_add_subregion_overlap(get_system_memory(), 0x00534,
                                            &a->iomem, 2);
    }
    d300_map_ram(machine, "d300-a.ram", FR_RAM_BASE, D300A_RAM_SIZE);
    d300_map_rom(machine, "d300-a.rom", D300A_ROM_BASE, D300A_ROM_SIZE);
    d300_add_clk(machine);
    d300_load_firmware(machine, "A3000111.bin",
                       D300A_ROM_BASE, D300A_ROM_SIZE);
    d300_setup_watch();
    cpu = d300_create_cpu(machine, D300A_TBR, D300A_SSP);
    if (d300_env_on("D300_A_D592")) {
        D300AD592 *d = g_new0(D300AD592, 1);
        d->env = cpu ? &cpu->env : NULL;
        d->timer = timer_new_ns(QEMU_CLOCK_VIRTUAL, d300_a_d592_timer_cb, d);
        memory_region_init_io(&d->iomem, NULL, &d300_a_d592_ops, d,
                              "d300-a.d592", 16);
        memory_region_add_subregion_overlap(get_system_memory(), 0x590,
                                            &d->iomem, 3);
        qemu_register_reset(d300_a_d592_reset, d);
    }
    if (d300_env_on("D300_A_D582")) {
        D300AD582 *d = g_new0(D300AD582, 1);
        d->env = cpu ? &cpu->env : NULL;
        d->log_quiet = d300_env_on("D300_A_D582_LOG_QUIET");
        d->timer = timer_new_ns(QEMU_CLOCK_VIRTUAL, d300_a_d582_timer_cb, d);
        memory_region_init_io(&d->iomem, NULL, &d300_a_d582_ops, d,
                              "d300-a.d582", 16);
        memory_region_add_subregion_overlap(get_system_memory(), 0x580,
                                            &d->iomem, 3);
        qemu_register_reset(d300_a_d582_reset, d);
    }
    if (d300_env_on("D300_A_SER560")) {
        D300ASer560 *d = g_new0(D300ASer560, 1);
        const char *ds = getenv("D300_A_SER560_DELAY_US");
        int64_t us = (ds && ds[0]) ? strtoll(ds, NULL, 0) : 200;
        if (us < 1) {
            us = 1;
        }
        if (us > 1000000) {
            us = 1000000;
        }
        d->env = cpu ? &cpu->env : NULL;
        d->delay_ns = us * 1000LL;
        d->nack_mode = d300_env_on("D300_A_SER560_NACK");
        d->log_on = d300_env_on("D300_A_SER560_LOG");
        d->timer = timer_new_ns(QEMU_CLOCK_VIRTUAL, d300_a_ser560_timer_cb, d);
        memory_region_init_io(&d->iomem, NULL, &d300_a_ser560_ops, d,
                              "d300-a.ser560", 8);
        memory_region_add_subregion_overlap(get_system_memory(), 0x560,
                                            &d->iomem, 3);
        qemu_register_reset(d300_a_ser560_reset, d);
        if (d->log_on) {
            qemu_log_mask(LOG_UNIMP,
                          "FR-A-SER560: enabled delay_us=%" PRId64 " nack=%d\n",
                          us, d->nack_mode ? 1 : 0);
        }
    }
    if (d300_env_on("D300_A_FRT_BE")) {
        D300AFrtBe *d = g_new0(D300AFrtBe, 1);
        const char *ds = getenv("D300_A_FRT_BE_PERIOD_US");
        const char *vs = getenv("D300_A_FRT_BE_VEC");
        const char *ls = getenv("D300_A_FRT_BE_LVL");
        int64_t us = (ds && ds[0]) ? strtoll(ds, NULL, 0) : 1000;
        if (us < 1) {
            us = 1;
        }
        if (us > 1000000) {
            us = 1000000;
        }
        d->env = cpu ? &cpu->env : NULL;
        d->period_ns = us * 1000LL;
        d->vec = (vs && vs[0]) ? (uint8_t)(strtoul(vs, NULL, 0) & 0xFFu) : 0x3Eu;
        d->level = (ls && ls[0]) ? (uint8_t)(strtoul(ls, NULL, 0) & 0x1Fu) : 0x1Au;
        d->log_on = d300_env_on("D300_A_FRT_BE_LOG");
        d->latch_mode = d300_env_on("D300_A_FRT_BE_LATCH");
        d->timer = timer_new_ns(QEMU_CLOCK_VIRTUAL, d300_a_frtbe_timer_cb, d);
        memory_region_init_io(&d->iomem_cmp, NULL, &d300_a_frtbe_cmp_ops, d,
                              "d300-a.frtbe-cmp", 2);
        memory_region_init_io(&d->iomem_cnt, NULL, &d300_a_frtbe_cnt_ops, d,
                              "d300-a.frtbe-cnt", 2);
        memory_region_add_subregion_overlap(get_system_memory(),
                                            D300_A_FRT_BE_CMP, &d->iomem_cmp, 3);
        memory_region_add_subregion_overlap(get_system_memory(),
                                            D300_A_FRT_BE_CNT, &d->iomem_cnt, 3);
        if (d->latch_mode) {
            memory_region_init_io(&d->iomem_cmp_a, NULL, &d300_a_frtbe_cmp_a_ops, d,
                                  "d300-a.frtbe-cmp-a", 2);
            memory_region_init_io(&d->iomem_b1, NULL, &d300_a_frtbe_b1_ops, d,
                                  "d300-a.frtbe-b1", 1);
            memory_region_add_subregion_overlap(get_system_memory(),
                                                D300_A_FRT_BE_CMP_A, &d->iomem_cmp_a, 3);
            memory_region_add_subregion_overlap(get_system_memory(),
                                                D300_A_FRT_BE_B1, &d->iomem_b1, 3);
            timer_mod(d->timer, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + d->period_ns);
            qemu_log_mask(LOG_UNIMP,
                          "FR-A-FRTLATCH: latch mode enabled period_us=%" PRId64
                          " vec=0x%02x lvl=0x%02x (chA 0xA8/b1.4->b1.6, chB 0xAA/b1.5->b1.7)\n",
                          (int64_t)(d->period_ns / 1000), d->vec, d->level);
        }
        qemu_register_reset(d300_a_frtbe_reset, d);
        if (d->log_on) {
            qemu_log_mask(LOG_UNIMP,
                          "FR-A-FRTBE: enabled period_us=%" PRId64
                          " vec=0x%02x lvl=0x%02x\n",
                          (int64_t)(d->period_ns / 1000), d->vec, d->level);
        }
    }
    if (d300_env_on("D300_A_DMA208")) {
        D300ADma208 *d = g_new0(D300ADma208, 1);
        const char *ds = getenv("D300_A_DMA208_DELAY_US");
        int64_t us = (ds && ds[0]) ? strtoll(ds, NULL, 0) : 200;
        if (us < 1) {
            us = 1;
        }
        if (us > 1000000) {
            us = 1000000;
        }
        d->env = cpu ? &cpu->env : NULL;
        d->delay_ns = us * 1000LL;
        d->timer = timer_new_ns(QEMU_CLOCK_VIRTUAL, d300_a_dma208_timer_cb, d);
        memory_region_init_io(&d->iomem, NULL, &d300_a_dma208_ops, d,
                              "d300-a.dma208", 8);
        memory_region_add_subregion_overlap(get_system_memory(), 0x208,
                                            &d->iomem, 3);
        qemu_register_reset(d300_a_dma208_reset, d);
    }
    if (d300_env_on("D300_A_RLT50")) {
        d300_add_a_rlt50(machine, cpu ? &cpu->env : NULL);
    }
    /*
     * 0x44（请求调度）+ 0x3F4/0x3FC（优先级编码器），与 d300_b_init 的
     * D300_DISPATCH=1 共用同一套 d300_disp.c（docs §49）：写 0x44 非 0
     * → 锁存并请求 vec 0x3F；写 0 → 撤销；0x3F4 写就绪位图、0x3FC 读回
     * 前导零个数。默认不建：建了会改客户机读 0x3FC 的结果，既有回归必须
     * 保持不动。
     *   D300_A_DISPATCH=1 ./qemu-system-fr -M d300-a …
     *
     * 复位安全：disp 设备在 d300_add_disp 内部自带 qemu_register_reset
     * 回调（清 latch/bmp + fr_cancel_irq(vec 0x3F)），本身不挂定时器；
     * 热/冷复位都不会留下悬挂 IRQ 或残留请求，无需并入 d300_a_reset。
     */
    /*
     * Round 72：FR60 Bit Search Module（BSM，默认关 D300_A_BSM=1）。
     * 与 D300_A_DISPATCH 互斥：两者都映射 0x3F4..0x3FF，不能同时建。
     * BSM 把既有 0x3F4→0x3FC 前导零判据正式锚定到一手 FR60 手册，并补齐
     * BSD0(0 检测)/BSDC(变化点检测)/BSD1 读回保存恢复语义。默认均不建，
     * 逐字节零改动。
     */
    /*
     * Round 75：FR60 ICR（0x440..0x47F）与 fr_request_irq 动态级别联动，
     * 默认关 D300_ICR=1（+ D300_ICU_ICR_LEVELS=1 才注册钩子）。A 侧开
     * D300_A_TICK/TICK2 时设备经 fr_request_irq 自然请求 vec 0x18/0x3F，
     * 其级别由客户机写入的 ICR08(0x448)/ICR47(0x46F) 动态决定。
     * 与 D300_A_DIM 的 ICR23/ICR47 单字节窗口重叠时后者优先级更高，
     * 默认均不建，逐字节零改动。
     */
    if (d300_env_on("D300_ICR")) {
        d300_add_icr(machine);
        if (cpu != NULL) {
            d300_icr_set_cpu(&cpu->env);
        }
    }
    /*
     * Round 76：FR60 EIT 向量表取址（TBR + 3FC_H - 4*vec，默认关
     * D300_TBR_VEC=1）。依据 MB91460 FR60 User Manual Ch.6 §6 / Ch.24 §4.2，
     * 注册默认关取址钩子到 target/fr；默认 NULL 时 fr_eit_ex 逐字节零改动。
     * D300_TBR_VEC_FIXED=1 额外启用手册的 TBR 改写后 vec #0/#1 固定地址规则。
     */
    if (d300_env_on("D300_TBR_VEC")) {
        d300_add_tbr(machine);
    }
    /*
     * Round 74：FR60 Delayed Interrupt Module（DICR/DLYI，默认关
     * D300_A_DIM=1）。固件实测 0x44 写 1 → vec 0x3F 调度器（KI#42），
     * 本轮锚定到 FR60 Hardware Manual Ch.11 / MB91460 Ch.27 / AN205265
     * 一手规格，并补 DLYI 读回/软件清除、IOS[0](0x0C03) 选择 ICR23/ICR47
     * 级别源。与 D300_A_DISPATCH 同映射 0x44 故互斥；默认均不建，零改动。
     */
    if (d300_env_on("D300_A_DIM") && cpu != NULL) {
        d300_add_dim(machine, &cpu->env);
    }
    if (d300_env_on("D300_A_BSM") && cpu != NULL) {
        d300_add_bsm(machine);
    }
    if (d300_env_on("D300_A_EXTINT") && cpu != NULL) {
        d300_add_extint(machine, &cpu->env);
    }
    if (d300_env_on("D300_A_DISPATCH") && cpu != NULL
        && !d300_env_on("D300_A_DIM")) {
        d300_add_disp(machine, &cpu->env);
    }
    if (uart1 && d300_env_on("D300_A_UART1_IRQ")) {
        uart1->env = &cpu->env;
        uart1->rx_vec = 0x23u;
        uart1->rx_lvl = 1u;
        uart1->rx_timer = timer_new_ns(QEMU_CLOCK_VIRTUAL, d300_a_uart_rx_cb, uart1);
        timer_mod(uart1->rx_timer, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + 500000LL);
    }
    if (uart0 && d300_env_on("D300_A_UART0_IRQ")) {
        uart0->env = &cpu->env;
        uart0->rx_vec = 0x1Bu;
        uart0->rx_lvl = 1u;
        uart0->rx_timer = timer_new_ns(QEMU_CLOCK_VIRTUAL, d300_a_uart_rx_cb, uart0);
        timer_mod(uart0->rx_timer, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + 500000LL);
    }
    if (uart3 && d300_env_on("D300_A_UART3_IRQ")) {
        uart3->env = &cpu->env;
        uart3->rx_vec = 0x24u;
        uart3->rx_lvl = 1u;
        uart3->rx_timer = timer_new_ns(QEMU_CLOCK_VIRTUAL, d300_a_uart_rx_cb, uart3);
        timer_mod(uart3->rx_timer, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + 500000LL);
    }
    if (uart3 && d300_env_on("D300_A_UART3_TX_IRQ")) {
        const char *vs = getenv("D300_A_UART3_TX_VEC");
        const char *ls = getenv("D300_A_UART3_TX_LVL");
        uart3->env = &cpu->env;
        uart3->tx_vec = (vs && vs[0]) ? (uint8_t)strtoul(vs, NULL, 0) : 0x13u;
        uart3->tx_lvl = (ls && ls[0]) ? (uint8_t)strtoul(ls, NULL, 0) : 1u;
        uart3->tx_irq_en = 1;
        uart3->tx_any_rx = d300_env_on("D300_A_UART3_TX_ANY_RX");
        uart3->tx_timer = timer_new_ns(QEMU_CLOCK_VIRTUAL, d300_a_uart_tx_cb, uart3);
        qemu_log_mask(LOG_UNIMP, "FR-A-UART[0x00090]: TX IRQ enabled vec=0x%02x lvl=%u any_rx=%d\n",
                      uart3->tx_vec, uart3->tx_lvl, uart3->tx_any_rx);
    }
    if (d300_env_on("D300_A_TICK")) {
        D300ATick *t = g_new0(D300ATick, 1);
        const char *vs = getenv("D300_TIMER_VEC");
        const char *ls = getenv("D300_TIMER_LVL");
        const char *ms = getenv("D300_TIMER_MS");
        const char *mx = getenv("D300_TIMER_MAX");
        int64_t ms_v = (ms && ms[0]) ? strtoll(ms, NULL, 0) : 5;
        if (ms_v < 1) {
            ms_v = 1;
        }
        t->env = &cpu->env;
        t->vec = (vs && vs[0]) ? (unsigned)strtoul(vs, NULL, 0) : 0x18u;
        t->lvl = (ls && ls[0]) ? (unsigned)strtoul(ls, NULL, 0) : 0x12u;
        t->ns = ms_v * 1000000LL;
        t->max = (mx && mx[0]) ? (int)strtol(mx, NULL, 0) : 0;
        t->timer = timer_new_ns(QEMU_CLOCK_VIRTUAL, d300_a_tick_cb, t);
        timer_mod(t->timer, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + t->ns);
        if (d300_a_tick_n < D300_A_TICK_MAX) {
            d300_a_ticks[d300_a_tick_n++] = t;
        } else {
            warn_report("D300: A 段 TICK 数量超过复位登记上限 %d",
                        D300_A_TICK_MAX);
        }
    }
    if (d300_env_on("D300_A_TICK2")) {
        D300ATick *t = g_new0(D300ATick, 1);
        const char *vs = getenv("D300_TIMER2_VEC");
        const char *ls = getenv("D300_TIMER2_LVL");
        const char *ms = getenv("D300_TIMER2_MS");
        const char *mx = getenv("D300_TIMER2_MAX");
        int64_t ms_v = (ms && ms[0]) ? strtoll(ms, NULL, 0) : 10;
        if (ms_v < 1) {
            ms_v = 1;
        }
        t->env = &cpu->env;
        t->vec = (vs && vs[0]) ? (unsigned)strtoul(vs, NULL, 0) : 0x3fu;
        t->lvl = (ls && ls[0]) ? (unsigned)strtoul(ls, NULL, 0) : 0x12u;
        t->ns = ms_v * 1000000LL;
        t->max = (mx && mx[0]) ? (int)strtol(mx, NULL, 0) : 0;
        t->timer = timer_new_ns(QEMU_CLOCK_VIRTUAL, d300_a_tick_cb, t);
        timer_mod(t->timer, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + t->ns);
        if (d300_a_tick_n < D300_A_TICK_MAX) {
            d300_a_ticks[d300_a_tick_n++] = t;
        } else {
            warn_report("D300: A 段 TICK 数量超过复位登记上限 %d",
                        D300_A_TICK_MAX);
        }
    }
    if (!d300_a_reset_registered &&
        (d300_a_tick_n > 0 || d300_a_uart_n > 0)) {
        qemu_register_reset(d300_a_reset, NULL);
        d300_a_reset_registered = true;
    }
    if (d300_env_on("D300_COLD_RESET")) {
        qemu_register_reset(d300_cold_reset, NULL);
    }
}

static void d300_b_init(MachineState *machine)
{
    D300Flash *flash = NULL;
    bool flash_boot = false;

    d300_map_ram(machine, "d300-b.mmio", FR_MMIO_BASE, FR_MMIO_SIZE);
    d300_map_ram(machine, "d300-b.ram", FR_RAM_BASE, D300B_RAM_SIZE);
    /* Round 96：默认关 µITRON 3.0 ABI 自检（B 侧同样可重放一手常量）。 */
    if (d300_env_on("D300_ITRON_ABI")
        && d300_env_on("D300_ITRON_ABI_SELFTEST")) {
        d300_itron_abi_selftest();
    }
    if (d300_env_on("D300_FLASH")) {
        flash = d300_flash_create(machine, D300B_ROM_BASE,
                                  D300B_FLASH_FULL_SIZE);
        /*
         * D300_FLASH_BOOT=1：不传 -bios，直接从 D300_FLASH_IMG 现有 8MB 镜像
         * 装载固件启动（flash 模型在 CPU 复位读向量前把镜像放进 0x40000）。
         * 用于验证"升级落盘 → 冷启动从 flash 镜像启动"的持久化路径；
         * 默认关，仍按原 -bios/默认 B3000111.bin 路径装载。
         */
        if (d300_env_on("D300_FLASH_BOOT")) {
            const char *img = getenv("D300_FLASH_IMG");
            GStatBuf st;

            if (img == NULL || *img == '\0' ||
                g_stat(img, &st) != 0 ||
                st.st_size != (gint64)D300B_FLASH_FULL_SIZE) {
                error_report("D300_FLASH_BOOT=1 需要已存在且恰好 %u 字节的 "
                             "D300_FLASH_IMG（当前 %s）",
                             (unsigned)D300B_FLASH_FULL_SIZE,
                             img != NULL && *img != '\0' ? img : "(未设置)");
                exit(1);
            }
            if (machine->firmware != NULL) {
                warn_report("D300_FLASH_BOOT=1 忽略 -bios %s，改从 flash 镜像 %s 启动",
                            machine->firmware, img);
            }
            flash_boot = true;
        }
    } else {
        d300_map_rom(machine, "d300-b.rom", D300B_ROM_BASE, D300B_ROM_SIZE);
    }
    if (d300_env_on("D300_FW_STAGE")) {
        d300_map_ram(machine, "d300-b.fwstage", 0x80000000, 0x00800000);
    }
    d300_map_ram(machine, "d300-b.kern", D300B_KERN_BASE, D300B_KERN_SIZE);
    d300_map_ram(machine, "d300-b.ustk", D300B_USTK_BASE, D300B_USTK_SIZE);
    d300_map_ram(machine, "d300-b.nodes", D300B_NODES_BASE, D300B_NODES_SIZE);
    d300_map_ram(machine, "d300-b.vram", D300B_VRAM_BASE, D300B_VRAM_SIZE);
    d300_map_ram(machine, "d300-b.sdram", D300B_SDRAM_BASE, D300B_SDRAM_SIZE);
    /*
     * 默认关：§1.3 辅助 DMA 描述符缓冲观测窗口（取证用，非已确认硬件 SDRAM 边界）。
     * 覆盖 aux3 0x9E6C4900..+0x22100 与 aux1/2 0x91F56B00/0x977E8900/0x97801B00。
     */
    if (d300_env_on("D300_AUX_DESC_RAM")) {
        d300_map_ram(machine, "d300-b.auxdesc-3",  0x9E6C4000, 0x00024000);
        d300_map_ram(machine, "d300-b.auxdesc-1a", 0x91F56000, 0x00010000);
        d300_map_ram(machine, "d300-b.auxdesc-1b", 0x977E8000, 0x00020000);
    }
    /*
     * 默认关：§1.2 0x40070000 链状态块 0x65000000..0x6500018F 观测窗口（取证用，
     * 非已确认硬件外设）。B 固件 29 处引用该块（0x184 为唯一直接常量偏移，最大
     * disp 0xFF；见 results/analysis/r27_dev700_upstream.md §2.5/§5.1）；未映射时
     * 读回恒 0 且 poke 写被 unassigned 丢弃，vec 0x37/0x38 ISR 的状态字分流
     * （状态==2 → 0x172D12，状态==3 → 0x172BEA）不可观测。只建普通可写 RAM，
     * 不含任何器件语义/中断/自动写入；默认关时不建窗口、既有行为逐位一致。
     * 配合 `-global fr-cpu.poke-set=65000184:...` 可作状态字反事实观测（诊断激励）。
     */
    if (d300_env_on("D300_B_STAT6500")) {
        d300_map_ram(machine, "d300-b.stat6500", 0x65000000, 0x00000190);
    }
    /*
     * 0x50000000 三通道位串行口。QEMU 早先完全没有这块地址，固件的每一笔写
     * 都落到 unassigned（Invalid write ... rejected），读回恒 0；而 oracle
     * 侧有 dev_ctrl50，读回是"写入值 + 状态位"。补上之后两边口径一致，
     * 并且每收满 16 个时钟会打印一行 FR-SER50（实测整场只有 1 个字 0x2000）。
     */
    D300Ser50State *ser50 = d300_add_serial50(machine, D300_SER50_BASE);
    /*
     * 0x60000000：双通道位串行器件的 A 口（docs §87）。
     *
     * 任务 21 的 0x1A36DA(ch) 判据是 `u8[0x100 + u32[0x8400 + 0x50*ch]]`，而 0x8400
     * 那张描述符表由 0x1A359C 填的是 **0x60000000(A) / 0x61000000(B)** ——
     * 不是 SER50 的 0x50000000。这块地址早先完全没映射，读回恒 0，
     * 于是 0x1A36DA 永远返回 0，0x15CBB2（`u8[0x84A2]` 的唯一置 1 点、
     * 显示管理器门 3 的输入之一）永远不执行。
     *
     * 默认不建（保持与 oracle 逐位一致）；D300_DUAL60_RAM=1 建 4KB 可写 RAM，
     * 再配 `-global fr-cpu.poke-set=60000100:0C00` 把就绪位（u8[0x60000100] = 0x0C）置上。
     * 注意：**只 poke 不映射是无效的** —— poke 走 cpu_stw_data，未映射写会被丢弃。
     */
    if (d300_env_on("D300_CF")) {
        /*
         * CF/IDE 控制器模型（d300_cf.c）：
         *   D300_CF=1                 建单一 CF 卡槽窗口 0x60000000 +
         *                             控制器第二通道 0x61000000（D300 无卡，恒 0x80）+
         *                             0x0DC0/0x0DE0 两个 FR30 片上 DMAC 通道
         *   D300_CF_IMG=<path>        原始 CF 卡镜像（可选）
         *   D300_CF_RW=1              允许 WRITE SECTORS 落盘
         *   D300_CF_STATUS=0x2C       +0x100 卡状态字节（默认 0x2C）
         *   D300_CF_LOG=1             打印 ATA 命令与寄存器访问
         * 优先于 D300_DUAL60_DEV / D300_DUAL60_RAM；并接上 SER50 事件出口
         * （+0x10A bit0 CF IRQ 使能 → d300_ser50_post_event(ch) → vec 0x2C）。
         */
        const char *cf_img = getenv("D300_CF_IMG");
        const char *cf_st_env = getenv("D300_CF_STATUS");
        uint8_t cf_st = cf_st_env ? (uint8_t)strtoul(cf_st_env, NULL, 16) : 0x2C;
        bool cf_rw = d300_env_on("D300_CF_RW");
        d300_add_cf(machine, D300_CF_BASE_A, D300_CF_BASE_B, cf_img, cf_rw, cf_st);
        d300_cf_set_ser50(ser50);
    } else if (d300_env_on("D300_DUAL60_DEV")) {
        /*
         * 正式器件模型（与 oracle dev_dual60 同口径，docs §107）：
         *   D300_DUAL60_DEV=1        建 0x60000000 / 0x61000000 两个通道
         *   D300_DUAL60_STATUS=0x8C  +0x100 只读状态字节（bits[3:2]==3 就绪、
         *                            bit7=1 让 0x1A3706/tick 忙等放行；0x8C 才走通）
         */
        const char *sv = getenv("D300_DUAL60_STATUS");
        uint8_t status = sv ? (uint8_t)strtoul(sv, NULL, 16) : 0;

        d300_add_dual60(machine, D300_DUAL60_BASE_A, D300_DUAL60_BASE_B,
                        status);
    } else if (d300_env_on("D300_DUAL60_RAM")) {
        /* 走 d300_map_ram 以便 D300_COLD_RESET=1 时也登记/清零该 4KB RAM */
        d300_map_ram(machine, "d300-b.dual60", 0x60000000, 0x1000);
    }
    /*
     * 0x5C003000：开 inject-every 之后应用会忙等 0x5C003034 这个计数器。
     * 这里只给一个"随指令数递增"的替身，让等待循环有终点（语义见 .c 注释）。
     */
    d300_add_ctr5c(machine, D300_CTR5C_BASE);
    /*
     * 0x60/0x61/0x62 的"事件通道"替身（docs §47.5）。默认不建：
     * 它是"让 vec 0x1B 的 ISR 走有事件那条路"的实验开关，建了就会改变
     * 客户机读 0x60 的结果，可能影响既有 35/35 闸门，所以用环境变量门控。
     *
     *   D300_EVT=1 ... -global fr-cpu.inject-vec=0x1B
     */
    if (d300_env_on("D300_EVT")) {
        d300_add_evt(machine, D300_EVT_BASE);
    }
    if (flash == NULL) {
        d300_map_erased_flash(machine, "d300-b.flash",
                              D300B_FLASH_BASE, D300B_FLASH_SIZE);
    }
    d300_add_clk(machine);
    if (!flash_boot) {
        d300_load_firmware(machine, "B3000111.bin",
                           D300B_ROM_BASE, D300B_ROM_SIZE);
    }
    if (flash != NULL) {
        d300_flash_attach(flash, getenv("D300_FLASH_IMG"));
    }
    if (d300_env_on("D300_FW_PEER")) {
        d300_fw_peer_start();
    }
    /*
     * 屏显设备要在固件装载之后建：它 realize 时就读 ROM 里的描述符表与文案池。
     * A 段没有界面数据，不建。
     */
    d300_ui_create(machine, D300B_DESC_BASE, D300B_POOL_BASE, D300B_POOL_END);
    /*
     * boot stub 是 opt-in：D300_BOOT_STUB=1 才走"复位 → 桩 → 固件"这条链。
     * 默认仍然直接把 PC 设成固件入口 —— 既有行为（parity 基线）不变。
     * 必须在 create_cpu 之前装，否则复位读不到向量。
     */
    {
        const char *stub = getenv("D300_BOOT_STUB");
        bool use_stub = stub != NULL && *stub != '\0' && *stub != '0';

        if (use_stub) {
            d300_install_boot_stub();
        }
        d300_setup_watch();
        FRCPU *cpu = d300_create_cpu(machine,
                                     use_stub ? D300_STUB_TBR : D300B_TBR,
                                     D300B_SSP);
        /*
         * SER50 的 vec 0x2C 中断出口（默认关，见 hw/fr/d300_ser50.c 与
         * results/analysis/ser_irq.md）。
         *
         * 这块板子**没有** qemu_irq / 中断控制器 —— 全仓 hw/fr、target/fr 里
         * qemu_irq / sysbus_init_irq / qdev_get_gpio 一个都没有。中断一律走
         * fr_request_irq(env, vec, lvl)（target/fr/helper.c，按向量锁存 +
         * 按级别号仲裁），d300_disp.c / d300_dev5c.c 用的都是它。
         * 所以这里注入的不是"第几根线"，而是 CPUArchState；真正的"索引"
         * 是向量号（默认 0x2C）。
         *
         * 必须放在 d300_create_cpu 之后：那之前还没有 env。设备本身仍在
         * 上面原来的位置建，MemoryRegion 加入顺序不变。
         */
        d300_ser50_set_irq_env(ser50, cpu ? &cpu->env : NULL);
        /*
         * 0x44（请求调度）+ 0x3F4/0x3FC（优先级编码器），docs §49。
         * 默认不建：建了会改客户机读 0x3FC 的结果，35/35 闸门必须保持不动。
         *   D300_DISPATCH=1 ./qemu-system-fr -M d300-b …
         */
        if (d300_env_on("D300_DISPATCH") && cpu != NULL) {
            d300_add_disp(machine, &cpu->env);
        }
        /*
         * Round 73：FR60 Interrupt Control Register（ICR00..ICR63，
         * 0x440..0x47F，默认关 D300_ICR=1）。固件实测 0x448/0x455/0x457/
         * 0x467/0x468 与 ICRnn=vec 16+nn 映射一致，按 FR60 手册钳位软件
         * 不可写 <16 的级别（AN205263 Table 7：写 0x0F→0x10）。仅观测/
         * 钳位模型层，不接管 fr_request_irq 仲裁；默认不建，逐字节零改动。
         */
        if (d300_env_on("D300_ICR")) {
            d300_add_icr(machine);
            if (cpu != NULL) {
                d300_icr_set_cpu(&cpu->env);
            }
        }
        /*
         * Round 76：FR60 EIT 向量表取址钩子（默认关 D300_TBR_VEC=1），
         * 与 A 侧共用 d300_tbr.c；默认不注册，逐字节零改动。
         */
        if (d300_env_on("D300_TBR_VEC")) {
            d300_add_tbr(machine);
        }
        /*
         * 0x401C0000 块的完成位（docs §53）：vec 0x29 的 ISR 读 `@(r13,r5)`，
         * 真实地址 0x401C0078，bit15 为真就 set_flg(6, 0x10000)。
         *   D300_DONE=1 … -global fr-cpu.evt2-every=20000
         */
        if (d300_env_on("D300_DONE")) {
            d300_add_done(machine, D300_DONE_BASE);
        }
        /*
         * 0x40070000 B 侧外设最小替身（vec 0x37/0x38），默认关。
         * 证据/口径见上方 d300_add_dev700 注释；不开时不建窗口，既有行为不变。
         */
        if (d300_env_on("D300_B_DEV700") && cpu != NULL) {
            d300_add_dev700(machine, &cpu->env);
        }
        /*
         * R185：B 侧低页 0x48..0x4F / vec 0x18 最小事件源替身，默认关。
         * 不开时不建窗口，既有 RAM 行为不变；证据与边界见 d300_add_b_tick48 注释。
         */
        if (d300_env_on("D300_B_TICK48") && cpu != NULL) {
            d300_add_b_tick48(machine, &cpu->env);
        }
        /*
         * 0x70000000 端口组（docs §63 + results/analysis/expeed_7000.md）：
         * boot 的 8 条 sth（0x402F0–0x40350）把这 8 个 16 位端口写成方向/上拉
         * 配置，之后固件在引脚上软件位敲出三条链路：
         *   A：CS=+02.2 / CLK=+0a.1 / DATA=+0a.2，命令 reg|0x80，LSB 先
         *   B：EN=+0d.3 / CLK=+0d.4 / DATA=+0d.5，MSB 先（16 位字/8 位字节）
         *   第三条：+08.5 / +0c.7 / +0f.7
         * 不建时读 0x70000000 恒 0、写被 unassigned 吞掉。
         *   D300_EXPEED=1 …（再加 D300_EXPEED_LOG=1 逐命令/逐帧打）
         */
        {
            /* 注意 getenv 对空串也返回非 NULL —— 必须判首字符（A/B 脚本会传空值） */
            const char *xp = getenv("D300_EXPEED");

            if (xp != NULL && *xp != '\0' && *xp != '0') {
                d300_add_expeed(machine, D300_EXPEED_BASE);
            }
        }
        /*
         * 真实输入线的默认关模型（D300_KEY=1）：覆盖 0x70000008/0C 输入位，
         * 见 d300_key.h 与 results/analysis/key_scan_matrix.md。
         */
        if (d300_env_on("D300_KEY")) {
            d300_add_key(machine);
        }
        /*
         * 0x4002_0000（DMA）/ 0x4004_0000（显示控制器）—— 只记录、不生效。
         * 0x14C07E 的初始化（640×480、0x4B000 双帧偏移、0x146710 的 DMA 配置）
         * 在真实固件里就是写这两块；本机原先没映射，所以那段等于写进空气。
         * 建了之后能把序列抓出来，但**不代表像素已经被模拟**。
         *   D300_EXPEED_TRACE=1 …（再加 D300_EXPEED_TRACE_R=1 连读也记）
         *
         * iolog（D300_EXPEED_TRACE）与 d300_lcd（D300_LCD）占的是同一对地址
         * （0x40020000/0x40040000）且都是 overlap 优先级 1；QEMU 同优先级后建者
         * 插在前面（后者胜），所以同时开会变成 LCD 静默遮住 iolog。两者语义
         * 不同（读回上次写入值 vs 有状态寄存器模型），互斥并明确报错。
         */
        if (d300_env_on("D300_EXPEED_TRACE") && d300_env_on("D300_LCD")) {
            error_report("D300: D300_EXPEED_TRACE 与 D300_LCD 互斥：两者都占用 "
                         "0x40020000/0x40040000 且同为 overlap 优先级 1，"
                         "后建的 LCD 会遮住 iolog；请只开一个");
            exit(1);
        }
        d300_add_iolog(machine);
        /*
         * 显示控制器 / DMA 的**寄存器模型**（不是取证窗口）：有状态、可按字节读回，
         * 并从 +0x14/+0x16 解出固件编程的几何（docs/display-controller.md）。
         * 默认关；开了才有 d300_lcd_width()/height() 可用。
         *   D300_LCD=1       建寄存器窗口
         *   D300_LCD_LOG=1   每次写打日志
         */
        d300_add_lcd(machine);
        /*
         * 0x40060000 显示/OSD/EDMA 引擎块的**完成事件模型**（默认关）：
         * 命令 +0x80 写非 0 → 状态 +0x32 bit 0x20 → 经 fr_request_irq 请求
         * vec 0x25（ISR 0x042AD2 → set_flg(4,0x20000000)，唤醒
         * 0x13341E / 0x16187A 的 wai_flg(4,0x20000000,2)）；+0x180 命令 → bit 0x04；
         * +0x32 写回 = W1C 应答。语义/证据/模型假设见 results/analysis/
         * ac50_vec25_natural_entry.md 与 d300_lcd.c 文件尾注释。
         * DMA 块 0x40020000 与 D300_LCD / D300_EXPEED_TRACE 是同一地址、同为
         * overlap 优先级 1；三者同时开时后建者会遮住前者，语义不同，互斥并报错。
         *   D300_DISP_DONE_IRQ=1   建 0x40060000 与 DMA 块并投递 vec 0x25/0x27
         *   D300_DISP_DONE_LOG=1   每次写都打日志
         *   D300_DISP_DONE_VEC=0x25 覆盖显示向量号
         *   D300_DISP_DONE_LVL=0x17 覆盖显示级号（默认取固件 ICR 0x455 写出的 0x17）
         *   D300_DISP_DMA_VEC=0x27 覆盖 DMA 向量号
         *   D300_DISP_DMA_LVL=0x17 覆盖 DMA 级号（默认取固件 ICR 0x457 写出的 0x17）
         * 默认关：不建这两个窗口，0x40060000/0x40020000 行为与原先完全一致。
         */
        if (d300_env_on("D300_DISP_DONE_IRQ") &&
            (d300_env_on("D300_LCD") || d300_env_on("D300_EXPEED_TRACE"))) {
            error_report("D300: D300_DISP_DONE_IRQ 与 D300_LCD/D300_EXPEED_TRACE 互斥："
                         "三者都占用 0x40020000 且同为 overlap 优先级 1，"
                         "请只开一个（D300_DISP_DONE_IRQ 已含 DMA 完成模型）");
            exit(1);
        }
        if (d300_env_on("D300_DISP_DONE_IRQ") && cpu != NULL) {
            d300_add_dispdone(machine, &cpu->env);
        }
        /*
         * 0x5C002000 / 0x5C003000 器件窗口（docs §69.6/§70）：任务 17 在
         * 0x1A4B88 里 `wai_sem(34)` + `twai_flg(17,0x2)` 等一件硬件完成事件，
         * 而发这件事的 vec 0x33 ISR（0x1A4C3E）本身就在固件里；缺的只是
         * "有人打断它"。门铃 = 写 0x52 到 +0。
         *   D300_DEV5C=1 …
         */
        if (d300_env_on("D300_DEV5C") && cpu != NULL) {
            d300_add_dev5c(machine, D300_DEV5C_BASE, &cpu->env);
        }
    }
    if (d300_env_on("D300_COLD_RESET")) {
        qemu_register_reset(d300_cold_reset, NULL);
    }
}

static void d300_a_machine_init(MachineClass *mc)
{
    mc->desc = "Nikon D300 A segment (IO coprocessor, 512KB firmware)";
    mc->init = d300_a_init;
    mc->max_cpus = 1;
    mc->default_cpu_type = TYPE_FR_CPU;
}

static void d300_b_machine_init(MachineClass *mc)
{
    mc->desc = "Nikon D300 B segment (main controller, 7MB firmware)";
    mc->init = d300_b_init;
    mc->max_cpus = 1;
    mc->default_cpu_type = TYPE_FR_CPU;
}

DEFINE_MACHINE("d300-a", d300_a_machine_init)
DEFINE_MACHINE("d300-b", d300_b_machine_init)
