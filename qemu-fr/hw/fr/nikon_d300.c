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
#include "d300_a_uart.h"
#include "d300_a_frt_be.h"
#include "d300_a_misc_devs.h"
#include "d300_a_rlt50.h"
#include "d300_b_tick48.h"
#include "d300_clk_misc.h"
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


#define D300_A_TICK_MAX 8
static D300ATick *d300_a_ticks[D300_A_TICK_MAX];
static int d300_a_tick_n;
static bool d300_a_reset_registered;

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


static void d300_a_reset(void *opaque)
{
    int i;

    (void)opaque;
    for (i = 0; i < d300_a_tick_n; i++) {
        d300_a_tick_reset(d300_a_ticks[i]);
    }
    d300_a_uart_reset_all();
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
        (d300_a_tick_n > 0 || d300_a_uart_count() > 0)) {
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
