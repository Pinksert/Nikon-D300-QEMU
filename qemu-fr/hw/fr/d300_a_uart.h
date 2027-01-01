/*
 * d300_a_uart.h —— A 侧 UART0/UART1/UART3 外设模型接口（自 nikon_d300.c 拆分）
 */
#ifndef HW_FR_D300_A_UART_H
#define HW_FR_D300_A_UART_H

#include "qemu/osdep.h"
#include "qemu/timer.h"
#include "exec/memory.h"
#include "cpu.h"

#include "d300_uart_dualfifo.h"
#include "d300_uart_rxovf.h"
#include "d300_uart_frii.h"
#include "d300_uart_rtx.h"
#include "d300_uart_wavetiming.h"
#include "d300_uart_rxtiming.h"
#include "d300_uart3_frame.h"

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
    int rdrf_fifo_contract; /* Round 314: FIFO/非 FIFO 统一 RDRF 契约（默认关 D300_A_UART_RDRF_FIFO_CONTRACT） */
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

D300AUart *d300_a_uart_add(hwaddr base, hwaddr reg_size, uint8_t dr_off,
                           const char *name, const char *sock_env);
void d300_a_uart_rx_cb(void *opaque);
void d300_a_uart_tx_cb(void *opaque);
void d300_a_uart_reset(D300AUart *u);
int d300_a_uart_count(void);
void d300_a_uart_reset_all(void);


/* d300_a_uart.c 内部导出（供 d300_a_uart_diag.c 调用） */
#define D300_A_UART_RXOVF_POLL_BUDGET 256
uint64_t d300_a_uart_bps(D300AUart *u);
bool d300_a_uart_fbyte_rx_fire(D300AUart *u, int cnt);
int64_t d300_a_uart_frame_ns(D300AUart *u);
int d300_a_uart_rx_count(D300AUart *u);
int d300_a_uart_fbyte_target(D300AUart *u);

/* d300_a_uart_diag.c 诊断与时序辅助 */
void d300_a_uart_fbyte_diag(D300AUart *u, const char *event);
void d300_a_uart_frii_diag(D300AUart *u, const char *event);
void d300_a_uart_frii_tl_advance(D300AUart *u);
void d300_a_uart_frii_tl_emit(D300AUart *u, const char *event);
void d300_a_uart_frii_tl_on_rx(D300AUart *u);
void d300_a_uart_frii_tl_on_rdr(D300AUart *u);
void d300_a_uart_frii_tl_on_fcr(D300AUart *u, hwaddr a, uint8_t b);
void d300_a_uart_rtx_diag(D300AUart *u, const char *event);
void d300_a_uart_wave_diag(D300AUart *u, uint8_t data);
void d300_a_uart_wavetiming_cancel(D300AUart *u);
void d300_a_uart_wavetiming_cb(void *opaque);
void d300_a_uart_wavetiming_start(D300AUart *u, uint8_t data);
void d300_a_uart_rxtiming_cancel(D300AUart *u);
void d300_a_uart_rxtiming_cb(void *opaque);
void d300_a_uart_rxtiming_start(D300AUart *u, uint8_t data);
void d300_a_uart_rxline_diag(D300AUart *u, uint8_t data);
void d300_a_uart_sync_diag(D300AUart *u, uint8_t data);
void d300_a_uart_sync_sck_diag(D300AUart *u, uint8_t data);
void d300_a_uart_rxwave_diag(D300AUart *u, uint8_t data);
void d300_a_uart_rtx_on_fcr0(D300AUart *u, uint8_t fcr0);
void d300_a_uart3_rxgate_diag(D300AUart *u, uint8_t b);

#endif /* HW_FR_D300_A_UART_H */
