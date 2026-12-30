#!/bin/bash
# gate_all.sh —— 一次跑完全部验收维度，每维一行结论（给"今天到底绿不绿"一个总账）
#   bash tools/gate_all.sh                    # 全跑（默认串行，向后兼容）
#   GATE_JOBS=4 bash tools/gate_all.sh        # 并发跑无端口冲突的维度（预计提速 3-6x）
#   SKIP_SLOW=1 bash tools/gate_all.sh        # 跳过 insn_diff/parity_mnem 慢项
#   GATE_TIER_FILTER=SPEC,STUB bash tools/gate_all.sh  # 按档位过滤
#   GATE_LPT=0 bash tools/gate_all.sh                  # 关闭并行池 LPT 重排（默认 1）
#   GATE_INNER_JOBS=2 GATE_JOBS=8 bash tools/gate_all.sh  # 限制内层并发并按 ceil(JOBS/INNER) 折算外层并发，避免过订阅
#   GATE_FAIL_FAST=1 bash tools/gate_all.sh            # 首个失败后不再启动新维度
#   GATE_CACHE=1 bash tools/gate_all.sh                # 按 QEMU+固件+tools脚本+Oracle+D300_*环境+命令哈希缓存 PASS
#   GATE_DIFF_FILTER=1 bash tools/gate_all.sh          # 仅跑涉及 git diff 变更文件的维度
set -u
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 2
# ---- QEMU 二进制解析（不依赖交互 shell 的 PATH/环境变量）----
# 优先级：显式 QEMU → 本仓库并列 build-fr → 常见源码树 build-fr → PATH。
if [ -z "${QEMU:-}" ] || [ ! -x "${QEMU:-}" ]; then
    QEMU=""
    for _cand in "$PWD/build-fr/qemu-system-fr" \
                 "$PWD/../build-fr/qemu-system-fr" \
                 "$PWD/../qemu/build-fr/qemu-system-fr" \
                 "$PWD/../../qemu/build-fr/qemu-system-fr" \
                 "$HOME/qemu/build-fr/qemu-system-fr"; do
        if [ -x "$_cand" ]; then QEMU="$_cand"; break; fi
    done
    if [ -z "$QEMU" ]; then
        QEMU=$(command -v qemu-system-fr 2>/dev/null || true)
    fi
    if [ -n "$QEMU" ]; then
        export QEMU
        echo "[gate_all] QEMU=$QEMU"
    else
        echo "[gate_all] 警告：未找到 qemu-system-fr（显式 QEMU=/path 或构建 build-fr）"
    fi
fi

GATE_JOBS="${GATE_JOBS:-1}"
SKIP_SLOW="${SKIP_SLOW:-0}"
GATE_TIER_FILTER="${GATE_TIER_FILTER:-}"
GATE_LPT="${GATE_LPT:-1}"
GATE_INNER_JOBS="${GATE_INNER_JOBS:-1}"
GATE_FAIL_FAST="${GATE_FAIL_FAST:-0}"
GATE_CACHE="${GATE_CACHE:-0}"
GATE_DIFF_FILTER="${GATE_DIFF_FILTER:-0}"
# 来自 GATE_JOBS=$(nproc) 实测 Top 10（降序）；仅用于并行池启动顺序，不影响总账打印顺序
GATE_LPT_ORDER="${GATE_LPT_ORDER:-按键导航阻塞溯源,物理按键菜单导航,多上下文真实屏幕,Spansion升级故障/掉电注入,升级故障/掉电注入,Spansion升级(ac50),0x17AC50自然入口(vec25),屏261回调自然入口,物理按键输入线,固件升级负路径,显示/DMA延迟+辅助通道}"
OUTER_JOBS="$GATE_JOBS"
if [ "$GATE_INNER_JOBS" -gt 0 ]; then
    export GATE_INNER_JOBS
    # 内层并发 >1 时按 ceil(GATE_JOBS / GATE_INNER_JOBS) 折算外层并发，防止 12 核过订阅
    if [ "$GATE_INNER_JOBS" -gt 1 ] && [ "$GATE_JOBS" -gt 1 ]; then
        OUTER_JOBS=$(( (GATE_JOBS + GATE_INNER_JOBS - 1) / GATE_INNER_JOBS ))
        [ "$OUTER_JOBS" -lt 1 ] && OUTER_JOBS=1
    fi
fi
CACHE_DIR="${GATE_CACHE_DIR:-${TMPDIR:-/tmp}/d300_gate_cache}"
GATE_BASE_HASH=""
if [ "$GATE_CACHE" = "1" ]; then
    if mkdir -p "$CACHE_DIR" 2>/dev/null && command -v sha256sum >/dev/null 2>&1; then
        # 缓存基哈希必须覆盖所有会影响断言结果的内容：QEMU 二进制、固件、
        # 探针/辅助脚本（含共享 helper）、Oracle 与 D300_* 环境变量；
        # 仅改某个 .py 脚本而未重编 QEMU/未改命令行时也必须失效，避免误命中旧 PASS。
        REPO_ROOT="$(cd "$PWD/.." && pwd)"
        GATE_BASE_HASH=$(
            (
                sha256sum "$QEMU" "$REPO_ROOT"/data/*.bin 2>/dev/null || true
                find "$PWD/tools" -type f \( -name '*.py' -o -name '*.sh' \) -print0 2>/dev/null \
                    | sort -z | xargs -0 -r sha256sum 2>/dev/null || true
                find "$REPO_ROOT/emu" -maxdepth 1 -type f -name '*.py' -print0 2>/dev/null \
                    | sort -z | xargs -0 -r sha256sum 2>/dev/null || true
                find "$REPO_ROOT/emu/frbox" -maxdepth 1 -type f -name '*.py' -print0 2>/dev/null \
                    | sort -z | xargs -0 -r sha256sum 2>/dev/null || true
                env | grep '^D300_' | LC_ALL=C sort 2>/dev/null || true
            ) | sha256sum | cut -d' ' -f1
        )
    else
        GATE_CACHE=0
    fi
fi
DIFF_NAMES=""
if [ "$GATE_DIFF_FILTER" = "1" ]; then
    DIFF_NAMES=$(git diff --name-only HEAD 2>/dev/null || true)
    # 底层 C/H、调度脚本、固件或 Oracle 改动不会匹配维度脚本名：回退全量，避免误跳过全部维度
    if printf '%s\n' "$DIFF_NAMES" | grep -qE '(\.c$|\.h$|gate_all\.sh$|gate_inner_pool\.py$|^emu/frbox/|^data/)'; then
        DIFF_NAMES=""
    fi
fi

TOTAL=0
FAILED=0
SKIPPED=0
KNOWN_FLAKY=0
KNOWN_FLAKY_PASS=0
CNT_SPEC=0; CNT_PARITY=0; CNT_BASELINE=0; CNT_STUB=0

RESULT_DIR=$(mktemp -d -t gate_all.XXXXXX) || exit 2
trap 'rm -rf "$RESULT_DIR"' EXIT
JOB_IDX=0
TIMINGS_FILE="$RESULT_DIR/timings.tsv"
: > "$TIMINGS_FILE"

tier_allowed() {
    local tier="$1"
    [ -z "$GATE_TIER_FILTER" ] && return 0
    case ",$GATE_TIER_FILTER," in
        *",$tier,"*) return 0 ;;
        *) return 1 ;;
    esac
}

now_ms() {
    date +%s%3N 2>/dev/null || python3 -c 'import time; print(int(time.time()*1000))'
}

fmt_secs() {
    local ms="$1"
    printf '%d.%01ds' "$((ms / 1000))" "$(((ms % 1000) / 100))"
}

_exec_job() {
    local idx="$1" tier="$2" name="$3"
    shift 3
    local tmpdir="$RESULT_DIR/tmp_$idx"
    local out_file="$RESULT_DIR/out_$idx"
    local meta_file="$RESULT_DIR/meta_$idx"
    mkdir -p "$tmpdir"
    local t0 t1 elapsed out rc last status key cache_file
    key=""
    if [ "$GATE_CACHE" = "1" ] && [ -n "$GATE_BASE_HASH" ]; then
        key=$(printf '%s|%s' "$GATE_BASE_HASH" "$*" | sha256sum | cut -d' ' -f1)
        cache_file="$CACHE_DIR/$key"
        if [ -f "$cache_file" ]; then
            printf 'PASS\t%s\t%s\t0\t0\n' "$tier" "$name" > "$meta_file"
            printf 'CACHED PASS（GATE_CACHE=1）' > "$out_file"
            return 0
        fi
    fi
    t0=$(now_ms)
    if [ -n "${GATE_JOB_LOCK:-}" ] && command -v flock >/dev/null 2>&1; then
        out=$(TMPDIR="$tmpdir" flock -w 900 "$GATE_JOB_LOCK" "$@" 2>&1)
    else
        out=$(TMPDIR="$tmpdir" "$@" 2>&1)
    fi
    rc=$?
    t1=$(now_ms)
    elapsed=$((t1 - t0))
    last=$(printf '%s\n' "$out" | tail -2 | tr '\n' ' ')
    status="PASS"
    if [ "$rc" -ne 0 ] || printf '%s\n' "$out" | grep -qE '^(FAIL|\[FAIL\])'; then
        status="FAIL"
    fi
    if [ "$status" = "FAIL" ] && [ "$GATE_FAIL_FAST" = "1" ]; then
        : > "$RESULT_DIR/fail_fast"
    fi
    if [ "$status" = "PASS" ] && [ -n "$key" ]; then
        # 原子写入：避免并发实例共享 CACHE_DIR 时读者看到半个文件
        if printf '%s\n' "$name" > "$cache_file.$$" 2>/dev/null; then
            mv -f "$cache_file.$$" "$cache_file"
        fi
    fi
    printf '%s\t%s\t%s\t%d\t%d\n' "$status" "$tier" "$name" "$rc" "$elapsed" > "$meta_file"
    printf '%s' "$last" > "$out_file"
    rm -rf "$tmpdir"
}

run_spec() {
    local serial="$1" name="$2" slow="${3:-0}"
    shift 3
    local tier="${TIER:-SPEC}"
    if ! tier_allowed "$tier"; then
        return 0
    fi
    if [ "$slow" = "1" ] && [ "$SKIP_SLOW" = "1" ]; then
        skip "$name" "SKIP_SLOW=1"
        return 0
    fi
    if [ -n "$DIFF_NAMES" ]; then
        local _matched=0 _f _base
        while IFS= read -r _f; do
            [ -n "$_f" ] || continue
            _base=$(basename "$_f")
            case "$*" in *"$_base"*) _matched=1; break ;; esac
        done <<< "$DIFF_NAMES"
        if [ "$_matched" -eq 0 ]; then
            skip "$name" "GATE_DIFF_FILTER=1"
            return 0
        fi
    fi
    JOB_IDX=$((JOB_IDX + 1))
    local idx="$JOB_IDX" grp="${GATE_JOB_GROUP:-}"
    unset GATE_JOB_GROUP
    if [ "$serial" = "2" ]; then
        # 延迟到并行池排空后串行执行，但保留原 JOB_IDX 以维持总账打印顺序
        DEFERRED_IDX+=("$idx")
        DEFERRED_TIER[$idx]="$tier"
        DEFERRED_NAME[$idx]="$name"
        DEFERRED_ARGS[$idx]="$(printf '%q ' "$@")"
        DEFERRED_GROUP[$idx]="$grp"
        return 0
    fi
    if [ "$serial" = "1" ] || [ "$GATE_JOBS" -le 1 ]; then
        _exec_job "$idx" "$tier" "$name" "$@"
    elif [ "$GATE_LPT" = "1" ]; then
        # LPT：收集并行维度，池启动前按实测 Top 10 最长耗时优先派发
        PARALLEL_IDX+=("$idx")
        PARALLEL_TIER[$idx]="$tier"
        PARALLEL_NAME[$idx]="$name"
        PARALLEL_ARGS[$idx]="$(printf '%q ' "$@")"
        PARALLEL_GROUP[$idx]="$grp"
    else
        _wait_slot
        _exec_job "$idx" "$tier" "$name" "$@" &
        JOB_PIDS+=("$!")
    fi
}

JOB_PIDS=()
PARALLEL_IDX=()
DEFERRED_IDX=()
declare -A PARALLEL_TIER PARALLEL_NAME PARALLEL_ARGS PARALLEL_GROUP
declare -A DEFERRED_TIER DEFERRED_NAME DEFERRED_ARGS DEFERRED_GROUP
start_parallel_pool() {
    local idx name grp lock order=() seen=() lpt=()
    IFS=',' read -r -a order <<< "$GATE_LPT_ORDER"
    for name in "${order[@]:-}"; do
        [ -n "$name" ] || continue
        for idx in "${PARALLEL_IDX[@]:-}"; do
            [ -n "$idx" ] || continue
            if [ "${PARALLEL_NAME[$idx]}" = "$name" ] && [ -z "${seen[$idx]:-}" ]; then
                lpt+=("$idx")
                seen[$idx]=1
            fi
        done
    done
    for idx in "${PARALLEL_IDX[@]:-}"; do
        [ -n "$idx" ] || continue
        if [ -z "${seen[$idx]:-}" ]; then
            lpt+=("$idx")
            seen[$idx]=1
        fi
    done
    for idx in "${lpt[@]:-}"; do
        [ -n "$idx" ] || continue
        [ -f "$RESULT_DIR/fail_fast" ] && break
        _wait_slot
        [ -f "$RESULT_DIR/fail_fast" ] && break
        grp="${PARALLEL_GROUP[$idx]:-}"
        lock=""
        if [ -n "$grp" ]; then
            lock="$RESULT_DIR/lock_$grp"
            : > "$lock"
        fi
        if [ -n "$lock" ]; then
            eval "GATE_JOB_LOCK=\"$lock\" _exec_job \"$idx\" \"\${PARALLEL_TIER[$idx]}\" \"\${PARALLEL_NAME[$idx]}\" \${PARALLEL_ARGS[$idx]} &"
        else
            eval "_exec_job \"$idx\" \"\${PARALLEL_TIER[$idx]}\" \"\${PARALLEL_NAME[$idx]}\" \${PARALLEL_ARGS[$idx]} &"
        fi
        JOB_PIDS+=("$!")
    done
    PARALLEL_IDX=()
}
flush_deferred() {
    local idx grp lock
    for idx in "${DEFERRED_IDX[@]:-}"; do
        [ -n "$idx" ] || continue
        grp="${DEFERRED_GROUP[$idx]:-}"
        lock=""
        if [ -n "$grp" ]; then
            lock="$RESULT_DIR/lock_$grp"
            : > "$lock"
        fi
        if [ -n "$lock" ]; then
            eval "GATE_JOB_LOCK=\"$lock\" _exec_job \"$idx\" \"\${DEFERRED_TIER[$idx]}\" \"\${DEFERRED_NAME[$idx]}\" \${DEFERRED_ARGS[$idx]}"
        else
            eval "_exec_job \"$idx\" \"\${DEFERRED_TIER[$idx]}\" \"\${DEFERRED_NAME[$idx]}\" \${DEFERRED_ARGS[$idx]}"
        fi
    done
    DEFERRED_IDX=()
}
_wait_slot() {
    while [ "${#JOB_PIDS[@]}" -ge "$OUTER_JOBS" ]; do
        local next_pids=()
        for pid in "${JOB_PIDS[@]}"; do
            if kill -0 "$pid" 2>/dev/null; then
                next_pids+=("$pid")
            else
                wait "$pid" 2>/dev/null || true
            fi
        done
        JOB_PIDS=("${next_pids[@]}")
        if [ "${#JOB_PIDS[@]}" -ge "$OUTER_JOBS" ]; then
            # Bash >= 4.3 用 wait -n 在任一子进程退出时立即补位；旧版回退轮询
            if [ "${BASH_VERSINFO[0]:-0}" -gt 4 ] || { [ "${BASH_VERSINFO[0]:-0}" -eq 4 ] && [ "${BASH_VERSINFO[1]:-0}" -ge 3 ]; }; then
                wait -n 2>/dev/null || true
            else
                sleep 0.1
            fi
        fi
    done
}

flush_jobs() {
    for pid in "${JOB_PIDS[@]:-}"; do
        [ -n "$pid" ] && wait "$pid" 2>/dev/null || true
    done
    JOB_PIDS=()
    local i meta out status tier name rc elapsed
    for i in $(seq 1 "$JOB_IDX"); do
        meta="$RESULT_DIR/meta_$i"
        out="$RESULT_DIR/out_$i"
        [ -f "$meta" ] || continue
        IFS=$'\t' read -r status tier name rc elapsed < "$meta"
        TOTAL=$((TOTAL + 1))
        case "$tier" in
            PARITY)   CNT_PARITY=$((CNT_PARITY + 1)) ;;
            BASELINE) CNT_BASELINE=$((CNT_BASELINE + 1)) ;;
            STUB)     CNT_STUB=$((CNT_STUB + 1)) ;;
            *)        CNT_SPEC=$((CNT_SPEC + 1)) ;;
        esac
        printf '%d\t%s\n' "$elapsed" "$name" >> "$TIMINGS_FILE"
        if [ "$status" = "FAIL" ]; then
            FAILED=$((FAILED + 1))
            printf '[%-8s] %-24s [%6s] %s [rc=%d]\n' "$tier" "$name" "$(fmt_secs "$elapsed")" "$(cat "$out")" "$rc"
        else
            printf '[%-8s] %-24s [%6s] %s\n' "$tier" "$name" "$(fmt_secs "$elapsed")" "$(cat "$out")"
        fi
    done
}

run() { run_spec 0 "$1" 0 "${@:2}"; }
run_slow() { run_spec 0 "$1" 1 "${@:2}"; }
run_serial() { run_spec 1 "$1" 0 "${@:2}"; }

skip() {
    TOTAL=$((TOTAL+1))
    SKIPPED=$((SKIPPED+1))
    printf '%-24s SKIP（%s）\n' "$1" "$2"
}

run_known_flaky() {           # 已知非确定维度（见 KNOWN_ISSUES §一.5）：如实记录结果，永不计入通过/失败
    local name="$1"; shift
    local out rc last
    out=$("$@" 2>&1)
    rc=$?
    last=$(printf '%s\n' "$out" | tail -2 | tr '\n' ' ')
    KNOWN_FLAKY=$((KNOWN_FLAKY+1))
    if [ "$rc" -ne 0 ] || printf '%s\n' "$out" | grep -qE '^(FAIL|\[FAIL\])'; then
        printf '[%s] %-24s %s [rc=%d]（不计入通过）\n' "KFLAKY-F" "$name" "$last" "$rc"
    else
        KNOWN_FLAKY_PASS=$((KNOWN_FLAKY_PASS+1))
        printf '[%s] %-24s %s（不计入通过）\n' "KFLAKY-P" "$name" "$last"
    fi
}

# ---- 可并行维度（无共享端口，各自独立 TMPDIR）----
TIER=PARITY run "35 字段中段"      bash --norc --noprofile "$PWD/tools/parity_run.sh"
TIER=PARITY run "13 检查点"        bash --norc --noprofile "$PWD/tools/parity_checkpoints.sh"
TIER=PARITY run "中断注入 12"      bash --norc --noprofile "$PWD/tools/parity_irq.sh"
TIER=STUB run "boot stub"        bash --norc --noprofile "$PWD/tools/parity_boot.sh"
run "未映射审计"       bash --norc --noprofile "$PWD/tools/parity_audit.sh"
run "除法定向"         python3 tools/div_semantics_test.py
run "逻辑/ZN 语义定向"  python3 tools/oracle_sem_test.py
run "Oracle 机器层定向" python3 tools/oracle_infra_test.py
run "A3 定向"          python3 tools/probe_a3_branch.py
TIER=PARITY run_slow "指令分布+序列"    bash --norc --noprofile "$PWD/tools/parity_mnem.sh"
TIER=PARITY run_slow "单指令差分"       bash --norc --noprofile "$PWD/tools/insn_diff.sh"
run "hw 设备边界定向"   python3 tools/hw_edge_test.py
TIER=PARITY run "条件分支差分"     python3 tools/branch_diff.py
TIER=PARITY run "控制流四条差分"   python3 tools/ctrl4_diff.py
TIER=PARITY run "协处理器差分"     python3 tools/cop_diff.py
TIER=STUB run "显示控制器断言"   bash --norc --noprofile "$PWD/tools/probe_lcd.sh"
TIER=STUB run "完成通道断言"     bash --norc --noprofile "$PWD/tools/probe_done.sh"
TIER=STUB run "双通道器件断言"   bash --norc --noprofile "$PWD/tools/probe_dual60.sh"
run "CF/IDE 控制器断言" python3 tools/probe_cf.py
run "自然启动 FAT32 挂载" python3 tools/probe_natural_fat32.py
TIER=STUB run "固件升级全流程" python3 tools/probe_fw_update_full.py
TIER=STUB run "Spansion升级全流程" python3 tools/probe_fw_update_full.py --flash-profile spansion_gl064a
run "复位 CPU/冷复位" python3 tools/probe_reset_cpu.py
run "设备复位清理" python3 tools/probe_reset_devices.py
run "UI266 菜单入口" python3 tools/probe_ui266_entry.py
run "Flash 模型命令/时序" python3 tools/probe_flash_model.py
TIER=STUB run "A-CPU UART 模型" python3 tools/probe_acpu_uarts.py
TIER=STUB run "SER50 位时序模型" python3 tools/probe_ser50_baud_timing.py
run "升级故障/掉电注入" python3 tools/probe_fw_update_faults.py
run "Spansion升级故障/掉电注入" python3 tools/probe_fw_update_faults.py --flash-profile spansion_gl064a
TIER=STUB run "Flash失败路径无回滚" python3 tools/probe_fw_failure_rollback.py
TIER=STUB run "Flash长忙虚拟时序" python3 tools/probe_flash_longbusy.py
TIER=STUB run "B-CPU IPC帧口/逐字节RX" python3 tools/probe_ctr5c_ipc.py
run "A-CPU 复位生命周期" python3 tools/probe_acpu_reset.py
run "D442 事件22自然链" python3 tools/probe_d442_event22_chain.py
run "固件升级负路径" python3 tools/probe_fw_update_negative.py
run "Spansion升级负路径" python3 tools/probe_fw_update_negative.py --flash-profile spansion_gl064a
run "物理按键输入线" python3 tools/probe_key_matrix.py
run "物理按键菜单导航" python3 tools/probe_key_nav.py
run "按键导航阻塞溯源" python3 tools/probe_key_nav2.py
TIER=STUB run "按键导航R3门控溯源" python3 tools/probe_key_nav3.py
TIER=STUB run "整体0x17AC50任务上下文" python3 tools/probe_fw_update_ac50.py
TIER=STUB run "Spansion升级(ac50)" python3 tools/probe_fw_update_ac50.py --flash-profile spansion_gl064a
run "0x17AC50自然入口(vec25)" python3 tools/probe_ac50_vec25.py
run "屏261回调自然入口" python3 tools/probe_ac50_screen261.py
TIER=STUB run "显示/DMA延迟+辅助通道" python3 tools/probe_vec25_delay_dma.py
TIER=STUB run "辅助DMA写者取证" python3 tools/probe_aux_dma_writers.py
TIER=STUB run "辅助DMA语义补全" python3 tools/probe_aux_dma_semantics.py
TIER=STUB run "辅助DMA自然路径R2" python3 tools/probe_aux_dma_round2.py
TIER=STUB run "门铃器件断言"     bash --norc --noprofile "$PWD/tools/probe_dev5c.sh"
TIER=STUB run "调度器器件断言"   bash --norc --noprofile "$PWD/tools/probe_disp.sh"
run "记录链门控"       bash --norc --noprofile "$PWD/tools/probe_record_chain.sh"
run "记录链写者"       bash --norc --noprofile "$PWD/tools/probe_record_writer.sh"
TIER=BASELINE run "帧缓冲绘制断言"   bash --norc --noprofile "$PWD/tools/probe_ui_fb.sh"
run "0x60 事件裁定"    bash --norc --noprofile "$PWD/tools/probe_vec1b.sh"
run "位串行 GPIO 断言" bash --norc --noprofile "$PWD/tools/probe_expeed.sh"
TIER=BASELINE run "FB1/FB2 放大显示" bash --norc --noprofile "$PWD/tools/probe_ui_fb_src.sh"
run "自然启动 18 任务"  bash --norc --noprofile "$PWD/tools/probe_natural_boot_18.sh"
run "自然启动29任务溯源" python3 tools/probe_natural_boot_tasks.py
run "固件操作模拟"     bash --norc --noprofile "$PWD/tools/op_selftest.sh"
run "覆盖总账"         python3 tools/coverage_ledger.py
run "恒真断言审计"     python3 tools/audit_assertions.py
run "恒真断言审计自测" python3 tools/audit_assertions_selftest.py
run "夹具边界清点"     python3 tools/audit_boundaries.py

# 多上下文真实屏幕仅读写 $HOME/d300work/ctx_*.raw/.json（与 fb* 标签隔离、无端口/显示占用），可入并行池
if tier_allowed "BASELINE"; then
    if [ "${GATE_REQUIRE_CTX:-0}" = "1" ] || compgen -G "$HOME/d300work/ctx_*.raw" >/dev/null 2>&1; then
        TIER=BASELINE run "多上下文真实屏幕" bash --norc --noprofile "$PWD/tools/probe_ui_ctx.sh"
    else
        skip "多上下文真实屏幕" "缺少 \$HOME/d300work/ctx_*.raw 夹具；设 GATE_REQUIRE_CTX=1 强制执行"
    fi
fi

# ---- 串行尾组（可能涉及端口/显示/双机桥接）----
start_parallel_pool
for pid in "${JOB_PIDS[@]:-}"; do
    [ -n "$pid" ] && wait "$pid" 2>/dev/null || true
done
JOB_PIDS=()
flush_deferred

TIER=STUB run_serial "A/B 双 CPU 桥接" python3 tools/d300_ab_bridge.py --smoke-secs 1.2
TIER=BASELINE run_serial "帧缓冲镜像显示"   bash --norc --noprofile "$PWD/tools/probe_vram_window.sh"
TIER=BASELINE run_serial "VNC 真实画面"     bash --norc --noprofile "$PWD/tools/probe_vram_vnc.sh"
run_serial "实时操作事件"     python3 tools/live_op_selftest.py --port 0
run_serial "可操作界面"       python3 tools/live_ui_selftest.py
run_serial "相机 HUD 与复位"   python3 tools/test_d300_cam_qmp.py

flush_jobs

if [ -s "$TIMINGS_FILE" ]; then
    echo
    echo "GATE_SLOWEST (Top 10):"
    sort -rn -k1,1 "$TIMINGS_FILE" | head -n 10 | while IFS=$'\t' read -r ms name; do
        printf '  %6s  %s\n' "$(fmt_secs "$ms")" "$name"
    done
fi

echo
if [ "$FAILED" -eq 0 ]; then
    if [ "${GATE_STRICT:-0}" = "1" ] && [ "$SKIPPED" -gt 0 ]; then
        echo "GATE_SUMMARY: $TOTAL 维中 $((TOTAL-SKIPPED)) 通过，$SKIPPED SKIP（GATE_STRICT=1 判失败）"
        exit 1
    fi
    echo "GATE_TIERS: SPEC=$CNT_SPEC PARITY=$CNT_PARITY BASELINE=$CNT_BASELINE STUB=$CNT_STUB"
    if [ "$KNOWN_FLAKY" -gt 0 ]; then
        echo "GATE_KNOWN_FLAKY: $KNOWN_FLAKY_PASS/$KNOWN_FLAKY 通过（已知非确定维度，不计入通过数/失败数；见 KNOWN_ISSUES §一.5）"
    fi
    echo "GATE_SUMMARY: $TOTAL 维中 $((TOTAL-SKIPPED)) 通过，$SKIPPED SKIP，0 失败"
    exit 0
fi
echo "GATE_KNOWN_FLAKY: $KNOWN_FLAKY_PASS/$KNOWN_FLAKY 通过（不计入通过数/失败数）"
echo "GATE_SUMMARY: $TOTAL 维中 $FAILED 失败（$SKIPPED SKIP）"
exit 1
