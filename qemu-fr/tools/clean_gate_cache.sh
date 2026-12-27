#!/bin/bash
# clean_gate_cache.sh —— 全量 gate 之后清理运行期缓存，防止磁盘随轮次膨胀。
#
# 用法：
#   bash tools/clean_gate_cache.sh                 # 干跑：只打印将清理项与预计释放空间
#   bash tools/clean_gate_cache.sh --apply         # 实删安全缓存（__pycache__ + /tmp 诊断文件）
#   CLEAN_OLD_QEMU=1 bash tools/clean_gate_cache.sh --apply   # 额外清历史 QEMU 构建副本
#   CLEAN_WORK=1 CLEAN_WORK_AGE=14 bash tools/clean_gate_cache.sh --apply  # 额外清 d300work 旧探针目录
#
# 设计原则：
#   - 只清理「运行期临时产物」，绝不碰仓库受跟踪文件（results/、data/、.git/、target/、hw/）、
#     生产 QEMU 构建（$HOME/qemu/build-fr）与固件镜像。
#   - 全部路径用 $HOME 可移植表达，不写死本地主机路径（见 docs/NO_LOCAL_PATHS.md）。
#   - 默认干跑；历史构建副本与探针工作目录需显式开关，且先列清单再删。
set -u
APPLY=0
[ "${1:-}" = "--apply" ] && APPLY=1
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
TOTAL=0

freed() {
    local p="$1"
    [ -e "$p" ] || return 0
    local sz
    sz=$(du -sk "$p" 2>/dev/null | cut -f1)
    TOTAL=$((TOTAL + sz))
    printf '  %9d KB  %s\n' "$sz" "$p"
    if [ "$APPLY" -eq 1 ]; then
        rm -rf -- "$p"
    fi
}

echo "=== [1] Python __pycache__（仓库与 QEMU 源树，安全缓存）==="
while IFS= read -r d; do freed "$d"; done < <(find "$ROOT" "$HOME/qemu" -type d -name "__pycache__" 2>/dev/null)

echo "=== [2] /tmp 下本项目诊断日志与 socket（安全缓存）==="
for f in /tmp/bgr_r68*.log /tmp/bsm_r72*.log /tmp/icr_st.log /tmp/gdb_r72* \
         /tmp/fr112_build*.log /tmp/chk /tmp/diag*.py /tmp/*_r[0-9]*.log \
         /tmp/*.sock /tmp/*_qemu.log; do
    [ -e "$f" ] && freed "$f"
done

echo "=== [3] 历史 QEMU 构建副本（需 CLEAN_OLD_QEMU=1；生产 $HOME/qemu/build-fr 永不动）==="
if [ "${CLEAN_OLD_QEMU:-0}" = "1" ]; then
    for d in "$HOME"/qemu-w[1-9] "$HOME"/qemu-820-bak; do
        [ -d "$d" ] && freed "$d"
    done
else
    echo "  (跳过；设 CLEAN_OLD_QEMU=1 启用)"
fi

echo "=== [4] 历史探针工作目录（需 CLEAN_WORK=1，清理 > CLEAN_WORK_AGE 天未改动）==="
AGE="${CLEAN_WORK_AGE:-14}"
if [ "${CLEAN_WORK:-0}" = "1" ] && [ -d "$HOME/d300work" ]; then
    while IFS= read -r d; do freed "$d"; done < <(find "$HOME/d300work" -mindepth 1 -maxdepth 1 -type d -mtime "+${AGE}" 2>/dev/null)
else
    echo "  (跳过；设 CLEAN_WORK=1 启用)"
fi

printf '=== 合计 %d KB（约 %d MB）%s ===\n' "$TOTAL" "$((TOTAL / 1024))" \
    "$([ "$APPLY" -eq 1 ] && echo '已清理' || echo '干跑未删除')"
