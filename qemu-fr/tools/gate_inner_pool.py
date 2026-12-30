#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""gate_inner_pool.py —— 受 GATE_INNER_JOBS 控制的探针内层用例并发池（默认 1 串行）。

每个用例须自带独立临时目录与由 probe_natural_fat32.free_port() 分配的动态端口；
run_cases 按输入顺序返回结果，保证断言顺序与串行基线完全一致。
"""
import os
from concurrent.futures import ThreadPoolExecutor


def inner_jobs(default=1):
    """GATE_INNER_JOBS<=0 或未设置时按 default（默认 1，向后兼容）。"""
    raw = os.environ.get("GATE_INNER_JOBS", "")
    try:
        n = int(raw)
    except (TypeError, ValueError):
        return default
    return max(1, n) if n > 0 else default


def run_cases(cases, fn, workers=None):
    """cases: list of arg tuples; fn(*case) -> result。按原顺序返回结果列表。"""
    n = workers if workers is not None else inner_jobs(1)
    if n <= 1 or len(cases) <= 1:
        return [fn(*c) for c in cases]
    with ThreadPoolExecutor(max_workers=min(n, len(cases))) as ex:
        return list(ex.map(lambda c: fn(*c), cases))
