#!/bin/bash
set -u
WT="<WORKSPACE>/wt-auxdma"
export QEMU=<QEMU_SRC>-w3/build-fr/qemu-system-fr
cd "$WT" || exit 1
python3 -u qemu-fr/tools/probe_aux_dma_writers.py 2>&1 | tee "$HOME/d300work/probe_aux_writers.log"
