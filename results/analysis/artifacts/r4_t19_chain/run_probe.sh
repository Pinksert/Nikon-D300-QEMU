#!/bin/bash
D300_WORK="${D300_WORK:-$HOME/d300work}"
cd <WORKSPACE>/D300-emulator-analysis
export QEMU=$D300_WORK/qemu-system-fr-r3
python3 -u qemu-fr/tools/probe_r4_t19_chain.py --keep > results/analysis/artifacts/r4_t19_chain/probe_r4_t19_chain.out 2>&1
echo "EXIT=$?"
