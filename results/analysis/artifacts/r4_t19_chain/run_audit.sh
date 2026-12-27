#!/bin/bash
cd <WORKSPACE>/D300-emulator-analysis
python3 -m py_compile qemu-fr/tools/probe_r4_t19_chain.py && echo COMPILE_OK
python3 qemu-fr/tools/audit_assertions.py qemu-fr/tools
