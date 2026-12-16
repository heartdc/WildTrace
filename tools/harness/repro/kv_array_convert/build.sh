#!/bin/bash
# Build and run the KV CJ array conversion null-deref equivalent harness.
# extracted.inc: L373-383 / L423-432 / L532-541 copied verbatim from
# foundation/distributeddatamgr/kv_store/frameworks/cj/src/distributed_kv_store_impl.cpp
# (本地 2026-12-10 快照). shim.h supplies dist_kv_store_impl.h types minimally.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=${WORK:-/home/beichen/wt_rt/kv_array_convert}
EVIDENCE=${EVIDENCE:-$HERE/evidence}
mkdir -p "$WORK" "$EVIDENCE"
c++ -g -O0 -fsanitize=address -fno-omit-frame-pointer -I"$HERE" \
    "$HERE/harness.cpp" -o "$WORK/repro" || { echo "FAIL: compile"; exit 1; }
if [ "${1:-trigger}" = "control" ]; then
    "$WORK/repro" control > "$EVIDENCE/control.log" 2>&1
    echo "control_exit=$?" >> "$EVIDENCE/control.log"
    cat "$EVIDENCE/control.log"
else
    "$WORK/repro" trigger > "$EVIDENCE/trigger.log" 2>&1
    echo "trigger_exit=$?" >> "$EVIDENCE/trigger.log"
    "$WORK/repro" trigger_str > "$EVIDENCE/trigger_str.log" 2>&1
    echo "trigger_str_exit=$?" >> "$EVIDENCE/trigger_str.log"
    grep -m6 -E "\[run\]|AddressSanitizer|SUMMARY|trigger_exit" "$EVIDENCE/trigger.log" | cut -c1-220
    grep -m6 -E "\[run\]|AddressSanitizer|SUMMARY|trigger_str_exit" "$EVIDENCE/trigger_str.log" | cut -c1-220
fi
