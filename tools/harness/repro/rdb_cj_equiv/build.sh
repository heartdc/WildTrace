#!/bin/bash
# Build and run the relational_store CJ blob conversion null-deref harness.
# extracted.inc: ValueTypeToValueObjectBlob (L74-81) copied verbatim from
# foundation/distributeddatamgr/relational_store/frameworks/cj/src/relational_store_utils.cpp
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=${WORK:-/home/beichen/wt_rt/rdb_cj_equiv}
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
    grep -m6 -E "\[run\]|AddressSanitizer|SUMMARY|trigger_exit" "$EVIDENCE/trigger.log" | cut -c1-220
fi
