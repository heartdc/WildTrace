#!/bin/bash
# Build and run the av_session CJ FFI negative-size reproduction.
#
# What is OpenHarmony code (verbatim):
#   - extracted.inc : InnerSetWantParamsArrayInt (L166-181) from
#                     multimedia_av_session frameworks/cj/src/cj_avsession_utils.cpp
#                     (gitee master == v6.0 == v7.0, 50968 bytes)
#   - CParameters   : frameworks/cj/include/cj_avsession_prototypes.h:38-43
# AAFwk::* in shim.h are test doubles.
#
#   ./build.sh            trigger: head->size = -1 -> std::length_error -> SIGABRT
#   ./build.sh control    head->size = 3  -> returns true, exit 0
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=${WORK:-/home/beichen/wt_rt/avsession_negsize}
EVIDENCE=${EVIDENCE:-$HERE/evidence}
mkdir -p "$WORK" "$EVIDENCE"

c++ -g -O1 -fsanitize=address -fno-omit-frame-pointer -I"$HERE" \
    "$HERE/harness.cpp" -o "$WORK/repro" || { echo "FAIL: compile"; exit 1; }

if [ "${1:-trigger}" = "control" ]; then
    "$WORK/repro" control > "$EVIDENCE/control.log" 2>&1
    echo "control_exit=$?" >> "$EVIDENCE/control.log"
    tail -2 "$EVIDENCE/control.log"
else
    "$WORK/repro" > "$EVIDENCE/trigger.log" 2>&1
    echo "trigger_exit=$?" >> "$EVIDENCE/trigger.log"
    grep -m2 -E "terminate called|length_error|AddressSanitizer" "$EVIDENCE/trigger.log" || true
fi
