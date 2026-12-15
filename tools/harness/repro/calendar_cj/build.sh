#!/bin/bash
# Build and run the calendar CJ FFI CArrEventfree invalid-free reproduction.
#
#   ./build.sh            trigger: arr.size=2 -> ASan heap-use-after-free
#   ./build.sh control    arr.size=1 -> free(arr.head), exit 0
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=${WORK:-/home/beichen/wt_rt/calendar_cj}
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
    grep -m1 -E "ERROR: AddressSanitizer" "$EVIDENCE/trigger.log" || true
fi
