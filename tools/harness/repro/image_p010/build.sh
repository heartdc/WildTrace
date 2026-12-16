#!/bin/bash
# Build and run the image_framework P010 budget-wrap reproduction.
#
# What is OpenHarmony code (verbatim):
#   - extracted.inc : NV12P010ToNV21P010SoftDecode (L159-174), YuvP010ToYuvParam (L724-751),
#                     YuvP010ToYuv (L753-803) copied as-is from
#                     foundation/multimedia/image_framework/frameworks/innerkitsimpl/converter/src/
#                     image_format_convert_utils.cpp (本地检出 2026-12-10 01:22 快照)
#   shim.h stands in for image_format_convert_utils.h / image_type.h / image_log.h.
#
#   ./build.sh            trigger: upstream regression geometry -> ASan heap-buffer-overflow
#   ./build.sh control    valid P010 geometry -> returns true, rc=0
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=${WORK:-/home/beichen/wt_rt/image_p010}
EVIDENCE=${EVIDENCE:-$HERE/evidence}
mkdir -p "$WORK" "$EVIDENCE"

c++ -g -O0 -fsanitize=address -fno-omit-frame-pointer -I"$HERE" \
    "$HERE/harness.cpp" -o "$WORK/repro" || { echo "FAIL: compile"; exit 1; }

if [ "${1:-trigger}" = "control" ]; then
    "$WORK/repro" control > "$EVIDENCE/control.log" 2>&1
    echo "control_exit=$?" >> "$EVIDENCE/control.log"
    tail -3 "$EVIDENCE/control.log"
else
    "$WORK/repro" > "$EVIDENCE/trigger.log" 2>&1
    echo "trigger_exit=$?" >> "$EVIDENCE/trigger.log"
    grep -m4 -E "\[run\]|AddressSanitizer|SUMMARY|trigger_exit" "$EVIDENCE/trigger.log" | cut -c1-200
fi
