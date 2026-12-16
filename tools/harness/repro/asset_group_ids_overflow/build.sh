#!/bin/bash
# Build and run the asset ProcessGroupIds heap-overflow reproduction.
#
# What is OpenHarmony code (verbatim):
#   - extracted.inc : ProcessGroupIds (L213-228) copied as-is from
#                     base/security/asset/services/asset/os_dependency/src/bms_wrapper.cpp
#                     (本地 2026-12-10 01:21 快照，修复前)
#   shim.h stands in for Asset_Blob / MutAssetBlobArrayChangeable / AssetGroupInfo,
#   memcpy_s semantics and log macros.
#
#   ./build.sh            trigger: 600 assetAccessGroups vs 512-entry buffer
#                         -> AddressSanitizer: heap-buffer-overflow
#   ./build.sh control    shallow 3 groups -> ASSET_SUCCESS, sizes/content match
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=${WORK:-/home/beichen/wt_rt/asset_group_ids_overflow}
EVIDENCE=${EVIDENCE:-$HERE/evidence}
mkdir -p "$WORK" "$EVIDENCE"

c++ -g -O0 -fsanitize=address -fno-omit-frame-pointer -I"$HERE" \
    "$HERE/harness.cpp" -o "$WORK/repro" || { echo "FAIL: compile"; exit 1; }

if [ "${1:-trigger}" = "control" ]; then
    "$WORK/repro" control > "$EVIDENCE/control.log" 2>&1
    echo "control_exit=$?" >> "$EVIDENCE/control.log"
    tail -5 "$EVIDENCE/control.log"
else
    "$WORK/repro" > "$EVIDENCE/trigger.log" 2>&1
    echo "trigger_exit=$?" >> "$EVIDENCE/trigger.log"
    grep -m8 -E "\[run\]|AddressSanitizer|SUMMARY|trigger_exit" "$EVIDENCE/trigger.log" | cut -c1-240
fi
