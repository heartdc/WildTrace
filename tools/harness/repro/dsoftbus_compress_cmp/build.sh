#!/bin/bash
# Build and run the dsoftbus SetCompressFlag prefix-comparison reproduction.
#
# What is OpenHarmony code (verbatim):
#   - extracted.inc : SetCompressFlag, auth_session_json.c:2380-2398
#   - IsFeatureSupport in shim.h: lnn_feature_capability.c:45-48
# Everything else (LnnGetLocalNodeInfo, NodeInfo shape, AUTH_LOGD) is a double.
#
#   ./build.sh            trigger: "t"/"tr"/"tru"/"" -> support=1 (expected 0)
#   ./build.sh control    "true"->1, "false"->0 (reference behaviour)
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=${WORK:-/home/beichen/wt_rt/dsoftbus_compress}
EVIDENCE=${EVIDENCE:-$HERE/evidence}
mkdir -p "$WORK" "$EVIDENCE"

cc -g -O1 -fsanitize=address -fno-omit-frame-pointer -I"$HERE" \
    "$HERE/harness.c" -o "$WORK/repro" || { echo "FAIL: compile"; exit 1; }

if [ "${1:-trigger}" = "control" ]; then
    "$WORK/repro" control > "$EVIDENCE/control.log" 2>&1
    echo "control_exit=$?" >> "$EVIDENCE/control.log"
    tail -2 "$EVIDENCE/control.log"
else
    "$WORK/repro" > "$EVIDENCE/trigger.log" 2>&1
    echo "trigger_exit=$?" >> "$EVIDENCE/trigger.log"
    cat "$EVIDENCE/trigger.log"
fi
