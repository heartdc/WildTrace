#!/bin/bash
# Build and run the photos HmcRemoveDirTree format-string reproduction.
#
# What is OpenHarmony code (verbatim):
#   - extracted.inc : HmcRemoveDirTree (L78-114) from
#                     applications/standard/photos imageEditor/.../Base/file/HmcDir.cpp
#                     (gitcode OpenHarmony-7.0-Release == master, byte-identical)
# STRING/INT32/HMC_*/LOGW in shim.h stand in for the HmcBase.h layer.
#
#   ./build.sh            trigger: dir names with %p / %s / %n
#   ./build.sh control    plain dir name -> deletes tree, rc=0
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=${WORK:-/home/beichen/wt_rt/photos_fmt}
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
    grep -m3 -E "trigger |LOGW|rc=" "$EVIDENCE/trigger.log" | cut -c1-160
fi
