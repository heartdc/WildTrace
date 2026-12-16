#!/bin/bash
# Build and run the routerMap JSON deep-copy stack-overflow reproduction.
#
# What is OpenHarmony code (verbatim):
#   - extracted.inc : BundleParser::CheckRouterData + BundleParser::ParseRouterArray
#                     (L634-697) copied as-is from foundation/bundlemanager/bundle_framework/
#                     services/bundlemgr/src/bundle_parser.cpp
#                     (本地 2026-12-10 快照，修复前)
#   - nlohmann/json.hpp : nlohmann::json 3.12.0 single header copied from
#                     third_party/json/single_include/nlohmann/json.hpp
#   shim.h stands in for RouterItem / from_json / error-code constants / log macros.
#
#   ./build.sh            trigger: 2000-level nested routerMap on a 128KB thread stack
#                         -> AddressSanitizer: stack-overflow
#   ./build.sh control    shallow routerMap -> ERR_OK, routerArray.size=1, customData kept
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=${WORK:-/home/beichen/wt_rt/router_map_depth}
EVIDENCE=${EVIDENCE:-$HERE/evidence}
mkdir -p "$WORK" "$EVIDENCE"

c++ -g -O0 -fsanitize=address -fno-omit-frame-pointer -I"$HERE" -I"$HERE/nlohmann" \
    "$HERE/harness.cpp" -o "$WORK/repro" -lpthread || { echo "FAIL: compile"; exit 1; }

if [ "${1:-trigger}" = "control" ]; then
    "$WORK/repro" control > "$EVIDENCE/control.log" 2>&1
    echo "control_exit=$?" >> "$EVIDENCE/control.log"
    tail -5 "$EVIDENCE/control.log"
else
    "$WORK/repro" > "$EVIDENCE/trigger.log" 2>&1
    echo "trigger_exit=$?" >> "$EVIDENCE/trigger.log"
    grep -m8 -E "\[probe\]|\[run\]|AddressSanitizer|SUMMARY|trigger_exit" "$EVIDENCE/trigger.log" | cut -c1-220
fi
