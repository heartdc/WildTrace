#!/bin/bash
# Build and run the insight-intent query-entity null-deref reproduction.
#
# What is OpenHarmony code (verbatim):
#   - extracted.inc : InsightIntentExecuteManager::CheckEntityQueryable (L1637-1687) copied
#                     as-is from foundation/ability/ability_runtime/services/abilitymgr/src/
#                     insight_intent/insight_intent_execute_manager.cpp
#                     (本地 2026-12-10 01:22 快照，修复前)
#   shim.h stands in for insight_intent_query_param.h / extract_insight_intent_profile.h.
#
#   ./build.sh            trigger: queryType="invalid", parameters_=nullptr -> ASan SEGV at L1672
#   ./build.sh control    queryType="all" -> returns entity, rc=0
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=${WORK:-/home/beichen/wt_rt/query_entity_type}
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
    grep -m5 -E "\[run\]|AddressSanitizer|SUMMARY|trigger_exit" "$EVIDENCE/trigger.log" | cut -c1-220
fi
