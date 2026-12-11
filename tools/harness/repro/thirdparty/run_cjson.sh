#!/bin/bash
# Build and run the cJSON merge-alias PoC against the tree's own cJSON sources.
# Cheap (two translation units), so it is the first of the three third-party
# cases to get an executed result.
set -u
OH=/home/beichen/oh
ROOT=/mnt/c/Users/lenovo/WorkBuddy/2026-08-31-16-30-31/WildTrace
CJ=$OH/third_party/cJSON
EV=$ROOT/tools/harness/repro/thirdparty/evidence
WORK=/home/beichen/wt_rt/tp
mkdir -p "$EV" "$WORK"

export ASAN_OPTIONS="detect_leaks=0"
echo "[build]"
cc -O1 -g -w -fsanitize=address -fno-omit-frame-pointer -I"$CJ" \
   "$ROOT/cases/cjson_merge_alias/poc.c" \
   "$CJ/cJSON.c" "$CJ/cJSON_Utils.c" \
   -o "$WORK/cjson" -lm 2>&1 | head -5
[ -x "$WORK/cjson" ] || { echo "build failed"; exit 1; }
echo "  ok"

cd "$WORK" || exit 1
# 这个 PoC 按场景名调用，不是 control/trigger
for mode in subtree scalar-subtree self-array independent detached object-merge object-delete; do
    "./cjson" "$mode" > "$EV/cjson_${mode}.log" 2>&1
    rc=$?
    printf "  %-16s run_exit=%s\n" "$mode" "$rc"
done
echo "[tail trigger]"
tail -5 "$EV/cjson_trigger.log"
