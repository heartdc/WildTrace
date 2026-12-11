#!/bin/bash
# Try to build and run the three non-ffmpeg third-party case PoCs natively.
# Same principle as the ffmpeg batch: a case counts as reproduced only after its
# PoC actually runs.
set -u
ROOT=/mnt/c/Users/lenovo/WorkBuddy/2026-08-31-16-30-31/WildTrace
EV=$ROOT/tools/harness/repro/thirdparty/evidence
WORK=/home/beichen/wt_rt/tp
mkdir -p "$EV" "$WORK"

for name in cjson_merge_alias curl_psl_supercookie openssl_ocb_oneshot_iv_discard; do
    poc="$ROOT/cases/$name/poc.c"
    [ -f "$poc" ] || { echo "== $name : 无 poc.c =="; continue; }

    echo "== $name =="
    if cc -O1 -g -w "$poc" -o "$WORK/$name" -lcrypto -lm > "$EV/${name}_build.log" 2>&1; then
        echo "   build ok"
        "$WORK/$name" control > "$EV/${name}_control.log" 2>&1
        echo "   control: run_exit=$?"
        "$WORK/$name" trigger > "$EV/${name}_trigger.log" 2>&1
        echo "   trigger: run_exit=$?"
        grep -m1 -iE "sanitizer|SUMMARY|completed|case=" "$EV/${name}_trigger.log" 2>/dev/null | sed 's/^/     /'
    else
        echo "   build FAILED"
        head -3 "$EV/${name}_build.log" | sed 's/^/     /'
    fi
done
