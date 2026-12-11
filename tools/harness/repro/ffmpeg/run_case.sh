#!/bin/bash
# Build and run one ffmpeg case PoC against the WildTrace ffmpeg build
# (build_all_cases.sh: static libs, ASan instrumented, host native).
#
#   ./run_case.sh <poc.c> control|trigger
#
# Native (glibc) rather than cross to musl: the repo's existing iamf/rscc/ty
# ASan evidence was produced this way, and cross-compiling to musl makes ASan
# misreport musl's own __cxa_atexit read as an adjacent-global overflow
# (see docs/analysis/TRIAGE_20261211_PM.md section 9). The defect under test is
# ffmpeg's own logic, independent of the ABI, so a native rebuild is a
# legitimate yardstick. Evidence tier stays "rebuilt library" — this is not the
# OpenHarmony published binary.
set -u
OH=${OH:-/home/beichen/oh}
FFSRC=${FFSRC:-/home/beichen/wt_rt/ffsrc}
WORK=${WORK:-/home/beichen/wt_rt/ffrun}
mkdir -p "$WORK"

POC=$1
MODE=${2:-control}
BIN="$WORK/$(basename "${POC%.c}")_$MODE"

cc -std=c11 -O1 -g -w -DHAVE_AV_CONFIG_H -I"$FFSRC" \
    -fsanitize=address -fno-omit-frame-pointer \
    "$POC" -o "$BIN" \
    "$FFSRC/libavfilter/libavfilter.a" \
    "$FFSRC/libavformat/libavformat.a" \
    "$FFSRC/libavcodec/libavcodec.a" \
    "$FFSRC/libavutil/libavutil.a" \
    "$FFSRC/libswscale/libswscale.a" \
    -lz -lm -lpthread > "$WORK/build.log" 2>&1
status=$?
if [[ $status -ne 0 ]]; then
    echo "build failed (exit=$status)"
    tail -8 "$WORK/build.log"
    exit 1
fi

export ASAN_OPTIONS="detect_leaks=0:abort_on_error=0"
"$BIN" "$MODE"
echo "run_exit=$?"
