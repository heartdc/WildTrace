#!/bin/bash
# Run every ffmpeg case that lacks archived evidence, control then trigger, and
# summarise the outcome. Same lesson as swaprect: a case is only "reproduced"
# once its PoC has actually been executed.
set -u
ROOT=/mnt/c/Users/lenovo/WorkBuddy/2026-08-31-16-30-31/WildTrace
RUN=$ROOT/tools/harness/repro/ffmpeg/run_case.sh
EV=$ROOT/tools/harness/repro/ffmpeg/evidence
mkdir -p "$EV"

for name in \
    ffmpeg_dvbsub_parser_capacity_overflow \
    ffmpeg_floodfill_point_stack_oob \
    ffmpeg_hqdn3d_dynamic_size_oob \
    ffmpeg_lcldec_zlib_tail_disclosure \
    ffmpeg_quirc_resize_oob \
    ffmpeg_wmaenc_extradata_padding ; do
    poc="$ROOT/cases/$name/poc.c"
    short=${name#ffmpeg_}
    [ -f "$poc" ] || { echo "== $short : 无 poc.c =="; continue; }

    bash "$RUN" "$poc" control > "$EV/${short}_control.log" 2>&1
    c=$(grep -o 'run_exit=[0-9]*' "$EV/${short}_control.log" | tail -1)
    bash "$RUN" "$poc" trigger > "$EV/${short}_trigger.log" 2>&1
    t=$(grep -o 'run_exit=[0-9]*' "$EV/${short}_trigger.log" | tail -1)
    asan=$(grep -c "ERROR: AddressSanitizer" "$EV/${short}_trigger.log" 2>/dev/null || echo 0)

    echo "== $short =="
    echo "   control: ${c:-build-fail}"
    echo "   trigger: ${t:-build-fail}   asan报告=${asan}"
    grep -m1 "SUMMARY: AddressSanitizer" "$EV/${short}_trigger.log" 2>/dev/null | sed 's/^/     /'
    grep -m1 "build failed" "$EV/${short}_control.log" 2>/dev/null | sed 's/^/     /'
done
