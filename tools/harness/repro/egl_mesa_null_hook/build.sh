#!/bin/bash
# Build and run the EGL mesa null-hook reproduction.
#
# What is OpenHarmony code (verbatim):
#   - extracted.inc : CALL_HOOK_API / CALL_HOOK_API_RET / HOOK_API_ENTRY macros and the
#                     include of egl_hook_entries.in from egl.cpp (L20-48, L74-80)
#                     (本地 2026-12-10 快照，修复前)
#   - egl_hook_entries.in : all 79 generated EGL entry wrappers, copied verbatim from
#                     frameworks/opengl_wrapper/include/egl_hook_entries.in
#   shim.h stands in for EGL types, hook dispatch tables, EglCoreInit and log macros.
#
#   ./build.sh            trigger: useMesa=true, eglCreateImageKHR entry null
#                         -> ASan SEGV (call through null function pointer)
#   ./build.sh control    mesa entry stubbed -> returns 0x1234, PASS
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=${WORK:-/home/beichen/wt_rt/egl_mesa_null_hook}
EVIDENCE=${EVIDENCE:-$HERE/evidence}
mkdir -p "$WORK" "$EVIDENCE"

c++ -g -O0 -fsanitize=address -fno-omit-frame-pointer -DOPENGL_WRAPPER_ENABLE_GL4 -I"$HERE" \
    "$HERE/harness.cpp" -o "$WORK/repro" || { echo "FAIL: compile"; exit 1; }

if [ "${1:-trigger}" = "control" ]; then
    "$WORK/repro" control > "$EVIDENCE/control.log" 2>&1
    echo "control_exit=$?" >> "$EVIDENCE/control.log"
    tail -6 "$EVIDENCE/control.log"
else
    "$WORK/repro" > "$EVIDENCE/trigger.log" 2>&1
    echo "trigger_exit=$?" >> "$EVIDENCE/trigger.log"
    grep -m8 -E "\[run\]|AddressSanitizer|SUMMARY|trigger_exit" "$EVIDENCE/trigger.log" | cut -c1-240
fi
