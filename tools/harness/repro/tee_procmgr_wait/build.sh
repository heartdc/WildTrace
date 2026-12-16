#!/bin/bash
# Build and run the TEE OS procmgr handle_wait free-then-unlock reproduction.
#
# What is OpenHarmony/TEE OS code (verbatim):
#   - extracted.inc : handle_wait, procmgr.c lines 180-244 (copied line for line)
#   - shim.h        : list_head/list_del/for_each_in_list (chcore/container/list.h),
#                     proc_node/enum proc_state (procmgr/include/proc_node.h),
#                     proc_request.wait (chcore-internal/procmgr_defs.h)
# Everything else (get_proc_node, free_proc_node_resource, debug, ipc_return and
# the pthread_mutex_unlock probe) is a test double.
#
#   ./build.sh            trigger: child state == PROC_STATE_EXIT, pid=42
#   ./build.sh control    pid=4242 not found -> ipc_return(-ESRCH), exit 0
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=${WORK:-/home/beichen/wt_rt/tee_procmgr_wait}
EVIDENCE=${EVIDENCE:-$HERE/evidence}
mkdir -p "$WORK" "$EVIDENCE"

cc -g -O1 -fsanitize=address -fno-omit-frame-pointer -I"$HERE" \
    "$HERE/harness.c" -o "$WORK/repro" -lpthread || { echo "FAIL: compile"; exit 1; }

if [ "${1:-trigger}" = "control" ]; then
    "$WORK/repro" control > "$EVIDENCE/control.log" 2>&1
    echo "control_exit=$?" >> "$EVIDENCE/control.log"
    tail -2 "$EVIDENCE/control.log"
else
    "$WORK/repro" > "$EVIDENCE/trigger.log" 2>&1
    echo "trigger_exit=$?" >> "$EVIDENCE/trigger.log"
    grep -m1 -E "ERROR: AddressSanitizer" "$EVIDENCE/trigger.log" || true
fi
