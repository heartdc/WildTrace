#!/bin/bash
# Build and run the samgr_lite ParseSysCap free-then-read reproduction.
#
# What is OpenHarmony code (verbatim):
#   - parse_syscap_body.inc : samgr_server/source/samgr_server.c, ParseSysCap
#                             (lines 594-645 copied as-is, checked byte-for-byte)
#   - common.c              : samgr/source/common.c (VECTOR_Add / VECTOR_Make /
#                             VECTOR_FindByKey, identical except line endings)
# Everything else (cJSON, hilog, securec) is a test double in the shim headers;
# none of it is needed to observe the defect.
#
#   ./build.sh            -> builds ./repro (host gcc + ASan), runs trigger + control
#   ./build.sh control    -> control only (no allocation-failure injection)
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=${WORK:-/home/beichen/wt_rt/samgr}
EVIDENCE=${EVIDENCE:-$HERE/evidence}
mkdir -p "$WORK" "$EVIDENCE"
cp -f "$HERE"/*.h "$HERE"/*.inc "$HERE"/harness.c "$WORK"/
# common.c / common.h are OH's samgr/source/common.c and interfaces/kits/samgr/common.h
# (identical bytes except LF line endings), mirrored here so the harness is self-contained.
cp -f "$HERE/common.c" "$HERE/common.h" "$WORK"/

cd "$WORK" || exit 1
cc -g -O1 -fsanitize=address -fno-omit-frame-pointer -I"$WORK" \
    harness.c common.c -o repro || { echo "FAIL: compile failed" >&2; exit 1; }

echo "[1/2] trigger (allocation failure injected -> VECTOR_Add fails)"
./repro > "$EVIDENCE/trigger.log" 2>&1
echo "trigger_exit=$?" | tee -a "$EVIDENCE/trigger.log"
grep -m1 -E "ERROR: AddressSanitizer" "$EVIDENCE/trigger.log" || true

echo "[2/2] control (no injection -> registration succeeds)"
./repro control > "$EVIDENCE/control.log" 2>&1
echo "control_exit=$?" | tee -a "$EVIDENCE/control.log"
tail -2 "$EVIDENCE/control.log"
