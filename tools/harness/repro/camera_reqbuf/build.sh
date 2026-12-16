#!/bin/bash
# Build and run the camera hdi_cif BufferProducerRequestBuffer null-deref repro.
#
# What is OpenHarmony code (verbatim):
#   - extracted.inc : BufferProducerRequestBuffer (L30-69) from
#                     drivers/peripheral/camera/hal_c/hdi_cif/src/buffer_producer_wrapper.cpp
#                     (gitee master, identical on v4.1/v5.0/v5.1/v6.0/v7.0/master)
#   - shim.h        : GraphicBufferCIF / BufferHandle structs, sptr::operator->,
#                     SurfaceBuffer / Surface declaration signatures (copied)
# FakeSurface / FakeSurfaceBuffer are test doubles standing in for the producer.
#
#   ./build.sh            trigger: RequestBuffer returns SURFACE_ERROR_NO_BUFFER
#                                   and leaves sb null -> SEGV at sb->GetBufferHandle()
#   ./build.sh control    RequestBuffer succeeds -> returns 0, fields filled
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=${WORK:-/home/beichen/wt_rt/camera_reqbuf}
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
    grep -m1 -E "ERROR: AddressSanitizer" "$EVIDENCE/trigger.log" || true
fi
