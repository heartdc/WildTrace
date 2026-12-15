#!/bin/bash
# Build and run the audio_usb_mixer AudioUsbBuildMixerUnitCtl null-deref repro.
#
#   ./build.sh            trigger: NULL kcontrol dereferenced -> ASan SEGV
#   ./build.sh control    call the init helper directly; caller's pointer stays NULL
#
# -O0 is deliberate: with -O1 GCC inlines the stubs and drops the
# `kcontrol->name` load (the stub ignores its argument), so the SEGV would land
# on a later stub call instead of the real defect line.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=${WORK:-/home/beichen/wt_rt/audio_usb_mixer}
EVIDENCE=${EVIDENCE:-$HERE/evidence}
mkdir -p "$WORK" "$EVIDENCE"

cc -g -O0 -fsanitize=address -fno-omit-frame-pointer -I"$HERE" \
    "$HERE/harness.c" -o "$WORK/repro" || { echo "FAIL: compile"; exit 1; }

if [ "${1:-trigger}" = "control" ]; then
    "$WORK/repro" control > "$EVIDENCE/control.log" 2>&1
    echo "control_exit=$?" >> "$EVIDENCE/control.log"
    tail -3 "$EVIDENCE/control.log"
else
    "$WORK/repro" > "$EVIDENCE/trigger.log" 2>&1
    echo "trigger_exit=$?" >> "$EVIDENCE/trigger.log"
    grep -m1 -E "ERROR: AddressSanitizer" "$EVIDENCE/trigger.log" || true
fi
