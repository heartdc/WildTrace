#!/bin/bash
# Build and run the usb_ddk_permission dangling-function-pointer reproduction.
#
# What is OpenHarmony code (verbatim):
#   - extracted.inc : usb_ddk_permission.cpp lines 27-102 from gitcode
#                     OpenHarmony-7.0-Release 141a70d8 (InitVerifyAccessToken,
#                     Reset, VerifyPermission, GetHapApiVersion)
# Everything else: HDF_LOGE/HDF_LOGI/IPCSkeleton stubs (shim.h) and a test
# wrapper library (fake_wrapper.cpp).
#
#   ./build.sh            trigger: wrapper exports VerifyAccessToken only
#                                   -> init fails, dlclose, stale pointer called -> SIGSEGV
#   ./build.sh control    wrapper exports both symbols -> VerifyPermission returns true
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=${WORK:-/home/beichen/wt_rt/usbddk_dangling}
EVIDENCE=${EVIDENCE:-$HERE/evidence}
mkdir -p "$WORK/lib_trigger" "$WORK/lib_control" "$EVIDENCE"

# The fake wrapper must carry the name the code dlopens.
c++ -shared -fPIC -O1 "$HERE/fake_wrapper.cpp" \
    -o "$WORK/lib_trigger/libusb_ddk_dynamic_library_wrapper.z.so" || { echo "FAIL: trigger lib"; exit 1; }
c++ -shared -fPIC -O1 -DWITH_GET_API_VERSION "$HERE/fake_wrapper.cpp" \
    -o "$WORK/lib_control/libusb_ddk_dynamic_library_wrapper.z.so" || { echo "FAIL: control lib"; exit 1; }

c++ -g -O1 -I"$HERE" "$HERE/harness.cpp" -o "$WORK/repro" -ldl -lpthread || { echo "FAIL: compile"; exit 1; }

if [ "${1:-trigger}" = "control" ]; then
    LD_LIBRARY_PATH="$WORK/lib_control" "$WORK/repro" > "$EVIDENCE/control.log" 2>&1
    echo "control_exit=$?" >> "$EVIDENCE/control.log"
    cat "$EVIDENCE/control.log"
else
    LD_LIBRARY_PATH="$WORK/lib_trigger" "$WORK/repro" > "$EVIDENCE/trigger.log" 2>&1
    echo "trigger_exit=$?" >> "$EVIDENCE/trigger.log"
    cat "$EVIDENCE/trigger.log"
fi
