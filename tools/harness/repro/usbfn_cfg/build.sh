#!/bin/bash
# Build and run the usbfn_cfg_mgr UsbFnCfgMgrRegisterProp null-deref reproduction.
#
# What is OpenHarmony code (verbatim):
#   - extracted.inc : 5 functions copied as-is from
#                     drivers/peripheral/usb/ddk/device/src/usbfn_cfg_mgr.c
#                     (IsPropRegisted L965, IsDevDescProp L1022, UsbfnCfgMgrFindPropMgr
#                      L1225, UsbFnCfgMgrCheckRegist L1241, UsbFnCfgMgrRegisterProp L1264)
#   - shim.h        : DListHead + DListHeadInit/DListIsEmpty/DListInsertTail/
#                     DLIST_FOR_EACH_ENTRY_SAFE copied from hdf_core hdf_dlist.h
# Everything else (HDF_LOGE, UsbFnMemCalloc, snprintf_s) is a test double.
#
#   ./build.sh            trigger: name="myProp" -> isRegist=0 -> calloc branch ->
#                                   fnCfgPropMgr (caller's, still NULL) dereferenced -> SEGV
#   ./build.sh control    name=NULL -> early guard returns HDF_FAILURE, exit 0
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=${WORK:-/home/beichen/wt_rt/usbfn_cfg}
EVIDENCE=${EVIDENCE:-$HERE/evidence}
mkdir -p "$WORK" "$EVIDENCE"

cc -g -O1 -fsanitize=address -fno-omit-frame-pointer -I"$HERE" \
    "$HERE/harness.c" -o "$WORK/repro" || { echo "FAIL: compile"; exit 1; }

if [ "${1:-trigger}" = "control" ]; then
    "$WORK/repro" control > "$EVIDENCE/control.log" 2>&1
    echo "control_exit=$?" >> "$EVIDENCE/control.log"
    tail -2 "$EVIDENCE/control.log"
else
    "$WORK/repro" > "$EVIDENCE/trigger.log" 2>&1
    echo "trigger_exit=$?" >> "$EVIDENCE/trigger.log"
    grep -m1 -E "ERROR: AddressSanitizer" "$EVIDENCE/trigger.log" || true
fi
