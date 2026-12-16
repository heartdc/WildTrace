#!/bin/bash
# Build the common_event_service CJ parameter-parse object the tree does not ship.
#
# Why: the CJ FFI target for common_event_service is not produced by this tree's
# build. We compile OH's own parameter_parse.cpp with the tree's clang and musl
# sysroot, link it against the already-built libwant.z.so, and add a tiny
# C-linkage shim so poc.c can call OH's real SetDataParameters.
#
# Scope: rebuilt library (partial target) — parameter_parse.cpp unmodified,
# but not the shipped libcj_commonEvent_ffi.z.so.
set -u
OH=${OH:-/home/beichen/oh}
SRC=$OH/base/notification/common_event_service/interfaces/kits/cj/src
OUT=$OH/out/x86_64_virt
SYS=$OUT/obj/third_party/musl
LLVM=$OH/prebuilts/clang/ohos/linux-x86_64/llvm
WORK=${WORK:-/home/beichen/wt_rt/comevent}
HERE=/mnt/c/Users/lenovo/WorkBuddy/2026-08-31-16-30-31/WildTrace/tools/harness/repro/common_event_cj
CASE=/mnt/c/Users/lenovo/WorkBuddy/2026-08-31-16-30-31/WildTrace/cases/comevent_cj_setdataparameters_null_head
mkdir -p "$WORK"

INC=""
INC+=" -I$SRC"
INC+=" -I$OH/base/notification/common_event_service/interfaces/inner_api"
INC+=" -I$OH/base/notification/common_event_service/interfaces/kits/ndk/include"
INC+=" -I$OH/foundation/ability/ability_base/interfaces/kits/native/want/include"
INC+=" -I$OH/foundation/ability/ability_base/interfaces/kits/native/uri/include"
INC+=" -I$OH/foundation/ability/ability_base/interfaces/inner_api/base/include"
INC+=" -I$OH/foundation/communication/ipc/interfaces/innerkits/ipc_core/include"
INC+=" -I$OH/foundation/communication/ipc/interfaces/innerkits/ipc_single/include"
INC+=" -I$OH/foundation/arkui/napi/interfaces/inner_api/cjffi/cj_ffi"
INC+=" -I$OH/foundation/arkui/napi/interfaces/inner_api/cjffi/native"
INC+=" -I$OH/commonlibrary/c_utils/base/include"
INC+=" -I$OH/base/hiviewdfx/hilog/interfaces/native/innerkits/include"
INC+=" -I$OH/third_party/bounds_checking_function/include"
INC+=" -I$SYS/usr/include/x86_64-linux-ohos"
INC+=" -I$SYS/usr/include"
for d in $(find "$OH/base/notification/common_event_service" -type f -name "*.h" -not -path "*/test*" -printf "%h\n" 2>/dev/null | sort -u); do
    INC+=" -I$d"
done

CXX="$LLVM/bin/clang++"
FLAGS="--target=x86_64-linux-ohos --sysroot=$SYS -fPIC -std=c++17 -O1 -g -D__MUSL__"

echo "[1/3] compile parameter_parse.cpp (OH unmodified)"
$CXX $FLAGS -c "$SRC/parameter_parse.cpp" -o "$WORK/parse.o" $INC || exit 1

echo "[2/3] compile shim + link rebuilt library"
$CXX $FLAGS -c "$HERE/shim.cpp" -o "$WORK/shim.o" $INC || exit 1
$CXX $FLAGS -shared -o "$WORK/libce_parse_rt.so" "$WORK/parse.o" "$WORK/shim.o" \
    "$OUT/ability/ability_base/libwant.z.so" \
    "$OUT/commonlibrary/c_utils/libutils.z.so" \
    "$OUT/notification/common_event_service/libcesfwk_innerkits.z.so" \
    -Wl,--unresolved-symbols=ignore-all || exit 1

echo "[3/3] compile PoC client"
$CXX $FLAGS -o "$WORK/poc_comevent" "$CASE/poc.c" -ldl || exit 1
echo "done: $WORK/libce_parse_rt.so  $WORK/poc_comevent"
