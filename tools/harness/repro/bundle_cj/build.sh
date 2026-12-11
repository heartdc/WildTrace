#!/bin/bash
# Try to build the bundle_framework CJ FFI entry points (same recipe as
# webview_cj / hiappevent_cj). First pass: compile only, then report how many
# symbols would need stubbing — if the list is long, this component is not worth
# the effort given the defect class is already proven twice.
set -u
OH=/home/beichen/oh
SRC=$OH/foundation/bundlemanager/bundle_framework
OUT=$OH/out/x86_64_virt
SYS=$OUT/obj/third_party/musl
LLVM=$OH/prebuilts/clang/ohos/linux-x86_64/llvm
WORK=${WORK:-/home/beichen/wt_rt/bundle_rt}
mkdir -p "$WORK"

INC="-I$SRC/interfaces/kits/cj/include -I$SRC/interfaces/kits/cj/src"
INC+=" -I$OH/foundation/arkui/napi/interfaces/inner_api/cjffi/native"
INC+=" -I$OH/foundation/arkui/napi/interfaces/inner_api/cjffi"
INC+=" -I$OH/foundation/arkui/napi/interfaces/inner_api/cjffi/cj_ffi"
INC+=" -I$OH/commonlibrary/c_utils/base/include"
INC+=" -I$OH/base/hiviewdfx/hilog/interfaces/native/innerkits/include"
INC+=" -I$OH/third_party/bounds_checking_function/include"
INC+=" -I$OH/third_party/json/single_include"
INC+=" -I$OH/third_party/json/include"
INC+=" -I$SYS/usr/include/x86_64-linux-ohos"
INC+=" -I$SYS/usr/include"
# bundle 的头会引到 ability_base / ability_runtime 的 want、context 等
for d in $(find "$SRC" "$OH/foundation/ability/ability_base/interfaces" "$OH/foundation/ability/ability_runtime/interfaces" \
               -type f -name "*.h" -not -path "*/test*" -not -path "*/mock*" -printf "%h\n" 2>/dev/null | sort -u); do
    INC+=" -I$d"
done

CXX="$LLVM/bin/clang++"
FLAGS="--target=x86_64-linux-ohos --sysroot=$SYS -fPIC -std=c++17 -O1 -g -D__MUSL__ -fno-rtti -Wno-c++11-narrowing"

: > "$WORK/compile.log"
$CXX $FLAGS $INC -c "$SRC/interfaces/kits/cj/src/bundle_manager_ffi.cpp" -o "$WORK/ffi.o" 2>> "$WORK/compile.log" \
    || { echo "COMPILE FAILED"; tail -12 "$WORK/compile.log"; exit 1; }
echo "compile ok"

$CXX $FLAGS -shared -o "$WORK/libcj_bundle_ffi_rt.so" "$WORK/ffi.o" \
    /home/beichen/wt_rt/cjffi/libcj_bind_ffi_rt.so \
    "$OUT/hiviewdfx/hilog/libhilog.so" \
    "$OUT/commonlibrary/c_utils/libutils.z.so" \
    -Wl,--unresolved-symbols=ignore-all 2>/dev/null || { echo "link failed"; exit 1; }

echo "undefined (non-libc/libc++):"
readelf --dyn-syms -W "$WORK/libcj_bundle_ffi_rt.so" 2>/dev/null \
    | grep " UND " | awk '{print $8}' \
    | grep -vE "^(strlen|memcpy|memmove|malloc|free|__cxa_|_Unwind_|_Znwm|_ZdlPv|_ZTV|__gxx_|_ZNSt|_ZNSt3__h|_ZNSt12|_ZNSt11|__register_frame|__deregister_frame|__at_fini|_ZSt)" \
    | sort -u | head -25
echo "---- 总数 ----"
readelf --dyn-syms -W "$WORK/libcj_bundle_ffi_rt.so" 2>/dev/null | grep -c " UND "
