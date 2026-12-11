#!/bin/bash
# Build the WebView CJ FFI entry points the tree does not ship.
#
# Same recipe as hiappevent_cj, which took three separate problems to get right:
#   1. -fno-rtti to match c_utils (otherwise _ZTIN4OHOS7RefBaseE is required and
#      the tree never emits it);
#   2. no -fvisibility=hidden, or CJFFIFnInvoker::GetInstance gets hidden and the
#      library fails to load;
#   3. every symbol must resolve — musl's dlopen reads past its hash table when a
#      lookup fails, which presents as "crash inside dlopen with a corrupt stack".
#
# Scope: the geolocation entry points only (geolocation_permission_ffi.cpp and
# its impl). The NWeb engine is not built in this product, so the engine-side
# calls cannot resolve; those symbols are left for a stub shim (see stubs.c).
# The defect under test fires at `std::string(origin)`, i.e. before any engine
# call is reached, so the shim is never executed on the trigger path.
set -u
OH=${OH:-/home/beichen/oh}
SRC=$OH/base/web/webview
OUT=$OH/out/x86_64_virt
SYS=$OUT/obj/third_party/musl
LLVM=$OH/prebuilts/clang/ohos/linux-x86_64/llvm
WORK=${WORK:-/home/beichen/wt_rt/webview_rt}
CASE=${CASE:-/mnt/c/Users/lenovo/WorkBuddy/2026-08-31-16-30-31/WildTrace/cases/webview_cj_ffi_null_cstr}
mkdir -p "$WORK"

INC="-I$SRC/interfaces/kits/cj/include"
INC+=" -I$SRC/interfaces/kits/cj/src"
INC+=" -I$SRC/interfaces/kits/ndk/include"
INC+=" -I$OH/foundation/arkui/napi/interfaces/inner_api/cjffi/native"
INC+=" -I$OH/foundation/arkui/napi/interfaces/inner_api/cjffi"
INC+=" -I$OH/foundation/arkui/napi/interfaces/inner_api/cjffi/cj_ffi"
INC+=" -I$OH/commonlibrary/c_utils/base/include"
INC+=" -I$OH/base/hiviewdfx/hilog/interfaces/native/innerkits/include"
INC+=" -I$OH/third_party/bounds_checking_function/include"
INC+=" -I$SYS/usr/include/x86_64-linux-ohos"
INC+=" -I$SYS/usr/include"
# nweb_helper.h 还引用了 ability_runtime 的 appkit 头
for d in $(find "$OH/foundation/ability/ability_runtime/interfaces/kits/native/appkit" -type f -name "*.h" -printf "%h\n" 2>/dev/null | sort -u); do
    INC+=" -I$d"
done

# nweb.h 直接以裸文件名被 include，其所在目录要单列
INC+=" -I$SRC/ohos_interface/include/ohos_nweb"

# webview 自己的头分散在若干子目录
# webview 的头文件散落在大量子目录里，逐个猜 include 目录不现实：
# 把组件内所有含 .h 的目录都加进来（排除 test/mock）。
for d in $(find "$SRC" -type f -name "*.h" -not -path "*/test*" -not -path "*/mock*" -printf "%h\n" 2>/dev/null | sort -u); do
    INC+=" -I$d"
done

CXX="$LLVM/bin/clang++"
FLAGS="--target=x86_64-linux-ohos --sysroot=$SYS -fPIC -std=c++17 -O1 -g -D__MUSL__ -fno-rtti -Wno-c++11-narrowing"

: > "$WORK/compile.log"
OBJS=""
for f in geolocation_permission_ffi geolocation_permission; do
    $CXX $FLAGS $INC -c "$SRC/interfaces/kits/cj/src/$f.cpp" -o "$WORK/$f.o" 2>> "$WORK/compile.log" \
        || { echo "FAILED: $f"; tail -15 "$WORK/compile.log"; exit 1; }
    OBJS+=" $WORK/$f.o"
done

echo "[stub]"
$CXX $FLAGS $INC -c "$CASE/../../tools/harness/repro/webview_cj/stubs.c" -o "$WORK/stubs.o" 2>/dev/null \
  || $CXX $FLAGS -c "/mnt/c/Users/lenovo/WorkBuddy/2026-08-31-16-30-31/WildTrace/tools/harness/repro/webview_cj/stubs.c" -o "$WORK/stubs.o" \
  || { echo "stub compile failed"; exit 1; }

echo "[link]"
$CXX $FLAGS -shared -o "$WORK/libcj_webview_ffi_rt.so" $OBJS \
    /home/beichen/wt_rt/cjffi/libcj_bind_ffi_rt.so \
    "$OUT/hiviewdfx/hilog/libhilog.so" \
    "$OUT/commonlibrary/c_utils/libutils.z.so" \
    "$WORK/stubs.o" \
    -Wl,--unresolved-symbols=ignore-all 2>> "$WORK/compile.log" \
    || { echo "link failed"; tail -12 "$WORK/compile.log"; exit 1; }

echo "[poc]"
$CXX $FLAGS -o "$WORK/poc_webview" "$CASE/poc.c" -ldl 2>/dev/null \
  || { echo "poc build failed"; exit 1; }

NM="$LLVM/bin/llvm-nm"
echo "built: $WORK/libcj_webview_ffi_rt.so"
echo "  exports: $($NM -D --defined-only "$WORK/libcj_webview_ffi_rt.so" 2>/dev/null | grep -c ' T ')"
