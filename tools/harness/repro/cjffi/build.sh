#!/bin/bash
# Build the CJ FFI base library (cj_bind_ffi) the tree does not ship.
#
# Why this matters: every cj_*_ffi component links against cj_bind_ffi for
# FFIData / CJLambda / ffi_remote_data. That library has no product in this
# tree's x86_64_virt build, so rebuilding any single FFI component leaves those
# symbols unresolved — and with a partial-target .so that shows up as a crash
# inside dlopen, before any code under test runs. Building this base library
# first makes the per-component rebuilds actually loadable.
#
# Sources (BUILD.gn:385-405): cj_fn_invoker.cpp, ffi_remote_data.cpp,
# cj_common_ffi.cpp, cj_data_ffi.cpp.
set -u
OH=${OH:-/home/beichen/oh}
SRC=$OH/foundation/arkui/napi
OUT=$OH/out/x86_64_virt
SYS=$OUT/obj/third_party/musl
LLVM=$OH/prebuilts/clang/ohos/linux-x86_64/llvm
WORK=${WORK:-/home/beichen/wt_rt/cjffi}
mkdir -p "$WORK"

INC="-I$SRC/interfaces/inner_api/cjffi"
INC+=" -I$SRC/interfaces/inner_api/cjffi/cj_ffi"
INC+=" -I$SRC/interfaces/inner_api/cjffi/native"
INC+=" -I$OH/commonlibrary/c_utils/base/include"
INC+=" -I$OH/base/hiviewdfx/hilog/interfaces/native/innerkits/include"
INC+=" -I$OH/base/hiviewdfx/hilog/frameworks/include"
INC+=" -I$OH/base/hiviewdfx/hilog/frameworks/libhilog"
INC+=" -I$OH/third_party/bounds_checking_function/include"
INC+=" -I$SYS/usr/include/x86_64-linux-ohos"
INC+=" -I$SYS/usr/include"

CXX="$LLVM/bin/clang++"
FLAGS="--target=x86_64-linux-ohos --sysroot=$SYS -fPIC -std=c++17 -O1 -g -D__MUSL__ -fno-rtti"

OBJS=""
# hilog 符号由 tools/harness/repro/hilog_rt 单独构建的 libhilog_rt.so 提供，
# 不再把 hilog.cpp 编进本库（避免重复定义）。
for f in \
         interfaces/inner_api/cjffi/native/cj_fn_invoker.cpp \
         interfaces/inner_api/cjffi/native/ffi_remote_data.cpp \
         interfaces/inner_api/cjffi/cj_ffi/cj_common_ffi.cpp \
         interfaces/inner_api/cjffi/cj_ffi/cj_data_ffi.cpp; do
    o="$WORK/$(basename "${f%.cpp}").o"
    src="$SRC/$f"
    case "$f" in ../../../*) src="$OH/${f#../../../}" ;; esac
    $CXX $FLAGS $INC -c "$src" -o "$o" 2>> "$WORK/compile.log" \
        || { echo "FAILED: $f"; tail -12 "$WORK/compile.log"; exit 1; }
    OBJS+=" $o"
done

$CXX $FLAGS -shared -o "$WORK/libcj_bind_ffi_rt.so" $OBJS \
    "$OUT/commonlibrary/c_utils/libutils.z.so" \
    "$OUT/hiviewdfx/hilog/libhilog.so" \
    -Wl,--unresolved-symbols=ignore-all || { echo "link failed"; exit 1; }

echo "built: $WORK/libcj_bind_ffi_rt.so"
"$LLVM/bin/llvm-nm" -D --defined-only "$WORK/libcj_bind_ffi_rt.so" 2>/dev/null \
    | grep -c " T " | sed 's/^/  exported symbols: /'
"$LLVM/bin/llvm-nm" -D -u "$WORK/libcj_bind_ffi_rt.so" 2>/dev/null | wc -l \
    | sed 's/^/  unresolved: /'
