#!/bin/bash
# Build the i18n CJ FFI library the tree does not ship.
#
# Why: cj_i18n_ffi is declared in interfaces/cj/BUILD.gn and referenced from
# bundle.json, but the component is absent from this product's parts list and
# `build.sh` cannot regenerate out/x86_64_virt (its SDK step fails on ndk.gni,
# pre-existing in this tree). So the library is compiled here against the same
# clang and the same musl sysroot, exactly the approach used for networkslice.
#
# Scope, stated plainly: this builds interfaces/cj/src/i18n_ffi.cpp — the file
# that exports FfiOHOSIsRTL and its siblings — and links it against the already
# built libintl_util.z.so. It is NOT the full cj_i18n_ffi target (that one also
# compiles calendar/entity/index/phone_format/normalizer/timezone and pulls in
# napi, ces, protobuf). Evidence tier is therefore "rebuilt library (partial
# target)", never "real library".
#
#   ./build.sh            -> $WORK/libcj_i18n_ffi_rt.so + $WORK/poc_i18n
set -u
OH=${OH:-/home/beichen/oh}
SRC=$OH/base/global/i18n
OUT=$OH/out/x86_64_virt
SYS=$OUT/obj/third_party/musl
LLVM=$OH/prebuilts/clang/ohos/linux-x86_64/llvm
WORK=${WORK:-/home/beichen/wt_rt/i18n_rt}
CASE=${CASE:-/mnt/c/Users/lenovo/WorkBuddy/2026-08-31-16-30-31/WildTrace/cases/i18n_cj_ffi_null_cstr}
mkdir -p "$WORK"

INC="-I$SRC/interfaces/cj/include"
INC+=" -I$SRC/frameworks/intl/include"
INC+=" -I$SRC/frameworks/zone/include"
INC+=" -I$OH/commonlibrary/c_utils/base/include"
INC+=" -I$OH/base/hiviewdfx/hilog/interfaces/native/innerkits/include"
INC+=" -I$OH/third_party/bounds_checking_function/include"
INC+=" -I$SYS/usr/include/x86_64-linux-ohos"
INC+=" -I$SYS/usr/include"

CXX="$LLVM/bin/clang++"
FLAGS="--target=x86_64-linux-ohos --sysroot=$SYS -fPIC -std=c++17 -O1 -g -D__MUSL__"

echo "[1/3] 编译 i18n_ffi.cpp"
$CXX $FLAGS $INC -c "$SRC/interfaces/cj/src/i18n_ffi.cpp" -o "$WORK/i18n_ffi.o" || exit 1

echo "[2/3] 链接 libcj_i18n_ffi_rt.so"
# .z.so 命名带中缀，-l 解析不到，按全路径链接
LIBS="$OUT/global/i18n/libintl_util.z.so"
LIBS+=" $OUT/commonlibrary/c_utils/libutils.z.so"
$CXX $FLAGS -shared -o "$WORK/libcj_i18n_ffi_rt.so" "$WORK/i18n_ffi.o" $LIBS || exit 1
echo "  exports: $($LLVM/bin/llvm-nm -D --defined-only "$WORK/libcj_i18n_ffi_rt.so" 2>/dev/null | grep -c ' T ')"

echo "[3/3] 编译 PoC 客户端"
$CXX $FLAGS -o "$WORK/poc_i18n" "$CASE/poc.c" -ldl || exit 1
echo "done: $WORK/libcj_i18n_ffi_rt.so  $WORK/poc_i18n"
