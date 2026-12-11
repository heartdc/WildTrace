#!/bin/bash
# Build the hiappevent CJ FFI library the tree does not ship.
#
# Same situation as cj_i18n_ffi: the target exists in BUILD.gn but this product
# never builds it (out/ has only .d files for it), so the null-head defect in
# AddParams2EventPack cannot be reached from a shipped library. The core
# libraries it needs (libhiappevent_base.z.so, libhiappevent_innerapi.z.so) ARE
# built, so the TU is compiled here against the tree's clang and musl sysroot.
#
# Scope: frameworks/cj/ffi/src/hiappevent_ffi.cpp only. napi's cj_bind_ffi is
# not built in this tree either, so the shared object is linked with
# --unresolved-symbols=ignore-all; the symbols that stay unresolved belong to
# paths this PoC never enters (FFIData lookups in the helper functions).
# Evidence tier is "rebuilt library (partial target)".
set -u
OH=${OH:-/home/beichen/oh}
SRC=$OH/base/hiviewdfx/hiappevent
OUT=$OH/out/x86_64_virt
SYS=$OUT/obj/third_party/musl
LLVM=$OH/prebuilts/clang/ohos/linux-x86_64/llvm
WORK=${WORK:-/home/beichen/wt_rt/hiappevent_rt}
CASE=${CASE:-/mnt/c/Users/lenovo/WorkBuddy/2026-08-31-16-30-31/WildTrace/cases/hiappevent_cj_params_null_head}
mkdir -p "$WORK"

INC="-I$SRC/frameworks/cj/ffi/include"
INC+=" -I$SRC/frameworks/cj/ffi/src"
INC+=" -I$SRC/interfaces/native/innerkits/include"
INC+=" -I$SRC/interfaces/native/innerkits/include/hiappevent"
# 该组件的头文件分散在 libhiappevent 各子模块下，逐个组件 include 目录补进来，
# 不整树扫（会把 mock 和同名头拉进来）
for d in $(find "$SRC/frameworks/native" "$SRC/interfaces/native" -type d -name include \
               -not -path "*/test*" 2>/dev/null); do
    INC+=" -I$d"
done
INC+=" -I$SRC/frameworks/native/libhiappevent"
INC+=" -I$OH/foundation/arkui/napi/interfaces/inner_api/cjffi/native"
INC+=" -I$OH/foundation/arkui/napi/interfaces/inner_api/cjffi"
INC+=" -I$OH/commonlibrary/c_utils/base/include"
INC+=" -I$OH/base/hiviewdfx/hilog/interfaces/native/innerkits/include"
INC+=" -I$OH/third_party/bounds_checking_function/include"
INC+=" -I$OH/third_party/json/single_include"
INC+=" -I$OH/third_party/json/include"
# jsoncpp 在 third_party 下只有 tar 包，源码解到 WORK 同级的 jsoncpp/ 里
INC+=" -I/home/beichen/wt_rt/jsoncpp/include"
INC+=" -I$SYS/usr/include/x86_64-linux-ohos"
INC+=" -I$SYS/usr/include"

CXX="$LLVM/bin/clang++"
FLAGS="--target=x86_64-linux-ohos --sysroot=$SYS -fPIC -std=c++17 -O1 -g -D__MUSL__ -fno-rtti"

# 整目录编译：HiAppEventImpl / AppEventVerifyFacade 等符号就在同目录的其它 .cpp 里，
# 只编 hiappevent_ffi.cpp 会留下未解析符号，控制组也会崩，证据就不干净了。
# hiappevent_mock.cpp 是测试替身，排除。
echo "[1/3] 编译 frameworks/cj/ffi/src/*.cpp"
OBJS=""
# 全部源文件都要编进来：任一符号在 libhiappevent_base 里查不到，musl 的
# dlopen 在哈希表里查找失败时会越界读而崩（见 bisect.sh 的 J/K 对照）。
for f in hiappevent_ffi hiappevent_impl appevent_watcher_impl appevent_packageholder_impl error; do
    f="$SRC/frameworks/cj/ffi/src/$f.cpp"
    o="$WORK/$(basename "${f%.cpp}").o"
    $CXX $FLAGS $INC -c "$f" -o "$o" 2>> "$WORK/compile.log" || { echo "FAILED: $f"; tail -15 "$WORK/compile.log"; exit 1; }
    OBJS+=" $o"
done
echo "  objects: $(echo $OBJS | wc -w)"

echo "[2/3] 链接 libcj_hiappevent_ffi_rt.so"
LIBS="/home/beichen/wt_rt/cjffi/libcj_bind_ffi_rt.so"
LIBS+=" $OUT/hiviewdfx/hilog/libhilog.so"
LIBS+=" $OUT/hiviewdfx/hiappevent/libhiappevent_base.z.so"
LIBS+=" $OUT/hiviewdfx/hiappevent/libhiappevent_innerapi.z.so"
LIBS+=" $OUT/commonlibrary/c_utils/libutils.z.so"
$CXX $FLAGS -shared -o "$WORK/libcj_hiappevent_ffi_rt.so" $OBJS $LIBS \
    -Wl,--unresolved-symbols=ignore-all || { echo "link failed"; exit 1; }
echo "  exports: $($LLVM/bin/llvm-nm -D --defined-only "$WORK/libcj_hiappevent_ffi_rt.so" 2>/dev/null | grep -c ' T ')"

echo "[3/3] 编译 PoC 客户端"
$CXX $FLAGS -o "$WORK/poc_hiappevent" "$CASE/poc.c" -ldl || exit 1
echo "done: $WORK/libcj_hiappevent_ffi_rt.so  $WORK/poc_hiappevent"
