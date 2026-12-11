#!/bin/bash
# Bisect the load-time crash: which object makes libcj_hiappevent_ffi_rt.so blow
# up inside dlopen? Builds a few variants and probes each one.
set -u
OH=/home/beichen/oh
SRC=$OH/base/hiviewdfx/hiappevent
OUT=$OH/out/x86_64_virt
SYS=$OUT/obj/third_party/musl
LLVM=$OH/prebuilts/clang/ohos/linux-x86_64/llvm
WORK=/home/beichen/wt_rt/hiappevent_rt
CASE=/mnt/c/Users/lenovo/WorkBuddy/2026-08-31-16-30-31/WildTrace/tools/harness/repro/hiappevent_cj
CXX="$LLVM/bin/clang++"
FLAGS="--target=x86_64-linux-ohos --sysroot=$SYS -fPIC -std=c++17 -O1 -g -D__MUSL__ -fno-rtti"
LIBS="$WORK/../cjffi/libcj_bind_ffi_rt.so $OUT/hiviewdfx/hilog/libhilog.so $OUT/hiviewdfx/hiappevent/libhiappevent_base.z.so $OUT/commonlibrary/c_utils/libutils.z.so"

INC="-I$SRC/frameworks/cj/ffi/include -I$SRC/frameworks/cj/ffi/src"
INC+=" -I$SRC/interfaces/native/innerkits/include -I$SRC/interfaces/native/innerkits/include/hiappevent"
for d in $(find "$SRC/frameworks/native" "$SRC/interfaces/native" -type d -name include -not -path "*/test*" 2>/dev/null); do
    INC+=" -I$d"
done
INC+=" -I$OH/foundation/arkui/napi/interfaces/inner_api/cjffi/native"
INC+=" -I$OH/foundation/arkui/napi/interfaces/inner_api/cjffi"
INC+=" -I$OH/commonlibrary/c_utils/base/include"
INC+=" -I$OH/base/hiviewdfx/hilog/interfaces/native/innerkits/include"
INC+=" -I$OH/third_party/bounds_checking_function/include"
INC+=" -I$OH/third_party/json/single_include"
INC+=" -I$SYS/usr/include/x86_64-linux-ohos"
INC+=" -I$SYS/usr/include"

build_variant() {
    local name=$1; shift
    local objs=""
    for src in "$@"; do
        $CXX $FLAGS $INC -c "$SRC/frameworks/cj/ffi/src/$src.cpp" -o "$WORK/$src.bisect.o" 2>/dev/null || { echo "  compile failed: $src"; return 1; }
        objs+=" $WORK/$src.bisect.o"
    done
    $CXX $FLAGS -shared -o "$WORK/$name.so" $objs $LIBS -Wl,--unresolved-symbols=ignore-all 2>/dev/null || { echo "  link failed"; return 1; }
    return 0
}

probe() {
    local lib=$1
    local out
    out=$(bash "$CASE/probe_load.sh" x "$lib" 2>&1 | grep -E "after dlopen|Segmentation" | tail -1)
    echo "  -> $out"
}

probe_raw() {
    local lib=$1
    local out
    out=$(bash "$CASE/probe_load.sh" x "$lib" 2>&1 | grep -E "after dlopen|Segmentation" | tail -1)
    echo "  -> $out"
}

# D: 只 ffi，不依赖 cjffi（全 ignore-all），用于隔离 cjffi 链
# E: 与 hiappevent 无关的空 TU，只把 libhiappevent_base 挂成 NEEDED
# H: 同源文件，但按树里的常见口径关异常
# I: 改 sysv 哈希（musl 老版本对 GNU hash 处理有坑）
echo "J: ffi + 仅 libhiappevent_base"
if $CXX $FLAGS -shared -o "$WORK/J.so" "$WORK/hiappevent_ffi.bisect.o" \
       "$OUT/hiviewdfx/hiappevent/libhiappevent_base.z.so" \
       -Wl,--unresolved-symbols=ignore-all 2>/dev/null; then
    probe_raw "$WORK/J.so"
fi

echo "K: ffi + 仅 libutils"
if $CXX $FLAGS -shared -o "$WORK/K.so" "$WORK/hiappevent_ffi.bisect.o" \
       "$OUT/commonlibrary/c_utils/libutils.z.so" \
       -Wl,--unresolved-symbols=ignore-all 2>/dev/null; then
    probe_raw "$WORK/K.so"
fi

echo "I: ffi + --hash-style=sysv"
if $CXX $FLAGS -shared -Wl,--hash-style=sysv -o "$WORK/I.so" "$WORK/hiappevent_ffi.bisect.o" \
       "$OUT/hiviewdfx/hilog/libhilog.so" \
       "$OUT/hiviewdfx/hiappevent/libhiappevent_base.z.so" \
       -Wl,--unresolved-symbols=ignore-all 2>/dev/null; then
    probe_raw "$WORK/I.so"
fi

echo "H: ffi -fno-exceptions"
if $CXX $FLAGS -fno-exceptions $INC -c "$SRC/frameworks/cj/ffi/src/hiappevent_ffi.cpp" -o "$WORK/hae_noexc.o" 2>/dev/null \
   && $CXX $FLAGS -fno-exceptions -shared -o "$WORK/H.so" "$WORK/hae_noexc.o" \
        "$OUT/hiviewdfx/hilog/libhilog.so" \
        "$OUT/hiviewdfx/hiappevent/libhiappevent_base.z.so" \
        -Wl,--unresolved-symbols=ignore-all 2>/dev/null; then
    probe_raw "$WORK/H.so"
fi

echo "E: 空 TU + libhiappevent_base"
if $CXX $FLAGS -shared -o "$WORK/E.so" "$CASE/marker.cpp" \
       "$OUT/hiviewdfx/hiappevent/libhiappevent_base.z.so" 2>/dev/null; then
    probe_raw "$WORK/E.so"
fi

# F: 空 TU + libhilog
echo "F: 空 TU + libhilog"
if $CXX $FLAGS -shared -o "$WORK/F.so" "$CASE/marker.cpp" \
       "$OUT/hiviewdfx/hilog/libhilog.so" 2>/dev/null; then
    probe_raw "$WORK/F.so"
fi

echo "D: ffi 单独（无 cjffi 依赖）"
if $CXX $FLAGS -shared -o "$WORK/D.so" "$WORK/hiappevent_ffi.bisect.o" \
       "$OUT/hiviewdfx/hilog/libhilog.so" \
       "$OUT/hiviewdfx/hiappevent/libhiappevent_base.z.so" \
       -Wl,--unresolved-symbols=ignore-all 2>/dev/null; then
    probe_raw "$WORK/D.so"
fi

echo "A: 只 ffi"
build_variant A hiappevent_ffi && probe "$WORK/A.so"
echo "B: ffi + impl"
build_variant B hiappevent_ffi hiappevent_impl && probe "$WORK/B.so"
echo "C: ffi + error"
build_variant C hiappevent_ffi error && probe "$WORK/C.so"
