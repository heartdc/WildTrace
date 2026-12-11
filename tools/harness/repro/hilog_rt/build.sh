#!/bin/bash
# Build a loadable libhilog from the tree's own sources.
#
# Why: out/x86_64_virt/hiviewdfx/hilog/libhilog.so is a stripped 220 KiB object
# that exports **zero** dynamic symbols, so every consumer that logs (all CJ FFI
# components go through cj_fn_invoker.cpp -> HiLog::Fatal) fails at relocation
# time. The sources are present, so the C++ wrapper (hilog.cpp) and the C entry
# points (hilog_printf.cpp) are compiled here into a replacement that the CJ FFI
# chain can actually resolve against.
#
# Scope: the logging API surface only. The service side (socket transport, param
# read, snapshot) is not rebuilt — calls that need it will report failure at
# runtime, which is acceptable for driving FFI entry points under test.
set -u
OH=${OH:-/home/beichen/oh}
SRC=$OH/base/hiviewdfx/hilog
OUT=$OH/out/x86_64_virt
SYS=$OUT/obj/third_party/musl
LLVM=$OH/prebuilts/clang/ohos/linux-x86_64/llvm
WORK=${WORK:-/home/beichen/wt_rt/hilog_rt}
mkdir -p "$WORK"

INC=""
for d in "$SRC/frameworks/include" "$SRC/frameworks/libhilog/include" \
         "$SRC/frameworks/libhilog" "$SRC/interfaces/native/innerkits/include" \
         "$SRC/frameworks/libhilog/ioctl/include" "$SRC/frameworks/libhilog/param/include" \
         "$SRC/frameworks/libhilog/socket/include" "$SRC/frameworks/libhilog/utils/include" \
         "$SRC/frameworks/libhilog/vsnprintf/include" \
         "$SRC/interfaces/sandbox_log/include"; do
    INC+=" -I$d"
done
INC+=" -I$OH/commonlibrary/c_utils/base/include"
INC+=" -I$OH/third_party/bounds_checking_function/include"
INC+=" -I$SYS/usr/include/x86_64-linux-ohos"
INC+=" -I$SYS/usr/include"

CXX="$LLVM/bin/clang++"
CC="$LLVM/bin/clang"
FLAGS="--target=x86_64-linux-ohos --sysroot=$SYS -fPIC -O1 -g -D__MUSL__ -Wno-c++11-narrowing"

OBJS=""
: > "$WORK/compile.log"
for f in "$SRC/frameworks/libhilog/hilog.cpp" \
         "$SRC/frameworks/libhilog/hilog_printf.cpp"; do
    o="$WORK/$(basename "${f%.cpp}").o"
    $CXX $FLAGS -std=c++17 $INC -c "$f" -o "$o" 2>> "$WORK/compile.log" \
        || { echo "FAILED: $f"; tail -15 "$WORK/compile.log"; exit 1; }
    OBJS+=" $o"
done
# vsnprintf_s_p.c 是 C，单独编
if [ -f "$SRC/frameworks/libhilog/vsnprintf/vsnprintf_s_p.c" ]; then
    $CC $FLAGS $INC -c "$SRC/frameworks/libhilog/vsnprintf/vsnprintf_s_p.c" \
        -o "$WORK/vsnprintf_s_p.o" 2>> "$WORK/compile.log" \
        && OBJS+=" $WORK/vsnprintf_s_p.o"
fi

$CXX $FLAGS -shared -o "$WORK/libhilog_rt.so" $OBJS \
    "$OUT/commonlibrary/c_utils/libutils.z.so" \
    -Wl,--unresolved-symbols=ignore-all || { echo "link failed"; exit 1; }

NM="$LLVM/bin/llvm-nm"
echo "built: $WORK/libhilog_rt.so"
echo "  exports: $($NM -D --defined-only "$WORK/libhilog_rt.so" 2>/dev/null | grep -c ' T ')"
echo "  HiLog symbols: $($NM -D --defined-only "$WORK/libhilog_rt.so" 2>/dev/null | grep -c 'HiLog')"
echo "  unresolved: $($NM -D -u "$WORK/libhilog_rt.so" 2>/dev/null | wc -l)"
