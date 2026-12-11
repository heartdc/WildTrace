#!/bin/bash
# Build and run one ffmpeg case PoC against the WildTrace ffmpeg build
# (build_all_cases.sh output: static libs, ASan instrumented).
#
#   ./run_case.sh <poc.c> control|trigger
#
# The static build is used deliberately: the shipped libohosffmpeg.z.so is
# configured without filters and most decoders, so those paths cannot be reached
# in it at all. Evidence tier for anything produced here is "rebuilt library".
set -u
OH=${OH:-/home/beichen/oh}
OUT=$OH/out/x86_64_virt
SYS=$OUT/obj/third_party/musl
LLVM=$OH/prebuilts/clang/ohos/linux-x86_64/llvm
FFSRC=${FFSRC:-/home/beichen/wt_rt/ffsrc}
WORK=${WORK:-/home/beichen/wt_rt/ffrun}
mkdir -p "$WORK"

POC=$1
MODE=${2:-control}
BIN="$WORK/$(basename "${POC%.c}")_$MODE"

INC="-I$FFSRC"
INC+=" -I$SYS/usr/include/x86_64-linux-ohos"

"$LLVM/bin/clang" --target=x86_64-linux-ohos --sysroot="$SYS" \
    -std=c11 -O1 -g -Wno-everything $INC \
    -fsanitize=address -fno-omit-frame-pointer \
    "$POC" -o "$BIN" \
    "$FFSRC/libavfilter/libavfilter.a" \
    "$FFSRC/libavformat/libavformat.a" \
    "$FFSRC/libavcodec/libavcodec.a" \
    "$FFSRC/libavutil/libavutil.a" \
    "$FFSRC/libswscale/libswscale.a" \
    "$OUT/obj/third_party/zlib/libz.a" \
    -lm -lpthread \
    > "$WORK/build.log" 2>&1
status=$?
if [[ $status -ne 0 ]]; then
    echo "build failed (exit=$status)"
    tail -8 "$WORK/build.log"
    exit 1
fi

LIBDIRS="$SYS/usr/lib/x86_64-linux-ohos:$LLVM/lib/x86_64-linux-ohos"
LIBDIRS+=":$LLVM/lib/clang/15.0.4/lib/x86_64-linux-ohos"
for d in $(find "$OUT" -type f -name "*.so" -not -path "*/lib.unstripped/*" -printf "%h\n" 2>/dev/null | sort -u); do
    LIBDIRS+=":$d"
done

cd "$WORK" || exit 1
export ASAN_OPTIONS=detect_leaks=0:abort_on_error=0
"$SYS/usr/lib/x86_64-linux-ohos/libc.so" --library-path "$LIBDIRS" "$BIN" "$MODE"
echo "run_exit=$?"
