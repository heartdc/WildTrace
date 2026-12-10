#!/bin/bash
# Build a client against the built libohosffmpeg.z.so and run it on the musl loader.
set -u
OH=/home/beichen/oh
OUT=$OH/out/x86_64_virt
SYS=$OUT/obj/third_party/musl
LLVM=$OH/prebuilts/clang/ohos/linux-x86_64/llvm
FF=$OUT/thirdparty/ffmpeg
WORK=/home/beichen/wt_rt/ffmpeg
mkdir -p "$WORK"

INC="-I$OH/third_party/ffmpeg"
INC+=" -I$SYS/usr/include/x86_64-linux-ohos"

LIBDIRS="$SYS/usr/lib/x86_64-linux-ohos:$LLVM/lib/x86_64-linux-ohos"
LIBDIRS+=":$LLVM/lib/clang/15.0.4/lib/x86_64-linux-ohos:$FF"
for d in $(find "$OUT" -type f -name "*.so" -not -path "*/lib.unstripped/*" -printf "%h\n" 2>/dev/null | sort -u); do
    LIBDIRS+=":$d"
done

BIN="$WORK/$(basename "${1%.c}")"
"$LLVM/bin/clang" --target=x86_64-linux-ohos --sysroot="$SYS" \
    -std=c11 -O1 -g -Wno-everything $INC \
    "$1" -o "$BIN" \
    -L"$SYS/usr/lib/x86_64-linux-ohos" "$FF/libohosffmpeg.z.so" \
    > "$WORK/build.log" 2>&1
status=$?
echo "build exit=$status"
head -6 "$WORK/build.log"
if [[ $status -eq 0 && -f "$BIN" ]]; then
    shift || true
    cd "$WORK" || exit 1
    "$SYS/usr/lib/x86_64-linux-ohos/libc.so" --library-path "$LIBDIRS" "$BIN" "$@"
    echo "run exit=$?"
fi
