#!/bin/bash
set -u
OH=/home/beichen/oh
OUT=$OH/out/x86_64_virt
SYS=$OUT/obj/third_party/musl
LLVM=$OH/prebuilts/clang/ohos/linux-x86_64/llvm
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=${WORK:-/home/beichen/wt_rt/image_convert_dest_mismatch_p010}
EVIDENCE=${EVIDENCE:-$HERE/evidence}
mkdir -p "$WORK" "$EVIDENCE"
CXX="$LLVM/bin/clang++"
FLAGS="--target=x86_64-linux-ohos --sysroot=$SYS -O1 -g -D__MUSL__"
$CXX $FLAGS -o "$WORK/poc_imgconvert_p010" "$HERE/client.cpp" -ldl || exit 1
LIBDIRS="$WORK:$SYS/usr/lib/x86_64-linux-ohos:$LLVM/lib/x86_64-linux-ohos"
LIBDIRS+=":$LLVM/lib/clang/15.0.4/lib/x86_64-linux-ohos"
for d in $(find "$OUT" -type f -name "*.so" -not -path "*/lib.unstripped/*" -printf "%h\n" 2>/dev/null | sort -u); do
    LIBDIRS+=":$d"
done
LIB="$OUT/multimedia/image_framework/libimage_native.z.so"
cd "$WORK" || exit 1
"$SYS/usr/lib/x86_64-linux-ohos/libc.so" --library-path "$LIBDIRS" \
    "$WORK/poc_imgconvert_p010" "$LIB" trigger > "$EVIDENCE/trigger.log" 2>&1
echo "trigger_exit=$?" >> "$EVIDENCE/trigger.log"
"$SYS/usr/lib/x86_64-linux-ohos/libc.so" --library-path "$LIBDIRS" \
    "$WORK/poc_imgconvert_p010" "$LIB" control > "$EVIDENCE/control.log" 2>&1
echo "control_exit=$?" >> "$EVIDENCE/control.log"
echo "=== trigger"; grep -v "HiLogAdapter_init" "$EVIDENCE/trigger.log" | tail -8
echo "=== control"; grep -v "HiLogAdapter_init" "$EVIDENCE/control.log" | tail -8
