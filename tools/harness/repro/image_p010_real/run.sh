#!/bin/bash
# Run the P010 client against the REAL libimage_native.z.so built in this tree.
#   ./run.sh          -> trigger + control logs under evidence/
set -u
OH=/home/beichen/oh
OUT=$OH/out/x86_64_virt
SYS=$OUT/obj/third_party/musl
LLVM=$OH/prebuilts/clang/ohos/linux-x86_64/llvm
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=${WORK:-/home/beichen/wt_rt/image_p010_real}
EVIDENCE=${EVIDENCE:-$HERE/evidence}
mkdir -p "$WORK" "$EVIDENCE"

CXX="$LLVM/bin/clang++"
FLAGS="--target=x86_64-linux-ohos --sysroot=$SYS -O1 -g -D__MUSL__"
INC="-I$OH/foundation/multimedia/image_framework/interfaces/innerkits/include"
INC+=" -I$OH/foundation/multimedia/image_framework/frameworks/innerkitsimpl/converter/include"
INC+=" -I$OH/foundation/graphic/graphic_2d/utils/color_manager/export"

echo "[1/2] compile client"
$CXX $FLAGS $INC -o "$WORK/poc_image_p010" "$HERE/client.cpp" -ldl || exit 1

LIBDIRS="$WORK:$SYS/usr/lib/x86_64-linux-ohos:$LLVM/lib/x86_64-linux-ohos"
LIBDIRS+=":$LLVM/lib/clang/15.0.4/lib/x86_64-linux-ohos"
for d in $(find "$OUT" -type f -name "*.so" -not -path "*/lib.unstripped/*" -printf "%h\n" 2>/dev/null | sort -u); do
    LIBDIRS+=":$d"
done

LIB="$OUT/multimedia/image_framework/libimage_native.z.so"
echo "[2/2] run trigger/control"
cd "$WORK" || exit 1
"$SYS/usr/lib/x86_64-linux-ohos/libc.so" --library-path "$LIBDIRS" \
    "$WORK/poc_image_p010" "$LIB" trigger > "$EVIDENCE/trigger.log" 2>&1
echo "trigger_exit=$?" >> "$EVIDENCE/trigger.log"
"$SYS/usr/lib/x86_64-linux-ohos/libc.so" --library-path "$LIBDIRS" \
    "$WORK/poc_image_p010" "$LIB" control > "$EVIDENCE/control.log" 2>&1
echo "control_exit=$?" >> "$EVIDENCE/control.log"
tail -4 "$EVIDENCE/trigger.log"
echo ---
tail -4 "$EVIDENCE/control.log"
