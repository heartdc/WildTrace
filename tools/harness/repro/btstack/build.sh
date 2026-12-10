#!/bin/bash
# Link a client against the built libbtstack and run it on the OHOS musl loader.
set -u
OH=/home/beichen/oh
OUT=$OH/out/x86_64_virt
SYS=$OUT/obj/third_party/musl
LLVM=$OH/prebuilts/clang/ohos/linux-x86_64/llvm
BT=$OUT/communication/bluetooth_service
WORK=/home/beichen/wt_rt/btstack
mkdir -p "$WORK"

INC="-I$OH/foundation/communication/bluetooth_service/services/bluetooth/stack/include"
INC+=" -I$OH/foundation/communication/bluetooth_service/services/bluetooth/stack/platform/include"
INC+=" -I$OH/foundation/communication/bluetooth_service/services/bluetooth/stack/src"
INC+=" -I$SYS/usr/include/x86_64-linux-ohos"

LIBDIRS="$SYS/usr/lib/x86_64-linux-ohos:$LLVM/lib/x86_64-linux-ohos"
LIBDIRS+=":$LLVM/lib/clang/15.0.4/lib/x86_64-linux-ohos:$BT"
for d in $(find "$OUT" -type f -name "*.so" -not -path "*/lib.unstripped/*" -printf "%h\n" 2>/dev/null | sort -u); do
    LIBDIRS+=":$d"
done

"$LLVM/bin/clang" --target=x86_64-linux-ohos --sysroot="$SYS" \
    -std=c11 -O1 -g -Wno-everything $INC \
    "$1" -o "$WORK/$(basename "${1%.c}")" \
    -L"$SYS/usr/lib/x86_64-linux-ohos" "$BT/libbtstack.z.so" \
    > "$WORK/build.log" 2>&1
echo "build exit=$?"
head -8 "$WORK/build.log"
BIN="$WORK/$(basename "${1%.c}")"
if [[ -f "$BIN" ]]; then
    cd "$WORK" || exit 1
    "$SYS/usr/lib/x86_64-linux-ohos/libc.so" --library-path "$LIBDIRS" "$BIN"
    echo "run exit=$?"
fi
