#!/bin/bash
# Run a client binary on the OHOS musl loader with the built libraries on the path.
set -u
OH=/home/beichen/oh
OUT=$OH/out/x86_64_virt
SYS=$OUT/obj/third_party/musl
LLVM=$OH/prebuilts/clang/ohos/linux-x86_64/llvm
BT=$OUT/communication/bluetooth_service
WORK=/home/beichen/wt_rt/btstack

LIBDIRS="$SYS/usr/lib/x86_64-linux-ohos:$LLVM/lib/x86_64-linux-ohos"
LIBDIRS+=":$LLVM/lib/clang/15.0.4/lib/x86_64-linux-ohos:$BT"
for d in $(find "$OUT" -type f -name "*.so" -not -path "*/lib.unstripped/*" -printf "%h\n" 2>/dev/null | sort -u); do
    LIBDIRS+=":$d"
done

BIN="$WORK/$(basename "${1%.c}")"
shift || true
cd "$WORK" || exit 1
"$SYS/usr/lib/x86_64-linux-ohos/libc.so" --library-path "$LIBDIRS" "$BIN" "$@"
echo "exit=$?"
