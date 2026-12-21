#!/bin/bash
# Build and run the valid-array regression client against a given
# libcj_ipc_ffi.z.so using the same toolchain and musl loader as run.sh.
#
#   ./run_valid_roundtrip.sh <abs-path-to-libcj_ipc_ffi.z.so>
set -u
if [ "$#" -lt 1 ]; then
    echo "usage: $0 <libcj_ipc_ffi.z.so>" >&2
    exit 2
fi
LIB="$1"
OH=/home/beichen/oh
OUT=$OH/out/x86_64_virt
SYS=$OUT/obj/third_party/musl
LLVM=$OH/prebuilts/clang/ohos/linux-x86_64/llvm
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=${WORK:-/tmp/ipc_patch_verify/regression}
mkdir -p "$WORK"

"$LLVM/bin/clang++" --target=x86_64-linux-ohos --sysroot="$SYS" -O1 -g -D__MUSL__ \
    -o "$WORK/valid_roundtrip" "$HERE/valid_roundtrip.c" -ldl || exit 1

LIBDIRS="$WORK:$SYS/usr/lib/x86_64-linux-ohos:$LLVM/lib/x86_64-linux-ohos"
LIBDIRS+=":$LLVM/lib/clang/15.0.4/lib/x86_64-linux-ohos"
for d in $(find "$OUT" -type f -name "*.so" -not -path "*/lib.unstripped/*" -printf "%h\n" 2>/dev/null | sort -u); do
    LIBDIRS+=":$d"
done

cd "$WORK" || exit 1
"$SYS/usr/lib/x86_64-linux-ohos/libc.so" --library-path "$LIBDIRS" \
    "$WORK/valid_roundtrip" "$LIB"
rc=$?
echo "run_exit=$rc"
exit $rc
