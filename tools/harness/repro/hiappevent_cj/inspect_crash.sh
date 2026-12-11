#!/bin/bash
# Dump the faulting instruction / registers for the load-time crash, since the
# backtrace comes back corrupt and gdb cannot unwind through the loader.
set -u
OH=/home/beichen/oh
OUT=$OH/out/x86_64_virt
SYS=$OUT/obj/third_party/musl
LLVM=$OH/prebuilts/clang/ohos/linux-x86_64/llvm
WORK=/home/beichen/wt_rt/hiappevent_rt

LIBDIRS="$WORK:/home/beichen/wt_rt/cjffi:$SYS/usr/lib/x86_64-linux-ohos:$LLVM/lib/x86_64-linux-ohos"
LIBDIRS+=":$LLVM/lib/clang/15.0.4/lib/x86_64-linux-ohos"
for d in $(find "$OUT" -type f -name "*.so" -not -path "*/lib.unstripped/*" -printf "%h\n" 2>/dev/null | sort -u); do
    LIBDIRS+=":$d"
done

cd "$WORK" || exit 1
gdb --batch \
    -ex "set pagination off" \
    -ex "run" \
    -ex "printf \"\\n== fault ==\\n\"" \
    -ex "info registers rip rsp rdi rsi" \
    -ex "x/4i \$pc" \
    -ex "bt 4" \
    --args "$SYS/usr/lib/x86_64-linux-ohos/libc.so" --library-path "$LIBDIRS" \
    "$WORK/dltest" "${1:-$WORK/libcj_hiappevent_ffi_rt.so}"
