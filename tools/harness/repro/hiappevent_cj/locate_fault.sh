#!/bin/bash
# Report where the trigger crash actually lands: load base of our .so, the
# faulting address, and the symbolised offset.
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
    -ex "printf \"\\n== fault addr ==\\n\"" \
    -ex "print/x \$pc" \
    -ex "info sharedlibrary" \
    --args "$SYS/usr/lib/x86_64-linux-ohos/libc.so" --library-path "$LIBDIRS" \
    "$WORK/poc_hiappevent" "$WORK/libcj_hiappevent_ffi_rt.so" trigger 2>&1 | tail -14

echo "== 符号化（用 llvm-symbolizer 对 .so 内部偏移）=="
