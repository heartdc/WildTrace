#!/bin/bash
# Build and run the loader probe: does libcj_hiappevent_ffi_rt.so load at all?
set -u
OH=/home/beichen/oh
OUT=$OH/out/x86_64_virt
SYS=$OUT/obj/third_party/musl
LLVM=$OH/prebuilts/clang/ohos/linux-x86_64/llvm
WORK=/home/beichen/wt_rt/hiappevent_rt
CASE=/mnt/c/Users/lenovo/WorkBuddy/2026-08-31-16-30-31/WildTrace/tools/harness/repro/hiappevent_cj

"$LLVM/bin/clang" --target=x86_64-linux-ohos --sysroot="$SYS" \
    -I"$SYS/usr/include/x86_64-linux-ohos" -I"$SYS/usr/include" \
    -O1 -o "$WORK/dltest" "$CASE/dltest.c" -ldl || exit 1

LIBDIRS="$WORK:/home/beichen/wt_rt/cjffi:/home/beichen/wt_rt/i18n_rt"
LIBDIRS+=":$SYS/usr/lib/x86_64-linux-ohos:$LLVM/lib/x86_64-linux-ohos"
LIBDIRS+=":$LLVM/lib/clang/15.0.4/lib/x86_64-linux-ohos"
for d in $(find "$OUT" -type f -name "*.so" -not -path "*/lib.unstripped/*" -printf "%h\n" 2>/dev/null | sort -u); do
    LIBDIRS+=":$d"
done

cd "$WORK" || exit 1
"$SYS/usr/lib/x86_64-linux-ohos/libc.so" --library-path "$LIBDIRS" \
    "$WORK/dltest" "${2:-$WORK/libcj_hiappevent_ffi_rt.so}"
echo "probe_exit=$?"
