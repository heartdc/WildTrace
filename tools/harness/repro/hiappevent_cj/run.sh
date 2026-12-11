#!/bin/bash
# Run the hiappevent FFI client on the OHOS musl loader.
#
#   ./run.sh trigger    -> CArrParameters{head=NULL,size=1} -> expect SIGSEGV
#   ./run.sh control    -> same struct with a real element  -> expect a return
set -u
OH=/home/beichen/oh
OUT=$OH/out/x86_64_virt
SYS=$OUT/obj/third_party/musl
LLVM=$OH/prebuilts/clang/ohos/linux-x86_64/llvm
WORK=${WORK:-/home/beichen/wt_rt/hiappevent_rt}

LIBDIRS="$WORK:$SYS/usr/lib/x86_64-linux-ohos:$LLVM/lib/x86_64-linux-ohos"
# libutils.z.so 带 UBSan 插桩，运行库在 clang resource dir 下
LIBDIRS+=":$LLVM/lib/clang/15.0.4/lib/x86_64-linux-ohos"
for d in $(find "$OUT" -type f -name "*.so" -not -path "*/lib.unstripped/*" -printf "%h\n" 2>/dev/null | sort -u); do
    LIBDIRS+=":$d"
done

cd "$WORK" || exit 1
"$SYS/usr/lib/x86_64-linux-ohos/libc.so" --library-path "$LIBDIRS" \
    "$WORK/poc_hiappevent" "$WORK/libcj_hiappevent_ffi_rt.so" "$@"
