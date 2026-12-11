#!/bin/bash
# Run the i18n FFI client on the OHOS musl loader with the tree's libraries on
# the path. Same loader invocation as the btstack harness: musl's libc.so is
# itself the dynamic loader.
#
#   ./run.sh trigger    -> expect SIGSEGV inside std::string(NULL)
#   ./run.sh control    -> expect a normal return
set -u
OH=/home/beichen/oh
OUT=$OH/out/x86_64_virt
SYS=$OUT/obj/third_party/musl
LLVM=$OH/prebuilts/clang/ohos/linux-x86_64/llvm
WORK=${WORK:-/home/beichen/wt_rt/i18n_rt}

LIBDIRS="$WORK:$SYS/usr/lib/x86_64-linux-ohos:$LLVM/lib/x86_64-linux-ohos"
# libutils.z.so 带 UBSan 插桩，运行库在 clang resource dir 下
LIBDIRS+=":$LLVM/lib/clang/15.0.4/lib/x86_64-linux-ohos"
for d in $(find "$OUT" -type f -name "*.so" -not -path "*/lib.unstripped/*" -printf "%h\n" 2>/dev/null | sort -u); do
    LIBDIRS+=":$d"
done

cd "$WORK" || exit 1
"$SYS/usr/lib/x86_64-linux-ohos/libc.so" --library-path "$LIBDIRS" \
    "$WORK/poc_i18n" "$WORK/libcj_i18n_ffi_rt.so" "$@"
