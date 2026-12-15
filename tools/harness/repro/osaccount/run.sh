#!/bin/bash
# Run the os_account CJ SetDataParameters client against the rebuilt library.
#
#   ./run.sh trigger|control|control0
#
# The CJ FFI library for os_account is not produced by this tree's build (it is
# absent from out/x86_64_virt); build.sh compiles OH's own
# appaccount_parameter_parse.cpp plus a C-linkage shim into
# libappaccount_parse_rt.so. Evidence tier: rebuilt library (partial target).
set -u
OH=/home/beichen/oh
OUT=$OH/out/x86_64_virt
SYS=$OUT/obj/third_party/musl
LLVM=$OH/prebuilts/clang/ohos/linux-x86_64/llvm
WORK=${WORK:-/home/beichen/wt_rt/osaccount}
CASE=/mnt/c/Users/lenovo/WorkBuddy/2026-08-31-16-30-31/WildTrace/cases/osaccount_cj_setdataparameters_null_head

CXX="$LLVM/bin/clang++"
$CXX --target=x86_64-linux-ohos --sysroot=$SYS -O1 -g -D__MUSL__ \
    -o "$WORK/poc_osaccount" "$CASE/poc.c" -ldl || exit 1

LIBDIRS="$WORK:$SYS/usr/lib/x86_64-linux-ohos:$LLVM/lib/x86_64-linux-ohos"
LIBDIRS+=":$LLVM/lib/clang/15.0.4/lib/x86_64-linux-ohos"
for d in $(find "$OUT" -type f -name "*.so" -not -path "*/lib.unstripped/*" -printf "%h\n" 2>/dev/null | sort -u); do
    LIBDIRS+=":$d"
done

cd "$WORK" || exit 1
"$SYS/usr/lib/x86_64-linux-ohos/libc.so" --library-path "$LIBDIRS" \
    "$WORK/poc_osaccount" "$WORK/libappaccount_parse_rt.so" "$1"
echo "run_exit=$?"
