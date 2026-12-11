#!/bin/bash
# Run the CJ BundleManager null-cstr client against the real
# libcj_bundle_manager_ffi.z.so. No rebuild: the library ships with this tree.
#
#   ./run.sh control|trigger
set -u
OH=/home/beichen/oh
OUT=$OH/out/x86_64_virt
SYS=$OUT/obj/third_party/musl
LLVM=$OH/prebuilts/clang/ohos/linux-x86_64/llvm
CASE=/mnt/c/Users/lenovo/WorkBuddy/2026-08-31-16-30-31/WildTrace/cases/bundle_cj_ffi_null_cstr
WORK=${WORK:-/home/beichen/wt_rt/bundle_run}
mkdir -p "$WORK"

CXX="$LLVM/bin/clang++"
FLAGS="--target=x86_64-linux-ohos --sysroot=$SYS -O1 -g -D__MUSL__"

$CXX $FLAGS -o "$WORK/poc_bundle" "$CASE/poc.c" -ldl 2>/dev/null || { echo "build failed"; exit 1; }

LIBDIRS="$WORK:$SYS/usr/lib/x86_64-linux-ohos:$LLVM/lib/x86_64-linux-ohos"
LIBDIRS+=":$LLVM/lib/clang/15.0.4/lib/x86_64-linux-ohos"
for d in $(find "$OUT" -type f -name "*.so" -not -path "*/lib.unstripped/*" -printf "%h\n" 2>/dev/null | sort -u); do
    LIBDIRS+=":$d"
done

cd "$WORK" || exit 1
"$SYS/usr/lib/x86_64-linux-ohos/libc.so" --library-path "$LIBDIRS" \
    "$WORK/poc_bundle" "$OUT/bundlemanager/bundle_framework/libcj_bundle_manager_ffi.z.so" "${1:-control}"
echo "run_exit=$?"
