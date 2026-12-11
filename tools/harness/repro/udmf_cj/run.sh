#!/bin/bash
# Run the CJ UDMF null-tag client against the real libcj_unified_data_channel_ffi.z.so.
#
# Restores the artefact trail this case was missing (see
# docs/analysis/EVIDENCE_AUDIT_20261211.md). The library is built in this tree,
# so no rebuild is involved — this is real-library evidence.
set -u
OH=/home/beichen/oh
OUT=$OH/out/x86_64_virt
SYS=$OUT/obj/third_party/musl
LLVM=$OH/prebuilts/clang/ohos/linux-x86_64/llvm
CASE=/mnt/c/Users/lenovo/WorkBuddy/2026-08-31-16-30-31/WildTrace/cases/udmf_ffi_setproperties_null_tag
WORK=${WORK:-/home/beichen/wt_rt/udmf_rt}
mkdir -p "$WORK"

CXX="$LLVM/bin/clang++"
FLAGS="--target=x86_64-linux-ohos --sysroot=$SYS -O1 -g -D__MUSL__"

echo "[1/2] 编译客户端"
$CXX $FLAGS -o "$WORK/poc_udmf" "$CASE/poc.c" -ldl || exit 1

LIBDIRS="$WORK:$SYS/usr/lib/x86_64-linux-ohos:$LLVM/lib/x86_64-linux-ohos"
LIBDIRS+=":$LLVM/lib/clang/15.0.4/lib/x86_64-linux-ohos"
for d in $(find "$OUT" -type f -name "*.so" -not -path "*/lib.unstripped/*" -printf "%h\n" 2>/dev/null | sort -u); do
    LIBDIRS+=":$d"
done

echo "[2/2] 运行"
cd "$WORK" || exit 1
"$SYS/usr/lib/x86_64-linux-ohos/libc.so" --library-path "$LIBDIRS" \
    "$WORK/poc_udmf" "$OUT/distributeddatamgr/udmf/libcj_unified_data_channel_ffi.z.so"
echo "run_exit=$?"
