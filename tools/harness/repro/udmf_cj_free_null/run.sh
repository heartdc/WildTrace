#!/bin/bash
set -u
OH=/home/beichen/oh
OUT=$OH/out/x86_64_virt
SYS=$OUT/obj/third_party/musl
LLVM=$OH/prebuilts/clang/ohos/linux-x86_64/llvm
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=${WORK:-/home/beichen/wt_rt/udmf_cj_free_null}
EVIDENCE=${EVIDENCE:-$HERE/evidence}
mkdir -p "$WORK" "$EVIDENCE"
CXX="$LLVM/bin/clang++"
FLAGS="--target=x86_64-linux-ohos --sysroot=$SYS -O1 -g -D__MUSL__"
$CXX $FLAGS -o "$WORK/poc_udmf_free" "$HERE/client.cpp" -ldl || exit 1
LIBDIRS="$WORK:$SYS/usr/lib/x86_64-linux-ohos:$LLVM/lib/x86_64-linux-ohos"
LIBDIRS+=":$LLVM/lib/clang/15.0.4/lib/x86_64-linux-ohos"
for d in $(find "$OUT" -type f -name "*.so" -not -path "*/lib.unstripped/*" -printf "%h\n" 2>/dev/null | sort -u); do
    LIBDIRS+=":$d"
done
LIB="$OUT/distributeddatamgr/udmf/libcj_unified_data_channel_ffi.z.so"
cd "$WORK" || exit 1
for mode in control trigger_props trigger_arrstr trigger_record trigger_valtype; do
    "$SYS/usr/lib/x86_64-linux-ohos/libc.so" --library-path "$LIBDIRS" \
        "$WORK/poc_udmf_free" "$LIB" "$mode" > "$EVIDENCE/${mode}.log" 2>&1
    echo "${mode}_exit=$?" >> "$EVIDENCE/${mode}.log"
done
for mode in control trigger_props trigger_arrstr trigger_record trigger_valtype; do
    echo "=== $mode"; grep -v "HiLogAdapter_init" "$EVIDENCE/${mode}.log" | tail -4
done
