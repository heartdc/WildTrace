#!/bin/bash
# Run the dsoftbus TLV fuzz harness on the musl loader with ASan active.
set -u
OH=/home/beichen/oh
OUT=$OH/out/x86_64_virt
SYS=$OUT/obj/third_party/musl
LLVM=$OH/prebuilts/clang/ohos/linux-x86_64/llvm
WORK=${WORK:-/home/beichen/wt_rt/dsoftbus}

LIBDIRS="$WORK:$SYS/usr/lib/x86_64-linux-ohos:$LLVM/lib/x86_64-linux-ohos"
LIBDIRS+=":$LLVM/lib/clang/15.0.4/lib/x86_64-linux-ohos"
for d in $(find "$OUT" -type f -name "*.so" -not -path "*/lib.unstripped/*" -printf "%h\n" 2>/dev/null | sort -u); do
    LIBDIRS+=":$d"
done

cd "$WORK" || exit 1
export ASAN_OPTIONS="detect_leaks=0:abort_on_error=0"
"$SYS/usr/lib/x86_64-linux-ohos/libc.so" --library-path "$LIBDIRS" "$WORK/fuzz_tlv" "${1:-200000}"
echo "run_exit=$?"
