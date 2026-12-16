#!/bin/bash
set -u
OH=/home/beichen/oh
OUT=$OH/out/x86_64_virt
SYS=$OUT/obj/third_party/musl
LLVM=$OH/prebuilts/clang/ohos/linux-x86_64/llvm
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=${WORK:-/home/beichen/wt_rt/bundle_cj_zip_null_errptr}
EVIDENCE=${EVIDENCE:-$HERE/evidence}
mkdir -p "$WORK" "$EVIDENCE"
LIBDIRS="$WORK:$SYS/usr/lib/x86_64-linux-ohos:$LLVM/lib/x86_64-linux-ohos"
LIBDIRS+=":$LLVM/lib/clang/15.0.4/lib/x86_64-linux-ohos"
for d in $(find "$OUT" -type f -name "*.so" -not -path "*/lib.unstripped/*" -printf "%h\n" 2>/dev/null | sort -u); do
    LIBDIRS+=":$d"
done
LIB="$OUT/bundlemanager/bundle_framework/libcj_bundle_manager_ffi.z.so"
BIN="$WORK/poc_bundle_zip"
cd "$WORK" || exit 1
gdb -q -batch \
  -ex "set pagination off" \
  -ex "run" \
  -ex "printf \"--- backtrace ---\\n\"" \
  -ex "bt 20" \
  -ex "printf \"--- registers ---\\n\"" \
  -ex "info registers rip" \
  -ex "printf \"--- symbol ---\\n\"" \
  -ex "info symbol \$pc" \
  -ex "x/8gx \$rsp" \
  -ex "info proc mappings" \
  --args "$SYS/usr/lib/x86_64-linux-ohos/libc.so" --library-path "$LIBDIRS" \
      "$BIN" "$LIB" trigger > "$EVIDENCE/gdb_trigger.log" 2>&1
echo "gdb_exit=$?"
grep -A 30 "backtrace" "$EVIDENCE/gdb_trigger.log" | head -45
