#!/bin/bash
# Re-run the P010 real-library trigger under gdb and capture the crash backtrace.
set -u
OH=/home/beichen/oh
OUT=$OH/out/x86_64_virt
SYS=$OUT/obj/third_party/musl
LLVM=$OH/prebuilts/clang/ohos/linux-x86_64/llvm
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=${WORK:-/home/beichen/wt_rt/image_p010_real}
EVIDENCE=${EVIDENCE:-$HERE/evidence}
mkdir -p "$WORK" "$EVIDENCE"
LIBDIRS="$WORK:$SYS/usr/lib/x86_64-linux-ohos:$LLVM/lib/x86_64-linux-ohos"
LIBDIRS+=":$LLVM/lib/clang/15.0.4/lib/x86_64-linux-ohos"
for d in $(find "$OUT" -type f -name "*.so" -not -path "*/lib.unstripped/*" -printf "%h\n" 2>/dev/null | sort -u); do
    LIBDIRS+=":$d"
done
LIB="$OUT/multimedia/image_framework/libimage_native.z.so"
cd "$WORK" || exit 1
gdb -q -batch \
  -ex "set pagination off" \
  -ex "set environment ASAN_OPTIONS=detect_leaks=0" \
  -ex "run" \
  -ex "printf \"--- backtrace ---\\n\"" \
  -ex "bt 20" \
  -ex "printf \"--- registers ---\\n\"" \
  -ex "info registers rip rsp rbp" \
  -ex "printf \"--- symbol ---\\n\"" \
  -ex "info symbol \$pc" \
  -ex "printf \"--- shared ---\\n\"" \
  -ex "info sharedlibrary" \
  -ex "printf \"--- mapping around frame1 ---\\n\"" \
  -ex "info proc mappings" \
  --args "$SYS/usr/lib/x86_64-linux-ohos/libc.so" --library-path "$LIBDIRS" \
      "$WORK/poc_image_p010" "$LIB" trigger > "$EVIDENCE/gdb_trigger.log" 2>&1
echo "gdb_exit=$?"
