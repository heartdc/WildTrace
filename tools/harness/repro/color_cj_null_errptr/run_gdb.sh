#!/bin/bash
set -u
OH=/home/beichen/oh
OUT=$OH/out/x86_64_virt
SYS=$OUT/obj/third_party/musl
LLVM=$OH/prebuilts/clang/ohos/linux-x86_64/llvm
HERE=$(cd "$(dirname "$0")" && pwd)
H=$(basename "$HERE")
WORK=${WORK:-/home/beichen/wt_rt/color_cj_errptr}
EVIDENCE=${EVIDENCE:-$HERE/evidence}
case "$H" in
  color_cj_null_errptr) WORK=${WORK:-/home/beichen/wt_rt/color_cj_errptr};;
  udmf_record_null_type) WORK=${WORK:-/home/beichen/wt_rt/udmf_record_null_type};;
esac
mkdir -p "$WORK" "$EVIDENCE"
LIBDIRS="$WORK:$SYS/usr/lib/x86_64-linux-ohos:$LLVM/lib/x86_64-linux-ohos"
LIBDIRS+=":$LLVM/lib/clang/15.0.4/lib/x86_64-linux-ohos"
for d in $(find "$OUT" -type f -name "*.so" -not -path "*/lib.unstripped/*" -printf "%h\n" 2>/dev/null | sort -u); do
    LIBDIRS+=":$d"
done
case "$H" in
  udmf_record_null_type) LIB="$OUT/distributeddatamgr/udmf/libcj_unified_data_channel_ffi.z.so"; BIN="$WORK/poc_udmf_null_type";;
  color_cj_null_errptr) LIB="$OUT/graphic/graphic_2d/libcj_color_manager_ffi.z.so"; BIN="$WORK/poc_color_cj";;
  *) echo need-binary; exit 1;;
esac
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
  -ex "x/24gx \$rsp" \
  -ex "info proc mappings" \
  --args "$SYS/usr/lib/x86_64-linux-ohos/libc.so" --library-path "$LIBDIRS" \
      "$BIN" "$LIB" trigger > "$EVIDENCE/gdb_trigger.log" 2>&1
echo "gdb_exit=$?"
