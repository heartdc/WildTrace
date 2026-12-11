#!/bin/bash
# Run the WebView FFI client on the OHOS musl loader.
#
#   ./run.sh trigger    -> FfiOHOSGeolocationAllowGeolocation(NULL, ...) -> expect SIGSEGV
#   ./run.sh control    -> same call with a real origin                    -> expect a return
set -u
OH=/home/beichen/oh
OUT=$OH/out/x86_64_virt
SYS=$OUT/obj/third_party/musl
LLVM=$OH/prebuilts/clang/ohos/linux-x86_64/llvm
WORK=${WORK:-/home/beichen/wt_rt/webview_rt}

LIBDIRS="$WORK:/home/beichen/wt_rt/cjffi:$SYS/usr/lib/x86_64-linux-ohos:$LLVM/lib/x86_64-linux-ohos"
LIBDIRS+=":$LLVM/lib/clang/15.0.4/lib/x86_64-linux-ohos"
for d in $(find "$OUT" -type f -name "*.so" -not -path "*/lib.unstripped/*" -printf "%h\n" 2>/dev/null | sort -u); do
    LIBDIRS+=":$d"
done

cd "$WORK" || exit 1
"$SYS/usr/lib/x86_64-linux-ohos/libc.so" --library-path "$LIBDIRS" \
    "$WORK/poc_webview" "$WORK/libcj_webview_ffi_rt.so" "$@"
