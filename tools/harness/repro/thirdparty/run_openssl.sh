#!/bin/bash
# Run the OpenSSL OCB one-shot IV case against the tree's own libcrypto.
#
# No rebuild: out/x86_64_virt/thirdparty/openssl/libcrypto_openssl.z.so is built
# in this tree, so this is real-library evidence, not a rebuilt-library test.
# The PoC links against it directly (EVP APIs), so we compile with the tree's
# clang + musl sysroot and run it on the musl loader.
set -u
OH=/home/beichen/oh
OUT=$OH/out/x86_64_virt
SYS=$OUT/obj/third_party/musl
LLVM=$OH/prebuilts/clang/ohos/linux-x86_64/llvm
CASE=/mnt/c/Users/lenovo/WorkBuddy/2026-08-31-16-30-31/WildTrace/cases/openssl_ocb_oneshot_iv_discard
EV=/mnt/c/Users/lenovo/WorkBuddy/2026-08-31-16-30-31/WildTrace/tools/harness/repro/thirdparty/evidence
WORK=/home/beichen/wt_rt/ossl
mkdir -p "$WORK" "$EV"

CRYPTO=$OUT/thirdparty/openssl/libcrypto_openssl.z.so
[ -f "$CRYPTO" ] || { echo "缺 libcrypto_openssl.z.so"; exit 1; }

INC="-I$OH/third_party/openssl/include"
# configuration.h 是构建期生成的，不在源码树里
INC+=" -I$OUT/obj/third_party/openssl/build_all_generated/include"
INC+=" -I$SYS/usr/include/x86_64-linux-ohos"

echo "[build]"
"$LLVM/bin/clang" --target=x86_64-linux-ohos --sysroot="$SYS" \
    -O1 -g -w $INC \
    "$CASE/poc.c" -o "$WORK/poc_ossl" "$CRYPTO" \
    > "$WORK/build.log" 2>&1 || { echo "  build failed"; tail -6 "$WORK/build.log"; exit 1; }
echo "  ok"

LIBDIRS="$SYS/usr/lib/x86_64-linux-ohos:$LLVM/lib/x86_64-linux-ohos"
LIBDIRS+=":$LLVM/lib/clang/15.0.4/lib/x86_64-linux-ohos:$OUT/thirdparty/openssl"
for d in $(find "$OUT" -type f -name "*.so" -not -path "*/lib.unstripped/*" -printf "%h\n" 2>/dev/null | sort -u); do
    LIBDIRS+=":$d"
done

echo "[run]"
cd "$WORK" || exit 1
"$SYS/usr/lib/x86_64-linux-ohos/libc.so" --library-path "$LIBDIRS" "$WORK/poc_ossl" \
    > "$EV/openssl_ocb_verdict.log" 2>&1
echo "  run_exit=$?"
grep -vE "HiLogAdapter" "$EV/openssl_ocb_verdict.log" | tail -8
