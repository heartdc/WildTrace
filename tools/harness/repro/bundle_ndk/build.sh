#!/bin/bash
# Verify the OH_AbilityResourceInfo_Create integer overflow on OH's own source.
#
# ability_resource_info.cpp:151-157
#   malloc(elementSize * sizeof(OH_NativeBundle_AbilityResourceInfo))
#   ResetResourceInfo(abilityResourceInfo, elementSize)   // 写入 elementSize 个元素
#
# elementSize is a public NDK parameter with no upper bound. When the product
# wraps, a small buffer is allocated and ResetResourceInfo writes elementSize
# elements into it.
#
# The bundle_ndk library is not built in this product, so the source file is
# compiled directly. Evidence tier: rebuilt library.
set -u
OH=/home/beichen/oh
BF=$OH/foundation/bundlemanager/bundle_framework
OUT=$OH/out/x86_64_virt
SYS=$OUT/obj/third_party/musl
LLVM=$OH/prebuilts/clang/ohos/linux-x86_64/llvm
CASE=/mnt/c/Users/lenovo/WorkBuddy/2026-08-31-16-30-31/WildTrace/cases/bundle_ndk_resourceinfo_int_overflow
EV=/mnt/c/Users/lenovo/WorkBuddy/2026-08-31-16-30-31/WildTrace/tools/harness/repro/bundle_ndk/evidence
WORK=/home/beichen/wt_rt/bndk
mkdir -p "$WORK" "$EV"

INC="-I$BF/interfaces/kits/native/bundle/include"
INC+=" -I$BF/interfaces/inner_api/appexecfwk_base/include"
INC+=" -I$BF/interfaces/inner_api/appexecfwk_core/include"
INC+=" -I$OH/base/hiviewdfx/hilog/interfaces/native/innerkits/include"
INC+=" -I$OH/third_party/bounds_checking_function/include"
INC+=" -I$SYS/usr/include/x86_64-linux-ohos"
INC+=" -I$SYS/usr/include"
for d in $(find "$BF" -type f -name "*.h" -not -path "*/test*" -printf "%h\n" 2>/dev/null | sort -u); do
    INC+=" -I$d"
done

CXX="$LLVM/bin/clang++"
FLAGS="--target=x86_64-linux-ohos --sysroot=$SYS -fPIC -std=c++17 -O1 -g -D__MUSL__ -fno-rtti -Wno-everything -fsanitize=address -fno-omit-frame-pointer"

echo "[compile]"
$CXX $FLAGS $INC -c "$BF/interfaces/kits/native/bundle/src/ability_resource_info.cpp" \
    -o "$WORK/resinfo.o" 2> "$WORK/compile.log" \
    || { echo "  FAILED"; grep -m5 "error:" "$WORK/compile.log"; exit 1; }
echo "  ok"

echo "[link]"
CASE=/mnt/c/Users/lenovo/WorkBuddy/2026-08-31-16-30-31/WildTrace
$CXX $FLAGS $INC -c "$CASE/cases/bundle_ndk_resourceinfo_int_overflow/poc.c" -o "$WORK/poc.o" \
    || { echo "  poc compile failed"; exit 1; }
cat > "$WORK/stubs.c" <<'STUB'
/* 未解析符号的占位：fuzz/驱动路径不会调到。 */
void *wt_stub(void) { return 0; }
STUB
$CXX $FLAGS $INC -c "$WORK/stubs.c" -o "$WORK/stubs.o" 2>/dev/null
$CXX $FLAGS -o "$WORK/poc_resinfo" "$WORK/poc.o" "$WORK/resinfo.o" "$WORK/stubs.o" \
    -Wl,--unresolved-symbols=ignore-all 2> "$WORK/link.log" \
    || { echo "  link failed"; tail -5 "$WORK/link.log"; exit 1; }
echo "  ok"
