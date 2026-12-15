#!/bin/bash
# Try to compile OH's installd_operator.cpp standalone so CopyDir can be called
# directly, instead of only demonstrating the primitive with equivalent syscalls.
#
# If this compiles, the case moves from "mechanism demonstrated" to "the real
# function was executed": a planted symlink at the destination path gets its
# target truncated/chowned/chmodded by the actual CopyDir implementation.
set -u
OH=/home/beichen/oh
BF=$OH/foundation/bundlemanager/bundle_framework
OUT=$OH/out/x86_64_virt
SYS=$OUT/obj/third_party/musl
LLVM=$OH/prebuilts/clang/ohos/linux-x86_64/llvm
WORK=${WORK:-/home/beichen/wt_rt/installd}
mkdir -p "$WORK"

INC="-I$BF/interfaces/kits/native/bundle/include"
INC+=" -I$BF/interfaces/inner_api/appexecfwk_base/include"
INC+=" -I$BF/interfaces/inner_api/appexecfwk_core/include"
INC+=" -I$OH/base/hiviewdfx/hilog/interfaces/native/innerkits/include"
INC+=" -I$OH/third_party/bounds_checking_function/include"
INC+=" -I$OH/commonlibrary/c_utils/base/include"
INC+=" -I$OH/foundation/communication/ipc/interfaces/innerkits/ipc_core/include"
INC+=" -I$OH/foundation/communication/ipc/interfaces/innerkits/ipc_single/include"
INC+=" -I$OH/foundation/systemabilitymgr/samgr/interfaces/innerkits/samgr_proxy/include"
INC+=" -I$OH/developtools/profiler/interfaces/native/innerkits/include"
INC+=" -I$OH/third_party/openssl/include"
INC+=" -I$OUT/obj/third_party/openssl/build_all_generated/include"
INC+=" -I$OH/third_party/cJSON"
INC+=" -I$OH/third_party/zlib/contrib/minizip"
INC+=" -I$OH/third_party/zlib"
INC+=" -I$OH/base/security/appverify/interfaces/innerkits/appverify/include"
INC+=" -I$OH/third_party/json/single_include"
INC+=" -I$OH/foundation/filemanagement/dfs_service/utils/decompress/include"
INC+=" -I$OH/foundation/filemanagement/dfs_service/utils/inner_api"
INC+=" -I$OH/base/security/access_token/interfaces/inner_api/el5filekeymanager/include"
INC+=" -I$SYS/usr/include/x86_64-linux-ohos"
INC+=" -I$SYS/usr/include"
INC+=" -I$WORK/stub_inc"
for d in $(find "$BF" -type f -name "*.h" -not -path "*/test*" -printf "%h\n" 2>/dev/null | sort -u); do
    INC+=" -I$d"
done

# 树内无 ffrt 头（third_party/ffrt 不在该产品源中）。zip_file.h 只用到 ffrt::mutex，
# 补一个最小桩头即可，不影响被测的 CopyDir 路径。
mkdir -p "$WORK/stub_inc"
cat > "$WORK/stub_inc/ffrt.h" <<'EOF'
#ifndef WT_STUB_FFRT_H
#define WT_STUB_FFRT_H
namespace ffrt {
class mutex {
public:
    void lock() {}
    void unlock() {}
};
}  // namespace ffrt
#endif
EOF

CXX="$LLVM/bin/clang++"
FLAGS="--target=x86_64-linux-ohos --sysroot=$SYS -fPIC -std=c++17 -O1 -g -D__MUSL__ -fno-rtti -Wno-everything"

echo "[compile installd_operator.cpp]"
$CXX $FLAGS $INC -c "$BF/services/bundlemgr/src/installd/installd_operator.cpp" \
    -o "$WORK/installd_operator.o" 2> "$WORK/compile.log" \
    || { echo "  FAILED"; grep -m8 "error:" "$WORK/compile.log"; exit 1; }
echo "  ok"
