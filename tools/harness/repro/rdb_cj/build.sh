#!/bin/bash
# Verify the relational_store CJ blob conversion defect on OH's own code.
#
# The defect: ValueTypeToValueObjectBlob loops `j < value.Uint8Array.size` and
# dereferences `value.Uint8Array.head[j]` without checking head. A caller passing
# {head=NULL, size>0} gets a null dereference.
#
# Why this harness: libcj_relational_store_ffi.z.so is not built in this product,
# but relational_store_utils.cpp is a small translation unit whose defect is
# reachable by calling ValueTypeToValueObject() directly. We compile that real
# source file and link against the tree's libnative_rdb.z.so, so the code under
# test and its dependency are both OH's own. Evidence tier: rebuilt library.
set -u
OH=/home/beichen/oh
RS=$OH/foundation/distributeddatamgr/relational_store
OUT=$OH/out/x86_64_virt
SYS=$OUT/obj/third_party/musl
LLVM=$OH/prebuilts/clang/ohos/linux-x86_64/llvm
CASE=/mnt/c/Users/lenovo/WorkBuddy/2026-08-31-16-30-31/WildTrace/cases/rdb_cj_blob_null_head
EV=/mnt/c/Users/lenovo/WorkBuddy/2026-08-31-16-30-31/WildTrace/tools/harness/repro/rdb_cj/evidence
WORK=/home/beichen/wt_rt/rdb
mkdir -p "$WORK" "$EV"

INC="-I$RS/frameworks/cj/include"
INC+=" -I$RS/interfaces/inner_api/rdb/include"
INC+=" -I$OH/foundation/arkui/napi/interfaces/inner_api/cjffi/native"
INC+=" -I$OH/foundation/arkui/napi/interfaces/inner_api/cjffi"
INC+=" -I$OH/foundation/arkui/napi/interfaces/inner_api/cjffi/cj_ffi"
INC+=" -I$OH/commonlibrary/c_utils/base/include"
INC+=" -I$OH/base/hiviewdfx/hilog/interfaces/native/innerkits/include"
INC+=" -I$OH/third_party/bounds_checking_function/include"
INC+=" -I$SYS/usr/include/x86_64-linux-ohos"
INC+=" -I$SYS/usr/include"
for d in $(find "$RS" -type f -name "*.h" -not -path "*/test*" -printf "%h\n" 2>/dev/null | sort -u); do
    INC+=" -I$d"
done

CXX="$LLVM/bin/clang++"
FLAGS="--target=x86_64-linux-ohos --sysroot=$SYS -fPIC -std=c++17 -O1 -g -D__MUSL__ -fno-rtti -Wno-everything"

echo "[compile utils]"
$CXX $FLAGS $INC -c "$RS/frameworks/cj/src/relational_store_utils.cpp" -o "$WORK/utils.o" \
    2> "$WORK/compile_utils.log" || { echo "  FAILED"; grep -m5 "error:" "$WORK/compile_utils.log"; exit 1; }
echo "  ok"
