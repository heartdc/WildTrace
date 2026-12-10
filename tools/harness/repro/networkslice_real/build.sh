#!/bin/bash
# A': build netmanager_ext's networkslice library with the tree's own toolchain.
#
# build.sh cannot reproduce out/x86_64_virt (that tree came from hb), so the
# component is compiled here against the same clang and the same musl sysroot.
# Include paths are listed explicitly: sweeping whole subtrees pulls in mocks
# and same-named headers (kv_store's parcel.h shadows the IPC one) and the build
# then fails on the wrong file.
set -u
OH=/home/beichen/oh
SRC=$OH/foundation/communication/netmanager_ext
OUT=$OH/out/x86_64_virt
SYS=$OUT/obj/third_party/musl
LLVM=$OH/prebuilts/clang/ohos/linux-x86_64/llvm
WORK=${WORK:-/home/beichen/wt_rt/networkslice}
mkdir -p "$WORK/obj"

INC="-I$SRC/services/networkslicemanager/include"
INC+=" -I$SRC/interfaces/innerkits/networksliceclient/include"
INC+=" -I$SRC/interfaces/innerkits/include"
INC+=" -I$OH/foundation/communication/ipc/interfaces/innerkits/ipc_core/include"
INC+=" -I$OH/commonlibrary/c_utils/base/include"
INC+=" -I$OH/foundation/communication/netmanager_base/interfaces/innerkits/include"
INC+=" -I$OH/foundation/communication/netmanager_base/utils/common_utils/include"
INC+=" -I$OH/foundation/systemabilitymgr/safwk/interfaces/innerkits/safwk"
INC+=" -I$OH/foundation/systemabilitymgr/samgr/interfaces/innerkits/samgr_proxy/include"
INC+=" -I$OH/foundation/distributeddatamgr/data_share/interfaces/inner_api/consumer/include"
# ability_runtime's inner_api headers: data_ability_observer_stub.h and friends
for a in $(find "$OH/foundation/ability" "$OH/foundation/bundlemanager" \
                "$OH/foundation/distributeddatamgr/data_share" \
                "$OH/base" \
                -type d \( -name include -o -name innerkits -o -name inner_api \) \
                -not -path "*/test*" -not -path "*/mock*" 2>/dev/null); do
    INC+=" -I$a"
done
INC+=" -I$OH/base/hiviewdfx/hilog/interfaces/native/innerkits/include"
INC+=" -I$OH/third_party/bounds_checking_function/include"
INC+=" -I$OH/third_party/json/single_include"
INC+=" -I$SYS/usr/include/x86_64-linux-ohos"
INC+=" -I$SYS/usr/include"

FLAGS="--target=x86_64-linux-ohos --sysroot=$SYS -std=c++17 -fPIC -O1 -g -Wno-everything"

for f in "$@"; do
    base=$(basename "${f%.cpp}")
    obj="$WORK/obj/$base.o"
    "$LLVM/bin/clang++" $FLAGS $INC -c "$f" -o "$obj" 2>&1 | head -10
    if [[ -f "$obj" ]]; then
        echo "OK    $base"
    else
        echo "FAIL  $base"
    fi
done
