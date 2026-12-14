#!/bin/bash
# Build a standalone harness around dsoftbus's trans_proxy_process_data.c so the
# TLV parser can be fed malformed input directly, instead of only being read.
#
# Same recipe as the CJ work: compile the real source with the tree's headers,
# link with --unresolved-symbols=ignore-all, and stub only what the loader needs.
set -u
OH=/home/beichen/oh
DS=$OH/foundation/communication/dsoftbus
OUT=$OH/out/x86_64_virt
SYS=$OUT/obj/third_party/musl
LLVM=$OH/prebuilts/clang/ohos/linux-x86_64/llvm
WORK=${WORK:-/home/beichen/wt_rt/dsoftbus}
mkdir -p "$WORK"

INC="-I$DS/interfaces/kits/transport"
INC+=" -I$DS/core/transmission/common/include"
INC+=" -I$DS/core/transmission/trans_channel/proxy/include"
INC+=" -I$DS/core/common/include"
INC+=" -I$OH/commonlibrary/c_utils/base/include"
INC+=" -I$OH/base/hiviewdfx/hilog/interfaces/native/innerkits/include"
INC+=" -I$OH/third_party/bounds_checking_function/include"
INC+=" -I$OH/third_party/cJSON"
INC+=" -I$SYS/usr/include/x86_64-linux-ohos"
INC+=" -I$SYS/usr/include"
# dsoftbus 的头散落在 interfaces / core / adapter 下，逐个猜不现实
for d in $(find "$DS" -type f -name "*.h" \
           -not -path "*/test*" -printf "%h\n" 2>/dev/null | sort -u); do
    INC+=" -I$d"
done

CXX="$LLVM/bin/clang++"
FLAGS="--target=x86_64-linux-ohos --sysroot=$SYS -fPIC -std=c++17 -O1 -g -D__MUSL__ -fno-rtti -Wno-everything -fsanitize=address -fno-omit-frame-pointer"

echo "[compile]"
for src in \
    core/transmission/common/src/trans_proxy_process_data.c \
    core/transmission/trans_channel/proxy/src/softbus_proxychannel_message.c ; do
    obj="$WORK/$(basename "${src%.c}").o"
    $CXX $FLAGS $INC -c "$DS/$src" -o "$obj" 2> "$WORK/compile_$(basename "${src%.c}").log" \
        || { echo "  FAILED: $(basename $src)"; grep -m5 "error:" "$WORK/compile_$(basename "${src%.c}").log"; exit 1; }
done
echo "  ok"

echo "[link fuzz]"
cat > "$WORK/stubs.c" <<'STUB'
/* 只为让加载器能解析：这些符号在 fuzz 路径上不会被调到。 */
void *wt_stub() { return 0; }
STUB
$CXX $FLAGS $INC -c "$WORK/stubs.c" -o "$WORK/stubs.o" 2>/dev/null
CASE=/mnt/c/Users/lenovo/WorkBuddy/2026-08-31-16-30-31/WildTrace
$CXX $FLAGS $INC -c "$CASE/tools/harness/repro/dsoftbus/fuzz_tlv.c" -o "$WORK/fuzz.o" \
    || { echo "  fuzz compile failed"; exit 1; }
$CXX $FLAGS -o "$WORK/fuzz_tlv" "$WORK/fuzz.o" "$WORK/tppd.o" "$WORK/softbus_proxychannel_message.o" "$WORK/stubs.o" \
    -Wl,--unresolved-symbols=ignore-all 2> "$WORK/link.log" \
    || { echo "  link failed"; tail -5 "$WORK/link.log"; exit 1; }
echo "  ok"
