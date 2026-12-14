#!/bin/bash
# Iterate until the musl loader can start the harness: collect the symbols it
# reports as missing, generate stubs, relink, retry. The fuzz path never calls
# any of them, but musl cannot load a binary with unresolved entries.
set -u
OH=/home/beichen/oh
OUT=$OH/out/x86_64_virt
SYS=$OUT/obj/third_party/musl
LLVM=$OH/prebuilts/clang/ohos/linux-x86_64/llvm
WORK=${WORK:-/home/beichen/wt_rt/dsoftbus}
CASE=/mnt/c/Users/lenovo/WorkBuddy/2026-08-31-16-30-31/WildTrace
SYSINC="-I$SYS/usr/include/x86_64-linux-ohos -I$SYS/usr/include"

FLAGS="--target=x86_64-linux-ohos --sysroot=$SYS -fPIC -std=c++17 -O1 -g -D__MUSL__ -fno-rtti -Wno-everything -fsanitize=address -fno-omit-frame-pointer"
CXX="$LLVM/bin/clang++"

LIBDIRS="$WORK:$SYS/usr/lib/x86_64-linux-ohos:$LLVM/lib/x86_64-linux-ohos"
LIBDIRS+=":$LLVM/lib/clang/15.0.4/lib/x86_64-linux-ohos"
for d in $(find "$OUT" -type f -name "*.so" -not -path "*/lib.unstripped/*" -printf "%h\n" 2>/dev/null | sort -u); do
    LIBDIRS+=":$d"
done

: > "$WORK/missing.txt"
for round in 1 2 3 4; do
    echo "[round $round]"
    if [ -s "$WORK/missing.txt" ]; then
        python "$CASE/tools/harness/repro/dsoftbus/gen_stubs.py" "$WORK/missing.txt" "$WORK/stubs.c"
        $CXX $FLAGS $SYSINC -c "$WORK/stubs.c" -o "$WORK/stubs.o" || { echo "stub compile failed"; exit 1; }
    fi
    $CXX $FLAGS -o "$WORK/fuzz_tlv" "$WORK/fuzz.o" "$WORK/tppd.o" "$WORK/softbus_proxychannel_message.o" "$WORK/stubs.o" \
        -Wl,--unresolved-symbols=ignore-all 2>/dev/null || { echo "link failed"; exit 1; }

    out=$(cd "$WORK" && ASAN_OPTIONS=detect_leaks=0 "$SYS/usr/lib/x86_64-linux-ohos/libc.so" \
          --library-path "$LIBDIRS" ./fuzz_tlv 1 2>&1)
    echo "$out" | grep -oE "symbol not found: [^ ]*|: [A-Za-z_][A-Za-z0-9_]*: symbol not found" | head -3
    if echo "$out" | grep -q "symbol not found"; then
        echo "$out" | grep -oE "relocating [^:]*: [A-Za-z_][A-Za-z0-9_]*: symbol not found" \
            | sed 's/.*: \([A-Za-z_][A-Za-z0-9_]*\): symbol not found/\1/' | sort -u >> "$WORK/missing.txt"
        sort -u "$WORK/missing.txt" -o "$WORK/missing.txt"
    else
        echo "  loader satisfied"
        break
    fi
done
echo "symbols stubbed: $(grep -c . "$WORK/missing.txt" 2>/dev/null || echo 0)"
