#!/bin/bash
# Run poc_resinfo on the musl loader, auto-stubbing whatever the loader needs.
set -u
OH=/home/beichen/oh
OUT=$OH/out/x86_64_virt
SYS=$OUT/obj/third_party/musl
LLVM=$OH/prebuilts/clang/ohos/linux-x86_64/llvm
WORK=${WORK:-/home/beichen/wt_rt/bndk}
CASE=/mnt/c/Users/lenovo/WorkBuddy/2026-08-31-16-30-31/WildTrace
EV=$CASE/tools/harness/repro/bundle_ndk/evidence
mkdir -p "$EV"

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
    if [ -s "$WORK/missing.txt" ]; then
        python "$CASE/tools/harness/repro/dsoftbus/gen_stubs.py" "$WORK/missing.txt" "$WORK/stubs2.c" >/dev/null
        $CXX $FLAGS $SYSINC -c "$WORK/stubs2.c" -o "$WORK/stubs2.o" || exit 1
    else
        : > "$WORK/stubs2.c"
        $CXX $FLAGS $SYSINC -x c++ -c /dev/null -o "$WORK/stubs2.o" 2>/dev/null || true
    fi
    $CXX $FLAGS -o "$WORK/poc_resinfo" "$WORK/poc.o" "$WORK/resinfo.o" "$WORK/stubs.o" "$WORK/stubs2.o" \
        -Wl,--unresolved-symbols=ignore-all 2>/dev/null || { echo "link failed"; exit 1; }

    out=$(cd "$WORK" && ASAN_OPTIONS=detect_leaks=0 "$SYS/usr/lib/x86_64-linux-ohos/libc.so" \
          --library-path "$LIBDIRS" ./poc_resinfo destroy 2>&1)
    if echo "$out" | grep -q "symbol not found"; then
        echo "$out" | grep -oE "relocating [^:]*: [A-Za-z_][A-Za-z0-9_]*: symbol not found" \
            | sed 's/.*: \([A-Za-z_][A-Za-z0-9_]*\): symbol not found/\1/' | sort -u >> "$WORK/missing.txt"
        sort -u "$WORK/missing.txt" -o "$WORK/missing.txt"
    else
        echo "loader ok (stubbed $(grep -c . "$WORK/missing.txt" 2>/dev/null || echo 0))"
        break
    fi
done

for mode in destroy create; do
    ( cd "$WORK" && ASAN_OPTIONS=detect_leaks=0 "$SYS/usr/lib/x86_64-linux-ohos/libc.so" \
        --library-path "$LIBDIRS" ./poc_resinfo "$mode" > "$EV/${mode}.log" 2>&1 )
    echo "  $mode: run_exit=$?"
done
echo "--- create 摘要 ---"
grep -E "case=|ERROR: AddressSanitizer|SUMMARY" "$EV/create.log" | head -4
