#!/bin/bash
# List the Ffi* exports of the CJ libraries that ship with this tree, so the
# remaining entry points can be triaged against source without rebuilding.
set -u
OUT=/home/beichen/oh/out/x86_64_virt
NM=/home/beichen/oh/prebuilts/clang/ohos/linux-x86_64/llvm/bin/llvm-nm

for rel in \
    ability/ability_runtime/libcj_ability_ffi.z.so \
    ability/ability_runtime/libcj_context_ffi.z.so \
    multimedia/image_framework/libcj_image_ffi.z.so \
    graphic/graphic_2d/libcj_color_manager_ffi.z.so ; do
    p="$OUT/$rel"
    [ -f "$p" ] || { echo "== $rel : MISSING =="; continue; }
    echo "== $rel =="
    readelf --dyn-syms -W "$p" 2>/dev/null \
        | grep " FUNC " | grep -oE "Ffi[A-Za-z0-9_]+" | sort -u | head -14
    echo
done
