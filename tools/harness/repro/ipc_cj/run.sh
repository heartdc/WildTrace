#!/bin/bash
# Run the CJ IPC null-array client against the real libcj_ipc_ffi.z.so.
#
# This case was originally verified by hand in an earlier session with nothing
# archived (see docs/analysis/EVIDENCE_AUDIT_20261211.md). This script restores
# the missing artefact trail: compile the client, run it on the musl loader with
# the tree's libraries, keep both logs.
#
#   ./run.sh          -> both cases, logs under evidence/
set -u
OH=/home/beichen/oh
OUT=$OH/out/x86_64_virt
SYS=$OUT/obj/third_party/musl
LLVM=$OH/prebuilts/clang/ohos/linux-x86_64/llvm
CASE=/mnt/c/Users/lenovo/WorkBuddy/2026-08-31-16-30-31/WildTrace/cases/ipc_cj_array_null_validation
WORK=${WORK:-/home/beichen/wt_rt/ipc_rt}
mkdir -p "$WORK" "$CASE/../../tools/harness/repro/ipc_cj/evidence"

CXX="$LLVM/bin/clang++"
FLAGS="--target=x86_64-linux-ohos --sysroot=$SYS -O1 -g -D__MUSL__"

echo "[1/2] 编译客户端"
$CXX $FLAGS -o "$WORK/poc_ipc" "$CASE/poc.c" -ldl || exit 1

LIBDIRS="$WORK:$SYS/usr/lib/x86_64-linux-ohos:$LLVM/lib/x86_64-linux-ohos"
LIBDIRS+=":$LLVM/lib/clang/15.0.4/lib/x86_64-linux-ohos"
for d in $(find "$OUT" -type f -name "*.so" -not -path "*/lib.unstripped/*" -printf "%h\n" 2>/dev/null | sort -u); do
    LIBDIRS+=":$d"
done

echo "[2/2] 运行"
cd "$WORK" || exit 1
"$SYS/usr/lib/x86_64-linux-ohos/libc.so" --library-path "$LIBDIRS" \
    "$WORK/poc_ipc" "$OUT/communication/ipc/libcj_ipc_ffi.z.so" "$@"
echo "run_exit=$?"
