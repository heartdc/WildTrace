/* Equivalent ASan harness for relational_store CJ blob null-head dereference
 * (CWE-476; ValueTypeToValueObjectBlob dereferences Uint8Array.head without check).
 *
 * Case: rdb_cj_blob_null_head
 * Source: foundation/distributeddatamgr/relational_store/frameworks/cj/src/
 *   relational_store_utils.cpp L74-81 (本地 2026-12-10 快照)
 *   for (int64_t j = 0; j < value.Uint8Array.size; j++)
 *       blob.push_back(value.Uint8Array.head[j]);  // head nullptr + size>0 -> SEGV
 *
 *   ./repro control   head points to 4 bytes, size=4 -> blob preserved
 *   ./repro trigger   head=NULL, size=4              -> ASan SEGV at head[j]
 */
#include "shim.h"

#include <cstdio>
#include <cstring>

#include "extracted.inc"

int main(int argc, char **argv)
{
    const bool control = (argc > 1 && strcmp(argv[1], "control") == 0);
    static uint8_t payload[4] = {0xDE, 0xAD, 0xBE, 0xEF};
    ValueType value {};
    value.tag = 6; /* TYPE_BLOB */
    value.Uint8Array.size = 4;
    value.Uint8Array.head = control ? payload : nullptr;
    fprintf(stderr, "[run] %s ValueType{Uint8Array.head=%p,size=%lld}\n",
        control ? "control" : "trigger", static_cast<void *>(value.Uint8Array.head),
        static_cast<long long>(value.Uint8Array.size));
    fflush(stderr);

    auto obj = ValueTypeToValueObjectBlob(value);
    const auto &blob = obj.GetBlob();
    fprintf(stderr, "[run] ValueTypeToValueObjectBlob returned blob size=%zu\n", blob.size());
    if (control) {
        bool ok = blob.size() == 4 && blob[0] == 0xDE && blob[3] == 0xEF;
        fprintf(stderr, "[run] control %s\n", ok ? "PASS" : "FAIL");
        return ok ? 0 : 1;
    }
    return 0;
}
