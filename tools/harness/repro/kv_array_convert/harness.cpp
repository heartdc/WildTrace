/* Equivalent ASan harness for the KV CJ FFI array conversion null dereference
 * (CWE-476/CWE-125; CArrEntry/CArrStr head not validated before loop).
 *
 * Case: kv_ffi_array_validation
 * Source: foundation/distributeddatamgr/kv_store/frameworks/cj/src/distributed_kv_store_impl.cpp
 *   - L373-383 CArrayEntryToEntries: loops i < cArrEntry.size and reads cArrEntry.head[i]
 *   - L423-432 CArrStrToVectorKey / L532-541 CArrStrToVectorString: same shape on cArrStr.head
 *
 *   ./repro control      head valid (1 entry / 2 strings) -> returns converted vectors
 *   ./repro trigger      CArrEntry{head=nullptr,size=1} -> SEGV reading head[0]
 *   ./repro trigger_str  CArrStr{head=nullptr,size=1}   -> SEGV reading head[0]
 */
#include "shim.h"

#include <cstdio>
#include <cstring>

#include "extracted.inc"

int main(int argc, char **argv)
{
    const char *mode = (argc > 1) ? argv[1] : "trigger";
    if (strcmp(mode, "control") == 0) {
        CEntry entry {};
        entry.key = const_cast<char *>("k0");
        CArrEntry arr {&entry, 1};
        auto entries = CArrayEntryToEntries(arr);
        char *strs[] = {const_cast<char *>("a"), const_cast<char *>("b")};
        CArrStr carr {strs, 2};
        auto keys = CArrStrToVectorKey(carr);
        auto strings = CArrStrToVectorString(carr);
        bool ok = entries.size() == 1 && entries[0].key.ToString() == "k0" &&
            keys.size() == 2 && keys[1].ToString() == "b" &&
            strings.size() == 2 && strings[1] == "b";
        fprintf(stderr, "[run] control entries=%zu keys=%zu strings=%zu %s\n",
            entries.size(), keys.size(), strings.size(), ok ? "PASS" : "FAIL");
        return ok ? 0 : 1;
    }
    if (strcmp(mode, "trigger_str") == 0) {
        CArrStr carr {nullptr, 1};
        fprintf(stderr, "[run] trigger_str CArrStr{head=nullptr,size=1}\n");
        fflush(stderr);
        auto keys = CArrStrToVectorKey(carr);
        fprintf(stderr, "[run] CArrStrToVectorKey returned %zu\n", keys.size());
        return 0;
    }
    CArrEntry arr {nullptr, 1};
    fprintf(stderr, "[run] trigger CArrEntry{head=nullptr,size=1}\n");
    fflush(stderr);
    auto entries = CArrayEntryToEntries(arr);
    fprintf(stderr, "[run] CArrayEntryToEntries returned %zu\n", entries.size());
    return 0;
}
