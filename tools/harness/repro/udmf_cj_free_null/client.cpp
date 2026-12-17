/* Real-library client for UDMF CJ FFI free helpers dereferencing NULL.
 *
 * Target: real libcj_unified_data_channel_ffi.z.so
 *   void FfiUDMFFreeDataProperties(CUnifiedDataProperties *properties);
 *   void FfiUDMFFreeCArrString(CArrString *arrStr);
 *   void FfiUDMFFreeCRecord(CRecord *record);
 *   void FfiUDMFFreeCjValueType(CJValueType *val);
 *
 * Four exported free helpers dereference their pointer argument without a
 * null check, while sibling helpers FfiUDMFFreeStringData (free(NULL)) and
 * FfiUDMFFreeArrI64Data (explicit null check) safely accept NULL.
 *
 *   ./client <lib> control          -> free(NULL) siblings return normally
 *   ./client <lib> trigger_props    -> FfiUDMFFreeDataProperties(NULL)
 *   ./client <lib> trigger_arrstr   -> FfiUDMFFreeCArrString(NULL)
 *   ./client <lib> trigger_record   -> FfiUDMFFreeCRecord(NULL)
 *   ./client <lib> trigger_valtype  -> FfiUDMFFreeCjValueType(NULL)
 */
#include <dlfcn.h>
#include <cstdint>
#include <cstdio>
#include <cstring>

using FreePropsFn = void (*)(void *);
using FreeArrStrFn = void (*)(void *);
using FreeRecordFn = void (*)(void *);
using FreeValTypeFn = void (*)(void *);
using FreeStrFn = void (*)(char *);
using FreeArrI64Fn = void (*)(void *);

int main(int argc, char **argv)
{
    setvbuf(stdout, nullptr, _IONBF, 0);
    setvbuf(stderr, nullptr, _IONBF, 0);
    if (argc < 3) {
        fprintf(stderr, "usage: %s <lib> <control|trigger_props|trigger_arrstr|trigger_record|trigger_valtype>\n", argv[0]);
        return 2;
    }
    const char *mode = argv[2];
    void *h = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (h == nullptr) {
        fprintf(stderr, "[run] dlopen failed: %s\n", dlerror());
        return 2;
    }
    auto freeProps = reinterpret_cast<FreePropsFn>(dlsym(h, "FfiUDMFFreeDataProperties"));
    auto freeArrStr = reinterpret_cast<FreeArrStrFn>(dlsym(h, "FfiUDMFFreeCArrString"));
    auto freeRecord = reinterpret_cast<FreeRecordFn>(dlsym(h, "FfiUDMFFreeCRecord"));
    auto freeValType = reinterpret_cast<FreeValTypeFn>(dlsym(h, "FfiUDMFFreeCjValueType"));
    auto freeStr = reinterpret_cast<FreeStrFn>(dlsym(h, "FfiUDMFFreeStringData"));
    auto freeArrI64 = reinterpret_cast<FreeArrI64Fn>(dlsym(h, "FfiUDMFFreeArrI64Data"));
    if (freeProps == nullptr || freeArrStr == nullptr || freeRecord == nullptr || freeValType == nullptr ||
        freeStr == nullptr || freeArrI64 == nullptr) {
        fprintf(stderr, "[run] dlsym failed: %s\n", dlerror());
        return 2;
    }

    if (strcmp(mode, "control") == 0) {
        fprintf(stderr, "[run] control FfiUDMFFreeStringData(NULL)\n");
        freeStr(nullptr);
        fprintf(stderr, "[run] control FfiUDMFFreeArrI64Data(NULL)\n");
        freeArrI64(nullptr);
        fprintf(stderr, "[run] control siblings returned\n");
        return 0;
    }

    if (strcmp(mode, "trigger_props") == 0) {
        fprintf(stderr, "[run] trigger FfiUDMFFreeDataProperties(NULL)\n");
        freeProps(nullptr);
    } else if (strcmp(mode, "trigger_arrstr") == 0) {
        fprintf(stderr, "[run] trigger FfiUDMFFreeCArrString(NULL)\n");
        freeArrStr(nullptr);
    } else if (strcmp(mode, "trigger_record") == 0) {
        fprintf(stderr, "[run] trigger FfiUDMFFreeCRecord(NULL)\n");
        freeRecord(nullptr);
    } else if (strcmp(mode, "trigger_valtype") == 0) {
        fprintf(stderr, "[run] trigger FfiUDMFFreeCjValueType(NULL)\n");
        freeValType(nullptr);
    } else {
        fprintf(stderr, "[run] unknown mode %s\n", mode);
        return 2;
    }
    fprintf(stderr, "[run] returned unexpectedly\n");
    return 0;
}
