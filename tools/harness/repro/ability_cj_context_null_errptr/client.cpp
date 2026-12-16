/* Real-library client for ability_runtime CJ ApplicationContext FFI null errCode deref.
 *
 * Target: real libcj_ability_ffi.z.so
 *   FfiCJApplicationContextSetColorMode(int64_t id, int32_t colorMode, int32_t *errCode)
 *   FfiCJApplicationContextClearUpApplicationData(int64_t id, int32_t *errCode)
 *   FfiCJApplicationContextOnOnEnvironment(int64_t id, ..., int32_t *errCode)
 *
 * All ApplicationContext FFI wrappers resolve the context via
 * FFI::FFIData::GetData<CJApplicationContext>(id) and, when the handle is
 * unknown (context == nullptr), immediately execute
 *     *errCode = ERR_ABILITY_RUNTIME_EXTERNAL_INVALID_PARAMETER;
 * without checking errCode for null.  Passing id = -1 and errCode = nullptr
 * writes to address 0 -> SIGSEGV.
 *
 *   ./client <lib> control  -> unknown id, valid &err, returns normally with err set
 *   ./client <lib> trigger  -> unknown id, errCode=nullptr
 */
#include <dlfcn.h>
#include <cstdint>
#include <cstdio>
#include <cstring>

using SetColorModeFn = void (*)(int64_t, int32_t, int32_t *);
using ClearDataFn = void (*)(int64_t, int32_t *);

int main(int argc, char **argv)
{
    if (argc < 3) {
        fprintf(stderr, "usage: %s <lib> <control|trigger>\n", argv[0]);
        return 2;
    }
    const bool control = (strcmp(argv[2], "control") == 0);
    void *h = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (h == nullptr) {
        fprintf(stderr, "[run] dlopen failed: %s\n", dlerror());
        return 2;
    }
    auto setColorMode = reinterpret_cast<SetColorModeFn>(
        dlsym(h, "FfiCJApplicationContextSetColorMode"));
    auto clearData = reinterpret_cast<ClearDataFn>(
        dlsym(h, "FfiCJApplicationContextClearUpApplicationData"));
    if (setColorMode == nullptr || clearData == nullptr) {
        fprintf(stderr, "[run] dlsym failed: %s\n", dlerror());
        return 2;
    }
    int32_t err = -12345;
    int32_t *errPtr = control ? &err : nullptr;
    fprintf(stderr, "[run] %s FfiCJApplicationContextSetColorMode(id=-1, colorMode=0, errCode=%p)\n",
        control ? "control" : "trigger", static_cast<void *>(errPtr));
    fflush(stderr);
    setColorMode(-1, 0, errPtr);
    fprintf(stderr, "[run] returned err=%d\n", err);
    fflush(stderr);
    if (control) {
        err = -12345;
        fprintf(stderr, "[run] control FfiCJApplicationContextClearUpApplicationData(id=-1, errCode=%p)\n",
            static_cast<void *>(&err));
        fflush(stderr);
        clearData(-1, &err);
        fprintf(stderr, "[run] returned err=%d\n", err);
        fflush(stderr);
    }
    return 0;
}
