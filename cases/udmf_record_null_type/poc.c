/* Real-library client for UDMF CJ FFI null-type record state bug.
 *
 * Target: real libcj_unified_data_channel_ffi.z.so
 *   FfiUDMFUnifiedRecordConstructorwithOnlyType(const char *type) -> id
 *   FfiUDMFUnifiedRecordGetType(int64_t id) -> char*
 *
 * With type == nullptr the constructor logs and returns a valid FFIData id
 * whose CUnifiedRecord::unifiedRecord_ stays nullptr; GetType() then calls
 * unifiedRecord_->GetType() without a null check -> SIGSEGV.
 *
 *   ./client <lib> control  -> type="general.file", GetType returns string
 *   ./client <lib> trigger  -> type=nullptr, GetType dereferences null
 */
#include <dlfcn.h>
#include <cstdint>
#include <cstdio>
#include <cstring>

using CtorTypeFn = int64_t (*)(const char *);
using GetTypeFn = char *(*)(int64_t);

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
    auto ctor = reinterpret_cast<CtorTypeFn>(dlsym(h, "FfiUDMFUnifiedRecordConstructorwithOnlyType"));
    auto get_type = reinterpret_cast<GetTypeFn>(dlsym(h, "FfiUDMFUnifiedRecordGetType"));
    if (ctor == nullptr || get_type == nullptr) {
        fprintf(stderr, "[run] dlsym failed: %s\n", dlerror());
        return 2;
    }
    char type[] = "general.file";
    int64_t id = ctor(control ? type : nullptr);
    fprintf(stderr, "[run] %s ConstructorwithOnlyType(%s) -> id=%lld\n",
        control ? "control" : "trigger", control ? "\"general.file\"" : "NULL",
        static_cast<long long>(id));
    if (id < 0) {
        fprintf(stderr, "[run] constructor failed\n");
        return 3;
    }
    fflush(stderr);
    char *ret = get_type(id);
    fprintf(stderr, "[run] FfiUDMFUnifiedRecordGetType returned %p (%s)\n",
        static_cast<void *>(ret), ret != nullptr ? ret : "null");
    fflush(stderr);
    return 0;
}
