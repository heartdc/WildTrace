/* Real-library client for color_manager CJ FFI null out-pointer deref.
 *
 * Target: real libcj_color_manager_ffi.z.so
 *   CJ_ColorMgrGetGamma(int64_t id, int32_t* errCode)
 *   CJ_ColorMgrGetColorSpaceName(int64_t id, int32_t* errCode)
 *
 * Exported functions dereference errCode without a null check, including on
 * the invalid-id error path (`*errCode = ...`).  Passing errCode=nullptr with
 * id=0 writes to address 0 -> SIGSEGV.
 *
 *   ./client <lib> control  -> errCode valid, id=0, returns normally
 *   ./client <lib> trigger  -> errCode=nullptr, id=0
 */
#include <dlfcn.h>
#include <cstdint>
#include <cstdio>
#include <cstring>

struct ColorSpacePrimaries {
    float rX;
    float rY;
    float gX;
    float gY;
    float bX;
    float bY;
    float wX;
    float wY;
};

using CreateFn = int64_t (*)(ColorSpacePrimaries, float, int32_t *);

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
    auto create = reinterpret_cast<CreateFn>(dlsym(h, "CJ_ColorMgrCreate"));
    if (create == nullptr) {
        fprintf(stderr, "[run] dlsym failed: %s\n", dlerror());
        return 2;
    }
    int32_t err = -1;
    int32_t *errPtr = control ? &err : nullptr;
    ColorSpacePrimaries primaries = { 0.64f, 0.33f, 0.30f, 0.60f, 0.15f, 0.06f, 0.3127f, 0.3290f };
    fprintf(stderr, "[run] %s CJ_ColorMgrCreate(errCode=%p)\n",
        control ? "control" : "trigger", static_cast<void *>(errPtr));
    fflush(stderr);
    int64_t id = create(primaries, 2.2f, errPtr);
    fprintf(stderr, "[run] returned id=%lld err=%d\n", static_cast<long long>(id), err);
    fflush(stderr);
    return 0;
}
