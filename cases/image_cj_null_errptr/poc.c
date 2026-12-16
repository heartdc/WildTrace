/* Real-library client for image_framework CJ FFI null errCode deref.
 *
 * Target: real libcj_image_ffi.z.so
 *   FfiOHOSCreateImageSourceByPath(char* uri, uint32_t* errCode)
 *   FfiOHOSCreateImageSourceByFd(int fd, uint32_t* errCode)
 *
 * ImageSource/ImagePacker CJ FFI wrappers pass `*errCode` straight into the
 * native ImageSource::Create* call and then test `*errCode != SUCCESS_CODE`
 * without checking errCode for null.  Passing errCode=nullptr dereferences
 * address 0 in the exported wrapper.
 *
 *   ./client <lib> control  -> invalid path, valid &err, returns INIT_FAILED with err set
 *   ./client <lib> trigger  -> invalid path, errCode=nullptr
 */
#include <dlfcn.h>
#include <cstdint>
#include <cstdio>
#include <cstring>

using CreateByPathFn = int64_t (*)(char *, uint32_t *);
using CreateByFdFn = int64_t (*)(int32_t, uint32_t *);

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
    auto byPath = reinterpret_cast<CreateByPathFn>(dlsym(h, "FfiOHOSCreateImageSourceByPath"));
    auto byFd = reinterpret_cast<CreateByFdFn>(dlsym(h, "FfiOHOSCreateImageSourceByFd"));
    if (byPath == nullptr || byFd == nullptr) {
        fprintf(stderr, "[run] dlsym failed: %s\n", dlerror());
        return 2;
    }
    uint32_t err = 0xdeadbeefu;
    uint32_t *errPtr = control ? &err : nullptr;
    fprintf(stderr, "[run] %s FfiOHOSCreateImageSourceByPath(uri=\"/nonexistent-img\", errCode=%p)\n",
        control ? "control" : "trigger", static_cast<void *>(errPtr));
    fflush(stderr);
    int64_t ret = byPath(const_cast<char *>("/nonexistent-img"), errPtr);
    fprintf(stderr, "[run] returned id=%lld err=%u\n", static_cast<long long>(ret), err);
    fflush(stderr);
    if (control) {
        err = 0xdeadbeefu;
        fprintf(stderr, "[run] control FfiOHOSCreateImageSourceByFd(fd=-1, errCode=%p)\n",
            static_cast<void *>(&err));
        fflush(stderr);
        ret = byFd(-1, &err);
        fprintf(stderr, "[run] returned id=%lld err=%u\n", static_cast<long long>(ret), err);
        fflush(stderr);
    }
    return 0;
}
