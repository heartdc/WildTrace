/* Real-library client for bundle_framework CJ zip FFI null errCode deref.
 *
 * Target: real libcj_bundle_manager_ffi.z.so
 *   FfiBundleManagerZipCompress(void* ffiInst, ZipCompressParam* param, int32_t* errCode)
 *   FfiBundleManagerGetOriginalSize(const char* path, int32_t* errCode)
 *
 * Every exported zip/gzip/checksum FFI entry stores `*errCode = 0` before
 * validating errCode.  Passing errCode=nullptr writes to address 0 -> SIGSEGV.
 *
 *   ./client <lib> control  -> valid errCode, compress "hello", returns normally
 *   ./client <lib> trigger  -> errCode=nullptr, compress "hello"
 */
#include <dlfcn.h>
#include <cstdint>
#include <cstdio>
#include <cstring>

struct ZipCompressParam {
    uint8_t* destBuf;
    int64_t destBufLen;
    uint8_t* srcBuf;
    int64_t srcBufLen;
    int32_t outStatus;
    int64_t outDestLen;
    int32_t level;
};

using InstCreateFn = void* (*)();
using InstDestroyFn = void (*)(void*);
using CompressFn = void (*)(void*, ZipCompressParam*, int32_t*);
using OriginalSizeFn = int64_t (*)(const char*, int32_t*);

int main(int argc, char** argv)
{
    if (argc < 3) {
        fprintf(stderr, "usage: %s <lib> <control|trigger>\n", argv[0]);
        return 2;
    }
    const bool control = (strcmp(argv[2], "control") == 0);
    void* h = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (h == nullptr) {
        fprintf(stderr, "[run] dlopen failed: %s\n", dlerror());
        return 2;
    }
    auto create = reinterpret_cast<InstCreateFn>(dlsym(h, "FfiBundleManagerZipInstCreate"));
    auto destroy = reinterpret_cast<InstDestroyFn>(dlsym(h, "FfiBundleManagerZipInstDestroy"));
    auto compress = reinterpret_cast<CompressFn>(dlsym(h, "FfiBundleManagerZipCompress"));
    if (create == nullptr || destroy == nullptr || compress == nullptr) {
        fprintf(stderr, "[run] dlsym failed: %s\n", dlerror());
        return 2;
    }
    void* inst = create();
    uint8_t dest[128] = {0};
    const char src[] = "hello-real-lib";
    ZipCompressParam param = { dest, 128, reinterpret_cast<uint8_t*>(const_cast<char*>(src)),
        static_cast<int64_t>(sizeof(src) - 1), -1, -1, 6 };
    int32_t err = -1;
    int32_t* errPtr = control ? &err : nullptr;
    fprintf(stderr, "[run] %s FfiBundleManagerZipCompress(inst=%p, destBufLen=%lld, errCode=%p)\n",
        control ? "control" : "trigger", inst, static_cast<long long>(param.destBufLen),
        static_cast<void*>(errPtr));
    fflush(stderr);
    compress(inst, &param, errPtr);
    fprintf(stderr, "[run] returned err=%d outStatus=%d outDestLen=%lld\n",
        err, param.outStatus, static_cast<long long>(param.outDestLen));
    fflush(stderr);
    destroy(inst);
    return 0;
}
