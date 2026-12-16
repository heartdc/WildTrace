/* Real-library client for ability_runtime CJ Want FFI null handle deref.
 *
 * Target: real out/x86_64_virt/ability/ability_runtime/libcj_ability_ffi.z.so
 * Functions:
 *   FFICJWantGetWantInfo(WantHandle want)  -> CJWantParams*
 *   FFICJWantGetWantInfoV2(WantHandle want)-> CJWantParamsV2*
 *
 * Neither getter checks `want` before casting it to AAFwk::Want* and calling
 * actualWant->GetElement().  A null WantHandle dereferences null inside the
 * library (unlike FFICJWantDelete / FFICJWantAddEntity, which guard null).
 *
 *   ./client <lib> control  -> create a real Want, get its info, print fields
 *   ./client <lib> trigger  -> FFICJWantGetWantInfo(nullptr)
 */
#include <dlfcn.h>
#include <cstdint>
#include <cstdio>
#include <cstring>

struct CJWantParams {
    void *elementName;
    uint32_t flags;
    char *uri;
    char *action;
    void *entities;
    char *wantType;
    char *parameters;
};

struct CJWantParamsV2 {
    void *elementName;
    uint32_t flags;
    char *uri;
    char *action;
    void *entities;
    char *wantType;
    char *parameters;
    void *fdsHead;
    int64_t fdsSize;
};

using CreateElementFn = void *(*)(char *, char *, char *, char *);
using CreateWantFn = void *(*)(CJWantParams);
using GetInfoFn = CJWantParams *(*)(void *);
using GetInfoV2Fn = CJWantParamsV2 *(*)(void *);
using DeleteWantFn = void (*)(void *);
using DeleteParamsFn = void (*)(CJWantParams *);
using DeleteParamsV2Fn = void (*)(CJWantParamsV2 *);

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
    auto createElement = reinterpret_cast<CreateElementFn>(dlsym(h, "FFICJElementNameCreateWithContent"));
    auto createWant = reinterpret_cast<CreateWantFn>(dlsym(h, "FFICJWantCreateWithWantInfo"));
    auto getInfo = reinterpret_cast<GetInfoFn>(dlsym(h, "FFICJWantGetWantInfo"));
    auto getInfoV2 = reinterpret_cast<GetInfoV2Fn>(dlsym(h, "FFICJWantGetWantInfoV2"));
    auto deleteWant = reinterpret_cast<DeleteWantFn>(dlsym(h, "FFICJWantDelete"));
    auto deleteParams = reinterpret_cast<DeleteParamsFn>(dlsym(h, "FFICJWantParamsDelete"));
    auto deleteParamsV2 = reinterpret_cast<DeleteParamsV2Fn>(dlsym(h, "FFICJWantParamsDeleteV2"));
    if (createElement == nullptr || createWant == nullptr || getInfo == nullptr ||
        getInfoV2 == nullptr || deleteWant == nullptr || deleteParams == nullptr || deleteParamsV2 == nullptr) {
        fprintf(stderr, "[run] dlsym failed: %s\n", dlerror());
        return 2;
    }

    if (control) {
        void *element = createElement(const_cast<char *>(""), const_cast<char *>("com.example.test"),
            const_cast<char *>("MainAbility"), const_cast<char *>(""));
        if (element == nullptr) {
            fprintf(stderr, "[run] element creation failed\n");
            return 3;
        }
        CJWantParams p;
        (void)memset(&p, 0, sizeof(p));
        p.elementName = element;
        p.uri = const_cast<char *>("ohos://demo");
        p.action = const_cast<char *>("act.demo");
        p.wantType = const_cast<char *>("");
        p.parameters = const_cast<char *>("{}");
        void *want = createWant(p);
        fprintf(stderr, "[run] control created WantHandle=%p\n", want);
        if (want != nullptr) {
            CJWantParams *info = getInfo(want);
            fprintf(stderr, "[run] GetWantInfo returned %p uri=%s action=%s\n",
                static_cast<void *>(info), info ? info->uri : "(null)", info ? info->action : "(null)");
            if (info != nullptr) {
                deleteParams(info);
            }
            CJWantParamsV2 *infoV2 = getInfoV2(want);
            fprintf(stderr, "[run] GetWantInfoV2 returned %p uri=%s action=%s\n",
                static_cast<void *>(infoV2), infoV2 ? infoV2->uri : "(null)",
                infoV2 ? infoV2->action : "(null)");
            if (infoV2 != nullptr) {
                deleteParamsV2(infoV2);
            }
            deleteWant(want);
        }
        return 0;
    }

    fprintf(stderr, "[run] trigger FFICJWantGetWantInfo(nullptr)\n");
    fflush(stderr);
    CJWantParams *info = getInfo(nullptr);
    fprintf(stderr, "[run] returned %p\n", static_cast<void *>(info));
    fflush(stderr);
    return 0;
}
