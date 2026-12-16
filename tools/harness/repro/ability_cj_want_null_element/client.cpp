/* Real-library client for ability_runtime CJ Want FFI null ElementName deref.
 *
 * Target: real out/x86_64_virt/ability/ability_runtime/libcj_ability_ffi.z.so
 * Functions:
 *   FFICJElementNameCreateWithContent(deviceId,bundleName,abilityName,moduleName)
 *   FFICJWantCreateWithWantInfo(CJWantParams params) -> WantHandle
 *
 * CJWantParams.elementName is cast to AppExecFwk::ElementName* and dereferenced
 * (`want->SetElement(*element)`) without a null check.  A zero elementName
 * handle crashes the calling process.
 *
 *   ./client <lib> control  -> valid ElementName handle
 *   ./client <lib> trigger  -> elementName = nullptr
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

using CreateElementFn = void *(*)(char *, char *, char *, char *);
using CreateWantFn = void *(*)(CJWantParams);
using DeleteElementFn = void (*)(void *);
using DeleteWantFn = void (*)(void *);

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
    auto create_element = reinterpret_cast<CreateElementFn>(dlsym(h, "FFICJElementNameCreateWithContent"));
    auto create_want = reinterpret_cast<CreateWantFn>(dlsym(h, "FFICJWantCreateWithWantInfo"));
    auto delete_element = reinterpret_cast<DeleteElementFn>(dlsym(h, "FFICJElementNameDelete"));
    auto delete_want = reinterpret_cast<DeleteWantFn>(dlsym(h, "FFICJWantDelete"));
    if (create_element == nullptr || create_want == nullptr) {
        fprintf(stderr, "[run] dlsym failed: %s\n", dlerror());
        return 2;
    }

    void *element = nullptr;
    if (control) {
        element = create_element(
            const_cast<char *>(""), const_cast<char *>("com.example.test"),
            const_cast<char *>("MainAbility"), const_cast<char *>(""));
        fprintf(stderr, "[run] control valid ElementName handle=%p\n", element);
        if (element == nullptr) {
            fprintf(stderr, "[run] element creation failed\n");
            return 3;
        }
    }

    CJWantParams params;
    (void)memset(&params, 0, sizeof(params));
    params.elementName = element;
    params.uri = const_cast<char *>("");
    params.action = const_cast<char *>("");
    params.wantType = const_cast<char *>("");
    params.parameters = const_cast<char *>("{}");
    fprintf(stderr, "[run] %s FFICJWantCreateWithWantInfo elementName=%p\n",
        control ? "control" : "trigger", params.elementName);
    fflush(stderr);

    void *want = create_want(params);
    fprintf(stderr, "[run] FFICJWantCreateWithWantInfo returned %p\n", want);
    fflush(stderr);
    if (want != nullptr && delete_want != nullptr) {
        delete_want(want);
    }
    if (element != nullptr && delete_element != nullptr) {
        delete_element(element);
    }
    return 0;
}
