/* Malformed-input client for the OpenHarmony CJ BundleManager exported ABI.
 *
 * Case: bundle_cj_ffi_null_cstr (CWE-476)
 * Source: foundation/bundlemanager/bundle_framework/interfaces/kits/cj/src/
 *         bundle_manager_ffi.cpp:108-120
 *   RetCArrString FfiGetProfileByAbility(char* moduleName,
 *                                        char* extensionAbilityName,
 *                                        char* metadataName)
 *   {
 *       auto [status, info] = BundleManagerImpl::GetProfileByAbility(
 *           std::string(moduleName), std::string(extensionAbilityName), metadataName);
 *       ...
 *   }
 * No null check on moduleName / extensionAbilityName: std::string(const char*)
 * runs strlen first, so NULL faults inside the constructor.
 *
 * Note the neighbouring FfiOHOSGetBundleInfo (same file, line 148) DOES check
 * its cBundleName — this entry point is the one that does not.
 *
 *   cc -O1 -g -o poc_bundle poc.c -ldl
 *   ./poc_bundle <lib.so> trigger|control
 *
 * control: valid names, expect a non-zero error code and a normal return.
 * trigger: moduleName=NULL, expect SIGSEGV before any IPC call.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef struct {
    char **head;
    int64_t size;
} CArrString;

typedef struct {
    int32_t code;
    CArrString value;
} RetCArrString;

typedef RetCArrString (*get_profile_fn)(char *moduleName, char *extensionAbilityName, char *metadataName);

int main(int argc, char **argv)
{
    if (argc != 3 || (strcmp(argv[2], "trigger") && strcmp(argv[2], "control"))) {
        fprintf(stderr, "usage: %s <lib.so> trigger|control\n", argv[0]);
        return 2;
    }
    void *lib = dlopen(argv[1], RTLD_LAZY | RTLD_LOCAL);
    if (!lib) {
        fprintf(stderr, "load_error=%s\n", dlerror());
        return 3;
    }
    get_profile_fn fn = (get_profile_fn)dlsym(lib, "FfiGetProfileByAbility");
    if (!fn) {
        fprintf(stderr, "missing FfiGetProfileByAbility\n");
        return 4;
    }

    char *module = strcmp(argv[2], "trigger") ? (char *)"entry" : NULL;
    char *ability = (char *)"EntryAbility";
    char *metadata = (char *)"ohos.extension.metadata";

    printf("case=bundle_profile_%s module=%s ability=%s\n",
           argv[2], module ? module : "NULL", ability);
    fflush(stdout);

    RetCArrString ret = fn(module, ability, metadata);
    printf("case=bundle_profile_%s returned code=%d size=%lld\n",
           argv[2], ret.code, (long long)ret.value.size);
    return 0;
}
