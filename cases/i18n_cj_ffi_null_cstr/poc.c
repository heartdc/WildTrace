/* Malformed-input client for the OpenHarmony CJ i18n FFI.
 *
 * Case: i18n-cj-ffi-null-cstr (CWE-476)
 * Source: base/global/i18n/interfaces/cj/src/i18n_ffi.cpp:52
 *         FFI_EXPORT bool FfiOHOSIsRTL(char* locale)
 *         { return LocaleConfig::IsRTL(std::string(locale)); }
 *
 * std::string(const char*) requires a non-null argument; the constructor calls
 * internal strlen first, so NULL faults inside the call rather than raising a
 * clean error. Every one of the 17 exported entry points in this directory
 * converts its char* parameter the same way.
 *
 * Build note: the CJ FFI target is `cj_i18n_ffi` (interfaces/cj/BUILD.gn:24)
 * and is absent from this tree's x86_64_virt configuration, so the client is
 * written against the exported C ABI and takes the library path as an argument.
 *
 *   cc -O1 -g -o poc_i18n poc.c -ldl
 *   ./poc_i18n <libcj_i18n_ffi.z.so> trigger
 *   ./poc_i18n <libcj_i18n_ffi.z.so> control
 *
 * Expected: trigger terminates with SIGSEGV (139); control returns a bool and
 * exits 0, showing the fault is specific to the null argument.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv)
{
    if (argc != 3 || (strcmp(argv[2], "trigger") && strcmp(argv[2], "control"))) {
        fprintf(stderr, "usage: %s <lib.so> trigger|control\n", argv[0]);
        return 2;
    }
    void *lib = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (!lib) {
        fprintf(stderr, "load_error=%s\n", dlerror());
        return 3;
    }
    bool (*is_rtl)(char *) = (bool (*)(char *))dlsym(lib, "FfiOHOSIsRTL");
    if (!is_rtl) {
        fprintf(stderr, "missing FfiOHOSIsRTL\n");
        return 4;
    }

    char *locale = strcmp(argv[2], "trigger") ? (char *)"ar" : NULL;
    printf("case=i18n_isrtl_%s arg=%s\n", argv[2], locale ? locale : "NULL");
    fflush(stdout);

    bool result = is_rtl(locale);
    printf("case=i18n_isrtl_%s returned=%d\n", argv[2], (int)result);
    return 0;
}
