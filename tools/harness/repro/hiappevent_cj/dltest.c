/* Minimal loader probe: does the rebuilt hiappevent FFI library even load?
 * If this dies inside dlopen, the crash seen in the PoC is the library's own
 * static initialisation (HiLog / hiview client), not the defect under test —
 * which would mean the case cannot be driven standalone in this environment.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>

int main(int argc, char **argv)
{
    printf("before dlopen\n");
    fflush(stdout);
    void *h = dlopen(argv[1], RTLD_LAZY | RTLD_LOCAL);
    printf("after dlopen: %s\n", h ? "ok" : dlerror());
    fflush(stdout);
    return h ? 0 : 1;
}
