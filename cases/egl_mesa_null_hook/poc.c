/* Equivalent ASan harness for the EGL wrapper null function-pointer call on the
 * mesa/GL-to-VK path (CWE-476; calling an entry point a driver does not export).
 *
 * Case: egl_mesa_null_hook
 * Defect: foundation/graphic/graphic_2d/frameworks/opengl_wrapper/src/EGL/egl.cpp
 *   (本地 2026-12-10 快照，修复前)
 *   - L20-48 (OPENGL_WRAPPER_ENABLE_GL4): CALL_HOOK_API / CALL_HOOK_API_RET enter
 *     `OHOS::gWrapperHook.egl.api(...)` whenever `OHOS::gWrapperHook.useMesa` is true,
 *     without checking that the mesa dispatch slot is non-null.
 *   - EglWrapperLoader::LoadEgl stores nullptr for every egl entry point that
 *     dlsym/eglGetProcAddress cannot resolve, so calling such an API jumps through 0.
 *   - L74-80 + egl_hook_entries.in generate the 79 exported EGL entry wrappers.
 *
 * Upstream fix 9c208058 (2026-12-15): check `if (OHOS::gWrapperHook.egl.api)` in the
 * mesa branch; log and return 0 when the driver entry is missing.
 *
 *   ./repro control   mesa entry non-null -> returns sentinel 0x1234
 *   ./repro trigger   mesa entry null     -> ASan SEGV, call through null function pointer
 */
#include "shim.h"

namespace OHOS {
EglWrapperDispatchTable gWrapperHook;
}  // namespace OHOS

#include "extracted.inc"

#include <cstdio>
#include <cstring>

static EGLImageKHR StubCreateImageKHR(EGLDisplay, EGLContext, EGLenum, EGLClientBuffer,
    const EGLint *)
{
    fprintf(stderr, "[run] stub mesa eglCreateImageKHR invoked\n");
    return reinterpret_cast<EGLImageKHR>(static_cast<uintptr_t>(0x1234));
}

int main(int argc, char **argv)
{
    const bool control = (argc > 1 && strcmp(argv[1], "control") == 0);
    OHOS::gWrapperHook.useMesa = true; /* CheckIfEnableOpengl(): NEED_OPENGL=1 && gl_to_vk support */
    if (control) {
        OHOS::gWrapperHook.egl.eglCreateImageKHR = StubCreateImageKHR;
    } else {
        /* what LoadEgl stores when the mesa driver lacks eglCreateImageKHR */
        OHOS::gWrapperHook.egl.eglCreateImageKHR = nullptr;
    }
    fprintf(stderr, "[run] %s useMesa=%d eglCreateImageKHR=%p\n",
        control ? "control" : "trigger", OHOS::gWrapperHook.useMesa ? 1 : 0,
        reinterpret_cast<void *>(OHOS::gWrapperHook.egl.eglCreateImageKHR));
    fflush(stderr);

    EGLImageKHR image = eglCreateImageKHR(nullptr, nullptr, 0, nullptr, nullptr);
    fprintf(stderr, "[run] eglCreateImageKHR returned %p\n", reinterpret_cast<void *>(image));
    fflush(stderr);
    if (control) {
        bool ok = (image == reinterpret_cast<EGLImageKHR>(static_cast<uintptr_t>(0x1234)));
        fprintf(stderr, "[run] control %s\n", ok ? "PASS" : "FAIL");
        return ok ? 0 : 1;
    }
    return 0;
}
