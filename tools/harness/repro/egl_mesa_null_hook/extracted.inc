/* Verbatim excerpt from foundation/graphic/graphic_2d/frameworks/opengl_wrapper/src/EGL/egl.cpp
 * L20-72 (CALL_HOOK_API / CALL_HOOK_API_RET macros, both GL4/mesa and default branches)
 * and L74-80 (HOOK_API_ENTRY + include egl_hook_entries.in), 本地 2026-12-10 快照，修复前.
 * Upstream fix 9c208058 2026-12-15 guards OHOS::gWrapperHook.egl.api before the call.
 */

#ifdef OPENGL_WRAPPER_ENABLE_GL4
#undef CALL_HOOK_API
#define CALL_HOOK_API(api, ...)                                         \
    do {                                                                \
        bool eglCoreInitRet = OHOS::EglCoreInit();                      \
        if (eglCoreInitRet && OHOS::gWrapperHook.useMesa) {             \
            OHOS::gWrapperHook.egl.api(__VA_ARGS__);                    \
        } else if (eglCoreInitRet && OHOS::CheckEglWrapperApi(#api)) {  \
            OHOS::gWrapperHook.wrapper.api(__VA_ARGS__);                \
        } else {                                                        \
            WLOGE("%{public}s is invalid.", #api);                      \
        }                                                               \
    } while (0);                                                        \
}

#undef CALL_HOOK_API_RET
#define CALL_HOOK_API_RET(api, ...)                                     \
    do {                                                                \
        bool eglCoreInitRet = OHOS::EglCoreInit();                      \
        if (eglCoreInitRet && OHOS::gWrapperHook.useMesa) {             \
            return OHOS::gWrapperHook.egl.api(__VA_ARGS__);             \
        } else if (eglCoreInitRet && OHOS::CheckEglWrapperApi(#api)) {  \
            return OHOS::gWrapperHook.wrapper.api(__VA_ARGS__);         \
        } else {                                                        \
            WLOGE("%{public}s is invalid.", #api);                      \
            return 0;                                                   \
        }                                                               \
    } while (0);                                                        \
}
#else
#undef CALL_HOOK_API
#define CALL_HOOK_API(api, ...)                                         \
    do {                                                                \
        if (OHOS::EglCoreInit() && OHOS::CheckEglWrapperApi(#api)) {    \
            OHOS::gWrapperHook.wrapper.api(__VA_ARGS__);                \
        } else {                                                        \
            WLOGE("%{public}s is invalid.", #api);                      \
        }                                                               \
    } while (0);                                                        \
}

#undef CALL_HOOK_API_RET
#define CALL_HOOK_API_RET(api, ...)                                     \
    do {                                                                \
        if (OHOS::EglCoreInit() && OHOS::CheckEglWrapperApi(#api)) {    \
            return OHOS::gWrapperHook.wrapper.api(__VA_ARGS__);         \
        } else {                                                        \
            WLOGE("%{public}s is invalid.", #api);                      \
            return 0;                                                   \
        }                                                               \
    } while (0);                                                        \
}
#endif

#undef HOOK_API_ENTRY
#define HOOK_API_ENTRY(r, api, ...) r api(__VA_ARGS__) {                \

extern "C" {
#pragma GCC diagnostic ignored "-Wunused-parameter"
#include "egl_hook_entries.in"


}  // extern "C"
