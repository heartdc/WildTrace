/* Minimal stand-ins for the EGL wrapper mesa null hook harness.
 *
 * What is OpenHarmony code (verbatim):
 *   - extracted.inc : CALL_HOOK_API / CALL_HOOK_API_RET / HOOK_API_ENTRY macros and the
 *                     include of egl_hook_entries.in from egl.cpp (L20-48, L74-80)
 *   - egl_hook_entries.in : all 79 real generated EGL entry functions (verbatim copy)
 * Shim types mirror EGL/egl.h + egl_defs.h fields; EglCoreInit returns true and
 * gWrapperHook.useMesa controls the mesa branch; gWrapperHook.wrapper/esl tables
 * are null-initialized like the loader does when a driver entry is missing.
 */
#ifndef WT_EGL_MESA_NULL_HOOK_SHIM_H
#define WT_EGL_MESA_NULL_HOOK_SHIM_H

#include <cstdint>
#include <cstddef>

using EGLBoolean = unsigned int;
using EGLint = int;
using EGLenum = unsigned int;
using EGLAttrib = intptr_t;
using EGLTime = uint64_t;
using EGLTimeKHR = uint64_t;
using EGLuint64KHR = uint64_t;
using EGLnsecsANDROID = int64_t;
using EGLNativeDisplayType = void *;
using EGLNativePixmapType = void *;
using EGLNativeFileDescriptorKHR = int;
using NativePixmapType = void *;
using NativeWindowType = void *;
using EGLDisplay = void *;
using EGLConfig = void *;
using EGLSurface = void *;
using EGLContext = void *;
using EGLClientBuffer = void *;
using EGLImage = void *;
using EGLImageKHR = void *;
using EGLSync = void *;
using EGLSyncKHR = void *;
using EGLStreamKHR = void *;
using __eglMustCastToProperFunctionPointerType = void (*)(void);
struct AHardwareBuffer;
struct OH_NativeBuffer;
using EGLSetBlobFuncANDROID = void (*)(const void *, size_t, const void *, size_t);
using EGLGetBlobFuncANDROID = size_t (*)(const void *, size_t, void *, size_t);

namespace OHOS {
struct EglHookTable {
    EGLBoolean (*eglChooseConfig)(EGLDisplay, const EGLint *, EGLConfig *, EGLint, EGLint *);
    EGLBoolean (*eglCopyBuffers)(EGLDisplay, EGLSurface, NativePixmapType);
    EGLContext (*eglCreateContext)(EGLDisplay, EGLConfig, EGLContext, const EGLint *);
    EGLSurface (*eglCreatePbufferSurface)(EGLDisplay, EGLConfig, const EGLint *);
    EGLSurface (*eglCreatePixmapSurface)(EGLDisplay, EGLConfig, EGLNativePixmapType, const EGLint *);
    EGLSurface (*eglCreateWindowSurface)(EGLDisplay, EGLConfig, NativeWindowType, const EGLint *);
    EGLBoolean (*eglDestroyContext)(EGLDisplay, EGLContext);
    EGLBoolean (*eglDestroySurface)(EGLDisplay, EGLSurface);
    EGLBoolean (*eglGetConfigAttrib)(EGLDisplay, EGLConfig, EGLint, EGLint *);
    EGLBoolean (*eglGetConfigs)(EGLDisplay, EGLConfig *, EGLint, EGLint *);
    EGLDisplay (*eglGetCurrentDisplay)(void);
    EGLSurface (*eglGetCurrentSurface)(EGLint);
    EGLDisplay (*eglGetDisplay)(EGLNativeDisplayType);
    EGLint (*eglGetError)(void);
    __eglMustCastToProperFunctionPointerType (*eglGetProcAddress)(const char *);
    EGLBoolean (*eglInitialize)(EGLDisplay, EGLint *, EGLint *);
    EGLBoolean (*eglMakeCurrent)(EGLDisplay, EGLSurface, EGLSurface, EGLContext);
    EGLBoolean (*eglQueryContext)(EGLDisplay, EGLContext, EGLint, EGLint *);
    const char * (*eglQueryString)(EGLDisplay, EGLint);
    EGLBoolean (*eglQuerySurface)(EGLDisplay, EGLSurface, EGLint, EGLint *);
    EGLBoolean (*eglSwapBuffers)(EGLDisplay, EGLSurface);
    EGLBoolean (*eglTerminate)(EGLDisplay);
    EGLBoolean (*eglWaitGL)(void);
    EGLBoolean (*eglWaitNative)(EGLint);
    EGLBoolean (*eglBindTexImage)(EGLDisplay, EGLSurface, EGLint);
    EGLBoolean (*eglReleaseTexImage)(EGLDisplay, EGLSurface, EGLint);
    EGLBoolean (*eglSurfaceAttrib)(EGLDisplay, EGLSurface, EGLint, EGLint);
    EGLBoolean (*eglSwapInterval)(EGLDisplay, EGLint);
    EGLBoolean (*eglBindAPI)(EGLenum);
    EGLBoolean (*eglQueryAPI)(void);
    EGLSurface (*eglCreatePbufferFromClientBuffer)(EGLDisplay, EGLenum, EGLClientBuffer, EGLConfig, const EGLint *);
    EGLBoolean (*eglReleaseThread)(void);
    EGLBoolean (*eglWaitClient)(void);
    EGLContext (*eglGetCurrentContext)(void);
    EGLSync (*eglCreateSync)(EGLDisplay, EGLenum, const EGLAttrib *);
    EGLBoolean (*eglDestroySync)(EGLDisplay, EGLSync);
    EGLint (*eglClientWaitSync)(EGLDisplay, EGLSync, EGLint, EGLTime);
    EGLBoolean (*eglGetSyncAttrib)(EGLDisplay, EGLSync, EGLint, EGLAttrib *);
    EGLImage (*eglCreateImage)(EGLDisplay, EGLContext, EGLenum, EGLClientBuffer, const EGLAttrib *);
    EGLBoolean (*eglDestroyImage)(EGLDisplay, EGLImage);
    EGLDisplay (*eglGetPlatformDisplay)(EGLenum, void *, const EGLAttrib *);
    EGLSurface (*eglCreatePlatformWindowSurface)(EGLDisplay, EGLConfig, void *, const EGLAttrib *);
    EGLSurface (*eglCreatePlatformPixmapSurface)(EGLDisplay, EGLConfig, void *, const EGLAttrib *);
    EGLBoolean (*eglWaitSync)(EGLDisplay, EGLSync, EGLint);
    EGLBoolean (*eglLockSurfaceKHR)(EGLDisplay, EGLSurface, const EGLint *);
    EGLBoolean (*eglUnlockSurfaceKHR)(EGLDisplay, EGLSurface);
    EGLImageKHR (*eglCreateImageKHR)(EGLDisplay, EGLContext, EGLenum, EGLClientBuffer, const EGLint *);
    EGLBoolean (*eglDestroyImageKHR)(EGLDisplay, EGLImageKHR);
    EGLSyncKHR (*eglCreateSyncKHR)(EGLDisplay, EGLenum, const EGLint *);
    EGLBoolean (*eglDestroySyncKHR)(EGLDisplay, EGLSyncKHR);
    EGLint (*eglClientWaitSyncKHR)(EGLDisplay, EGLSyncKHR, EGLint, EGLTimeKHR);
    EGLBoolean (*eglGetSyncAttribKHR)(EGLDisplay, EGLSyncKHR, EGLint, EGLint *);
    EGLBoolean (*eglSignalSyncKHR)(EGLDisplay, EGLSyncKHR, EGLenum);
    EGLStreamKHR (*eglCreateStreamKHR)(EGLDisplay, const EGLint *);
    EGLBoolean (*eglDestroyStreamKHR)(EGLDisplay, EGLStreamKHR);
    EGLBoolean (*eglStreamAttribKHR)(EGLDisplay, EGLStreamKHR, EGLenum, EGLint);
    EGLBoolean (*eglQueryStreamKHR)(EGLDisplay, EGLStreamKHR, EGLenum, EGLint *);
    EGLBoolean (*eglQueryStreamu64KHR)(EGLDisplay, EGLStreamKHR, EGLenum, EGLuint64KHR *);
    EGLBoolean (*eglStreamConsumerGLTextureExternalKHR)(EGLDisplay, EGLStreamKHR);
    EGLBoolean (*eglStreamConsumerAcquireKHR)(EGLDisplay, EGLStreamKHR);
    EGLBoolean (*eglStreamConsumerReleaseKHR)(EGLDisplay, EGLStreamKHR);
    EGLSurface (*eglCreateStreamProducerSurfaceKHR)(EGLDisplay, EGLConfig, EGLStreamKHR, const EGLint *);
    EGLBoolean (*eglQueryStreamTimeKHR)(EGLDisplay, EGLStreamKHR, EGLenum, EGLTimeKHR *);
    EGLNativeFileDescriptorKHR (*eglGetStreamFileDescriptorKHR)(EGLDisplay, EGLStreamKHR);
    EGLStreamKHR (*eglCreateStreamFromFileDescriptorKHR)(EGLDisplay, EGLNativeFileDescriptorKHR);
    EGLint (*eglWaitSyncKHR)(EGLDisplay, EGLSyncKHR, EGLint);
    EGLDisplay (*eglGetPlatformDisplayEXT)(EGLenum, void *, const EGLint *);
    EGLSurface (*eglCreatePlatformWindowSurfaceEXT)(EGLDisplay, EGLConfig, void *, const EGLint *);
    EGLSurface (*eglCreatePlatformPixmapSurfaceEXT)(EGLDisplay, EGLConfig, void *, const EGLint *);
    EGLBoolean (*eglSwapBuffersWithDamageKHR)(EGLDisplay, EGLSurface, const EGLint *, EGLint);
    EGLBoolean (*eglSetDamageRegionKHR)(EGLDisplay, EGLSurface, EGLint *, EGLint);
    EGLint (*eglDupNativeFenceFDANDROID)(EGLDisplay, EGLSync);
    void (*eglSetBlobCacheFuncsANDROID)(EGLDisplay, EGLSetBlobFuncANDROID, EGLGetBlobFuncANDROID);
    EGLBoolean (*eglGetCompositorTimingSupportedANDROID)(EGLDisplay, EGLSurface, EGLint);
    EGLBoolean (*eglGetFrameTimestampSupportedANDROID)(EGLDisplay, EGLSurface, EGLint);
    EGLBoolean (*eglPresentationTimeANDROID)(EGLDisplay, EGLSurface, EGLnsecsANDROID);
    EGLBoolean (*eglSwapBuffersWithDamageEXT)(EGLDisplay, EGLSurface, const EGLint *, EGLint);
    EGLClientBuffer (*eglGetNativeClientBufferANDROID)(const struct AHardwareBuffer *);
    EGLClientBuffer (*eglGetNativeClientBufferOHOS)(OH_NativeBuffer *);
};
struct GlHookTable {
    void *table[1];
};
struct WrapperHookTable {
    EGLBoolean (*eglChooseConfig)(EGLDisplay, const EGLint *, EGLConfig *, EGLint, EGLint *);
    EGLBoolean (*eglCopyBuffers)(EGLDisplay, EGLSurface, NativePixmapType);
    EGLContext (*eglCreateContext)(EGLDisplay, EGLConfig, EGLContext, const EGLint *);
    EGLSurface (*eglCreatePbufferSurface)(EGLDisplay, EGLConfig, const EGLint *);
    EGLSurface (*eglCreatePixmapSurface)(EGLDisplay, EGLConfig, EGLNativePixmapType, const EGLint *);
    EGLSurface (*eglCreateWindowSurface)(EGLDisplay, EGLConfig, NativeWindowType, const EGLint *);
    EGLBoolean (*eglDestroyContext)(EGLDisplay, EGLContext);
    EGLBoolean (*eglDestroySurface)(EGLDisplay, EGLSurface);
    EGLBoolean (*eglGetConfigAttrib)(EGLDisplay, EGLConfig, EGLint, EGLint *);
    EGLBoolean (*eglGetConfigs)(EGLDisplay, EGLConfig *, EGLint, EGLint *);
    EGLDisplay (*eglGetCurrentDisplay)(void);
    EGLSurface (*eglGetCurrentSurface)(EGLint);
    EGLDisplay (*eglGetDisplay)(EGLNativeDisplayType);
    EGLint (*eglGetError)(void);
    __eglMustCastToProperFunctionPointerType (*eglGetProcAddress)(const char *);
    EGLBoolean (*eglInitialize)(EGLDisplay, EGLint *, EGLint *);
    EGLBoolean (*eglMakeCurrent)(EGLDisplay, EGLSurface, EGLSurface, EGLContext);
    EGLBoolean (*eglQueryContext)(EGLDisplay, EGLContext, EGLint, EGLint *);
    const char * (*eglQueryString)(EGLDisplay, EGLint);
    EGLBoolean (*eglQuerySurface)(EGLDisplay, EGLSurface, EGLint, EGLint *);
    EGLBoolean (*eglSwapBuffers)(EGLDisplay, EGLSurface);
    EGLBoolean (*eglTerminate)(EGLDisplay);
    EGLBoolean (*eglWaitGL)(void);
    EGLBoolean (*eglWaitNative)(EGLint);
    EGLBoolean (*eglBindTexImage)(EGLDisplay, EGLSurface, EGLint);
    EGLBoolean (*eglReleaseTexImage)(EGLDisplay, EGLSurface, EGLint);
    EGLBoolean (*eglSurfaceAttrib)(EGLDisplay, EGLSurface, EGLint, EGLint);
    EGLBoolean (*eglSwapInterval)(EGLDisplay, EGLint);
    EGLBoolean (*eglBindAPI)(EGLenum);
    EGLBoolean (*eglQueryAPI)(void);
    EGLSurface (*eglCreatePbufferFromClientBuffer)(EGLDisplay, EGLenum, EGLClientBuffer, EGLConfig, const EGLint *);
    EGLBoolean (*eglReleaseThread)(void);
    EGLBoolean (*eglWaitClient)(void);
    EGLContext (*eglGetCurrentContext)(void);
    EGLSync (*eglCreateSync)(EGLDisplay, EGLenum, const EGLAttrib *);
    EGLBoolean (*eglDestroySync)(EGLDisplay, EGLSync);
    EGLint (*eglClientWaitSync)(EGLDisplay, EGLSync, EGLint, EGLTime);
    EGLBoolean (*eglGetSyncAttrib)(EGLDisplay, EGLSync, EGLint, EGLAttrib *);
    EGLImage (*eglCreateImage)(EGLDisplay, EGLContext, EGLenum, EGLClientBuffer, const EGLAttrib *);
    EGLBoolean (*eglDestroyImage)(EGLDisplay, EGLImage);
    EGLDisplay (*eglGetPlatformDisplay)(EGLenum, void *, const EGLAttrib *);
    EGLSurface (*eglCreatePlatformWindowSurface)(EGLDisplay, EGLConfig, void *, const EGLAttrib *);
    EGLSurface (*eglCreatePlatformPixmapSurface)(EGLDisplay, EGLConfig, void *, const EGLAttrib *);
    EGLBoolean (*eglWaitSync)(EGLDisplay, EGLSync, EGLint);
    EGLBoolean (*eglLockSurfaceKHR)(EGLDisplay, EGLSurface, const EGLint *);
    EGLBoolean (*eglUnlockSurfaceKHR)(EGLDisplay, EGLSurface);
    EGLImageKHR (*eglCreateImageKHR)(EGLDisplay, EGLContext, EGLenum, EGLClientBuffer, const EGLint *);
    EGLBoolean (*eglDestroyImageKHR)(EGLDisplay, EGLImageKHR);
    EGLSyncKHR (*eglCreateSyncKHR)(EGLDisplay, EGLenum, const EGLint *);
    EGLBoolean (*eglDestroySyncKHR)(EGLDisplay, EGLSyncKHR);
    EGLint (*eglClientWaitSyncKHR)(EGLDisplay, EGLSyncKHR, EGLint, EGLTimeKHR);
    EGLBoolean (*eglGetSyncAttribKHR)(EGLDisplay, EGLSyncKHR, EGLint, EGLint *);
    EGLBoolean (*eglSignalSyncKHR)(EGLDisplay, EGLSyncKHR, EGLenum);
    EGLStreamKHR (*eglCreateStreamKHR)(EGLDisplay, const EGLint *);
    EGLBoolean (*eglDestroyStreamKHR)(EGLDisplay, EGLStreamKHR);
    EGLBoolean (*eglStreamAttribKHR)(EGLDisplay, EGLStreamKHR, EGLenum, EGLint);
    EGLBoolean (*eglQueryStreamKHR)(EGLDisplay, EGLStreamKHR, EGLenum, EGLint *);
    EGLBoolean (*eglQueryStreamu64KHR)(EGLDisplay, EGLStreamKHR, EGLenum, EGLuint64KHR *);
    EGLBoolean (*eglStreamConsumerGLTextureExternalKHR)(EGLDisplay, EGLStreamKHR);
    EGLBoolean (*eglStreamConsumerAcquireKHR)(EGLDisplay, EGLStreamKHR);
    EGLBoolean (*eglStreamConsumerReleaseKHR)(EGLDisplay, EGLStreamKHR);
    EGLSurface (*eglCreateStreamProducerSurfaceKHR)(EGLDisplay, EGLConfig, EGLStreamKHR, const EGLint *);
    EGLBoolean (*eglQueryStreamTimeKHR)(EGLDisplay, EGLStreamKHR, EGLenum, EGLTimeKHR *);
    EGLNativeFileDescriptorKHR (*eglGetStreamFileDescriptorKHR)(EGLDisplay, EGLStreamKHR);
    EGLStreamKHR (*eglCreateStreamFromFileDescriptorKHR)(EGLDisplay, EGLNativeFileDescriptorKHR);
    EGLint (*eglWaitSyncKHR)(EGLDisplay, EGLSyncKHR, EGLint);
    EGLDisplay (*eglGetPlatformDisplayEXT)(EGLenum, void *, const EGLint *);
    EGLSurface (*eglCreatePlatformWindowSurfaceEXT)(EGLDisplay, EGLConfig, void *, const EGLint *);
    EGLSurface (*eglCreatePlatformPixmapSurfaceEXT)(EGLDisplay, EGLConfig, void *, const EGLint *);
    EGLBoolean (*eglSwapBuffersWithDamageKHR)(EGLDisplay, EGLSurface, const EGLint *, EGLint);
    EGLBoolean (*eglSetDamageRegionKHR)(EGLDisplay, EGLSurface, EGLint *, EGLint);
    EGLint (*eglDupNativeFenceFDANDROID)(EGLDisplay, EGLSync);
    void (*eglSetBlobCacheFuncsANDROID)(EGLDisplay, EGLSetBlobFuncANDROID, EGLGetBlobFuncANDROID);
    EGLBoolean (*eglGetCompositorTimingSupportedANDROID)(EGLDisplay, EGLSurface, EGLint);
    EGLBoolean (*eglGetFrameTimestampSupportedANDROID)(EGLDisplay, EGLSurface, EGLint);
    EGLBoolean (*eglPresentationTimeANDROID)(EGLDisplay, EGLSurface, EGLnsecsANDROID);
    EGLBoolean (*eglSwapBuffersWithDamageEXT)(EGLDisplay, EGLSurface, const EGLint *, EGLint);
    EGLClientBuffer (*eglGetNativeClientBufferANDROID)(const struct AHardwareBuffer *);
    EGLClientBuffer (*eglGetNativeClientBufferOHOS)(OH_NativeBuffer *);
};
struct EglWrapperDispatchTable {
    WrapperHookTable wrapper {};
    EglHookTable egl {};
    GlHookTable gl {};
    bool isLoad = false;
    bool useMesa = true;
    EGLint major = 0;
    EGLint minor = 0;
};
extern EglWrapperDispatchTable gWrapperHook;
inline bool EglCoreInit() { return true; }
inline bool CheckEglWrapperApi(const char *) { return false; }
}  // namespace OHOS

#define WLOGE(...) do { } while (0)
#define WLOGD(...) do { } while (0)
#endif
