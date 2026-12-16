/* Minimal stand-ins for the photos HmcDir format-string harness.
 *
 * What is OpenHarmony code (verbatim):
 *   - extracted.inc : HmcRemoveDirTree (L78-114) copied as-is from
 *                     applications/standard/photos/imageEditor/common/src/main/cpp/sdk/src/Base/file/HmcDir.cpp
 *                     (gitcode 7.0 / master, byte-identical)
 * Everything else below (STRING/INT32/HMC_* and LOGW) is a stand-in for the HmcBase.h
 * type/macro layer; the function only needs libc (dirent/stdio/string/unistd).
 */
#ifndef WT_PHOTOS_FMT_SHIM_H
#define WT_PHOTOS_FMT_SHIM_H

#include <cerrno>
#include <climits>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <dirent.h>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

using STRING = std::string;
using INT32 = int32_t;
#define HMC_OK 0
#define HMC_ERR (-1)

/* HmcLog's LOGW stand-in: print the caller's message (its format string is a
 * literal in HmcDir.cpp, so this fprintf is safe). */
#define LOGW(...) do { fprintf(stderr, "[LOGW] "); fprintf(stderr, __VA_ARGS__); fprintf(stderr, "\n"); } while (0)

#endif
