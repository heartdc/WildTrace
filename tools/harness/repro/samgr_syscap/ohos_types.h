#ifndef WT_OHOS_TYPES_H
#define WT_OHOS_TYPES_H
/* Stand-in for utils' ohos_types.h: only the scalar typedefs common.h uses. */
#include <stdint.h>
typedef int8_t int8;
typedef uint8_t uint8;
typedef int16_t int16;
typedef uint16_t uint16;
typedef int32_t int32;
typedef uint32_t uint32;
typedef int64_t int64;
typedef uint64_t uint64;
typedef int BOOL;
#ifndef TRUE
#define TRUE 1
#endif
#ifndef FALSE
#define FALSE 0
#endif
#endif
