/* Reproduction driver for av_session CJ FFI negative-size vector construction (CWE-1284).
 *
 * Case: avsession_cj_array_negsize
 * Defect: foundation/multimedia/av_session frameworks/cj/src/cj_avsession_utils.cpp
 *   L166-181 InnerSetWantParamsArrayInt:
 *     L169: std::vector<int> intVec(intArr, intArr + head->size);
 *   head->size is the per-element int64_t from the caller's CParameters; only the
 *   outer CArray.size is checked (> 0).  A negative head->size underflows the
 *   iterator range and the vector constructor throws std::length_error; the FFI
 *   export has no try/catch -> process abort.
 *
 * Same file as tools/harness/repro/avsession_negsize/harness.cpp: extracted.inc is
 * the verbatim function (L166-181, gitee master == v6.0 == v7.0); shim.h carries
 * CParameters (cj_avsession_prototypes.h:38-43) and AAFwk test doubles.
 * Build: bash tools/harness/repro/avsession_negsize/build.sh [control]
 */
/* Equivalent ASan harness for av_session CJ FFI negative-size vector construction.
 *
 * Case: avsession_cj_array_negsize
 * Defect: multimedia_av_session frameworks/cj/src/cj_avsession_utils.cpp:166-181
 *   InnerSetWantParamsArrayInt(CParameters* head, WantParams& wantParams)
 *     L169: std::vector<int> intVec(intArr, intArr + head->size);
 *   head->size is an int64_t supplied by the caller (CParameters.size); only the
 *   outer CArray.size is checked (>0), the per-element size is never validated.
 *   A negative head->size makes intArr + size precede the array; the vector range
 *   constructor computes a huge length and throws std::length_error.  The FFI
 *   export (FfiMultimediaAVSessionDispatchSessionEvent /
 *   FfiMultimediaAVSessionSetExtras -> convertCJStructToNative -> SetDataParameters
 *   -> I32_PTR_TYPE branch) has no try/catch, so the exception reaches the caller
 *   boundary as a process abort.
 *
 *   ./build.sh            trigger: head->size = -1 -> std::length_error -> abort
 *   ./build.sh control    head->size = 3  -> returns true
 */
#include "shim.h"

namespace OHOS {
namespace AVSession {
using WantParams = OHOS::AAFwk::WantParams;
#include "extracted.inc"
}  // namespace AVSession
}  // namespace OHOS

int main(int argc, char** argv)
{
    const bool control = (argc > 1 && strcmp(argv[1], "control") == 0);

    int values[4] = {1, 2, 3, 4};
    CParameters head;
    memset(&head, 0, sizeof(head));
    head.valueType = 8;                 /* I32_PTR_TYPE in cj_avsession_prototypes.h */
    head.key = const_cast<char*>("k");
    head.value = values;
    head.size = control ? 3 : -1;

    fprintf(stderr, "[run] InnerSetWantParamsArrayInt(key=%s, valueType=%d, size=%lld)\n",
            head.key, head.valueType, (long long)head.size);
    fflush(stderr);

    OHOS::AAFwk::WantParams wp;
    bool ok = OHOS::AVSession::InnerSetWantParamsArrayInt(&head, wp);
    fprintf(stderr, "[run] returned %d\n", ok ? 1 : 0);
    return 0;
}
