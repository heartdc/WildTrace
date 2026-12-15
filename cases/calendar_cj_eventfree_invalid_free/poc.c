/* Reproduction driver for calendar CJ FFI CArrEventfree (invalid free / UAF).
 *
 * Case: calendar_cj_eventfree_invalid_free
 * Defect: applications/standard/calendardata/calendarmanager/cj/src/cj_calendar.cpp
 *   L354: arr.head = malloc(sizeof(CEvent) * events.size());   // one block
 *   L359: arr.size = events.size();                            // set before init loop
 *   L300: for (i = 0; i < arr.size; i++) { ... free(&arr.head[i]); }  // per-element free
 * On EventToCArrEvent() failure (size=N>=2), GetEvents (L484) calls CArrEventfree:
 *   i=0 frees the whole block (== arr.head), i=1 reads freed arr.head[1].title.
 *
 * NOTE: this is a C++ source (the extracted functions are CJCalendar members);
 *       build.sh compiles it with `c++ -x c++` (extension .c is the case-dir convention).
 * Same as tools/harness/repro/calendar_cj/harness.cpp.
 */
/* Equivalent ASan harness for cj_calendar.cpp CArrEventfree (invalid free / UAF).
 *
 * Defect (CWE-415/416/590): VectorToCArrEvents() mallocs the whole array once
 *   arr.head = malloc(sizeof(CEvent) * events.size());    (cj_calendar.cpp:354)
 * and sets arr.size = events.size() BEFORE the per-element init loop (L359).
 * On EventToCArrEvent() failure the array is returned with size = N and only
 * the first i elements initialised; GetEvents (L484) then calls CArrEventfree:
 *   for (i = 0; i < arr.size; i++) { ... free(&arr.head[i]); }   (L300)
 * i==0 frees the whole block (== arr.head); i>=1 then reads/frees freed memory.
 *
 * What is verbatim: the 3 free/cleanup functions (extracted.inc).
 * What is constructed: the CArrEvents state exactly as the failure path leaves
 * it for the simplest case (all elements zeroed, size=N).
 *
 *   ./build.sh            trigger: size=2 -> i=0 frees the block, i=1 reads freed
 *   ./build.sh control    size=1 -> i=0 free(arr.head), loop ends, exit 0
 */
#include "shim.h"

namespace OHOS {
namespace CalendarApi {
#include "extracted.inc"
}
}

#include <cstdio>

int main(int argc, char** argv)
{
    const bool control = (argc > 1 && std::strcmp(argv[1], "control") == 0);
    const int64_t n = control ? 1 : 2;

    CArrEvents arr;
    arr.head = static_cast<CEvent*>(std::malloc(sizeof(CEvent) * static_cast<size_t>(n)));
    std::memset(arr.head, 0, sizeof(CEvent) * static_cast<size_t>(n));
    arr.size = n;

    std::fprintf(stderr, "[run] CArrEventfree(size=%lld, arr.head=%p)\n",
                 (long long)n, (void*)arr.head);
    std::fflush(stderr);

    OHOS::CalendarApi::CJCalendar cal;
    cal.CArrEventfree(arr);
    std::fprintf(stderr, "[run] returned\n");
    return 0;
}
