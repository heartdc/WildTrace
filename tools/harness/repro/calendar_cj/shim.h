/* Minimal stand-ins for the calendar CJ FFI harness.
 *
 * What is OpenHarmony code:
 *   - extracted.inc : 3 member functions copied verbatim from
 *                     applications/standard/calendardata/calendarmanager/cj/src/cj_calendar.cpp
 *                     (CRecurrenceRuleFree L225-248, CArrAttendeeFree L250-260,
 *                      CArrEventfree L262-302)
 *   - struct defs below are copied from
 *     applications/standard/calendardata/calendarmanager/cj/include/calendar_manager_ffi.h
 *     (lines 24-90) and cj_common_ffi.h (CArrI64)
 * Nothing else from the component is needed: CArrEventfree touches no `this`
 * member and no native calendar object.
 */
#ifndef WT_CALENDAR_CJ_SHIM_H
#define WT_CALENDAR_CJ_SHIM_H

#include <cstdint>
#include <cstdlib>
#include <cstring>

struct CArrI64 {
    int64_t* head;
    int64_t size;
};

struct CLocation {
    char* location;
    double longitude;
    double latitude;
};

struct CAttendee {
    char* name;
    char* email;
    int64_t role;
};

struct CArrAttendee {
    CAttendee* head;
    int64_t size;
};

struct CRecurrenceRule {
    int64_t recurrenceFrequency;
    int64_t expire;
    int64_t count;
    int64_t interval;
    CArrI64 excludedDates;
    CArrI64 daysOfWeek;
    CArrI64 daysOfMonth;
    CArrI64 daysOfYear;
    CArrI64 weeksOfMonth;
    CArrI64 weeksOfYear;
    CArrI64 monthsOfYear;
};

struct CEventService {
    char* type;
    char* uri;
    char* description;
};

struct CEvent {
    int64_t type;
    int64_t startTime;
    int64_t endTime;
    int64_t id;
    char* title;
    CLocation location;
    bool isAllDay;
    CArrAttendee attendee;
    char* timeZone;
    CArrI64 reminderTime;
    CRecurrenceRule recurrenceRule;
    char* description;
    CEventService service;
    char* identifier;
    bool isLunar;
};

struct CArrEvents {
    CEvent* head;
    int64_t size;
};

namespace OHOS {
namespace CalendarApi {

/* only the three methods the harness exercises */
class CJCalendar {
public:
    void CRecurrenceRuleFree(CRecurrenceRule cRecurrenceRule);
    void CArrAttendeeFree(CArrAttendee cArrAttendee);
    void CArrEventfree(CArrEvents arr);
};

}  // namespace CalendarApi
}  // namespace OHOS

#endif
