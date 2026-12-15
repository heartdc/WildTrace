/* --- verbatim from applications/standard/calendardata/calendarmanager/cj/src/cj_calendar.cpp (225-248) --- */
    void CJCalendar::CRecurrenceRuleFree(CRecurrenceRule cRecurrenceRule)
    {
        if (cRecurrenceRule.excludedDates.head != nullptr) {
            free(cRecurrenceRule.excludedDates.head);
        }
        if (cRecurrenceRule.daysOfWeek.head != nullptr) {
            free(cRecurrenceRule.daysOfWeek.head);
        }
        if (cRecurrenceRule.daysOfMonth.head != nullptr) {
            free(cRecurrenceRule.daysOfMonth.head);
        }
        if (cRecurrenceRule.daysOfYear.head != nullptr) {
            free(cRecurrenceRule.daysOfYear.head);
        }
        if (cRecurrenceRule.weeksOfMonth.head != nullptr) {
            free(cRecurrenceRule.weeksOfMonth.head);
        }
        if (cRecurrenceRule.weeksOfYear.head != nullptr) {
            free(cRecurrenceRule.weeksOfYear.head);
        }
        if (cRecurrenceRule.monthsOfYear.head != nullptr) {
            free(cRecurrenceRule.monthsOfYear.head);
        }
    }
/* --- verbatim from applications/standard/calendardata/calendarmanager/cj/src/cj_calendar.cpp (250-260) --- */
    void CJCalendar::CArrAttendeeFree(CArrAttendee cArrAttendee)
    {
        for (int64_t j = 0; j < cArrAttendee.size; j++) {
            if (cArrAttendee.head[j].name!= nullptr) {
                free(cArrAttendee.head[j].name);
            }
            if (cArrAttendee.head[j].email!= nullptr) {
                free(cArrAttendee.head[j].email);
            }
        }
    }
/* --- verbatim from applications/standard/calendardata/calendarmanager/cj/src/cj_calendar.cpp (262-302) --- */
    void CJCalendar::CArrEventfree(CArrEvents arr)
    {
        if (arr.head == nullptr) {
            return;
        }
        for (int64_t i = 0; i < arr.size; i++) {
            if (arr.head[i].title != nullptr) {
                free(arr.head[i].title);
            }
            if (arr.head[i].timeZone != nullptr) {
                free(arr.head[i].timeZone);
            }
            if (arr.head[i].description != nullptr) {
                free(arr.head[i].description);
            }
            if (arr.head[i].service.description != nullptr) {
                free(arr.head[i].service.description);
            }
            if (arr.head[i].service.type != nullptr) {
                free(arr.head[i].service.type);
            }
            if (arr.head[i].service.uri != nullptr) {
                free(arr.head[i].service.uri);
            }
            if (arr.head[i].identifier != nullptr) {
                free(arr.head[i].identifier);
            }
            if (arr.head[i].reminderTime.head != nullptr) {
                free(arr.head[i].reminderTime.head);
            }
            if (arr.head[i].attendee.head != nullptr) {
                CArrAttendeeFree(arr.head[i].attendee);
                free(arr.head[i].attendee.head);
            }
            if (arr.head[i].location.location != nullptr) {
                free(arr.head[i].location.location);
            }
            CRecurrenceRuleFree(arr.head[i].recurrenceRule);
            free(&arr.head[i]);
        }
    }
