# Candidate: OpenHarmony Calendar 仓颉 FFI 事件数组按元素地址释放 —— 堆破坏

Status: `candidate`, source-level confirmed（分配方式确定、释放地址确定、上游 master 未修）；未在真机 / QEMU 上跑通，未做运行时复现。

## 一、缺陷

`applications_calendar_data` `calendarmanager/cj/src/cj_calendar.cpp`，`CJCalendar::CArrEventfree`（262–302 行）。

整个数组在 `VectorToCArrEvents` 里**一次性 malloc**，元素是**值类型**：

```c
/* 349 */
CArrEvents CJCalendar::VectorToCArrEvents(std::vector<Event> &events, int32_t* errcode)
{
    ...
    arr.head = static_cast<CEvent *>(malloc(sizeof(CEvent) * events.size()));   /* 354：整块分配 */
    if (arr.head == nullptr) { *errcode = CJ_ERR_OUT_OF_MEMORY; return arr; }
    arr.size = static_cast<int64_t>(events.size());
    ...
}

/* 86 */
struct CArrEvents {
    CEvent* head;      /* 指向 CEvent 数组的元素，不是指针数组 */
    int64_t size;
};
```

释放函数却对**每个元素的地址**调用 `free`：

```c
/* 262 */
void CJCalendar::CArrEventfree(CArrEvents arr)
{
    if (arr.head == nullptr) { return; }
    for (int64_t i = 0; i < arr.size; i++) {
        if (arr.head[i].title != nullptr)   { free(arr.head[i].title); }
        ...
        if (arr.head[i].attendee.head != nullptr) {
            CArrAttendeeFree(arr.head[i].attendee);   /* 只释放元素内部的 name/email */
            free(arr.head[i].attendee.head);          /* 294：释放元素内部的数组，正确 */
        }
        ...
        CRecurrenceRuleFree(arr.head[i].recurrenceRule);
        free(&arr.head[i]);                            /* 300：释放的是数组元素地址 */
    }
}
```

`&arr.head[i]` 等于 `arr.head + i * sizeof(CEvent)`，只有 `i == 0` 时它才恰好是 `malloc` 返回的指针。

| i | `&arr.head[i]` | `free` 的结果 |
|---|---|---|
| 0 | 与 `arr.head` 相同 | 释放整块（合法地址，但提前把后面的元素一起释放了） |
| 1 | `arr.head + sizeof(CEvent)` | `free(): invalid pointer` —— 不是任何一次分配的起始地址 |
| 2… | 同上偏移 | 同上 |

而且 `i == 0` 这一轮已经把整块释放掉了，`i >= 1` 时读 `arr.head[i].xxx` 本身就是**已释放内存的读取**（CWE-416），紧随其后的 `free` 再叠一次非法释放（CWE-590）。元素内部的 `title` / `timeZone` / `attendee.head` 等也都是这一轮被 free 掉的，第二轮的判空读取同样落在已释放的内存上。

循环结束后也没有 `free(arr.head)` —— 但已经不需要了，第一轮就把它释放了。

## 二、触发路径

`CArrEventfree` 只有一个调用点，在 `GetEvents` 的错误分支：

```c
/* 462 */
CArrEvents CJCalendar::GetEvents(int64_t eventFilterId, CArrString eventKey, int32_t* errcode)
{
    ...
    std::vector<Event> events = calendar_->GetEvents(eventFilter, keys);
    arr = VectorToCArrEvents(events, errcode);
    if (*errcode != 0) {
        CArrEventfree(arr);       /* 484 */
    }
    return arr;
}
```

`*errcode` 非零有两个来源：

1. `VectorToCArrEvents` 里 `arr.head == nullptr`（第 355 行）—— 此时 `arr.size` 还是 0，循环不执行，不会崩。
2. `EventToCArrEvent` 失败（第 365 行）—— 此时 `arr.size` **已经设成 `events.size()`**，`arr.head` 里前 `i` 个元素已填好。只要 `events.size() >= 2` 且失败发生在第 2 个及以后，`i = 1` 那一轮就是确定的非法释放。

第 2 条里 `EventToCArrEvent` 的失败点是 `IMallocCString` 一类的字符串分配（`title`、`timeZone`、`description`、`identifier`、`service.type` 等，见 304–345 行），内存紧张时可达。日历里同一天有多个事件是常见情形，`events.size() >= 2` 是常态而非边角。

调用链：

```
ArkTS 应用 → 仓颉侧 FfiOHOSCalendarGetEvents(id, filterId, eventKeys, &errcode)
            → calendar_manager_ffi.cpp:110  FfiOHOSCalendarGetEvents
            → CJCalendar::GetEvents                     cj_calendar.cpp:462
            → VectorToCArrEvents → EventToCArrEvent 失败
            → CJCalendar::CArrEventfree                 cj_calendar.cpp:484
            → free(&arr.head[1])                        cj_calendar.cpp:300   ← 堆破坏
```

## 三、影响

- **进程内堆元数据破坏**：`free()` 对非分配起始地址的实现是未定义行为，musl / glibc 上都表现为 abort（`free(): invalid pointer`）或堆链损坏后在下一次分配处崩溃。
- 崩溃发生在**日历应用进程**内（`CJCalendar` 是应用侧 FFI 桥接，不是系统服务），因此不构成提权，是可用性问题（DoS）与内存安全缺陷。
- 同一函数里的 `free(&arr.head[i])` 还会让**正常路径**永远拿不到完整的释放：`CArrEvents` 由 FFI 返回给仓颉侧，`calendar_manager_ffi.cpp` 里没有任何导出函数负责释放它（`FfiOHOSCalendarGetEvents` 是唯一的出口），所以正常路径下的 `head` 与元素内字符串**全部泄漏**。这一点和上面的堆破坏是同一个函数的两面。

## 四、修复方向

```c
void CJCalendar::CArrEventfree(CArrEvents arr)
{
    if (arr.head == nullptr) { return; }
    for (int64_t i = 0; i < arr.size; i++) {
        if (arr.head[i].title != nullptr) { free(arr.head[i].title); }
        ...
        CRecurrenceRuleFree(arr.head[i].recurrenceRule);
    }
    free(arr.head);          /* 移到循环外，释放数组本身 */
}
```

另外需要确认 `FfiOHOSCalendarGetEvents` 的返回值由谁释放：目前 FFI 头文件里没有对应的 free 导出，正常路径会一直泄漏，建议补一个 `FfiOHOSCalendarEventFree(CArrEvents)` 或在 `CJCalendar` 析构里统一处理。

## 五、为什么它不是误报

- 分配方式与释放方式在同一文件内可以逐行对上：`malloc(sizeof(CEvent) * n)` 对 `free(&arr.head[i])`。
- `CArrEventfree` 只被调用一次，看完全部调用点即可排除"别处按元素单独分配"的可能。
- `struct CArrEvents` 的定义（`calendar_manager_ffi.h:86`）确认 `head` 是 `CEvent*`，元素是值类型而非指针。

## 六、发现方式

全树扫描时 `P3_nested_deref`（正则形态：`x.head[i].y.head`）在 `cj_calendar.cpp:289/290/292/294` 命中，人工核对时发现同一循环末尾的 `free(&arr.head[i])`。**P3 命中的四处本身是正常代码**（`reminderTime.head`、`attendee.head` 都是元素内单独 malloc 的数组，判空后释放是对的），真正的缺陷是 P3 没有指出的第 300 行。

这也说明仓颉 FFI 桥接层（`*/cj/src/*.cpp`）值得单独做一轮内存所有权审计：这层代码由 C 风格结构体 + 手写 malloc/free 组成，缺少 RAII 保护。
