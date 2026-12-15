# Candidate: OpenHarmony Calendar 仓颉 FFI 事件数组按元素地址释放 —— 堆破坏

Status: `candidate` → **第 31 条（2026-12-15 立）**：等价 ASan 复现已归档（`tools/harness/repro/calendar_cj/build.sh`，trigger=heap-use-after-free / control=exit 0）；分支：v6.0、master 在位，v4.1/5.0/5.1 无 cj 目录。

## 一、缺陷

`applications_calendar_data` `calendarmanager/cj/src/cj_calendar.cpp`，`CJCalendar::CArrEventfree`（262–302 行）。

整个数组在 `VectorToCArrEvents` 里**一次性 malloc**，元素是**值类型**：

```c
/* 347 */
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

### 叠加的第二层：`size` 提前置满，清理循环会走到未初始化的元素

`VectorToCArrEvents` 在进入转换循环**之前**就把 `size` 设成了总数，而每个元素的清零（`memset_s`）是在循环体内逐轮做的：

```c
/* 359 */
arr.size = static_cast<int64_t>(events.size());     /* 先置满 */
for (size_t i = 0; i < events.size(); i++) {
    memset_s(&arr.head[i], sizeof(arr.head[i]), 0, sizeof(arr.head[i]));  /* 才轮到清零 */
    *errcode = EventToCArrEvent(arr.head[i], events[i]);
    if (*errcode != CJ_OK) { return arr; }          /* 第 i+1 个起仍是 malloc 的原始内容 */
}
```

于是失败返回时 `arr` 的形态是「`size` = N，前 `i` 个元素已初始化（第 `i` 个半填），第 `i+1` 到 N-1 个是**未清零的 malloc 内存**」。`CArrEventfree` 无条件遍历 `0..size-1`，对这些元素逐个判空 —— 判的是堆上残留的任意内容，随后按「非空」调用 `free`。

这一层与上面的元素地址释放相互叠加：即使不看 `free(&arr.head[i])`，仅「对未初始化字段调用 `free`」就已经是任意地址释放（CWE-415 / CWE-457）。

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
2. `EventToCArrEvent` 失败（363–365 行）—— 此时 `arr.size` **已经设成 `events.size()`**。只要 `events.size() >= 2`，失败发生在哪一轮都会崩，不限于第 2 轮及以后：

   - 失败在 `i`（`0 <= i < N`）：`arr` 带着 `size = N` 返回，清理循环照 `0..N-1` 走。
   - `i = 0` 那一轮：元素 0 已被 `memset_s` 清零、字段逐个判空（多数为空跳过），随后 `free(&arr.head[0])` 恰好等于 `free(arr.head)`，**整块数组在这一轮就被释放**。
   - `i = 1` 那一轮：`arr.head[1]` 落在已释放的块内，判空读的是回收后的堆内容，随后 `free(该值)` —— 未初始化指针被当参数传给 `free`。
   - 失败在后面的轮次同理，且第 `i+1` 个起连 `memset_s` 都没做过，是纯粹的原始堆内容。

   反过来说，`N == 1` 时失败是「字段全空 → `free(head)`」恰好合法，不会崩；`N >= 2` 才暴露。日历里同一天多个事件是常态，`N >= 2` 不是边角情形。

`EventToCArrEvent` 的失败点全部是**大块分配失败**，没有逻辑分支能凭空返回错误码：

| 行 | 失败点 | 是否置错误码 |
|---|---|---|
| 316 | `BuildCArrAttendee` → `malloc(sizeof(CAttendee) * n)` 为空 | 是（166 行） |
| 322 | `reminderTime` 尺寸校验 | 是，但条件恒假（见下） |
| 325 | `reminderTime.head` 的 `malloc` 为空 | 是（327 行） |
| 334 | `BuildCRecurrenceRule` → `VectorToArrayI64` 内 `malloc` 为空 | 是（`VectorToArrayI64` 52 行） |
| 336–342 | `IMallocCString` 系列 | **否** —— 分配失败只返回 `nullptr`，不置错误码 |

最后一行值得单独说：`IMallocCString`（62–77 行）在 `malloc` 失败时直接 `return nullptr`，既不置 `errcode` 也不报错。所以字符串分配失败**进不了**清理路径，代价是静默产出空字段。这既缩小了本缺陷的触发面（只有 attendee / recurrenceRule / reminderTime 这三类成块分配失败才会走到 `CArrEventfree`），本身也是一处独立的健壮性问题（内存不足时静默丢字段而非返回错误）。

几处尺寸校验（`size > SIZE_MAX * sizeof(T)`）由于 `SIZE_MAX * 8` 在 64 位下回绕成 `2^64-8`，实际上恒假，起不到防护作用 —— 它们不是本缺陷的触发源，但排除了「超大数组必然报错」这条想象路径。

因此可达性表述应当诚实到这一步：**这条缺陷在日常 PATH 上不可达，需要成块分配失败（应用构造超大事件集与参与人列表拉高占用，或系统内存紧张）才会进入清理路径；一旦进入，`N >= 2` 时必然破坏堆，而不是干净地返回错误码**。错误处理分支恰恰是最需要正确的地方 —— 分配失败时崩溃，等于把「资源不足」升级成「进程 abort 或堆被破坏」。

调用链：

```
ArkTS 应用 → 仓颉侧 FfiOHOSCalendarGetEvents(id, filterId, eventKeys, &errcode)
            → calendar_manager_ffi.cpp:110  FfiOHOSCalendarGetEvents
            → CJCalendar::GetEvents                     cj_calendar.cpp:462
            → VectorToCArrEvents → EventToCArrEvent 失败（N >= 2）
            → CJCalendar::CArrEventfree                 cj_calendar.cpp:484
            → i=0: free(&arr.head[0])                   cj_calendar.cpp:300  ← 整块被释放
            → i=1: free(arr.head[1].title)              cj_calendar.cpp:268  ← 越界读到未初始化/已释放内容
```

## 三、影响

- **进程内堆元数据破坏**：`free()` 收到非分配起始地址是未定义行为；再叠加对未初始化字段的 `free`，实际表现取决于堆上残留内容 —— musl / glibc 上通常是 `free(): invalid pointer` / `free(): invalid next size` 直接 abort，也可能静默把任意指针挂进空闲链，在后续某次分配处才崩溃。两种结局都不是「返回错误码」。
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

第二层要改 `VectorToCArrEvents`：`size` 只在转换成功后落定，失败时按已处理的元素数交回，清理循环才不会走到未初始化的元素。最省事的做法是失败分支里先把 `arr.size = i`（当前元素已清零、可安全清理）再返回：

```c
for (size_t i = 0; i < events.size(); i++) {
    memset_s(&arr.head[i], sizeof(arr.head[i]), 0, sizeof(arr.head[i]));
    *errcode = EventToCArrEvent(arr.head[i], events[i]);
    if (*errcode != CJ_OK) {
        arr.size = static_cast<int64_t>(i);   /* 只清理已初始化的部分 */
        return arr;
    }
}
arr.size = static_cast<int64_t>(events.size());
```

同类写法在本仓其它地方也存在（`BuildCArrAttendee` 把 `arr.size` 设在 `malloc` 之前，但它在失败时 `head` 为空、清理入口会提前返回，因此没有同样的问题）—— 修的时候建议按「`size` 与已初始化元素数一致」这条不变式统一过一遍。

另外需要确认 `FfiOHOSCalendarGetEvents` 的返回值由谁释放：目前 FFI 头文件里没有对应的 free 导出，正常路径会一直泄漏，建议补一个 `FfiOHOSCalendarEventFree(CArrEvents)` 或在 `CJCalendar` 析构里统一处理。

## 五、为什么它不是误报

- 分配方式与释放方式在同一文件内可以逐行对上：`malloc(sizeof(CEvent) * n)` 对 `free(&arr.head[i])`。
- `CArrEventfree` 只被调用一次，看完全部调用点即可排除"别处按元素单独分配"的可能。
- `struct CArrEvents` 的定义（`calendar_manager_ffi.h:86`）确认 `head` 是 `CEvent*`，元素是值类型而非指针。

## 六、发现方式

全树扫描时 `P3_nested_deref`（正则形态：`x.head[i].y.head`）在 `cj_calendar.cpp:289/290/292/294` 命中，人工核对时发现同一循环末尾的 `free(&arr.head[i])`。**P3 命中的四处本身是正常代码**（`reminderTime.head`、`attendee.head` 都是元素内单独 malloc 的数组，判空后释放是对的），真正的缺陷是 P3 没有指出的第 300 行。

这也说明仓颉 FFI 桥接层（`*/cj/src/*.cpp`）值得单独做一轮内存所有权审计：这层代码由 C 风格结构体 + 手写 malloc/free 组成，缺少 RAII 保护。

## 七、提交表单要点

| 字段 | 内容 |
|---|---|
| 仓库 / 构建提交 | `applications_calendar_data` @ `175f31630641fb1ef04f6225cda0fa758fdf42a3`（2026-11-19，master） |
| 漏洞类型 | 内存破坏与执行类 / 越界读写（Invalid Free + Use-After-Free） |
| CWE | CWE-590（Free of Memory not on the Heap）/ CWE-416（Use After Free） |
| 受影响组件 | `calendarmanager/cj/src/cj_calendar.cpp`，仓颉 FFI 桥接层 |
| 攻击面 | 调用 `FfiOHOSCalendarGetEvents` 的应用进程内 |
| 触发条件 | `EventToCArrEvent` 的成块分配失败（attendee / reminderTime / recurrenceRule 数组），事件数 ≥ 2 |
| 影响 | 堆元数据破坏 → `free(): invalid pointer` abort；失败后第二轮起读已释放内存 |
| 修复建议 | `free(arr.head)` 移出循环；失败返回前把 `arr.size` 收敛为已初始化元素数 |

需要如实标注的一点：这条在日常 PATH 上不可达，要进入清理路径必须先发生一次成块分配失败。它属于「错误处理分支本身写错」，不是可主动触发的内存破坏 —— 提交时按这个口径写，不用「恶意构造事件即可触发」这种说法。
