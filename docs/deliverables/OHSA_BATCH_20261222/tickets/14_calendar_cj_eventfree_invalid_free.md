# 工单 14/43：calendar_cj_eventfree_invalid_free

## 漏洞名称
applications/standard/calendardata calendar_cj_eventfree_invalid_free（新发现）

## 漏洞类型 / 子类型
内存破坏与执行类 / 释放后使用（CWE-416）

## 一、受影响的系统版本或硬件信息
组件：applications/standard/calendardata
影响分支：OpenHarmony-v6.0-Release, master, OpenHarmony-v7.0-Release（branch_evidence 逐分支核验）
源码基线：OpenHarmony master 检出（详见 WildTrace 仓 cases/calendar_cj_eventfree_invalid_free/case.json）

## 二、漏洞影响
严重程度：Medium（CVSS: CVSS:3.1/AV:L/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H 5.1）
定级理由：CJ FFI 桥接层 CArrEventfree 以元素地址 free（&arr.head[i]），且 VectorToCArrEvents 提前把 size 置为 N；EventToCArrEvent 失败（需成块分配失败）后进入清理循环，i=0 释放整块、i>=1 读/释放已回收堆 → 堆破坏。影响限于应用进程，触发需分配失败故 AC:H。



## 三、漏洞技术细节
calendar_cj_eventfree_invalid_free

FfiOHOSCalendarGetEvents → GetEvents；VectorToCArrEvents 中 EventToCArrEvent 失败（attendee / reminderTime / recurrenceRule 的成块 malloc 失败）且 events.size() >= 2，*errcode != 0 后调用 CArrEventfree，首轮即释放整块、第二轮起 UAF。

源码定位：calendarmanager/cj/src/cj_calendar.cpp:262-302（CArrEventfree，free(&arr.head[i]) 在 L300）；calendarmanager/cj/src/cj_calendar.cpp:347-369（VectorToCArrEvents：L354 malloc、L359 提前设 size）；calendarmanager/cj/src/cj_calendar.cpp:464-486（GetEvents 错误分支 L484 调用 CArrEventfree）；calendarmanager/cj/include/calendar_manager_ffi.h:68-89（CEvent / CArrEvents 定义）

候选文档 docs/analysis/applications_calendar_cj_eventfree_invalid_free_20261210.md；2026-12-15 补等价 ASan 复现并立为第 31 条。v4.1/5.0/5.1 无 CJ 目录（该桥接层 6.0 引入）。v7.0 分支未发布标 unknown。

## 四、PoC & Exploit
验证层级：等价级复现（源码同构单元+同输入形态）

bash tools/harness/repro/calendar_cj/build.sh          # trigger -> ASan heap-use-after-free；bash tools/harness/repro/calendar_cj/build.sh control  # size=1 -> exit 0

运行证据：
{
 "archived": true,
 "result": "REPRODUCED",
 "build": "tools/harness/repro/calendar_cj/build.sh：host c++ + ASan，harness.cpp 包含 extracted.inc（CArrEventfree / CArrAttendeeFree / CRecurrenceRuleFree 逐字取自 OH cj_calendar.cpp L225-302）+ shim.h（结构体按 calendar_manager_ffi.h 复制）",
 "command": "bash tools/harness/repro/calendar_cj/build.sh [control]",
 "observed": "trigger（size=2，元素全零）：ASan heap-use-after-free READ of size 8，位于 608 字节块内偏移 336 = CEvent[1].title（元素 304 + title 偏移 32）；freed by ... CArrEventfree 自己（i=0 的 free(&arr.head[0])）；trigger_exit=1。control（size=1）：free(arr.head) 合法、返回，control_exit=0。",
 "evidence": "tools/harness/repro/calendar_cj/evidence/{trigger,control}.log",
 "scope": "等价 ASan 级：三个清理函数逐字取自 OH；输入按「失败路径返回时」的状态构造（size=N、元素清零），未驱动 VectorToCArrEvents 全流程（依赖日历 Event 类）。"
}

对照结果：
边界声明（如实）：

## 五、修复及缓解措施建议
CArrEventfree 改为循环内只释放元素字段、循环外 free(arr.head)（现 L300 的 free(&arr.head[i]) 删除）；VectorToCArrEvents 的 arr.size 在失败返回前置为已初始化元素数 i。见 cases/calendar_cj_eventfree_invalid_free/patch.diff（镜像 patches/calendar_cj_eventfree_invalid_free.patch）。

补丁：cases/calendar_cj_eventfree_invalid_free/patch.diff（对 OpenHarmony 树 git apply --check 通过）
