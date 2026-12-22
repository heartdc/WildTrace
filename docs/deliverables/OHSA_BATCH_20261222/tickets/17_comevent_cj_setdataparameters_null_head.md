# 工单 17/43：comevent_cj_setdataparameters_null_head

## 漏洞名称
base/notification/common_event_service comevent_cj_setdataparameters_null_head（新发现）

## 漏洞类型 / 子类型
内存破坏与执行类 / 空指针解引用（CWE-476）

## 一、受影响的系统版本或硬件信息
组件：base/notification/common_event_service
影响分支：OpenHarmony-v5.0-Release, OpenHarmony-v5.1-Release, OpenHarmony-v6.0-Release, master, OpenHarmony-v7.0-Release（branch_evidence 逐分支核验）
源码基线：OpenHarmony master 检出（详见 WildTrace 仓 cases/comevent_cj_setdataparameters_null_head/case.json）

## 二、漏洞影响
严重程度：Medium（CVSS: CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H 5.5）
定级理由：本地 CJ FFI 入口，调用方可控的 CArrParameters{head=NULL,size>0} 进入 SetDataParameters 循环后对 head->key 解引用（std::string(NULL)）；影响限于调用进程



## 三、漏洞技术细节
comevent_cj_setdataparameters_null_head

调用 CJ_PublishEventWithData(event, userId, options)，把 options.parameters 置为 {head=NULL,size>0}。调用方 PublishEventWithData 只判 `options.parameters.size != 0` 即进入 SetDataParameters——正是进循环的条件。

源码定位：base/notification/common_event_service/interfaces/kits/cj/src/parameter_parse.cpp:160-165（SetDataParameters）；base/notification/common_event_service/interfaces/kits/cj/src/common_event_manager_impl.cpp:44-46（PublishEventWithData，判 size!=0）；base/notification/common_event_service/interfaces/kits/cj/src/common_event_manager_ffi.cpp:504-507（CJ_PublishEventWithData 导出）；base/notification/common_event_service/interfaces/kits/cj/src/common_event_defination.h:33-40（CommonEventPublishDataBycj.parameters）

CJ FFI 数组字段 head 未判空族的新实例（第 10 个组件：udmf/ipc/kv/hiappevent/i18n/webview/bundle/rdb/os_account 之后，common_event_service）。另 head->key 未判空（同族 os_account 在循环内有 key 判空，这里没有）。v7.0 分支 gitee 未发布标 unknown。

## 四、PoC & Exploit
验证层级：重建库级复现（官方源码+官方编译参数重建）

bash tools/harness/repro/common_event_cj/build.sh；bash tools/harness/repro/common_event_cj/run.sh trigger   # expect SIGSEGV, run_exit=139；bash tools/harness/repro/common_event_cj/run.sh control   # expect returned=0, run_exit=0；bash tools/harness/repro/common_event_cj/run.sh control0  # head=NULL size=0 -> run_exit=0

运行证据：
{
 "archived": true,
 "result": "REPRODUCED",
 "build": "tools/harness/repro/common_event_cj/build.sh：树内 clang + musl sysroot 编译 OH parameter_parse.cpp 原文件（未改）+ C shim，链接已构建 libwant.z.so / libutils.z.so / libcesfwk_innerkits.z.so（本产品未产出 common_event_service 的 CJ 库）",
 "command": "bash tools/harness/repro/common_event_cj/run.sh trigger|control|control0",
 "observed": "trigger（head=NULL,size=1）：Segmentation fault (core dumped)，run_exit=139；gdb 崩溃 PC 落在 libce_parse_rt.so 内，addr2line 定位 OHOS::CommonEventManager::SetDataParameters @ parameter_parse.cpp:164（auto key = std::string(head->key) 行）。control（有效单元素数组）returned=0, run_exit=0；control0（head=NULL,size=0）returned=0, run_exit=0。",
 "evidence": "tools/harness/repro/common_event_cj/evidence/{trigger,control,control0,addr2line}.log",
 "scope": "证据层级为「重建库（部分目标）」：编译 OH 的 parameter_parse.cpp 全文件（未改一行），加 C-linkage shim 以便 C 客户端调用；不是完整的 libcj_commonEvent_ffi.z.so。"
}

对照结果：
边界声明（如实）：

## 五、修复及缓解措施建议
在 SetDataParameters 入口对 parameters.head 判空（size<=0 或 head==nullptr 直接返回）；循环内对 head->key 判空后再构造 std::string。见 cases/comevent_cj_setdataparameters_null_head/patch.diff（镜像 patches/comevent_cj_setdataparameters_null_head.patch）。

补丁：cases/comevent_cj_setdataparameters_null_head/patch.diff（对 OpenHarmony 树 git apply --check 通过）
