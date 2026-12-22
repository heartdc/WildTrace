# 工单 09/43：avsession_cj_array_negsize

## 漏洞名称
foundation/multimedia/av_session avsession_cj_array_negsize（新发现）

## 漏洞类型 / 子类型
输入校验类 / 参数校验缺失（CWE-1284）

## 一、受影响的系统版本或硬件信息
组件：foundation/multimedia/av_session
影响分支：OpenHarmony-v5.1-Release, OpenHarmony-v6.0-Release, OpenHarmony-v7.0-Release, master（branch_evidence 逐分支核验）
源码基线：OpenHarmony master 检出（详见 WildTrace 仓 cases/avsession_cj_array_negsize/case.json）

## 二、漏洞影响
严重程度：Medium（CVSS: CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H 5.5）
定级理由：InnerSetWantParamsArrayInt 以调用方可控的 head->size（int64）作为 vector 区间长度：负值使 intArr + size 越到数组之前，vector 构造按巨大长度抛出 std::length_error；FFI 入口无 try/catch，异常越过边界 → std::terminate/abort，调用进程崩溃



## 三、漏洞技术细节
avsession_cj_array_negsize

通过 CJ FFI 调用 FfiMultimediaAVSessionDispatchSessionEvent(sessionId, &event, &args)（或 FfiMultimediaAVSessionSetExtras），令 args.size=1、args.head[0] = {valueType=I32_PTR_TYPE, key="k", value=合法 int 数组, size=-1}：外层 size>0 通过，head->size=-1 进入 L169 → std::length_error → abort。

源码定位：foundation/multimedia/av_session/frameworks/cj/src/cj_avsession_utils.cpp:166-181（InnerSetWantParamsArrayInt；L169 负 size 进 vector 构造）；foundation/multimedia/av_session/frameworks/cj/src/cj_avsession_utils.cpp:234-275（SetDataParameters；无 head->size 校验）；foundation/multimedia/av_session/frameworks/cj/src/cj_avsession_utils.cpp:1062-1068（convertCJStructToNative(CArray)，仅判 cj.size>0）；foundation/multimedia/av_session/frameworks/cj/src/cj_avsession_ffi.cpp:114（FfiMultimediaAVSessionDispatchSessionEvent）；foundation/multimedia/av_session/frameworks/cj/src/cj_avsession_impl.cpp:233-236（DispatchSessionEvent → convertCJStructToNative）；foundation/multimedia/av_session/frameworks/cj/include/cj_avsession_prototypes.h:28-43（CArray / CParameters 布局）

来源：cjffi_sweep 20260928 的 av_session 9 条 CParameters 线索 → 核读发现 size 负值路径；2026-12-16 补等价 ASan 复现并立为第 37 条。v4.1/v5.0 无 frameworks/cj（未引入）；v5.1 为内联写法（L269）同形；v6.0/v7.0/master 为 InnerSetWantParamsArrayInt（L169）同形。

## 四、PoC & Exploit
验证层级：等价级复现（源码同构单元+同输入形态）

bash tools/harness/repro/avsession_negsize/build.sh          # trigger -> std::length_error -> SIGABRT(134)；bash tools/harness/repro/avsession_negsize/build.sh control  # size=3 -> returned 1, exit 0

运行证据：
{
 "archived": true,
 "result": "REPRODUCED",
 "build": "tools/harness/repro/avsession_negsize/build.sh：host c++ + ASan，harness.cpp 含 extracted.inc（InnerSetWantParamsArrayInt L166-181 逐字取自 OH 上游）+ shim.h（CParameters 布局照 cj_avsession_prototypes.h；AAFwk::* 为替身）",
 "command": "bash tools/harness/repro/avsession_negsize/build.sh [control]",
 "observed": "trigger：size=-1 → 'terminate called after throwing an instance of std::length_error  what(): cannot create std::vector larger than max_size()'，SIGABRT，trigger_exit=134（Aborted, core dumped）；control：size=3 → returned 1，control_exit=0。",
 "evidence": "tools/harness/repro/avsession_negsize/evidence/{trigger,control}.log",
 "scope": "等价 ASan 级：被测函数逐字取自 OH 上游（六分支同一实现；5.1 为 SetDataParameters 内联同形）；CParameters 布局照抄；AAFwk 类型为替身；未在真机/真库运行。"
}

对照结果：
边界声明（如实）：

## 五、修复及缓解措施建议
在 SetDataParameters 循环内对 head->size 做校验（< 0 直接返回错误；数组类型另加合理上界），或在 InnerSetWantParamsArrayInt/Bool/Double/FD 各自入口校验 head->size。见 cases/avsession_cj_array_negsize/patch.diff（镜像 patches/avsession_cj_array_negsize.patch）。

补丁：cases/avsession_cj_array_negsize/patch.diff（对 OpenHarmony 树 git apply --check 通过）
