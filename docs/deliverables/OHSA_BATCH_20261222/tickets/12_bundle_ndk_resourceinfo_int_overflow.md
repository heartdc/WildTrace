# 工单 12/43：bundle_ndk_resourceinfo_int_overflow

## 漏洞名称
foundation/bundlemanager/bundle_framework bundle_ndk_resourceinfo_int_overflow（新发现）

## 漏洞类型 / 子类型
内存破坏与执行类 / 整数溢出（CWE-190）

## 一、受影响的系统版本或硬件信息
组件：foundation/bundlemanager/bundle_framework
影响分支：master, OpenHarmony-v7.0-Release（branch_evidence 逐分支核验）
源码基线：OpenHarmony master 检出（详见 WildTrace 仓 cases/bundle_ndk_resourceinfo_int_overflow/case.json）

## 二、漏洞影响
严重程度：Medium（CVSS: CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H 5.5）
定级理由：公开 NDK 接口，调用方传入的 elementSize 未做上界校验，乘积回绕后按原数量写入导致堆溢出。接口在调用方自身进程内执行，影响限于该进程，不构成跨边界提权



## 三、漏洞技术细节
bundle_ndk_resourceinfo_int_overflow

调用 OH_AbilityResourceInfo_Create(n)，令 n × sizeof(OH_NativeBundle_AbilityResourceInfo) 在 size_t 上回绕到小于一个元素的值（本环境 sizeof = 48，取 n = 2^64/48 + 1 时乘积为 32）。malloc 成功返回 32 字节，ResetResourceInfo 随即按 48 字节/元素写入。

源码定位：interfaces/kits/native/bundle/src/ability_resource_info.cpp:109-122；interfaces/kits/native/bundle/src/ability_resource_info.cpp:144-160；interfaces/kits/native/bundle/include/ability_resource_info.h:159

P7_alloc_overflow 全树仅 4 处，前 3 处（VectorToCArrString、OnChangeFormVisibility、ConvertArrString）的乘数是 std::vector/std::map 的 size()，受内存上限约束，2^61 量级不可达，判为不可利用；本条是唯一乘数直接来自外部参数的。 关键佐证：同一目录下的 native_interface_bundle.cpp 第 34 行定义了 const size_t MAX_ALLOWED_SIZE = 1024 * 1024，并在 AllocateModuleMetadata（L395）与 metadataArray 分配（L448）两处都做了上界校验——说明该 NDK 层已知需要限制尺寸，唯独 OH_AbilityResourceInfo_Create 没有，属遗漏而非整体设计缺失。

## 四、PoC & Exploit
验证层级：重建库级复现（官方源码+官方编译参数重建）



运行证据：
{
 "archived": true,
 "result": "REPRODUCED",
 "build": "bundle_ndk 库本产品未构建，直接编译 OH 自身源码 ability_resource_info.cpp（树内 clang + musl sysroot + ASan），未修改源码。证据层级：重建库。",
 "command": "tools/harness/repro/bundle_ndk/build.sh && tools/harness/repro/bundle_ndk/run.sh",
 "observed": "create：elemSize=48，count=384307168202282326（乘积 mod 2^64 = 32）→ malloc 32 字节 → 随后 WRITE of size 40 越界，ASan 报 heap-buffer-overflow，run_exit=134。destroy（对照，count=1，乘积 48）：正常返回有效指针，run_exit=0。",
 "asan_report": "heap-buffer-overflow，WRITE of size 40 at 0x603000000030（分配区仅 32 字节），ResetResourceInfo 被优化为 memset 内联",
 "evidence": "tools/harness/repro/bundle_ndk/evidence/{create,destroy}.log"
}

对照结果：
边界声明（如实）：

## 五、修复及缓解措施建议
在 L146 的零值校验之后加上界检查：if (elementSize > SIZE_MAX / sizeof(OH_NativeBundle_AbilityResourceInfo)) { 返回 nullptr 并记录错误 }。或改用 calloc(elementSize, sizeof(T)) 并在返回 nullptr 时统一处理——但 calloc 同样会回绕，仍需显式上界判断。

补丁：cases/bundle_ndk_resourceinfo_int_overflow/patch.diff（对 OpenHarmony 树 git apply --check 通过）
