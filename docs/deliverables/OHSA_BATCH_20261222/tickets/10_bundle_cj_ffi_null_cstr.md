# 工单 10/43：bundle_cj_ffi_null_cstr

## 漏洞名称
foundation/bundlemanager/bundle_framework bundle_cj_ffi_null_cstr（新发现）

## 漏洞类型 / 子类型
内存破坏与执行类 / 空指针解引用（CWE-476）

## 一、受影响的系统版本或硬件信息
组件：foundation/bundlemanager/bundle_framework
影响分支：OpenHarmony-v5.0-Release, OpenHarmony-v5.1-Release, OpenHarmony-v6.0-Release, OpenHarmony-v7.0-Release, master（branch_evidence 逐分支核验）
源码基线：OpenHarmony master 检出（详见 WildTrace 仓 cases/bundle_cj_ffi_null_cstr/case.json）

## 二、漏洞影响
严重程度：Medium（CVSS: CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H 5.5）
定级理由：本地 FFI 入口，调用方可控的 char* 未判空即构造 std::string，空指针解引用；影响限于调用进程



## 三、漏洞技术细节
bundle_cj_ffi_null_cstr

调用 FfiGetProfileByAbility 并把 moduleName（或 extensionAbilityName）传 NULL：std::string(nullptr) → strlen(NULL) → SIGSEGV。

源码定位：interfaces/kits/cj/src/bundle_manager_ffi.cpp:90-120；tools/harness/repro/bundle_cj/evidence/control.log；tools/harness/repro/bundle_cj/evidence/trigger.log

与 i18n_cj_ffi_null_cstr、webview_cj_ffi_null_cstr 同属 P12 族。此前误判该组件库未构建（find 命令的 -o 优先级写错导致漏检 libcj_*.so），实际随树产出，故本条证据层级为真库。

## 四、PoC & Exploit
验证层级：真库级复现（官方构建产物直接驱动）



运行证据：
{
 "archived": true,
 "build": "无需构建：libcj_bundle_manager_ffi.z.so 随本树产出（out/x86_64_virt/bundlemanager/bundle_framework/）。仅用树内 clang + musl sysroot 编译客户端。",
 "command": "tools/harness/repro/bundle_cj/run.sh control|trigger（musl libc.so 作加载器）",
 "observed": "control：module=\"entry\" → returned code=17700101 size=0，run_exit=0（bundle 服务不可用，属正常错误路径）；trigger：module=NULL → 打印后 SIGSEGV，run_exit=139，无 returned 行。",
 "evidence": "tools/harness/repro/bundle_cj/evidence/{control,trigger}.log",
 "scope": "真库：直接在随树产出的 libcj_bundle_manager_ffi.z.so 上复现，无重建、无桩。",
 "result": "REPRODUCED"
}

对照结果：
边界声明（如实）：

## 五、修复及缓解措施建议
两个 GetProfile 入口统一前置判空，返回 ERROR_PARAM_CHECK_ERROR。

补丁：cases/bundle_cj_ffi_null_cstr/patch.diff（对 OpenHarmony 树 git apply --check 通过）
