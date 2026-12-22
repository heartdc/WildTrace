# 工单 07/43：ability_cj_want_null_element

## 漏洞名称
foundation/ability/ability_runtime ability_cj_want_null_element（新发现）

## 漏洞类型 / 子类型
内存破坏与执行类 / 空指针解引用（CWE-476）

## 一、受影响的系统版本或硬件信息
组件：foundation/ability/ability_runtime
影响分支：OpenHarmony-v5.0-Release, OpenHarmony-v5.1-Release, OpenHarmony-v6.0-Release, OpenHarmony-v7.0-Release, master（branch_evidence 逐分支核验）
源码基线：OpenHarmony master 检出（详见 WildTrace 仓 cases/ability_cj_want_null_element/case.json）

## 二、漏洞影响
严重程度：Medium（CVSS: CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H 5.5）
定级理由：本地 CJ FFI 库 libcj_ability_ffi.z.so 导出入口：FFICJWantCreateWithWantInfo/V2 将 CJWantParams.elementName 直接 reinterpret_cast 为 ElementName* 并解引用 `want->SetElement(*element)`，未对空句柄判空。传入 elementName=NULL 的 CJWantParams 即在 libc++ std::string 拷贝路径 SIGSEGV（真库 run_exit=139，gdb 返回地址符号化到 cj_want_ffi.cpp:142）；影响限于调用进程（A:H），按 Medium 5.5 计。



## 三、漏洞技术细节
ability_cj_want_null_element

调用 FFICJWantCreateWithWantInfo 传入 CJWantParams{elementName=nullptr, flags=0, uri="", action="", entities=nullptr, wantType="", parameters="{}"}（零初始化后填合法空串）；对照：elementName 由 FFICJElementNameCreateWithContent("", "com.example.test", "MainAbility", "") 创建有效句柄。

源码定位：foundation/ability/ability_runtime/frameworks/cj/ffi/cj_want_ffi.cpp:132-149（FFICJWantCreateWithWantInfo：L140 cast、L141 SetElement(*element) 无判空）；foundation/ability/ability_runtime/frameworks/cj/ffi/cj_want_ffi.cpp:151-174（FFICJWantCreateWithWantInfoV2：L159-160 同形）；foundation/ability/ability_runtime/frameworks/cj/ffi/cj_want_ffi.h:29-37,63-64（CJWantParams 结构与导出声明）；tools/harness/repro/ability_cj_want_null_element/{client.cpp,run.sh,run_gdb.sh}；evidence/{trigger,control,gdb_trigger}.log 与 symbolize.txt（真库 SIGSEGV，返回地址 cj_want_ffi.cpp:142）

第 47 条。真库级新发现（非快照缺口）：树内 x86_64_virt 产出的 libcj_ability_ffi.z.so 直接驱动复现；CJWantParams.elementName=NULL 时 FFICJWantCreateWithWantInfo 在 SetElement(*element) 处空指针解引用，gdb 返回地址符号化到 cj_want_ffi.cpp:142（V2 同形）。v5.0/v5.1/v6.0/v7.0/master 受影响，v4.1 无文件。master 仍无修复。

## 四、PoC & Exploit
验证层级：真库级复现（官方构建产物直接驱动）

bash tools/harness/repro/ability_cj_want_null_element/run.sh          # 真库 trigger SIGSEGV exit 139; control exit 0；bash tools/harness/repro/ability_cj_want_null_element/run_gdb.sh      # gdb：libcj_ability_ffi 0x27ac9 = cj_want_ffi.cpp:142

运行证据：
{
 "archived": true,
 "result": "REPRODUCED",
 "build": "tools/harness/repro/ability_cj_want_null_element/run.sh：树内 clang + musl sysroot 编译 dlopen 客户端（--target=x86_64-linux-ohos --sysroot=$OUT/obj/third_party/musl），驱动随树产出 libcj_ability_ffi.z.so（导出 FFICJWantCreateWithWantInfo / FFICJElementNameCreateWithContent）",
 "command": "MSYS_NO_PATHCONV=1 wsl bash tools/harness/repro/ability_cj_want_null_element/run.sh（及 run_gdb.sh）",
 "observed": "trigger：FFICJWantCreateWithWantInfo elementName=0 → SIGSEGV（run_exit=139），gdb #0 libc++ __grow_by_and_replace，栈上返回地址 0x7ffff0067ac9 映射 libcj_ability_ffi.z.so file offset 0x27ac9 = cj_want_ffi.cpp:142（FFICJWantCreateWithWantInfo.cfi），libwant 返回地址 0x86c9d = ElementName::GetBundleNameRef。control：合法 ElementName 句柄 → FFICJWantCreateWithWantInfo returned 0x...，control_exit=0。",
 "evidence": "tools/harness/repro/ability_cj_want_null_element/evidence/{trigger,control,gdb_trigger}.log；symbolize.txt",
 "scope": "真库：直接驱动 out/x86_64_virt/ability/ability_runtime/libcj_ability_ffi.z.so（树内构建产物，修复前形态）；仅用树内 clang + musl sysroot 编译客户端，未复制被测实现。"
}

对照结果：
边界声明（如实）：

## 五、修复及缓解措施建议
在 FFICJWantCreateWithWantInfo 与 FFICJWantCreateWithWantInfoV2 分配 Want 前检查 `if (params.elementName == nullptr) { TAG_LOGE(AAFwkTag::DEFAULT, "null elementName"); return nullptr; }`（或提供可空 ElementName 语义，不 dereference 空句柄）。补丁见 cases/ability_cj_want_null_element/patch.diff（镜像 patches/ability_cj_want_null_element.patch）。

补丁：cases/ability_cj_want_null_element/patch.diff（对 OpenHarmony 树 git apply --check 通过）
