# 工单 22/43：image_cj_props_null_head

## 漏洞名称
foundation/multimedia/image_framework image_cj_props_null_head（新发现）

## 漏洞类型 / 子类型
内存破坏与执行类 / 空指针解引用（CWE-476）

## 一、受影响的系统版本或硬件信息
组件：foundation/multimedia/image_framework
影响分支：OpenHarmony-v5.1-Release, OpenHarmony-v6.0-Release, OpenHarmony-v7.0-Release, master（branch_evidence 逐分支核验）
源码基线：OpenHarmony master 检出（详见 WildTrace 仓 cases/image_cj_props_null_head/case.json）

## 二、漏洞影响
严重程度：Medium（CVSS: CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H 5.5）
定级理由：本地 CJ FFI 库 libcj_image_ffi.z.so 导出入口：FfiImageImageSourceImplGetImageProperties/V2/ModifyImageProperties 遍历 CArrString（head,size）时以 key.size 为循环边界直接解引用 key.head[i]，未校验 head 是否为空。通过 FfiOHOSCreateImageSourceByPath 取得有效 ImageSource id 后传入 {head=NULL,size=1} 即空指针解引用（真库 SIGSEGV run_exit=139，image_ffi.cpp:705）；影响限于调用进程（A:H），按 Medium 5.5 计。



## 三、漏洞技术细节
image_cj_props_null_head

先用 FfiOHOSCreateImageSourceByPath 打开任意有效图片文件取得 ImageSource id（本例 1x1 PNG，返回 id=1, errCode=0）；再调用 FfiImageImageSourceImplGetImageProperties(id, CArrString{head=nullptr,size=1}, &value)。对照：key={{"Orientation"},1} 返回 0。

源码定位：foundation/multimedia/image_framework/frameworks/kits/cj/src/image_ffi.cpp:695-717（GetImageProperties：L704-706 循环 key.head[i] 未判空）；foundation/multimedia/image_framework/frameworks/kits/cj/src/image_ffi.cpp:719-755（GetImagePropertiesV2：L730-732 emplace_back(key.head[i]) 同形）；foundation/multimedia/image_framework/frameworks/kits/cj/src/image_ffi.cpp:757-775（ModifyImageProperties：L766-772 key/value 两段 head[i] 循环）；tools/harness/repro/image_cj_props_null_head/{client.cpp,run.sh,run_gdb.sh}；evidence/{trigger,control,gdb_trigger}.log 与 symbolize.txt（真库 SIGSEGV at image_ffi.cpp:705）

第 46 条。真库级新发现（非快照缺口）：树内 x86_64_virt 产出的 libcj_image_ffi.z.so 直接驱动复现；FfiOHOSCreateImageSourceByPath 取得合法 id 后，CArrString{head=NULL,size=1} 在 image_ffi.cpp:705 空指针解引用（gdb 符号化确认）。v5.1/v6.0/v7.0/master 受影响，v4.1 无文件、v5.0 未引入该批属性 FFI。master 仍无修复。

## 四、PoC & Exploit
验证层级：真库级复现（官方构建产物直接驱动）

bash tools/harness/repro/image_cj_props_null_head/run.sh          # 真库 trigger SIGSEGV exit 139; control exit 0；bash tools/harness/repro/image_cj_props_null_head/run_gdb.sh      # gdb：libcj_image_ffi 0x226c1 = image_ffi.cpp:705

运行证据：
{
 "archived": true,
 "result": "REPRODUCED",
 "build": "tools/harness/repro/image_cj_props_null_head/run.sh：树内 clang + musl sysroot 编译 dlopen 客户端（--target=x86_64-linux-ohos --sysroot=$OUT/obj/third_party/musl），直接驱动随树产出的 libcj_image_ffi.z.so（导出符号 FfiOHOSCreateImageSourceByPath / FfiImageImageSourceImplGetImageProperties）",
 "command": "MSYS_NO_PATHCONV=1 wsl bash tools/harness/repro/image_cj_props_null_head/run.sh（及 run_gdb.sh）",
 "observed": "trigger：FfiOHOSCreateImageSourceByPath -> id=1 errCode=0；随后 GetImageProperties head=0 size=1 → SIGSEGV（run_exit=139），gdb pc 映射 libcj_image_ffi.z.so file offset 0x226c1、llvm-addr2line 符号化为 FfiImageImageSourceImplGetImageProperties.cfi image_ffi.cpp:705。control：head 指向 \"Orientation\" size=1 → GetImageProperties returned 0，control_exit=0。",
 "evidence": "tools/harness/repro/image_cj_props_null_head/evidence/{trigger,control,gdb_trigger}.log；symbolize.txt",
 "scope": "真库：直接驱动 out/x86_64_virt/multimedia/image_framework/libcj_image_ffi.z.so（树内构建产物，修复前形态）；仅用树内 clang + musl sysroot 编译客户端，未复制被测实现。"
}

对照结果：
边界声明（如实）：

## 五、修复及缓解措施建议
在 FfiImageImageSourceImplGetImageProperties / GetImagePropertiesV2 进入循环前校验 `if (key.size > 0 && key.head == nullptr) return ERR_IMAGE_INIT_ABNORMAL;`（V2 置 errorInfo.code 后返回）；ModifyImageProperties 同时校验 key 与 value 的 head/size 组合。补丁见 cases/image_cj_props_null_head/patch.diff（镜像 patches/image_cj_props_null_head.patch）。

补丁：cases/image_cj_props_null_head/patch.diff（对 OpenHarmony 树 git apply --check 通过）
