# 工单 05/43：ability_cj_context_null_errptr

## 漏洞名称
foundation/ability/ability_runtime ability_cj_context_null_errptr（新发现）

## 漏洞类型 / 子类型
内存破坏与执行类 / 空指针解引用（CWE-476）

## 一、受影响的系统版本或硬件信息
组件：foundation/ability/ability_runtime
影响分支：OpenHarmony-v5.1-Release, OpenHarmony-v6.0-Release, OpenHarmony-v7.0-Release, master（branch_evidence 逐分支核验）
源码基线：OpenHarmony master 检出（详见 WildTrace 仓 cases/ability_cj_context_null_errptr/case.json）

## 二、漏洞影响
严重程度：Medium（CVSS: CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H 5.5）
定级理由：本地 CJ FFI 库 libcj_ability_ffi.z.so 导出 14 个 ApplicationContext FFI 入口（v5.1/6.0 为 13 个），均接收可空输出指针 int32_t *errCode；在 FFIData::GetData 返回 nullptr（未知/失效 id）的错误分支直接执行 `*errCode = ERR_ABILITY_RUNTIME_EXTERNAL_INVALID_PARAMETER;`（401）。传 id=-1、errCode=NULL 时于 cj_application_context_ffi.cpp:167 写地址 0 → SIGSEGV（真库 run_exit=139，反汇编 `movl $401,(%r14)`）。影响限调用进程，按 Medium 5.5 计。



## 三、漏洞技术细节
ability_cj_context_null_errptr

调用 FfiCJApplicationContextSetColorMode(-1, 0, nullptr)。对照：id=-1、errCode=&err 时函数正常返回并写入 err=401；FfiCJApplicationContextClearUpApplicationData(-1, &err) 同样返回 err=401，control_exit=0。

源码定位：foundation/ability/ability_runtime/frameworks/cj/ffi/cj_application_context_ffi.cpp:162-171（FfiCJApplicationContextSetColorMode：L167 `*errCode = ...` 无判空）；foundation/ability/ability_runtime/frameworks/cj/ffi/cj_application_context_ffi.cpp:63-171,199-296（其余 13 个带 errCode 入口同形；16 处写点）；tools/harness/repro/ability_cj_context_null_errptr/{client.cpp,run.sh,run_gdb.sh}；evidence/{trigger,control,gdb_trigger}.log 与 symbolize.txt（真库 SIGSEGV at cj_application_context_ffi.cpp:167）

同文件所有入口共享 GetData 取句柄 + 错误分支写 *errCode 的模式；本 PoC 选 SetColorMode 最小路径，无需注册任何 context，纯本地 dlopen 即可触发。

## 四、PoC & Exploit
验证层级：真库级复现（官方构建产物直接驱动）

bash tools/harness/repro/ability_cj_context_null_errptr/run.sh      # 真库 trigger SIGSEGV exit 139; control exit 0；bash tools/harness/repro/ability_cj_context_null_errptr/run_gdb.sh  # gdb：libcj_ability_ffi 0x264c1 = cj_application_context_ffi.cpp:167

运行证据：
{
 "archived": true,
 "result": "REPRODUCED",
 "build": "tools/harness/repro/ability_cj_context_null_errptr/run.sh：树内 clang + musl sysroot 编译 dlopen 客户端（--target=x86_64-linux-ohos --sysroot=$OUT/obj/third_party/musl），直接驱动随树产出 libcj_ability_ffi.z.so（dlsym FfiCJApplicationContextSetColorMode / ClearUpApplicationData）",
 "command": "MSYS_NO_PATHCONV=1 wsl bash tools/harness/repro/ability_cj_context_null_errptr/run.sh（及 run_gdb.sh）",
 "observed": "trigger：FfiCJApplicationContextSetColorMode(id=-1, colorMode=0, errCode=0) 打印调用行后 SIGSEGV（run_exit=139）；gdb pc 0x7fffec8664c1 映射 libcj_ability_ffi.z.so file offset 0x264c1，llvm-addr2line 符号化为 FfiCJApplicationContextSetColorMode.cfi cj_application_context_ffi.cpp:167；反汇编 0x264c1 `movl $401,(%r14)`。control：id=-1 配 &err，SetColorMode 返回 err=401；ClearUpApplicationData 返回 err=401，control_exit=0。",
 "evidence": "tools/harness/repro/ability_cj_context_null_errptr/evidence/{trigger,control,gdb_trigger}.log；symbolize.txt",
 "scope": "真库：直接驱动 out/x86_64_virt/ability/ability_runtime/libcj_ability_ffi.z.so（树内构建产物，修复前形态）；仅用树内 clang + musl sysroot 编译客户端，未复制被测实现。"
}

对照结果：
边界声明（如实）：

## 五、修复及缓解措施建议
在 14 个带 `int32_t *errCode` 的 FfiCJApplicationContext* 入口首行增加 `if (errCode == nullptr) { TAG_LOGE(AAFwkTag::CONTEXT, "null errCode"); return <-1 / {} / 空>; }`，再执行 GetData 与错误分支；补丁见 cases/ability_cj_context_null_errptr/patch.diff（镜像 patches/ability_cj_context_null_errptr.patch，覆盖 14 个函数）。

补丁：cases/ability_cj_context_null_errptr/patch.diff（对 OpenHarmony 树 git apply --check 通过）
