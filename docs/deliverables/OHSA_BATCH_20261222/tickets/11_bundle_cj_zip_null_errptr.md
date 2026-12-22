# 工单 11/43：bundle_cj_zip_null_errptr

## 漏洞名称
foundation/bundlemanager/bundle_framework bundle_cj_zip_null_errptr（新发现）

## 漏洞类型 / 子类型
内存破坏与执行类 / 空指针解引用（CWE-476）

## 一、受影响的系统版本或硬件信息
组件：foundation/bundlemanager/bundle_framework
影响分支：OpenHarmony-v6.0-Release, OpenHarmony-v7.0-Release, master（branch_evidence 逐分支核验）
源码基线：OpenHarmony master 检出（详见 WildTrace 仓 cases/bundle_cj_zip_null_errptr/case.json）

## 二、漏洞影响
严重程度：Medium（CVSS: CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H 5.5）
定级理由：本地 CJ FFI 库 libcj_bundle_manager_ffi.z.so 导出 zip/gzip/checksum 共 22 个入口，进入函数首条语句即写 `*errCode = 0;`，随后才做参数校验；errCode 为调用方可传的可空输出指针，传 NULL 在首条语句写地址 0 → SIGSEGV（真库 run_exit=139，zip_ffi.cpp:410）。影响限调用进程，按 Medium 5.5 计。



## 三、漏洞技术细节
bundle_cj_zip_null_errptr

先调用 FfiBundleManagerZipInstCreate() 取得合法实例；再调用 FfiBundleManagerZipCompress(inst, &ZipCompressParam{destBuf,destBufLen=128,srcBuf,srcBufLen=14,level=6}, nullptr)。对照：errCode 指向有效 int32 时返回 err=0、outStatus=0、outDestLen=22。

源码定位：foundation/bundlemanager/bundle_framework/interfaces/kits/cj/src/zip_ffi.cpp:408-418（FfiBundleManagerZipCompress：L410 `*errCode = 0;` 先于 L411 参数校验）；foundation/bundlemanager/bundle_framework/interfaces/kits/cj/src/zip_ffi.cpp:421-594（其余 12 个 Zip* 入口同形，含 GetOriginalSize L581）；foundation/bundlemanager/bundle_framework/interfaces/kits/cj/src/gzip_ffi.cpp:143-239（8 个 GZip 入口均先写 `*errCode = 0;`）；foundation/bundlemanager/bundle_framework/interfaces/kits/cj/src/checksum_ffi.cpp:46-57（ChecksumCrc32 先写 `*errCode = 0;`）；tools/harness/repro/bundle_cj_zip_null_errptr/{client.cpp,run.sh,run_gdb.sh}；evidence/{trigger,control,gdb_trigger}.log 与 symbolize.txt（真库 SIGSEGV at zip_ffi.cpp:410）

同族 22 个入口全部为『先写 *errCode=0 再校验』；本 PoC 选择 FfiBundleManagerZipCompress 最小路径（ZipInstCreate 不需服务/文件系统）。

## 四、PoC & Exploit
验证层级：真库级复现（官方构建产物直接驱动）

bash tools/harness/repro/bundle_cj_zip_null_errptr/run.sh          # 真库 trigger SIGSEGV exit 139; control exit 0；bash tools/harness/repro/bundle_cj_zip_null_errptr/run_gdb.sh      # gdb：libcj_bundle_manager_ffi 0x4e784 = zip_ffi.cpp:410

运行证据：
{
 "archived": true,
 "result": "REPRODUCED",
 "build": "tools/harness/repro/bundle_cj_zip_null_errptr/run.sh：树内 clang + musl sysroot 编译 dlopen 客户端（--target=x86_64-linux-ohos --sysroot=$OUT/obj/third_party/musl），直接驱动随树产出 libcj_bundle_manager_ffi.z.so",
 "command": "MSYS_NO_PATHCONV=1 wsl bash tools/harness/repro/bundle_cj_zip_null_errptr/run.sh（及 run_gdb.sh）",
 "observed": "trigger：ZipInstCreate -> inst 非空，ZipCompress(inst, &param, errCode=NULL) 打印调用行后 SIGSEGV（run_exit=139）；gdb pc 映射 libcj_bundle_manager_ffi.z.so file offset 0x4e784，llvm-addr2line 符号化为 FfiBundleManagerZipCompress.cfi zip_ffi.cpp:410。control：errCode=&err -> 返回 err=0 outStatus=0 outDestLen=22，control_exit=0。",
 "evidence": "tools/harness/repro/bundle_cj_zip_null_errptr/evidence/{trigger,control,gdb_trigger}.log；symbolize.txt",
 "scope": "真库：直接驱动 out/x86_64_virt/bundlemanager/bundle_framework/libcj_bundle_manager_ffi.z.so（树内构建产物，修复前形态）；仅用树内 clang + musl sysroot 编译客户端，未复制被测实现。"
}

对照结果：
边界声明（如实）：

## 五、修复及缓解措施建议
在 zip_ffi.cpp / gzip_ffi.cpp / checksum_ffi.cpp 的全部 22 个带 `int32_t* errCode` 的导出入口首行增加 `if (errCode == nullptr) { APP_LOGE(...); return <0/空>; }`，并将 `*errCode = 0;` 保留在判空之后。补丁见 cases/bundle_cj_zip_null_errptr/patch.diff（镜像 patches/bundle_cj_zip_null_errptr.patch，覆盖 22 处）。

补丁：cases/bundle_cj_zip_null_errptr/patch.diff（对 OpenHarmony 树 git apply --check 通过）
