# 工单 21/43：image_cj_null_errptr

## 漏洞名称
foundation/multimedia/image_framework image_cj_null_errptr（新发现）

## 漏洞类型 / 子类型
内存破坏与执行类 / 空指针解引用（CWE-476）

## 一、受影响的系统版本或硬件信息
组件：foundation/multimedia/image_framework
影响分支：OpenHarmony-v5.0-Release, OpenHarmony-v5.1-Release, OpenHarmony-v6.0-Release, OpenHarmony-v7.0-Release, master（branch_evidence 逐分支核验）
源码基线：OpenHarmony master 检出（详见 WildTrace 仓 cases/image_cj_null_errptr/case.json）

## 二、漏洞影响
严重程度：Medium（CVSS: CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H 5.5）
定级理由：本地 CJ FFI 库 libcj_image_ffi.z.so 导出 20 个 ImageSource/ImageCreator/Picture/Metadata 入口（均接收 uint32_t *errCode 或 errorCode），入口未判 errCode 为空即把 *errCode 作为 uint32_t& 传入 ImageSourceImpl::CreateImageSource，或直接解引用判断错误码；传 errCode=NULL 时进入 ImageSource::DoImageSourceCreate（image_source.cpp:380 `errorCode = ERR_IMAGE_SOURCE_DATA`）写地址 0 → SIGSEGV（真库 run_exit=139，反汇编 `movl $62980110,(%r15)`）。影响限调用进程，按 Medium 5.5 计。



## 三、漏洞技术细节
image_cj_null_errptr

调用 FfiOHOSCreateImageSourceByPath("/nonexistent-img", nullptr)。对照：errCode 指向有效 uint32_t 时返回 id=-1、err=62980110；FfiOHOSCreateImageSourceByFd(-1, &err) 同返回 id=-1、err=62980110，control_exit=0。

源码定位：foundation/multimedia/image_framework/frameworks/kits/cj/src/image_ffi.cpp:46-70（FfiOHOSCreateImageSourceByPath：L50 `ImageSourceImpl::CreateImageSource(path, *errCode)`，L51 解引用）；foundation/multimedia/image_framework/frameworks/kits/cj/src/image_ffi.cpp:78-210,218-684,1493-1725（其余 19 个带 errCode/errorCode 入口同形）；foundation/multimedia/image_framework/frameworks/innerkitsimpl/codec/src/image_source.cpp:378-381（DoImageSourceCreate：L380 `errorCode = ERR_IMAGE_SOURCE_DATA;`）；tools/harness/repro/image_cj_null_errptr/{client.cpp,run.sh,run_gdb.sh}；evidence/{trigger,control,gdb_trigger}.log 与 symbolize.txt（真库 SIGSEGV at image_source.cpp:380）

崩溃 pc 落在 libimage_native.z.so 的 DoImageSourceCreate，是由于 C++ 引用参数由空指针形成后在其内部首次写入；触发仅需 dlopen libcj_image_ffi.z.so 并调用一个导出入口，无需有效图片文件或服务。

## 四、PoC & Exploit
验证层级：真库级复现（官方构建产物直接驱动）

bash tools/harness/repro/image_cj_null_errptr/run.sh      # 真库 trigger SIGSEGV exit 139; control exit 0；bash tools/harness/repro/image_cj_null_errptr/run_gdb.sh  # gdb：libimage_native 0xd610c = image_source.cpp:380

运行证据：
{
 "archived": true,
 "result": "REPRODUCED",
 "build": "tools/harness/repro/image_cj_null_errptr/run.sh：树内 clang + musl sysroot 编译 dlopen 客户端（--target=x86_64-linux-ohos --sysroot=$OUT/obj/third_party/musl），直接驱动随树产出 libcj_image_ffi.z.so（dlsym FfiOHOSCreateImageSourceByPath / ByFd）",
 "command": "MSYS_NO_PATHCONV=1 wsl bash tools/harness/repro/image_cj_null_errptr/run.sh（及 run_gdb.sh）",
 "observed": "trigger：FfiOHOSCreateImageSourceByPath(\"/nonexistent-img\", errCode=0) 打印调用行后 SIGSEGV（run_exit=139）；gdb pc 0x7fffefb1610c 映射 libimage_native.z.so file offset 0xd610c，llvm-addr2line 符号化为 ImageSource::DoImageSourceCreate image_source.cpp:380；反汇编 0xd610c `movl $62980110,(%r15)`（ERR_IMAGE_SOURCE_DATA）。control：有效 errCode 时返回 id=-1 err=62980110；ByFd(-1,&err) 返回 id=-1 err=62980110，control_exit=0。",
 "evidence": "tools/harness/repro/image_cj_null_errptr/evidence/{trigger,control,gdb_trigger}.log；symbolize.txt",
 "scope": "真库：直接驱动 out/x86_64_virt/multimedia/image_framework/libcj_image_ffi.z.so（树内构建产物，修复前形态）及其依赖 libimage_native.z.so；仅用树内 clang + musl sysroot 编译客户端，未复制被测实现。"
}

对照结果：
边界声明（如实）：

## 五、修复及缓解措施建议
在 20 个带 `uint32_t* errCode` / `errorCode` 的 image_ffi.cpp 导出入口首行增加判空并返回默认值（int64_t 返回 INIT_FAILED，uint32_t 返回 ERR_IMAGE_INIT_ABNORMAL，char* 返回 nullptr，结构体返回 {}）；补丁见 cases/image_cj_null_errptr/patch.diff（镜像 patches/image_cj_null_errptr.patch，覆盖 20 个函数）。

补丁：cases/image_cj_null_errptr/patch.diff（对 OpenHarmony 树 git apply --check 通过）
