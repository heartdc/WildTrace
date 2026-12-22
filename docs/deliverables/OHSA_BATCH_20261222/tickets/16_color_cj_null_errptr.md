# 工单 16/43：color_cj_null_errptr

## 漏洞名称
foundation/graphic/graphic_2d color_cj_null_errptr（新发现）

## 漏洞类型 / 子类型
内存破坏与执行类 / 空指针解引用（CWE-476）

## 一、受影响的系统版本或硬件信息
组件：foundation/graphic/graphic_2d
影响分支：OpenHarmony-v5.0-Release, OpenHarmony-v5.1-Release, OpenHarmony-v6.0-Release, OpenHarmony-v7.0-Release, master（branch_evidence 逐分支核验）
源码基线：OpenHarmony master 检出（详见 WildTrace 仓 cases/color_cj_null_errptr/case.json）

## 二、漏洞影响
严重程度：Medium（CVSS: CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H 5.5）
定级理由：本地 CJ FFI 库 libcj_color_manager_ffi.z.so 导出入口 CJ_ColorMgrCreate(primaries, gamma, errCode) 未校验 errCode 指针为空即传入 CjColorManager::create(..., errCode) 并在返回后解引用 *errCode；传 errCode=NULL 时在 CjColorManager::create（cj_color_manager.cpp:49）/CJ_ColorMgrCreate.cfi（color_mgr_ffi.cpp:53）对空地址读写 → SIGSEGV（真库 run_exit=139）。同族 getter（GetGamma/GetColorSpaceName/GetWhitePoint）在 v7.0/master 的无效 id 错误路径同样解引用 errCode。影响限调用进程，按 Medium 5.5 计。



## 三、漏洞技术细节
color_cj_null_errptr

调用 CJ_ColorMgrCreate(primaries={0.64,0.33,0.30,0.60,0.15,0.06,0.3127,0.3290}, gamma=2.2, errCode=nullptr)。对照：errCode 指向有效 int32 时返回 id=1、err=0。

源码定位：foundation/graphic/graphic_2d/interfaces/kits/cj/color_manager/color_mgr_ffi.cpp:45-58（CJ_ColorMgrCreate：传入 errCode 并解引用 *errCode 无判空）；foundation/graphic/graphic_2d/interfaces/kits/cj/color_manager/color_mgr_ffi.cpp:64-74,76-99,101-111（GetColorSpaceName/GetWhitePoint/GetGamma 同样直接写 *errCode）；foundation/graphic/graphic_2d/interfaces/kits/cj/color_manager/cj_color_manager.cpp:46-52（CjColorManager::create(..., int32_t& errCode) 使用 errCode 引用）；tools/harness/repro/color_cj_null_errptr/{client.cpp,run.sh,run_gdb.sh}；evidence/{trigger,control,gdb_trigger}.log 与 symbolize.txt（真库 SIGSEGV，cj_color_manager.cpp:49 / color_mgr_ffi.cpp:53）

第 50 条。真库级新发现（非快照缺口）：树内 libcj_color_manager_ffi.z.so 直接驱动复现；CJ_ColorMgrCreate(errCode=NULL) 在 cj_color_manager.cpp:49/color_mgr_ffi.cpp:53 空指针读写 SIGSEGV（GetGamma 无效 id + NULL 亦于 color_mgr_ffi.cpp:106 崩溃）。v5.0/v5.1/v6.0/v7.0/master 受影响，v4.1 无文件；master 仍无修复。

## 四、PoC & Exploit
验证层级：真库级复现（官方构建产物直接驱动）

bash tools/harness/repro/color_cj_null_errptr/run.sh          # 真库 trigger SIGSEGV exit 139; control exit 0；bash tools/harness/repro/color_cj_null_errptr/run_gdb.sh      # gdb：libcj_color_manager_ffi 0x5085 = cj_color_manager.cpp:49

运行证据：
{
 "archived": true,
 "result": "REPRODUCED",
 "build": "tools/harness/repro/color_cj_null_errptr/run.sh：树内 clang + musl sysroot 编译 dlopen 客户端，驱动随树产出 libcj_color_manager_ffi.z.so（导出符号 CJ_ColorMgrCreate）",
 "command": "MSYS_NO_PATHCONV=1 wsl bash tools/harness/repro/color_cj_null_errptr/run.sh（及 run_gdb.sh）",
 "observed": "trigger：CJ_ColorMgrCreate(errCode=0) → SIGSEGV（run_exit=139）；gdb pc 映射 libcj_color_manager_ffi.z.so file offset 0x5085，llvm-addr2line 符号化为 OHOS::ColorManager::CjColorManager::create(...) cj_color_manager.cpp:49（调用帧 CJ_ColorMgrCreate.cfi color_mgr_ffi.cpp:53）。control：CJ_ColorMgrCreate(errCode=&err) → returned id=1 err=0，control_exit=0。",
 "evidence": "tools/harness/repro/color_cj_null_errptr/evidence/{trigger,control,gdb_trigger}.log；symbolize.txt",
 "scope": "真库：直接驱动 out/x86_64_virt/graphic/graphic_2d/libcj_color_manager_ffi.z.so（树内构建产物，修复前形态）；仅用树内 clang + musl sysroot 编译客户端，未复制被测实现。"
}

对照结果：
边界声明（如实）：

## 五、修复及缓解措施建议
在 CJ_ColorMgrCreate / CJ_ColorMgrGetColorSpaceName / CJ_ColorMgrGetWhitePoint / CJ_ColorMgrGetGamma 入口检查 `if (errCode == nullptr) return 0;`（GetWhitePoint 返回 nullptr）；CJ_ColorMgrCreate 再调用 create；CJ_ColorMgrCreateByColorSpace 对 id 同理判空。补丁见 cases/color_cj_null_errptr/patch.diff（镜像 patches/color_cj_null_errptr.patch）。

补丁：cases/color_cj_null_errptr/patch.diff（对 OpenHarmony 树 git apply --check 通过）
