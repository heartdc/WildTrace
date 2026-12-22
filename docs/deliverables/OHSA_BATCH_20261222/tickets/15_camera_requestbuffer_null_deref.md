# 工单 15/43：camera_requestbuffer_null_deref

## 漏洞名称
drivers/peripheral/camera camera_requestbuffer_null_deref（新发现）

## 漏洞类型 / 子类型
内存破坏与执行类 / 空指针解引用（CWE-476）

## 一、受影响的系统版本或硬件信息
组件：drivers/peripheral/camera
影响分支：OpenHarmony-v4.1-Release, OpenHarmony-v5.0-Release, OpenHarmony-v5.1-Release, OpenHarmony-v6.0-Release, OpenHarmony-v7.0-Release, master（branch_evidence 逐分支核验）
源码基线：OpenHarmony master 检出（详见 WildTrace 仓 cases/camera_requestbuffer_null_deref/case.json）

## 二、漏洞影响
严重程度：Medium（CVSS: CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H 5.5）
定级理由：BufferProducerRequestBuffer 拿到 RequestBuffer 的返回码后不判 ret、不判 sb，直接 sb->GetBufferHandle()；失败路径（NO_BUFFER 等）出参 sb 保持 nullptr → 必然空指针读，camera provider 进程崩溃



## 三、漏洞技术细节
camera_requestbuffer_null_deref

相机流上 RequestBuffer 返回非 SURFACE_ERROR_OK（典型：SURFACE_ERROR_NO_BUFFER——producer free list 为空，视频管线稳态）；出参 sb 仍为 nullptr，L51 sb->GetBufferHandle() 解引用崩溃。

源码定位：drivers/peripheral/camera/hal_c/hdi_cif/src/buffer_producer_wrapper.cpp:30-69（函数体；L50 取 ret、L51 解引用 sb）；drivers/peripheral/camera/hal_c/include/camera_types_c_if.h:197-212（GraphicBufferCIF / BufferProducerCIF）；foundation/graphic/graphic_surface/surface/src/producer_surface.cpp:180-193（RequestBufferLocked 错误早退不写 buffer）；foundation/graphic/graphic_surface/surface/src/producer_surface.cpp:590-600（int32_t& fence 重载同样不写 buffer）；foundation/graphic/graphic_surface/interfaces/inner_api/surface/surface_buffer.h:71-73（GetBufferHandle 为虚函数）；commonlibrary/c_utils/base/include/refbase.h:775-778（sptr::operator-> 直接返回 refs_）

候选文档 docs/analysis/drivers_peripheral_camera_requestbuffer_null_deref_20261209.md；2026-12-16 补等价 ASan 复现并立为第 34 条。注意本地树 /d/oh_full 的该文件是带 mutex 的版本（176 行），与 gitee/gitcode 各分支（4113 字节、146 行）不同；harness 与补丁均以上游分支版本为准（六分支逐字节一致）。

## 四、PoC & Exploit
验证层级：等价级复现（源码同构单元+同输入形态）

bash tools/harness/repro/camera_reqbuf/build.sh          # trigger -> ASan SEGV 0x0 READ；bash tools/harness/repro/camera_reqbuf/build.sh control  # success path -> returned 0

运行证据：
{
 "archived": true,
 "result": "REPRODUCED",
 "build": "tools/harness/repro/camera_reqbuf/build.sh：host c++ + ASan，harness.cpp 含 extracted.inc（BufferProducerRequestBuffer 逐字取自 OH 上游 L30-69）+ shim.h（GraphicBufferCIF/BufferHandle 结构体、sptr::operator->、Surface/SurfaceBuffer 声明取自 OH；FakeSurface 为替身）",
 "command": "bash tools/harness/repro/camera_reqbuf/build.sh [control]",
 "observed": "trigger：ASan SEGV on unknown address 0x000000000000（READ，zero page），栈顶 BufferProducerRequestBuffer extracted.inc:23（即源文件 L51 的 sb->GetBufferHandle() 行），trigger_exit=1；control：RequestBuffer 成功并填充 sb，returned 0、fd=9 width=640，control_exit=0。",
 "evidence": "tools/harness/repro/camera_reqbuf/evidence/{trigger,control}.log",
 "scope": "等价 ASan 级：被测函数逐字取自 OH 上游（六分支同一文件）；sptr/Surface/SurfaceBuffer 为按 OH 声明复刻的替身；未在真机相机管线运行。"
}

对照结果：
边界声明（如实）：

## 五、修复及缓解措施建议
在解引用 sb 之前检查返回码与出参：if (ret != OHOS::SURFACE_ERROR_OK || sb == nullptr) { return -1; }（与 dcamera_stream.cpp:214 的写法对齐）。见 cases/camera_requestbuffer_null_deref/patch.diff（镜像 patches/camera_requestbuffer_null_deref.patch）。

补丁：cases/camera_requestbuffer_null_deref/patch.diff（对 OpenHarmony 树 git apply --check 通过）
