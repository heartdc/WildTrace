# 工单 33/43：photos_imageeditor_format_string

## 漏洞名称
applications/standard/photos photos_imageeditor_format_string（新发现）

## 漏洞类型 / 子类型
内存安全类 / CWE-134

## 一、受影响的系统版本或硬件信息
组件：applications/standard/photos
影响分支：OpenHarmony-v7.0-Release, master（branch_evidence 逐分支核验）
源码基线：OpenHarmony master 检出（详见 WildTrace 仓 cases/photos_imageeditor_format_string/case.json）

## 二、漏洞影响
严重程度：Medium（CVSS: CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:L/I:L/A:L 4.4）
定级理由：HmcRemoveDirTree 把调用方路径拼上 "/%s" 后整串作为 snprintf 格式串（L86/L96），路径中的 % 被解释为转换说明符（%p 泄漏指针、%s 重排路径、%n 可写内存）；可达性前提是内容 ID 或素材目录子目录名含 %（上游来源未追到底），故 AC:H、Medium。



## 三、漏洞技术细节
photos_imageeditor_format_string

素材 ID（contentId）或素材目录下的子目录名包含 % 格式说明符（如 %p/%s/%n），删除素材时 HmcRemoveDirTree 处理该路径即触发：L96 的 snprintf 按格式串解释路径，产出被重排的 absolutePath；随后 opendir/remove 作用于该异常路径。

源码定位：applications/standard/photos/imageEditor/common/src/main/cpp/sdk/src/Base/file/HmcDir.cpp:78-114（HmcRemoveDirTree；L85-86 造格式串、L96 snprintf 使用、L102 递归）；applications/standard/photos/imageEditor/common/src/main/cpp/sdk/src/Service/Material/Entity/HmcMaterialContent.cpp:441-451（DeleteDiskFile 把 contentId 拼进路径）

候选文档 docs/analysis/applications_photos_imageeditor_format_string_20261210.md；2026-12-16 补等价 ASan 复现并立为第 36 条。可达性如实标注：需路径中含 %，素材导入链路未追到底；v4.1-6.0 无 imageEditor 目录（未引入），7.0/master 在位（gitcode；gitee master 停在 6.0）。

## 四、PoC & Exploit
验证层级：等价级复现（源码同构单元+同输入形态）

bash tools/harness/repro/photos_fmt/build.sh          # trigger: d_%p / d_%s / d_%n -> 路径被格式串重排；bash tools/harness/repro/photos_fmt/build.sh control  # plain dir -> rc=0, 目录删除

运行证据：
{
 "archived": true,
 "result": "REPRODUCED",
 "build": "tools/harness/repro/photos_fmt/build.sh：host c++ + ASan，harness.cpp 含 extracted.inc（HmcRemoveDirTree 逐字取自 OH 上游 L78-114）+ shim.h（STRING/INT32/HMC_OK/HMC_ERR/LOGW 为替身）",
 "command": "bash tools/harness/repro/photos_fmt/build.sh [control]",
 "observed": "trigger 三组目录名（各自建 file1、sub/file2）：d_%p → LOGW 'Failed to delete file .../d_0x52d000000443/, errno 2'（%p 展开为 d_name 的 ASan 堆地址），rc=-1；d_%s → '.../d_sub/'（%s 取走 d_name 参数后路径重排），rc=-1；d_%n → '.../d_/'（%n 被处理并消耗参数），rc=-1；control（plain_dir）→ rc=0，目录被递归删除干净。",
 "evidence": "tools/harness/repro/photos_fmt/evidence/{trigger,control}.log",
 "scope": "等价 ASan 级：HmcRemoveDirTree 逐字取自 OH 上游（gitcode 7.0/master 同一文件）；STRING/HMC 类型与 LOGW 为替身；未在真机图库运行，也未证明 contentId/子目录名可达含 % 的上游路径。"
}

对照结果：
边界声明（如实）：

## 五、修复及缓解措施建议
不要构造格式串：删掉 L85-86 的 dir_name 缓冲与 strncat，L96 改为 snprintf(absolutePath, sizeof(absolutePath), "%s/%s", dir_path.c_str(), dirEntry->d_name)（并检查返回值）；这样 dir_path/子目录名中的 % 只作为普通字符。见 cases/photos_imageeditor_format_string/patch.diff（镜像 patches/photos_imageeditor_format_string.patch）。

补丁：cases/photos_imageeditor_format_string/patch.diff（对 OpenHarmony 树 git apply --check 通过）
