# Candidate: OpenHarmony 图库图片编辑器把运行期路径当格式串使用

Status: `candidate` → **第 36 条（2026-12-16 立）**：等价 ASan 复现已归档（`tools/harness/repro/photos_fmt/build.sh`，trigger d_%p/%s/%n 路径被格式串重排与指针泄漏 / control rc=0）；分支：v7.0、master 在位（gitcode；gitee master 停在 6.0），v4.1–v6.0 无 imageEditor 目录。

## 一、缺陷

`applications_photos` `imageEditor/common/src/main/cpp/sdk/src/Base/file/HmcDir.cpp`，`HmcRemoveDirTree`（78 行起）。

函数先把调用方给的路径**拷进一个缓冲区并拼上 `/%s`**，制造出一个格式串模板：

```c
/* 78 */
INT32 HmcRemoveDirTree(const STRING &dir_path)
{
    DIR *dir_info = NULL;
    DIR *dir_temp = NULL;
    dir_info = opendir(dir_path.c_str());
    char dir_name[PATH_MAX];
    char absolutePath[PATH_MAX];
    strncpy(dir_name, dir_path.c_str(), sizeof(dir_name)); dir_name[sizeof(dir_name)-1] = '\0';   /* 85 */
    strncat(dir_name, "/%s", sizeof(dir_name) - strlen(dir_name) - 1);                            /* 86 */
    ...
```

然后用这个缓冲区**直接当 `printf` 族的格式串**：

```c
/* 93 */
while ((dirEntry = readdir(dir_info))) {
    if (strcmp(dirEntry->d_name, ".") != 0 && strcmp(dirEntry->d_name, "..") != 0) {
        snprintf(absolutePath, sizeof(absolutePath), dir_name, dirEntry->d_name);   /* 96 */
        dir_temp = opendir(absolutePath);
        if (dir_temp != NULL) {
            closedir(dir_temp);
            dir_temp = NULL;
            HmcRemoveDirTree(absolutePath);          /* 102：递归，dir_path 换成带真实子目录名的绝对路径 */
        } else if (remove(absolutePath)) {
            ...
```

第 86 行拼进去的 `"%s"` 是**写给 snprintf 用的占位符**，但第 85 行已经把 `dir_path` 的**全部内容**放在了同一个缓冲区的前面。于是 `dir_path` 里出现的任何 `%s` / `%n` / `%x` 都会被第 96 行的 `snprintf` 当作转换说明符解释 —— 攻击者提供的数据进入了格式串，而不是参数列表（CWE-134）。

## 二、数据从哪来

`HmcRemoveDirTree` 的调用方有三处，两处是内部固定目录（`GetResourcePath()`、`GetMaterialLibraryDir()` 前缀），第三处把内容 ID 拼进路径：

```c
/* HmcMaterialContent.cpp:441 */
VOID HmcMaterialContent::DeleteDiskFile() const
{
    STRING realPicDir = HmcMaterialUtil::GetMaterialLibraryPicDir() + FILE_SEPARATOR_STR + contentId;
    INT32 ret = HmcRemoveDirTree(realPicDir);                                                    /* 445 */

    STRING downContentDir = HmcMaterialUtil::GetMaterialLibraryDir() + FILE_SEPARATOR_STR + g_materialDefaultUserId +
        FILE_SEPARATOR_STR + contentId;
    ret = HmcRemoveDirTree(downContentDir);                                                      /* 451 */
    ...
```

`contentId` 取自素材库记录（`HmcMaterialContent::LoadContent` / `GetContentById(materialUid.materialId, …)`），不是直接的函数入参。

更值得注意的其实是第 102 行的**递归**：第二轮进来的 `dir_path` 是 `absolutePath`，而 `absolutePath` 由 `snprintf` 用 `dirEntry->d_name`（**磁盘上真实存在的目录名**）拼成。也就是说，只要素材目录树里存在一个名字带 `%` 的子目录，它就会成为下一轮 `dir_name` 的一部分，进而成为下一轮的格式串。

所以这条缺陷的可达性收敛成一句话：**素材 ID 或素材目录下的子目录名里能否出现 `%`**。

- `contentId` 若由服务端素材包下发或由导入流程生成，则攻击者可通过构造素材包影响；
- 这一段在素材导入 / 下载链路里，本轮没有追到底，因此标注为「可达性待确认」。

即便最终判定为不可达，代码本身仍然是反模式：把一个运行期构造出来的字符串当格式串，一旦上游对 `contentId` 的字符集约束放宽（例如改成允许用户自定义素材名），立刻变成可利用点。

## 三、影响

按可控程度分两档：

1. **`%s` 类说明符**：`snprintf` 会从栈 / 寄存器里读取本不存在的参数，把任意内存当作 C 字符串解引用并写进 `absolutePath`。多数情况下是越界读 + 段错误（进程崩溃），也可能把栈内容写进路径后进入 `opendir` / `remove`，造成对非预期路径的删除操作。
2. **`%n` 类说明符**：向对应参数指向的地址写入已输出字符数。若该位置恰好是可控的栈值，则可升级为任意地址写。实际利用难度高，但 `%n` 在 Linux 上是合法的转换说明符，不应出现在任何格式串里。

`HmcRemoveDirTree` 是**递归删除**路径上的函数，出错时的后果不只是崩溃：`remove(absolutePath)` 与 `rmdir(dir_path.c_str())` 都会作用在被污染出来的路径上。

## 四、修复方向

不要构造格式串，直接把两段拼起来：

```c
if (snprintf(absolutePath, sizeof(absolutePath), "%s/%s", dir_path.c_str(), dirEntry->d_name) < 0) {
    /* 记录并跳过 */
    continue;
}
```

同时删掉第 85–86 行的 `dir_name` 缓冲区及其 `strncat` —— 它存在的唯一目的就是制造这个格式串。

顺带一提，第 96 行的返回值目前被忽略：路径超长被 `snprintf` 截断时不会报错，`absolutePath` 会指向一个被截断的父目录，随后的 `remove` 可能删到别的东西。截断应当当作错误处理。

## 五、为什么它不是误报

- 第 86 行 `strncat(dir_name, "/%s", …)` 与第 96 行 `snprintf(..., dir_name, …)` 构成完整的「自造格式串」链条，两行都在同一函数体内，不需要跨文件推理。
- 第 85 行把 `dir_path` 的原文拷进同一个缓冲区，因此格式串里的用户数据部分是确定的。
- 第 102 行的递归把 `readdir` 得到的名字带进下一轮的 `dir_path`，给出了第二条进入路径。

## 六、发现方式

全树扫描 `P9_format_string` 在原生非内核代码里只命中这一条（1207 条命中里其余全部落在第三方库与内核）。`P9` 报的位置是函数定义行（79），人工核对时追到第 86 行与第 96 行的组合，以及第 102 行的递归回流。

## 七、待办

- [ ] 追 `contentId` 的产生链路（素材包解析 / 导入），确认字符集是否有 `%` 约束；
- [ ] 确认素材目录树能否由外部写入（决定递归回流这条路径是否成立）；
- [ ] 若两者都不可控，本条降级为「代码质量」，不进工单。
