# Candidate: OpenHarmony dsoftbus 压缩能力协商按对端字符串长度比较 —— 能力标志可被前缀串置位

Status: `candidate` → **第 39 条（2026-12-16 立）**：等价 harness 已归档（`tools/harness/repro/dsoftbus_compress_cmp/build.sh`，trigger=4 MISMATCH exit 1 / control=mismatches 0 exit 0）；分支：4.1（auth_session_message.c:634）、5.0/5.1/6.0/7.0/master 六分支均在位。

## 一、缺陷

`communication_dsoftbus` `core/authentication/src/auth_session_json.c`，`SetCompressFlag`（2380–2393 行）：

```c
/* 185 */
#define TRUE_STRING_TAG "true"

/* 2380 */
static void SetCompressFlag(const char *compressCapa, bool *sessionSupportFlag)
{
    ...
    bool isRemoteSupportCompress = false;
    if (strncmp(compressCapa, TRUE_STRING_TAG, strlen(compressCapa)) == 0) {   /* 2387 */
        isRemoteSupportCompress = true;
    } else {
        isRemoteSupportCompress = false;
    }
    ...
}
```

比较长度用的是**第一个参数**（对端发来的能力串）的长度，而不是常量 `TRUE_STRING_TAG` 的长度。`strncmp(a, b, n)` 只比较前 `n` 个字节，所以只要 `compressCapa` 是 `"true"` 的**前缀**，比较就成立：

| 对端发送的 `compressCapa` | `strlen` | `strncmp` 结果 | `isRemoteSupportCompress` |
|---|---|---|---|
| `"true"` | 4 | 相等 | true（预期） |
| `"t"` | 1 | 相等 | **true（不应）** |
| `"tr"` | 2 | 相等 | **true（不应）** |
| `""`（空串） | 0 | `strncmp` 长度 0 恒相等 | **true（不应）** |
| `"false"` | 5 | 不等 | false |

空串这一行尤其说明问题：长度为 0 时 `strncmp` 无条件返回 0，而 `compressCapa` 是 `char compressParse[...] = { 0 }` 的缓冲区，字段缺失时本应是空串。

## 二、这是笔误，不是有意设计

同一文件第 717 行的同类比较用的是常量长度：

```c
/* 717 */
if (strncmp((char *)data, TRUE_STRING_TAG, strlen(TRUE_STRING_TAG)) != 0) {
```

两处本意相同（判断一个字符串是否等于 `"true"`），一处取常量长度、一处取变量长度。这构成本文件内的自证。

## 三、触发路径

对端在设备信息交换阶段发来的 JSON 里携带 `SUPPORT_INFO_COMPRESS` 字段，本地解析后进入该判断：

```
对端 DeviceInfo JSON（SUPPORT_INFO_COMPRESS）
  → OptString(obj, SUPPORT_INFO_COMPRESS, compressParse, …, FALSE_STRING_TAG)   auth_session_json.c:2561
  → SetCompressFlag(compressParse, &info->isSupportCompress)                     auth_session_json.c:2562
  → strncmp(compressCapa, "true", strlen(compressCapa))                          auth_session_json.c:2387
```

`compressCapa` 完全由对端控制，链路类型不是 WIFI / USB / SESSION_KEY 时就会走到这里（2560 行的分支）。

## 四、影响

`info->isSupportCompress` 决定本地是否对设备信息消息启用压缩（`auth_session_message.c:199` `SetCompressFlagByAuthInfo` → `DataCompress`），而该消息随后再加密（`EncryptInner`）。因此本缺陷的效果是：**一个声称不支持压缩（或根本没声明该字段）的对端，可以让本地侧对认证消息启用压缩**。

如实说明影响边界：

- 对端若真的不支持压缩，会收到无法解压的数据，认证流程失败 —— 后果是这条会话建立不起来，属于**协议状态操纵 + 自伤式拒绝服务**，攻击者从中得不到直接收益。
- 压缩发生在加密之前（`DataCompress` → `EncryptInner`），这是压缩侧信道的前提条件之一；但被压缩的设备信息内容由本地生成、攻击者无法在同一压缩窗口内注入选择明文，因此**不构成可用的 CRIME 类攻击**。
- 所以本条按**逻辑缺陷**定级，不计为可主动利用的内存安全漏洞。

之所以仍然单独记录：一是它可被对端稳定触发且行为确定（空串即置位），二是它属于「协议能力协商被绕过」这一形态，与内存安全缺陷的判据不同，需要独立证据。

## 五、为什么它不是误报

- 比较长度取自对端数据，不是常量 —— 这与 `strncmp` 的语义不符。
- 同一文件 717 行的同类比较用常量长度，说明作者本意是「等值比较」而非「前缀比较」。
- 空串输入下 `strncmp(…, 0)` 恒相等，使得「字段缺失」被解释成「支持压缩」，这一行为无法用任何设计意图解释。
- 与真正需要前缀比较的写法对照：`tee_os_kernel` `fs_wrapper_ops.c:628` 的
  `strncmp(oldpath, newpath, strlen(oldpath)) == 0 && newpath[strlen(oldpath)] == '/'`
  是路径前缀判定，取第一个参数的长度是**正确**的；本例没有第二个字符检查，只有等值语义。

## 六、建议修复

```c
if (strcmp(compressCapa, TRUE_STRING_TAG) == 0) {
    isRemoteSupportCompress = true;
}
```

或与 717 行保持一致：

```c
if (strncmp(compressCapa, TRUE_STRING_TAG, strlen(TRUE_STRING_TAG)) == 0) {
```

同族写法建议一并排查：`auth_session_message.c:477` 与 `lnn_connection_fsm.c:650` 的 `IsEmptyShortHashStr` 也用了 `strncmp(..., strlen(emptyHashStr))`，但那两处第一个参数是本地构造的全零常量、长度固定，**是正确写法**，不要一起改。

## 七、提交表单要点

| 字段 | 内容 |
|---|---|
| 仓库 | `communication_dsoftbus`（`core/authentication/src/auth_session_json.c`） |
| 漏洞类型 | 逻辑缺陷 / 比较判定错误 |
| CWE | CWE-697（Incorrect Comparison） |
| 攻击面 | 设备认证阶段的设备信息交换，对端可控字段 `SUPPORT_INFO_COMPRESS` |
| 触发条件 | 对端发送 `"true"` 的任一前缀（含空串） |
| 影响 | 压缩能力标志被置位；协议状态与对端声明不一致，认证可能失败 |
| 定级建议 | 低（逻辑缺陷，非可利用的内存安全问题） |
| 修复 | `strcmp`，或与同文件 717 行一致取常量长度 |

## 八、发现方式与复算

P11 逻辑缺陷族 `P11_cmp_bypass`（`strncmp` 的长度取自其中一个操作数）在 2387 行命中。全树该规则在原生仓共 5 条 medium，逐条读过：

| 位置 | 判定 |
|---|---|
| `auth_session_json.c:2387` | **缺陷**：长度取自对端数据，等值语义 |
| `auth_session_message.c:477` | 正确：长度为本地常量缓冲的长度 |
| `lnn_connection_fsm.c:650` | 正确：同上 |
| `trigger_manager.c:364` | 正确：条件前缀匹配是设计意图 |
| `fs_wrapper_ops.c:628` | 正确：路径前缀判定，且随后检查了分隔符 |

```bash
python -c "from pathlib import Path; from ohvul.autopilot import scan_p11; \
  print([(f.file, f.line) for f in scan_p11(Path('D:/oh_full/foundation/communication/dsoftbus'))])"
```
