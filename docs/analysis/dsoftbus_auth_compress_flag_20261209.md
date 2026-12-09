# Candidate: dsoftbus 认证压缩能力协商的比较长度取自对端输入

Status: `candidate`, source-level confirmed; 未构建 OpenHarmony 二进制执行，未做运行时复现。

## 一、缺陷

`core/authentication/src/auth_session_json.c:1961`（`SetCompressFlag`）：

```c
static void SetCompressFlag(const char *compressCapa, bool *sessionSupportFlag)
{
    const NodeInfo *node = LnnGetLocalNodeInfo();
    if (node == NULL) {
        return;
    }
    bool isRemoteSupportCompress = false;
    if (strncmp(compressCapa, TRUE_STRING_TAG, strlen(compressCapa)) == 0) {
        isRemoteSupportCompress = true;
    } else {
        isRemoteSupportCompress = false;
    }
    ...
}
```

`TRUE_STRING_TAG` 是 `"true"`（同文件 178 行）。比较长度取的是**第一操作数的长度**，也就是对端可控的
`compressCapa`，而不是常量 `strlen("true") == 4`。`strncmp` 只比较 n 个字节，于是：

| compressCapa | n = strlen | strncmp 结果 | 判定 | 是否本意 |
|---|---|---:|---|---|
| `"true"`  | 4 | 0 | 支持 | 是 |
| `"false"` | 5 | ≠0 | 不支持 | 是 |
| `""`      | 0 | 0（n=0 恒等） | **支持** | **否** |
| `"t"` / `"tr"` / `"tru"` | 1–3 | 0（前缀相等） | **支持** | **否** |
| `"trueX"` | 5 | ≠0 | 不支持 | 否（反向，但无害） |

同文件 701 行的同类判断用的是正确写法，可作为"这是笔误而非有意设计"的旁证：

```c
if (strncmp((char *)data, TRUE_STRING_TAG, strlen(TRUE_STRING_TAG)) != 0) {
```

## 二、可达性

`compressCapa` 直接来自对端认证报文（`UnpackDeviceIdJson`，同文件 2134–2136）：

```c
char compressParse[PARSE_UNCOMPRESS_STRING_BUFF_LEN] = { 0 };
OptString(obj, SUPPORT_INFO_COMPRESS, compressParse, PARSE_UNCOMPRESS_STRING_BUFF_LEN, FALSE_STRING_TAG);
SetCompressFlag(compressParse, &info->isSupportCompress);
```

- `obj` 来自 `JSON_Parse(msg, len)`，`msg` 是认证阶段对端的 deviceId 报文。
- `OptString`（同文件 253 行）在 `JSON_GetStringFromObject` 成功时**直接采用报文里的值**，只在键缺失/类型不符时才回落到默认值 `"false"`。
- `JSON_GetStringFromObject`（`adapter/common/json/nlohmann/softbus_adapter_json.cpp:246`）只要求 `item.is_string()`：

```cpp
nlohmann::json item = (*json)[key];
if (!item.is_string()) { ... return false; }
std::string valueString = item.get<std::string>();   /* 空串同样是合法 string */
if (strcpy_s(value, size, valueString.c_str()) != EOK) { ... return false; }
```

因此 `"compress": ""`、`"compress": "tru"` 都能原样进入 `SetCompressFlag`，不会被任何白名单拦下。

## 三、影响

`info->isSupportCompress` 置真后，`auth_session_message.c:200` 在 WIFI / USB 之外的链路上把 deviceInfo
压缩后再加密发送：

```c
if ((info->connInfo.type != AUTH_LINK_TYPE_WIFI && info->connInfo.type != AUTH_LINK_TYPE_USB) &&
    info->isSupportCompress) {
    if (DataCompress((uint8_t *)msg, strlen(msg) + 1, compressData, compressLen) != SOFTBUS_OK) {
        *compressFlag = FLAG_UNCOMPRESS_DEVICE_INFO;
    } else {
        *compressFlag = FLAG_COMPRESS_DEVICE_INFO;
    }
}
```

对端若只是字段为空串（老固件、第三方实现）而实际不会解压，本端会带着 `FLAG_COMPRESS_DEVICE_INFO`
发出压缩后的设备信息，对端解压失败 → 该次认证失败。

**诚实评级**：协议字段校验缺失导致的能力协商误判，影响限于单次连接的认证失败（可用性），
不涉及内存破坏、不涉及越权。CWE-697（比较不完整）/ CWE-20（输入校验不当）。

## 四、未证明的部分

- 没有构建并运行 OpenHarmony 二进制验证（无真机、无系统镜像）。
- 未评估 `DataCompress` 路径自身在异常输入下是否还有缺陷。
- 未确认历史上是否有第三方实现真的发过空串（即"现实中是否已被触发"这一点没有证据）。

## 五、建议修复

```c
/* 方案一：长度取常量 */
if (strncmp(compressCapa, TRUE_STRING_TAG, strlen(TRUE_STRING_TAG)) == 0) {

/* 方案二：直接全串比较，语义更清楚 */
if (strcmp(compressCapa, TRUE_STRING_TAG) == 0) {
```

并建议在 `OptString` 之后加一次取值白名单（只接受 `"true"` / `"false"`），把"未知取值"显式归一为
`"false"`——这样即使将来再加能力位，也不会因为前缀/空串而误判。

## 六、复算方式

```bash
python -m ohvul.autopilot D:/cve_data/oh_dsoftbus --output <out>
# findings.json 中 pattern=P11_cmp_bypass, file=core/authentication/src/auth_session_json.c, line=1961
```

检出规则：`ohvul/autopilot.py` 的 `_P11_ASYM_CMP` + `is_const_lhs` 判据（2026-12-09）。
该规则在四棵树上共报 3 条，另 2 条（`IsEmptyShortHashStr` ×2）经核验为误报——
它们的左操作数是本地按固定长度构造的全零十六进制串，长度不是对端输入。
