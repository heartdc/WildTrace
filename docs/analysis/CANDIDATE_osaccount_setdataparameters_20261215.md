# 新候选：os_account CJ FFI `SetDataParameters` 缺 `head` 判空（CWE-476）

日期：2026-12-15　状态：`candidate`，源码级（未做运行级 PoC）
来源：v9 扫描 `P1_null_len`（全树剩余未审的 2 条之一）→ 人工核读

## 一、缺陷

`base/account/os_account/frameworks/appaccount/cj/src/appaccount_parameter_parse.cpp:162`

```c
void SetDataParameters(CArrParameters parameters, WantParams &wantP)
{
    for (int i = 0; i < parameters.size; i++) {
        auto head = parameters.head + i;
        if (head->key == nullptr) {
            continue;
        }
        auto key = std::string(head->key);
        ...
```

循环边界只取 `size`；`parameters.head` 从未判空。`CArrParameters` 是 CJ 结构体
（`appaccount_defination.h`: `{CParameters *head; int64_t size;}`），两个字段都由调用方填充。
传 `{head=NULL, size>0}` 时：`parameters.head + i` 得到小地址，随后 `head->key` 解引用 → SIGSEGV。

同文件内没有别的数组循环（grep `.head` 只此一处）——是孤立漏点而非惯用写法。

## 二、可达性

调用方 `appaccount_impl.cpp`：

```c
// L510-516  ParseContextForVerifyCredential
if (cOptions.parameters.size != 0) {
    SetDataParameters(cOptions.parameters, options.parameters);
}
// L565-572  ParseContextForSetAuthenticatorProperties
if (cOptions.properties.size != 0) {
    SetDataParameters(cOptions.properties, options.properties);
}
if (cOptions.parameters.size != 0) {
    SetDataParameters(cOptions.parameters, options.parameters);
}
```

三个调用点**都只判 `size != 0`、不判 `head`**（`size != 0` 正是进入缺陷循环的条件）。

FFI 入口（`appaccount_ffi.cpp`，`FFI_EXPORT`）：

- `FfiAppAccountAppAccountManagerVerifyCredential(int id, char *name, char *owner, CAuthCallback callbackId, CVerifyCredentialOptions cOptions)` → `verifyCredential` → `ParseContextForVerifyCredential`
- `FfiAppAccountAppAccountManagerSetAuthenticatorProperties(int id, char *owner, CAuthCallback callbackId, CSetPropertiesOptions cOptions)` → `setAuthenticatorProperties` → `ParseContextForSetAuthenticatorProperties`

两个入口都以值收下含 `CArrParameters` 的结构体，直接透传，无入参校验。

## 三、与既有案例同族

与 `udmf_ffi_setproperties_null_tag`、`ipc_cj_array_null_validation`、`kv_ffi_array_validation`、
`hiappevent_cj_params_null_head`、`i18n_cj_ffi_null_cstr`、`webview_cj_ffi_null_cstr`、
`bundle_cj_ffi_null_cstr`、`rdb_cj_blob_null_head` 同属「CJ 数组字段 head 未判空」族。
本条是该族在 os_account 组件上的新实例。

## 四、证据层级与缺口

- 源码级：缺陷形态与可达性均已确认。
- 未做运行级 PoC。原因：本树只产出 9 个 CJ FFI 库，`libcj_*account*` 不在其中
  （`find out/x86_64_virt -name "libcj_*.so"` 共 9 个：ipc/bundle_manager/unified_data_channel/
  bind/bind_native/image/color_manager/context/ability），所以走不了「真库」路。
- 若要做运行级，有两条：① 按 i18n/webview 的办法重建 `appaccount_parameter_parse.cpp` 的
  局部目标（`教训`：重建库级，需补 stub）；② 等原因树构建出该库。

## 五、同批的另一条：bluetooth SppWrite —— 判为误报

`foundation/communication/bluetooth/frameworks/cj/socket/src/bluetooth_spp_client_impl.cpp:79`

```c
int32_t SppClientImpl::SppWrite(int32_t clientSocket, CArrUI8 data)
{
    ...
    size_t totalSize = static_cast<size_t>(data.size);
    while (totalSize) {
        int result = outputStream->Write(data.head, totalSize);
        ...
```

`data.head` 同样未判空，但**不会崩**：`OutputStream::Write`（`bluetooth_socket_outputstream.cpp:49`）
一路走到 `send(socketFd_, buf, length, MSG_NOSIGNAL)`，`buf=NULL` 由内核返回 `EFAULT`（-1），
随后 `result <= 0` 分支直接 `return BT_ERR_SPP_IO`。用户态不 dereference 该指针。
`data.size < 0` 转 `size_t` 虽是巨值，`send` 也会返回错误（EINVAL/EFAULT），不构成内存破坏。

**结论：该条不计入，登记为误报。**（与族内其它条目的差别在于：写路径的指针只进 syscall，
不像拷贝/下标那样在用户态解引用。）
