# 深度审计记录：dsoftbus 报文解析（任务 3）

## 一、为什么选这个方向

任务 2 的数据流分析给出一个负结果：OH 自研代码统一用 `memcpy_s`，拷贝/边界类缺陷被编码规范挡住了。要在 OH 里挖到真东西，得去规范覆盖不到的地方——报文解析就是其一：长度字段全来自对端，任何一处算术错误都直接变成越界。

## 二、先排掉的：蓝牙 RFCOMM 生命周期

原本想查状态机 UAF，逐点核过之后判定**设计是安全的**：

- `RfcommRemoveChannel()` 确实在末尾 `free(channel)`；
- 但超时回调 `RfcommChannelTimeoutCallback` 不直接碰 channel，而是把指针丢进处理队列；
- 队列侧 `RfcommChannelTimeout()` 先调 `RfcommIsChannelValid()`，而它只遍历 `g_channelList` **比较指针值、不解引用**——已释放的指针会被判为无效并返回；
- 调用点都是 `node = ListGetNextNode(node)` 先推进再删除，不存在迭代失效。

这条路径看着像 UAF，实际有防护。**误报判定记录在 TRIAGE_20261211_PM.md。**

## 三、fuzz 对象的选取

dsoftbus 里形如 `(data, len)` 的解析函数有 11 个，其中两个最值得：

| 函数 | 位置 | 为什么 |
|---|---|---|
| `TransProxyParseTlv` | `core/transmission/common/src/trans_proxy_process_data.c` | TLV 嵌套长度，天然易错 |
| `TransProxyParseMessage` | `core/transmission/trans_channel/proxy/src/softbus_proxychannel_message.c` | 网络面报文入口，头部字段多 |

## 四、harness 怎么搭的

沿用 CJ 那套配方：树内 clang 交叉编译到 x86_64-linux-ohos、musl sysroot、ASan 插桩，`--unresolved-symbols=ignore-all` 链接后由 `fix_symbols.sh` 迭代补齐加载器需要的符号（这次补了 62 个，fuzz 路径一个都碰不到）。

驱动 `fuzz_tlv.c` 覆盖：退化长度（0..8）、随机字节、构造的 tlvCount、以及让 `isSupportConcurrentMetaNode` 交替真假以覆盖两条分支。

## 五、结果：20 万轮，没有越界

```
FUZZ_DONE rounds=200000 (no ASan report)
run_exit=0
```

两个解析入口都未能被畸形输入打崩。逐行读代码时的印象与此一致：`TransProxyParseTlv` 的每处 `memcpy_s` 前都有 `len < headSize + 2 + *length` 的检查，且检查在取指针**之前**；`TransProxyParseMessage` 的 8/16 字节头部常量与实际读取范围一致。

## 六、过程中差点踩的坑（重要）

第一版 fuzz 只链接了 `tppd.o`，却编译了 `softbus_proxychannel_message.o`。结果驱动调用的 `TransProxyParseMessage` 落到了**自动生成的桩**上（符号 8 字节 = `return NULL`），等于什么都没测，但输出照样是 `FUZZ_DONE ... no ASan report`——看起来是"通过"，实际是空转。

发现方式：`readelf -sW` 看符号大小，真函数 1890 字节，桩 8 字节。

**教训**：fuzz 跑出"无发现"时，必须先证明被测函数真的被调到了。否则"没崩"和"没跑"在输出上无法区分。这跟前面 ffmpeg 案例"库能编不等于案例成立"是同一类错误。

## 七、当前状态

- 任务 3 的 harness 已可复用（改驱动即可 fuzz 其它 `(data,len)` 入口）；
- 两个目标已清，**尚无新发现**；
- 下一步候选：`TransPagingParseMessage`、`UnpackProxyExternalMessageHead`、`TransProxyParseD2DData`，以及 TLV 之外的 JSON 解析路径。

---

## 八、换组件后的结果：relational_store 新增一条

dsoftbus 两个入口清完之后换到 ability_runtime，没找到可直接喂长度的解析入口；handed off 到「先审、有候选再搭 harness」的路子，最终在 **relational_store** 上有所获。

### 线索来源

不做全量扫描，改看已扫数据里的**稀有模式**——出现次数少的规则通常精度更高。`P1_null_len`（`CArrXXX.head` 在循环中未判空）全树只有十来处，其中 relational_store 两处我还没看过。

### 确认的缺陷

`relational_store_utils.cpp:74-80`：

```c
for (int64_t j = 0; j < value.Uint8Array.size; j++) {
    blob.push_back(value.Uint8Array.head[j]);   // head 从未判空
}
```

可达性往上追了三层，是通的：

```
FfiOHOSRelationalStoreEqualTo(id, field, ValueType value)   // 5+ 个入口都收 ValueType
  → RdbPredicatesImpl::EqualTo(field, value)
  → ValueTypeToValueObject(value)
  → ValueTypeToValueObjectBlob(value)
```

### 为什么停在源码级

本产品没构建 `libcj_relational_store_ffi.z.so`（只有 `libnative_rdb.z.so` 等依赖库）。尝试单独编译 `relational_store_utils.cpp` 链真 rdb 库时，卡在 libcxx（`__threading_support` / `__errc`）与 musl sysroot 的配置不匹配——`errno`、`EINTR`、`EAFNOSUPPORT` 未声明。sysroot 里 `errno.h` 确实存在，是头文件配套问题，不是缺陷。

按既有规矩：**没有运行级证据就不标已复现**，层级记为源码级，`runtime_evidence` 里写明阻塞原因。

### 与既有案例的关系

这条属于「CJ 数组字段未判空」族，同族已有 4 条运行级证据（ipc、udmf、kv、hiappevent）。本条的价值不在缺陷本身——形态一模一样——而在于：

- 它证明这一族**不是某几个组件的个案**，而是散落在多个组件的同一类编码疏漏；
- 五个入口修法完全相同，说明应该在 FFI 层统一校验，而不是逐个补。

这对报告里「系统性缺陷」这个论点是有支撑的。

---

## 九、稀有模式第二波：installd 目的侧符号链接（第 26 条）

### 线索

已扫数据里 `P11_toctou` 只有个位数，集中在 installd 的 chmod/rename 上。逐条核读时，`P11` 本身的描述（"检查后使用，无原子处理"）过于笼统，但读代码时发现了更具体的东西。

### 发现

`installd_operator.cpp` 的 `CopyDir`，**同一个循环里三种路径三种待遇**：

```c
if (S_ISLNK(buf.st_mode)) {
    fchownat(AT_FDCWD, destPath.c_str(), ..., AT_SYMLINK_NOFOLLOW);   // 链接：不跟随
    continue;
}
if (CopyFile(curPath, destPath)) {                      // 普通文件：ofstream，跟随并截断
    ChangeFileAttr(destPath, ...);                      //   chown()，跟随
    chmod(destPath.c_str(), fileStat.st_mode);          //   chmod()，跟随
}
```

- **源侧**：`PathToRealPath(sourceDir, realPath)` 归一化过；
- **链接分支**：`AT_SYMLINK_NOFOLLOW`；
- **普通文件的目的侧**：三处全是裸路径。

而且这不是"不知道怎么做"——同文件 L4244、L7554 已经用了 `O_NOFOLLOW`，L4486 用了 `fchownat(NOFOLLOW)`。**是漏了，不是不会。**

### 机制演示

installd 是 root 守护进程，隔离环境驱动不了，所以只演示机制：用同样的三步系统调用打一个预置符号链接。

```
前置：  target mode=0644 size=17 content="PROTECTED-CONTENT"
三步后：target mode=0666 size=1  content="X"
```

目标被截断、权限被改。以 root 执行同样序列时，改的就是任意文件。

### 诚实边界

- **已证**：三步操作跟随符号链接（机制层面，用户态可复现）；
- **未证**：installd 端到端可利用性——取决于目的目录是否真能被攻击者写入，以及拷贝流程的业务路径。这部分没做，不敢声称。

层级记**源码级**，`runtime_evidence` 里把"演示了什么"和"没演示什么"分开写清楚。

### 这条为什么比空指针有价值

前面 5 条 CJ 数组判空都是"崩一下"，这条如果成立是**改属主 → 提权**。而且它和 `bundle_cj_ffi_null_cstr` 同属"防护不一致"：同一文件里有的路径加固了、有的没有。这种形态比完全没防护更能说明是逐个补漏导致的遗漏。

---

## 十、installd 这条线的横向扩展：7 处同型

第 26 条立起来之后，把 `P11_toctou` 在 bundle_framework 的其余告警逐条核了。结论：**同型不止一处，但也没到"到处都是"的程度**。

### 确认为同型的 6 处（加上 CopyDir 共 7）

| 位置 | 形态 |
|---|---|
| `CopyDir` L4488/4491/4493 | ofstream 截断 + chown + chmod |
| `CopyFile` L2513/2519 | ofstream 打开目的路径并截断 |
| `ChangeFileAttr` L1868 | chown 按路径 |
| `UpdateFileProperties` L3967/3971/3975 | access 后 chmod/chown |
| `ChangeFileStat` host L3498/3508/3515 | stat 后 chmod/chown |
| `ResetSecurityByPath` host L5471/5477/5482 | access + stat 后 chown |
| bin 文件分支 host L5298/5305 | access 后 chmod |

全部是「先按路径检查、再按路径操作」，且 `chmod`/`chown` 都跟随符号链接。

### 核为误报的 1 处

`LinkDedupedSo` 的 `P11_toctou`：用 `lstat()`（不跟随）取状态，`rename()` 操作的是链接本身（rename 不跟随）。**扫描器只看"检查后使用"的时间窗，没看两个调用是否 follow symlink**——这是 P11 规则的固有盲区。

### 处置：合并而非拆分

这 6 处没有各立一条案例，而是全部并入第 26 条的 `affected_entry_points`，报告里以汇总表呈现。理由：

- 缺陷形态相同、修法相同（改用 fd + fchown/fchmod 或 fstatat(NOFOLLOW) 拒绝）；
- 拆成 7 条只会让案例数虚高，实际信息量不增；
- 合并后"系统性"的判断更站得住——一个服务里 7 处，且同文件已有 `O_NOFOLLOW`、`fchownat(NOFOLLOW)`、`lsetfilecon` 三种防护先例，说明是逐个补漏的遗漏。

### 一条经验

**稀有模式 + 人工核读**这个组合今天出了三条线索（RFCOMM 误报、URI 权限误报、installd 真问题）。规则负责把 3 万条压到个位数，人负责判断这几位数里哪些是真的。规则本身判断不了"跟不跟随符号链接"这种语义，只有读代码才知道。

反过来说，**别指望规则直接出结论**——它的价值是把审读范围从 33430 条缩到 10 条。

---

## 十一、P7_alloc_overflow：4 处里 1 处是真问题（第 27 条）

`P7_alloc_overflow` 全树只有 4 处，逐处核读：

| 位置 | 乘数来源 | 判断 |
|---|---|---|
| `VectorToCArrString`（cj_utils_ffi.cpp） | `vec.size()` | 不可利用 |
| `OnChangeFormVisibility`（cj_form_extension_object.cpp） | `map.size()` | 不可利用 |
| `ConvertArrString`（bundle_manager_convert.cpp） | `vec.size()` | 不可利用 |
| **`OH_AbilityResourceInfo_Create`** | **公开 NDK 参数 `elementSize`** | **真问题** |

前三处的乘数是容器的 `size()`，要触发回绕需要 2^61 量级的元素数——内存先爆，`size_t` 溢出不可达。这条经验值得记住：**P7 规则不区分乘数来自哪里**，绝大多数命中会是容器 size。

### 第四处为什么成立

```c
malloc(elementSize * sizeof(OH_NativeBundle_AbilityResourceInfo));   // L151
...
ResetResourceInfo(abilityResourceInfo, elementSize);                 // L157
```

`elementSize` 是 `@since 21` 的公开 NDK 接口参数，只校验了 `== 0`。

### 运行级验证

bundle_ndk 库本产品未构建，但缺陷是纯算术 + 分配，直接编译 OH 自己的 `ability_resource_info.cpp` 就能验：

```
create : elemSize=48  count=384307168202282326  (count*elem mod 2^64 = 32)
         ERROR: AddressSanitizer: heap-buffer-overflow
         WRITE of size 40 at 0x603000000030（分配区仅 32 字节）
         run_exit=134
destroy: elemSize=48  count=1  → returned 0x604000000010, run_exit=0
```

乘积回绕到 32 字节，`ResetResourceInfo` 按 48 字节/元素写入，第一次迭代就溢出。对照正常。

### 严重程度为什么定 Medium 不是 High

接口在**调用方自身进程**内执行——恶意应用调用它，炸的是自己的堆。不构成跨进程或提权，影响限于该应用。定 Medium（5.5）而非 High，是如实评估的结果，不是保守。

### 关于 JSON 的一个小坑

写 case.json 时把 Python 的 `True` 直接写进了文件，导致 `json.loads` 失败、核验脚本报"解析失败 + 报告多出小节"。已修正。教训：**手写 JSON 后必须跑一遍解析**，别靠肉眼。

### 当前账

27 条，可执行 14 条（新增第 27 条）。真库 5、重建库 8、等价 1、源级 13。

---

## 十二、P10_missing_authz 的 5 处：判为设计如此

`P10_missing_authz` 全树 5 处，全部是**回调型 stub**：

| 位置 | 角色 |
|---|---|
| `application_state_observer_stub.cpp` L265 | 应用注册给 AMS，AMS 回调进来 |
| `process_lifecycle_observer_stub.cpp` L58 | 同上 |
| `app_state_observer_manager.cpp` L1156 | 同上 |
| `system_ability_status_change_stub.cpp` L59 | 应用注册给 samgr，samgr 回调进来 |
| `base_system_ability_manager.cpp` L453 | 系统内部通知 |

判断依据：

1. **对象不可获得**。仓库里只有 `RegisterApplicationStateObserver(observer)` 这类"把对象交给系统"的接口，**没有任何接口把 observer 对象返还给第三方**。其它应用拿不到引用，就没有发送入口。
2. **已有接口 token 校验**。`SystemAbilityStatusChangeStub::OnRemoteRequest` 里先调 `EnforceInterceToken(data)`，可挡住描述符不匹配的伪造请求。
3. **反序列化本身是规范的**。抽查 `HandleOnProcessDied` / `HandleOnApplicationStateChanged`，都对 `ReadParcelable` 的返回值做了判空。

**结论**：缺权限校验属实，但这是回调接口的信任模型使然，不构成漏洞。若日后新增"把 observer 对象暴露出去"的接口，这 5 处会立刻变成真问题——属于需要持续关注的防御纵深缺口，不是当前缺陷。

### 扫描器的盲区

P10 规则的判据是"IPC 处理器所在文件里找不到鉴权调用"。它不区分：

- 这个 stub 是**服务端入口**（需鉴权）还是**回调对象**（对象本身即凭证）；
- 对象是否能被攻击者获得。

这与 RFCOMM 那条（只看"回调持有指针"、不看"是否解引用"）是同一类问题：**规则做形态匹配，语义判断必须由人补**。

---

## 十三、本轮收尾

今天从 dsoftbus 换到 bundlemanager / relational_store，产出两条新案例（第 25、26 条）和一条已复现的新形态（第 27 条），另清掉 12 处误报与 6 个方向。

报告新增「审计范围、误报与负结果」章节，把这些负结果与局限一并写进去——只列"找到了什么"无法证明覆盖范围，评审也看不出哪些是没查、哪些是查过没问题。

---

## 十四、`malloc(参数 × sizeof)` 全量核完：7 处，只有 1 处缺上界

第 27 条立起来之后，把「乘数来自函数参数」这一形态在 bundlemanager / ability / communication 三个组件族里全量扫了一遍。

| 位置 | 参数 | 上界 | 判断 |
|---|---|---|---|
| `ability_resource_info.cpp:152` | `elementSize` | **无** | **第 27 条，已复现** |
| `native_interface_bundle.cpp:399` | `moduleMetadataSize` | `MAX_ALLOWED_SIZE` | 安全 |
| `native_interface_bundle.cpp:454` | `metadataArraySize` | `MAX_ALLOWED_SIZE` | 安全 |
| `net_ssl_c.cpp:236` | `sortedCount` | `maxCertChainSize = 10` | 安全 |
| `netstack_common_utils.cpp:178` | `groupNum` | 来自 `getgroups()`，受 NGROUPS_MAX 约束 | 外部不可控 |
| `dhcp_event.cpp:271` | `size` | 来自 `vector::size()` | 内存先耗尽 |
| `dhcp_ipv6_client.cpp:726` | `KERNEL_BUFF_SIZE` | 编译期常量 | 安全 |

**7 处里 6 处有防护，只有 `OH_AbilityResourceInfo_Create` 没有。** 这个比例说明问题不在"开发者不懂"，而在个别入口漏了——和第 23 条（bundle bundleName）、第 26 条（installd 符号链接）是同一个结论：**防护手段在同一个组件里现成，漏用发生在个别入口**。

顺带一提，`net_ssl_c.cpp` 的 `ConvertOutputChain` 值得单独记一笔：它给证书链写死了 `maxCertChainSize = 10`，而且是对**网络可控**的 `sortedCount` 做校验——这里的防护意识是对的。同一批代码里，对外部数据的边界判断有的严谨、有的缺失，进一步印证"逐个漏"而非"整体不管"。

### 这条线的结论

`CWE-190` 在 OH 的 NDK/服务层**不是普遍问题**，是孤立遗漏。这比"到处都有整数溢出"更接近事实，也更有说服力——因为它指出了具体的修复点：给 `OH_AbilityResourceInfo_Create` 加一行上界判断即可，与同目录 `native_interface_bundle.cpp` 的写法对齐。

---

## 十五、第 26 条端到端尝试：卡在独立编译（2026-12-15）

目标是让 `CopyDir` 以真实函数被执行（而不是用等价系统调用演示机制）。做法：把 `installd_operator.cpp`（7,765 行）单独编译，写一个 C++ 驱动直接调 `InstalldOperator::CopyDir()`，在目的目录预置符号链接，观察目标文件是否被截断/改属主。

### 进展

脚本 `tools/harness/repro/installd/build.sh`，已补的 include 路径：

| 补的路径 | 为解哪一步 |
|---|---|
| openssl include + build_all_generated | `installd_operator.h` 用 `openssl/sha.h` |
| commonlibrary/c_utils/base/include | `appexecfwk_errors.h` 用 `errors.h` |
| ipc_core / ipc_single | `aot_args.h` 用 `message_parcel.h` |
| samgr_proxy / profiler | 同级依赖 |
| third_party/json/single_include | `bundle_util.h` 用 `nlohmann/json.hpp` |
| third_party/zlib + contrib/minizip | `zip_file.h` 用 `unzip.h`/`zlib.h` |
| base/security/appverify/.../include | `interfaces/hap_verify.h` |
| dfs_service utils decompress/inner_api | `decompress.h`/`visibility.h` |
| el5filekeymanager/include | `el5_filekey_manager_error.h` |

外加一个桩头 `ffrt.h`（树内无 ffrt，`zip_file.h` 只用到 `ffrt::mutex`）。

**仍然失败**：最后一条错误是 `el5_filekey_manager_kit.h` → `data_lock_type.h`，说明这条链还在往别的子系统延伸。

### 为什么停

每补一个头都拉出下一个子系统的头，已经补了 10 个路径还没有收敛的迹象；即使头凑齐，后面还有链接（需要几十个桩）和驱动（InstalldOperator 的构造函数与依赖成员）两关。

**判断：这条路成本高于当前收益。** 第 26 条的证据已经有两层：
1. 源码层的不一致（同函数内链接分支 `fchownat(NOFOLLOW)`、源侧 `PathToRealPath`，唯独普通文件目的侧裸路径）；
2. 机制层演示（同样的三步系统调用作用于预置链接，目标被截断并改权限）。

缺的只是"这段函数本身被执行过"。考虑到 installd 是 root 守护进程、真实利用还需要"目的目录可写"这个前提未证，**把机制演示当作当前证据上限、如实标注，比硬凑一个半成品编译更有价值**。

### 给后续的交接

`tools/harness/repro/installd/build.sh` 保留在此，继续补 include 或改用 `gn` 构建产物（`out/x86_64_virt/.../installd` 的 .o）都可接上。**更省事的路径**：直接链树内已构建的 `libbms*.z.so` / installd 目标文件，而不是重编这一份源。
