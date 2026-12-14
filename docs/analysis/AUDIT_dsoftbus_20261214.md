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
