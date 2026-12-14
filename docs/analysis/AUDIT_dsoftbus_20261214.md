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
