# btstack 真库靶面：已打通，但 SDP 这条路拿不到 SIGSEGV（2026-12-10 夜）

网络切片那条卡在依赖头缺失，按计划换靶面到 `libbtstack.z.so`——蓝牙协议栈，射频可达、依赖闭合、已构建。本文记录打通过程与测试结论。

## 一、靶面比预想的好：2849 个导出符号

```
$ objdump -T out/x86_64_virt/communication/bluetooth_service/libbtstack.z.so | wc -l
2849
```

协议栈内部函数**全部默认可见**，不经过任何服务或框架：

```
SdpParseServerResponse(const BtAddr *, uint16_t, const Packet *)
SdpParseClientRequest(const BtAddr *, uint16_t, const Packet *)
ATT_ReadBlobResponseCid
SMP_ValidateP256PublicKey
L2CIF_Finalize / L2CAP_LeSetServiceConfig / L2capSendEchoRsp
```

`SdpCreateRequestList`、`PacketMalloc`、`PacketPayloadWrite` 也都在。也就是说：**构造一个 Packet，直接喂给解析器**，全程不需要蓝牙套接字、不需要 samgr、不需要设备。

## 二、真库已能在本机跑起来

```
$ ls out/x86_64_virt/communication/bluetooth_service/
libbtstack.z.so  libbluetooth_server.z.so  libbluetooth_hdi_adapter.z.so

$ bash tools/harness/repro/btstack/build.sh smoke.c
HiLogAdapter_init: Can't connect to server. Errno: 2
PacketMalloc ok, size=16
PacketFree ok
```

`HiLog` 连不上日志服务（本机没有 hilogd），不影响功能，只是噪声。运行时要点：

- 用 sysroot 里的 `libc.so`（musl）作加载器，`--library-path` 要包含 `libclang_rt.ubsan_minimal.so` 所在的
  `llvm/lib/clang/15.0.4/lib/x86_64-linux-ohos`——`libsandboxlog.so` 依赖它，漏了会 `run exit=127`；
- `-lbtstack` 找不到，必须按全路径链接 `libbtstack.z.so`（`.z` 后缀破坏了 `-l` 的命名推导）。

## 三、变异测试：200 万轮，无崩溃

`sdp_mutate.c` 固定外层 framing（pduId=0x05、attributeListByteCount 保持小于包长），只变异第 7 字节之后的 body，保证解析器走到 `SdpParseAttributeListArray` 而不是在早期校验就返回：

```
$ bash run.sh sdp_mutate.c 2000000
real  0m17.957s
done, 2000000 rounds without a crash
```

## 四、为什么这条路大概率不该继续

源码里 SDP 的长度校验是同一个形态：

```c
if (bufferInfo->length < length) { ... return BT_BAD_PARAM; }   /* 拿整段比 */
offset += pos;
memcpy_s(name, length, bufferInfo->buffer + offset, length);    /* 但 offset 已经前进过 */
```

`bufferInfo->length` 是**整段缓冲长度**，而读写从 `offset` 开始，所以 `offset + length` 可以超出末尾。这是真的越界，但**越界量受 `offset` 约束**——而 `offset` 又受总长约束，所以最多溢出总长量级的字节。

更关键的是：`Packet` 的 payload 由库自己 `PacketMalloc` 分配，调用方无法把它摆到页边界上，越界读会落在同一片堆里而**不触发缺页**。所以这条缺陷在本靶面上拿不到 SIGSEGV，最多是静默越界读。

要拿 SIGSEGV，需要换一条**写**越界的路径，或者换到长度字段直接决定写量的位置（ATT / EATT 的 handle-value 列表更接近这个形态）。

## 五、当前状态与下一步

已具备的能力：真库可加载、Packet 可构造、解析器可驱动、变异循环 11 万轮/秒。缺的是**一个能真正打崩的缺陷假设**。

### 追加：ATT/EATT 人工核查结果（2026-12-10 23:10）

按建议转看 ATT，三条最可疑的路径都核过，**结论是这段代码写得比 SDP 严谨，没有可打崩的点**：

| 函数 | 计数来源 | 核查结果 |
|---|---|---|
| `AttReadByGroupTypeResponse` | `num = (dataLen-1)/len`，且 `(dataLen-1) % len` 不整除即报错 | 分配 `sizeof(...)*num` 与循环次数一致，无越界 |
| `AttReadByTypeResponse` | `valueNum = (dataLen-1)/len`，且要求 `len > 2`，否则计数置 0 | `len - STEP_TWO` 恒 ≥ 1，无下溢 |
| `AttFindInformationResponse` | `inforNum = (dataLen-1)/inforLen`，格式非法则 `inforLen=0` 走错误分支 | `handleUuidPairs` 按 `inforNum` 分配，无越界 |

唯一一处瑕疵：`att_receive.c:604` 分配 `handleUuidPairs` 后未判空，`inforNum>0` 且分配失败会空指针解引用。但 `inforNum ≤ 127`、单次分配仅 KB 量级，除非堆已耗尽否则不会失败——**不构成可触发漏洞**，属健壮性瑕疵。

`AttReadByGroupTypeResponse`、`BufferMalloc`、`BufferPtr`、`BufferGetSize` 均已导出，若要继续需要先 `ATT_ConnectRegister` 拿到有效 `AttConnectInfo`，比 SDP 的纯 `Packet` 入口多一层装配。

### 若要继续，三个方向，按可行性排：

1. **ATT / EATT**：`att_eatt.c` 里 handle-value 列表按对端给出的数量遍历，长度与数量的关系更直接；`ATT_ReadBlobResponseCid` 等入口已导出。
2. **SDP 的写路径**：`SdpGetAttributeForUint/Bool` 等在 `SDP_ATTRIBUTE_COUNT` 上界检查，但 `attributeValue` 是 `alloc(length)` 后按 `length` 拷贝——若某处 `length` 与 alloc 尺寸不一致即为写越界，需要逐个核。
3. 接受 btstack 暂时无产出，把精力放回报告与工单。

工程文件在 `tools/harness/repro/btstack/`：`build.sh`（编译）、`run.sh`（musl 加载器 + 库路径）、`smoke.c`（链接冒烟）、`sdp_mutate.c`（变异循环）。
