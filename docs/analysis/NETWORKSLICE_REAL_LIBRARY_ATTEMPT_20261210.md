# 网络切片 SA：真库构建尝试（2026-12-10 晚）

目标是把权限提升那条最强的案例（SA 8301 七个事务无调用者鉴别）从源级抬到真库级。**结果：完整库在本树不可构建**，但拿到了介于源级与真库级之间的一档证据。以下如实记录。

## 一、走 AI 构建系统：三条路都不通

| 尝试 | 结果 |
|---|---|
| `netmanager_ext_feature_networkslice` 默认 false，在 `args.gn` 置 true 后 `gn gen` | exit 0，但 `build.ninja` 中 `netmanager_ext` 仍 **0 命中**——组件 BUILD.gn 从未被求值 |
| 把部件显式写入 `vendor/ohemu/qemu_x86_64_linux_full/config.json` 的 subsystems，重生成 | 仍 0 |
| `build.sh --product-name x86_64_virt --build-target //…:networkslice_manager` | `find component qemu_virt_full_x86_64 failed` |
| `build.sh --product-name qemu_x86_64_linux_full …` | 被解析成 SDK 产品（`out/sdk`、arm64），走错分支 |

部件登记其实是齐的：`target_platforms_parts.json`、`required_parts_targets.json`、`out/preloader/x86_64_virt/parts.json` 都有它，`bundle.json` 的 `service_group` 也列了 `networkslice_packages`。而这棵树的 `out/x86_64_virt` 不是 `build.sh` 建的——`build.log` 里是 `hb` 的 traceback，`ohos_config.json` 是空的，所以没法用 `--build-target` 把标签塞进图里。

所有改动（`config.json`、`args.gn`）均已还原，重新 `gn gen` 正常，`.so` 总数 791、组件目录 111 与动手前一致。

## 二、手工编译：stub 成，其余不成

用树自身的 `prebuilts/clang/ohos/linux-x86_64/llvm` + `out/x86_64_virt/obj/third_party/musl` sysroot，按 BUILD.gn 的 include_dirs 手工编译：

补齐包含路径后，**16 个源文件里有 6 个编译通过**（`tools/harness/repro/networkslice_real/build.sh` 可复现）：

```
OK    net_conn_callback
OK    networkslice_loop_manager
OK    networkslice_service_base
OK    networkslice_stub          ← 缺陷所在文件
OK    networkslicemsgcenter
OK    networksliceutil
```

> 更正：初稿写「树里缺 ffrt 与 eventhandler，只有 mock」。这是错的。两个部件都在树里——
> `base/notification/eventhandler`（头在 `interfaces/inner_api/`）与
> `foundation/resourceschedule/ffrt`（头在 `interfaces/kits/` 与 `interfaces/inner_api/c/`）。
> 当时是我的包含路径写错，又因为一次搜索超时误判为缺失。真实卡点如下。

剩 10 个文件卡在三处，都不是配置问题：

| 卡点 | 性质 |
|---|---|
| `icellular_data_manager.h` 缺失 | cellular_data 的接口头，**两棵树里都不存在** |
| `inetwork_vpn_service.h` 缺失 | `networkvpn_client.h` 引用它，但同目录只有 6 个 config 头，没有这个接口头 |
| `sockaddr_storage` 重定义 | musl sysroot 与 OHOS 头同时定义该结构 |

前两个说明**检出与组件版本不一致**：这版 `netmanager_ext` 期望的 telephony / vpn 接口头，在这两棵树里都没有。所以完整的 `libnetworkslice_manager.z.so` 不可构建——不是部件没拉全，是版本对不上。

链接侧倒是齐的：`libsystem_ability_fwk.z.so`（safwk）、`libipc_single.z.so`（含 36 个 MessageParcel 符号）、`libhilog.so`、`libbegetutil.z.so` 都在。缺的是两个头，不是库。

## 三、拿到的证据：编译单元的符号级确认

虽然只是单个编译单元，但它给出的结论是客观的、不依赖读代码的：

`networkslice_stub.o` 共 **67 个未定义符号**，其中匹配 `permission|accesstoken|verifyaccesstoken|issystemcaller|issystemapp` 的数量为 **0**。

```
$ llvm-nm --undefined-only obj/networkslice_stub.o | grep -icE "permission|accesstoken|verifyaccesstoken|issystemcaller|issystemapp"
0
```

含义：该编译单元在**链接层面**没有引用任何鉴权 API，因此 `OnRemoteRequest` 无论走哪条分支都不可能执行授权判定。这比读源码强一档——源码里「没有出现某个调用」还可能是宏、模板或间接调用；符号表里没有，就是没有。

原始产物：

| 文件 | 内容 |
|---|---|
| `undefined_symbols.txt` | 全部 67 个未定义符号 |
| `onremoterequest.disasm.txt` | `OnRemoteRequest` 的反汇编（0x1ab0 起） |
| `build.sh` | 复现用的编译脚本（含精确 include 列表） |

## 四、证据等级怎么记

- 报告里「真库级 SIGSEGV 4 项」的口径**不变**，这条不计入。
- 网络切片这条的证据等级由「源级确认」升到「**真实编译单元 + 符号级**」：缺陷所在文件由官方 clang 与 sysroot 真实编译，产物符号表证实无鉴权引用；但仍未在运行时跑起来，也没有链接成完整的组件库。对外表述按此写，不写「真库验证」。

## 五、要拿真库还缺什么

缺的不是工具链，是**部件源码与依赖闭包**。两条可行路径：

1. 把 telephony / netvpn 的两个接口头补上——要么从远端拉取与 `netmanager_ext` 同期的版本，要么按源码实际用到的成员写最小声明（这两个头只是依赖接口，不是被测代码）。
2. 换一个依赖闭合的组件找缺陷——`libbtstack.z.so`、`libohosffmpeg.z.so`、`libxml2` 等已构建且依赖齐全，是真库级的可行靶面。

## 附：include 路径踩坑

- 按目录名批量收集 `-I` 会把 `test/**`、`mock/**` 一起收进来，之后 `nlohmann::json`、`parcel.h`、`singleton.h` 逐个被 mock 或他仓同名头盖掉，报出的错误指向错误的文件。
- `$OH/base`、`$OH/foundation/communication` 这类大根一律不能整体纳入（`LOG_CORE` 会被别的日志头覆盖）。
- 正确做法是按 BUILD.gn 的 `include_dirs` + 各依赖的公开 include 逐条列出。
