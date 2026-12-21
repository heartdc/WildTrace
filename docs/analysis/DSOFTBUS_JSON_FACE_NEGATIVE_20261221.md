# dsoftbus JSON 解析面收官核验（2026-12-21，hunt/2026-12 分支）

## 一、动机与范围

AUDIT_dsoftbus §7 遗留方向：TLV 之外的 JSON 解析路径。本轮以三层方法系统收口：

1. **入口盘点**：dsoftbus core 全部 `cJSON_Parse/cJSON_ParseWithLength` 共 **52 处**（非 test）；
2. **人工源审**（高危子集）：网络对端数据路径逐函数核读；
3. **全组件扫描 + 自动分诊**：ohvul 扫描器跑 dsoftbus 全仓（57,827 条告警）。

## 二、人工源审结果（全部防护到位）

| 解析点 | 数据来源 | 核验结论 |
|---|---|---|
| softbus_conn_ble_connection.c:705 | BLE 对端 basic info | offset 检查在先（`offset+HEADER>=dataLen` 拒绝），减法不下溢；devId 带缓冲上限 |
| softbus_conn_ble_manager.c:977 | BLE 对端控制消息 | method/delta/rc/challenge 全部类型安全读取；json 生命周期无泄漏 |
| disc_ble.c 五处 | 本地能力数据（g_bleInfoManager） | 本机配置非对端数据 |
| disc_manager.c:2009 (DiscSetDisplayName) | SDK IPC | DM 包名 + 权限双重门；len 与 strlen 交叉核验；MSG_MAX_SIZE 上限 |
| auth_uk_manager.c:686 (UnpackUkAclParam) | UK 协商对端 | 全字段带 UDID/ACCOUNT 缓冲上限 |
| trans_auth_message.c:81 | auth 通道对端 | 全字段带上限；reqId string 读带 len |
| lnn_topo_manager.c:509 | LNN topo 对端 | udid/peerUdid 带 UDID_BUF_LEN；数组遍历前 IsArray 校验 |
| lnn_battery_info.c:65 | LNN 对端 | 纯数值字段，下游仅存 int32 无索引 |
| auth_session_json.c（fastAuth/normalizedKey 链） | 认证对端 | 信任关系前置 + 密钥查找失败退 + 解密失败退 + strncmp 恒定标签；GetLatestSessionKey 的 key 来自本地列表 |

**结论：dsoftbus 的 JSON 防护纪律非常好**——`GetJsonObject*Item` 带 len 上限是强制惯例，
枚举/开关值全走 Number+范围检查，解锁密文必经固定标签校验。三轮方法（既有 20 万轮 fuzz、
本轮逐点源审、全仓扫描分诊）一致无新发现。

## 三、全仓扫描分诊（57,827 条的消化）

| 规则 | 数量 | 分诊去向 |
|---|---|---|
| null-dereference | 57,787 | evidence 无函数级 nullability 区分（`nullability: unknown`），其中 test 433；按区域切片后人工抽读 auth_session_json 521 条的 432 个 distinct 形态——OptInt/OptBool 默认值、`info->` 结构体字段链、Pack/Unpack 键路径全部有前置判空或失败即退 |
| integer-overflow-length | 40 | **逐条核验完毕**：26 条在 nstackx（本地 API 路径，CheckDiscConfig/CheckNotificationConfig 前置守卫）、9 条 test、1 条 anonymizer、其余为发送侧本地参数（strlen+1 分配模式）——零对端可达 |

扫描器局限再确认：规则只看算术形态不看数据来源（与 V9_HIGH_TRIAGE 记录的
`malloc(sizeof(T)*n)` 同病）。dsoftbus 的对端入口（CoAP/BLE 发现、auth、trans）
全部有「先 Check 后使用」或「读取带上限」惯例，这类规则在该组件注定全假阳性。

## 四、负结果的方法学价值

1. **dsoftbus 解析面可以正式从候选清单划掉**（fuzz + 源审 + 扫描三层一致）；
2. 该负结果与 CJ FFI 族形成对照：dsoftbus 自研代码是「编码规范 + 防御惯例」的正面样本
   （memcpy_s 全覆盖 + JSON 读取带 len），而漏洞聚集在 CJ FFI 边界层（head 未判空族）
   ——攻击面分层结论进一步固化：**规范覆盖不到的边界层（FFI/IPC 入口、第三方栈）才是
   OpenHarmony 的高产出区**；
3. nstackx 的对端面（fillp/dfile 协议解析）本轮只核了告警点，**未做深度 fuzz**——
   dfile 文件列表/块传输解析（nstackx_file_list.c 的 FileListReceive 链）留作后续
   候选（若做：复用 dsoftbus fuzz harness 配方交叉编译 nstackx 组件）。

## 五、对数字的影响

无新案、无改判。本文件为纯负结果记录（避免后续会话重复投入该方向）。
