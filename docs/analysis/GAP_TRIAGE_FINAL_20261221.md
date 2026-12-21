# GAP_TRIAGE 剩余候选收官核验（2026-12-17/21，hunt/2026-12 分支）

GAP_TRIAGE_20261211 的 55 条版本命中候选至此全部核验完毕。本轮（第二轮）处理
7 条：libxml2×3、lwIP×1、nghttp2×1、cJSON×1、ffmpeg×1。

## 一、核验结论总表

| CVE | 组件 | 树内形态 | 产品构建 | 处置 |
|---|---|---|---|---|
| CVE-2025-32414 | libxml2 | 修复已回移 | 构建时打补丁（实测产物含修复） | **排除**（版本假阳性） |
| CVE-2025-32415 | libxml2 | 同上 | 同上 | **排除** |
| CVE-2025-8732 | libxml2 | 同上 | 同上 | **排除** |
| CVE-2026-8836 | lwIP | 断言被注释 + dec_raw 上限误用 | SNMPFILES 无消费者 | **新案（等价 ASan 复现）** |
| CVE-2026-27135 | nghttp2 | 树内版本即 1.68.1（修复版），44 处守卫在位 | — | **排除**（区间语义误判） |
| CVE-2026-16554 | cJSON | escape_characters 无溢出检查 | 64 位构建 | **排除**（平台前提不成立） |
| CVE-2026-90815 | ffmpeg | FFABS+fold 负偏移形态在位 | convolution 族滤镜未入产品集合 | **新案（源码级）** |

## 二、排除依据明细

### libxml2 ×3（32414/32415/8732）

- 组件以 tar.xz + 构建时补丁方式集成：`install.py do_patch()` 在解包后依次应用
  25 个 Fix/Backport 补丁，其中含这三条（BACKPORT-CVE-2025-32414、
  Backport-CVE-2025-32415、Fix-CVE-2025-8732）。
- 三补丁对原始 2.14.0 tar 解包实测干净 apply（`patch -p1 --fuzz=0`）。
- **构建产物级确认**：`out/x86_64_virt/gen/third_party/libxml2/libxml2-2.14.0/`
  是构建时解包+打补丁后的源码树，其中 xmlschemas.c 已是 `bind->nbNodes` 修复后
  形态（L23390）、catalog.c 含 MAX_CATAL_DEPTH 守卫（L47/1608 等）、
  python/libxml.c 含 len/4 限制。版本号 2.14.0 命中受影响区间是纯版本口径，
  实际代码已修复。
- 方法论确认了 GAP_TRIAGE 头部的警告：「这棵树被维护得很勤」。

### nghttp2 CVE-2026-27135

- 树内版本 **1.68.1 即修复版**（nghttp2ver.h NGHTTP2_VERSION "1.68.1"）。
- 上游修复 5c7df8f 的 8 处 `iframe->state == NGHTTP2_IB_IGN_ALL` 守卫在树内
  lib/nghttp2_session.c 全部在位（共 44 处含既有，L5576-5578 逐字对应修复点）。
- kb 区间命中 `< 1.68.1` 是**区间边界语义误判**（树内版本等于修复边界，不在
  受影响区间）。排除。

### cJSON CVE-2026-16554

- 形态在位：print_string_ptr 的 `escape_characters += 5`（cJSON.c L1004）无
  溢出检查。
- 但 CVE 前提是 **32 位平台 size_t 回绕**（需 ~8.59 亿控制字符 ≈860MB 输入
  字符串）；OH 标准系统全部 64 位（cJSON 消费者 dsoftbus auth 等均在 64 位
  目标），liteos_m（32 位）无 cJSON 消费者（grep 无命中）。64 位 size_t 回绕
  不可达。
- 无官方修复版本（上游停摆），CNA 为 cert.pl。**排除**（平台前提不成立）；
  若未来出现 32 位 cJSON 消费场景可重开。

## 三、新案证据链

### lwip_snmp_auth_param_stack_overflow（CVE-2026-8836，Critical 9.8）

- 缺陷：snmp_msg.c L948-951 `IF_PARSE_ASSERT(tlv.value_len <= MAX)` 被注释 +
  `snmp_asn1_dec_raw(..., buf_max_len=tlv.value_len)` 用攻击者 TLV 长度当上限
  → dec_raw 内建守卫恒不触发 → 12 字节栈数组越界写（request 为 snmp_receive
  栈局部）。
- 等价 ASan 复现：单文件 harness（复用树内 dec_tlv/dec_raw/pbuf_stream 原语
  + 内存 pbuf 桩）——trigger（auth TLV=64B）stack-buffer-overflow WRITE；
  control（TLV=12B）写 12 字节在界内。
- 六分支全部修复前形态：v4.1/v5.0/v5.1 同哈希 78a7ea5f、v6.0/v7.0/master
  同哈希 41b1581f。
- **产品可达性如实声明**：SNMP 应用文件（SNMPFILES）在 OH 全树无构建消费者
  （kernel liteos_a/m 只编 LWIPNOAPPSFILES；全树 grep SNMPFILES 仅 lwip.gni
  自身）；LWIP_SNMP_V3 默认 0。等价口径 + limitations 三条。
- patch.diff 对树内 lwip 仓库 git apply --check 通过（上游 0c957ec0 原文）。

### ffmpeg_convolution_setup_oob（CVE-2026-90815，Low 5.3）

- 缺陷：convolution.h setup_3x3 等五个函数的 FFABS+fold 边界镜像在平面宽/高
  小于核尺寸时产生负偏移（如 w=1、i%3=2 → 2*1-1-2=-1 → src-1 越界读）；
  filter_slice 的 `sizew - 2*radius` 亦可为负。上游 eca698e9（left/right
  FFMIN 裁剪）+ c4846316（avpriv_mirror）双修复，树内两特征均 0 命中。
- **源码级（source_verified）**：运行级未做——convolution 族滤镜不在 OH
  产品滤镜集合（ohos_config.sh 仅 enable crop,transpose,vflip,hflip；产品 so
  的 ff_vf_* 注册实测恰 4 个）。运行级复现路径写入 poc.c 注释备查。
- 六分支：v4.1 独立哈希 77a00479、v5.0/v5.1/v6.0 同哈希 a974ca79、
  v7.0/master 同哈希 2212d9eb。
- patch.diff（两提交合并、按树内行号重排）git apply --check 通过。

## 四、产品可达性口径澄清（适用于全部 ffmpeg 案例）

产品 libohosffmpeg.z.so 中的 "OpenEXR image" 等字符串来自 codec_desc.c
（编解码描述表，全量编译），**不代表对应解码器/滤镜在产品构建内**。判断
某 decoder/filter 是否真在产品内应看 `ff_<name>_decoder/ff_vf_<name>` 符号
（nm 实测）。本轮顺带确认：产品 so 注册 77 个 decoder 符号（exr/cfhd 均不
在其中）、4 个 video filter（crop/hflip/transpose/vflip）。既有 ffmpeg 案例
的 attack_path 表述「媒体管线经 ffmpeg 解析」以运行证据层级（重建库）为准，
产品可达性未逐一建立——与既有口径一致，不修改历史案例表述。

## 五、对数字的影响（报告轨道不自行更新）

- 案例目录 63 → **65**（+2：lwip 等价级、ffmpeg convolution 源码级）；
- 矩阵 390 格 = 289 affected + 90 not_affected + 11 fixed（+12 affected：
  2 案 × 6 分支全 affected）；
- tier 分布：reproduced 41（+1 lwip 等价计入运行实证口径）、source 14
  （+1 convolution）、branch_src 97（+2×5 分支）、probe 137 不变、pin 0；
- 证据质量矩阵：65 案 780 格，实质率 64%（两个新案均 19/22）；
- `docs/deliverables/` 一字未动；verify_evidence 报 60 vs 65 为预期状态
  （报告窗口 cherry-pick 后统一重算）。

## 六、GAP_TRIAGE 收官总结

55 条候选的最终去向：

| 去向 | 数量 | 明细 |
|---|---|---|
| 新案 | 4 | exr 三联（59731/59732/59733，重建库 ASan）+ lwip（8836，等价 ASan）+ convolution（90815，源码级）= 5 案 |
| 版本假阳性（已回移修复） | 4 | libxml2×3（构建时补丁）+ nghttp2（树内即修复版） |
| 平台/编译前提不成立 | 2 | cJSON 16554（64 位 size_t 不回绕）+ ffmpeg 59734（sanm 旧式实现，前轮排除） |
| 前几轮已消化 | 44 | curl 43 条中绝大多数已回移 + ffmpeg 59731-59733 前轮成案 + 其余此前核验 |

> 注：行 2「4 条」与行 1 的 5 案计法不同源——59731/59732/59733/8836/90815
> 共 5 案在前轮（12-17）+ 本轮成案。

方法学结论再次确认：第三方 CVE 版本比对只是候选池圈定工具；每条的终态都
落在「函数级特征核验 +（可行时）运行级复现」上，其中「产品构建是否真编译
该代码」是决定证据层级的关键闸门（lwip 等价级 vs exr 重建库级 vs convolution
源码级的分层全部由此驱动）。
