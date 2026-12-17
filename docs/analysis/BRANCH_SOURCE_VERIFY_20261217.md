# 分支钉版格源码核验（2026-12-17，B1）

## 背景

版本分支影响矩阵原有 259 格 affected 中，72 格依据为「钉版联接」（manifest 钉版 → README 版本 → kb 区间），
另有 8 格 not_affected 也仅有版本依据。报告正文同时论证过版本号不能反映回移修复（回移可绕过 commit、
不改版本号；实验三中 CPE 版本匹配 47 条过报、41 条已被回移修复），二者形成口径冲突。本次核验把这
80 格逐格回到分支源码核对，消除纯版本推断的终判。

## 方法

对 16 个 third_party 组件案例（cJSON 1、curl 2、openssl 1、ffmpeg 12）× 5 个发布分支（v4.1/v5.0/v5.1/v6.0/v7.0）：

1. 取分支 raw 源文件：gitee `/{org}/{repo}/raw/{branch}/{path}`（v4.1–v6.0，分支名 4.1-Release/5.0-Release/5.1.0-Release/6.0-Release）
   与 `raw.gitcode.com/.../raw/{branch}/{path}`（v7.0，OpenHarmony-7.0-Release）。
2. 计算 sha256 并与已核验树（master 检出，即案例运行/三侧对照所用的树）逐字节比较。
3. 不一致的旧版文件按案例逐项检查漏洞形态是否在位（修复前形态）：
   - cJSON：`cJSON_Utils.c` 的 `merge_patch` 仍先 `cJSON_Delete(target)` 再 `cJSON_Duplicate(patch,1)`，无预复制修复；
   - curl：`vtls.c` 中 `native_ca_store` 0 处引用（字段枚举缺项在位）；`cookie.c` 的 PSL acceptable 检查后不清 tailmatch；
   - openssl：`aes_ocb_cipher` 函数体内无 `key_set` 检查、无 `update_iv(ctx)`；
   - ffmpeg cfhd：两处 level-2 平面校验仍缺 `lowpass_width*2 <= plane.width`（仅 level-3 有）；
   - dvbsub `packet_index > PARSE_BUF_SIZE` 三数相加；floodfill 点栈仍在 config_input 预分配；
     hqdn3d `s->line` 仍按 config_input 尺寸分配、filter_frame 无尺寸校验；nvdec sep_ref fail 路径仍二次释放；
     rscc `uncompress` 后无 `len < pixel_size` 补零；swaprect `s->temp` 仍单平面分配；ty `pkt->size -= 2` 无钳制；
     wmaenc extradata 仍 `av_malloc(4)/av_mallocz(10)` 无 padding；
   - lcldec v4.1 特例：单块 mszh/zlib 路径对长度严格校验（expected≠total_out 直接报错），与 master
     的「短返回/+2 容忍」形态不同；但 `FLAG_MULTITHREAD`（flags 来自 extradata[6]，攻击者可控）路径
     按包头 `mthread_outlen` 两段解压后不校验 `2×outlen == decomp_size`，随后仍以 `len=decomp_size`
     使用 `decomp_buf`，尾部未清零 → 同根形态在位，仍判 affected；v5.0/5.1/6.0 的 `zlib_decomp`
     已有 `expected>total_out` 短返回路径（L155）；
   - iamf / quirc：v4.1–v6.0 raw 404（该分支无该文件，符号未引入）→ not_affected（原为钉版 not_affected）。

## 结果

- 80 格全部转为源码核验（tier=probe），其中 72 格 affected 维持原判、8 格 not_affected 维持原判；
  无改判，360 格总计仍为 259 affected / 90 not_affected / 11 fixed。
- 259 格 affected 的证据强度：运行实证 37（master 真库 16 + 重建库 10 + 等价库 11）、
  源码实证 13（master 三侧对照）、分支源码核验 209（原 137 符号/形态探测 + 72 补核）；
  版本推定 0 格。
- 逐格证据（URL、字节数、sha256、形态检查项、结论）见 `BRANCH_SOURCE_VERIFY_20261217.json`；
  case.json 的 `branch_evidence[<branch>]` 已写入 `tier` 字段与新的 `reference`。
- 工具：`tools/backfill_b1_source.py`（生成并写回）、`tools/backfill_branch_tier.py`（补全显式 tier）；
  矩阵 `ohvul/impact_matrix.py` 改为读取显式 tier，四级为 reproduced/source/probe/pin。
