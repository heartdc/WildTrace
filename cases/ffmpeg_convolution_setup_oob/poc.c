/*
 * CVE-2026-90815 源码级验证 PoC — third_party/ffmpeg vf_convolution.c
 * setup_3x3 / filter_slice 小帧越界读（CWE-125）
 *
 * 缺陷：libavfilter/convolution.h setup_3x3（同族 setup_5x5/7x7/row/column）
 * 的边界镜像计算：
 *     xoff = FFABS(x + ((i % 3) - 1));
 *     xoff = xoff >= w ? 2 * w - 1 - xoff : xoff;
 * 当 w（平面宽）小于核尺寸（w=1、2 而 radius=1/2/3）时，
 * 2*w - 1 - xoff 产生负值 → c[i] = src + 负偏移 → 越界读。
 * filter_slice（vf_convolution.c L617-630）同样有
 *     s->filter[plane](dst + yoff + xoff, sizew - 2 * radius, ...)
 * sizew < 2*radius 时第三参数为负。param_init 无任何
 * "宽/高 ≥ 核尺寸" 守卫，小帧直接进入。
 *
 * 上游修复（n7.1.4 回移对，2026-02-24/25）：
 *   - eca698e916f3（cherry-pick 自 e24b9820b46）：filter_slice 补
 *     left = FFMIN(radius, sizew) / right = FFMAX(left, sizew-radius) 裁剪；
 *   - c484631634b（cherry-pick 自 8970658472d1）：五个 setup 函数改用
 *     avpriv_mirror(xoff, w-1) 替代 FFABS+fold。
 * 等价性：OH third_party_ffmpeg（基线 n7.1.1）两文件均修复前形态
 * （avpriv_mirror 0 命中、left/right FFMIN 0 命中，2026-12-21 实测）。
 *
 * 本案为源码级（source_verified）：未做运行级 PoC。理由（如实）：
 *   1) convolution 族滤镜（convolution/sobel/prewitt/roberts/scharr/kirsch）
 *      不在 OH 产品滤镜集合（ohos_config.sh 仅 enable crop,transpose,
 *      vflip,hflip；产品 libohosffmpeg.z.so 注册的 ff_vf_* 恰为这 4 个，
 *      nm 实测），产品可达性未建立；
 *   2) 重建库验证需把 convolution 滤镜加进 ASan 构建并构造小帧
 *      filtergraph——形态简单（负偏移可直接由源码推演），运行级增量
 *      有限；后续如需可按 run_case.sh + buffersrc 小帧路径补做。
 *
 * 触发路径（如需运行级复现的交接说明）：
 *   buffersrc 推入 2x2（或更小）YUV 帧 → convolution/sobel 滤镜
 *   （任何走 setup_3x3 的族）→ chroma 平面 w=1（2>>1）→
 *   setup_3x3 内 2*1-1-2 = -1 → src-1 越界读；ASan 可观测
 *   heap-buffer-overflow READ of size 1（或按 linesize 布局报
 *   negative-size param）。
 *
 * 用法：本文件为 PoC 载体文档（不编译）；运行级路径见上。
 */
int main(void) { return 0; }
