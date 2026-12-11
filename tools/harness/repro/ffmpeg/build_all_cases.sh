#!/bin/bash
# Build the OpenHarmony ffmpeg fork with every component the 12 ffmpeg cases
# need, under ASan, so each case can be executed instead of only read.
#
# Why a rebuild: the shipped libohosffmpeg.z.so is configured without filters and
# with a small decoder set (see probe.c), so most of these paths are unreachable
# in it. This builds the tree's own source (third_party/ffmpeg at the checkout)
# with exactly the needed components on.
#
# Component map:
#   decoders  cfhd, rscc, lcldec, ac3, dvbsub
#   filters   swaprect, hqdn3d, floodfill, quirc
#   demuxers  iamf, ty
#   encoder   wmav2   (wmaenc extradata padding)
#
# Evidence tier is "rebuilt library" and must be labelled as such.
set -u
OH=${OH:-/home/beichen/oh}
SRC=$OH/third_party/ffmpeg
WORK=${WORK:-/home/beichen/wt_rt/ffsrc}

if [[ ! -d "$WORK" ]]; then
    cp -a "$SRC" "$WORK"
fi
cd "$WORK" || exit 1
rm -f config.h config_components.h config.mak
find . -name '*.a' -delete
find . -name '*.o' -delete

# The fork inserted codec ids, so upstream's renumbering self-check in
# libavcodec/version.c fires. It guards version reporting only.
python3 - <<'EOF'
p = 'libavcodec/version.c'
s = open(p, encoding='utf-8').read()
start = s.find('    static_assert(AV_CODEC_ID_LEAD')
end = s.find('    static_assert(LIBAVCODEC_VERSION_MICRO')
if start != -1 and end != -1:
    s = s[:start] + (
        '    /* WildTrace build copy: upstream id-renumbering self-check disabled;\n'
        '     * this fork inserted codec ids. Unrelated to the decoders under test. */\n'
    ) + s[end:]
    open(p, 'w', encoding='utf-8').write(s)
EOF

# 必须交叉编译到 OH 的 musl 目标：用宿主工具链编出来的静态库会引用 glibc 符号
# （fcntl64、__sprintf_chk），在 musl 加载器下无法链接。
LLVM=$OH/prebuilts/clang/ohos/linux-x86_64/llvm
SYS=$OH/out/x86_64_virt/obj/third_party/musl

./configure \
    --cc="$LLVM/bin/clang" --cxx="$LLVM/bin/clang++" \
    --target-os=none --arch=x86_64 --enable-cross-compile \
    --sysroot="$SYS" \
    --disable-everything --disable-x86asm --disable-doc --disable-programs \
    --disable-autodetect --disable-network \
    --enable-avcodec --enable-avformat --enable-avutil \
    --enable-avfilter --enable-swscale \
    --enable-decoder=cfhd,rscc,lcldec,ac3,dvbsub \
    --enable-encoder=wmav2 \
    --enable-parser=ac3,dvbsub \
    --enable-demuxer=iamf,ty \
    --enable-filter=swaprect,hqdn3d,floodfill,quirc,scale,format,null,buffersink,buffersrc \
    --enable-protocol=file --enable-zlib \
    --enable-static --disable-shared \
    --extra-cflags="--target=x86_64-linux-ohos --sysroot=$SYS -fsanitize=address -fno-omit-frame-pointer -g -O1" \
    --extra-cflags="--target=x86_64-linux-ohos --sysroot=$SYS -I$OH/third_party/zlib" \
    --extra-ldflags="--target=x86_64-linux-ohos --sysroot=$SYS -fsanitize=address -L$OH/out/x86_64_virt/obj/third_party/zlib" \
    > cfg.log 2>&1 || { tail -8 cfg.log; exit 1; }

make -j8 > build.log 2>&1 || { tail -15 build.log; exit 1; }
echo "built: $(ls -1 libavcodec/libavcodec.a libavformat/libavformat.a libavutil/libavutil.a libavfilter/libavfilter.a 2>/dev/null | tr '\n' ' ')"
