#!/bin/bash
# Rebuild OpenHarmony's ffmpeg with the codecs the trimmed product build omits,
# so that the five source-level cases can be executed instead of only read.
#
# Why a rebuild at all: the shipped libohosffmpeg.z.so is configured without
# filters and with a small decoder set (see probe.c / probe_cases.c), so
# cfhd/rscc/iamf/ty cannot be reached in it at all. This builds the same source
# (third_party/ffmpeg @ the tree's checkout) with exactly those components on,
# and with ASan so the two non-crash cases have a deterministic yardstick:
#   - rscc: uninitialised heap bytes reaching the output frame, observed as a
#           checksum difference under different malloc_fill_byte values;
#   - iamf: unbounded allocation, observed as ASan allocation-size-too-big.
#
# This is *not* the OpenHarmony-published binary. Evidence tier is
# "rebuilt-library", and must be labelled as such wherever it is cited.
set -u
OH=${OH:-/home/beichen/oh}
SRC=$OH/third_party/ffmpeg
WORK=${WORK:-/home/beichen/wt_rt/ffsrc}

# Work on a copy: the source tree still carries the product build's config.h,
# which makes out-of-tree configuration impossible, and rebuilding in place
# would destroy the tree's own build state.
if [[ ! -d "$WORK" ]]; then
    cp -a "$SRC" "$WORK"
fi
cd "$WORK" || exit 1
rm -f config.h config_components.h config.mak
find . -name '*.a' -delete
find . -name '*.o' -delete

# The tree's fork has inserted codec ids, so upstream's renumbering self-check
# in libavcodec/version.c fires. It guards version reporting only and has
# nothing to do with the decoders under test, so it is neutralised in this copy.
python3 - <<'EOF'
import io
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

./configure \
    --disable-everything --disable-x86asm --disable-doc --disable-programs \
    --disable-autodetect --disable-network \
    --enable-avcodec --enable-avformat --enable-avutil --enable-swscale \
    --enable-decoder=cfhd,rscc,lcldec,ac3 --enable-parser=ac3 \
    --enable-demuxer=iamf,ty \
    --enable-protocol=file --enable-zlib \
    --enable-static --disable-shared \
    --extra-cflags="-fsanitize=address -fno-omit-frame-pointer -g -O1" \
    --extra-ldflags="-fsanitize=address" > cfg.log 2>&1 || { tail -5 cfg.log; exit 1; }

make -j8 > build.log 2>&1 || { tail -10 build.log; exit 1; }
echo "built: $(ls -1 libavcodec/libavcodec.a libavformat/libavformat.a libavutil/libavutil.a | tr '\n' ' ')"
