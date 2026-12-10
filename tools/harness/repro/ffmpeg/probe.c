/* Probe: which filters and decoders are actually compiled into the built ffmpeg? */
#include <stdio.h>
#include <string.h>

#include <libavcodec/avcodec.h>
#include <libavfilter/avfilter.h>

static void check_filter(const char *name)
{
    printf("  filter %-12s %s\n", name, avfilter_get_by_name(name) ? "present" : "MISSING");
}

static void check_decoder(const char *name)
{
    const AVCodec *c = avcodec_find_decoder_by_name(name);
    printf("  codec  %-12s %s\n", name, c ? "present" : "MISSING");
}

int main(void)
{
    printf("filters://n");
    check_filter("swaprect");
    check_filter("scale");
    check_filter("format");
    check_filter("null");
    printf("decoders://n");
    check_decoder("mszh");
    check_decoder("cfhd");
    check_decoder("zlib");
    check_decoder("h264");
    return 0;
}
