/* Smoke test: can a program link against the built libbtstack and drive it? */
#include <stdio.h>
#include <stdint.h>

#include "packet.h"

int main(void)
{
    Packet *pkt = PacketMalloc(0, 0, 16);
    if (pkt == NULL) {
        printf("PacketMalloc returned NULL\n");
        return 1;
    }
    printf("PacketMalloc ok, size=%u\n", (unsigned)PacketSize(pkt));
    PacketFree(pkt);
    printf("PacketFree ok\n");
    return 0;
}
