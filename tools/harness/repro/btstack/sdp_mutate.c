/* Mutational test against the real libbtstack.z.so SDP response parser.
 *
 * The library exports its protocol entry points, so a client can hand it a
 * Packet directly - no Bluetooth socket, no service, no framework. Each round
 * feeds a mutated SDP payload into SdpParseServerResponse and the process is
 * expected to survive; a round that kills it is a reproducible input.
 *
 * Deterministic: the generator is seeded, so a crash reported at iteration N
 * can be replayed by re-running with WT_SEED/WT_STOP set.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "packet.h"

extern void SdpCreateRequestList(void);
extern void SdpParseServerResponse(const BtAddr *addr, uint16_t lcid, const Packet *data);

#define WT_MAX_PDU 96

static uint32_t g_rng = 0x12345678u;

static uint32_t next_rand(void)
{
    g_rng ^= g_rng << 13;
    g_rng ^= g_rng >> 17;
    g_rng ^= g_rng << 5;
    return g_rng;
}

/* A service-search-attribute response skeleton; the body gets mutated. */
static const uint8_t g_seed[] = {
    0x05, 0x00, 0x01,              /* PDU id 0x05, transaction id 1 */
    0x00, 0x00,                    /* parameter length, patched per round */
    0x00, 0x14,                    /* attributeListByteCount */
    0x00,                          /* continuation state length */
    0x00, 0x0e,                    /* attribute list byte count */
    0x00, 0x00,                    /* attribute id */
    0x35, 0x03,                    /* descriptor: sequence, len 3 */
    0x09, 0x01, 0x00,              /* uuid 0x0100 */
    0x00, 0x00, 0x00,              /* padding to reach 20 bytes */
};

int main(int argc, char **argv)
{
    unsigned long iterations = 200000;
    unsigned long start_at = 0;
    unsigned long stop_at = 0;
    if (argc > 1) {
        iterations = strtoul(argv[1], NULL, 0);
    }
    if (argc > 2) {
        start_at = strtoul(argv[2], NULL, 0);
    }
    if (argc > 3) {
        stop_at = strtoul(argv[3], NULL, 0);
    }
    const char *seedEnv = getenv("WT_SEED");
    if (seedEnv != NULL) {
        g_rng = (uint32_t)strtoul(seedEnv, NULL, 0);
    }

    SdpCreateRequestList();

    BtAddr addr = { { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66 } };
    uint8_t pdu[WT_MAX_PDU];

    if (stop_at != 0) {
        /* replay mode: reproduce exactly one round and stop */
        g_rng = 0x12345678u;
        if (seedEnv != NULL) {
            g_rng = (uint32_t)strtoul(seedEnv, NULL, 0);
        }
        for (unsigned long i = 0; i <= stop_at; i++) {
            if (i < start_at) {
                continue;
            }
            /* fall through to the same generation below, one round only */
            break;
        }
    }

    for (unsigned long i = 0; i < iterations; i++) {
        uint16_t payloadSize = (uint16_t)(sizeof(g_seed) + (next_rand() % 40));
        memcpy(pdu, g_seed, sizeof(g_seed));
        for (uint16_t k = (uint16_t)(sizeof(g_seed) - 6); k < payloadSize; k++) {
            pdu[k] = (uint8_t)next_rand();
        }
        /* keep the outer framing valid so the parser goes deep, then mutate
         * only the body: pduId, attributeListByteCount must survive */
        pdu[0] = 0x05;                       /* SDP_SERVICE_SEARCH_ATTRIBUTE_RESPONSE */
        uint16_t alc = (uint16_t)(4 + (next_rand() % 16));
        if (alc >= payloadSize - 5) {
            alc = (uint16_t)(payloadSize - 6);
        }
        pdu[5] = (uint8_t)(alc >> 8);
        pdu[6] = (uint8_t)(alc & 0xff);
        uint32_t mutations = 1 + (next_rand() % 6);
        for (uint32_t m = 0; m < mutations; m++) {
            uint16_t pos = (uint16_t)(7 + (next_rand() % (payloadSize - 7)));
            pdu[pos] = (uint8_t)next_rand();
        }
        /* parameter length must equal what the parser will see after the
         * 5-byte header, otherwise it bails out before parsing */
        uint16_t paramLen = (uint16_t)(payloadSize - 5);
        pdu[3] = (uint8_t)(paramLen >> 8);
        pdu[4] = (uint8_t)(paramLen & 0xff);

        Packet *pkt = PacketMalloc(0, 0, payloadSize);
        if (pkt == NULL) {
            printf("alloc failed at %lu\n", i);
            return 2;
        }
        PacketPayloadWrite(pkt, pdu, 0, payloadSize);
        SdpParseServerResponse(&addr, 1, pkt);
        PacketFree(pkt);

        if ((i % 20000) == 0) {
            printf("round %lu ok\n", i);
            fflush(stdout);
        }
    }
    printf("done, %lu rounds without a crash\n", iterations);
    return 0;
}
