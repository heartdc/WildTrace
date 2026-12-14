/* Fuzz driver for dsoftbus TransProxyParseTlv.
 *
 * The TLV parser walks a caller-supplied buffer with a caller-supplied length,
 * which is exactly the shape of code where off-by-one and integer issues hide.
 * Reading it line by line is not conclusive, so feed it malformed input instead:
 * under ASan any out-of-bounds read or write aborts with a report.
 *
 *   ./fuzz_tlv [rounds]
 *
 * Inputs covered:
 *   - degenerate lengths (0, 1, tiny)
 *   - random bytes with random declared lengths
 *   - the "2 bytes of header says N, only N-1 present" edge
 *   - tlvCount values that exceed what the buffer can hold
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "trans_proxy_process_data.h"
#include "softbus_proxychannel_message_struct.h"

extern int32_t TransProxyParseTlv(uint32_t len, const char *data,
                                  DataHeadTlvPacketHead *head, uint32_t *headSize);

extern int32_t TransProxyParseMessage(char *data, int32_t len, ProxyMessage *msg,
                                      AuthHandle *auth, bool isSupportConcurrentMetaNode);

/* 代理报文头解析：网络面入口，形如 (data, len)，最值得喂畸形输入 */
static void run_msg_case(const uint8_t *buf, uint32_t len)
{
    ProxyMessage msg;
    AuthHandle auth;
    memset(&msg, 0, sizeof(msg));
    memset(&auth, 0, sizeof(auth));
    (void)TransProxyParseMessage((char *)buf, (int32_t)len, &msg, &auth, (len & 1) != 0);
}

static void run_case(const uint8_t *buf, uint32_t len)
{
    DataHeadTlvPacketHead head;
    memset(&head, 0, sizeof(head));
    uint32_t headSize = 0;
    (void)TransProxyParseTlv(len, (const char *)buf, &head, &headSize);
}

int main(int argc, char **argv)
{
    uint32_t rounds = (argc > 1) ? (uint32_t)strtoul(argv[1], NULL, 10) : 200000;
    uint8_t buf[600];

    /* 退化长度 */
    for (uint32_t len = 0; len <= 8; len++) {
        memset(buf, 0xFF, sizeof(buf));
        run_case(buf, len);
        run_msg_case(buf, len);
    }

    /* 随机 + 针对性构造 */
    srand(12345);
    for (uint32_t i = 0; i < rounds; i++) {
        uint32_t len = (uint32_t)(rand() % (int)sizeof(buf));
        for (uint32_t j = 0; j < sizeof(buf); j++) {
            buf[j] = (uint8_t)(rand() & 0xFF);
        }
        /* 一半的用例把 tlvCount 设成小值，让它真的走进去 */
        if (i & 1) {
            buf[0] = 0x5A; buf[1] = 0x5A; buf[2] = 0x5A; buf[3] = 0x5A;  /* magic */
            buf[4] = (uint8_t)(rand() % 6);                                /* tlvCount */
        }
        run_case(buf, len);
        run_msg_case(buf, len);
    }
    printf("FUZZ_DONE rounds=%u (no ASan report)\n", rounds);
    return 0;
}
