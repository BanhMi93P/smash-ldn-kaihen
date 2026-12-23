#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "cmif.h"

static void wr32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

int main(void) {
    uint8_t buf[256];
    KhCmifReply reply;

    /* Plain reply: SFCO at 16, result at 24, data at 32. */
    memset(buf, 0, sizeof(buf));
    wr32(buf, 0);
    wr32(buf + 4, 0);
    memcpy(buf + 16, "SFCO", 4);
    wr32(buf + 24, 0x12345678);
    buf[32] = 0xaa;
    assert(kh_cmif_response(buf, sizeof(buf), &reply) == 0);
    assert(reply.result == 0x12345678);
    assert(reply.canonical_result == (0x12345678 & 0x3fffff));
    assert(reply.copy_count == 0 && reply.move_count == 0);
    assert(reply.data_size == sizeof(buf) - 32 && reply.data[0] == 0xaa);

    /* Special header with a PID and two copies and one move. */
    memset(buf, 0, sizeof(buf));
    wr32(buf, (1 << 16) | (2 << 20) | (1 << 24)); /* 1 X, 2 A, 1 B, 0 W */
    wr32(buf + 4, 0x80000000u);
    uint32_t at = 8;
    wr32(buf + at, 1 | (2 << 1) | (1 << 5)); /* pid, 2 copies, 1 move */
    at += 4 + 8;
    wr32(buf + at, 0x11); at += 4;
    wr32(buf + at, 0x22); at += 4;
    wr32(buf + at, 0x33); at += 4;
    at += 8;              /* one X descriptor */
    at += 3 * 12;         /* 2 A + 1 B */
    at = (at + 15) & ~15u;
    memcpy(buf + at, "SFCO", 4);
    wr32(buf + at + 8, 0);
    assert(kh_cmif_response(buf, sizeof(buf), &reply) == 0);
    assert(reply.copy_count == 2 && reply.copies[0] == 0x11 && reply.copies[1] == 0x22);
    assert(reply.move_count == 1 && reply.moves[0] == 0x33);

    /* Missing magic and truncated replies are refused, never guessed. */
    memset(buf, 0, sizeof(buf));
    assert(kh_cmif_response(buf, sizeof(buf), &reply) == -1);
    assert(kh_cmif_response(buf, 16, &reply) == -1);
    assert(kh_cmif_response(buf, 0, &reply) == -1);

    puts("test_cmif: ok");
    return 0;
}
