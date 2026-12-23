#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "cmif.h"

static void wr32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

static int check_hex_file(const char *name, const uint8_t *bytes, uint32_t len) {
    char path[256];
    snprintf(path, sizeof(path), "fixtures/%s", name);
    FILE *f = fopen(path, "r");
    if (!f) {
        snprintf(path, sizeof(path), "tests/fixtures/%s", name);
        f = fopen(path, "r");
    }
    if (!f) { printf("missing fixtures/%s\n", name); return -1; }
    char hex[1024];
    if (!fgets(hex, sizeof(hex), f)) { fclose(f); return -1; }
    fclose(f);
    size_t n = strlen(hex);
    while (n && (hex[n - 1] == '\n' || hex[n - 1] == '\r')) hex[--n] = 0;
    if (n != (size_t)len * 2) return -1;
    for (uint32_t i = 0; i < len; i++) {
        unsigned v;
        if (sscanf(hex + i * 2, "%2x", &v) != 1 || v != bytes[i]) return -1;
    }
    return 0;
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

    /* General request builder, checked against upstream fixtures. */
    uint8_t pkt[256];
    const uint8_t in8[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    const uint32_t pid_input[4] = {0x88, 0, 0, 0};
    assert(kh_cmif_packet(pkt, 1, (const uint8_t *)pid_input, 4, 1, NULL, 0, NULL, 0, NULL, 0) == 0);
    assert(check_hex_file("cmif_pid.hex", pkt, 256) == 0);
    KhMapDescriptor send[1] = {{0x1000, 0x20, 1}};
    assert(kh_cmif_packet(pkt, 4, NULL, 0, 0, NULL, 0, send, 1, NULL, 0) == 0);
    assert(check_hex_file("cmif_send.hex", pkt, 256) == 0);
    KhMapDescriptor recv[1] = {{0x40000000, 0x100, 1}};
    assert(kh_cmif_packet(pkt, 200, NULL, 0, 0, NULL, 0, NULL, 0, recv, 1) == 0);
    assert(check_hex_file("cmif_recv.hex", pkt, 256) == 0);
    const uint32_t copies[2] = {0x11, 0x22};
    KhMapDescriptor send2[1] = {{0x123456789aULL, 0x800, 0}};
    KhMapDescriptor recv2[1] = {{0x1000, 0x1000, 1}};
    assert(kh_cmif_packet(pkt, 7, in8, 8, 1, copies, 2, send2, 1, recv2, 1) == 0);
    assert(check_hex_file("cmif_all.hex", pkt, 256) == 0);

    /* Refusals: too many descriptors, bad address/size/mode, no room for input. */
    KhMapDescriptor many[16];
    for (int i = 0; i < 16; i++) many[i] = (KhMapDescriptor){0x1000, 0x10, 0};
    assert(kh_cmif_packet(pkt, 1, NULL, 0, 0, NULL, 0, many, 16, NULL, 0) == -1);
    KhMapDescriptor bad[1] = {{1ULL << 39, 0x10, 0}};
    assert(kh_cmif_packet(pkt, 1, NULL, 0, 0, NULL, 0, bad, 1, NULL, 0) == -1);
    bad[0] = (KhMapDescriptor){0x1000, 0x10, 2};
    assert(kh_cmif_packet(pkt, 1, NULL, 0, 0, NULL, 0, bad, 1, NULL, 0) == -1);
    bad[0] = (KhMapDescriptor){0x1000, 1ULL << 36, 0};
    assert(kh_cmif_packet(pkt, 1, NULL, 0, 0, NULL, 0, bad, 1, NULL, 0) == -1);
    uint8_t big[240];
    memset(big, 0, sizeof(big));
    assert(kh_cmif_packet(pkt, 1, big, 240, 0, NULL, 0, NULL, 0, NULL, 0) == -1);

    puts("test_cmif: ok");
    return 0;
}
