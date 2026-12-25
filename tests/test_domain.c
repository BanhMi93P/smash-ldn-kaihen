#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "domain.h"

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
    uint8_t out[256];
    uint8_t in[4] = {0x88, 0, 0, 0};

    assert(kh_domain_control(out, 0, NULL, 0, 0) == 0);
    assert(check_hex_file("domain_control0.hex", out, 256) == 0);
    assert(kh_domain_control(out, 1, in, 4, 0) == 0);
    assert(check_hex_file("domain_control1.hex", out, 256) == 0);
    assert(kh_domain_request(out, 0x88, 200, NULL, 0, 0) == 0);
    assert(check_hex_file("domain_req200.hex", out, 256) == 0);
    uint8_t three[4] = {3, 0, 0, 0};
    assert(kh_domain_request(out, 0x88, 9, three, 4, 0) == 0);
    assert(check_hex_file("domain_req9.hex", out, 256) == 0);
    assert(kh_domain_close_object(out, 0x88, 0) == 0);
    assert(check_hex_file("domain_close0.hex", out, 256) == 0);
    assert(kh_domain_close_object(out, 0x88, 1) == 0);
    assert(check_hex_file("domain_close1.hex", out, 256) == 0);

    /* Object id 0 is never a valid domain object. */
    assert(kh_domain_request(out, 0, 1, NULL, 0, 0) == -1);
    assert(kh_domain_close_object(out, 0, 0) == -1);

    /* Context wrap (upstream probe wave): plain packet becomes type 6 with
       version 1 and the token in the CMIF header, command preserved. */
    assert(kh_cmif_packet(out, 10, NULL, 0, 0, NULL, 0, NULL, 0, NULL, 0) == 0);
    assert(kh_cmif_apply_context(out, 3) == 0);
    assert((out[0] & 0xf) == 6);                 /* RequestWithContext */
    assert(out[20] == 1 && out[21] == 0 && out[22] == 0 && out[23] == 0); /* version */
    assert(out[24] == 10 && out[25] == 0);       /* command preserved */
    assert(out[28] == 3 && out[29] == 0 && out[30] == 0 && out[31] == 0); /* token */
    /* SFCI sits at +16 for a descriptor-free packet; garbage is refused. */
    memset(out, 0xff, sizeof(out));
    assert(kh_cmif_apply_context(out, 9) == -1);

    /* A domain request can carry map descriptors (a storage read). */
    uint8_t read_input[16];
    memset(read_input, 0, sizeof(read_input));
    read_input[9] = 0x10; /* u64(0x1000) little-endian */
    KhMapDescriptor receive[1] = {{0x5000, 0x1000, 1}};
    assert(kh_domain_request_ext(out, 0x88, 0, read_input, sizeof(read_input), 0,
                                 NULL, 0, receive, 1) == 0);
    assert(check_hex_file("domain_req_read.hex", out, 256) == 0);

    /* Domain reply: 16-byte header, SFCO at +16, result at +24, objects at +32. */
    uint8_t reply[256];
    memset(reply, 0, sizeof(reply));
    memcpy(reply + 32, "SFCO", 4);
    reply[16] = 2;                 /* object count */
    reply[48] = 0x11; reply[49] = 0x11;
    reply[52] = 0x22; reply[53] = 0x22;
    KhCmifReply parsed;
    uint32_t objects[4], object_count = 0;
    assert(kh_domain_response(reply, sizeof(reply), 1, 0, &parsed, objects, 4, &object_count) == 0);
    assert(parsed.result == 0);
    assert(object_count == 2 && objects[0] == 0x1111 && objects[1] == 0x2222);

    /* A failing reply yields no objects, never partial ones. */
    reply[40] = 0x34; reply[41] = 0x12;
    assert(kh_domain_response(reply, sizeof(reply), 1, 0, &parsed, objects, 4, &object_count) == 0);
    assert(parsed.result == 0x1234 && object_count == 0);

    /* Truncated replies are refused. */
    assert(kh_domain_response(reply, 20, 1, 0, &parsed, objects, 4, &object_count) != 0);

    puts("test_domain: ok");
    return 0;
}
