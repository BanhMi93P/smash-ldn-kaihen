#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "fs_client.h"
#include "plan.h"

typedef uint8_t u8;
typedef uint32_t u32;

typedef struct {
    int writes, sends;
    uint64_t address;
    u8 written[0x304];
    uint32_t written_len;
    u32 handle;
    u8 packet[256];
    u32 packet_len;
    int fail_write, fail_send;
} Fake;

static int fake_write(void *ctx, uint64_t address, const uint8_t *bytes, uint32_t len) {
    Fake *f = ctx;
    if (f->fail_write) return -1;
    f->writes++;
    f->address = address;
    f->written_len = len;
    memcpy(f->written, bytes, len);
    return 0;
}

static int fake_send(void *ctx, uint32_t handle, const uint8_t *request, uint32_t size,
                     uint8_t *reply, uint32_t reply_size) {
    Fake *f = ctx;
    if (f->fail_send) return -1;
    f->sends++;
    f->handle = handle;
    f->packet_len = size;
    memcpy(f->packet, request, size);
    memset(reply, 0, reply_size);
    return 0;
}

int main(void) {
    Fake f;
    memset(&f, 0, sizeof(f));
    KhFsTransport transport = {fake_write, fake_send};
    const u8 input[4] = {1, 0, 0, 0};
    u8 reply[256];

    assert(kh_fs_path_method(&transport, &f, 0x1234, 8, "/foo", input, sizeof(input),
                             0x5000, reply) == 0);
    assert(f.writes == 1 && f.sends == 1);
    assert(f.address == 0x5000 && f.written_len == 0x304);
    assert(strcmp((const char *)f.written, "/foo") == 0);
    for (int i = 5; i < 0x304; i++) assert(f.written[i] == 0);
    assert(f.handle == 0x1234);

    u8 expected[256];
    KhPathDescriptor descriptor = {0x5000, 0x301};
    assert(kh_path_packets(expected, 8, input, sizeof(input), &descriptor, 1) == 0);
    assert(f.packet_len == 256 && memcmp(f.packet, expected, 256) == 0);

    /* A bad path never touches the console. */
    Fake untouched;
    memset(&untouched, 0, sizeof(untouched));
    assert(kh_fs_path_method(&transport, &untouched, 1, 8, "relative", NULL, 0, 0x5000, reply) == -1);
    assert(untouched.writes == 0 && untouched.sends == 0);

    /* Transport failures surface as errors. */
    f.fail_write = 1;
    assert(kh_fs_path_method(&transport, &f, 1, 8, "/foo", NULL, 0, 0x5000, reply) == -1);
    f.fail_write = 0;
    f.fail_send = 1;
    assert(kh_fs_path_method(&transport, &f, 1, 8, "/foo", NULL, 0, 0x5000, reply) == -1);

    puts("test_fs_transport: ok");
    return 0;
}
