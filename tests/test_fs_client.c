#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "cmif.h"
#include "fs_client.h"
#include "plan.h"

typedef uint8_t u8;
typedef uint32_t u32;
typedef uint64_t u64;

int main(void) {
    /* Path validation mirrors upstream: absolute, no embedded terminator, < 0x301. */
    assert(kh_fs_check_path("/") == 0);
    assert(kh_fs_check_path("/foo/bar") == 0);
    assert(kh_fs_check_path("foo") == -1);
    assert(kh_fs_check_path("") == -1);
    char long_path[0x302];
    memset(long_path, 'a', sizeof(long_path));
    long_path[0] = '/';
    long_path[0x301] = 0;
    assert(kh_fs_check_path(long_path) == -1);

    /* The read-only path packet is the memory path packet with size 0x301. */
    KhPathDescriptor descriptor = {0x123456789aULL, 0x301};
    u8 expected[256], got[256];
    const u8 one[4] = {1, 0, 0, 0};
    assert(kh_path_packets(expected, 8, one, sizeof(one), &descriptor, 1) == 0);
    assert(kh_fs_path_packet(got, 8, one, sizeof(one), 0x123456789aULL) == 0);
    assert(memcmp(expected, got, sizeof(got)) == 0);

    /* Only the read-only commands are accepted, and only a valid buffer address. */
    assert(kh_fs_path_packet(got, 10, NULL, 0, 0x1000) == -1);
    assert(kh_fs_path_packet(got, 0, NULL, 0, 0x1000) == -1);
    assert(kh_fs_path_packet(got, 8, NULL, 0, 0) == -1);
    assert(kh_fs_path_packet(got, 8, NULL, 0, 1ULL << 39) == -1);

    /* Directory entries: name, type, size; hostile names are rejected. */
    u8 raw[2 * 0x310];
    memset(raw, 0, sizeof(raw));
    strcpy((char *)raw, "abc");
    raw[0x304] = 1;
    raw[0x308] = 0x34; raw[0x309] = 0x12;
    strcpy((char *)raw + 0x310, "save");
    raw[0x310 + 0x304] = 2;
    KhDirEntry entries[4];
    u32 written = 0;
    assert(kh_fs_parse_dir(raw, 2, entries, 4, &written) == 0);
    assert(written == 2);
    assert(strcmp(entries[0].name, "abc") == 0 && entries[0].type == 1 && entries[0].size == 0x1234);
    assert(strcmp(entries[1].name, "save") == 0 && entries[1].type == 2);

    KhDirEntry one_entry;
    assert(kh_fs_parse_dir(raw, 2, &one_entry, 1, &written) == -1); /* refuse to truncate */
    strcpy((char *)raw + 0x310, "..");
    assert(kh_fs_parse_dir(raw, 2, entries, 4, &written) == -1);
    strcpy((char *)raw + 0x310, "a/b");
    assert(kh_fs_parse_dir(raw, 2, entries, 4, &written) == -1);
    strcpy((char *)raw + 0x310, "");
    assert(kh_fs_parse_dir(raw, 2, entries, 4, &written) == -1);

    /* IStorage packets: read has a receive buffer, write a send buffer,
       GetSize neither. Each is the general CMIF builder with the right
       descriptors, so compare against it directly. */
    u8 storage[256], storage_expected[256];
    const u64 offset = 0x1000, size = 0x200, buffer = 0x40000000;
    u8 input16[16];
    for (int i = 0; i < 8; i++) { input16[i] = (u8)(offset >> (8 * i)); input16[8 + i] = (u8)(size >> (8 * i)); }
    KhMapDescriptor recv_desc = {buffer, size, 1};
    assert(kh_cmif_packet(storage_expected, 0, input16, 16, 0, NULL, 0, NULL, 0, &recv_desc, 1) == 0);
    assert(kh_fs_storage_packet(storage, 0, offset, size, buffer) == 0);
    assert(memcmp(storage, storage_expected, 256) == 0);
    KhMapDescriptor send_desc = {buffer, size, 1};
    assert(kh_cmif_packet(storage_expected, 1, input16, 16, 0, NULL, 0, &send_desc, 1, NULL, 0) == 0);
    assert(kh_fs_storage_packet(storage, 1, offset, size, buffer) == 0);
    assert(memcmp(storage, storage_expected, 256) == 0);
    assert(kh_cmif_packet(storage_expected, 4, NULL, 0, 0, NULL, 0, NULL, 0, NULL, 0) == 0);
    assert(kh_fs_storage_packet(storage, 4, 0, 0, 0) == 0);
    assert(memcmp(storage, storage_expected, 256) == 0);
    assert(kh_fs_storage_packet(storage, 2, 0, 0, 0) == -1);

    puts("test_fs_client: ok");
    return 0;
}
