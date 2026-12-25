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

static void put32(u8 *p, u32 v) {
    p[0] = (u8)v; p[1] = (u8)(v >> 8); p[2] = (u8)(v >> 16); p[3] = (u8)(v >> 24);
}

static void put64(u8 *p, u64 v) {
    for (int i = 0; i < 8; i++) p[i] = (u8)(v >> (8 * i));
}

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

    /* Mutating path commands (create/delete file/dir) use the same packet
       shape but a separate allowlist, so read-only callers cannot widen. */
    u8 create_input[16] = {0};
    put64(create_input + 8, 1);
    KhPathDescriptor create_desc = {0x123456789aULL, 0x301};
    assert(kh_path_packets(expected, 0, create_input, sizeof(create_input), &create_desc, 1) == 0);
    assert(kh_fs_mut_path_packet(got, 0, create_input, sizeof(create_input), 0x123456789aULL) == 0);
    assert(memcmp(expected, got, sizeof(got)) == 0);
    assert(kh_fs_mut_path_packet(got, 1, NULL, 0, 0x1000) == 0);
    assert(kh_fs_mut_path_packet(got, 2, NULL, 0, 0x1000) == 0);
    assert(kh_fs_mut_path_packet(got, 3, NULL, 0, 0x1000) == 0);
    assert(kh_fs_mut_path_packet(got, 4, NULL, 0, 0x1000) == 0);
    assert(kh_fs_mut_path_packet(got, 5, NULL, 0, 0x1000) == -1);
    assert(kh_fs_mut_path_packet(got, 7, NULL, 0, 0x1000) == -1);
    assert(kh_fs_mut_path_packet(got, 2, NULL, 0, 0) == -1);
    assert(kh_fs_mut_path_packet(got, 2, NULL, 0, 1ULL << 39) == -1);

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

    /* Mounted-filesystem discovery: a one-node save mount is accepted and
       terminates at the list head, with every pointer derived from bytes. */
    u8 head[16] = {0}, node[0x80] = {0};
    put64(head + 8, 0x6008);
    KhFsMountWalk walk;
    assert(kh_fs_mount_walk_start(&walk, 0x5000, head, sizeof(head)) == 0);
    assert(!walk.done && walk.next == 0x6008 && walk.count == 0);
    put64(node + 8, 0x5000);
    put64(node + 16, 0x5000);
    memcpy(node + 24, "save", 5);
    put64(node + 40, 0x7000);
    KhFsMountAccessor accessor;
    assert(kh_fs_mount_walk_next(&walk, node, sizeof(node), &accessor) == 0);
    assert(strcmp(accessor.name, "save") == 0 && accessor.accessor == 0x6000);
    assert(accessor.implementation == 0x7000 && walk.done && walk.count == 1);
    assert(kh_fs_mount_walk_next(&walk, node, sizeof(node), &accessor) == 1);

    /* An empty list is valid, but malformed head pointers and unterminated
       names are rejected before they can drive another console read. */
    put64(head + 8, 0x5000);
    assert(kh_fs_mount_walk_start(&walk, 0x5000, head, sizeof(head)) == 0);
    assert(walk.done && kh_fs_mount_walk_next(&walk, node, sizeof(node), &accessor) == 1);
    put64(head + 8, 0);
    assert(kh_fs_mount_walk_start(&walk, 0x5000, head, sizeof(head)) == -1);
    put64(head + 8, 0x6008);
    assert(kh_fs_mount_walk_start(&walk, 0x5000, head, sizeof(head) - 1) == -1);
    memset(node + 24, 'x', 16);
    assert(kh_fs_mount_walk_start(&walk, 0x5000, head, sizeof(head)) == 0);
    assert(kh_fs_mount_walk_next(&walk, node, sizeof(node), &accessor) == -1);

    /* A next pointer that returns to an earlier node is a hard cycle error,
       not an unbounded sequence of reads. */
    memset(node, 0, sizeof(node));
    memcpy(node + 24, "rom", 4);
    put64(node + 16, 0x6018);
    put64(node + 40, 0x7000);
    assert(kh_fs_mount_walk_start(&walk, 0x5000, head, sizeof(head)) == 0);
    assert(kh_fs_mount_walk_next(&walk, node, sizeof(node), &accessor) == 0);
    put64(node + 16, 0x6008);
    memcpy(node + 24, "save", 5);
    assert(kh_fs_mount_walk_next(&walk, node, sizeof(node), &accessor) == 0);
    assert(kh_fs_mount_walk_next(&walk, node, sizeof(node), &accessor) == -1);

    /* Address generation enforces the same 32-node bound before the bridge
       can emit another read; completion is reported separately. */
    memset(&walk, 0, sizeof(walk));
    walk.head = 0x5000;
    walk.next = 0x6008;
    walk.count = 31;
    u64 read_address = 0;
    assert(kh_fs_mount_walk_address(&walk, &read_address) == 0 && read_address == 0x6000);
    walk.count = 32;
    assert(kh_fs_mount_walk_address(&walk, &read_address) == -1);
    walk.count = 31;
    walk.done = 1;
    assert(kh_fs_mount_walk_address(&walk, &read_address) == 1);

    /* Implementation, service and manager layouts are validated before a
       borrowed domain session or object id is accepted. */
    u64 service = 0;
    memset(node, 0, sizeof(node));
    put64(node + 16, 0x8000);
    assert(kh_fs_mount_implementation(node, 24, &service) == 0 && service == 0x8000);
    assert(kh_fs_mount_implementation(node, 23, &service) == -1);
    put64(node + 16, 0);
    assert(kh_fs_mount_implementation(node, 24, &service) == -1);

    KhFsMountService mounted;
    memset(node, 0, sizeof(node));
    put64(node, 0x9000);
    put64(node + 16, 0xa000);
    put32(node + 24, 0x8c);
    assert(kh_fs_mount_service(node, 32, &mounted) == 0);
    assert(mounted.vtable == 0x9000 && mounted.manager == 0xa000 && mounted.object_id == 0x8c);
    KhFsMountService root = {0x9100, 0xa000, 0x90};
    assert(kh_fs_mount_domain_match(&root, &mounted, 0x9100, 0xa000) == 1);
    assert(kh_fs_mount_domain_match(&root, &mounted, 0x9200, 0xa000) == 0);
    root.manager = 0xb000;
    assert(kh_fs_mount_domain_match(&root, &mounted, 0x9100, 0xa000) == 0);
    root.manager = 0xa000;
    root.object_id = mounted.object_id;
    assert(kh_fs_mount_domain_match(&root, &mounted, 0x9100, 0xa000) == 0);
    put32(node + 24, 0);
    assert(kh_fs_mount_service(node, 32, &mounted) == -1);
    put32(node + 24, 0x8c);
    put64(node + 16, 0);
    assert(kh_fs_mount_service(node, 32, &mounted) == -1);

    u64 slots = 0;
    memset(node, 0, sizeof(node));
    put32(node + 8, 0x800);
    put64(node + 16, 0xb000);
    put32(node + 0x5c, 2);
    assert(kh_fs_mount_manager(node, 0x80, &slots) == 0 && slots == 0xb000);
    put32(node + 0x5c, 1);
    assert(kh_fs_mount_manager(node, 0x80, &slots) == -1);
    put32(node + 0x5c, 0x800);
    assert(kh_fs_mount_manager(node, 0x80, &slots) == 0);
    put32(node + 0x5c, 0x801);
    assert(kh_fs_mount_manager(node, 0x80, &slots) == -1);
    put32(node + 0x5c, 2);
    put32(node + 8, 0x400);
    assert(kh_fs_mount_manager(node, 0x80, &slots) == -1);
    put32(node + 8, 0x800);
    put64(node + 16, 0);
    assert(kh_fs_mount_manager(node, 0x80, &slots) == -1);
    assert(kh_fs_mount_manager(node, 0x5f, &slots) == -1);

    puts("test_fs_client: ok");
    return 0;
}
