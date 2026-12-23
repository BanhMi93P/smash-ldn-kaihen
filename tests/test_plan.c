#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "plan.h"

typedef uint8_t u8;
typedef uint32_t u32;

static int check_hex_file(const char *name, const u8 *bytes, u32 len) {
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
    for (u32 i = 0; i < len; i++) {
        unsigned v;
        if (sscanf(hex + i * 2, "%2x", &v) != 1 || v != bytes[i]) return -1;
    }
    return 0;
}

int main(void) {
    /* normalized path: exact length, no double or trailing slash */    char path[0x100];
    assert(kh_normalized_path("/NS2_GAP", path, sizeof(path), 0x20) == 0);
    assert(strlen(path) == 0x20 && path[0] == '/');
    assert(strstr(path, "//") == NULL && path[strlen(path) - 1] != '/');
    assert(strncmp(path, "/NS2_GAP", 8) == 0);
    assert(kh_normalized_path("/A", path, sizeof(path), 3) == 0);
    assert(strcmp(path, "/AA") == 0);
    assert(kh_normalized_path("A", path, sizeof(path), 8) == -1);
    assert(kh_normalized_path("/a//b", path, sizeof(path), 8) == -1);
    assert(kh_normalized_path("/a/", path, sizeof(path), 8) == -1);
    assert(kh_normalized_path("/abcdef", path, sizeof(path), 4) == -1);

    /* page packing */
    u8 pages[0x2000];
    KhPageWrite writes[2] = {
        {0x1000, (const u8 *)"AB", 2},
        {0x2000, (const u8 *)"CD", 2},
    };
    assert(kh_pack_pages(0x1000, sizeof(pages), writes, 2, pages) == 0);
    assert(pages[0] == 'A' && pages[1] == 'B');
    assert(pages[0x1000] == 'C' && pages[0x1001] == 'D');
    KhPageWrite same[2] = {
        {0x1000, (const u8 *)"AB", 2},
        {0x1004, (const u8 *)"CD", 2},
    };
    assert(kh_pack_pages(0x1000, sizeof(pages), same, 2, pages) == -1);
    KhPageWrite outside[1] = {{0x1000 + sizeof(pages), (const u8 *)"A", 1}};
    assert(kh_pack_pages(0x1000, sizeof(pages), outside, 1, pages) == -1);
    assert(kh_pack_pages(0x1001, sizeof(pages), writes, 0, pages) == -1);
    assert(kh_pack_pages(0x1000, 0, writes, 0, pages) == -1);

    /* NUL prefix planning */
    u32 ends[8], count = 0;
    const u8 trailing[] = {0x41, 0x42, 0, 0};
    assert(kh_nul_ends(trailing, sizeof(trailing), ends, 8, &count) == 0);
    assert(count == 1 && ends[0] == 2);
    const u8 middle[] = {0x41, 0, 0x42, 0};
    assert(kh_nul_ends(middle, sizeof(middle), ends, 8, &count) == 0);
    assert(count == 2 && ends[0] == 3 && ends[1] == 1);
    const u8 no_trailing[] = {0x41, 0x42};
    assert(kh_nul_ends(no_trailing, sizeof(no_trailing), ends, 8, &count) == -1);
    assert(kh_nul_ends(middle, sizeof(middle), ends, 1, &count) == -1); /* fail closed */

    u8 out[8];
    u32 out_len = 0;
    assert(kh_nul_materialize(middle, sizeof(middle), 1, out, sizeof(out), &out_len) == 0);
    assert(out_len == 1 && out[0] == 0x41);
    assert(kh_nul_materialize(middle, sizeof(middle), 3, out, sizeof(out), &out_len) == 0);
    assert(out_len == 3 && out[1] == 0x42 && out[2] == 0x42);
    const u8 bad_utf8[] = {0xff, 0};
    assert(kh_nul_materialize(bad_utf8, sizeof(bad_utf8), 1, out, sizeof(out), &out_len) == -1);

    /* UTF-8 gate */
    assert(kh_utf8_valid((const u8 *)"ABC", 3));
    assert(kh_utf8_valid((const u8 *)"\xc3\xa9", 2));
    assert(!kh_utf8_valid((const u8 *)"\xc3", 1));
    assert(kh_utf8_valid((const u8 *)"\xe0\xa0\x80", 3));
    assert(!kh_utf8_valid((const u8 *)"\xe0\x80\x80", 3));
    assert(!kh_utf8_valid((const u8 *)"\xed\xa0\x80", 3));
    assert(!kh_utf8_valid((const u8 *)"\xf4\x90\x80\x80", 4));
    assert(kh_utf8_valid((const u8 *)"\xf4\x8f\xbf\xbf", 4));

    /* Path IPC packets, checked against upstream-generated fixtures. */
    KhPathDescriptor one[1] = {{0x123456789aULL, 0x100}};
    u8 pkt[256];
    assert(kh_path_packets(pkt, 0, NULL, 0, one, 1) == 0);
    assert(check_hex_file("path_packets_1.hex", pkt, sizeof(pkt)) == 0);
    const u8 in2[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    KhPathDescriptor two[2] = {{0x40000000ULL, 0x200}, {0x123456789aULL, 0x800}};
    assert(kh_path_packets(pkt, 10, in2, sizeof(in2), two, 2) == 0);
    assert(check_hex_file("path_packets_2.hex", pkt, sizeof(pkt)) == 0);
    assert(kh_path_packets(pkt, 0, NULL, 0, one, 0) == -1);
    assert(kh_path_packets(pkt, 0, NULL, 0, one, 3) == -1);
    KhPathDescriptor bad[1] = {{1, 0}};
    assert(kh_path_packets(pkt, 0, NULL, 0, bad, 1) == -1);
    bad[0].size = 0x801;
    assert(kh_path_packets(pkt, 0, NULL, 0, bad, 1) == -1);

    puts("test_plan: ok");
    return 0;
}