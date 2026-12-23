#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "metadata.h"

int main(void) {
    const uint64_t base = 0x6000000000ULL;
    KhMetadataWindow w;

    /* A first-page link keeps the established 16 KiB probe. */
    assert(kh_metadata_window(&w, base + 0x978, -1) == 0);
    assert(w.address == base && w.length == 0x4000 && w.anchor_offset == 0x978 &&
           w.original_block_offset == 0x978 && strcmp(w.selection, "observed-link") == 0);

    /* A later-page link probes only its verified 4 KiB page. */
    assert(kh_metadata_window(&w, base + 0x2978, -1) == 0);
    assert(w.address == base + 0x2000 && w.length == 0x1000 &&
           w.anchor_offset == 0x978 && w.original_block_offset == 0x2978);

    /* Explicit overrides win in both directions. */
    assert(kh_metadata_window(&w, base + 0x2978, 0) == 0);
    assert(w.length == 0x4000 && strcmp(w.selection, "forced-16k") == 0);
    assert(kh_metadata_window(&w, base + 0x978, 1) == 0);
    assert(w.length == 0x1000 && strcmp(w.selection, "forced-4k") == 0);

    /* Invalid addresses and overrides fail closed. */
    assert(kh_metadata_window(&w, 0, -1) == -1);
    assert(kh_metadata_window(&w, 1ULL << 39, -1) == -1);
    assert(kh_metadata_window(&w, base + 0x978, 2) == -1);

    /* External link: self-referential next/previous pair plus a sane extent. */
    const uint64_t address = 0x6004000000ULL;
    const uint64_t next = address + 0x9000000ULL;
    uint8_t bytes[24];
    memset(bytes, 0, sizeof(bytes));
    for (int i = 0; i < 8; i++) bytes[i] = (uint8_t)(next >> (8 * i));
    for (int i = 0; i < 8; i++) bytes[8 + i] = (uint8_t)(next >> (8 * i));
    bytes[16] = 0x00; bytes[17] = 0x00; bytes[18] = 0x01; /* 0x10000 */
    KhExternalLink link;
    assert(kh_external_link(&link, bytes, sizeof(bytes), 0, address) == 0);
    assert(link.next == next && link.previous == next && link.extent == 0x10000);

    /* A mismatched previous pointer is rejected. */
    bytes[8] ^= 8;
    assert(kh_external_link(&link, bytes, sizeof(bytes), 0, address) == -1);
    bytes[8] ^= 8;

    /* An invalid extent is rejected. */
    bytes[16] = 0x34; bytes[17] = 0x12; bytes[18] = 0;
    assert(kh_external_link(&link, bytes, sizeof(bytes), 0, address) == -1);
    bytes[16] = 0x00; bytes[17] = 0x00; bytes[18] = 0x01;

    /* Bounds, range and alignment are enforced. */
    assert(kh_external_link(&link, bytes, sizeof(bytes), 1, address) == -1);
    assert(kh_external_link(&link, bytes, sizeof(bytes), 0, next) == -1); /* too close */
    bytes[0] = 0x04;
    assert(kh_external_link(&link, bytes, sizeof(bytes), 0, address) == -1); /* unaligned */

    puts("test_metadata: ok");
    return 0;
}
