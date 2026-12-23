#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "links.h"

static void wr64(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (8 * i));
}

int main(void) {
    static uint8_t snap[3][0xC000];
    memset(snap, 0, sizeof(snap));
    /* snap0: a zero-tailed link at 0x4000 and a dirty-tail link at 0x8000. */
    wr64(snap[0] + 0x4000, 0x100100000ULL);
    wr64(snap[0] + 0x8000, 0x100200000ULL);
    snap[0][0x8000 + 8] = 0x77;
    snap[0][0x8000 + 0x40] = 0x55; /* keep zeroAfter32 false */
    /* snap1: the 0x4000 head changes with an identical tail (changed link), the
       0x8000 head changes with a different tail (reused block head). */
    wr64(snap[1] + 0x4000, 0x300100000ULL);
    wr64(snap[1] + 0x8000, 0x300200000ULL);
    KhLeakSnapshot snapshots[3] = {
        {snap[0], sizeof(snap[0]), "initial"},
        {snap[1], sizeof(snap[1]), "second"},
        {snap[2], sizeof(snap[2]), NULL},
    };
    KhLeakLink links[8];

    int n = kh_find_native_links(snapshots, 3, 0, links, 8);
    assert(n == 3);
    /* Strength 3 (changed link) first, then strength 2 by target. */
    assert(links[0].target == 0x300100000ULL && links[0].changed_link);
    assert(links[1].target == 0x100100000ULL && links[1].zero_tail);
    assert(links[2].target == 0x300200000ULL && links[2].zero_tail);

    /* The dirty-tail block head is only admitted when reused heads are allowed. */
    n = kh_find_native_links(snapshots, 3, 1, links, 8);
    assert(n == 4);
    assert(links[3].target == 0x100200000ULL && links[3].reused_block_head);

    /* Never truncate: a short output buffer is an error. */
    assert(kh_find_native_links(snapshots, 3, 0, links, 2) == -1);

    /* Unaligned, out-of-range or low-bit-clear values are not candidates. */
    static uint8_t junk[0xC000];
    memset(junk, 0, sizeof(junk));
    wr64(junk + 0x4000, 0x100100001ULL); /* unaligned */
    wr64(junk + 0x8000, 0x100000000ULL); /* low 24 bits clear */
    KhLeakSnapshot one[1] = {{junk, sizeof(junk), NULL}};
    assert(kh_find_native_links(one, 1, 0, links, 8) == 0);

    puts("test_links: ok");
    return 0;
}
