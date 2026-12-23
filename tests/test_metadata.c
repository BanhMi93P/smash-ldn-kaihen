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

    puts("test_metadata: ok");
    return 0;
}
