#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "transport.h"

int main(void) {
    /* Exact batching, including the partial final batch. */
    assert(kh_batch_count(0, 12) == 0);
    assert(kh_batch_count(1, 12) == 1);
    assert(kh_batch_count(12, 12) == 1);
    assert(kh_batch_count(13, 12) == 2);
    assert(kh_batch_len(13, 12, 0) == 12);
    assert(kh_batch_len(13, 12, 1) == 1);

    /* Pattern is deterministic and size-safe. */
    uint8_t a[64], b[64];
    kh_pattern_fill(a, 0, sizeof(a));
    kh_pattern_fill(b, 0, sizeof(b));
    assert(memcmp(a, b, sizeof(a)) == 0);
    kh_pattern_fill(b, 8, 8);
    kh_pattern_fill(a, 8, 8);
    assert(memcmp(a + 8, b + 8, 8) == 0);
    kh_pattern_fill(NULL, 0, 0); /* no write for size 0 */

    /* Compare reports the first mismatch. */
    uint8_t x[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    uint8_t y[8] = {1, 2, 3, 9, 5, 6, 7, 8};
    assert(kh_compare(x, y, 8) == 3);
    assert(kh_compare(x, x, 8) == -1);
    assert(kh_compare(x, y, 0) == -1);

    /* Throughput formatting is integer-only and handles zero time. */
    char line[64];
    kh_kbps(line, sizeof(line), 0x4000, 1024);
    assert(strcmp(line, "16.0 KB/s") == 0);
    kh_kbps(line, sizeof(line), 0x4000, 0);
    assert(strcmp(line, "n/a") == 0);

    puts("test_transport: ok");
    return 0;
}
