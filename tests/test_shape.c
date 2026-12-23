#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "shape.h"

int main(void) {
    static uint8_t bytes[0x5a0];
    uint8_t *tail = bytes + 0x30;

    /* An untouched entry is unused. */
    memset(bytes, 0, sizeof(bytes));
    assert(kh_unused_tail(bytes, sizeof(bytes)));

    /* The observed eight-byte prefix and 552-byte path shape is accepted. */
    memset(bytes, 0, sizeof(bytes));
    const uint8_t eight[8] = {0, 0, 0x40, 1, 0, 0, 0, 0};
    memcpy(tail, eight, sizeof(eight));
    memset(tail + 8, 0x41, 552);
    tail[20] = 0x2f;
    assert(kh_unused_tail(bytes, sizeof(bytes)));

    /* A path one byte short is rejected (exact eight-byte prefix is strict). */
    static uint8_t wrong_length[0x5a0];
    memcpy(wrong_length, bytes, sizeof(bytes));
    wrong_length[0x30 + 8 + 551] = 0;
    assert(!kh_unused_tail(wrong_length, sizeof(wrong_length)));

    /* A different prefix is rejected. */
    static uint8_t wrong_prefix[0x5a0];
    memcpy(wrong_prefix, bytes, sizeof(bytes));
    wrong_prefix[0x30 + 2] = 0x41;
    assert(!kh_unused_tail(wrong_prefix, sizeof(wrong_prefix)));

    /* Short lengths never qualify. */
    assert(!kh_unused_tail(bytes, 0x100));

    /* Simple shaped tails: leading A or NUL+A, slashes only, NUL-terminated. */
    memset(bytes, 0, sizeof(bytes));
    tail[0] = 0x41;
    tail[1] = 0x2f;
    tail[2] = 0x41;
    assert(kh_unused_tail(bytes, sizeof(bytes)));
    memset(bytes, 0, sizeof(bytes));
    tail[0] = 0;
    tail[1] = 0x41;
    tail[2] = 0x2f;
    assert(kh_unused_tail(bytes, sizeof(bytes)));

    /* Nonzero bytes after the terminator mean the entry may own buffers. */
    tail[5] = 0x41;
    assert(!kh_unused_tail(bytes, sizeof(bytes)));

    /* No slash anywhere is not a path. */
    memset(bytes, 0, sizeof(bytes));
    tail[0] = 0x41;
    tail[1] = 0x41;
    assert(!kh_unused_tail(bytes, sizeof(bytes)));

    puts("test_shape: ok");
    return 0;
}
