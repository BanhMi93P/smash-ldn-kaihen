#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "wave.h"

static void add(KhWaveRow *rows, uint32_t *count, const char *role, uint64_t start, uint64_t end) {
    rows[(*count)++] = (KhWaveRow){role, start, end};
}

/* Mirrors upstream wave-overlap.test.cjs's wave() helper. */
static uint32_t wave(KhWaveRow *rows, uint64_t held_end, uint64_t through_end, uint64_t held_start) {
    static const char *held[] = {"canary", "filler0", "filler1", "guard0", "guard1"};
    static const char *through[] = {"commit", "tail0", "tail1", "tail2", "tail3"};
    uint32_t count = 0;
    add(rows, &count, "trigger", 10, 20);
    for (int i = 0; i < 5; i++) add(rows, &count, held[i], held_start, held_end);
    for (int i = 0; i < 5; i++) add(rows, &count, through[i], 5, through_end);
    return count;
}

int main(void) {
    KhWaveRow rows[16];

    /* Held paths at trigger entry, tails through completion. */
    uint32_t n = wave(rows, 25, 25, 5);
    KhWaveResult r = kh_qualify_overlap(rows, n);
    assert(r.qualified && strcmp(r.mode, "trigger-entry") == 0);

    n = wave(rows, 15, 25, 5);
    assert(kh_qualify_overlap(rows, n).qualified);

    n = wave(rows, 9, 25, 5);
    assert(!kh_qualify_overlap(rows, n).qualified);

    n = wave(rows, 25, 25, 11);
    assert(!kh_qualify_overlap(rows, n).qualified);

    n = wave(rows, 25, 19, 5);
    assert(!kh_qualify_overlap(rows, n).qualified);

    /* A missing role never qualifies. */
    n = wave(rows, 25, 25, 5);
    for (uint32_t i = 0; i < n; i++) if (strcmp(rows[i].role, "canary") == 0) {
        rows[i] = rows[--n];
        break;
    }
    assert(!kh_qualify_overlap(rows, n).qualified);

    n = wave(rows, 25, 25, 5);
    for (uint32_t i = 0; i < n; i++) if (strcmp(rows[i].role, "trigger") == 0) {
        rows[i] = rows[--n];
        break;
    }
    assert(!kh_qualify_overlap(rows, n).qualified);

    /* Duplicate roles: the last row wins, like upstream's Map. */
    n = wave(rows, 25, 25, 5);
    add(rows, &n, "canary", 11, 25); /* too late */
    assert(!kh_qualify_overlap(rows, n).qualified);

    /* Session cleanup keeps the original dedicated clones even when the
       commit/canary roles use copied mounted-filesystem sessions instead. */
    uint32_t dedicated[13] = {
        0x101, 0x102, 0x103, 0x104, 0x105, 0x106, 0x107,
        0x108, 0x109, 0x10a, 0x10b, 0x10c, 0x10d
    };
    uint32_t copied[2] = {0x201, 0x202};
    uint32_t expected[16] = {
        0x101, 0x102, 0x103, 0x104, 0x105, 0x106, 0x107,
        0x108, 0x109, 0x10a, 0x10b, 0x10c, 0x10d, 0x201, 0x202, 0x301
    };
    uint32_t closes[16], close_count = 0;
    assert(kh_wave_session_closes(dedicated, 13, copied, 2, 0x301,
                                  closes, 16, &close_count) == 0);
    assert(close_count == 16 && memcmp(closes, expected, sizeof(expected)) == 0);
    for (uint32_t i = 0; i < close_count; i++) assert(closes[i] != 0x777);

    /* Accidental aliases close once, while zero handles and insufficient
       output capacity fail instead of producing a partial cleanup plan. */
    uint32_t aliased[3] = {1, 2, 3};
    copied[0] = 3; copied[1] = 4;
    assert(kh_wave_session_closes(aliased, 3, copied, 2, 4,
                                  closes, 16, &close_count) == 0);
    assert(close_count == 4 && closes[0] == 1 && closes[1] == 2 &&
           closes[2] == 3 && closes[3] == 4);
    copied[0] = 0;
    assert(kh_wave_session_closes(aliased, 3, copied, 2, 4,
                                  closes, 16, &close_count) == -1);
    copied[0] = 3;
    assert(kh_wave_session_closes(aliased, 3, copied, 2, 4,
                                  closes, 3, &close_count) == -1);
    /* Seven copied sessions (commit/canary/filler/guard/trigger roles). */
    uint32_t seven[7] = {0x201, 0x202, 0x203, 0x204, 0x205, 0x206, 0x207};
    uint32_t closes7[21];
    assert(kh_wave_session_closes(dedicated, 13, seven, 7, 0x301,
                                  closes7, 21, &close_count) == 0);
    assert(close_count == 21 && closes7[13] == 0x201 && closes7[19] == 0x207 &&
           closes7[20] == 0x301);

    puts("test_wave: ok");
    return 0;
}
