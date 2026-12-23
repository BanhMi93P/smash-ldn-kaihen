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

    puts("test_wave: ok");
    return 0;
}
