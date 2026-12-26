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

    /* Campaign planner: pin qualification, extent-present qualification
       (retry safe misses until marker selected), then profile copy waves. */
    KhWavePlan plan;
    kh_wave_plan_init(&plan, 2, 3, 3);
    assert(plan.extent_phase == 1 && plan.extent_attempt == 1 && plan.extent_max_attempts == 12 && plan.guard_dose == 2 && plan.group_objects == 59);
    KhWaveObs obs;
    memset(&obs, 0, sizeof(obs));
    obs.pin_result = 0; obs.pin_moves = 1; obs.pin_handle = 0x777;
    obs.canary_result = 0; obs.canary_type = 1;
    obs.trigger_result = 0x2eea02; obs.native_completed = 0;
    obs.commit_result = 0; obs.hole_result = 0; obs.clear_result = 0; obs.pre_result = 0;
    obs.pin_overlapped = 1;
    int close_pin = -1;
    assert(kh_wave_plan_next(&plan, &obs, &close_pin) == KH_WAVE_NEXT_PROFILE_WAVE);
    assert(plan.pin_cached == 1 && plan.extent_attempt == 1 && plan.copy_attempt == 0 && close_pin == 0);

    /* Aborted extent wave retries extent (attempt 2). */
    memset(&obs, 0, sizeof(obs));
    obs.pin_result = 0; obs.canary_result = 0; obs.canary_type = 1;
    obs.trigger_result = 0x2eea02; obs.native_completed = 1;
    obs.commit_result = 0; obs.hole_result = 0; obs.clear_result = 0; obs.pre_result = 0;
    close_pin = -1;
    assert(kh_wave_plan_next(&plan, &obs, &close_pin) == KH_WAVE_NEXT_PROFILE_WAVE);
    assert(plan.extent_attempt == 2 && plan.guard_dose == 2 && plan.placement_uncertain == 0);

    /* Non-aborted extent miss (0x202 PathNotFound) retries extent safely. */
    obs.native_completed = 0; obs.trigger_result = 0x202; obs.trigger_type = 0;
    assert(kh_wave_plan_next(&plan, &obs, &close_pin) == KH_WAVE_NEXT_PROFILE_WAVE);
    assert(plan.extent_attempt == 3 && plan.guard_dose == 2 && plan.placement_uncertain == 0);
    /* Further safe misses step group size 59 -> 39 (attempt 4) -> 19 (attempt 7) -> 79 (attempt 10); dose stays 2. */
    assert(kh_wave_plan_next(&plan, &obs, &close_pin) == KH_WAVE_NEXT_PROFILE_WAVE);
    assert(plan.extent_attempt == 4 && plan.guard_dose == 2 && plan.group_objects == 39);
    assert(kh_wave_plan_next(&plan, &obs, &close_pin) == KH_WAVE_NEXT_PROFILE_WAVE);
    assert(plan.extent_attempt == 5 && plan.guard_dose == 2 && plan.group_objects == 39);
    assert(kh_wave_plan_next(&plan, &obs, &close_pin) == KH_WAVE_NEXT_PROFILE_WAVE);
    assert(plan.extent_attempt == 6 && plan.group_objects == 39);
    assert(kh_wave_plan_next(&plan, &obs, &close_pin) == KH_WAVE_NEXT_PROFILE_WAVE);
    assert(plan.extent_attempt == 7 && plan.group_objects == 19);
    assert(kh_wave_plan_next(&plan, &obs, &close_pin) == KH_WAVE_NEXT_PROFILE_WAVE);
    assert(plan.extent_attempt == 8 && plan.group_objects == 19);
    assert(kh_wave_plan_next(&plan, &obs, &close_pin) == KH_WAVE_NEXT_PROFILE_WAVE);
    assert(plan.extent_attempt == 9 && plan.group_objects == 19);
    assert(kh_wave_plan_next(&plan, &obs, &close_pin) == KH_WAVE_NEXT_PROFILE_WAVE);
    assert(plan.extent_attempt == 10 && plan.group_objects == 79);

    /* Selected extent marker (result 0, type 1) ends extent phase -> positive 1. */
    obs.trigger_result = 0; obs.trigger_type = 1;
    assert(kh_wave_plan_next(&plan, &obs, &close_pin) == KH_WAVE_NEXT_PROFILE_WAVE);
    assert(plan.extent_phase == 0 && plan.copy_attempt == 1 && plan.placement_uncertain == 0);

    /* Clean native self-abort on positive waves retries up to limit. */
    obs.trigger_result = 0x2eea02; obs.trigger_type = 0; obs.native_completed = 1;
    assert(kh_wave_plan_next(&plan, &obs, &close_pin) == KH_WAVE_NEXT_PROFILE_WAVE);
    assert(plan.copy_attempt == 2 && close_pin == 0);
    assert(kh_wave_plan_next(&plan, &obs, &close_pin) == KH_WAVE_NEXT_PROFILE_WAVE);
    assert(plan.copy_attempt == 3);
    assert(kh_wave_plan_next(&plan, &obs, &close_pin) == KH_WAVE_STOP);
    assert(close_pin == 0);

    /* Non-abort positive wave stops immediately with uncertain placement. */
    kh_wave_plan_init(&plan, 2, 3, 3);
    memset(&obs, 0, sizeof(obs));
    obs.pin_result = 0; obs.pin_moves = 1; obs.pin_handle = 0x778; obs.pin_overlapped = 1;
    obs.canary_result = 0; obs.canary_type = 1;
    obs.trigger_result = 0x2eea02; obs.native_completed = 1;
    assert(kh_wave_plan_next(&plan, &obs, &close_pin) == KH_WAVE_NEXT_PROFILE_WAVE);
    obs.native_completed = 0; obs.trigger_result = 0; obs.trigger_type = 1;
    assert(kh_wave_plan_next(&plan, &obs, &close_pin) == KH_WAVE_NEXT_PROFILE_WAVE);
    assert(plan.extent_phase == 0 && plan.copy_attempt == 1);
    obs.trigger_result = 0x2eec02; obs.trigger_type = 0;
    assert(kh_wave_plan_next(&plan, &obs, &close_pin) == KH_WAVE_STOP);
    assert(close_pin == 0 && plan.placement_uncertain == 1);

    /* Canary change during extent or ordinary failure stops uncertain. */
    kh_wave_plan_init(&plan, 2, 3, 3);
    memset(&obs, 0, sizeof(obs));
    obs.pin_result = 0; obs.pin_moves = 1; obs.pin_handle = 0x779; obs.pin_overlapped = 1;
    obs.canary_result = 0; obs.canary_type = 1;
    obs.trigger_result = 0x2eea02; obs.native_completed = 1;
    assert(kh_wave_plan_next(&plan, &obs, &close_pin) == KH_WAVE_NEXT_PROFILE_WAVE);
    obs.canary_result = 0x2eea02;
    assert(kh_wave_plan_next(&plan, &obs, &close_pin) == KH_WAVE_STOP);
    assert(plan.placement_uncertain == 1);
    kh_wave_plan_init(&plan, 2, 3, 3);
    obs.canary_result = 0; obs.canary_type = 1; obs.hole_result = 0;
    obs.native_completed = 1; obs.trigger_result = 0x2eea02;
    assert(kh_wave_plan_next(&plan, &obs, &close_pin) == KH_WAVE_NEXT_PROFILE_WAVE);
    obs.hole_result = 0x202;
    assert(kh_wave_plan_next(&plan, &obs, &close_pin) == KH_WAVE_STOP);
    assert(plan.placement_uncertain == 1);

    /* Pin window miss with clean control releases pin and retries up to max. */
    kh_wave_plan_init(&plan, 2, 2, 3);
    memset(&obs, 0, sizeof(obs));
    obs.pin_result = 0; obs.pin_moves = 1; obs.pin_handle = 0x779;
    obs.canary_result = 0; obs.canary_type = 1;
    obs.trigger_result = 0; obs.native_completed = 0;
    obs.commit_result = 0; obs.hole_result = 0; obs.clear_result = 0; obs.pre_result = 0;
    obs.pin_overlapped = 0;
    close_pin = -1;
    assert(kh_wave_plan_next(&plan, &obs, &close_pin) == KH_WAVE_NEXT_PIN_RETRY);
    assert(close_pin == 1 && plan.pin_attempt == 2 && plan.pin_cached == 0);
    assert(kh_wave_plan_next(&plan, &obs, &close_pin) == KH_WAVE_NEXT_PIN_RETRY);
    assert(close_pin == 1 && plan.pin_attempt == 3 && plan.pin_cached == 0);
    close_pin = -1;
    assert(kh_wave_plan_next(&plan, &obs, &close_pin) == KH_WAVE_STOP);
    assert(close_pin == 0 && plan.placement_uncertain == 0);

    /* Pin wave that breaks control or fails to open cleanly never retries. */
    kh_wave_plan_init(&plan, 2, 5, 3);
    obs.pin_overlapped = 0; obs.native_completed = 0; obs.trigger_result = 0;
    obs.canary_result = 0x202;
    assert(kh_wave_plan_next(&plan, &obs, &close_pin) == KH_WAVE_STOP);
    assert(plan.placement_uncertain == 1);
    kh_wave_plan_init(&plan, 2, 5, 3);
    obs.canary_result = 0; obs.canary_type = 1;
    obs.native_completed = 0; obs.trigger_result = 0; obs.pin_result = 0x202;
    obs.pin_moves = 0; obs.pin_handle = 0;
    assert(kh_wave_plan_next(&plan, &obs, &close_pin) == KH_WAVE_STOP);
    assert(plan.placement_uncertain == 0);

    /* Profile 0: no extent phase, one abort-control wave then stop. */
    kh_wave_plan_init(&plan, 0, 3, 3);
    assert(plan.extent_phase == 0);
    memset(&obs, 0, sizeof(obs));
    obs.pin_result = 0; obs.pin_moves = 1; obs.pin_handle = 0x77a; obs.pin_overlapped = 1;
    obs.canary_result = 0; obs.canary_type = 1;
    obs.trigger_result = 0x2eea02; obs.native_completed = 1;
    assert(kh_wave_plan_next(&plan, &obs, &close_pin) == KH_WAVE_NEXT_ABORT_CONTROL);
    assert(plan.pin_cached == 1 && close_pin == 0);
    assert(kh_wave_plan_next(&plan, &obs, &close_pin) == KH_WAVE_STOP);

    /* Bottleneck hole-size closed-loop controller. */
    assert(kh_wave_adjust_hole_size(0x10000, 0, 1, 0) == 0x14000); /* too early: +25% */
    assert(kh_wave_adjust_hole_size(0x10000, 0, 0, 1) == 0x14000); /* spacing too: +25% */
    assert(kh_wave_adjust_hole_size(0x10000, 1, 0, 0) == 0xC000);  /* commit beat hole: -25% */
    assert(kh_wave_adjust_hole_size(0x10000, 1, 1, 0) == 0x14000); /* early flag priority */
    assert(kh_wave_adjust_hole_size(0x10000, 0, 0, 0) == 0x10000); /* non-abort: unchanged */
    assert(kh_wave_adjust_hole_size(0x10000, 1, 0, 0) >= KH_WAVE_HOLE_MIN);
    assert(kh_wave_adjust_hole_size(KH_WAVE_HOLE_MIN, 1, 0, 0) == KH_WAVE_HOLE_MIN);
    assert(kh_wave_adjust_hole_size(KH_WAVE_HOLE_MAX, 0, 1, 0) == KH_WAVE_HOLE_MAX);

    puts("test_wave: ok");
    return 0;
}
