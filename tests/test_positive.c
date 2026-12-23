#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "positive.h"

static const char *one_canary[] = {"canary"};

static KhPositiveRow good_6005(void) {
    KhPositiveRow row;
    memset(&row, 0, sizeof(row));
    row.canary_result = 0x2eea02;
    row.canary_type_present = 0;
    row.changed_paths = one_canary;
    row.changed_path_count = 1;
    row.has_readback = 1;
    row.readback.prepared_path_matches = 1;
    row.readback.prepared_request_matches = 1;
    row.readback.post_path_matches_prepared = 1;
    row.readback.canary_first_difference = -1;
    row.readback.before_hex_equals_after_hex = 1;
    return row;
}

static KhPositiveState good_state(void) {
    KhPositiveState state;
    memset(&state, 0, sizeof(state));
    state.wave_checks_passed = 1;
    state.disk_healthy = 1;
    state.workers_joined = 1;
    state.group_closed = 1;
    state.owned_handles_stable = 1;
    state.pin_still_owned = 1;
    state.no_candidate_cache_or_uncertainty = 1;
    return state;
}

int main(void) {
    KhPositiveRow row = good_6005();
    KhPositiveState state = good_state();
    assert(kh_fs6005_guard(&row, 1, &state) == 0);
    assert(kh_fs6005_guard(&row, 0, &state) == KH_REASON_TIMING_WINDOW);

    KhPositiveRow bad = good_6005();
    bad.canary_result = 0;
    assert(kh_fs6005_guard(&bad, 1, &state) & KH_REASON_CANARY_RESULT);
    bad = good_6005();
    bad.canary_type_present = 1;
    bad.canary_type = 0;
    assert(kh_fs6005_guard(&bad, 1, &state) & KH_REASON_CANARY_RESULT);
    bad = good_6005();
    bad.changed_path_count = 0;
    assert(kh_fs6005_guard(&bad, 1, &state) & KH_REASON_CHANGED_PATHS);
    bad = good_6005();
    bad.readback.before_error = 1;
    assert(kh_fs6005_guard(&bad, 1, &state) & KH_REASON_READBACK_ERROR);
    bad = good_6005();
    bad.readback.canary_first_difference = 4;
    assert(kh_fs6005_guard(&bad, 1, &state) & KH_REASON_READBACK_MISMATCH);
    bad = good_6005();
    bad.has_readback = 0;
    assert(kh_fs6005_guard(&bad, 1, &state) & KH_REASON_READBACK_ERROR);

    KhPositiveState bad_state = good_state();
    bad_state.disk_healthy = 0;
    assert(kh_fs6005_guard(&row, 1, &bad_state) & KH_REASON_WAVE_OR_DISK);
    bad_state = good_state();
    bad_state.group_closed = 0;
    assert(kh_fs6005_guard(&row, 1, &bad_state) & KH_REASON_WORKERS_OR_GROUP);
    bad_state = good_state();
    bad_state.pin_still_owned = 0;
    assert(kh_fs6005_guard(&row, 1, &bad_state) & KH_REASON_HANDLES_OR_PIN);
    bad_state = good_state();
    bad_state.no_candidate_cache_or_uncertainty = 0;
    assert(kh_fs6005_guard(&row, 1, &bad_state) & KH_REASON_CACHE_OR_UNCERTAINTY);

    /* Clean exhaustion: strict 0/type1 canary, no changed paths, all owned state. */
    static const char *const empty_paths[] = {NULL};
    KhPositiveRow clean;
    memset(&clean, 0, sizeof(clean));
    clean.restored = 1;
    clean.canary_type_present = 1;
    clean.canary_type = 1;
    clean.changed_paths = empty_paths; /* an empty array, not missing data */
    clean.disk_healthy = 1;
    assert(kh_clean_exhaustion_wave(&clean, &state) == 0);
    clean.restored = 0;
    assert(kh_clean_exhaustion_wave(&clean, &state) & KH_REASON_ALLOCATION_RESTORATION);
    clean.restored = 1;
    clean.canary_type = 0;
    assert(kh_clean_exhaustion_wave(&clean, &state) & KH_REASON_CANARY_REPLY_OR_TYPE);
    clean.canary_type = 1;
    clean.changed_path_count = 1;
    assert(kh_clean_exhaustion_wave(&clean, &state) & KH_REASON_CHANGED_PATHS);
    clean.changed_path_count = 0;
    clean.disk_healthy = 0;
    assert(kh_clean_exhaustion_wave(&clean, &state) & KH_REASON_DISK_HEALTH);

    /* firstDifference matches the JS findIndex contract. */
    const uint8_t a[4] = {1, 2, 3, 4}, b[4] = {1, 9, 3, 4};
    assert(kh_first_difference(a, 4, b, 4) == 1);
    assert(kh_first_difference(a, 4, a, 4) == -1);
    assert(kh_first_difference(a, 2, b, 4) == 2);
    assert(kh_first_difference(a, 4, b, 2) == 2);

    puts("test_positive: ok");
    return 0;
}
