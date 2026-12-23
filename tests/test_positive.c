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

static KhPositiveRow clean_row(void) {
    static const char *const empty_paths[] = {NULL};
    KhPositiveRow row;
    memset(&row, 0, sizeof(row));
    row.restored = 1;
    row.canary_type_present = 1;
    row.canary_type = 1;
    row.changed_paths = empty_paths;
    row.disk_healthy = 1;
    return row;
}

typedef struct {
    KhPositiveRow rows[6];
    int windows[6];
    uint32_t count, index;
    KhPositiveDecision decisions[8];
    uint32_t decision_count;
} Fake;

static const KhPositiveRow *fake_next(void *ctx) {
    Fake *f = ctx;
    if (f->index >= f->count) return &f->rows[f->count - 1];
    return &f->rows[f->index++];
}

static int fake_window(void *ctx, const KhPositiveRow *row) {
    Fake *f = ctx;
    return f->windows[row - f->rows];
}

static KhPositiveState fake_state(void *ctx, const KhPositiveRow *row) {
    (void)ctx;
    (void)row;
    return good_state();
}

static void fake_wave(void *ctx, uint32_t attempts) { (void)ctx; (void)attempts; }

static void fake_decision(void *ctx, const KhPositiveDecision *decision) {
    Fake *f = ctx;
    f->decisions[f->decision_count++] = *decision;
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

    /* The retry loop. */
    Fake fake;
    memset(&fake, 0, sizeof(fake));
    KhPositiveHooks hooks = {fake_next, fake_window, fake_state, fake_wave, fake_decision};

    /* A clean windowed wave continues; the next non-clean windowed wave is selected. */
    fake.rows[0] = clean_row(); fake.windows[0] = 1;
    fake.rows[1] = clean_row(); fake.rows[1].changed_path_count = 1; fake.windows[1] = 1;
    fake.count = 2;
    KhPositiveLimits limits = {4, 8, 2, 2};
    KhPositiveDecision d = kh_retry_first_positive(&hooks, &fake, &limits);
    assert(d.kind == KH_POSITIVE_DECISION_SELECTED_OR_MISSED && d.attempts == 2);

    /* A 6005 wave continues while under the continuation cap, then stops. */
    memset(&fake, 0, sizeof(fake));
    fake.rows[0] = good_6005(); fake.windows[0] = 1;
    fake.rows[1] = good_6005(); fake.windows[1] = 1;
    fake.count = 2;
    limits = (KhPositiveLimits){1, 4, 1, 1};
    d = kh_retry_first_positive(&hooks, &fake, &limits);
    assert(d.kind == KH_POSITIVE_DECISION_FS6005 && !d.continued);
    assert(d.reasons & KH_REASON_CONTINUATION_CAP);

    /* Clean exhaustion with a terminal abort is eligible for owned cleanup. */
    memset(&fake, 0, sizeof(fake));
    for (int i = 0; i < 2; i++) {
        fake.rows[i] = clean_row();
        fake.rows[i].trigger_aborted = 1;
        fake.windows[i] = 0;
    }
    fake.count = 2;
    limits = (KhPositiveLimits){2, 2, 0, 0};
    d = kh_retry_first_positive(&hooks, &fake, &limits);
    assert(d.kind == KH_POSITIVE_DECISION_EXHAUSTED);
    assert(d.attempts == 2 && d.allowed == 2 && d.continuations == 0);
    assert(d.terminal_aborted && d.cleanup_eligible && d.uncertain_waves == 0);
    assert(d.reasons == KH_REASON_WAVE_LIMIT);

    /* Without the terminal abort, cleanup is never eligible. */
    fake.rows[1].trigger_aborted = 0;
    d = kh_retry_first_positive(&hooks, &fake, &limits);
    assert(d.kind == KH_POSITIVE_DECISION_EXHAUSTED);
    assert(!d.terminal_aborted && !d.cleanup_eligible);
    assert(d.reasons & KH_REASON_TERMINAL_NOT_ABORTED);

    /* hasWindow: restored, not aborted, all pending, margin, pre-release. */
    KhPositiveRow window;
    memset(&window, 0, sizeof(window));
    window.restored = 1;
    window.all_pending = 1;
    window.receive_order_margin_us = 300;
    window.pre_release_used = 0x2600;
    assert(kh_has_window(&window));
    window.trigger_aborted = 1;
    assert(!kh_has_window(&window));
    window.trigger_aborted = 0;
    window.receive_order_margin_us = 299;
    assert(!kh_has_window(&window));
    window.receive_order_margin_us = 300;
    window.pre_release_used = 0x25ff;
    assert(!kh_has_window(&window));

    /* retryWave streak loop. */
    KhStreakState streak = {0, 0};
    KhPositiveRow unselected = window;
    unselected.pre_release_used = 0x2600;
    assert(kh_retry_wave_step(&unselected, "extent-present", &streak, 2, 2) == KH_WAVE_CONTINUE);
    assert(kh_retry_wave_step(&unselected, "extent-present", &streak, 2, 2) == KH_WAVE_STOP_EXTENT);

    KhStreakState streak2 = {0, 0};
    KhPositiveRow unchanged = window;
    unchanged.pre_release_used = 0x2600;
    unchanged.canary_type_present = 1;
    unchanged.canary_type = 1;
    assert(kh_retry_wave_step(&unchanged, "positive", &streak2, 2, 2) == KH_WAVE_CONTINUE);
    assert(kh_retry_wave_step(&unchanged, "positive", &streak2, 2, 2) == KH_WAVE_STOP_CANARY);

    KhPositiveRow qualified = window;
    qualified.pre_release_used = 0x2600;
    assert(kh_retry_wave_step(&qualified, "positive", &streak2, 2, 2) == KH_WAVE_RETURN);
    KhPositiveRow no_window = qualified;
    no_window.restored = 0;
    assert(kh_retry_wave_step(&no_window, "positive", &streak2, 2, 2) == KH_WAVE_CONTINUE);

    puts("test_positive: ok");
    return 0;
}
