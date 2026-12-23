#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "gap_probe.h"

static const char *CANARY_PATHS[] = {"canary"};

static KhGapWaveRow row(const char *profile) {
    KhGapWaveRow r;
    memset(&r, 0, sizeof(r));
    r.profile = profile;
    r.positive.restored = 1;
    r.positive.all_pending = 1;
    r.positive.receive_order_margin_us = 400;
    r.positive.pre_release_used = 0x3000;
    r.positive.canary_result = 0;
    r.positive.canary_type_present = 1;
    r.positive.canary_type = 1;
    r.pin_result = 0;
    r.ordinary_gap_result = 0;
    r.tail_result = 0x320002;
    r.guard_result = 0x202;
    r.filler_result = 0x202;
    r.trigger_result = 0x2eec02;
    r.disk_healthy = 1;
    r.workers_joined = 1;
    r.group_closed = 1;
    return r;
}

static KhGapWaveExpect expect_basic(void) {
    KhGapWaveExpect e;
    memset(&e, 0, sizeof(e));
    e.abort_control_result = 0x2eea02;
    return e;
}

static void test_verify(void) {
    KhGapWaveExpect e = expect_basic();
    KhGapWaveRow r = row("extent-present");
    r.positive.selected_marker = 1;
    assert(kh_gap_wave_verify(&r, &e) == 0);
    r.pin_result = 1;
    assert(kh_gap_wave_verify(&r, &e) & KH_GAP_PIN);
    r.pin_result = 0;
    r.tail_result = 0x202;
    assert(kh_gap_wave_verify(&r, &e) & KH_GAP_TAIL);
    r.tail_result = 0x320002;
    r.guard_result = 0;
    assert(kh_gap_wave_verify(&r, &e) & KH_GAP_GUARD);
    r.guard_result = 0x202;
    r.filler_result = 0x2eea02;
    assert(kh_gap_wave_verify(&r, &e) & KH_GAP_FILLER);
    e.is_positive = 1;
    assert(kh_gap_wave_verify(&r, &e) == 0); /* positive waves may see 6005 */
    e.is_positive = 0;
    r.filler_result = 0x202;

    /* Control waves must not change the canary. */
    r.positive.canary_result = 0x1234;
    assert(kh_gap_wave_verify(&r, &e) & KH_GAP_CANARY);
    r.positive.canary_result = 0;
    r.positive.canary_type = 0;
    assert(kh_gap_wave_verify(&r, &e) & KH_GAP_CANARY);
    r.positive.canary_type = 1;

    /* Abort controls compare against the empty-path result. */
    r.positive.trigger_aborted = 1;
    r.trigger_result = 0x2eec02;
    assert(kh_gap_wave_verify(&r, &e) & KH_GAP_TRIGGER);
    r.trigger_result = 0x2eea02;
    assert(kh_gap_wave_verify(&r, &e) == 0);
    r.positive.trigger_aborted = 0;

    /* Binary and backslash controls. */
    r.profile = "binary-control";
    r.trigger_result = 0x2eea02;
    assert(kh_gap_wave_verify(&r, &e) == 0);
    r.trigger_result = 0x1;
    assert(kh_gap_wave_verify(&r, &e) & KH_GAP_BINARY);
    r.profile = "negative";
    r.trigger_result = 0x2eea02;
    assert(kh_gap_wave_verify(&r, &e) & KH_GAP_BACKSLASH);
    r.trigger_result = 0x2eec02;
    assert(kh_gap_wave_verify(&r, &e) == 0);

    r.disk_healthy = 0;
    assert(kh_gap_wave_verify(&r, &e) & KH_GAP_DISK);
    r.disk_healthy = 1;
    r.workers_joined = 0;
    assert(kh_gap_wave_verify(&r, &e) & KH_GAP_RESTORED);
    r.workers_joined = 1;
    r.pinning_created = 1;
    assert(kh_gap_wave_verify(&r, &e) & KH_GAP_PIN_OVERLAP);
    r.pinning_overlapped = 1;
    assert(kh_gap_wave_verify(&r, &e) == 0);
    assert(strcmp(kh_gap_reason_name(KH_GAP_PIN), "pinning-request") == 0);
}

static void test_happy_path(void) {
    KhGapProbe probe;
    kh_gap_init(&probe);
    probe.abort_control_result = 0x2eea02;
    int rb = 0;
    assert(strcmp(kh_gap_wave(&probe, NULL, &rb), "abort-control") == 0 && rb == 0);

    KhGapWaveRow r = row("abort-control");
    r.positive.trigger_aborted = 1;
    r.trigger_result = 0x2eea02;
    r.native_completed = 1;
    assert(strcmp(kh_gap_wave(&probe, &r, &rb), "abort-hole-control") == 0);

    r = row("abort-hole-control");
    r.positive.trigger_aborted = 1;
    r.trigger_result = 0x2eea02;
    r.native_early_hole = 1;
    r.native_minimum_spacing = 1;
    assert(strcmp(kh_gap_wave(&probe, &r, &rb), "extent-absent") == 0);

    r = row("extent-absent");
    assert(strcmp(kh_gap_wave(&probe, &r, &rb), "extent-present") == 0);

    r = row("extent-present");
    r.positive.selected_marker = 1;
    assert(strcmp(kh_gap_wave(&probe, &r, &rb), "negative") == 0);

    r = row("negative");
    assert(strcmp(kh_gap_wave(&probe, &r, &rb), "positive") == 0 && rb == 1);

    r = row("positive");
    r.positive.canary_type = 0;
    r.positive.changed_paths = CANARY_PATHS;
    r.positive.changed_path_count = 1;
    assert(strcmp(kh_gap_wave(&probe, &r, &rb), "extent-present") == 0);
    assert(probe.marker_selected == 1);

    r = row("extent-present");
    r.positive.selected_marker = 1;
    assert(strcmp(kh_gap_wave(&probe, &r, &rb), "positive") == 0);

    r = row("positive");
    r.positive.canary_type = 0;
    r.positive.changed_paths = CANARY_PATHS;
    r.positive.changed_path_count = 1;
    assert(strcmp(kh_gap_wave(&probe, &r, &rb), "extent-present") == 0);
    assert(probe.marker_reproduced == 1);

    r = row("extent-present");
    r.positive.selected_marker = 1;
    assert(strcmp(kh_gap_wave(&probe, &r, &rb), "cache") == 0);
    assert(kh_gap_cache_qualified(&probe, 1, 1) == 0);
    assert(probe.phase == KH_GAP_PHASE_COMPLETE && probe.done);
}

static void test_pin_retry(void) {
    KhGapProbe probe;
    kh_gap_init(&probe);
    probe.abort_control_result = 0x2eea02;
    int rb = 0;
    assert(strcmp(kh_gap_wave(&probe, NULL, &rb), "abort-control") == 0);

    KhGapWaveRow r = row("abort-control");
    r.positive.trigger_aborted = 1;
    r.trigger_result = 0x2eea02;
    r.positive.changed_paths = CANARY_PATHS;
    r.native_completed = 1;
    r.pinning_created = 1;
    r.pinning_overlapped = 0;
    r.new_persistent_bytes = 13616;
    assert(kh_gap_pinning_releasable(&r) == 1);
    assert(kh_gap_pinning_retryable(&r) == 1);
    assert(strcmp(kh_gap_wave(&probe, &r, &rb), "abort-control") == 0);
    assert(probe.release_pin == 1 && probe.pin_attempts == 1);
    assert(kh_gap_pin_released(&probe) == 0 && probe.release_pin == 0);
    assert(kh_gap_pin_released(&probe) != 0);

    /* A second miss still retries, the third stops the run. */
    assert(strcmp(kh_gap_wave(&probe, &r, &rb), "abort-control") == 0);
    assert(probe.pin_attempts == 2);
    assert(kh_gap_pin_released(&probe) == 0);
    assert(kh_gap_wave(&probe, &r, &rb) == NULL);
    assert(probe.failed);

    /* Release accounting must be exactly the pinning allocation. */
    assert(kh_gap_pin_release_check(0x10000, 0x10000 + 13616) == 0);
    assert(kh_gap_pin_release_check(0x10000, 0x10000 + 13600) != 0);
    assert(kh_gap_pin_release_check(0x10000, 0x10000) != 0);
    assert(kh_gap_pin_release_check(0x10000, 0x9000) != 0);
}

static void test_field_copy(void) {
    KhFieldCopy copy;
    kh_field_copy_init(&copy, 2);
    KhGapWaveRow r = row("cache-x");
    assert(kh_field_copy_wave(&copy, &r) == KH_FIELD_CONTINUE);
    assert(kh_field_copy_wave(&copy, &r) == KH_FIELD_CONFIRMED);
    kh_field_copy_init(&copy, 2);
    r.positive.pre_release_used = 0x100; /* not enough cache held */
    assert(kh_field_copy_wave(&copy, &r) == KH_FIELD_CONTINUE);
    r.positive.pre_release_used = 0x3000;
    r.positive.changed_path_count = 1;
    assert(kh_field_copy_wave(&copy, &r) == KH_FIELD_CONTINUE);
    assert(copy.misses == 1);

    /* Forty rejected waves end the batch; three batches end the run. */
    kh_field_copy_init(&copy, 2);
    r.positive.changed_path_count = 1;
    int last = KH_FIELD_CONTINUE;
    for (int i = 0; i < 40; i++) last = kh_field_copy_wave(&copy, &r);
    assert(last == KH_FIELD_NEXT_BATCH && copy.batch == 1);
    for (int i = 0; i < 40; i++) last = kh_field_copy_wave(&copy, &r);
    assert(last == KH_FIELD_NEXT_BATCH && copy.batch == 2);
    for (int i = 0; i < 40; i++) last = kh_field_copy_wave(&copy, &r);
    assert(last == KH_FIELD_FAILED);
}

static void test_alias_and_range(void) {
    uint8_t prime[4] = {1, 2, 3, 4}, ordinary[4] = {9, 9, 9, 9}, other[4] = {5, 5, 5, 5};
    assert(kh_alias_classify(prime, 4, prime, 4, ordinary, 4) == KH_ALIAS_SELECTED);
    assert(kh_alias_classify(ordinary, 4, prime, 4, ordinary, 4) == KH_ALIAS_NORMAL);
    assert(kh_alias_classify(other, 4, prime, 4, ordinary, 4) == KH_ALIAS_MISS);
    assert(kh_alias_classify(NULL, 0, prime, 4, ordinary, 4) == KH_ALIAS_MISS);
    assert(kh_alias_retry(KH_ALIAS_NORMAL) == 1);
    assert(kh_alias_retry(KH_ALIAS_SELECTED) == 0);
    assert(kh_alias_retry(KH_ALIAS_MISS) == 0);
    assert(kh_gap_alias_attempt_limit(3, 4) == 0);
    assert(kh_gap_alias_attempt_limit(4, 4) != 0);

    uint8_t control[0x8000], bytes[0x8000];
    memset(control, 0x11, sizeof(control));
    memcpy(bytes, control, sizeof(bytes));
    assert(kh_range_prefix_matches(bytes, sizeof(bytes), control, sizeof(control)) == 1);
    assert(kh_range_first_difference(bytes, sizeof(bytes), control, sizeof(control)) == -1);
    assert(kh_range_overread_ok(1, -1) == 0);
    bytes[0x5000] ^= 1;
    assert(kh_range_first_difference(bytes, sizeof(bytes), control, sizeof(control)) == 0x5000);
    assert(kh_range_overread_ok(1, 0x5000) == 1);
    bytes[0x10] ^= 1;
    assert(kh_range_prefix_matches(bytes, sizeof(bytes), control, sizeof(control)) == 0);
    assert(kh_fragmentation_skipped(0, 0, 0) == 0);
    assert(kh_fragmentation_skipped(1, 0, 0) == 1);
    int64_t delta[6] = {0, 0, 0, 0, 0, 0};
    assert(kh_neighbor_delta_ok(delta, 6) == 1);
    delta[5] = -8;
    assert(kh_neighbor_delta_ok(delta, 6) == 0);
    assert(kh_neighbor_delta_ok(delta, 5) == 0);
}

static void test_address_window(void) {
    enum { LEN = 0x4000 };
    static uint8_t original[LEN], changed[LEN], restored[LEN];
    for (int i = 0; i < LEN; i++) original[i] = (uint8_t)(i * 7 + 3);
    static const uint8_t marker[16] = {0x46, 0x53, 0x2d, 0x52, 0x57, 0x2d, 0x32, 0x36,
                                      0x00, 0xff, 0x11, 0x22, 0x33, 0x44, 0xaa, 0x55};
    memcpy(changed, original, LEN);
    memcpy(changed + KH_GAP_WRITE_OFFSET, marker, sizeof(marker));
    memcpy(restored, original, LEN);
    uint8_t ordinary[LEN];
    memset(ordinary, 0x99, sizeof(ordinary));

    assert(kh_address_read_verify(original, original, LEN, 0, 0, ordinary) == 1);
    assert(kh_address_read_verify(original, original, LEN, 0, 0, original) == 0);
    assert(kh_address_read_verify(original, changed, LEN, 0, 0, ordinary) == 0);
    assert(kh_address_read_verify(original, original, LEN, 1, 0, ordinary) == 0);

    assert(kh_address_write_reasons(original, changed, LEN, KH_GAP_WRITE_OFFSET, marker,
                                    sizeof(marker), 0) == 0);
    assert(kh_address_write_reasons(original, changed, LEN, KH_GAP_WRITE_OFFSET, marker,
                                    sizeof(marker), 0x1234) != 0);
    changed[0x100] ^= 1;
    assert(kh_address_write_reasons(original, changed, LEN, KH_GAP_WRITE_OFFSET, marker,
                                    sizeof(marker), 0) != 0);
    changed[0x100] ^= 1;
    assert(kh_address_write_reasons(original, original, LEN, KH_GAP_WRITE_OFFSET, marker,
                                    sizeof(marker), 0) != 0); /* marker unchanged */
    assert(kh_address_write_reasons(original, changed, LEN, LEN - 4, marker, sizeof(marker),
                                    0) != 0); /* marker does not fit */

    assert(kh_address_restore_reasons(original, restored, LEN, 0) == 0);
    assert(kh_address_restore_reasons(original, restored, LEN, 1) != 0);
    restored[5] ^= 1;
    assert(kh_address_restore_reasons(original, restored, LEN, 0) != 0);

    /* The saved address proof runs through kh_verify_proof(), as upstream's
       verifyProof() does before the memory controller starts. */
    static uint8_t p_original[LEN], p_repeated[LEN], p_ordinary[LEN];
    static uint8_t p_changed[LEN], p_restored[LEN];
    memset(p_original, 0x11, LEN);
    memset(p_repeated, 0x11, LEN);
    memset(p_ordinary, 0x22, LEN);
    memcpy(p_changed, p_original, LEN);
    memcpy(p_restored, p_original, LEN);
    KhProofData proof;
    memset(&proof, 0, sizeof(proof));
    proof.target = 0x400000000ULL;
    proof.write_address = 0x400000100ULL;
    proof.write_marker = "00112233445566778899aabbccddeeff";
    proof.block_size = 0x4000;
    proof.original = p_original;
    proof.repeated = p_repeated;
    proof.ordinary = p_ordinary;
    proof.changed = p_changed;
    proof.restored = p_restored;
    uint8_t p_marker[16];
    for (int i = 0; i < 16; i++) sscanf(proof.write_marker + i * 2, "%2hhx", &p_marker[i]);
    memcpy(p_changed + 0x100, p_marker, sizeof(p_marker));
    KhGapProbe probe;
    kh_gap_init(&probe);
    assert(kh_gap_address_proof(&probe, 1, 0, 0, &proof) == 0 && probe.address_completed);
    proof.write_result = 1;
    assert(kh_gap_address_proof(&probe, 1, 0, 0, &proof) != 0 && !probe.address_completed);
    assert(kh_gap_address_proof(&probe, 1, 0, 0, NULL) != 0);
}

static void test_failure_paths(void) {
    KhGapProbe probe;
    kh_gap_init(&probe);
    probe.abort_control_result = 0x2eea02;
    int rb = 0;
    assert(strcmp(kh_gap_wave(&probe, NULL, &rb), "abort-control") == 0);
    KhGapWaveRow r = row("abort-control");
    r.positive.trigger_aborted = 1;
    r.trigger_result = 0x2eea02;
    r.native_completed = 1;
    r.positive.canary_result = 0x55;
    assert(kh_gap_wave(&probe, &r, &rb) == NULL);
    assert(probe.failed);

    /* A negative control without a window skips the rest, never guesses. */
    kh_gap_init(&probe);
    probe.abort_control_result = 0x2eea02;
    probe.phase = KH_GAP_PHASE_NEGATIVE;
    r = row("negative");
    r.positive.all_pending = 0;
    assert(strcmp(kh_gap_wave(&probe, &r, &rb), "negative") == 0); /* bounded retry */
    probe.wave_attempts = KH_GAP_WAVE_ATTEMPTS - 1;
    assert(kh_gap_wave(&probe, &r, &rb) == NULL);
    assert(probe.skipped && !probe.failed);

    /* Address completion requires every proof. */
    kh_gap_init(&probe);
    assert(kh_gap_address_done(&probe, 1, 0, 0, 0) == 0 && probe.address_completed);
    assert(kh_gap_address_done(&probe, 1, 1, 0, 0) != 0 && !probe.address_completed);
}

int main(void) {
    test_verify();
    test_happy_path();
    test_pin_retry();
    test_field_copy();
    test_alias_and_range();
    test_address_window();
    test_failure_paths();
    puts("test_gap_probe: ok");
    return 0;
}
