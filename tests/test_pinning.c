#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "pinning.h"

static KhPinRow good(void) {
    KhPinRow row;
    memset(&row, 0, sizeof(row));
    row.profile = "abort-control";
    row.pinning_created = 1;
    row.restored = 1;
    row.new_persistent_bytes = 13616;
    row.trigger_aborted = 1;
    row.native_guard_completed = 1;
    row.changed_paths = "";
    row.changed_path_count = 0;
    row.canary_result = 0;
    row.canary_type = 1;
    row.pinning_overlapped = 0;
    return row;
}

int main(void) {
    KhPinRow row = good();
    assert(kh_releasable_pinning_control(&row));
    assert(kh_retryable_pinning_miss(&row));

    /* One flipped field at a time must close the window. */
    KhPinRow bad;
    bad = good(); bad.profile = "other"; assert(!kh_releasable_pinning_control(&bad));
    bad = good(); bad.pinning_created = 0; assert(!kh_releasable_pinning_control(&bad));
    bad = good(); bad.restored = 0; assert(!kh_releasable_pinning_control(&bad));
    bad = good(); bad.new_persistent_bytes = 13617; assert(!kh_releasable_pinning_control(&bad));
    bad = good(); bad.trigger_aborted = 0; assert(!kh_releasable_pinning_control(&bad));
    bad = good(); bad.native_guard_completed = 0; assert(!kh_releasable_pinning_control(&bad));
    bad = good(); bad.changed_path_count = 1; assert(!kh_releasable_pinning_control(&bad));
    bad = good(); bad.canary_result = 1; assert(!kh_releasable_pinning_control(&bad));
    bad = good(); bad.canary_type = 0; assert(!kh_releasable_pinning_control(&bad));

    /* Overlap blocks a retry even when release is allowed. */
    KhPinRow overlapping = good();
    overlapping.pinning_overlapped = 1;
    assert(kh_releasable_pinning_control(&overlapping));
    assert(!kh_retryable_pinning_miss(&overlapping));

    puts("test_pinning: ok");
    return 0;
}
