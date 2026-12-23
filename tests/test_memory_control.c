#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "memory_control.h"

/* The same qualified geometry as the cache-plan vectors. */
static const uint64_t TARGET = 0x400000000ULL;
static const uint64_t STORAGE = 0x191906b0ULL;
static const uint32_t CYCLE = 0x28000;

static void make_control(KhMemoryControl *control, KhCachePlan *plan) {
    assert(kh_signed_cache_plan(plan, TARGET, STORAGE, CYCLE) == 0);
    kh_memory_control_init(control, plan);
    assert(kh_ranges_add(&control->known, TARGET, 0x8000) == 0);
}

int main(void) {
    KhMemoryControl control;
    KhCachePlan plan;
    make_control(&control, &plan);

    /* The active plan covers its own target at offset readOffset (0 here). */
    uint64_t offset = 0xdead;
    assert(kh_memory_select(&control, TARGET, 0x1000, &offset, NULL) == 0);
    assert(offset == plan.read_offset);

    /* An address outside the mapping needs a new header, which is refused
       unless retargeting was requested. */
    uint64_t away = TARGET + 0x30000000ULL;
    assert(kh_memory_select(&control, away, 0x1000, &offset, NULL) == -1);
    assert(kh_memory_begin(&control, 1, 0) == 0);
    KhCachePlan next;
    assert(kh_memory_select(&control, away, 0x1000, &offset, &next) == 1);
    assert(next.target == away);
    assert(kh_memory_control_retarget(&control, &next) == 0);
    assert(kh_memory_select(&control, away, 0x1000, &offset, NULL) == 0);
    assert(offset == next.read_offset);

    /* Forced retargeting also requires the ordinary permission. */
    assert(kh_memory_begin(&control, 0, 1) == -1);
    assert(kh_memory_begin(&control, 1, 1) == 0);
    assert(kh_memory_select(&control, away, 0x1000, &offset, &next) == 1);
    assert(kh_memory_control_retarget(&control, &next) == 0);
    assert(control.force_retarget == 0);

    /* Out-of-width addresses are never planned. */
    assert(kh_memory_select(&control, 0x100, 0x10, &offset, NULL) == -1);
    assert(kh_memory_select(&control, (1ULL << 39) - 1, 2, &offset, NULL) == -1);

    /* Writes: 64 KiB cap and the aligned-large-write guard. */
    make_control(&control, &plan);
    assert(kh_memory_write_check(&control, TARGET, 0x8000, &offset, NULL) == -1);
    assert(kh_memory_write_check(&control, TARGET, 0x7fff, &offset, NULL) == 0);
    assert(kh_memory_write_check(&control, TARGET, KH_MEMORY_WRITE_MAX + 1, &offset, NULL) == -1);
    assert(kh_memory_write_check(&control, TARGET, 0, &offset, NULL) == -1);

    /* Reads are bounded but do not have to hit the active plan here. */
    assert(kh_memory_read_check(&control, TARGET, 0x1000) == 0);
    assert(kh_memory_read_check(&control, TARGET, 0) == -1);
    assert(kh_memory_read_check(&control, TARGET, KH_MEMORY_READ_MAX + 1) == -1);

    /* A real copy is required: exact length and not all poison. */
    uint8_t bytes[16];
    memset(bytes, 0xa5, sizeof(bytes));
    assert(kh_memory_read_verify(bytes, 16, 16, 0, 0xa5) == 3);
    bytes[0] = 0x11;
    assert(kh_memory_read_verify(bytes, 16, 16, 0, 0xa5) == 0);
    assert(kh_memory_read_verify(bytes, 16, 15, 0, 0xa5) == 2);
    assert(kh_memory_read_verify(bytes, 16, 16, 0x1234, 0xa5) == 1);

    /* Signed-header qualification: aligned, known, distinct control. */
    uint8_t before[KH_SIGNED_BLOCK], ordinary[KH_SIGNED_BLOCK], first[KH_SIGNED_BLOCK];
    uint8_t second[KH_SIGNED_BLOCK], changed[KH_SIGNED_BLOCK], restored[KH_SIGNED_BLOCK];
    memset(before, 0x42, sizeof(before));
    memset(ordinary, 0x43, sizeof(ordinary));
    KhSignedHeaderInput header = {TARGET, KH_SIGNED_BLOCK, 0x600, 0x700, 1, 0,
                                  ordinary, before};
    assert(kh_signed_header_check(&control, &header, &next) == 0);
    header.address = TARGET + 0x10; /* unaligned */
    assert(kh_signed_header_check(&control, &header, &next) & KH_SIGNED_ADDRESS);
    header.address = TARGET + 0x8000; /* outside the known range */
    assert(kh_signed_header_check(&control, &header, &next) & KH_SIGNED_KNOWN_RANGE);
    header.address = TARGET;
    header.control_handle = 0x700; /* the candidate is not a control */
    assert(kh_signed_header_check(&control, &header, &next) & KH_SIGNED_CONTROL);
    header.control_handle = 0x600;
    header.control_owned = 0;
    assert(kh_signed_header_check(&control, &header, &next) & KH_SIGNED_CONTROL);
    header.control_owned = 1;
    header.ordinary_result = 1;
    assert(kh_signed_header_check(&control, &header, &next) & KH_SIGNED_ORDINARY);
    header.ordinary_result = 0;
    header.ordinary = before;
    assert(kh_signed_header_check(&control, &header, &next) & KH_SIGNED_INDISTINCT);

    memcpy(first, before, sizeof(first));
    memcpy(second, before, sizeof(second));
    memcpy(changed, before, sizeof(changed));
    static const uint8_t marker[16] = {0x53, 0x49, 0x47, 0x4e, 0x45, 0x44, 0x2d, 0x52,
                                      0x57, 0x00, 0xff, 0xcc, 0x11, 0x22, 0xaa, 0x66};
    memcpy(changed + KH_SIGNED_MARKER_OFFSET, marker, sizeof(marker));
    memcpy(restored, before, sizeof(restored));
    assert(kh_signed_header_verify(before, first, second, 0, 0, changed, restored,
                                   KH_SIGNED_BLOCK) == 0);
    assert(kh_signed_header_verify(before, first, second, 1, 0, changed, restored,
                                   KH_SIGNED_BLOCK) & KH_SIGNED_READ_RESULTS);
    first[7] ^= 1;
    assert(kh_signed_header_verify(before, first, second, 0, 0, changed, restored,
                                   KH_SIGNED_BLOCK) & KH_SIGNED_READS_DIFFER);
    first[7] ^= 1;
    changed[0] ^= 1;
    assert(kh_signed_header_verify(before, first, second, 0, 0, changed, restored,
                                   KH_SIGNED_BLOCK) & KH_SIGNED_WRITE_MISMATCH);
    restored[9] ^= 1;
    assert(kh_signed_header_verify(before, first, second, 0, 0, changed, restored,
                                   KH_SIGNED_BLOCK) & KH_SIGNED_RESTORE_MISMATCH);

    /* Single-bucket qualification needs the original period, known bytes and
       a formerly different bucket. */
    KhMemoryControl single;
    KhCachePlan single_plan;
    make_control(&single, &single_plan);
    uint8_t expected[16], ordinary16[16], got1[16], got2[16];
    for (int i = 0; i < 16; i++) expected[i] = (uint8_t)i;
    memset(ordinary16, 0xee, sizeof(ordinary16));
    static const char expected_hex[] = "000102030405060708090a0b0c0d0e0f";
    KhSingleBucketInput bucket = {TARGET + 0x4000, expected_hex, 16, 0x600, 0x700, 1,
                                  ordinary16, 16};
    uint64_t bucket_offset = 0;
    assert(kh_single_bucket_check(&single, &bucket, &bucket_offset) == 0);
    assert(bucket_offset == single_plan.read_offset + 0x4000);
    memcpy(got1, expected, 16);
    memcpy(got2, expected, 16);
    assert(kh_single_bucket_verify(&single, expected, 16, 0, got1, 0, got2) == 0);
    got2[3] ^= 1;
    assert(kh_single_bucket_verify(&single, expected, 16, 0, got1, 0, got2) != 0);

    single.cycle = 0x500000;
    assert(kh_single_bucket_check(&single, &bucket, &bucket_offset) & KH_BUCKET_CYCLE);
    single.cycle = CYCLE;
    bucket.expected_hex = "zz";
    assert(kh_single_bucket_check(&single, &bucket, &bucket_offset) & KH_BUCKET_EXPECTED);
    bucket.expected_hex = expected_hex;
    bucket.address = TARGET + 0x8000; /* outside the known range */
    assert(kh_single_bucket_check(&single, &bucket, &bucket_offset) & KH_BUCKET_KNOWN_RANGE);
    bucket.address = TARGET + 0x28000; /* same bucket again */
    assert(kh_single_bucket_check(&single, &bucket, &bucket_offset) & KH_BUCKET_OFFSET);
    bucket.address = TARGET + 0x4000;
    bucket.control_handle = 0x700;
    assert(kh_single_bucket_check(&single, &bucket, &bucket_offset) & KH_BUCKET_CONTROL);
    bucket.control_handle = 0x600;
    memcpy(ordinary16, expected, 16);
    assert(kh_single_bucket_check(&single, &bucket, &bucket_offset) &
           KH_BUCKET_ORDINARY_MATCHES);
    bucket.ordinary = NULL;
    assert(kh_single_bucket_check(&single, &bucket, &bucket_offset) &
           KH_BUCKET_ORDINARY_MISSING);

    /* Command names keep the upstream dispatch shape. */
    KhMemoryCommand command;
    assert(kh_memory_command_parse(&command, "qualify-signed-header") == 0 &&
           command == KH_MEM_CMD_QUALIFY_SIGNED_HEADER);
    assert(kh_memory_command_parse(&command, "root-native-ipc") == 0 &&
           command == KH_MEM_CMD_ROOT);
    assert(kh_memory_command_parse(&command, "bogus") == 0 &&
           command == KH_MEM_CMD_UNKNOWN);

    puts("test_memory_control: ok");
    return 0;
}
