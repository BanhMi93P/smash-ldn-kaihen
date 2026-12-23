#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "supervisor.h"

static KhAcquisitionReport good_report(void) {
    KhAcquisitionReport r;
    memset(&r, 0, sizeof(r));
    r.exit_code = 1;
    r.exit_signal_null = 1;
    r.session = "s1";
    r.error = "Error: Candidate allocation cost differs\n(extra)";
    r.cache_alias_allocation_bytes = 13632;
    r.cleaned_up = 1;
    r.finished = 1;
    r.control_mode = "closed";
    r.control_active = 0;
    r.retained_released = 1;
    r.retained_base = 0;
    r.retained_workers = 13;
    r.retained_workers_joined = 13;
    r.case_count = 2;
    r.case_restored = 2;
    r.case_disk_healthy = 2;
    return r;
}

static void fill(uint8_t *block, uint8_t value) { memset(block, value, 0x4000); }

int main(void) {
    KhAcquisitionReport r = good_report();
    assert(kh_qualify_clean_retry(&r, "s1") == 0);

    struct { uint32_t bit; } reasons[] = {{KH_RETRY_PROBE_EXIT}, {KH_RETRY_SESSION}, {KH_RETRY_ERROR},
        {KH_RETRY_ALLOCATION}, {KH_RETRY_PRE_CACHE}, {KH_RETRY_FINISHED}, {KH_RETRY_CONTROL},
        {KH_RETRY_OWNED}, {KH_RETRY_WORKERS}, {KH_RETRY_WAVE}};
    for (unsigned i = 0; i < sizeof(reasons) / sizeof(reasons[0]); i++) {
        KhAcquisitionReport bad = good_report();
        switch (reasons[i].bit) {
        case KH_RETRY_PROBE_EXIT: bad.exit_code = 0; break;
        case KH_RETRY_SESSION: bad.session = "s2"; break;
        case KH_RETRY_ERROR: bad.error = "Error: something else"; break;
        case KH_RETRY_ALLOCATION: bad.cache_alias_allocation_bytes = 1; break;
        case KH_RETRY_PRE_CACHE: bad.cache_range_present = 1; break;
        case KH_RETRY_FINISHED: bad.cleaned_up = 0; break;
        case KH_RETRY_CONTROL: bad.control_active = 1; break;
        case KH_RETRY_OWNED: bad.retained_handles = 1; break;
        case KH_RETRY_WORKERS: bad.retained_workers_joined = 12; break;
        case KH_RETRY_WAVE: bad.case_restored = 1; break;
        }
        assert(kh_qualify_clean_retry(&bad, "s1") & reasons[i].bit);
    }
    assert(kh_qualify_clean_retry(&r, NULL) == 0); /* session not checked when NULL */

    /* Native address proof: every independent check must agree. */
    static uint8_t original[0x4000], repeated[0x4000], ordinary[0x4000];
    static uint8_t changed[0x4000], restored[0x4000];
    fill(original, 0x11);
    fill(repeated, 0x11);
    fill(ordinary, 0x22);
    memcpy(changed, original, sizeof(changed));
    memcpy(restored, original, sizeof(restored));
    KhProofData proof;
    memset(&proof, 0, sizeof(proof));
    proof.target = 0x400000000ULL;
    proof.write_address = 0x400000100ULL;
    proof.write_marker = "00112233445566778899aabbccddeeff";
    proof.block_size = 0x4000;
    proof.original = original;
    proof.repeated = repeated;
    proof.ordinary = ordinary;
    proof.changed = changed;
    proof.restored = restored;

    assert(kh_verify_proof(&proof) & KH_PROOF_WRITE_MISMATCH);
    uint8_t marker[16];
    for (int i = 0; i < 16; i++) sscanf(proof.write_marker + i * 2, "%2hhx", &marker[i]);
    memcpy(changed + 0x100, marker, sizeof(marker));
    assert(kh_verify_proof(&proof) == 0);

    KhProofData bad_proof = proof;
    bad_proof.target = 0x1234; /* not 0x4000 aligned and below 4 GiB */
    assert(kh_verify_proof(&bad_proof) & KH_PROOF_ADDRESS);
    bad_proof = proof;
    bad_proof.write_result = 1;
    assert(kh_verify_proof(&bad_proof) & KH_PROOF_WRITE);
    bad_proof = proof;
    bad_proof.read_result[1] = 1;
    assert(kh_verify_proof(&bad_proof) & KH_PROOF_READS);
    bad_proof = proof;
    bad_proof.repeated = ordinary;
    assert(kh_verify_proof(&bad_proof) & KH_PROOF_READS_DIFFER);
    bad_proof = proof;
    bad_proof.ordinary = original;
    assert(kh_verify_proof(&bad_proof) & KH_PROOF_ORDINARY);
    bad_proof = proof;
    bad_proof.write_marker = "zz";
    assert(kh_verify_proof(&bad_proof) & KH_PROOF_MARKER);
    bad_proof = proof;
    bad_proof.write_address = 0x4000; /* outside the block */
    assert(kh_verify_proof(&bad_proof) & KH_PROOF_OFFSET);
    bad_proof = proof;
    bad_proof.restored = changed;
    assert(kh_verify_proof(&bad_proof) & KH_PROOF_RESTORE_MISMATCH);
    bad_proof = proof;
    bad_proof.changed = restored; /* marker not applied */
    assert(kh_verify_proof(&bad_proof) & KH_PROOF_WRITE_MISMATCH);
    bad_proof = proof;
    bad_proof.block_size = 0x2000;
    assert(kh_verify_proof(&bad_proof) & KH_PROOF_BLOCK_SIZE);

    /* A marker that does not change memory is a failure, even if everything
       else is consistent: plant it in the original first. */
    memcpy(original + 0x100, marker, sizeof(marker));
    memcpy(repeated + 0x100, marker, sizeof(marker));
    memcpy(restored + 0x100, marker, sizeof(marker));
    memcpy(changed + 0x100, marker, sizeof(marker));
    assert(kh_verify_proof(&proof) & KH_PROOF_MARKER_UNCHANGED);

    puts("test_supervisor: ok");
    return 0;
}
