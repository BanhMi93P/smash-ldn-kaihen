#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "assembly_diag.h"

static void normalized(char *out, const uint8_t *payload) {
    uint32_t at = 0;
    int slash = 0;
    for (uint32_t i = 0; i < KH_ASSEMBLY_EXTENT && payload[i]; i++) {
        if (payload[i] == '/') {
            if (slash) continue;
            slash = 1;
        } else {
            slash = 0;
        }
        out[at++] = (char)payload[i];
    }
    out[at] = 0;
}

static void test_paths(void) {
    KhAssemblyDiag diag;
    assert(kh_assembly_diag_init(&diag, 0x1234abcd) == 0);
    assert(strcmp(diag.segments[0], "S0_1234abcd") == 0);
    assert(strcmp(diag.segments[1], "S1_1234abcd") == 0);
    assert(strcmp(diag.segments[2], "S2_1234abcd") == 0);
    assert(strcmp(diag.directories[0], "/khprobe/S0_1234abcd") == 0);
    assert(strcmp(diag.directories[1], "/khprobe/S0_1234abcd/S1_1234abcd") == 0);
    assert(strcmp(diag.directories[2],
                  "/khprobe/S0_1234abcd/S1_1234abcd/S2_1234abcd") == 0);
    assert(strcmp(diag.markers[0],
                  "/khprobe/S0_1234abcd/S1_1234abcd/S2_1234abcd/SPAN_M00") == 0);
    assert(strcmp(diag.markers[27],
                  "/khprobe/S0_1234abcd/S1_1234abcd/S2_1234abcd/SPAN_M27") == 0);
    for (uint32_t i = 0; i < KH_ASSEMBLY_MARKER_COUNT; i++) {
        assert(strlen(diag.markers[i]) < KH_ASSEMBLY_PATH_CAP);
        for (uint32_t j = i + 1; j < KH_ASSEMBLY_MARKER_COUNT; j++)
            assert(strcmp(diag.markers[i], diag.markers[j]) != 0);
    }

    KhAssemblyDiag other;
    assert(kh_assembly_diag_init(&other, 0x1234abce) == 0);
    assert(strcmp(diag.directories[2], other.directories[2]) != 0);
    assert(kh_assembly_diag_init(NULL, 1) == -1);
}

static void check_payload(const KhAssemblyDiag *diag, uint32_t control,
                          const char *expected) {
    static uint8_t payload[KH_ASSEMBLY_EXTENT + 1];
    memset(payload, 0xa5, sizeof(payload));
    assert(kh_assembly_diag_payload(diag, control, payload, sizeof(payload)) == 0);
    for (uint32_t i = 0; i < KH_ASSEMBLY_EXTENT; i++) assert(payload[i] != 0);
    assert(payload[KH_ASSEMBLY_EXTENT] == 0);
    assert(memcmp(payload, "/khprobe/", 9) == 0);
    char path[128];
    normalized(path, payload);
    assert(strcmp(path, expected) == 0);
}

static void test_payloads(void) {
    KhAssemblyDiag diag;
    assert(kh_assembly_diag_init(&diag, 0x1234abcd) == 0);
    check_payload(&diag, KH_ASSEMBLY_CONTROL_CORRECT,
                  "/khprobe/S0_1234abcd/S1_1234abcd/S2_1234abcd/SPAN_M00");
    check_payload(&diag, KH_ASSEMBLY_CONTROL_SCRAMBLED,
                  "/khprobe/X0_1234abcd/X1_1234abcd/X2_1234abcd/SPAN_M01");
    check_payload(&diag, KH_ASSEMBLY_CONTROL_NO_TAIL,
                  "/khprobe/S0_1234abcd/S1_1234abcd/S2_1234abcd/SPAN_M02");
    check_payload(&diag, KH_ASSEMBLY_CONTROL_SHORT,
                  "/khprobe/S0_1234abcd/S1_1234abcd/S2_1234abcd/SPAN_M03");

    static uint8_t payload[KH_ASSEMBLY_EXTENT + 1];
    assert(kh_assembly_diag_payload(&diag, KH_ASSEMBLY_CONTROL_COUNT,
                                    payload, sizeof(payload)) == -1);
    assert(kh_assembly_diag_payload(&diag, 0, payload, KH_ASSEMBLY_EXTENT) == -1);
    assert(kh_assembly_diag_payload(NULL, 0, payload, sizeof(payload)) == -1);

    memset(payload, 0xa5, sizeof(payload));
    uint32_t tail_len = 0;
    assert(kh_assembly_diag_short_payload(&diag, payload, sizeof(payload),
                                          &tail_len) == 0);
    assert(tail_len > 0 && tail_len < KH_ASSEMBLY_PIECE);
    for (uint32_t i = 0; i < KH_ASSEMBLY_PIECE; i++) assert(payload[i] != 0);
    assert(memcmp(payload, "/khprobe/", 9) == 0);
    assert(payload[KH_ASSEMBLY_PIECE] == '/');
    assert(payload[KH_ASSEMBLY_PIECE + tail_len - 1] == 0);
    uint8_t combined[KH_ASSEMBLY_EXTENT + 1];
    memset(combined, 0, sizeof(combined));
    memcpy(combined, payload, KH_ASSEMBLY_PIECE);
    memcpy(combined + KH_ASSEMBLY_PIECE, payload + KH_ASSEMBLY_PIECE, tail_len);
    char path[128];
    normalized(path, combined);
    assert(strcmp(path, diag.markers[KH_ASSEMBLY_CONTROL_SHORT]) == 0);
    assert(kh_assembly_diag_short_payload(&diag, payload, KH_ASSEMBLY_EXTENT,
                                          &tail_len) == -1);
    assert(kh_assembly_diag_short_payload(&diag, payload, sizeof(payload),
                                          NULL) == -1);
    assert(kh_assembly_diag_short_payload(NULL, payload, sizeof(payload),
                                          &tail_len) == -1);
}

static void test_slash_probe(void) {
    uint8_t piece[KH_ASSEMBLY_PIECE];
    memset(piece, 0, sizeof(piece));
    assert(kh_assembly_diag_slash_piece(piece, sizeof(piece)) == 0);
    for (uint32_t i = 0; i < sizeof(piece); i++) assert(piece[i] == '/');
    assert(kh_assembly_diag_slash_piece(piece, sizeof(piece) - 1) == -1);
    assert(kh_assembly_diag_slash_piece(NULL, sizeof(piece)) == -1);

    KhAssemblyDiag diag;
    assert(kh_assembly_diag_init(&diag, 0x1234abcd) == 0);
    memset(piece, 0xa5, sizeof(piece));
    assert(kh_assembly_diag_deposit(&diag, 3, piece, sizeof(piece)) == 0);
    static const char expected[] =
        "/khprobe/S0_1234abcd/S1_1234abcd/S2_1234abcd/SPAN_M03";
    assert(memcmp(piece, expected, sizeof(expected)) == 0);
    for (uint32_t i = sizeof(expected); i < sizeof(piece); i++) assert(piece[i] == 0);
    assert(kh_assembly_diag_deposit(&diag, KH_ASSEMBLY_MARKER_COUNT,
                                    piece, sizeof(piece)) == -1);
    assert(kh_assembly_diag_deposit(&diag, 3, piece, sizeof(piece) - 1) == -1);
}

static void test_outcomes(void) {
    assert(kh_assembly_diag_trigger_class(0, 1, 1, 1) == KH_ASSEMBLY_TRIGGER_SELECTED);
    assert(kh_assembly_diag_trigger_class(0, 0, 1, 1) == KH_ASSEMBLY_TRIGGER_ROOT);
    assert(kh_assembly_diag_trigger_class(0, 0, 1, 0) == KH_ASSEMBLY_TRIGGER_INVALID);
    assert(kh_assembly_diag_trigger_class(0x202, 0, 1, 0) == KH_ASSEMBLY_TRIGGER_NOT_FOUND);
    assert(kh_assembly_diag_trigger_class(0x2eea02, 0, 1, 0) == KH_ASSEMBLY_TRIGGER_ABORT);
    assert(kh_assembly_diag_trigger_class(0x2eec02, 0, 1, 0) == KH_ASSEMBLY_TRIGGER_INVALID);
    assert(kh_assembly_diag_trigger_class(0, 1, 0, 1) == KH_ASSEMBLY_TRIGGER_INVALID);

    assert(kh_assembly_diag_outcome_valid(KH_ASSEMBLY_CONTROL_CORRECT,
                                          KH_ASSEMBLY_TRIGGER_SELECTED));
    assert(kh_assembly_diag_outcome_valid(KH_ASSEMBLY_CONTROL_CORRECT,
                                          KH_ASSEMBLY_TRIGGER_ROOT));
    assert(kh_assembly_diag_outcome_valid(KH_ASSEMBLY_CONTROL_SCRAMBLED,
                                          KH_ASSEMBLY_TRIGGER_NOT_FOUND));
    assert(kh_assembly_diag_outcome_valid(KH_ASSEMBLY_CONTROL_SCRAMBLED,
                                          KH_ASSEMBLY_TRIGGER_ROOT));
    assert(!kh_assembly_diag_outcome_valid(KH_ASSEMBLY_CONTROL_SCRAMBLED,
                                           KH_ASSEMBLY_TRIGGER_SELECTED));
    assert(kh_assembly_diag_outcome_valid(KH_ASSEMBLY_CONTROL_NO_TAIL,
                                          KH_ASSEMBLY_TRIGGER_ROOT));
    assert(kh_assembly_diag_outcome_valid(KH_ASSEMBLY_CONTROL_NO_TAIL,
                                          KH_ASSEMBLY_TRIGGER_NOT_FOUND));
    assert(!kh_assembly_diag_outcome_valid(KH_ASSEMBLY_CONTROL_NO_TAIL,
                                           KH_ASSEMBLY_TRIGGER_SELECTED));
    assert(kh_assembly_diag_outcome_valid(KH_ASSEMBLY_CONTROL_SHORT,
                                          KH_ASSEMBLY_TRIGGER_SELECTED));
    assert(kh_assembly_diag_outcome_valid(KH_ASSEMBLY_CONTROL_SHORT,
                                          KH_ASSEMBLY_TRIGGER_NOT_FOUND));
    assert(!kh_assembly_diag_outcome_valid(KH_ASSEMBLY_CONTROL_SHORT,
                                           KH_ASSEMBLY_TRIGGER_ABORT));
    assert(!kh_assembly_diag_outcome_valid(KH_ASSEMBLY_CONTROL_CORRECT,
                                           KH_ASSEMBLY_TRIGGER_ABORT));

    assert(kh_assembly_diag_safe_continue(KH_ASSEMBLY_CONTROL_CORRECT,
                                          KH_ASSEMBLY_TRIGGER_ABORT, 1, 1, 1));
    assert(kh_assembly_diag_safe_continue(KH_ASSEMBLY_CONTROL_SHORT,
                                          KH_ASSEMBLY_TRIGGER_SELECTED, 1, 1, 1));
    assert(kh_assembly_diag_safe_continue(KH_ASSEMBLY_CONTROL_SHORT,
                                          KH_ASSEMBLY_TRIGGER_NOT_FOUND, 1, 1, 1));
    assert(!kh_assembly_diag_safe_continue(KH_ASSEMBLY_CONTROL_CORRECT,
                                           KH_ASSEMBLY_TRIGGER_INVALID, 1, 1, 1));
    assert(!kh_assembly_diag_safe_continue(KH_ASSEMBLY_CONTROL_SCRAMBLED,
                                           KH_ASSEMBLY_TRIGGER_SELECTED, 1, 1, 1));
    assert(!kh_assembly_diag_safe_continue(KH_ASSEMBLY_CONTROL_NO_TAIL,
                                           KH_ASSEMBLY_TRIGGER_SELECTED, 1, 1, 1));
    assert(kh_assembly_diag_safe_continue(KH_ASSEMBLY_CONTROL_NO_TAIL,
                                          KH_ASSEMBLY_TRIGGER_NOT_FOUND, 1, 1, 1));
    assert(kh_assembly_diag_safe_continue(KH_ASSEMBLY_CONTROL_NO_TAIL,
                                          KH_ASSEMBLY_TRIGGER_ABORT, 1, 1, 1));
    assert(!kh_assembly_diag_safe_continue(KH_ASSEMBLY_CONTROL_CORRECT,
                                           KH_ASSEMBLY_TRIGGER_ROOT, 0, 1, 1));
    assert(!kh_assembly_diag_safe_continue(KH_ASSEMBLY_CONTROL_CORRECT,
                                           KH_ASSEMBLY_TRIGGER_ROOT, 1, 0, 1));
    assert(!kh_assembly_diag_safe_continue(KH_ASSEMBLY_CONTROL_CORRECT,
                                           KH_ASSEMBLY_TRIGGER_ROOT, 1, 1, 0));
    assert(kh_assembly_diag_creation_ok(0));
    assert(!kh_assembly_diag_creation_ok(0x402));
    assert(!kh_assembly_diag_creation_ok(0x202));
}

static void test_pair_classification(void) {
    KhAssemblyPairObservation obs;
    memset(&obs, 0, sizeof(obs));
    obs.observable = 1;
    obs.baseline_ok = 1;
    obs.baseline_root = 1;
    obs.source_ok = 1;
    obs.verdict_ok = 1;
    obs.verdict_root = 1;
    assert(kh_assembly_diag_pair_classify(&obs) == KH_ASSEMBLY_PAIR_ROOT);

    obs.verdict_root = 0;
    obs.verdict_file = 1;
    assert(kh_assembly_diag_pair_classify(&obs) == KH_ASSEMBLY_PAIR_ADJACENT);
    obs.source_ok = 0;
    assert(kh_assembly_diag_pair_classify(&obs) == KH_ASSEMBLY_PAIR_INVALID);
    obs.source_ok = 1;
    obs.baseline_ok = 0;
    assert(kh_assembly_diag_pair_classify(&obs) == KH_ASSEMBLY_PAIR_INVALID);
    obs.baseline_ok = 1;
    obs.verdict_ok = 0;
    assert(kh_assembly_diag_pair_classify(&obs) == KH_ASSEMBLY_PAIR_INVALID);
    obs.verdict_ok = 1;
    obs.baseline_root = 0;
    obs.baseline_stale = 1;
    assert(kh_assembly_diag_pair_classify(&obs) == KH_ASSEMBLY_PAIR_STALE);
    obs.baseline_stale = 0;
    assert(kh_assembly_diag_pair_classify(&obs) == KH_ASSEMBLY_PAIR_INVALID);

    memset(&obs, 0, sizeof(obs));
    obs.baseline_ok = obs.source_ok = obs.verdict_ok = 1;
    assert(kh_assembly_diag_pair_classify(&obs) == KH_ASSEMBLY_PAIR_UNOBSERVABLE);
    obs.verdict_ok = 0;
    assert(kh_assembly_diag_pair_classify(&obs) == KH_ASSEMBLY_PAIR_INVALID);
    assert(kh_assembly_diag_pair_classify(NULL) == KH_ASSEMBLY_PAIR_INVALID);
}

static void test_sequence(void) {
    KhAssemblySequence sequence;
    kh_assembly_diag_sequence_init(&sequence);
    assert(sequence.phase == KH_ASSEMBLY_PHASE_WAVES);
    for (uint32_t control = 0; control < KH_ASSEMBLY_CONTROL_COUNT; control++) {
        assert(sequence.control == control);
        int next = kh_assembly_diag_wave_done(&sequence);
        if (control + 1 < KH_ASSEMBLY_CONTROL_COUNT) {
            assert(next == 0 && sequence.phase == KH_ASSEMBLY_PHASE_WAVES);
        } else {
            assert(next == 1 && sequence.phase == KH_ASSEMBLY_PHASE_PAIRS);
        }
    }
    for (uint32_t pair = 0; pair < KH_ASSEMBLY_PAIR_COUNT; pair++) {
        assert(sequence.pair == pair);
        int next = kh_assembly_diag_pair_done(&sequence);
        if (pair + 1 < KH_ASSEMBLY_PAIR_COUNT) {
            assert(next == 0 && sequence.phase == KH_ASSEMBLY_PHASE_PAIRS);
        } else {
            assert(next == 1 && sequence.phase == KH_ASSEMBLY_PHASE_DONE);
        }
    }
    assert(kh_assembly_diag_wave_done(&sequence) == -1);
    assert(kh_assembly_diag_pair_done(&sequence) == -1);
}

static void test_pairs(void) {
    int seen[2][3][4] = {{{0}}};
    for (uint32_t pair = 0; pair < KH_ASSEMBLY_PAIR_COUNT; pair++) {
        uint32_t source = 99, target = 99;
        assert(kh_assembly_diag_pair(pair, &source, &target) == 0);
        assert(source < 7 && target < 7);
        int source_save = source < 3;
        int target_save = target < 3;
        assert(source_save != target_save);
        uint32_t direction = source_save ? 1u : 0u;
        uint32_t save = source_save ? source : target;
        uint32_t tail = (source_save ? target : source) - 3;
        assert(save < 3 && tail < 4);
        assert(!seen[direction][save][tail]);
        seen[direction][save][tail] = 1;
    }
    for (uint32_t direction = 0; direction < 2; direction++)
        for (uint32_t save = 0; save < 3; save++)
            for (uint32_t tail = 0; tail < 4; tail++)
                assert(seen[direction][save][tail]);

    uint32_t source, target;
    assert(kh_assembly_diag_pair(0, &source, &target) == 0 && source == 3 && target == 0);
    assert(kh_assembly_diag_pair(12, &source, &target) == 0 && source == 0 && target == 3);
    assert(kh_assembly_diag_pair(KH_ASSEMBLY_PAIR_COUNT, &source, &target) == -1);
    assert(kh_assembly_diag_pair(0, NULL, &target) == -1);
}

int main(void) {
    test_paths();
    test_payloads();
    test_slash_probe();
    test_outcomes();
    test_pair_classification();
    test_sequence();
    test_pairs();
    puts("test_assembly_diag: ok");
    return 0;
}
