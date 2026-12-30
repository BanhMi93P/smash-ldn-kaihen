#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "probe.h"

static void fill_slots(uint8_t slots[KH_ALIAS_READBACK_SLOTS][16],
                       uint8_t ok[KH_ALIAS_READBACK_SLOTS],
                       uint8_t baselines[KH_ALIAS_READBACK_SLOTS][16],
                       uint8_t baseline_ok[KH_ALIAS_READBACK_SLOTS]) {
    memset(slots, 0, KH_ALIAS_READBACK_SLOTS * 16);
    memset(baselines, 0, KH_ALIAS_READBACK_SLOTS * 16);
    for (uint32_t i = 0; i < KH_ALIAS_READBACK_SLOTS; i++) {
        ok[i] = 1;
        baseline_ok[i] = i > 0 ? 1 : 0;
        memset(slots[i], (int)(0x30 + i), 16);
        if (i > 0) memset(baselines[i], (int)(0x30 + i), 16);
    }
}

int main(void) {
    /* Canary reply classification: clean, flipped, and read failures. */
    assert(kh_canary_classify_reply(0, 1) == KH_CANARY_REPLY_CLEAN);
    assert(kh_canary_classify_reply(0, 0) == KH_CANARY_REPLY_FLIPPED);
    assert(kh_canary_classify_reply(0x202, 0) == KH_CANARY_REPLY_INVALID);
    assert(kh_canary_classify_reply(0, 7) == KH_CANARY_REPLY_INVALID);

    /* The canary is a gate/health probe, never an offset oracle. */
    assert(kh_canary_gate_classify(0, 0, 1, 1, 1) == KH_CANARY_GATE_QUALIFIED_FLIP);
    assert(kh_canary_gate_classify(0, 1, 1, 1, 1) == KH_CANARY_GATE_UNCHANGED);
    assert(kh_canary_gate_classify(0, 1, 0, 1, 1) == KH_CANARY_GATE_INVALID_WINDOW);
    assert(kh_canary_gate_classify(0x2eea02, 0, 1, 1, 1) == KH_CANARY_GATE_READ_FAILED);
    assert(kh_canary_gate_classify(0, 0, 1, 0, 1) == KH_CANARY_GATE_CHANGED_PATHS);
    assert(kh_canary_gate_classify(0, 0, 1, 1, 0) == KH_CANARY_GATE_POST_HEALTH);

    /* Unchanged positive waves replay up to the budget; invalid waves stop. */
    KhCanaryGate gate;
    kh_canary_gate_init(&gate, 3);
    assert(kh_canary_gate_feed(&gate, KH_CANARY_GATE_UNCHANGED) == 0);
    assert(kh_canary_gate_feed(&gate, KH_CANARY_GATE_UNCHANGED) == 0);
    assert(kh_canary_gate_feed(&gate, KH_CANARY_GATE_QUALIFIED_FLIP) == 1);
    assert(gate.qualified && !gate.failed && gate.attempts == 3);

    kh_canary_gate_init(&gate, 2);
    assert(kh_canary_gate_feed(&gate, KH_CANARY_GATE_UNCHANGED) == 0);
    assert(kh_canary_gate_feed(&gate, KH_CANARY_GATE_UNCHANGED) == 2);
    assert(gate.failed && !gate.qualified);

    kh_canary_gate_init(&gate, 2);
    assert(kh_canary_gate_feed(&gate, KH_CANARY_GATE_INVALID_WINDOW) == 0);
    assert(kh_canary_gate_feed(&gate, KH_CANARY_GATE_QUALIFIED_FLIP) == 1);
    assert(gate.qualified && gate.attempts == 2);

    kh_canary_gate_init(&gate, 13);
    assert(kh_canary_gate_feed(&gate, KH_CANARY_GATE_POST_HEALTH) == 2);
    assert(gate.failed && gate.attempts == 1);

    kh_canary_gate_init(&gate, 13);
    assert(kh_canary_gate_feed(&gate, KH_CANARY_GATE_READ_FAILED) == 2);
    assert(gate.failed && gate.attempts == 1);

    /* Aims accepted for the later header/copy phase stay in the safe range. */
    assert(kh_probe_header_aim_safe(0x340u));
    assert(kh_probe_header_aim_safe(0x670u));
    assert(!kh_probe_header_aim_safe(0x671u));
    assert(!kh_probe_header_aim_safe(0x27eeu));
    assert(!kh_probe_header_aim_safe(0));

    /* Reference positive payload: fixed extent, separators, marker, slash
       fill, prefix and terminator. */
    static uint8_t payload[KH_POSITIVE_PAYLOAD_BYTES];
    static const uint8_t marker[] = "/khprobe/selected";
    assert(kh_positive_payload_build(payload, sizeof(payload), 0x2340,
                                     marker, sizeof(marker) - 1) == 0);
    assert(payload[0] == '/' && payload[1] == '.' && payload[2] == '.' &&
           payload[3] == '\\');
    for (uint32_t at = 200; at < 0x2340; at += 201)
        assert(payload[at] == 0x2F);
    assert(memcmp(payload + 0x2340, marker, sizeof(marker) - 1) == 0);
    assert(payload[0x2340 + sizeof(marker) - 1] == 0x2F);
    assert(payload[0x243F] == 0x2F && payload[0x2440] == 0);
    assert(payload[0x100] == 0x42);

    /* A safe aim (0x670) keeps the same fixed extent and slash fill. */
    assert(kh_positive_payload_build(payload, sizeof(payload), 0x670,
                                     marker, sizeof(marker) - 1) == 0);
    assert(memcmp(payload + 0x670, marker, sizeof(marker) - 1) == 0);
    assert(payload[0x670 + sizeof(marker) - 1] == 0x2F);
    assert(payload[0x243F] == 0x2F && payload[0x2440] == 0);

    assert(kh_positive_payload_build(payload, sizeof(payload) - 1, 0x670,
                                     marker, sizeof(marker) - 1) != 0);
    assert(kh_positive_payload_build(payload, sizeof(payload), 0x2430,
                                     marker, sizeof(marker) - 1) != 0);

    /* Full-slot descriptor readback classification. */
    uint8_t slots[KH_ALIAS_READBACK_SLOTS][16];
    uint8_t ok[KH_ALIAS_READBACK_SLOTS];
    uint8_t baselines[KH_ALIAS_READBACK_SLOTS][16];
    uint8_t baseline_ok[KH_ALIAS_READBACK_SLOTS];
    uint8_t prime[16], alias_ctrl[16], junk[16];
    memset(prime, 0x50, 16);
    memset(alias_ctrl, 0x7C, 16);
    memset(junk, 0xAA, 16);
    KhAliasReadback rb;

    assert(kh_alias_slot_offset(0) == 0x1400000ULL);
    assert(kh_alias_slot_offset(9) == 0x1400000ULL + 9ULL * 0x4000ULL);

    /* All baseline slots intact, slot0 still the alias control block. */
    fill_slots(slots, ok, baselines, baseline_ok);
    memcpy(slots[0], alias_ctrl, 16);
    assert(kh_alias_classify_readback(slots, ok, baselines, baseline_ok,
                                      prime, alias_ctrl, 0x670, &rb) == 0);
    assert(rb.state == KH_ALIAS_READBACK_ORIGINAL && rb.miss == KH_ALIAS_MISS_TOTAL);
    assert(rb.slot == 0 && rb.corrected_aim == 0x670);
    for (uint32_t i = 1; i < KH_ALIAS_READBACK_SLOTS; i++)
        assert(rb.slot_state[i] == KH_SLOT_STATE_INTACT);

    /* Slot0 matches prime: production alias hit. */
    fill_slots(slots, ok, baselines, baseline_ok);
    memcpy(slots[0], prime, 16);
    assert(kh_alias_classify_readback(slots, ok, baselines, baseline_ok,
                                      prime, alias_ctrl, 0x670, &rb) == 0);
    assert(rb.state == KH_ALIAS_READBACK_ALIASED && rb.miss == KH_ALIAS_MISS_HIT);

    /* A moved descriptor at slot k is the offset discriminator:
       corrected aim = aim - k*0x90. */
    fill_slots(slots, ok, baselines, baseline_ok);
    memcpy(slots[0], alias_ctrl, 16);
    memcpy(slots[3], junk, 16);
    assert(kh_alias_classify_readback(slots, ok, baselines, baseline_ok,
                                      prime, alias_ctrl, 0x670, &rb) == 0);
    assert(rb.state == KH_ALIAS_READBACK_DISPLACED && rb.miss == KH_ALIAS_MISS_BAND);
    assert(rb.slot == 3 && rb.corrected_aim == 0x670 - 3 * 0x90);
    assert(rb.slot_state[3] == KH_SLOT_STATE_MOVED);

    /* Prime bytes in another slot also identify the landing slot. */
    fill_slots(slots, ok, baselines, baseline_ok);
    memcpy(slots[0], alias_ctrl, 16);
    memcpy(slots[2], prime, 16);
    assert(kh_alias_classify_readback(slots, ok, baselines, baseline_ok,
                                      prime, alias_ctrl, 0x670, &rb) == 0);
    assert(rb.state == KH_ALIAS_READBACK_DISPLACED && rb.slot == 2 &&
           rb.prime_slot == 2 && rb.corrected_aim == 0x670 - 2 * 0x90);

    /* A read failure on slot0 is unavailable, while a later-slot error does
       not fabricate a landing. */
    fill_slots(slots, ok, baselines, baseline_ok);
    ok[0] = 0;
    assert(kh_alias_classify_readback(slots, ok, baselines, baseline_ok,
                                      prime, alias_ctrl, 0x670, &rb) == 0);
    assert(rb.state == KH_ALIAS_READBACK_UNAVAILABLE && rb.miss == KH_ALIAS_MISS_STATE);

    fill_slots(slots, ok, baselines, baseline_ok);
    memcpy(slots[0], alias_ctrl, 16);
    ok[4] = 0;
    assert(kh_alias_classify_readback(slots, ok, baselines, baseline_ok,
                                      prime, alias_ctrl, 0x670, &rb) == 0);
    assert(rb.state == KH_ALIAS_READBACK_ORIGINAL &&
           rb.slot_state[4] == KH_SLOT_STATE_ERROR);

    /* Unprimed slots are not comparable and never look like a movement. */
    fill_slots(slots, ok, baselines, baseline_ok);
    memcpy(slots[0], alias_ctrl, 16);
    baseline_ok[5] = 0;
    memcpy(slots[5], junk, 16);
    assert(kh_alias_classify_readback(slots, ok, baselines, baseline_ok,
                                      prime, alias_ctrl, 0x670, &rb) == 0);
    assert(rb.state == KH_ALIAS_READBACK_ORIGINAL &&
           rb.slot_state[5] == KH_SLOT_STATE_UNCOMPARED);

    puts("test_probe: ok (canary gate + full-slot readback)");
    return 0;
}
