#include <assert.h>
#include <stdio.h>
#include "probe.h"

static int run_case(uint32_t d, uint32_t *probes, uint32_t *max_overshoot) {
    KhProbe probe;
    kh_probe_init(&probe, 0);
    uint32_t best_over = 0;
    for (uint32_t i = 0; i < 32; i++) {
        uint32_t aim = kh_probe_current_aim(&probe);
        int outcome;
        if (aim == d) outcome = KH_PROBE_EXACT;
        else if (aim < d) outcome = KH_PROBE_SHORT;
        else {
            outcome = KH_PROBE_LONG;
            uint32_t over = aim - d;
            if (over > best_over) best_over = over;
        }
        int rc = kh_probe_feed(&probe, outcome);
        if (rc == 1) {
            assert(probe.selected == d);
            *probes = probe.probes;
            *max_overshoot = best_over;
            return probe.probes;
        }
        assert(rc == 0);
    }
    assert(0);
    return 0;
}

int main(void) {
    assert(kh_probe_classify(0, 1) == KH_PROBE_SHORT);
    assert(kh_probe_classify(0, 0) == KH_PROBE_EXACT);
    assert(kh_probe_classify(0x202, 0) == KH_PROBE_LONG);
    assert(kh_probe_classify(0x2eea02, 0) == KH_PROBE_LONG);

    /* Only measurement aims accepted for the later header/copy phase are safe. */
    assert(kh_probe_header_aim_safe(0x340u));
    assert(kh_probe_header_aim_safe(0x670u));
    assert(!kh_probe_header_aim_safe(0x671u));
    assert(!kh_probe_header_aim_safe(0x27eeu));
    assert(!kh_probe_header_aim_safe(0));

    /* Every lattice distance resolves exactly within the bounded overshoot. */
    uint32_t count = 0, worst = 0;
    for (uint32_t n = 1; n <= 4; n++) {
        for (uint32_t k = 0; k < 8; k++) {
            for (uint32_t c = 0; c < 5; c++) {
                uint32_t d = n * 0x1000u + k * 0x600u - c * 0x330u;
                if (d < 0x340u || d > 0x27eeu) continue;
                uint32_t probes = 0, over = 0;
                run_case(d, &probes, &over);
                assert(probes >= 1 && probes <= 9);
                assert(over < 0x5a0u);
                if (probes > worst) worst = probes;
                count++;
            }
        }
    }
    assert(count > 0);

    /* Disposable warmup ignores its outcome and does not count as a probe. */
    KhProbe warm;
    kh_probe_init(&warm, 1);
    assert(warm.aim == 0x340u);
    assert(kh_probe_feed(&warm, KH_PROBE_EXACT) == 0);
    assert(!warm.done && warm.probes == 0);
    assert(warm.aim == 0x670u);

    /* Invalid waves retry the same aim, then fail after the retry budget. */
    KhProbe retry;
    kh_probe_init(&retry, 0);
    uint32_t aim = kh_probe_current_aim(&retry);
    for (int i = 0; i < 4; i++) {
        assert(kh_probe_feed(&retry, KH_PROBE_INVALID) == 0);
        assert(kh_probe_current_aim(&retry) == aim);
    }
    assert(kh_probe_feed(&retry, KH_PROBE_INVALID) == 2);
    assert(retry.failed && retry.done);

    /* Contradictory outcomes exhaust the lattice instead of looping. */
    KhProbe bad;
    kh_probe_init(&bad, 0);
    bad.lo = 0x2000;
    bad.hi = 0x1000;
    assert(kh_probe_feed(&bad, KH_PROBE_SHORT) == 2);
    assert(bad.failed);

    printf("test_probe: ok (lattice=%u worst=%u)\n", count, worst);
    return 0;
}
