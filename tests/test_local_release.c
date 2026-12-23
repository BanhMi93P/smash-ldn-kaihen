#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "local_release.h"

typedef struct {
    uint32_t requests;
    uint64_t clock;
    uint32_t arm_requests;
    uint64_t arm_cost;
    uint64_t pause_cost;
    uint32_t pause_requests;
    int arm_rc;
    int pause_rc;
    int arm_calls;
} Fake;

static int fake_signal_arm(void *ctx) {
    Fake *fake = ctx;
    fake->arm_calls++;
    fake->requests += fake->arm_requests;
    fake->clock += fake->arm_cost;
    return fake->arm_rc;
}

static uint32_t fake_requests(void *ctx) {
    return ((Fake *)ctx)->requests;
}

static uint64_t fake_now(void *ctx) {
    return ((Fake *)ctx)->clock;
}

static int fake_pause(uint64_t ms, void *ctx) {
    Fake *fake = ctx;
    fake->clock += fake->pause_cost ? fake->pause_cost : ms;
    fake->requests += fake->pause_requests;
    return fake->pause_rc;
}

static void test_delay(void) {
    uint32_t delay = 0;
    assert(kh_local_delay(NULL, &delay) == 0 && delay == KH_LOCAL_DELAY_MS);
    assert(kh_local_delay("40", &delay) == 0 && delay == KH_LOCAL_DELAY_MS);
    assert(kh_local_delay("41", &delay) == -1);
    assert(kh_local_delay("040", &delay) == -1); /* upstream compares strings */
    assert(kh_local_delay("", &delay) == -1);
    assert(kh_local_delay("40", NULL) == -1);
}

static void test_trigger_prefix(void) {
    KhPlan plan;
    plan.count = 0;
    assert(kh_trigger_prefix(&plan, KH_LOCAL_DELAY_MS, 0x100, 0x200, 0x1, 0x2, 0x3, 0x4) == 0);
    assert(plan.count == 6);
    assert(plan.steps[0].kind == KH_STEP_WAIT && plan.steps[0].function == 0x1);
    assert(plan.steps[0].args[0] == 0x100);
    assert(plan.steps[1].kind == KH_STEP_TICK && plan.steps[1].function == 0x3);
    assert(strcmp(plan.steps[1].name, "localArmWake") == 0);
    assert(plan.steps[2].kind == KH_STEP_SLEEP && plan.steps[2].function == 0x2);
    assert(plan.steps[2].args[0] == (uint64_t)KH_LOCAL_DELAY_MS * 1000000ULL);
    assert(plan.steps[3].kind == KH_STEP_TICK);
    assert(strcmp(plan.steps[3].name, "localSignalStart") == 0);
    assert(plan.steps[4].kind == KH_STEP_SIGNAL && plan.steps[4].function == 0x4);
    assert(plan.steps[4].args[0] == 0x200);
    assert(plan.steps[5].kind == KH_STEP_TICK);
    assert(strcmp(plan.steps[5].name, "localSignalEnd") == 0);

    assert(kh_trigger_prefix(&plan, 41, 0x100, 0x200, 0x1, 0x2, 0x3, 0x4) == -1);
    assert(kh_trigger_prefix(NULL, KH_LOCAL_DELAY_MS, 0x100, 0x200, 0x1, 0x2, 0x3, 0x4) == -1);
}

static void test_arm_and_quiet(void) {
    Fake fake;
    memset(&fake, 0, sizeof(fake));
    fake.clock = 100;
    fake.arm_requests = 2;
    fake.arm_cost = 10;
    fake.pause_cost = 120;
    KhArmHooks hooks = {fake_signal_arm, fake_requests, fake_now, fake_pause};
    KhArmResult result;
    assert(kh_arm_and_quiet(&hooks, &fake, KH_LOCAL_HOST_QUIET_MS, &result) == 0);
    assert(fake.arm_calls == 1);
    assert(result.requests_before_arm == 0);
    assert(result.requests_after_arm == 2);
    assert(result.requests_before_join == 2);
    assert(result.arm_rtt_ms == 10);
    assert(result.host_quiet_ms == 120);
    assert(result.probe_rpc_during_quiet == 0);

    /* A probe RPC sent during the quiet window is counted. */
    fake.pause_requests = 1;
    assert(kh_arm_and_quiet(&hooks, &fake, KH_LOCAL_HOST_QUIET_MS, &result) == 0);
    assert(result.probe_rpc_during_quiet == 1);
    fake.pause_requests = 0;

    /* Unreviewed quiet interval, failed hooks and missing hooks refuse. */
    assert(kh_arm_and_quiet(&hooks, &fake, 100, &result) == -1);
    fake.arm_rc = -1;
    assert(kh_arm_and_quiet(&hooks, &fake, KH_LOCAL_HOST_QUIET_MS, &result) == -1);
    fake.arm_rc = 0;
    fake.pause_rc = -1;
    assert(kh_arm_and_quiet(&hooks, &fake, KH_LOCAL_HOST_QUIET_MS, &result) == -1);
    fake.pause_rc = 0;
    KhArmHooks missing = hooks;
    missing.now = NULL;
    assert(kh_arm_and_quiet(&missing, &fake, KH_LOCAL_HOST_QUIET_MS, &result) == -1);
    assert(kh_arm_and_quiet(NULL, &fake, KH_LOCAL_HOST_QUIET_MS, &result) == -1);
    assert(kh_arm_and_quiet(&hooks, &fake, KH_LOCAL_HOST_QUIET_MS, NULL) == -1);
}

static void test_qualify_timing(void) {
    KhTimingResult timing;
    assert(kh_qualify_timing(40, 10, 120, 0, 39, 100, &timing) == 0);
    assert(timing.pre_release_quiet && timing.host_polling_after_wave);

    /* The native arm-to-signal span must cover the delay. */
    assert(kh_qualify_timing(40, 10, 120, 0, 37, 100, &timing) == 0);
    assert(!timing.pre_release_quiet);
    /* ... and beat the host round trip. */
    assert(kh_qualify_timing(40, 38, 120, 0, 39, 100, &timing) == 0);
    assert(!timing.pre_release_quiet);
    /* A zero delay never qualifies. */
    assert(kh_qualify_timing(0, 10, 120, 0, 39, 100, &timing) == 0);
    assert(!timing.pre_release_quiet);

    /* No host RPC during the quiet window. */
    assert(kh_qualify_timing(40, 10, 120, 1, 39, 100, &timing) == 0);
    assert(!timing.host_polling_after_wave);
    /* ... and the quiet window must outlast the wave end. */
    assert(kh_qualify_timing(40, 10, 103, 0, 39, 102, &timing) == 0);
    assert(!timing.host_polling_after_wave);
    assert(kh_qualify_timing(40, 10, 103, 0, 39, 100, &timing) == 0);
    assert(timing.host_polling_after_wave);
    assert(kh_qualify_timing(40, 10, 120, 0, 39, 100, NULL) == -1);
}

int main(void) {
    test_delay();
    test_trigger_prefix();
    test_arm_and_quiet();
    test_qualify_timing();
    puts("test_local_release: ok");
    return 0;
}
