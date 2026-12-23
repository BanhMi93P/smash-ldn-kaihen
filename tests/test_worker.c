#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "worker.h"
#include "local_release.h"

static const uint64_t TEST_BASE = 0x10000000ULL;
static const uint64_t TEST_SDK = 0x50000000ULL;

static KhWorkerContext context(void) {
    KhWorkerContext ctx;
    kh_worker_context(&ctx, TEST_BASE, TEST_SDK);
    for (uint32_t i = 0; i < KH_WORKER_COUNT; i++) ctx.clients[i] = 0x100 + i;
    ctx.root = 0x40;
    return ctx;
}

static int step_index(const KhPlan *plan, const char *name) {
    for (uint32_t i = 0; i < plan->count; i++)
        if (plan->steps[i].name && strcmp(plan->steps[i].name, name) == 0) return (int)i;
    return -1;
}

static void test_context(void) {
    KhWorkerContext ctx = context();
    assert(ctx.sdk == TEST_SDK);
    assert(ctx.gates[KH_GATE_MASTER] == TEST_BASE + 0x3000);
    assert(ctx.gates[KH_GATE_HOLE_DONE] == TEST_BASE + 0x3010);
    assert(ctx.gates[KH_GATE_GROUP_RELEASED] == TEST_BASE + 0x3020);
    assert(ctx.gates[KH_GATE_GUARD_LAUNCHED] == TEST_BASE + 0x3030);
    assert(ctx.gates[KH_GATE_ARM] == TEST_BASE + 0x3040);
    assert(ctx.completed_flag == TEST_BASE + 0x2a08);
    assert(ctx.completed_decision == TEST_BASE + 0x2a0c);
    assert(ctx.hole_finished == TEST_BASE + 0x2a10);
    assert(ctx.early_hole == TEST_BASE + 0x2a14);
    assert(ctx.hole_decision == TEST_BASE + 0x2a18);
    assert(ctx.zero_byte == TEST_BASE + 0x2a1c);
    assert(ctx.spacing_decision == TEST_BASE + 0x2a20);
    assert(ctx.requests[12] == TEST_BASE + 0x10000 + 12 * 0x1000);
    assert(ctx.wait_fn == TEST_SDK + KH_CODE_EVENT_WAIT);
    assert(ctx.signal_fn == TEST_SDK + KH_CODE_EVENT_SIGNAL);
    assert(ctx.sleep_fn == TEST_SDK + KH_CODE_SLEEP);
    assert(ctx.tick_fn == TEST_SDK + KH_CODE_TIMING_TICK);
    assert(ctx.send_fn == TEST_SDK + KH_SDK_SEND_OFF);
    assert(ctx.memcpy_fn == TEST_SDK + KH_CODE_MEMCPY);
    assert(ctx.memset_fn == TEST_SDK + KH_SDK_MEMSET_OFF);
    assert(ctx.local_delay_ms == KH_LOCAL_DELAY_MS);
}

static void test_plans(void) {
    KhWorkerContext ctx = context();
    KhPlan plans[KH_WORKER_COUNT];
    assert(kh_worker_plans(&ctx, plans) == 0);
    assert(kh_worker_total_steps(plans) == 106);

    /* commit: master wait, zero delay, tick/send/tick, completed flag. */
    const KhPlan *commit = &plans[KH_ROLE_COMMIT];
    assert(commit->count == 6);
    assert(commit->steps[0].kind == KH_STEP_WAIT);
    assert(commit->steps[0].args[0] == ctx.gates[KH_GATE_MASTER]);
    assert(commit->steps[1].kind == KH_STEP_SLEEP);
    assert(commit->steps[1].args[0] == 0);
    assert(commit->steps[2].kind == KH_STEP_TICK);
    assert(strcmp(commit->steps[2].name, "start") == 0);
    assert(commit->steps[3].kind == KH_STEP_SEND);
    assert(commit->steps[3].args[0] == ctx.requests[KH_ROLE_COMMIT]);
    assert(commit->steps[3].args[1] == 4096);
    assert(commit->steps[3].args[2] == ctx.clients[KH_ROLE_COMMIT]);
    assert(commit->steps[5].kind == KH_STEP_SET_BYTE);
    assert(commit->steps[5].args[0] == ctx.completed_flag);

    /* hole: 300 us delay, then holeFinished and holeDone. */
    const KhPlan *hole = &plans[KH_ROLE_HOLE];
    assert(hole->count == 7);
    assert(hole->steps[1].args[0] == 300000);
    assert(hole->steps[5].kind == KH_STEP_SET_BYTE);
    assert(hole->steps[5].args[0] == ctx.hole_finished && hole->steps[5].args[1] == 1);
    assert(hole->steps[6].kind == KH_STEP_SIGNAL);
    assert(hole->steps[6].args[0] == ctx.gates[KH_GATE_HOLE_DONE]);

    /* The ten main requests keep upstream's delay table. */
    static const uint64_t delays[10] = {0, 300000, 350000, 450000, 550000,
                                       650000, 1700000, 2000000, 2150000, 2800000};
    for (uint32_t role = 0; role < 10; role++)
        assert(plans[role].steps[1].args[0] == delays[role]);

    /* release: pin, clearReport and preRelease sends, then groupReleased. */
    const KhPlan *release = &plans[KH_ROLE_RELEASE];
    assert(release->count == 15);
    int pin = step_index(release, "pin");
    int clear = step_index(release, "clearReport");
    int memory = step_index(release, "preRelease");
    assert(pin > 0 && clear > pin && memory > clear);
    assert(release->steps[pin].args[0] == ctx.pin_buffer);
    assert(release->steps[clear].args[0] == ctx.clear_report_buffer);
    assert(release->steps[memory].args[0] == ctx.pre_release_buffer);
    assert(release->steps[pin].args[2] == ctx.root);
    assert(release->steps[release->count - 1].kind == KH_STEP_SIGNAL);
    assert(release->steps[release->count - 1].args[0] ==
           ctx.gates[KH_GATE_GROUP_RELEASED]);

    /* guard0 waits the group and sleeps zero; guard1 sleeps 150 us and launches. */
    const KhPlan *guard0 = &plans[KH_ROLE_GUARD0];
    assert(guard0->count == 7);
    assert(guard0->steps[1].kind == KH_STEP_WAIT);
    assert(guard0->steps[1].args[0] == ctx.gates[KH_GATE_GROUP_RELEASED]);
    assert(guard0->steps[2].args[0] == 0);
    const KhPlan *guard1 = &plans[KH_ROLE_GUARD1];
    assert(guard1->count == 9);
    assert(guard1->steps[2].args[0] == 150000);
    int copy = step_index(guard1, "sampleReceiveOrder");
    int launch = step_index(guard1, "signal");
    assert(copy > 0 && launch > copy);
    assert(guard1->steps[copy].args[0] == ctx.early_hole);
    assert(guard1->steps[copy].args[1] == ctx.hole_finished);
    assert(guard1->steps[launch].args[0] == ctx.gates[KH_GATE_GUARD_LAUNCHED]);

    /* trigger: arm prefix, then master release, group/guard/hole ordering. */
    const KhPlan *trigger = &plans[KH_ROLE_TRIGGER];
    assert(trigger->count == 20);
    assert(trigger->steps[0].kind == KH_STEP_WAIT);
    assert(trigger->steps[0].args[0] == ctx.gates[KH_GATE_ARM]);
    int arm = 0;
    int master = step_index(trigger, "signal");
    int group = -1, guard = -1, hole_done = -1;
    for (uint32_t i = 0; i < trigger->count; i++) {
        if (trigger->steps[i].kind != KH_STEP_WAIT) continue;
        if (trigger->steps[i].args[0] == ctx.gates[KH_GATE_GROUP_RELEASED]) group = (int)i;
        if (trigger->steps[i].args[0] == ctx.gates[KH_GATE_GUARD_LAUNCHED]) guard = (int)i;
        if (trigger->steps[i].args[0] == ctx.gates[KH_GATE_HOLE_DONE]) hole_done = (int)i;
    }
    assert(arm < master && master < group && group < guard && guard < hole_done);
    assert(trigger->steps[master].args[0] == ctx.gates[KH_GATE_MASTER]);
    assert(trigger->steps[1].kind == KH_STEP_TICK);
    assert(strcmp(trigger->steps[1].name, "localArmWake") == 0);
    assert(trigger->steps[2].args[0] == (uint64_t)KH_LOCAL_DELAY_MS * 1000000ULL);

    /* The three native aborts are memcpy calls with a dynamic third argument. */
    uint32_t aborts = 0;
    for (uint32_t i = 0; i < trigger->count; i++) {
        const KhStep *s = &trigger->steps[i];
        if (s->kind != KH_STEP_CALL) continue;
        aborts++;
        assert(s->dynamic == (1u << 2));
        assert(s->args[0] == ctx.trigger_input);
        assert(s->args[1] == ctx.zero_byte);
    }
    assert(aborts == 3);

    /* Invalid roles fail closed; a full plan refuses another step. */
    KhPlan small;
    assert(kh_worker_plan(&ctx, KH_WORKER_COUNT, &small) == -1);
    assert(kh_worker_plan(NULL, 0, &small) == -1);
    assert(kh_worker_plan(&ctx, 0, NULL) == -1);
    small.count = KH_WORKER_MAX_STEPS;
    assert(kh_plan_push(&small, kh_step_tick(ctx.tick_fn, "x")) == -1);
    small.count = KH_WORKER_MAX_STEPS - 1;
    assert(kh_plan_push(&small, kh_step_tick(ctx.tick_fn, "x")) == 0);

    /* A bad local delay refuses the trigger plan but not the others. */
    KhWorkerContext bad = ctx;
    bad.local_delay_ms = 41;
    KhPlan plan;
    assert(kh_worker_plan(&bad, KH_ROLE_TRIGGER, &plan) == -1);
    assert(kh_worker_plan(&bad, KH_ROLE_COMMIT, &plan) == 0);
}

static void test_frame(void) {
    uint32_t capacity = 0;
    assert(kh_worker_capacity(1, 0, &capacity) == 0);
    assert(capacity == 0x21000);
    assert(kh_worker_capacity(1, 1, &capacity) == 0);
    assert(capacity == 0x21000); /* 0x20300 rounds to 0x21000 */
    assert(kh_worker_capacity(2, 0, &capacity) == 0);
    assert(capacity == 0x21000); /* 0x20600 rounds to 0x21000 */
    assert(kh_worker_capacity(0, 0, &capacity) == -1);

    KhFrameLayout layout;
    assert(kh_frame_layout(1, 0, &layout) == 0);
    assert(layout.tables == 0x1000);
    assert(layout.stack == 0x12000);
    assert(layout.size == 0x17000);
    assert(kh_frame_layout(1, 1, &layout) == 0);
    assert(layout.tables == 0x1000 && layout.stack == 0x28000 && layout.size == 0x30000);
    assert(kh_frame_layout(0, 0, &layout) == -1);
    assert(kh_frame_layout(KH_FRAME_MAX_CALLS + 1, 0, &layout) == -1);
    assert(kh_frame_layout(KH_FRAME_FIXED_MAX_CALLS + 1, 1, &layout) == -1);
    assert(kh_frame_layout(32768, 0, &layout) == 0);
    assert(layout.size <= KH_FRAME_MAX_SIZE);

    /* The frame lives in the allocation and the slot stays before it. */
    assert(kh_frame_check(0x100000, 0x40000, 0x2000, 0, 0x2400000) == 0);
    assert(kh_frame_check(0x100000, 0x40000, 0x100000, 0, 0x2400000) == -1);
    assert(kh_frame_check(0x100001, 0x40000, 0x2000, 0, 0x2400000) == -1);
    assert(kh_frame_check(0x100000, 0x40000, 0x2001, 0, 0x2400000) == -1);
    assert(kh_frame_check(0x100000, 0x40000, 0x2000, 0, 0x140000) == 0);
    assert(kh_frame_check(0x100000, 0x40000, 0x2000, 0, 0x13f000) == -1);
    assert(kh_frame_check(0x140000, 0x40000, 0x2000, 0x100000, 0x40000) == -1);

    uint8_t frame[0x5000];
    KhFrameRange ranges[4];
    uint32_t count = 0;
    memset(frame, 0, sizeof(frame));
    assert(kh_frame_sparse(frame, sizeof(frame), ranges, 4, &count) == 0 && count == 0);
    frame[0x2000] = 1;
    frame[0x4000] = 3;
    assert(kh_frame_sparse(frame, sizeof(frame), ranges, 4, &count) == 0);
    assert(count == 2);
    assert(ranges[0].offset == 0x2000 && ranges[0].length == 0x1000);
    assert(ranges[1].offset == 0x4000 && ranges[1].length == 0x1000);
    assert(kh_frame_sparse(frame, sizeof(frame), ranges, 1, &count) == -1);
    frame[0x3000 + 7] = 2; /* adjacent pages merge */
    assert(kh_frame_sparse(frame, sizeof(frame), ranges, 4, &count) == 0);
    assert(count == 1);
    assert(ranges[0].offset == 0x2000 && ranges[0].length == 0x3000);
    assert(kh_frame_sparse(frame, 0x5001, ranges, 4, &count) == -1);
}

static void test_results(void) {
    assert(kh_worker_thread_valid(8));
    assert(kh_worker_thread_valid((1ULL << 39) - 8));
    assert(!kh_worker_thread_valid(0));
    assert(!kh_worker_thread_valid(9));
    assert(!kh_worker_thread_valid(1ULL << 39));

    uint64_t values[3] = {1, 2, 3};
    assert(kh_worker_results_complete(values, 3));
    values[1] = KH_FRAME_SENTINEL;
    assert(!kh_worker_results_complete(values, 3));
    assert(!kh_worker_results_complete(values, 0));
    values[1] = 2;
    assert(kh_worker_exit_match(values, 3, 3));
    assert(!kh_worker_exit_match(values, 3, 2));
}

int main(void) {
    test_context();
    test_plans();
    test_frame();
    test_results();
    puts("test_worker: ok");
    return 0;
}
