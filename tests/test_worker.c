#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "worker.h"
#include "local_release.h"

static const uint64_t TEST_BASE = 0x10000000ULL;
static const uint64_t TEST_SDK = 0x50000000ULL;
static const uint64_t TEST_MAIN = 0x60000000ULL;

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

static uint64_t get64(const uint8_t *frame, uint32_t offset) {
    uint64_t value = 0;
    for (int i = 0; i < 8; i++) value |= (uint64_t)frame[offset + i] << (8 * i);
    return value;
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
    assert(kh_worker_total_steps(plans) == 104);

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
    assert(commit->steps[3].args[0] == ctx.clients[KH_ROLE_COMMIT]);
    assert(commit->steps[3].args[1] == ctx.requests[KH_ROLE_COMMIT]);
    assert(commit->steps[3].args[2] == 4096);
    assert(commit->steps[5].kind == KH_STEP_SET_BYTE);
    assert(commit->steps[5].args[0] == ctx.completed_flag);

    /* hole: default Smash delay 3.2 ms; positive waves override to 0.3 ms. */
    const KhPlan *hole = &plans[KH_ROLE_HOLE];
    assert(hole->count == 7);
    assert(hole->steps[1].args[0] == 3200000);
    assert(hole->steps[5].kind == KH_STEP_SET_BYTE);
    assert(hole->steps[5].args[0] == ctx.hole_finished && hole->steps[5].args[1] == 1);
    assert(hole->steps[6].kind == KH_STEP_SIGNAL);
    assert(hole->steps[6].args[0] == ctx.gates[KH_GATE_HOLE_DONE]);

    /* The ten main requests keep upstream's delay table. */
    static const uint64_t delays[10] = {0, 3200000, 350000, 450000, 550000,
                                       650000, 1000000, 1200000, 1300000, 1700000};
    for (uint32_t role = 0; role < 10; role++)
        assert(plans[role].steps[1].args[0] == delays[role]);
    KhWorkerContext hole_ctx = context();
    hole_ctx.hole_delay_ns = 300000ULL;
    KhPlan hole_plan;
    assert(kh_worker_plan(&hole_ctx, KH_ROLE_HOLE, &hole_plan) == 0);
    assert(hole_plan.steps[1].args[0] == 300000ULL);

    /* ns2jb profile: two guards (0/150us), per-role delay overrides. */
    KhWorkerContext ns = context();
    ns.guard_dose = 2;
    ns.delay_override[6] = 1700000ULL;
    ns.delay_override[9] = 2800000ULL;
    KhPlan ns_plans[KH_WORKER_COUNT];
    assert(kh_worker_plans(&ns, ns_plans) == 0);
    assert(ns_plans[KH_ROLE_GUARD0].steps[2].args[0] == 0);
    assert(ns_plans[KH_ROLE_GUARD1].steps[2].args[0] == 150000);
    assert(ns_plans[KH_ROLE_CANARY].steps[1].args[0] == 1700000ULL);
    assert(ns_plans[KH_ROLE_RELEASE].steps[1].args[0] == 2800000ULL);

    /* ns2jb trigger: 400us after guard launch, wait holeDone, then sample. */
    KhWorkerContext ns_trig = context();
    ns_trig.post_guard_sleep_ns = 400000ULL;
    ns_trig.abort_after_hole = 1;
    KhPlan ns_trigger;
    assert(kh_worker_plan(&ns_trig, KH_ROLE_TRIGGER, &ns_trigger) == 0);
    assert(ns_trigger.count == 19);
    int ns_guard = -1, ns_hole = -1, ns_sample = -1, ns_sleep = -1, ns_send = -1;
    for (uint32_t i = 0; i < ns_trigger.count; i++) {
        const KhStep *st = &ns_trigger.steps[i];
        if (st->kind == KH_STEP_WAIT && st->args[0] == ctx.gates[KH_GATE_GUARD_LAUNCHED])
            ns_guard = (int)i;
        if (st->kind == KH_STEP_WAIT && st->args[0] == ctx.gates[KH_GATE_HOLE_DONE])
            ns_hole = (int)i;
        if (st->kind == KH_STEP_SLEEP && st->args[0] == 400000ULL) ns_sleep = (int)i;
        if (st->name && strcmp(st->name, "sampleCompleted") == 0) ns_sample = (int)i;
        if (st->kind == KH_STEP_SEND) ns_send = (int)i;
    }
    assert(ns_guard >= 0 && ns_sleep > ns_guard && ns_hole > ns_sleep &&
           ns_sample > ns_hole && ns_send > ns_sample);

    /* Skipping hole aborts keeps only completedFlag sampling. */
    KhWorkerContext ns_skip = context();
    ns_skip.guard_dose = 2;
    ns_skip.post_guard_sleep_ns = 400000ULL;
    ns_skip.abort_after_hole = 1;
    ns_skip.skip_hole_aborts = 1;
    KhPlan ns_skip_trig;
    assert(kh_worker_plan(&ns_skip, KH_ROLE_TRIGGER, &ns_skip_trig) == 0);
    assert(ns_skip_trig.count == 15);
    assert(step_index(&ns_skip_trig, "sampleEarlyHole") == -1);
    assert(step_index(&ns_skip_trig, "sampleMinimumSpacing") == -1);
    assert(step_index(&ns_skip_trig, "sampleCompleted") >= 0);
    KhPlan ns_skip_plans[KH_WORKER_COUNT];
    assert(kh_worker_plans(&ns_skip, ns_skip_plans) == 0);
    assert(step_index(&ns_skip_plans[KH_ROLE_GUARD1], "sampleReceiveOrder") == -1);

    /* release: pin, clearReport and preRelease sends, then groupReleased. */
    const KhPlan *release = &plans[KH_ROLE_RELEASE];
    assert(release->count == 15);
    int pin = step_index(release, "pin");
    int clear = step_index(release, "clearReport");
    int memory = step_index(release, "preRelease");
    assert(pin > 0 && clear > pin && memory > clear);
    assert(release->steps[pin].args[1] == ctx.pin_buffer);
    assert(release->steps[clear].args[1] == ctx.clear_report_buffer);
    assert(release->steps[memory].args[1] == ctx.pre_release_buffer);
    assert(release->steps[pin].args[0] == ctx.root);
    assert(release->steps[release->count - 1].kind == KH_STEP_SIGNAL);
    assert(release->steps[release->count - 1].args[0] ==
           ctx.gates[KH_GATE_GROUP_RELEASED]);

    /* guard0 waits the group and sleeps 100 us; guard1 sleeps 150 us and launches. */
    const KhPlan *guard0 = &plans[KH_ROLE_GUARD0];
    assert(guard0->count == 7);
    assert(guard0->steps[1].kind == KH_STEP_WAIT);
    assert(guard0->steps[1].args[0] == ctx.gates[KH_GATE_GROUP_RELEASED]);
    assert(guard0->steps[2].args[0] == 100000);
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
    assert(trigger->count == 18);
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
    assert(layout.slots_offset == 0x808);
    assert(layout.chain_offset == 0x1400);
    assert(layout.size == 0x2000);
    assert(kh_frame_layout(1, 1, &layout) == 0);
    assert(layout.chain_offset == KH_FRAME_FIXED_CHAIN && layout.size == 0x30000);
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

static void test_frame_build(void) {
    KhWorkerContext ctx = context();
    static uint8_t frame[0x40000];
    KhFrameCall calls[KH_FRAME_LOGICAL_MAX];
    KhFrameProof proof;
    uint32_t count = 0;

    /* commit: six plain calls, no dynamic arguments. */
    KhPlan plan;
    assert(kh_worker_plan(&ctx, KH_ROLE_COMMIT, &plan) == 0);
    assert(kh_plan_calls(&plan, calls, KH_FRAME_LOGICAL_MAX, &count) == 0);
    assert(count == 6);
    assert(kh_frame_build(TEST_BASE, TEST_MAIN, TEST_SDK, calls, count, 0, frame,
                          sizeof(frame), &proof) == 0);
    assert(proof.bytes == 0x3000);
    assert(proof.logical_calls == 6 && proof.native_calls == 6);
    assert(proof.chain_offset == 0x1400 && proof.slots_offset == 0x830);
    assert(proof.result_offset == 0x800 + 5 * 8);
    assert(get64(frame, 0x10) == 0);
    assert(get64(frame, 0x30) == ctx.gates[KH_GATE_MASTER]);
    assert(get64(frame, 0x58) == TEST_MAIN + KH_MAIN_G1);
    assert(get64(frame, 0x68) == TEST_BASE + 0x1400);
    for (uint32_t i = 0; i < 6; i++) {
        uint32_t blk = proof.chain_offset + i * KH_FRAME_CALL_BYTES;
        assert(proof.logical_result_indices[i] == i);
        assert(get64(frame, proof.slots_offset + i * 8) == plan.steps[i].function);
        assert(get64(frame, 0x800 + i * 8) == KH_FRAME_SENTINEL);
        assert(get64(frame, blk + 0x00) == plan.steps[i].args[0]);
        assert(get64(frame, blk + 0x10) == plan.steps[i].args[1]);
        assert(get64(frame, blk + 0x18) == plan.steps[i].args[2]);
        assert(get64(frame, blk + 0x20) == plan.steps[i].args[3]);
        assert(get64(frame, blk + 0x38) == TEST_BASE + 0x100); /* G2 store scratch */
        assert(get64(frame, blk + 0x48) == TEST_MAIN + KH_MAIN_G2);
        assert(get64(frame, blk + 0x60) ==
               TEST_BASE + proof.slots_offset + i * 8 - 0x428);
        assert(get64(frame, blk + 0x88) == TEST_MAIN + KH_MAIN_G3);
        assert(get64(frame, blk + 0xd8) == TEST_BASE + 0x800 + i * 8);
        assert(get64(frame, blk + 0xe8) == TEST_MAIN + KH_MAIN_STORE);
        assert(get64(frame, blk + 0x128) == TEST_MAIN + KH_MAIN_G1);
    }
    /* The exit block tail-calls svcExitThread and never returns. */
    {
        uint32_t eblk = proof.chain_offset + 6 * KH_FRAME_CALL_BYTES;
        assert(get64(frame, proof.slots_offset + 6 * 8) == TEST_SDK + KH_CODE_EXIT);
        assert(get64(frame, eblk + 0x88) == TEST_MAIN + KH_MAIN_G3);
        assert(get64(frame, eblk + 0x60) ==
               TEST_BASE + proof.slots_offset + 6 * 8 - 0x428);
    }

    /* trigger: three dynamic aborts each expand into a memcpy load first. */
    assert(kh_worker_plan(&ctx, KH_ROLE_TRIGGER, &plan) == 0);
    assert(kh_plan_calls(&plan, calls, KH_FRAME_LOGICAL_MAX, &count) == 0);
    assert(count == 18);
    assert(kh_frame_build(TEST_BASE, TEST_MAIN, TEST_SDK, calls, count, 0, frame,
                          sizeof(frame), &proof) == 0);
    assert(proof.logical_calls == 18 && proof.native_calls == 21);
    assert(proof.logical_result_indices[11] == 12);
    assert(proof.logical_result_indices[12] == 14);
    assert(proof.logical_result_indices[13] == 16);
    assert(proof.logical_result_indices[14] == 17);
    for (uint32_t abort = 0; abort < 3; abort++) {
        uint64_t decisions[3] = {ctx.completed_decision, ctx.hole_decision,
                                 ctx.spacing_decision};
        uint32_t load = 11 + abort * 2, target = load + 1;
        uint32_t loadblk = proof.chain_offset + load * KH_FRAME_CALL_BYTES;
        uint32_t targetblk = proof.chain_offset + target * KH_FRAME_CALL_BYTES;
        assert(get64(frame, proof.slots_offset + load * 8) == TEST_SDK + KH_CODE_MEMCPY);
        /* The load writes the decision u32 into the target's arg2 slot. */
        assert(get64(frame, loadblk + 0x00) == TEST_BASE + targetblk + 0x18);
        assert(get64(frame, loadblk + 0x10) == decisions[abort]);
        assert(get64(frame, loadblk + 0x18) == 4);
        assert(get64(frame, targetblk + 0x18) == 0);
    }

    /* Fixed frames use the reserved layout. */
    assert(kh_worker_plan(&ctx, KH_ROLE_COMMIT, &plan) == 0);
    assert(kh_plan_calls(&plan, calls, KH_FRAME_LOGICAL_MAX, &count) == 0);
    assert(kh_frame_build(TEST_BASE, TEST_MAIN, TEST_SDK, calls, count, 1, frame, 0x30000,
                          &proof) == 0);
    assert(proof.bytes == 0x30000 && proof.chain_offset == KH_FRAME_FIXED_CHAIN);

    /* A dynamic first argument patches the target block's arg0 slot, and
       the jmpbuf x25 mirror points at that slot. */
    KhFrameCall dyn0 = {ctx.memcpy_fn,
                        {ctx.trigger_input, ctx.zero_byte, ctx.hole_decision, 0},
                        1u << 0};
    assert(kh_frame_build(TEST_BASE, TEST_MAIN, TEST_SDK, &dyn0, 1, 0, frame,
                          sizeof(frame), &proof) == 0);
    assert(proof.native_calls == 2);
    assert(get64(frame, 0x30) ==
           TEST_BASE + proof.chain_offset + KH_FRAME_CALL_BYTES + 0x00);

    /* Every malformed frame is refused. */
    assert(kh_frame_build(TEST_BASE + 1, TEST_MAIN, TEST_SDK, calls, count, 0, frame,
                          sizeof(frame), &proof) == -1);
    assert(kh_frame_build(TEST_BASE, TEST_MAIN + 1, TEST_SDK, calls, count, 0, frame,
                          sizeof(frame), &proof) == -1);
    assert(kh_frame_build(TEST_BASE, TEST_MAIN, TEST_SDK + 1, calls, count, 0, frame,
                          sizeof(frame), &proof) == -1);
    assert(kh_frame_build(TEST_BASE, TEST_MAIN, TEST_SDK, calls, 0, 0, frame,
                          sizeof(frame), &proof) == -1);
    assert(kh_frame_build(TEST_BASE, TEST_MAIN, TEST_SDK, calls, count, 0, frame, 0x100,
                          &proof) == -1);
    assert(kh_frame_build(TEST_BASE, TEST_MAIN, TEST_SDK, calls, count, 0, NULL,
                          sizeof(frame), &proof) == -1);
    KhFrameCall bad = calls[0];
    bad.function = TEST_SDK - 4;
    assert(kh_frame_build(TEST_BASE, TEST_MAIN, TEST_SDK, &bad, 1, 0, frame, sizeof(frame),
                          &proof) == -1);
    bad = calls[0];
    bad.dynamic = 1u << 0;
    assert(kh_frame_build(TEST_BASE, TEST_MAIN, TEST_SDK, &bad, 1, 1, frame, sizeof(frame),
                          &proof) == -1);
    bad.args[0] = 0;
    assert(kh_frame_build(TEST_BASE, TEST_MAIN, TEST_SDK, &bad, 1, 0, frame, sizeof(frame),
                          &proof) == -1);
    bad.args[0] = 0x1002;
    assert(kh_frame_build(TEST_BASE, TEST_MAIN, TEST_SDK, &bad, 1, 0, frame, sizeof(frame),
                          &proof) == -1);
    /* A dynamic source above 4 GiB is fine: the load is a full-width memcpy. */
    bad.args[0] = 0x100000000ULL;
    assert(kh_frame_build(TEST_BASE, TEST_MAIN, TEST_SDK, &bad, 1, 0, frame, sizeof(frame),
                          &proof) == 0);
    bad.args[0] = 0x1000;
    bad.dynamic = 1u << 4;
    assert(kh_frame_build(TEST_BASE, TEST_MAIN, TEST_SDK, &bad, 1, 0, frame, sizeof(frame),
                          &proof) == -1);
    assert(kh_plan_calls(&plan, calls, count - 1, &count) == -1);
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

static void test_commit_delay_override(void) {
    KhWorkerContext c2;
    kh_worker_context(&c2, 0x1000000ULL, 0x2000000ULL);
    assert(c2.commit_delay_ns == 0);
    c2.commit_delay_ns = 4000000ULL;
    KhPlan cp0, cp1;
    assert(kh_worker_plan(&c2, KH_ROLE_COMMIT, &cp0) == 0);
    assert(kh_worker_plan(&c2, KH_ROLE_CANARY, &cp1) == 0);
    assert(cp0.steps[1].kind == KH_STEP_SLEEP && cp0.steps[1].args[0] == 4000000ULL);
    assert(cp1.steps[1].kind == KH_STEP_SLEEP && cp1.steps[1].args[0] == 1000000ULL);
}

static void test_mini_pin_plans(void) {
    KhWorkerContext ctx;
    kh_worker_context(&ctx, 0x1000000ULL, 0x2000000ULL);
    for (uint32_t i = 0; i < KH_WORKER_COUNT; i++) {
        ctx.clients[i] = 0x800 + i;
    }
    ctx.clients[KH_ROLE_RELEASE] = 0x5555;
    for (uint32_t role = 0; role < KH_WORKER_COUNT; role++) {
        KhPlan p;
        assert(kh_worker_mini_pin_plan(&ctx, role, &p) == 0);
        assert(p.count > 0 && p.count <= KH_WORKER_MAX_STEPS);
        assert(p.steps[0].kind == KH_STEP_WAIT &&
               p.steps[0].args[0] == ctx.gates[KH_GATE_MASTER]);
        int has_send = 0, sets_completed = 0, sets_hole_finished = 0;
        for (uint32_t s = 0; s < p.count; s++) {
            const KhStep *st = &p.steps[s];
            if (st->kind == KH_STEP_SEND) has_send++;
            if (st->kind == KH_STEP_SET_BYTE && st->args[0] == ctx.completed_flag)
                sets_completed++;
            if (st->kind == KH_STEP_SET_BYTE && st->args[0] == ctx.hole_finished)
                sets_hole_finished++;
        }
        assert(!sets_hole_finished);
        if (role == KH_ROLE_COMMIT) {
            assert(p.steps[1].kind == KH_STEP_SLEEP && p.steps[1].args[0] == 0);
            assert(has_send == 1 && sets_completed == 1);
            for (uint32_t s = 0; s < p.count; s++)
                if (p.steps[s].kind == KH_STEP_SEND) {
                    assert(p.steps[s].args[0] == ctx.clients[KH_ROLE_COMMIT]);
                    assert(p.steps[s].args[1] == ctx.requests[KH_ROLE_COMMIT]);
                }
        } else if (role == KH_ROLE_CANARY) {
            assert(p.steps[1].kind == KH_STEP_SLEEP && p.steps[1].args[0] == 300000);
            assert(has_send == 1 && sets_completed == 1);
        } else if (role == KH_ROLE_RELEASE) {
            assert(p.steps[1].kind == KH_STEP_SLEEP && p.steps[1].args[0] == 400000);
            /* pin, clearReport, preRelease on ctx->root, then main release send */
            assert(has_send == 4 && sets_completed == 0);
            for (uint32_t s = 0; s < p.count; s++)
                if (p.steps[s].kind == KH_STEP_SEND && p.steps[s].args[1] == ctx.requests[role])
                    assert(p.steps[s].args[0] == 0x5555);
        } else {
            /* Inactive roles park on master and only write their own scratch byte. */
            assert(has_send == 0 && sets_completed == 0 && p.count == 2);
            assert(p.steps[1].kind == KH_STEP_SET_BYTE &&
                   p.steps[1].args[0] > ctx.completed_flag + 0x20);
        }
    }
}

static int find_step(const KhPlan *plan, KhStepKind kind, uint64_t arg0) {
    for (uint32_t i = 0; i < plan->count; i++)
        if (plan->steps[i].kind == kind && plan->steps[i].args[0] == arg0) return (int)i;
    return -1;
}

static int find_send(const KhPlan *plan) {
    for (uint32_t i = 0; i < plan->count; i++)
        if (plan->steps[i].kind == KH_STEP_SEND) return (int)i;
    return -1;
}

static void test_positive_wave_order(void) {
    KhWorkerContext ctx = context();
    ctx.guard_dose = 4;
    ctx.commit_gate_mode = 1;
    ctx.hole_after_sample = 1;
    ctx.post_guard_sleep_ns = 300000ULL;
    ctx.delay_override[6] = 800000ULL;
    ctx.delay_override[9] = 1200000ULL;
    KhPlan plans[KH_WORKER_COUNT];
    assert(kh_worker_plans(&ctx, plans) == 0);

    /* Commit signals COMMIT_LAUNCHED immediately before its send. */
    int commit_sig = find_step(&plans[KH_ROLE_COMMIT], KH_STEP_SIGNAL,
                               ctx.gates[KH_GATE_COMMIT_LAUNCHED]);
    int commit_send = find_send(&plans[KH_ROLE_COMMIT]);
    assert(commit_sig >= 0 && commit_send > commit_sig);

    /* Every other FS sender waits COMMIT_LAUNCHED before its delay. */
    for (uint32_t role = KH_ROLE_TAIL0; role <= KH_ROLE_GUARD1; role++) {
        int gate = find_step(&plans[role], KH_STEP_WAIT,
                             ctx.gates[KH_GATE_COMMIT_LAUNCHED]);
        int send = -1;
        for (uint32_t i = 0; i < plans[role].count; i++)
            if (plans[role].steps[i].kind == KH_STEP_SEND) send = (int)i;
        assert(gate >= 0 && send > gate);
    }

    /* Hole waits the trigger sample gate; canary/guards do not. */
    KhPlan *hole = &plans[KH_ROLE_HOLE];
    int hole_gate = find_step(hole, KH_STEP_WAIT, ctx.gates[KH_GATE_TRIGGER_SAMPLED]);
    int hole_send = find_send(hole);
    int hole_commit = find_step(hole, KH_STEP_WAIT, ctx.gates[KH_GATE_COMMIT_LAUNCHED]);
    assert(hole_gate >= 0 && hole_send > hole_gate && hole_commit < 0);

    KhPlan *canary = &plans[KH_ROLE_CANARY];
    int canary_commit = find_step(canary, KH_STEP_WAIT, ctx.gates[KH_GATE_COMMIT_LAUNCHED]);
    int canary_gate = find_step(canary, KH_STEP_WAIT, ctx.gates[KH_GATE_TRIGGER_SAMPLED]);
    int canary_sleep = find_step(canary, KH_STEP_SLEEP, 800000ULL);
    int canary_send = find_send(canary);
    assert(canary_commit >= 0 && canary_sleep > canary_commit && canary_send > canary_sleep);
    assert(canary_gate < 0);

    KhPlan *guard1 = &plans[KH_ROLE_GUARD1];
    int g1_group = find_step(guard1, KH_STEP_WAIT, ctx.gates[KH_GATE_GROUP_RELEASED]);
    int g1_gate = find_step(guard1, KH_STEP_WAIT, ctx.gates[KH_GATE_TRIGGER_SAMPLED]);
    int g1_sleep = find_step(guard1, KH_STEP_SLEEP, 250000ULL);
    int g1_sample = step_index(guard1, "sampleReceiveOrder");
    int g1_launch = find_step(guard1, KH_STEP_SIGNAL, ctx.gates[KH_GATE_GUARD_LAUNCHED]);
    int g1_send = find_send(guard1);
    assert(g1_group >= 0 && g1_sleep > g1_group && g1_sample > g1_sleep &&
           g1_launch > g1_sample && g1_send > g1_launch && g1_gate < 0);

    /* Trigger samples all three decisions, signals TRIGGER_SAMPLED, then
       waits for the gated hole read before sending. */
    KhPlan *trig = &plans[KH_ROLE_TRIGGER];
    int t_group = find_step(trig, KH_STEP_WAIT, ctx.gates[KH_GATE_GROUP_RELEASED]);
    int t_guard = find_step(trig, KH_STEP_WAIT, ctx.gates[KH_GATE_GUARD_LAUNCHED]);
    int t_sleep = find_step(trig, KH_STEP_SLEEP, 300000ULL);
    int t_spacing = step_index(trig, "sampleMinimumSpacing");
    int t_completed = step_index(trig, "sampleCompleted");
    int t_early = step_index(trig, "sampleEarlyHole");
    int t_signal = find_step(trig, KH_STEP_SIGNAL, ctx.gates[KH_GATE_TRIGGER_SAMPLED]);
    int t_hole = find_step(trig, KH_STEP_WAIT, ctx.gates[KH_GATE_HOLE_DONE]);
    int t_send = find_send(trig);
    assert(t_group >= 0 && t_guard > t_group && t_sleep > t_guard &&
           t_spacing > t_sleep && t_completed > t_spacing && t_early > t_completed &&
           t_signal > t_early && t_hole > t_signal && t_send > t_hole);

    /* Early tails wait only on master and skip completedFlag; commit/canary
       still use the commit-launch gate. */
    KhWorkerContext early = context();
    early.guard_dose = 4;
    early.commit_gate_mode = 1;
    early.early_tails = 1;
    early.hole_after_sample = 1;
    KhPlan early_plans[KH_WORKER_COUNT];
    assert(kh_worker_plans(&early, early_plans) == 0);
    int tail_commit_gate = find_step(&early_plans[KH_ROLE_TAIL0], KH_STEP_WAIT,
                                     early.gates[KH_GATE_COMMIT_LAUNCHED]);
    int tail_completed = find_step(&early_plans[KH_ROLE_TAIL0], KH_STEP_SET_BYTE,
                                   early.completed_flag);
    int canary_commit_gate = find_step(&early_plans[KH_ROLE_CANARY], KH_STEP_WAIT,
                                       early.gates[KH_GATE_COMMIT_LAUNCHED]);
    int commit_ready = find_step(&early_plans[KH_ROLE_COMMIT], KH_STEP_SIGNAL,
                                 early.gates[KH_GATE_COMMIT_LAUNCHED]);
    assert(tail_commit_gate < 0 && tail_completed < 0);
    assert(canary_commit_gate >= 0 && commit_ready >= 0);

    /* Post-commit gate mode: held roles wait COMMIT_DONE, canary also waits
       TRIGGER_SAMPLED; commit signals COMMIT_DONE and skips completedFlag. */
    KhWorkerContext post = context();
    post.guard_dose = 4;
    post.commit_gate_mode = 1;
    post.commit_done_gate = 1;
    post.early_tails = 1;
    post.hole_after_sample = 1;
    post.canary_after_sample = 1;
    KhPlan post_plans[KH_WORKER_COUNT];
    assert(kh_worker_plans(&post, post_plans) == 0);
    int commit_done = find_step(&post_plans[KH_ROLE_COMMIT], KH_STEP_SIGNAL,
                                post.gates[KH_GATE_COMMIT_DONE]);
    int commit_completed = find_step(&post_plans[KH_ROLE_COMMIT], KH_STEP_SET_BYTE,
                                     post.completed_flag);
    int canary_done = find_step(&post_plans[KH_ROLE_CANARY], KH_STEP_WAIT,
                                post.gates[KH_GATE_COMMIT_DONE]);
    int canary_sample = find_step(&post_plans[KH_ROLE_CANARY], KH_STEP_WAIT,
                                  post.gates[KH_GATE_TRIGGER_SAMPLED]);
    int guard_done = find_step(&post_plans[KH_ROLE_GUARD1], KH_STEP_WAIT,
                               post.gates[KH_GATE_COMMIT_DONE]);
    int release_launch = find_step(&post_plans[KH_ROLE_RELEASE], KH_STEP_WAIT,
                                   post.gates[KH_GATE_COMMIT_LAUNCHED]);
    assert(commit_done >= 0 && commit_completed < 0);
    assert(canary_done >= 0 && canary_sample >= 0 && guard_done >= 0);
    assert(release_launch >= 0);

    /* Reference production wave: trigger waits MASTER directly (no ARM
       prefix / 40 ms local sleep) and active roles use reference delays. */
    KhWorkerContext ref = context();
    ref.reference_wave = 1;
    ref.guard_dose = 4;
    KhPlan ref_trigger;
    assert(kh_worker_plan(&ref, KH_ROLE_TRIGGER, &ref_trigger) == 0);
    assert(ref_trigger.steps[0].kind == KH_STEP_WAIT &&
           ref_trigger.steps[0].args[0] == ref.gates[KH_GATE_MASTER]);
    for (uint32_t i = 0; i < ref_trigger.count; i++) {
        const KhStep *st = &ref_trigger.steps[i];
        assert(!(st->kind == KH_STEP_WAIT && st->args[0] == ref.gates[KH_GATE_ARM]));
        assert(!(st->kind == KH_STEP_TICK && st->name &&
                 strcmp(st->name, "localArmWake") == 0));
    }
    KhPlan ref_canary;
    assert(kh_worker_plan(&ref, KH_ROLE_CANARY, &ref_canary) == 0);
    assert(ref_canary.steps[0].kind == KH_STEP_WAIT &&
           ref_canary.steps[0].args[0] == ref.gates[KH_GATE_MASTER]);

    /* Diagnostic no-tail control: all tails park and the trigger must not
       deadlock waiting for a done gate that no worker will signal. */
    KhWorkerContext none = post;
    none.tail_gate_mode = 1;
    none.active_tails = 0;
    none.park_tails = 0xf;
    none.hole_after_sample = 0;
    none.canary_after_sample = 0;
    KhPlan none_plans[KH_WORKER_COUNT];
    assert(kh_worker_plans(&none, none_plans) == 0);
    for (uint32_t role = KH_ROLE_TAIL0; role <= KH_ROLE_TAIL3; role++)
        assert(find_send(&none_plans[role]) < 0);
    static const uint32_t done_gates[] = {
        KH_GATE_TRIGGER_SAMPLED, KH_GATE_TAIL1_DONE,
        KH_GATE_TAIL2_DONE, KH_GATE_TAIL3_DONE,
    };
    for (uint32_t i = 0; i < sizeof(done_gates) / sizeof(done_gates[0]); i++)
        assert(find_step(&none_plans[KH_ROLE_TRIGGER], KH_STEP_WAIT,
                         none.gates[done_gates[i]]) < 0);
    assert(find_step(&none_plans[KH_ROLE_TRIGGER], KH_STEP_WAIT,
                     none.gates[KH_GATE_COMMIT_LAUNCHED]) >= 0);
}

int main(void) {
    test_context();
    test_plans();
    test_frame();
    test_frame_build();
    test_results();
    test_mini_pin_plans();
    test_commit_delay_override();
    test_positive_wave_order();
    {
        KhWorkerContext c5;
        kh_worker_context(&c5, 0x1000000ULL, 0x2000000ULL);
        c5.park_fillers = 1;
        KhPlan fp;
        assert(kh_worker_plan(&c5, KH_ROLE_FILLER0, &fp) == 0 && fp.count == 2);
        int sends = 0;
        for (uint32_t si = 0; si < fp.count; si++)
            if (fp.steps[si].kind == KH_STEP_SEND) sends++;
        assert(sends == 0);
        assert(kh_worker_plan(&c5, KH_ROLE_GUARD0, &fp) == 0);
        sends = 0;
        for (uint32_t si = 0; si < fp.count; si++)
            if (fp.steps[si].kind == KH_STEP_SEND) sends++;
        assert(sends == 1);
    }
    {
        KhWorkerContext u = context();
        u.upstream_full = 1;
        u.commit_gate_mode = 1;
        u.abort_after_hole = 1;
        u.skip_release_probes = 1;
        u.guard_dose = 2;
        u.post_guard_sleep_ns = 400000ULL;
        u.hole_hold_ns = 2500000ULL;
        u.delay_override[1] = 300000ULL;
        u.delay_override[2] = 50000ULL;
        KhPlan up[KH_WORKER_COUNT];
        assert(kh_worker_plans(&u, up) == 0);
        int c_sig = find_step(&up[KH_ROLE_COMMIT], KH_STEP_SIGNAL,
                              u.gates[KH_GATE_COMMIT_LAUNCHED]);
        int c_send = find_send(&up[KH_ROLE_COMMIT]);
        assert(c_sig >= 0 && c_send > c_sig);
        int h_wait = find_step(&up[KH_ROLE_HOLE], KH_STEP_WAIT,
                               u.gates[KH_GATE_COMMIT_LAUNCHED]);
        int h_sig = find_step(&up[KH_ROLE_HOLE], KH_STEP_SIGNAL,
                              u.gates[KH_GATE_TRIGGER_SAMPLED]);
        int h_send = find_send(&up[KH_ROLE_HOLE]);
        assert(h_wait >= 0 && h_sig > h_wait && h_send > h_sig);
        int hole_sends = 0;
        for (uint32_t i = 0; i < up[KH_ROLE_HOLE].count; i++)
            if (up[KH_ROLE_HOLE].steps[i].kind == KH_STEP_SEND) hole_sends++;
        assert(hole_sends == 1);
        int h_hold = find_step(&up[KH_ROLE_HOLE], KH_STEP_SLEEP, 2500000ULL);
        int h_tick_end = -1;
        for (uint32_t i = h_send + 1; i < up[KH_ROLE_HOLE].count; i++)
            if (up[KH_ROLE_HOLE].steps[i].kind == KH_STEP_TICK &&
                strcmp(up[KH_ROLE_HOLE].steps[i].name, "end") == 0) {
                h_tick_end = (int)i;
                break;
            }
        assert(h_hold > h_send && h_tick_end > h_hold);
        for (uint32_t role = KH_ROLE_TAIL0; role <= KH_ROLE_RELEASE; role++) {
            const KhPlan *pp = &up[role];
            int cw = find_step(pp, KH_STEP_WAIT, u.gates[KH_GATE_COMMIT_LAUNCHED]);
            int hw = find_step(pp, KH_STEP_WAIT, u.gates[KH_GATE_TRIGGER_SAMPLED]);
            int ps = find_send(pp);
            assert(cw >= 0 && hw > cw && ps > hw);
            assert(find_step(pp, KH_STEP_SLEEP, 0) < 0);
        }
        const KhPlan *up_rel = &up[KH_ROLE_RELEASE];
        int rel_sends = 0;
        for (uint32_t i = 0; i < up_rel->count; i++)
            if (up_rel->steps[i].kind == KH_STEP_SEND) rel_sends++;
        assert(rel_sends == 1);
        const KhPlan *g0 = &up[KH_ROLE_GUARD0];
        const KhPlan *g1 = &up[KH_ROLE_GUARD1];
        assert(find_step(g0, KH_STEP_WAIT, u.gates[KH_GATE_TRIGGER_SAMPLED]) >= 0);
        assert(find_step(g0, KH_STEP_WAIT, u.gates[KH_GATE_GROUP_RELEASED]) >= 0);
        assert(find_step(g0, KH_STEP_SLEEP, 0) >= 0);
        assert(find_step(g1, KH_STEP_WAIT, u.gates[KH_GATE_TRIGGER_SAMPLED]) >= 0);
        assert(find_step(g1, KH_STEP_WAIT, u.gates[KH_GATE_GROUP_RELEASED]) >= 0);
        assert(find_step(g1, KH_STEP_SLEEP, 150000ULL) >= 0);
        const KhPlan *ut = &up[KH_ROLE_TRIGGER];
        assert(find_step(ut, KH_STEP_WAIT, u.gates[KH_GATE_GROUP_RELEASED]) >= 0);
        assert(find_step(ut, KH_STEP_WAIT, u.gates[KH_GATE_GUARD_LAUNCHED]) >= 0);
        int ug = find_step(ut, KH_STEP_WAIT, u.gates[KH_GATE_GUARD_LAUNCHED]);
        int us = find_step(ut, KH_STEP_SLEEP, 400000ULL);
        int uh = find_step(ut, KH_STEP_WAIT, u.gates[KH_GATE_HOLE_DONE]);
        assert(us > ug && uh > us && find_send(ut) > uh);
    }
    {
        KhWorkerContext c3;
        kh_worker_context(&c3, 0x1000000ULL, 0x2000000ULL);
        c3.skip_hole_done_wait = 1;
        c3.trigger_extra_delay_ns = 250000ULL;
        KhPlan tp;
        assert(kh_worker_plan(&c3, KH_ROLE_TRIGGER, &tp) == 0);
        int has_hole_wait = 0;
        for (uint32_t s = 0; s < tp.count; s++)
            if (tp.steps[s].kind == KH_STEP_WAIT && tp.steps[s].args[0] == c3.gates[KH_GATE_HOLE_DONE])
                has_hole_wait++;
        assert(has_hole_wait == 0);
        /* Default (skip=0) still includes holeDone wait. */
        KhWorkerContext c4;
        kh_worker_context(&c4, 0x1000000ULL, 0x2000000ULL);
        assert(kh_worker_plan(&c4, KH_ROLE_TRIGGER, &tp) == 0);
        has_hole_wait = 0;
        for (uint32_t s = 0; s < tp.count; s++)
            if (tp.steps[s].kind == KH_STEP_WAIT && tp.steps[s].args[0] == c4.gates[KH_GATE_HOLE_DONE])
                has_hole_wait++;
        assert(has_hole_wait == 1);
    }
    {
        KhWorkerContext m = context();
        m.assembly_minimal = 1;
        m.commit_gate_mode = 1;
        m.abort_after_hole = 1;
        m.skip_hole_aborts = 1;
        m.active_tails = 4;
        m.guard_dose = 4;
        m.park_roles = 0xfc0u;
        KhPlan mp[KH_WORKER_COUNT];
        assert(kh_worker_plans(&m, mp) == 0);
        int c_sig = find_step(&mp[KH_ROLE_COMMIT], KH_STEP_SIGNAL,
                              m.gates[KH_GATE_COMMIT_LAUNCHED]);
        int c_send = find_send(&mp[KH_ROLE_COMMIT]);
        assert(c_sig >= 0 && c_send > c_sig);
        int h_wait = find_step(&mp[KH_ROLE_HOLE], KH_STEP_WAIT,
                               m.gates[KH_GATE_COMMIT_LAUNCHED]);
        int h_sig = find_step(&mp[KH_ROLE_HOLE], KH_STEP_SIGNAL,
                              m.gates[KH_GATE_TRIGGER_SAMPLED]);
        int h_send = find_send(&mp[KH_ROLE_HOLE]);
        assert(h_wait >= 0 && h_sig > h_wait && h_send > h_sig);
        assert(find_step(&mp[KH_ROLE_HOLE], KH_STEP_SLEEP, 0) < 0);
        for (uint32_t ti = 0; ti < 4; ti++) {
            const KhPlan *tp = &mp[KH_ROLE_TAIL0 + ti];
            int tw = find_step(tp, KH_STEP_WAIT, m.gates[KH_GATE_COMMIT_LAUNCHED]);
            int th = find_step(tp, KH_STEP_WAIT, m.gates[KH_GATE_TRIGGER_SAMPLED]);
            int ts = find_send(tp);
            assert(tw >= 0 && th > tw && ts > th);
            assert(find_step(tp, KH_STEP_SLEEP, 0) < 0);
        }
        const KhPlan *trig = &mp[KH_ROLE_TRIGGER];
        assert(find_step(trig, KH_STEP_WAIT, m.gates[KH_GATE_GROUP_RELEASED]) < 0);
        assert(find_step(trig, KH_STEP_WAIT, m.gates[KH_GATE_GUARD_LAUNCHED]) < 0);
        int hole_wait = find_step(trig, KH_STEP_WAIT, m.gates[KH_GATE_HOLE_DONE]);
        int trig_send = find_send(trig);
        assert(hole_wait >= 0 && trig_send > hole_wait);
        for (uint32_t role = KH_ROLE_CANARY; role <= KH_ROLE_GUARD1; role++) {
            assert(m.park_roles & (1u << role));
            assert(find_send(&mp[role]) < 0);
        }
    }
    puts("test_worker: ok");
    return 0;
}
