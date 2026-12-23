#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "gate.h"

static KhWorkerContext context(void) {
    KhWorkerContext ctx;
    kh_worker_context(&ctx, 0x10000000ULL, 0x50000000ULL);
    for (uint32_t i = 0; i < KH_WORKER_COUNT; i++) ctx.clients[i] = 0x100 + i;
    ctx.root = 0x40;
    return ctx;
}

static void test_event(void) {
    KhEvent event;
    kh_event_init(&event);
    assert(event.manual_reset == 1);
    assert(event.signaled == 0 && event.waiters == 0 && event.inits == 1);
    assert(kh_event_try_wait(&event) == 0);
    assert(kh_event_wait(&event) == 1);
    assert(kh_event_wait(&event) == 1);
    assert(event.waiters == 2);
    assert(kh_event_signal(&event) == 0);
    assert(event.signaled == 1 && event.waiters == 0 && event.wakes == 2);
    /* A manual-reset event stays signaled until cleared. */
    assert(kh_event_wait(&event) == 0);
    assert(kh_event_try_wait(&event) == 1);
    assert(kh_event_clear(&event) == 0);
    assert(kh_event_try_wait(&event) == 0);
    assert(kh_event_wait(&event) == 1);
    /* No waiter may remain at finalize. */
    assert(kh_event_finalize(&event) == -1);
    assert(kh_event_signal(&event) == 0);
    assert(kh_event_finalize(&event) == 0);
    assert(kh_event_finalize(&event) == -1);
    assert(kh_event_signal(&event) == -1);
    assert(kh_event_wait(&event) == -1);
    assert(kh_event_clear(&event) == -1);
    assert(kh_event_try_wait(&event) == -1);
    assert(kh_event_signal(NULL) == -1);

    assert(kh_event_address_ok(0x2000, 0, 0x2400000));
    assert(kh_event_address_ok(0x2400000 - 8, 0, 0x2400000));
    assert(!kh_event_address_ok(0x2004, 0, 0x2400000));
    assert(!kh_event_address_ok(0x2400000 - 4, 0, 0x2400000));
    assert(!kh_event_address_ok(0x2400000, 0, 0x2400000));
    assert(!kh_event_address_ok(0x1000, 0x2000, 0x1000));
}

static void test_gates(void) {
    KhWorkerContext ctx = context();
    KhGates gates;
    kh_gates_init(&gates, ctx.gates);
    for (uint32_t i = 0; i < KH_GATE_COUNT; i++) {
        assert(gates.events[i].manual_reset == 1);
        assert(gates.events[i].signaled == 0);
    }
    assert(kh_gate_find(&gates, ctx.gates[KH_GATE_MASTER]) == KH_GATE_MASTER);
    assert(kh_gate_find(&gates, ctx.gates[KH_GATE_ARM]) == KH_GATE_ARM);
    assert(kh_gate_find(&gates, 0) == KH_GATE_COUNT);
    assert(kh_gate_find(&gates, 0xdead) == KH_GATE_COUNT);
    assert(kh_gates_signal(&gates, KH_GATE_COUNT) == -1);
    assert(kh_gates_wait(&gates, KH_GATE_COUNT) == -1);

    /* Twelve workers park on master while the trigger parks on arm. */
    kh_gates_clear(&gates);
    uint32_t blocked = 0;
    for (uint32_t role = 0; role < KH_WORKER_COUNT; role++)
        if (role != KH_ROLE_TRIGGER) blocked += (kh_gates_wait(&gates, KH_GATE_MASTER) == 1);
    assert(blocked == 12);
    assert(gates.events[KH_GATE_MASTER].waiters == 12);
    assert(kh_gates_wait(&gates, KH_GATE_ARM) == 1);

    /* The host arms the trigger, the trigger releases the master gate. */
    assert(kh_gates_signal(&gates, KH_GATE_ARM) == 0);
    assert(gates.events[KH_GATE_ARM].wakes == 1);
    assert(gates.events[KH_GATE_ARM].waiters == 0);
    assert(kh_gates_signal(&gates, KH_GATE_MASTER) == 0);
    assert(gates.events[KH_GATE_MASTER].wakes == 12);

    /* Guards wait for the release worker; guard1 then launches the trigger. */
    assert(kh_gates_wait(&gates, KH_GATE_GROUP_RELEASED) == 1);
    assert(kh_gates_wait(&gates, KH_GATE_GROUP_RELEASED) == 1);
    assert(gates.events[KH_GATE_GROUP_RELEASED].waiters == 2);
    assert(kh_gates_signal(&gates, KH_GATE_GROUP_RELEASED) == 0);
    assert(gates.events[KH_GATE_GROUP_RELEASED].wakes == 2);
    assert(kh_gates_wait(&gates, KH_GATE_GUARD_LAUNCHED) == 1);
    assert(kh_gates_signal(&gates, KH_GATE_GUARD_LAUNCHED) == 0);
    assert(kh_gates_wait(&gates, KH_GATE_HOLE_DONE) == 1);
    assert(kh_gates_signal(&gates, KH_GATE_HOLE_DONE) == 0);

    /* No blocked waiters remain, so the set can be finalized. */
    assert(kh_gates_finalize(&gates) == 0);

    /* A blocked gate refuses finalize. */
    kh_gates_init(&gates, ctx.gates);
    assert(kh_gates_wait(&gates, KH_GATE_MASTER) == 1);
    assert(kh_gates_finalize(&gates) == -1);
}

static void test_plan_audit(void) {
    KhWorkerContext ctx = context();
    KhGates gates;
    KhPlan plans[KH_WORKER_COUNT];
    kh_gates_init(&gates, ctx.gates);
    assert(kh_worker_plans(&ctx, plans) == 0);
    assert(kh_gate_plans_check(plans, &gates) == 0);

    KhGateTrace trace;
    assert(kh_gate_trace(plans, &gates, &trace) == 0);
    assert(trace.gate_steps == 22); /* 13 master, 1 arm, 4 group, 2 guard, 2 hole */
    assert(trace.waits[KH_GATE_MASTER][KH_ROLE_COMMIT] == 1);
    assert(trace.signals[KH_GATE_MASTER][KH_ROLE_TRIGGER] == 1);

    /* A missing guard0 group wait is a group reason. */
    KhPlan bad[KH_WORKER_COUNT];
    memcpy(bad, plans, sizeof(bad));
    for (uint32_t i = 0; i < bad[KH_ROLE_GUARD0].count; i++) {
        KhStep *step = &bad[KH_ROLE_GUARD0].steps[i];
        if (step->kind == KH_STEP_WAIT && step->args[0] == ctx.gates[KH_GATE_GROUP_RELEASED]) {
            *step = kh_step_tick(ctx.tick_fn, "mutated");
            break;
        }
    }
    assert(kh_gate_plans_check(bad, &gates) & KH_GATE_REASON_GROUP);

    /* A worker may never signal the arm gate (the host owns it). */
    memcpy(bad, plans, sizeof(bad));
    assert(kh_plan_push(&bad[KH_ROLE_TRIGGER],
                        kh_step_signal(ctx.signal_fn, ctx.gates[KH_GATE_ARM])) == 0);
    assert(kh_gate_plans_check(bad, &gates) & KH_GATE_REASON_ARM);

    /* Trigger waits must stay in release order. */
    memcpy(bad, plans, sizeof(bad));
    int group = -1, guard = -1;
    for (uint32_t i = 0; i < bad[KH_ROLE_TRIGGER].count; i++) {
        KhStep *step = &bad[KH_ROLE_TRIGGER].steps[i];
        if (step->kind != KH_STEP_WAIT) continue;
        if (step->args[0] == ctx.gates[KH_GATE_GROUP_RELEASED]) group = (int)i;
        if (step->args[0] == ctx.gates[KH_GATE_GUARD_LAUNCHED]) guard = (int)i;
    }
    assert(group >= 0 && guard > group);
    KhStep swap = bad[KH_ROLE_TRIGGER].steps[group];
    bad[KH_ROLE_TRIGGER].steps[group] = bad[KH_ROLE_TRIGGER].steps[guard];
    bad[KH_ROLE_TRIGGER].steps[guard] = swap;
    assert(kh_gate_plans_check(bad, &gates) & KH_GATE_REASON_ORDER);

    /* An unknown gate address is refused, not ignored. */
    memcpy(bad, plans, sizeof(bad));
    bad[KH_ROLE_COMMIT].steps[0].args[0] = 0xdead;
    assert(kh_gate_plans_check(bad, &gates) & KH_GATE_REASON_ADDRESS);

    /* A missing role plan is refused. */
    memcpy(bad, plans, sizeof(bad));
    bad[KH_ROLE_CANARY].count = 0;
    assert(kh_gate_plans_check(bad, &gates) & KH_GATE_REASON_ROLE);

    /* The hole worker owns holeDone; guard1 owns guardLaunched. */
    memcpy(bad, plans, sizeof(bad));
    for (uint32_t i = 0; i < bad[KH_ROLE_HOLE].count; i++) {
        KhStep *step = &bad[KH_ROLE_HOLE].steps[i];
        if (step->kind == KH_STEP_SIGNAL) step->args[0] = ctx.gates[KH_GATE_GUARD_LAUNCHED];
    }
    uint32_t reasons = kh_gate_plans_check(bad, &gates);
    assert(reasons & KH_GATE_REASON_HOLE);
    assert(reasons & KH_GATE_REASON_GUARD);
}

int main(void) {
    test_event();
    test_gates();
    test_plan_audit();
    puts("test_gate: ok");
    return 0;
}
