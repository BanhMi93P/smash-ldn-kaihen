#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "app_session.h"

int main(void) {
    KhExec exec;
    KhAppSession session;
    kh_exec_init(&exec);
    kh_app_init(&session, &exec);

    KhOp op;
    assert(kh_app_open_service(&session, "fsp-srv") == 0);
    assert(kh_exec_next(&exec, &op) == 0 && op.kind == KH_OP_GETSVC);
    assert(strcmp(op.name, "fsp-srv") == 0 && session.pending_id == op.id);

    /* A successful GETSVC registers its handle, and cleanup closes it once. */
    KhOpResult good = {.id = op.id, .ok = 1, .handle = 0x5555};
    assert(kh_app_deliver(&session, &good) == 0);
    assert(session.handle_count == 1 && session.handles[0] == 0x5555);

    uint8_t packet[256];
    memset(packet, 0, sizeof(packet));
    packet[0] = 4;
    assert(kh_app_ipc(&session, 0x5555, packet) == 0);
    assert(kh_exec_next(&exec, &op) == 0 && op.kind == KH_OP_IPC && op.handle == 0x5555);

    /* Out-of-order results are refused and do not poison the session. */
    KhOpResult stale = {.id = op.id + 100, .ok = 1};
    assert(kh_app_deliver(&session, &stale) != 0);
    assert(!session.failed);

    assert(kh_app_cleanup(&session) == 0);
    assert(kh_exec_next(&exec, &op) == 0 && op.kind == KH_OP_CLOSE && op.handle == 0x5555);
    assert(kh_app_cleanup(&session) == 0); /* nothing left: no second close */

    /* Bring-up script: getsvc -> Initialize IPC -> close. */
    KhExec exec2;
    KhAppSession app;
    kh_exec_init(&exec2);
    kh_app_init(&app, &exec2);
    KhOp step;
    assert(kh_app_bringup(&app, &step) == 0 && step.kind == KH_OP_GETSVC);
    KhOpResult r1 = {.id = step.id, .ok = 1, .handle = 0x7777};
    assert(kh_app_bringup_deliver(&app, &r1) == 0 && app.service == 0x7777);
    assert(kh_app_bringup(&app, &step) == 0 && step.kind == KH_OP_IPC && step.handle == 0x7777);
    assert(step.packet[0] == 4 && step.packet[7] == 0x80 && step.packet[40] == 1);
    KhOpResult r2 = {.id = step.id, .ok = 1};
    assert(kh_app_bringup_deliver(&app, &r2) == 0);
    assert(kh_app_bringup(&app, &step) == 0 && step.kind == KH_OP_CLOSE && step.handle == 0x7777);
    KhOpResult r3 = {.id = step.id, .ok = 1};
    assert(kh_app_bringup_deliver(&app, &r3) == 0);
    assert(kh_app_bringup(&app, &step) == 1); /* finished */

    /* A failed step ends the script. */
    kh_exec_init(&exec2);
    kh_app_init(&app, &exec2);
    assert(kh_app_bringup(&app, &step) == 0);
    KhOpResult rbad = {.id = step.id, .ok = 0, .value = 1};
    assert(kh_app_bringup_deliver(&app, &rbad) != 0);
    assert(app.handle_count == 0); /* a failed GETSVC registers no handle */
    assert(kh_app_bringup(&app, &step) != 0);

    /* A session with no queue fails closed instead of dereferencing NULL. */
    KhAppSession null_session;
    kh_app_init(&null_session, NULL);
    assert(kh_app_open_service(&null_session, "fsp-srv") != 0);
    assert(null_session.failed);

    puts("test_app_session: ok");
    return 0;
}
