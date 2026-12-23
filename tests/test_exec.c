#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "exec.h"
#include "cmif.h"

static void wr32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}
static void wr64(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (8 * i));
}

int main(void) {
    KhExec exec;
    kh_exec_init(&exec);
    KhOp op = {0}, out;
    assert(kh_exec_next(&exec, &out) == 1); /* empty */

    op.kind = KH_OP_GETSVC;
    op.id = 7;
    op.name = "fsp-srv";
    assert(kh_exec_push(&exec, &op) == 0);
    op.kind = KH_OP_CLOSE;
    op.id = 8;
    op.handle = 0x1234;
    assert(kh_exec_push(&exec, &op) == 0);
    assert(kh_exec_next(&exec, &out) == 0 && out.id == 7 && out.kind == KH_OP_GETSVC);
    assert(kh_exec_next(&exec, &out) == 0 && out.id == 8 && out.kind == KH_OP_CLOSE);
    assert(kh_exec_next(&exec, &out) == 1);
    assert(kh_exec_last(&exec, &out) == 0 && out.id == 8);
    KhExec none;
    kh_exec_init(&none);
    assert(kh_exec_last(&none, &out) == 1);

    /* Queue overflow fails instead of wrapping. */
    kh_exec_init(&exec);
    for (int i = 0; i < KH_EXEC_MAX; i++) {
        op.id = (uint32_t)i;
        assert(kh_exec_push(&exec, &op) == 0);
    }
    assert(kh_exec_push(&exec, &op) != 0);

    /* GETSVC result: rc at 0x18, handle at 0x20 in the status window. */
    uint8_t status[0x80];
    memset(status, 0, sizeof(status));
    KhOp getsvc = {0};
    getsvc.kind = KH_OP_GETSVC;
    getsvc.id = 3;
    wr64(status + 0x18, 0);
    wr32(status + 0x20, 0x5678);
    KhOpResult result;
    assert(kh_exec_parse(&getsvc, status, sizeof(status), &result) == 0);
    assert(result.id == 3 && result.ok && result.handle == 0x5678 && result.value == 0);

    /* Short status is refused. */
    assert(kh_exec_parse(&getsvc, status, 0x20, &result) != 0);

    /* IPC result: status (0x80) then a 0x100-byte SFCO reply. */
    uint8_t reply[0x80 + 0x100];
    memset(reply, 0, sizeof(reply));
    wr64(reply + 0x28, 0); /* send rc */
    memcpy(reply + 0x80 + 16, "SFCO", 4);
    KhOp ipc = {0};
    ipc.kind = KH_OP_IPC;
    ipc.id = 4;
    assert(kh_exec_parse(&ipc, reply, sizeof(reply), &result) == 0);
    assert(result.ok && result.reply_len == 0x100);
    KhCmifReply parsed;
    assert(kh_cmif_response(result.reply, result.reply_len, &parsed) == 0);

    /* A nonzero send rc is a failure even with a plausible reply. */
    wr64(reply + 0x28, 0x1234);
    assert(kh_exec_parse(&ipc, reply, sizeof(reply), &result) == 0);
    assert(!result.ok);

    /* CLOSE result: the close rc in the status window. */
    uint8_t close_status[0x80];
    memset(close_status, 0, sizeof(close_status));
    KhOp close_op = {0};
    close_op.kind = KH_OP_CLOSE;
    close_op.id = 9;
    assert(kh_exec_parse(&close_op, close_status, sizeof(close_status), &result) == 0);
    assert(result.ok);
    wr64(close_status + 0x28, 0xe01);
    assert(kh_exec_parse(&close_op, close_status, sizeof(close_status), &result) == 0);
    assert(!result.ok);

    /* DOMAIN_CONTROL: status (0x80) then a domain reply carrying one object. */
    uint8_t domain_reply[0x80 + 0x100];
    memset(domain_reply, 0, sizeof(domain_reply));
    domain_reply[0x80 + 32] = 'S'; domain_reply[0x80 + 33] = 'F';
    domain_reply[0x80 + 34] = 'C'; domain_reply[0x80 + 35] = 'O';
    wr32(domain_reply + 0x80 + 16, 1);      /* object count */
    wr32(domain_reply + 0x80 + 48, 0x1234); /* first object id */
    KhOp control = {0};
    control.kind = KH_OP_DOMAIN_CONTROL;
    control.id = 10;
    assert(kh_exec_parse(&control, domain_reply, sizeof(domain_reply), &result) == 0);
    assert(result.ok && result.object_count == 1 && result.objects[0] == 0x1234);

    puts("test_exec: ok");
    return 0;
}
