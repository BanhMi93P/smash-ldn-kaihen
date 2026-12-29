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

    /* IPC replies surface the first data word and the moved handles followed
       by copies, like CONTROL (one copy at 12, one move at 16, data at 48). */
    uint8_t ipc_objects[0x80 + 0x100];
    memset(ipc_objects, 0, sizeof(ipc_objects));
    memcpy(ipc_objects + 0x80 + 32, "SFCO", 4);
    wr32(ipc_objects + 0x80 + 4, 0x80000000);            /* special header follows */
    wr32(ipc_objects + 0x80 + 8, (1u << 1) | (1u << 5)); /* one copy, one move */
    wr32(ipc_objects + 0x80 + 12, 0x1111);               /* copy */
    wr32(ipc_objects + 0x80 + 16, 0x2222);               /* move */
    wr32(ipc_objects + 0x80 + 48, 0x77);                 /* data0 */
    assert(kh_exec_parse(&ipc, ipc_objects, sizeof(ipc_objects), &result) == 0);
    assert(result.ok && result.data0 == 0x77);
    assert(result.object_count == 2 && result.objects[0] == 0x2222 &&
           result.objects[1] == 0x1111);

    /* A nonzero send rc is a failure even with a plausible reply. */
    wr64(reply + 0x28, 0x1234);
    assert(kh_exec_parse(&ipc, reply, sizeof(reply), &result) == 0);
    assert(!result.ok);

    /* THREAD_ACTIVITY: raw SVC Result from the single 8-byte exfil. */
    uint8_t act[8];
    KhOp act_op = {0};
    act_op.kind = KH_OP_THREAD_ACTIVITY;
    act_op.id = 11;
    wr64(act, 0);
    assert(kh_exec_parse(&act_op, act, sizeof(act), &result) == 0);
    assert(result.ok && result.value == 0);
    wr64(act, 0xfa01);
    assert(kh_exec_parse(&act_op, act, sizeof(act), &result) == 0);
    assert(result.ok && result.value == 0xfa01);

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

    /* CONTROL: status (0x80) then a plain SFCO reply with one moved handle
       and a data word (the ConvertToDomain shape). */
    uint8_t control_reply[0x80 + 0x100];
    memset(control_reply, 0, sizeof(control_reply));
    memcpy(control_reply + 0x80 + 16, "SFCO", 4);
    wr32(control_reply + 0x80 + 4, 0x80000000); /* special header follows */
    wr32(control_reply + 0x80 + 8, 0x20);        /* no pid, no copies, one move */
    wr32(control_reply + 0x80 + 12, 0x4242);     /* the moved handle */
    wr32(control_reply + 0x80 + 32, 0x8a);       /* data0 = domain root */
    KhOp control = {0};
    control.kind = KH_OP_CONTROL;
    control.id = 10;
    assert(kh_exec_parse(&control, control_reply, sizeof(control_reply), &result) == 0);
    assert(result.ok && result.data0 == 0x8a);
    assert(result.object_count == 1 && result.objects[0] == 0x4242);

    /* A lenient control op trusts only the transport result: some FS controls
       (close-object) return no CMIF reply body. */
    uint8_t raw_reply[0x80 + 0x100];
    memset(raw_reply, 0, sizeof(raw_reply));
    KhOp strict = {0};
    strict.kind = KH_OP_CONTROL;
    strict.id = 12;
    assert(kh_exec_parse(&strict, raw_reply, sizeof(raw_reply), &result) == 0);
    assert(!result.ok);
    KhOp lenient = strict;
    lenient.lenient = 1;
    assert(kh_exec_parse(&lenient, raw_reply, sizeof(raw_reply), &result) == 0);
    assert(result.ok);

    /* DOMAIN: status (0x80) then a domain reply carrying one object. */
    uint8_t domain_reply[0x80 + 0x100];
    memset(domain_reply, 0, sizeof(domain_reply));
    domain_reply[0x80 + 32] = 'S'; domain_reply[0x80 + 33] = 'F';
    domain_reply[0x80 + 34] = 'C'; domain_reply[0x80 + 35] = 'O';
    wr32(domain_reply + 0x80 + 16, 1);      /* object count */
    wr32(domain_reply + 0x80 + 48, 0x1234); /* first object id */
    KhOp domain_op = {0};
    domain_op.kind = KH_OP_DOMAIN;
    domain_op.id = 11;
    assert(kh_exec_parse(&domain_op, domain_reply, sizeof(domain_reply), &result) == 0);
    assert(result.ok && result.object_count == 1 && result.objects[0] == 0x1234);

    /* STORAGE_READ: a domain reply with the byte count, then the data packet. */
    uint8_t read_reply[0x80 + 0x100 + 8];
    memset(read_reply, 0, sizeof(read_reply));
    memcpy(read_reply + 0x80 + 32, "SFCO", 4);
    read_reply[0x80 + 48] = 4; /* byte count = 4 */
    read_reply[0x180] = 0xaa;
    read_reply[0x181] = 0xbb;
    read_reply[0x182] = 0xcc;
    read_reply[0x183] = 0xdd;
    KhOp storage = {0};
    storage.kind = KH_OP_STORAGE_READ;
    storage.id = 13;
    storage.length = 4;
    assert(kh_exec_parse(&storage, read_reply, sizeof(read_reply), &result) == 0);
    assert(result.ok && result.data_len == 4);
    assert(result.data[0] == 0xaa && result.data[3] == 0xdd);
    /* A short data packet is never a success. */
    assert(kh_exec_parse(&storage, read_reply, 0x180, &result) == 0);
    assert(!result.ok);

    /* STORAGE_READ plain: a real IStorage handle replies with plain SFCO,
       without the domain wrapper. */
    uint8_t plain_reply[0x80 + 0x100 + 8];
    memset(plain_reply, 0, sizeof(plain_reply));
    memcpy(plain_reply + 0x80 + 16, "SFCO", 4);
    plain_reply[0x180] = 0x11;
    plain_reply[0x181] = 0x22;
    plain_reply[0x182] = 0x33;
    plain_reply[0x183] = 0x44;
    KhOp plain_storage = {0};
    plain_storage.kind = KH_OP_STORAGE_READ;
    plain_storage.id = 14;
    plain_storage.length = 4;
    plain_storage.plain = 1;
    assert(kh_exec_parse(&plain_storage, plain_reply, sizeof(plain_reply), &result) == 0);
    assert(result.ok && result.value == 0 && result.data_len == 4);
    assert(result.data[0] == 0x11 && result.data[3] == 0x44);

    /* A transport-clean read with an unparseable reply header still counts:
       the caller verifies the bytes against poison and the plain-session read. */
    uint8_t junk_reply[0x180 + 8];
    memset(junk_reply, 0, sizeof(junk_reply));
    assert(kh_exec_parse(&storage, junk_reply, sizeof(junk_reply), &result) == 0);
    assert(result.ok && result.data_len == 4);

    /* READ returns exactly the requested raw memory window, without treating
       it as an IPC status/reply pair. A short or empty window is not success. */
    uint8_t raw_read[8] = {0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11};
    KhOp raw_op = {0};
    raw_op.kind = KH_OP_READ;
    raw_op.id = 15;
    raw_op.length = sizeof(raw_read);
    assert(kh_exec_parse(&raw_op, raw_read, sizeof(raw_read), &result) == 0);
    assert(result.id == 15 && result.ok && result.data == raw_read);
    assert(result.data_len == sizeof(raw_read) && result.data[0] == 0x88 &&
           result.data[7] == 0x11);
    assert(kh_exec_parse(&raw_op, raw_read, sizeof(raw_read) - 1, &result) == 0);
    assert(!result.ok && result.data_len == sizeof(raw_read) - 1);
    raw_op.length = 0;
    assert(kh_exec_parse(&raw_op, raw_read, sizeof(raw_read), &result) == 0);
    assert(!result.ok);

    puts("test_exec: ok");
    return 0;
}
