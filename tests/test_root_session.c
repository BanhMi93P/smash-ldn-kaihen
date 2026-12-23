#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "root_session.h"
#include "transport.h"

static KhOpResult ok(const KhOp *op) {
    KhOpResult r;
    memset(&r, 0, sizeof(r));
    r.id = op->id;
    r.ok = 1;
    return r;
}

/* Plain fsp-srv session up to (not including) the receive-descriptor read. */
static void run_to_plain_read(KhRootSession *root, KhAppSession *app, KhOp *op) {
    kh_root_init(root, app, 2, 0x5000);

    assert(kh_root_step(root, op) == 0 && op->kind == KH_OP_GETSVC);
    KhOpResult r = ok(op);
    r.handle = 0x100;
    assert(kh_root_deliver(root, &r) == 0);
    assert(root->plain_root == 0x100 && app->handle_count == 1);

    assert(kh_root_step(root, op) == 0 && op->kind == KH_OP_IPC && op->handle == 0x100);
    assert(op->packet[0] == 4 && op->packet[7] == 0x80 && op->packet[40] == 1);
    r = ok(op);
    assert(kh_root_deliver(root, &r) == 0);

    assert(kh_root_step(root, op) == 0 && op->kind == KH_OP_IPC && op->handle == 0x100);
    assert(op->packet[24] == 200); /* OpenContentStorage */
    r = ok(op);
    r.objects[0] = 0x400;
    r.object_count = 1;
    assert(kh_root_deliver(root, &r) == 0);
    assert(root->plain_storage == 0x400 && app->handle_count == 2);

    /* The plain read owns the first window. */
    assert(kh_root_step(root, op) == 0 && op->kind == KH_OP_STORAGE_READ && op->plain);
    assert(op->handle == 0x400 && op->address == 0x5000 && op->length == 0x1000);
}

/* Complete the plain read with `bytes`, then close both plain handles. */
static void finish_plain(KhRootSession *root, KhAppSession *app, KhOp *op,
                         const uint8_t *bytes, uint32_t len) {
    KhOpResult r = ok(op);
    r.data = bytes;
    r.data_len = len;
    assert(kh_root_deliver(root, &r) == 0);
    (void)app; /* the plain handles stay owned for the later read windows */
}

/* Domain session up to (not including) the first domain read. Assumes the
   plain-session script already ran. */
static void run_to_domain_read1(KhRootSession *root, KhAppSession *app, KhOp *op) {
    assert(kh_root_step(root, op) == 0 && op->kind == KH_OP_GETSVC);
    KhOpResult r = ok(op);
    r.handle = 0x100;
    assert(kh_root_deliver(root, &r) == 0);
    assert(root->root == 0x100 && app->handle_count == 3);

    assert(kh_root_step(root, op) == 0 && op->kind == KH_OP_IPC && op->handle == 0x100);
    r = ok(op);
    assert(kh_root_deliver(root, &r) == 0);

    /* ConvertToDomain: command 0; the reply's data word is the domain root. */
    assert(kh_root_step(root, op) == 0 && op->kind == KH_OP_CONTROL && op->handle == 0x100);
    assert(op->packet[24] == 0);
    r = ok(op);
    r.data0 = 0x88;
    assert(kh_root_deliver(root, &r) == 0);
    assert(root->domain_root == 0x88);

    /* Clone twice; the moved object handles are registered for cleanup. */
    assert(kh_root_step(root, op) == 0 && op->kind == KH_OP_CONTROL);
    assert(op->packet[24] == 2);
    r = ok(op);
    r.objects[0] = 0x200;
    r.object_count = 1;
    assert(kh_root_deliver(root, &r) == 0);
    assert(root->clone == 0x200 && app->handle_count == 4);

    assert(kh_root_step(root, op) == 0 && op->kind == KH_OP_CONTROL);
    r = ok(op);
    r.objects[0] = 0x300;
    r.object_count = 1;
    assert(kh_root_deliver(root, &r) == 0);
    assert(app->handle_count == 5);

    /* Storage opens through the domain, then its size is read. */
    assert(kh_root_step(root, op) == 0 && op->kind == KH_OP_DOMAIN && op->handle == 0x100);
    r = ok(op);
    r.objects[0] = 0x400;
    r.object_count = 1;
    assert(kh_root_deliver(root, &r) == 0);
    assert(root->storage == 0x400 && app->handle_count == 6);

    assert(kh_root_step(root, op) == 0 && op->kind == KH_OP_DOMAIN && op->handle == 0x100);
    r = ok(op);
    r.data0 = 0x191906b0;
    assert(kh_root_deliver(root, &r) == 0);
    assert(root->storage_size == 0x191906b0);

    /* Ordinary bucket-period control: a plain 16-byte read at 0x28000 in the
       fourth window, through the real storage handle. */
    assert(kh_root_step(root, op) == 0 && op->kind == KH_OP_STORAGE_READ && op->plain);
    assert(op->handle == 0x400 && op->address == 0x8000 &&
           op->length == KH_ROOT_PERIOD_LEN);
    uint8_t period[KH_ROOT_PERIOD_LEN];
    kh_pattern_fill(period, KH_ROOT_READ_PERIOD * KH_ROOT_READ_STRIDE, sizeof(period));
    period[0] ^= 0xff; /* a real copy, not the untouched poison */
    r = ok(op);
    r.data = period;
    r.data_len = sizeof(period);
    assert(kh_root_deliver(root, &r) == 0);
    assert(root->period_len == KH_ROOT_PERIOD_LEN &&
           memcmp(root->period_data, period, sizeof(period)) == 0);

    /* Domain read 1 owns the second window. */
    assert(kh_root_step(root, op) == 0 && op->kind == KH_OP_STORAGE_READ && op->plain);
    assert(op->handle == 0x400 && op->address == 0x6000 && op->length == 0x1000);
}

int main(void) {
    KhExec exec;
    KhAppSession app;
    KhRootSession root;
    KhOp op;
    KhOpResult r;
    static uint8_t content[0x1000];
    static uint8_t other[0x1000];
    uint8_t poison[0x1000];
    memset(content, 0x99, sizeof(content));
    memset(other, 0xaa, sizeof(other));

    /* Happy path: plain read, then domain read 1 must match it and domain
       read 2 must match read 1. */
    kh_exec_init(&exec);
    kh_app_init(&app, &exec);
    run_to_plain_read(&root, &app, &op);
    finish_plain(&root, &app, &op, content, sizeof(content));
    assert(root.plain_len == sizeof(content));
    assert(memcmp(root.plain_data, content, sizeof(content)) == 0);
    run_to_domain_read1(&root, &app, &op);
    r = ok(&op);
    r.data = content;
    r.data_len = sizeof(content);
    assert(kh_root_deliver(&root, &r) == 0);
    /* Domain read 2 owns the third window. */
    assert(kh_root_step(&root, &op) == 0 && op.kind == KH_OP_STORAGE_READ);
    assert(op.address == 0x7000 && op.length == 0x1000);
    r = ok(&op);
    r.data = content;
    r.data_len = sizeof(content);
    assert(kh_root_deliver(&root, &r) == 0);
    assert(root.read_match && root.read_error == 0);

    /* Close the domain storage object, then the root session. */
    assert(kh_root_step(&root, &op) == 0 && op.kind == KH_OP_CONTROL && op.handle == 0x100);
    r = ok(&op);
    assert(kh_root_deliver(&root, &r) == 0);
    assert(kh_root_step(&root, &op) == 0 && op.kind == KH_OP_CLOSE && op.handle == 0x100);
    r = ok(&op);
    assert(kh_root_deliver(&root, &r) == 0);
    assert(kh_root_step(&root, &op) == 1); /* done */

    /* A storage open with no moved object fails closed. */
    kh_exec_init(&exec);
    kh_app_init(&app, &exec);
    kh_root_init(&root, &app, 1, 0x5000);
    assert(kh_root_step(&root, &op) == 0);
    r = ok(&op);
    r.handle = 0x100;
    assert(kh_root_deliver(&root, &r) == 0);
    assert(kh_root_step(&root, &op) == 0);
    r = ok(&op);
    assert(kh_root_deliver(&root, &r) == 0);
    assert(kh_root_step(&root, &op) == 0);
    r = ok(&op); /* no objects in the OpenContentStorage reply */
    assert(kh_root_deliver(&root, &r) != 0);
    assert(app.failed && kh_root_step(&root, &op) != 0);

    /* Plain window: untouched poison means the plain read failed. */
    kh_exec_init(&exec);
    kh_app_init(&app, &exec);
    run_to_plain_read(&root, &app, &op);
    kh_pattern_fill(poison, 0, sizeof(poison));
    r = ok(&op);
    r.data = poison;
    r.data_len = sizeof(poison);
    assert(kh_root_deliver(&root, &r) != 0);
    assert(root.read_error == 3 && app.failed);

    /* Stale-buffer scenario: the plain read succeeded in the first window, so
       an untouched domain read 1 leaves *its own* window poison in place and
       must fail. Under a shared buffer it would have held the plain bytes. */
    kh_exec_init(&exec);
    kh_app_init(&app, &exec);
    run_to_plain_read(&root, &app, &op);
    finish_plain(&root, &app, &op, content, sizeof(content));
    run_to_domain_read1(&root, &app, &op);
    kh_pattern_fill(poison, 0x1000, sizeof(poison)); /* domain read 1 window */
    r = ok(&op);
    r.data = poison;
    r.data_len = sizeof(poison);
    assert(kh_root_deliver(&root, &r) != 0);
    assert(root.read_error == 3 && app.failed);

    /* Domain read 2 window: untouched poison fails even after read 1 passed. */
    kh_exec_init(&exec);
    kh_app_init(&app, &exec);
    run_to_plain_read(&root, &app, &op);
    finish_plain(&root, &app, &op, content, sizeof(content));
    run_to_domain_read1(&root, &app, &op);
    r = ok(&op);
    r.data = content;
    r.data_len = sizeof(content);
    assert(kh_root_deliver(&root, &r) == 0);
    assert(kh_root_step(&root, &op) == 0 && op.kind == KH_OP_STORAGE_READ);
    kh_pattern_fill(poison, 0x2000, sizeof(poison)); /* domain read 2 window */
    r = ok(&op);
    r.data = poison;
    r.data_len = sizeof(poison);
    assert(kh_root_deliver(&root, &r) != 0);
    assert(root.read_error == 3 && app.failed);

    /* Domain read 1 must return the plain-session bytes. */
    kh_exec_init(&exec);
    kh_app_init(&app, &exec);
    run_to_plain_read(&root, &app, &op);
    finish_plain(&root, &app, &op, content, sizeof(content));
    run_to_domain_read1(&root, &app, &op);
    r = ok(&op);
    r.data = other;
    r.data_len = sizeof(other);
    assert(kh_root_deliver(&root, &r) != 0);
    assert(root.read_error == 5 && app.failed && kh_root_step(&root, &op) != 0);

    /* Domain read 2 must return the same bytes as domain read 1. */
    kh_exec_init(&exec);
    kh_app_init(&app, &exec);
    run_to_plain_read(&root, &app, &op);
    finish_plain(&root, &app, &op, content, sizeof(content));
    run_to_domain_read1(&root, &app, &op);
    r = ok(&op);
    r.data = content;
    r.data_len = sizeof(content);
    assert(kh_root_deliver(&root, &r) == 0);
    assert(kh_root_step(&root, &op) == 0 && op.kind == KH_OP_STORAGE_READ);
    r = ok(&op);
    r.data = other;
    r.data_len = sizeof(other);
    assert(kh_root_deliver(&root, &r) != 0);
    assert(root.read_error == 4 && app.failed);

    /* A failed step poisons the session. */
    KhExec exec2;
    KhAppSession app2;
    KhRootSession root2;
    kh_exec_init(&exec2);
    kh_app_init(&app2, &exec2);
    kh_root_init(&root2, &app2, 1, 0x5000);
    assert(kh_root_step(&root2, &op) == 0);
    r = (KhOpResult){.id = op.id, .ok = 0};
    assert(kh_root_deliver(&root2, &r) != 0);
    assert(app2.failed && kh_root_step(&root2, &op) != 0);

    puts("test_root_session: ok");
    return 0;
}
