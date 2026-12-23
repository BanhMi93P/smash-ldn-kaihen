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

    assert(kh_root_step(root, op) == 0 && op->kind == KH_OP_STORAGE_READ && op->plain);
    assert(op->handle == 0x400 && op->address == 0x5000 && op->length == 0x1000);
}

/* Domain session up to (not including) the first domain read. Assumes the
   plain-session script already ran. */
static void run_to_domain_read1(KhRootSession *root, KhAppSession *app, KhOp *op) {
    assert(app->handle_count == 0); /* the plain session closed everything */
    assert(kh_root_step(root, op) == 0 && op->kind == KH_OP_GETSVC);
    KhOpResult r = ok(op);
    r.handle = 0x100;
    assert(kh_root_deliver(root, &r) == 0);
    assert(root->root == 0x100 && app->handle_count == 1);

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
    assert(root->clone == 0x200 && app->handle_count == 2);

    assert(kh_root_step(root, op) == 0 && op->kind == KH_OP_CONTROL);
    r = ok(op);
    r.objects[0] = 0x300;
    r.object_count = 1;
    assert(kh_root_deliver(root, &r) == 0);
    assert(app->handle_count == 3);

    /* Storage opens through the domain, then its size is read. */
    assert(kh_root_step(root, op) == 0 && op->kind == KH_OP_DOMAIN && op->handle == 0x100);
    r = ok(op);
    r.objects[0] = 0x400;
    r.object_count = 1;
    assert(kh_root_deliver(root, &r) == 0);
    assert(root->storage == 0x400 && app->handle_count == 4);

    assert(kh_root_step(root, op) == 0 && op->kind == KH_OP_DOMAIN && op->handle == 0x100);
    r = ok(op);
    r.data0 = 0x191906b0;
    assert(kh_root_deliver(root, &r) == 0);
    assert(root->storage_size == 0x191906b0);

    assert(kh_root_step(root, op) == 0 && op->kind == KH_OP_STORAGE_READ && !op->plain);
    assert(op->handle == 0x400 && op->address == 0x5000 && op->length == 0x1000);
}

int main(void) {
    KhExec exec;
    KhAppSession app;
    KhRootSession root;
    KhOp op;
    KhOpResult r;
    static uint8_t content[0x1000];

    /* Happy path: plain-session read, then the domain session must return the
       same bytes, and its two reads must agree. */
    kh_exec_init(&exec);
    kh_app_init(&app, &exec);
    run_to_plain_read(&root, &app, &op);
    memset(content, 0x99, sizeof(content));
    r = ok(&op);
    r.data = content;
    r.data_len = sizeof(content);
    assert(kh_root_deliver(&root, &r) == 0);
    assert(root.plain_len == sizeof(content));
    assert(memcmp(root.plain_data, content, sizeof(content)) == 0);

    /* Both plain handles close in order and leave the owned set empty. */
    assert(kh_root_step(&root, &op) == 0 && op.kind == KH_OP_CLOSE && op.handle == 0x400);
    r = ok(&op);
    assert(kh_root_deliver(&root, &r) == 0 && app.handle_count == 1);
    assert(kh_root_step(&root, &op) == 0 && op.kind == KH_OP_CLOSE && op.handle == 0x100);
    r = ok(&op);
    assert(kh_root_deliver(&root, &r) == 0 && app.handle_count == 0);

    run_to_domain_read1(&root, &app, &op);
    r = ok(&op);
    r.data = content;
    r.data_len = sizeof(content);
    assert(kh_root_deliver(&root, &r) == 0);
    assert(kh_root_step(&root, &op) == 0 && op.kind == KH_OP_STORAGE_READ);
    r = ok(&op);
    r.data = content;
    r.data_len = sizeof(content);
    assert(kh_root_deliver(&root, &r) == 0);
    assert(root.read_match);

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

    /* Untouched poison means the plain-session read failed. */
    kh_exec_init(&exec);
    kh_app_init(&app, &exec);
    run_to_plain_read(&root, &app, &op);
    uint8_t poison[0x1000];
    kh_pattern_fill(poison, 0, sizeof(poison));
    r = ok(&op);
    r.data = poison;
    r.data_len = sizeof(poison);
    assert(kh_root_deliver(&root, &r) != 0);
    assert(root.read_error == 3 && app.failed);

    /* The domain read must return the plain-session bytes. */
    kh_exec_init(&exec);
    kh_app_init(&app, &exec);
    run_to_plain_read(&root, &app, &op);
    memset(content, 0x99, sizeof(content));
    r = ok(&op);
    r.data = content;
    r.data_len = sizeof(content);
    assert(kh_root_deliver(&root, &r) == 0);
    assert(kh_root_step(&root, &op) == 0 && op.kind == KH_OP_CLOSE && op.handle == 0x400);
    r = ok(&op); /* close storage */
    assert(kh_root_deliver(&root, &r) == 0);
    assert(kh_root_step(&root, &op) == 0 && op.kind == KH_OP_CLOSE && op.handle == 0x100);
    r = ok(&op); /* close P1 */
    assert(kh_root_deliver(&root, &r) == 0);
    run_to_domain_read1(&root, &app, &op);
    static uint8_t other[0x1000];
    memset(other, 0xaa, sizeof(other));
    r = ok(&op);
    r.data = other;
    r.data_len = sizeof(other);
    assert(kh_root_deliver(&root, &r) != 0);
    assert(root.read_error == 5 && app.failed && kh_root_step(&root, &op) != 0);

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
