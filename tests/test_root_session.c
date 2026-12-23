#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "root_session.h"

int main(void) {
    KhExec exec;
    KhAppSession app;
    KhRootSession root;
    KhOp op;
    KhOpResult r;
    kh_exec_init(&exec);
    kh_app_init(&app, &exec);
    kh_root_init(&root, &app, 2, 0x5000);

    assert(kh_root_step(&root, &op) == 0 && op.kind == KH_OP_GETSVC);
    r = (KhOpResult){.id = op.id, .ok = 1, .handle = 0x100};
    assert(kh_root_deliver(&root, &r) == 0);
    assert(root.root == 0x100 && app.handle_count == 1);

    assert(kh_root_step(&root, &op) == 0 && op.kind == KH_OP_IPC && op.handle == 0x100);
    assert(op.packet[0] == 4 && op.packet[7] == 0x80 && op.packet[40] == 1);
    r = (KhOpResult){.id = op.id, .ok = 1};
    assert(kh_root_deliver(&root, &r) == 0);

    /* ConvertToDomain: command 0; the reply's data word is the domain root. */
    assert(kh_root_step(&root, &op) == 0 && op.kind == KH_OP_CONTROL && op.handle == 0x100);
    assert(op.packet[24] == 0);
    r = (KhOpResult){.id = op.id, .ok = 1, .data0 = 0x88};
    assert(kh_root_deliver(&root, &r) == 0);
    assert(root.domain_root == 0x88);

    /* Clone: command 2; the moved object handle is registered for cleanup. */
    assert(kh_root_step(&root, &op) == 0 && op.kind == KH_OP_CONTROL);
    assert(op.packet[24] == 2);
    r = (KhOpResult){.id = op.id, .ok = 1, .objects = {0x200}, .object_count = 1};
    assert(kh_root_deliver(&root, &r) == 0);
    assert(root.clone == 0x200 && app.handle_count == 2);

    /* Second clone reaches the wanted count, then storage opens through the
       domain, its size is read, and the handles close in order. */
    assert(kh_root_step(&root, &op) == 0 && op.kind == KH_OP_CONTROL);
    r = (KhOpResult){.id = op.id, .ok = 1, .objects = {0x300}, .object_count = 1};
    assert(kh_root_deliver(&root, &r) == 0);

    assert(kh_root_step(&root, &op) == 0 && op.kind == KH_OP_DOMAIN && op.handle == 0x100);
    r = (KhOpResult){.id = op.id, .ok = 1, .objects = {0x400}, .object_count = 1};
    assert(kh_root_deliver(&root, &r) == 0);
    assert(root.storage == 0x400);

    assert(kh_root_step(&root, &op) == 0 && op.kind == KH_OP_DOMAIN && op.handle == 0x100);
    r = (KhOpResult){.id = op.id, .ok = 1, .data0 = 0x191906b0};
    assert(kh_root_deliver(&root, &r) == 0);
    assert(root.storage_size == 0x191906b0);

    /* Two reads of the same range must return identical bytes. */
    assert(kh_root_step(&root, &op) == 0 && op.kind == KH_OP_STORAGE_READ &&
           op.address == 0x5000 && op.length == 0x1000);
    static uint8_t first_read[0x1000];
    memset(first_read, 0x99, sizeof(first_read));
    r = (KhOpResult){.id = op.id, .ok = 1, .data = first_read, .data_len = 0x1000};
    assert(kh_root_deliver(&root, &r) == 0);
    assert(kh_root_step(&root, &op) == 0 && op.kind == KH_OP_STORAGE_READ);
    r = (KhOpResult){.id = op.id, .ok = 1, .data = first_read, .data_len = 0x1000};
    assert(kh_root_deliver(&root, &r) == 0);
    assert(root.read_match);

    assert(kh_root_step(&root, &op) == 0 && op.kind == KH_OP_CONTROL && op.handle == 0x100);
    r = (KhOpResult){.id = op.id, .ok = 1};
    assert(kh_root_deliver(&root, &r) == 0);
    assert(kh_root_step(&root, &op) == 0 && op.kind == KH_OP_CLOSE && op.handle == 0x100);
    r = (KhOpResult){.id = op.id, .ok = 1};
    assert(kh_root_deliver(&root, &r) == 0);
    assert(kh_root_step(&root, &op) == 1); /* done */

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
