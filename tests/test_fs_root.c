#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "fs_root.h"

static KhOpResult ok(const KhOp *op) {
    KhOpResult r;
    memset(&r, 0, sizeof(r));
    r.id = op->id;
    r.ok = 1;
    return r;
}

int main(void) {
    KhRootRequest req;
    KhRootState state;
    kh_root_state_init(&state);

    /* Parsing keeps upstream names and refuses negative arguments. */
    assert(kh_root_request_parse(&req, "root-info", -1, -1, -1, -1, -1, -1, -1, 0, NULL) == 0);
    assert(req.command == KH_ROOT_CMD_INFO);
    assert(kh_root_request_parse(&req, "root-probe-bis", 30, -1, -1, -1, -1, -1, -1, 0, NULL) == 0);
    assert(req.command == KH_ROOT_CMD_PROBE_BIS && req.id == 30);
    assert(kh_root_request_parse(&req, "root-native-notifier-clones", -1, -1, -1, 4,
                                 -1, -1, -1, 0, NULL) == 0);
    assert(req.command == KH_ROOT_CMD_NATIVE_NOTIFIER_CLONES && req.count == 4);
    assert(kh_root_request_parse(&req, "root-native-bogus", -1, -1, -1, -1, -1, -1, -1, 0, NULL) == 0);
    assert(req.command == KH_ROOT_CMD_UNKNOWN);
    assert(kh_root_request_parse(&req, "root-clones", -1, -1, -1, -2, -1, -1, -1, 0, NULL) == 0);
    assert(req.command == KH_ROOT_CMD_CLONES && req.count == 0);

    /* BIS is NAND: only the read-only USER/SYSTEM probes, never writable. */
    assert(kh_root_bis_readable(30) && kh_root_bis_readable(31));
    assert(!kh_root_bis_readable(0) && !kh_root_bis_readable(29) && !kh_root_bis_readable(32));
    for (uint32_t id = 0; id < 256; id++) assert(kh_root_bis_writable(id) == 0);
    uint8_t input[4];
    assert(kh_root_probe_bis_input(input, 30) == 0 && input[0] == 30);
    assert(kh_root_probe_bis_input(input, 0) != 0);

    /* Initialize and probing require a retained root, in upstream order. */
    KhRootRequest init = {0}, probe = {0}, clones = {0};
    init.command = KH_ROOT_CMD_INITIALIZE;
    probe.command = KH_ROOT_CMD_PROBE_BIS;
    probe.id = 30;
    clones.command = KH_ROOT_CMD_CLONES;
    clones.count = 2;
    assert(kh_root_request_check(&init, &state) != 0);
    state.root = 0x100;
    state.clones[0] = 0x100;
    state.clone_count = 1;
    assert(kh_root_request_check(&init, &state) == 0);
    state.initialized = 1;
    assert(kh_root_request_check(&init, &state) != 0); /* second Initialize refused */
    assert(kh_root_request_check(&probe, &state) == 0);
    probe.id = 29;
    assert(kh_root_request_check(&probe, &state) != 0);
    assert(kh_root_request_check(&clones, &state) == 0);
    clones.count = 17;
    assert(kh_root_request_check(&clones, &state) != 0);
    clones.count = 0;
    assert(kh_root_request_check(&clones, &state) != 0);

    /* Retained read bounds come from the probed size. */
    state.storages[0] = 0x500;
    state.storage_ids[0] = 30;
    state.storage_sizes[0] = 0x8000;
    state.storage_count = 1;
    KhRootRequest read = {0};
    read.command = KH_ROOT_CMD_READ_BIS;
    read.id = 30;
    read.offset = 0x4000;
    read.length = 0x4000;
    assert(kh_root_request_check(&read, &state) == 0);
    read.offset = 0x5000;
    assert(kh_root_request_check(&read, &state) != 0); /* past the end */
    read.offset = 0;
    read.length = KH_ROOT_READ_BIS_MAX + 1;
    assert(kh_root_request_check(&read, &state) != 0);
    read.length = 0x1000;
    read.id = 31;
    assert(kh_root_request_check(&read, &state) != 0); /* not probed */

    /* Handle ownership rules for the native commands. */
    KhRootRequest native = {0};
    native.command = KH_ROOT_CMD_NATIVE_CLOSE_HANDLE;
    native.handle = 0x100;
    assert(kh_root_request_check(&native, &state) != 0); /* never the root */
    native.handle = 0x500;
    assert(kh_root_request_check(&native, &state) != 0); /* never a storage */
    state.events[0] = 0x700;
    state.event_count = 1;
    native.handle = 0x700;
    assert(kh_root_request_check(&native, &state) == 0);
    native.command = KH_ROOT_CMD_NATIVE_PROCESS_INFO;
    native.type = 32;
    assert(kh_root_request_check(&native, &state) != 0);
    native.type = 31;
    assert(kh_root_request_check(&native, &state) == 0);
    native.command = KH_ROOT_CMD_NATIVE_DOMAIN_COPY;
    native.object = 1;
    assert(kh_root_request_check(&native, &state) != 0);
    state.inspection_domain = 0x800;
    native.handle = 0x800;
    assert(kh_root_request_check(&native, &state) == 0);
    native.command = KH_ROOT_CMD_NATIVE_SM_SERVICE;
    native.handle = 0x800;
    native.name = "pm:dmnt";
    assert(kh_root_request_check(&native, &state) == 0);
    native.name = "PM:DMNT!";
    assert(kh_root_request_check(&native, &state) != 0);

    /* The ported policy only wires the op kinds the bridge already has. */
    assert(kh_root_native_policy(KH_ROOT_CMD_NATIVE_NOTIFIER_OPEN) == 0);
    assert(kh_root_native_policy(KH_ROOT_CMD_NATIVE_THREAD_ID) == 1);
    assert(kh_root_native_policy(KH_ROOT_CMD_UNKNOWN) == -1);

    /* Probe flow: OpenBisStorage -> GetSize -> record, never a write. */
    kh_root_state_init(&state);
    state.root = 0x100;
    state.clones[0] = 0x100;
    state.clone_count = 1;
    state.initialized = 1;
    KhExec exec;
    KhAppSession app;
    KhRootClient client;
    KhOp op;
    kh_exec_init(&exec);
    kh_app_init(&app, &exec);
    KhRootRequest probe_req = {0};
    probe_req.command = KH_ROOT_CMD_PROBE_BIS;
    probe_req.id = 30;
    assert(kh_root_client_start(&client, &app, &state, &probe_req) == 0);
    assert(kh_root_client_step(&client, &op) == 0 && op.kind == KH_OP_IPC && op.handle == 0x100);
    assert(op.packet[24] == 12); /* OpenBisStorage */
    KhOpResult r = ok(&op);
    r.objects[0] = 0x600;
    r.object_count = 1;
    assert(kh_root_client_deliver(&client, &r) == 0);
    assert(kh_root_client_step(&client, &op) == 0 && op.kind == KH_OP_IPC && op.handle == 0x600);
    assert(op.packet[24] == 4); /* IStorage GetSize */
    r = ok(&op);
    r.data64 = 0x10000;
    assert(kh_root_client_deliver(&client, &r) == 0);
    assert(kh_root_client_step(&client, &op) == 1);
    assert(state.storage_count == 1 && state.storage_ids[0] == 30 &&
           state.storage_sizes[0] == 0x10000);

    /* BIS read: exact length, and an intact poison is never evidence. */
    uint8_t bytes[0x1000];
    memset(bytes, 0x11, sizeof(bytes));
    KhOpResult read_result;
    memset(&read_result, 0, sizeof(read_result));
    read_result.ok = 1;
    read_result.data = bytes;
    read_result.data_len = sizeof(bytes);
    assert(kh_root_read_verify(&read_result, sizeof(bytes), 0xa5) == 0);
    memset(bytes, 0xa5, sizeof(bytes));
    assert(kh_root_read_verify(&read_result, sizeof(bytes), 0xa5) == KH_READ_POISON_INTACT);
    read_result.data_len = 0x10;
    assert(kh_root_read_verify(&read_result, sizeof(bytes), 0xa5) == KH_READ_LENGTH);
    read_result.ok = 0;
    assert(kh_root_read_verify(&read_result, sizeof(bytes), 0xa5) == KH_READ_FAILED);

    puts("test_fs_root: ok");
    return 0;
}
