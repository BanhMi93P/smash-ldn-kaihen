# kaiHEN Port M2a (Operation Bridge and App Session) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Turn the one-shot job sequence into a reusable operation bridge and port ns2jb's app session on top of it, ending in a hardware-verified `fsp-srv` open -> Initialize -> close round trip.

**Architecture:** `kaihen/exec.c` holds a queue of operation descriptors (`GETSVC`, `IPC`, `ALLOC`, `WRITE64`, `READ`, `CALL7`, `CLOSE`) and parses each operation's exfiltrated result. `kaihen/app_session.c` ports `app/session.cjs`'s bookkeeping (owned handle set, service opens, IPC, cleanup) as a step function over that queue. `exploit/main.c` grows a bridge: after the M0/M1 jobs it polls the session, builds the matching existing ROP chain for each descriptor, and feeds the parsed exfil back.

**Tech Stack:** C (devkitA64/ libnx), host `cc` unit tests.

**Spec:** `docs/superpowers/specs/2026-12-23-kaihen-port-design.md`

## Global Constraints

- No NAND or boot-partition writes. M2a only opens `fsp-srv`, sends `Initialize`, and closes the handle.
- Every write goes through the allowlist + restoration ledger from M0.
- No `Co-Authored-By` trailers.
- Files under 500 lines, existing `main.c` style.
- `make -C nro` and `make -C tests check` must pass.
- Hardware steps are owner-run.

## Review Focus

1. **Queue overflow** - pushing past `KH_EXEC_MAX` must fail, never wrap or drop an op.
2. **Out-of-order results** - a result whose id does not match the op it belongs to must be refused.
3. **Short exfil** - a truncated status/reply packet must produce `ok = 0`, never a partial handle or success.
4. **Handle leak on failure** - a failed `GETSVC` must not register a handle, and cleanup must close every registered handle exactly once.
5. **Parse bounds** - every field read from an exfil packet is bounds-checked against its length.

---

### Task 1: Operation queue and result parsing

**Files:**
- Create: `exploit/kaihen/exec.h`
- Create: `exploit/kaihen/exec.c`
- Test: `tests/test_exec.c`

**Interfaces:**
- Consumes: `kh_cmif_response` from `cmif.h`.
- Produces: `KhOpKind`, `KhOp`, `KhOpResult`, `KhExec`, `kh_exec_init`, `kh_exec_push`, `kh_exec_next`, `kh_exec_parse`.

- [ ] **Step 1: Write the failing test**

`tests/test_exec.c`:

```c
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
    assert(kh_cmif_response(result.reply, result.reply_len, &(KhCmifReply){0}) == 0);

    /* A nonzero send rc is a failure even with a plausible reply. */
    wr64(reply + 0x28, 0x1234);
    assert(kh_exec_parse(&ipc, reply, sizeof(reply), &result) == 0);
    assert(!result.ok);

    puts("test_exec: ok");
    return 0;
}
```

- [ ] **Step 2: Write the declarations**

`exploit/kaihen/exec.h`:

```c
#ifndef KH_EXEC_H
#define KH_EXEC_H

#include <stdint.h>

enum { KH_EXEC_MAX = 32, KH_REPLY_MAX = 256 };

typedef enum {
    KH_OP_NONE = 0,
    KH_OP_GETSVC,
    KH_OP_IPC,
    KH_OP_ALLOC,
    KH_OP_WRITE64,
    KH_OP_READ,
    KH_OP_CALL7,
    KH_OP_CLOSE,
} KhOpKind;

typedef struct {
    KhOpKind kind;
    uint32_t id;
    uint64_t address;
    uint64_t length;
    uint64_t value;
    uint64_t args[7];
    uint32_t handle;
    const uint8_t *packet; /* KH_OP_IPC: 256-byte CMIF request */
    const char *name;     /* KH_OP_GETSVC: service name */
} KhOp;

typedef struct {
    uint32_t id;
    int ok;
    uint64_t value;
    uint32_t handle;
    uint8_t reply[KH_REPLY_MAX];
    uint32_t reply_len;
} KhOpResult;

typedef struct {
    KhOp ops[KH_EXEC_MAX];
    uint32_t count;
    uint32_t next;
} KhExec;

void kh_exec_init(KhExec *exec);
int kh_exec_push(KhExec *exec, const KhOp *op);
int kh_exec_next(KhExec *exec, KhOp *out); /* 0 = op returned, 1 = empty */
/* Parse the concatenated exfil packets of one op. 0 = parsed, -1 = short or malformed. */
int kh_exec_parse(const KhOp *op, const uint8_t *data, uint32_t len, KhOpResult *out);

#endif
```

- [ ] **Step 3: Run the test to verify it fails**

Run: `make -C tests test_exec`
Expected: FAIL - no `exec.c`.

- [ ] **Step 4: Write the implementation**

`exploit/kaihen/exec.c`:

```c
#include "exec.h"

#include <string.h>
#include "cmif.h"

void kh_exec_init(KhExec *exec) {
    memset(exec, 0, sizeof(*exec));
}

int kh_exec_push(KhExec *exec, const KhOp *op) {
    if (exec->count >= KH_EXEC_MAX) return -1;
    exec->ops[exec->count++] = *op;
    return 0;
}

int kh_exec_next(KhExec *exec, KhOp *out) {
    if (exec->next >= exec->count) return 1;
    *out = exec->ops[exec->next++];
    return 0;
}

static uint64_t rd64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 7; i >= 0; i--) v = (v << 8) | p[i];
    return v;
}

static uint32_t rd32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

int kh_exec_parse(const KhOp *op, const uint8_t *data, uint32_t len, KhOpResult *out) {
    memset(out, 0, sizeof(*out));
    out->id = op->id;
    switch (op->kind) {
    case KH_OP_GETSVC:
        if (len < 0x28) return -1;
        out->value = rd64(data + 0x18);
        out->handle = rd32(data + 0x20);
        out->ok = out->value == 0 && out->handle != 0;
        return 0;
    case KH_OP_IPC: {
        if (len < 0x80 + 0x100) return -1;
        uint64_t rc = rd64(data + 0x28);
        KhCmifReply reply;
        memcpy(out->reply, data + 0x80, KH_REPLY_MAX);
        out->reply_len = KH_REPLY_MAX;
        out->ok = rc == 0 && kh_cmif_response(out->reply, out->reply_len, &reply) == 0;
        return 0;
    }
    case KH_OP_ALLOC:
    case KH_OP_CALL7:
        if (len < 8) return -1;
        out->value = rd64(data);
        out->ok = 1;
        return 0;
    default:
        return -1;
    }
}
```

- [ ] **Step 5: Run the test to verify it passes**

`make -C tests test_exec` needs `cmif.c` too; add an explicit rule mirroring `test_fs_client`:

```make
test_exec: test_exec.c $(KH)/exec.c $(KH)/cmif.c $(KH)/exec.h $(KH)/cmif.h
	$(CC) $(CFLAGS) -o $@ test_exec.c $(KH)/exec.c $(KH)/cmif.c
```

Run: `make -C tests test_exec && ./tests/test_exec`
Expected: `test_exec: ok`

- [ ] **Step 6: Commit**

```bash
git add exploit/kaihen/exec.h exploit/kaihen/exec.c tests/test_exec.c tests/Makefile
git commit -m "feat: add kaihen operation queue and result parsing"
```

---

### Task 2: App session bookkeeping and bring-up script

**Files:**
- Create: `exploit/kaihen/app_session.h`
- Create: `exploit/kaihen/app_session.c`
- Test: `tests/test_app_session.c`

**Interfaces:**
- Consumes: `KhExec`/`KhOp`/`KhOpResult` from Task 1.
- Produces: `KhAppSession`, `kh_app_init`, `kh_app_open_service`, `kh_app_ipc`, `kh_app_close`, `kh_app_deliver`, `kh_app_cleanup`, `kh_app_bringup`, `kh_app_bringup_deliver`.

- [ ] **Step 1: Write the failing test**

`tests/test_app_session.c`:

```c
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
    KhOpResult good = {op.id, 1, 0, 0x5555, {0}, 0};
    assert(kh_app_deliver(&session, &good) == 0);
    assert(session.handle_count == 1 && session.handles[0] == 0x5555);

    uint8_t packet[256];
    memset(packet, 0, sizeof(packet));
    packet[0] = 4;
    assert(kh_app_ipc(&session, 0x5555, packet) == 0);
    assert(kh_exec_next(&exec, &op) == 0 && op.kind == KH_OP_IPC && op.handle == 0x5555);

    /* Out-of-order results are refused and do not poison the session. */
    KhOpResult stale = {op.id + 100, 1, 0, 0, {0}, 0};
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
    KhOpResult r1 = {step.id, 1, 0, 0x7777, {0}, 0};
    assert(kh_app_bringup_deliver(&app, &r1) == 0 && app.service == 0x7777);
    assert(kh_app_bringup(&app, &step) == 0 && step.kind == KH_OP_IPC && step.handle == 0x7777);
    assert(step.packet[0] == 4 && step.packet[7] == 0x80 && step.packet[40] == 1);
    KhOpResult r2 = {step.id, 1, 0, 0, {0}, 0};
    assert(kh_app_bringup_deliver(&app, &r2) == 0);
    assert(kh_app_bringup(&app, &step) == 0 && step.kind == KH_OP_CLOSE && step.handle == 0x7777);
    KhOpResult r3 = {step.id, 1, 0, 0, {0}, 0};
    assert(kh_app_bringup_deliver(&app, &r3) == 0);
    assert(kh_app_bringup(&app, &step) == 1); /* finished */

    /* A failed step ends the script. */
    kh_exec_init(&exec2);
    kh_app_init(&app, &exec2);
    assert(kh_app_bringup(&app, &step) == 0);
    KhOpResult rbad = {step.id, 0, 1, 0, {0}, 0};
    assert(kh_app_bringup_deliver(&app, &rbad) != 0);
    assert(app.handle_count == 0); /* a failed GETSVC registers no handle */
    assert(kh_app_bringup(&app, &step) != 0);

    puts("test_app_session: ok");
    return 0;
}
```

- [ ] **Step 2: Write the declarations**

`exploit/kaihen/app_session.h`:

```c
#ifndef KH_APP_SESSION_H
#define KH_APP_SESSION_H

#include <stdint.h>
#include "exec.h"

enum { KH_APP_MAX_HANDLES = 16 };

typedef enum {
    KH_APP_IDLE = 0,
    KH_APP_GETSVC,
    KH_APP_INIT,
    KH_APP_CLOSE,
} KhAppPhase;

typedef struct {
    KhExec *exec;
    uint32_t handles[KH_APP_MAX_HANDLES];
    int handle_count;
    uint32_t next_id;
    uint32_t pending_id;
    int pending_kind;
    int failed;
    KhAppPhase phase;
    uint32_t service;
    uint8_t init_packet[256];
} KhAppSession;

void kh_app_init(KhAppSession *session, KhExec *exec);
int kh_app_open_service(KhAppSession *session, const char *name);
int kh_app_ipc(KhAppSession *session, uint32_t handle, const uint8_t *packet);
int kh_app_close(KhAppSession *session, uint32_t handle);
int kh_app_deliver(KhAppSession *session, const KhOpResult *result);
int kh_app_cleanup(KhAppSession *session);
/* fsp-srv bring-up: 0 = op ready, 1 = finished, -1 = failed. */
int kh_app_bringup(KhAppSession *session, KhOp *out);
int kh_app_bringup_deliver(KhAppSession *session, const KhOpResult *result);

#endif
```

- [ ] **Step 3: Run the test to verify it fails**

Run: `make -C tests test_app_session`
Expected: FAIL - no `app_session.c`.

- [ ] **Step 4: Write the implementation**

`exploit/kaihen/app_session.c`:

```c
#include "app_session.h"

#include <string.h>

void kh_app_init(KhAppSession *session, KhExec *exec) {
    memset(session, 0, sizeof(*session));
    session->exec = exec;
}

static int queue(KhAppSession *session, const KhOp *op, KhOp *out) {
    if (session->failed || kh_exec_push(session->exec, op) != 0) {
        session->failed = 1;
        return -1;
    }
    session->pending_id = op->id;
    session->pending_kind = op->kind;
    if (out) *out = *op;
    return 0;
}

int kh_app_open_service(KhAppSession *session, const char *name) {
    KhOp op;
    memset(&op, 0, sizeof(op));
    op.kind = KH_OP_GETSVC;
    op.id = session->next_id++;
    op.name = name;
    return queue(session, &op, NULL);
}

int kh_app_ipc(KhAppSession *session, uint32_t handle, const uint8_t *packet) {
    KhOp op;
    memset(&op, 0, sizeof(op));
    op.kind = KH_OP_IPC;
    op.id = session->next_id++;
    op.handle = handle;
    op.packet = packet;
    return queue(session, &op, NULL);
}

int kh_app_close(KhAppSession *session, uint32_t handle) {
    KhOp op;
    memset(&op, 0, sizeof(op));
    op.kind = KH_OP_CLOSE;
    op.id = session->next_id++;
    op.handle = handle;
    return queue(session, &op, NULL);
}

int kh_app_deliver(KhAppSession *session, const KhOpResult *result) {
    if (result->id != session->pending_id) return -1; /* stale or forged */
    session->pending_id = 0;
    if (session->pending_kind == KH_OP_GETSVC && result->ok) {
        if (session->handle_count >= KH_APP_MAX_HANDLES) {
            session->failed = 1;
            return -1;
        }
        session->handles[session->handle_count++] = result->handle;
    }
    return 0;
}

int kh_app_cleanup(KhAppSession *session) {
    while (session->handle_count > 0) {
        uint32_t handle = session->handles[--session->handle_count];
        if (kh_app_close(session, handle) != 0) return -1;
    }
    return 0;
}

/* fsp-srv Initialize packet: CMIF type 4, command 1, 8 zero input bytes,
   kernel-PID special header (matches cmif_packet_plain(pkt, 1, z, 8, 1)). */
static void build_init_packet(uint8_t packet[256]) {
    memset(packet, 0, 256);
    packet[0] = 4;
    packet[4] = 10;   /* ndw = ceil((32 + 8) / 4) */
    packet[7] = 0x80; /* 0x80000000 special bit */
    packet[8] = 1;   /* PID header */
    memcpy(packet + 32, "SFCI", 4);
    packet[40] = 1;  /* command 1 = Initialize */
}

int kh_app_bringup(KhAppSession *session, KhOp *out) {
    if (session->failed) return -1;
    if (session->phase == KH_APP_IDLE) {
        KhOp op;
        memset(&op, 0, sizeof(op));
        op.kind = KH_OP_GETSVC;
        op.id = session->next_id++;
        op.name = "fsp-srv";
        session->phase = KH_APP_GETSVC;
        return queue(session, &op, out);
    }
    if (session->phase == KH_APP_GETSVC) {
        KhOp op;
        memset(&op, 0, sizeof(op));
        op.kind = KH_OP_IPC;
        op.id = session->next_id++;
        op.handle = session->service;
        build_init_packet(session->init_packet);
        op.packet = session->init_packet;
        session->phase = KH_APP_INIT;
        return queue(session, &op, out);
    }
    if (session->phase == KH_APP_INIT) {
        KhOp op;
        memset(&op, 0, sizeof(op));
        op.kind = KH_OP_CLOSE;
        op.id = session->next_id++;
        op.handle = session->service;
        session->phase = KH_APP_CLOSE;
        return queue(session, &op, out);
    }
    return 1; /* finished */
}

int kh_app_bringup_deliver(KhAppSession *session, const KhOpResult *result) {
    if (result->id != session->pending_id) return -1;
    int kind = session->pending_kind;
    if (kh_app_deliver(session, result) != 0) return -1;
    if (!result->ok) {
        session->failed = 1;
        return -1;
    }
    if (kind == KH_OP_GETSVC) session->service = result->handle;
    return 0;
}
```

- [ ] **Step 5: Run the test to verify it passes**

`make -C tests test_app_session && ./tests/test_app_session`
Expected: `test_app_session: ok`

- [ ] **Step 6: Commit**

```bash
git add exploit/kaihen/app_session.h exploit/kaihen/app_session.c tests/test_app_session.c
git commit -m "feat: add kaihen app session bookkeeping and fsp-srv bring-up"
```

---

### Task 3: Bridge in main.c

**Files:**
- Modify: `exploit/main.c` (includes; kaiHEN globals; new builder after `rb_build_getsvc`; builder chain ~3237; parse chain ~3093; summary ~3281)

**Interfaces:**
- Consumes: Task 1 and Task 2 APIs; existing `rb_build_getsvc`, `rb_build_ipc`, `rb_slot_table`, `SC_SLOT_CLOSE`.
- Produces: `KH_OP_*` -> ROP chain mapping and the hardware `fsp-srv` open/Initialize/close round trip.

- [ ] **Step 1: Add the bridge globals and includes**

Include `kaihen/app_session.h` with the other kaihen includes, and add next to `g_kh_config`:

```c
/* M2a operation bridge */
static KhExec g_kh_exec;
static KhAppSession g_kh_app;
static KhOp g_kh_op;
static uint32_t g_kh_bringup_done = 0;
static uint32_t g_kh_bringup_failed = 0;
```

- [ ] **Step 2: Add the close builder**

After `rb_build_getsvc`:

```c
static void rb_build_close(RopBuilder *b, u64 mb, u64 sdk, u64 handle_slot, u64 rc_slot) {
    rb_pivot_init(b, mb);
    rb_call(b, rb_slot_table(mb + SC_SLOT_CLOSE), handle_slot, 0, 0, 0, 0, 0, 0,
            rc_slot, mb + OFF_STORE);
    rb_store(b, 0, mb + OFF_G1);
    rb_exfil_call(b, mb, mb + SC_STATUS, 0x80);
    rb_clean_tail(b, mb);
    extra_write(mb + SC_SLOT_CLOSE, sdk + SDK_CLOSE_RAW);
    extra_write(rc_slot, 0);
}
```

- [ ] **Step 3: Build the next bring-up op after the M1 readbacks**

In the builder chain, after the M1 readback branch (the M1 readbacks occupy jobs 14..14+n-1), add:

```c
                        } else if (g_kh_mode &&
                                   p23_job >= 14 + (int)kh_batch_count(g_kh_bulk_bytes, 0x1000)) {
                            KhOp op;
                            if (kh_app_bringup(&g_kh_app, &op) == 0) {
                                g_kh_op = op;
                                switch (op.kind) {
                                case KH_OP_GETSVC:
                                    rb_build_getsvc(&g_rb, mb, sdk, mb + SC_HANDLE_OUT,
                                                    mb + SC_GETSVC_RC);
                                    p23_exfil_need = 1;
                                    built = 1;
                                    logmsg("KAIHEN: M2a getsvc start
");
                                    break;
                                case KH_OP_IPC:
                                    rb_build_ipc(&g_rb, mb, sdk, p23_worker_base,
                                                 mb + SC_HANDLE_OUT, op.packet, 1);
                                    p23_exfil_need = 2;
                                    built = 1;
                                    logmsg("KAIHEN: M2a ipc start handle=%x
", op.handle);
                                    break;
                                case KH_OP_CLOSE:
                                    rb_build_close(&g_rb, mb, sdk, mb + SC_HANDLE_OUT,
                                                   mb + SC_IPC_RC);
                                    p23_exfil_need = 1;
                                    built = 1;
                                    logmsg("KAIHEN: M2a close start handle=%x
", op.handle);
                                    break;
                                default:
                                    g_kh_bringup_failed = 1;
                                    break;
                                }
                            } else {
                                g_kh_bringup_done = 1;
                            }
```

- [ ] **Step 4: Feed the results back**

In the step-242 parse chain, after the M1 readback branch, add:

```c
                        } else if (p23_job >= 14 + (int)kh_batch_count(g_kh_bulk_bytes, 0x1000)) {
                            KhOpResult result;
                            uint8_t data[0x180];
                            uint32_t len = 0;
                            int plen2 = 0;
                            const u8 *pkt = exfil_pkt(p0, &plen2);
                            if (pkt && plen2 > 0) {
                                len = (uint32_t)plen2 < sizeof(data) ? (uint32_t)plen2
                                                                    : (uint32_t)sizeof(data);
                                memcpy(data, pkt, len);
                                if (p23_exfil_need == 2) {
                                    int plen3 = 0;
                                    const u8 *pkt2 = exfil_pkt(p0 + 1, &plen3);
                                    if (pkt2 && plen3 > 0 && len + (uint32_t)plen3 <= sizeof(data)) {
                                        memcpy(data + len, pkt2, (size_t)plen3);
                                        len += (uint32_t)plen3;
                                    }
                                }
                            }
                            if (kh_exec_parse(&g_kh_op, data, len, &result) == 0 &&
                                kh_app_bringup_deliver(&g_kh_app, &result) == 0) {
                                logmsg("KAIHEN: M2a op id=%u kind=%d handle=%x value=%llx
",
                                       result.id, g_kh_op.kind, result.handle,
                                       (unsigned long long)result.value);
                            } else {
                                g_kh_bringup_failed = 1;
                                g_kh_bringup_done = 1;
                            }
```

- [ ] **Step 5: Report the session result**

In the "all jobs done" branch of the kaiHEN summary, after the M1 transport line, add:

```c
                                if (g_kh_bringup_done)
                                    smsg("KAIHEN: M2a session %s
",
                                         g_kh_bringup_failed ? "FAILED" : "ok");
```

- [ ] **Step 6: Build**

Run: `make -C nro`
Expected: builds.

- [ ] **Step 7: Owner-run hardware test**

Copy the new NRO to SW1, keep `bulk_size=0x4000`, press X, stage 0, A, connect.
Expected log/screen: `KAIHEN: M2a getsvc start`, `KAIHEN: M2a ipc start handle=...`,
`KAIHEN: M2a close start handle=...`, `KAIHEN: M2a session ok`.
On FAILED: keep the log and stop.

- [ ] **Step 8: Commit**

```bash
git add exploit/main.c
git commit -m "feat: bridge the kaihen op queue into the worker flow"
```

---

### Task 4: Docs

**Files:**
- Modify: `README.md`
- Modify: `docs/architecture.md`

- [ ] **Step 1: Document M2a**

In `README.md` under the kaiHEN port section add:

```markdown
M2a adds the operation bridge and the app session: the NRO opens `fsp-srv`,
sends `Initialize`, and closes the handle through a reusable op queue, so
later stages can issue FS requests from the ported state machine.
```

In `docs/architecture.md` add one line about the bridge.

- [ ] **Step 2: Verify**

Run: `make -C tests check && make -C nro`
Expected: pass.

- [ ] **Step 3: Commit**

```bash
git add README.md docs/architecture.md
git commit -m "docs: describe the kaihen operation bridge"
```
