# kaiHEN Port M0 (Framework) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Land the kaiHEN port's framework - stage engine, safety ledger, report format, SDK constants generator, mode selector - and a hardware-runnable primitive self-test, with the existing demo unchanged.

**Architecture:** Pure host-testable C modules (`exploit/kaihen/`) wired into the existing NRO, plus two new self-test jobs inside the existing `do_pia_probe` job sequence. No new writes to FS or hardware are introduced in M0; the self-test only touches the worker's own scratch memory.

**Tech Stack:** C (devkitA64 / libnx for the NRO), host `cc` for unit tests, Python 3 for the SDK header generator.

**Spec:** `docs/superpowers/specs/2026-12-23-kaihen-port-design.md`

## Global Constraints

- Never write NAND or boot partitions. M0 introduces no FS or hardware writes at all.
- Every later memory write must pass the allowlist + restoration ledger built in this plan.
- No `Co-Authored-By` trailers in commits.
- Source files stay under 500 lines; 4-space indent, `u8/u32/u64` types, existing `main.c` style.
- The NRO must build with `make -C nro` (DEVKITPRO=/opt/devkitpro).
- Host tests run with `make -C tests check`.
- Hardware steps are owner-run: this environment cannot run a console.

## Review Focus

1. **Ledger overflow** - the 513th checked write must abort the stage; it must never silently drop restoration data.
2. **Allowlist boundary crossing** - an address inside an allowed region whose write crosses the region's end must be denied.
3. **Log injection** - stage detail strings containing quotes or newlines must not forge a second report line.
4. **SDK JSON drift** - a function entry missing `offset` or `bytes` must fail generation loudly, never emit zeroes.
5. **LIFO restore with duplicate addresses** - a second write to the same address must keep the first original, and restore must run newest-first.

---

### Task 1: Stage framework

**Files:**
- Create: `exploit/kaihen/stage.h`
- Create: `exploit/kaihen/stage.c`
- Create: `tests/Makefile`
- Test: `tests/test_stage.c`

**Interfaces:**
- Consumes: nothing.
- Produces: `KhResult`, `KhStageId`, `KhStageRecord`, `KhStageOps`, `KhDecision`, `kh_run_stage(const KhStageOps *, const KhStageEnv *, void *, KhStageRecord *)`, `kh_stage_record_clear`, `kh_result_name`, `kh_stage_name`.

- [ ] **Step 1: Write the failing test**

`tests/test_stage.c`:

```c
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "stage.h"

static uint64_t g_clock;
static uint64_t fake_now(void *ctx) { (void)ctx; return g_clock += 10; }

static char g_order[16];
static void note(char c) { size_t n = strlen(g_order); g_order[n] = c; g_order[n + 1] = 0; }

static KhResult enter_ok(void *ctx, KhStageRecord *rec) { (void)ctx; (void)rec; note('E'); return KH_OK; }
static KhResult enter_bad(void *ctx, KhStageRecord *rec) { (void)ctx; (void)rec; note('e'); return KH_ERR_TIMEOUT; }
static KhResult verify_ok(void *ctx, KhStageRecord *rec) { (void)ctx; (void)rec; note('V'); return KH_OK; }
static KhResult verify_bad(void *ctx, KhStageRecord *rec) { (void)ctx; (void)rec; note('v'); return KH_ERR_PROOF; }
static KhResult restore_ok(void *ctx, KhStageRecord *rec) { (void)ctx; (void)rec; note('R'); return KH_OK; }
static KhResult restore_bad(void *ctx, KhStageRecord *rec) { (void)ctx; (void)rec; note('r'); return KH_ERR_RESTORE; }
static KhResult cleanup_ok(void *ctx, KhStageRecord *rec) { (void)ctx; (void)rec; note('C'); return KH_OK; }

static void reset(KhStageOps *ops) {
    memset(g_order, 0, sizeof(g_order));
    g_clock = 1000;
    ops->name = "test";
    ops->enter = enter_ok;
    ops->verify = verify_ok;
    ops->restore = restore_ok;
    ops->cleanup = cleanup_ok;
}

int main(void) {
    KhStageEnv env = {fake_now, NULL};
    KhStageOps ops;
    KhStageRecord rec;

    /* Success: enter + verify, no restore. */
    reset(&ops);
    kh_stage_record_clear(&rec, KH_K1_FS_ACQUIRE);
    assert(kh_run_stage(&ops, &env, NULL, &rec) == KH_DECISION_CONTINUE);
    assert(strcmp(g_order, "EV") == 0);
    assert(rec.result == KH_OK && rec.attempts == 1 && rec.finished_ms > rec.started_ms);

    /* Verify failure restores then cleans up. */
    reset(&ops);
    ops.verify = verify_bad;
    kh_stage_record_clear(&rec, KH_K1_FS_ACQUIRE);
    assert(kh_run_stage(&ops, &env, NULL, &rec) == KH_DECISION_ABORT_RESTORE);
    assert(strcmp(g_order, "EvRC") == 0);
    assert(rec.result == KH_ERR_PROOF);

    /* A failed restore halts and never claims cleanup. */
    reset(&ops);
    ops.verify = verify_bad;
    ops.restore = restore_bad;
    kh_stage_record_clear(&rec, KH_K1_FS_ACQUIRE);
    assert(kh_run_stage(&ops, &env, NULL, &rec) == KH_DECISION_HALT);
    assert(strcmp(g_order, "Evr") == 0);
    assert(rec.result == KH_ERR_RESTORE);

    /* Enter failure still restores (partial writes may exist). */
    reset(&ops);
    ops.enter = enter_bad;
    kh_stage_record_clear(&rec, KH_K1_FS_ACQUIRE);
    assert(kh_run_stage(&ops, &env, NULL, &rec) == KH_DECISION_ABORT_RESTORE);
    assert(strcmp(g_order, "erC") == 0);
    assert(rec.result == KH_ERR_TIMEOUT);

    /* Attempts accumulate across runs. */
    reset(&ops);
    kh_stage_record_clear(&rec, KH_K2_RO_INSTALL);
    assert(kh_run_stage(&ops, &env, NULL, &rec) == KH_DECISION_CONTINUE);
    assert(kh_run_stage(&ops, &env, NULL, &rec) == KH_DECISION_CONTINUE);
    assert(rec.attempts == 2);

    /* Names are stable for logs. */
    assert(strcmp(kh_result_name(KH_ERR_RESTORE), "restore") == 0);
    assert(strcmp(kh_stage_name(KH_K1_FS_ACQUIRE), "K1") == 0);
    puts("test_stage: ok");
    return 0;
}
```

`tests/Makefile`:

```make
CC ?= cc
CFLAGS := -std=c11 -Wall -Wextra -Werror -g -I../exploit/kaihen
KH := ../exploit/kaihen
TESTS := $(patsubst %.c,%,$(wildcard test_*.c))

all: $(TESTS)

test_report: test_report.c $(KH)/report.c $(KH)/stage.c $(KH)/report.h $(KH)/stage.h
	$(CC) $(CFLAGS) -o $@ test_report.c $(KH)/report.c $(KH)/stage.c

test_%: test_%.c $(KH)/%.c
	$(CC) $(CFLAGS) -o $@ $< $(KH)/$*.c

check: all
	@for t in $(TESTS); do ./$$t || exit 1; done

clean:
	rm -f $(TESTS)

.PHONY: all check clean
```

The wildcard means new test files are picked up automatically; the Python test is added to `check` in Task 4.

- [ ] **Step 2: Write the declarations**

`exploit/kaihen/stage.h`:

```c
#ifndef KH_STAGE_H
#define KH_STAGE_H

#include <stdint.h>

typedef enum {
    KH_OK = 0,
    KH_ERR_PROOF = -1,
    KH_ERR_WRITE_DENIED = -2,
    KH_ERR_TIMEOUT = -3,
    KH_ERR_RESTORE = -4,
    KH_ERR_TRANSPORT = -5,
    KH_ERR_UNSUPPORTED = -6,
} KhResult;

typedef enum {
    KH_K1_FS_ACQUIRE = 1,
    KH_K2_RO_INSTALL = 2,
    KH_K3_FS_EXEC = 3,
    KH_K4_STAGE_FILES = 4,
    KH_K5_HEN_START = 5,
} KhStageId;

typedef struct {
    KhStageId id;
    KhResult result;
    unsigned attempts;
    uint64_t started_ms;
    uint64_t finished_ms;
    char detail[192];
} KhStageRecord;

typedef enum { KH_DECISION_CONTINUE, KH_DECISION_ABORT_RESTORE, KH_DECISION_HALT } KhDecision;

typedef struct KhStageOps {
    const char *name;
    KhResult (*enter)(void *ctx, KhStageRecord *rec);
    KhResult (*verify)(void *ctx, KhStageRecord *rec);
    KhResult (*restore)(void *ctx, KhStageRecord *rec);
    KhResult (*cleanup)(void *ctx, KhStageRecord *rec);
} KhStageOps;

typedef uint64_t (*KhNowMs)(void *ctx);

typedef struct {
    KhNowMs now_ms;
    void *now_ctx;
} KhStageEnv;

KhDecision kh_run_stage(const KhStageOps *ops, const KhStageEnv *env, void *ctx, KhStageRecord *rec);
void kh_stage_record_clear(KhStageRecord *rec, KhStageId id);
const char *kh_result_name(KhResult result);
const char *kh_stage_name(KhStageId id);

#endif
```

- [ ] **Step 3: Run the test to verify it fails**

Run: `make -C tests test_stage`
Expected: FAIL - `stage.c` cannot be found / `kh_run_stage` is undefined.

- [ ] **Step 4: Write the minimal implementation**

`exploit/kaihen/stage.c`:

```c
#include "stage.h"

#include <string.h>

const char *kh_result_name(KhResult result) {
    switch (result) {
    case KH_OK: return "ok";
    case KH_ERR_PROOF: return "proof";
    case KH_ERR_WRITE_DENIED: return "write-denied";
    case KH_ERR_TIMEOUT: return "timeout";
    case KH_ERR_RESTORE: return "restore";
    case KH_ERR_TRANSPORT: return "transport";
    case KH_ERR_UNSUPPORTED: return "unsupported";
    default: return "unknown";
    }
}

const char *kh_stage_name(KhStageId id) {
    switch (id) {
    case KH_K1_FS_ACQUIRE: return "K1";
    case KH_K2_RO_INSTALL: return "K2";
    case KH_K3_FS_EXEC: return "K3";
    case KH_K4_STAGE_FILES: return "K4";
    case KH_K5_HEN_START: return "K5";
    default: return "K?";
    }
}

void kh_stage_record_clear(KhStageRecord *rec, KhStageId id) {
    memset(rec, 0, sizeof(*rec));
    rec->id = id;
    rec->result = KH_OK;
}

static uint64_t stage_now(const KhStageEnv *env) {
    return env->now_ms ? env->now_ms(env->now_ctx) : 0;
}

KhDecision kh_run_stage(const KhStageOps *ops, const KhStageEnv *env, void *ctx,
                        KhStageRecord *rec) {
    rec->attempts++;
    rec->started_ms = stage_now(env);
    KhResult r = ops->enter ? ops->enter(ctx, rec) : KH_OK;
    if (r == KH_OK && ops->verify) r = ops->verify(ctx, rec);
    if (r == KH_OK) {
        rec->result = KH_OK;
        rec->finished_ms = stage_now(env);
        return KH_DECISION_CONTINUE;
    }
    rec->result = r;
    KhResult restored = ops->restore ? ops->restore(ctx, rec) : KH_OK;
    if (restored != KH_OK) {
        rec->result = KH_ERR_RESTORE;
        rec->finished_ms = stage_now(env);
        return KH_DECISION_HALT;
    }
    if (ops->cleanup) (void)ops->cleanup(ctx, rec);
    rec->finished_ms = stage_now(env);
    return KH_DECISION_ABORT_RESTORE;
}
```

- [ ] **Step 5: Run the test to verify it passes**

Run: `make -C tests test_stage && ./tests/test_stage`
Expected: `test_stage: ok`

- [ ] **Step 6: Commit**

```bash
git add exploit/kaihen/stage.h exploit/kaihen/stage.c tests/Makefile tests/test_stage.c
git commit -m "feat: add kaihen stage engine with abort ladder"
```

---

### Task 2: Write allowlist and restoration ledger

**Files:**
- Create: `exploit/kaihen/safety.h`
- Create: `exploit/kaihen/safety.c`
- Test: `tests/test_safety.c`

**Interfaces:**
- Consumes: nothing.
- Produces: `KhAllowlist`, `KhLedger`, `KhRead64Fn`, `KhWrite64Fn`, `kh_allowlist_add`, `kh_allowlist_kind`, `kh_ledger_record`, `kh_checked_write64`, `kh_ledger_restore`.

- [ ] **Step 1: Write the failing test**

`tests/test_safety.c`:

```c
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "safety.h"

#define BASE 0x1000u

static uint64_t g_mem[16];
static uint64_t mem_read(uint64_t address, void *ctx) {
    (void)ctx;
    assert(address >= BASE && address < BASE + sizeof(g_mem));
    return g_mem[(address - BASE) / 8];
}
static uint64_t g_written[64];
static int g_write_count;
static int mem_write(uint64_t address, uint64_t value, void *ctx) {
    (void)ctx;
    assert(address >= BASE && address < BASE + sizeof(g_mem));
    g_written[g_write_count++] = address;
    g_mem[(address - BASE) / 8] = value;
    return 0;
}

int main(void) {
    KhAllowlist list;
    KhLedger ledger;
    memset(&list, 0, sizeof(list));
    memset(&ledger, 0, sizeof(ledger));

    assert(kh_allowlist_add(&list, KH_KIND_WORKER_MEMORY, BASE, 0x80) == 0);
    assert(kh_allowlist_kind(&list, BASE, 8) == KH_KIND_WORKER_MEMORY);
    assert(kh_allowlist_kind(&list, BASE + 0x78, 8) == KH_KIND_WORKER_MEMORY);
    /* Boundary crossing is denied. */
    assert(kh_allowlist_kind(&list, BASE + 0x78, 9) == 0);
    assert(kh_allowlist_kind(&list, BASE - 8, 8) == 0);

    g_mem[0] = 0xaaaa;
    assert(kh_checked_write64(&list, &ledger, BASE, 0xbbbb, mem_read, mem_write, NULL) == 0);
    assert(g_mem[0] == 0xbbbb);
    assert(ledger.count == 1 && ledger.entries[0].original == 0xaaaa);

    /* Duplicate address keeps the first original. */
    assert(kh_checked_write64(&list, &ledger, BASE, 0xcccc, mem_read, mem_write, NULL) == 0);
    assert(ledger.count == 1 && ledger.entries[0].original == 0xaaaa);

    /* Denied writes change nothing. */
    assert(kh_checked_write64(&list, &ledger, BASE + 0x1000, 1, mem_read, mem_write, NULL) != 0);
    assert(ledger.count == 1);

    /* Restore is LIFO and verified. */
    g_mem[1] = 0x1111;
    g_mem[2] = 0x2222;
    assert(kh_checked_write64(&list, &ledger, BASE + 8, 0x3333, mem_read, mem_write, NULL) == 0);
    assert(kh_checked_write64(&list, &ledger, BASE + 16, 0x4444, mem_read, mem_write, NULL) == 0);
    g_write_count = 0;
    assert(kh_ledger_restore(&ledger, mem_read, mem_write, NULL) == 3);
    assert(g_write_count == 3);
    assert(g_written[0] == BASE + 16 && g_written[1] == BASE + 8 && g_written[2] == BASE);
    assert(g_mem[0] == 0xaaaa && g_mem[1] == 0x1111 && g_mem[2] == 0x2222);

    /* A full ledger refuses the next write instead of dropping the entry. */
    memset(&ledger, 0, sizeof(ledger));
    ledger.count = KH_LEDGER_MAX;
    assert(kh_checked_write64(&list, &ledger, BASE + 0x18, 1, mem_read, mem_write, NULL) != 0);
    assert(ledger.count == KH_LEDGER_MAX && ledger.overflowed);

    puts("test_safety: ok");
    return 0;
}
```

- [ ] **Step 2: Write the declarations**

`exploit/kaihen/safety.h`:

```c
#ifndef KH_SAFETY_H
#define KH_SAFETY_H

#include <stdint.h>

typedef uint64_t (*KhRead64Fn)(uint64_t address, void *ctx);
typedef int (*KhWrite64Fn)(uint64_t address, uint64_t value, void *ctx);

enum {
    KH_REGION_MAX = 16,
    KH_LEDGER_MAX = 512,
    KH_KIND_WORKER_MEMORY = 1,
    KH_KIND_FS_OWNED = 2,
    KH_KIND_SDCARD = 3,
};

typedef struct {
    int kind;
    uint64_t base;
    uint64_t size;
} KhRegion;

typedef struct {
    KhRegion regions[KH_REGION_MAX];
    int region_count;
} KhAllowlist;

typedef struct {
    uint64_t address;
    uint64_t original;
    int kind;
    int restored;
} KhLedgerEntry;

typedef struct {
    KhLedgerEntry entries[KH_LEDGER_MAX];
    int count;
    int overflowed;
} KhLedger;

int kh_allowlist_add(KhAllowlist *list, int kind, uint64_t base, uint64_t size);
int kh_allowlist_kind(const KhAllowlist *list, uint64_t address, uint64_t size);
int kh_ledger_record(KhLedger *ledger, uint64_t address, uint64_t original, int kind);
int kh_checked_write64(KhAllowlist *list, KhLedger *ledger, uint64_t address, uint64_t value,
                       KhRead64Fn read64, KhWrite64Fn write64, void *ctx);
int kh_ledger_restore(KhLedger *ledger, KhRead64Fn read64, KhWrite64Fn write64, void *ctx);

#endif
```

- [ ] **Step 3: Run the test to verify it fails**

Run: `make -C tests test_safety`
Expected: FAIL - `safety.c` cannot be found / undefined symbols.

- [ ] **Step 4: Write the minimal implementation**

`exploit/kaihen/safety.c`:

```c
#include "safety.h"

int kh_allowlist_add(KhAllowlist *list, int kind, uint64_t base, uint64_t size) {
    if (list->region_count >= KH_REGION_MAX) return -1;
    if (kind != KH_KIND_WORKER_MEMORY && kind != KH_KIND_FS_OWNED && kind != KH_KIND_SDCARD) return -1;
    if (!size || base + size < base) return -1;
    for (int i = 0; i < list->region_count; i++) {
        const KhRegion *r = &list->regions[i];
        if (base < r->base + r->size && r->base < base + size) return -1; /* overlap is a bug */
    }
    list->regions[list->region_count].kind = kind;
    list->regions[list->region_count].base = base;
    list->regions[list->region_count].size = size;
    list->region_count++;
    return 0;
}

int kh_allowlist_kind(const KhAllowlist *list, uint64_t address, uint64_t size) {
    if (!size || address + size < address) return 0;
    for (int i = 0; i < list->region_count; i++) {
        const KhRegion *r = &list->regions[i];
        if (address >= r->base && address + size <= r->base + r->size) return r->kind;
    }
    return 0;
}

static KhLedgerEntry *ledger_find(KhLedger *ledger, uint64_t address) {
    for (int i = 0; i < ledger->count; i++)
        if (ledger->entries[i].address == address) return &ledger->entries[i];
    return NULL;
}

int kh_ledger_record(KhLedger *ledger, uint64_t address, uint64_t original, int kind) {
    KhLedgerEntry *entry = ledger_find(ledger, address);
    if (entry) return 0; /* first original wins */
    if (ledger->count >= KH_LEDGER_MAX) {
        ledger->overflowed = 1;
        return -1;
    }
    ledger->entries[ledger->count].address = address;
    ledger->entries[ledger->count].original = original;
    ledger->entries[ledger->count].kind = kind;
    ledger->entries[ledger->count].restored = 0;
    ledger->count++;
    return 0;
}

int kh_checked_write64(KhAllowlist *list, KhLedger *ledger, uint64_t address, uint64_t value,
                       KhRead64Fn read64, KhWrite64Fn write64, void *ctx) {
    int kind = kh_allowlist_kind(list, address, 8);
    if (!kind || !read64 || !write64) return -1;
    uint64_t original = read64(address, ctx);
    if (kh_ledger_record(ledger, address, original, kind) != 0) return -1;
    if (write64(address, value, ctx) != 0) return -1;
    return read64(address, ctx) == value ? 0 : -1;
}

int kh_ledger_restore(KhLedger *ledger, KhRead64Fn read64, KhWrite64Fn write64, void *ctx) {
    int restored = 0;
    for (int i = ledger->count - 1; i >= 0; i--) {
        KhLedgerEntry *entry = &ledger->entries[i];
        if (entry->restored) continue;
        if (write64(entry->address, entry->original, ctx) != 0) return -1;
        if (read64(entry->address, ctx) != entry->original) return -2;
        entry->restored = 1;
        restored++;
    }
    return restored;
}
```

- [ ] **Step 5: Run the test to verify it passes**

Run: `make -C tests test_safety && ./tests/test_safety`
Expected: `test_safety: ok`

- [ ] **Step 6: Commit**

```bash
git add exploit/kaihen/safety.h exploit/kaihen/safety.c tests/test_safety.c
git commit -m "feat: add write allowlist and restoration ledger"
```

---

### Task 3: Report format

**Files:**
- Create: `exploit/kaihen/report.h`
- Create: `exploit/kaihen/report.c`
- Test: `tests/test_report.c`

**Interfaces:**
- Consumes: `KhStageRecord`, `kh_stage_name`, `kh_result_name` from Task 1.
- Produces: `KhReporter`, `kh_report_init`, `kh_report_stage`, `kh_report_event`, `kh_report_escape`.

- [ ] **Step 1: Write the failing test**

`tests/test_report.c`:

```c
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "report.h"

static char g_lines[8][512];
static int g_count;
static void sink(const char *line, void *ctx) {
    (void)ctx;
    assert(g_count < 8);
    snprintf(g_lines[g_count++], sizeof(g_lines[0]), "%s", line);
}

int main(void) {
    KhReporter r;
    kh_report_init(&r, sink, NULL);

    KhStageRecord rec;
    kh_stage_record_clear(&rec, KH_K1_FS_ACQUIRE);
    rec.result = KH_OK;
    rec.attempts = 2;
    rec.started_ms = 100;
    rec.finished_ms = 260;
    snprintf(rec.detail, sizeof(rec.detail), "root=0x%llx", 0x1234ull);
    kh_report_stage(&r, &rec);
    assert(g_count == 1);
    assert(strcmp(g_lines[0],
                  "KH stage=K1 result=ok attempts=2 ms=160 detail=\"root=0x1234\"") == 0);

    kh_report_event(&r, "K1", "fs-root-proof", 1, 0xaaaa, 0xbbbb);
    assert(strcmp(g_lines[1], "KH stage=K1 event=fs-root-proof ok=1 a=0xaaaa b=0xbbbb") == 0);

    /* Detail strings cannot forge a new log line. */
    kh_stage_record_clear(&rec, KH_K2_RO_INSTALL);
    rec.result = KH_ERR_PROOF;
    rec.attempts = 1;
    snprintf(rec.detail, sizeof(rec.detail), "bad\nKH stage=K5 result=ok \"quoted\"");
    kh_report_stage(&r, &rec);
    assert(strchr(g_lines[2], '\n') == NULL);
    assert(strstr(g_lines[2], "\\n") != NULL);
    assert(strstr(g_lines[2], "\\\"quoted\\\"") != NULL);

    puts("test_report: ok");
    return 0;
}
```

- [ ] **Step 2: Write the declarations**

`exploit/kaihen/report.h`:

```c
#ifndef KH_REPORT_H
#define KH_REPORT_H

#include <stddef.h>
#include <stdint.h>
#include "stage.h"

typedef void (*KhSinkFn)(const char *line, void *ctx);

typedef struct {
    KhSinkFn sink;
    void *ctx;
} KhReporter;

void kh_report_init(KhReporter *r, KhSinkFn sink, void *ctx);
void kh_report_stage(const KhReporter *r, const KhStageRecord *rec);
void kh_report_event(const KhReporter *r, const char *stage, const char *event,
                     int ok, uint64_t a, uint64_t b);
void kh_report_escape(const char *in, char *out, size_t outsz);

#endif
```

- [ ] **Step 3: Run the test to verify it fails**

Run: `make -C tests test_report`
Expected: FAIL - `report.c` cannot be found / undefined symbols.

- [ ] **Step 4: Write the minimal implementation**

`exploit/kaihen/report.c`:

```c
#include "report.h"

#include <stdio.h>

void kh_report_init(KhReporter *r, KhSinkFn sink, void *ctx) {
    r->sink = sink;
    r->ctx = ctx;
}

void kh_report_escape(const char *in, char *out, size_t outsz) {
    size_t o = 0;
    for (const char *p = in; *p && o + 1 < outsz; p++) {
        unsigned char c = (unsigned char)*p;
        if (c == '"' || c == '\\') {
            if (o + 2 >= outsz) break;
            out[o++] = '\\';
            out[o++] = (char)c;
        } else if (c == '\n') {
            if (o + 2 >= outsz) break;
            out[o++] = '\\';
            out[o++] = 'n';
        } else if (c == '\r') {
            if (o + 2 >= outsz) break;
            out[o++] = '\\';
            out[o++] = 'r';
        } else if (c < 0x20 || c == 0x7f) {
            if (o + 4 >= outsz) break;
            o += (size_t)snprintf(out + o, outsz - o, "\\x%02x", c);
        } else {
            out[o++] = (char)c;
        }
    }
    out[o] = 0;
}

void kh_report_stage(const KhReporter *r, const KhStageRecord *rec) {
    char detail[400];
    char line[512];
    kh_report_escape(rec->detail, detail, sizeof(detail));
    snprintf(line, sizeof(line), "KH stage=%s result=%s attempts=%u ms=%llu detail=\"%s\"",
             kh_stage_name(rec->id), kh_result_name(rec->result), rec->attempts,
             (unsigned long long)(rec->finished_ms - rec->started_ms), detail);
    if (r->sink) r->sink(line, r->ctx);
}

void kh_report_event(const KhReporter *r, const char *stage, const char *event,
                     int ok, uint64_t a, uint64_t b) {
    char line[256];
    snprintf(line, sizeof(line), "KH stage=%s event=%s ok=%d a=0x%llx b=0x%llx",
             stage, event, ok, (unsigned long long)a, (unsigned long long)b);
    if (r->sink) r->sink(line, r->ctx);
}
```

- [ ] **Step 5: Run the test to verify it passes**

Run: `make -C tests test_report && ./tests/test_report`
Expected: `test_report: ok`

- [ ] **Step 6: Commit**

```bash
git add exploit/kaihen/report.h exploit/kaihen/report.c tests/test_report.c
git commit -m "feat: add kaihen structured report format"
```

---

### Task 4: SDK constants generator

**Files:**
- Create: `tools/gen_sdk_header.py`
- Create: `tests/test_gen_sdk_header.py`
- Create: `tests/fixtures/ns2jb/engine/shared/sdk-functions.json`
- Create: `tests/fixtures/sdk_constants.expected.h`

**Interfaces:**
- Consumes: an ns2jb checkout containing `engine/shared/sdk-functions.json`.
- Produces: a C header with `KH_SDK_<NAME>_OFF`, `KH_SDK_<NAME>_SIZE`, `KH_SDK_<NAME>_BYTES` for every function.

- [ ] **Step 1: Write the failing test**

`tests/fixtures/ns2jb/engine/shared/sdk-functions.json`:

```json
{
  "retStub": {"offset": 4096, "bytes": "c0035fd6"},
  "allocate": {"offset": 8192, "bytes": "fd7bbca9"}
}
```

`tests/fixtures/sdk_constants.expected.h` (note: the last line is empty, the file ends with a newline):

```
/* Generated by tools/gen_sdk_header.py from test fixture. Do not edit. */
#ifndef KH_SDK_CONSTANTS_H
#define KH_SDK_CONSTANTS_H

#define KH_SDK_ALLOCATE_OFF 0x2000ULL
#define KH_SDK_ALLOCATE_SIZE 4
#define KH_SDK_ALLOCATE_BYTES "\xfd\x7b\xbc\xa9"

#define KH_SDK_RETSTUB_OFF 0x1000ULL
#define KH_SDK_RETSTUB_SIZE 4
#define KH_SDK_RETSTUB_BYTES "\xc0\x03\x5f\xd6"

#endif
```

`tests/test_gen_sdk_header.py`:

```python
#!/usr/bin/env python3
import json
import pathlib
import subprocess
import sys
import tempfile

here = pathlib.Path(__file__).resolve().parent
root = here.parent
source = here / 'fixtures' / 'ns2jb'
expected = (here / 'fixtures' / 'sdk_constants.expected.h').read_text()

with tempfile.TemporaryDirectory() as tmp:
    out = pathlib.Path(tmp) / 'sdk_constants.h'
    subprocess.run([sys.executable, str(root / 'tools' / 'gen_sdk_header.py'),
                    str(source), '--out', str(out), '--source', 'test fixture'], check=True)
    actual = out.read_text()
assert actual == expected, actual

# Drift: a function without its byte pattern must fail loudly.
data = json.loads((source / 'engine' / 'shared' / 'sdk-functions.json').read_text())
data['retStub'].pop('bytes')
with tempfile.TemporaryDirectory() as tmp:
    broken = pathlib.Path(tmp) / 'ns2jb' / 'engine' / 'shared'
    broken.mkdir(parents=True)
    (broken / 'sdk-functions.json').write_text(json.dumps(data))
    out = pathlib.Path(tmp) / 'sdk_constants.h'
    result = subprocess.run([sys.executable, str(root / 'tools' / 'gen_sdk_header.py'),
                             str(broken.parent.parent), '--out', str(out)],
                            capture_output=True, text=True)
    assert result.returncode != 0, 'generator accepted a function without bytes'
    assert 'retStub' in result.stderr, result.stderr

print('test_gen_sdk_header: ok')
```

- [ ] **Step 2: Run the test to verify it fails**

Run: `cd tests && python3 test_gen_sdk_header.py`
Expected: FAIL - `tools/gen_sdk_header.py` does not exist.

- [ ] **Step 3: Write the minimal implementation**

`tools/gen_sdk_header.py`:

```python
#!/usr/bin/env python3
"""Generate exploit/kaihen/sdk_constants.h from an ns2jb checkout."""
import argparse
import json
from pathlib import Path

REQUIRED = ('offset', 'bytes')


def ident(name):
    return ''.join(ch.upper() if ch.isalnum() else '_' for ch in name)


def c_bytes(hexstr, name):
    try:
        raw = bytes.fromhex(hexstr)
    except ValueError as error:
        raise SystemExit('sdk-functions.json: %s has bad bytes: %s' % (name, error))
    return ''.join('\\x%02x' % byte for byte in raw), len(raw)


def generate(functions, source):
    lines = [
        '/* Generated by tools/gen_sdk_header.py from %s. Do not edit. */' % source,
        '#ifndef KH_SDK_CONSTANTS_H',
        '#define KH_SDK_CONSTANTS_H',
        '',
    ]
    for name in sorted(functions):
        entry = functions[name]
        for key in REQUIRED:
            if key not in entry:
                raise SystemExit('sdk-functions.json: %s is missing %r' % (name, key))
        if not isinstance(entry['offset'], int) or entry['offset'] < 0:
            raise SystemExit('sdk-functions.json: %s has a bad offset' % name)
        literal, size = c_bytes(entry['bytes'], name)
        up = ident(name)
        lines.append('#define KH_SDK_%s_OFF 0x%xULL' % (up, entry['offset']))
        lines.append('#define KH_SDK_%s_SIZE %d' % (up, size))
        lines.append('#define KH_SDK_%s_BYTES "%s"' % (up, literal))
        lines.append('')
    lines += ['#endif', '']
    return '\n'.join(lines)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('ns2jb', help='path to the ns2jb checkout')
    parser.add_argument('--out', required=True)
    parser.add_argument('--source', default='kurumuz/ns2jb sdk-functions.json')
    args = parser.parse_args()
    path = Path(args.ns2jb) / 'engine' / 'shared' / 'sdk-functions.json'
    functions = json.loads(path.read_text())
    Path(args.out).write_text(generate(functions, args.source))


if __name__ == '__main__':
    main()
```

- [ ] **Step 4: Run the test to verify it passes**

Run: `cd tests && python3 test_gen_sdk_header.py`
Expected: `test_gen_sdk_header: ok`

- [ ] **Step 5: Add the Python test to the host test target**

In `tests/Makefile`, extend `check`:

```make
check: all
	@for t in $(TESTS); do ./$$t || exit 1; done
	python3 test_gen_sdk_header.py
```

- [ ] **Step 6: Commit**

```bash
git add tools/gen_sdk_header.py tests/test_gen_sdk_header.py tests/fixtures tests/Makefile
git commit -m "feat: generate C SDK constants from ns2jb metadata"
```

---

### Task 5: Generate the real SDK header and wire the build

**Files:**
- Create: `exploit/kaihen/sdk_constants.h` (generated)
- Modify: `nro/Makefile:45-47` (SOURCES, INCLUDES)

**Interfaces:**
- Consumes: `tools/gen_sdk_header.py` from Task 4, the ns2jb checkout at `/tmp/opencode/ns2jb-upstream`.
- Produces: `KH_SDK_*` macros available to every NRO source.

- [ ] **Step 1: Make sure the ns2jb checkout exists**

Run: `test -f /tmp/opencode/ns2jb-upstream/engine/shared/sdk-functions.json || git clone --depth 1 https://gitlab.com/kurumuz/ns2jb /tmp/opencode/ns2jb-upstream`
Expected: the JSON file exists.

- [ ] **Step 2: Generate the header**

Run:

```bash
python3 tools/gen_sdk_header.py /tmp/opencode/ns2jb-upstream \
    --out exploit/kaihen/sdk_constants.h \
    --source 'kurumuz/ns2jb 2da1fda engine/shared/sdk-functions.json'
grep -c '^#define KH_SDK_' exploit/kaihen/sdk_constants.h
```

Expected: a nonzero define count, and `KH_SDK_ALLOCATE_OFF` present.

- [ ] **Step 3: Wire the sources into the NRO build**

In `nro/Makefile`, change:

```make
SOURCES		:=	../exploit ../pia
```
to:
```make
SOURCES		:=	../exploit ../pia ../exploit/kaihen
```
and:
```make
INCLUDES	:=	../pia
```
to:
```make
INCLUDES	:=	../pia ../exploit/kaihen
```

- [ ] **Step 4: Build the NRO**

Run: `make -C nro`
Expected: builds `nro/smash-ldn-exploit.nro` with the kaihen objects.

- [ ] **Step 5: Commit**

```bash
git add exploit/kaihen/sdk_constants.h nro/Makefile
git commit -m "feat: generate the live SDK constant header and build it"
```

---

### Task 6: Mode selector

**Files:**
- Modify: `exploit/main.c:15-16` (new globals)
- Modify: `exploit/main.c:3215` (menu text)
- Modify: `exploit/main.c:3221-3225` (button handling)

**Interfaces:**
- Consumes: nothing.
- Produces: `g_kh_mode` (0 demo, 1 port) and `g_kh_stage` (0 full, 1..5 single stage), read by Task 7 and by every later stage.

- [ ] **Step 1: Add the globals**

After `static int g_probe_sel = 23;` add:

```c
/* kaiHEN port mode: 0 = existing demo, 1 = port. g_kh_stage: 0 = full, 1..5 = single stage. */
static int g_kh_mode = 0;
static int g_kh_stage = 0;
static const char *g_kh_stage_names[5] = {
    "K1 FS acquire", "K2 RO install", "K3 FS exec", "K4 stage files", "K5 HEN start",
};
```

- [ ] **Step 2: Update the menu text**

Replace:

```c
    smsg("Smash LDN exploit\nPress A: run exploit\nPress +: exit\n");
```

with:

```c
    smsg("Smash LDN exploit\nA: run   X: kaiHEN port\n+ : exit\n");
```

- [ ] **Step 3: Handle the mode buttons**

Right after `if (kDown & HidNpadButton_Plus) break;` add:

```c
        if (kDown & HidNpadButton_X) {
            g_kh_mode = !g_kh_mode;
            smsg(g_kh_mode ? "kaiHEN port mode (Up/Down: stage)\n" : "demo mode\n");
        }
        if (kDown & HidNpadButton_Y) {
            g_kh_mode = 0;
            smsg("demo mode\n");
        }
        if (g_kh_mode && (kDown & (HidNpadButton_Up | HidNpadButton_Down))) {
            g_kh_stage = (g_kh_stage + ((kDown & HidNpadButton_Up) ? 1 : 5)) % 6;
            smsg("kaiHEN stage: %s\n",
                 g_kh_stage ? g_kh_stage_names[g_kh_stage - 1] : "full pipeline");
        }
```

- [ ] **Step 4: Build**

Run: `make -C nro`
Expected: builds cleanly, no warnings.

- [ ] **Step 5: Commit**

```bash
git add exploit/main.c
git commit -m "feat: add kaihen port mode selector to the NRO menu"
```

---

### Task 7: Primitive self-test jobs

**Files:**
- Modify: `exploit/main.c:952` (self-test constants near the AAW globals)
- Modify: `exploit/main.c:1184` (new ROP builders after `rb_build_ipc`)
- Modify: `exploit/main.c:2900-2983` (parse results)
- Modify: `exploit/main.c:3004-3078` (new jobs)
- Modify: `exploit/main.c:3074-3078` (finish branch)

**Interfaces:**
- Consumes: `g_kh_mode` from Task 6; `rb_build_read`, `rb_pivot_init`, `rb_call`, `rb_store`, `rb_exfil_call`, `rb_clean_tail`, `extra_write`, `exfil_read64`.
- Produces: a hardware-verified result for the AAW write/read and G3 native-call primitives; `g_kh_selftest_failed` is read by later stages to refuse to run.

- [ ] **Step 1: Add the constants and result flag**

Near the AAW globals (`g_wr_tgt`/`g_wr_val`), add:

```c
/* M0 primitive self-test */
#define KH_SELFTEST_PATTERN 0x1122334455667788ULL
static int g_kh_selftest_failed = 0;
```

- [ ] **Step 2: Add the ROP builders**

After `rb_build_ipc`, add:

```c
/* M0: write a pattern to the worker's own scratch slot, then read it back. */
static void rb_build_kh_readback(RopBuilder *b, u64 mb, u64 local_ip) {
    rb_build_read(b, mb, local_ip, mb + SC_WTEST, 8, 0);
    extra_write(mb + SC_WTEST, KH_SELFTEST_PATTERN);
}

/* M0: 7-arg G3 call through the worker call slot to the `ret` stub.
   The stub returns x0 unchanged, so WRES1 must equal the first argument. */
static void rb_build_kh_call7(RopBuilder *b, u64 mb, u64 sdk) {
    rb_pivot_init(b, mb);
    rb_call(b, rb_slot_table(mb + SC_SLOT_WCALL),
            KH_SELFTEST_PATTERN, 0x2222222233333333ULL, 0x4444444455555555ULL,
            0x6666666677777777ULL, 0x8888888899999999ULL, 0xaaaaaaaaBBBBBBBBULL,
            0xccccccccddddddddULL, mb + SC_WRES1, mb + OFF_STORE);
    rb_store(b, 0, mb + OFF_G1);
    rb_exfil_call(b, mb, mb + SC_STATUS, 0x80);
    rb_clean_tail(b, mb);
    extra_write(mb + SC_SLOT_WCALL, sdk + 0x389860ULL); /* `ret` stub */
    extra_write(mb + SC_WRES1, 0);
}
```

- [ ] **Step 3: Parse the results**

In the step-242 block, after the `p23_job == 10` branch, add:

```c
                            } else if (p23_job == 11) {
                                u64 got = exfil_read64(p0, 0);
                                logmsg("KAIHEN: selftest readback=%016llx expect=%016llx\n",
                                       (unsigned long long)got,
                                       (unsigned long long)KH_SELFTEST_PATTERN);
                                if (got != KH_SELFTEST_PATTERN) g_kh_selftest_failed |= 1;
                                smsg("KAIHEN: AAW readback %s\n",
                                     got == KH_SELFTEST_PATTERN ? "ok" : "FAILED");
                            } else if (p23_job == 12) {
                                u64 got = exfil_read64(p0, 0);
                                logmsg("KAIHEN: selftest call7 x0=%016llx expect=%016llx\n",
                                       (unsigned long long)got,
                                       (unsigned long long)KH_SELFTEST_PATTERN);
                                if (got != KH_SELFTEST_PATTERN) g_kh_selftest_failed |= 2;
                                smsg("KAIHEN: G3 call %s\n",
                                     got == KH_SELFTEST_PATTERN ? "ok" : "FAILED");
```

- [ ] **Step 4: Add the two jobs**

In the step-243 builder chain, after the `p23_job == 10` branch, add:

```c
                        } else if (g_kh_mode && p23_job == 11) {
                            rb_build_kh_readback(&g_rb, mb, (u64)st.local_ip);
                            p23_exfil_need = 1;
                            built = 1;
                            logmsg("KAIHEN: M0 selftest readback start\n");
                        } else if (g_kh_mode && p23_job == 12) {
                            rb_build_kh_call7(&g_rb, mb, sdk);
                            p23_exfil_need = 1;
                            built = 1;
                            logmsg("KAIHEN: M0 selftest call7 start\n");
```

- [ ] **Step 5: Report the result when the job list finishes**

Replace:

```c
                            logmsg("PROBE23: N7 all jobs done worker_rx=%d\n", g_worker_rx);
                            smsg("Done. Press + to exit.\n");
                            probe_step = 188;
```

with:

```c
                            logmsg("PROBE23: N7 all jobs done worker_rx=%d\n", g_worker_rx);
                            if (g_kh_mode)
                                smsg("KAIHEN: M0 selftest %s\n",
                                     g_kh_selftest_failed ? "FAILED" : "ok");
                            else
                                smsg("Done. Press + to exit.\n");
                            probe_step = 188;
```

- [ ] **Step 6: Build**

Run: `make -C nro`
Expected: builds cleanly.

- [ ] **Step 7: Owner-run hardware test**

On SW1 + SW2: press X, select stage 0 (full), press A, connect to the Smash room.
Expected screen/log: `KAIHEN: AAW readback ok`, `KAIHEN: G3 call ok`, `KAIHEN: M0 selftest ok`.
If either prints FAILED: stop, keep `sdmc:/switch/smash-ldn-exploit.log`, and do not proceed to M1.

- [ ] **Step 8: Commit**

```bash
git add exploit/main.c
git commit -m "feat: add kaihen primitive self-test jobs to the worker flow"
```

---

### Task 8: Document the port

**Files:**
- Modify: `README.md` (Status / scope section)
- Modify: `docs/architecture.md`

**Interfaces:**
- Consumes: everything above.
- Produces: the port's status and the mode selector documented.

- [ ] **Step 1: Update the README scope note**

In the "Not included" list, replace the kaiHEN line:

```markdown
- `fsp-srv` cache-alias heap race and PID promotion / kaiHEN privilege escalation
```

with:

```markdown
- `fsp-srv` cache-alias heap race and PID promotion / kaiHEN privilege escalation -
  in progress: see `docs/superpowers/specs/2026-12-23-kaihen-port-design.md`
```

and add after the list:

```markdown
### kaiHEN port mode

Press **X** on the main screen to select the kaiHEN port, Up/Down to choose a
stage (0 = full pipeline), then **A** to run. M0 currently runs the primitive
self-test only; FS acquisition, RO install, staging and HEN start follow in
later milestones.
```

- [ ] **Step 2: Update the architecture note**

At the end of `docs/architecture.md`, add:

```markdown
## kaiHEN port

The port re-implements upstream `kurumuz/ns2jb`'s host orchestration as SW1
NRO stages (`exploit/kaihen/`), driving the Smash worker with the same
primitives ns2jb's app worker exposes. Stage records are mirrored to the SD
log. The full design is in `docs/superpowers/specs/2026-12-23-kaihen-port-design.md`.
```

- [ ] **Step 3: Full verification**

Run:

```bash
make -C tests check
make -C nro
```

Expected: all host tests pass and the NRO builds.

- [ ] **Step 4: Commit**

```bash
git add README.md docs/architecture.md
git commit -m "docs: describe the kaihen port mode and architecture"
```

---

## Release tags

No tag is created in M0. Per the spec, tags are only created after hardware
validation of their milestone:

- `v0.1.0-fs-qualified` after M4 (K1-K3 validated; no direct kaiHEN execution).
- `v0.2.0-kaihen` after M6 (kaiHEN started on SW2).

Both are annotated tags with a summary of what was validated.
