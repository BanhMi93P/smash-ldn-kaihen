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
    assert(strcmp(g_order, "eRC") == 0);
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
