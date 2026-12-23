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

    kh_report_state(&r, "worker", KH_STATE_UNKNOWN, KH_STATE_READY, "selftest passed");
    assert(strcmp(g_lines[3],
                  "KH state=worker from=UNKNOWN to=READY reason=\"selftest passed\"") == 0);

    puts("test_report: ok");
    return 0;
}
