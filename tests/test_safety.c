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

    /* Restore, rewrite the same address, restore again: the second write must
       be covered too, never skipped as already restored. */
    memset(&ledger, 0, sizeof(ledger));
    g_mem[3] = 0x5555;
    assert(kh_checked_write64(&list, &ledger, BASE + 24, 0x6666, mem_read, mem_write, NULL) == 0);
    assert(kh_ledger_restore(&ledger, mem_read, mem_write, NULL) == 1);
    assert(g_mem[3] == 0x5555);
    assert(kh_checked_write64(&list, &ledger, BASE + 24, 0x7777, mem_read, mem_write, NULL) == 0);
    assert(kh_ledger_restore(&ledger, mem_read, mem_write, NULL) == 1);
    assert(g_mem[3] == 0x5555);

    puts("test_safety: ok");
    return 0;
}
