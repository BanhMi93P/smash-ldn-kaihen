#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "process.h"

typedef struct {
    uint64_t address, size;
    uint32_t type;
} FakeRegion;

typedef struct {
    FakeRegion regions[8];
    int count;
    int fail_at_set;
    uint64_t fail_at;
    int get_info_fail;
    uint64_t alias, alias_size, heap, heap_size;
} Fake;

static int fake_get_info(void *ctx, uint32_t kind, uint32_t handle, uint64_t *value) {
    (void)handle;
    Fake *f = ctx;
    if (f->get_info_fail) return -1;
    switch (kind) {
    case KH_INFO_ASLR_BEGIN: *value = f->regions[0].address; return 0;
    case KH_INFO_ASLR_END: *value = f->regions[f->count - 1].address +
        f->regions[f->count - 1].size - f->regions[0].address; return 0;
    case KH_INFO_ALIAS: *value = f->alias; return 0;
    case KH_INFO_ALIAS_SIZE: *value = f->alias_size; return 0;
    case KH_INFO_HEAP: *value = f->heap; return 0;
    case KH_INFO_HEAP_SIZE: *value = f->heap_size; return 0;
    default: return -1;
    }
}

static int fake_query(void *ctx, uint32_t handle, uint64_t address, KhMemoryInfo *out) {
    (void)handle;
    Fake *f = ctx;
    if (f->fail_at_set && address >= f->fail_at) return -1;
    memset(out, 0, sizeof(*out));
    for (int i = 0; i < f->count; i++) {
        FakeRegion *r = &f->regions[i];
        if (r->address + r->size > address) {
            out->address = r->address;
            out->size = r->size;
            out->type = r->type;
            return 0;
        }
    }
    return -1;
}

int main(void) {
    Fake f;
    memset(&f, 0, sizeof(f));
    f.regions[0] = (FakeRegion){0x1000, 0x1000, 5};
    f.regions[1] = (FakeRegion){0x2000, 0x2000, 0};
    f.regions[2] = (FakeRegion){0x4000, 0x1000, 0};
    f.count = 3;
    KhProcessOps ops = {fake_query, fake_get_info};

    /* First type-0 region with room wins. */
    assert(kh_free_address(&ops, &f, 0x1234, 0x100) == 0x2000);

    /* Alias and heap ranges are skipped wholesale. */
    f.alias = 0x2000; f.alias_size = 0x1000;
    assert(kh_free_address(&ops, &f, 0x1234, 0x100) == 0x3000);
    f.alias = 0; f.alias_size = 0;
    f.heap = 0x4000; f.heap_size = 0x1000;
    assert(kh_free_address(&ops, &f, 0x1234, 0x100) == 0x2000);

    /* A query error ends the search with 0, never a guessed address. */
    f.fail_at_set = 1; f.fail_at = 0x2000;
    assert(kh_free_address(&ops, &f, 0x1234, 0x100) == 0);
    f.fail_at_set = 0;

    /* Missing address-space info ends the search. */
    f.get_info_fail = 1;
    assert(kh_free_address(&ops, &f, 0x1234, 0x100) == 0);
    f.get_info_fail = 0;

    /* A region too small for the request is skipped, not used. */
    assert(kh_free_address(&ops, &f, 0x1234, 0x4000) == 0);

    puts("test_process: ok");
    return 0;
}
