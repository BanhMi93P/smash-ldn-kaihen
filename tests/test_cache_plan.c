#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "cache_plan.h"

typedef struct {
    uint64_t target, storage;
    uint32_t cycle;
    uint64_t base, read_offset;
    int64_t entry_offset;
    const char *bytes_hex;
} Vector;

/* Reference vectors produced by upstream ns2jb signed-cache-plan.cjs. */
static const Vector vectors[] = {
    {0x400000000ULL, 0x191906b0ULL, 0x28000,
     0x81c2050501010101ULL, 0, -9096702795465031423LL,
     "010101010105c2817e7e7e7e7e7e7e7e01010101414141414141414141414141010101010505c281"},
    {0x400000000ULL, 0x191906b0ULL, 0x500000,
     0x81c2050501100101ULL, 0, -9096702795464048383LL,
     "010110010105c2817e7e7e7e7e7e7e7e01010101414141414141414141414141010110010505c281"},
    {0x500000000ULL, 0x191906b0ULL, 0x28000,
     0x81c2050601010101ULL, 0, -9096702795465031423LL,
     "010101010105c2817e7e7e7e7e7e7e7e01010101414141414141414141414141010101010605c281"},
};

static void to_hex(const uint8_t *bytes, size_t len, char *out) {
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[i * 2] = digits[bytes[i] >> 4];
        out[i * 2 + 1] = digits[bytes[i] & 0xf];
    }
    out[len * 2] = 0;
}

int main(void) {
    for (unsigned i = 0; i < sizeof(vectors) / sizeof(vectors[0]); i++) {
        const Vector *v = &vectors[i];
        KhCachePlan plan;
        int rc = kh_signed_cache_plan(&plan, v->target, v->storage, v->cycle);
        assert(rc == 0);
        assert(plan.base == v->base);
        assert(plan.read_offset == v->read_offset);
        assert(plan.entry_offset == v->entry_offset);
        char hex[0x28 * 2 + 1];
        to_hex(plan.bytes, sizeof(plan.bytes), hex);
        assert(strcmp(hex, v->bytes_hex) == 0);
    }

    /* Out-of-range inputs are refused, never guessed. */
    KhCachePlan plan;
    assert(kh_signed_cache_plan(&plan, 0x100, 0x191906b0, 0x28000) != 0);
    assert(kh_signed_cache_plan(&plan, 0x400000000ULL, 0x1000, 0x28000) != 0);
    assert(kh_signed_cache_plan(&plan, 0x400000000ULL, 0x191906b0, 0x1234) != 0);

    puts("test_cache_plan: ok");
    return 0;
}
