#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "manifest.h"

static void expect_sha(const uint8_t got[32], const char *hex) {
    static const char digits[] = "0123456789abcdef";
    char buf[65];
    for (int i = 0; i < 32; i++) {
        buf[i * 2] = digits[got[i] >> 4];
        buf[i * 2 + 1] = digits[got[i] & 0x0f];
    }
    buf[64] = 0;
    if (strcmp(buf, hex) != 0) fprintf(stderr, "sha256: got %s want %s\n", buf, hex);
    assert(strcmp(buf, hex) == 0);
}

static void test_sha256_vectors(void) {
    static const struct {
        const char *msg;
        const char *hex;
    } vectors[] = {
        /* FIPS 180-4 examples. */
        {"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
        {"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"},
        {"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
         "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"},
    };
    for (size_t i = 0; i < sizeof(vectors) / sizeof(vectors[0]); i++) {
        uint8_t out[32];
        const uint8_t *msg = (const uint8_t *)vectors[i].msg;
        assert(kh_sha256(msg, (uint32_t)strlen(vectors[i].msg), out) == 0);
        expect_sha(out, vectors[i].hex);
    }
    uint8_t out[32];
    assert(kh_sha256(NULL, 0, out) == 0);
    expect_sha(out, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    assert(kh_sha256(NULL, 1, out) != 0);
}

static void test_add_overflow(void) {
    KhManifest m;
    uint8_t digest[32];
    for (int i = 0; i < 32; i++) digest[i] = (uint8_t)(i + 1);
    kh_manifest_init(&m);
    assert(m.count == 0);

    /* A target that does not fit is rejected, never truncated. */
    char long_target[300];
    memset(long_target, 'a', sizeof(long_target) - 1);
    long_target[0] = '/';
    long_target[sizeof(long_target) - 1] = 0;
    assert(kh_manifest_add(&m, long_target, 1, digest) != 0);
    assert(m.count == 0);

    char name[32];
    for (uint32_t i = 0; i < KH_MANIFEST_MAX_ENTRIES; i++) {
        snprintf(name, sizeof(name), "/f%u", i);
        assert(kh_manifest_add(&m, name, i, digest) == 0);
    }
    assert(m.count == KH_MANIFEST_MAX_ENTRIES);
    assert(kh_manifest_add(&m, "/overflow", 0, digest) != 0);
    assert(m.count == KH_MANIFEST_MAX_ENTRIES);
    assert(strcmp(m.entries[0].target, "/f0") == 0);
    assert(m.entries[KH_MANIFEST_MAX_ENTRIES - 1].size == KH_MANIFEST_MAX_ENTRIES - 1);
    assert(memcmp(m.entries[3].sha256, digest, 32) == 0);
}

static const char *fixture_root(void) {
    FILE *f = fopen("fixtures/manifest/alpha.txt", "rb");
    if (f) {
        fclose(f);
        return "fixtures/manifest";
    }
    return "tests/fixtures/manifest";
}

static void test_tree(void) {
    KhManifest m;
    assert(kh_manifest_from_tree(&m, fixture_root()) == 0);
    assert(m.count == 3);

    /* '/'-prefixed console paths, sorted by name. */
    assert(strcmp(m.entries[0].target, "/alpha.txt") == 0);
    assert(m.entries[0].size == 6);
    expect_sha(m.entries[0].sha256,
               "b6a98d9ce9a2d9149288fa3df42d377c3e42737afdcdaf714e33c0a100b51060");

    assert(strcmp(m.entries[1].target, "/sub/beta.txt") == 0);
    assert(m.entries[1].size == 13);
    expect_sha(m.entries[1].sha256,
               "2ed18965886676eca457cfd0cccf012b6a70c65065bfa438f7ad203b9b5ec063");

    assert(strcmp(m.entries[2].target, "/sub/deep/gamma.dat") == 0);
    assert(m.entries[2].size == 5);
    expect_sha(m.entries[2].sha256,
               "be9d587defa1f0c09ef49eb17e206983a5f8f8289e4281860bd0ee5a19592c67");

    for (uint32_t i = 0; i < m.count; i++) {
        assert(strstr(m.entries[i].target, "/.") == NULL);
        if (i) assert(strcmp(m.entries[i - 1].target, m.entries[i].target) < 0);
    }

    /* A tree that cannot be read fails closed with an empty manifest. */
    assert(kh_manifest_from_tree(&m, "fixtures/manifest/does-not-exist") != 0);
    assert(m.count == 0);
}

int main(void) {
    test_sha256_vectors();
    test_add_overflow();
    test_tree();
    puts("test_manifest: ok");
    return 0;
}
