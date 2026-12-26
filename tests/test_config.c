#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "config.h"

int main(void) {
    KhConfig c;
    kh_config_defaults(&c);
    assert(c.bulk_size == 0x4000);
    assert(c.pace == 3);
    assert(c.dup == 1);
    assert(c.read_size == 0x1000);
    assert(c.threads == 1);
    const char text[] =
        "# transport knobs\n"
        "bulk_size=0x8000\n"
        "pace=2\n"
        "dup=4\n"
        "read_size=0x4000\n"
        "threads=13\n"
        "unknown=1\n";
    assert(kh_config_parse(&c, text, strlen(text)) == 0);
    assert(c.bulk_size == 0x8000);
    assert(c.pace == 2);
    assert(c.dup == 4);
    assert(c.read_size == 0x4000);
    assert(c.threads == 13);

    /* Out of range and malformed values fall back to defaults. */
    kh_config_defaults(&c);
    const char bad[] = "bulk_size=0x20000\npace=0\ndup=x\nread_size=0x1800\nthreads=14\n";
    assert(kh_config_parse(&c, bad, strlen(bad)) == 0);
    assert(c.bulk_size == 0x4000);
    assert(c.pace == 1);
    assert(c.dup == 1);
    assert(c.read_size == 0x1000);
    assert(c.threads == 1);

    /* Zero threads is a valid way to disable the bring-up. */
    const char off[] = "threads=0\n";
    assert(kh_config_parse(&c, off, strlen(off)) == 0);
    assert(c.threads == 0);

    uint32_t value = 0;
    assert(kh_config_get_u32(&c, "pace", &value) == 0 && value == 1);
    kh_config_defaults(&c);
    assert(kh_config_get_u32(&c, "profile", &value) == 0 && value == 0); /* default abort */
    assert(kh_config_parse(&c, "profile=2\n", 10) == 0);
    assert(kh_config_get_u32(&c, "profile", &value) == 0 && value == 2);
    assert(kh_config_parse(&c, "profile=3\n", 10) == 0);
    assert(kh_config_get_u32(&c, "profile", &value) == 0 && value == 0); /* out of range */
    assert(kh_config_get_u32(&c, "missing", &value) != 0);

    puts("test_config: ok");
    return 0;
}
