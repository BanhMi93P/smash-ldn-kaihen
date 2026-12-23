#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "state.h"

int main(void) {
    KhStateNow now;
    kh_state_init(&now, "boot");
    assert(now.state == KH_STATE_UNKNOWN);
    assert(strcmp(kh_state_name(now.state), "UNKNOWN") == 0);
    /* Unknown is never writable. */
    assert(kh_state_require(&now, KH_REQUIRE_WRITE) != 0);
    assert(kh_state_require(&now, KH_REQUIRE_RESTORE) != 0);

    /* Proofs turn UNKNOWN into READY. */
    assert(kh_state_mark(&now, KH_STATE_READY, "selftest passed") == 0);
    assert(kh_state_require(&now, KH_REQUIRE_WRITE) == 0);

    /* A write makes it DIRTY: further writes are refused until restored. */
    assert(kh_state_mark(&now, KH_STATE_DIRTY, "patched") == 0);
    assert(kh_state_require(&now, KH_REQUIRE_WRITE) != 0);
    assert(kh_state_require(&now, KH_REQUIRE_RESTORE) == 0);
    assert(kh_state_mark(&now, KH_STATE_RESTORED, "restored") == 0);
    assert(kh_state_require(&now, KH_REQUIRE_WRITE) != 0);

    /* A fresh proof may re-arm a restored state. */
    assert(kh_state_mark(&now, KH_STATE_READY, "reproved") == 0);

    /* UNSAFE is sticky for the boot: no path back to READY. */
    assert(kh_state_mark(&now, KH_STATE_UNSAFE, "proof mismatch") == 0);
    assert(kh_state_require(&now, KH_REQUIRE_WRITE) != 0);
    assert(kh_state_mark(&now, KH_STATE_READY, "optimistic retry") != 0);
    assert(kh_state_mark(&now, KH_STATE_RESTORED, "optimistic restore") != 0);
    assert(now.state == KH_STATE_UNSAFE);

    /* Illegal jumps are refused and change nothing. */
    KhStateNow other;
    kh_state_init(&other, "boot");
    assert(kh_state_mark(&other, KH_STATE_DIRTY, "write before proof") != 0);
    assert(kh_state_mark(&other, KH_STATE_RESTORED, "restore before write") != 0);
    assert(other.state == KH_STATE_UNKNOWN);

    puts("test_state: ok");
    return 0;
}
