/** @file
 * @brief uwm-ts suite epilogue
 *
 * Remove the DUT network made by the prologue (decision D-5). Each test
 * removes its own DUT container.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "epilogue"

#include "te_config.h"
#include "tapi_test.h"
#include "uwm_ts.h"

int
main(int argc, char **argv)
{
    uwm_ts_ctx ctx = { .factory = NULL };

    TEST_START;
    TEST_STEP("Remove the DUT network " UWM_TS_NET);
    CHECK_RC(uwm_ts_ctx_init(&ctx, "vuln", "plain", "vuln"));
    CHECK_RC(uwm_ts_net_remove(&ctx));
    TEST_SUCCESS;

cleanup:
    uwm_ts_ctx_fini(&ctx);
    TEST_END;
}
