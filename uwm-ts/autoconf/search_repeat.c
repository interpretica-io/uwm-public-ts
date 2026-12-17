/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief AP-Autoconfiguration Search: the same peer searches again
 *
 * An agent repeats its Search until it gets a Response, and again after
 * a restart. The controller must make one data model for the peer and
 * reuse it for every later Search from the same AL MAC, and the peer
 * must still onboard afterwards.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "autoconf/search_repeat"

#include "te_config.h"
#include <string.h>
#include "te_sleep.h"
#include "tapi_test.h"
#include "uwm_ts.h"

int
main(int argc, char **argv)
{
    unsigned int    count;
    uwm_ts_ctx      ctx = { .factory = NULL };
    uwm_ts_radio    radio = UWM_TS_RADIO_DEFAULT;
    uwm_ts_outcome  out;
    uwm_ts_seen     made;
    uwm_ts_seen     found;
    uint8_t         peer[6];
    unsigned int    i;

    TEST_START;
    TEST_GET_UINT_PARAM(count);
    memset(&out, 0, sizeof(out));

    CHECK_RC(uwm_ts_ctx_init(&ctx, "vuln", "asan", "vuln"));
    if (uwm_ts_dut_start(&ctx) != 0)
        TEST_VERDICT("the controller did not register with the AL SAP");

    TEST_STEP("Send %u Searches from one peer", count);
    uwm_ts_new_peer(&ctx, peer);
    for (i = 0; i < count; i++)
        CHECK_RC(uwm_ts_hello(&ctx, peer, NULL));
    uwm_ts_seen_read(&ctx.c, UWM_TS_L_DM_NEW, 1000, &made);
    uwm_ts_seen_read(&ctx.c, UWM_TS_L_DM_FOUND, 1000, &found);
    TEST_ARTIFACT("%u Searches: %u data models made, %u reused", count,
                  made.n, found.n);
    if (made.n != 1)
        TEST_VERDICT("the controller made %s data model for one peer",
                     made.n == 0 ? "no" : "more than one");
    if (found.n != count - 1)
        TEST_VERDICT("the controller did not reuse the data model of the "
                     "peer for each later Search");

    TEST_STEP("Check that the peer still onboards");
    CHECK_RC(uwm_ts_send_m1(&ctx, peer, 0, &radio, UWM_TS_M1_VALID));
    if (uwm_ts_m1_result(&ctx, 10000) != UWM_TS_M1R_M2)
        TEST_VERDICT("the controller built no M2 for the peer after its "
                     "repeated Searches");
    uwm_ts_ctrl_outcome(&ctx, 0, &out);
    if (out.san)
        TEST_VERDICT("AddressSanitizer %s after the Searches", out.san_kind);
    TEST_SUCCESS;

cleanup:
    uwm_ts_outcome_free(&out);
    uwm_ts_ctx_fini(&ctx);
    TEST_END;
}
