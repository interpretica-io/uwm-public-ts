/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief AL SAP: one large SDU at a time
 *
 * The known-good control of sap/fragment_interleave: one peer sends large
 * AP Capability Reports, one at a time. Each SDU needs several SAP
 * fragments, nothing else is sent between them, so no build may see a
 * fragment out of order, and the controller must stay up and onboard a
 * valid peer.
 *
 * Target reached: ieee1905 sent the SDUs to the controller (D-10).
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "sap/single_large_sdu"

#include "te_config.h"
#include <string.h>
#include "te_sleep.h"
#include "tapi_test.h"
#include "uwm_ts.h"

int
main(int argc, char **argv)
{
    const char     *ctrl;
    const char     *daemon;
    unsigned int    sap_frags;
    unsigned int    rounds;
    uwm_ts_ctx      ctx = { .factory = NULL };
    uwm_ts_outcome  out;
    uwm_ts_seen     seen;
    uint8_t         peer[1][6];
    unsigned int    sdus = 0;
    unsigned int    oor = 0;
    unsigned int    r;

    TEST_START;
    TEST_GET_STRING_PARAM(ctrl);
    TEST_GET_STRING_PARAM(daemon);
    TEST_GET_UINT_PARAM(sap_frags);
    TEST_GET_UINT_PARAM(rounds);
    memset(&out, 0, sizeof(out));

    CHECK_RC(uwm_ts_ctx_init(&ctx, ctrl, "plain", daemon));
    if (uwm_ts_dut_start(&ctx) != 0)
        TEST_VERDICT("the controller did not register with the AL SAP");
    uwm_ts_new_peer(&ctx, peer[0]);

    TEST_STEP("Send %u large SDUs (%u SAP fragments each), one at a time",
              rounds, sap_frags);
    for (r = 0; r < rounds; r++)
    {
        CHECK_RC(uwm_ts_send_big(&ctx, (const uint8_t (*)[6])peer, 1,
                                 sap_frags, 100));
        te_motivated_msleep(1000, "let ieee1905 pass the SDU on");
        uwm_ts_seen_read(&ctx.d, UWM_TS_L_SAP_SEND, 100, &seen);
        sdus += seen.n;
        uwm_ts_seen_read(&ctx.c, UWM_TS_L_OOR, 100, &seen);
        oor += seen.n;
    }
    TEST_ARTIFACT("ieee1905 sent %u SDUs to the controller, the controller "
                  "saw %u fragments out of order", sdus, oor);

    uwm_ts_ctrl_outcome(&ctx, 0, &out);
    if (!out.running)
    {
        uwm_ts_outcome_log(&out);
        TEST_VERDICT("the controller ended on one large SDU at a time");
    }
    if (sdus < rounds)
        TEST_VERDICT("trace.target-not-reached: ieee1905 sent %s SDUs than "
                     "the peer sent CMDUs", sdus == 0 ? "no" : "fewer");
    if (oor > 0)
        TEST_VERDICT("a fragment out of order with one SDU at a time");

    TEST_STEP("Check that the controller still onboards a valid peer");
    if (!uwm_ts_serves(&ctx, 15000))
        TEST_VERDICT("the controller builds no M2 for a valid M1 after the "
                     "large SDUs");
    TEST_SUCCESS;

cleanup:
    uwm_ts_outcome_free(&out);
    uwm_ts_ctx_fini(&ctx);
    TEST_END;
}
