/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief Onboarding: the radios of one agent
 *
 * An agent sends one M1 per radio. The data model holds EM_MAX_BANDS (3)
 * radios per device and handle_ap_radio_basic_cap() refuses more. The
 * test sends M1s for @p radios radios of one peer: each of the first
 * three must get an M2, a fourth must be refused, and the controller
 * must stay up and onboard a new valid peer.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "autoconf/radios"

#include "te_config.h"
#include <string.h>
#include "te_sleep.h"
#include "tapi_test.h"
#include "uwm_ts.h"

#define DM_MAX_RADIOS 3

int
main(int argc, char **argv)
{
    unsigned int    radios;
    uwm_ts_ctx      ctx = { .factory = NULL };
    uwm_ts_radio    radio = UWM_TS_RADIO_DEFAULT;
    uwm_ts_outcome  out;
    uwm_ts_m1_res   res;
    uint8_t         peer[6];
    unsigned int    i;

    TEST_START;
    TEST_GET_UINT_PARAM(radios);
    memset(&out, 0, sizeof(out));

    CHECK_RC(uwm_ts_ctx_init(&ctx, "vuln", "asan", "vuln"));
    if (uwm_ts_dut_start(&ctx) != 0)
        TEST_VERDICT("the controller did not register with the AL SAP");

    TEST_STEP("Send M1s for %u radios of one peer", radios);
    uwm_ts_new_peer(&ctx, peer);
    CHECK_RC(uwm_ts_hello(&ctx, peer, NULL));
    for (i = 0; i < radios; i++)
    {
        CHECK_RC(uwm_ts_send_m1(&ctx, peer, i, &radio, UWM_TS_M1_VALID));
        res = uwm_ts_m1_result(&ctx, 8000);
        if (res == UWM_TS_M1R_ENDED)
        {
            uwm_ts_ctrl_outcome(&ctx, 5000, &out);
            uwm_ts_outcome_log(&out);
            TEST_VERDICT("the controller ended on the M1 of radio %u", i);
        }
        if (i < DM_MAX_RADIOS && res != UWM_TS_M1R_M2)
            TEST_VERDICT("the controller built no M2 for radio %u", i);
        if (i >= DM_MAX_RADIOS)
        {
            if (!uwm_ts_wait_line(&ctx.c, UWM_TS_L_RADIO_LIMIT, 1000))
                TEST_VERDICT("the controller did not refuse a radio past "
                             "EM_MAX_BANDS");
        }
    }

    TEST_STEP("Check that the controller still onboards a valid peer");
    if (!uwm_ts_serves(&ctx, 15000))
        TEST_VERDICT("the controller builds no M2 for a valid M1 after the "
                     "radios");
    uwm_ts_ctrl_outcome(&ctx, 0, &out);
    if (out.san)
        TEST_VERDICT("AddressSanitizer %s after the radios", out.san_kind);
    TEST_SUCCESS;

cleanup:
    uwm_ts_outcome_free(&out);
    uwm_ts_ctx_fini(&ctx);
    TEST_END;
}
