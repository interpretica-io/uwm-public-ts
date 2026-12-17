/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief Deployment: onboarding of a new agent, the typical use
 *
 * A new peer does what an extender does when it joins: Topology
 * Discovery, AP-Autoconfiguration Search, then a valid WSC M1 with one
 * BSS. The controller must take the M1 (its log line of
 * handle_autoconfig_wsc_m1) and build an M2 for it (decision D-12). This
 * is the known-good control of the wsc group, on every build.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "deployment/smoke"

#include "te_config.h"
#include <string.h>
#include "te_sleep.h"
#include "tapi_test.h"
#include "uwm_ts.h"

int
main(int argc, char **argv)
{
    const char     *ctrl;
    const char     *san;
    const char     *daemon;
    uwm_ts_ctx      ctx = { .factory = NULL };
    uwm_ts_outcome  out;
    uwm_ts_seen     sdu;
    uint8_t         peer[6];
    uwm_ts_radio    radio = UWM_TS_RADIO_DEFAULT;

    TEST_START;
    TEST_GET_STRING_PARAM(ctrl);
    TEST_GET_STRING_PARAM(san);
    TEST_GET_STRING_PARAM(daemon);
    memset(&out, 0, sizeof(out));

    CHECK_RC(uwm_ts_ctx_init(&ctx, ctrl, san, daemon));
    if (uwm_ts_dut_start(&ctx) != 0)
        TEST_VERDICT("the controller did not register with the AL SAP");

    TEST_STEP("Onboard a new peer with a valid M1");
    uwm_ts_new_peer(&ctx, peer);
    CHECK_RC(uwm_ts_onboard(&ctx, peer, &radio, UWM_TS_M1_VALID));

    TEST_STEP("Check that ieee1905 passed it to the controller over the "
              "SAP");
    if (!uwm_ts_wait_line(&ctx.c, UWM_TS_L_M1, 10000))
    {
        uwm_ts_seen_read(&ctx.d, UWM_TS_L_SAP_SEND, 0, &sdu);
        TEST_ARTIFACT("ieee1905 sent %u SDUs to the controller", sdu.n);
        TEST_VERDICT("trace.target-not-reached: the controller did not "
                     "take the M1");
    }

    TEST_STEP("Check that the controller built an M2");
    if (!uwm_ts_wait_line(&ctx.c, UWM_TS_L_M2, 10000))
    {
        uwm_ts_ctrl_outcome(&ctx, 0, &out);
        uwm_ts_outcome_log(&out);
        TEST_VERDICT("the controller built no M2 for a valid M1");
    }
    TEST_SUCCESS;

cleanup:
    uwm_ts_outcome_free(&out);
    uwm_ts_ctx_fini(&ctx);
    TEST_END;
}
