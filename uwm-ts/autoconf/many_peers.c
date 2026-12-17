/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief Onboarding: many agents, one after another
 *
 * Each new peer makes a data model and a node in the controller. The
 * test onboards @p peers peers (EM_MAX_DEVICES is 16) and counts the M2s
 * built. The controller must stay up with no sanitizer report; the
 * number it onboards is recorded as a chart, and a refusal past its
 * limit is not a failure (open question Q-6); a crash, a sanitizer report
 * or fewer M2s than the limit is.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "autoconf/many_peers"

#include "te_config.h"
#include <string.h>
#include "te_sleep.h"
#include "tapi_test.h"
#include "uwm_ts.h"

/** EM_MAX_DEVICES of the controller. */
#define DM_MAX_DEVICES 16

int
main(int argc, char **argv)
{
    unsigned int    peers;
    uwm_ts_ctx      ctx = { .factory = NULL };
    uwm_ts_radio    radio = UWM_TS_RADIO_DEFAULT;
    uwm_ts_outcome  out;
    uint8_t         peer[6];
    unsigned int    m2 = 0;
    unsigned int    i;

    TEST_START;
    TEST_GET_UINT_PARAM(peers);
    memset(&out, 0, sizeof(out));

    CHECK_RC(uwm_ts_ctx_init(&ctx, "vuln", "asan", "vuln"));
    if (uwm_ts_dut_start(&ctx) != 0)
        TEST_VERDICT("the controller did not register with the AL SAP");

    TEST_STEP("Onboard %u peers one after another", peers);
    for (i = 0; i < peers && uwm_ts_proc_alive(&ctx.c); i++)
    {
        uwm_ts_new_peer(&ctx, peer);
        CHECK_RC(uwm_ts_onboard(&ctx, peer, &radio, UWM_TS_M1_VALID));
        if (uwm_ts_m1_result(&ctx, 8000) == UWM_TS_M1R_M2)
            m2++;
    }
    TEST_ARTIFACT("%u of %u peers got an M2", m2, peers);
    uwm_ts_chart("uwm-autoconf", "peers_onboarded", "Peers onboarded", m2);

    uwm_ts_ctrl_outcome(&ctx, 0, &out);
    if (!out.running)
    {
        uwm_ts_outcome_log(&out);
        if (out.san)
            TEST_VERDICT("AddressSanitizer %s while onboarding many peers",
                         out.san_kind);
        TEST_VERDICT("the controller ended while onboarding many peers");
    }
    if (out.san)
        TEST_VERDICT("AddressSanitizer %s while onboarding many peers",
                     out.san_kind);
    if (m2 < MIN(peers, DM_MAX_DEVICES))
        TEST_VERDICT("the controller onboarded fewer peers than its limit");
    TEST_SUCCESS;

cleanup:
    uwm_ts_outcome_free(&out);
    uwm_ts_ctx_fini(&ctx);
    TEST_END;
}
