/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief WSC M1 out of the onboarding order
 *
 * Cases:
 * - no_search: an M1 from a peer that never sent a Search. The controller
 *   has no data model for it and must take no M1 and build no M2;
 * - twice: the same M1 again after the controller built an M2 for the
 *   first one, as an agent that lost the M2 does. The controller must
 *   stay up, and the peer must keep a node (a later M1 is not refused
 *   for good);
 * - other_src: an M1 whose radio id belongs to another peer's onboarded
 *   radio, sent by a peer with a data model of its own. The controller
 *   must not hand the other peer's radio to it.
 *
 * In every case the controller must stay up and onboard a new valid peer.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "autoconf/m1_order"

#include "te_config.h"
#include <string.h>
#include "te_sleep.h"
#include "tapi_test.h"
#include "uwm_ts.h"

int
main(int argc, char **argv)
{
    const char     *mcase;
    uwm_ts_ctx      ctx = { .factory = NULL };
    uwm_ts_radio    radio = UWM_TS_RADIO_DEFAULT;
    uwm_ts_frames   fr = UWM_TS_FRAMES_INIT;
    uwm_ts_outcome  out;
    uwm_ts_seen     m1;
    uwm_ts_m1_res   res;
    uint8_t         peer[6];
    uint8_t         other[6];
    uint8_t         ruid[6];

    TEST_START;
    TEST_GET_STRING_PARAM(mcase);
    memset(&out, 0, sizeof(out));

    CHECK_RC(uwm_ts_ctx_init(&ctx, "vuln", "asan", "vuln"));
    if (uwm_ts_dut_start(&ctx) != 0)
        TEST_VERDICT("the controller did not register with the AL SAP");
    uwm_ts_new_peer(&ctx, peer);

    if (strcmp(mcase, "no_search") == 0)
    {
        TEST_STEP("Send an M1 from a peer that never searched");
        uwm_ts_topo_disc(&fr, peer, ctx.mid++);
        CHECK_RC(uwm_ts_send(&ctx, &fr, 0));
        te_motivated_msleep(300, "let ieee1905 learn the peer");
        CHECK_RC(uwm_ts_send_m1(&ctx, peer, 0, &radio, UWM_TS_M1_VALID));
        res = uwm_ts_m1_result(&ctx, 5000);
        uwm_ts_seen_read(&ctx.c, UWM_TS_L_M1, 200, &m1);
        if (m1.n > 0 || res == UWM_TS_M1R_M2)
            TEST_VERDICT("the controller took an M1 from a peer with no "
                         "data model");
    }
    else if (strcmp(mcase, "twice") == 0)
    {
        TEST_STEP("Onboard a peer, then send its M1 again");
        CHECK_RC(uwm_ts_onboard(&ctx, peer, &radio, UWM_TS_M1_VALID));
        if (uwm_ts_m1_result(&ctx, 10000) != UWM_TS_M1R_M2)
            TEST_VERDICT("the controller built no M2 for the first M1");
        CHECK_RC(uwm_ts_send_m1(&ctx, peer, 0, &radio, UWM_TS_M1_VALID));
        res = uwm_ts_m1_result(&ctx, 8000);
        TEST_ARTIFACT("the second M1: %s",
                      res == UWM_TS_M1R_M2 ? "M2 built again" :
                      res == UWM_TS_M1R_ENDED ? "controller ended" :
                      "no M2");
        if (res == UWM_TS_M1R_ENDED)
            TEST_VERDICT("the controller ended on a repeated M1");
    }
    else if (strcmp(mcase, "other_src") == 0)
    {
        TEST_STEP("Onboard a peer, then send an M1 for its radio from "
                  "another peer");
        CHECK_RC(uwm_ts_onboard(&ctx, peer, &radio, UWM_TS_M1_VALID));
        if (uwm_ts_m1_result(&ctx, 10000) != UWM_TS_M1R_M2)
            TEST_VERDICT("the controller built no M2 for the first M1");
        uwm_ts_new_peer(&ctx, other);
        CHECK_RC(uwm_ts_hello(&ctx, other, NULL));
        memcpy(ruid, peer, 6);
        ruid[4] = 0x01;
        uwm_ts_m1(&fr, ctx.al_mac, other, ruid, &radio, UWM_TS_M1_VALID,
                  ctx.mid++);
        CHECK_RC(uwm_ts_send(&ctx, &fr, 0));
        res = uwm_ts_m1_result(&ctx, 8000);
        TEST_ARTIFACT("an M1 for the radio of another peer: %s",
                      res == UWM_TS_M1R_M2 ? "M2 built" :
                      res == UWM_TS_M1R_ENDED ? "controller ended" :
                      "no M2");
        if (res == UWM_TS_M1R_ENDED)
            TEST_VERDICT("the controller ended on an M1 for the radio of "
                         "another peer");
        if (res == UWM_TS_M1R_M2)
            TEST_VERDICT("the controller built an M2 for the radio of "
                         "another peer");
    }
    else
    {
        TEST_FAIL("unknown case '%s'", mcase);
    }

    TEST_STEP("Check that the controller still onboards a valid peer");
    if (!uwm_ts_serves(&ctx, 15000))
    {
        uwm_ts_ctrl_outcome(&ctx, 5000, &out);
        uwm_ts_outcome_log(&out);
        TEST_VERDICT("the controller builds no M2 for a valid M1 after the "
                     "case");
    }
    uwm_ts_ctrl_outcome(&ctx, 0, &out);
    if (out.san)
        TEST_VERDICT("AddressSanitizer %s after the case", out.san_kind);
    TEST_SUCCESS;

cleanup:
    uwm_ts_frames_free(&fr);
    uwm_ts_outcome_free(&out);
    uwm_ts_ctx_fini(&ctx);
    TEST_END;
}
