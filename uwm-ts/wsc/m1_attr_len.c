/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief WSC M1: fixed-size attributes with another length
 *
 * handle_wsc_m1() copies the MAC Address (6 bytes), the Authentication
 * Type Flags (2) and the RF Bands (1) at their fixed sizes whatever the
 * attribute declares. A shorter attribute makes it read the next one
 * (findings F-4). The controller must reject the M1, build no M2 for it,
 * and still onboard a valid peer afterwards.
 *
 * Target reached: the controller logged that it took the M1, D-10.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "wsc/m1_attr_len"

#include "te_config.h"
#include <string.h>
#include "tapi_test.h"
#include "uwm_ts.h"

int
main(int argc, char **argv)
{
    const char     *ctrl;
    const char     *san;
    const char     *mcase;
    uwm_ts_ctx      ctx = { .factory = NULL };
    uwm_ts_outcome  out;
    uwm_ts_m1_res   res;
    uint8_t         peer[6];
    uwm_ts_radio    radio = UWM_TS_RADIO_DEFAULT;
    int             c;

    TEST_START;
    TEST_GET_STRING_PARAM(ctrl);
    TEST_GET_STRING_PARAM(san);
    TEST_GET_STRING_PARAM(mcase);
    memset(&out, 0, sizeof(out));

    c = uwm_ts_m1_case_parse(mcase);
    if (c != UWM_TS_M1_MAC_LEN5 && c != UWM_TS_M1_AUTH_LEN1 &&
        c != UWM_TS_M1_RFB_LEN0)
        TEST_FAIL("case '%s' is not a fixed-size attribute case", mcase);

    CHECK_RC(uwm_ts_ctx_init(&ctx, ctrl, san, "vuln"));
    if (uwm_ts_dut_start(&ctx) != 0)
        TEST_VERDICT("the controller did not register with the AL SAP");

    TEST_STEP("Onboard a peer whose M1 has the case '%s'", mcase);
    uwm_ts_new_peer(&ctx, peer);
    CHECK_RC(uwm_ts_onboard(&ctx, peer, &radio, c));

    TEST_STEP("Check that the controller took the M1");
    if (!uwm_ts_wait_line(&ctx.c, UWM_TS_L_M1, 10000))
    {
        uwm_ts_ctrl_outcome(&ctx, 0, &out);
        uwm_ts_outcome_log(&out);
        TEST_VERDICT("trace.target-not-reached: the controller did not "
                     "take the M1");
    }

    TEST_STEP("Check what the controller did with it");
    res = uwm_ts_m1_result(&ctx, 8000);
    if (res == UWM_TS_M1R_ENDED)
    {
        uwm_ts_ctrl_outcome(&ctx, 5000, &out);
        uwm_ts_outcome_log(&out);
        TEST_VERDICT("the controller ended with status %d on a fixed-size "
                     "WSC attribute of another length", out.exit_code);
    }
    if (res == UWM_TS_M1R_M2)
        TEST_VERDICT("the controller accepted an M1 with a fixed-size WSC "
                     "attribute of another length");
    if (res != UWM_TS_M1R_REJECTED)
        TEST_VERDICT("the controller neither rejected the M1 nor built an "
                     "M2");

    TEST_STEP("Check that the controller still onboards a valid peer");
    if (!uwm_ts_serves(&ctx, 15000))
        TEST_VERDICT("the controller builds no M2 for a valid M1 after the "
                     "case");
    uwm_ts_ctrl_outcome(&ctx, 0, &out);
    if (out.san)
        TEST_VERDICT("AddressSanitizer %s after the case", out.san_kind);
    TEST_SUCCESS;

cleanup:
    uwm_ts_outcome_free(&out);
    uwm_ts_ctx_fini(&ctx);
    TEST_END;
}
