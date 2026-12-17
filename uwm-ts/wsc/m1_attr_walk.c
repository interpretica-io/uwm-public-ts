/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief WSC M1: an attribute that declares more bytes than the TLV holds
 *
 * handle_wsc_m1() walks the WSC attributes of an M1 with
 * "while (tmp_len > 0)" and subtracts each declared length from tmp_len
 * without a check. An attribute that declares more than is left makes
 * tmp_len wrap, and the walk reads past the message (findings F-2). The
 * same walk in handle_wsc_m2() was fixed upstream. The M1 reaches the
 * controller from any host on the LAN: Topology Discovery, Search, then
 * the M1, with no authentication.
 *
 * Cases: a Device Name attribute that fits exactly (the known-good
 * control), one that declares 1 byte more than is left, one that declares
 * 0xFFF0 bytes, and 2 bytes of an attribute header after the last
 * attribute. The controller must reject the M1 (or, for fit, build an M2),
 * stay up, and build an M2 for a valid M1 from a new peer afterwards.
 *
 * Target reached: the controller logged that it took the M1
 * (handle_autoconfig_wsc_m1), decision D-10.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "wsc/m1_attr_walk"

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
    if (c < 0)
        TEST_FAIL("unknown case '%s'", mcase);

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
        if (out.san)
        {
            TEST_VERDICT("AddressSanitizer %s %s handle_wsc_m1 on an M1 "
                         "attribute that runs past the WSC TLV",
                         out.san_kind,
                         uwm_ts_outcome_has_frame(&out, "handle_wsc_m1") ?
                         "in" : "outside");
        }
        TEST_VERDICT("the controller ended with status %d on an M1 "
                     "attribute that runs past the WSC TLV", out.exit_code);
    }
    if (c == UWM_TS_M1_FIT)
    {
        if (res != UWM_TS_M1R_M2)
            TEST_VERDICT("the controller built no M2 for an M1 whose "
                         "attributes fit");
    }
    else if (res == UWM_TS_M1R_M2)
    {
        TEST_VERDICT("the controller accepted an M1 whose attribute runs "
                     "past the WSC TLV");
    }
    else if (res != UWM_TS_M1R_REJECTED)
    {
        TEST_VERDICT("the controller neither rejected the M1 nor built an "
                     "M2");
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
    uwm_ts_outcome_free(&out);
    uwm_ts_ctx_fini(&ctx);
    TEST_END;
}
