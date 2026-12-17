/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief WSC M1: op classes and channel lists of the radio
 *
 * The AP Radio Basic Capabilities TLV of an M1 lists the op classes of
 * the radio, each with a count of non-operable channels and the channels.
 * em_configuration_t::handle_ap_radio_basic_cap() copies each list into
 * op_class_info.channels[EM_MAX_CHANNELS_IN_LIST] (64) on its stack for
 * any count up to 255, and walks as many op classes as the TLV declares
 * whatever its length (findings F-5). The sibling parser in
 * em_capability.cpp has a fix in an open pull request; this one has none.
 *
 * Cases:
 * - ch64: one op class with 64 channels, the largest list that fits
 *   (known-good control);
 * - ch65: 65 channels, one past the array;
 * - ch255: 255 channels;
 * - ops65: 65 op classes with no channels, one past EM_MAX_OPCLASS, which
 *   the parser bounds already (known-good control of that bound);
 * - ops_over: 255 op classes declared, one present: the walk goes on
 *   through the WSC TLV and past the message. (The TLV must come before
 *   the WSC TLV: handle_wsc_m1() refuses an M1 whose radio it does not
 *   know yet, so a TLV after it is never parsed.)
 *
 * The controller must reject the M1 (or build an M2 for the controls),
 * stay up, and onboard a valid peer afterwards.
 *
 * Target reached: the controller logged that it took the M1, and that
 * handle_ap_radio_basic_cap() ran (it made the new radio, or the fix
 * refused the TLV), D-10.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "wsc/m1_op_classes"

#include "te_config.h"
#include <stdlib.h>
#include <string.h>
#include "tapi_test.h"
#include "uwm_ts.h"

static bool
radio_case(const char *name, uwm_ts_radio *r, bool *control)
{
    *control = false;
    if (strcmp(name, "ch64") == 0 || strcmp(name, "ch65") == 0 ||
        strcmp(name, "ch255") == 0)
    {
        r->num_channels = (uint8_t)atoi(name + 2);
        r->ch_present = r->num_channels;
        *control = r->num_channels <= 64;
    }
    else if (strcmp(name, "ops65") == 0)
    {
        r->op_class_num = 65;
        r->op_present = 65;
        *control = true;
    }
    else if (strcmp(name, "ops_over") == 0)
    {
        r->op_class_num = 255;
        r->op_present = 1;
    }
    else
    {
        return false;
    }
    return true;
}

int
main(int argc, char **argv)
{
    const char     *ctrl;
    const char     *san;
    const char     *ops;
    uwm_ts_ctx      ctx = { .factory = NULL };
    uwm_ts_outcome  out;
    bool            parsed;
    uwm_ts_m1_res   res;
    uwm_ts_radio    radio = UWM_TS_RADIO_DEFAULT;
    uint8_t         peer[6];
    bool            control;

    TEST_START;
    TEST_GET_STRING_PARAM(ctrl);
    TEST_GET_STRING_PARAM(san);
    TEST_GET_STRING_PARAM(ops);
    memset(&out, 0, sizeof(out));
    if (!radio_case(ops, &radio, &control))
        TEST_FAIL("unknown case '%s'", ops);

    CHECK_RC(uwm_ts_ctx_init(&ctx, ctrl, san, "vuln"));
    if (uwm_ts_dut_start(&ctx) != 0)
        TEST_VERDICT("the controller did not register with the AL SAP");

    TEST_STEP("Onboard a peer whose radio has the case '%s'", ops);
    uwm_ts_new_peer(&ctx, peer);
    CHECK_RC(uwm_ts_onboard(&ctx, peer, &radio, UWM_TS_M1_VALID));

    TEST_STEP("Check that the controller took the M1");
    if (!uwm_ts_wait_line(&ctx.c, UWM_TS_L_M1, 10000))
    {
        uwm_ts_ctrl_outcome(&ctx, 0, &out);
        uwm_ts_outcome_log(&out);
        TEST_VERDICT("trace.target-not-reached: the controller did not "
                     "take the M1");
    }

    TEST_STEP("Check what the controller did with it");
    parsed = uwm_ts_wait_line(&ctx.c, UWM_TS_L_RADIO_CAP, 3000);
    res = uwm_ts_m1_result(&ctx, 8000);
    if (!parsed && res != UWM_TS_M1R_ENDED)
        TEST_VERDICT("trace.target-not-reached: handle_ap_radio_basic_cap "
                     "did not run for the M1");
    if (res == UWM_TS_M1R_ENDED)
    {
        uwm_ts_ctrl_outcome(&ctx, 5000, &out);
        uwm_ts_outcome_log(&out);
        if (out.san)
            TEST_VERDICT("AddressSanitizer %s %s handle_ap_radio_basic_cap "
                         "on an op class list longer than the parser "
                         "holds", out.san_kind,
                         uwm_ts_outcome_has_frame(&out,
                                     "handle_ap_radio_basic_cap") ?
                         "in" : "outside");
        TEST_VERDICT("the controller ended with status %d on an op class "
                     "list longer than the parser holds", out.exit_code);
    }
    if (control)
    {
        if (res != UWM_TS_M1R_M2)
            TEST_VERDICT("the controller built no M2 for a radio whose op "
                         "classes fit");
    }
    else if (res == UWM_TS_M1R_M2)
    {
        TEST_VERDICT("the controller accepted an M1 whose op class list "
                     "does not fit the parser");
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
