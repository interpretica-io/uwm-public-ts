/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief Channel reports of an onboarded agent
 *
 * After onboarding an agent reports its channel preferences (Channel
 * Preference Report, 0x8005, routed to the first radio of the sender) and
 * its operating channel (Operating Channel Report, 0x8008, routed by the
 * radio id in it). The controller copies both into its data model. The
 * test sends one report per iteration:
 * - chpref_ops65: 65 op classes (the parser holds 64);
 * - chpref_ch65: an op class of 65 channels (the list holds 64);
 * - chpref_entry_over: an op class entry that runs past the TLV;
 * - chpref_short: a Channel Preference TLV of 3 bytes;
 * - opch_valid: one op class (control);
 * - opch_num255: 255 op classes declared, one sent;
 * - opch_num0: no op class;
 * - opch_short: an Operating Channel Report TLV of 5 bytes;
 * - opch_other_ruid: a radio id that nobody onboarded.
 *
 * The controller must stay up with no sanitizer report and still onboard
 * a new peer. Target reached (D-10): the controller logged that it bounded
 * the Channel Preference TLV, or that it took the Operating Channel
 * Report or found no radio for it.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "cmdu/channel_reports"

#include "te_config.h"
#include <string.h>
#include "te_sleep.h"
#include "tapi_test.h"
#include "uwm_ts.h"

int
main(int argc, char **argv)
{
    const char     *rcase;
    int             rpt;
    uwm_ts_ctx      ctx = { .factory = NULL };
    uwm_ts_radio    radio = UWM_TS_RADIO_DEFAULT;
    uwm_ts_frames   fr = UWM_TS_FRAMES_INIT;
    uwm_ts_outcome  out;
    uwm_ts_line     evidence;
    uint8_t         peer[6];
    uint8_t         ruid[6];

    TEST_START;
    TEST_GET_STRING_PARAM(rcase);
    memset(&out, 0, sizeof(out));
    rpt = uwm_ts_rpt_parse(rcase);
    if (rpt < 0)
        TEST_FAIL("unknown case '%s'", rcase);
    evidence = rpt >= UWM_TS_RPT_OPCH_VALID ? UWM_TS_L_OPCH :
                                              UWM_TS_L_CHPREF;

    CHECK_RC(uwm_ts_ctx_init(&ctx, "vuln", "asan", "vuln"));
    if (uwm_ts_dut_start(&ctx) != 0)
        TEST_VERDICT("the controller did not register with the AL SAP");

    TEST_STEP("Onboard a peer");
    uwm_ts_new_peer(&ctx, peer);
    CHECK_RC(uwm_ts_onboard(&ctx, peer, &radio, UWM_TS_M1_VALID));
    if (uwm_ts_m1_result(&ctx, 10000) != UWM_TS_M1R_M2)
        TEST_VERDICT("the controller built no M2 for the peer");

    TEST_STEP("Send the report '%s'", rcase);
    memcpy(ruid, peer, 6);
    ruid[4] = 0x01;
    uwm_ts_report(&fr, ctx.al_mac, peer, ruid, rpt, ctx.mid++);
    CHECK_RC(uwm_ts_send(&ctx, &fr, 0));
    if (!uwm_ts_wait_line(&ctx.c, evidence, 5000) &&
        uwm_ts_proc_alive(&ctx.c))
        TEST_VERDICT("trace.target-not-reached: the controller logged "
                     "nothing for the report");
    te_motivated_msleep(1000, "let a late failure of the report show");

    TEST_STEP("Check the controller");
    if (!uwm_ts_proc_alive(&ctx.c))
    {
        uwm_ts_ctrl_outcome(&ctx, 5000, &out);
        uwm_ts_outcome_log(&out);
        if (out.san)
            TEST_VERDICT("AddressSanitizer %s on a channel report",
                         out.san_kind);
        TEST_VERDICT("the controller ended with status %d on a channel "
                     "report", out.exit_code);
    }
    if (!uwm_ts_serves(&ctx, 15000))
        TEST_VERDICT("the controller builds no M2 for a valid M1 after the "
                     "report");
    uwm_ts_ctrl_outcome(&ctx, 0, &out);
    if (out.san)
        TEST_VERDICT("AddressSanitizer %s after a channel report",
                     out.san_kind);
    TEST_SUCCESS;

cleanup:
    uwm_ts_frames_free(&fr);
    uwm_ts_outcome_free(&out);
    uwm_ts_ctx_fini(&ctx);
    TEST_END;
}
