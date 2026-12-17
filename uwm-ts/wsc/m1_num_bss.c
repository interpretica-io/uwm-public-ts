/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief WSC M1: more BSSs in the radio than the data model has room for
 *
 * The AP Radio Basic Capabilities TLV of an M1 carries the number of BSSs
 * the radio supports, up to 255. The controller stores it as
 * number_of_bss of the radio, and the AKM loop of handle_wsc_m1() runs
 * "for (i = 0; i < number_of_bss; i++)" over dm->get_bss_info(i), which
 * is m_bss[i] of an array of EM_MAX_BSSS (24) with no check. Above 24
 * the loop writes AKM counts and strings past the array (findings F-3).
 *
 * The loop logs "BSS <i>, Set ..." for each index it writes. The test
 * requires that no index above 23 is written, that no sanitizer report
 * comes, and that the controller still onboards a valid peer.
 *
 * Target reached: the AKM loop ran ("Recieved AKMs" line), D-10.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "wsc/m1_num_bss"

#include "te_config.h"
#include <string.h>
#include "tapi_test.h"
#include "uwm_ts.h"

/* EM_MAX_BSSS of the controller (inc/em_base.h) */
#define DM_MAX_BSSS 24

int
main(int argc, char **argv)
{
    const char     *ctrl;
    const char     *san;
    unsigned int    num_bss;
    uwm_ts_ctx      ctx = { .factory = NULL };
    uwm_ts_outcome  out;
    uwm_ts_seen     bss;
    uwm_ts_m1_res   res;
    uint8_t         peer[6];
    uwm_ts_radio    radio = UWM_TS_RADIO_DEFAULT;

    TEST_START;
    TEST_GET_STRING_PARAM(ctrl);
    TEST_GET_STRING_PARAM(san);
    TEST_GET_UINT_PARAM(num_bss);
    memset(&out, 0, sizeof(out));
    if (num_bss == 0 || num_bss > 255)
        TEST_FAIL("num_bss must be 1..255");

    CHECK_RC(uwm_ts_ctx_init(&ctx, ctrl, san, "vuln"));
    if (uwm_ts_dut_start(&ctx) != 0)
        TEST_VERDICT("the controller did not register with the AL SAP");

    TEST_STEP("Onboard a peer whose radio has %u BSSs", num_bss);
    uwm_ts_new_peer(&ctx, peer);
    radio.num_bss = (uint8_t)num_bss;
    CHECK_RC(uwm_ts_onboard(&ctx, peer, &radio, UWM_TS_M1_VALID));

    TEST_STEP("Check that the AKM loop of handle_wsc_m1 ran");
    if (!uwm_ts_wait_line(&ctx.c, UWM_TS_L_AKM, 10000))
    {
        uwm_ts_ctrl_outcome(&ctx, 0, &out);
        uwm_ts_outcome_log(&out);
        TEST_VERDICT("trace.target-not-reached: the AKM loop of "
                     "handle_wsc_m1 did not run");
    }

    TEST_STEP("Check which BSS indexes the loop wrote");
    res = uwm_ts_m1_result(&ctx, 8000);
    uwm_ts_seen_read(&ctx.c, UWM_TS_L_BSS, 500, &bss);
    TEST_ARTIFACT("the AKM loop wrote %u BSS entries, the last index %ld",
                  bss.n, bss.max);
    uwm_ts_chart("uwm-wsc", "bss_written", "BSS entries the AKM loop wrote",
                 bss.n);
    if (res == UWM_TS_M1R_ENDED || !uwm_ts_proc_alive(&ctx.c))
    {
        uwm_ts_ctrl_outcome(&ctx, 5000, &out);
        uwm_ts_outcome_log(&out);
        if (out.san)
            TEST_VERDICT("AddressSanitizer %s %s get_bss_info on a radio "
                         "with more BSSs than the data model holds",
                         out.san_kind,
                         uwm_ts_outcome_has_frame(&out, "get_bss_info") ?
                         "in" : "outside");
        TEST_VERDICT("the controller ended with status %d on a radio with "
                     "more BSSs than the data model holds", out.exit_code);
    }
    if (bss.max >= DM_MAX_BSSS)
        TEST_VERDICT("the AKM loop wrote BSS entries past EM_MAX_BSSS");
    if (bss.n == 0)
        TEST_VERDICT("trace.target-not-reached: the AKM loop wrote no BSS "
                     "entry");
    if (res != UWM_TS_M1R_M2)
        TEST_VERDICT("the controller built no M2 for the M1");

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
