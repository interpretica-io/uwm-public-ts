/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief AP Capability Report of an onboarded agent
 *
 * An agent describes its radios in an AP Capability Report (0x8002).
 * handle_ap_cap_report() walks the TLVs with a bound on each, then hands
 * the AP Radio Basic Capabilities TLV to
 * em_capability_t::handle_ap_radio_basic_cap() and the AP Wi-Fi 6
 * Capabilities TLV to handle_wifi6_cap_tlv(), which gets no length and
 * stores every role in roles[MAP_AP_ROLE_MAX] (2). The test sends one
 * report per iteration:
 * - valid: one op class, one Wi-Fi 6 role (control);
 * - wifi6_roles3: 3 Wi-Fi 6 roles;
 * - wifi6_roles255: 255 Wi-Fi 6 roles;
 * - basic_ch255: an op class of 255 channels.
 *
 * The Wi-Fi 6 parser is known: open pull requests #912 and #987 bound
 * num_role. Its write past roles[] stays inside the data model, so ASan
 * does not see it: the number of roles it logs is the evidence. Develop
 * already cuts the channel list of AP Radio Basic Capabilities to
 * EM_MAX_CHANNELS_IN_LIST.
 * The controller must stay up with no sanitizer report and still serve a
 * new peer. Target reached (D-10): handle_wifi6_cap_tlv logged the roles,
 * and for basic_ch255 the controller logged the cut channel list.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "cmdu/ap_cap_report"

#include "te_config.h"
#include <string.h>
#include "te_sleep.h"
#include "tapi_test.h"
#include "uwm_ts.h"

int
main(int argc, char **argv)
{
    const char     *acase;
    const char     *san;
    int             apcap;
    uwm_ts_ctx      ctx = { .factory = NULL };
    uwm_ts_radio    radio = UWM_TS_RADIO_DEFAULT;
    uwm_ts_frames   fr = UWM_TS_FRAMES_INIT;
    uwm_ts_outcome  out;
    uwm_ts_seen     seen;
    uwm_ts_seen     trunc;
    uint8_t         peer[6];
    uint8_t         ruid[6];

    TEST_START;
    TEST_GET_STRING_PARAM(acase);
    TEST_GET_STRING_PARAM(san);
    memset(&out, 0, sizeof(out));
    memset(&seen, 0, sizeof(seen));
    memset(&trunc, 0, sizeof(trunc));
    apcap = uwm_ts_apcap_parse(acase);
    if (apcap < 0)
        TEST_FAIL("unknown case '%s'", acase);

    CHECK_RC(uwm_ts_ctx_init(&ctx, "vuln", san, "vuln"));
    if (uwm_ts_dut_start(&ctx) != 0)
        TEST_VERDICT("the controller did not register with the AL SAP");

    TEST_STEP("Onboard a peer");
    uwm_ts_new_peer(&ctx, peer);
    CHECK_RC(uwm_ts_onboard(&ctx, peer, &radio, UWM_TS_M1_VALID));
    if (uwm_ts_m1_result(&ctx, 10000) != UWM_TS_M1R_M2)
        TEST_VERDICT("the controller sent no M2 to the peer");

    TEST_STEP("Send the AP Capability Report '%s'", acase);
    memcpy(ruid, peer, 6);
    ruid[4] = 0x01;
    uwm_ts_ap_cap_rpt(&fr, ctx.al_mac, peer, ruid, apcap, ctx.mid++);
    CHECK_RC(uwm_ts_send(&ctx, &fr, 0));
    uwm_ts_seen_read(&ctx.c, UWM_TS_L_WIFI6, 5000, &seen);
    uwm_ts_seen_read(&ctx.c, UWM_TS_L_TRUNC_CH, 1000, &trunc);
    te_motivated_msleep(1000, "let a late failure of the report show");

    TEST_STEP("Check the controller");
    if (!uwm_ts_proc_alive(&ctx.c))
    {
        uwm_ts_ctrl_outcome(&ctx, 5000, &out);
        uwm_ts_outcome_log(&out);
        if (out.san)
            TEST_VERDICT("AddressSanitizer %s in %s on an AP Capability "
                         "Report", out.san_kind,
                         uwm_ts_outcome_has_frame(&out,
                                 "handle_wifi6_cap_tlv") ?
                             "handle_wifi6_cap_tlv" :
                         uwm_ts_outcome_has_frame(&out,
                                 "handle_ap_radio_basic_cap") ?
                             "handle_ap_radio_basic_cap" : "the controller");
        TEST_VERDICT("the controller ended with status %d on an AP "
                     "Capability Report", out.exit_code);
    }
    if (seen.n == 0)
        TEST_VERDICT("trace.target-not-reached: handle_wifi6_cap_tlv did "
                     "not run for the report");
    RING("handle_wifi6_cap_tlv stored %ld roles", seen.max);
    if (apcap == UWM_TS_APCAP_BASIC_CH255 && trunc.n == 0)
        TEST_VERDICT("the controller took an op class of 255 channels "
                     "without cutting it to EM_MAX_CHANNELS_IN_LIST");
    if (seen.max > 2)
    {
        /* The write stays inside the data model: no sanitizer report. */
        TEST_VERDICT("handle_wifi6_cap_tlv stored %ld Wi-Fi 6 roles in "
                     "roles[MAP_AP_ROLE_MAX] of 2", seen.max);
    }

    if (!uwm_ts_serves(&ctx, 15000))
        TEST_VERDICT("the controller sends no M2 for a valid M1 after the "
                     "report");
    uwm_ts_ctrl_outcome(&ctx, 0, &out);
    if (out.san)
        TEST_VERDICT("AddressSanitizer %s after an AP Capability Report",
                     out.san_kind);
    TEST_SUCCESS;

cleanup:
    uwm_ts_frames_free(&fr);
    uwm_ts_outcome_free(&out);
    uwm_ts_ctx_fini(&ctx);
    TEST_END;
}
