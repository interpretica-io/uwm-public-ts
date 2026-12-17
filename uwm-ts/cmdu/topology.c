/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief Topology Response of an onboarded agent
 *
 * After it sends the M2, the controller asks the agent for its topology
 * (Topology Query) and waits in topo_sync_pending for the Topology
 * Response. handle_topology_response() checks the TLVs the message needs,
 * then handle_ap_operational_bss() copies every BSS of the AP Operational
 * BSS TLV into the data model. The test answers the query of the
 * controller with one response per iteration:
 * - valid: Device Information, AP Operational BSS (1 radio, 1 BSS of the
 *   network SSID), Multi-AP Profile 2 (control);
 * - no_profile: no Multi-AP Profile TLV (profile 1 is assumed);
 * - no_op_bss: no AP Operational BSS TLV;
 * - short_devinfo: a Device Information TLV of 10 bytes (ieee1905 parses
 *   it and discards the response: the evidence is its log line);
 * - ssid_other: a BSS of an SSID the network does not have;
 * - radios255: 255 radios declared, 1 sent;
 * - bss255: 1 radio of 255 BSSs (the data model holds EM_MAX_BSSS, 24).
 *
 * The controller must take the valid ones and refuse the others, stay up
 * with no sanitizer report and still serve a new peer. Target reached
 * (D-10): the controller sent a Topology Query and logged what it did
 * with the response.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "cmdu/topology"

#include "te_config.h"
#include <string.h>
#include "te_sleep.h"
#include "tapi_test.h"
#include "uwm_ts.h"

int
main(int argc, char **argv)
{
    const char     *tcase;
    const char     *ctrl;
    const char     *san;
    int             topo;
    bool            take;
    uwm_ts_ctx      ctx = { .factory = NULL };
    uwm_ts_radio    radio = UWM_TS_RADIO_DEFAULT;
    uwm_ts_frames   fr = UWM_TS_FRAMES_INIT;
    uwm_ts_outcome  out;
    uwm_ts_seen     seen;
    uint8_t         peer[6];
    uint8_t         ruid[6];

    TEST_START;
    TEST_GET_STRING_PARAM(tcase);
    TEST_GET_STRING_PARAM(ctrl);
    TEST_GET_STRING_PARAM(san);
    memset(&out, 0, sizeof(out));
    memset(&seen, 0, sizeof(seen));
    topo = uwm_ts_topo_parse(tcase);
    if (topo < 0)
        TEST_FAIL("unknown case '%s'", tcase);
    take = topo == UWM_TS_TOPO_VALID || topo == UWM_TS_TOPO_NO_PROFILE;

    CHECK_RC(uwm_ts_ctx_init(&ctx, ctrl, san, "vuln"));
    if (uwm_ts_dut_start(&ctx) != 0)
        TEST_VERDICT("the controller did not register with the AL SAP");

    TEST_STEP("Onboard a peer");
    uwm_ts_new_peer(&ctx, peer);
    CHECK_RC(uwm_ts_onboard(&ctx, peer, &radio, UWM_TS_M1_VALID));
    if (uwm_ts_m1_result(&ctx, 10000) != UWM_TS_M1R_M2)
        TEST_VERDICT("the controller sent no M2 to the peer");

    TEST_STEP("Wait for the Topology Query of the controller");
    if (!uwm_ts_wait_line(&ctx.c, UWM_TS_L_TOPO_Q, 30000))
        TEST_VERDICT("trace.target-not-reached: the controller sent no "
                     "Topology Query after the M2");

    TEST_STEP("Answer with the Topology Response '%s'", tcase);
    memcpy(ruid, peer, 6);
    ruid[4] = 0x01;
    uwm_ts_topo_resp(&fr, ctx.al_mac, peer, ruid, UWM_TS_SSID, topo,
                     ctx.mid++);
    CHECK_RC(uwm_ts_send(&ctx, &fr, 0));
    if (topo == UWM_TS_TOPO_SHORT_DEVINFO)
    {
        /*
         * ieee1905 parses the Device Information TLV of a Topology Response
         * itself and does not pass the message on when it cannot.
         */
        uwm_ts_seen_read(&ctx.d, UWM_TS_L_D_DISCARD, 5000, &seen);
        if (seen.n == 0)
            TEST_VERDICT("trace.target-not-reached: ieee1905 did not "
                         "discard the Topology Response");
        RING("ieee1905: %s", seen.first);
        memset(&seen, 0, sizeof(seen));
        uwm_ts_seen_read(&ctx.c, UWM_TS_L_TOPO, 2000, &seen);
        if (seen.n != 0 && strstr(seen.first, "handled successfully") != NULL)
            TEST_VERDICT("the controller took a Topology Response that "
                         "ieee1905 discarded");
        seen.n = 1;
        strcpy(seen.first, "nothing: ieee1905 discarded the response");
    }
    else
    {
        uwm_ts_seen_read(&ctx.c, UWM_TS_L_TOPO, 5000, &seen);
    }
    te_motivated_msleep(1000, "let a late failure of the response show");

    TEST_STEP("Check the controller");
    if (!uwm_ts_proc_alive(&ctx.c))
    {
        uwm_ts_ctrl_outcome(&ctx, 5000, &out);
        uwm_ts_outcome_log(&out);
        if (out.san)
            TEST_VERDICT("AddressSanitizer %s in %s on a Topology Response",
                         out.san_kind,
                         uwm_ts_outcome_has_frame(&out,
                                 "handle_ap_operational_bss") ?
                         "handle_ap_operational_bss" : "the controller");
        TEST_VERDICT("the controller ended with status %d on a Topology "
                     "Response", out.exit_code);
    }
    if (seen.n == 0)
        TEST_VERDICT("trace.target-not-reached: the controller logged "
                     "nothing for the Topology Response");
    RING("The controller: %s", seen.first);
    if (take && strstr(seen.first, "handled successfully") == NULL)
        TEST_VERDICT("the controller refused a valid Topology Response");
    if (!take && strstr(seen.first, "handled successfully") != NULL)
        TEST_VERDICT("the controller took a Topology Response that is not "
                     "valid");

    if (!uwm_ts_serves(&ctx, 15000))
        TEST_VERDICT("the controller sends no M2 for a valid M1 after the "
                     "response");
    uwm_ts_ctrl_outcome(&ctx, 0, &out);
    if (out.san)
        TEST_VERDICT("AddressSanitizer %s after a Topology Response",
                     out.san_kind);
    TEST_SUCCESS;

cleanup:
    uwm_ts_frames_free(&fr);
    uwm_ts_outcome_free(&out);
    uwm_ts_ctx_fini(&ctx);
    TEST_END;
}
