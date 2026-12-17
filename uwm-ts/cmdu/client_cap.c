/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief Client Capability Report of an onboarded agent
 *
 * An agent answers a Client Capability Query with a Client Capability
 * Report (0x800A): a Client Info TLV (BSSID, client MAC) and a Client
 * Capability Report TLV (a result code, then the (Re)Association Request
 * frame body of the client). The controller routes it by the BSSID of the
 * Client Info TLV to its AL node, which hands it to the first radio of the
 * sender. handle_client_cap_report() validates the message, reads the two
 * TLVs, cuts the frame body to EM_MAX_FRAME_BODY_LEN and queues a station
 * capability update that the controller applies to the data model. The
 * test sends one report per iteration:
 * - valid: a frame body of 32 bytes (control);
 * - result_fail: result code 1;
 * - body_max: a frame body of EM_MAX_FRAME_BODY_LEN (11426) bytes;
 * - body_over: a frame body of EM_MAX_FRAME_BODY_LEN + 1 bytes;
 * - cap_empty: a Client Capability Report TLV of 0 bytes;
 * - info_short: a Client Info TLV of 6 bytes;
 * - no_cap: no Client Capability Report TLV.
 *
 * valid, body_max and body_over must reach the data model, body_over cut
 * to EM_MAX_FRAME_BODY_LEN. The others must be refused, before the update.
 * The BSSID is not in the data model (no Topology Response is sent), so
 * an applied update logs "Client cap: unresolved BSSID": that line is the
 * evidence that the report went all the way. The controller must stay up
 * with no sanitizer report and still serve a new peer. Target reached
 * (D-10): the controller logged what handle_client_cap_report did, or that
 * the update reached the data model.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "cmdu/client_cap"

#include "te_config.h"
#include <string.h>
#include "te_sleep.h"
#include "tapi_test.h"
#include "uwm_ts.h"

int
main(int argc, char **argv)
{
    const char     *ccase;
    const char     *san;
    int             ccap;
    bool            take;
    uwm_ts_ctx      ctx = { .factory = NULL };
    uwm_ts_radio    radio = UWM_TS_RADIO_DEFAULT;
    uwm_ts_frames   fr = UWM_TS_FRAMES_INIT;
    uwm_ts_outcome  out;
    uwm_ts_seen     verdict;
    uwm_ts_seen     done;
    uwm_ts_seen     clamp;
    uint8_t         peer[6];
    uint8_t         ruid[6];
    char            func[128];

    TEST_START;
    TEST_GET_STRING_PARAM(ccase);
    TEST_GET_STRING_PARAM(san);
    memset(&out, 0, sizeof(out));
    memset(&verdict, 0, sizeof(verdict));
    memset(&done, 0, sizeof(done));
    memset(&clamp, 0, sizeof(clamp));
    ccap = uwm_ts_ccap_parse(ccase);
    if (ccap < 0)
        TEST_FAIL("unknown case '%s'", ccase);
    take = ccap == UWM_TS_CCAP_VALID || ccap == UWM_TS_CCAP_BODY_MAX ||
           ccap == UWM_TS_CCAP_BODY_OVER;

    CHECK_RC(uwm_ts_ctx_init(&ctx, "vuln", san, "vuln"));
    if (uwm_ts_dut_start(&ctx) != 0)
        TEST_VERDICT("the controller did not register with the AL SAP");

    TEST_STEP("Onboard a peer");
    uwm_ts_new_peer(&ctx, peer);
    CHECK_RC(uwm_ts_onboard(&ctx, peer, &radio, UWM_TS_M1_VALID));
    if (uwm_ts_m1_result(&ctx, 10000) != UWM_TS_M1R_M2)
        TEST_VERDICT("the controller sent no M2 to the peer");

    TEST_STEP("Send the Client Capability Report '%s'", ccase);
    memcpy(ruid, peer, 6);
    ruid[4] = 0x01;
    uwm_ts_client_cap_rpt(&fr, ctx.al_mac, peer, ruid, ccap, ctx.mid++);
    CHECK_RC(uwm_ts_send(&ctx, &fr, 0));
    uwm_ts_seen_read(&ctx.c, UWM_TS_L_CCAP_DONE, 5000, &done);
    uwm_ts_seen_read(&ctx.c, UWM_TS_L_CCAP, done.n > 0 ? 0 : 1000,
                     &verdict);
    uwm_ts_seen_read(&ctx.c, UWM_TS_L_CCAP_CLAMP, 0, &clamp);
    te_motivated_msleep(1000, "let a late failure of the report show");

    TEST_STEP("Check the controller");
    if (!uwm_ts_proc_alive(&ctx.c))
    {
        uwm_ts_ctrl_outcome(&ctx, 5000, &out);
        uwm_ts_outcome_log(&out);
        if (out.san)
        {
            uwm_ts_outcome_top_frame(&out, func, sizeof(func));
            TEST_VERDICT("AddressSanitizer %s in %s on a Client Capability "
                         "Report", out.san_kind, func);
        }
        TEST_VERDICT("the controller ended with status %d on a Client "
                     "Capability Report", out.exit_code);
    }
    if (verdict.n == 0 && done.n == 0)
    {
        uwm_ts_seen_read(&ctx.d, UWM_TS_L_D_DISCARD, 0, &verdict);
        if (verdict.n == 0)
            TEST_VERDICT("trace.target-not-reached: neither the controller "
                         "nor ieee1905 logged the Client Capability Report");
        RING("ieee1905: %s", verdict.first);
        if (take)
            TEST_VERDICT("ieee1905 did not pass on a valid Client "
                         "Capability Report");
    }
    RING("handle_client_cap_report: %s; the update: %s",
         verdict.n > 0 ? verdict.first : "nothing",
         done.n > 0 ? done.first : "not applied");

    if (take)
    {
        if (done.n == 0)
            TEST_VERDICT("the controller did not apply a valid Client "
                         "Capability Report");
        if (ccap == UWM_TS_CCAP_BODY_OVER && clamp.max !=
                UWM_TS_MAX_FRAME_BODY + 1)
            TEST_VERDICT("the controller did not cut a frame body past "
                         "EM_MAX_FRAME_BODY_LEN");
        if (ccap != UWM_TS_CCAP_BODY_OVER && clamp.n > 0)
            TEST_VERDICT("the controller cut a frame body that fits "
                         "EM_MAX_FRAME_BODY_LEN");
    }
    else if (done.n > 0)
    {
        TEST_VERDICT("the controller applied a Client Capability Report "
                     "that it must refuse");
    }

    if (!uwm_ts_serves(&ctx, 15000))
        TEST_VERDICT("the controller sends no M2 for a valid M1 after the "
                     "report");
    uwm_ts_ctrl_outcome(&ctx, 0, &out);
    if (out.san)
        TEST_VERDICT("AddressSanitizer %s after a Client Capability Report",
                     out.san_kind);
    TEST_SUCCESS;

cleanup:
    uwm_ts_frames_free(&fr);
    uwm_ts_outcome_free(&out);
    uwm_ts_ctx_fini(&ctx);
    TEST_END;
}
