/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief Topology Notification of a synchronized agent
 *
 * An agent tells the controller about a client that joined or left, or
 * about a change of its topology, in a Topology Notification (0x0001).
 * The controller takes one only from an agent in topo_synchronized, so the
 * test onboards a peer, answers the Topology Query with a valid Topology
 * Response, then sends one notification per iteration:
 * - assoc: AL MAC Address and Client Association Event (control);
 * - change: AL MAC Address only (the controller queries the topology);
 * - no_al_mac: Client Association Event only;
 * - assoc_short: a Client Association Event of 3 bytes (the controller
 *   copies 13);
 * - tlv_past_end: a vendor TLV that declares 0xFFF0 bytes after the AL MAC
 *   Address (handle_topology_notification walks the TLVs with no length
 *   check; ieee1905 drops such a CMDU first, its log line is the
 *   evidence).
 *
 * The controller routes a notification by the BSSID of its Client
 * Association Event (em_msg_t::get_bss_id) before any handler runs; that
 * read has no length check (known: open pull request #970).
 *
 * The controller must stay up with no sanitizer report and still serve a
 * new peer. Target reached (D-10): the controller logged that it took or
 * dropped the notification.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "cmdu/topo_notif"

#include "te_config.h"
#include <string.h>
#include "te_sleep.h"
#include "tapi_test.h"
#include "uwm_ts.h"

int
main(int argc, char **argv)
{
    const char     *ncase;
    const char     *san;
    int             notif;
    uwm_ts_ctx      ctx = { .factory = NULL };
    uwm_ts_radio    radio = UWM_TS_RADIO_DEFAULT;
    uwm_ts_frames   fr = UWM_TS_FRAMES_INIT;
    uwm_ts_outcome  out;
    uwm_ts_seen     seen;
    uwm_ts_seen     done;
    uint8_t         peer[6];
    uint8_t         ruid[6];
    char            func[128];

    TEST_START;
    TEST_GET_STRING_PARAM(ncase);
    TEST_GET_STRING_PARAM(san);
    memset(&out, 0, sizeof(out));
    memset(&seen, 0, sizeof(seen));
    memset(&done, 0, sizeof(done));
    notif = uwm_ts_notif_parse(ncase);
    if (notif < 0)
        TEST_FAIL("unknown case '%s'", ncase);

    CHECK_RC(uwm_ts_ctx_init(&ctx, "vuln", san, "vuln"));
    if (uwm_ts_dut_start(&ctx) != 0)
        TEST_VERDICT("the controller did not register with the AL SAP");

    TEST_STEP("Onboard a peer and synchronize its topology");
    uwm_ts_new_peer(&ctx, peer);
    CHECK_RC(uwm_ts_onboard(&ctx, peer, &radio, UWM_TS_M1_VALID));
    if (uwm_ts_m1_result(&ctx, 10000) != UWM_TS_M1R_M2)
        TEST_VERDICT("the controller sent no M2 to the peer");
    if (!uwm_ts_wait_line(&ctx.c, UWM_TS_L_TOPO_Q, 30000))
        TEST_VERDICT("trace.target-not-reached: the controller sent no "
                     "Topology Query after the M2");
    memcpy(ruid, peer, 6);
    ruid[4] = 0x01;
    uwm_ts_topo_resp(&fr, ctx.al_mac, peer, ruid, UWM_TS_SSID,
                     UWM_TS_TOPO_VALID, ctx.mid++);
    CHECK_RC(uwm_ts_send(&ctx, &fr, 0));
    uwm_ts_seen_read(&ctx.c, UWM_TS_L_TOPO, 5000, &seen);
    if (seen.n == 0 || strstr(seen.first, "handled successfully") == NULL)
        TEST_VERDICT("trace.target-not-reached: the controller did not "
                     "take the Topology Response");
    /* The queries of topo_sync_pending are not the evidence below. */
    uwm_ts_seen_read(&ctx.c, UWM_TS_L_NOTIF_DONE, 0, &done);

    TEST_STEP("Send the Topology Notification '%s'", ncase);
    uwm_ts_frames_free(&fr);
    fr = (uwm_ts_frames)UWM_TS_FRAMES_INIT;
    uwm_ts_topo_notif(&fr, ctx.al_mac, peer, ruid, notif, ctx.mid++);
    CHECK_RC(uwm_ts_send(&ctx, &fr, 0));
    memset(&seen, 0, sizeof(seen));
    uwm_ts_seen_read(&ctx.c, UWM_TS_L_NOTIF, 5000, &seen);
    uwm_ts_seen_read(&ctx.c, UWM_TS_L_NOTIF_DONE, 2000, &done);
    te_motivated_msleep(1000, "let a late failure of the notification "
                        "show");

    TEST_STEP("Check the controller");
    if (!uwm_ts_proc_alive(&ctx.c))
    {
        uwm_ts_ctrl_outcome(&ctx, 5000, &out);
        uwm_ts_outcome_log(&out);
        if (out.san)
        {
            uwm_ts_outcome_top_frame(&out, func, sizeof(func));
            TEST_VERDICT("AddressSanitizer %s in %s on a Topology "
                         "Notification", out.san_kind, func);
        }
        TEST_VERDICT("the controller ended with status %d on a Topology "
                     "Notification", out.exit_code);
    }
    if (seen.n == 0 && notif == UWM_TS_NOTIF_TLV_PAST_END)
    {
        /*
         * ieee1905 parses every TLV of a CMDU it receives and does not pass
         * on one whose TLV runs past the message (D-15).
         */
        uwm_ts_seen_read(&ctx.d, UWM_TS_L_D_DISCARD, 0, &seen);
        if (seen.n == 0)
            TEST_VERDICT("trace.target-not-reached: neither the controller "
                         "nor ieee1905 logged the Topology Notification");
        RING("ieee1905: %s", seen.first);
    }
    if (seen.n == 0)
        TEST_VERDICT("trace.target-not-reached: the controller logged "
                     "nothing for the Topology Notification");
    RING("The controller: %s; then: %s", seen.first,
         done.n > 0 ? done.first : "nothing");

    if (!uwm_ts_serves(&ctx, 15000))
        TEST_VERDICT("the controller sends no M2 for a valid M1 after the "
                     "notification");
    uwm_ts_ctrl_outcome(&ctx, 0, &out);
    if (out.san)
        TEST_VERDICT("AddressSanitizer %s after a Topology Notification",
                     out.san_kind);
    TEST_SUCCESS;

cleanup:
    uwm_ts_frames_free(&fr);
    uwm_ts_outcome_free(&out);
    uwm_ts_ctx_fini(&ctx);
    TEST_END;
}
