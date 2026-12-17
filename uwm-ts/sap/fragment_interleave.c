/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief AL SAP: large SDUs of several peers at the same time
 *
 * ieee1905 passes each CMDU to the controller as an SDU over the AL SAP
 * data socket, cut into fragments of 65517 bytes, and takes the writer
 * lock once per fragment (al_sap.rs service_access_point_data_indication).
 * Two SDUs that need more than one fragment and come at the same time
 * interleave on the socket. libalsap in the controller throws
 * FragmentOutOfOrder, and em_mgr rethrows everything but InvalidMessage,
 * so the controller ends in std::terminate (findings F-1).
 *
 * The peers send large AP Capability Reports, their frames interleaved,
 * for up to @p rounds rounds. The controller must stay up and still
 * onboard a valid peer. The test runs the upstream and the fixed
 * controller with the upstream and the fixed ieee1905: the fixed daemon
 * sends the fragments of one SDU together, the fixed controller drops a
 * partial SDU and goes on.
 *
 * The interleave needs a reader that is slower than the writer: when
 * the controller drains the socket at once, the write of a fragment does
 * not wait, and the task that holds the SDU takes the lock again before
 * another task gets it. @p san selects the ASan build (slow reader, as
 * on the lab PoC and on a small CPU) or the plain build.
 *
 * Target reached: with the upstream daemon, the controller saw a fragment
 * out of order (or ended); with the fixed daemon, ieee1905 sent at least
 * one SDU per peer and round to the controller (D-10).
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "sap/fragment_interleave"

#include "te_config.h"
#include <string.h>
#include "te_sleep.h"
#include "tapi_test.h"
#include "uwm_ts.h"

#define MAX_PEERS 8

int
main(int argc, char **argv)
{
    const char     *ctrl;
    const char     *daemon;
    const char     *san;
    unsigned int    peers;
    unsigned int    sap_frags;
    unsigned int    rounds;
    unsigned int    gap_us;
    uwm_ts_ctx      ctx = { .factory = NULL };
    uwm_ts_outcome  out;
    uwm_ts_seen     seen;
    uint8_t         peer[MAX_PEERS][6];
    unsigned int    sdus = 0;
    unsigned int    oor = 0;
    unsigned int    drops = 0;
    unsigned int    r;
    unsigned int    i;

    TEST_START;
    TEST_GET_STRING_PARAM(ctrl);
    TEST_GET_STRING_PARAM(daemon);
    TEST_GET_STRING_PARAM(san);
    TEST_GET_UINT_PARAM(peers);
    TEST_GET_UINT_PARAM(sap_frags);
    TEST_GET_UINT_PARAM(rounds);
    TEST_GET_UINT_PARAM(gap_us);
    memset(&out, 0, sizeof(out));
    if (peers < 1 || peers > MAX_PEERS || sap_frags < 1)
        TEST_FAIL("peers must be 1..%u and sap_frags at least 1", MAX_PEERS);

    CHECK_RC(uwm_ts_ctx_init(&ctx, ctrl, san, daemon));
    if (uwm_ts_dut_start(&ctx) != 0)
        TEST_VERDICT("the controller did not register with the AL SAP");
    for (i = 0; i < peers; i++)
        uwm_ts_new_peer(&ctx, peer[i]);

    TEST_STEP("Send %u rounds of %u large SDUs (%u SAP fragments each) at "
              "the same time", rounds, peers, sap_frags);
    for (r = 0; r < rounds && uwm_ts_proc_alive(&ctx.c); r++)
    {
        CHECK_RC(uwm_ts_send_big(&ctx, (const uint8_t (*)[6])peer, peers,
                                 sap_frags, gap_us));
        te_motivated_msleep(500, "let ieee1905 pass the SDUs on");
        uwm_ts_seen_read(&ctx.d, UWM_TS_L_SAP_SEND, 100, &seen);
        sdus += seen.n;
        uwm_ts_seen_read(&ctx.c, UWM_TS_L_OOR, 100, &seen);
        oor += seen.n;
        uwm_ts_seen_read(&ctx.c, UWM_TS_L_DROP, 100, &seen);
        drops += seen.n;
    }
    TEST_ARTIFACT("%u rounds: ieee1905 sent %u SDUs to the controller, the "
                  "controller saw %u fragments out of order and dropped %u "
                  "packets", r, sdus, oor, drops);
    uwm_ts_chart("uwm-sap", "sdus_sent", "SDUs ieee1905 sent", sdus);
    uwm_ts_chart("uwm-sap", "out_of_order", "Fragments out of order", oor);

    TEST_STEP("Check how the controller ended up");
    uwm_ts_ctrl_outcome(&ctx, uwm_ts_proc_alive(&ctx.c) ? 0 : 5000, &out);
    if (!out.running)
    {
        uwm_ts_outcome_log(&out);
        if (out.what[0] != '\0')
            TEST_VERDICT("the controller ended in std::terminate: %s",
                         out.what);
        TEST_VERDICT("the controller ended with status %d on interleaved "
                     "SAP fragments", out.exit_code);
    }
    if (oor == 0 && sdus < peers * r)
        TEST_VERDICT("trace.target-not-reached: ieee1905 sent %s SDUs than "
                     "the peers sent CMDUs", sdus == 0 ? "no" : "fewer");
    if (strcmp(daemon, "vuln") == 0 && oor == 0)
        TEST_VERDICT("trace.target-not-reached: no SAP fragments "
                     "interleaved");
    if (strcmp(daemon, "fixed") == 0 && oor > 0)
        TEST_VERDICT("ieee1905 interleaved the SAP fragments of two SDUs");

    TEST_STEP("Check that the controller still onboards a valid peer");
    if (!uwm_ts_serves(&ctx, 15000))
        TEST_VERDICT("the controller builds no M2 for a valid M1 after the "
                     "large SDUs");
    TEST_SUCCESS;

cleanup:
    uwm_ts_outcome_free(&out);
    uwm_ts_ctx_fini(&ctx);
    TEST_END;
}
