/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief Onboarding while the radios of other agents wait for topology
 *
 * The controller keeps one node (em_t, with its own thread) per radio in
 * the hash map m_em_map of em_mgr_t. The listener thread adds a node when
 * the M1 of a new radio comes (create_node, under m_mutex). After its M2
 * every radio waits in topo_sync_pending, and its thread walks m_em_map on
 * each tick (process_ctrl_state, get_all_em_for_al_mac) without m_mutex.
 * The test onboards @p peers peers of @p radios radios each and never
 * answers the Topology Query, so more and more threads walk the map while
 * the listener keeps adding to it. The controller must stay up with no
 * sanitizer report. Target reached (D-10): the controller sent Topology
 * Queries (radios in topo_sync_pending) and M2s (nodes added) during the
 * test; how many M2s is a chart.
 *
 * The race does not show every time: @p attempt repeats the iteration.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "autoconf/node_race"

#include "te_config.h"
#include <string.h>
#include "te_sleep.h"
#include "tapi_test.h"
#include "uwm_ts.h"

int
main(int argc, char **argv)
{
    const char     *ctrl;
    unsigned int    peers;
    unsigned int    radios;
    unsigned int    attempt;
    unsigned int    p;
    unsigned int    r;
    unsigned int    m2 = 0;
    uwm_ts_ctx      ctx = { .factory = NULL };
    uwm_ts_radio    radio = UWM_TS_RADIO_DEFAULT;
    uwm_ts_outcome  out;
    uwm_ts_seen     queries;
    uint8_t         peer[6];
    char            func[128];

    TEST_START;
    TEST_GET_STRING_PARAM(ctrl);
    TEST_GET_UINT_PARAM(peers);
    TEST_GET_UINT_PARAM(radios);
    TEST_GET_UINT_PARAM(attempt);
    memset(&out, 0, sizeof(out));
    memset(&queries, 0, sizeof(queries));

    CHECK_RC(uwm_ts_ctx_init(&ctx, ctrl, "asan", "vuln"));
    if (uwm_ts_dut_start(&ctx) != 0)
        TEST_VERDICT("the controller did not register with the AL SAP");

    TEST_STEP("Onboard %u peers of %u radios, attempt %u", peers, radios,
              attempt);
    for (p = 0; p < peers && uwm_ts_proc_alive(&ctx.c); p++)
    {
        uwm_ts_new_peer(&ctx, peer);
        CHECK_RC(uwm_ts_hello(&ctx, peer, NULL));
        for (r = 0; r < radios; r++)
        {
            /*
             * No pause after the M2: the next node comes while the threads
             * of the earlier ones tick.
             */
            CHECK_RC(uwm_ts_send_m1(&ctx, peer, r, &radio, UWM_TS_M1_VALID));
            if (uwm_ts_wait_line(&ctx.c, UWM_TS_L_M2, 1500))
                m2++;
            if (!uwm_ts_proc_alive(&ctx.c))
                break;
        }
    }
    te_motivated_msleep(3000, "let the threads of the last radios tick");
    TEST_ARTIFACT("%u M2s sent to %u peers of %u radios", m2, peers, radios);
    uwm_ts_chart("uwm-autoconf", "race_m2", "M2s sent", m2);

    TEST_STEP("Check the controller");
    if (!uwm_ts_proc_alive(&ctx.c))
    {
        uwm_ts_ctrl_outcome(&ctx, 5000, &out);
        uwm_ts_outcome_log(&out);
        if (out.san)
        {
            uwm_ts_outcome_top_frame(&out, func, sizeof(func));
            TEST_VERDICT("AddressSanitizer %s in %s while radios wait for "
                         "topology", out.san_kind, func);
        }
        TEST_VERDICT("the controller ended with status %d while radios wait "
                     "for topology", out.exit_code);
    }
    uwm_ts_seen_read(&ctx.c, UWM_TS_L_TOPO_Q, 0, &queries);
    if (queries.n == 0 || m2 == 0)
        TEST_VERDICT("trace.target-not-reached: no radio waited for "
                     "topology while nodes were added");
    RING("%u Topology Queries, %u M2s", queries.n, m2);
    uwm_ts_ctrl_outcome(&ctx, 0, &out);
    if (out.san)
        TEST_VERDICT("AddressSanitizer %s while radios wait for topology",
                     out.san_kind);
    TEST_SUCCESS;

cleanup:
    uwm_ts_outcome_free(&out);
    uwm_ts_ctx_fini(&ctx);
    TEST_END;
}
