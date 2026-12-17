/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief ieee1905: broken 1905 frames from a host on the segment
 *
 * ieee1905-rs reads every frame of EtherType 0x893a on the AL interface,
 * parses the CMDU header and TLVs, reassembles fragments by (source,
 * message id) and passes whole CMDUs to the controller over the AL SAP.
 * The test sends one broken AP-Autoconfiguration Search per iteration:
 * a cut header, a TLV longer than the frame, a cut TLV header, no End of
 * Message, an unknown version or type, and fragments with a gap, a
 * duplicate, no last fragment or the last one first.
 *
 * The daemon must not panic or end, the controller must not end, and the
 * same peer must then still be able to search and onboard: a valid
 * Search of the peer must make its data model (the evidence that the
 * path from the wire to the controller was live, D-10), and its M1 must
 * get an M2.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "ieee1905/malformed"

#include "te_config.h"
#include <string.h>
#include "te_sleep.h"
#include "tapi_test.h"
#include "uwm_ts.h"

int
main(int argc, char **argv)
{
    const char     *bcase;
    const char     *daemon;
    int             bad;
    uwm_ts_ctx      ctx = { .factory = NULL };
    uwm_ts_radio    radio = UWM_TS_RADIO_DEFAULT;
    uwm_ts_frames   fr = UWM_TS_FRAMES_INIT;
    uwm_ts_outcome  out;
    uwm_ts_seen     panic;
    uint8_t         peer[6];

    TEST_START;
    TEST_GET_STRING_PARAM(bcase);
    TEST_GET_STRING_PARAM(daemon);
    memset(&out, 0, sizeof(out));
    bad = uwm_ts_bad_parse(bcase);
    if (bad < 0)
        TEST_FAIL("unknown case '%s'", bcase);

    CHECK_RC(uwm_ts_ctx_init(&ctx, "vuln", "asan", daemon));
    if (uwm_ts_dut_start(&ctx) != 0)
        TEST_VERDICT("the controller did not register with the AL SAP");

    TEST_STEP("Send a Search of a new peer broken as '%s'", bcase);
    uwm_ts_new_peer(&ctx, peer);
    uwm_ts_topo_disc(&fr, peer, ctx.mid++);
    CHECK_RC(uwm_ts_send(&ctx, &fr, 0));
    uwm_ts_frames_free(&fr);
    te_motivated_msleep(300, "let ieee1905 learn the peer");
    uwm_ts_bad_cmdu(&fr, peer, ctx.mid++, bad);
    CHECK_RC(uwm_ts_send(&ctx, &fr, 0));
    te_motivated_msleep(1000, "let ieee1905 parse the frames");

    TEST_STEP("Check the daemon and the controller");
    uwm_ts_seen_read(&ctx.d, UWM_TS_L_PANIC, 200, &panic);
    if (panic.n > 0)
    {
        TEST_ARTIFACT("ieee1905: %s", panic.first);
        TEST_VERDICT("ieee1905 panicked on a broken 1905 frame");
    }
    if (!uwm_ts_proc_alive(&ctx.d))
        TEST_VERDICT("ieee1905 ended on a broken 1905 frame");
    if (!uwm_ts_proc_alive(&ctx.c))
    {
        uwm_ts_ctrl_outcome(&ctx, 5000, &out);
        uwm_ts_outcome_log(&out);
        TEST_VERDICT("the controller ended on a broken 1905 frame");
    }

    TEST_STEP("Check that the same peer can still search and onboard");
    CHECK_RC(uwm_ts_hello(&ctx, peer, NULL));
    if (!uwm_ts_wait_line(&ctx.c, UWM_TS_L_DM_NEW, 5000))
        TEST_VERDICT("trace.target-not-reached: a valid Search of the peer "
                     "made no data model after the broken frame");
    CHECK_RC(uwm_ts_send_m1(&ctx, peer, 0, &radio, UWM_TS_M1_VALID));
    if (uwm_ts_m1_result(&ctx, 10000) != UWM_TS_M1R_M2)
        TEST_VERDICT("the controller built no M2 for the peer after the "
                     "broken frame");
    uwm_ts_ctrl_outcome(&ctx, 0, &out);
    if (out.san)
        TEST_VERDICT("AddressSanitizer %s after a broken 1905 frame",
                     out.san_kind);
    TEST_SUCCESS;

cleanup:
    uwm_ts_frames_free(&fr);
    uwm_ts_outcome_free(&out);
    uwm_ts_ctx_fini(&ctx);
    TEST_END;
}
