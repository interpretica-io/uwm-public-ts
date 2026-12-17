/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief Seeded mutation of the CMDUs an agent sends
 *
 * A peer onboards, then sends @p count mutants of one valid CMDU: 1 to 3
 * random changes in its TLVs each (a bit flipped, a byte set to a boundary
 * value, a TLV length set to a boundary or random value, the frame cut
 * short). The PRNG is seeded from @p seed, so a failing iteration repeats
 * with the same frames. The mutants go out in batches of 25; after each
 * batch the controller must still run. Targets:
 * - search: AP-Autoconfiguration Search (multicast);
 * - m1: AP-Autoconfiguration WSC with an M1;
 * - topo_resp: Topology Response, while the controller waits for one;
 * - ap_cap: AP Capability Report;
 * - opch: Operating Channel Report.
 *
 * The controller must stay up with no sanitizer report and still serve a
 * new peer. Target reached (D-10): the controller logged the message type
 * of the target for some of the mutants; how many is a chart.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "fuzz/cmdu_mutate"

#include "te_config.h"
#include <string.h>
#include "te_sleep.h"
#include "te_string.h"
#include "tapi_test.h"
#include "uwm_ts.h"

#define BATCH   25

int
main(int argc, char **argv)
{
    const char     *target;
    const char     *ctrl;
    unsigned int    seed;
    unsigned int    count;
    unsigned int    i;
    unsigned int    taken = 0;
    uint32_t        rng;
    uwm_ts_line     evidence;
    uwm_ts_ctx      ctx = { .factory = NULL };
    uwm_ts_radio    radio = UWM_TS_RADIO_DEFAULT;
    uwm_ts_frames   base = UWM_TS_FRAMES_INIT;
    uwm_ts_frames   fr = UWM_TS_FRAMES_INIT;
    uwm_ts_outcome  out;
    uwm_ts_seen     seen;
    te_string       what = TE_STRING_INIT;
    uint8_t         peer[6];
    uint8_t         ruid[6];
    char            func[128];

    TEST_START;
    TEST_GET_STRING_PARAM(target);
    TEST_GET_STRING_PARAM(ctrl);
    TEST_GET_UINT_PARAM(seed);
    TEST_GET_UINT_PARAM(count);
    memset(&out, 0, sizeof(out));
    rng = seed * 2654435761u | 1u;

    CHECK_RC(uwm_ts_ctx_init(&ctx, ctrl, "asan", "vuln"));
    if (uwm_ts_dut_start(&ctx) != 0)
        TEST_VERDICT("the controller did not register with the AL SAP");

    TEST_STEP("Onboard a peer");
    uwm_ts_new_peer(&ctx, peer);
    CHECK_RC(uwm_ts_onboard(&ctx, peer, &radio, UWM_TS_M1_VALID));
    if (uwm_ts_m1_result(&ctx, 10000) != UWM_TS_M1R_M2)
        TEST_VERDICT("the controller sent no M2 to the peer");
    memcpy(ruid, peer, 6);
    ruid[4] = 0x01;

    TEST_STEP("Build the valid %s", target);
    if (strcmp(target, "search") == 0)
    {
        uwm_ts_search(&base, peer, 0);
        evidence = UWM_TS_L_SEARCH;
    }
    else if (strcmp(target, "m1") == 0)
    {
        uwm_ts_m1(&base, ctx.al_mac, peer, ruid, &radio, UWM_TS_M1_VALID, 0);
        evidence = UWM_TS_L_M1;
    }
    else if (strcmp(target, "topo_resp") == 0)
    {
        if (!uwm_ts_wait_line(&ctx.c, UWM_TS_L_TOPO_Q, 30000))
            TEST_VERDICT("trace.target-not-reached: the controller sent no "
                         "Topology Query after the M2");
        uwm_ts_topo_resp(&base, ctx.al_mac, peer, ruid, UWM_TS_SSID,
                         UWM_TS_TOPO_VALID, 0);
        evidence = UWM_TS_L_TOPO;
    }
    else if (strcmp(target, "ap_cap") == 0)
    {
        uwm_ts_ap_cap_rpt(&base, ctx.al_mac, peer, ruid, UWM_TS_APCAP_VALID,
                          0);
        evidence = UWM_TS_L_APCAP;
    }
    else if (strcmp(target, "opch") == 0)
    {
        uwm_ts_report(&base, ctx.al_mac, peer, ruid, UWM_TS_RPT_OPCH_VALID,
                      0);
        evidence = UWM_TS_L_OPCH;
    }
    else
    {
        TEST_FAIL("unknown target '%s'", target);
    }
    if (base.n != 1)
        TEST_FAIL("the valid %s does not fit one frame", target);
    /* The lines of the onboarding are not the evidence of the mutants. */
    uwm_ts_seen_read(&ctx.c, evidence, 0, &seen);

    TEST_STEP("Send %u mutants of the %s, seed %u", count, target, seed);
    for (i = 0; i < count; i += BATCH)
    {
        unsigned int j;

        uwm_ts_frames_free(&fr);
        fr = (uwm_ts_frames)UWM_TS_FRAMES_INIT;
        te_string_reset(&what);
        for (j = i; j < i + BATCH && j < count; j++)
        {
            te_string_append(&what, "%u: ", j);
            uwm_ts_mutate(&base, &fr, &rng, ctx.mid++, &what);
            te_string_append(&what, "\n");
        }
        CHECK_RC(uwm_ts_send(&ctx, &fr, 20000));
        te_motivated_msleep(300, "let the controller take the batch");
        uwm_ts_seen_read(&ctx.c, evidence, 0, &seen);
        taken += seen.n;
        if (!uwm_ts_proc_alive(&ctx.c))
        {
            TEST_ARTIFACT("seed %u, mutants %u to %u of the %s:\n%s", seed,
                          i, j - 1, target, what.ptr);
            uwm_ts_ctrl_outcome(&ctx, 5000, &out);
            uwm_ts_outcome_log(&out);
            if (out.san)
            {
                uwm_ts_outcome_top_frame(&out, func, sizeof(func));
                TEST_VERDICT("AddressSanitizer %s in %s on a mutant of the "
                             "%s", out.san_kind, func, target);
            }
            TEST_VERDICT("the controller ended with status %d on a mutant "
                         "of the %s", out.exit_code, target);
        }
    }
    RING("The controller logged %u of %u mutants of the %s", taken, count,
         target);
    uwm_ts_chart("uwm-fuzz", "mutants_taken", "Mutants the controller took",
                 taken);
    if (taken == 0)
        TEST_VERDICT("trace.target-not-reached: the controller logged none "
                     "of the mutants");

    TEST_STEP("Check the controller");
    if (!uwm_ts_serves(&ctx, 15000))
        TEST_VERDICT("the controller sends no M2 for a valid M1 after the "
                     "mutants");
    uwm_ts_ctrl_outcome(&ctx, 0, &out);
    if (out.san)
        TEST_VERDICT("AddressSanitizer %s after the mutants", out.san_kind);
    TEST_SUCCESS;

cleanup:
    te_string_free(&what);
    uwm_ts_frames_free(&base);
    uwm_ts_frames_free(&fr);
    uwm_ts_outcome_free(&out);
    uwm_ts_ctx_fini(&ctx);
    TEST_END;
}
