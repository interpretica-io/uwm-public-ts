/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief AP-Autoconfiguration Search: which fields make a data model
 *
 * An agent starts onboarding with a Search to the 1905 multicast
 * address. The controller reads its AL MAC Address and Autoconfig Freq
 * Band TLVs and makes a data model for the peer (find_em_for_msg_type()
 * in em_ctrl.cpp). A Search with both must make one; a Search without
 * either, or with a reserved band value (EasyMesh: 0x03..0xFF), must make
 * none. In every case the controller must stay up and still onboard a
 * valid peer.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "autoconf/search_fields"

#include "te_config.h"
#include <string.h>
#include "te_sleep.h"
#include "tapi_test.h"
#include "uwm_ts.h"

typedef struct search_case {
    const char *name;
    bool        makes_dm;
    void      (*apply)(uwm_ts_search_opt *opt);
} search_case;

static void band5(uwm_ts_search_opt *o) { o->band = 1; }
static void band6(uwm_ts_search_opt *o) { o->band = 2; }
static void band_bad(uwm_ts_search_opt *o) { o->band = 7; }
static void no_band(uwm_ts_search_opt *o) { o->band = -1; }
static void no_al_mac(uwm_ts_search_opt *o) { o->al_mac = false; }
static void no_services(uwm_ts_search_opt *o) { o->services = false; }
static void no_profile(uwm_ts_search_opt *o) { o->profile = false; }
static void valid(uwm_ts_search_opt *o) { UNUSED(o); }

static const search_case cases[] = {
    { "valid", true, valid },
    { "band5", true, band5 },
    { "band6", true, band6 },
    { "no_services", true, no_services },
    { "no_profile", true, no_profile },
    { "band_bad", false, band_bad },
    { "no_band", false, no_band },
    { "no_al_mac", false, no_al_mac },
};

int
main(int argc, char **argv)
{
    const char        *scase;
    const search_case *c = NULL;
    uwm_ts_ctx         ctx = { .factory = NULL };
    uwm_ts_search_opt  opt = UWM_TS_SEARCH_DEFAULT;
    uwm_ts_outcome     out;
    uint8_t            peer[6];
    bool               made;
    size_t             i;

    TEST_START;
    TEST_GET_STRING_PARAM(scase);
    memset(&out, 0, sizeof(out));
    for (i = 0; i < TE_ARRAY_LEN(cases); i++)
    {
        if (strcmp(cases[i].name, scase) == 0)
            c = &cases[i];
    }
    if (c == NULL)
        TEST_FAIL("unknown case '%s'", scase);
    c->apply(&opt);

    CHECK_RC(uwm_ts_ctx_init(&ctx, "vuln", "asan", "vuln"));
    if (uwm_ts_dut_start(&ctx) != 0)
        TEST_VERDICT("the controller did not register with the AL SAP");

    TEST_STEP("Send a Search with the case '%s'", scase);
    uwm_ts_new_peer(&ctx, peer);
    CHECK_RC(uwm_ts_hello(&ctx, peer, &opt));
    made = uwm_ts_wait_line(&ctx.c, UWM_TS_L_DM_NEW, 5000);
    TEST_ARTIFACT("the controller %s a data model for the peer",
                  made ? "made" : "did not make");
    if (c->makes_dm && !made)
        TEST_VERDICT("the controller made no data model for a Search with "
                     "an AL MAC and a valid band");
    if (!c->makes_dm && made)
        TEST_VERDICT("the controller made a data model for a Search "
                     "without an AL MAC or a valid band");

    TEST_STEP("Check that the controller still onboards a valid peer");
    if (!uwm_ts_serves(&ctx, 15000))
    {
        uwm_ts_ctrl_outcome(&ctx, 5000, &out);
        uwm_ts_outcome_log(&out);
        TEST_VERDICT("the controller builds no M2 for a valid M1 after the "
                     "Search");
    }
    uwm_ts_ctrl_outcome(&ctx, 0, &out);
    if (out.san)
        TEST_VERDICT("AddressSanitizer %s after the Search", out.san_kind);
    TEST_SUCCESS;

cleanup:
    uwm_ts_outcome_free(&out);
    uwm_ts_ctx_fini(&ctx);
    TEST_END;
}
