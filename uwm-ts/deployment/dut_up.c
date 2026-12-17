/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief Deployment: the DUT comes up as RDK-B runs it
 *
 * A fresh container on the DUT network with the seed state, ieee1905 on
 * its AL interface first, then the controller built with AL_SAP: the
 * controller connects to the SAP sockets of ieee1905. The controller must
 * register with the AL SAP, and both processes must still run with no
 * sanitizer report a few seconds later.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "deployment/dut_up"

#include "te_config.h"
#include <string.h>
#include "te_sleep.h"
#include "tapi_test.h"
#include "uwm_ts.h"

int
main(int argc, char **argv)
{
    const char     *ctrl;
    const char     *san;
    const char     *daemon;
    uwm_ts_ctx      ctx = { .factory = NULL };
    uwm_ts_outcome  out;

    TEST_START;
    TEST_GET_STRING_PARAM(ctrl);
    TEST_GET_STRING_PARAM(san);
    TEST_GET_STRING_PARAM(daemon);
    memset(&out, 0, sizeof(out));

    CHECK_RC(uwm_ts_ctx_init(&ctx, ctrl, san, daemon));

    TEST_STEP("Start ieee1905 and the controller in a fresh container");
    if (uwm_ts_dut_start(&ctx) != 0)
        TEST_VERDICT("the controller did not register with the AL SAP");

    TEST_STEP("Check that both processes still run");
    te_motivated_msleep(3000, "let a start-up failure show");
    if (!uwm_ts_proc_alive(&ctx.d))
        TEST_VERDICT("ieee1905 stopped after the start");
    uwm_ts_ctrl_outcome(&ctx, 0, &out);
    if (!out.running)
    {
        uwm_ts_outcome_log(&out);
        TEST_VERDICT("the controller stopped after the start");
    }
    if (out.san)
        TEST_VERDICT("AddressSanitizer report at start: %s", out.san_kind);
    TEST_SUCCESS;

cleanup:
    uwm_ts_outcome_free(&out);
    uwm_ts_ctx_fini(&ctx);
    TEST_END;
}
