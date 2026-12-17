/** @file
 * @brief uwm-ts: client side of the suite's agent RPC
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_LGR_USER "UWM TS RPC"

#include "te_config.h"
#include <stdlib.h>
#include <string.h>
#include "te_defs.h"
#include "te_errno.h"
#include "te_str.h"
#include "logger_api.h"
#include "tapi_rpc_internal.h"
#include "tarpc.h"
#include "uwm_ts.h"

/* A frame and its gap take far less than this; the margin is for the RPC
 * itself. */
#define RPC_BASE_MS     10000

te_errno
rpc_uwm_l2_send(rcf_rpc_server *rpcs, const char *ifname,
                const uwm_ts_frames *fr, unsigned int gap_us,
                unsigned int *sent, int *err)
{
    tarpc_uwm_l2_send_in  in;
    tarpc_uwm_l2_send_out out;

    memset(&in, 0, sizeof(in));
    memset(&out, 0, sizeof(out));
    in.ifname = (char *)ifname;
    in.data.data_val = fr->data.ptr;
    in.data.data_len = fr->data.len;
    in.lens.lens_val = (tarpc_uint *)fr->lens;
    in.lens.lens_len = fr->n;
    in.gap_us = gap_us;

    rpcs->timeout = RPC_BASE_MS + (fr->n * (gap_us + 100)) / 1000;
    rcf_rpc_call(rpcs, "uwm_l2_send", &in, &out);
    CHECK_RETVAL_VAR_ERR_COND(uwm_l2_send, out.retval, false,
                              TE_RC(TE_TAPI, TE_ECORRUPTED), false);
    TAPI_RPC_LOG(rpcs, uwm_l2_send, "%s, %zu frames, %zu bytes, gap %u us",
                 "%r sent=%u err=%d", ifname, fr->n, fr->data.len, gap_us,
                 out.retval, out.sent, out.err);
    *sent = out.sent;
    *err = out.err;
    RETVAL_TE_ERRNO(uwm_l2_send, out.retval);
}

te_errno
rpc_uwm_proc_owners(rcf_rpc_server *rpcs, bool *no_proc,
                    uwm_ts_proc_owner **procs, size_t *n)
{
    tarpc_uwm_proc_owners_in  in;
    tarpc_uwm_proc_owners_out out;
    uwm_ts_proc_owner        *res = NULL;
    size_t                    i;

    memset(&in, 0, sizeof(in));
    memset(&out, 0, sizeof(out));

    rcf_rpc_call(rpcs, "uwm_proc_owners", &in, &out);
    CHECK_RETVAL_VAR_ERR_COND(uwm_proc_owners, out.retval, false,
                              TE_RC(TE_TAPI, TE_ECORRUPTED), false);
    TAPI_RPC_LOG(rpcs, uwm_proc_owners, "", "%r no_proc=%d n=%u",
                 out.retval, out.no_proc, out.procs.procs_len);

    *no_proc = out.no_proc;
    *n = 0;
    if (out.procs.procs_len > 0)
    {
        res = calloc(out.procs.procs_len, sizeof(*res));
        if (res == NULL)
            return TE_RC(TE_TAPI, TE_ENOMEM);
        for (i = 0; i < out.procs.procs_len; i++)
        {
            const tarpc_uwm_proc_entry *e = &out.procs.procs_val[i];

            res[i].pid = e->pid;
            res[i].ruid = e->ruid;
            res[i].euid = e->euid;
            res[i].suid = e->suid;
            res[i].fsuid = e->fsuid;
            te_strlcpy(res[i].name, e->name != NULL ? e->name : "",
                       sizeof(res[i].name));
        }
        *n = out.procs.procs_len;
    }
    *procs = res;
    RETVAL_TE_ERRNO(uwm_proc_owners, out.retval);
}
