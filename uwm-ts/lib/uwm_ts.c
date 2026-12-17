/** @file
 * @brief uwm-ts: context, the DUT container and its processes
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_LGR_USER "UWM TS"

#include "te_config.h"
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "te_defs.h"
#include "te_str.h"
#include "te_string.h"
#include "te_sleep.h"
#include "te_mi_log.h"
#include "logger_api.h"
#include "rcf_api.h"
#include "tapi_test_log.h"
#include "tapi_job_factory_rpc.h"
#include "uwm_ts.h"

/* Pulling nothing: the image is built in the lab (harness/build-lab.sh). */
#define RUN_TIMEOUT_MS      60000
#define CMD_TIMEOUT_MS      30000
/* ieee1905 prints its AL MAC at once; the controller loads its DB and
 * registers with the SAP in a few seconds (ASan builds are slower). */
#define DAEMON_UP_MS        15000
#define CTRL_UP_MS          45000
#define POLL_MS             200

/* Sanitizer settings of the controller: report and exit, no leak report
 * at exit (the container is removed under it). */
static const char *san_env =
    "ASAN_OPTIONS=detect_leaks=0:abort_on_error=0:handle_segv=1:"
    "print_cmdline=1";

static const char *ctrl_re[UWM_TS_L_NUM] = {
    [UWM_TS_L_READY] = "AL SAP registration successful",
    [UWM_TS_L_SAN] = "ERROR: AddressSanitizer: ([A-Za-z-]+)",
    [UWM_TS_L_FRAME] = "#[0-9]+ 0x[0-9a-f]+ in ([A-Za-z_][A-Za-z_0-9:]*)",
    [UWM_TS_L_WHAT] = "what\\(\\): +(.*)",
    [UWM_TS_L_OOR] = "Fragment out of order",
    [UWM_TS_L_DROP] = "Dropping packet",
    [UWM_TS_L_REJECT] = "(exceeds remaining payload|Invalid length [0-9]+ "
                        "for WSC attribute|Incomplete WSC attribute header|"
                        "Invalid AP Radio Basic Capabilities TLV)",
    [UWM_TS_L_M1] = "Received autoconfig wsc m1 msg",
    [UWM_TS_L_AKM] = "Recieved AKMs",
    [UWM_TS_L_BSS] = "BSS ([0-9]+), Set",
    [UWM_TS_L_M2] = "autoconfig wsc m2 send, len",
    [UWM_TS_L_M2_FAIL] = "(Keys computation failed|m2 msg failed validation|"
                         "wsc m2 send failed)",
    [UWM_TS_L_TOPO_Q] = "Topology Query \\(([0-9]+)\\) Sent",
    [UWM_TS_L_TOPO] = "(Topology response handled successfully|"
                      "em_msg_type_topo_resp handle failed|"
                      "Topology Response ignored|"
                      "topology response msg validation failed|"
                      "Operational BSS handling failed|SSID mismatch)",
    [UWM_TS_L_STATE] = "state: (em_state_ctrl_[a-z_0-9]+)",
    [UWM_TS_L_APCAP] = "(AP Capability report message rcvd|"
                       "em_msg_type_ap_cap_rprt handle (success|failed)|"
                       "invalid num_role)",
    [UWM_TS_L_WIFI6] = "Received wifi6 cap for radio: [0-9a-f:]+ and "
                       "num_role:([0-9]+)",
    [UWM_TS_L_TRUNC_CH] = "Truncating channel count ([0-9]+)",
    [UWM_TS_L_NOTIF] = "(Topology Notification received|"
                       "Invalid topology notification, dropping|"
                       "Could not find bss id in msg:0x0001)",
    [UWM_TS_L_NOTIF_DONE] = "(Could not find device al mac address|"
                            "Topology change notification from agent|"
                            "topo notification disassoc|"
                            "Topology Query \\([0-9]+\\) Sent)",
    [UWM_TS_L_CCAP] = "(Client Capability Report msg validation failed|"
                      "Could not find client info|result code: failure|"
                      "Could not find client cap report|"
                      "Could not find bss id in msg:0x800a)",
    [UWM_TS_L_CCAP_DONE] = "Client cap: (unresolved BSSID|skipping MLD STA|"
                           "unresolved current link)",
    [UWM_TS_L_CCAP_CLAMP] = "client cap report frame_body_len ([0-9]+) "
                            "exceeds max",
    [UWM_TS_L_SEARCH] = "Received autoconfig search from agent",
    [UWM_TS_L_DM_NEW] = "Creating data model for mac",
    [UWM_TS_L_DM_FOUND] = "Found existing data model for mac",
    [UWM_TS_L_RADIO_LIMIT] = "maximum radios limit reached",
    [UWM_TS_L_RADIO_CAP] = "(Radio does not exist|Invalid AP Radio Basic "
                           "Capabilities)",
    [UWM_TS_L_CHPREF] = "(Op class count [0-9]+ exceeds|Channel count "
                        "[0-9]+ exceeds|Channel Preference (header|entry) "
                        "exceeds|Operating class header exceeds)",
    [UWM_TS_L_OPCH] = "(Operating channel report recv|Could not find "
                      "radio)",
};

static const char *daemon_re[UWM_TS_L_NUM] = {
    [UWM_TS_L_READY] = "AL MAC address",
    [UWM_TS_L_SAP_SEND] = "Sending the serviceAccessPointDataIndication",
    [UWM_TS_L_PANIC] = "panicked at",
    [UWM_TS_L_D_DISCARD] = "(Missing [A-Za-z]+ TLV\\. Discarding|"
                           "failed to parse TLV kind=[A-Za-z]+|"
                           "Failed to parse CMDU)",
};

static te_errno
role_agent(const char *role, char *ta, size_t size)
{
    char        var[64];
    char        list[1024] = "";
    size_t      len = sizeof(list);
    const char *name;
    const char *p;
    te_errno    rc;

    TE_SPRINTF(var, "TE_UWM_TA_%s", role);
    name = getenv(var);
    if (name == NULL || *name == '\0')
    {
        ERROR("Role %s has no agent: %s is not set (conf/env.*)", role, var);
        return TE_RC(TE_TAPI, TE_ENOENT);
    }
    rc = rcf_get_ta_list(list, &len);
    if (rc != 0)
        return rc;
    for (p = list; p < list + len && *p != '\0'; p += strlen(p) + 1)
    {
        if (strcmp(p, name) == 0)
        {
            te_strlcpy(ta, name, size);
            return 0;
        }
    }
    ERROR("Role %s: agent %s is not running", role, name);
    return TE_RC(TE_TAPI, TE_ENOENT);
}

static const char *
env_or(const char *var, const char *dflt)
{
    const char *v = getenv(var);

    return v != NULL && *v != '\0' ? v : dflt;
}

static bool
one_of(const char *v, const char *a, const char *b)
{
    return strcmp(v, a) == 0 || strcmp(v, b) == 0;
}

te_errno
uwm_ts_ctx_init(uwm_ts_ctx *ctx, const char *ctrl, const char *san,
                const char *daemon)
{
    static const uint8_t al[6] = UWM_TS_AL_MAC;
    te_errno             rc;

    memset(ctx, 0, sizeof(*ctx));
    if (!one_of(ctrl, "vuln", "fixed") || !one_of(san, "asan", "plain") ||
        !one_of(daemon, "vuln", "fixed"))
    {
        ERROR("unknown build: ctrl '%s' san '%s' daemon '%s'", ctrl, san,
              daemon);
        return TE_RC(TE_TAPI, TE_EINVAL);
    }
    te_strlcpy(ctx->ctrl, ctrl, sizeof(ctx->ctrl));
    te_strlcpy(ctx->san, san, sizeof(ctx->san));
    te_strlcpy(ctx->daemon, daemon, sizeof(ctx->daemon));
    te_snprintf(ctx->root, sizeof(ctx->root), "%s",
                env_or("UWM_TS_BUILD", "/var/tmp/uwm-ts-build"));
    te_strlcpy(ctx->image, env_or("UWM_TS_IMAGE", "aob-uwm:24.04"),
               sizeof(ctx->image));
    te_strlcpy(ctx->link, env_or("UWM_TS_LINK", UWM_TS_BRIDGE),
               sizeof(ctx->link));
    memcpy(ctx->al_mac, al, sizeof(al));
    ctx->next_peer = 0x10;
    ctx->mid = 0x1000;

    rc = role_agent("IUT", ctx->iut_ta, sizeof(ctx->iut_ta));
    if (rc == 0)
        rc = role_agent("ATT", ctx->att_ta, sizeof(ctx->att_ta));
    if (rc != 0)
        return rc;

    rc = rcf_rpc_server_get(ctx->iut_ta, "pco_iut", NULL,
                            RCF_RPC_SERVER_GET_REUSE, &ctx->iut);
    if (rc == 0)
        rc = rcf_rpc_server_get(ctx->att_ta, "pco_att", NULL,
                                RCF_RPC_SERVER_GET_REUSE, &ctx->att);
    if (rc == 0)
        rc = tapi_job_factory_rpc_create(ctx->iut, &ctx->factory);
    if (rc != 0)
    {
        ERROR("cannot set up the agents: %r", rc);
        return rc;
    }
    RING("uwm-ts: ctrl=%s san=%s daemon=%s build=%s image=%s iut=%s att=%s "
         "link=%s", ctrl, san, daemon, ctx->root, ctx->image, ctx->iut_ta,
         ctx->att_ta, ctx->link);
    return 0;
}

void
uwm_ts_path(const uwm_ts_ctx *ctx, const char *rel, char *buf, size_t size)
{
    te_snprintf(buf, size, "%s/%s", ctx->root, rel);
}

static void
proc_stop(uwm_ts_proc *proc)
{
    if (proc->job.job == NULL)
        return;
    (void)tapi_container_job_destroy(&proc->job, 1000);
    memset(proc, 0, sizeof(*proc));
}

void
uwm_ts_ctx_fini(uwm_ts_ctx *ctx)
{
    proc_stop(&ctx->c);
    proc_stop(&ctx->d);
    if (ctx->dut != NULL)
    {
        (void)tapi_container_remove(ctx->dut, CMD_TIMEOUT_MS);
        ctx->dut = NULL;
    }
    if (ctx->factory != NULL)
    {
        tapi_job_factory_destroy(ctx->factory);
        ctx->factory = NULL;
    }
}

/*
 * Run the docker CLI with an argv array and return its exit status. Only
 * for what tsf-container does not wrap: the network of the DUT and a DUT
 * container left by an aborted run (decision D-5). Nothing it prints is
 * parsed.
 */
static te_errno
docker_cli(uwm_ts_ctx *ctx, const char **argv, int *exit_code)
{
    tapi_job_t        *job = NULL;
    tapi_job_channel_t *out = NULL;
    tapi_job_channel_t *err = NULL;
    tapi_job_status_t  st;
    te_errno           rc;

    rc = tapi_job_simple_create(ctx->factory, &(tapi_job_simple_desc_t){
            .program = "docker",
            .argv = argv,
            .job_loc = &job,
            .stdout_loc = &out,
            .stderr_loc = &err,
            .filters = TAPI_JOB_SIMPLE_FILTERS(
                {.use_stdout = true, .use_stderr = true,
                 .filter_name = "docker", .readable = false,
                 .log_level = TE_LL_RING, .re = ".+", .extract = 0}),
        });
    if (rc == 0)
        rc = tapi_job_start(job);
    if (rc == 0)
        rc = tapi_job_wait(job, CMD_TIMEOUT_MS, &st);
    if (rc == 0)
        *exit_code = st.type == TAPI_JOB_STATUS_EXITED ? st.value : -1;
    if (job != NULL)
        tapi_job_destroy(job, 1000);
    return rc;
}

te_errno
uwm_ts_net_ensure(uwm_ts_ctx *ctx)
{
    const char *inspect[] = { "docker", "network", "inspect", UWM_TS_NET,
                              NULL };
    const char *create[] = { "docker", "network", "create", "--internal",
                             "-o", "com.docker.network.bridge.name="
                             UWM_TS_BRIDGE, UWM_TS_NET, NULL };
    int         code = -1;
    te_errno    rc;

    rc = docker_cli(ctx, inspect, &code);
    if (rc != 0 || code == 0)
        return rc;
    rc = docker_cli(ctx, create, &code);
    if (rc == 0 && code != 0)
    {
        ERROR("docker network create %s exited with %d", UWM_TS_NET, code);
        rc = TE_RC(TE_TAPI, TE_EFAIL);
    }
    return rc;
}

te_errno
uwm_ts_net_remove(uwm_ts_ctx *ctx)
{
    const char *rm[] = { "docker", "network", "rm", UWM_TS_NET, NULL };
    int         code = -1;

    return docker_cli(ctx, rm, &code);
}

static te_errno
proc_start(uwm_ts_ctx *ctx, uwm_ts_proc *proc, const char *name,
           const char **argv, size_t argc, const char **re)
{
    unsigned int i;
    te_errno     rc;

    te_strlcpy(proc->name, name, sizeof(proc->name));
    proc->job = (tapi_container_job)TAPI_CONTAINER_JOB_INIT;
    rc = tapi_container_job_exec(ctx->dut, argv, argc, &proc->job);
    for (i = 0; rc == 0 && i < UWM_TS_L_NUM; i++)
    {
        if (re[i] == NULL)
            continue;
        /* every pattern with a group extracts its first group */
        rc = tapi_container_job_filter(&proc->job, true, re[i],
                                       strstr(re[i], "(") != NULL ? 1 : 0,
                                       &proc->line[i]);
    }
    if (rc == 0)
        rc = tapi_container_job_start(&proc->job);
    if (rc != 0)
        ERROR("cannot start %s in the DUT: %r", name, rc);
    return rc;
}

te_errno
uwm_ts_dut_start(uwm_ts_ctx *ctx)
{
    tapi_container_opt opt = tapi_container_default_opt;
    const char        *rm_old[] = { "docker", "rm", "-f", UWM_TS_DUT, NULL };
    char               mount[300];
    char               src[300];
    char               daemon[64];
    char               ctrl[64];
    const char        *cmd[] = { "sleep", "infinity" };
    const char        *env[] = { san_env };
    const char        *mounts[] = { mount };
    const char        *caps[] = { "NET_ADMIN", "NET_RAW" };
    const char        *extra[] = { "--mac-address", "02:01:02:01:00:01",
                                   "-w", "/uwm-ts/bin" };
    const char        *dargv[] = { daemon, "-i", "eth0",
                                   "--sap-data-path",
                                   "/tmp/al_em_ctrl_data_socket",
                                   "--sap-control-path",
                                   "/tmp/al_em_ctrl_control_socket",
                                   "-f", "info,ieee1905::cmdu_handler=debug" };
    const char        *cargv[] = { ctrl };
    int                code = -1;
    te_errno           rc;

    /* a DUT container left by an aborted run */
    rc = docker_cli(ctx, rm_old, &code);
    if (rc != 0)
        return rc;

    te_snprintf(mount, sizeof(mount), "%s:/uwm-ts:ro", ctx->root);
    opt.image = ctx->image;
    opt.name = UWM_TS_DUT;
    opt.network = UWM_TS_NET;
    opt.command = cmd;
    opt.n_command = TE_ARRAY_LEN(cmd);
    opt.env = env;
    opt.n_env = TE_ARRAY_LEN(env);
    opt.mounts = mounts;
    opt.n_mounts = TE_ARRAY_LEN(mounts);
    opt.caps_add = caps;
    opt.n_caps_add = TE_ARRAY_LEN(caps);
    opt.extra_args = extra;
    opt.n_extra_args = TE_ARRAY_LEN(extra);
    rc = tapi_container_run(ctx->factory, &opt, RUN_TIMEOUT_MS, &ctx->dut);
    if (rc != 0)
    {
        ERROR("cannot run the DUT container from %s: %r", ctx->image, rc);
        return rc;
    }

    /* certificates and Reset.json of the controller, and a fresh DB */
    uwm_ts_path(ctx, "rootfs/nvram", src, sizeof(src));
    rc = tapi_container_copy_in(ctx->dut, src, "/nvram", CMD_TIMEOUT_MS);
    if (rc == 0)
    {
        uwm_ts_path(ctx, "rootfs/db", src, sizeof(src));
        rc = tapi_container_copy_in(ctx->dut, src,
                                    "/var/lib/unified-wifi-mesh",
                                    CMD_TIMEOUT_MS);
    }
    if (rc != 0)
    {
        ERROR("cannot copy the DUT state into the container: %r", rc);
        return rc;
    }

    te_snprintf(daemon, sizeof(daemon), "/uwm-ts/bin/ieee1905.%s",
                ctx->daemon);
    rc = proc_start(ctx, &ctx->d, "ieee1905", dargv, TE_ARRAY_LEN(dargv),
                    daemon_re);
    if (rc != 0)
        return rc;
    if (!uwm_ts_wait_line(&ctx->d, UWM_TS_L_READY, DAEMON_UP_MS))
    {
        ERROR("ieee1905 did not come up");
        return TE_RC(TE_TAPI, TE_ETIMEDOUT);
    }
    te_motivated_msleep(1000, "let ieee1905 open the SAP sockets");

    te_snprintf(ctrl, sizeof(ctrl), "/uwm-ts/bin/onewifi_em_ctrl.%s%s",
                ctx->ctrl, strcmp(ctx->san, "asan") == 0 ? ".asan" : "");
    rc = proc_start(ctx, &ctx->c, "onewifi_em_ctrl", cargv,
                    TE_ARRAY_LEN(cargv), ctrl_re);
    if (rc != 0)
        return rc;
    if (!uwm_ts_wait_line(&ctx->c, UWM_TS_L_READY, CTRL_UP_MS))
    {
        ERROR("the controller did not register with the AL SAP");
        return TE_RC(TE_TAPI, TE_ETIMEDOUT);
    }
    /* the controller loads its DB and starts its threads after the
     * registration */
    te_motivated_msleep(3000, "let the controller finish starting");
    RING("DUT up: ieee1905.%s, %s", ctx->daemon, ctrl);
    return 0;
}

bool
uwm_ts_proc_alive(uwm_ts_proc *proc)
{
    return proc->job.job != NULL && tapi_job_is_running(proc->job.job);
}

static void
seen_add(uwm_ts_seen *seen, const char *text)
{
    char *end = NULL;
    long  v;

    if (seen->n == 0)
        te_strlcpy(seen->first, text, sizeof(seen->first));
    seen->n++;
    v = strtol(text, &end, 10);
    if (end != text && v > seen->max)
        seen->max = v;
}

void
uwm_ts_seen_read(uwm_ts_proc *proc, uwm_ts_line line, int timeout_ms,
                 uwm_ts_seen *seen)
{
    tapi_job_buffer_t buf = TAPI_JOB_BUFFER_INIT;

    memset(seen, 0, sizeof(*seen));
    seen->max = -1;
    if (proc->job.job == NULL || proc->line[line] == NULL)
        return;
    while (tapi_job_receive(TAPI_JOB_CHANNEL_SET(proc->line[line]),
                            timeout_ms, &buf) == 0)
    {
        if (buf.data.len > 0)
            seen_add(seen, buf.data.ptr);
        te_string_reset(&buf.data);
        timeout_ms = 100;
    }
    te_string_free(&buf.data);
}

bool
uwm_ts_wait_line(uwm_ts_proc *proc, uwm_ts_line line, int timeout_ms)
{
    tapi_job_buffer_t buf = TAPI_JOB_BUFFER_INIT;
    int               waited;
    bool              got = false;

    if (proc->job.job == NULL || proc->line[line] == NULL)
        return false;
    for (waited = 0; waited < timeout_ms && !got; waited += POLL_MS)
    {
        if (tapi_job_receive(TAPI_JOB_CHANNEL_SET(proc->line[line]), POLL_MS,
                             &buf) == 0)
            got = true;
        else if (!tapi_job_is_running(proc->job.job))
            break;
        te_string_reset(&buf.data);
    }
    te_string_free(&buf.data);
    return got;
}

void
uwm_ts_ctrl_outcome(uwm_ts_ctx *ctx, int timeout_ms, uwm_ts_outcome *out)
{
    tapi_job_status_t st;
    uwm_ts_seen       seen;
    tapi_job_buffer_t buf = TAPI_JOB_BUFFER_INIT;

    memset(out, 0, sizeof(*out));
    out->frames = (te_string)TE_STRING_INIT;
    out->exit_code = -1;
    if (ctx->c.job.job == NULL)
        return;

    if (timeout_ms > 0)
        (void)tapi_job_wait(ctx->c.job.job, timeout_ms, &st);
    out->running = tapi_job_is_running(ctx->c.job.job);
    if (!out->running &&
        tapi_job_wait(ctx->c.job.job, 0, &st) == 0 &&
        st.type == TAPI_JOB_STATUS_EXITED)
        out->exit_code = st.value;

    uwm_ts_seen_read(&ctx->c, UWM_TS_L_SAN, 500, &seen);
    if (seen.n > 0)
    {
        out->san = true;
        te_strlcpy(out->san_kind, seen.first, sizeof(out->san_kind));
    }
    uwm_ts_seen_read(&ctx->c, UWM_TS_L_WHAT, 200, &seen);
    if (seen.n > 0)
        te_strlcpy(out->what, seen.first, sizeof(out->what));
    while (ctx->c.line[UWM_TS_L_FRAME] != NULL &&
           tapi_job_receive(TAPI_JOB_CHANNEL_SET(ctx->c.line[UWM_TS_L_FRAME]),
                            200, &buf) == 0)
    {
        if (buf.data.len > 0)
            te_string_append(&out->frames, "%s\n", buf.data.ptr);
        te_string_reset(&buf.data);
    }
    te_string_free(&buf.data);
    RING("controller: running=%d exit=%d san=%s what='%s' frames:\n%s",
         out->running, out->exit_code, out->san ? out->san_kind : "-",
         out->what, te_string_value(&out->frames));
}

bool
uwm_ts_outcome_has_frame(const uwm_ts_outcome *out, const char *func)
{
    const char *p = out->frames.ptr;
    size_t      len = strlen(func);

    while (p != NULL && *p != '\0')
    {
        const char *eol = strchr(p, '\n');
        size_t      l = eol != NULL ? (size_t)(eol - p) : strlen(p);

        /* "em_configuration_t::handle_wsc_m1" ends with "handle_wsc_m1" */
        if (l >= len && strncmp(p + l - len, func, len) == 0 &&
            (l == len || p[l - len - 1] == ':'))
            return true;
        p = eol != NULL ? eol + 1 : NULL;
    }
    return false;
}

void
uwm_ts_outcome_top_frame(const uwm_ts_outcome *out, char *buf, size_t size)
{
    /* Frames of libc, the sanitizer runtime and the C++ library. */
    static const char *skip[] = { "mem", "str", "__", "operator", "std::",
                                  "malloc", "free", NULL };
    const char *p = out->frames.ptr;

    snprintf(buf, size, "the controller");
    while (p != NULL && *p != '\0')
    {
        const char   *eol = strchr(p, '\n');
        size_t        l = eol != NULL ? (size_t)(eol - p) : strlen(p);
        unsigned int  i;

        for (i = 0; skip[i] != NULL; i++)
        {
            if (strncmp(p, skip[i], strlen(skip[i])) == 0)
                break;
        }
        if (skip[i] == NULL && l > 0)
        {
            snprintf(buf, size, "%.*s", (int)l, p);
            return;
        }
        p = eol != NULL ? eol + 1 : NULL;
    }
}

void
uwm_ts_outcome_free(uwm_ts_outcome *out)
{
    /* A test zeroes the outcome first: the string may never have been set. */
    if (out->frames.ptr != NULL)
        te_string_free(&out->frames);
}

void
uwm_ts_outcome_log(const uwm_ts_outcome *out)
{
    if (out->running)
        return;
    TEST_ARTIFACT("controller ended: exit status %d%s%s%s%s",
                  out->exit_code,
                  out->san ? ", AddressSanitizer " : "",
                  out->san ? out->san_kind : "",
                  out->what[0] != '\0' ? ", uncaught exception: " : "",
                  out->what);
    if (out->frames.len > 0)
        TEST_ARTIFACT("sanitizer stack (function names):\n%s",
                      te_string_value(&out->frames));
}

void
uwm_ts_new_peer(uwm_ts_ctx *ctx, uint8_t mac[6])
{
    mac[0] = 0x02;
    mac[1] = 0xaa;
    mac[2] = 0xbb;
    mac[3] = 0xcc;
    mac[4] = 0x00;
    mac[5] = (uint8_t)ctx->next_peer++;
}

te_errno
uwm_ts_send(uwm_ts_ctx *ctx, const uwm_ts_frames *fr, unsigned int gap_us)
{
    unsigned int sent = 0;
    int          err = 0;
    te_errno     rc;

    rc = rpc_uwm_l2_send(ctx->att, ctx->link, fr, gap_us, &sent, &err);
    if (rc == 0 && sent != fr->n)
    {
        ERROR("%u of %zu frames sent on %s, errno %d", sent, fr->n,
              ctx->link, err);
        rc = TE_RC(TE_TAPI, TE_EIO);
    }
    return rc;
}

te_errno
uwm_ts_hello(uwm_ts_ctx *ctx, const uint8_t peer[6],
             const uwm_ts_search_opt *opt)
{
    uwm_ts_search_opt dflt = UWM_TS_SEARCH_DEFAULT;
    uwm_ts_frames     fr = UWM_TS_FRAMES_INIT;
    te_errno          rc;

    uwm_ts_topo_disc(&fr, peer, ctx->mid++);
    rc = uwm_ts_send(ctx, &fr, 0);
    uwm_ts_frames_free(&fr);
    if (rc != 0)
        return rc;
    te_motivated_msleep(300, "let ieee1905 learn the peer");

    uwm_ts_search_ex(&fr, peer, ctx->mid++, opt != NULL ? opt : &dflt);
    rc = uwm_ts_send(ctx, &fr, 0);
    uwm_ts_frames_free(&fr);
    if (rc == 0)
        te_motivated_msleep(1000, "let the controller make a data model "
                            "for the peer");
    return rc;
}

te_errno
uwm_ts_send_m1(uwm_ts_ctx *ctx, const uint8_t peer[6],
               unsigned int radio_idx, const uwm_ts_radio *radio,
               uwm_ts_m1_case mcase)
{
    uwm_ts_frames fr = UWM_TS_FRAMES_INIT;
    uint8_t       ruid[6];
    te_errno      rc;

    memcpy(ruid, peer, 6);
    ruid[4] = (uint8_t)(0x01 + radio_idx);
    uwm_ts_m1(&fr, ctx->al_mac, peer, ruid, radio, mcase, ctx->mid++);
    rc = uwm_ts_send(ctx, &fr, 0);
    uwm_ts_frames_free(&fr);
    return rc;
}

te_errno
uwm_ts_onboard(uwm_ts_ctx *ctx, const uint8_t peer[6],
               const uwm_ts_radio *radio, uwm_ts_m1_case mcase)
{
    te_errno rc;

    rc = uwm_ts_hello(ctx, peer, NULL);
    if (rc == 0)
        rc = uwm_ts_send_m1(ctx, peer, 0, radio, mcase);
    return rc;
}

/* A crash can come a little after the M2 or the rejection: the upstream
 * walk goes on past the message and fails later. */
#define M1_SETTLE_MS 2000

uwm_ts_m1_res
uwm_ts_m1_result(uwm_ts_ctx *ctx, int timeout_ms)
{
    uwm_ts_m1_res res = UWM_TS_M1R_NOTHING;
    int           waited;

    for (waited = 0; waited < timeout_ms; waited += POLL_MS)
    {
        if (uwm_ts_wait_line(&ctx->c, UWM_TS_L_REJECT, POLL_MS / 2))
        {
            res = UWM_TS_M1R_REJECTED;
            break;
        }
        if (uwm_ts_wait_line(&ctx->c, UWM_TS_L_M2, POLL_MS / 2))
        {
            res = UWM_TS_M1R_M2;
            break;
        }
        if (!uwm_ts_proc_alive(&ctx->c))
            return UWM_TS_M1R_ENDED;
    }
    for (waited = 0; waited < M1_SETTLE_MS; waited += POLL_MS)
    {
        if (!uwm_ts_proc_alive(&ctx->c))
            return UWM_TS_M1R_ENDED;
        te_msleep(POLL_MS);
    }
    return res;
}

te_errno
uwm_ts_send_big(uwm_ts_ctx *ctx, const uint8_t (*peers)[6], size_t n,
                unsigned int sap_frags, unsigned int gap_us)
{
    uwm_ts_frames  disc = UWM_TS_FRAMES_INIT;
    uwm_ts_frames  all = UWM_TS_FRAMES_INIT;
    uwm_ts_frames *one;
    te_dbuf        tlvs = TE_DBUF_INIT(0);
    size_t         i;
    te_errno       rc;

    one = calloc(n, sizeof(*one));
    if (one == NULL)
        return TE_RC(TE_TAPI, TE_ENOMEM);
    uwm_ts_big_tlvs(&tlvs, sap_frags);
    for (i = 0; i < n; i++)
    {
        uwm_ts_topo_disc(&disc, peers[i], ctx->mid++);
        one[i] = (uwm_ts_frames)UWM_TS_FRAMES_INIT;
        uwm_ts_cmdu(&one[i], ctx->al_mac, peers[i], UWM_TS_MT_AP_CAP_RPT,
                    ctx->mid++, &tlvs);
    }
    uwm_ts_frames_interleave(&all, one, n);

    rc = uwm_ts_send(ctx, &disc, 0);
    if (rc == 0)
    {
        te_motivated_msleep(200, "let ieee1905 learn the peers");
        rc = uwm_ts_send(ctx, &all, gap_us);
    }

    for (i = 0; i < n; i++)
        uwm_ts_frames_free(&one[i]);
    free(one);
    uwm_ts_frames_free(&all);
    uwm_ts_frames_free(&disc);
    te_dbuf_free(&tlvs);
    return rc;
}

/* M1s a new peer sends before the controller counts as not serving. */
#define SERVES_M1_TRIES 3

bool
uwm_ts_serves(uwm_ts_ctx *ctx, int timeout_ms)
{
    uwm_ts_radio radio = UWM_TS_RADIO_DEFAULT;
    uwm_ts_seen  seen;
    uint8_t      peer[6];
    int          i;

    if (!uwm_ts_proc_alive(&ctx->c))
        return false;
    /* M2 lines of earlier steps do not count */
    uwm_ts_seen_read(&ctx->c, UWM_TS_L_M2, 0, &seen);
    uwm_ts_new_peer(ctx, peer);
    if (uwm_ts_hello(ctx, peer, NULL) != 0)
        return false;
    /*
     * The controller makes the data model of a new peer in the background
     * (a dm_commit event), and drops an M1 that comes before it is there.
     * An agent sends its M1 again when no M2 comes, so do the same.
     */
    for (i = 0; i < SERVES_M1_TRIES; i++)
    {
        if (!uwm_ts_proc_alive(&ctx->c) ||
            uwm_ts_send_m1(ctx, peer, 0, &radio, UWM_TS_M1_VALID) != 0)
            return false;
        if (uwm_ts_wait_line(&ctx->c, UWM_TS_L_M2,
                             timeout_ms / SERVES_M1_TRIES))
            return true;
    }
    return false;
}

void
uwm_ts_chart(const char *tool, const char *name, const char *title,
             double value)
{
    te_mi_logger *logger = NULL;

    if (te_mi_logger_meas_create(tool, &logger) != 0 || logger == NULL)
        return;
    te_mi_logger_add_meas(logger, NULL, TE_MI_MEAS_RPS, name,
                          TE_MI_MEAS_AGGR_SINGLE, value,
                          TE_MI_MEAS_MULTIPLIER_PLAIN);
    te_mi_logger_add_meas_view(logger, NULL, TE_MI_MEAS_VIEW_LINE_GRAPH,
                               name, title);
    te_mi_logger_meas_graph_axis_add_name(logger, NULL,
                               TE_MI_MEAS_VIEW_LINE_GRAPH, name,
                               TE_MI_GRAPH_AXIS_X, TE_MI_GRAPH_AUTO_SEQNO);
    te_mi_logger_meas_graph_axis_add(logger, NULL,
                               TE_MI_MEAS_VIEW_LINE_GRAPH, name,
                               TE_MI_GRAPH_AXIS_Y, TE_MI_MEAS_RPS, name);
    te_mi_logger_destroy(logger);
}

void
uwm_ts_issues_by_dir(const tapi_kernel_issues *src, tapi_kernel_issues *dst)
{
    size_t i;

    tapi_kernel_issues_log(src);
    for (i = 0; i < tapi_kernel_issues_count(src); i++)
    {
        const tapi_kernel_issue *is = te_vec_get(&src->items, i);
        const char              *slash = strrchr(is->subject, '/');
        char                     dir[256];

        if (slash == NULL || slash == is->subject)
            te_strlcpy(dir, is->subject, sizeof(dir));
        else
            te_snprintf(dir, sizeof(dir), "%.*s",
                        (int)(slash - is->subject), is->subject);
        tapi_kernel_issues_add(dst, is->check, dir, "%s", is->subject);
    }
}
