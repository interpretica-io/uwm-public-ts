/** @file
 * @brief uwm-ts: helpers shared by the tests
 *
 * Three parts:
 *
 * - the context: the Test Agents by role, the builds under test and the
 *   DUT container with its two processes, ieee1905 and the EasyMesh
 *   controller (tsf-container, decision D-2);
 * - the wire: IEEE 1905.1 frames, TLVs and WSC attributes, built on the
 *   engine (pure logic, no I/O), see uwm_ts_wire.c;
 * - the RPCs of agent/rpcs_uwm, see uwm_ts_rpc.c.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#ifndef __UWM_TS_H__
#define __UWM_TS_H__

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "te_errno.h"
#include "te_dbuf.h"
#include "te_string.h"
#include "rcf_rpc.h"
#include "tapi_job.h"
#include "tapi_container.h"
#include "tapi_container_job.h"
#include "tapi_kernel_issue.h"

#ifdef __cplusplus
extern "C" {
#endif

/** AL MAC of the controller in the lab (seed DB and container MAC). */
#define UWM_TS_AL_MAC       { 0x02, 0x01, 0x02, 0x01, 0x00, 0x01 }
/** Docker network of the DUT and the host side of its bridge (D-4). */
#define UWM_TS_NET          "uwm-ts"
#define UWM_TS_BRIDGE       "uwmts0"
/** Name of the DUT container. */
#define UWM_TS_DUT          "uwm-ts-dut"

/** 1905 message types. */
/** SSID of the network in the seed DB (harness/db-seed.sql). */
#define UWM_TS_SSID             "AOB-LAB-MARKER"

#define UWM_TS_MT_TOPO_DISC     0x0000
#define UWM_TS_MT_TOPO_NOTIF    0x0001
#define UWM_TS_MT_TOPO_RESP     0x0003
#define UWM_TS_MT_AC_SEARCH     0x0007
#define UWM_TS_MT_AC_WSC        0x0009
#define UWM_TS_MT_AP_CAP_RPT    0x8002
#define UWM_TS_MT_CHPREF_RPT    0x8005
#define UWM_TS_MT_OPCH_RPT      0x8008
#define UWM_TS_MT_CLIENT_CAP_RPT 0x800a

/** EM_MAX_FRAME_BODY_LEN of the controller: 11454 - 24 - 4. */
#define UWM_TS_MAX_FRAME_BODY   11426

/** Largest CMDU payload in one frame: 1500 - 8 bytes of CMDU header. */
#define UWM_TS_FRAG_PAYLOAD     1492

/** Lines of the controller and the daemon the tests read (D-10). */
typedef enum uwm_ts_line {
    UWM_TS_L_READY = 0,     /**< ctrl: SAP registration done; daemon: up */
    UWM_TS_L_SAN,           /**< "ERROR: AddressSanitizer: <kind>" */
    UWM_TS_L_FRAME,         /**< function name of a sanitizer stack frame */
    UWM_TS_L_WHAT,          /**< what() of an uncaught exception */
    UWM_TS_L_OOR,           /**< "Fragment out of order" */
    UWM_TS_L_DROP,          /**< "... Dropping packet" */
    UWM_TS_L_REJECT,        /**< a WSC attribute rejected by the fix */
    UWM_TS_L_M1,            /**< handle_autoconfig_wsc_m1 ran */
    UWM_TS_L_AKM,           /**< the AKM loop of handle_wsc_m1 ran */
    UWM_TS_L_BSS,           /**< index of a BSS the AKM loop wrote */
    UWM_TS_L_M2,            /**< an M2 was sent */
    UWM_TS_L_M2_FAIL,       /**< the controller gave up on the M2 */
    UWM_TS_L_TOPO_Q,        /**< ctrl: a Topology Query sent */
    UWM_TS_L_TOPO,          /**< ctrl: a Topology Response handled or not */
    UWM_TS_L_STATE,         /**< ctrl: a state the radio of a peer took */
    UWM_TS_L_APCAP,         /**< ctrl: an AP Capability Report taken */
    UWM_TS_L_NOTIF,         /**< ctrl: a Topology Notification taken or
                                 dropped */
    UWM_TS_L_NOTIF_DONE,    /**< ctrl: what handle_topology_notification
                                 did with it */
    UWM_TS_L_WIFI6,         /**< ctrl: Wi-Fi 6 roles handle_wifi6_cap_tlv
                                 stores */
    UWM_TS_L_TRUNC_CH,      /**< ctrl: a channel list cut to
                                 EM_MAX_CHANNELS_IN_LIST */
    UWM_TS_L_SAP_SEND,      /**< daemon: an SDU sent to the SAP */
    UWM_TS_L_PANIC,         /**< daemon: a Rust panic */
    UWM_TS_L_D_DISCARD,     /**< daemon: a CMDU it would not pass on */
    UWM_TS_L_SEARCH,        /**< ctrl: an AP-Autoconfiguration Search */
    UWM_TS_L_DM_NEW,        /**< ctrl: a data model made for a peer */
    UWM_TS_L_DM_FOUND,      /**< ctrl: the data model of a peer reused */
    UWM_TS_L_RADIO_LIMIT,   /**< ctrl: a radio over EM_MAX_BANDS refused */
    UWM_TS_L_RADIO_CAP,     /**< ctrl: handle_ap_radio_basic_cap of the M1
                                 path ran (new radio, or refused) */
    UWM_TS_L_CHPREF,        /**< ctrl: handle_channel_pref_tlv_ctrl bounded
                                 a Channel Preference TLV */
    UWM_TS_L_OPCH,          /**< ctrl: an Operating Channel Report taken,
                                 or its radio not found */
    UWM_TS_L_CCAP,          /**< ctrl: what handle_client_cap_report did
                                 with a Client Capability Report */
    UWM_TS_L_CCAP_DONE,     /**< ctrl: a station capability update reached
                                 the data model */
    UWM_TS_L_CCAP_CLAMP,    /**< ctrl: a frame body cut to
                                 EM_MAX_FRAME_BODY_LEN */
    UWM_TS_L_NUM
} uwm_ts_line;

/** A process in the DUT container. */
typedef struct uwm_ts_proc {
    tapi_container_job   job;
    tapi_job_channel_t  *line[UWM_TS_L_NUM];
    char                 name[64];
} uwm_ts_proc;

/** What the lines of one kind said since they were last read. */
typedef struct uwm_ts_seen {
    unsigned int n;         /**< lines */
    long         max;       /**< largest number in them, or -1 */
    char         first[128];/**< the first one */
} uwm_ts_seen;

/** How the controller ended up after a test. */
typedef struct uwm_ts_outcome {
    bool        running;
    int         exit_code;      /**< exit status when not running, or -1 */
    bool        san;            /**< a sanitizer report */
    char        san_kind[64];
    te_string   frames;         /**< function names, one per line */
    char        what[128];      /**< what() of an uncaught exception */
} uwm_ts_outcome;

/** Test context. */
typedef struct uwm_ts_ctx {
    char                iut_ta[64];     /**< runs Docker, as root */
    char                att_ta[64];     /**< sends frames, as root */
    rcf_rpc_server     *iut;
    rcf_rpc_server     *att;
    tapi_job_factory_t *factory;        /**< jobs on the IUT agent */
    char                ctrl[8];        /**< "vuln" or "fixed" */
    char                san[8];         /**< "asan" or "plain" */
    char                daemon[8];      /**< "vuln" or "fixed" */
    char                root[256];      /**< UWM_TS_BUILD */
    char                image[128];     /**< UWM_TS_IMAGE */
    char                link[32];       /**< interface of the attacker */
    tapi_container     *dut;
    uwm_ts_proc         d;              /**< ieee1905 */
    uwm_ts_proc         c;              /**< onewifi_em_ctrl */
    uint8_t             al_mac[6];
    unsigned int        next_peer;      /**< peers made up by the test */
    uint16_t            mid;            /**< next 1905 message id */
} uwm_ts_ctx;

/**
 * Resolve the agents by role (TE_UWM_TA_IUT, TE_UWM_TA_ATT), create the
 * RPC servers and the job factory, and select the builds.
 *
 * @param ctx       Context to fill.
 * @param ctrl      Controller: "vuln" (upstream) or "fixed".
 * @param san       "asan" or "plain".
 * @param daemon    ieee1905: "vuln" (upstream) or "fixed".
 */
extern te_errno uwm_ts_ctx_init(uwm_ts_ctx *ctx, const char *ctrl,
                                const char *san, const char *daemon);

/** Stop the DUT and release the context. */
extern void uwm_ts_ctx_fini(uwm_ts_ctx *ctx);

/** Create the Docker network of the DUT if it is not there (D-5). */
extern te_errno uwm_ts_net_ensure(uwm_ts_ctx *ctx);

/** Remove the Docker network of the DUT (D-5). */
extern te_errno uwm_ts_net_remove(uwm_ts_ctx *ctx);

/**
 * Start the DUT: a fresh container with the seed DB, ieee1905 on its AL
 * interface, then the controller, and wait for the SAP registration.
 */
extern te_errno uwm_ts_dut_start(uwm_ts_ctx *ctx);

/** Path of a file of the build set on the IUT agent. */
extern void uwm_ts_path(const uwm_ts_ctx *ctx, const char *rel, char *buf,
                        size_t size);

/**
 * Read the lines of one kind that came since the last read.
 *
 * @param proc          Process.
 * @param line          Kind.
 * @param timeout_ms    How long to wait for the first one.
 * @param seen          What they said.
 */
extern void uwm_ts_seen_read(uwm_ts_proc *proc, uwm_ts_line line,
                             int timeout_ms, uwm_ts_seen *seen);

/** Wait until a line of a kind comes or the process ends. */
extern bool uwm_ts_wait_line(uwm_ts_proc *proc, uwm_ts_line line,
                             int timeout_ms);

/** Is the process still running. */
extern bool uwm_ts_proc_alive(uwm_ts_proc *proc);

/**
 * How the controller ended up: running or not, its exit status, a
 * sanitizer report and the what() of an uncaught exception.
 *
 * @param ctx           Context.
 * @param timeout_ms    How long to wait for it to end, when a crash is
 *                      expected (0: do not wait).
 * @param out           Outcome; release with uwm_ts_outcome_free().
 */
extern void uwm_ts_ctrl_outcome(uwm_ts_ctx *ctx, int timeout_ms,
                                uwm_ts_outcome *out);

/** Does the sanitizer stack name this function. */
extern bool uwm_ts_outcome_has_frame(const uwm_ts_outcome *out,
                                     const char *func);

/**
 * The first function of the controller in the sanitizer stack (frames of
 * libc, the sanitizer and the C++ library skipped), or "the controller".
 */
extern void uwm_ts_outcome_top_frame(const uwm_ts_outcome *out, char *buf,
                                     size_t size);

/** Release an outcome. */
extern void uwm_ts_outcome_free(uwm_ts_outcome *out);

/** Report the outcome as artifacts, for the failing iterations. */
extern void uwm_ts_outcome_log(const uwm_ts_outcome *out);

/** A new peer AL MAC: 02:aa:bb:cc:00:<n>. */
extern void uwm_ts_new_peer(uwm_ts_ctx *ctx, uint8_t mac[6]);

/* ------------------------------------------------------------------ */
/* The wire (uwm_ts_wire.c)                                            */
/* ------------------------------------------------------------------ */

/** Ethernet frames to send in one go. */
typedef struct uwm_ts_frames {
    te_dbuf     data;       /**< the frames, back to back */
    uint32_t   *lens;
    size_t      n;
    size_t      cap;
} uwm_ts_frames;

#define UWM_TS_FRAMES_INIT { .data = TE_DBUF_INIT(0) }

extern void uwm_ts_frames_free(uwm_ts_frames *fr);

/** Append one TLV. */
extern void uwm_ts_tlv(te_dbuf *b, uint8_t type, const void *val,
                       size_t len);

/**
 * Append a CMDU: the TLVs in @p tlvs (with End of Message), cut into as
 * many fragments as they need.
 */
extern void uwm_ts_cmdu(uwm_ts_frames *fr, const uint8_t dst[6],
                        const uint8_t src[6], uint16_t mtype, uint16_t mid,
                        const te_dbuf *tlvs);

/** Topology Discovery of @p peer to the 1905 multicast address. */
extern void uwm_ts_topo_disc(uwm_ts_frames *fr, const uint8_t peer[6],
                             uint16_t mid);

/** AP-Autoconfiguration Search of @p peer (profile 1, 2.4 GHz). */
extern void uwm_ts_search(uwm_ts_frames *fr, const uint8_t peer[6],
                          uint16_t mid);

/** What a Search carries, for the tests of its fields. */
typedef struct uwm_ts_search_opt {
    bool al_mac;        /**< AL MAC Address TLV */
    int  band;          /**< Autoconfig Freq Band value, -1: no TLV */
    bool services;      /**< Supported and Searched Service TLVs */
    bool profile;       /**< Multi-AP Profile TLV */
} uwm_ts_search_opt;

#define UWM_TS_SEARCH_DEFAULT \
    { .al_mac = true, .band = 0, .services = true, .profile = true }

/** AP-Autoconfiguration Search of @p peer as @p opt describes it. */
extern void uwm_ts_search_ex(uwm_ts_frames *fr, const uint8_t peer[6],
                             uint16_t mid, const uwm_ts_search_opt *opt);

/** How the M1 of a test differs from a valid one. */
typedef enum uwm_ts_m1_case {
    UWM_TS_M1_VALID = 0,
    UWM_TS_M1_FIT,          /**< an extra Device Name that fits exactly */
    UWM_TS_M1_OVER1,        /**< ...that declares 1 byte more than left */
    UWM_TS_M1_OVERMAX,      /**< ...that declares 0xFFF0 bytes */
    UWM_TS_M1_SHORT_HDR,    /**< 2 bytes after the last attribute */
    UWM_TS_M1_MAC_LEN5,     /**< MAC Address of 5 bytes */
    UWM_TS_M1_AUTH_LEN1,    /**< Authentication Type Flags of 1 byte */
    UWM_TS_M1_RFB_LEN0,     /**< RF Bands of 0 bytes */
} uwm_ts_m1_case;

/** Parse the name of an M1 case; -1 when unknown. */
extern int uwm_ts_m1_case_parse(const char *name);

/**
 * The radio an M1 describes in its AP Radio Basic Capabilities TLV.
 * "Declared" counts go into the TLV as they are; "present" counts say how
 * many entries the TLV really carries, so a test can declare more than it
 * sends.
 */
typedef struct uwm_ts_radio {
    uint8_t num_bss;        /**< BSSs the radio supports */
    uint8_t op_class_num;   /**< op classes declared */
    uint8_t op_present;     /**< op classes in the TLV */
    uint8_t num_channels;   /**< non-operable channels declared per class */
    uint8_t ch_present;     /**< channels in the TLV per class */
    bool    cap_last;       /**< the TLV after the WSC TLV, just before
                                 End of Message */
} uwm_ts_radio;

/** A radio with one BSS and one op class (81) with no channel list. */
#define UWM_TS_RADIO_DEFAULT \
    { .num_bss = 1, .op_class_num = 1, .op_present = 1, \
      .num_channels = 0, .ch_present = 0 }

/**
 * AP-Autoconfiguration WSC carrying an M1: AP Radio Basic Capabilities
 * (radio id @p ruid, as @p radio describes it) and a WSC TLV.
 */
extern void uwm_ts_m1(uwm_ts_frames *fr, const uint8_t dst[6],
                      const uint8_t peer[6], const uint8_t ruid[6],
                      const uwm_ts_radio *radio, uwm_ts_m1_case mcase,
                      uint16_t mid);

/** How a 1905 frame of a test is broken. */
typedef enum uwm_ts_bad {
    UWM_TS_BAD_TRUNC_HDR = 0,   /**< 4 of the 8 bytes of CMDU header */
    UWM_TS_BAD_TLV_PAST_END,    /**< a TLV declares 0xFFFF bytes */
    UWM_TS_BAD_TLV_HDR_CUT,     /**< 2 bytes of a TLV header at the end */
    UWM_TS_BAD_NO_EOM,          /**< no End of Message TLV */
    UWM_TS_BAD_VERSION,         /**< message version 0xFF */
    UWM_TS_BAD_UNKNOWN_TYPE,    /**< message type 0x7FFF */
    UWM_TS_BAD_FRAG_GAP,        /**< fragments 0 and 2 (last), no 1 */
    UWM_TS_BAD_FRAG_DUP,        /**< fragment 0 twice, then the last */
    UWM_TS_BAD_FRAG_NO_LAST,    /**< 255 fragments, none of them last */
    UWM_TS_BAD_FRAG_LAST_FIRST, /**< the last fragment before fragment 0 */
    UWM_TS_BAD_NUM
} uwm_ts_bad;

/** How a channel report of a test is built. */
typedef enum uwm_ts_rpt {
    UWM_TS_RPT_CHPREF_OPS65 = 0, /**< Channel Preference: 65 op classes */
    UWM_TS_RPT_CHPREF_CH65,      /**< ...an op class of 65 channels */
    UWM_TS_RPT_CHPREF_ENTRY_OVER,/**< ...an entry past the TLV */
    UWM_TS_RPT_CHPREF_SHORT,     /**< ...a TLV of 3 bytes */
    UWM_TS_RPT_CHPREF_NO_EOM,    /**< ...65 op classes, no End of Message */
    UWM_TS_RPT_OPCH_VALID,       /**< Operating Channel: one op class */
    UWM_TS_RPT_OPCH_NUM255,      /**< ...255 op classes declared, 1 sent */
    UWM_TS_RPT_OPCH_NUM0,        /**< ...0 op classes */
    UWM_TS_RPT_OPCH_SHORT,       /**< ...a TLV of 5 bytes */
    UWM_TS_RPT_OPCH_OTHER_RUID,  /**< ...a radio id nobody onboarded */
    UWM_TS_RPT_NUM
} uwm_ts_rpt;

/** Parse the name of a channel report case; -1 when unknown. */
extern int uwm_ts_rpt_parse(const char *name);

/**
 * A Channel Preference Report or an Operating Channel Report of @p peer
 * to @p dst about its radio @p ruid, built as @p rpt says.
 */
extern void uwm_ts_report(uwm_ts_frames *fr, const uint8_t dst[6],
                          const uint8_t peer[6], const uint8_t ruid[6],
                          uwm_ts_rpt rpt, uint16_t mid);

/** How the Topology Response of a test is built. */
typedef enum uwm_ts_topo {
    UWM_TS_TOPO_VALID = 0,      /**< Device Information, AP Operational BSS
                                     (1 radio, 1 BSS of the network SSID),
                                     Multi-AP Profile 2 */
    UWM_TS_TOPO_NO_PROFILE,     /**< ...no Multi-AP Profile TLV */
    UWM_TS_TOPO_NO_OP_BSS,      /**< ...no AP Operational BSS TLV */
    UWM_TS_TOPO_SHORT_DEVINFO,  /**< ...Device Information of 10 bytes */
    UWM_TS_TOPO_SSID_OTHER,     /**< ...a BSS of another SSID */
    UWM_TS_TOPO_RADIOS255,      /**< ...255 radios declared, 1 sent */
    UWM_TS_TOPO_BSS255,         /**< ...1 radio of 255 BSSs (EM_MAX_BSSS is
                                     24) */
    UWM_TS_TOPO_NUM
} uwm_ts_topo;

/** Parse the name of a Topology Response case; -1 when unknown. */
extern int uwm_ts_topo_parse(const char *name);

/**
 * A Topology Response of @p peer to @p dst about its radio @p ruid, built
 * as @p topo says. @p ssid is the SSID of the network.
 */
extern void uwm_ts_topo_resp(uwm_ts_frames *fr, const uint8_t dst[6],
                             const uint8_t peer[6], const uint8_t ruid[6],
                             const char *ssid, uwm_ts_topo topo,
                             uint16_t mid);

/** How the AP Capability Report of a test is built. */
typedef enum uwm_ts_apcap {
    UWM_TS_APCAP_VALID = 0,     /**< AP Capability, AP Radio Basic
                                     Capabilities (1 op class), AP Wi-Fi 6
                                     Capabilities (1 role) */
    UWM_TS_APCAP_WIFI6_ROLES3,  /**< ...3 Wi-Fi 6 roles (MAP_AP_ROLE_MAX
                                     is 2) */
    UWM_TS_APCAP_WIFI6_ROLES255,/**< ...255 Wi-Fi 6 roles */
    UWM_TS_APCAP_BASIC_CH255,   /**< ...an op class of 255 channels in AP
                                     Radio Basic Capabilities */
    UWM_TS_APCAP_NUM
} uwm_ts_apcap;

/** Parse the name of an AP Capability Report case; -1 when unknown. */
extern int uwm_ts_apcap_parse(const char *name);

/**
 * An AP Capability Report of @p peer to @p dst about its radio @p ruid,
 * built as @p apcap says.
 */
extern void uwm_ts_ap_cap_rpt(uwm_ts_frames *fr, const uint8_t dst[6],
                              const uint8_t peer[6], const uint8_t ruid[6],
                              uwm_ts_apcap apcap, uint16_t mid);

/**
 * Make one mutant of the first frame of @p seed (a CMDU that fits one
 * frame): 1 to 3 random changes in its TLVs (a bit flipped, a byte set to
 * a boundary value, a TLV length set to a boundary or random value, the
 * frame cut short), and the message id @p mid. Deterministic for a given
 * state of @p rng (xorshift32, never 0).
 *
 * @param seed      Frames of the valid CMDU.
 * @param out       Frames to append the mutant to.
 * @param rng       PRNG state.
 * @param mid       Message id of the mutant.
 * @param what      What was changed, for the log.
 */
extern void uwm_ts_mutate(const uwm_ts_frames *seed, uwm_ts_frames *out,
                          uint32_t *rng, uint16_t mid, te_string *what);

/** How the Topology Notification of a test is built. */
typedef enum uwm_ts_notif {
    UWM_TS_NOTIF_ASSOC = 0,     /**< AL MAC Address, Client Association
                                     Event (a client joined) */
    UWM_TS_NOTIF_CHANGE,        /**< AL MAC Address only: a topology change */
    UWM_TS_NOTIF_NO_AL_MAC,     /**< Client Association Event only */
    UWM_TS_NOTIF_ASSOC_SHORT,   /**< ...a Client Association Event of 3
                                     bytes */
    UWM_TS_NOTIF_TLV_PAST_END,  /**< ...a vendor TLV that declares 0xFFF0
                                     bytes, after the AL MAC Address */
    UWM_TS_NOTIF_NUM
} uwm_ts_notif;

/** Parse the name of a Topology Notification case; -1 when unknown. */
extern int uwm_ts_notif_parse(const char *name);

/** How the Client Capability Report of a test is built. */
typedef enum uwm_ts_ccap {
    UWM_TS_CCAP_VALID = 0,      /**< Client Info, Client Capability Report
                                     (result 0, a 32-byte frame body) */
    UWM_TS_CCAP_RESULT_FAIL,    /**< ...result code 1 */
    UWM_TS_CCAP_BODY_MAX,       /**< ...a frame body of
                                     EM_MAX_FRAME_BODY_LEN */
    UWM_TS_CCAP_BODY_OVER,      /**< ...a frame body of
                                     EM_MAX_FRAME_BODY_LEN + 1 */
    UWM_TS_CCAP_CAP_EMPTY,      /**< ...a Client Capability Report TLV of
                                     0 bytes (no result code) */
    UWM_TS_CCAP_INFO_SHORT,     /**< ...a Client Info TLV of 6 bytes (the
                                     BSSID only) */
    UWM_TS_CCAP_NO_CAP,         /**< Client Info only */
    UWM_TS_CCAP_NUM
} uwm_ts_ccap;

/** Parse the name of a Client Capability Report case; -1 when unknown. */
extern int uwm_ts_ccap_parse(const char *name);

/**
 * A Client Capability Report of @p peer to @p dst, built as @p ccap says.
 * The BSSID of the Client Info TLV is made from @p ruid and is not in the
 * data model of the controller.
 */
extern void uwm_ts_client_cap_rpt(uwm_ts_frames *fr, const uint8_t dst[6],
                                  const uint8_t peer[6],
                                  const uint8_t ruid[6], uwm_ts_ccap ccap,
                                  uint16_t mid);

/** A Topology Notification of @p peer to @p dst, built as @p notif says. */
extern void uwm_ts_topo_notif(uwm_ts_frames *fr, const uint8_t dst[6],
                              const uint8_t peer[6], const uint8_t ruid[6],
                              uwm_ts_notif notif, uint16_t mid);

/** Parse the name of a broken-frame case; -1 when unknown. */
extern int uwm_ts_bad_parse(const char *name);

/**
 * An AP-Autoconfiguration Search of @p peer (AL MAC Address TLV), broken as
 * @p bad says.
 */
extern void uwm_ts_bad_cmdu(uwm_ts_frames *fr, const uint8_t peer[6],
                            uint16_t mid, uwm_ts_bad bad);

/**
 * TLVs of a large AP Capability Report: vendor-specific TLVs that add up
 * to @p sap_frags SAP fragments of ieee1905 (65517 bytes each).
 */
extern void uwm_ts_big_tlvs(te_dbuf *tlvs, unsigned int sap_frags);

/**
 * Interleave the frames of several senders: frame 0 of each, then frame 1
 * of each, and so on.
 */
extern void uwm_ts_frames_interleave(uwm_ts_frames *out,
                                     uwm_ts_frames *per_sender, size_t n);

/* ------------------------------------------------------------------ */
/* Steps built on the wire and the RPCs                                */
/* ------------------------------------------------------------------ */

/** Send frames from the attacker agent, @p gap_us between two frames. */
extern te_errno uwm_ts_send(uwm_ts_ctx *ctx, const uwm_ts_frames *fr,
                            unsigned int gap_us);

/** Topology Discovery and a Search of @p peer, as an agent starts. */
extern te_errno uwm_ts_hello(uwm_ts_ctx *ctx, const uint8_t peer[6],
                             const uwm_ts_search_opt *opt);

/**
 * An M1 of @p peer for its radio @p radio_idx (radio id
 * 02:aa:bb:cc:<1 + radio_idx>:<peer>).
 */
extern te_errno uwm_ts_send_m1(uwm_ts_ctx *ctx, const uint8_t peer[6],
                               unsigned int radio_idx,
                               const uwm_ts_radio *radio,
                               uwm_ts_m1_case mcase);

/**
 * Onboarding as a new peer would start it: Topology Discovery, Search,
 * then an M1.
 */
extern te_errno uwm_ts_onboard(uwm_ts_ctx *ctx, const uint8_t peer[6],
                               const uwm_ts_radio *radio,
                               uwm_ts_m1_case mcase);

/** What the controller did with an M1. */
typedef enum uwm_ts_m1_res {
    UWM_TS_M1R_NOTHING = 0,     /**< no line, still running */
    UWM_TS_M1R_ENDED,           /**< the controller ended */
    UWM_TS_M1R_REJECTED,        /**< a WSC attribute was rejected */
    UWM_TS_M1R_M2,              /**< an M2 was built */
} uwm_ts_m1_res;

/**
 * Wait for what the controller does with the M1 it has taken: it ends,
 * rejects an attribute, or builds an M2.
 */
extern uwm_ts_m1_res uwm_ts_m1_result(uwm_ts_ctx *ctx, int timeout_ms);

/**
 * Send one large AP Capability Report from each of @p n peers at the same
 * time: each needs @p sap_frags SAP fragments in ieee1905. The frames of
 * the peers are interleaved, so ieee1905 reassembles the CMDUs in
 * parallel and passes the SDUs to the SAP at about the same time.
 * The peers send a Topology Discovery first, so ieee1905 knows them.
 */
extern te_errno uwm_ts_send_big(uwm_ts_ctx *ctx, const uint8_t (*peers)[6],
                                size_t n, unsigned int sap_frags,
                                unsigned int gap_us);

/**
 * Does the controller still serve: a new peer searches, sends a valid M1
 * (up to 3 times, as an agent does when no M2 comes) and the controller
 * builds an M2 for it within @p timeout_ms (D-12).
 */
extern bool uwm_ts_serves(uwm_ts_ctx *ctx, int timeout_ms);

/* ------------------------------------------------------------------ */
/* RPCs (uwm_ts_rpc.c)                                                 */
/* ------------------------------------------------------------------ */

extern te_errno rpc_uwm_l2_send(rcf_rpc_server *rpcs, const char *ifname,
                                const uwm_ts_frames *fr, unsigned int gap_us,
                                unsigned int *sent, int *err);

/** One process and its UIDs. */
typedef struct uwm_ts_proc_owner {
    int          pid;
    unsigned int ruid;
    unsigned int euid;
    unsigned int suid;
    unsigned int fsuid;
    char         name[64];
} uwm_ts_proc_owner;

extern te_errno rpc_uwm_proc_owners(rcf_rpc_server *rpcs, bool *no_proc,
                                    uwm_ts_proc_owner **procs, size_t *n);

/* ------------------------------------------------------------------ */
/* Reporting                                                           */
/* ------------------------------------------------------------------ */

/** One MI measurement as a line graph. */
extern void uwm_ts_chart(const char *tool, const char *name,
                         const char *title, double value);

/** Group issues by directory (host-baseline). */
extern void uwm_ts_issues_by_dir(const tapi_kernel_issues *src,
                                 tapi_kernel_issues *dst);

#ifdef __cplusplus
}
#endif
#endif /* !__UWM_TS_H__ */
