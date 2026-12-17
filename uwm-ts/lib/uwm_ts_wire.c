/** @file
 * @brief uwm-ts: IEEE 1905.1 frames, TLVs and WSC attributes
 *
 * Pure logic on the engine: no I/O. The attacker agent only sends what
 * these functions build (decision D-6).
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_LGR_USER "UWM TS WIRE"

#include "te_config.h"
#include <stdlib.h>
#include <string.h>
#include "te_defs.h"
#include "logger_api.h"
#include "uwm_ts.h"

#define ETHERTYPE_1905      0x893a
/* Last Fragment Indicator of the CMDU flags. */
#define CMDU_F_LAST         0x80
/* 1905 TLV types. */
#define TLV_EOM             0x00
#define TLV_AL_MAC          0x01
#define TLV_DEVICE_INFO     0x03
#define TLV_OP_BSS          0x83
#define TLV_AP_CAP          0xa1
#define TLV_CLIENT_ASSOC    0x92
#define TLV_CLIENT_INFO     0x90
#define TLV_CLIENT_CAP      0x91
#define TLV_WIFI6_CAP       0xaa
#define TLV_MAC             0x02
#define TLV_VENDOR          0x0b
#define TLV_SEARCHED_ROLE   0x0d
#define TLV_FREQ_BAND       0x0e
#define TLV_WSC             0x11
#define TLV_SUPP_SERVICE    0x80
#define TLV_SRCH_SERVICE    0x81
#define TLV_RADIO_BASIC_CAP 0x85
#define TLV_PROFILE         0xb3
#define TLV_CHANNEL_PREF    0x8b
#define TLV_OP_CHANNEL_RPT  0x8f
/* WSC attributes (WSC 2.0.7, table 28). */
#define WSC_AUTH_FLAGS      0x1004
#define WSC_DEV_NAME        0x1011
#define WSC_MAC             0x1020
#define WSC_MSG_TYPE        0x1022
#define WSC_NONCE_E         0x101a
#define WSC_PUB_KEY         0x1032
#define WSC_RF_BANDS        0x103c
#define WSC_UUID_E          0x1047
#define WSC_VERSION         0x104a
#define WSC_M1              0x04
/* SAP fragment payload of ieee1905 (al_sap.rs FRAGMENT_SIZE). */
#define SAP_FRAGMENT        65517
/* Wi-Fi Alliance OUI, for the vendor-specific TLVs. */
static const uint8_t wfa_oui[3] = { 0x00, 0x90, 0x96 };
static const uint8_t mcast_1905[6] = { 0x01, 0x80, 0xc2, 0x00, 0x00, 0x13 };

static void
put16(te_dbuf *b, uint16_t v)
{
    uint8_t x[2] = { (uint8_t)(v >> 8), (uint8_t)v };

    te_dbuf_append(b, x, sizeof(x));
}

static void
put8(te_dbuf *b, uint8_t v)
{
    te_dbuf_append(b, &v, 1);
}

static void
frames_add(uwm_ts_frames *fr, const uint8_t *frame, size_t len)
{
    if (fr->n == fr->cap)
    {
        fr->cap = fr->cap == 0 ? 64 : fr->cap * 2;
        fr->lens = realloc(fr->lens, fr->cap * sizeof(*fr->lens));
        if (fr->lens == NULL)
            TE_FATAL_ERROR("out of memory");
    }
    fr->lens[fr->n++] = len;
    te_dbuf_append(&fr->data, frame, len);
}

void
uwm_ts_frames_free(uwm_ts_frames *fr)
{
    te_dbuf_free(&fr->data);
    free(fr->lens);
    memset(fr, 0, sizeof(*fr));
}

void
uwm_ts_tlv(te_dbuf *b, uint8_t type, const void *val, size_t len)
{
    put8(b, type);
    put16(b, (uint16_t)len);
    if (len > 0)
        te_dbuf_append(b, val, len);
}

void
uwm_ts_cmdu(uwm_ts_frames *fr, const uint8_t dst[6], const uint8_t src[6],
            uint16_t mtype, uint16_t mid, const te_dbuf *tlvs)
{
    size_t  off = 0;
    uint8_t frag = 0;

    do {
        size_t  chunk = tlvs->len - off;
        te_dbuf f = TE_DBUF_INIT(0);

        if (chunk > UWM_TS_FRAG_PAYLOAD)
            chunk = UWM_TS_FRAG_PAYLOAD;
        te_dbuf_append(&f, dst, 6);
        te_dbuf_append(&f, src, 6);
        put16(&f, ETHERTYPE_1905);
        put8(&f, 0);                /* message version */
        put8(&f, 0);                /* reserved */
        put16(&f, mtype);
        put16(&f, mid);
        put8(&f, frag);
        put8(&f, off + chunk == tlvs->len ? CMDU_F_LAST : 0);
        if (chunk > 0)
            te_dbuf_append(&f, tlvs->ptr + off, chunk);
        frames_add(fr, f.ptr, f.len);
        te_dbuf_free(&f);
        off += chunk;
        frag++;
    } while (off < tlvs->len);
}

void
uwm_ts_topo_disc(uwm_ts_frames *fr, const uint8_t peer[6], uint16_t mid)
{
    te_dbuf t = TE_DBUF_INIT(0);

    uwm_ts_tlv(&t, TLV_AL_MAC, peer, 6);
    uwm_ts_tlv(&t, TLV_MAC, peer, 6);
    uwm_ts_tlv(&t, TLV_EOM, NULL, 0);
    uwm_ts_cmdu(fr, mcast_1905, peer, UWM_TS_MT_TOPO_DISC, mid, &t);
    te_dbuf_free(&t);
}

static const char *topo_names[UWM_TS_TOPO_NUM] = {
    [UWM_TS_TOPO_VALID] = "valid",
    [UWM_TS_TOPO_NO_PROFILE] = "no_profile",
    [UWM_TS_TOPO_NO_OP_BSS] = "no_op_bss",
    [UWM_TS_TOPO_SHORT_DEVINFO] = "short_devinfo",
    [UWM_TS_TOPO_SSID_OTHER] = "ssid_other",
    [UWM_TS_TOPO_RADIOS255] = "radios255",
    [UWM_TS_TOPO_BSS255] = "bss255",
};

int
uwm_ts_topo_parse(const char *name)
{
    int i;

    for (i = 0; i < UWM_TS_TOPO_NUM; i++)
    {
        if (strcmp(topo_names[i], name) == 0)
            return i;
    }
    return -1;
}

/* One BSS of an AP Operational BSS TLV: BSSID, SSID length, SSID. */
static void
op_bss_entry(te_dbuf *b, const uint8_t ruid[6], unsigned int n,
             const char *ssid)
{
    uint8_t bssid[6];

    memcpy(bssid, ruid, 6);
    bssid[0] |= 0x02;
    bssid[5] = (uint8_t)(0x40 + n);
    bssid[3] = (uint8_t)(n >> 8);
    te_dbuf_append(b, bssid, 6);
    put8(b, (uint8_t)strlen(ssid));
    te_dbuf_append(b, ssid, strlen(ssid));
}

void
uwm_ts_topo_resp(uwm_ts_frames *fr, const uint8_t dst[6],
                 const uint8_t peer[6], const uint8_t ruid[6],
                 const char *ssid, uwm_ts_topo topo, uint16_t mid)
{
    static const uint8_t profile_2 = 2;
    te_dbuf      v = TE_DBUF_INIT(0);
    te_dbuf      t = TE_DBUF_INIT(0);
    unsigned int i;
    unsigned int nbss = topo == UWM_TS_TOPO_BSS255 ? 255 : 1;

    /* Device Information: AL MAC, one interface (IEEE 802.3u). */
    te_dbuf_append(&v, peer, 6);
    put8(&v, 1);
    te_dbuf_append(&v, peer, 6);
    put16(&v, 0x0001);
    put8(&v, 0);
    if (topo == UWM_TS_TOPO_SHORT_DEVINFO)
        v.len = 10;
    uwm_ts_tlv(&t, TLV_DEVICE_INFO, v.ptr, v.len);
    te_dbuf_reset(&v);

    if (topo != UWM_TS_TOPO_NO_OP_BSS)
    {
        put8(&v, topo == UWM_TS_TOPO_RADIOS255 ? 255 : 1);
        te_dbuf_append(&v, ruid, 6);
        put8(&v, (uint8_t)nbss);
        for (i = 0; i < nbss; i++)
            op_bss_entry(&v, ruid, i,
                         topo == UWM_TS_TOPO_SSID_OTHER ? "aob-other" : ssid);
        uwm_ts_tlv(&t, TLV_OP_BSS, v.ptr, v.len);
    }
    if (topo != UWM_TS_TOPO_NO_PROFILE)
        uwm_ts_tlv(&t, TLV_PROFILE, &profile_2, 1);
    uwm_ts_tlv(&t, TLV_EOM, NULL, 0);
    uwm_ts_cmdu(fr, dst, peer, UWM_TS_MT_TOPO_RESP, mid, &t);
    te_dbuf_free(&v);
    te_dbuf_free(&t);
}

static const char *apcap_names[UWM_TS_APCAP_NUM] = {
    [UWM_TS_APCAP_VALID] = "valid",
    [UWM_TS_APCAP_WIFI6_ROLES3] = "wifi6_roles3",
    [UWM_TS_APCAP_WIFI6_ROLES255] = "wifi6_roles255",
    [UWM_TS_APCAP_BASIC_CH255] = "basic_ch255",
};

int
uwm_ts_apcap_parse(const char *name)
{
    int i;

    for (i = 0; i < UWM_TS_APCAP_NUM; i++)
    {
        if (strcmp(apcap_names[i], name) == 0)
            return i;
    }
    return -1;
}

void
uwm_ts_ap_cap_rpt(uwm_ts_frames *fr, const uint8_t dst[6],
                  const uint8_t peer[6], const uint8_t ruid[6],
                  uwm_ts_apcap apcap, uint16_t mid)
{
    static const uint8_t ap_cap = 0x00;
    static const uint8_t mcs[4] = { 0xff, 0xfa, 0xff, 0xfa };
    static const uint8_t tail[5] = { 0 };
    te_dbuf      v = TE_DBUF_INIT(0);
    te_dbuf      t = TE_DBUF_INIT(0);
    unsigned int i;
    unsigned int nch = apcap == UWM_TS_APCAP_BASIC_CH255 ? 255 : 0;
    unsigned int roles = apcap == UWM_TS_APCAP_WIFI6_ROLES3 ? 3 :
                         apcap == UWM_TS_APCAP_WIFI6_ROLES255 ? 255 : 1;

    uwm_ts_tlv(&t, TLV_AP_CAP, &ap_cap, 1);

    /* AP Radio Basic Capabilities: 1 BSS, op class 81, 20 dBm. */
    te_dbuf_append(&v, ruid, 6);
    put8(&v, 1);
    put8(&v, 1);
    put8(&v, 81);
    put8(&v, 20);
    put8(&v, (uint8_t)nch);
    for (i = 0; i < nch; i++)
        put8(&v, (uint8_t)(1 + i % 13));
    uwm_ts_tlv(&t, TLV_RADIO_BASIC_CAP, v.ptr, v.len);
    te_dbuf_reset(&v);

    /*
     * AP Wi-Fi 6 Capabilities: per role a byte of MCS NSS length (4: one
     * Rx/Tx MCS pair) and role, the MCS pair, 5 bytes of flags.
     */
    te_dbuf_append(&v, ruid, 6);
    put8(&v, (uint8_t)roles);
    for (i = 0; i < roles; i++)
    {
        put8(&v, 0x04);
        te_dbuf_append(&v, mcs, sizeof(mcs));
        te_dbuf_append(&v, tail, sizeof(tail));
    }
    uwm_ts_tlv(&t, TLV_WIFI6_CAP, v.ptr, v.len);

    uwm_ts_tlv(&t, TLV_EOM, NULL, 0);
    uwm_ts_cmdu(fr, dst, peer, UWM_TS_MT_AP_CAP_RPT, mid, &t);
    te_dbuf_free(&v);
    te_dbuf_free(&t);
}

static const char *ccap_names[UWM_TS_CCAP_NUM] = {
    [UWM_TS_CCAP_VALID] = "valid",
    [UWM_TS_CCAP_RESULT_FAIL] = "result_fail",
    [UWM_TS_CCAP_BODY_MAX] = "body_max",
    [UWM_TS_CCAP_BODY_OVER] = "body_over",
    [UWM_TS_CCAP_CAP_EMPTY] = "cap_empty",
    [UWM_TS_CCAP_INFO_SHORT] = "info_short",
    [UWM_TS_CCAP_NO_CAP] = "no_cap",
};

int
uwm_ts_ccap_parse(const char *name)
{
    int i;

    for (i = 0; i < UWM_TS_CCAP_NUM; i++)
    {
        if (strcmp(ccap_names[i], name) == 0)
            return i;
    }
    return -1;
}

void
uwm_ts_client_cap_rpt(uwm_ts_frames *fr, const uint8_t dst[6],
                      const uint8_t peer[6], const uint8_t ruid[6],
                      uwm_ts_ccap ccap, uint16_t mid)
{
    static const uint8_t client[6] = { 0x02, 0xcc, 0x00, 0x00, 0x00, 0x02 };
    te_dbuf      v = TE_DBUF_INIT(0);
    te_dbuf      t = TE_DBUF_INIT(0);
    uint8_t      bssid[6];
    size_t       body;
    size_t       i;

    memcpy(bssid, ruid, 6);
    bssid[0] |= 0x02;
    bssid[5] = 0x50;

    /* BSSID, then the client MAC. */
    te_dbuf_append(&v, bssid, 6);
    if (ccap != UWM_TS_CCAP_INFO_SHORT)
        te_dbuf_append(&v, client, 6);
    uwm_ts_tlv(&t, TLV_CLIENT_INFO, v.ptr, v.len);
    te_dbuf_reset(&v);

    if (ccap != UWM_TS_CCAP_NO_CAP)
    {
        body = ccap == UWM_TS_CCAP_BODY_MAX ? UWM_TS_MAX_FRAME_BODY :
               ccap == UWM_TS_CCAP_BODY_OVER ? UWM_TS_MAX_FRAME_BODY + 1 :
               32;
        if (ccap != UWM_TS_CCAP_CAP_EMPTY)
        {
            /* Result code, then the (Re)Association Request frame body. */
            put8(&v, ccap == UWM_TS_CCAP_RESULT_FAIL ? 1 : 0);
            for (i = 0; i < body; i++)
                put8(&v, (uint8_t)i);
        }
        uwm_ts_tlv(&t, TLV_CLIENT_CAP, v.ptr, v.len);
    }
    uwm_ts_tlv(&t, TLV_EOM, NULL, 0);
    uwm_ts_cmdu(fr, dst, peer, UWM_TS_MT_CLIENT_CAP_RPT, mid, &t);
    te_dbuf_free(&v);
    te_dbuf_free(&t);
}

static const char *notif_names[UWM_TS_NOTIF_NUM] = {
    [UWM_TS_NOTIF_ASSOC] = "assoc",
    [UWM_TS_NOTIF_CHANGE] = "change",
    [UWM_TS_NOTIF_NO_AL_MAC] = "no_al_mac",
    [UWM_TS_NOTIF_ASSOC_SHORT] = "assoc_short",
    [UWM_TS_NOTIF_TLV_PAST_END] = "tlv_past_end",
};

int
uwm_ts_notif_parse(const char *name)
{
    int i;

    for (i = 0; i < UWM_TS_NOTIF_NUM; i++)
    {
        if (strcmp(notif_names[i], name) == 0)
            return i;
    }
    return -1;
}

void
uwm_ts_topo_notif(uwm_ts_frames *fr, const uint8_t dst[6],
                  const uint8_t peer[6], const uint8_t ruid[6],
                  uwm_ts_notif notif, uint16_t mid)
{
    static const uint8_t client[6] = { 0x02, 0xcc, 0x00, 0x00, 0x00, 0x01 };
    te_dbuf  v = TE_DBUF_INIT(0);
    te_dbuf  t = TE_DBUF_INIT(0);
    uint8_t  bssid[6];

    memcpy(bssid, ruid, 6);
    bssid[0] |= 0x02;
    bssid[5] = 0x40;

    if (notif != UWM_TS_NOTIF_NO_AL_MAC)
        uwm_ts_tlv(&t, TLV_AL_MAC, peer, 6);
    if (notif == UWM_TS_NOTIF_TLV_PAST_END)
    {
        /* Type, a length of 0xFFF0, 3 bytes of value. */
        put8(&t, TLV_VENDOR);
        put16(&t, 0xFFF0);
        te_dbuf_append(&t, wfa_oui, 3);
    }
    if (notif != UWM_TS_NOTIF_CHANGE && notif != UWM_TS_NOTIF_TLV_PAST_END)
    {
        /* Client MAC, BSSID, bit 7: the client joined. */
        te_dbuf_append(&v, client, 6);
        te_dbuf_append(&v, bssid, 6);
        put8(&v, 0x80);
        if (notif == UWM_TS_NOTIF_ASSOC_SHORT)
            v.len = 3;
        uwm_ts_tlv(&t, TLV_CLIENT_ASSOC, v.ptr, v.len);
    }
    uwm_ts_tlv(&t, TLV_EOM, NULL, 0);
    uwm_ts_cmdu(fr, dst, peer, UWM_TS_MT_TOPO_NOTIF, mid, &t);
    te_dbuf_free(&v);
    te_dbuf_free(&t);
}

static const char *rpt_names[UWM_TS_RPT_NUM] = {
    [UWM_TS_RPT_CHPREF_OPS65] = "chpref_ops65",
    [UWM_TS_RPT_CHPREF_CH65] = "chpref_ch65",
    [UWM_TS_RPT_CHPREF_ENTRY_OVER] = "chpref_entry_over",
    [UWM_TS_RPT_CHPREF_SHORT] = "chpref_short",
    [UWM_TS_RPT_CHPREF_NO_EOM] = "chpref_no_eom",
    [UWM_TS_RPT_OPCH_VALID] = "opch_valid",
    [UWM_TS_RPT_OPCH_NUM255] = "opch_num255",
    [UWM_TS_RPT_OPCH_NUM0] = "opch_num0",
    [UWM_TS_RPT_OPCH_SHORT] = "opch_short",
    [UWM_TS_RPT_OPCH_OTHER_RUID] = "opch_other_ruid",
};

int
uwm_ts_rpt_parse(const char *name)
{
    int i;

    for (i = 0; i < UWM_TS_RPT_NUM; i++)
    {
        if (strcmp(rpt_names[i], name) == 0)
            return i;
    }
    return -1;
}

/* One op class of a Channel Preference TLV: class 81, channels 1.., the
 * preference byte 0xF0. */
static void
chpref_entry(te_dbuf *b, uint8_t num)
{
    unsigned int i;

    put8(b, 81);
    put8(b, num);
    for (i = 0; i < num; i++)
        put8(b, (uint8_t)(1 + i % 13));
    put8(b, 0xF0);
}

void
uwm_ts_report(uwm_ts_frames *fr, const uint8_t dst[6], const uint8_t peer[6],
              const uint8_t ruid[6], uwm_ts_rpt rpt, uint16_t mid)
{
    static const uint8_t nobody[6] = { 0x02, 0xee, 0xee, 0xee, 0xee, 0xee };
    uint16_t     mtype = UWM_TS_MT_CHPREF_RPT;
    bool         eom = true;
    te_dbuf      v = TE_DBUF_INIT(0);
    te_dbuf      t = TE_DBUF_INIT(0);
    uint8_t      type = TLV_CHANNEL_PREF;
    unsigned int i;

    switch (rpt)
    {
        case UWM_TS_RPT_CHPREF_NO_EOM:
            eom = false;
            /* fall through */
        case UWM_TS_RPT_CHPREF_OPS65:
            te_dbuf_append(&v, ruid, 6);
            put8(&v, 65);
            for (i = 0; i < 65; i++)
                chpref_entry(&v, 1);
            break;

        case UWM_TS_RPT_CHPREF_CH65:
            te_dbuf_append(&v, ruid, 6);
            put8(&v, 1);
            chpref_entry(&v, 65);
            break;

        case UWM_TS_RPT_CHPREF_ENTRY_OVER:
            te_dbuf_append(&v, ruid, 6);
            put8(&v, 2);
            chpref_entry(&v, 1);
            put8(&v, 115);
            put8(&v, 40);       /* 40 channels declared, 2 sent */
            put8(&v, 36);
            put8(&v, 40);
            break;

        case UWM_TS_RPT_CHPREF_SHORT:
            te_dbuf_append(&v, ruid, 3);
            break;

        case UWM_TS_RPT_OPCH_VALID:
        case UWM_TS_RPT_OPCH_NUM255:
        case UWM_TS_RPT_OPCH_NUM0:
        case UWM_TS_RPT_OPCH_SHORT:
        case UWM_TS_RPT_OPCH_OTHER_RUID:
            mtype = UWM_TS_MT_OPCH_RPT;
            type = TLV_OP_CHANNEL_RPT;
            te_dbuf_append(&v, rpt == UWM_TS_RPT_OPCH_OTHER_RUID ? nobody : ruid,
                           6);
            if (rpt == UWM_TS_RPT_OPCH_SHORT)
            {
                v.len = 5;
                break;
            }
            put8(&v, rpt == UWM_TS_RPT_OPCH_NUM255 ? 255 :
                     rpt == UWM_TS_RPT_OPCH_NUM0 ? 0 : 1);
            if (rpt != UWM_TS_RPT_OPCH_NUM0)
            {
                put8(&v, 81);
                put8(&v, 6);
            }
            put8(&v, 20);       /* transmit power EIRP */
            break;

        default:
            TE_FATAL_ERROR("unknown report case %d", rpt);
    }
    uwm_ts_tlv(&t, type, v.ptr, v.len);
    if (eom)
        uwm_ts_tlv(&t, TLV_EOM, NULL, 0);
    uwm_ts_cmdu(fr, dst, peer, mtype, mid, &t);
    te_dbuf_free(&t);
    te_dbuf_free(&v);
}

static const char *bad_names[UWM_TS_BAD_NUM] = {
    [UWM_TS_BAD_TRUNC_HDR] = "trunc_hdr",
    [UWM_TS_BAD_TLV_PAST_END] = "tlv_past_end",
    [UWM_TS_BAD_TLV_HDR_CUT] = "tlv_hdr_cut",
    [UWM_TS_BAD_NO_EOM] = "no_eom",
    [UWM_TS_BAD_VERSION] = "version",
    [UWM_TS_BAD_UNKNOWN_TYPE] = "unknown_type",
    [UWM_TS_BAD_FRAG_GAP] = "frag_gap",
    [UWM_TS_BAD_FRAG_DUP] = "frag_dup",
    [UWM_TS_BAD_FRAG_NO_LAST] = "frag_no_last",
    [UWM_TS_BAD_FRAG_LAST_FIRST] = "frag_last_first",
};

int
uwm_ts_bad_parse(const char *name)
{
    int i;

    for (i = 0; i < UWM_TS_BAD_NUM; i++)
    {
        if (strcmp(bad_names[i], name) == 0)
            return i;
    }
    return -1;
}

/* One 1905 frame with the header fields given as they are. */
static void
raw_frame(uwm_ts_frames *fr, const uint8_t src[6], uint8_t version,
          uint16_t mtype, uint16_t mid, uint8_t frag, uint8_t flags,
          const void *payload, size_t len, size_t hdr_len)
{
    te_dbuf f = TE_DBUF_INIT(0);
    te_dbuf h = TE_DBUF_INIT(0);

    te_dbuf_append(&f, mcast_1905, 6);
    te_dbuf_append(&f, src, 6);
    put16(&f, ETHERTYPE_1905);
    put8(&h, version);
    put8(&h, 0);
    put16(&h, mtype);
    put16(&h, mid);
    put8(&h, frag);
    put8(&h, flags);
    te_dbuf_append(&f, h.ptr, hdr_len < h.len ? hdr_len : h.len);
    if (len > 0)
        te_dbuf_append(&f, payload, len);
    frames_add(fr, f.ptr, f.len);
    te_dbuf_free(&h);
    te_dbuf_free(&f);
}

void
uwm_ts_bad_cmdu(uwm_ts_frames *fr, const uint8_t peer[6], uint16_t mid,
                uwm_ts_bad bad)
{
    static const uint8_t cut[2] = { TLV_AL_MAC, 0x00 };
    uint16_t mtype = UWM_TS_MT_AC_SEARCH;
    uint8_t  version = 0;
    te_dbuf  t = TE_DBUF_INIT(0);
    unsigned int i;

    uwm_ts_tlv(&t, TLV_AL_MAC, peer, 6);
    switch (bad)
    {
        case UWM_TS_BAD_TRUNC_HDR:
            raw_frame(fr, peer, 0, mtype, mid, 0, CMDU_F_LAST, NULL, 0, 4);
            break;

        case UWM_TS_BAD_TLV_PAST_END:
            put8(&t, TLV_MAC);
            put16(&t, 0xFFFF);
            te_dbuf_append(&t, peer, 6);
            raw_frame(fr, peer, 0, mtype, mid, 0, CMDU_F_LAST, t.ptr, t.len,
                      8);
            break;

        case UWM_TS_BAD_TLV_HDR_CUT:
            te_dbuf_append(&t, cut, sizeof(cut));
            raw_frame(fr, peer, 0, mtype, mid, 0, CMDU_F_LAST, t.ptr, t.len,
                      8);
            break;

        case UWM_TS_BAD_NO_EOM:
            raw_frame(fr, peer, 0, mtype, mid, 0, CMDU_F_LAST, t.ptr, t.len,
                      8);
            break;

        case UWM_TS_BAD_VERSION:
        case UWM_TS_BAD_UNKNOWN_TYPE:
            if (bad == UWM_TS_BAD_VERSION)
                version = 0xFF;
            else
                mtype = 0x7FFF;
            uwm_ts_tlv(&t, TLV_EOM, NULL, 0);
            raw_frame(fr, peer, version, mtype, mid, 0, CMDU_F_LAST, t.ptr,
                      t.len, 8);
            break;

        case UWM_TS_BAD_FRAG_GAP:
            raw_frame(fr, peer, 0, mtype, mid, 0, 0, t.ptr, t.len, 8);
            uwm_ts_tlv(&t, TLV_EOM, NULL, 0);
            raw_frame(fr, peer, 0, mtype, mid, 2, CMDU_F_LAST, t.ptr + 9,
                      t.len - 9, 8);
            break;

        case UWM_TS_BAD_FRAG_DUP:
            raw_frame(fr, peer, 0, mtype, mid, 0, 0, t.ptr, t.len, 8);
            raw_frame(fr, peer, 0, mtype, mid, 0, 0, t.ptr, t.len, 8);
            uwm_ts_tlv(&t, TLV_EOM, NULL, 0);
            raw_frame(fr, peer, 0, mtype, mid, 1, CMDU_F_LAST, t.ptr + 9,
                      t.len - 9, 8);
            break;

        case UWM_TS_BAD_FRAG_NO_LAST:
            for (i = 0; i < 255; i++)
                raw_frame(fr, peer, 0, mtype, mid, (uint8_t)i, 0, t.ptr,
                          t.len, 8);
            break;

        case UWM_TS_BAD_FRAG_LAST_FIRST:
            uwm_ts_tlv(&t, TLV_EOM, NULL, 0);
            raw_frame(fr, peer, 0, mtype, mid, 1, CMDU_F_LAST, t.ptr + 9,
                      t.len - 9, 8);
            raw_frame(fr, peer, 0, mtype, mid, 0, 0, t.ptr, 9, 8);
            break;

        default:
            TE_FATAL_ERROR("unknown broken-frame case %d", bad);
    }
    te_dbuf_free(&t);
}

void
uwm_ts_search_ex(uwm_ts_frames *fr, const uint8_t peer[6], uint16_t mid,
                 const uwm_ts_search_opt *opt)
{
    static const uint8_t role_registrar = 0x00;
    static const uint8_t svc_agent[2] = { 1, 0x01 };
    static const uint8_t svc_ctrl[2] = { 1, 0x00 };
    static const uint8_t profile_1 = 0x01;
    uint8_t band = (uint8_t)opt->band;
    te_dbuf t = TE_DBUF_INIT(0);

    if (opt->al_mac)
        uwm_ts_tlv(&t, TLV_AL_MAC, peer, 6);
    uwm_ts_tlv(&t, TLV_SEARCHED_ROLE, &role_registrar, 1);
    if (opt->band >= 0)
        uwm_ts_tlv(&t, TLV_FREQ_BAND, &band, 1);
    if (opt->services)
    {
        uwm_ts_tlv(&t, TLV_SUPP_SERVICE, svc_agent, sizeof(svc_agent));
        uwm_ts_tlv(&t, TLV_SRCH_SERVICE, svc_ctrl, sizeof(svc_ctrl));
    }
    if (opt->profile)
        uwm_ts_tlv(&t, TLV_PROFILE, &profile_1, 1);
    uwm_ts_tlv(&t, TLV_EOM, NULL, 0);
    uwm_ts_cmdu(fr, mcast_1905, peer, UWM_TS_MT_AC_SEARCH, mid, &t);
    te_dbuf_free(&t);
}

void
uwm_ts_search(uwm_ts_frames *fr, const uint8_t peer[6], uint16_t mid)
{
    uwm_ts_search_opt opt = UWM_TS_SEARCH_DEFAULT;

    uwm_ts_search_ex(fr, peer, mid, &opt);
}

int
uwm_ts_m1_case_parse(const char *name)
{
    static const char *names[] = {
        [UWM_TS_M1_VALID] = "valid",
        [UWM_TS_M1_FIT] = "fit",
        [UWM_TS_M1_OVER1] = "over1",
        [UWM_TS_M1_OVERMAX] = "overmax",
        [UWM_TS_M1_SHORT_HDR] = "short_hdr",
        [UWM_TS_M1_MAC_LEN5] = "mac_len5",
        [UWM_TS_M1_AUTH_LEN1] = "auth_len1",
        [UWM_TS_M1_RFB_LEN0] = "rfb_len0",
    };
    size_t i;

    for (i = 0; i < TE_ARRAY_LEN(names); i++)
    {
        if (strcmp(name, names[i]) == 0)
            return (int)i;
    }
    return -1;
}

/* A WSC attribute whose header says @p declared bytes. */
static void
attr(te_dbuf *b, uint16_t id, const void *val, size_t len, size_t declared)
{
    put16(b, id);
    put16(b, (uint16_t)declared);
    if (len > 0)
        te_dbuf_append(b, val, len);
}

void
uwm_ts_m1(uwm_ts_frames *fr, const uint8_t dst[6], const uint8_t peer[6],
          const uint8_t ruid[6], const uwm_ts_radio *radio,
          uwm_ts_m1_case mcase, uint16_t mid)
{
    static const uint8_t version = 0x10;
    static const uint8_t msg_m1 = WSC_M1;
    static const uint8_t auth_wpa2_psk[2] = { 0x00, 0x20 };
    static const uint8_t rf_24 = 0x01;
    static const char    dev_name[] = "uwm-ts";
    uint8_t              zeros[192] = { 0 };
    uint8_t              pub[192];
    te_dbuf              basic = TE_DBUF_INIT(0);
    te_dbuf              a = TE_DBUF_INIT(0);
    te_dbuf              t = TE_DBUF_INIT(0);
    size_t               dn = sizeof(dev_name) - 1;
    unsigned int         i;
    unsigned int         j;

    /* AP Radio Basic Capabilities: ruid, max BSS, op classes; each op
     * class: number, max EIRP 20, non-operable channels and their list */
    te_dbuf_append(&basic, ruid, 6);
    put8(&basic, radio->num_bss);
    put8(&basic, radio->op_class_num);
    for (i = 0; i < radio->op_present; i++)
    {
        put8(&basic, (uint8_t)(81 + i));
        put8(&basic, 20);
        put8(&basic, radio->num_channels);
        for (j = 0; j < radio->ch_present; j++)
            put8(&basic, (uint8_t)(1 + j));
    }
    if (!radio->cap_last)
        uwm_ts_tlv(&t, TLV_RADIO_BASIC_CAP, basic.ptr, basic.len);

    attr(&a, WSC_VERSION, &version, 1, 1);
    attr(&a, WSC_MSG_TYPE, &msg_m1, 1, 1);
    attr(&a, WSC_UUID_E, zeros, 16, 16);
    if (mcase == UWM_TS_M1_MAC_LEN5)
        attr(&a, WSC_MAC, peer, 5, 5);
    else
        attr(&a, WSC_MAC, peer, 6, 6);
    attr(&a, WSC_NONCE_E, zeros, 16, 16);
    /*
     * The public key must be one the controller can derive a DH secret
     * with, or it gives up on the M2 before it sends it. 2 = g^1 of the
     * 1536-bit MODP group: a valid public key, for a test peer only.
     */
    memset(pub, 0, sizeof(pub));
    pub[sizeof(pub) - 1] = 2;
    attr(&a, WSC_PUB_KEY, pub, 192, 192);
    if (mcase == UWM_TS_M1_AUTH_LEN1)
        attr(&a, WSC_AUTH_FLAGS, &auth_wpa2_psk[1], 1, 1);
    else
        attr(&a, WSC_AUTH_FLAGS, auth_wpa2_psk, 2, 2);
    if (mcase == UWM_TS_M1_RFB_LEN0)
        attr(&a, WSC_RF_BANDS, NULL, 0, 0);
    else
        attr(&a, WSC_RF_BANDS, &rf_24, 1, 1);

    switch (mcase)
    {
        case UWM_TS_M1_FIT:
            attr(&a, WSC_DEV_NAME, dev_name, dn, dn);
            break;
        case UWM_TS_M1_OVER1:
            attr(&a, WSC_DEV_NAME, dev_name, dn, dn + 1);
            break;
        case UWM_TS_M1_OVERMAX:
            attr(&a, WSC_DEV_NAME, dev_name, dn, 0xfff0);
            break;
        case UWM_TS_M1_SHORT_HDR:
            put16(&a, WSC_DEV_NAME);
            break;
        default:
            break;
    }
    uwm_ts_tlv(&t, TLV_WSC, a.ptr, a.len);
    if (radio->cap_last)
        uwm_ts_tlv(&t, TLV_RADIO_BASIC_CAP, basic.ptr, basic.len);
    uwm_ts_tlv(&t, TLV_EOM, NULL, 0);
    uwm_ts_cmdu(fr, dst, peer, UWM_TS_MT_AC_WSC, mid, &t);
    te_dbuf_free(&basic);
    te_dbuf_free(&a);
    te_dbuf_free(&t);
}

void
uwm_ts_big_tlvs(te_dbuf *tlvs, unsigned int sap_frags)
{
    /* enough bytes for sap_frags - 1 full SAP fragments and some more */
    size_t   want = (size_t)(sap_frags > 0 ? sap_frags - 1 : 0) *
                    SAP_FRAGMENT + 5000;
    uint8_t *val = calloc(1, 0xffff);

    if (val == NULL)
        TE_FATAL_ERROR("out of memory");
    memcpy(val, wfa_oui, sizeof(wfa_oui));
    while (want > 0)
    {
        size_t len = want > 0xffff ? 0xffff : want;

        if (len < sizeof(wfa_oui))
            len = sizeof(wfa_oui);
        uwm_ts_tlv(tlvs, TLV_VENDOR, val, len);
        want -= want > len ? len : want;
    }
    uwm_ts_tlv(tlvs, TLV_EOM, NULL, 0);
    free(val);
}

void
uwm_ts_frames_interleave(uwm_ts_frames *out, uwm_ts_frames *per_sender,
                         size_t n)
{
    size_t *off = calloc(n, sizeof(*off));
    size_t  round;
    size_t  i;
    bool    any = true;

    if (off == NULL)
        TE_FATAL_ERROR("out of memory");
    for (round = 0; any; round++)
    {
        any = false;
        for (i = 0; i < n; i++)
        {
            if (round >= per_sender[i].n)
                continue;
            frames_add(out, per_sender[i].data.ptr + off[i],
                       per_sender[i].lens[round]);
            off[i] += per_sender[i].lens[round];
            any = true;
        }
    }
    free(off);
}

/* ------------------------------------------------------------------ */
/* Mutation                                                            */
/* ------------------------------------------------------------------ */

/* Offset of the first TLV in a one-frame CMDU: Ethernet 14 + CMDU 8. */
#define CMDU_TLV_OFF    22

static uint32_t
rnd(uint32_t *s)
{
    uint32_t x = *s;

    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *s = x;
    return x;
}

void
uwm_ts_mutate(const uwm_ts_frames *seed, uwm_ts_frames *out, uint32_t *rng,
              uint16_t mid, te_string *what)
{
    static const uint8_t  bytes[] = { 0x00, 0x01, 0x7f, 0x80, 0xfe, 0xff };
    static const uint16_t lens[] = { 0x0000, 0x0001, 0x00ff, 0x0100,
                                     0x7fff, 0x8000, 0xfffe, 0xffff };
    uint8_t      f[UWM_TS_FRAG_PAYLOAD + 64];
    size_t       flen = seed->lens[0];
    size_t       len_off[64];
    unsigned int nlen = 0;
    unsigned int ops;
    unsigned int i;
    size_t       p;

    if (flen > sizeof(f))
        flen = sizeof(f);
    memcpy(f, seed->data.ptr, flen);
    f[18] = (uint8_t)(mid >> 8);
    f[19] = (uint8_t)mid;

    for (p = CMDU_TLV_OFF; p + 3 <= flen && nlen < TE_ARRAY_LEN(len_off);)
    {
        size_t l = ((size_t)f[p + 1] << 8) | f[p + 2];

        if (f[p] == TLV_EOM)
            break;
        len_off[nlen++] = p + 1;
        p += 3 + l;
    }

    ops = 1 + rnd(rng) % 3;
    for (i = 0; i < ops && flen > CMDU_TLV_OFF; i++)
    {
        size_t   at = CMDU_TLV_OFF + rnd(rng) % (flen - CMDU_TLV_OFF);
        uint16_t l;

        switch (rnd(rng) % 5)
        {
            case 0:
                f[at] ^= (uint8_t)(1u << (rnd(rng) % 8));
                te_string_append(what, "bit@%zu ", at);
                break;

            case 1:
            case 2:
                f[at] = bytes[rnd(rng) % TE_ARRAY_LEN(bytes)];
                te_string_append(what, "byte@%zu=%#x ", at, f[at]);
                break;

            case 3:
                if (nlen == 0)
                    break;
                at = len_off[rnd(rng) % nlen];
                l = rnd(rng) % 2 ? lens[rnd(rng) % TE_ARRAY_LEN(lens)] :
                                   (uint16_t)rnd(rng);
                f[at] = (uint8_t)(l >> 8);
                f[at + 1] = (uint8_t)l;
                te_string_append(what, "len@%zu=%#x ", at, l);
                break;

            case 4:
                flen = at;
                te_string_append(what, "cut@%zu ", at);
                break;
        }
    }
    frames_add(out, f, flen);
}
