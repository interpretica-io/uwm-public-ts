# Traceability

| Requirement | Tests |
|---|---|
| REQ-WSC-1 | wsc/m1_attr_walk |
| REQ-WSC-2 | wsc/m1_num_bss |
| REQ-WSC-3 | wsc/m1_attr_len |
| REQ-WSC-4 | wsc/m1_attr_walk (fit), wsc/m1_num_bss (1), deployment/smoke |
| REQ-WSC-5 | wsc/m1_op_classes |
| REQ-AC-1 | autoconf/search_fields (valid, band5, band6, no_services, no_profile) |
| REQ-AC-2 | autoconf/search_fields (no_al_mac, no_band, band_bad) |
| REQ-AC-3 | autoconf/search_repeat |
| REQ-AC-4 | autoconf/m1_order |
| REQ-AC-5 | autoconf/many_peers |
| REQ-AC-6 | autoconf/radios |
| REQ-AC-7 | autoconf/node_race, autoconf/many_peers |
| REQ-1905-1 | ieee1905/malformed (trunc_hdr, tlv_past_end, tlv_hdr_cut, no_eom, version, unknown_type) |
| REQ-1905-2 | ieee1905/malformed (frag_gap, frag_dup, frag_no_last, frag_last_first) |
| REQ-CMDU-1 | cmdu/channel_reports (chpref_*) |
| REQ-CMDU-2 | cmdu/channel_reports (opch_*) |
| REQ-CMDU-3 | cmdu/topology (valid, no_profile, no_op_bss, ssid_other, short_devinfo) |
| REQ-CMDU-4 | cmdu/topology (radios255, bss255) |
| REQ-CMDU-5 | cmdu/ap_cap_report |
| REQ-CMDU-6 | cmdu/topo_notif |
| REQ-CMDU-7 | cmdu/client_cap |
| REQ-FUZZ-1 | fuzz/cmdu_mutate |
| REQ-SAP-1 | sap/fragment_interleave |
| REQ-SAP-2 | sap/fragment_interleave (daemon=fixed) |
| REQ-SAP-3 | sap/single_large_sdu |
| REQ-AV-1 | autoconf/*, wsc/*, cmdu/*, sap/*, ieee1905/* |
| REQ-AV-2 | wsc/*, sap/* with san=asan |
| REQ-DEP-1 | deployment/dut_up |
| REQ-DEP-2 | deployment/install_manifest |
| REQ-HOST-1..4 | host-baseline/accounts, account_integrity, fs_perm, proc_owners |

| Test | Requirements |
|---|---|
| deployment/install_manifest | REQ-DEP-2 |
| deployment/dut_up | REQ-DEP-1 |
| deployment/smoke | REQ-WSC-4, REQ-AV-1 |
| wsc/m1_attr_walk | REQ-WSC-1, REQ-WSC-4, REQ-AV-1, REQ-AV-2 |
| wsc/m1_num_bss | REQ-WSC-2, REQ-WSC-4, REQ-AV-1, REQ-AV-2 |
| wsc/m1_attr_len | REQ-WSC-3, REQ-AV-1 |
| wsc/m1_op_classes | REQ-WSC-5, REQ-AV-1, REQ-AV-2 |
| autoconf/search_fields | REQ-AC-1, REQ-AC-2, REQ-AV-1, REQ-AV-2 |
| autoconf/search_repeat | REQ-AC-3, REQ-AV-2 |
| autoconf/m1_order | REQ-AC-4, REQ-AV-1, REQ-AV-2 |
| autoconf/many_peers | REQ-AC-5, REQ-AV-2 |
| autoconf/radios | REQ-AC-6, REQ-AV-1, REQ-AV-2 |
| autoconf/node_race | REQ-AC-7, REQ-AV-1 |
| cmdu/channel_reports | REQ-CMDU-1, REQ-CMDU-2, REQ-AV-1, REQ-AV-2 |
| cmdu/topology | REQ-CMDU-3, REQ-CMDU-4, REQ-AV-1 |
| cmdu/topo_notif | REQ-CMDU-6, REQ-AV-1 |
| cmdu/ap_cap_report | REQ-CMDU-5, REQ-AV-1 |
| cmdu/client_cap | REQ-CMDU-7, REQ-AV-1 |
| fuzz/cmdu_mutate | REQ-FUZZ-1, REQ-AV-1, REQ-AV-2 |
| ieee1905/malformed | REQ-1905-1, REQ-1905-2, REQ-AV-1, REQ-AV-2 |
| sap/fragment_interleave | REQ-SAP-1, REQ-SAP-2, REQ-AV-1, REQ-AV-2 |
| sap/single_large_sdu | REQ-SAP-3, REQ-AV-1 |

No requirement is without a test or an exclusion reason.
