# Security test ideas

| ID | Idea | Source | Result |
|---|---|---|---|
| I-1 | Attribute length over the TLV by 1, by 0xFFF0, a truncated attribute header | T-2, F-2 | wsc/m1_attr_walk |
| I-2 | num_bss at 0..max boundaries: 1, 23, 24, 25, 255 | T-3, F-3 | wsc/m1_num_bss (0 excluded: no AKM loop runs) |
| I-3 | Wrong lengths of fixed-size attributes | T-4, F-4 | wsc/m1_attr_len |
| I-4 | num_bss in other handlers (capability report) | variant hunt F-3 | rejected for now: stored only, no index use found; open question Q-3 |
| I-5 | 2 and 3 concurrent peers; 2 and 6 SAP fragments per SDU | T-1, F-1 | sap/fragment_interleave |
| I-6 | Daemon fix alone, controller fix alone | F-1 | sap/fragment_interleave daemon x ctrl iterations |
| I-7 | One large SDU, no concurrency | control for F-1 | sap/single_large_sdu |
| I-8 | Does the corruption of F-3 reach the DB | F-3 | rejected as a test: not deterministic in content; kept as evidence in findings-intake.md |
| I-9 | Onboarding by a spoofed agent and reading M2 credentials | T-5 | rejected: protocol design of profile 1/2, not a defect of the code (D-9) |
| I-10 | Local writes to the SAP socket | T-6 | rejected: needs local access in the controller's namespace; out of the adjacent-attacker scope (D-9) |
| I-12 | num_channels at 64, 65, 255 and op_class_num past the TLV in the AP Radio Basic Capabilities TLV of an M1; 65 op classes as the control of the existing EM_MAX_OPCLASS check | variant hunt F-2, F-5 | wsc/m1_op_classes |
| I-13 | Search with each field missing or a reserved band | T-8 | autoconf/search_fields |
| I-14 | Repeated Search, M1 with no Search, repeated M1, M1 for the radio of another peer | T-8 | autoconf/search_repeat, autoconf/m1_order |
| I-15 | Peers at and past EM_MAX_DEVICES (8, 16, 17, 24); radios at and past EM_MAX_BANDS (3, 4) | T-8 | autoconf/many_peers, autoconf/radios |
| I-16 | Channel Preference Report and vendor operational BSS TLV walks | variant hunt | not yet: open PRs #971, #989, #865 and #981 fix them; candidates for regression guards once merged |
| I-17 | Cut CMDU header, TLV past the frame, cut TLV header, no End of Message, unknown version and type; fragment gap, duplicate, no last, last first | T-9 | ieee1905/malformed |
| I-18 | Many (source, message id) reassembly entries at once: memory of ieee1905 | T-9 | rejected for now: the entries expire after 3 to 6 s, so the memory is bounded by the link rate, as for any flood; recorded in open questions Q-7 |
| I-19 | Channel Preference Report: 65 op classes, 65 channels, an entry past the TLV, a 3-byte TLV, no End of Message; Operating Channel Report: 255 and 0 op classes, a 5-byte TLV, an unknown radio | T-10, variant hunt F-2 and F-5 | cmdu/channel_reports |
| I-20 | Topology Notification with a short Client Association Event TLV, no AL MAC, a TLV past the message | T-10 | cmdu/topo_notif (reachable since the suite answers the Topology Query, D-15) |
| I-21 | Topology Response: AP Operational BSS with more radios or BSSs than it holds | T-1, variant of F-3 | cmdu/topology (known: K-1) |
| I-22 | AP Capability Report: Wi-Fi 6 roles past roles[2], 255 channels | T-1, variant of F-5 | cmdu/ap_cap_report (known: K-2) |
| I-23 | Seeded mutation of the CMDUs an agent sends | T-1, T-3 | fuzz/cmdu_mutate (D-16) |
| I-24 | A long, coverage-guided fuzz campaign of the controller over the 1905 link | T-1 | not yet: needs a coverage build and a harness that feeds back over the link; the seeded mutation of I-23 runs in the default profile |
| I-25 | Many radios in topo_sync_pending at once while new radios are onboarded: the threads of the nodes and the listener walk m_em_map together | T-11, from the many_peers 17 crash | autoconf/node_race (F-8, D-17) |
| I-26 | Client Capability Report: a frame body at and past EM_MAX_FRAME_BODY_LEN, a failed result, a Client Info TLV of 6 bytes, an empty or missing Client Capability Report TLV | T-10 | cmdu/client_cap |
| I-11 | The attribute walk of handle_encrypted_settings (agent side) | variant hunt F-2 | rejected: the agent decrypts the M2 with its session key first, so the attacker of T-2 cannot shape it; the agent is not under test |
