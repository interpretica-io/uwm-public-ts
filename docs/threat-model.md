# Threat model

## Assets
- A1 availability of the mesh controller (onboarding, steering, configuration);
- A2 integrity of the controller's data model and DB;
- A3 network credentials sent in M2 (not attacked here, see S-3).

## Entry points
| EP | Who reaches it | Auth |
|---|---|---|
| EP1 1905 CMDUs to the AL MAC or the 1905 multicast address, through ieee1905 | any host on the LAN bridge or a Wi-Fi client of the gateway | none (EasyMesh profiles 1 and 2) |
| EP2 AL SAP sockets | local processes in the controller's namespace | file permissions |

## Threats (STRIDE)
| ID | EP | Threat | CWE | Asset | Control claimed | Test |
|---|---|---|---|---|---|---|
| T-1 | EP1 | Spoofed agents send large CMDUs at the same time; SAP fragments interleave; the controller terminates (D) | CWE-362, CWE-248 | A1 | none | sap/fragment_interleave |
| T-2 | EP1 | An M1 attribute longer than its TLV makes the attribute walk read past the message (D, I) | CWE-125, CWE-191 | A1 | TLV length check one level up | wsc/m1_attr_walk |
| T-3 | EP1 | num_bss from the peer indexes m_bss[24]: write past the data model (T, D) | CWE-787, CWE-129 | A1, A2 | none | wsc/m1_num_bss |
| T-4 | EP1 | Fixed-size WSC attributes with a shorter length read the next attribute (I) | CWE-125 | A2 | none | wsc/m1_attr_len |
| T-7 | EP1 | An op class with more than 64 channels, or op classes past the TLV, in the AP Radio Basic Capabilities TLV of an M1: stack write and read past the message (T, D) | CWE-121, CWE-125 | A1 | none | wsc/m1_op_classes |
| T-8 | EP1 | Onboarding out of order: M1 with no Search, repeated M1, M1 for the radio of another peer, more peers or radios than the data model holds (D, T) | CWE-372, CWE-770 | A1, A2 | data model lookups by AL MAC and radio id; EM_MAX_DEVICES, EM_MAX_BANDS | autoconf/* |
| T-9 | EP1 | Broken CMDU headers, TLVs and fragment chains make ieee1905 panic or keep state forever (D) | CWE-20, CWE-400 | A1 | parser of ieee1905-rs; reassembly entries expire after 3 to 6 s | ieee1905/malformed |
| T-10 | EP1 | Channel reports of an onboarded agent with counts past the parser's arrays or TLVs past their bounds (D, T) | CWE-125, CWE-787 | A1, A2 | bounds in handle_channel_pref_tlv_ctrl and handle_op_channel_report | cmdu/channel_reports |
| T-11 | EP1 | Many agents onboard and leave their radios waiting for topology: the threads of the nodes and the listener walk the node map at the same time and the controller crashes (D) | CWE-362, CWE-476 | A1 | m_mutex, held only by create_node and delete_node | autoconf/node_race (F-8) |
| T-5 | EP1 | Spoofing an agent and onboarding (S) | CWE-306 | A3 | none in profile 1/2 by design | not tested, S-3 |
| T-6 | EP2 | A local process writes to the SAP socket | CWE-732 | A1 | socket permissions | not tested, S-4 |

## Rating
T-1, T-2, T-3: adjacent network, no privileges, no user action; impact is availability of the controller (T-3 also corrupts its data model and, as observed, rows of the DB). CVSS-like AV:A/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:H for T-3, AV:A/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H for T-1 and T-2. No code execution was shown: the T-3 write has fixed strings at fixed strides.
