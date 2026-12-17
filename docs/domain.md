# Domain

## Product
- **unified-wifi-mesh** (rdkcentral, Apache-2.0) is the Wi-Fi EasyMesh controller and agent of RDK-B. Under test: the controller, `onewifi_em_ctrl`.
- **ieee1905-rs** (rdkcentral, Apache-2.0) is the IEEE 1905.1 abstraction layer daemon. RDK-B recipes build the controller with `-DAL_SAP` and run `ieee1905` beside it .
- The controller does not read the wire itself in this configuration. The daemon receives 1905 CMDUs, reassembles them and passes each one as an SDU over a Unix socket (the AL SAP). `libalsap` in the controller reassembles the SAP fragments.
- Class: home gateway / Wi-Fi mesh controller. When it fails, the mesh stops being managed: no onboarding of new agents, no steering, no configuration changes. Wi-Fi itself (OneWifi, hostapd) keeps working.

## Actors
| Actor | Trusted for |
|---|---|
| Gateway operator | configuration of the controller (DB, CLI) |
| EasyMesh agent (extender) | onboarding through WSC M1/M2; topology and capability reports |
| Any host on the 1905 segment (LAN bridge, Wi-Fi clients of the gateway) | nothing: 1905 has no authentication in EasyMesh profiles 1 and 2 |

## Interfaces
| Interface | Spec | In this suite |
|---|---|---|
| 1905 CMDUs on Ethernet (ethertype 0x893a, multicast 01:80:c2:00:00:13) | IEEE 1905.1-2013, Wi-Fi EasyMesh R5 | attacked |
| AL SAP: SDUs over Unix sockets between ieee1905 and the controller | ieee1905-rs `al_sap.rs`, uwm `src/al-sap` | reached through the daemon |
| WSC attributes inside the WSC TLV (M1, M2) | Wi-Fi Simple Configuration 2.0.7 | attacked |
| Controller DB (SQLite) | none | state of the DUT, reset per test |

## Data
- Network SSIDs and passphrases (in the DB, and sent to agents in M2). Secret.
- Topology and device data model (DeviceList, RadioList, OperatingClassList). Integrity-relevant: the controller acts on it.

## Lifecycle
Install (recipe, not reproduced: decision D-3), first start (DB load, SAP registration), normal operation (search, onboarding, reports), restart (state from DB). The suite covers first start and normal operation, and checks that a crash or corruption does not persist (DB written after an attack).

## Standards
- IEEE 1905.1 and Wi-Fi EasyMesh R5 for message and TLV formats.
- WSC 2.0.7 for attribute formats (type, length, value; lengths fixed for some attributes).
- ETSI EN 303 645 provision 5.6 (minimise exposed attack surface) and 5.9 (resilience to outages) as the source of the availability requirements. Decision D-1.

## Domain pitfalls
- TLV and attribute walks that trust a declared length (uwm develop bounded the attribute walk of `handle_wsc_m2`, not the one of `handle_wsc_m1`).
- Counts taken from a peer and used as an array index (num_bss, number of op classes, radios).
- Reassembly of fragments from several senders through one channel.
- Asserts on peer input.
