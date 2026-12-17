# uwm-ts

A [Test Environment](https://github.com/interpretica-io/test-environment)
suite for the EasyMesh controller of RDK-B,
[rdkcentral/unified-wifi-mesh](https://github.com/rdkcentral/unified-wifi-mesh),
with [rdkcentral/ieee1905-rs](https://github.com/rdkcentral/ieee1905-rs) in
front of it, as RDK-B runs them: ieee1905 on the AL interface, the
controller built with `AL_SAP`, the two joined by the AL SAP sockets.

The DUT runs in a Docker container on an internal network. The attacker
agent sends IEEE 1905.1 frames from the host side of that network's
bridge, as any host on the LAN segment can. The upstream builds are the
known-bad control and the fixed builds run next to them.

| Group | What it checks |
|---|---|
| host-baseline | accounts, account integrity, file permissions and process owners of the IUT agent |
| deployment | the build set, the DUT coming up as RDK-B starts it, onboarding of a new agent |
| autoconf | onboarding in and out of order: the fields of a Search, repeated Searches, an M1 with no Search, a repeated M1, an M1 for another peer's radio, many peers, more radios than a device holds, radios that wait for topology while new radios come (F-8) |
| wsc | WSC M1 with an attribute past the WSC TLV, a radio with more BSSs than the data model holds, fixed-size attributes of another length, op classes with more channels than the parser holds |
| cmdu | CMDUs of an onboarded agent: the Topology Response to the controller's query, Topology Notifications, AP Capability Reports, Client Capability Reports, Channel Preference and Operating Channel Reports, with counts past the parsers' arrays and short TLVs |
| sap | large SDUs of several peers at the same time over the AL SAP, and one at a time |
| ieee1905 | broken CMDU headers, TLVs and fragment chains sent to ieee1905 |
| fuzz | seeded mutants of a Search, an M1, a Topology Response, an AP Capability Report and an Operating Channel Report against the fixed controller with ASan |

## How it reaches the DUT

No test runs a script. The DUT container and its two processes are driven
with tsf-container (`tapi_container_run`, `tapi_container_job_exec`,
`tapi_container_job_filter`). The Docker network is the one exception, a
single `docker network` program with an argv array (docs/decisions.md
D-5). The agent library `agent/rpcs_uwm` adds two RPCs:

- `uwm_l2_send`: send whole Ethernet frames through a packet socket. The
  frames, TLVs and WSC attributes are built on the engine
  (`uwm-ts/lib/uwm_ts_wire.c`).
- `uwm_proc_owners`: the UIDs of every process, for the host baseline.

## Build set

`harness/build-lab.sh <uwm-src> <uwm-fixed-src> <i1905-src>
<i1905-fixed-src> <out>` builds two ieee1905 binaries and four controllers
(upstream and fixed, each plain and with ASan) and stages the seed state.
`<out>` is `UWM_TS_BUILD` of the run (default `$HOME/aob/uwm-ts-build`),
the image is `UWM_TS_IMAGE` (default `aob-uwm:24.04`).

## Run

TE next to the suite (`../test-environment`), both agents local and root:

    ./scripts/run.sh --cfg=localhost

`harness/gen-trc.py` writes `conf/trc.xml` from the package files and the
expected results. `scripts/check-ts-xml.py .` must print OK.

## Documents

`docs/` holds the requirements, the threat model, the findings and the
decisions the suite is built from.
