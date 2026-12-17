# Decisions

## D-1 Standards
ETSI EN 303 645 provisions 5.6 and 5.9 as the source of the availability requirements; IEEE 1905.1, EasyMesh R5 and WSC 2.0.7 for the formats. No certification target.

## D-2 How the DUT is run: tsf-container
Options: run the controller as a tapi_job on the IUT host (its libraries are only in the build image); a VM; a container. Choice: a Docker container started with `tapi_container_run()`, with the two processes started inside with `tapi_container_job_exec()` and read through `tapi_container_job_filter()`. Why: the build image has every runtime dependency; a fresh container per test resets the DB and the SAP sockets; rollback is `tapi_container_remove()`. Verified by deployment/dut_up.

## D-3 Deployment is the RDK-B configuration, not the recipe
The Yocto recipe is not reproduced (no RDK-B image in the lab). The suite reproduces what the recipe selects: the controller built with WITH_SAP=1 (AL_SAP), ieee1905 started first on the AL interface with the SAP socket paths the controller is built with (`/tmp/al_em_ctrl_data_socket`, `/tmp/al_em_ctrl_control_socket`). The AL MAC of the lab is 02:01:02:01:00:01.

## D-4 Topology: an internal Docker network and a host-side attacker agent
The DUT sits on an internal Docker network (`uwm-ts`, bridge `uwmts0`, no route out). The attacker agent sends 1905 frames from the host side of the bridge with its own RPC (`uwm_l2_send`, a packet socket). The bridge forwards them to the container as a LAN switch would. The internal network keeps the controller's TCP ports off the lab LAN.

## D-5 The Docker network is created with the docker CLI (exception to the hard rule)
Need: create and remove one Docker network. Checked: tapi_container (no network create; its runtime escape hatch needs a running container), tapi_cfg (no Docker objects), a native RPC (Docker's API is a socket the agent could speak, but a client of the Docker HTTP API for one call is not worth a module). Command: `docker network create --internal -o com.docker.network.bridge.name=uwmts0 uwm-ts`, run once in the prologue through `tapi_job_simple_create()` with an argv array, no shell; `docker network rm uwm-ts` in the epilogue. Output is not parsed: only the exit status is checked (`uwm_ts_net_ensure()` in lib/uwm_ts.c).

## D-6 Frames are built on the engine
The 1905 frames, TLVs and WSC attributes are built in lib/uwm_ts_wire.c (pure logic). The agent only sends whole frames. A test reads what it sends as typed parameters.

## D-8 Short-frame assert out of scope
The assert on the frame length in the raw-socket receive path of em_ctrl.cpp is reached only by builds without AL_SAP. RDK-B ships AL_SAP. Recorded, not tested.

## D-9 Protocol-design issues are not tested
Spoofed onboarding (T-5) and local SAP writes (T-6) are properties of the design and of local access, not defects of the code under test.

## D-10 Evidence that the test reached its target
No uprobes: the binaries in the container are not reachable by the agent's tracefs without host PID namespace work. Instead each test requires the controller's own log line of the code under test: "Received autoconfig wsc m1" for wsc tests (handle_autoconfig_wsc_m1 ran), "Recieved AKMs" for num_bss (the AKM loop ran), "Fragment out of order" or the daemon's SAP send count for sap tests. Without it the test fails with `trace.target-not-reached`. The ASan stack frames name the function on a crash. Coverage and strace layers are `trace.not-assessed` (recorded per test).

## D-11 Builds
Four controllers: upstream and fixed, each plain and with ASan (the upstream makefile adds ASan; plain is the same makefile without the sanitizer flags, as the autotools build of RDK-B). Two daemons: upstream and fixed. `harness/build-lab.sh` builds them into `UWM_TS_BUILD`. The test parameter `san` picks plain or ASan: the plain build shows what a gateway sees (a SIGSEGV, silent corruption), the ASan build shows where.

## D-12 "Still serves" means an M2 was sent
See Q-4. After an attack the test sends a Topology Discovery, a Search and a valid M1 from a new peer, and waits for the controller's line `autoconfig wsc m2 send, len`.
Until 2026-12-17 the suite waited for any line with `create_autoconfig_wsc_m2_msg`, and its M1 carried a public key of zeros. The controller then logged `create_autoconfig_wsc_m2_msg: Keys computation failed` and sent no M2, and the suite counted that line as an M2. So the results before that day show that the controller accepted the M1 and began the M2, not that it sent one, and the controller never went on to the topology exchange. The M1 now carries the public key 2 (g^1 of the 1536-bit MODP group, valid for OpenSSL, for a test peer only), the controller derives the keys and sends the M2, and the line of a failed M2 (`Keys computation failed`, a failed validation, a failed send) is a separate line kind.
The new peer sends its M1 up to 3 times, as an agent does when no M2 comes: the controller makes the data model of a new peer in the background and drops an M1 that arrives first (seen on the lab after a peer with 65 op classes, when the DB update took longer than the 1 s the suite waits after the Search).

## D-13 Builds of the autoconf, cmdu and ieee1905 groups
Context: the wsc and sap groups run every build because they compare a defect with its fix. The autoconf, cmdu and ieee1905 groups test behaviour no fix of this suite touches.
Options: every build; one build.
Choice: the upstream controller with ASan (a memory error shows as a sanitizer report, not only as a crash). ieee1905 runs both daemons, because the daemon fix changes how SAP fragments are sent.
Consequence: a defect that shows only on the plain build is missed there; the wsc and sap groups still run the plain build.
Verified by: the ctrl, san and daemon values in the logs of each iteration.

## D-14 The SAP interleave test runs both controller builds and counts "no interleave" apart
Context: the interleave of F-1 is a race in ieee1905. It shows only when a write of a SAP fragment has to wait for the reader: then another task takes the writer lock between two fragments of one SDU. On the lab x86 host the plain controller drains the socket at once; in the full run of 2026-12-17 it saw no fragment out of order in any iteration, and SDUs of 2 SAP fragments did not interleave with either build. The ASan controller (a slower reader, like a small CPU) interleaved SDUs of 6 fragments and ended in std::terminate.
Options: run only the ASan build; run both and report the plain build as not reached.
Choice: both builds, 3 and 6 peers, SDUs of 6 SAP fragments, 20 rounds. With the upstream daemon, an iteration in which no fragment came out of order fails with trace.target-not-reached instead of passing, and the TRC records where the lab did not reach it.
Consequence: a pass with the upstream daemon always means the controller met interleaved fragments and survived them.
Verified by: the artifact of each iteration (SDUs sent, fragments out of order, packets dropped) and the chart uwm-sap/out_of_order.

## D-15 The cmdu group follows the controller's onboarding after the M2
Context: with a real M2 (D-12) the controller sends a Topology Query and waits in topo_sync_pending for the Topology Response, then asks for capabilities and channel preferences. Its parsers for these messages were never reached before.
Options: send each message without the query; answer the query of the controller.
Choice: cmdu/topology waits for the line `Topology Query (n) Sent` and answers it, because the controller parses a Topology Response in full only while it waits for one. The AP Capability, Channel Preference and Operating Channel Reports are taken in any state, so those tests send them after the M2 without a query. A Topology Response whose Device Information ieee1905 cannot parse never reaches the controller: the daemon's line `Missing DeviceInformation TLV. Discarding` is the evidence of that case.
Consequence: the topology test depends on the controller's timer for the query; it fails with trace.target-not-reached when no query comes in 30 s.
Verified by: the controller lines in the log of each iteration.

## D-16 Fuzzing: seeded mutation on the engine, frames sent by the attacker agent
Context: REQ-FUZZ-1 needs inputs the hand-written cases do not think of. tapi_fuzz drives a fuzzer process on the agent against a local target; the controller here is reached only over the 1905 link, through ieee1905.
Options: tapi_fuzz with a network harness; a mutator in the suite that feeds the existing raw-frame RPC.
Choice: a small mutator in lib/ (uwm_ts_mutate: xorshift32, 1 to 3 changes per mutant: a bit, a boundary byte, a TLV length, a cut). It is engine-side computation, the frames go out through the same RPC as every other test. The seed is a package.xml parameter, so a failing iteration repeats with the same frames, and the mutants of the batch that stopped the controller are an artifact.
Consequence: no coverage feedback: this is a regression-grade random test, not a coverage-guided campaign. A long campaign is left for later (security-ideas I-24).
Verified by: the chart uwm-fuzz/mutants_taken (how many mutants reached the parser of the target) and trace.target-not-reached when none did.

## D-17 A race has an expected result per outcome
Context: F-8 is a race between threads of the controller. One iteration of autoconf/node_race or autoconf/many_peers may meet it or not, and the first walk that meets it decides where ASan stops (hash_map_get_next, or process_ctrl_state where the compiler inlined it).
Options: one expected verdict per iteration (the run shows flaky unexpected results); a PASSED expectation only (the known-bad control never trips); several expected results in one TRC iteration.
Choice: node_race takes no pause between the M1s and onboards 24 peers of 3 radios, which crashed the upstream controller in 4 of 4 attempts; its upstream iterations expect either SEGV verdict and not PASSED, and the attempt parameter repeats it 4 times. The fixed controller is expected to pass. many_peers tests the device limit, not the race: on the upstream controller each of its iterations expects PASSED or the SEGV. gen-trc writes these as several <result> elements in one <results> (class Alt).
Consequence: an upstream node_race iteration that passes is reported as unexpected. That is the signal that the race got rarer on the lab and the test needs more load.
Verified by: the upstream run (4 of 4 crashed with 24 peers) and the fixed run (4 of 4 passed, every radio got an M2 and 444 to 745 Topology Queries were sent while the threads walked the map).

