# Topology

| Role | Agent | Placement | Privilege | Used by | Why separate |
|---|---|---|---|---|---|
| IUT | Agt_A | local (lab host) | root (sudo): Docker, Configurator | every test: starts and reads the DUT container | the machine under test |
| ATTACKER | Agt_X | local (lab host), sends on the host side of bridge `uwmts0` | root (sudo): packet socket | wsc, sap, deployment/smoke | the adjacent attacker of T-1..T-4: frames come over the bridge, as from another LAN host, not from inside the DUT's namespace |

The DUT (ieee1905 + controller) runs in container `uwm-ts-dut` on the internal network `uwm-ts`. Both agents are on one host: the attacker reaches the DUT over a real L2 path (bridge, container veth), which is what EP1 needs. A remote attacker host would need the bridge extended to a physical port; `conf/rcf.conf` takes `TE_ATT` for that, not used in this lab.
