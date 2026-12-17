# Open questions

| ID | Question | Affects | What the suite does meanwhile |
|---|---|---|---|
| Q-1 | Does systemd restart the controller on RDK-B (Restart= in its systemd unit)? A restart turns each crash into a short outage that an attacker repeats. | REQ-AV-1 | treats any exit of the controller as a failure |
| Q-2 | Is EM_MAX_BSSS (24 per data model) the right bound for the AKM loop, or should it be the radio's own BSS list? The fix keeps the old meaning and only bounds it. | REQ-WSC-2 | checks the bound, not the meaning |
| Q-3 | Is num_bss from a capability report used as an index anywhere else? | I-4 | not tested |
| Q-4 | The M2 frame does not reach the wire for a spoofed peer: ieee1905 logs "No destination_mac found". The suite checks that the controller built the M2, not that it was sent. | REQ-AV-1, REQ-WSC-4 | "serves" = M2 built (controller log) |
| Q-5 | What should the controller do with an M1 repeated after its M2 (the agent lost the M2)? The code logs "Incorrect state" for that node; on the lab a new M2 was built. | REQ-AC-4 | answered by the run: a new M2; the suite checks that the controller stays up |
| Q-6 | What should the controller do past EM_MAX_DEVICES peers? Not specified. On the lab 24 of 24 peers got an M2. | REQ-AC-5 | the suite records the count and fails only on a crash, a sanitizer report or fewer M2s than 16 |
| Q-7 | ieee1905-rs keeps a reassembly entry per (source MAC, message id) with no cap on the number of entries; they expire after 3 to 6 s. How much memory a flood of first fragments costs is not measured. | REQ-1905-2 | not tested (I-18) |
