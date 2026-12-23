# Live FRRouting (`isisd`) & Containerlab Parity Lab

This directory contains a 6-router Service Provider IS-IS Level-2 backbone topology (`isis-sp-backbone.clab.yml`) running official **FRRouting `10.2.1`** (`zebra` + `isisd`) to verify bit-exact SPF distance, broadcast LAN DIS pseudonode resolution, ISO 10589 `set-overload-bit` transit avoidance, and ECMP next-hop parity between live `isisd` and `bpath-isis`.

## Topology Architecture

```text
                 +------- [lan1 broadcast Ethernet] -------+
                 |         (elects DIS p2-gz.01)           |
                 |                    |                    |
           (metric 10)          (metric 10)          (metric 10, prio 100)
                 |                    |                    |
             [pe1-bj]              [p1-sh]              [p2-gz]
            10.255.0.1           10.255.0.2           10.255.0.3
             /      \                 \                  /
     (m=25) /        \ (m=5)           \ (m=20)         / (m=20)
           /          \                 \              /
       [p4-wh]     [p3-cd-ol]            +-----+------+
      10.255.0.6   10.255.0.4                  |
          \       (OVERLOAD=1)             [pe2-sz]
           \           \                  10.255.0.5
            \           +--- (m=5) -------/    |
             +-------------- (m=40) -----------+
```

### Protocol Behaviors Verified Against Live `isisd`

1. **Broadcast LAN DIS Pseudonode (`p2-gz.01`):** `pe1-bj`, `p1-sh`, and `p2-gz` share a multi-access broadcast segment (`10.0.10.0/24`), electing `p2-gz.01` (`isis priority 100`) with `0`-metric outbound pseudonode LSP arcs and resolving next-hops directly to real peer routers.
2. **ISO 10589 `set-overload-bit` Transit Avoidance (`p3-cd-ol`):** Although `pe1-bj -> p3-cd-ol -> pe2-sz` has raw metric `5 + 5 = 10 < 30`, `p3-cd-ol` advertises `OL=1`, forcing `pe1-bj <-> pe2-sz` onto 2-way ECMP (`{p1-sh, p2-gz}`, cost `30`) while keeping `10.255.0.4/32` (`p3-cd-ol` loopback) reachable as a leaf at cost `5`!
3. **All-Pairs 30/30 RIB & ECMP Next-Hop Equivalence:** `tools/verify_live_frr.py` dumps `vtysh -c "show isis database detail json"` (and `show isis database detail`) plus `vtysh -c "show ip route isis json"` from all 6 running routers and asserts exact distance and ECMP next-hop set equality against `bpath_isis`.

## Running the Live Verification

### Option A: Pure Docker (No Containerlab Binary Required)

```bash
python3 tools/verify_live_frr.py --driver docker
```

### Option B: Containerlab

```bash
sudo containerlab deploy -t labs/containerlab/isis-sp-backbone.clab.yml
python3 tools/verify_live_frr.py --driver clab
sudo containerlab destroy -t labs/containerlab/isis-sp-backbone.clab.yml
```
