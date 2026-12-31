# `bpath-isis`

**Simulate, audit, and optimize real IS-IS networks in milliseconds — from Python or C99, with zero runtime dependencies.**

[![CI](https://github.com/danalec/bpath-isis/actions/workflows/ci.yml/badge.svg)](https://github.com/danalec/bpath-isis/actions/workflows/ci.yml)
[![CodeQL](https://github.com/danalec/bpath-isis/actions/workflows/codeql.yml/badge.svg)](https://github.com/danalec/bpath-isis/actions/workflows/codeql.yml)
[![License: AGPL-3.0 + Commercial](https://img.shields.io/badge/License-AGPL--3.0%20%2B%20Commercial-blue.svg)](LICENSE)
[![GitHub Stars](https://img.shields.io/github/stars/danalec/bpath-isis?style=flat&color=yellow)](https://github.com/danalec/bpath-isis/stargazers)

---

## Why `bpath-isis`?

When you operate a backbone network and want to ask *"What happens to link congestion if any two fiber cables fail at the same time?"* or *"Do all of our Segment Routing backup paths fit inside our routers' hardware label limit?"*, pure-Python graph scripts (`NetworkX`, `pyNTM`) take minutes or hours — while commercial WAN planning tools cost six figures.

**`bpath-isis`** brings the exact C99 + SIMD [`bpath`](https://github.com/danalec/bpath) routing engine to **IS-IS Service Provider networks**:

- **Reads real router outputs directly:** Load topology dumps straight from **FRRouting**, **Juniper Junos**, **Huawei VRP**, **BGP-LS** (`GoBGP` / `ExaBGP`), or **NetworkX** — no manual graph conversion needed.
- **Speaks real IS-IS (not textbook Dijkstra):** Properly handles **equal-cost multipath (`ECMP`)** traffic splitting, **maintenance `Overload` routers**, **shared Ethernet LAN pseudonodes**, **two-way adjacency checks**, **5G network slices (`Flex-Algo`)**, and **Segment Routing fast-reroute (`TI-LFA` for `SR-MPLS` & `SRv6`)**.
- **True multi-core speed in Python:** Every heavy computation releases the Python GIL and runs across native C99 threads (`AVX-512` / `AVX2` / `NEON` / `SWAR` auto-detected at runtime), with **zero external runtime dependencies**.

### Pick the Question You Need Answered

| Real-world network question | One-liner in `bpath_isis` | Bare-metal time |
| --- | --- | ---: |
| **"How does traffic flow right now (including ECMP splits)?"** | `topo.spf_ecmp("PE1-BJ")` | **`< 1 ms`** *(2,500 routers)* |
| **"How do our low-latency / color-constrained slices route?"** | `topo.spf_ecmp("PE1-BJ", algo_id=128, metric="delay")` | **`8.5 ms`** *(8 slices — **21.7×** vs. NetworkX)* |
| **"Are all fast-reroute (`TI-LFA`) backups loop-free & within hardware `MSD`?"** | `topo.tilfa_audit(mode="node")` | **`94.1 ms`** *(all 500 routers — **164×** vs. NetworkX)* |
| **"Will any link overload under 16,836 simultaneous dual fiber cuts (`N-2`)?"** | `topo.failure_sweep(demands, mode="n-2")` | **`315 ms`** *(vs. 3.8 min in NetworkX — **715×**)* |
| **"Which IS-IS link weights relieve hot spots automatically?"** | `topo.optimize_metrics(demands, include_n1=True)` | **Sub-second** congestion tuning |

---

## 30-Second Quick Start

### Install

```bash
git clone --recurse-submodules https://github.com/danalec/bpath-isis.git
cd bpath-isis
pip install .
```

### Load a Router Dump & Simulate

```python
import bpath_isis

# 1. Load an IS-IS LSDB directly from Huawei VRP, FRR, Junos, BGP-LS, or NetworkX
topo = bpath_isis.from_huawei_vrp(open("tests/fixtures/huawei_vrp_lsdb.txt").read())

# 2. Compute exact IS-IS shortest paths & equal-cost next-hops
routes = topo.spf_ecmp("PE1-BJ", max_ecmp=16)
print("Cost to PE2-SZ:", routes["distances"]["PE2-SZ"])      # 30
print("ECMP next-hops:", routes["next_hops"]["PE2-SZ"])      # ['P1-SH', 'P2-GZ']

# 3. Switch to a low-latency Flex-Algo slice (microsecond link delays)
low_lat = topo.spf_ecmp("PE1-BJ", algo_id=128, metric="delay")
print("Low-latency cost (us):", low_lat["distances"]["PE2-SZ"])  # 350
print("Low-latency next-hop:", low_lat["next_hops"]["PE2-SZ"])   # ['P2-GZ']

# 4. Audit TI-LFA fast-reroute backup stacks (outputs both SR-MPLS labels & SRv6 uSIDs!)
audit = topo.tilfa_audit("P2-GZ", mode="link")
print(f"TI-LFA coverage: {audit['summary']['coverage_pct']:.1f}%")
for backup in audit["entries"]:
    if backup["sid_count"] > 0:
        print(backup["dst"], backup["tier"], backup["mpls_sids"], backup["srv6_sids"])

# 5. Sweep all N-2 dual link failures against a traffic matrix (uses all CPU cores!)
demands = [
    ("PE1-BJ", "PE2-SZ", 4500.0),  # Mbps
    ("P1-SH", "P2-GZ", 2000.0),
]
n2 = topo.failure_sweep(demands, mode="n-2")
print(f"Evaluated {n2['scenarios_evaluated']} dual cuts | Worst link load: {n2['worst_utilization_pct']:.1f}%")

# 6. Optimize IS-IS link metrics to reduce peak utilization
tuned = topo.optimize_metrics(demands, iterations=200, include_n1=True)
print(f"Peak utilization: {tuned['initial_max_util_pct']:.1f}% -> {tuned['optimized_max_util_pct']:.1f}%")
```

---

## Works With Your Routers & Tools

All parsers live in pure Python (`stdlib` only) and compile straight into the C99 `Topology`:

| Source | Command / Format | Loader |
| --- | --- | --- |
| **FRRouting (`FRR` 8 / 9 / 10+)** | `vtysh -c "show isis database detail json"` *(or plain text)* | `bpath_isis.from_frr_json(text)` / `from_frr_text(text)` |
| **Juniper Junos** | `show isis database extensive \| display json` | `bpath_isis.from_junos_json(text)` |
| **Huawei VRP (NetEngine)** | `display isis lsdb verbose` *(supports SRv6 locators & Flex-Algo)* | `bpath_isis.from_huawei_vrp(text)` |
| **BGP-LS Controllers** | `GoBGP` / `ExaBGP` / `OpenBMP` link-state JSON | `bpath_isis.from_bgpls_json(text)` |
| **NetworkX** | Any `nx.Graph` or `nx.DiGraph` | `bpath_isis.from_networkx(G, weight="weight")` |

---

## Why Generic Dijkstra Gets IS-IS Wrong (and How `bpath-isis` Fixes It)

Running a generic graph library on a raw topology dump silently produces wrong forwarding tables in real carrier networks. `bpath-isis` implements the actual protocol rules:

1. **Maintenance routers (`Overload` / `OL` bit):** A router with `set-overload-bit` still accepts traffic addressed *to itself*, **never** carries transit traffic for other routers, and can still originate its own outbound probes.
2. **Shared Ethernet LANs (`DIS Pseudonodes`):** Multi-access broadcast segments create a virtual `.01` pseudonode with `0`-cost outbound edges. `bpath-isis` traverses `0`-cost pseudonodes without infinite loops and resolves next-hops to the **real peer routers** on the LAN.
3. **Zombie one-way links (RFC 1195 Two-Way Check):** If Router A's LSP lists Router B, `bpath-isis` ignores the link unless Router B's LSP also lists Router A at the same IS-IS level.
4. **Hop-by-hop router ECMP hashing:** Real routers split traffic `1/k` across their local equal-cost outgoing interfaces at each hop (respecting `max_ecmp` limits and deterministic System-ID tie-breaking), rather than splitting uniformly by total end-to-end path count.
5. **Verified live against real FRRouting `10.2.1` daemons:** Every push boots a 6-router **FRRouting `10.2.1`** (`isisd` + `zebra`) network in Docker ([`labs/containerlab/`](labs/containerlab/README.md)) and verifies **30/30 exact route metric and ECMP next-hop matches** against `show ip route isis json`.

---

## Verified Bare-Metal Benchmarks

Measured on bare-metal **CachyOS Linux** (AMD Ryzen 7 255, `Linux 7.3.8-1-cachyos`, runtime kernel `avx512`, 10 threads, CPython 3.14.10, NetworkX 3.7) via `python3 -B tools/bench_isis.py`. Every distance and ECMP utilization is verified exact against `NetworkX`. Full data: [`results/bpath_isis_bench.json`](results/bpath_isis_bench.json) · Self-contained offline SVG report: [`results/bpath_isis_report.html`](results/bpath_isis_report.html).

| Workload | Pure NetworkX 3.7 | C99 4-ary Heap (`1T`) | `bpath-isis` (`1T`) | `bpath-isis` (`10T`) | Speedup |
| --- | ---: | ---: | ---: | ---: | ---: |
| **8-Slice Flex-Algo Batch** (`2,500` routers · `12,366` links) | `185.38 ms` | — | **`10.99 ms`** | **`8.54 ms`** *(8T)* | **`21.7×`** |
| **Full-Network TI-LFA Node Audit** (`500` routers · `249,500` pairs) | `15,434.3 ms`* | `767.01 ms` | **`442.62 ms`** | **`94.11 ms`** | **`164.0×`** *(`1.73×` vs. C99 Heap 1T)* |
| **Complete $N-2$ Dual-Cut Sweep** (`80` routers · `16,836` dual cuts) | `225,572.4 ms`* *(3.8 min)* | — | **`1,580.78 ms`** | **`315.48 ms`** | **`715.0×`** |
| **Hyperscale Single `spf_ecmp`** (`10,000` routers · `48,948` links) | `31.08 ms` | `5.58 ms` | **`5.12 ms`** | — | **`6.1×`** *(`37.0 ms` 1-PLR TI-LFA)* |

> *\*Note:* NetworkX full-network TI-LFA and $N-2$ totals are linearly projected from verified subsets. On a single Python `spf_ecmp` call over 10,000 routers (`5.12 ms`), the C99 solver takes `< 1 ms` while CPython spends `~4.2 ms` building the returned Python dictionaries; inside batch C99 operations (`tilfa_audit`, `failure_sweep`, `route_demands`, `optimize_metrics`), zero Python objects are allocated per solve.

---

<details>
<summary><strong>Standalone C99 Library, CLI & Live FRRouting Containerlab Suite</strong></summary>

<br/>

### Build C99 Static Library, CLI & Sanitizer Tests

```bash
# Release build (Fat LTO) + C99 protocol & packet-level SR TI-LFA oracle suite
cmake -S . -B build/release -DCMAKE_BUILD_TYPE=Release -DBPATH_ISIS_WERROR=ON
cmake --build build/release -j
ctest --test-dir build/release --output-on-failure -V

# Clang AddressSanitizer + UndefinedBehaviorSanitizer gate
cmake -S . -B build/san -DCMAKE_C_COMPILER=clang -DCMAKE_BUILD_TYPE=Debug \
  -DCMAKE_C_FLAGS="-fsanitize=address,undefined -fno-omit-frame-pointer" -DBPATH_ISIS_WERROR=ON
cmake --build build/san -j
ctest --test-dir build/san --output-on-failure -V

# Inspect active runtime SIMD tier via CLI
./build/release/bpath_isis_cli info
```

### Run the Live 6-Router FRRouting `10.2.1` Parity Check

```bash
# Pure Docker (no Containerlab binary needed)
python3 tools/verify_live_frr.py --driver docker

# Or with Containerlab
sudo containerlab deploy -t labs/containerlab/isis-sp-backbone.clab.yml
python3 tools/verify_live_frr.py --driver clab
sudo containerlab destroy -t labs/containerlab/isis-sp-backbone.clab.yml
```

</details>

<details>
<summary><strong>Formal Verification — 14 Machine-Checked Lean 4 Theorems (<code>lean/Isis.lean</code>)</strong></summary>

<br/>

Core protocol invariants are formally proved in [`lean/Isis.lean`](lean/Isis.lean) (`cd lean && lake build && lake env lean Check.lean`, **zero `sorry`**, standard Lean axioms only):

| Theorem | What It Proves |
| --- | --- |
| `two_way_admit_symm` | RFC 1195 two-way LSP check admits $(u, v)$ iff $(v, u)$ is admitted |
| `wide_metric_clamped_le` | Clamping link weights to 24-bit RFC 5305 Wide Metrics bounds every link in $[0, 16{,}777{,}215]$ |
| `wide_metric_path_no_u32_overflow` | Any path up to 255 hops with 24-bit Wide Metrics fits strictly below `UINT32_MAX` without wraparound |
| `pseudonode_cycle_pos_weight` | Zero-cost outbound LAN pseudonode edges cannot form zero-cost cycles |
| `ecmp_tight_walk_no_cycle` | Positive cycle weights guarantee the tight ECMP forwarding subgraph is a strict DAG |
| `overload_blocks_transit` | ISO 10589 `Overload` (`OL=1`) prevents transit routing through maintenance nodes |
| `updown_bit_monotone_no_loop` | RFC 5305 `Up/Down` bit prevents L2 $\to$ L1 leaked routes from looping back into L2 |
| `nearest_att_border_optimal` | Multi-source SPF seeded at `ATT=1` L1/L2 routers finds the minimum-cost L2 exit |
| `flex_algo_affinity_admits_iff` | Bitwise 64-bit RFC 9350 affinity masks admit a path iff every link satisfies the slice constraints |
| `flex_algo_constraint_subset_walk` | Every Flex-Algo path is a valid base-topology path of identical metric cost |
| `tilfa_pq_repair_avoids_failure` | **1-SID `PQ`-Node TI-LFA:** Concatenating $P$-space and $Q$-space paths completely avoids the failure |
| `tilfa_adj_pq_repair_avoids_failure` | **2-SID `P -> Q` TI-LFA:** Explicit adjacency steering between $P$ and $Q$ spaces avoids the failure |
| `tilfa_qspace_suffix_sound` | Soundness of the $O(1)$ endpoint-distance $Q$-space membership check along post-convergence paths |
| `ecmp_equal_split_conserves_flow` | Equal-share flow splitting across $k$ tight ECMP next-hops conserves total demand |

</details>

---

## Related `bpath` Projects

- [`danalec/bpath`](https://github.com/danalec/bpath) — Core C99 shortest-path engine & Lean 4 proofs
- [`danalec/bpath-nx`](https://github.com/danalec/bpath-nx) — Drop-in NetworkX 3.x backend (`backend="bpath"`)
- [`danalec/bpath-py`](https://github.com/danalec/bpath-py) — Zero-copy NumPy / SciPy CSR Python bindings
- [`danalec/bpath-pg`](https://github.com/danalec/bpath-pg) — PostgreSQL / pgRouting C99 extension
- [`danalec/bpath-bio`](https://github.com/danalec/bpath-bio) — Computational biology & STRING v12 interactome engine
- [`danalec/bpath-rs`](https://github.com/danalec/bpath-rs) — `#![no_std]` Rust crates (`bpath` & `bpath-simd`)

## License

Dual-licensed under **GNU AGPL-3.0-only** ([`LICENSE`](LICENSE)) for open-source use, or a **commercial license** ([`LICENSE-COMMERCIAL.md`](LICENSE-COMMERCIAL.md)) for closed-source / proprietary / SaaS deployments (contact `danalec@gmail.com`).

## Star History

<a href="https://star-history.com/#danalec/bpath-isis&Date">
<picture>
<source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/svg?repos=danalec/bpath-isis&type=Date&theme=dark">
<source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/svg?repos=danalec/bpath-isis&type=Date">
<img alt="Star History Chart" src="https://api.star-history.com/svg?repos=danalec/bpath-isis&type=Date">
</picture>
</a>
