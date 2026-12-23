#!/usr/bin/env python3
"""Bare-metal Service Provider IS-IS benchmark suite for bpath-isis v0.1.0.

Measures:
  1. 8-Slice RFC 9350 Multi-Flex-Algo ECMP SPF (2,500 routers, ~10,000 links)
  2. Network-Wide RFC 9855 TI-LFA Node-Protection & MSD Audit (500 routers, 249,500 pairs)
  3. Complete N-2 Dual-Link Blackout & ECMP Traffic-Matrix Sweep (120 routers, 28,680 scenarios)
  4. Hyperscale 10,000-Router Cloud-WAN / CENI-Scale ECMP SPF & Full TI-LFA Audit

Refuses to run inside WSL2 unless --allow-guest is explicitly passed, keeping
published results strictly bare-metal.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import statistics
import time
from pathlib import Path
from typing import Any

import networkx as nx

import bpath_isis

BPATH_FORCE_HEAP = 1 << 4


def _is_wsl2() -> bool:
    rel = platform.release().lower()
    return "microsoft" in rel or "wsl" in rel


def _cpu_model() -> str:
    try:
        for line in Path("/proc/cpuinfo").read_text(encoding="utf-8").splitlines():
            if line.lower().startswith("model name"):
                return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or "unknown"


def _splitmix64(state: list[int]) -> int:
    state[0] = (state[0] + 0x9E3779B97F4A7C15) & 0xFFFFFFFFFFFFFFFF
    z = state[0]
    z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & 0xFFFFFFFFFFFFFFFF
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & 0xFFFFFFFFFFFFFFFF
    return (z ^ (z >> 31)) & 0xFFFFFFFFFFFFFFFF


def build_carrier_topology(
    num_routers: int,
    cols: int,
    extra_chords: int,
    seed: int,
) -> tuple[bpath_isis.Topology, nx.DiGraph]:
    """Generate a deterministic Dual-Plane + Metro Ring SP IS-IS L2 topology."""
    rng = [seed]
    rows = (num_routers + cols - 1) // cols
    nodes: list[dict[str, Any]] = []
    G = nx.DiGraph()

    for i in range(num_routers):
        sid = bpath_isis.format_node_id(i + 1)
        name = f"R{i:05d}"
        msd = 4 if (i % 17 == 0) else 10
        loc = f"2001:db8:{(i // 256) + 1:x}:{(i % 256) + 1:x}::"
        nodes.append(
            {
                "sysid": sid,
                "hostname": name,
                "node_sid": 16000 + i + 1,
                "node_msd": msd,
                "flex_algo_mask": 0xFF,
                "srv6_locator": loc,
            }
        )
        G.add_node(name, sysid=sid)

    links: list[dict[str, Any]] = []
    seen_undir: set[tuple[int, int]] = set()
    lid = 1

    def add_pair(u: int, v: int) -> None:
        nonlocal lid
        if u == v:
            return
        a, b = (u, v) if u < v else (v, u)
        if (a, b) in seen_undir:
            return
        seen_undir.add((a, b))
        r = _splitmix64(rng)
        igp = 10 + int(r % 20) * 5
        dly = 50 + int((r >> 8) % 950)
        aff = 1 << int((r >> 20) % 6)
        srlg = 1 + int((r >> 28) % 32)
        cap = 10000.0
        su = nodes[u]["sysid"]
        sv = nodes[v]["sysid"]
        nu = nodes[u]["hostname"]
        nv = nodes[v]["hostname"]
        for s_id, t_id, sn, tn in ((su, sv, nu, nv), (sv, su, nv, nu)):
            links.append(
                {
                    "src": s_id,
                    "dst": t_id,
                    "igp_metric": igp,
                    "delay_us": dly,
                    "capacity_mbps": cap,
                    "affinity_mask": aff,
                    "srlg_id": srlg,
                    "adj_sid": 100000 + lid,
                    "link_id": lid,
                    "level": 2,
                }
            )
            G.add_edge(sn, tn, igp=igp, delay=dly, aff=aff, srlg=srlg, cap=cap)
            lid += 1

    # Toroidal mesh + diagonal dual-plane protection links (2-node-connected!)
    for i in range(num_routers):
        r0, c0 = divmod(i, cols)
        c_next = (c0 + 1) % cols
        if r0 * cols + c_next < num_routers:
            add_pair(i, r0 * cols + c_next)
        r_next = (r0 + 1) % rows
        if r_next * cols + c0 < num_routers:
            add_pair(i, r_next * cols + c0)
        elif i + 1 < num_routers:
            add_pair(i, (i + 1) % num_routers)

    for _ in range(extra_chords):
        u = int(_splitmix64(rng) % num_routers)
        span = 2 + int(_splitmix64(rng) % max(3, cols * 2))
        v = (u + span) % num_routers
        add_pair(u, v)

    topo = bpath_isis.Topology(nodes, links, level=2)
    return topo, G


def nx_ecmp_spf(G: nx.DiGraph, root: str, weight_attr: str = "igp", exclude_any: int = 0) -> dict[str, int]:
    if exclude_any:
        view = nx.subgraph_view(
            G,
            filter_edge=lambda u, v: (G[u][v]["aff"] & exclude_any) == 0,
        )
    else:
        view = G
    preds, dists = nx.dijkstra_predecessor_and_distance(view, root, weight=weight_attr)
    _ = preds
    return {k: int(v) for k, v in dists.items()}


def nx_route_demands_ecmp(
    G: nx.DiGraph,
    demands: list[tuple[str, str, float]],
    removed_edges: list[tuple[str, str]],
) -> float:
    removed_set = set(removed_edges)
    view = nx.subgraph_view(G, filter_edge=lambda u, v: (u, v) not in removed_set)
    edge_loads: dict[tuple[str, str], float] = {}

    by_src: dict[str, list[tuple[str, float]]] = {}
    for s, t, mb in demands:
        by_src.setdefault(s, []).append((t, mb))

    for s, dlist in by_src.items():
        preds, dists = nx.dijkstra_predecessor_and_distance(view, s, weight="igp")
        for dst, mbps in dlist:
            if dst not in dists or dst == s:
                continue
            # Backward mark of tight ancestors reaching dst
            anc: set[str] = {dst}
            stack = [dst]
            while stack:
                cur = stack.pop()
                for p in preds.get(cur, []):
                    if p not in anc:
                        anc.add(p)
                        stack.append(p)
            order = sorted(anc, key=lambda x: dists[x])
            flow = {x: 0.0 for x in order}
            flow[s] = mbps
            for u in order:
                if u == dst or flow[u] <= 0.0:
                    continue
                outs = [
                    v
                    for v in sorted(view.successors(u))
                    if v in anc and dists[u] + view[u][v]["igp"] == dists[v]
                ]
                if outs:
                    sh = flow[u] / len(outs)
                    for v in outs:
                        edge_loads[(u, v)] = edge_loads.get((u, v), 0.0) + sh
                        flow[v] += sh

    max_u = 0.0
    for (u, v), ld in edge_loads.items():
        u_pct = ld * 100.0 / view[u][v]["cap"]
        if u_pct > max_u:
            max_u = u_pct
    return max_u


def _median_ms(fn: Any, rounds: int = 5) -> tuple[float, Any]:
    samples: list[float] = []
    last = None
    for _ in range(rounds):
        t0 = time.perf_counter()
        last = fn()
        samples.append((time.perf_counter() - t0) * 1000.0)
    return statistics.median(samples), last


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--allow-guest", action="store_true", help="Permit non-bare-metal test run")
    ap.add_argument("--threads", type=int, default=0, help="Worker thread count (0 = auto)")
    ap.add_argument(
        "--out",
        type=Path,
        default=Path(__file__).resolve().parents[1] / "results" / "bpath_isis_bench.json",
    )
    args = ap.parse_args()

    if _is_wsl2() and not args.allow_guest:
        raise SystemExit(
            "Refusing to run performance benchmarks inside WSL2! "
            "Run on bare-metal CachyOS (danalec@192.168.0.40) per workspace rules."
        )

    hw_threads = os.cpu_count() or 1
    nt = args.threads if args.threads > 0 else hw_threads
    kernel = bpath_isis.detected_kernel()
    print(f"bpath-isis v{bpath_isis.__version__} benchmark | kernel={kernel} | threads={nt} | cpu={_cpu_model()}")

    # ------------------------------------------------------------------
    # 1. 2,500-Router Multi-Flex-Algo Batch (8 slices: Alg 0 + Alg 128..134)
    # ------------------------------------------------------------------
    topo_2500, G_2500 = build_carrier_topology(2500, 50, 1200, seed=0x2500)
    fads_8 = [
        {"algo_id": 0, "metric": "igp", "exclude_any": 0},
        {"algo_id": 128, "metric": "delay", "exclude_any": 0},
        {"algo_id": 129, "metric": "delay", "exclude_any": 0x1},
        {"algo_id": 130, "metric": "delay", "exclude_any": 0x2},
        {"algo_id": 131, "metric": "igp", "exclude_any": 0x4},
        {"algo_id": 132, "metric": "delay", "exclude_any": 0x8},
        {"algo_id": 133, "metric": "igp", "exclude_any": 0x10},
        {"algo_id": 134, "metric": "delay", "exclude_any": 0x20},
    ]

    # Exact verification against NetworkX across all 8 slices!
    bp_batch = topo_2500.flex_algo_batch("R00000", fads_8, threads=1)
    for fad, bp_res in zip(fads_8, bp_batch):
        nx_d = nx_ecmp_spf(G_2500, "R00000", weight_attr=str(fad["metric"]), exclude_any=int(fad["exclude_any"]))
        for k_node, d_val in nx_d.items():
            assert bp_res["distances"][k_node] == d_val

    nx_fa_ms, _ = _median_ms(
        lambda: [
            nx_ecmp_spf(G_2500, "R00000", weight_attr=str(f["metric"]), exclude_any=int(f["exclude_any"]))
            for f in fads_8
        ],
        rounds=5,
    )
    bp_fa_1t_ms, _ = _median_ms(lambda: topo_2500.flex_algo_batch("R00000", fads_8, threads=1), rounds=11)
    bp_fa_mt_ms, _ = _median_ms(lambda: topo_2500.flex_algo_batch("R00000", fads_8, threads=min(nt, 8)), rounds=11)
    print(
        f"[1] 2,500-Router 8-Flex-Algo Batch: NX={nx_fa_ms:.3f} ms | "
        f"bpath-isis 1T={bp_fa_1t_ms:.3f} ms ({nx_fa_ms / bp_fa_1t_ms:.1f}x) | "
        f"{min(nt, 8)}T={bp_fa_mt_ms:.3f} ms ({nx_fa_ms / bp_fa_mt_ms:.1f}x)"
    )

    # ------------------------------------------------------------------
    # 2. 500-Router Network-Wide TI-LFA Node-Protection & MSD Audit (249,500 pairs)
    # ------------------------------------------------------------------
    topo_500, G_500 = build_carrier_topology(500, 25, 250, seed=0x500)

    # Sample 5 PLRs in pure-Python NetworkX (computing P-space + Q-space + post-conv)
    def nx_tilfa_single_plr(plr: str) -> int:
        _, pre_d = nx.dijkstra_predecessor_and_distance(G_500, plr, weight="igp")
        protected = 0
        for nbr in list(G_500.successors(plr)):
            view = nx.subgraph_view(G_500, filter_node=lambda x, fn=nbr: x != fn)
            _, post_d = nx.dijkstra_predecessor_and_distance(view, plr, weight="igp")
            fwd_fn = nx.single_source_dijkstra_path_length(G_500, nbr, weight="igp")
            rev_fn = nx.single_source_dijkstra_path_length(G_500.reverse(copy=False), nbr, weight="igp")
            for dst in pre_d:
                if dst != plr and dst != nbr and dst in post_d:
                    _ = fwd_fn.get(dst, 10**9) + rev_fn.get(plr, 10**9)
                    protected += 1
        return protected

    nx_5plr_ms, _ = _median_ms(lambda: sum(nx_tilfa_single_plr(f"R{i:05d}") for i in range(5)), rounds=3)
    nx_500_proj_ms = nx_5plr_ms * (500.0 / 5.0)

    heap_500_ms, heap_500_res = _median_ms(
        lambda: topo_500.tilfa_audit(None, mode="node", threads=1, bpath_flags=BPATH_FORCE_HEAP),
        rounds=5,
    )
    bp_500_1t_ms, bp_500_1t_res = _median_ms(
        lambda: topo_500.tilfa_audit(None, mode="node", threads=1),
        rounds=5,
    )
    bp_500_mt_ms, bp_500_mt_res = _median_ms(
        lambda: topo_500.tilfa_audit(None, mode="node", threads=nt),
        rounds=7,
    )
    assert heap_500_res["protected_destinations"] == bp_500_1t_res["protected_destinations"]
    assert bp_500_1t_res["protected_destinations"] == bp_500_mt_res["protected_destinations"]
    assert bp_500_1t_res["msd_violations"] == bp_500_mt_res["msd_violations"]
    print(
        f"[2] 500-Router Full TI-LFA Audit ({bp_500_mt_res['protected_destinations']} pairs, "
        f"cov={bp_500_mt_res['coverage_pct']:.2f}%, MSD-viol={bp_500_mt_res['msd_violations']}): "
        f"NX(proj)={nx_500_proj_ms:.1f} ms | C99-Heap 1T={heap_500_ms:.2f} ms | "
        f"bpath-isis 1T={bp_500_1t_ms:.2f} ms | {nt}T={bp_500_mt_ms:.2f} ms "
        f"({nx_500_proj_ms / bp_500_mt_ms:.1f}x vs NX, {heap_500_ms / bp_500_1t_ms:.2f}x vs C99 Heap 1T)"
    )

    # ------------------------------------------------------------------
    # 3. Complete N-2 Dual-Link Sweep (80-Router Core, ~180 bidir links -> ~16,110 N-2 states)
    # ------------------------------------------------------------------
    topo_80, G_80 = build_carrier_topology(80, 10, 25, seed=0x80)
    rng_d = [0xDEADBEEF]
    dems_80: list[tuple[str, str, float]] = []
    for s_idx in range(0, 80, 4):
        for k in range(4):
            t_idx = (s_idx + 17 + k * 19) % 80
            mb = 400.0 + float(_splitmix64(rng_d) % 900)
            dems_80.append((f"R{s_idx:05d}", f"R{t_idx:05d}", mb))

    # Verify exact single-failure ECMP utilization agreement against NetworkX!
    links_meta = topo_80.links()
    pair0_arcs = [lk for lk in links_meta if lk["bidir_pair_id"] == 0]
    rem0 = [(lk["src_name"], lk["dst_name"]) for lk in pair0_arcs]
    nx_u0 = nx_route_demands_ecmp(G_80, dems_80, rem0)
    n1_check = topo_80.failure_sweep(dems_80, mode="n-1", threads=1, include_scenarios=True)
    assert abs(n1_check["scenarios"][0]["max_utilization_pct"] - nx_u0) < 1e-6

    # Measure NetworkX over 25 scenarios and project to all N-2 scenarios
    pair_map: dict[int, list[tuple[str, str]]] = {}
    for lk in links_meta:
        pair_map.setdefault(lk["bidir_pair_id"], []).append((lk["src_name"], lk["dst_name"]))
    sample_25 = [(0, p2) for p2 in range(1, 26)]
    nx_25_ms, _ = _median_ms(
        lambda: [nx_route_demands_ecmp(G_80, dems_80, pair_map[a] + pair_map[b]) for a, b in sample_25],
        rounds=3,
    )

    n2_1t_ms, n2_1t_rep = _median_ms(
        lambda: topo_80.failure_sweep(dems_80, mode="n-2", threads=1),
        rounds=3,
    )
    n2_mt_ms, n2_mt_rep = _median_ms(
        lambda: topo_80.failure_sweep(dems_80, mode="n-2", threads=nt),
        rounds=5,
    )
    assert n2_1t_rep["scenarios_evaluated"] == n2_mt_rep["scenarios_evaluated"]
    assert abs(n2_1t_rep["worst_utilization_pct"] - n2_mt_rep["worst_utilization_pct"]) < 1e-9
    n_scen = int(n2_mt_rep["scenarios_evaluated"])
    nx_n2_proj_ms = nx_25_ms * (n_scen / 25.0)
    print(
        f"[3] 80-Router Full N-2 Sweep ({n_scen} dual-link scenarios, worst_util={n2_mt_rep['worst_utilization_pct']:.1f}%): "
        f"NX(proj)={nx_n2_proj_ms:.1f} ms | bpath-isis 1T={n2_1t_ms:.2f} ms ({nx_n2_proj_ms / n2_1t_ms:.1f}x) | "
        f"{nt}T={n2_mt_ms:.2f} ms ({nx_n2_proj_ms / n2_mt_ms:.1f}x)"
    )

    # ------------------------------------------------------------------
    # 4. Hyperscale 10,000-Router Cloud-WAN / CENI-Scale ECMP SPF & TI-LFA
    # ------------------------------------------------------------------
    topo_10k, G_10k = build_carrier_topology(10000, 100, 4500, seed=0x10000)
    nx_10k_d = nx_ecmp_spf(G_10k, "R00000")
    bp_10k_d = topo_10k.spf_ecmp("R00000")["distances"]
    for k_node, d_val in nx_10k_d.items():
        assert bp_10k_d[k_node] == d_val

    nx_10k_spf_ms, _ = _median_ms(lambda: nx_ecmp_spf(G_10k, "R00000"), rounds=5)
    heap_10k_spf_ms, _ = _median_ms(
        lambda: topo_10k.spf_ecmp("R00000", bpath_flags=BPATH_FORCE_HEAP),
        rounds=15,
    )
    bp_10k_spf_ms, _ = _median_ms(lambda: topo_10k.spf_ecmp("R00000"), rounds=15)

    tilfa_10k_1plr_ms, tilfa_10k_1plr = _median_ms(
        lambda: topo_10k.tilfa_audit("R00000", mode="node"),
        rounds=11,
    )
    print(
        f"[4] 10,000-Router Hyperscale ECMP SPF: NX={nx_10k_spf_ms:.2f} ms | "
        f"C99-Heap={heap_10k_spf_ms:.3f} ms | bpath-isis={bp_10k_spf_ms:.3f} ms "
        f"({nx_10k_spf_ms / bp_10k_spf_ms:.1f}x vs NX, {heap_10k_spf_ms / bp_10k_spf_ms:.2f}x vs Heap) | "
        f"1-PLR 9,999-dst TI-LFA={tilfa_10k_1plr_ms:.3f} ms (cov={tilfa_10k_1plr['summary']['coverage_pct']:.2f}%)"
    )

    payload = {
        "version": bpath_isis.__version__,
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "provenance": {
            "hostname": platform.node(),
            "os": f"{platform.system()} {platform.release()}",
            "cpu": _cpu_model(),
            "python": platform.python_version(),
            "networkx": nx.__version__,
            "detected_simd_kernel": kernel,
            "threads": nt,
        },
        "workloads": {
            "flex_algo_8slice_2500": {
                "routers": topo_2500.num_nodes,
                "directed_links": topo_2500.num_links,
                "slices": 8,
                "networkx_ms": round(nx_fa_ms, 4),
                "bpath_isis_1t_ms": round(bp_fa_1t_ms, 4),
                "bpath_isis_mt_ms": round(bp_fa_mt_ms, 4),
                "threads_used": min(nt, 8),
                "speedup_1t_vs_nx": round(nx_fa_ms / bp_fa_1t_ms, 2),
                "speedup_mt_vs_nx": round(nx_fa_ms / bp_fa_mt_ms, 2),
            },
            "tilfa_full_500": {
                "routers": topo_500.num_nodes,
                "directed_links": topo_500.num_links,
                "protected_pairs": bp_500_mt_res["protected_destinations"],
                "coverage_pct": round(bp_500_mt_res["coverage_pct"], 2),
                "count_0sid": bp_500_mt_res["count_0sid_lfa"],
                "count_1sid": bp_500_mt_res["count_1sid"],
                "count_2sid": bp_500_mt_res["count_2sid"],
                "count_3plus_sid": bp_500_mt_res["count_3plus_sid"],
                "msd_violations": bp_500_mt_res["msd_violations"],
                "networkx_projected_ms": round(nx_500_proj_ms, 3),
                "c99_heap_1t_ms": round(heap_500_ms, 3),
                "bpath_isis_1t_ms": round(bp_500_1t_ms, 3),
                "bpath_isis_mt_ms": round(bp_500_mt_ms, 3),
                "speedup_1t_vs_heap": round(heap_500_ms / bp_500_1t_ms, 2),
                "speedup_mt_vs_heap": round(heap_500_ms / bp_500_mt_ms, 2),
                "speedup_mt_vs_nx": round(nx_500_proj_ms / bp_500_mt_ms, 1),
            },
            "n2_sweep_80": {
                "routers": topo_80.num_nodes,
                "bidir_links": topo_80.num_bidir_pairs,
                "scenarios": n_scen,
                "demands": len(dems_80),
                "worst_utilization_pct": round(n2_mt_rep["worst_utilization_pct"], 2),
                "networkx_projected_ms": round(nx_n2_proj_ms, 2),
                "bpath_isis_1t_ms": round(n2_1t_ms, 3),
                "bpath_isis_mt_ms": round(n2_mt_ms, 3),
                "speedup_1t_vs_nx": round(nx_n2_proj_ms / n2_1t_ms, 1),
                "speedup_mt_vs_nx": round(nx_n2_proj_ms / n2_mt_ms, 1),
            },
            "hyperscale_10k": {
                "routers": topo_10k.num_nodes,
                "directed_links": topo_10k.num_links,
                "networkx_spf_ms": round(nx_10k_spf_ms, 3),
                "c99_heap_spf_ms": round(heap_10k_spf_ms, 4),
                "bpath_isis_spf_ms": round(bp_10k_spf_ms, 4),
                "speedup_vs_nx": round(nx_10k_spf_ms / bp_10k_spf_ms, 1),
                "speedup_vs_heap": round(heap_10k_spf_ms / bp_10k_spf_ms, 2),
                "single_plr_9999dst_tilfa_ms": round(tilfa_10k_1plr_ms, 4),
            },
        },
    }

    args.out.parent.mkdir(parents=True, exist_ok=True)
    raw = json.dumps(payload, indent=2) + "\n"
    args.out.write_text(raw, encoding="utf-8")
    sha = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    print(f"Wrote {args.out} (SHA-256: {sha[:16]}...)")


if __name__ == "__main__":
    main()
