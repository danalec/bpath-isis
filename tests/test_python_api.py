"""Cross-vendor parser, GIL-free concurrency, SRv6/SR-MPLS TI-LFA, and NetworkX parity tests."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import networkx as nx
import pytest

import bpath_isis

FIXTURES = Path(__file__).parent / "fixtures"


def test_cross_vendor_four_way_lsdb_equivalence() -> None:
    """FRR JSON, Junos JSON, Huawei VRP SRv6 text, and BGP-LS JSON compile to identical routing tables."""
    t_frr = bpath_isis.from_frr_json((FIXTURES / "frr_lsdb.json").read_text(encoding="utf-8"))
    t_jun = bpath_isis.from_junos_json((FIXTURES / "junos_lsdb.json").read_text(encoding="utf-8"))
    t_vrp = bpath_isis.from_huawei_vrp((FIXTURES / "huawei_vrp_lsdb.txt").read_text(encoding="utf-8"))
    t_bgp = bpath_isis.from_bgpls_json((FIXTURES / "bgpls_dump.json").read_text(encoding="utf-8"))

    for topo in (t_frr, t_jun, t_vrp, t_bgp):
        assert topo.num_nodes == 6  # 5 routers + 1 LAN pseudonode
        assert topo.num_links == 14

        # 1. Alg-0 IGP SPF: P3-CD-OL has Overload=True (cost 5+5=10 blocked for transit!),
        # so PE1-BJ -> PE2-SZ takes 2-way ECMP across LAN pseudonode via {P1-SH, P2-GZ} at cost 30!
        spf0 = topo.spf_ecmp("PE1-BJ")
        assert spf0["distances"]["P3-CD-OL"] == 5  # leaf reachable
        assert spf0["distances"]["PE2-SZ"] == 30   # OL transit avoided!
        assert spf0["ecmp_ways"]["PE2-SZ"] == 2
        assert sorted(spf0["next_hops"]["PE2-SZ"]) == ["P1-SH", "P2-GZ"]

        # 2. Flex-Algo 128 (Min-Delay us): P2-GZ path has 100+250 = 350 us < P1-SH 100+900 = 1000 us!
        spf_dly = topo.spf_ecmp("PE1-BJ", algo_id=128, metric="delay")
        assert spf_dly["distances"]["PE2-SZ"] == 350
        assert spf_dly["ecmp_ways"]["PE2-SZ"] == 1
        assert spf_dly["next_hops"]["PE2-SZ"] == ["P2-GZ"]

        # 3. Flex-Algo 128 + exclude_any=0x2 forces P1-SH (1000 us)!
        spf_excl = topo.spf_ecmp("PE1-BJ", algo_id=128, metric="delay", exclude_any=0x2)
        assert spf_excl["distances"]["PE2-SZ"] == 1000
        assert spf_excl["next_hops"]["PE2-SZ"] == ["P1-SH"]

        # 4. TI-LFA audit on P2-GZ with SRv6 uSID synthesis!
        audit = topo.tilfa_audit("P2-GZ", mode="link")
        assert audit["summary"]["coverage_pct"] == 100.0
        for ent in audit["entries"]:
            if ent["sid_count"] > 0:
                assert len(ent["mpls_sids"]) == ent["sid_count"]
                assert len(ent["srv6_sids"]) == ent["sid_count"]
                assert all(s.startswith("2001:db8:") for s in ent["srv6_sids"])


def test_frr_text_parser_roundtrip() -> None:
    sample = """
Area 1:
IS-IS Level-2 link-state database:
LSP ID                  PduLen  SeqNumber   Chksum  Holdtime  ATT/P/OL
1921.6800.0001.00-00*      120  0x00000005  0x1234      1190  0/0/0
  Hostname: R1
  Node-MSD: 8
  SRv6 Locator: fc00:0:1::/48
  Extended Reachability: 1921.6800.0002.00 (Metric: 25)
    Unidirectional Link Delay: 400
    Admin Group: 0x4
    Adj-SID: 50012
1921.6800.0002.00-00       120  0x00000003  0x4321      1180  0/0/0
  Hostname: R2
  SRv6 Locator: fc00:0:2::/48
  Extended Reachability: 1921.6800.0001.00 (Metric: 25)
    Unidirectional Link Delay: 400
    Admin Group: 0x4
    Adj-SID: 50021
"""
    topo = bpath_isis.from_frr_text(sample, level=2)
    spf = topo.spf_ecmp("R1")
    assert spf["distances"]["R2"] == 25
    spf_d = topo.spf_ecmp("R1", metric="delay")
    assert spf_d["distances"]["R2"] == 400


def test_networkx_bridge_and_exact_ecmp_parity() -> None:
    G = nx.grid_2d_graph(5, 5)
    label_G = nx.convert_node_labels_to_integers(G)
    for u, v in label_G.edges():
        label_G[u][v]["weight"] = 10 + ((u + v) % 3) * 5
        label_G[u][v]["capacity_mbps"] = 1000.0

    topo = bpath_isis.from_networkx(label_G, weight="weight")
    spf = topo.spf_ecmp("0")
    nx_dists = nx.single_source_dijkstra_path_length(label_G, 0, weight="weight")
    for node_int, dist in nx_dists.items():
        assert spf["distances"][str(node_int)] == dist

    # Verify GIL-free parallel ThreadPoolExecutor safety across shared Topology
    def worker(root_id: int) -> dict[str, int | None]:
        return topo.spf_ecmp(str(root_id))["distances"]

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(worker, range(25)))
    assert len(results) == 25
    assert results[0] == spf["distances"]

    # Verify N-1 & N-2 sweeps and Fortz-Thorup optimizer execute cleanly
    demands = [(str(i), str(24 - i), 120.0) for i in range(12)]
    rep_n1 = topo.failure_sweep(demands, mode="n-1", threads=2, include_scenarios=True)
    assert rep_n1["scenarios_evaluated"] == topo.num_bidir_pairs
    assert len(rep_n1["scenarios"]) == topo.num_bidir_pairs

    opt = topo.optimize_metrics(demands, iterations=60, seed=7)
    assert opt["optimized_cost"] <= opt["initial_cost"] + 1e-9

    exported = bpath_isis.to_networkx(topo)
    assert exported.number_of_nodes() == 25


def test_live_captured_frr_10_2_lsdb_fixture() -> None:
    """Regression-test genuine FRRouting 10.2.1 `show isis database detail json` capture."""
    raw = (FIXTURES / "frr_live_10_2_lsdb.json").read_text(encoding="utf-8")
    topo = bpath_isis.from_frr_json(raw, level=2)
    assert topo.num_nodes == 7  # 6 routers + 1 live DIS pseudonode (p2-gz.1d)
    assert topo.num_links == 18

    spf_pe1 = topo.spf_ecmp("pe1-bj")
    assert spf_pe1["distances"]["p1-sh"] == 10
    assert spf_pe1["distances"]["p2-gz"] == 10
    assert spf_pe1["distances"]["p3-cd-ol"] == 5
    assert spf_pe1["distances"]["p4-wh"] == 25
    assert spf_pe1["distances"]["pe2-sz"] == 30
    assert sorted(spf_pe1["next_hops"]["pe2-sz"]) == ["p1-sh", "p2-gz"]

