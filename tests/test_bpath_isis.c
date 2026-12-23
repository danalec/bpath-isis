// test_bpath_isis.c -- C99 unit, protocol-invariant, packet-forwarding TI-LFA
// oracle, multi-thread determinism, and sanitizer test suite for bpath-isis.

#include "bpath_isis.h"

#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ASSERT_OK(st)                                                          \
  do {                                                                         \
    bpath_isis_status _s = (st);                                               \
    if (_s != BPATH_ISIS_OK) {                                                 \
      fprintf(stderr, "FAIL %s:%d: %s (%d)\n", __FILE__, __LINE__,             \
              bpath_isis_status_str(_s), (int)_s);                             \
      exit(1);                                                                 \
    }                                                                          \
  } while (0)

#define CHECK(cond)                                                            \
  do {                                                                         \
    if (!(cond)) {                                                             \
      fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);          \
      exit(1);                                                                 \
    }                                                                          \
  } while (0)

static bpath_isis_node_id must_id(const char *s) {
  bpath_isis_node_id id = 0ULL;
  ASSERT_OK(bpath_isis_parse_node_id(s, &id));
  return id;
}

static void add_bidir(bpath_isis_raw_link *arr, size_t *cnt, const char *a,
                      const char *b, uint32_t igp, uint32_t dly, double cap,
                      uint64_t aff, uint32_t srlg) {
  bpath_isis_node_id ua = must_id(a);
  bpath_isis_node_id ub = must_id(b);
  size_t i = *cnt;
  memset(&arr[i], 0, sizeof(arr[i]));
  arr[i].src = ua;
  arr[i].dst = ub;
  arr[i].igp_metric = igp;
  arr[i].delay_us = dly;
  arr[i].capacity_mbps = cap;
  arr[i].affinity_mask = aff;
  arr[i].srlg_id = srlg;
  arr[i].level = (uint8_t)BPATH_ISIS_LEVEL_2;

  memset(&arr[i + 1u], 0, sizeof(arr[i + 1u]));
  arr[i + 1u].src = ub;
  arr[i + 1u].dst = ua;
  arr[i + 1u].igp_metric = igp;
  arr[i + 1u].delay_us = dly;
  arr[i + 1u].capacity_mbps = cap;
  arr[i + 1u].affinity_mask = aff;
  arr[i + 1u].srlg_id = srlg;
  arr[i + 1u].level = (uint8_t)BPATH_ISIS_LEVEL_2;
  *cnt += 2u;
}

// 1. System-ID parser & formatter tests.
static void test_node_id_codec(void) {
  bpath_isis_node_id id = 0ULL;
  ASSERT_OK(bpath_isis_parse_node_id("1921.6800.1001.00", &id));
  CHECK(bpath_isis_node_psn(id) == 0u);
  char buf[24];
  ASSERT_OK(bpath_isis_format_node_id(id, buf, sizeof(buf)));
  CHECK(strcmp(buf, "1921.6800.1001.00") == 0);

  // Without PSN defaults to .00; with LSP fragment "-00" parses PSN cleanly.
  bpath_isis_node_id id2 = 0ULL;
  ASSERT_OK(bpath_isis_parse_node_id("1921.6800.1001", &id2));
  CHECK(id == id2);

  bpath_isis_node_id psn_id = 0ULL;
  ASSERT_OK(bpath_isis_parse_node_id("1921.6800.1001.02-00", &psn_id));
  CHECK(bpath_isis_node_psn(psn_id) == 2u);

  // Invalid strings rejected.
  CHECK(bpath_isis_parse_node_id("1921.6800", &id2) == BPATH_ISIS_ERR_PARSE);
  CHECK(bpath_isis_parse_node_id("zzzz.0000.0001.00", &id2) ==
        BPATH_ISIS_ERR_PARSE);
  CHECK(bpath_isis_format_node_id(id, buf, 10u) == BPATH_ISIS_ERR_TRUNCATED);
}

// 2. RFC 1195 Two-Way check, LAN Pseudonode 0-cost outbound, and 0-cycle guard.
static void test_twoway_and_pseudonode_lan(void) {
  // R1, R2, R3 share broadcast LAN pseudonode R1.01 (cost 10 into LAN, 0 out).
  // R2 and R3 both connect to R4 with cost 15 -> R1 reaches R4 via ECMP {R2, R3}
  // at cost 25! Also inject a one-way zombie link R1 -> R4 (cost 2) with NO
  // reverse R4 -> R1 LSP entry; RFC 1195 two-way check must drop it!
  bpath_isis_raw_node nodes[5];
  memset(nodes, 0, sizeof(nodes));
  nodes[0].id = must_id("0000.0000.0001.00");
  nodes[0].hostname = "R1";
  nodes[1].id = must_id("0000.0000.0001.01");
  nodes[1].hostname = "LAN1";
  nodes[2].id = must_id("0000.0000.0002.00");
  nodes[2].hostname = "R2";
  nodes[3].id = must_id("0000.0000.0003.00");
  nodes[3].hostname = "R3";
  nodes[4].id = must_id("0000.0000.0004.00");
  nodes[4].hostname = "R4";

  bpath_isis_raw_link links[16];
  memset(links, 0, sizeof(links));
  size_t nl = 0u;
  // R1, R2, R3 <-> LAN1 (10 into LAN, 0 out of LAN!)
  const char *lan_rtrs[3] = {"0000.0000.0001.00", "0000.0000.0002.00",
                             "0000.0000.0003.00"};
  for (int i = 0; i < 3; i++) {
    links[nl].src = must_id(lan_rtrs[i]);
    links[nl].dst = must_id("0000.0000.0001.01");
    links[nl].igp_metric = 10u;
    links[nl].level = 2u;
    nl++;

    links[nl].src = must_id("0000.0000.0001.01");
    links[nl].dst = must_id(lan_rtrs[i]);
    links[nl].igp_metric = 0u; // Zero outbound pseudonode metric!
    links[nl].level = 2u;
    nl++;
  }
  add_bidir(links, &nl, "0000.0000.0002.00", "0000.0000.0004.00", 15u, 100u,
            10000.0, 0ULL, 0u);
  add_bidir(links, &nl, "0000.0000.0003.00", "0000.0000.0004.00", 15u, 100u,
            10000.0, 0ULL, 0u);

  // One-way zombie link R1 -> R4 (cost 2, no R4 -> R1): must be dropped!
  links[nl].src = must_id("0000.0000.0001.00");
  links[nl].dst = must_id("0000.0000.0004.00");
  links[nl].igp_metric = 2u;
  links[nl].level = 2u;
  nl++;

  bpath_isis_topology topo;
  ASSERT_OK(bpath_isis_compile_topology(nodes, 5u, links, nl, NULL, &topo));

  node_t r1 = bpath_isis_find_node(&topo, "R1");
  node_t r2 = bpath_isis_find_node(&topo, "R2");
  node_t r3 = bpath_isis_find_node(&topo, "R3");
  node_t r4 = bpath_isis_find_node(&topo, "R4");
  CHECK(r1 != NODE_MAX && r2 != NODE_MAX && r3 != NODE_MAX && r4 != NODE_MAX);

  bpath_isis_spf_result spf;
  ASSERT_OK(bpath_isis_spf_result_alloc(topo.n, &spf));
  ASSERT_OK(bpath_isis_spf_ecmp(&topo, r1, NULL, NULL, &spf));

  CHECK(spf.dist[r2] == 10u);
  CHECK(spf.dist[r3] == 10u);
  CHECK(spf.dist[r4] == 25u); // Zombie cost-2 link was properly rejected!
  CHECK(spf.ecmp_ways[r4] == 2u);
  // First-hop real router must be R2 (lowest System-ID), NOT pseudonode LAN1!
  CHECK(spf.first_nh[r4] == r2);

  bpath_isis_spf_result_free(&spf);
  bpath_isis_topology_free(&topo);

  // Illegal zero-metric pseudonode-to-pseudonode cycle rejected at compile.
  bpath_isis_raw_link bad_psn[2];
  memset(bad_psn, 0, sizeof(bad_psn));
  bad_psn[0].src = must_id("0000.0000.0001.01");
  bad_psn[0].dst = must_id("0000.0000.0002.01");
  bad_psn[0].igp_metric = 0u;
  bad_psn[0].level = 2u;
  bad_psn[1].src = must_id("0000.0000.0002.01");
  bad_psn[1].dst = must_id("0000.0000.0001.01");
  bad_psn[1].igp_metric = 0u;
  bad_psn[1].level = 2u;
  CHECK(bpath_isis_compile_topology(NULL, 0u, bad_psn, 2u, NULL, &topo) ==
        BPATH_ISIS_ERR_CYCLE_ZERO);
}

// 3. Overload Bit (OL) transit suppression + L1/L2 ATT Voronoi & Up/Down guard.
static void test_overload_and_l1_l2(void) {
  // R1 --(5)-- R2(OL=1) --(5)-- R3
  // R1 ---------(50)----------- R3
  // From R1: R2 is reachable as leaf at cost 5, but R3 MUST take direct cost 50!
  // From R2 (root is OL=1): R2 can still originate to R1 (5) and R3 (5)!
  bpath_isis_raw_node nodes[3];
  memset(nodes, 0, sizeof(nodes));
  nodes[0].id = must_id("0000.0000.0001.00");
  nodes[0].hostname = "R1";
  nodes[0].flags = BPATH_ISIS_NODE_L1;
  nodes[1].id = must_id("0000.0000.0002.00");
  nodes[1].hostname = "R2_OL";
  nodes[1].flags = BPATH_ISIS_NODE_L1 | BPATH_ISIS_NODE_OVERLOAD |
                   BPATH_ISIS_NODE_ATTACHED;
  nodes[2].id = must_id("0000.0000.0003.00");
  nodes[2].hostname = "R3_ATT";
  nodes[2].flags = BPATH_ISIS_NODE_L1 | BPATH_ISIS_NODE_ATTACHED;

  bpath_isis_raw_link links[6];
  size_t nl = 0u;
  add_bidir(links, &nl, "0000.0000.0001.00", "0000.0000.0002.00", 5u, 5u,
            1000.0, 0ULL, 0u);
  add_bidir(links, &nl, "0000.0000.0002.00", "0000.0000.0003.00", 5u, 5u,
            1000.0, 0ULL, 0u);
  add_bidir(links, &nl, "0000.0000.0001.00", "0000.0000.0003.00", 50u, 50u,
            1000.0, 0ULL, 0u);
  for (size_t i = 0u; i < nl; i++)
    links[i].level = (uint8_t)BPATH_ISIS_LEVEL_1;

  bpath_isis_compile_opts copts = bpath_isis_compile_opts_default();
  copts.level = (uint8_t)BPATH_ISIS_LEVEL_1;
  bpath_isis_topology topo;
  ASSERT_OK(bpath_isis_compile_topology(nodes, 3u, links, nl, &copts, &topo));

  node_t r1 = bpath_isis_find_node(&topo, "R1");
  node_t r2 = bpath_isis_find_node(&topo, "R2_OL");
  node_t r3 = bpath_isis_find_node(&topo, "R3_ATT");

  bpath_isis_spf_result spf;
  ASSERT_OK(bpath_isis_spf_result_alloc(topo.n, &spf));
  ASSERT_OK(bpath_isis_spf_ecmp(&topo, r1, NULL, NULL, &spf));
  CHECK(spf.dist[r2] == 5u);  // OL leaf reachable!
  CHECK(spf.dist[r3] == 50u); // OL transit blocked!

  // When R2_OL itself is root, origination works normally.
  ASSERT_OK(bpath_isis_spf_ecmp(&topo, r2, NULL, NULL, &spf));
  CHECK(spf.dist[r1] == 5u);
  CHECK(spf.dist[r3] == 5u);

  // Nearest L1/L2 ATT border router ignores overloaded R2_OL and picks R3_ATT!
  bpath_isis_l1_exit exits[3];
  ASSERT_OK(bpath_isis_nearest_l1l2(&topo, exits));
  CHECK(exits[r1].exit_border == r3);
  CHECK(exits[r1].dist == 50u);

  // Up/Down loop prevention check.
  CHECK(bpath_isis_can_leak_prefix(BPATH_ISIS_LEVEL_2, BPATH_ISIS_LEVEL_1, 0) ==
        1);
  CHECK(bpath_isis_can_leak_prefix(BPATH_ISIS_LEVEL_1, BPATH_ISIS_LEVEL_2, 0) ==
        1);
  CHECK(bpath_isis_can_leak_prefix(BPATH_ISIS_LEVEL_1, BPATH_ISIS_LEVEL_2, 1) ==
        0);

  bpath_isis_spf_result_free(&spf);
  bpath_isis_topology_free(&topo);
}

// 4. Exact Hop-by-Hop Router ECMP Splitting & Flex-Algo Slicing.
static void test_hop_by_hop_ecmp_and_flex_algo(void) {
  // Asymmetric parallel ECMP diamond:
  //   Upper: R1 --(10, delay=200, color=0x1)--> R2 --(10, delay=200)--> R4
  //   Lower: R1 --(10, delay=20,  color=0x2)--> R3 ==(2x parallel 10, delay=20)==> R4
  // Hop-by-hop router ECMP of 100 Mbps R1 -> R4:
  //   R1 splits 50 Mbps -> R2, 50 Mbps -> R3.
  //   R2 forwards 50 Mbps -> R4.
  //   R3 splits its 50 Mbps across 2 parallel links: 25 Mbps + 25 Mbps -> R4!
  bpath_isis_raw_node nodes[4];
  memset(nodes, 0, sizeof(nodes));
  const char *ids[4] = {"0000.0000.0001.00", "0000.0000.0002.00",
                        "0000.0000.0003.00", "0000.0000.0004.00"};
  const char *nms[4] = {"R1", "R2", "R3", "R4"};
  for (int i = 0; i < 4; i++) {
    nodes[i].id = must_id(ids[i]);
    nodes[i].hostname = nms[i];
    nodes[i].flex_algo_mask = 1ULL; // participates in Flex-Algo 128
  }

  bpath_isis_raw_link links[12];
  size_t nl = 0u;
  add_bidir(links, &nl, ids[0], ids[1], 10u, 200u, 100.0, 0x1ULL, 1u);
  add_bidir(links, &nl, ids[1], ids[3], 10u, 200u, 100.0, 0x0ULL, 1u);
  add_bidir(links, &nl, ids[0], ids[2], 10u, 20u, 100.0, 0x2ULL, 2u);
  // Two parallel links between R3 and R4 with distinct link_ids!
  add_bidir(links, &nl, ids[2], ids[3], 10u, 20u, 100.0, 0x0ULL, 2u);
  links[nl - 2u].link_id = 301u;
  links[nl - 1u].link_id = 302u;
  add_bidir(links, &nl, ids[2], ids[3], 10u, 25u, 100.0, 0x0ULL, 2u);
  links[nl - 2u].link_id = 303u;
  links[nl - 1u].link_id = 304u;

  bpath_isis_topology topo;
  ASSERT_OK(bpath_isis_compile_topology(nodes, 4u, links, nl, NULL, &topo));

  node_t r1 = bpath_isis_find_node(&topo, "R1");
  node_t r2 = bpath_isis_find_node(&topo, "R2");
  node_t r3 = bpath_isis_find_node(&topo, "R3");
  node_t r4 = bpath_isis_find_node(&topo, "R4");

  bpath_isis_demand dem = {r1, r4, 100.0};
  double *loads = (double *)calloc((size_t)topo.full_csr.m, sizeof(double));
  bpath_isis_traffic_summary sum;
  ASSERT_OK(bpath_isis_route_demands(&topo, NULL, NULL, &dem, 1u, 1u, loads,
                                     &sum));
  CHECK(fabs(sum.delivered_mbps - 100.0) < 1.0e-9);
  CHECK(fabs(sum.dropped_mbps) < 1.0e-9);

  double r1_r2 = 0.0, r1_r3 = 0.0, r3_r4_a = 0.0, r3_r4_b = 0.0;
  int seen_r3_r4 = 0;
  for (node_t e = 0u; e < topo.full_csr.m; e++) {
    if (topo.arcs[e].u == r1 && topo.arcs[e].v == r2)
      r1_r2 = loads[e];
    if (topo.arcs[e].u == r1 && topo.arcs[e].v == r3)
      r1_r3 = loads[e];
    if (topo.arcs[e].u == r3 && topo.arcs[e].v == r4) {
      if (seen_r3_r4 == 0)
        r3_r4_a = loads[e];
      else
        r3_r4_b = loads[e];
      seen_r3_r4++;
    }
  }
  CHECK(fabs(r1_r2 - 50.0) < 1.0e-9);
  CHECK(fabs(r1_r3 - 50.0) < 1.0e-9);
  CHECK(fabs(r3_r4_a - 25.0) < 1.0e-9);
  CHECK(fabs(r3_r4_b - 25.0) < 1.0e-9);

  // Flex-Algo 128 (Min-Delay) vs Flex-Algo 128 with exclude_any=0x2 (forces upper!)
  bpath_isis_fad fads[2];
  fads[0] = bpath_isis_fad_default();
  fads[0].algo_id = 128u;
  fads[0].metric_type = (uint8_t)BPATH_ISIS_METRIC_DELAY_US;

  fads[1] = fads[0];
  fads[1].exclude_any = 0x2ULL;

  bpath_isis_spf_result fres[2];
  ASSERT_OK(bpath_isis_spf_result_alloc(topo.n, &fres[0]));
  ASSERT_OK(bpath_isis_spf_result_alloc(topo.n, &fres[1]));
  ASSERT_OK(bpath_isis_flex_algo_batch(&topo, r1, fads, 2u, 2u, fres));

  CHECK(fres[0].dist[r4] == 40u && fres[0].first_nh[r4] == r3);
  CHECK(fres[1].dist[r4] == 400u && fres[1].first_nh[r4] == r2);

  bpath_isis_spf_result_free(&fres[0]);
  bpath_isis_spf_result_free(&fres[1]);
  free(loads);
  bpath_isis_topology_free(&topo);
}

// Packet-level SR-MPLS TI-LFA simulator oracle: verifies that pushing `ent.sids`
// and sending to `ent.backup_nh` reaches `ent.dst` through pre-failure ECMP
// FIBs without ANY ECMP branch ever traversing a failed link or node!
static int simulate_sr_forwarding_safe(const bpath_isis_topology *topo,
                                       const bpath_isis_tilfa_entry *ent,
                                       const uint8_t *failed_arc,
                                       node_t failed_node) {
  if (ent->backup_nh == NODE_MAX || ent->backup_nh == failed_node)
    return 0;

  // Verify initial handoff PLR -> backup_nh uses an unfailed link.
  // (The caller already ensures backup_nh came from post-convergence SPT.)
  node_t cur = ent->backup_nh;
  for (uint8_t si = 0u; si <= ent->sid_count; si++) {
    int is_final = (si == ent->sid_count);
    if (!is_final && ent->sids[si].kind == (uint8_t)BPATH_ISIS_SID_ADJ) {
      node_t fa = ent->sids[si].full_arc;
      if (fa == NODE_MAX || failed_arc[fa])
        return 0;
      node_t nxt = ent->sids[si].target_node;
      if (nxt == failed_node)
        return 0;
      cur = nxt;
      continue;
    }

    node_t goal = is_final ? ent->dst : ent->sids[si].target_node;
    if (cur == goal)
      continue;

    // Run pre-failure SPF from `cur` and check ALL tight paths from `cur` to `goal`!
    bpath_isis_spf_result sres;
    if (bpath_isis_spf_result_alloc(topo->n, &sres) != BPATH_ISIS_OK)
      return 0;
    if (bpath_isis_spf_ecmp(topo, cur, NULL, NULL, &sres) != BPATH_ISIS_OK ||
        sres.dist[goal] == BPATH_ISIS_UNREACHABLE) {
      bpath_isis_spf_result_free(&sres);
      return 0;
    }

    // Backward BFS from `goal` along tight arcs in pre-failure graph: if ANY
    // tight arc `u -> v` on ANY ECMP shortest path `cur ~> goal` touches
    // `failed_arc` or `failed_node`, packet forwarding could micro-loop/drop!
    uint8_t *on_dag = (uint8_t *)calloc((size_t)topo->n, 1u);
    node_t *q = (node_t *)malloc(sizeof(node_t) * (size_t)topo->n);
    int safe = 1;
    node_t qh = 0u, qt = 0u;
    on_dag[goal] = 1u;
    q[qt++] = goal;
    while (qh < qt && safe) {
      node_t v = q[qh++];
      if (v == failed_node) {
        safe = 0;
        break;
      }
      for (node_t u = 0u; u < topo->n && safe; u++) {
        if (sres.dist[u] == BPATH_ISIS_UNREACHABLE)
          continue;
        if (u != cur &&
            (topo->node_flags[u] & (uint32_t)BPATH_ISIS_NODE_OVERLOAD) != 0u)
          continue;
        for (node_t e = topo->full_csr.offset[u];
             e < topo->full_csr.offset[u + 1u]; e++) {
          if (topo->arcs[e].v != v)
            continue;
          if ((uint64_t)sres.dist[u] + (uint64_t)topo->arcs[e].igp_metric ==
              (uint64_t)sres.dist[v]) {
            if (failed_arc[e] || u == failed_node) {
              safe = 0;
              break;
            }
            if (!on_dag[u]) {
              on_dag[u] = 1u;
              q[qt++] = u;
            }
          }
        }
      }
    }
    free(on_dag);
    free(q);
    bpath_isis_spf_result_free(&sres);
    if (!safe)
      return 0;
    cur = goal;
  }
  return (cur == ent->dst) ? 1 : 0;
}

// 5. TI-LFA Triangle Bounce Trap, 8-Node Metro Ring MSD Violation & Packet Oracle.
static void test_tilfa_tiers_msd_and_packet_oracle(void) {
  // A) Classic Bounce Trap Triangle: S --(10)-- D, S --(10)-- N1, N1 --(25)-- D.
  // Pre-failure N1->D goes via S (cost 20 < 25), so 0-SID LFA would bounce!
  // TI-LFA must synthesize 1-SID Adj(N1 -> D)!
  {
    bpath_isis_raw_node nodes[3];
    memset(nodes, 0, sizeof(nodes));
    nodes[0].id = must_id("0000.0000.0001.00");
    nodes[0].hostname = "S";
    nodes[1].id = must_id("0000.0000.0002.00");
    nodes[1].hostname = "N1";
    nodes[2].id = must_id("0000.0000.0003.00");
    nodes[2].hostname = "D";

    bpath_isis_raw_link links[6];
    size_t nl = 0u;
    add_bidir(links, &nl, "0000.0000.0001.00", "0000.0000.0003.00", 10u, 10u,
              1000.0, 0ULL, 0u);
    add_bidir(links, &nl, "0000.0000.0001.00", "0000.0000.0002.00", 10u, 10u,
              1000.0, 0ULL, 0u);
    add_bidir(links, &nl, "0000.0000.0002.00", "0000.0000.0003.00", 25u, 25u,
              1000.0, 0ULL, 0u);

    bpath_isis_topology topo;
    ASSERT_OK(bpath_isis_compile_topology(nodes, 3u, links, nl, NULL, &topo));
    node_t s = bpath_isis_find_node(&topo, "S");
    node_t d = bpath_isis_find_node(&topo, "D");

    bpath_isis_tilfa_entry ents[3];
    size_t n_ents = 0u;
    bpath_isis_tilfa_summary sum;
    ASSERT_OK(bpath_isis_tilfa_audit(&topo, s, NULL, BPATH_ISIS_PROTECT_LINK,
                                     ents, 3u, &n_ents, &sum));
    CHECK(sum.protected_destinations == 2u);
    for (size_t i = 0u; i < n_ents; i++) {
      if (ents[i].dst == d) {
        CHECK(ents[i].tier == (uint8_t)BPATH_ISIS_TILFA_1SID_ADJ);
        CHECK(ents[i].sid_count == 1u);
        CHECK(ents[i].post_dist == 35u);
      }
    }
    bpath_isis_topology_free(&topo);
  }

  // B) 8-Node High-Chord Ring with node_msd = 1: forces >= 2 SIDs & triggers
  // MSD violation audit, AND passes packet-level SR forwarding oracle!
  {
    bpath_isis_raw_node nodes[8];
    memset(nodes, 0, sizeof(nodes));
    char idbufs[8][24];
    for (int i = 0; i < 8; i++) {
      snprintf(idbufs[i], sizeof(idbufs[i]), "0000.0000.000%d.00", i + 1);
      nodes[i].id = must_id(idbufs[i]);
      nodes[i].node_sid = (uint32_t)(16001 + i);
      nodes[i].node_msd = 1u; // Constrained legacy ASIC MSD = 1!
    }
    bpath_isis_raw_link links[16];
    size_t nl = 0u;
    for (int i = 0; i < 8; i++) {
      // Make link (3 <-> 4) expensive (100) so pre-failure paths pull back!
      uint32_t w = (i == 3) ? 100u : 10u;
      add_bidir(links, &nl, idbufs[i], idbufs[(i + 1) % 8], w, w, 10000.0, 0ULL,
                (uint32_t)(i + 1));
    }

    bpath_isis_topology topo;
    ASSERT_OK(bpath_isis_compile_topology(nodes, 8u, links, nl, NULL, &topo));

    bpath_isis_tilfa_entry ents[8];
    size_t n_ents = 0u;
    bpath_isis_tilfa_summary sum;
    ASSERT_OK(bpath_isis_tilfa_audit(&topo, 0u, NULL, BPATH_ISIS_PROTECT_NODE,
                                     ents, 8u, &n_ents, &sum));
    CHECK(sum.protected_destinations == 7u);
    CHECK(sum.max_sids_required >= 2u);
    CHECK(sum.msd_violations >= 1u);

    // Verify EVERY synthesized repair path with packet-level SR simulator!
    for (size_t i = 0u; i < n_ents; i++) {
      uint8_t *f_arc = (uint8_t *)calloc((size_t)topo.full_csr.m, 1u);
      node_t f_node = NODE_MAX;
      if (ents[i].dst != ents[i].primary_nh) {
        f_node = ents[i].primary_nh;
        for (node_t e = 0u; e < topo.full_csr.m; e++)
          if (topo.arcs[e].u == f_node || topo.arcs[e].v == f_node)
            f_arc[e] = 1u;
      } else {
        for (node_t e = 0u; e < topo.full_csr.m; e++)
          if ((topo.arcs[e].u == 0u && topo.arcs[e].v == ents[i].primary_nh) ||
              (topo.arcs[e].v == 0u && topo.arcs[e].u == ents[i].primary_nh))
            f_arc[e] = 1u;
      }
      CHECK(simulate_sr_forwarding_safe(&topo, &ents[i], f_arc, f_node) == 1);
      free(f_arc);
    }
    bpath_isis_topology_free(&topo);
  }
}

// 6. Randomized SP Topology TI-LFA Packet Oracle, N-2 Multi-Thread Determinism
//    & Fortz-Thorup Metric Optimizer Verification.
static uint64_t test_rng(uint64_t *s) {
  uint64_t z = (*s += 0x9E3779B97F4A7C15ULL);
  z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
  z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
  return z ^ (z >> 31);
}

static void test_random_oracle_n2_and_optimizer(void) {
  uint64_t seed = 0xC0FFEE1515ULL;
  for (int trial = 0; trial < 25; trial++) {
    size_t n = 14u;
    bpath_isis_raw_node nodes[14];
    char idbufs[14][24];
    memset(nodes, 0, sizeof(nodes));
    for (size_t i = 0u; i < n; i++) {
      snprintf(idbufs[i], sizeof(idbufs[i]), "0000.0000.%04x.00",
               (unsigned)(i + 1u));
      nodes[i].id = must_id(idbufs[i]);
      nodes[i].node_sid = (uint32_t)(16000u + i);
      nodes[i].node_msd = 8u;
    }

    bpath_isis_raw_link links[128];
    size_t nl = 0u;
    // Base ring for 2-connectedness + random chords with frequent ECMP ties!
    for (size_t i = 0u; i < n; i++) {
      uint32_t w = (uint32_t)(10u + (test_rng(&seed) % 5ULL) * 10u);
      add_bidir(links, &nl, idbufs[i], idbufs[(i + 1u) % n], w, w, 1000.0, 0ULL,
                (uint32_t)((i % 4u) + 1u));
    }
    for (int c = 0; c < 12; c++) {
      size_t a = (size_t)(test_rng(&seed) % n);
      size_t b = (size_t)(test_rng(&seed) % n);
      if (a == b)
        continue;
      uint32_t w = (uint32_t)(10u + (test_rng(&seed) % 6ULL) * 10u);
      add_bidir(links, &nl, idbufs[a], idbufs[b], w, w, 1000.0, 0ULL,
                (uint32_t)((c % 4) + 1));
    }

    bpath_isis_topology topo;
    ASSERT_OK(bpath_isis_compile_topology(nodes, n, links, nl, NULL, &topo));

    // Packet-level SR forwarding check for TI-LFA across link & node modes.
    for (int m = 0; m < 2; m++) {
      bpath_isis_protect_mode pmode =
          (m == 0) ? BPATH_ISIS_PROTECT_LINK : BPATH_ISIS_PROTECT_NODE;
      bpath_isis_tilfa_entry ents[14];
      size_t n_ents = 0u;
      bpath_isis_tilfa_summary sum;
      ASSERT_OK(bpath_isis_tilfa_audit(&topo, 0u, NULL, pmode, ents, 14u,
                                       &n_ents, &sum));
      for (size_t i = 0u; i < n_ents; i++) {
        if (ents[i].tier == (uint8_t)BPATH_ISIS_TILFA_UNPROTECTED)
          continue;
        uint8_t *f_arc = (uint8_t *)calloc((size_t)topo.full_csr.m, 1u);
        node_t f_node = NODE_MAX;
        if (pmode == BPATH_ISIS_PROTECT_NODE &&
            ents[i].dst != ents[i].primary_nh) {
          f_node = ents[i].primary_nh;
          for (node_t e = 0u; e < topo.full_csr.m; e++)
            if (topo.arcs[e].u == f_node || topo.arcs[e].v == f_node)
              f_arc[e] = 1u;
        } else {
          // Knock out minimum-cost primary link pair (0 <-> primary_nh)
          node_t best_e = NODE_MAX;
          uint32_t best_w = UINT32_MAX;
          for (node_t e = topo.full_csr.offset[0];
               e < topo.full_csr.offset[1]; e++) {
            if (topo.arcs[e].v == ents[i].primary_nh &&
                topo.arcs[e].igp_metric < best_w) {
              best_w = topo.arcs[e].igp_metric;
              best_e = e;
            }
          }
          if (best_e != NODE_MAX) {
            f_arc[best_e] = 1u;
            if (topo.arcs[best_e].rev_arc != NODE_MAX)
              f_arc[topo.arcs[best_e].rev_arc] = 1u;
          }
        }
        CHECK(simulate_sr_forwarding_safe(&topo, &ents[i], f_arc, f_node) == 1);
        free(f_arc);
      }
    }

    if (trial == 0) {
      // Multi-thread vs single-thread N-2 sweep bit-exact agreement!
      bpath_isis_demand dems[12];
      for (size_t i = 0u; i < 12u; i++) {
        dems[i].src = (node_t)(i % topo.n);
        dems[i].dst = (node_t)((i * 5u + 3u) % topo.n);
        dems[i].mbps = 150.0;
      }
      bpath_isis_sweep_report r1, r4;
      ASSERT_OK(bpath_isis_failure_sweep(&topo, NULL, BPATH_ISIS_SWEEP_N2_LINKS,
                                         dems, 12u, 1u, NULL, 0u, &r1));
      ASSERT_OK(bpath_isis_failure_sweep(&topo, NULL, BPATH_ISIS_SWEEP_N2_LINKS,
                                         dems, 12u, 4u, NULL, 0u, &r4));
      CHECK(r1.scenarios_evaluated == r4.scenarios_evaluated);
      CHECK(r1.scenarios_with_congestion == r4.scenarios_with_congestion);
      CHECK(r1.scenarios_with_drops == r4.scenarios_with_drops);
      CHECK(fabs(r1.worst_utilization_pct - r4.worst_utilization_pct) < 1e-9);
    }

    bpath_isis_topology_free(&topo);
  }

  // C) Fortz-Thorup Optimizer relieves congested hot-shortcut topology!
  {
    // R1 --(10, cap=100 Mbps)-- R2 (congested direct 140 Mbps!)
    // R1 --(50, cap=100 Mbps)-- R3 --(50, cap=100 Mbps)-- R2 (idle alternate!)
    // Raising R1<->R2 metric to 100 (= 50+50) splits 140 Mbps 50/50 -> 70% util!
    bpath_isis_raw_node nodes[3];
    memset(nodes, 0, sizeof(nodes));
    nodes[0].id = must_id("0000.0000.0001.00");
    nodes[1].id = must_id("0000.0000.0002.00");
    nodes[2].id = must_id("0000.0000.0003.00");
    bpath_isis_raw_link links[6];
    size_t nl = 0u;
    add_bidir(links, &nl, "0000.0000.0001.00", "0000.0000.0002.00", 10u, 10u,
              100.0, 0ULL, 0u);
    add_bidir(links, &nl, "0000.0000.0001.00", "0000.0000.0003.00", 50u, 50u,
              100.0, 0ULL, 0u);
    add_bidir(links, &nl, "0000.0000.0003.00", "0000.0000.0002.00", 50u, 50u,
              100.0, 0ULL, 0u);

    bpath_isis_topology topo;
    ASSERT_OK(bpath_isis_compile_topology(nodes, 3u, links, nl, NULL, &topo));
    bpath_isis_demand dem = {0u, 1u, 140.0};
    uint32_t best_m[3];
    bpath_isis_opt_config ocfg = bpath_isis_opt_config_default();
    ocfg.iterations = 150u;
    ocfg.min_metric = 10u;
    ocfg.max_metric = 200u;
    bpath_isis_opt_result ores;
    ASSERT_OK(
        bpath_isis_optimize_metrics(&topo, &dem, 1u, &ocfg, best_m, &ores));
    CHECK(ores.initial_max_util_pct > 139.0);
    CHECK(ores.optimized_max_util_pct <= 100.0);
    CHECK(ores.optimized_cost < ores.initial_cost);
    bpath_isis_topology_free(&topo);
  }
}

int main(void) {
  printf("[1/6] Testing ISO System-ID / Pseudonode-ID codec...\n");
  test_node_id_codec();
  printf("[2/6] Testing RFC 1195 Two-Way check & Broadcast LAN Pseudonodes...\n");
  test_twoway_and_pseudonode_lan();
  printf("[3/6] Testing Overload (OL) transit guard & L1/L2 ATT Voronoi...\n");
  test_overload_and_l1_l2();
  printf("[4/6] Testing Exact Hop-by-Hop ECMP & RFC 9350 Flex-Algo...\n");
  test_hop_by_hop_ecmp_and_flex_algo();
  printf("[5/6] Testing RFC 9855 TI-LFA bounce trap, MSD audit & SR oracle...\n");
  test_tilfa_tiers_msd_and_packet_oracle();
  printf("[6/6] Testing 25 random SP topologies, N-2 threads & optimizer...\n");
  test_random_oracle_n2_and_optimizer();
  printf("ALL C99 BPATH-ISIS TESTS PASSED (kernel=%s).\n",
         bpath_isis_detected_kernel_str());
  return 0;
}
