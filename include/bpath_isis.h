// bpath_isis.h -- Exact C99 Service Provider IS-IS Routing, All-Parents ECMP,
// RFC 9350 Multi-Flex-Algo, RFC 9855 TI-LFA (SR-MPLS & SRv6 uSID) Repair
// Synthesis & MSD Audit, Parallel N-1/N-2/SRLG Failure Sweep, and Fortz-Thorup
// Metric Optimizer powered by bpath v0.2.

#ifndef BPATH_ISIS_H
#define BPATH_ISIS_H

#include "bpath.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// 7-byte ISO IS-IS Node ID packed into uint64_t:
//   bits  0..47 : 6-byte System-ID (big-endian numeric order)
//   bits 48..55 : 1-byte Pseudonode ID (0x00 = router, 0x01..0xFF = LAN DIS)
typedef uint64_t bpath_isis_node_id;

#define BPATH_ISIS_MAX_LINK_METRIC 16777215u  // RFC 5305 24-bit max (0x00FFFFFF)
#define BPATH_ISIS_MAX_PATH_METRIC 4261412864u // RFC 5305 0xFE000000 clamp
#define BPATH_ISIS_UNREACHABLE UINT32_MAX
#define BPATH_ISIS_MAX_TIGHT_SIDS 8u

typedef enum {
  BPATH_ISIS_OK = 0,
  BPATH_ISIS_ERR_NULL_ARG,
  BPATH_ISIS_ERR_EMPTY,
  BPATH_ISIS_ERR_BAD_NODE,
  BPATH_ISIS_ERR_BAD_METRIC,
  BPATH_ISIS_ERR_BAD_OPT,
  BPATH_ISIS_ERR_ALLOC,
  BPATH_ISIS_ERR_ENGINE,
  BPATH_ISIS_ERR_TRUNCATED,
  BPATH_ISIS_ERR_PARSE,
  BPATH_ISIS_ERR_CYCLE_ZERO,
  BPATH_ISIS_ERR_THREAD
} bpath_isis_status;

const char *bpath_isis_status_str(bpath_isis_status st);
const char *bpath_isis_detected_kernel_str(void);

// Parse "1921.6800.1001.00" or "1921.6800.1001" (defaults PSN to 0x00) or
// "1921.6800.1001-01" into canonical 56-bit bpath_isis_node_id.
bpath_isis_status bpath_isis_parse_node_id(const char *text,
                                           bpath_isis_node_id *out_id);

// Format canonical "aaaa.bbbb.cccc.pp" (requires buf_cap >= 18).
bpath_isis_status bpath_isis_format_node_id(bpath_isis_node_id id, char *buf,
                                            size_t buf_cap);

static inline uint8_t bpath_isis_node_psn(bpath_isis_node_id id) {
  return (uint8_t)((id >> 48) & 0xFFu);
}

typedef enum {
  BPATH_ISIS_LEVEL_1 = 1u,
  BPATH_ISIS_LEVEL_2 = 2u,
  BPATH_ISIS_LEVEL_1_2 = 3u
} bpath_isis_level;

typedef enum {
  BPATH_ISIS_NODE_L1 = 1u << 0,
  BPATH_ISIS_NODE_L2 = 1u << 1,
  BPATH_ISIS_NODE_OVERLOAD = 1u << 2,   // ISO 10589 OL bit (no transit)
  BPATH_ISIS_NODE_ATTACHED = 1u << 3,   // ATT bit (L1/L2 inter-area exit)
  BPATH_ISIS_NODE_PSEUDONODE = 1u << 4  // Broadcast LAN DIS pseudonode
} bpath_isis_node_flags;

typedef struct {
  bpath_isis_node_id id;
  const char *hostname;     // optional TLV 137 dynamic hostname
  const char *srv6_locator; // optional RFC 9352 SRv6 locator / End uSID
  uint64_t flex_algo_mask;  // bit (algo - 128) => participates in algo 128..191
  uint32_t flags;           // bitmask of bpath_isis_node_flags
  uint32_t node_sid;        // SR-MPLS Prefix-SID label/index (0 if unset)
  uint8_t node_msd;         // RFC 8491 Node MSD (0 => default 16)
} bpath_isis_raw_node;

typedef struct {
  bpath_isis_node_id src;
  bpath_isis_node_id dst;
  uint64_t affinity_mask; // RFC 7308 64-bit Extended Admin-Group colors
  double capacity_mbps;   // Link capacity in Mbps (<= 0 defaults to 10000.0)
  uint32_t link_id;       // Circuit / interface ID
  uint32_t igp_metric;    // 24-bit RFC 5305 Wide Metric [0 .. 16,777,215]
  uint32_t te_metric;     // RFC 5305 Sub-TLV 18 TE Default Metric (0 => igp)
  uint32_t delay_us;      // RFC 8570 Unidirectional Link Delay in us (0 => igp)
  uint32_t srlg_id;       // Shared Risk Link Group ID (0 => none)
  uint32_t adj_sid;       // SR-MPLS Adj-SID label (0 => auto/unset)
  uint8_t level;          // BPATH_ISIS_LEVEL_1, _2, or _1_2
} bpath_isis_raw_link;

typedef struct {
  uint8_t level;              // BPATH_ISIS_LEVEL_1 or BPATH_ISIS_LEVEL_2
  int enforce_two_way;        // 1 (default) = RFC 1195 two-way LSP check
  int exclude_max_metric;     // 1 = exclude 0x00FFFFFF transit links
  int deduplicate_parallel;   // 0 (default) = keep parallel links for ECMP
} bpath_isis_compile_opts;

static inline bpath_isis_compile_opts bpath_isis_compile_opts_default(void) {
  bpath_isis_compile_opts o;
  o.level = (uint8_t)BPATH_ISIS_LEVEL_2;
  o.enforce_two_way = 1;
  o.exclude_max_metric = 0;
  o.deduplicate_parallel = 0;
  return o;
}

typedef struct {
  node_t u;
  node_t v;
  node_t rev_arc; // matching reverse arc index in compiled arcs (NODE_MAX if none)
  uint32_t bidir_pair_id;
  uint32_t link_id;
  uint32_t igp_metric;
  uint32_t te_metric;
  uint32_t delay_us;
  uint32_t srlg_id;
  uint32_t adj_sid;
  uint64_t affinity_mask;
  double capacity_mbps;
} bpath_isis_arc_meta;

typedef struct {
  node_t n;
  node_t m;
  uint8_t level;
  CSRGraph igp_csr;           // Active transit CSR (OL outgoing suppressed!)
  CSRGraph rev_igp_csr;       // Reverse CSR over transit arcs
  CSRGraph full_csr;          // Unsuppressed CSR (all two-way admitted arcs)
  node_t *full_to_transit;    // size m_full -> transit arc idx or NODE_MAX
  node_t *rev_arc_to_fwd;     // size rev_igp_csr.m -> index into igp_csr.edges
  bpath_isis_arc_meta *arcs;  // size m_full (parallel to full_csr.edges)
  bpath_isis_node_id *node_ids;
  char **hostnames;
  char **srv6_locators;
  uint64_t *flex_algo_masks;
  uint32_t *node_flags;
  uint32_t *node_sids;
  uint8_t *node_msds;
  uint32_t num_bidir_pairs;
  node_t *pair_arc_a; // size num_bidir_pairs (index in full_csr)
  node_t *pair_arc_b; // size num_bidir_pairs (index in full_csr or NODE_MAX)
  uint32_t num_srlgs;
  uint32_t *srlg_values; // sorted unique non-zero srlg_ids
  node_t *name_ht;
  size_t name_ht_mask;
} bpath_isis_topology;

bpath_isis_status bpath_isis_compile_topology(
    const bpath_isis_raw_node *nodes, size_t num_nodes,
    const bpath_isis_raw_link *links, size_t num_links,
    const bpath_isis_compile_opts *opts, bpath_isis_topology *out);

void bpath_isis_topology_free(bpath_isis_topology *topo);

// Look up dense vertex index [0 .. n-1] by 56-bit ISO ID or hostname/text ID.
// Returns NODE_MAX when not found.
node_t bpath_isis_find_node_id(const bpath_isis_topology *topo,
                               bpath_isis_node_id id);
node_t bpath_isis_find_node(const bpath_isis_topology *topo,
                            const char *name_or_sysid);

// ============================================================================
// RFC 9350 Flexible Algorithm (Flex-Algo) & SPF Policy
// ============================================================================

typedef enum {
  BPATH_ISIS_METRIC_IGP = 0,
  BPATH_ISIS_METRIC_DELAY_US = 1,
  BPATH_ISIS_METRIC_TE = 2
} bpath_isis_metric_type;

typedef struct {
  uint8_t algo_id;         // 0 = classic IGP; 128..191 = RFC 9350 Flex-Algo
  uint8_t metric_type;     // bpath_isis_metric_type
  uint64_t exclude_any;    // drop link if (affinity & exclude_any) != 0
  uint64_t include_any;    // if != 0, drop if (affinity & include_any) == 0
  uint64_t include_all;    // drop link if (affinity & include_all) != include_all
  uint32_t max_ecmp;       // 0 => default 64; 1..64 caps equal-cost next-hops
  uint32_t bpath_flags;    // optional BPATH_FORCE_* override for benchmarking
} bpath_isis_fad;

static inline bpath_isis_fad bpath_isis_fad_default(void) {
  bpath_isis_fad f;
  f.algo_id = 0u;
  f.metric_type = (uint8_t)BPATH_ISIS_METRIC_IGP;
  f.exclude_any = 0ull;
  f.include_any = 0ull;
  f.include_all = 0ull;
  f.max_ecmp = 64u;
  f.bpath_flags = 0u;
  return f;
}

typedef struct {
  const node_t *failed_full_arcs; // indices in full_csr (optional)
  size_t num_failed_arcs;
  const node_t *failed_nodes;     // dense vertex indices (optional)
  size_t num_failed_nodes;
  uint32_t failed_srlg_id;        // 0 = none; > 0 knocks out matching links
} bpath_isis_knockout;

typedef struct {
  uint32_t *dist;       // length n (BPATH_ISIS_UNREACHABLE if unreached)
  uint64_t *nh_mask;    // length n: bitmask over root's top-64 real next-hops
  node_t *first_nh;     // length n: deterministic lowest-SysID real next-hop
  uint8_t *ecmp_ways;   // length n: equal-cost next-hop count (capped max_ecmp)
  node_t nh_catalog[64];// maps bit k in nh_mask -> real router vertex index
  uint32_t nh_catalog_len;
  node_t settled_routers;
  uint8_t executor_used;
  double elapsed_ms;
} bpath_isis_spf_result;

bpath_isis_status bpath_isis_spf_result_alloc(node_t n,
                                              bpath_isis_spf_result *out);
void bpath_isis_spf_result_free(bpath_isis_spf_result *res);

bpath_isis_status bpath_isis_spf_ecmp(
    const bpath_isis_topology *topo, node_t root, const bpath_isis_fad *fad,
    const bpath_isis_knockout *ko, bpath_isis_spf_result *out);

// Multi-Flex-Algo batch execution across K slices (parallelized when threads != 1).
bpath_isis_status bpath_isis_flex_algo_batch(
    const bpath_isis_topology *topo, node_t root, const bpath_isis_fad *fads,
    size_t num_fads, uint32_t num_threads, bpath_isis_spf_result *results_out);

// ============================================================================
// L1/L2 Inter-Area Hierarchy (ATT Exit Discovery & RFC 5305 Up/Down Guard)
// ============================================================================

typedef struct {
  node_t router;
  node_t exit_border; // nearest ATT=1 non-overloaded L1/L2 router (NODE_MAX if none)
  uint32_t dist;
} bpath_isis_l1_exit;

// Single-pass multi-source Voronoi discovery of nearest L1/L2 ATT border router.
bpath_isis_status bpath_isis_nearest_l1l2(const bpath_isis_topology *topo,
                                          bpath_isis_l1_exit *out_exits);

// RFC 5305 Section 4.1 Up/Down bit loop-prevention predicate:
// returns 1 if route leaking from src_level -> dst_level is permitted.
static inline int bpath_isis_can_leak_prefix(uint8_t src_level,
                                             uint8_t dst_level,
                                             int up_down_bit_set) {
  if (src_level == BPATH_ISIS_LEVEL_2 && dst_level == BPATH_ISIS_LEVEL_1)
    return 1; // Sets Up/Down = 1 upon leaking L2 -> L1
  if (src_level == BPATH_ISIS_LEVEL_1 && dst_level == BPATH_ISIS_LEVEL_2)
    return up_down_bit_set ? 0 : 1; // Never re-leak Up/Down=1 back into L2!
  return 0;
}

// ============================================================================
// Traffic Demand Matrix & Exact Hop-by-Hop ECMP Load Splitting
// ============================================================================

typedef struct {
  node_t src;
  node_t dst;
  double mbps;
} bpath_isis_demand;

typedef struct {
  double max_utilization_pct;
  node_t worst_arc;
  double delivered_mbps;
  double dropped_mbps;
  uint32_t congested_arcs;     // arcs with load > capacity_mbps
  uint32_t unreachable_demands;
  double fortz_thorup_cost;    // piecewise-linear convex congestion score
  double elapsed_ms;
} bpath_isis_traffic_summary;

// Routes demands across exact hop-by-hop ECMP shortest-path DAGs.
// arc_load_out (optional) has length topo->full_csr.m.
bpath_isis_status bpath_isis_route_demands(
    const bpath_isis_topology *topo, const bpath_isis_fad *fad,
    const bpath_isis_knockout *ko, const bpath_isis_demand *demands,
    size_t num_demands, uint32_t num_threads, double *arc_load_out,
    bpath_isis_traffic_summary *summary_out);

// ============================================================================
// RFC 9855 TI-LFA Repair Synthesis (SR-MPLS & SRv6 uSID) & MSD Audit
// ============================================================================

typedef enum {
  BPATH_ISIS_PROTECT_LINK = 0,
  BPATH_ISIS_PROTECT_NODE = 1,
  BPATH_ISIS_PROTECT_SRLG = 2
} bpath_isis_protect_mode;

typedef enum {
  BPATH_ISIS_TILFA_UNPROTECTED = 0,
  BPATH_ISIS_TILFA_0SID_LFA = 1,
  BPATH_ISIS_TILFA_1SID_NODE = 2,
  BPATH_ISIS_TILFA_1SID_ADJ = 3,
  BPATH_ISIS_TILFA_2SID_P_Q = 4,
  BPATH_ISIS_TILFA_2SID_P_ADJ = 5,
  BPATH_ISIS_TILFA_NSID_CHAIN = 6
} bpath_isis_tilfa_tier;

const char *bpath_isis_tilfa_tier_str(bpath_isis_tilfa_tier tier);

typedef enum {
  BPATH_ISIS_SID_NODE = 0, // SR-MPLS Prefix-SID / SRv6 End uSID
  BPATH_ISIS_SID_ADJ = 1   // SR-MPLS Adj-SID / SRv6 End.X uSID
} bpath_isis_sid_kind;

typedef struct {
  uint8_t kind;      // bpath_isis_sid_kind
  node_t target_node;
  node_t full_arc;   // valid when kind == BPATH_ISIS_SID_ADJ
  uint32_t mpls_sid; // Node-SID or Adj-SID value
} bpath_isis_repair_sid;

typedef struct {
  node_t dst;
  node_t primary_nh;
  node_t backup_nh;
  uint32_t pre_dist;
  uint32_t post_dist;
  uint8_t tier;         // bpath_isis_tilfa_tier
  uint8_t sid_count;
  uint8_t msd_exceeded; // 1 if sid_count > effective PLR node_msd
  bpath_isis_repair_sid sids[BPATH_ISIS_MAX_TIGHT_SIDS];
} bpath_isis_tilfa_entry;

typedef struct {
  uint32_t protected_destinations;
  uint32_t unprotected_destinations;
  uint32_t count_0sid_lfa;
  uint32_t count_1sid;
  uint32_t count_2sid;
  uint32_t count_3plus_sid;
  uint32_t msd_violations;
  uint8_t max_sids_required;
  double coverage_pct;
  double elapsed_ms;
} bpath_isis_tilfa_summary;

// Synthesize TI-LFA post-convergence repair paths from `plr` across all
// non-pseudonode destinations affected by link/node/SRLG failures.
// entries_out (optional) must have capacity >= topo->n.
bpath_isis_status bpath_isis_tilfa_audit(
    const bpath_isis_topology *topo, node_t plr, const bpath_isis_fad *fad,
    bpath_isis_protect_mode mode, bpath_isis_tilfa_entry *entries_out,
    size_t entries_cap, size_t *entries_len_out,
    bpath_isis_tilfa_summary *summary_out);

// Audit TI-LFA across ALL non-pseudonode routers in parallel via pthreads,
// aggregating network-wide coverage and MSD violations.
bpath_isis_status bpath_isis_tilfa_network_audit(
    const bpath_isis_topology *topo, const bpath_isis_fad *fad,
    bpath_isis_protect_mode mode, uint32_t num_threads,
    bpath_isis_tilfa_summary *total_summary_out);

// ============================================================================
// Parallel N-1 / N-2 / Node / SRLG Blackout & Congestion Matrix Sweep
// ============================================================================

typedef enum {
  BPATH_ISIS_SWEEP_N1_LINKS = 0, // Every bidirectional link pair (P)
  BPATH_ISIS_SWEEP_N2_LINKS = 1, // Every dual-link pair (P * (P - 1) / 2)
  BPATH_ISIS_SWEEP_NODES = 2,    // Every single real router knockout
  BPATH_ISIS_SWEEP_SRLGS = 3     // Every unique non-zero SRLG group
} bpath_isis_sweep_mode;

typedef struct {
  uint32_t id_a; // pair_id, node_idx, or srlg_id
  uint32_t id_b; // second pair_id for N-2, else UINT32_MAX
  double max_utilization_pct;
  double dropped_mbps;
  uint32_t congested_arcs;
  uint32_t unreachable_demands;
} bpath_isis_sweep_scenario;

typedef struct {
  uint64_t scenarios_evaluated;
  uint64_t scenarios_with_congestion;
  uint64_t scenarios_with_drops;
  double worst_utilization_pct;
  double max_dropped_mbps;
  uint32_t worst_util_id_a;
  uint32_t worst_util_id_b;
  uint32_t worst_drop_id_a;
  uint32_t worst_drop_id_b;
  double elapsed_ms;
} bpath_isis_sweep_report;

// Lock-free multi-core sweep. If scenarios_out != NULL, writes up to
// scenarios_cap per-scenario records (sorted canonically by scenario index).
bpath_isis_status bpath_isis_failure_sweep(
    const bpath_isis_topology *topo, const bpath_isis_fad *fad,
    bpath_isis_sweep_mode mode, const bpath_isis_demand *demands,
    size_t num_demands, uint32_t num_threads,
    bpath_isis_sweep_scenario *scenarios_out, size_t scenarios_cap,
    bpath_isis_sweep_report *report_out);

// ============================================================================
// Inverse-SPF / Fortz-Thorup IGP Metric Optimizer
// ============================================================================

typedef struct {
  uint32_t iterations;      // default 200
  uint32_t min_metric;      // default 10
  uint32_t max_metric;      // default 10000
  uint32_t num_threads;     // 0 = auto
  uint64_t seed;            // deterministic SplitMix64 seed
  int include_n1_penalty;   // 1 = joint steady-state + worst-case N-1 objective
} bpath_isis_opt_config;

static inline bpath_isis_opt_config bpath_isis_opt_config_default(void) {
  bpath_isis_opt_config c;
  c.iterations = 200u;
  c.min_metric = 10u;
  c.max_metric = 10000u;
  c.num_threads = 0u;
  c.seed = 0x1515B9A7ULL;
  c.include_n1_penalty = 0;
  return c;
}

typedef struct {
  double initial_cost;
  double optimized_cost;
  double initial_max_util_pct;
  double optimized_max_util_pct;
  uint32_t accepted_moves;
  double elapsed_ms;
} bpath_isis_opt_result;

// Optimizes symmetric bidirectional pair metrics (length topo->num_bidir_pairs)
// to minimize Fortz-Thorup network congestion.
bpath_isis_status bpath_isis_optimize_metrics(
    const bpath_isis_topology *topo, const bpath_isis_demand *demands,
    size_t num_demands, const bpath_isis_opt_config *cfg,
    uint32_t *best_pair_metrics_out, bpath_isis_opt_result *res_out);

#ifdef __cplusplus
}
#endif

#endif // BPATH_ISIS_H
