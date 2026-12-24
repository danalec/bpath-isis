// bpath_isis.h -- C99 API for IS-IS routing, ECMP, Flex-Algo, TI-LFA,
// failure sweeps, and Fortz-Thorup metric optimization.

#ifndef BPATH_ISIS_H
#define BPATH_ISIS_H

#include "bpath.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// 56-bit ISO Node ID: bits 0..47 System-ID, bits 48..55 PSN (0 = router).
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

// Parse "aaaa.bbbb.cccc[.pp[-ff]]" (PSN defaults to 0x00).
bpath_isis_status bpath_isis_parse_node_id(const char *text,
                                           bpath_isis_node_id *out_id);

// Format as "aaaa.bbbb.cccc.pp" (buf_cap >= 18).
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
  BPATH_ISIS_NODE_OVERLOAD = 1u << 2,   // OL bit (no transit)
  BPATH_ISIS_NODE_ATTACHED = 1u << 3,   // ATT bit (L1/L2 exit)
  BPATH_ISIS_NODE_PSEUDONODE = 1u << 4  // LAN DIS pseudonode
} bpath_isis_node_flags;

typedef struct {
  bpath_isis_node_id id;
  const char *hostname;     // TLV 137 dynamic hostname (optional)
  const char *srv6_locator; // RFC 9352 SRv6 locator (optional)
  uint64_t flex_algo_mask;  // bit (algo - 128) for algos 128..191
  uint32_t flags;           // bpath_isis_node_flags mask
  uint32_t node_sid;        // SR-MPLS Prefix-SID (0 if unset)
  uint8_t node_msd;         // RFC 8491 Node MSD (0 => 16)
} bpath_isis_raw_node;

typedef struct {
  bpath_isis_node_id src;
  bpath_isis_node_id dst;
  uint64_t affinity_mask; // RFC 7308 admin-group mask
  double capacity_mbps;   // <= 0 defaults to 10000.0
  uint32_t link_id;
  uint32_t igp_metric;    // 24-bit RFC 5305 wide metric
  uint32_t te_metric;     // 0 => igp_metric
  uint32_t delay_us;      // RFC 8570 delay in us (0 => igp_metric)
  uint32_t srlg_id;       // 0 => none
  uint32_t adj_sid;       // 0 => auto/unset
  uint8_t level;
} bpath_isis_raw_link;

typedef struct {
  uint8_t level;              // BPATH_ISIS_LEVEL_1 or _2
  int enforce_two_way;        // 1 = RFC 1195 two-way check
  int exclude_max_metric;     // 1 = exclude 0x00FFFFFF transit links
  int deduplicate_parallel;   // 0 = keep parallel links for ECMP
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
  node_t rev_arc; // reverse arc index in full_csr (NODE_MAX if none)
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
  CSRGraph igp_csr;           // transit CSR (OL outgoing suppressed)
  CSRGraph rev_igp_csr;       // reverse transit CSR
  CSRGraph full_csr;          // all two-way admitted arcs
  node_t *full_to_transit;    // full_csr -> igp_csr arc index or NODE_MAX
  node_t *rev_arc_to_fwd;     // rev_igp_csr -> igp_csr arc index
  bpath_isis_arc_meta *arcs;  // parallel to full_csr.edges
  bpath_isis_node_id *node_ids;
  char **hostnames;
  char **srv6_locators;
  uint64_t *flex_algo_masks;
  uint32_t *node_flags;
  uint32_t *node_sids;
  uint8_t *node_msds;
  uint32_t num_bidir_pairs;
  node_t *pair_arc_a; // index in full_csr
  node_t *pair_arc_b; // index in full_csr or NODE_MAX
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

// Returns NODE_MAX when not found.
node_t bpath_isis_find_node_id(const bpath_isis_topology *topo,
                               bpath_isis_node_id id);
node_t bpath_isis_find_node(const bpath_isis_topology *topo,
                            const char *name_or_sysid);

// RFC 9350 Flexible Algorithm

typedef enum {
  BPATH_ISIS_METRIC_IGP = 0,
  BPATH_ISIS_METRIC_DELAY_US = 1,
  BPATH_ISIS_METRIC_TE = 2
} bpath_isis_metric_type;

typedef struct {
  uint8_t algo_id;         // 0 = classic IGP; 128..191 = Flex-Algo
  uint8_t metric_type;
  uint64_t exclude_any;
  uint64_t include_any;
  uint64_t include_all;
  uint32_t max_ecmp;       // 0 => 64; range 1..64
  uint32_t bpath_flags;    // optional BPATH_FORCE_* override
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
  const node_t *failed_full_arcs;
  size_t num_failed_arcs;
  const node_t *failed_nodes;
  size_t num_failed_nodes;
  uint32_t failed_srlg_id;        // 0 = none
} bpath_isis_knockout;

typedef struct {
  uint32_t *dist;       // BPATH_ISIS_UNREACHABLE if unreached
  uint64_t *nh_mask;    // bitmask over nh_catalog[]
  node_t *first_nh;     // lowest-System-ID real next-hop
  uint8_t *ecmp_ways;
  node_t nh_catalog[64];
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

// Evaluate K Flex-Algo slices in parallel when num_threads != 1.
bpath_isis_status bpath_isis_flex_algo_batch(
    const bpath_isis_topology *topo, node_t root, const bpath_isis_fad *fads,
    size_t num_fads, uint32_t num_threads, bpath_isis_spf_result *results_out);

// L1/L2 inter-area hierarchy

typedef struct {
  node_t router;
  node_t exit_border; // nearest ATT=1 non-OL router (NODE_MAX if none)
  uint32_t dist;
} bpath_isis_l1_exit;

bpath_isis_status bpath_isis_nearest_l1l2(const bpath_isis_topology *topo,
                                          bpath_isis_l1_exit *out_exits);

// RFC 5305 §4.1 Up/Down bit route-leaking guard.
static inline int bpath_isis_can_leak_prefix(uint8_t src_level,
                                             uint8_t dst_level,
                                             int up_down_bit_set) {
  if (src_level == BPATH_ISIS_LEVEL_2 && dst_level == BPATH_ISIS_LEVEL_1)
    return 1;
  if (src_level == BPATH_ISIS_LEVEL_1 && dst_level == BPATH_ISIS_LEVEL_2)
    return up_down_bit_set ? 0 : 1;
  return 0;
}

// Demand routing & Fortz-Thorup cost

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
  uint32_t congested_arcs;     // load > capacity_mbps
  uint32_t unreachable_demands;
  double fortz_thorup_cost;
  double elapsed_ms;
} bpath_isis_traffic_summary;

// arc_load_out (optional) has length topo->full_csr.m.
bpath_isis_status bpath_isis_route_demands(
    const bpath_isis_topology *topo, const bpath_isis_fad *fad,
    const bpath_isis_knockout *ko, const bpath_isis_demand *demands,
    size_t num_demands, uint32_t num_threads, double *arc_load_out,
    bpath_isis_traffic_summary *summary_out);

// RFC 9855 TI-LFA repair synthesis & MSD audit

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
  BPATH_ISIS_SID_NODE = 0,
  BPATH_ISIS_SID_ADJ = 1
} bpath_isis_sid_kind;

typedef struct {
  uint8_t kind;
  node_t target_node;
  node_t full_arc;   // valid for BPATH_ISIS_SID_ADJ
  uint32_t mpls_sid;
} bpath_isis_repair_sid;

typedef struct {
  node_t dst;
  node_t primary_nh;
  node_t backup_nh;
  uint32_t pre_dist;
  uint32_t post_dist;
  uint8_t tier;
  uint8_t sid_count;
  uint8_t msd_exceeded;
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

// entries_out (optional) expects capacity >= topo->n.
bpath_isis_status bpath_isis_tilfa_audit(
    const bpath_isis_topology *topo, node_t plr, const bpath_isis_fad *fad,
    bpath_isis_protect_mode mode, bpath_isis_tilfa_entry *entries_out,
    size_t entries_cap, size_t *entries_len_out,
    bpath_isis_tilfa_summary *summary_out);

bpath_isis_status bpath_isis_tilfa_network_audit(
    const bpath_isis_topology *topo, const bpath_isis_fad *fad,
    bpath_isis_protect_mode mode, uint32_t num_threads,
    bpath_isis_tilfa_summary *total_summary_out);

// Failure sweep (N-1 / N-2 / Node / SRLG)

typedef enum {
  BPATH_ISIS_SWEEP_N1_LINKS = 0,
  BPATH_ISIS_SWEEP_N2_LINKS = 1,
  BPATH_ISIS_SWEEP_NODES = 2,
  BPATH_ISIS_SWEEP_SRLGS = 3
} bpath_isis_sweep_mode;

typedef struct {
  uint32_t id_a;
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

// scenarios_out (optional) receives up to scenarios_cap records.
bpath_isis_status bpath_isis_failure_sweep(
    const bpath_isis_topology *topo, const bpath_isis_fad *fad,
    bpath_isis_sweep_mode mode, const bpath_isis_demand *demands,
    size_t num_demands, uint32_t num_threads,
    bpath_isis_sweep_scenario *scenarios_out, size_t scenarios_cap,
    bpath_isis_sweep_report *report_out);

// Fortz-Thorup metric optimizer

typedef struct {
  uint32_t iterations;
  uint32_t min_metric;
  uint32_t max_metric;
  uint32_t num_threads;   // 0 = auto
  uint64_t seed;
  int include_n1_penalty; // 1 = add worst-case N-1 penalty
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

// best_pair_metrics_out has length topo->num_bidir_pairs.
bpath_isis_status bpath_isis_optimize_metrics(
    const bpath_isis_topology *topo, const bpath_isis_demand *demands,
    size_t num_demands, const bpath_isis_opt_config *cfg,
    uint32_t *best_pair_metrics_out, bpath_isis_opt_result *res_out);

#ifdef __cplusplus
}
#endif

#endif // BPATH_ISIS_H
